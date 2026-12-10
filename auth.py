"""Authentication, account security, notifications.

Session model: random 256-bit token in an HttpOnly, SameSite=Strict (+Secure in production) cookie. Only the SHA-256
of the token is stored. State-changing requests must also carry X-CSRF-Token (HMAC bound to the session).
"""
import math
import time
import sqlite3
import logging
import os
from fastapi import APIRouter, Request, Response, BackgroundTasks, Depends
from pydantic import BaseModel, Field

import config as C
import database as D
from database import q, ex, exc, tx, now, audit
from errors import E, ok
import security as S
import ratelimit as RL
import mailer
import monitoring as M

log = logging.getLogger("cyberrakshak")
router = APIRouter(prefix="/api")
SAFE = {"GET", "HEAD", "OPTIONS"}


# ------------------------------------------------------------------ helpers
def cookie_name():
    return "__Host-cr_session" if C.COOKIE_SECURE else "cr_session"


def client_ip(request: Request):
    n = C.TRUSTED_PROXIES
    if n > 0:
        xff = [x.strip() for x in request.headers.get("x-forwarded-for", "").split(",") if x.strip()]
        if len(xff) >= n:
            return xff[-n]
    return request.client.host if request.client else "unknown"


def _wait(sec):
    return f"{sec} second{'s' if sec != 1 else ''}" if sec < 90 else f"{math.ceil(sec / 60)} minutes"


def rate(policy, ident, msg=None):
    allowed, _, retry = RL.take(policy, ident)
    if not allowed:
        ra = max(1, math.ceil(retry))
        raise E(429, "RATE_LIMITED", msg or f"Too many attempts. Please try again in {_wait(ra)}.",
                headers={"Retry-After": str(ra)}, extra={"retry_after": ra})


def notify(uid, kind, title, body="", link=""):
    try:
        ex("insert into notifications(user_id,kind,title,body,link,created_at) values(?,?,?,?,?,?)", (uid, kind, title, body, link, now()))
    except Exception as e:
        log.warning("notify failed: %s", type(e).__name__)


def pub(u, with_csrf=False):
    d = {"id": u["id"], "email": u["email"], "full_name": u["full_name"], "created_at": u["created_at"], "last_login": u["last_login"],
         "email_verified": bool(u["email_verified"]), "onboarding_done": bool(u["onboarding_done"])}
    if with_csrf:
        d["csrf"] = S.csrf_for(u["token"])
    return d


def _load_user(request):
    tok = request.cookies.get(cookie_name())
    if not tok or len(tok) > 200:
        return None
    h = S.hash_token(tok)
    u = q("select u.* from sessions s join users u on u.id=s.user_id where s.token=? and s.expires>? and u.is_active=1", (h, time.time()), True)
    if u:
        u["token"] = h
    return u


def me_any(request: Request):
    """Signed-in user (verified or not). Enforces CSRF on state-changing methods."""
    u = _load_user(request)
    if not u:
        raise E(401, "UNAUTHORIZED", "Please sign in to continue.")
    if request.method not in SAFE:
        import hmac
        if not hmac.compare_digest(request.headers.get("x-csrf-token", ""), S.csrf_for(u["token"])):
            raise E(403, "CSRF_FAILED", "Your session security token is missing or outdated. Refresh the page and try again.")
    return u


def me(request: Request):
    """Signed-in AND e-mail-verified user: required by every protected feature."""
    u = me_any(request)
    if not u["email_verified"]:
        raise E(403, "EMAIL_NOT_VERIFIED", "Please verify your email address to continue.")
    return u


def start_session(request, response, uid):
    old = request.cookies.get(cookie_name())
    if old:
        exc("delete from sessions where token=?", (S.hash_token(old),))      # rotate: never reuse a pre-login session
    tok = S.new_token()
    ex("insert into sessions(token,user_id,expires,created_at) values(?,?,?,?)", (S.hash_token(tok), uid, time.time() + C.SESSION_TTL, time.time()))
    response.set_cookie(cookie_name(), tok, max_age=C.SESSION_TTL, httponly=True, samesite="strict", secure=C.COOKIE_SECURE, path="/")


def clear_cookie(response):
    response.delete_cookie(cookie_name(), path="/", httponly=True, samesite="strict", secure=C.COOKIE_SECURE)


def _email(raw):
    try:
        return S.normalize_email(raw), S.clean_email(raw)
    except S.BadEmail as e:
        raise E(400, "INVALID_EMAIL", str(e), extra={"field": "email"})


def _check_password(pw, confirm, email, name):
    if pw != confirm:
        raise E(400, "PASSWORD_MISMATCH", "The two passwords do not match.", extra={"field": "confirm_password"})
    pr = S.password_problems(pw, email, name)
    if pr:
        raise E(400, "WEAK_PASSWORD", "Password too weak: " + " ".join(pr), extra={"field": "password", "problems": pr})


def _name(n):
    n = (n or "").strip()
    if not S.valid_name(n):
        raise E(400, "INVALID_NAME", "Enter your name using letters, spaces, . ' or - (max 80 characters).", extra={"field": "full_name"})
    return n


# ------------------------------------------------------------------ one-time codes
def issue_code(purpose, en, to, user_id):
    """Create a fresh single-use code (superseding older ones), enforce cooldown + hourly cap, send it."""
    t = time.time()
    last = q("select created_at from email_codes where purpose=? and email_norm=? order by id desc limit 1", (purpose, en), True)
    if last and t - last["created_at"] < C.OTP_COOLDOWN:
        w = math.ceil(C.OTP_COOLDOWN - (t - last["created_at"]))
        raise E(429, "RESEND_COOLDOWN", f"Please wait {_wait(w)} before requesting another code.", headers={"Retry-After": str(w)}, extra={"retry_after": w})
    rows = q("select created_at from email_codes where purpose=? and email_norm=? and created_at>? order by id", (purpose, en, t - 3600))
    if len(rows) >= C.OTP_HOURLY_CAP:
        w = max(1, math.ceil(rows[0]["created_at"] + 3600 - t))
        raise E(429, "TOO_MANY_CODES", "Too many codes requested for this email. Try again later.", headers={"Retry-After": str(w)}, extra={"retry_after": w})
    code = S.gen_code()
    with tx() as c:
        c.execute("update email_codes set used=1 where purpose=? and email_norm=? and used=0", (purpose, en))
        cid = c.execute("insert into email_codes(purpose,email_norm,user_id,code_hash,created_at,expires_at) values(?,?,?,?,?,?)",
                        (purpose, en, user_id, S.hash_code(purpose, en, code), t, t + C.OTP_TTL)).lastrowid
    try:
        mailer.send_code(to, code, purpose)
    except mailer.MailError:
        exc("delete from email_codes where id=?", (cid,))
        raise E(503, "EMAIL_FAILED", "We couldn't send the email right now. Please try again in a moment.")


def check_code(purpose, en, code):
    """Verify + consume a code atomically. Serialised by BEGIN IMMEDIATE so parallel guesses cannot exceed the attempt limit."""
    code = (code or "").strip()
    if not (code.isdigit() and len(code) == 6 and code.isascii()):
        raise E(400, "INVALID_CODE_FORMAT", "Enter the 6-digit code from your email.", extra={"field": "code"})
    t = time.time()
    result = None
    with tx() as c:
        row = c.execute("select * from email_codes where purpose=? and email_norm=? and used=0 order by id desc limit 1", (purpose, en)).fetchone()
        if not row:
            result = ("INVALID_CODE", None)
        elif row["expires_at"] < t:
            result = ("CODE_EXPIRED", None)
        elif row["attempts"] >= C.OTP_MAX_ATTEMPTS:
            result = ("CODE_LOCKED", None)
        else:
            attempts = row["attempts"] + 1
            c.execute("update email_codes set attempts=? where id=?", (attempts, row["id"]))
            import hmac
            if hmac.compare_digest(S.hash_code(purpose, en, code), row["code_hash"]):
                c.execute("update email_codes set used=1 where id=? and used=0", (row["id"],))
                result = ("OK", row)
            else:
                result = ("WRONG", C.OTP_MAX_ATTEMPTS - attempts)
    kind, extra = result
    if kind == "OK":
        return extra
    msgs = {"INVALID_CODE": "That code isn't valid. Request a new one.", "CODE_EXPIRED": "This code has expired. Request a new one.",
            "CODE_LOCKED": "Too many incorrect attempts. Request a new code."}
    if kind == "WRONG":
        left = extra
        raise E(400, "INVALID_CODE", f"Incorrect code. {left} attempt{'s' if left != 1 else ''} left." if left else "Incorrect code. Request a new code.",
                extra={"field": "code", "attempts_left": left})
    raise E(400, kind, msgs[kind], extra={"field": "code"})


# ------------------------------------------------------------------ signup (email -> code -> password)
class EmailIn(BaseModel):
    email: str = Field(max_length=254)


class CodeIn(BaseModel):
    email: str = Field(max_length=254)
    code: str = Field(max_length=12)


class Complete(BaseModel):
    signup_token: str = Field(max_length=100)
    password: str = Field(max_length=256)
    confirm_password: str = Field(max_length=256)
    full_name: str = Field(max_length=120)
    accept_terms: bool = False


@router.post("/auth/signup/request-code")
def signup_request(b: EmailIn, request: Request):
    rate("signup_ip", client_ip(request))
    en, to = _email(b.email)
    if q("select 1 from users where email_norm=?", (en,), True):
        raise E(409, "EMAIL_EXISTS", "An account with this email already exists. Sign in, or use “Forgot password”.", extra={"field": "email"})
    rate("signup_mail", en)
    issue_code("signup", en, to, None)
    M.track("registration_started", "register")
    return ok({"expires_in": C.OTP_TTL, "cooldown": C.OTP_COOLDOWN})


@router.post("/auth/signup/verify-code")
def signup_verify(b: CodeIn, request: Request):
    rate("otp_ip", client_ip(request))
    en, to = _email(b.email)
    rate("otp_mail", en)
    check_code("signup", en, b.code)
    tok = S.new_token()
    ex("insert into signup_tickets(token_hash,email_norm,email,expires_at) values(?,?,?,?)", (S.hash_token(tok), en, to, time.time() + C.SIGNUP_TICKET_TTL))
    return ok({"signup_token": tok, "email": to})


@router.post("/auth/signup/complete")
def signup_complete(b: Complete, request: Request, response: Response):
    rate("otp_ip", client_ip(request))
    name = _name(b.full_name)
    if not b.accept_terms:
        raise E(400, "TERMS_REQUIRED", "You must accept the Terms and Privacy Policy to create an account.", extra={"field": "accept_terms"})
    th = S.hash_token(b.signup_token)
    t = q("select * from signup_tickets where token_hash=?", (th,), True)
    if not t or t["used"]:
        raise E(400, "SIGNUP_INVALID", "Your signup session is no longer valid. Please start again.")
    if t["expires_at"] < time.time():
        raise E(400, "SIGNUP_EXPIRED", "Your signup session has expired. Please start again.")
    _check_password(b.password, b.confirm_password, t["email"], name)
    try:
        with tx() as c:
            if c.execute("update signup_tickets set used=1 where token_hash=? and used=0 and expires_at>?", (th, time.time())).rowcount != 1:
                raise E(400, "SIGNUP_INVALID", "Your signup session is no longer valid. Please start again.")
            ts = now()
            uid = c.execute("insert into users(email,email_norm,password_hash,full_name,created_at,updated_at,email_verified,email_verified_at,terms_accepted_at) values(?,?,?,?,?,?,1,?,?)",
                            (t["email"], t["email_norm"], S.hash_password(b.password), name, ts, ts, ts, ts)).lastrowid
    except sqlite3.IntegrityError:
        raise E(409, "EMAIL_EXISTS", "An account with this email already exists.", extra={"field": "email"})
    audit(uid, "REGISTER")
    notify(uid, "welcome", "Welcome to CyberRakshak", "Your email is verified. Start with your first security assessment.", "#/scan")
    M.track("registration_completed", "register")
    start_session(request, response, uid)
    u = q("select id,email,full_name from users where id=?", (uid,), True)
    return ok({"user": u})


# ------------------------------------------------------------------ login / logout
class Log(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=256)


@router.post("/auth/login")
def login(b: Log, request: Request, response: Response):
    rate("login_ip", client_ip(request))
    try:
        en = S.normalize_email(b.email)
    except S.BadEmail:
        raise E(400, "INVALID_EMAIL", "Enter a valid email address.", extra={"field": "email"})
    rate("login_acct", en)
    u = q("select * from users where email_norm=? and is_active=1", (en,), True)
    good, new_hash = (S.verify_password(b.password, u["password_hash"]) if u else (S.burn_password_check(b.password) or (False, None)))
    if not good:
        if u:
            audit(u["id"], "LOGIN_FAILED")
        raise E(401, "INVALID_CREDENTIALS", "Incorrect email or password.")
    if new_hash:
        ex("update users set password_hash=? where id=?", (new_hash, u["id"]))
    start_session(request, response, u["id"])
    ex("update users set last_login=? where id=?", (now(), u["id"]))
    audit(u["id"], "LOGIN")
    M.track("login_completed", "login")
    return ok({"verified": bool(u["email_verified"])})


@router.post("/auth/logout")
def logout(response: Response, u=Depends(me_any)):
    exc("delete from sessions where token=?", (u["token"],))
    audit(u["id"], "LOGOUT")
    M.track("logout")
    clear_cookie(response)
    return ok()


# ------------------------------------------------------------------ e-mail verification for existing, unverified accounts
class CodeOnly(BaseModel):
    code: str = Field(max_length=12)


@router.post("/auth/verify-email/send")
def verify_send(request: Request, u=Depends(me_any)):
    if u["email_verified"]:
        return ok({"already_verified": True})
    rate("signup_ip", client_ip(request))
    issue_code("verify_email", u["email_norm"], u["email"], u["id"])
    return ok({"expires_in": C.OTP_TTL, "cooldown": C.OTP_COOLDOWN})


@router.post("/auth/verify-email/confirm")
def verify_confirm(b: CodeOnly, request: Request, u=Depends(me_any)):
    rate("otp_ip", client_ip(request))
    rate("otp_mail", u["email_norm"])
    check_code("verify_email", u["email_norm"], b.code)
    ex("update users set email_verified=1,email_verified_at=?,updated_at=? where id=?", (now(), now(), u["id"]))
    notify(u["id"], "verified", "Email verified", "Thanks, your account is fully active.")
    M.track("email_verified")
    return ok()


# ------------------------------------------------------------------ password reset
class Forgot(BaseModel):
    email: str = Field(max_length=254)


class Reset(BaseModel):
    token: str = Field(max_length=100)
    password: str = Field(max_length=256)
    confirm_password: str = Field(max_length=256)


GENERIC_FORGOT = "If an account exists for that address, we've sent a password reset link. It expires in %d minutes."


def _send_reset_bg(to, link):
    try:
        mailer.send_reset(to, link)
    except mailer.MailError:
        pass   # already logged; response must not depend on delivery (no enumeration)


@router.post("/auth/forgot-password")
def forgot(b: Forgot, request: Request, bg: BackgroundTasks):
    rate("forgot_ip", client_ip(request))
    en, _ = _email(b.email)
    resp = ok({"message": GENERIC_FORGOT % (C.RESET_TTL // 60)})
    allowed, _, _ = RL.take("forgot_mail", en)
    if not allowed:
        return resp
    u = q("select id,email from users where email_norm=? and is_active=1", (en,), True)
    if u:
        tok = S.new_token()
        t = time.time()
        with tx() as c:
            c.execute("update password_resets set used=1 where user_id=? and used=0", (u["id"],))   # only the newest link works
            c.execute("insert into password_resets(token_hash,user_id,created_at,expires_at) values(?,?,?,?)", (S.hash_token(tok), u["id"], t, t + C.RESET_TTL))
        bg.add_task(_send_reset_bg, u["email"], f"{C.APP_BASE_URL}/#/reset?token={tok}")
        audit(u["id"], "PASSWORD_RESET_REQUESTED")
    return resp


@router.post("/auth/reset-password")
def reset(b: Reset, request: Request, response: Response):
    rate("reset_ip", client_ip(request))
    th = S.hash_token(b.token)
    r = q("select * from password_resets where token_hash=?", (th,), True)
    if not r or r["used"]:
        raise E(400, "RESET_INVALID", "This reset link is invalid or has already been used. Request a new one.")
    if r["expires_at"] < time.time():
        raise E(400, "RESET_EXPIRED", "This reset link has expired. Request a new one.")
    u = q("select * from users where id=?", (r["user_id"],), True)
    _check_password(b.password, b.confirm_password, u["email"], u["full_name"] or "")
    with tx() as c:
        if c.execute("update password_resets set used=1 where token_hash=? and used=0 and expires_at>?", (th, time.time())).rowcount != 1:
            raise E(400, "RESET_INVALID", "This reset link is invalid or has already been used. Request a new one.")
        c.execute("update password_resets set used=1 where user_id=?", (u["id"],))
        c.execute("update users set password_hash=?,updated_at=?,email_verified=1,email_verified_at=coalesce(email_verified_at,?) where id=?",
                  (S.hash_password(b.password), now(), now(), u["id"]))
        c.execute("delete from sessions where user_id=?", (u["id"],))          # every existing session is revoked
    audit(u["id"], "PASSWORD_RESET")
    notify(u["id"], "security", "Password was reset", "If this wasn't you, reset your password again and contact support.")
    M.track("password_reset_completed")
    clear_cookie(response)
    return ok()


# ------------------------------------------------------------------ profile / account
@router.get("/me")
def profile(u=Depends(me_any)):
    return ok(pub(u, True))


class Name(BaseModel):
    full_name: str = Field(max_length=120)


@router.put("/me")
def upd(b: Name, u=Depends(me)):
    ex("update users set full_name=?,updated_at=? where id=?", (_name(b.full_name), now(), u["id"]))
    return ok()


class Pw(BaseModel):
    current: str = Field(max_length=256)
    new: str = Field(max_length=256)
    confirm: str = Field(max_length=256)


@router.post("/me/password")
def chpw(b: Pw, u=Depends(me)):
    rate("account_user", u["id"])
    good, _ = S.verify_password(b.current, u["password_hash"])
    if not good:
        raise E(400, "INVALID_CREDENTIALS", "Current password is incorrect.", extra={"field": "current"})
    _check_password(b.new, b.confirm, u["email"], u["full_name"] or "")
    ex("update users set password_hash=?,updated_at=? where id=?", (S.hash_password(b.new), now(), u["id"]))
    exc("delete from sessions where user_id=? and token<>?", (u["id"], u["token"]))      # sign out every other device
    audit(u["id"], "PASSWORD_CHANGED")
    notify(u["id"], "security", "Password changed", "Your password was changed and other devices were signed out.")
    return ok()


class Done(BaseModel):
    done: bool = True


@router.post("/me/onboarding")
def onboarding(b: Done, u=Depends(me)):
    ex("update users set onboarding_done=? where id=?", (1 if b.done else 0, u["id"]))
    if b.done and not u["onboarding_done"]:
        M.track("onboarding_completed")
    return ok()


class Del(BaseModel):
    password: str = Field(max_length=256)
    confirm: str = Field(max_length=20)


@router.post("/me/delete")
def delete_account(b: Del, response: Response, u=Depends(me_any)):
    """Permanent deletion. Requires password re-authentication and the literal confirmation word DELETE."""
    rate("account_user", u["id"])
    if b.confirm.strip() != "DELETE":
        raise E(400, "CONFIRM_REQUIRED", "Type DELETE to confirm account deletion.", extra={"field": "confirm"})
    good, _ = S.verify_password(b.password, u["password_hash"])
    if not good:
        raise E(400, "INVALID_CREDENTIALS", "Password is incorrect.", extra={"field": "password"})
    files = [r["file_path"] for r in q("select file_path from reports where user_id=?", (u["id"],))]
    with tx() as c:
        # ON DELETE CASCADE removes sessions, targets -> scans -> checks, reports, notifications, codes and reset tokens;
        # audit_logs.user_id is SET NULL (history kept anonymously, see retention policy).
        c.execute("delete from email_codes where email_norm=?", (u["email_norm"],))
        c.execute("delete from signup_tickets where email_norm=?", (u["email_norm"],))
        c.execute("delete from users where id=?", (u["id"],))
        c.execute("insert into audit_logs(user_id,action,created_at) values(NULL,'ACCOUNT_DELETED',?)", (now(),))
    for f in files:
        try:
            os.remove(f)
        except OSError:
            pass
    M.track("account_deleted")
    clear_cookie(response)
    return ok()


# ------------------------------------------------------------------ notifications (strictly per user)
@router.get("/notifications")
def notifications(u=Depends(me)):
    rows = q("select id,kind,title,body,link,is_read,created_at from notifications where user_id=? order by id desc limit 50", (u["id"],))
    unread = q("select count(*) n from notifications where user_id=? and is_read=0", (u["id"],), True)["n"]
    return ok({"items": rows, "unread": unread})


class ReadIn(BaseModel):
    ids: list[int] | None = Field(default=None, max_length=100)


@router.post("/notifications/read")
def notifications_read(b: ReadIn, u=Depends(me)):
    if b.ids:
        exc(f"update notifications set is_read=1 where user_id=? and id in ({','.join('?' * len(b.ids))})", (u["id"], *b.ids))
    else:
        exc("update notifications set is_read=1 where user_id=?", (u["id"],))
    return ok()
