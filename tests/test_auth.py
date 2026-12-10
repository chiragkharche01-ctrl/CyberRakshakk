import time, threading, sqlite3
import pytest
from conftest import *
import security as S


# ============================ signup access code ============================
def test_signup_full_flow_and_email_actually_sent_via_smtp():
    s = Sess()
    r = s.post("/api/auth/signup/request-code", {"email": "Alice@Example.com"}); assert r.status_code == 200
    assert len(inbox.msgs) == 1 and inbox.msgs[0]["to"] == ["alice@example.com"] and "verification code" in inbox.msgs[0]["subject"].lower()
    code = code_for("alice@example.com"); assert len(code) == 6
    r = s.post("/api/auth/signup/verify-code", {"email": "alice@example.com", "code": code}); assert r.status_code == 200
    tok = r.json()["data"]["signup_token"]
    r = s.post("/api/auth/signup/complete", {"signup_token": tok, "password": PW, "confirm_password": PW, "full_name": "Alice", "accept_terms": True})
    assert r.status_code == 200
    u = D.q("select * from users", one=True)
    assert u["email_verified"] == 1 and u["terms_accepted_at"] and u["password_hash"].startswith("$argon2id$")
    s.refresh(); assert s.get("/api/dashboard").status_code == 200


def test_code_stored_hashed_not_plaintext():
    Sess().post("/api/auth/signup/request-code", {"email": "a@example.com"})
    code = code_for("a@example.com"); row = D.q("select * from email_codes", one=True)
    assert code not in row["code_hash"] and len(row["code_hash"]) == 64
    assert row["code_hash"] == S.hash_code("signup", "a@example.com", code)
    assert row["code_hash"] != S.hash_code("signup", "a@example.com", "000000" if code != "000000" else "111111")


def test_code_single_use():
    s = Sess(); s.post("/api/auth/signup/request-code", {"email": "a@example.com"}); c = code_for("a@example.com")
    assert s.post("/api/auth/signup/verify-code", {"email": "a@example.com", "code": c}).status_code == 200
    r = s.post("/api/auth/signup/verify-code", {"email": "a@example.com", "code": c})
    assert r.status_code == 400 and r.json()["error"]["code"] == "INVALID_CODE"


def test_code_expiry():
    s = Sess(); s.post("/api/auth/signup/request-code", {"email": "a@example.com"}); c = code_for("a@example.com")
    D.ex("update email_codes set expires_at=?", (time.time() - 1,))
    r = s.post("/api/auth/signup/verify-code", {"email": "a@example.com", "code": c})
    assert r.status_code == 400 and r.json()["error"]["code"] == "CODE_EXPIRED" and "expired" in r.json()["error"]["message"].lower()


def test_wrong_code_brute_force_locks_after_max_attempts_even_with_right_code():
    s = Sess(); s.post("/api/auth/signup/request-code", {"email": "a@example.com"}); good = code_for("a@example.com")
    bad = "000000" if good != "000000" else "111111"
    codes = [s.post("/api/auth/signup/verify-code", {"email": "a@example.com", "code": bad}).json()["error"] for _ in range(C.OTP_MAX_ATTEMPTS)]
    assert [c["attempts_left"] for c in codes] == [4, 3, 2, 1, 0]
    r = s.post("/api/auth/signup/verify-code", {"email": "a@example.com", "code": good})   # correct code AFTER lockout
    assert r.status_code == 400 and r.json()["error"]["code"] == "CODE_LOCKED"


def test_parallel_guesses_cannot_exceed_attempt_limit():
    s = Sess(); s.post("/api/auth/signup/request-code", {"email": "a@example.com"}); good = code_for("a@example.com")
    guesses = [f"{i:06d}" for i in range(40) if f"{i:06d}" != good]
    res = []
    def go(g): res.append(Sess().post("/api/auth/signup/verify-code", {"email": "a@example.com", "code": g}).json()["error"]["code"])
    ts = [threading.Thread(target=go, args=(g,)) for g in guesses]; [t.start() for t in ts]; [t.join() for t in ts]
    assert res.count("INVALID_CODE") <= C.OTP_MAX_ATTEMPTS, res.count("INVALID_CODE")
    assert D.q("select attempts from email_codes", one=True)["attempts"] == C.OTP_MAX_ATTEMPTS


@pytest.mark.parametrize("code", ["12345", "1234567", "abcdef", "12 456", "１２３４５６", ""])
def test_otp_format_validation(code):
    r = Sess().post("/api/auth/signup/verify-code", {"email": "a@example.com", "code": code})
    assert r.status_code == 400 and r.json()["error"]["code"] == "INVALID_CODE_FORMAT"


def test_resend_cooldown_and_supersede():
    s = Sess(); assert s.post("/api/auth/signup/request-code", {"email": "a@example.com"}).status_code == 200
    first = code_for("a@example.com")
    r = s.post("/api/auth/signup/request-code", {"email": "a@example.com"})
    assert r.status_code == 429 and r.json()["error"]["code"] == "RESEND_COOLDOWN" and int(r.headers["Retry-After"]) >= 1
    D.ex("update email_codes set created_at=created_at-120")           # time passes
    assert s.post("/api/auth/signup/request-code", {"email": "a@example.com"}).status_code == 200
    new = code_for("a@example.com")
    if new != first:   # 1-in-a-million collision otherwise
        r = s.post("/api/auth/signup/verify-code", {"email": "a@example.com", "code": first})
        assert r.status_code == 400                                   # the superseded code is dead
    assert s.post("/api/auth/signup/verify-code", {"email": "a@example.com", "code": new}).status_code == 200


def test_hourly_cap_on_codes():
    s = Sess()
    for i in range(C.OTP_HOURLY_CAP):
        assert s.post("/api/auth/signup/request-code", {"email": "a@example.com"}).status_code == 200
        D.ex("update email_codes set created_at=created_at-61")
    r = s.post("/api/auth/signup/request-code", {"email": "a@example.com"})
    assert r.status_code == 429 and r.json()["error"]["code"] == "TOO_MANY_CODES"


def test_complete_requires_verified_ticket_and_valid_password_and_terms():
    s = Sess(); assert s.post("/api/auth/signup/complete", {"signup_token": "nope", "password": PW, "confirm_password": PW, "full_name": "A", "accept_terms": True}).json()["error"]["code"] == "SIGNUP_INVALID"
    s.post("/api/auth/signup/request-code", {"email": "a@example.com"})
    tok = s.post("/api/auth/signup/verify-code", {"email": "a@example.com", "code": code_for("a@example.com")}).json()["data"]["signup_token"]
    body = lambda **k: {**{"signup_token": tok, "password": PW, "confirm_password": PW, "full_name": "Alice", "accept_terms": True}, **k}
    assert s.post("/api/auth/signup/complete", body(password="short1A", confirm_password="short1A")).json()["error"]["code"] == "WEAK_PASSWORD"
    assert s.post("/api/auth/signup/complete", body(confirm_password=PW + "x")).json()["error"]["code"] == "PASSWORD_MISMATCH"
    assert s.post("/api/auth/signup/complete", body(accept_terms=False)).json()["error"]["code"] == "TERMS_REQUIRED"
    assert s.post("/api/auth/signup/complete", body(full_name="<script>alert(1)</script>")).json()["error"]["code"] == "INVALID_NAME"
    assert D.q("select count(*) n from users", one=True)["n"] == 0
    assert s.post("/api/auth/signup/complete", body()).status_code == 200          # failed attempts did not burn the ticket
    assert s.post("/api/auth/signup/complete", body()).json()["error"]["code"] == "SIGNUP_INVALID"   # but success does (single-use)


def test_signup_ticket_expiry():
    s = Sess(); s.post("/api/auth/signup/request-code", {"email": "a@example.com"})
    tok = s.post("/api/auth/signup/verify-code", {"email": "a@example.com", "code": code_for("a@example.com")}).json()["data"]["signup_token"]
    D.ex("update signup_tickets set expires_at=?", (time.time() - 1,))
    assert s.post("/api/auth/signup/complete", {"signup_token": tok, "password": PW, "confirm_password": PW, "full_name": "A", "accept_terms": True}).json()["error"]["code"] == "SIGNUP_EXPIRED"


def test_code_for_one_email_cannot_verify_another():
    s = Sess(); s.post("/api/auth/signup/request-code", {"email": "a@example.com"}); c = code_for("a@example.com")
    s.post("/api/auth/signup/request-code", {"email": "b@example.com"})
    assert s.post("/api/auth/signup/verify-code", {"email": "b@example.com", "code": c if c != code_for("b@example.com") else "999999"}).status_code == 400


# ============================ duplicate e-mail ============================
@pytest.mark.parametrize("a,b", [("alice@example.com", "ALICE@Example.COM"), ("a.b@gmail.com", "ab@gmail.com"), ("ab@gmail.com", "a.b+spam@googlemail.com"),
                                 ("bob@example.com", "bob+news@example.com"), ("x@example.com", " x@example.com ")])
def test_duplicate_email_variants_rejected(a, b):
    register(a)
    r = Sess().post("/api/auth/signup/request-code", {"email": b})
    assert r.status_code == 409 and r.json()["error"]["code"] == "EMAIL_EXISTS"
    assert D.q("select count(*) n from users", one=True)["n"] == 1


def test_db_unique_constraint_enforced_below_the_app():
    register("alice@example.com")
    with pytest.raises(sqlite3.IntegrityError):
        D.ex("insert into users(email,email_norm,password_hash) values('other@x.com','alice@example.com','x')")
    with pytest.raises(sqlite3.IntegrityError):
        D.ex("insert into users(email,email_norm,password_hash) values('nonorm@x.com',NULL,'x')")


def test_concurrent_registration_of_same_email_creates_exactly_one_account():
    addr = "race@example.com"; s0 = Sess(); s0.post("/api/auth/signup/request-code", {"email": addr})
    toks = []
    for _ in range(10):   # 10 tickets for the same email (e.g. attacker replays verification)
        t = D.ex("select 1"); import security as S2, secrets
        tok = S2.new_token(); D.ex("insert into signup_tickets(token_hash,email_norm,email,expires_at) values(?,?,?,?)", (S2.hash_token(tok), addr, addr, time.time() + 600)); toks.append(tok)
    res = []
    def go(tok): res.append(Sess().post("/api/auth/signup/complete", {"signup_token": tok, "password": PW, "confirm_password": PW, "full_name": "R", "accept_terms": True}).status_code)
    ts = [threading.Thread(target=go, args=(t,)) for t in toks]; [t.start() for t in ts]; [t.join() for t in ts]
    assert sorted(res) == [200] + [409] * 9, res
    assert D.q("select count(*) n from users", one=True)["n"] == 1


# ============================ login / logout / sessions ============================
def test_login_cookie_flags_and_no_token_in_body():
    register("alice@example.com")
    s = Sess(); r = s.post("/api/auth/login", {"email": "alice@example.com", "password": PW}); assert r.status_code == 200
    sc = r.headers["set-cookie"].lower()
    assert "httponly" in sc and "samesite=strict" in sc and "path=/" in sc
    assert "token" not in r.text.lower()
    stored = D.q("select token from sessions"); raw = r.cookies.get("cr_session")
    assert all(raw != x["token"] for x in stored) and len(stored[0]["token"]) == 64        # only the hash is stored


def test_secure_cookie_in_production_mode():
    C.COOKIE_SECURE = True
    try:
        s = Sess(base_url="https://testserver"); register_ok = s.post("/api/auth/signup/request-code", {"email": "p@example.com"})
        s.post("/api/auth/signup/verify-code", {"email": "p@example.com", "code": code_for("p@example.com")})
        register("prod@example.com")          # created with insecure cookie; now log in over https
        r = s.post("/api/auth/login", {"email": "prod@example.com", "password": PW})
        sc = r.headers["set-cookie"]; assert "__Host-cr_session=" in sc and "Secure" in sc and "HttpOnly" in sc
        assert r.headers["strict-transport-security"].startswith("max-age=")
    finally: C.COOKIE_SECURE = False


def test_wrong_credentials_generic_message_same_for_unknown_and_known():
    register("alice@example.com")
    a = Sess().post("/api/auth/login", {"email": "alice@example.com", "password": "Wrong-pass-123"})
    b = Sess().post("/api/auth/login", {"email": "nobody@example.com", "password": "Wrong-pass-123"})
    assert a.status_code == b.status_code == 401 and a.json()["error"]["message"] == b.json()["error"]["message"] == "Incorrect email or password."


def test_login_timing_does_not_reveal_existing_accounts():
    register("alice@example.com")
    def avg(em):
        t = time.perf_counter(); [Sess().post("/api/auth/login", {"email": em, "password": "Wrong-pass-123"}) for _ in range(4)]; return (time.perf_counter() - t) / 4
    known, unknown = avg("alice@example.com"), avg("nobody@example.com")
    assert unknown > known * 0.5, (known, unknown)       # original code: 0.051s vs 0.002s (25x gap)


def test_logout_invalidates_session_server_side():
    s = register("alice@example.com"); stolen = s.c.cookies.get("cr_session")
    assert s.post("/api/auth/logout").status_code == 200
    assert D.q("select count(*) n from sessions", one=True)["n"] == 0
    thief = Sess(); thief.c.cookies.set("cr_session", stolen)           # replay the old cookie value
    assert thief.get("/api/dashboard").status_code == 401 and thief.get("/api/me").status_code == 401


def test_protected_routes_require_login():
    s = Sess()
    for p in ["/api/dashboard", "/api/scans", "/api/targets", "/api/reports", "/api/notifications", "/api/me"]:
        r = s.get(p); assert r.status_code == 401 and r.json()["error"]["code"] == "UNAUTHORIZED", p


def test_csrf_token_required_for_state_changing_requests():
    s = register("alice@example.com")
    assert s.c.put("/api/me", json={"full_name": "Eve"}).status_code == 403                       # no header
    assert s.c.put("/api/me", json={"full_name": "Eve"}, headers={"X-CSRF-Token": "deadbeef"}).status_code == 403
    assert s.put("/api/me", {"full_name": "Eve"}).status_code == 200
    other = register("bob@example.com")
    assert s.c.put("/api/me", json={"full_name": "Eve"}, headers={"X-CSRF-Token": other.csrf}).status_code == 403   # another session's token


def test_cross_origin_post_blocked():
    r = Sess().c.post("/api/auth/login", json={"email": "a@example.com", "password": "x"}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "CSRF_FAILED"


def test_session_rotated_on_login():
    s = register("alice@example.com"); old = s.c.cookies.get("cr_session")
    s.post("/api/auth/login", {"email": "alice@example.com", "password": PW}); assert s.c.cookies.get("cr_session") != old
    assert D.q("select count(*) n from sessions where token=?", (S.hash_token(old),), True)["n"] == 0


def test_legacy_pbkdf2_hash_upgraded_to_argon2id_on_login():
    import hashlib
    salt = "ab" * 16; legacy = salt + "$" + hashlib.pbkdf2_hmac("sha256", b"old-password-1", bytes.fromhex(salt), 240000).hex()
    D.ex("insert into users(email,email_norm,password_hash,email_verified) values('old@example.com','old@example.com',?,1)", (legacy,))
    s, r = login("old@example.com", "old-password-1"); assert r.status_code == 200
    assert D.q("select password_hash from users", one=True)["password_hash"].startswith("$argon2id$")
    assert login("old@example.com", "old-password-1")[1].status_code == 200
    assert login("old@example.com", "wrong")[1].status_code == 401


# ============================ password reset ============================
def test_reset_full_flow_single_use_and_sessions_revoked():
    s1 = register("alice@example.com"); s2, _ = login("alice@example.com")
    assert D.q("select count(*) n from sessions", one=True)["n"] == 2
    r = Sess().post("/api/auth/forgot-password", {"email": "alice@example.com"}); assert r.status_code == 200
    tok = link_for("alice@example.com"); assert f"{C.APP_BASE_URL}/#/reset?token={tok}" in inbox.msgs[-1]["text"]
    row = D.q("select * from password_resets", one=True); assert row["token_hash"] != tok and len(row["token_hash"]) == 64   # hashed at rest
    new = "Brand-New-Pass-9"
    r = Sess().post("/api/auth/reset-password", {"token": tok, "password": new, "confirm_password": new}); assert r.status_code == 200
    assert D.q("select count(*) n from sessions", one=True)["n"] == 0               # ALL sessions invalidated
    assert s1.get("/api/dashboard").status_code == 401 and s2.get("/api/dashboard").status_code == 401
    r = Sess().post("/api/auth/reset-password", {"token": tok, "password": new + "x", "confirm_password": new + "x"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "RESET_INVALID"       # reuse blocked
    assert login("alice@example.com", PW)[1].status_code == 401 and login("alice@example.com", new)[1].status_code == 200


def test_forgot_password_response_identical_for_existing_and_unknown_email():
    register("alice@example.com"); n = len(inbox.msgs)
    a = Sess().post("/api/auth/forgot-password", {"email": "alice@example.com"}); b = Sess().post("/api/auth/forgot-password", {"email": "ghost@example.com"})
    assert a.status_code == b.status_code == 200 and a.json() == b.json()
    import time as _t; _t.sleep(0.3)
    assert len(inbox.msgs) == n + 1 and "ghost" not in str(inbox.msgs[-1]["to"])      # mail only for the real account


def test_reset_token_expiry_and_newest_link_only():
    register("alice@example.com"); s = Sess()
    s.post("/api/auth/forgot-password", {"email": "alice@example.com"}); t1 = link_for("alice@example.com")
    RL_off = None; D.ex("delete from rate_buckets")
    s.post("/api/auth/forgot-password", {"email": "alice@example.com"}); t2 = link_for("alice@example.com")
    assert t1 != t2
    r = s.post("/api/auth/reset-password", {"token": t1, "password": "Another-Pass-1", "confirm_password": "Another-Pass-1"}); assert r.json()["error"]["code"] == "RESET_INVALID"
    D.ex("update password_resets set expires_at=?", (time.time() - 1,))
    r = s.post("/api/auth/reset-password", {"token": t2, "password": "Another-Pass-1", "confirm_password": "Another-Pass-1"})
    assert r.json()["error"]["code"] == "RESET_EXPIRED"


def test_reset_validates_password_and_does_not_burn_token_on_weak():
    register("alice@example.com"); s = Sess(); s.post("/api/auth/forgot-password", {"email": "alice@example.com"}); t = link_for("alice@example.com")
    assert s.post("/api/auth/reset-password", {"token": t, "password": "weak", "confirm_password": "weak"}).json()["error"]["code"] == "WEAK_PASSWORD"
    assert s.post("/api/auth/reset-password", {"token": t, "password": "Good-Pass-12345", "confirm_password": "Good-Pass-12345"}).status_code == 200


def test_change_password_revokes_other_sessions_keeps_current():
    s1 = register("alice@example.com"); s2, _ = login("alice@example.com")
    r = s1.post("/api/me/password", {"current": PW, "new": "Changed-Pass-77", "confirm": "Changed-Pass-77"}); assert r.status_code == 200
    assert s1.get("/api/dashboard").status_code == 200 and s2.get("/api/dashboard").status_code == 401   # original: stayed valid
    assert s1.post("/api/me/password", {"current": "wrong", "new": "Changed-Pass-88", "confirm": "Changed-Pass-88"}).json()["error"]["code"] == "INVALID_CREDENTIALS"


# ============================ e-mail verification (legacy / unverified accounts) ============================
def _legacy_user(addr="legacy@example.com"):
    D.ex("insert into users(email,email_norm,password_hash,full_name,email_verified,created_at) values(?,?,?,?,0,?)", (addr, addr, S.hash_password("Legacy-Pass-123"), "Legacy", D.now()))


def test_unverified_user_blocked_from_protected_features_until_verified():
    _legacy_user()
    s, r = login("legacy@example.com", "Legacy-Pass-123"); assert r.status_code == 200 and r.json()["data"]["verified"] is False
    assert s.get("/api/me").json()["data"]["email_verified"] is False
    for p in ["/api/dashboard", "/api/scans", "/api/targets", "/api/reports", "/api/notifications"]:
        x = s.get(p); assert x.status_code == 403 and x.json()["error"]["code"] == "EMAIL_NOT_VERIFIED", p
    assert s.post("/api/scans", {"domain": "example.com", "authorized": True}).json()["error"]["code"] == "EMAIL_NOT_VERIFIED"
    assert s.post("/api/auth/verify-email/send").status_code == 200
    assert s.post("/api/auth/verify-email/confirm", {"code": "000000" if code_for("legacy@example.com") != "000000" else "111111"}).status_code == 400
    assert s.post("/api/auth/verify-email/send").json()["error"]["code"] == "RESEND_COOLDOWN"
    assert s.post("/api/auth/verify-email/confirm", {"code": code_for("legacy@example.com")}).status_code == 200
    assert s.get("/api/dashboard").status_code == 200


def test_verification_code_expiry_for_existing_account():
    _legacy_user(); s, _ = login("legacy@example.com", "Legacy-Pass-123"); s.post("/api/auth/verify-email/send"); c = code_for("legacy@example.com")
    D.ex("update email_codes set expires_at=?", (time.time() - 1,))
    assert s.post("/api/auth/verify-email/confirm", {"code": c}).json()["error"]["code"] == "CODE_EXPIRED"


# ============================ account deletion ============================
def test_delete_account_removes_everything_and_frees_email():
    s = register("alice@example.com"); uid = uid_of("alice@example.com"); tid, sid, rid = make_scan(uid)
    path = D.q("select file_path from reports", one=True)["file_path"]; assert os.path.exists(path)
    other = register("bob@example.com"); _, osid, _ = make_scan(uid_of("bob@example.com"), "other.com")
    assert s.post("/api/me/delete", {"password": PW, "confirm": "delete"}).json()["error"]["code"] == "CONFIRM_REQUIRED"
    assert s.post("/api/me/delete", {"password": "wrong", "confirm": "DELETE"}).json()["error"]["code"] == "INVALID_CREDENTIALS"
    assert D.q("select count(*) n from users where id=?", (uid,), True)["n"] == 1
    assert s.c.post("/api/me/delete", json={"password": PW, "confirm": "DELETE"}).status_code == 403          # CSRF still enforced
    r = s.post("/api/me/delete", {"password": PW, "confirm": "DELETE"}); assert r.status_code == 200
    for t, col in [("users", "id"), ("targets", "user_id"), ("scans", "user_id"), ("reports", "user_id"), ("sessions", "user_id"), ("notifications", "user_id")]:
        assert D.q(f"select count(*) n from {t} where {col}=?", (uid,), True)["n"] == 0, t
    assert D.q("select count(*) n from checks where scan_id=?", (sid,), True)["n"] == 0 and not os.path.exists(path)
    assert not [a for a in D.q("select * from audit_logs") if a["user_id"] == uid]                              # anonymised
    assert D.q("select count(*) n from audit_logs where action='ACCOUNT_DELETED'", one=True)["n"] == 1
    assert s.get("/api/me").status_code == 401                                                                  # session revoked
    assert D.q("select count(*) n from scans where id=?", (osid,), True)["n"] == 1                              # other user untouched
    assert login("alice@example.com")[1].status_code == 401
    register("alice@example.com")                                                                               # e-mail reusable
