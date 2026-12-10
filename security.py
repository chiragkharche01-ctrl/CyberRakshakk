"""Security primitives: e-mail normalisation, password hashing/policy, one-time codes and tokens."""
import re
import hmac
import hashlib
import secrets
import unicodedata

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError
from email_validator import validate_email, EmailNotValidError

import config as C

# ---------------------------------------------------------------- e-mail
GMAIL = {"gmail.com", "googlemail.com"}


class BadEmail(ValueError):
    pass


def normalize_email(raw: str) -> str:
    """Canonical form used for the UNIQUE constraint: NFKC, lower-case, IDNA domain, '+tag' removed,
    Gmail dots removed and googlemail.com -> gmail.com. Raises BadEmail if syntactically invalid."""
    s = unicodedata.normalize("NFKC", (raw or "").strip())
    if not s or len(s) > 254 or any(ord(ch) < 33 or ord(ch) == 127 for ch in s):
        raise BadEmail("Enter a valid email address.")
    try:
        v = validate_email(s, check_deliverability=False)
    except EmailNotValidError:
        raise BadEmail("Enter a valid email address.")
    local, domain = v.local_part.lower(), v.ascii_domain.lower()
    local = local.split("+", 1)[0]
    if domain in GMAIL:
        domain, local = "gmail.com", local.replace(".", "")
    if not local:
        raise BadEmail("Enter a valid email address.")
    return f"{local}@{domain}"


def clean_email(raw: str) -> str:
    """The address we actually send mail to: validated, lower-cased, NFKC (tag/dots preserved)."""
    normalize_email(raw)
    v = validate_email(unicodedata.normalize("NFKC", raw.strip()), check_deliverability=False)
    return f"{v.local_part.lower()}@{v.ascii_domain.lower()}"


# ---------------------------------------------------------------- passwords
_ph = PasswordHasher()   # Argon2id, RFC 9106 low-memory profile (t=3, m=64 MiB, p=4)
_DUMMY = _ph.hash("cyberrakshak-dummy-password-for-timing")
COMMON = {"password", "password1", "password123", "passw0rd", "qwerty123", "qwertyuiop", "letmein123", "iloveyou1", "admin12345",
          "welcome123", "abc123456", "1234567890", "123456789a", "changeme123", "cyberrakshak", "p@ssw0rd123"}


def hash_password(pw: str) -> str:
    return _ph.hash(pw)


def _legacy_pbkdf2(pw, h):
    try:
        salt, digest = h.split("$", 1)
        calc = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 240000).hex()
        return secrets.compare_digest(calc, digest)
    except Exception:
        return False


def verify_password(pw: str, h: str):
    """Returns (ok, new_hash_or_None). Legacy PBKDF2 hashes (original project) are accepted once and
    transparently upgraded to Argon2id on successful login."""
    if h.startswith("$argon2"):
        try:
            _ph.verify(h, pw)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False, None
        return True, (_ph.hash(pw) if _ph.check_needs_rehash(h) else None)
    if _legacy_pbkdf2(pw, h):
        return True, _ph.hash(pw)
    return False, None


def burn_password_check(pw: str):
    """Spend the same CPU as a real verification so unknown e-mails are not distinguishable by timing."""
    try:
        _ph.verify(_DUMMY, pw)
    except Exception:
        pass


def password_problems(pw: str, email: str = "", name: str = ""):
    """Returns a list of human-readable problems (empty list = acceptable). Mirrored in the frontend."""
    p = []
    if len(pw) < 10:
        p.append("Use at least 10 characters.")
    if len(pw) > 128:
        p.append("Use at most 128 characters.")
    if not re.search(r"[a-z]", pw):
        p.append("Add a lowercase letter.")
    if not re.search(r"[A-Z]", pw):
        p.append("Add an uppercase letter.")
    if not re.search(r"\d", pw):
        p.append("Add a number.")
    low = pw.lower()
    if low in COMMON or re.fullmatch(r"(.)\1+", pw or "x"):
        p.append("This password is too common.")
    local = (email or "").split("@")[0].lower()
    if len(local) >= 4 and local in low:
        p.append("Do not include your email name in the password.")
    return p


# ---------------------------------------------------------------- one-time codes & tokens
def gen_code() -> str:
    return f"{secrets.randbelow(10**6):06d}"


def hash_code(purpose: str, email_norm: str, code: str) -> str:
    """Keyed HMAC: a leaked database alone cannot be used to brute-force the 6-digit space offline."""
    return hmac.new(C.SECRET_KEY.encode(), f"{purpose}:{email_norm}:{code}".encode(), hashlib.sha256).hexdigest()


def new_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(t: str) -> str:
    return hashlib.sha256(t.encode()).hexdigest()


def csrf_for(session_hash: str) -> str:
    """Stateless CSRF token bound to the session (HMAC of the stored session hash)."""
    return hmac.new(C.SECRET_KEY.encode(), b"csrf:" + session_hash.encode(), hashlib.sha256).hexdigest()


NAME_RE = re.compile(r"^[^\W\d_][\w .'’\-]{0,79}$", re.UNICODE)


def valid_name(n: str) -> bool:
    return bool(NAME_RE.match(n or "")) and not re.search(r"[<>{}\\/]", n)
