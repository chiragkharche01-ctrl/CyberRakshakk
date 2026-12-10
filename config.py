"""Central configuration. Every setting comes from the environment (optionally loaded from a local .env file).

Other modules do `import config as C` and read `C.NAME` at call time, so tests can monkeypatch values.
Nothing in this file is ever sent to the browser except the explicit allow-list in `public_config()`.
"""
import os
import secrets
import logging

try:
    from dotenv import load_dotenv
    load_dotenv()  # reads ./.env if present (never committed, see .gitignore)
except ImportError:  # python-dotenv is optional at runtime
    pass

log = logging.getLogger("cyberrakshak")


def _raw(name, default):
    v = os.getenv(name)
    return default if v is None or v.strip() == "" else v.strip()      # blank value in .env => use the default


def _int(name, default):
    return int(_raw(name, default))


def _float(name, default):
    return float(_raw(name, default))


def _bool(name, default):
    return str(_raw(name, default)).lower() in ("1", "true", "yes", "on")


ENV = os.getenv("APP_ENV", "development").lower()          # development | production | test
PRODUCTION = ENV == "production"
APP_BASE_URL = os.getenv("APP_BASE_URL", "http://localhost:8000").rstrip("/")   # used in e-mail links
CONTACT_EMAIL = os.getenv("PRIVACY_CONTACT_EMAIL", "")      # shown on the privacy page

# ---- storage ----
DB = os.getenv("DATABASE_PATH", "cyberrakshak.db")
RPT = os.getenv("REPORT_STORAGE_PATH", "reports")

# ---- scanner (unchanged from the original project) ----
RATE = _int("RATE_LIMIT", 5)                                # max scans per user per hour
TO = _int("SCAN_TIMEOUT", 8)
MAXR = _int("MAX_REDIRECTS", 5)
MAXB = _int("MAX_RESPONSE_SIZE", 262144)

# ---- secrets ----
SECRET_KEY = os.getenv("SECRET_KEY", "")
if not SECRET_KEY:
    if PRODUCTION:
        raise RuntimeError("SECRET_KEY must be set in production (generate: python -c \"import secrets;print(secrets.token_urlsafe(48))\")")
    SECRET_KEY = secrets.token_urlsafe(48)
    log.warning("SECRET_KEY not set: using a random per-process key (one-time codes and sessions' CSRF tokens will not survive a restart).")
elif PRODUCTION and len(SECRET_KEY) < 32:
    raise RuntimeError("SECRET_KEY must be at least 32 characters in production.")

# ---- sessions / cookies ----
SESSION_TTL = _int("SESSION_TTL_HOURS", 12) * 3600
COOKIE_SECURE = _bool("COOKIE_SECURE", PRODUCTION)           # must be true behind HTTPS
TRUSTED_PROXIES = _int("TRUSTED_PROXY_COUNT", 0)             # number of reverse proxies in front of the app
ENABLE_DOCS = _bool("ENABLE_API_DOCS", not PRODUCTION)

# ---- one-time codes / tokens ----
OTP_TTL = _int("OTP_TTL_MINUTES", 10) * 60
OTP_MAX_ATTEMPTS = _int("OTP_MAX_ATTEMPTS", 5)
OTP_COOLDOWN = _int("OTP_RESEND_COOLDOWN_SECONDS", 60)
OTP_HOURLY_CAP = _int("OTP_MAX_SENDS_PER_HOUR", 5)
SIGNUP_TICKET_TTL = _int("SIGNUP_TICKET_MINUTES", 15) * 60
RESET_TTL = _int("RESET_TOKEN_MINUTES", 30) * 60

# ---- e-mail ----
EMAIL_BACKEND = os.getenv("EMAIL_BACKEND", "smtp" if PRODUCTION else "console").lower()   # smtp | console
SMTP_HOST = os.getenv("SMTP_HOST", "")
SMTP_PORT = _int("SMTP_PORT", 587)
SMTP_USER = os.getenv("SMTP_USER", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
SMTP_SECURITY = os.getenv("SMTP_SECURITY", "starttls").lower()   # starttls | ssl | none
SMTP_FROM = os.getenv("SMTP_FROM", "CyberRakshak <no-reply@localhost>")
SMTP_TIMEOUT = _int("SMTP_TIMEOUT", 10)
if PRODUCTION and EMAIL_BACKEND == "console":
    raise RuntimeError("EMAIL_BACKEND=console is not allowed in production (it would log one-time codes).")

# ---- rate limiting ----
REDIS_URL = os.getenv("REDIS_URL", "")                       # empty => SQLite-backed buckets
RATELIMIT_ENABLED = _bool("RATELIMIT_ENABLED", True)

# ---- monitoring ----
SENTRY_DSN = os.getenv("SENTRY_DSN", "")                     # optional; server-side only
ANALYTICS_ENABLED = _bool("ANALYTICS_ENABLED", True)
ANALYTICS_RETENTION_DAYS = _int("ANALYTICS_RETENTION_DAYS", 180)
ERROR_RETENTION_DAYS = _int("ERROR_RETENTION_DAYS", 30)
AUDIT_RETENTION_DAYS = _int("AUDIT_RETENTION_DAYS", 365)

# ---- backups ----
BACKUP_DIR = os.getenv("BACKUP_DIR", "backups")
BACKUP_KEY = os.getenv("BACKUP_ENCRYPTION_KEY", "")          # base64 of 32 random bytes; see `python backup.py genkey`
BACKUP_RETENTION_DAYS = _int("BACKUP_RETENTION_DAYS", 30)
BACKUP_MIN_KEEP = _int("BACKUP_MIN_KEEP", 3)
BACKUP_INTERVAL_HOURS = _float("BACKUP_INTERVAL_HOURS", 0)   # 0 disables the in-process scheduler (use cron instead)

HOUSEKEEPING = _bool("HOUSEKEEPING_ENABLED", True)


def public_config():
    """The ONLY settings exposed to the browser. Contains no secrets."""
    return {
        "contact_email": CONTACT_EMAIL,
        "otp_ttl_minutes": OTP_TTL // 60,
        "otp_cooldown_seconds": OTP_COOLDOWN,
        "session_hours": SESSION_TTL // 3600,
        "scans_per_hour": RATE,
        "env": ENV,
    }
