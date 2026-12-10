"""Privacy-conscious analytics + error tracking.

Analytics: first-party, cookie-less, no user id, no IP, no User-Agent, no URLs with ids/tokens.
           Only an allow-listed event name, a coarse route name and allow-listed props are stored.
Errors:    backend exceptions, frontend exceptions and failed API calls are stored with timestamp, environment
           and request id. Messages/stacks are scrubbed (emails, long tokens, key=value secrets) and truncated.
Sentry:    optional (SENTRY_DSN); send_default_pii=False and a before_send scrubber.
"""
import re
import json
import logging
import contextvars
from datetime import datetime, timezone, timedelta

import config as C
import database as D

log = logging.getLogger("cyberrakshak")
request_id_var = contextvars.ContextVar("request_id", default="-")


class _ReqIdFilter(logging.Filter):
    def filter(self, record):
        record.request_id = request_id_var.get()
        return True


def setup_logging():
    h = logging.StreamHandler()
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s [%(request_id)s] %(message)s"))
    h.addFilter(_ReqIdFilter())
    root = logging.getLogger()
    root.handlers = [h]
    root.setLevel(logging.INFO)
    logging.getLogger("httpx").setLevel(logging.WARNING)


# ------------------------------------------------------------------ scrubbing
_PATTERNS = [
    (re.compile(r"[\w.+\-]+@[\w\-]+\.[\w.\-]+"), "[email]"),
    (re.compile(r"(?i)(password|passwd|secret|token|authorization|api[_-]?key|code|cookie)(\"?\s*[:=]\s*\"?)[^\s\"',;&]+"), r"\1\2[redacted]"),
    (re.compile(r"[A-Za-z0-9_\-]{28,}"), "[token]"),
    (re.compile(r"\b\d{6}\b"), "[number]"),
]


def scrub(text, limit=500):
    t = str(text or "")
    for rx, rep in _PATTERNS:
        t = rx.sub(rep, t)
    return t[:limit]


# ------------------------------------------------------------------ analytics
SERVER_EVENTS = {"registration_started", "registration_completed", "login_completed", "logout", "email_verified",
                 "password_reset_completed", "scan_started", "scan_completed", "scan_failed", "report_downloaded",
                 "account_deleted", "onboarding_completed"}
CLIENT_EVENTS = {"page_view", "onboarding_skipped"}
ROUTES = {"", "login", "register", "forgot", "reset", "verify", "privacy", "terms", "demo", "help", "about", "dashboard", "scan",
          "targets", "reports", "history", "profile", "settings", "onboarding", "notifications", "404"}
PROP_KEYS = {"risk_level", "score_band", "check_count"}


def score_band(s):
    return None if s is None else "85-100" if s >= 85 else "65-84" if s >= 65 else "45-64" if s >= 45 else "0-44"


def track(name, path=None, **props):
    """Record an analytics event. Never raises."""
    if not C.ANALYTICS_ENABLED:
        return
    try:
        clean = {k: v for k, v in props.items() if k in PROP_KEYS and v is not None}
        D.ex("insert into analytics_events(ts,name,path,props) values(?,?,?,?)",
             (D.now(), name, path, json.dumps(clean) if clean else None))
    except Exception as e:
        log.warning("analytics write failed: %s", type(e).__name__)


# ------------------------------------------------------------------ error tracking
def record_error(source, *, request_id=None, method=None, path=None, status=None, error_type=None, message=None, stack=None):
    """Store an error event. `source` is backend | frontend | api. Never raises."""
    try:
        D.ex("insert into error_events(ts,source,env,request_id,method,path,status,error_type,message,stack) values(?,?,?,?,?,?,?,?,?,?)",
             (D.now(), source, C.ENV, request_id or request_id_var.get(), method, (path or "")[:120], status,
              scrub(error_type, 80), scrub(message, 300), scrub(stack, 2000)))
    except Exception as e:
        log.warning("error-event write failed: %s", type(e).__name__)


def init_sentry():
    if not C.SENTRY_DSN:
        return False
    import sentry_sdk

    def before_send(event, hint):
        """Last line of defence: nothing user-specific leaves the server. Removes request data, user, breadcrumbs
        (which contain log lines), extras and per-frame local variables; scrubs exception text."""
        req = event.get("request") or {}
        for k in ("cookies", "data", "headers", "query_string", "env"):
            req.pop(k, None)
        event["request"] = req
        for k in ("user", "breadcrumbs", "extra", "logentry"):
            event.pop(k, None)
        for ex in (event.get("exception") or {}).get("values", []):
            ex["value"] = scrub(ex.get("value"), 300)
            for fr in (ex.get("stacktrace") or {}).get("frames", []):
                fr.pop("vars", None)
        for th in (event.get("threads") or {}).get("values", []):
            for fr in (th.get("stacktrace") or {}).get("frames", []):
                fr.pop("vars", None)
        return event

    base = dict(dsn=C.SENTRY_DSN, environment=C.ENV, traces_sample_rate=0.0, before_send=before_send, max_request_body_size="never")
    try:   # sentry-sdk 2.x options (removed in 3.x, where PII is not attached by default); before_send above scrubs either way
        sentry_sdk.init(**base, send_default_pii=False, include_local_variables=False)
    except Exception:
        sentry_sdk.init(**base)
    log.info("Sentry error tracking enabled (environment=%s)", C.ENV)
    return True


# ------------------------------------------------------------------ retention
def purge():
    """Delete expired short-lived rows and apply the documented retention periods."""
    import time
    t = time.time()
    iso = lambda days: (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
    D.exc("delete from sessions where expires<?", (t,))
    D.exc("delete from email_codes where expires_at<?", (t - 86400,))
    D.exc("delete from signup_tickets where expires_at<?", (t - 86400,))
    D.exc("delete from password_resets where expires_at<?", (t - 86400,))
    D.exc("delete from analytics_events where ts<?", (iso(C.ANALYTICS_RETENTION_DAYS),))
    D.exc("delete from error_events where ts<?", (iso(C.ERROR_RETENTION_DAYS),))
    D.exc("delete from audit_logs where created_at<?", (iso(C.AUDIT_RETENTION_DAYS),))
    D.exc("delete from notifications where is_read=1 and created_at<?", (iso(90),))
    D.exc("delete from rate_buckets where ts<?", (t - 86400,))
