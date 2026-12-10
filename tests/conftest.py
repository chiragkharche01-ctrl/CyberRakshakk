"""Test harness. E-mail goes through a REAL local SMTP server (aiosmtpd) - nothing is mocked in the mail path."""
import os, re, sys, tempfile, shutil, email
from email import policy

_TMP = tempfile.mkdtemp(prefix="cr_test_")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aiosmtpd.controller import Controller


class Inbox:
    def __init__(self): self.msgs = []
    async def handle_DATA(self, server, session, envelope):
        m = email.message_from_bytes(envelope.content, policy=policy.default)
        self.msgs.append({"to": envelope.rcpt_tos, "subject": m["Subject"], "from": m["From"], "text": m.get_body(("plain",)).get_content()})
        return "250 OK"


inbox = Inbox()
import socket as _s
_sk = _s.socket(); _sk.bind(("127.0.0.1", 0)); _PORT = _sk.getsockname()[1]; _sk.close()
_smtp = Controller(inbox, hostname="127.0.0.1", port=_PORT)
_smtp.start()
import base64, secrets
genkey = lambda: base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()
os.environ.update(DATABASE_PATH=os.path.join(_TMP, "t.db"), REPORT_STORAGE_PATH=os.path.join(_TMP, "reports"), APP_ENV="test",
                  EMAIL_BACKEND="smtp", SMTP_HOST="127.0.0.1", SMTP_PORT=str(_PORT), SMTP_SECURITY="none",
                  SMTP_FROM="CyberRakshak <no-reply@cyberrakshak.test>", SECRET_KEY="test-secret-key-" + "x" * 40, HOUSEKEEPING_ENABLED="0",
                  BACKUP_DIR=os.path.join(_TMP, "backups"), BACKUP_ENCRYPTION_KEY=genkey(), ANALYTICS_ENABLED="1", COOKIE_SECURE="0")
import pytest
import config as C
import database as D
import app as A
from fastapi.testclient import TestClient

TABLES = ["audit_logs", "notifications", "reports", "checks", "scans", "targets", "sessions", "email_codes", "signup_tickets",
          "password_resets", "analytics_events", "error_events", "rate_buckets", "users"]
PW = "Str0ngPassw0rd!x"


@pytest.fixture(autouse=True)
def clean():
    for t in TABLES: D.ex(f"delete from {t}")
    inbox.msgs.clear()
    C.RATELIMIT_ENABLED = False
    C.TRUSTED_PROXIES = 0
    yield
    C.RATELIMIT_ENABLED = False


class Sess:
    """A browser: cookie jar + CSRF header handling."""
    def __init__(self, **kw):
        self.c = TestClient(A.app, raise_server_exceptions=False, **kw); self.csrf = None
    def refresh(self):
        r = self.c.get("/api/me")
        self.csrf = r.json()["data"]["csrf"] if r.status_code == 200 else None
        return r
    def _h(self, h=None):
        h = dict(h or {})
        if self.csrf: h["X-CSRF-Token"] = self.csrf
        return h
    def get(self, p, **k): return self.c.get(p, **k)
    def post(self, p, json=None, headers=None, **k): return self.c.post(p, json=json, headers=self._h(headers), **k)
    def put(self, p, json=None, headers=None, **k): return self.c.put(p, json=json, headers=self._h(headers), **k)
    def delete(self, p, headers=None, **k): return self.c.delete(p, headers=self._h(headers), **k)


def code_for(addr):
    for m in reversed(inbox.msgs):
        if addr.lower() in [t.lower() for t in m["to"]]:
            mm = re.search(r"\b(\d{6})\b", m["text"])
            if mm: return mm.group(1)
    raise AssertionError("no code mail for " + addr)


def link_for(addr):
    for m in reversed(inbox.msgs):
        if addr.lower() in [t.lower() for t in m["to"]]:
            mm = re.search(r"token=([\w\-]+)", m["text"])
            if mm: return mm.group(1)
    raise AssertionError("no reset mail for " + addr)


def register(addr="alice@example.com", pw=PW, name="Alice Doe", s=None):
    s = s or Sess()
    assert s.post("/api/auth/signup/request-code", {"email": addr}).status_code == 200
    r = s.post("/api/auth/signup/verify-code", {"email": addr, "code": code_for(addr)}); assert r.status_code == 200, r.text
    r = s.post("/api/auth/signup/complete", {"signup_token": r.json()["data"]["signup_token"], "password": pw, "confirm_password": pw, "full_name": name, "accept_terms": True})
    assert r.status_code == 200, r.text
    s.refresh(); return s


def login(addr, pw=PW):
    s = Sess(); r = s.post("/api/auth/login", {"email": addr, "password": pw})
    if r.status_code == 200: s.refresh()
    return s, r


def make_scan(uid, domain="example.com"):
    tid = D.ex("insert into targets(user_id,domain,created_at) values(?,?,?)", (uid, domain, D.now()))
    sid = D.ex("insert into scans(target_id,user_id,status,created_at,completed_at,started_at,overall_score,risk_level,total_checks,passed_checks,warning_checks,failed_checks,authorization_confirmed,authorization_timestamp) values(?,?,'COMPLETED',?,?,?,80,'MODERATE',1,1,0,0,1,?)",
               (tid, uid, D.now(), D.now(), D.now(), D.now()))
    D.ex("insert into checks(scan_id,category,name,status,severity,summary,duration_ms) values(?,?,?,?,?,?,?)", (sid, "x", "n", "PASS", "LOW", "s", 1))
    rid = A.make_report(sid, uid)
    return tid, sid, rid


def uid_of(addr): return D.q("select id from users where email_norm=?", (addr,), True)["id"]
