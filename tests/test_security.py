import re, sqlite3, glob
import pytest
from conftest import *
from fastapi.routing import APIRoute


# ============================ RLS-equivalent: cross-user isolation ============================
def two_users():
    a = register("alice@example.com"); b = register("bob@example.com")
    tid, sid, rid = make_scan(uid_of("alice@example.com"), "alice-site.com")
    D.ex("insert into notifications(user_id,kind,title,created_at) values(?,?,?,?)", (uid_of("alice@example.com"), "x", "alice secret", D.now()))
    return a, b, tid, sid, rid


def test_authorization_matrix_every_id_route_denies_other_users():
    """Auto-generated from the FastAPI route table so a newly added route with an id cannot be forgotten."""
    a, b, tid, sid, rid = two_users(); ids = {"sid": sid, "tid": tid, "rid": rid}; checked = []
    for r in A.app.routes:
        if not isinstance(r, APIRoute) or not r.path.startswith("/api") or not r.dependant.path_params: continue
        path = r.path
        for k, v in ids.items(): path = path.replace("{" + k + "}", str(v))
        assert "{" not in path, f"route {r.path} has an unmapped id parameter"
        for m in r.methods:
            if m in ("HEAD", "OPTIONS"): continue
            body = {"json": None}
            resp = getattr(b, m.lower())(path) if m in ("GET", "DELETE") else b.post(path, {}) if m == "POST" else b.put(path, {})
            assert resp.status_code in (404, 403, 405, 422), (m, path, resp.status_code, resp.text[:100])
            checked.append((m, r.path))
    assert len(checked) >= 8, checked   # 8 id-bearing routes today; every one must be probed
    # ... and the owner still has access (proves the probes were not failing for unrelated reasons)
    assert a.get(f"/api/scans/{sid}").status_code == 200 and a.get(f"/api/reports/{rid}/download").status_code == 200
    assert D.q("select count(*) n from scans where id=?", (sid,), True)["n"] == 1      # nothing was deleted by bob


def test_list_endpoints_never_leak_other_users_rows():
    a, b, tid, sid, rid = two_users()
    for p in ["/api/scans", "/api/targets", "/api/reports", "/api/dashboard", "/api/notifications"]:
        txt = b.get(p).text; assert "alice-site.com" not in txt and "alice secret" not in txt, p
    assert b.get("/api/scans?domain=alice-site.com").json()["data"] == []
    assert a.get("/api/scans").json()["data"][0]["domain"] == "alice-site.com"


def test_notifications_mark_read_cannot_touch_other_users():
    a, b, *_ = two_users(); nid = D.q("select id from notifications where user_id=?", (uid_of("alice@example.com"),))[-1]["id"]
    assert b.post("/api/notifications/read", {"ids": [nid]}).status_code == 200
    assert D.q("select is_read from notifications where id=?", (nid,), True)["is_read"] == 0


def test_db_triggers_block_ownership_violations_even_with_raw_sql():
    a, b, tid, sid, rid = two_users(); bob = uid_of("bob@example.com")
    with pytest.raises(sqlite3.IntegrityError, match="ownership"):
        D.ex("insert into scans(target_id,user_id,status) values(?,?,'QUEUED')", (tid, bob))        # bob's id on alice's target
    with pytest.raises(sqlite3.IntegrityError, match="ownership"):
        D.ex("update scans set user_id=? where id=?", (bob, sid))
    with pytest.raises(sqlite3.IntegrityError, match="ownership"):
        D.ex("insert into reports(scan_id,user_id,file_path) values(?,?,'x')", (sid, bob))
    with pytest.raises(sqlite3.IntegrityError):
        D.ex("insert into scans(target_id,user_id,status) values(?,?,'QUEUED')", (99999, bob))


# ============================ error hygiene / headers ============================
def test_unknown_api_route_returns_json_404_not_framework_error():
    for m in ("get", "post", "put", "delete"):
        r = getattr(Sess().c, m)("/api/does-not-exist"); j = r.json()
        assert r.status_code == 404 and j["success"] is False and j["error"]["code"] == "NOT_FOUND" and "detail" not in j and j["error"]["request_id"]


def test_validation_errors_use_envelope_and_do_not_echo_input():
    r = Sess().post("/api/auth/login", json={"email": "a@example.com"}); j = r.json()
    assert r.status_code == 422 and j["error"]["code"] == "VALIDATION_ERROR" and "password" in j["error"]["fields"] and "input" not in r.text and "loc" not in r.text
    r = Sess().c.post("/api/auth/login", content=b"{not json", headers={"content-type": "application/json"}); assert r.status_code == 422 and r.json()["error"]["code"] == "VALIDATION_ERROR"


def test_unhandled_exception_is_sanitised_and_recorded(monkeypatch):
    s = register("alice@example.com")
    def boom(*a, **k): raise RuntimeError("secret-db-path /var/lib/x password=hunter2 user@example.com")
    monkeypatch.setattr(A, "q", boom)
    r = s.get("/api/targets")        # 'targets' route uses A.q
    j = r.json(); assert r.status_code == 500 and j["error"]["code"] == "SERVER_ERROR"
    assert "hunter2" not in r.text and "RuntimeError" not in r.text and "Traceback" not in r.text and "/var/lib" not in r.text
    ev = D.q("select * from error_events", one=True)
    assert ev["source"] == "backend" and ev["status"] == 500 and ev["request_id"] == j["error"]["request_id"] == r.headers["x-request-id"] and ev["env"] == "test"
    assert "hunter2" not in (ev["message"] or "") and "user@example.com" not in (ev["message"] or "")


def test_security_headers_on_html_api_and_errors():
    for p in ["/", "/api/health", "/api/nope", "/static/js/app.js"]:
        h = Sess().get(p).headers
        assert "script-src 'self'" in h["content-security-policy"] and "frame-ancestors 'none'" in h["content-security-policy"] and "unsafe-inline" not in h["content-security-policy"].split("script-src")[1].split(";")[0], p
        assert h["x-content-type-options"] == "nosniff" and h["x-frame-options"] == "DENY" and h["referrer-policy"] and h["x-request-id"], p
    assert Sess().get("/api/health").headers["cache-control"] == "no-store"


def test_custom_404_served_for_unknown_pages_and_files_not_traversable():
    s = Sess(); r = s.get("/some/unknown/page"); assert r.status_code == 404 and "<div id=\"app\">" in r.text
    assert s.get("/").status_code == 200
    for p in ["/backups/x", "/cyberrakshak.db", "/app.py", "/.env", "/static/../app.py", "/static/%2e%2e/.env", "/reports/x.pdf", "/config.py"]:
        r = s.get(p); assert r.status_code == 404 and "SECRET_KEY" not in r.text and "import " not in r.text[:200], p


def test_api_docs_disabled_in_production_config():
    import importlib, subprocess, sys, os
    env = {**os.environ, "APP_ENV": "production", "SECRET_KEY": "p" * 40, "COOKIE_SECURE": "1", "EMAIL_BACKEND": "smtp", "SMTP_HOST": "127.0.0.1", "HOUSEKEEPING_ENABLED": "0",
           "DATABASE_PATH": os.path.join(os.path.dirname(os.environ["DATABASE_PATH"]), "prod.db")}
    code = "import app;from fastapi.testclient import TestClient as T;c=T(app.app);print([c.get(p).status_code for p in ('/docs','/redoc','/openapi.json')])"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, cwd=os.path.dirname(os.path.dirname(__file__)))
    assert "[404, 404, 404]" in out.stdout, out.stdout + out.stderr


def test_production_refuses_to_start_with_weak_or_missing_secrets():
    import subprocess, sys, os
    base = {**os.environ, "APP_ENV": "production", "COOKIE_SECURE": "1", "EMAIL_BACKEND": "smtp"}
    for extra, needle in [({"SECRET_KEY": ""}, "SECRET_KEY"), ({"SECRET_KEY": "short"}, "32"), ({"SECRET_KEY": "k" * 40, "EMAIL_BACKEND": "console"}, "console")]:
        out = subprocess.run([sys.executable, "-c", "import config"], capture_output=True, text=True, env={**base, **extra}, cwd=os.path.dirname(os.path.dirname(__file__)))
        assert out.returncode != 0 and needle in out.stderr, (extra, out.stderr[-200:])


# ============================ API keys / secrets never reach the browser ============================
def test_no_secrets_in_frontend_files_or_public_config():
    pats = [r"SMTP_PASSWORD", r"SECRET_KEY", r"BACKUP_ENCRYPTION_KEY", r"SENTRY_DSN", r"REDIS_URL", r"sk-[A-Za-z0-9]{20,}", r"AKIA[0-9A-Z]{16}", r"-----BEGIN", r"https?://[^/\s'\"]+:[^@\s'\"]+@",
            r"(?i)(api[_-]?key|secret|passwd)\s*[:=]\s*['\"][^'\"]{8,}"]
    root = os.path.join(os.path.dirname(os.path.dirname(__file__)), "static"); files = [f for f in glob.glob(root + "/**/*", recursive=True) if os.path.isfile(f)]
    assert files
    for f in files:
        t = open(f, errors="ignore").read()
        for p in pats: assert not re.search(p, t), (f, p)
    pub = Sess().get("/api/config").text
    for secret in (C.SECRET_KEY, C.BACKUP_KEY, C.SMTP_HOST):
        assert secret not in pub
    # served assets (what a production "bundle" actually is for this app) contain no secret values either
    for p in ["/", "/static/js/app.js", "/static/css/app.css"]:
        body = Sess().get(p).text
        assert C.SECRET_KEY not in body and C.BACKUP_KEY not in body


def test_gitignore_excludes_secrets_and_data():
    gi = open(os.path.join(os.path.dirname(os.path.dirname(__file__)), ".gitignore")).read().split()
    for need in [".env", "*.db", "backups/", "reports/"]: assert need in gi, need
    ex = open(os.path.join(os.path.dirname(os.path.dirname(__file__)), ".env.example")).read()
    assert not re.search(r"(?m)^(SECRET_KEY|SMTP_PASSWORD|BACKUP_ENCRYPTION_KEY)=\S+", ex), ".env.example must contain placeholders only"


# ============================ input validation ============================
@pytest.mark.parametrize("d", ["localhost", "127.0.0.1", "http://169.254.169.254/", "javascript:alert(1)", "a" * 300 + ".com", "exa mple.com", "file:///etc/passwd", "[::1]", "10.0.0.1", "foo", "<script>.com", "ex\x00ample.com"])
def test_scan_domain_rejected(d):
    s = register("alice@example.com"); r = s.post("/api/scans", {"domain": d, "authorized": True})
    assert r.status_code in (400, 422) and r.json()["success"] is False
    assert D.q("select count(*) n from scans", one=True)["n"] == 0


@pytest.mark.parametrize("em", ["", "plain", "a@", "@b.com", "a b@c.com", "a@b", "a@@b.com", "a" * 250 + "@x.com", "a@b..com", "<x>@b.com"])
def test_invalid_emails_rejected_everywhere(em):
    s = Sess()
    for p, body in [("/api/auth/signup/request-code", {"email": em}), ("/api/auth/login", {"email": em, "password": "x"}), ("/api/auth/forgot-password", {"email": em})]:
        r = s.post(p, body); assert r.status_code in (400, 422), (p, em, r.status_code)
    assert inbox.msgs == []


@pytest.mark.parametrize("pw,acceptable", [("Short1A", False), ("alllowercase123", False), ("ALLUPPERCASE123", False), ("NoDigitsHereAtAll", False),
                                           ("Password123", False),            # in the common-password list
                                           ("password1", False), ("x" * 129 + "Aa1", False), ("Str0ngPassw0rd!x", True), ("Tr1cky-Horse-Battery", True)])
def test_password_policy(pw, acceptable):
    import security as S
    assert (S.password_problems(pw) == []) is acceptable, S.password_problems(pw)


def test_password_may_not_contain_email_name():
    import security as S
    assert S.password_problems("Johnsmith2024!", "johnsmith@x.com") and not S.password_problems("Qwfp-2024-zzz-Aa", "johnsmith@x.com")


def test_oversized_inputs_rejected():
    s = register("alice@example.com")
    assert s.put("/api/me", {"full_name": "x" * 500}).status_code == 422
    assert s.post("/api/scans", {"domain": "a" * 5000, "authorized": True}).status_code == 422
    assert Sess().post("/api/client-errors", {"message": "m" * 50000}).status_code == 422


def test_sql_injection_attempts_are_inert():
    s = register("alice@example.com")
    r = Sess().post("/api/auth/login", {"email": "a@b.com' OR '1'='1", "password": "' OR '1'='1"}); assert r.status_code in (400, 401, 422)
    assert s.get("/api/scans?domain=' OR 1=1 --").json()["data"] == []
    assert D.q("select count(*) n from users", one=True)["n"] == 1


def test_stored_xss_payload_in_name_rejected_and_ui_escapes():
    s = register("alice@example.com")
    assert s.put("/api/me", {"full_name": "<img src=x onerror=alert(1)>"}).json()["error"]["code"] == "INVALID_NAME"
    js = open(os.path.join(os.path.dirname(os.path.dirname(__file__)), "static/js/app.js")).read()
    assert "const esc=" in js or "function esc" in js
