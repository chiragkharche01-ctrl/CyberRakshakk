import json, threading, time, gzip, socket
from http.server import BaseHTTPRequestHandler, HTTPServer
import pytest, requests
from conftest import *
import monitoring as M


# ============================ analytics ============================
def test_analytics_events_recorded_for_key_actions_without_personal_data():
    s = register("alice@example.com"); s.post("/api/auth/logout"); s2, _ = login("alice@example.com")
    tid, sid, rid = make_scan(uid_of("alice@example.com")); assert s2.get(f"/api/reports/{rid}/download").status_code == 200
    names = [r["name"] for r in D.q("select name from analytics_events order by id")]
    for n in ["registration_started", "registration_completed", "login_completed", "logout", "report_downloaded"]: assert n in names, names
    dump = json.dumps(D.q("select * from analytics_events"))
    for leak in ["alice", "example.com", PW, "Alice Doe", "127.0.0.1", "testclient", "python", "Mozilla"]: assert leak not in dump, leak
    assert set(D.q("select * from analytics_events", one=True)) == {"id", "ts", "name", "path", "props"}      # no user id / ip / ua columns exist


def test_client_events_are_allow_listed_and_ignore_sensitive_routes():
    s = Sess()
    for body in [{"name": "page_view", "route": "dashboard"}, {"name": "page_view", "route": "reset?token=abc123secret"}, {"name": "hack_event", "route": "login"}, {"name": "page_view", "route": "scan/17"}]:
        assert s.post("/api/events", body).status_code == 200
    rows = D.q("select name,path from analytics_events"); assert rows == [{"name": "page_view", "path": "dashboard"}]


def test_analytics_can_be_disabled(monkeypatch):
    monkeypatch.setattr(C, "ANALYTICS_ENABLED", False); register("alice@example.com")
    assert D.q("select count(*) n from analytics_events", one=True)["n"] == 0


# ============================ error tracking ============================
def test_frontend_errors_and_failed_api_calls_recorded_and_scrubbed():
    s = Sess()
    r = s.post("/api/client-errors", {"kind": "error", "message": "Cannot read x of undefined for bob@example.com token=abcdefghijklmnopqrstuvwxyz0123456789ABCD code 123456",
                                      "stack": "at render (app.js:10:5)\n  password=hunter2", "route": "dashboard"}); assert r.status_code == 200
    s.post("/api/client-errors", {"kind": "api", "status": 502, "api_path": "/api/scans", "message": "Bad gateway"})
    rows = D.q("select * from error_events order by id"); assert [r["source"] for r in rows] == ["frontend", "api"]
    d = json.dumps(rows)
    for leak in ["bob@example.com", "abcdefghijklmnopqrstuvwxyz0123456789ABCD", "hunter2", "123456"]: assert leak not in d, leak
    assert rows[0]["ts"] and rows[0]["env"] == "test" and rows[0]["request_id"] and rows[1]["status"] == 502 and rows[1]["path"] == "/api/scans"


def test_handled_5xx_is_recorded_as_failed_api_request(monkeypatch):
    import mailer
    def fail(*a, **k): raise mailer.MailError("SMTPConnectError")
    monkeypatch.setattr(mailer, "send_mail", fail)
    r = Sess().post("/api/auth/signup/request-code", {"email": "a@example.com"})
    assert r.status_code == 503 and r.json()["error"]["code"] == "EMAIL_FAILED" and "SMTP" not in r.text
    assert D.q("select count(*) n from email_codes", one=True)["n"] == 0            # nothing left dangling -> user can retry immediately
    ev = D.q("select * from error_events", one=True); assert ev["status"] == 503 and ev["source"] == "api"
    assert Sess().post("/api/auth/signup/request-code", {"email": "a@example.com"}).status_code == 503                       # no cooldown after failed send


def test_sentry_backend_integration_delivers_scrubbed_event(monkeypatch):
    import sentry_sdk
    got = []
    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["content-length"]))
            if self.headers.get("content-encoding") == "gzip": body = gzip.decompress(body)
            got.append(body.decode("utf-8", "ignore")); self.send_response(200); self.end_headers(); self.wfile.write(b"{}")
        def log_message(self, *a): pass
    srv = HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setattr(C, "SENTRY_DSN", f"http://publickey@127.0.0.1:{srv.server_port}/1"); assert M.init_sentry()
    s = register("alice@example.com")
    who = "victim" + "@" + "example.com"   # built at runtime so the literal is not in source-context lines
    def boom(*a, **k): raise RuntimeError("db exploded for " + who)
    monkeypatch.setattr(A, "q", boom)
    assert s.get("/api/targets").status_code == 500
    sentry_sdk.flush(5); srv.shutdown()
    assert got, "Sentry transport never delivered an event"
    blob = "\n".join(got)
    assert "RuntimeError" in blob and '"environment":"test"' in blob.replace(" ", "")
    assert "victim@example.com" not in blob and "cr_session" not in blob and "x-csrf-token" not in blob.lower()
    sentry_sdk.get_client().close(); monkeypatch.setattr(C, "SENTRY_DSN", "")


def test_purge_applies_retention():
    old = "2020-01-01T00:00:00+00:00"
    D.ex("insert into analytics_events(ts,name) values(?,?)", (old, "x")); D.ex("insert into error_events(ts,source) values(?,?)", (old, "backend"))
    D.ex("insert into sessions(token,user_id,expires) values('x',NULL,?)", (time.time() - 5,))
    M.purge(); assert D.q("select count(*) n from analytics_events", one=True)["n"] == 0 and D.q("select count(*) n from error_events", one=True)["n"] == 0
    assert D.q("select count(*) n from sessions", one=True)["n"] == 0


# ============================ scanner regression (the original feature must still work) ============================
def _net_ok():
    try: socket.getaddrinfo("github.com", 443); return True
    except OSError: return False


@pytest.mark.skipif(not _net_ok(), reason="no network")
def test_real_scan_end_to_end_still_works():
    """Real scan of github.com through the public API: queue -> 10 real checks -> score -> report PDF -> notification -> analytics."""
    s = register("alice@example.com")
    r = s.post("/api/scans", {"domain": "https://GitHub.com/some/path", "authorized": True}); assert r.status_code == 200, r.text
    sid = r.json()["data"]["id"]
    st = s.get(f"/api/scans/{sid}/status").json()["data"]; assert st["status"] == "COMPLETED" and st["progress"] == 100
    d = s.get(f"/api/scans/{sid}").json()["data"]
    assert d["domain"] == "github.com" and d["total_checks"] >= 20 and 0 <= d["overall_score"] <= 100 and d["risk_level"] in ("LOW", "MODERATE", "HIGH", "CRITICAL")
    assert {c["category"] for c in d["checks"]} >= {"Transport Security", "HTTP Security Headers", "DNS & Domain", "Cookies"} and d["categories"] and d["label"]
    pdf = s.get("/api/reports").json()["data"]; assert len(pdf) == 1
    f = s.get(f"/api/reports/{pdf[0]['id']}/download"); assert f.status_code == 200 and f.content.startswith(b"%PDF") and len(f.content) > 3000
    n = s.get("/api/notifications").json()["data"]; assert any(i["kind"] == "scan" and "github.com" in i["body"] for i in n["items"]) and n["unread"] >= 1
    names = [r["name"] for r in D.q("select name from analytics_events")]; assert "scan_started" in names and "scan_completed" in names
    assert s.get("/api/dashboard").json()["data"]["latest"]["domain"] == "github.com"
    assert s.delete(f"/api/scans/{sid}").status_code == 200 and s.get(f"/api/scans/{sid}").status_code == 404


def test_failed_scan_is_reported_cleanly(monkeypatch):
    s = register("alice@example.com")
    monkeypatch.setattr(A, "guard", lambda h: ["93.184.216.34"])
    def refuse(*a, **k): raise requests.ConnectionError("Name or service not known /secret/path")
    monkeypatch.setattr(A, "fetch", refuse)
    sid = s.post("/api/scans", {"domain": "unreachable-example.org", "authorized": True}).json()["data"]["id"]
    st = s.get(f"/api/scans/{sid}/status").json()["data"]
    assert st["status"] == "FAILED" and "publicly accessible" in st["error_message"] and "secret" not in st["error_message"]
    assert any("failed" in n["title"].lower() for n in s.get("/api/notifications").json()["data"]["items"])
    assert "scan_failed" in [r["name"] for r in D.q("select name from analytics_events")]


def test_authorization_checkbox_still_required_and_hourly_cap_still_enforced(monkeypatch):
    s = register("alice@example.com")
    assert s.post("/api/scans", {"domain": "github.com", "authorized": False}).json()["error"]["code"] == "AUTHORIZATION_REQUIRED"
    monkeypatch.setattr(A, "guard", lambda h: ["93.184.216.34"]); monkeypatch.setattr(A, "run_scan", lambda *a: None)
    uid = uid_of("alice@example.com")
    for i in range(C.RATE): D.ex("insert into targets(user_id,domain,created_at) values(?,?,?)", (uid, f"t{i}.com", D.now())); D.ex("insert into scans(target_id,user_id,status,created_at) values((select max(id) from targets),?,'COMPLETED',?)", (uid, D.now()))
    r = s.post("/api/scans", {"domain": "github.com", "authorized": True}); assert r.status_code == 429 and r.json()["error"]["code"] == "RATE_LIMITED"


def test_ssrf_guard_still_blocks_internal_targets(monkeypatch):
    s = register("alice@example.com")
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("127.0.0.1", 0))])
    r = s.post("/api/scans", {"domain": "evil.example.org", "authorized": True}); assert r.status_code == 400 and r.json()["error"]["code"] == "BLOCKED_TARGET"
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("169.254.169.254", 0))])
    assert s.post("/api/scans", {"domain": "meta.example.org", "authorized": True}).json()["error"]["code"] == "BLOCKED_TARGET"
