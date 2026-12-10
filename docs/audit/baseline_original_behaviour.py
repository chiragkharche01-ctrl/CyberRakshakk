import os, sys, time, sqlite3, threading
os.environ["DATABASE_PATH"]="/tmp/base.db"; os.environ["REPORT_STORAGE_PATH"]="/tmp/base_reports"
if os.path.exists("/tmp/base.db"): os.remove("/tmp/base.db")
sys.path.insert(0,"/home/claude/cyberrakshak_ORIGINAL")
from fastapi.testclient import TestClient
import app as A
c = TestClient(A.app, raise_server_exceptions=False)
def r(label, resp, note=""):
    try: body = resp.json()
    except Exception: body = resp.text[:80]
    print(f"{label:55s} -> {resp.status_code} {str(body)[:110]} {note}")
    return resp
# --- registration / auth
r("register (weak 8-char pw 'aaaaaaaa')", c.post("/api/auth/register", json={"email":"a@x.com","password":"aaaaaaaa","full_name":"A"}))
r("register duplicate", c.post("/api/auth/register", json={"email":"A@X.com","password":"aaaaaaaa","full_name":"A"}))
r("register no email verification? login right away", c.post("/api/auth/login", json={"email":"a@x.com","password":"aaaaaaaa"}))
r("register gmail alias dup a.b@gmail.com", c.post("/api/auth/register", json={"email":"a.b@gmail.com","password":"aaaaaaaa","full_name":"A"}))
r("register gmail alias dup ab+x@gmail.com (should be blocked)", c.post("/api/auth/register", json={"email":"ab+x@gmail.com","password":"aaaaaaaa","full_name":"A"}))
r("register malformed JSON (missing fields)", c.post("/api/auth/register", json={"email":"z"}))
r("unknown route /api/nope", c.get("/api/nope"))
r("unknown frontend route /nope", c.get("/nope"))
r("/docs exposed", c.get("/docs"))
r("/openapi.json exposed", c.get("/openapi.json"))
r("no-auth /api/dashboard", c.get("/api/dashboard"))
# security headers on own app
h = c.get("/").headers
print("own security headers:", {k:h.get(k) for k in ["content-security-policy","x-frame-options","x-content-type-options","strict-transport-security","referrer-policy"]})
# concurrency race on duplicate registration
res=[]
def reg(): res.append(c.post("/api/auth/register", json={"email":"race@x.com","password":"aaaaaaaa","full_name":"R"}).status_code)
ts=[threading.Thread(target=reg) for _ in range(12)]; [t.start() for t in ts]; [t.join() for t in ts]
print("12 concurrent same-email registrations status codes:", sorted(res))
# login brute force / rate limit
codes=[c.post("/api/auth/login", json={"email":"a@x.com","password":"wrong"}).status_code for _ in range(14)]
print("14 wrong logins:", codes)
# timing enumeration
def t(em):
    s=time.perf_counter(); [c.post("/api/auth/login", json={"email":em,"password":"wrongwrong"}) for _ in range(3)]; return (time.perf_counter()-s)/3
print("login latency existing vs unknown email: %.3fs vs %.3fs"%(t("race@x.com"),t("nobody@x.com")))
# session / logout
A.tries.clear()
tok=c.post("/api/auth/login", json={"email":"a@x.com","password":"aaaaaaaa"}).json()["data"]["token"]
H={"Authorization":"Bearer "+tok}
r("GET /api/me with token", c.get("/api/me",headers=H))
tok2=c.post("/api/auth/login", json={"email":"a@x.com","password":"aaaaaaaa"}).json()["data"]["token"]
r("logout", c.post("/api/auth/logout",headers=H))
r("me after logout (should 401)", c.get("/api/me",headers=H))
r("second session still valid after change-password?", c.post("/api/me/password",headers={"Authorization":"Bearer "+tok2},json={"current":"aaaaaaaa","new":"bbbbbbbb"}))
r("OLD session after pw change (should be 401)", c.get("/api/me",headers={"Authorization":"Bearer "+tok2}))
# reset password / verify / delete endpoints exist?
for p in ["/api/auth/forgot-password","/api/auth/reset-password","/api/auth/verify-email","/api/me/delete","/api/notifications"]:
    print(f"endpoint {p}:", c.post(p,json={}).status_code)
print("DELETE /api/me:", c.delete("/api/me",headers={"Authorization":"Bearer "+tok2}).status_code)
# cross-user isolation
for em in ("u1@x.com","u2@x.com"): c.post("/api/auth/register", json={"email":em,"password":"password1","full_name":em})
t1=c.post("/api/auth/login", json={"email":"u1@x.com","password":"password1"}).json()["data"]["token"]
t2=c.post("/api/auth/login", json={"email":"u2@x.com","password":"password1"}).json()["data"]["token"]
# insert a scan directly for u1 (network not needed)
uid1=A.q("select id from users where email='u1@x.com'",(),True)["id"]
tid=A.ex("insert into targets(user_id,domain,created_at) values(?,?,?)",(uid1,"example.com",A.now()))
sid=A.ex("insert into scans(target_id,user_id,status,created_at,completed_at,overall_score,risk_level,total_checks,passed_checks,warning_checks,failed_checks,authorization_confirmed,authorization_timestamp,started_at) values(?,?,'COMPLETED',?,?,80,'MODERATE',1,1,0,0,1,?,?)",(tid,uid1,A.now(),A.now(),A.now(),A.now()))
A.ex("insert into checks(scan_id,category,name,status,severity,summary,duration_ms) values(?,?,?,?,?,?,?)",(sid,"x","n","PASS","LOW","s",1))
rid=A.make_report(sid,uid1)
H2={"Authorization":"Bearer "+t2}; H1={"Authorization":"Bearer "+t1}
r("u2 reads u1 scan", c.get(f"/api/scans/{sid}",headers=H2)); r("u2 status u1 scan", c.get(f"/api/scans/{sid}/status",headers=H2))
r("u2 downloads u1 report", c.get(f"/api/reports/{rid}/download",headers=H2)); r("u2 deletes u1 target", c.delete(f"/api/targets/{tid}",headers=H2))
r("u2 regen u1 report", c.post(f"/api/scans/{sid}/report",headers=H2)); r("u2 delete u1 scan",c.delete(f"/api/scans/{sid}",headers=H2))
r("u1 reads own scan", c.get(f"/api/scans/{sid}",headers=H1)); r("u1 downloads own report (pdf)", c.get(f"/api/reports/{rid}/download",headers=H1), "")
# input validation on scan
for d in ["localhost","127.0.0.1","http://169.254.169.254/","javascript:alert(1)","a"*300+".com","exa mple.com"]:
    r(f"scan domain {d[:30]!r}", c.post("/api/scans",headers=H1,json={"domain":d,"authorized":True}))
r("scan without authorization checkbox", c.post("/api/scans",headers=H1,json={"domain":"example.com","authorized":False}))
r("demo endpoint", c.get("/api/demo"))
