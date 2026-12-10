import subprocess, time, threading, socket, shutil
import pytest
from conftest import *
import ratelimit as RL


def _free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


@pytest.fixture(scope="module")
def redis_url():
    if not shutil.which("redis-server"): pytest.skip("redis-server not installed")
    port = _free_port(); p = subprocess.Popen(["redis-server", "--port", str(port), "--save", "", "--appendonly", "no", "--bind", "127.0.0.1"], stdout=subprocess.DEVNULL)
    import redis
    for _ in range(50):
        try: redis.Redis(port=port).ping(); break
        except Exception: time.sleep(0.1)
    yield f"redis://127.0.0.1:{port}/0"
    p.terminate()


@pytest.fixture(params=["sqlite", "redis"])
def backend(request, monkeypatch):
    RL.POLICIES["t"] = (5, 2.0, "unit-test bucket: burst 5, 2 tokens/s")
    C.RATELIMIT_ENABLED = True
    if request.param == "redis":
        monkeypatch.setattr(C, "REDIS_URL", request.getfixturevalue("redis_url")); RL.reset_backend(); RL._get_redis().flushdb()
    else:
        monkeypatch.setattr(C, "REDIS_URL", "")
    yield request.param
    RL.reset_backend(); RL.POLICIES.pop("t", None)


# ---------------- algorithm ----------------
def test_burst_then_reject_then_refill(backend):
    assert [RL.take("t", "k")[0] for _ in range(5)] == [True] * 5            # burst capacity
    ok_, rem, retry = RL.take("t", "k"); assert ok_ is False and 0 < retry <= 0.5 + 0.05     # needs 1 token at 2/s -> <=0.5s
    time.sleep(0.6); assert RL.take("t", "k")[0] is True                      # refilled
    assert RL.take("t", "k")[0] is False                                      # only ~1 token came back


def test_refill_is_capped_at_capacity(backend):
    for _ in range(5): RL.take("t", "k")
    time.sleep(3.2)                                                           # 6.4 tokens of refill but cap is 5
    assert [RL.take("t", "k")[0] for _ in range(7)] == [True] * 5 + [False] * 2


def test_buckets_are_independent_per_key(backend):
    for _ in range(5): RL.take("t", "a")
    assert RL.take("t", "a")[0] is False and RL.take("t", "b")[0] is True


def test_atomic_under_concurrency(backend):
    res = []
    def go(): res.append(RL.take("t", "race")[0])
    ts = [threading.Thread(target=go) for _ in range(40)]; [t.start() for t in ts]; [t.join() for t in ts]
    assert 5 <= res.count(True) <= 6, res.count(True)       # exactly the burst (+1 if a refill tick landed mid-run); never 40


def test_redis_down_falls_back_to_sqlite_not_open(monkeypatch):
    RL.POLICIES["t"] = (2, 0.01, ""); C.RATELIMIT_ENABLED = True
    monkeypatch.setattr(C, "REDIS_URL", f"redis://127.0.0.1:{_free_port()}/0"); RL.reset_backend()
    assert [RL.take("t", "z")[0] for _ in range(3)] == [True, True, False]
    RL.reset_backend(); RL.POLICIES.pop("t")


def test_identifiers_hashed_in_storage():
    C.RATELIMIT_ENABLED = True; RL.take("login_acct", "victim@example.com")
    keys = [r["key"] for r in D.q("select key from rate_buckets")]; assert keys and all("victim" not in k and "@" not in k for k in keys)


# ---------------- HTTP behaviour ----------------
@pytest.fixture
def rl_on(monkeypatch):
    C.RATELIMIT_ENABLED = True; monkeypatch.setattr(C, "TRUSTED_PROXIES", 1); monkeypatch.setattr(C, "REDIS_URL", ""); RL.reset_backend(); D.ex("delete from rate_buckets")


def xff(ip): return {"X-Forwarded-For": ip}


def test_login_per_ip_limit_returns_429_with_retry_after(rl_on):
    register("alice@example.com"); D.ex("delete from rate_buckets")
    codes = []
    for i in range(35):
        r = Sess().c.post("/api/auth/login", json={"email": f"nobody{i}@example.com", "password": "x"}, headers=xff("9.9.9.9")); codes.append(r.status_code)
    first = codes.index(429); assert first == RL.POLICIES["login_ip"][0] and set(codes[:first]) == {401}
    r = Sess().c.post("/api/auth/login", json={"email": "alice@example.com", "password": PW}, headers=xff("9.9.9.9"))
    assert r.status_code == 429 and int(r.headers["Retry-After"]) >= 1 and r.json()["error"]["code"] == "RATE_LIMITED" and r.json()["error"]["retry_after"] >= 1
    assert Sess().c.post("/api/auth/login", json={"email": "alice@example.com", "password": PW}, headers=xff("8.8.8.8")).status_code == 200      # other client unaffected


def test_login_per_account_limit_holds_across_many_ips(rl_on):
    register("alice@example.com"); D.ex("delete from rate_buckets")
    codes = [Sess().c.post("/api/auth/login", json={"email": "alice@example.com", "password": "Wrong-1-pass"}, headers=xff(f"10.0.0.{i}")).status_code for i in range(14)]
    assert codes[:10] == [401] * 10 and codes[10:] == [429] * 4          # distributed attack on one account is capped


def test_limit_not_bypassed_by_new_browser_session_or_cleared_cookies(rl_on):
    for i in range(RL.POLICIES["login_ip"][0] + 3): last = Sess().c.post("/api/auth/login", json={"email": f"n{i}@example.com", "password": "x"}, headers=xff("7.7.7.7"))
    assert last.status_code == 429
    fresh = Sess(); fresh.c.cookies.clear()
    assert fresh.c.post("/api/auth/login", json={"email": "zz@example.com", "password": "x"}, headers=xff("7.7.7.7")).status_code == 429
    assert fresh.c.post("/api/auth/login", json={"email": "zz@example.com", "password": "x"}, headers={**xff("7.7.7.7"), "X-Request-ID": "fresh-id-123456"}).status_code == 429


def test_spoofed_forwarded_header_cannot_dodge_limit_with_one_trusted_proxy(rl_on):
    # attacker prepends fake hops; the app trusts only the LAST hop (appended by our proxy)
    codes = [Sess().c.post("/api/auth/login", json={"email": f"n{i}@example.com", "password": "x"}, headers=xff(f"1.2.3.{i}, 5.5.5.5")).status_code for i in range(35)]
    assert 429 in codes


def test_signup_otp_forgot_and_scan_have_stricter_limits(rl_on):
    s = Sess()
    c = [s.c.post("/api/auth/signup/request-code", json={"email": f"u{i}@example.com"}, headers=xff("6.6.6.6")).status_code for i in range(10)]
    assert c.index(429) == RL.POLICIES["signup_ip"][0]
    c = [s.c.post("/api/auth/signup/verify-code", json={"email": f"v{i}@example.com", "code": "123456"}, headers=xff("6.6.6.7")).status_code for i in range(20)]
    assert c.index(429) == RL.POLICIES["otp_ip"][0]
    c = [s.c.post("/api/auth/forgot-password", json={"email": "a@example.com"}, headers=xff("6.6.6.8")).status_code for i in range(8)]
    assert c.index(429) == RL.POLICIES["forgot_ip"][0]
    D.ex("delete from rate_buckets"); a = register("alice@example.com"); D.ex("delete from rate_buckets")
    c = [a.post("/api/scans", {"domain": "localhost", "authorized": True}, headers=xff("6.6.6.9")).status_code for _ in range(6)]   # invalid domain => 400, but the bucket is consumed first
    assert c[:3] == [400] * 3 and c[3] == 429


def test_per_email_otp_bucket_limits_distributed_guessing(rl_on):
    c = [Sess().c.post("/api/auth/signup/verify-code", json={"email": "victim@example.com", "code": "123456"}, headers=xff(f"11.0.0.{i}")).status_code for i in range(9)]
    assert c[:6] == [400] * 6 and c[6:] == [429] * 3


def test_global_api_limit(rl_on, monkeypatch):
    RL.POLICIES["global_ip"] = (20, 0.01, "")
    try:
        c = [Sess().c.get("/api/health", headers=xff("4.4.4.4")).status_code for _ in range(25)]
        assert c[:20] == [200] * 20 and c[20:] == [429] * 5
    finally: RL.POLICIES["global_ip"] = (300, 5.0, "")


def test_retry_after_header_is_honoured_after_waiting(rl_on):
    RL.POLICIES["login_ip"] = (2, 2.0, "")
    try:
        r = [Sess().c.post("/api/auth/login", json={"email": "q@example.com", "password": "x"}, headers=xff("3.3.3.3")) for _ in range(3)]
        assert [x.status_code for x in r] == [401, 401, 429]
        time.sleep(int(r[2].headers["Retry-After"]) + 0.1)
        assert Sess().c.post("/api/auth/login", json={"email": "q@example.com", "password": "x"}, headers=xff("3.3.3.3")).status_code == 401
    finally: RL.POLICIES["login_ip"] = (30, 1 / 10, "")
