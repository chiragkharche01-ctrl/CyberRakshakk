"""Server-side token-bucket rate limiting.

Each bucket holds up to `capacity` tokens and refills continuously at `refill` tokens/second.
A request costs 1 token; with <1 token left the request is rejected with HTTP 429 + Retry-After.

Backends (chosen automatically):
  * Redis  (REDIS_URL set)  - one atomic Lua script, shared by every app server.
  * SQLite (default)        - BEGIN IMMEDIATE transaction; shared by every worker on the same host and
                              survives restarts. Buckets are keyed server-side (IP / account), so refreshing
                              the browser or clearing cookies does not reset them.
"""
import math
import time
import hashlib
import logging

import config as C
import database as D

log = logging.getLogger("cyberrakshak")

# name: (capacity, refill tokens per second, human description)  -- documented in README
POLICIES = {
    "global_ip":    (300, 5.0,     "all /api calls per IP (anti-flood): burst 300, 5/s sustained"),
    "login_ip":     (30,  1 / 10,  "login attempts per IP: burst 30, then 6/min"),
    "login_acct":   (10,  1 / 30,  "login attempts per account: burst 10, then 2/min"),
    "signup_ip":    (8,   1 / 60,  "signup code requests per IP: burst 8, then 1/min"),
    "signup_mail":  (6,   1 / 300, "signup code requests per e-mail: burst 6, then 1 per 5 min (backstop; DB enforces 60s cooldown + 5/hour)"),
    "otp_ip":       (15,  1 / 20,  "OTP / code verification per IP: burst 15, then 3/min"),
    "otp_mail":     (6,   1 / 60,  "OTP verification per e-mail: burst 6, then 1/min"),
    "forgot_ip":    (5,   1 / 120, "forgot-password per IP: burst 5, then 1 per 2 min"),
    "forgot_mail":  (3,   1 / 600, "forgot-password per e-mail: burst 3, then 1 per 10 min"),
    "reset_ip":     (10,  1 / 30,  "reset-password submissions per IP: burst 10, then 2/min"),
    "scan_user":    (3,   1 / 20,  "scan starts per user: burst 3, then 3/min (plus hourly cap RATE_LIMIT)"),
    "scan_ip":      (10,  1 / 30,  "scan starts per IP: burst 10, then 2/min"),
    "account_user": (5,   1 / 60,  "password change / account deletion per user: burst 5, then 1/min"),
    "telemetry_ip": (30,  1 / 2,   "client events / error reports per IP: burst 30, then 30/min"),
}

LUA = """
local t = redis.call('TIME')
local now = tonumber(t[1]) + tonumber(t[2]) / 1000000
local cap, rate, cost = tonumber(ARGV[1]), tonumber(ARGV[2]), tonumber(ARGV[3])
local d = redis.call('HMGET', KEYS[1], 'tk', 'ts')
local tokens, ts = tonumber(d[1]), tonumber(d[2])
if tokens == nil then tokens = cap; ts = now end
tokens = math.min(cap, tokens + math.max(0, now - ts) * rate)
local allowed, retry = 0, 0
if tokens >= cost then tokens = tokens - cost; allowed = 1 else retry = (cost - tokens) / rate end
redis.call('HSET', KEYS[1], 'tk', tostring(tokens), 'ts', tostring(now))
redis.call('EXPIRE', KEYS[1], math.ceil(cap / rate) * 2 + 60)
return {allowed, tostring(tokens), tostring(retry)}
"""

_redis = None
_script = None


def _get_redis():
    global _redis, _script
    if _redis is None and C.REDIS_URL:
        import redis
        _redis = redis.Redis.from_url(C.REDIS_URL, socket_timeout=1.5, socket_connect_timeout=1.5)
        _script = _redis.register_script(LUA)
    return _redis


def reset_backend():
    global _redis, _script
    _redis = _script = None


def _take_sqlite(key, cap, rate, cost):
    c = D.db()
    c.isolation_level = None
    try:
        c.execute("begin immediate")
        now = time.time()
        row = c.execute("select tokens,ts from rate_buckets where key=?", (key,)).fetchone()
        tokens, ts = (row["tokens"], row["ts"]) if row else (float(cap), now)
        tokens = min(cap, tokens + max(0.0, now - ts) * rate)
        allowed = tokens >= cost
        retry = 0.0
        if allowed:
            tokens -= cost
        else:
            retry = (cost - tokens) / rate
        c.execute("insert into rate_buckets(key,tokens,ts) values(?,?,?) on conflict(key) do update set tokens=excluded.tokens, ts=excluded.ts", (key, tokens, now))
        c.execute("commit")
        return allowed, tokens, retry
    except BaseException:
        try:
            c.execute("rollback")
        except Exception:
            pass
        raise
    finally:
        c.close()


def _take_redis(key, cap, rate, cost):
    r = _get_redis()
    a, tk, retry = _script(keys=["rl:" + key], args=[cap, rate, cost])
    return bool(int(a)), float(tk), float(retry)


def take(policy: str, ident: str, cost: float = 1.0):
    """Consume `cost` tokens from bucket `policy:ident`. Returns (allowed, remaining_tokens, retry_after_seconds)."""
    if not C.RATELIMIT_ENABLED:
        return True, 999.0, 0.0
    cap, rate, _ = POLICIES[policy]
    # identifiers (IPs, e-mails) are hashed so no personal data is stored in rate-limit keys
    key = f"{policy}:{hashlib.sha256(str(ident).encode()).hexdigest()[:32]}"
    try:
        if C.REDIS_URL:
            return _take_redis(key, cap, rate, cost)
        return _take_sqlite(key, cap, rate, cost)
    except Exception as e:   # Redis down etc.: fall back to SQLite rather than failing open
        log.error("rate limiter backend error (%s); falling back to SQLite", type(e).__name__)
        return _take_sqlite(key, cap, rate, cost)


def purge_idle(max_idle_seconds=86400):
    D.exc("delete from rate_buckets where ts<?", (time.time() - max_idle_seconds,))


class RateLimited(Exception):
    def __init__(self, retry_after, policy):
        self.retry_after = max(1, math.ceil(retry_after))
        self.policy = policy
