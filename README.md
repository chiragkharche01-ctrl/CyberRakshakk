# CyberRakshak – Basic Security Scanner Tool

Evidence-based website assessments and bounded single-host public IP checks (HTTPS/TLS, security headers, DNS & e-mail auth, disclosure files, approved TCP reachability) with scoring, remediation advice and PDF reports. FastAPI + SQLite backend, vanilla-JS single-page frontend.

> Only scan websites and systems you own or have explicit permission to test.

## Quick start (development)
```bash
python -m venv venv && . venv/bin/activate
pip install -r requirements.txt
cp .env.example .env            # defaults are fine for development (e-mail codes are printed to the console)
uvicorn app:app --reload        # http://localhost:8000
```
Migrations run automatically at start-up (`python database.py migrate` runs them manually and is idempotent).
Existing databases from the original version are upgraded in place; accounts created before e-mail verification existed are
marked **unverified** and are asked to verify once after signing in.

## Architecture
| File | Purpose |
|---|---|
| `app.py` | HTTP wiring, middleware (request IDs, security headers, Origin check, global limiter), scan orchestration, scans/reports/dashboard API |
| `network_scanner.py` | Single public IPv4/IPv6 target checks using a fixed, bounded TCP port allowlist |
| `auth.py` | Signup (e-mail code), login/logout, verification, password reset/change, account deletion, notifications |
| `database.py` | SQLite helpers + versioned migrations (`schema_migrations`) |
| `security.py` | E-mail normalisation, Argon2id hashing (legacy PBKDF2 hashes auto-upgrade), password policy, code/token hashing |
| `ratelimit.py` | Token-bucket limiter (Redis Lua or shared SQLite backend) |
| `mailer.py` | SMTP delivery (STARTTLS/SSL) + dev-only console backend |
| `monitoring.py` | Anonymous analytics, error tracking, optional Sentry, retention purge |
| `backup.py` | Encrypted backups, restore, verify, retention, scheduler |
| `static/` | `index.html`, `css/app.css`, `js/app.js` (no inline scripts, CSP `script-src 'self'`) |
| `tests/` | 127 pytest tests + `tests/ui/` browser end-to-end suite |

## Security design (what is actually enforced)
* **Signup**: e-mail → single-use 6-digit code (HMAC-hashed at rest, 10-minute expiry, max 5 attempts, 60 s resend cooldown, 5 sends/hour) → password. This is an e-mail one-time code, **not** a WebAuthn/biometric passkey.
* **Passwords**: Argon2id; policy ≥10 chars with upper/lower/digit, not common, not containing the e-mail name. Unknown e-mails cost the same CPU as real ones (no timing oracle).
* **Sessions**: random 256-bit token in an `HttpOnly; SameSite=Strict` cookie (`__Host-` prefixed and `Secure` in production); only its SHA-256 is stored. Rotated at login, revoked at logout, password reset (all sessions) and password change (all other sessions). 12 h lifetime.
* **CSRF**: every state-changing request needs `X-CSRF-Token` (HMAC bound to the session) plus an `Origin` check.
* **One account per e-mail**: `UNIQUE(email_norm)` on a normalised address (case, `+tags`, Gmail dots/googlemail) enforced by the database; races return a clean `409`.
* **Password reset**: generic response (no account enumeration), 30-min single-use link, only the newest link works, all sessions revoked on success.
* **Authorization ("RLS")**: SQLite has **no native row-level security**. Equivalent protection: every user-owned query is scoped by `user_id` in the server, IDs of other users' rows return `404`, and **database triggers** reject any `scans`/`reports` row whose `user_id` differs from its parent's owner even through raw SQL. `tests/test_security.py` generates an authorization matrix from the route table and probes every id-bearing route as a second user. If you migrate to PostgreSQL, add native `CREATE POLICY` RLS as a further layer.
* **Headers**: strict CSP (no inline script), `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, HSTS in production; API responses are `no-store`. API docs are disabled in production.
* **Errors**: one JSON envelope; unhandled exceptions return a generic message + request ID, never internals.
* **Secrets**: all from environment (`.env` ignored by git). Production start-up refuses to run with a missing/short `SECRET_KEY` or the console e-mail backend. Only `/api/config` (non-secret) reaches the browser.

## Rate limiting (token bucket)
Each bucket holds *capacity* tokens, refills continuously, one token per request; an empty bucket returns **HTTP 429** with `Retry-After` and `{"error":{"code":"RATE_LIMITED","retry_after":N}}`. Keys are server-side (hashed IP / e-mail / user id), so refreshing the browser or clearing cookies does not reset them. Backend: **Redis** (atomic Lua script) when `REDIS_URL` is set; otherwise a shared SQLite table (works across workers on one host and survives restarts). If Redis is unreachable it falls back to SQLite (fails closed, not open). Behind a reverse proxy set `TRUSTED_PROXY_COUNT` so the real client IP is used.

| Policy | Burst | Refill | Applies to |
|---|---|---|---|
| `global_ip` | 300 | 5 /s (≈ 300/min) | all /api calls per IP (anti-flood): burst 300, 5/s sustained |
| `login_ip` | 30 | 0.1 /s (≈ 6/min) | login attempts per IP: burst 30, then 6/min |
| `login_acct` | 10 | 0.0333333 /s (≈ 2/min) | login attempts per account: burst 10, then 2/min |
| `signup_ip` | 8 | 0.0166667 /s (≈ 1/min) | signup code requests per IP: burst 8, then 1/min |
| `signup_mail` | 6 | 0.00333333 /s (≈ 0.2/min) | signup code requests per e-mail: burst 6, then 1 per 5 min (backstop; DB enforces 60s cooldown + 5/hour) |
| `otp_ip` | 15 | 0.05 /s (≈ 3/min) | OTP / code verification per IP: burst 15, then 3/min |
| `otp_mail` | 6 | 0.0166667 /s (≈ 1/min) | OTP verification per e-mail: burst 6, then 1/min |
| `forgot_ip` | 5 | 0.00833333 /s (≈ 0.5/min) | forgot-password per IP: burst 5, then 1 per 2 min |
| `forgot_mail` | 3 | 0.00166667 /s (≈ 0.1/min) | forgot-password per e-mail: burst 3, then 1 per 10 min |
| `reset_ip` | 10 | 0.0333333 /s (≈ 2/min) | reset-password submissions per IP: burst 10, then 2/min |
| `scan_user` | 3 | 0.05 /s (≈ 3/min) | scan starts per user: burst 3, then 3/min (plus hourly cap RATE_LIMIT) |
| `scan_ip` | 10 | 0.0333333 /s (≈ 2/min) | scan starts per IP: burst 10, then 2/min |
| `account_user` | 5 | 0.0166667 /s (≈ 1/min) | password change / account deletion per user: burst 5, then 1/min |
| `telemetry_ip` | 30 | 0.5 /s (≈ 30/min) | client events / error reports per IP: burst 30, then 30/min |

Additional non-bucket protections: per-code attempt limit (5), resend cooldown (60 s), 5 codes/hour/e-mail, scans capped at `RATE_LIMIT`/hour/user.

## E-mail configuration
Set `EMAIL_BACKEND=smtp` and the `SMTP_*` variables from your provider, e.g. (examples, not tested against these providers):
* Gmail: `smtp.gmail.com`, port 587, `starttls`, an **App Password** (needs 2-step verification).
* Brevo / Mailgun / SES / SendGrid: use their SMTP relay host + credentials. Use a verified sender in `SMTP_FROM` and set up SPF/DKIM/DMARC for your domain so codes don't land in spam.
Smoke test: sign up with a real address and confirm the code arrives. If SMTP fails the user sees a friendly "couldn't send" message (503) and the failure is recorded in `error_events`.

## Backups (encrypted) and restore
```bash
python backup.py genkey                 # once; put the key in BACKUP_ENCRYPTION_KEY (secret manager), NOT next to the backups
python backup.py create                 # consistent online snapshot -> gzip -> AES-256-GCM -> BACKUP_DIR (dir 0700, files 0600)
python backup.py verify                 # restore newest backup into a temp dir, run integrity + foreign-key checks
python backup.py list
python backup.py restore FILE DEST.db   # refuses to overwrite; verifies before moving into place
```
* **Schedule**: `deploy/cyberrakshak-backup.timer` (systemd, daily 02:30) or cron, or `BACKUP_INTERVAL_HOURS>0` for the in-process scheduler (single-worker setups).
* **Retention**: backups older than `BACKUP_RETENTION_DAYS` (30) are deleted, but the newest `BACKUP_MIN_KEEP` (3) are always kept. Copy the directory off-host (object storage, another machine); an on-host-only backup does not survive losing the host.
* **No unencrypted fallback**: without a valid key, backups refuse to run. A tampered/corrupt file or wrong key fails authentication.
* **Restore procedure**: stop the app → `python backup.py restore backups/<file> /var/lib/cyberrakshak/restored.db` → inspect → move over `DATABASE_PATH` (keep the old file) → start the app (pending migrations apply automatically) → sign in and spot-check. Generated PDF reports are not in the DB backup; they can be regenerated from stored findings via *Download*.
* Backups are not web-accessible: they live outside `static/` and no route serves them (tested).

## Data retention
Sessions 12 h · one-time codes/tokens purged ≤24 h after expiry · rate-limit counters ≤24 h idle · analytics 180 d · error logs 30 d · audit log 365 d (anonymised on account deletion) · notifications read >90 d purged · backups 30 d · scan data until the user deletes it or deletes the account. A housekeeping thread applies these hourly.

## Analytics & error tracking
* **Analytics**: first-party and cookie-less; table `analytics_events` holds only an allow-listed event name, a coarse route name and allow-listed props (risk level, score band, check count). No user id, IP, User-Agent, URLs, domains, e-mails, codes or findings. Events: registration started/completed, login, logout, e-mail verified, scan started/completed/failed, report downloaded, account deleted, onboarding completed/skipped, page views. Summarise with SQL, e.g. `select name,count(*) from analytics_events group by 1`.
* **Errors**: backend exceptions, handled 5xx, frontend exceptions/unhandled rejections and failed API calls are stored in `error_events` with timestamp, environment (`APP_ENV`), request ID (also returned to the user and in the `X-Request-ID` header), scrubbed message/stack. Set `SENTRY_DSN` to also forward backend exceptions to Sentry (request data, cookies, headers, user, breadcrumbs and local variables are removed before sending; `APP_ENV` becomes the Sentry environment).

## Deployment checklist
1. Linux host, Python 3.11+, reverse proxy with HTTPS (`deploy/nginx.conf`), systemd unit (`deploy/cyberrakshak.service`).
2. `/etc/cyberrakshak.env` (chmod 600): `APP_ENV=production`, `APP_BASE_URL=https://…`, `SECRET_KEY`, `SMTP_*`, `EMAIL_BACKEND=smtp`, `TRUSTED_PROXY_COUNT=1`, `BACKUP_ENCRYPTION_KEY`, `PRIVACY_CONTACT_EMAIL`, optional `REDIS_URL`, `SENTRY_DSN`.
3. Enable the backup timer; copy `BACKUP_DIR` off-host; run `python backup.py verify` after the first run.
4. `python database.py migrate`; start the service; open the site over HTTPS and complete a real signup.
5. Review `/privacy` and `/terms` with someone qualified: they describe this software's behaviour but are **not legal advice** and claim no compliance certification.

## Tests
```bash
pip install -r requirements-dev.txt && python -m pytest tests -q          # 127 tests; mail goes through a real local SMTP server
# real Redis is used automatically when `redis-server` is installed (otherwise those tests skip)
cd tests/ui && npm install && ./start_stack.sh && node ui.mjs              # 38 real-browser end-to-end tests (headless Chromium)
```


## CyberRakshak V3 additions

- The scan form detects a domain, website URL, IPv4 address, or IPv6 address and also offers manual Website/IP modes. The API repeats target validation.
- Website scans retain the existing passive checks. Failed connections are reported as inconclusive where they cannot establish that a control is absent.
- IP assessments accept one globally routable IPv4 or IPv6 address. They perform bounded TCP connection observations on ports 22, 25, 53, 80, 443, 587, 8080 and 8443, reverse DNS lookup, and HTTP/TLS checks on reachable web endpoints. A responding port is an observation, not a vulnerability. No version detection, login, exploitation, UDP sweep, subnet discovery, or service mutation is performed.
- The public worker rejects loopback, private, link-local, multicast, reserved and other non-global IP ranges. Private lab scans require a separately deployed, administrator-scoped scanner; that deployment is not included in this release.
- The authorization checkbox records a user's assertion and timestamp; it does not cryptographically verify asset ownership. Do not enable public IP scanning for untrusted users without adding an ownership-verification gate or restricting access to a trusted tenant.
- Results now include finding IDs, verification status, confidence, affected service, impact, assessment time, duration, coverage, and inconclusive counts. Additive migration 005 preserves existing accounts and scan history.
- The score formula remains deterministic: `100 × (1 − weighted penalty / applicable severity weight)`, with FAIL costing full weight and WARN half weight; inconclusive checks are excluded. If no nonzero-weight checks completed, the score is unavailable. Coverage is displayed separately and is not a security guarantee.
- The home page includes an animated shield activation sequence and the interface uses a blue glass surface theme. Reduced-motion preferences disable continuous motion.

### Assessment states and safety limits

The scanner supports `QUEUED`, `RUNNING`, `PARTIALLY_COMPLETED`, `COMPLETED`, `FAILED` and `CANCELLED` in the current worker. Cancellation is cooperative and waits for an in-flight bounded request to return. `VALIDATING` and persisted `BLOCKED` records are not emitted: target validation occurs before a scan row is created, and rejected targets receive an API error. The IP worker is single-host and uses only the fixed TCP allowlist above.

Website HTTP requests still validate DNS results before each request and redirect. The current requests transport does not pin the TCP connection to the exact validated DNS answer; deployments exposed to hostile DNS changes should place scanning behind an egress proxy that enforces resolved-IP allowlists.
