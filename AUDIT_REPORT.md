# CyberRakshak – Security Audit & Production-Readiness Report

Date: 1 Dec 2026 · Scope: the uploaded project (FastAPI + SQLite + vanilla-JS SPA, 8 files, ~900 lines) · Method: read every line, then **ran** the original code before changing anything, then implemented in phases and re-tested.

**Final verification results (all executed, final code):**

| Suite | Result |
|---|---|
| `pytest tests` (auth, security, rate limiting incl. **real Redis**, backups, monitoring, scanner regression incl. a **real GitHub scan**) | **127 passed** |
| Real-browser E2E (headless Chromium: full signup → scan → reset → delete journey, phone/tablet/desktop) | **38 / 38 passed** |
| Real-browser e-mail-verification screen (unverified legacy account) | **5 / 5 passed** |

E-mail in all tests is delivered over **real SMTP** to a local capture server (nothing in the mail path is mocked).

---

## 1. Initial audit (original code, *executed* not just read)

Baseline scripts are included in `docs/audit/` (they target the original code). Evidence in the right column was observed, not assumed.

| # | Feature | Initial status | Evidence from running the original |
|---|---|---|---|
| 0 | E-mail signup access code | **FAIL** | `POST /auth/register` created the account instantly; no e-mail code anywhere |
| 1 | Login / logout / sessions | **PARTIAL** | Real DB-backed auth, PBKDF2-240k, logout deletes session, protected routes work (**PASS parts**). But: token stored in `localStorage` (XSS-stealable); login latency **51 ms for a real account vs 2 ms for an unknown one** (account enumeration by timing); changing the password left old sessions valid (`200` after change); throttle was an unbounded in-memory dict keyed by e-mail only |
| 2 | Password reset | **FAIL** | `/api/auth/forgot-password`, `/reset-password` → `404` |
| 3 | E-mail verification | **FAIL** | no endpoint, no column, accounts usable immediately |
| 4/5 | One account per e-mail | **PARTIAL** | `UNIQUE(email)` existed, but no normalisation: `a.b@gmail.com` and `ab+x@gmail.com` both registered. **12 concurrent registrations → 1×`200` + 11×`500`** (DB held, app crashed) |
| 6 | Loading states | **PARTIAL** | skeletons + scan progress bar existed; login/register buttons were not disabled (double submit possible) |
| 7 | Empty states | **PARTIAL** | dashboard/targets/history/reports had them; none for notifications (feature absent) or "no vulnerabilities" |
| 8 | Error messages | **PARTIAL** | JSON envelope + generic 500 were good (**PASS part**). `422` and `404` leaked the framework's `{"detail":…}` shape; UI used `alert()`; no network-failure message; `429` had no `Retry-After` |
| 9 | Form validation | **PARTIAL** | domain validation + SSRF guard server-side (good); password rule was "≥8 chars"; no e-mail/OTP/name/length validation; HTML5 only on the client |
| 10 | Token-bucket rate limiting | **PARTIAL** | login throttle + hourly scan cap only; not token bucket, no Retry-After, no Redis, no per-IP |
| 11 | Database backups | **FAIL** | none |
| 12 | Row-level security | **PARTIAL** | SQLite has no native RLS. App-level `user_id` scoping was correct: **all 7 cross-user probes returned 404 (PASS)**. No DB-level guard |
| 13 | Secrets not in frontend | **PARTIAL** | **No keys in the frontend (PASS)**; `.gitignore` ignored `.env`. But `.env` was never loaded (no python-dotenv), DB/backups weren't git-ignored, no production secret enforcement |
| 14 | Mobile layout | **PARTIAL** | one 800 px breakpoint + hamburger + scrollable tables; no backdrop, no stacked tables, 300 px grid minimum could overflow. (CSS review; original not browser-tested) |
| 15 | Custom 404 | **FAIL** | unknown pages silently rendered the landing page; unknown API routes returned raw framework JSON |
| 16 | Analytics | **FAIL** | none |
| 17 | Error tracking | **FAIL** | console logging only |
| 18 | Privacy Policy | **FAIL** | none |
| 19 | Terms & Conditions | **FAIL** | one footer sentence only |
| 20 | Delete account | **FAIL** | no endpoint or button (nothing fake either) |
| 21 | Onboarding | **FAIL** | none |
| – | Settings → "Notifications: email alerts are planned for a future version" | **FAKE** (placeholder) | replaced by a real notification inbox |

Other findings: the app had **no security headers at all** (ironic for a security scanner) and `/docs` + `/openapi.json` were public; unverified-user concept did not exist; sessions never purged.

### Already working and preserved (regression-tested)
Scanner engine (28 checks on a real github.com scan: TLS, headers, cookies, DNS/SPF/DMARC, disclosure files), scoring/risk levels, SSRF guard (blocks loopback/metadata/private DNS results – re-tested with spoofed DNS), authorization checkbox requirement, hourly scan cap, PDF report generation/download, target/scan/report CRUD, dashboard/trend/category views, demo page, light/dark theme, existing visual design. Reports are not web-served from a static path.

---

## 2. What was built (files)

**New:** `config.py`, `database.py` (migrations), `security.py`, `ratelimit.py`, `mailer.py`, `monitoring.py`, `backup.py`, `auth.py`, `errors.py`, `static/css/app.css`, `static/js/app.js`, `requirements-dev.txt`, `deploy/` (systemd service, backup timer, nginx), `tests/` (5 pytest modules + `conftest.py`, `tests/ui/` browser suite), `README.md`, this report.
**Also new:** `docs/audit/` (baseline scripts), `docs/screenshots/`.
**Modified:** `app.py` (head replaced; scanner/report/dashboard code preserved; hooks added), `static/index.html` (now a shell), `.env.example`, `.gitignore`, `requirements.txt`.
**Removed behaviour:** Bearer-token auth + `localStorage` token (replaced by HttpOnly cookie + CSRF token).

### Database schema changes (migrations 001–004, idempotent, transactional)
| Mig | Change |
|---|---|
| 001 | Baseline = original schema (existing DBs are adopted, not rebuilt) |
| 002 | `users` + `email_norm` (**UNIQUE index**, not-null triggers, back-filled), `email_verified`, `email_verified_at`, `terms_accepted_at`, `onboarding_done`; `sessions.created_at`; new tables `email_codes`, `signup_tickets`, `password_resets` |
| 003 | New `rate_buckets`, `notifications`, `analytics_events`, `error_events`; **rebuilt** `reports` (added FK `user_id → users ON DELETE CASCADE`) and `audit_logs` (FK `ON DELETE SET NULL`, so deletion anonymises) |
| 004 | Ownership-integrity triggers on `scans` and `reports` (DB-level protection standing in for RLS) |

Tested on a copy of the original database: all 6 users/1 target/1 scan/1 check/1 report preserved, re-run is a no-op, `integrity_check` = ok, FK check clean. Legacy users become **unverified** (collision case handled: `a.b@gmail.com` normalised, `ab+x@gmail.com` kept as-is rather than lost).

### New environment variables
See `.env.example` (placeholders only; parsed and verified). Required in production: `APP_ENV=production`, `SECRET_KEY` (≥32 chars), `APP_BASE_URL`, `EMAIL_BACKEND=smtp` + `SMTP_*`, `BACKUP_ENCRYPTION_KEY`, `PRIVACY_CONTACT_EMAIL`; recommended: `TRUSTED_PROXY_COUNT`, `REDIS_URL`, `SENTRY_DSN`. Production start-up **refuses** to run with a missing/short key or the console mailer (tested).
E-mail setup and deployment steps: **README.md**.

---

## 3. Final checklist

| Feature | Initial status | Implementation status | Test result (executed) |
|---|---|---|---|
| Email signup access code | FAIL | Done: e-mail → 6-digit code → password. HMAC-hashed, 10-min expiry, single-use, 5 attempts, 60 s resend cooldown, 5/hour | **PASS** – 17 pytest (flow, hashed-at-rest, single-use, expiry, lockout, 40 parallel guesses ≤5 counted, format ×6, cooldown, hourly cap, ticket expiry/reuse) + browser flow. SMTP delivery verified against a real local SMTP server |
| Login and logout | PARTIAL | Argon2id (legacy hashes auto-upgrade), HttpOnly/SameSite=Strict(/Secure/`__Host-`) cookie, session rotation, CSRF token, logout + reset + password-change revoke sessions | **PASS** – timing gap removed (test), replayed cookie after logout → 401, CSRF/cross-origin blocked, cookie flags asserted in code and in Chromium, no token in storage |
| Password reset | FAIL | Done: generic response, 30-min single-use link (hashed at rest), newest link only, revokes all sessions, token stripped from URL | **PASS** – 4 pytest (+1 for password change) + browser (weak/mismatch/success/reuse/old-password-fails) |
| Email verification | FAIL | New signups are verified by the code; legacy/unverified accounts get verify-pending + resend screens; every protected API returns 403 until verified | **PASS** – 2 pytest + 5 browser tests (blocked routes, resend cooldown, wrong/right code). *Expiry covered by pytest only* |
| Duplicate email prevention | PARTIAL | `UNIQUE(email_norm)`; normalisation (case, +tags, Gmail dots/googlemail); clean `409`; unique index below the app | **PASS** – 5 variants rejected; raw SQL rejected; **10 concurrent registrations → exactly 1×200 + 9×409** |
| Loading states | PARTIAL | Spinner + disabled button on every form/action, top progress bar, skeletons, scan progress | **PASS** – browser: signup button disabled/`aria-busy`/spinner; repeated clicks produced exactly **1** request |
| Empty states | PARTIAL | Dashboard, targets, history, reports, notifications, "no vulnerabilities detected", filter-empty – each with an action | **PASS** (browser). *"No vulnerabilities" banner logic is code-reviewed; the live scan had warnings so that branch was not rendered in a browser* |
| Error messages | PARTIAL | Uniform envelope + request IDs; friendly network/429/401/403/5xx messages; no internals leaked; toasts replace `alert()` | **PASS** – hostile-exception test (`password=…`, e-mail, path) not in response; network-abort and 429 shown in browser |
| Form validation | PARTIAL | Pydantic limits + server rules; client mirrors (e-mail, name, password checklist/meter, confirm, OTP, domain, length) | **PASS** – 41 parametrised cases (bad e-mails, passwords, domains, OTPs, oversize, SQLi, XSS payload) |
| Token bucket rate limiting | PARTIAL | 14 policies (table in README), Redis Lua or shared SQLite, 429 + `Retry-After`, hashed keys, proxy-aware | **PASS** – 18 tests on **real Redis and SQLite**: burst/refill/cap, atomic under 40 threads, Redis-down fallback, per-IP and per-account (14 IPs → capped), not bypassed by new session/cookies, spoofed `X-Forwarded-For` |
| Database backups | FAIL | Online snapshot → gzip → AES-256-GCM, 0700/0600, retention, scheduler, restore, verify; no unencrypted fallback | **PASS** – 8 tests + CLI demo: ciphertext only, wrong key/tamper/missing key rejected, restore integrity+FK checks, backup **while writing**, scheduler produced ≥3, not reachable over HTTP |
| Row-level security | PARTIAL | **No native RLS (SQLite).** Server scoping + DB triggers + generated authorization matrix | **PASS (equivalent)** – 8 id-routes × second user all denied, owner unaffected, lists never leak, raw-SQL ownership violations rejected. Native `CREATE POLICY` **not tested** (needs PostgreSQL) |
| API key protection | PARTIAL | `.env` loaded server-side only, `/api/config` allow-list, prod secret enforcement, `.gitignore`, `.env.example` placeholders | **PASS** – secret patterns absent from source files and from what the **running server** serves; `.env.example` parsed |
| Mobile responsiveness | PARTIAL | Drawer + backdrop, stacked table cards, 44 px targets, 16 px inputs, overflow guards | **PASS** – 18 pages × phone/tablet/desktop: no horizontal overflow, none showing error banners; drawer, stacked tables, tap-target and font-size assertions; screenshots reviewed. **Chromium only** (no Safari/Firefox/real devices) |
| Custom 404 | FAIL | Branded SPA page for unknown hash and server paths (HTTP 404 + return button); JSON 404 for `/api/*` | **PASS** |
| Analytics | FAIL | First-party, cookie-less, no user id/IP/UA; allow-listed events (all 5 you listed + more) | **PASS** – events recorded in test and in the live browser run; PII scan = 0; allow-list rejects tokens/ids in routes |
| Error tracking | FAIL | Backend + frontend + failed-API capture with timestamp, env, request ID, scrubbing; optional Sentry | **PASS** – scrubbing tested; browser network failure landed in `error_events`; **Sentry transport tested against a local listener** (event delivered, PII/cookies/vars stripped) – real Sentry cloud **not** tested |
| Privacy policy | FAIL | Page covering all 9 requested topics + retention table; no compliance claims | **PASS** (content asserted in browser). **Not legal advice – have it reviewed** |
| Terms and conditions | FAIL | Page covering all 8 topics; authorized-scanning notice repeated | **PASS** (content asserted) |
| Account deletion | FAIL | Settings → modal; password re-auth + type DELETE; cascade delete incl. PDF files; anonymised audit; sessions revoked; e-mail reusable | **PASS** – pytest (all tables, files, other user untouched, CSRF) + browser (wrong password rejected, success screen, session gone, cannot log in) |
| Onboarding | FAIL | 6-step guide, skip, back, revisit from sidebar/settings, shown once | **PASS** – browser incl. Green/Yellow/Red legend; not re-forced after completion |

---

## 4. Defects found in my own work by the tests (and fixed)
Listed for transparency; each was caught by an executed test, not by review.
1. Dropped `db` import in `app.py` → every scan failed with `NameError` (caught by the real-scan regression test).
2. The original defines a global function `history()` that **shadows `window.history`**; my 404/reset/delete flows broke (caught in the browser; page function renamed).
3. Migration splitter assumed one statement per line (caught by the legacy-DB migration test).
4. Sentry 3.x rejects two options valid in 2.x (init made version-tolerant), and Sentry attaches stack-frame local variables/breadcrumbs that leaked an e-mail (now stripped).
5. Global rate limit (2 req/s) was too tight for a chatty SPA (raised to 5/s sustained, burst 300; sensitive endpoints keep strict buckets).
6. `hidden` attribute defeated by `.btn{display:…}` (Resend button visible early); "Dashboard" nav shown to unverified users; e-mail shown in typed case; a ✓ shown on an empty password rule.
7. Blank `.env` values were treated as `false` instead of the default.

---

## 5. Remaining limitations / manual tasks (read before going live)
* **E-mail provider not tested.** The SMTP code path was tested only against a local SMTP server (no TLS, no auth). Configure your provider and send yourself a real code; set up SPF/DKIM/DMARC.
* **HTTPS not tested end-to-end.** `Secure`/`__Host-`/HSTS behaviour is verified in a test client over `https://` but there was no real TLS terminator here.
* **No native RLS** (SQLite). Equivalent controls are in place; consider PostgreSQL + `CREATE POLICY` if this grows.
* **Backups are on the same host** by default. Copy off-host, keep `BACKUP_ENCRYPTION_KEY` elsewhere, and rehearse a restore on your machine. Whole-file in-memory encryption suits small DBs, not multi-GB ones.
* **Rate limiting**: SQLite backend covers workers on one host; use Redis for multiple servers. Set `TRUSTED_PROXY_COUNT` correctly behind a proxy or all users share one IP bucket. A per-account login bucket lets an attacker slow down a victim's logins (standard trade-off; the per-IP bucket and 10-burst limit the effect).
* **Analytics** has no dashboard UI (query `analytics_events` with SQL). **Sentry** cloud untested; leave `SENTRY_DSN` blank to disable.
* **Accounts that predate this version are unverified** and must verify once.
* CSP still needs `style-src 'unsafe-inline'` (the original UI uses inline `style=` attributes); scripts are strict (`'self'`, no inline).
* The password-reset token is held in `sessionStorage` for the few seconds between opening the link and submitting the form, then removed.
* **Updated in V3:** website requests now connect to a literal address from the DNS answer that was validated, while preserving Host and TLS hostname checks. Redirects are revalidated and restricted to HTTP(S) ports 80/443. Scanning still relies on in-process background tasks (a restart interrupts running scans).
* Signup reveals "email already registered" (you asked for clear duplicate errors); this allows e-mail enumeration, mitigated by the signup rate limits. Forgot-password does **not** reveal existence.
* **Legal pages** are good-faith descriptions of the software's real behaviour, not legal advice. Set `PRIVACY_CONTACT_EMAIL`; the pages show a notice until you do.
* Tested in Chromium (desktop, 390 px and 768 px emulation). Not tested: Safari/Firefox, real phones, screen readers (ARIA roles/live regions were added but not audited with assistive technology).


## CyberRakshak V3 delta (10 December 2026)

The V2 audit above records the baseline review. V3 adds a bounded one-host public IP assessment, dual-mode target input, additive evidence fields/migration 005, coverage/inconclusive scoring, cooperative cancellation, the glass UI, and animated shield entry. Website transport now pins the connection to a DNS answer that passed the public-address guard. See [`docs/audit/CYBERRAKSHAK_V3_IMPLEMENTATION_REPORT.md`](docs/audit/CYBERRAKSHAK_V3_IMPLEMENTATION_REPORT.md) for verification and current limitations.

Current verification after V3 changes: `pytest -q` — 125 passed, 5 skipped; Python compilation and browser JavaScript syntax checks passed. A headless Chromium smoke check captured the desktop/mobile landing pages and mobile sign-in screen. The V3 implementation report describes skipped network/UI coverage and ownership-verification limits.
