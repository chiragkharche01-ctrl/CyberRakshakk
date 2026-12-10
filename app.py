"""CyberRakshak - passive website security assessment platform (FastAPI + SQLite).

Layout: app.py (HTTP wiring, scanner, scans/reports/dashboard API) | auth.py (accounts) | database.py (+migrations)
security.py | ratelimit.py | mailer.py | monitoring.py | backup.py | config.py | static/ (SPA)
"""
import os, re, ssl, socket, ipaddress, hashlib, secrets, time, html, logging, math, uuid, threading, contextlib
from datetime import datetime, timezone
from urllib.parse import urlparse, urljoin
import requests, dns.resolver, urllib3
from types import SimpleNamespace
from fastapi import FastAPI, Depends, BackgroundTasks, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

import config as C
import database as D
import monitoring as M
import ratelimit as RL
import backup as BK
import network_scanner as NS
from database import q, ex, now, audit, db
from errors import E, ok
from auth import router as auth_router, me, me_any, client_ip, rate, notify

RPT, RATE, MAXR, TO, MAXB = C.RPT, C.RATE, C.MAXR, C.TO, C.MAXB
os.makedirs(RPT, exist_ok=True)
M.setup_logging()
log = logging.getLogger("cyberrakshak")
M.init_sentry()
D.migrate()                                   # idempotent; also runnable manually: python database.py migrate
STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
SCAN_CANCELS = {}


@contextlib.asynccontextmanager
async def lifespan(_):
    stop = threading.Event()
    if C.HOUSEKEEPING:
        def loop():
            while not stop.wait(3600):
                try:
                    M.purge()
                except Exception as e:
                    log.error("housekeeping failed: %s", type(e).__name__)
        M.purge()
        threading.Thread(target=loop, daemon=True, name="housekeeping").start()
    sched = None
    if C.BACKUP_INTERVAL_HOURS > 0:
        try:
            BK._key()
            sched = BK.Scheduler(C.BACKUP_INTERVAL_HOURS * 3600)
            sched.start()
            log.info("backup scheduler running every %sh", C.BACKUP_INTERVAL_HOURS)
        except BK.BackupError as e:
            log.error("backup scheduler NOT started: %s", e)
    yield
    stop.set()
    if sched:
        sched.stop()


app = FastAPI(title="CyberRakshak API", description="Passive website security assessment API", lifespan=lifespan,
              docs_url="/docs" if C.ENABLE_DOCS else None, redoc_url="/redoc" if C.ENABLE_DOCS else None,
              openapi_url="/openapi.json" if C.ENABLE_DOCS else None)
app.include_router(auth_router)
SAFE = {"GET", "HEAD", "OPTIONS"}


# ---------- errors: one JSON envelope everywhere, never internals ----------
def envelope(status, code, msg, request=None, headers=None, extra=None):
    err = {"code": code, "message": msg, "request_id": getattr(getattr(request, "state", None), "request_id", None) or M.request_id_var.get()}
    err.update(extra or {})
    return JSONResponse({"success": False, "data": None, "error": err}, status, headers=headers or None)


@app.exception_handler(E)
async def h_e(r, e): return envelope(e.status, e.code, e.msg, r, e.headers, e.extra)


FRIENDLY = {"missing": "This field is required.", "string_too_long": "This is too long.", "string_too_short": "This is too short.", "bool_parsing": "Invalid value.",
            "string_type": "Enter text.", "json_invalid": "The request was not valid JSON."}


@app.exception_handler(RequestValidationError)
async def h_val(r, e):
    fields = {}
    for x in e.errors():
        loc = [str(p) for p in x["loc"] if p not in ("body", "query", "path")]
        fields.setdefault(loc[-1] if loc else "body", FRIENDLY.get(x["type"], "Invalid value."))
    first = next(iter(fields.items()), ("body", "Invalid request."))
    return envelope(422, "VALIDATION_ERROR", f"{first[0].replace('_', ' ').capitalize()}: {first[1]}" if first[0] != "body" else first[1], r, extra={"fields": fields})


@app.exception_handler(StarletteHTTPException)
async def h_http(r, e):
    code = {404: "NOT_FOUND", 405: "METHOD_NOT_ALLOWED"}.get(e.status_code, "HTTP_ERROR")
    msg = {404: "That resource doesn't exist.", 405: "That method isn't allowed here."}.get(e.status_code, "The request could not be completed.")
    return envelope(e.status_code, code, msg, r)


@app.exception_handler(Exception)
async def h_500(r, e):
    return await _server_error(r, e)


async def _server_error(r, e):
    rid = getattr(r.state, "request_id", None)
    log.error("unhandled %s on %s %s", type(e).__name__, r.method, r.url.path)
    M.record_error("backend", request_id=rid, method=r.method, path=r.url.path, status=500, error_type=type(e).__name__,
                   message=str(e), stack="".join(__import__("traceback").format_tb(e.__traceback__, limit=6)))
    if C.SENTRY_DSN:
        import sentry_sdk
        sentry_sdk.capture_exception(e)
    return envelope(500, "SERVER_ERROR", "Something went wrong on our side. Please try again. If it keeps happening, quote the request ID.", r)


SEC_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; "
                               "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
    "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin"}
RID_OK = re.compile(r"^[A-Za-z0-9\-]{8,64}$")


def same_origin(origin, request):
    host = urlparse(origin).netloc.lower()
    return host in (request.headers.get("host", "").lower(), urlparse(C.APP_BASE_URL).netloc.lower())


@app.middleware("http")
async def gate(request: Request, call_next):
    rid = request.headers.get("x-request-id", "")
    rid = rid if RID_OK.match(rid) else uuid.uuid4().hex[:16]
    request.state.request_id = rid
    tok = M.request_id_var.set(rid)
    path = request.url.path
    try:
        resp = None
        if path.startswith("/api"):
            origin = request.headers.get("origin")
            if request.method not in SAFE and origin and not same_origin(origin, request):
                resp = envelope(403, "CSRF_FAILED", "Cross-site request blocked.", request)
            elif request.method != "OPTIONS":
                allowed, _, retry = RL.take("global_ip", client_ip(request))
                if not allowed:
                    ra = max(1, math.ceil(retry))
                    resp = envelope(429, "RATE_LIMITED", f"Too many requests. Please slow down and try again in {ra} second{'s' if ra != 1 else ''}.", request, {"Retry-After": str(ra)}, {"retry_after": ra})
        if resp is None:
            try:
                resp = await call_next(request)
            except Exception as e:
                resp = await _server_error(request, e)
        elif resp.status_code == 429 or resp.status_code == 403:
            pass
        if resp.status_code >= 500 and resp.status_code != 500:      # handled 5xx (e.g. e-mail provider down)
            M.record_error("api", request_id=rid, method=request.method, path=path, status=resp.status_code, error_type="HandledServerError")
        for k, v in SEC_HEADERS.items():
            resp.headers.setdefault(k, v)
        if C.COOKIE_SECURE:
            resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        if path.startswith("/api"):
            resp.headers["Cache-Control"] = "no-store"
        resp.headers["X-Request-ID"] = rid
        return resp
    finally:
        M.request_id_var.reset(tok)


# ---------- target validation / SSRF protection ----------
def bad(): raise E(400, "INVALID_DOMAIN", "Enter a valid public domain such as example.com.")
def norm(raw):
    s = raw.strip()
    if not re.match(r"^[a-z][a-z0-9+.-]*://", s, re.I):
        if re.match(r"^(javascript|file|data):", s, re.I): bad()
        s = "http://" + s
    p = urlparse(s)
    if p.scheme not in ("http", "https") or not p.hostname: bad()
    h = p.hostname.lower().rstrip(".")
    if len(h) > 253 or len(raw) > 300: bad()
    try: h = h.encode("idna").decode()
    except Exception: bad()
    if h == "localhost" or re.fullmatch(r"[\d.]+|[0-9a-f:]+", h) or not re.fullmatch(r"([a-z0-9-]{1,63}\.)+[a-z0-9-]{2,63}", h): bad()
    return h
def guard(h):
    """Resolve host server-side and reject any non-public address (loopback, private, link-local, metadata, ULA...)."""
    try: infos = socket.getaddrinfo(h, None)
    except socket.gaierror: raise E(400, "DNS_FAILURE", "CyberRakshak couldn't reach this domain. Please verify that the domain is publicly accessible.")
    if not infos: raise E(400, "DNS_FAILURE", "CyberRakshak couldn't reach this domain. Please verify that the domain is publicly accessible.")
    for i in infos:
        if not ipaddress.ip_address(i[4][0].split("%")[0]).is_global:
            raise E(400, "BLOCKED_TARGET", "This address resolves to a private or internal network and cannot be assessed.")
    return sorted({i[4][0] for i in infos})

# ---------- scanner ----------
UA = {"User-Agent": "CyberRakshak/3.0 (authorized security assessment)"}
def fetch(url, method="GET"):
    chain = []
    for _ in range(MAXR + 1):
        p = urlparse(url)
        if p.scheme not in ("http", "https") or not p.hostname or (p.port is not None and p.port not in (80,443)): raise E(400, "INVALID_REDIRECT", "The website redirected to an unsupported address or port.")
        # Resolve, validate every answer, then connect to one validated literal IP.
        # The HTTP Host header and TLS SNI/certificate check still use the original hostname.
        ips = guard(p.hostname); ip = ips[0]; port = p.port or (443 if p.scheme == "https" else 80)
        headers = dict(UA); headers["Host"] = p.hostname if p.port is None else f"{p.hostname}:{p.port}"
        path = p.path or "/"
        if p.query: path += "?" + p.query
        pool = None
        try:
            if p.scheme == "https":
                pool = urllib3.HTTPSConnectionPool(ip, port=port, timeout=urllib3.Timeout(connect=5, read=TO),
                    retries=False, cert_reqs="CERT_REQUIRED", server_hostname=p.hostname, assert_hostname=p.hostname)
            else:
                pool = urllib3.HTTPConnectionPool(ip, port=port, timeout=urllib3.Timeout(connect=5, read=TO), retries=False)
            raw = pool.request(method, path, headers=headers, redirect=False, retries=False, preload_content=False)
            status_code = raw.status; resp_headers = raw.headers
            body = raw.read(MAXB if method == "GET" else 0, decode_content=True) if method == "GET" else b""
            raw.close(); pool.close(); chain.append((url, status_code))
            r = SimpleNamespace(status_code=status_code, headers=resp_headers, raw=SimpleNamespace(headers=resp_headers),
                                is_redirect=status_code in (301,302,303,307,308), close=lambda: None)
            location = resp_headers.get("Location")
            if r.is_redirect and location: url = urljoin(url, location); continue
            return r, chain, body
        except urllib3.exceptions.SSLError as e:
            if pool: pool.close()
            raise requests.exceptions.SSLError(str(e)) from e
        except (urllib3.exceptions.HTTPError, OSError, TimeoutError) as e:
            if pool: pool.close()
            raise requests.exceptions.ConnectionError(str(e)) from e
    raise RuntimeError("Too many redirects (limit %d)" % MAXR)
MDN = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/"
OWASP = "https://owasp.org/www-project-secure-headers/"
TS, HD, CK, DN, IN, WC, SH = "Transport Security", "HTTP Security Headers", "Cookies", "DNS & Domain", "Information Disclosure", "Web Configuration", "Security Hygiene"

def s_resolve(x, add):
    x["ips"] = guard(x["host"])
    add(DN, "Domain resolution", "PASS", "HIGH", f"Domain resolves to {len(x['ips'])} public address(es)", "The domain must resolve to a public IP for visitors to reach it.", ", ".join(x["ips"][:6]), ref="https://owasp.org/www-project-web-security-testing-guide/")
def s_https(x, add):
    h = x["host"]; x["https"] = False; x["ssl_err"] = None; chain_s = lambda c: " -> ".join(f"{u} [{s}]" for u, s in c)
    try:
        r, ch, b = fetch(f"https://{h}/"); x.update(https=True, resp=r, body=b, chain=ch)
    except requests.exceptions.SSLError as e: x["ssl_err"] = str(e)[:200]
    except requests.RequestException as e: x["https_err"] = type(e).__name__
    why = "HTTPS encrypts traffic between visitors and the website, protecting logins and personal data."
    if x["https"]:
        fin = urlparse(x["chain"][-1][0]).scheme
        add(TS, "HTTPS availability", "PASS" if fin == "https" else "FAIL", "HIGH", "HTTPS is enabled" if fin == "https" else "Final destination does not use HTTPS", why, chain_s(x["chain"]), "Serve all pages over HTTPS.", "https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security")
    elif x.get("ssl_err"):
        add(TS, "HTTPS availability", "FAIL", "HIGH", "TLS connection failed certificate validation", why, x["ssl_err"], "Install a valid TLS certificate that matches the hostname.", "https://letsencrypt.org/getting-started/")
    else:
        add(TS, "HTTPS availability", "ERROR", "INFO", "HTTPS availability is inconclusive", "A failed network request does not prove that HTTPS is disabled or that the host is offline.", x.get("https_err", "Connection failure"), "Retry the assessment from an approved network location.", "https://letsencrypt.org/getting-started/")
    try:
        r, ch, b = fetch(f"http://{h}/")
        if not x["https"]: x.update(resp=r, body=b, chain=ch)
        good = urlparse(ch[-1][0]).scheme == "https" and len(ch) > 1
        add(TS, "HTTP to HTTPS redirect", "PASS" if good else "FAIL", "HIGH", "HTTP redirects to HTTPS" if good else "The website is accessible over HTTP without enforcing HTTPS",
            "Visitors who type http:// should be sent to the secure version automatically.", chain_s(ch), "Add a permanent (301) redirect from HTTP to HTTPS on the web server.", MDN + "Strict-Transport-Security")
    except requests.RequestException as e:
        add(TS, "HTTP to HTTPS redirect", "ERROR", "INFO", "HTTP redirect behavior is inconclusive", "A failed connection does not establish that plain HTTP is disabled.", type(e).__name__)
    if "resp" not in x: raise RuntimeError("The website could not be reached over HTTP or HTTPS.")
def s_tls(x, add):
    h = x["host"]
    if x.get("ssl_err"):
        add(TS, "Certificate validity", "FAIL", "CRITICAL", "TLS certificate failed validation", "Browsers warn visitors when a certificate is invalid, expired or mismatched.", x["ssl_err"], "Install a valid certificate issued by a trusted CA that matches the domain name.", "https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security"); return
    if not x["https"]: add(TS, "Certificate validity", "ERROR", "INFO", "Certificate check is inconclusive", "No TLS certificate was obtained; connection failure alone does not prove the site lacks TLS.", x.get("https_err", "No certificate observed"), "Retry from a network that can reach the service."); return
    pinned_ip = guard(h)[0]
    with socket.create_connection((pinned_ip, 443), TO) as s, ssl.create_default_context().wrap_socket(s, server_hostname=h) as t:
        cert, ver = t.getpeercert(), t.version()
    iss = dict(i[0] for i in cert.get("issuer", ())).get("organizationName", "unknown")
    add(TS, "Certificate validity & hostname match", "PASS", "CRITICAL", "Certificate is trusted and matches the hostname", "A trusted, matching certificate proves the server's identity.", f"Issuer: {iss}; Subject: {dict(i[0] for i in cert.get('subject', ())).get('commonName', '')}")
    d = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400); x["days"] = d
    st, sev = ("FAIL", "CRITICAL") if d < 0 else ("FAIL", "HIGH") if d <= 7 else ("WARN", "MEDIUM") if d <= 30 else ("PASS", "MEDIUM")
    add(TS, "Certificate expiry", st, sev, f"Certificate expires in {d} days" if d >= 0 else "Certificate has expired", "Expired certificates cause browser warnings and outages.", f"notAfter: {cert['notAfter']} ({d} days remaining)", "Renew the certificate and automate renewal (e.g. certbot).", "https://letsencrypt.org/docs/faq/")
    add(TS, "TLS protocol version", "PASS" if ver in ("TLSv1.2", "TLSv1.3") else "FAIL", "HIGH", f"Negotiated {ver}", "Old TLS versions have known weaknesses.", ver, "Allow only TLS 1.2 and TLS 1.3.", "https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security")
HDR = {
 "content-security-policy": ("Content-Security-Policy", "HIGH", "CSP protects against certain classes of XSS by controlling which resources a browser may load.", "Implement a restrictive CSP appropriate for the application and test it (Report-Only) before enforcing.", "Content-Security-Policy: default-src 'self'"),
 "strict-transport-security": ("Strict-Transport-Security", "HIGH", "HSTS tells browsers to use HTTPS for all future connections.", "Configure Strict-Transport-Security on the HTTPS response after verifying HTTPS works across the domain.", "Strict-Transport-Security: max-age=31536000; includeSubDomains"),
 "x-content-type-options": ("X-Content-Type-Options", "MEDIUM", "Stops browsers from guessing (sniffing) content types, which can enable script injection.", "Send X-Content-Type-Options: nosniff.", "X-Content-Type-Options: nosniff"),
 "x-frame-options": ("X-Frame-Options / frame-ancestors", "MEDIUM", "Prevents other sites from embedding your pages in frames (clickjacking).", "Send X-Frame-Options: DENY or a CSP frame-ancestors directive.", "X-Frame-Options: DENY"),
 "referrer-policy": ("Referrer-Policy", "LOW", "Controls how much URL information is shared with other sites.", "Send Referrer-Policy: strict-origin-when-cross-origin.", "Referrer-Policy: strict-origin-when-cross-origin"),
 "permissions-policy": ("Permissions-Policy", "LOW", "Restricts powerful browser features (camera, microphone, geolocation).", "Send a Permissions-Policy limiting unused features.", "Permissions-Policy: camera=(), microphone=(), geolocation=()"),
 "cross-origin-opener-policy": ("Cross-Origin-Opener-Policy", "LOW", "Isolates your pages from other windows to reduce cross-origin attacks.", "Send Cross-Origin-Opener-Policy: same-origin where compatible.", "Cross-Origin-Opener-Policy: same-origin"),
 "cross-origin-resource-policy": ("Cross-Origin-Resource-Policy", "LOW", "Stops other origins from loading your resources.", "Send Cross-Origin-Resource-Policy: same-origin where compatible.", "Cross-Origin-Resource-Policy: same-origin")}
def s_headers(x, add):
    H = x["resp"].headers; csp = H.get("content-security-policy", "")
    for k, (nm, sev, why, rec, ex_) in HDR.items():
        v = H.get(k); ref = OWASP if k == "x-frame-options" else MDN + k; ev = f"{k}: {v}" if v else f"{nm} header was not observed."; st, sm = "PASS", f"{nm} is present"
        if k == "x-frame-options" and "frame-ancestors" in csp: v = csp; ev = "CSP frame-ancestors directive observed."
        if not v: st, sm = ("FAIL" if sev != "LOW" else "WARN"), f"Missing {nm}"
        elif k == "content-security-policy" and re.search(r"unsafe-(inline|eval)", v): st, sm = "WARN", "CSP allows unsafe-inline/unsafe-eval"
        elif k == "strict-transport-security":
            m = re.search(r"max-age=(\d+)", v)
            if not m or int(m.group(1)) < 15552000: st, sm = "WARN", "HSTS max-age is shorter than 180 days"
        elif k == "x-content-type-options" and v.lower().strip() != "nosniff": st, sm = "FAIL", "X-Content-Type-Options has an unexpected value"
        add(HD, nm, st, sev, sm, why, ev, f"{rec} Example: {ex_}" if st != "PASS" else "", ref)
def s_cookies(x, add):
    cs = x["resp"].raw.headers.getlist("Set-Cookie") if hasattr(x["resp"].raw.headers, "getlist") else []
    if not cs: add(CK, "Cookie security", "PASS", "MEDIUM", "No cookies were set on the initial response", "Cookie attributes can only be assessed when cookies are observable.", "No Set-Cookie header observed"); return
    for c in cs[:5]:
        nm = c.split("=")[0].strip(); low = c.lower(); miss = [f for f, k in (("Secure", "secure"), ("HttpOnly", "httponly"), ("SameSite", "samesite")) if k not in low]
        sens = bool(re.search(r"sess|sid|token|auth|jwt|login", nm, re.I))
        add(CK, f"Cookie '{nm}'", "PASS" if not miss else ("FAIL" if sens else "WARN"), "MEDIUM" if sens else "LOW", "Cookie has Secure, HttpOnly and SameSite" if not miss else f"Cookie is missing: {', '.join(miss)}",
            "Secure keeps cookies off plain HTTP, HttpOnly hides them from scripts, SameSite limits cross-site sending.", f"Cookie name: {nm}; attributes observed: {low.split(';',1)[1].strip() if ';' in low else 'none'}", "Set Secure; HttpOnly; SameSite=Lax (or Strict) on session cookies." if miss else "", MDN + "Set-Cookie")
def s_server(x, add):
    H = x["resp"].headers; ex_ = {k: H[k] for k in ("server", "x-powered-by") if k in H}; ver = {k: v for k, v in ex_.items() if re.search(r"\d", v)}
    add(IN, "Server information disclosure", "WARN" if ver else "PASS", "LOW", "Server technology information is exposed" if ver else "No detailed server version information exposed",
        "Version details help attackers look for known flaws. Disclosure alone does not mean the site is vulnerable.", "; ".join(f"{k}: {v}" for k, v in ex_.items()) or "Server/X-Powered-By not detailed", "Hide version numbers (e.g. ServerTokens Prod in Apache, server_tokens off in Nginx)." if ver else "", OWASP)
def look(name, t):
    try: return [r.to_text() for r in dns.resolver.Resolver().resolve(name, t, lifetime=5)]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN): return []
def s_dns(x, add):
    h = x["host"]; base = h if look(h, "TXT") else ".".join(h.split(".")[-2:]); ns, caa = look(base, "NS") or look(".".join(h.split(".")[-2:]), "NS"), look(base, "CAA") or look(".".join(h.split(".")[-2:]), "CAA"); txt = look(base, "TXT"); spf = [t for t in txt if "v=spf1" in t]; dm = [t for t in look("_dmarc." + base, "TXT") if "v=DMARC1" in t]
    add(DN, "DNS address records", "PASS", "LOW", "A/AAAA records found" + (" (IPv6 available)" if look(h, "AAAA") else ""), "Address records map the domain to servers.", ", ".join(x["ips"][:6]))
    add(DN, "Name servers", "PASS" if len(ns) >= 2 else "WARN", "LOW", f"{len(ns)} name server(s) found" if ns else "NS records not found at this name", "Two or more name servers keep the domain reachable if one fails.", ", ".join(ns[:4]) or "None observed", "Use at least two name servers." if len(ns) < 2 else "", "https://www.icann.org/resources/pages/dns-2017-06-02-en")
    add(DN, "SPF record", "PASS" if spf else "WARN", "MEDIUM", "SPF record detected" if spf else "SPF record was not detected", "SPF lists servers allowed to send email for the domain, reducing spoofing.", spf[0][:160] if spf else f"No v=spf1 TXT at {base}", "" if spf else "Publish an SPF TXT record, e.g. v=spf1 include:_spf.yourmailprovider.com -all", "https://www.rfc-editor.org/rfc/rfc7208")
    add(DN, "DMARC record", "PASS" if dm else "WARN", "MEDIUM", "DMARC record detected" if dm else "DMARC record was not detected", "DMARC tells receivers how to handle email that fails SPF/DKIM checks.", dm[0][:160] if dm else f"No DMARC TXT at _dmarc.{base}", "" if dm else "Publish a DMARC record, e.g. _dmarc TXT: v=DMARC1; p=quarantine; rua=mailto:you@yourdomain", "https://www.rfc-editor.org/rfc/rfc7489")
    add(DN, "CAA record", "PASS" if caa else "WARN", "LOW", "CAA record detected" if caa else "CAA record was not detected", "CAA limits which certificate authorities may issue certificates for the domain.", ", ".join(caa[:3]) or "None observed", "" if caa else "Add a CAA record naming your CA, e.g. 0 issue \"letsencrypt.org\"", "https://www.rfc-editor.org/rfc/rfc8659")
    selectors = ("default", "google", "selector1", "selector2", "s1", "s2")
    dkim = [(sel, look(f"{sel}._domainkey.{base}", "TXT")) for sel in selectors]
    found = [(sel, records[0]) for sel, records in dkim if records]
    if found:
        add(DN, "DKIM known-selector lookup", "PASS", "INFO", "A DKIM record was observed for a common selector", "DKIM selectors are provider-specific; this passive check only tests a small set of common names.", "; ".join(f"{sel}: {val[:120]}" for sel, val in found[:3]), ref="https://www.rfc-editor.org/rfc/rfc6376")
    else:
        add(DN, "DKIM known-selector lookup", "ERROR", "INFO", "DKIM could not be verified with the tested selectors", "No record was observed for the common selectors checked. A different selector may be configured, so this is not evidence that DKIM is absent.", "Selectors checked: " + ", ".join(selectors), "Verify DKIM with the selectors configured by your mail provider.", "https://www.rfc-editor.org/rfc/rfc6376")
def s_config(x, add):
    r = x["resp"]; code = r.status_code
    add(WC, "HTTP response status", "PASS" if code < 400 else "WARN", "LOW", f"Final response status {code}", "A healthy site normally answers with 2xx/3xx.", f"Status {code}; redirect chain length {len(x['chain'])}")
    try:
        o, _, _ = fetch(x["chain"][-1][0], "OPTIONS"); al = o.headers.get("Allow", ""); risky = [m for m in ("TRACE", "PUT", "DELETE", "CONNECT") if m in al.upper()]
        add(WC, "HTTP methods", "WARN" if risky else "PASS", "MEDIUM", f"Risky methods advertised: {', '.join(risky)}" if risky else "No risky HTTP methods advertised", "Unneeded methods increase the attack surface.", f"Allow: {al}" if al else "No Allow header returned (safe OPTIONS probe)", "Disable TRACE/PUT/DELETE unless required." if risky else "", MDN + "Allow")
    except requests.RequestException as e: add(WC, "HTTP methods", "ERROR", "INFO", "The check could not be completed.", evidence=type(e).__name__)
def s_files(x, add):
    base = x["chain"][-1][0]; base = f"{urlparse(base).scheme}://{x['host']}"
    for path, nm, absent_st, sev, why, rec, ref in (("/robots.txt", "robots.txt", "PASS", "INFO", "robots.txt guides crawlers but is NOT an access-control mechanism; never list secrets in it.", "", MDN.replace("/Headers/", "/") if False else "https://developer.mozilla.org/en-US/docs/Glossary/Robots.txt"),
        ("/.well-known/security.txt", "security.txt", "WARN", "LOW", "security.txt is a standard way to publish vulnerability-reporting contact details.", "Publish /.well-known/security.txt with a Contact field.", "https://www.rfc-editor.org/rfc/rfc9116")):
        r, ch, b = fetch(base + path); found = r.status_code == 200 and not b.lstrip()[:15].lower().startswith((b"<!doctype", b"<html"))
        add(SH, nm, "PASS" if found else absent_st, sev, f"{nm} is present" if found else f"{nm} was not found", why, f"GET {path} -> {r.status_code}", "" if found else rec, ref)
def s_tech(x, add):
    H, b, t = x["resp"].headers, x["body"].decode("utf-8", "ignore"), set()
    for k in ("server", "x-powered-by", "x-generator"):
        if H.get(k): t.add(H[k].split()[0])
    m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', b, re.I)
    if m: t.add(m.group(1)[:40])
    if "cf-ray" in H: t.add("Cloudflare")
    if "/_next/" in b: t.add("Next.js (possible)")
    if "wp-content" in b: t.add("WordPress (possible)")
    add(IN, "Detected technology", "PASS", "INFO", ("Possible technology detected: " + ", ".join(sorted(t))) if t else "No technology clues observed", "Technology hints are passive guesses from headers and HTML and may be inaccurate.", ", ".join(sorted(t)) or "None", ref="https://owasp.org/www-project-web-security-testing-guide/")
STEPS = [("Resolving domain", DN, s_resolve), ("Checking HTTPS and redirects", TS, s_https), ("Checking TLS certificate", TS, s_tls), ("Analyzing security headers", HD, s_headers), ("Checking cookies", CK, s_cookies),
         ("Checking server information", IN, s_server), ("Checking DNS and email records", DN, s_dns), ("Checking web configuration", WC, s_config), ("Checking robots.txt and security.txt", SH, s_files), ("Detecting technology", IN, s_tech)]

# ---------- risk engine ----------
# Each applicable check has a weight by the severity it carries if it fails. FAIL costs the full weight, WARN half, PASS none.
# ERROR (check could not run) is excluded from both penalty and total. Score = 100 * (1 - penalty / total_possible).
W = {"INFO": 0, "LOW": 2, "MEDIUM": 5, "HIGH": 10, "CRITICAL": 20}
TH = [(int(os.getenv("T_LOW", 85)), "LOW"), (int(os.getenv("T_MOD", 65)), "MODERATE"), (int(os.getenv("T_HIGH", 45)), "HIGH")]
def pct(cs):
    tot = sum(W[c["severity"]] for c in cs if c["status"] != "ERROR"); pen = sum(W[c["severity"]] * (1 if c["status"] == "FAIL" else .5 if c["status"] == "WARN" else 0) for c in cs)
    return None if tot == 0 else round(100 * (1 - pen / tot))
def label(s): return "Excellent" if s >= 90 else "Good" if s >= 75 else "Needs Attention" if s >= 60 else "Poor" if s >= 40 else "Critical"
def summ(cs):
    s = pct(cs); risk = next((r for t, r in TH if s is not None and s >= t), "CRITICAL" if s is not None else "UNAVAILABLE"); n = lambda st: sum(c["status"] == st for c in cs)
    considered = sum(c["status"] != "ERROR" for c in cs)
    return dict(overall_score=s, risk_level=risk, total_checks=len(cs), passed_checks=n("PASS"), warning_checks=n("WARN"), failed_checks=n("FAIL"),
                inconclusive_checks=n("ERROR"), unassessed_checks=0, coverage_percent=round(100 * considered / len(cs)) if cs else 0,
                critical_count=sum(c["status"] == "FAIL" and c["severity"] == "CRITICAL" for c in cs), high_count=sum(c["status"] == "FAIL" and c["severity"] == "HIGH" for c in cs))
def cats(cs):
    o = {}
    for c in cs: o.setdefault(c["category"], []).append(c)
    return [dict(category=k, score=pct(v), passed=sum(c["status"] == "PASS" for c in v), warnings=sum(c["status"] == "WARN" for c in v), failed=sum(c["status"] == "FAIL" for c in v)) for k, v in o.items()]

def run_scan(sid, host):
    if q("select status from scans where id=?", (sid,), True) in (None, {"status": "CANCELLED"}):
        SCAN_CANCELS.pop(sid, None); return
    row = q("select t.target_type from scans s join targets t on t.id=s.target_id where s.id=?", (sid,), True)
    target_type = (row or {}).get("target_type", "WEBSITE")
    started = time.monotonic()
    q("update scans set status='RUNNING',started_at=?,current_check='Preparing assessment' where id=?", (now(), sid)); out = []; x = {"host": host}; cur = {"cat": "", "t": time.time()}
    def add(cat, name, st, sev, sm, why="", ev="", rec="", ref=""):
        out.append(dict(category=cat, name=name, status=st, severity=sev, summary=sm, description=why, evidence=ev, recommendation=rec, reference_url=ref, duration_ms=int((time.time() - cur["t"]) * 1000), finding_id="CR-"+hashlib.sha256((target_type+host+name).encode()).hexdigest()[:16].upper(), verification_status="Confirmed observation" if st in ("PASS","WARN","FAIL") else "Inconclusive", confidence="High" if st in ("PASS","WARN","FAIL") else "Low", affected_service="Web application" if target_type=="WEBSITE" else "Host", impact=why, assessed_at=now())); cur["t"] = time.time()
    try:
        if target_type == "IP":
            q("update scans set current_check='Checking approved TCP endpoints',progress=10 where id=?", (sid,))
            result = NS.assess(host)
            out.extend(result["checks"])
            duration_ms = result["duration_ms"]
        else:
            for i, (lab, cat, fn) in enumerate(STEPS):
                if SCAN_CANCELS.get(sid) and SCAN_CANCELS[sid].is_set():
                    q("update scans set status='CANCELLED',current_check='Cancelled',completed_at=? where id=?", (now(), sid)); return
                q("update scans set current_check=?,progress=? where id=?", (lab, int(i / len(STEPS) * 100), sid)); cur["t"] = time.time()
                try: fn(x, add)
                except Exception as e:
                    if i < 2 and "resp" not in x and not isinstance(e, E): raise
                    add(cat, lab, "ERROR", "INFO", "The check could not be completed.", evidence=(e.msg if isinstance(e, E) else type(e).__name__ + ": " + str(e))[:200])
            duration_ms = round((time.monotonic() - started) * 1000)
        if SCAN_CANCELS.get(sid) and SCAN_CANCELS[sid].is_set():
            q("update scans set status='CANCELLED',current_check='Cancelled',completed_at=?,duration_ms=? where id=?", (now(), round((time.monotonic()-started)*1000), sid)); SCAN_CANCELS.pop(sid, None); return
        c = db()
        try:
            for k in out: c.execute("insert into checks(scan_id,category,name,status,severity,summary,description,evidence,recommendation,reference_url,duration_ms,finding_id,verification_status,confidence,affected_service,impact,assessed_at) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (sid, *[k.get(f) for f in ("category", "name", "status", "severity", "summary", "description", "evidence", "recommendation", "reference_url", "duration_ms", "finding_id", "verification_status", "confidence", "affected_service", "impact", "assessed_at")]))
            s = summ(out); final_status = "PARTIALLY_COMPLETED" if s["inconclusive_checks"] else "COMPLETED"
            c.execute("update scans set status=?,progress=100,current_check='Done',completed_at=?,duration_ms=?,overall_score=?,risk_level=?,total_checks=?,passed_checks=?,warning_checks=?,failed_checks=?,critical_count=?,high_count=?,inconclusive_checks=?,unassessed_checks=?,coverage_percent=? where id=?", (final_status, now(), duration_ms, s["overall_score"], s["risk_level"], s["total_checks"], s["passed_checks"], s["warning_checks"], s["failed_checks"], s["critical_count"], s["high_count"], s["inconclusive_checks"], s["unassessed_checks"], s["coverage_percent"], sid)); c.commit()
        finally: c.close()
        uid = q("select user_id from scans where id=?", (sid,), True)["user_id"]; audit(uid, "SCAN_COMPLETED"); make_report(sid, uid); log.info("scan %s completed", sid)
        M.track("scan_completed", "scan", risk_level=s["risk_level"], score_band=M.score_band(s["overall_score"]) if s["overall_score"] is not None else "unavailable", check_count=s["total_checks"])
        notify(uid, "scan", "Assessment completed", f"{host}: {s['overall_score'] if s['overall_score'] is not None else 'score unavailable'}/100 ({s['risk_level']})", f"#/scan/{sid}"); SCAN_CANCELS.pop(sid, None)
    except Exception as e:
        msg = e.msg if isinstance(e, E) else "CyberRakshak couldn't reach this website. Please verify that the domain is publicly accessible."
        q("update scans set status='FAILED',error_message=?,completed_at=? where id=?", (msg, now(), sid)); SCAN_CANCELS.pop(sid, None); log.warning("scan %s failed: %s", sid, type(e).__name__)
        M.track("scan_failed", "scan")
        row = q("select user_id from scans where id=?", (sid,), True)
        if row: notify(row["user_id"], "scan", "Assessment failed", f"{host}: {msg}", "#/scan")

# ---------- scans API ----------
class ScanIn(BaseModel):
    domain: str | None = Field(default=None, max_length=300)
    target: str | None = Field(default=None, max_length=300)
    target_type: str = Field(default="AUTO", max_length=16)
    authorized: bool = False

def own(sid, u):
    s = q("select s.*,t.domain,t.target_type from scans s join targets t on t.id=s.target_id where s.id=? and s.user_id=?", (sid, u["id"]), True)
    if not s: raise E(404, "NOT_FOUND", "Assessment not found.")
    return s

@app.post("/api/scans")
def new_scan(b: ScanIn, bg: BackgroundTasks, request: Request, u=Depends(me)):
    if not b.authorized: raise E(400, "AUTHORIZATION_REQUIRED", "Confirm that you own or are authorized to assess this target.")
    rate("scan_user", u["id"], "You're starting assessments too quickly. Please wait a moment and try again."); rate("scan_ip", client_ip(request))
    raw = (b.target or b.domain or "").strip()
    if not raw: raise E(422, "INVALID_TARGET", "Enter a website domain or one IPv4/IPv6 address.")
    mode = b.target_type.strip().upper()
    if mode not in ("AUTO", "WEBSITE", "IP"): raise E(422, "INVALID_TARGET_TYPE", "Choose Auto Detect, Website Scan, or IP Address Scan.")
    try: parsed_ip = ipaddress.ip_address(raw.strip("[]"))
    except ValueError: parsed_ip = None
    target_type = "IP" if mode == "IP" or (mode == "AUTO" and parsed_ip) else "WEBSITE"
    if target_type == "IP":
        try: host, _ = NS.validate_ip(raw)
        except ValueError as e: raise E(400, "BLOCKED_TARGET" if "globally routable" in str(e) else "INVALID_IP", str(e))
    else:
        if parsed_ip: raise E(400, "INVALID_DOMAIN", "Website Scan expects a domain name. Choose IP Address Scan for an IP target.")
        host = norm(raw); guard(host)
    if q("select count(*) n from scans where user_id=? and created_at>?", (u["id"], datetime.fromtimestamp(time.time() - 3600, timezone.utc).isoformat(timespec="seconds")), True)["n"] >= RATE:
        raise E(429, "RATE_LIMITED", f"Limit of {RATE} assessments per hour reached. Try again later.")
    t = q("select id from targets where user_id=? and domain=?", (u["id"], host), True)
    tid = t["id"] if t else ex("insert into targets(user_id,domain,target_type,created_at) values(?,?,?,?)", (u["id"], host, target_type, now()))
    sid = ex("insert into scans(target_id,user_id,status,authorization_confirmed,authorization_timestamp,created_at) values(?,?,'QUEUED',1,?,?)", (tid, u["id"], now(), now()))
    audit(u["id"], "SCAN_STARTED"); M.track("scan_started", "scan"); log.info("scan %s started (%s)", sid, target_type); SCAN_CANCELS[sid] = threading.Event(); bg.add_task(run_scan, sid, host)
    return ok({"id": sid, "target_type": target_type})
@app.get("/api/scans")
def scans(domain: str = None, u=Depends(me)):
    return ok(q("select s.id,t.domain,t.target_type,s.status,s.overall_score,s.risk_level,s.created_at,s.completed_at from scans s join targets t on t.id=s.target_id where s.user_id=?" + (" and t.domain=?" if domain else "") + " order by s.id desc limit 200", (u["id"],) + ((domain,) if domain else ())))
@app.get("/api/scans/{sid}/status")
def sstatus(sid: int, u=Depends(me)): s = own(sid, u); return ok({k: s[k] for k in ("status", "progress", "current_check", "error_message")})
@app.post("/api/scans/{sid}/cancel")
def cancel_scan(sid: int, u=Depends(me)):
    s = own(sid, u)
    if s["status"] not in ("QUEUED", "VALIDATING", "RUNNING"):
        return ok({"status": s["status"]})
    event = SCAN_CANCELS.get(sid)
    if event: event.set()
    if s["status"] == "QUEUED": q("update scans set status='CANCELLED',completed_at=?,current_check='Cancelled' where id=?", (now(), sid))
    audit(u["id"], "SCAN_CANCELLED")
    return ok({"status": "CANCELLED" if s["status"] == "QUEUED" else "CANCELLING"})
@app.get("/api/scans/{sid}")
def scan(sid: int, u=Depends(me)):
    s = own(sid, u); cs = q("select * from checks where scan_id=? order by id", (sid,)); prev = q("select overall_score from scans where target_id=? and status in ('COMPLETED','PARTIALLY_COMPLETED') and id<? order by id desc limit 1", (s["target_id"], sid), True)
    s.update(checks=cs, categories=cats(cs), previous_score=prev["overall_score"] if prev else None, label=label(s["overall_score"]) if s["overall_score"] is not None else None); return ok(s)
@app.delete("/api/scans/{sid}")
def dscan(sid: int, u=Depends(me)):
    own(sid, u)
    for r in q("select file_path from reports where scan_id=?", (sid,)):
        try: os.remove(r["file_path"])
        except OSError: pass
    ex("delete from scans where id=?", (sid,)); return ok()
@app.get("/api/targets")
def targets(u=Depends(me)):
    return ok(q("select t.id,t.domain,t.target_type,t.created_at,(select max(created_at) from scans where target_id=t.id) last_scanned,(select overall_score from scans where target_id=t.id and status in ('COMPLETED','PARTIALLY_COMPLETED') order by id desc limit 1) score,(select count(*) from scans where target_id=t.id) scan_count from targets t where t.user_id=? order by t.id desc", (u["id"],)))
@app.delete("/api/targets/{tid}")
def dtarget(tid: int, u=Depends(me)):
    if not q("select 1 from targets where id=? and user_id=?", (tid, u["id"]), True): raise E(404, "NOT_FOUND", "Target not found.")
    for r in q("select file_path from reports where scan_id in (select id from scans where target_id=?)", (tid,)):
        try: os.remove(r["file_path"])
        except OSError: pass
    ex("delete from targets where id=?", (tid,)); return ok()
@app.get("/api/dashboard")
def dash(u=Depends(me)):
    done = q("select s.id,t.domain,s.overall_score,s.risk_level,s.created_at,s.status,s.critical_count,s.high_count from scans s join targets t on t.id=s.target_id where s.user_id=? order by s.id desc", (u["id"],))
    comp = [d for d in done if d["status"] in ("COMPLETED", "PARTIALLY_COMPLETED")]; last = comp[0] if comp else None
    cat = cats(q("select * from checks where scan_id=?", (last["id"],))) if last else []
    return ok({"total_scans": len(done), "latest": last, "previous_score": comp[1]["overall_score"] if len(comp) > 1 and comp[1]["domain"] == last["domain"] else None, "recent": done[:6], "trend": [{"date": d["created_at"], "score": d["overall_score"], "domain": d["domain"]} for d in reversed([x for x in comp if x["overall_score"] is not None][:20]) ], "categories": cat})

# ---------- PDF reports ----------
def make_report(sid, uid):
    from reportlab.lib.pagesizes import A4; from reportlab.lib import colors; from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
    s = q("select s.*,t.domain,t.target_type from scans s join targets t on t.id=s.target_id where s.id=?", (sid,), True); cs = q("select * from checks where scan_id=? order by id", (sid,))
    rid = secrets.token_hex(8); path = os.path.join(RPT, f"{rid}.pdf"); ss = getSampleStyleSheet(); e = html.escape
    H1 = ParagraphStyle("h1", parent=ss["Heading1"], textColor=colors.HexColor("#0b1b34")); B = ParagraphStyle("b", parent=ss["BodyText"], leading=14); SM = ParagraphStyle("sm", parent=B, fontSize=8.5, leading=11, textColor=colors.HexColor("#334155"))
    col = {"CRITICAL": "#b91c1c", "HIGH": "#c2410c", "MEDIUM": "#b45309", "LOW": "#1d4ed8", "INFO": "#475569"}; P = lambda t, st=B: Paragraph(t, st)
    score_label = f"{s['overall_score']}/100 ({label(s['overall_score'])})" if s["overall_score"] is not None else "Unavailable (no weighted checks could be scored)"
    target_kind = s.get("target_type", "WEBSITE")
    f = [Spacer(1, 120), P("CYBERRAKSHAK", ParagraphStyle("c", parent=H1, fontSize=34)), P("Security Assessment Report", ss["Heading2"]), Spacer(1, 30),
         P(f"<b>Target:</b> {e(s['domain'])}"), P(f"<b>Assessment date:</b> {e((s['completed_at'] or now())[:10])}"), P(f"<b>Overall score:</b> {score_label}"), P(f"<b>Risk level:</b> {e(s['risk_level'] or 'UNAVAILABLE')}"), PageBreak()]
    bad_ = [c for c in cs if c["status"] in ("FAIL", "WARN")]
    f += [P("Executive Summary", H1), P(f"CyberRakshak performed a bounded {e(target_kind.lower())} assessment of <b>{e(s['domain'])}</b> using {s['total_checks']} checks. {s['passed_checks']} passed, {s['warning_checks']} produced warnings, {s['failed_checks']} failed, and {s.get('inconclusive_checks', 0)} were inconclusive. " + (f"{len(bad_)} area(s) need attention, led by: {e(', '.join(c['name'] for c in sorted(bad_, key=lambda c: -W.get(c['severity'], 0))[:3]))}." if bad_ else "No adverse observations were returned by the checks performed.")),
          Spacer(1, 8), P("Assessment Scope", H1), P(f"Target: {e(s['domain'])}<br/>Assessment type: {e(target_kind)}<br/>Authorization confirmed: {'Yes' if s['authorization_confirmed'] else 'No'}<br/>Authorization timestamp: {e(s['authorization_timestamp'])}<br/>Scan started: {e(s['started_at'] or '')}<br/>Duration: {s.get('duration_ms') or 'Unknown'} ms<br/>Coverage: {s.get('coverage_percent') if s.get('coverage_percent') is not None else 'Unknown'}%<br/>Scan status: {e(s['status'])}"),
          Spacer(1, 8), P("Score Summary", H1)]
    t = Table([["Overall score", "Risk", "Passed", "Warnings", "Failed", "Inconclusive"], [f"{s['overall_score']}/100" if s["overall_score"] is not None else "Unavailable", s["risk_level"], s["passed_checks"], s["warning_checks"], s["failed_checks"], s.get("inconclusive_checks", 0)]], hAlign="LEFT"); t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0b1b34")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("GRID", (0, 0), (-1, -1), .5, colors.grey), ("PADDING", (0, 0), (-1, -1), 6)])); f += [t, Spacer(1, 8), P("Category Summary", H1)]
    t = Table([["Category", "Score", "Passed", "Warnings", "Failed"]] + [[c["category"], f"{c['score']}%" if c["score"] is not None else "N/A", c["passed"], c["warnings"], c["failed"]] for c in cats(cs)], hAlign="LEFT"); t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0b1b34")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("GRID", (0, 0), (-1, -1), .5, colors.grey), ("PADDING", (0, 0), (-1, -1), 5)])); f += [t, PageBreak(), P("Findings", H1)]
    for c in sorted(cs, key=lambda c: ({"FAIL": 0, "WARN": 1, "ERROR": 2, "PASS": 3}[c["status"]], -W[c["severity"]])):
        f += [P(f"<font color='{col[c['severity']]}'><b>[{c['status']} / {c['severity']}]</b></font> <b>{e(c['name'])}</b> - {e(c['summary'])}"), P(f"<b>Why it matters:</b> {e(c['description'] or '-')}<br/><b>Evidence:</b> {e(c['evidence'] or '-')}" + (f"<br/><b>Recommendation:</b> {e(c['recommendation'])}" if c["recommendation"] else "") + (f"<br/><b>Reference:</b> {e(c['reference_url'])}" if c["reference_url"] else ""), SM), Spacer(1, 7)]
    f += [P("Remediation Priority", H1)]
    for i, c in enumerate(sorted(bad_, key=lambda c: -W[c["severity"]])[:9], 1): f.append(P(f"Priority {1 if i <= 3 else 2 if i <= 6 else 3}: {e(c['name'])} ({c['severity']})"))
    if not bad_: f.append(P("No remediation required for the checks performed."))
    f += [PageBreak(), P("Technical Appendix", H1)] + [P(f"{e(c['category'])} / {e(c['name'])}: {c['status']} ({c['duration_ms']} ms)<br/>{e(c['evidence'] or '-')}", SM) for c in cs]
    f += [Spacer(1, 14), P("<b>Disclaimer:</b> This automated assessment evaluates only the checks performed by CyberRakshak during the stated assessment period. A clean result does not guarantee that the target is completely secure. Only authorized systems should be assessed.", SM)]
    def foot(cv, d): cv.setFont("Helvetica", 8); cv.drawString(40, 25, f"CyberRakshak - {s['domain']} - Page {d.page}")
    SimpleDocTemplate(path, pagesize=A4, leftMargin=40, rightMargin=40, topMargin=45, bottomMargin=45, title=f"CyberRakshak report {s['domain']}").build(f, onFirstPage=foot, onLaterPages=foot)
    for r in q("select file_path from reports where scan_id=?", (sid,)):
        try: os.remove(r["file_path"])
        except OSError: pass
    ex("delete from reports where scan_id=?", (sid,)); audit(uid, "REPORT_GENERATED")
    return ex("insert into reports(scan_id,user_id,file_path,generated_at,report_type) values(?,?,?,?,'PDF')", (sid, uid, path, now()))
@app.post("/api/scans/{sid}/report")
def regen(sid: int, u=Depends(me)):
    s = own(sid, u)
    if s["status"] not in ("COMPLETED", "PARTIALLY_COMPLETED"): raise E(400, "NOT_READY", "The assessment has not completed yet.")
    return ok({"id": make_report(sid, u["id"])})
@app.get("/api/reports")
def reports(u=Depends(me)):
    return ok(q("select r.id,r.scan_id,r.generated_at,t.domain,s.overall_score,s.risk_level,s.status from reports r join scans s on s.id=r.scan_id join targets t on t.id=s.target_id where r.user_id=? order by r.id desc", (u["id"],)))
def myrep(rid, u):
    r = q("select r.*,t.domain,s.completed_at from reports r join scans s on s.id=r.scan_id join targets t on t.id=s.target_id where r.id=? and r.user_id=?", (rid, u["id"]), True)
    if not r: raise E(404, "NOT_FOUND", "Report not found.")
    return r
@app.get("/api/reports/{rid}")
def rep(rid: int, u=Depends(me)): r = myrep(rid, u); r.pop("file_path"); return ok(r)
@app.get("/api/reports/{rid}/download")
def dl(rid: int, u=Depends(me)):
    r = myrep(rid, u)
    if not os.path.exists(r["file_path"]): raise E(404, "FILE_MISSING", "The report file is missing. Use Generate Report on the assessment page.")
    audit(u["id"], "REPORT_DOWNLOADED"); M.track("report_downloaded"); return FileResponse(r["file_path"], media_type="application/pdf", filename=f"CyberRakshak-{r['domain'].replace('.', '-')}-{r['completed_at'][:10]}.pdf")
@app.delete("/api/reports/{rid}")
def drep(rid: int, u=Depends(me)):
    r = myrep(rid, u)
    try: os.remove(r["file_path"])
    except OSError: pass
    ex("delete from reports where id=?", (rid,)); return ok()

# ---------- demo mode (clearly labelled sample data, never stored) ----------
@app.get("/api/demo")
def demo():
    d = lambda c, n, st, sv, sm, why="", ev="", rec="": dict(category=c, name=n, status=st, severity=sv, summary=sm, description=why, evidence=ev, recommendation=rec, reference_url=OWASP, duration_ms=40)
    cs = [d(TS, "HTTPS availability", "PASS", "HIGH", "HTTPS is enabled", "HTTPS encrypts traffic.", "https://demo.example/ [200]"), d(TS, "Certificate expiry", "PASS", "MEDIUM", "Certificate expires in 61 days", "Expired certificates cause outages.", "notAfter: demo"),
          d(HD, "Content-Security-Policy", "FAIL", "HIGH", "Missing Content-Security-Policy", "CSP controls which resources a browser may load.", "Header was not observed.", "Implement a restrictive CSP and test before enforcing."),
          d(HD, "Strict-Transport-Security", "WARN", "HIGH", "HSTS max-age is shorter than 180 days", "HSTS tells browsers to use HTTPS.", "max-age=3600", "Increase max-age to 31536000."),
          d(HD, "X-Content-Type-Options", "PASS", "MEDIUM", "X-Content-Type-Options is present", "Stops MIME sniffing.", "nosniff"), d(CK, "Cookie 'session'", "FAIL", "MEDIUM", "Cookie is missing: HttpOnly", "HttpOnly hides cookies from scripts.", "session=...; Secure", "Add HttpOnly."),
          d(DN, "DMARC record", "WARN", "MEDIUM", "DMARC record was not detected", "DMARC protects against email spoofing.", "No DMARC TXT", "Publish a DMARC record."), d(DN, "Domain resolution", "PASS", "HIGH", "Domain resolves", "", "203.0.113.10"),
          d(IN, "Server information disclosure", "WARN", "LOW", "Server technology information is exposed", "Version details help attackers.", "Server: nginx/1.18.0", "Hide version numbers."), d(SH, "security.txt", "WARN", "LOW", "security.txt was not found", "", "GET /.well-known/security.txt -> 404", "Publish security.txt.")]
    s = summ(cs); s.update(id=0, demo=True, domain="demo.example (DEMO DATA)", status="COMPLETED", created_at=now(), completed_at=now(), checks=cs, categories=cats(cs), previous_score=None, label=label(s["overall_score"])); return ok(s)



# ---------- public config, health, telemetry ----------
@app.get("/api/health")
def health(): return ok({"status": "ok"})


@app.get("/api/config")
def public_config(): return ok(C.public_config())


class EventIn(BaseModel):
    name: str = Field(max_length=40)
    route: str = Field(default="", max_length=40)


@app.post("/api/events")
def client_event(b: EventIn, request: Request):
    rate("telemetry_ip", client_ip(request))
    if b.name in M.CLIENT_EVENTS and b.route in M.ROUTES:
        M.track(b.name, b.route)
    return ok()


class ClientError(BaseModel):
    kind: str = Field(default="error", max_length=20)
    message: str = Field(default="", max_length=1000)
    stack: str = Field(default="", max_length=4000)
    route: str = Field(default="", max_length=40)
    status: int | None = None
    api_path: str = Field(default="", max_length=120)


@app.post("/api/client-errors")
def client_error(b: ClientError, request: Request):
    rate("telemetry_ip", client_ip(request))
    src = "api" if b.kind == "api" else "frontend"
    M.record_error(src, request_id=request.state.request_id, method=None, path=(b.api_path or b.route)[:120], status=b.status,
                   error_type=b.kind if b.kind in ("error", "unhandledrejection", "api", "network") else "error", message=b.message, stack=b.stack)
    return ok()


# ---------- static SPA + custom 404 ----------
app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/favicon.ico", include_in_schema=False)
def favicon(): return Response(status_code=204)


@app.api_route("/{full_path:path}", methods=["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH"], include_in_schema=False)
def spa(full_path: str, request: Request):
    if full_path.startswith("api/") or full_path == "api":
        raise E(404, "NOT_FOUND", "That API endpoint doesn't exist.")
    if request.method not in ("GET", "HEAD"):
        raise E(405, "METHOD_NOT_ALLOWED", "That method isn't allowed here.")
    # "/" serves the app; any other server path is unknown: serve the same app shell with HTTP 404 so the SPA renders the branded 404 page.
    return FileResponse(os.path.join(STATIC, "index.html"), status_code=200 if full_path == "" else 404, headers={"Cache-Control": "no-cache"})
