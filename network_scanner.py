"""Bounded, non-intrusive single-host IP assessment.

Only globally routable single IP addresses are accepted by the public service.
Private lab targets require a separately deployed, administrator-scoped worker.
This module performs TCP connect checks only; it does not fingerprint versions,
authenticate, exploit, enumerate, or alter remote systems.
"""
from __future__ import annotations

import concurrent.futures
import ipaddress
import socket
import ssl
import time
from datetime import datetime, timezone

import requests
import dns.resolver

from config import TO, MAXB

PORTS = (22, 25, 53, 80, 443, 587, 8080, 8443)
PORT_NAMES = {22: "SSH", 25: "SMTP", 53: "DNS", 80: "HTTP", 443: "HTTPS", 587: "SMTP submission", 8080: "HTTP alternate", 8443: "HTTPS alternate"}
CONNECT_TIMEOUT = min(max(float(TO), 0.5), 1.5)
UA = {"User-Agent": "CyberRakshak/3.0 (authorized single-host assessment)"}


def validate_ip(raw: str) -> tuple[str, ipaddress._BaseAddress]:
    try:
        addr = ipaddress.ip_address(raw.strip().strip("[]"))
    except ValueError:
        raise ValueError("Enter one valid IPv4 or IPv6 address.")
    if not addr.is_global:
        raise ValueError("The public scanner only accepts globally routable IP addresses. Use an isolated, administrator-scoped lab scanner for private addresses.")
    return str(addr), addr


def _connect(host: str, port: int):
    started = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=CONNECT_TIMEOUT):
            return port, "OPEN", round((time.monotonic() - started) * 1000)
    except (OSError, TimeoutError):
        return port, "NO_RESPONSE", round((time.monotonic() - started) * 1000)


def assess(raw: str) -> dict:
    target, addr = validate_ip(raw)
    started = time.monotonic()
    ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
    checks = []

    def add(category, name, status, severity, summary, description, evidence, recommendation="", ref="", service=""):
        checks.append({"category": category, "name": name, "status": status, "severity": severity,
                       "summary": summary, "description": description, "evidence": evidence,
                       "recommendation": recommendation, "reference_url": ref,
                       "duration_ms": 0, "finding_id": "CR-IP-" + name.upper().replace(" ", "-")[:40],
                       "verification_status": "Confirmed observation" if status in ("PASS", "WARN", "FAIL") else "Inconclusive",
                       "confidence": "High" if status in ("PASS", "WARN", "FAIL") else "Low",
                       "affected_service": service or "Host", "impact": description,
                       "assessed_at": ts})

    add("IP Assessment", "IP classification", "PASS", "INFO", "A single public IP address was accepted",
        "The public assessment worker accepts globally routable single-host targets only.",
        f"Address: {target}; version: IPv{addr.version}; scope: one host; private and special-use ranges are blocked.")

    try:
        answers = dns.resolver.resolve_address(target, lifetime=2.0)
        names = [r.to_text().rstrip(".") for r in answers[:3]]
        name = names[0] if names else ""
        evidence = f"PTR name: {name or 'none'}; aliases observed: {', '.join(names[1:]) or 'none'}"
        add("IP Assessment", "Reverse DNS", "PASS", "INFO", "A PTR record was returned", "Reverse DNS maps the address to a hostname; it does not prove ownership.", evidence, service="DNS")
    except (dns.resolver.DNSException, OSError, TimeoutError):
        add("IP Assessment", "Reverse DNS", "WARN", "INFO", "No PTR name was returned", "Reverse DNS may be absent and is not required for a host to operate.", f"PTR lookup returned no name for {target}.", service="DNS")

    # Fixed, documented allowlist; never accept a caller-supplied port list.
    results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="cr-ip-check") as pool:
        for port, status, ms in pool.map(lambda p: _connect(target, p), PORTS):
            results[port] = status
    responding = [p for p in PORTS if results[p] == "OPEN"]
    add("Network Services", "Approved TCP service reachability", "PASS" if responding else "WARN", "INFO",
        f"{len(responding)} of {len(PORTS)} approved TCP endpoints accepted a connection" if responding else "No approved TCP endpoint accepted a connection",
        "A successful TCP connection confirms reachability at scan time; service availability alone is not a vulnerability. A timeout or refusal does not prove the host is offline.",
        "; ".join(f"{p}/{PORT_NAMES[p]}: {results[p]}" for p in PORTS),
        "Review each reachable service against your intended exposure policy; disable only services that are not required.", service="TCP")

    web_observed = False
    for port, scheme in ((80, "http"), (443, "https"), (8080, "http"), (8443, "https")):
        if results.get(port) != "OPEN":
            continue
        host = f"[{target}]" if addr.version == 6 else target
        url = f"{scheme}://{host}:{port}/"
        try:
            response = requests.get(url, headers=UA, timeout=(CONNECT_TIMEOUT, min(float(TO), 3.0)),
                                    allow_redirects=False, stream=True, verify=True)
            status_code = response.status_code
            headers = response.headers
            # Bound response read even though the page body is not analyzed.
            response.raw.read(min(int(MAXB), 4096), decode_content=True)
            response.close()
            web_observed = True
            add("Web Service", f"HTTP response on {port}", "PASS", "INFO", f"HTTP response {status_code} received",
                "This records an observed HTTP response only. It is not a vulnerability determination.",
                f"{scheme.upper()} {target}:{port}/ returned HTTP {status_code}.", service=f"{scheme.upper()}:{port}")
            if scheme == "https":
                add("Web Service", f"TLS certificate on {port}", "PASS", "INFO", "TLS certificate validated for the IP address",
                    "The certificate chain and IP address identity were validated by the system trust store.",
                    f"Verified TLS connection to {target}:{port}.", service=f"TLS:{port}")
            for key, label, severity, advice in (
                ("strict-transport-security", "HSTS", "LOW", "Configure an appropriate Strict-Transport-Security policy on HTTPS responses."),
                ("content-security-policy", "Content Security Policy", "LOW", "Add a Content-Security-Policy suited to the served application."),
                ("x-content-type-options", "X-Content-Type-Options", "LOW", "Set X-Content-Type-Options: nosniff."),
            ):
                if scheme == "https" or key != "strict-transport-security":
                    value = headers.get(key)
                    add("Web Security Headers", f"{label} on {port}", "PASS" if value else "WARN", severity,
                        f"{label} header observed" if value else f"{label} header not observed",
                        "Header checks apply only to this response and do not establish whether the application is vulnerable.",
                        f"{key}: {value}" if value else f"No {key} header in the HTTP {status_code} response.",
                        "" if value else advice, service=f"{scheme.upper()}:{port}")
        except requests.exceptions.SSLError as exc:
            add("Web Service", f"TLS certificate on {port}", "FAIL", "MEDIUM", "TLS certificate validation failed",
                "The certificate presented at this address did not validate for the target IP using the system trust store.",
                f"{type(exc).__name__}: {str(exc)[:180]}", "Use a publicly trusted certificate whose subject alternative name includes this IP address, or assess through its authorized DNS name.", service=f"TLS:{port}")
        except requests.RequestException as exc:
            add("Web Service", f"HTTP response on {port}", "ERROR", "INFO", "The HTTP check was inconclusive",
                "A TCP connection had responded, but the bounded HTTP request did not complete successfully.",
                f"{type(exc).__name__}: {str(exc)[:180]}", service=f"{scheme.upper()}:{port}")

    duration_ms = round((time.monotonic() - started) * 1000)
    return {"target": target, "target_type": "IP", "started_at": ts, "duration_ms": duration_ms,
            "coverage": {"approved_tcp_ports": list(PORTS), "ports_checked": len(PORTS),
                         "ports_responding": responding, "http_checks_performed": web_observed,
                         "scope": "single globally routable IP; bounded TCP connect checks"},
            "checks": checks}
