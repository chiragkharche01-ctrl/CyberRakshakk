from conftest import *
import network_scanner as NS


def test_ip_validation_accepts_public_ipv4_and_ipv6_and_blocks_non_public():
    assert NS.validate_ip("8.8.8.8")[0] == "8.8.8.8"
    assert NS.validate_ip("2001:4860:4860::8888")[0] == "2001:4860:4860::8888"
    for addr in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "fc00::1", "192.0.2.1"):
        with pytest.raises(ValueError):
            NS.validate_ip(addr)


def test_ip_assessment_is_bounded_and_reports_observations_only(monkeypatch):
    monkeypatch.setattr(NS.dns.resolver, "resolve_address", lambda *a, **k: [type("R", (), {"to_text": lambda self: "host.example."})()])
    monkeypatch.setattr(NS, "_connect", lambda host, port: (port, "OPEN" if port == 443 else "NO_RESPONSE", 3))
    class Resp:
        status_code = 200
        headers = {"strict-transport-security": "max-age=31536000", "content-security-policy": "default-src 'self'", "x-content-type-options": "nosniff"}
        raw = type("Raw", (), {"read": lambda *a, **k: b""})()
        def close(self): pass
    monkeypatch.setattr(NS.requests, "get", lambda *a, **k: Resp())
    result = NS.assess("8.8.8.8")
    assert result["target_type"] == "IP" and result["duration_ms"] >= 0
    assert result["coverage"]["ports_checked"] == len(NS.PORTS)
    assert result["coverage"]["ports_responding"] == [443]
    assert all("finding_id" in c and c["assessed_at"] for c in result["checks"])
    assert not any("CVE" in c["summary"] for c in result["checks"])


def test_ip_scan_api_persists_real_engine_results_and_rejects_private_targets(monkeypatch):
    s = register("ipscan@example.com")
    # The public outbound scanner is replaced only in this test; no external host is contacted.
    monkeypatch.setattr(A.NS, "assess", lambda target: {
        "target": target, "target_type": "IP", "duration_ms": 12,
        "checks": [{"category": "Network Services", "name": "Approved TCP service reachability",
                    "status": "PASS", "severity": "INFO", "summary": "1 endpoint accepted a connection",
                    "description": "Test fixture observation", "evidence": "443/HTTPS: OPEN",
                    "recommendation": "Review intended exposure", "reference_url": "", "duration_ms": 2,
                    "finding_id": "CR-IP-TEST", "verification_status": "Confirmed observation",
                    "confidence": "High", "affected_service": "TCP", "impact": "Test-only", "assessed_at": A.now()}]
    })
    r = s.post("/api/scans", {"target": "8.8.8.8", "target_type": "AUTO", "authorized": True})
    assert r.status_code == 200, r.text
    sid = r.json()["data"]["id"]
    detail = s.get(f"/api/scans/{sid}").json()["data"]
    assert detail["target_type"] == "IP" and detail["status"] == "COMPLETED"
    assert detail["checks"][0]["evidence"] == "443/HTTPS: OPEN"
    blocked = s.post("/api/scans", {"target": "192.168.1.10", "target_type": "IP", "authorized": True})
    assert blocked.status_code == 400 and blocked.json()["error"]["code"] == "BLOCKED_TARGET"
