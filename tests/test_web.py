"""Offline integration tests for FastAPI Obsidian HUD and REST API."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from netsentinel.web import create_app


def test_web_hud_static_and_health(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "web.sqlite3", allow_loopback=True)
    client = TestClient(app)

    root = client.get("/")
    assert root.status_code == 200
    assert "NetSentinel Command" in root.text
    assert 'data-mode="full"' in root.text
    assert 'id="form-full"' in root.text
    assert root.headers["x-content-type-options"] == "nosniff"
    assert root.headers["x-frame-options"] == "DENY"
    assert "content-security-policy" in root.headers

    fav = client.get("/favicon.ico")
    assert fav.status_code == 204

    css = client.get("/static/css/obsidian.css")
    assert css.status_code == 200
    assert "#0f172a" in css.text
    assert "#d4af37" in css.text

    js = client.get("/static/js/app.js")
    assert js.status_code == 200
    assert "/api/scan/full" in js.text

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"


def test_web_api_scan_persist_and_export(
    tmp_path: Path,
    tcp_banner_server,
    http_test_server,
) -> None:
    app = create_app(db_path=tmp_path / "api.sqlite3", allow_loopback=True)
    client = TestClient(app)
    host, port = tcp_banner_server

    # Port scan
    r_ports = client.post(
        "/api/scan/ports",
        json={"host": host, "ports": str(port), "timeout": 1.0},
    )
    assert r_ports.status_code == 200
    port_body = r_ports.json()
    assert port_body["result"]["open_count"] == 1
    scan_id = port_body["scan_id"]

    # Latency probe
    r_lat = client.post(
        "/api/scan/latency",
        json={"host": host, "port": port, "count": 3, "timeout": 1.0},
    )
    assert r_lat.status_code == 200
    assert r_lat.json()["result"]["received"] == 3

    # HTTP security headers audit against loopback HTTP server
    r_http = client.post(
        "/api/audit/http",
        json={"url": http_test_server["url"], "timeout": 2.0},
    )
    assert r_http.status_code == 200
    assert r_http.json()["result"]["grade"] == "A+"

    # DNS audit (mocked to guarantee 100% offline determinism)
    mocked_dns = {
        "domain": "example.test",
        "records": {"A": ["127.0.0.1"], "AAAA": [], "MX": [], "NS": [], "TXT": []},
        "spf": {"status": "strong", "all_mechanism": "-all", "findings": ["OK"], "score": 100},
        "dmarc": {"policy": "reject", "findings": ["OK"], "score": 100},
        "mail_security_score": 100,
        "errors": {},
    }
    with patch("netsentinel.web.lookup_dns_records", return_value=mocked_dns):
        r_dns = client.post("/api/audit/dns", json={"domain": "example.test"})
        assert r_dns.status_code == 200
        assert r_dns.json()["score"] == 100

    # List & Export HTML / JSON
    r_list = client.get("/api/scans?limit=10")
    assert r_list.status_code == 200
    assert r_list.json()["count"] >= 4

    r_html = client.get(f"/api/scans/{scan_id}/export?format=html")
    assert r_html.status_code == 200
    assert "text/html" in r_html.headers["content-type"]
    assert "style-src 'unsafe-inline'" in r_html.headers["content-security-policy"]
    assert "#0f172a" in r_html.text
    assert str(port) in r_html.text

    r_json = client.get(f"/api/scans/{scan_id}/export?format=json")
    assert r_json.status_code == 200
    assert "application/json" in r_json.headers["content-type"]

    r_del = client.delete(f"/api/scans/{scan_id}")
    assert r_del.status_code == 200
    assert client.get(f"/api/scans/{scan_id}").status_code == 404


def test_web_api_full_sweep_and_input_validation(
    tmp_path: Path,
    tcp_banner_server,
    http_test_server,
) -> None:
    app = create_app(db_path=tmp_path / "full.sqlite3", allow_loopback=True)
    client = TestClient(app)
    host, port = tcp_banner_server

    r_full = client.post(
        "/api/scan/full",
        json={
            "host": host,
            "ports": str(port),
            "latency_port": port,
            "http_url": http_test_server["url"],
            "timeout": 1.5,
        },
    )
    assert r_full.status_code == 200
    full_body = r_full.json()
    assert full_body["score"] == 100.0
    assert full_body["result"]["ports"]["open_count"] == 1
    assert full_body["result"]["http"]["grade"] == "A+"

    # Whitespace-only or malformed inputs must return 400 (never 500)
    assert client.post("/api/scan/ports", json={"host": "   "}).status_code == 400
    assert client.post("/api/scan/latency", json={"host": "   "}).status_code == 400
    assert client.post("/api/audit/dns", json={"domain": "   "}).status_code == 400
    assert client.post("/api/audit/tls", json={"host": "   "}).status_code == 400
    assert client.post("/api/audit/http", json={"url": "ftp://invalid"}).status_code == 400
    assert (
        client.post(
            "/api/scan/full",
            json={"host": "127.0.0.1", "http_url": "ftp://bad"},
        ).status_code
        == 400
    )

    # XSS protection in static/js/app.js (no innerHTML template interpolation for targets)
    js_text = client.get("/static/js/app.js").text
    assert "tr.innerHTML" not in js_text
    assert "tdTarget.textContent" in js_text


def test_web_security_headers_and_default_ssrf_blocks(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "strict.sqlite3", allow_loopback=False)
    client = TestClient(app)

    home = client.get("/")
    assert home.status_code == 200
    assert home.headers["cross-origin-opener-policy"] == "same-origin"
    assert home.headers["cross-origin-resource-policy"] == "same-origin"
    assert home.headers["x-permitted-cross-domain-policies"] == "none"

    for endpoint, body in (
        ("/api/scan/ports", {"host": "169.254.169.254", "ports": "80"}),
        ("/api/scan/ports", {"host": "127.0.0.1", "ports": "80"}),
        ("/api/scan/latency", {"host": "169.254.169.254", "port": 80, "count": 1}),
        ("/api/scan/latency", {"host": "127.0.0.1", "port": 80, "count": 1}),
    ):
        resp = client.post(endpoint, json=body)
        assert resp.status_code == 400


def test_web_sarif_export_positive_scan_id_bounds_and_scrubbed_400_details(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "cycle229.sqlite3", allow_loopback=False)
    client = TestClient(app)

    assert client.get("/api/scans/0").status_code == 422
    assert client.delete("/api/scans/-1").status_code == 422
    assert client.get("/api/scans/0/export?format=sarif").status_code == 422

    bad_url = client.post(
        "/api/audit/http",
        json={"url": "ftp://alice:secretPass99@203.0.113.55/admin"},
    )
    assert bad_url.status_code == 400
    assert "secretPass99" not in bad_url.text
    assert "203.0.113.55" not in bad_url.text

    scan_id = app.state.repo.save_scan(
        scan_type="http",
        target="203.0.113.80",
        payload={
            "target_url": "https://203.0.113.80",
            "reachable": True,
            "score": 50,
            "grade": "D",
            "checks": [{"header": "Content-Security-Policy", "status": "fail", "note": "Missing CSP on 203.0.113.80"}],
        },
        status="completed",
        score=50.0,
    )
    sarif_resp = client.get(f"/api/scans/{scan_id}/export?format=sarif")
    assert sarif_resp.status_code == 200
    assert "application/sarif+json" in sarif_resp.headers["content-type"]
    assert f"netsentinel-scan-{scan_id}.sarif.json" in sarif_resp.headers["content-disposition"]
    assert "203.0.113.80" not in sarif_resp.text
    assert "[REDACTED-IP]" in sarif_resp.text
    sarif_obj = sarif_resp.json()
    assert sarif_obj["version"] == "2.1.0"
    assert len(sarif_obj["runs"][0]["results"]) >= 1


def test_web_loopback_host_header_dns_rebinding_rejected(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "cycle384.sqlite3", allow_loopback=False)
    client = TestClient(app)

    for trusted_host in ("127.0.0.1:8000", "localhost:8000", "[::1]:8000"):
        ok_resp = client.get("/api/health", headers={"Host": trusted_host})
        assert ok_resp.status_code == 200

    for bad_host in ("evil.com:8000", "rebind.example", "127.0.0.1@evil.com", "127.0.0.1, evil.com"):
        blocked = client.get("/api/health", headers={"Host": bad_host})
        assert blocked.status_code == 403
        assert blocked.json()["detail"] == "Untrusted Host header"
        assert blocked.headers.get("X-Content-Type-Options") == "nosniff"


