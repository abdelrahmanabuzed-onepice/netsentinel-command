"""Tests for HTTP security headers grader and loopback audit."""

from __future__ import annotations

from netsentinel.http_grader import audit_http_headers, grade_security_headers


def test_grade_security_headers_perfect_a_plus() -> None:
    headers = {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
        "Content-Security-Policy": "default-src 'self'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
    }
    graded = grade_security_headers(headers, is_https=True)
    assert graded["score"] == 100
    assert graded["grade"] == "A+"
    assert all(c["status"] == "pass" for c in graded["checks"])


def test_grade_security_headers_missing_and_permissive() -> None:
    headers = {
        "Content-Security-Policy": "default-src * 'unsafe-inline' 'unsafe-eval'",
        "X-Powered-By": "PHP/8.1",
    }
    graded = grade_security_headers(headers, is_https=False)
    assert graded["score"] < 40
    assert graded["grade"] == "F"
    assert graded["disclosures"][0]["header"] == "x-powered-by"


def test_audit_http_headers_against_loopback_server(http_test_server) -> None:
    result = audit_http_headers(http_test_server["url"], timeout=2.0, allow_loopback=True)
    assert result["reachable"] is True
    assert result["status_code"] == 200
    assert result["score"] == 100
    assert result["grade"] == "A+"
    assert "127.0.0.1" in result["target_url"]


def test_audit_http_headers_unreachable_port(closed_loopback_port: int) -> None:
    result = audit_http_headers(
        f"http://127.0.0.1:{closed_loopback_port}/",
        timeout=0.5,
        allow_loopback=True,
    )
    assert result["reachable"] is False
    assert result["grade"] == "F"
    assert result["error"] is not None


def test_csp_frame_ancestors_parity_and_cookie_advisories() -> None:
    headers = {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin",
        "Set-Cookie": "sid=abc123; Path=/",
    }
    graded = grade_security_headers(headers, is_https=True)
    assert graded["score"] == 100
    assert graded["grade"] == "A+"
    xfo_chk = next(c for c in graded["checks"] if c["header"] == "X-Frame-Options")
    assert xfo_chk["status"] == "pass"
    assert "frame-ancestors" in xfo_chk["value"]

    adv_headers = {a["header"]: a for a in graded["advisories"]}
    assert "Set-Cookie" in adv_headers
    assert "HttpOnly" in adv_headers["Set-Cookie"]["note"]
    assert "Secure" in adv_headers["Set-Cookie"]["note"]
    assert "SameSite" in adv_headers["Set-Cookie"]["note"]
    assert "Permissions-Policy" in adv_headers
    assert "Cross-Origin-Opener-Policy" in adv_headers


def test_cors_wildcard_and_credentials_advisories() -> None:
    risky = grade_security_headers(
        {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
        },
        is_https=True,
    )
    cors_adv = next(a for a in risky["advisories"] if a["header"] == "Access-Control-Allow-Origin")
    assert cors_adv["severity"] == "HIGH"
    assert "Credentials" in cors_adv["note"]

    wildcard_only = grade_security_headers({"Access-Control-Allow-Origin": "*"}, is_https=True)
    cors_low = next(a for a in wildcard_only["advisories"] if a["header"] == "Access-Control-Allow-Origin")
    assert cors_low["severity"] == "LOW"


def test_audit_http_headers_blocks_crlf_and_ssrf_targets() -> None:
    import pytest

    for bad_url in (
        "https://example.com\r\nX-Inject: 1",
        "https://example.com/%0d%0aSet-Cookie: a=b",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://100.100.100.200/latest/meta-data/",
        "http://127.0.0.1:8080/",
    ):
        with pytest.raises(ValueError):
            audit_http_headers(bad_url, timeout=0.5, allow_loopback=False)

    # Even with allow_loopback=True, link-local cloud IMDS targets must remain blocked
    with pytest.raises(ValueError, match="link-local/cloud metadata"):
        audit_http_headers("http://169.254.169.254/latest/meta-data/", timeout=0.5, allow_loopback=True)


def test_ssrf_blocks_unspecified_ipv6_imds_internal_nul_and_dns_rebinding(monkeypatch) -> None:
    import socket
    import pytest
    from netsentinel.tls_inspector import inspect_tls

    for bad_url in (
        "https://example.com/%00test",
        "http://0.0.0.0/",
        "http://[::]/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://service.internal/secret",
    ):
        with pytest.raises(ValueError):
            audit_http_headers(bad_url, timeout=0.5, allow_loopback=True)

    # DNS rebinding to IMDS must be rejected before either HTTP or TLS connect runs
    monkeypatch.setattr(
        "netsentinel.privacy.socket.getaddrinfo",
        lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))],
    )
    with pytest.raises(ValueError, match="link-local/cloud metadata"):
        audit_http_headers("https://rebind.example.org/", timeout=0.5, allow_loopback=True)
    with pytest.raises(ValueError, match="link-local/cloud metadata"):
        inspect_tls("rebind.example.org", timeout=0.5, allow_loopback=True)


def test_audit_http_headers_inspects_all_set_cookie_headers() -> None:
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import threading

    class _MultiCookieHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(200)
            self.send_header("Set-Cookie", "weak_sid=123; Path=/")
            self.send_header("Set-Cookie", "strict_sid=456; Path=/; HttpOnly; Secure; SameSite=Strict")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, format: str, *args) -> None:
            return

    srv = HTTPServer(("127.0.0.1", 0), _MultiCookieHandler)
    t = threading.Thread(target=srv.handle_request, daemon=True)
    t.start()
    try:
        res = audit_http_headers(f"http://127.0.0.1:{srv.server_address[1]}/", timeout=2.0, allow_loopback=True)
        cookie_adv = next(a for a in res["advisories"] if a["header"] == "Set-Cookie")
        assert "HttpOnly" in cookie_adv["note"]
        assert "SameSite" in cookie_adv["note"]
    finally:
        t.join(timeout=2.0)
        srv.server_close()


def test_cycle_513_set_cookie_attribute_boundaries_and_samesite_none() -> None:
    # Cookie names/values containing 'httponly', 'secure', or 'samesite' must not bypass directive checks
    spoof_names = grade_security_headers(
        {"Set-Cookie": "my_httponly_insecure=samesite_hint; Path=/"},
        is_https=True,
    )
    adv_spoof = next(a for a in spoof_names["advisories"] if a["header"] == "Set-Cookie")
    assert "HttpOnly" in adv_spoof["note"]
    assert "Secure" in adv_spoof["note"]
    assert "SameSite" in adv_spoof["note"]

    # SameSite=None without Secure must flag missing Secure even on HTTP
    none_no_sec = grade_security_headers(
        {"Set-Cookie": "sid=abc123; HttpOnly; SameSite=None"},
        is_https=False,
    )
    adv_none = next(a for a in none_no_sec["advisories"] if a["header"] == "Set-Cookie")
    assert "Secure" in adv_none["note"]
    assert "SameSite=None requires Secure" in adv_none["note"]

    # Properly hardened cookie produces no Set-Cookie advisory
    hardened = grade_security_headers(
        {"Set-Cookie": "sid=abc123; Path=/; HttpOnly; Secure; SameSite=Lax"},
        is_https=True,
    )
    assert all(a["header"] != "Set-Cookie" for a in hardened["advisories"])

