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
