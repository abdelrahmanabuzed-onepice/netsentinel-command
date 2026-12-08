"""Tests for Obsidian & Gold HTML and JSON diagnostic report exports."""

from __future__ import annotations

import json

from netsentinel.config import REDACTED_IP_TOKEN
from netsentinel.reporter import (
    export_html_report,
    export_json_report,
    export_markdown_report,
    export_sarif_report,
)


def test_export_json_and_obsidian_html_report_redacts_ips_and_escapes_xss() -> None:
    sample_report = {
        "scan_type": "full",
        "target": "<script>alert(1)</script> 198.51.100.5",
        "ports": {
            "open_count": 1,
            "results": [
                {
                    "port": 8080,
                    "state": "open",
                    "service": "http-alt",
                    "latency_ms": 1.25,
                    "banner": "220 Banner from 203.0.113.99",
                }
            ],
        },
        "latency": {
            "sent": 3,
            "received": 3,
            "loss_pct": 0.0,
            "min_ms": 0.4,
            "avg_ms": 0.6,
            "max_ms": 0.9,
            "p95_ms": 0.87,
            "jitter_ms": 0.2,
        },
        "dns": {
            "mail_security_score": 90,
            "spf": {"status": "strong", "all_mechanism": "-all", "findings": ["Valid SPF"]},
            "dmarc": {"policy": "reject", "findings": ["Valid DMARC"]},
        },
        "tls": {
            "connected": True,
            "verified": True,
            "protocol": "TLSv1.3",
            "cipher_suite": "TLS_AES_256_GCM_SHA384",
            "common_name": "localhost",
            "days_remaining": 45,
            "not_after": "2027-01-01T00:00:00+00:00",
            "sans": ["DNS:localhost"],
        },
        "http": {
            "score": 100,
            "grade": "A+",
            "checks": [
                {
                    "header": "X-Frame-Options",
                    "status": "pass",
                    "score": 20,
                    "max_score": 20,
                    "value": "DENY",
                    "note": "Framing restricted",
                }
            ],
        },
    }

    json_str = export_json_report(sample_report)
    parsed = json.loads(json_str)
    assert "198.51.100.5" not in json_str
    assert "203.0.113.99" not in json_str
    assert REDACTED_IP_TOKEN in parsed["target"]

    html_str = export_html_report(sample_report)
    assert "#0f172a" in html_str
    assert "#1e293b" in html_str
    assert "#d4af37" in html_str
    assert "#e2e8f0" in html_str
    assert "8080" in html_str
    assert "A+" in html_str
    assert "198.51.100.5" not in html_str
    assert "203.0.113.99" not in html_str
    assert "<script>alert(1)</script>" not in html_str
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_str

    comment_injection = export_html_report({"target": "<!--</script><script>alert(2)</script>"})
    assert "<!--" not in comment_injection
    assert "</script><script>" not in comment_injection

    md_str = export_markdown_report(sample_report)
    assert "# NetSentinel Diagnostic Report" in md_str
    assert "8080" in md_str
    assert "A+" in md_str
    assert "198.51.100.5" not in md_str
    assert "203.0.113.99" not in md_str
    assert REDACTED_IP_TOKEN in md_str

    weak_report = {
        "target": "203.0.113.80",
        "tls": {"connected": True, "verified": False, "days_remaining": 3, "error": "self signed 198.51.100.9"},
        "dns": {"spf": {"status": "missing", "findings": ["No SPF record"]}, "dmarc": {"policy": "none", "findings": ["DMARC none"]}},
        "http": {"checks": [{"header": "Content-Security-Policy", "status": "fail", "note": "Missing CSP"}], "advisories": [{"header": "Set-Cookie", "severity": "MEDIUM", "note": "Missing HttpOnly"}]},
    }
    sarif_str = export_sarif_report(weak_report)
    sarif_obj = json.loads(sarif_str)
    assert sarif_obj["version"] == "2.1.0"
    assert len(sarif_obj["runs"][0]["results"]) >= 5
    assert "203.0.113.80" not in sarif_str
    assert "198.51.100.9" not in sarif_str
    assert REDACTED_IP_TOKEN in sarif_str

    intercept_report = {
        "target": "198.51.100.25",
        "tls": {
            "connected": True,
            "verified": False,
            "protocol": "TLSv1.0",
            "cipher_suite": "TLS_AES_256_GCM_SHA384",
            "days_remaining": 45,
            "verification_error": "unable to get local issuer certificate for 198.51.100.25",
            "error": None,
            "tls_interception_detected": True,
            "tls_interception_vendor": "Avast Web/Mail Shield",
            "tls_warnings": [
                "Deprecated TLS protocol negotiated: TLSv1.0",
                "TLS inspection proxy detected (Avast Web/Mail Shield); certificate chain may be locally re-signed rather than origin.",
            ],
            "sans": ["DNS:example.com"],
            "sha256_fingerprint": "ABC123",
        },
    }
    md_intercept = export_markdown_report(intercept_report)
    assert "TLS Proxy Interception" in md_intercept
    assert "Avast Web/Mail Shield" in md_intercept
    assert "198.51.100.25" not in md_intercept

    sarif_intercept = json.loads(export_sarif_report(intercept_report))
    rule_ids = {r["ruleId"] for r in sarif_intercept["runs"][0]["results"]}
    assert {"tls_unverified_certificate", "tls_inspection_proxy", "tls_weakness_1"}.issubset(rule_ids)
    err_msg = next(
        r["message"]["text"]
        for r in sarif_intercept["runs"][0]["results"]
        if r["ruleId"] == "tls_unverified_certificate"
    )
    assert "unable to get local issuer certificate" in err_msg
    assert "198.51.100.25" not in err_msg


def test_markdown_backtick_sanitization_and_sarif_single_line_messages() -> None:
    malicious = {
        "target": "host`inject\n# Heading",
        "ports": {
            "open_count": 1,
            "results": [{"port": 22, "state": "open", "service": "ssh`v2", "latency_ms": 1.2, "banner": "SSH`2.0\nEvil"}],
        },
        "tls": {
            "connected": True,
            "verified": False,
            "protocol": "TLS`1.0",
            "cipher_suite": "AES`128",
            "days_remaining": 1,
            "tls_warnings": ["Weak `cipher`\nNewline"],
        },
    }
    md = export_markdown_report(malicious, allow_loopback=True)
    assert "\n# Heading" not in md
    assert "`SSH`2.0" not in md
    assert "SSH'2.0 Evil" in md
    assert "Weak 'cipher' Newline" in md

    sarif = json.loads(export_sarif_report(malicious, allow_loopback=True))
    for res in sarif["runs"][0]["results"]:
        assert "\n" not in res["message"]["text"]


def test_cycle_513_sarif_high_cors_critical_spf_and_weak_dmarc() -> None:
    report = {
        "target": "example.org",
        "dns": {
            "spf": {"status": "critical", "findings": ["CRITICAL: '+all' authorizes arbitrary senders."]},
            "dmarc": {"policy": "reject", "status": "weak", "findings": ["CRITICAL: 'pct=0' neutralizes 'p=reject'."]},
        },
        "http": {
            "checks": [],
            "advisories": [
                {
                    "header": "Access-Control-Allow-Origin",
                    "severity": "HIGH",
                    "note": "Wildcard CORS origin '*' combined with Access-Control-Allow-Credentials: true.",
                }
            ],
        },
    }
    sarif = json.loads(export_sarif_report(report))
    by_rule = {item["ruleId"]: item for item in sarif["runs"][0]["results"]}
    assert by_rule["http_advisory_access_control_allow_origin"]["level"] == "error"
    assert by_rule["dns_spf_posture"]["level"] == "error"
    assert by_rule["dns_dmarc_posture"]["level"] == "warning"

