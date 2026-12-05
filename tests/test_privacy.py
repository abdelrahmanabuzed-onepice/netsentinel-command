"""Tests for strict public IP redaction and credential scrubbing."""

from __future__ import annotations

from netsentinel.config import REDACTED_IP_TOKEN
from netsentinel.privacy import (
    classify_ip,
    is_public_ip,
    redact_ip,
    redact_text,
    sanitize_data,
)


def test_classify_ips() -> None:
    assert classify_ip("127.0.0.1") == "loopback"
    assert classify_ip("::1") == "loopback"
    assert classify_ip("10.0.0.5") == "private"
    assert classify_ip("192.168.1.25") == "private"
    assert classify_ip("172.16.10.2") == "private"
    assert classify_ip("fc00::1") == "private"
    assert classify_ip("8.8.8.8") == "public"
    assert classify_ip("198.51.100.42") == "public"
    assert classify_ip("2001:4860:4860::8888") == "public"
    assert classify_ip("2001:db8::1") == "public"
    assert classify_ip("::ffff:8.8.8.8") == "public"
    assert is_public_ip("8.8.8.8") is True
    assert is_public_ip("127.0.0.1") is False


def test_redact_ip_default_masks_all_ips() -> None:
    assert redact_ip("8.8.8.8") == REDACTED_IP_TOKEN
    assert redact_ip("127.0.0.1") == REDACTED_IP_TOKEN
    assert redact_ip("192.168.1.10") == REDACTED_IP_TOKEN
    assert redact_ip("2001:4860:4860::8888") == REDACTED_IP_TOKEN


def test_redact_ip_respects_loopback_and_private_flags() -> None:
    assert redact_ip("127.0.0.1", allow_loopback=True) == "127.0.0.1"
    assert redact_ip("::1", allow_loopback=True) == "::1"
    assert redact_ip("8.8.8.8", allow_loopback=True) == REDACTED_IP_TOKEN
    assert redact_ip("10.20.30.40", allow_private=True) == "10.20.30.40"
    assert redact_ip("8.8.8.8", allow_private=True) == REDACTED_IP_TOKEN


def test_redact_text_preserves_versions_and_masks_ips_and_creds() -> None:
    sample = (
        "Python 3.11.9 connected to 8.8.8.8:443 and [2001:4860:4860::8888] "
        "and ::ffff:8.8.8.8 via https://alice:s3cr3t@relay.example.com/hook from 127.0.0.1"
    )
    masked_default = redact_text(sample)
    assert "3.11.9" in masked_default
    assert "8.8.8.8" not in masked_default
    assert "2001:4860:4860::8888" not in masked_default
    assert "::ffff:" not in masked_default
    assert "127.0.0.1" not in masked_default
    assert "s3cr3t" not in masked_default
    assert "https://[REDACTED]@relay.example.com/hook" in masked_default

    masked_loopback = redact_text(sample, allow_loopback=True)
    assert "127.0.0.1" in masked_loopback
    assert "8.8.8.8" not in masked_loopback


def test_redact_text_ipv6_after_colons_and_spf_and_at_passwords() -> None:
    text = (
        "host:2001:4860:4860::8888 "
        "v=spf1 ip6:2001:db8::/32 -all "
        "link=fe80::1%eth0 "
        "url=https://alice:p@ssword@198.51.100.12/api "
        "time=12:34:56"
    )
    redacted = redact_text(text)
    assert redacted == (
        f"host:{REDACTED_IP_TOKEN} "
        f"v=spf1 ip6:{REDACTED_IP_TOKEN}/32 -all "
        f"link={REDACTED_IP_TOKEN} "
        f"url=https://[REDACTED]@{REDACTED_IP_TOKEN}/api "
        "time=12:34:56"
    )


def test_sanitize_data_recursive() -> None:
    payload = {
        "target": "127.0.0.1",
        "peers": ["1.1.1.1", "2606:4700:4700::1111"],
        "nested": {"note": "error at http://bob:pass123@198.51.100.9:8080"},
    }
    clean = sanitize_data(payload, allow_loopback=True)
    assert clean["target"] == "127.0.0.1"
    assert clean["peers"] == [REDACTED_IP_TOKEN, REDACTED_IP_TOKEN]
    assert "pass123" not in clean["nested"]["note"]
    assert "198.51.100.9" not in clean["nested"]["note"]
