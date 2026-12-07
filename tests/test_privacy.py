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


def test_redact_text_masks_bearer_and_api_tokens() -> None:
    sample = "Authorization: Bearer mySecretToken12345 groq=gsk_AbCdEfGhIjKlMnOpQr sg=SG.abc1234567.xyz1234567890"
    cleaned = redact_text(sample)
    assert "mySecretToken12345" not in cleaned
    assert "gsk_AbCdEfGhIjKlMnOpQr" not in cleaned
    assert "SG.abc1234567.xyz1234567890" not in cleaned
    assert "[REDACTED-TOKEN]" in cleaned
    assert "[REDACTED-API-KEY]" in cleaned


def test_redact_text_masks_single_token_urls_win_profiles_and_extended_keys() -> None:
    sample = (
        r"C:\Users\abdelrahman\Desktop\scan.log & C:\Users\Public\shared.txt "
        "https://ghp_secretToken123456@github.com/org/repo "
        "https://example.com/user@domain.com "
        "github_pat_12345678901234567890 AIzaSyAbcdef123456789012345678 "
        "AKIAIOSFODNN7EXAMPLE xoxb-1234567890-abcdef"
    )
    cleaned = redact_text(sample)
    assert r"C:\Users\[REDACTED-USER]\Desktop\scan.log" in cleaned
    assert r"C:\Users\Public\shared.txt" in cleaned
    assert "abdelrahman" not in cleaned
    assert "https://[REDACTED]@github.com/org/repo" in cleaned
    assert "https://example.com/user@domain.com" in cleaned
    assert "ghp_secretToken123456" not in cleaned
    assert "github_pat_12345678901234567890" not in cleaned
    assert "AIzaSyAbcdef123456789012345678" not in cleaned
    assert "AKIAIOSFODNN7EXAMPLE" not in cleaned
    assert "xoxb-1234567890-abcdef" not in cleaned


def test_redact_text_extended_kv_auth_and_forward_slash_win_paths_idempotent() -> None:
    sample = (
        "Authorization: Basic dXNlcjpwYXNz Token tokSecret99 "
        "x-api-key=secret-key-999 password=mySecretValue "
        "C:/Users/abdelrahman/logs/run.log C:/Users/Public/ok.log C:/Users/All Users/cfg.ini"
    )
    once = redact_text(sample)
    twice = redact_text(once)
    assert once == twice
    assert "dXNlcjpwYXNz" not in once
    assert "tokSecret99" not in once
    assert "secret-key-999" not in once
    assert "mySecretValue" not in once
    assert "abdelrahman" not in once
    assert "C:/Users/[REDACTED-USER]/logs/run.log" in once
    assert "C:/Users/Public/ok.log" in once
    assert "C:/Users/All Users/cfg.ini" in once


def test_redact_text_proxy_auth_quoted_kv_prose_safe_and_shared_ssrf_guard() -> None:
    sample = (
        'Proxy-Authorization: Basic dXNlcjpwYXNz '
        'Authorization: rawtok444 '
        '--password=flagSecret password="qSec!" "client_secret": "sec_12345" '
        'x-goog-api-key: goog_9988 ghs_serviceToken1234 github_pat_1234567890abcd '
        'Basic docs explain Token bucket limits'
    )
    once = redact_text(sample)
    twice = redact_text(once)
    assert once == twice
    assert "Proxy-Authorization: Basic [REDACTED-TOKEN]" in once
    assert "dXNlcjpwYXNz" not in once
    assert "Authorization: [REDACTED-TOKEN]" in once
    assert "rawtok444" not in once
    assert "flagSecret" not in once
    assert 'password="[REDACTED-SECRET]"' in once
    assert "qSec!" not in once
    assert '"client_secret": "[REDACTED-SECRET]"' in once
    assert "sec_12345" not in once
    assert "goog_9988" not in once
    assert "ghs_serviceToken1234" not in once
    assert "github_pat_1234567890abcd" not in once
    assert "Basic docs explain Token bucket limits" in once


def test_redact_linux_home_refresh_token_12char_and_suffix_ssrf() -> None:
    import pytest
    from netsentinel.privacy import validate_ssrf_target

    sample = (
        "linux=/home/abdelrahman/.ssh/id_rsa "
        "refresh_token=rt_val_999 secret_key=skey_val_888 "
        "sk-live-AbCdEf123456 gsk_AbCdEf123456 pplx-AbCdEf123456 AIzaAbCdEf1234567890"
    )
    once = redact_text(sample)
    assert once == redact_text(once)
    assert "/home/[REDACTED-USER]/.ssh/id_rsa" in once
    for leaked in (
        "abdelrahman",
        "rt_val_999",
        "skey_val_888",
        "sk-live-AbCdEf123456",
        "gsk_AbCdEf123456",
        "pplx-AbCdEf123456",
        "AIzaAbCdEf1234567890",
    ):
        assert leaked not in once

    for blocked in ("secret.onion", "printer.localdomain", "nas.home.arpa"):
        with pytest.raises(ValueError, match="Refusing SSRF"):
            validate_ssrf_target(blocked, allow_loopback=True)


def test_unspecified_ips_cli_flag_secrets_12char_tokens_semicolon_paths_and_multicast_ssrf() -> None:
    import pytest
    from netsentinel.privacy import validate_ssrf_target

    assert classify_ip("0.0.0.0") == "unspecified"
    assert classify_ip("::") == "unspecified"
    assert is_public_ip("0.0.0.0") is False
    assert is_public_ip("::") is False

    raw = (
        "bind=0.0.0.0:8080 bind6=[::]:8443 "
        "--api-key cliSecret99 --password qSec88 "
        "AQ.Abcdef123456 SG.Abcdef123456 hf_ab-cd_123456 "
        r"win=C:\Users\Abdelrahman;ok nix=/home/abdelrahman;ok "
        "Token bucket prose"
    )
    once = redact_text(raw)
    assert once == redact_text(once)
    assert "bind=0.0.0.0:8080 bind6=[::]:8443" in once
    for leaked in ("cliSecret99", "qSec88", "AQ.Abcdef123456", "SG.Abcdef123456", "hf_ab-cd_123456", "Abdelrahman", "abdelrahman"):
        assert leaked not in once
    assert r"C:\Users\[REDACTED-USER];ok" in once
    assert "/home/[REDACTED-USER];ok" in once
    assert "Token bucket prose" in once

    for blocked in ("224.0.0.1", "ff02::1", "box.lan", "1.0.0.127.in-addr.arpa", "bad.invalid"):
        with pytest.raises(ValueError, match="Refusing"):
            validate_ssrf_target(blocked, allow_loopback=True)



