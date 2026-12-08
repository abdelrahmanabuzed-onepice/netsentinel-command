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


def test_hex_dword_octal_ssrf_trailing_dot_ipv4_oid_private_key_and_brackets() -> None:
    import pytest
    from netsentinel.privacy import validate_ssrf_target

    for alt_blocked in ("0xa9fea9fe", "2852039166", "0251.0376.0251.0376", "0"):
        with pytest.raises(ValueError, match="Refusing"):
            validate_ssrf_target(alt_blocked, allow_loopback=True)

    sample = (
        "Failed on 203.0.113.5. File scan_198.51.100.7.log "
        "oid=1.2.3.4.5 snmp=1.3.6.1.4.1 "
        "--private-key privSec99 {secret=curlySec} "
        r"[C:\Users\abdelrahman] [/home/abdelrahman]"
    )
    once = redact_text(sample)
    assert "Failed on [REDACTED-IP]." in once
    assert "scan_[REDACTED-IP].log" in once
    assert "203.0.113.5" not in once
    assert "198.51.100.7" not in once
    assert "oid=1.2.3.4.5" in once
    assert "snmp=1.3.6.1.4.1" in once
    assert "privSec99" not in once
    assert "curlySec" not in once
    assert "{secret=[REDACTED-SECRET]}" in once
    assert r"[C:\Users\[REDACTED-USER]]" in once
    assert "[/home/[REDACTED-USER]]" in once
    assert redact_text(once) == once


def test_cycle279_json_path_boundaries_sg_period_parens_and_whitespace_ssrf() -> None:
    import json
    import pytest
    from netsentinel.privacy import validate_positive_timeout, validate_ssrf_target

    raw_json = (
        r'{"win":"C:\\Users\\abdelrahman","nix":"/home/abdelrahman",'
        r'"pub":"C:/Users/Public","brew":"/home/linuxbrew","note":"SG.Abcdef123456."}'
    )
    scrubbed_json = redact_text(raw_json)
    parsed = json.loads(scrubbed_json)
    assert parsed["win"] == r"C:\Users\[REDACTED-USER]"
    assert parsed["nix"] == "/home/[REDACTED-USER]"
    assert parsed["pub"] == "C:/Users/Public"
    assert parsed["brew"] == "/home/linuxbrew"
    assert parsed["note"] == "[REDACTED-API-KEY]."

    delimited = (
        r"(token=parenSec99) win=C:\Users\abdelrahman,role=admin "
        "nix=/home/abdelrahman} (C:\\Users\\abdelrahman) (/home/abdelrahman) "
        r"logged C:\Users\abdelrahman ok"
    )
    once = redact_text(delimited)
    assert "(token=[REDACTED-SECRET])" in once
    assert r"win=C:\Users\[REDACTED-USER],role=admin" in once
    assert "nix=/home/[REDACTED-USER]}" in once
    assert r"(C:\Users\[REDACTED-USER])" in once
    assert "(/home/[REDACTED-USER])" in once
    assert r"logged C:\Users\[REDACTED-USER] ok" in once
    assert redact_text(once) == once

    with pytest.raises(ValueError, match="whitespace"):
        validate_ssrf_target("bad host.example", allow_loopback=True)

    for bad_timeout in (float("nan"), float("inf"), 0.0, -1.0, True):
        with pytest.raises(ValueError, match="Timeout must be positive"):
            validate_positive_timeout(bad_timeout)  # type: ignore[arg-type]


def test_cycle320_privacy_0_8_query_at_ssrf_delimiters_bool_guards_mx_ns_and_atomic_io(
    monkeypatch, tmp_path
) -> None:
    import pytest
    from netsentinel.dns_audit import lookup_dns_records
    from netsentinel.http_grader import _normalize_http_url
    from netsentinel.latency import format_stability_summary, probe_tcp_latency
    from netsentinel.privacy import (
        atomic_write_text,
        classify_ip,
        is_symlink_or_reparse,
        validate_ssrf_target,
    )
    from netsentinel.storage import ScanRepository
    from netsentinel.tls_inspector import classify_tls_weaknesses, inspect_tls

    # 1. 0.0.0.0/8 treated as unspecified and blocked by SSRF guard; query-string @ preserved
    assert classify_ip("0.0.0.1") == "unspecified"
    with pytest.raises(ValueError, match="unspecified"):
        validate_ssrf_target("0.0.0.1", allow_loopback=True)

    q_url = "https://example.org/cb?next=mailto:alice@example.org#tab"
    assert redact_text(q_url) == q_url
    assert redact_text("https://alice:p@ssword@203.0.113.5/api") == "https://[REDACTED]@[REDACTED-IP]/api"

    for bad_host in ("\x07example.org", "example.org\x7f", "evil.com/path", "evil.com?x=1"):
        with pytest.raises(ValueError):
            validate_ssrf_target(bad_host, allow_loopback=True)

    # 2. Control chars & bool type guards across http_grader, tls_inspector, latency, dns_audit
    with pytest.raises(ValueError, match="control"):
        _normalize_http_url("https://example.org/\x07")

    assert classify_tls_weaknesses("TLSv1.3", "TLS_AES_256_GCM_SHA384", True) == []  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="control"):
        inspect_tls("example.org", server_name="bad\x7f.example.org")

    with pytest.raises(ValueError, match="Port"):
        probe_tcp_latency("example.org", port=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="Probe count"):
        probe_tcp_latency("example.org", count=True)  # type: ignore[arg-type]
    summary = format_stability_summary({"target": "203.0.113.9", "loss_pct": True, "received": True})
    assert "[REDACTED-IP]" in summary

    class _FakeAns:
        def __init__(self, vals):
            self._vals = vals
        def __iter__(self):
            return iter(self._vals)

    class _FakeResolver:
        def resolve(self, qname, rdtype):
            if rdtype == "MX":
                return _FakeAns(["10 203.0.113.44"])
            if rdtype == "NS":
                return _FakeAns(["ns-203.0.113.45"])
            return _FakeAns([])

    with pytest.raises(ValueError, match="control"):
        lookup_dns_records("example.org\x7f", resolver=_FakeResolver())
    dns_res = lookup_dns_records("example.org", resolver=_FakeResolver())
    assert dns_res["records"]["MX"][0]["exchange"] == "[REDACTED-IP]"
    assert dns_res["records"]["NS"][0] == "ns-[REDACTED-IP]"

    # 3. Symlink/reparse guards in storage & atomic_write_text
    bad_out = tmp_path / "sym_report.json"
    monkeypatch.setattr("netsentinel.privacy.os.path.islink", lambda p: str(p) == str(bad_out))
    assert is_symlink_or_reparse(bad_out) is True
    with pytest.raises(ValueError, match="symlink"):
        atomic_write_text(bad_out, "{}")
    with pytest.raises(ValueError, match="unsafe SQLite"):
        ScanRepository(db_path=bad_out)

    monkeypatch.setattr("netsentinel.privacy.os.path.islink", lambda p: False)
    repo = ScanRepository(db_path=tmp_path / "ok.sqlite3")
    with pytest.raises(ValueError, match="limit"):
        repo.list_scans(limit=True)  # type: ignore[arg-type]

    ok_out = tmp_path / "clean.json"
    atomic_write_text(ok_out, '{"ok": true}')
    assert ok_out.is_file()
    assert not list(tmp_path.glob(".ns_*.tmp"))


def test_cycle348_nonnumeric_port_reparse_tag_precision_ancestor_db_and_multicookie_grade(tmp_path, monkeypatch) -> None:
    from pathlib import Path
    import stat
    import httpx
    import pytest
    import netsentinel.privacy as priv
    from netsentinel.http_grader import grade_security_headers
    from netsentinel.storage import ScanRepository

    # 1. nonnumeric port password leak, extended KV secrets & non-string handling
    raw = (
        "nonnumeric port: 'mailPass99@smtp.example.org' "
        "x-auth-token: xaSec11 session_token=stSec22 id_token=idSec33 csrf_token=csSec44 "
        "proxy_password=pxSec55 smtp_pass=smSec66 db_password=dbSec77"
    )
    cleaned = redact_text(raw)
    assert cleaned == redact_text(cleaned)
    for leaked in ("mailPass99", "xaSec11", "stSec22", "idSec33", "csSec44", "pxSec55", "smSec66", "dbSec77"):
        assert leaked not in cleaned
    assert "nonnumeric port: '[REDACTED]@smtp.example.org'" in cleaned
    assert redact_text(None) == ""
    assert redact_text(503) == "503"

    # 2. NTFS reparse tag precision: OneDrive tag 0x9000101A allowed; mount point 0xA0000003 blocked
    class _FakeStat:
        def __init__(self, attrs: int, tag: int) -> None:
            self.st_mode = stat.S_IFDIR | 0o755
            self.st_file_attributes = attrs
            self.st_reparse_tag = tag

    onedrive_dir = tmp_path / "OneDriveDir"
    onedrive_dir.mkdir()
    junction_dir = tmp_path / "JunctionDir"
    junction_dir.mkdir()
    with monkeypatch.context() as m:
        m.setattr(priv.os, "lstat", lambda p: _FakeStat(0x400, 0x9000101A))
        assert priv.is_symlink_or_reparse(onedrive_dir) is False
        m.setattr(priv.os, "lstat", lambda p: _FakeStat(0x400, 0xA0000003))
        assert priv.is_symlink_or_reparse(junction_dir) is True

    # 3. Ancestor symlink protection in ScanRepository & atomic_write_text
    grandparent = tmp_path / "gp"
    sub = grandparent / "sub"
    sub.mkdir(parents=True)
    with monkeypatch.context() as m:
        m.setattr(priv, "is_symlink_or_reparse", lambda p: Path(str(p)) == grandparent)
        with pytest.raises(ValueError, match="symlink"):
            priv.atomic_write_text(sub / "out.json", "{}")
        with pytest.raises(ValueError, match="unsafe SQLite"):
            ScanRepository(db_path=sub / "db.sqlite3")

    # 4. grade_security_headers honors all multi-value Set-Cookie headers on httpx.Headers
    multi_hdrs = httpx.Headers([
        ("set-cookie", "a=1; HttpOnly; Secure; SameSite=Strict"),
        ("set-cookie", "b=2; Secure"),
    ])
    graded = grade_security_headers(multi_hdrs, is_https=True)
    assert any(a["header"] == "Set-Cookie" and "HttpOnly" in a["note"] and "SameSite" in a["note"] for a in graded["advisories"])


def test_cycle_369_imds_expansion_csrf_non_str_and_scanner_guards() -> None:
    """Verify Azure/Oracle IMDS blocking, .local SSRF guard, X-CSRF redaction, non-str IP safety, and scanner type checks."""
    import pytest
    from netsentinel import privacy as priv
    from netsentinel.scanner import parse_port_spec, scan_port

    scrubbed = redact_text("X-CSRF-Token: csrf_ns1 | x_csrf_token=csrf_kv2 | 198.51.100.44")
    assert "csrf_ns1" not in scrubbed
    assert "csrf_kv2" not in scrubbed
    assert "198.51.100.44" not in scrubbed
    assert priv.classify_ip(None) == "invalid"  # type: ignore[arg-type]
    assert priv.is_public_ip(123) is False  # type: ignore[arg-type]
    assert priv.redact_ip(None) == ""  # type: ignore[arg-type]

    for target in (
        "168.63.129.16",
        "192.0.0.192",
        "metadata.azure.internal",
        "metadata.tencentyun.com",
        "printer.local",
    ):
        with pytest.raises(ValueError, match="(?:Refusing|blocked)"):
            priv.validate_ssrf_target(target, allow_loopback=False)

    with pytest.raises(ValueError, match="Port specification"):
        parse_port_spec(123)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="http_host"):
        scan_port("example.com", 80, http_host=123)  # type: ignore[arg-type]


def test_cycle_384_xsrf_bracketed_zone_ipv6_and_stat_symlink(tmp_path, monkeypatch) -> None:
    """Verify bracketed %zone IPv6 redaction (no double brackets), XSRF/csrftoken scrubbing, and stat.S_ISLNK defense."""
    import stat
    import netsentinel.privacy as priv

    sample = "v6=[2001:db8::1%eth0] ll=[fe80::1%eth0] ula=[fd12:3456::1%eth0] X-XSRF-Token: xsrfVal1 csrftoken=csrfCookie2 x_xsrf_token=xKv3"
    once = redact_text(sample, allow_private=True)
    assert once == redact_text(once, allow_private=True)
    assert "[[REDACTED-IP]]" not in once
    assert "v6=[REDACTED-IP]" in once
    assert "ll=[REDACTED-IP]" in once
    assert "ula=[fd12:3456::1%eth0]" in once
    for leak in ("2001:db8::1", "xsrfVal1", "csrfCookie2", "xKv3"):
        assert leak not in once

    class _SymStat:
        st_mode = stat.S_IFLNK | 0o777
        st_file_attributes = 0
        st_reparse_tag = 0

    cand = tmp_path / "sym_target.txt"
    cand.write_text("x", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(priv.os.path, "islink", lambda _p: False)
        mp.setattr(priv.os, "lstat", lambda _p: _SymStat())
        assert priv.is_symlink_or_reparse(cand) is True


def test_cycle_403_apikey_sarif_finite_days_and_hud_oserror(tmp_path, monkeypatch) -> None:
    """Verify ApiKey/Api-Key scrubbing, non-st_mode lstat guard, finite SARIF TLS days, and 503 HUD fallback."""
    import json
    from types import SimpleNamespace
    from fastapi.testclient import TestClient
    import netsentinel.privacy as priv
    import netsentinel.reporter as reporter
    import netsentinel.web as web

    sample = (
        "Authorization: ApiKey Secret~Key_987654 "
        "Proxy-Authorization: Api-Key Proxy~Secret_1234 "
        "standalone ApiKey standAlone~Key12345"
    )
    once = redact_text(sample)
    assert once == redact_text(once)
    for leak in ("Secret~Key_987654", "Proxy~Secret_1234", "standAlone~Key12345"):
        assert leak not in once
    assert once.count("[REDACTED-TOKEN]") == 3

    probe = tmp_path / "probe.txt"
    probe.write_text("ok", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(priv.os.path, "islink", lambda _p: False)
        mp.setattr(priv.os, "lstat", lambda _p: SimpleNamespace(st_file_attributes=0))
        assert priv.is_symlink_or_reparse(probe) is False

    sarif = json.loads(
        reporter.export_sarif_report(
            {
                "target": "example.com",
                "tls": {
                    "connected": True,
                    "verified": True,
                    "days_remaining": float("-inf"),
                    "sha256_fingerprint": "AA",
                    "sans": [],
                },
            }
        )
    )
    rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    assert "tls_expiring_certificate" not in rule_ids

    with monkeypatch.context() as mp:
        mp.setattr(web, "TEMPLATES_DIR", tmp_path / "missing_templates")
        client = TestClient(web.create_app(db_path=tmp_path / "hud.sqlite"))
        resp = client.get("/")
        assert resp.status_code == 503
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert "NetSentinel Command" in resp.text


def test_cycle_427_apikey_flag_guard_fail_closed_toctou_and_bounded_template_reads(
    tmp_path, monkeypatch
) -> None:
    """Verify (?<!-) CLI guard, fail-closed symlink helpers, pre-replace TOCTOU guard, and bounded reads."""
    import stat
    from types import SimpleNamespace
    import pytest
    from fastapi.testclient import TestClient
    import netsentinel.privacy as priv
    import netsentinel.reporter as reporter
    import netsentinel.web as web

    sample = (
        "token=ApiKey Secret~Key_1234 "
        "hdr=Api-Key Proxy~Secret_99, "
        "--api-key Secret~Key_1234 "
        "-api-key singleHyphen99 "
        "note=the apikey is missing "
        "non-secret value"
    )
    once = redact_text(sample)
    assert once == redact_text(once)
    for leak in ("Secret~Key_1234", "Proxy~Secret_99", "singleHyphen99"):
        assert leak not in once
    assert "token=ApiKey [REDACTED-TOKEN]" in once
    assert "hdr=Api-Key [REDACTED-TOKEN]," in once
    assert "--api-key [REDACTED-SECRET]" in once
    assert "-api-key [REDACTED-SECRET]" in once
    assert "the apikey is missing" in once
    assert "non-secret value" in once

    for bad_path in (None, "", "   ", "bad\x01path.txt"):
        assert priv.is_symlink_or_reparse(bad_path) is True
        assert priv.has_symlink_or_reparse_ancestor(bad_path) is True

    with monkeypatch.context() as mp:
        def _perm_err(_p):
            raise PermissionError("blocked")

        mp.setattr(priv.os.path, "islink", lambda _p: False)
        mp.setattr(priv.os, "lstat", _perm_err)
        assert priv.is_symlink_or_reparse(tmp_path / "perm.txt") is True

    # TOCTOU flip right before os.replace aborts write and cleans up temp file
    out_file = tmp_path / "race.txt"
    orig_fdopen = priv.os.fdopen
    with monkeypatch.context() as mp:
        calls = {"n": 0}
        orig_is_sym = priv.is_symlink_or_reparse

        def _flip_on_third(p):
            if str(p) == str(out_file):
                calls["n"] += 1
                if calls["n"] >= 3:
                    return True
            return orig_is_sym(p)

        mp.setattr(priv, "is_symlink_or_reparse", _flip_on_third)
        mp.setattr(priv.os, "fdopen", orig_fdopen)
        with pytest.raises(ValueError, match="symlink or reparse"):
            priv.atomic_write_text(out_file, "blocked")
    assert not out_file.exists()
    assert list(tmp_path.glob(".ns_*.tmp")) == []

    # Bounded regular-file reading guards web.hud_index and reporter._load_template
    small = tmp_path / "ok.html"
    priv.atomic_write_text(small, "hello world")
    assert priv.read_safe_text_file(small, max_bytes=32) == "hello world"
    with pytest.raises(ValueError, match="maximum safe byte limit"):
        priv.read_safe_text_file(small, max_bytes=4)
    with monkeypatch.context() as mp:
        mp.setattr(priv.os.path, "islink", lambda _p: False)
        mp.setattr(
            priv.os,
            "lstat",
            lambda _p: SimpleNamespace(st_mode=stat.S_IFIFO | 0o600, st_file_attributes=0),
        )
        with pytest.raises(ValueError, match="non-regular"):
            priv.read_safe_text_file(small, max_bytes=32)

    tpl_dir = tmp_path / "tpl"
    tpl_dir.mkdir()
    (tpl_dir / "index.html").write_text("x" * (2 * 1024 * 1024 + 32), encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(web, "TEMPLATES_DIR", tpl_dir)
        client = TestClient(web.create_app(db_path=tmp_path / "oversized.sqlite"))
        resp = client.get("/")
        assert resp.status_code == 503

    with monkeypatch.context() as mp:
        mp.setattr(reporter, "TEMPLATES_DIR", tpl_dir)
        with pytest.raises(ValueError, match="maximum safe byte limit"):
            reporter._load_template("index.html")


def test_cycle_449_hyphen_bearer_nodeids_fail_closed_islink_toctou_static_guard_and_stream_headers(
    tmp_path, monkeypatch
) -> None:
    """Verify hyphenated Bearer nodeids, fail-closed islink/PathLike guards, dev/ino TOCTOU parity, /static symlink guard, and streaming header audit."""
    import errno
    import stat
    from types import SimpleNamespace
    import httpx
    import pytest
    from fastapi.testclient import TestClient
    import netsentinel.http_grader as http_grader
    import netsentinel.privacy as priv
    import netsentinel.web as web

    # 1. Hyphenated Bearer nodeids scrub while prose stays intact
    raw = (
        "non-bearer header; non-bearer check-up; non-secret value; "
        "node[foo-Bearer tokNode88] [203.0.113.55-Bearer tokSecret77]"
    )
    scrubbed = redact_text(raw)
    assert redact_text(scrubbed) == scrubbed
    assert "non-bearer header" in scrubbed
    assert "non-bearer check-up" in scrubbed
    assert "non-secret value" in scrubbed
    for leak in ("tokNode88", "tokSecret77", "203.0.113.55"):
        assert leak not in scrubbed
    assert "node[foo-Bearer [REDACTED-TOKEN]]" in scrubbed
    assert "[[REDACTED-IP]-Bearer [REDACTED-TOKEN]]" in scrubbed

    # 2. Fail-closed path coercing & islink/lstat OSError guards
    for bad_path in (None, 123, "", "   ", "bad\x00file"):
        assert priv.is_symlink_or_reparse(bad_path) is True
        assert priv.has_symlink_or_reparse_ancestor(bad_path) is True

    sample = tmp_path / "safe.html"
    sample.write_text("<html>ok</html>", encoding="utf-8")

    with monkeypatch.context() as mp:
        mp.setattr(priv.os.path, "islink", lambda _p: (_ for _ in ()).throw(OSError(errno.ELOOP, "loop")))
        assert priv.is_symlink_or_reparse(sample) is True

    # 3. read_safe_text_file dev/ino TOCTOU parity, pre-open size check & fd size check
    with monkeypatch.context() as mp:
        mp.setattr(priv, "is_symlink_or_reparse", lambda _p: False)
        mp.setattr(priv, "has_symlink_or_reparse_ancestor", lambda _p: False)
        mp.setattr(
            priv.os,
            "lstat",
            lambda _p: SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_size=999999, st_dev=1, st_ino=10),
        )
        with pytest.raises(ValueError, match="maximum safe byte limit"):
            priv.read_safe_text_file(sample, max_bytes=32)

        mp.setattr(
            priv.os,
            "lstat",
            lambda _p: SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_size=10, st_dev=1, st_ino=10),
        )
        mp.setattr(
            priv.os,
            "fstat",
            lambda _fd: SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_size=10, st_dev=1, st_ino=20),
        )
        with pytest.raises(ValueError, match="TOCTOU mismatch"):
            priv.read_safe_text_file(sample, max_bytes=32)

        mp.setattr(
            priv.os,
            "fstat",
            lambda _fd: SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_size=999999, st_dev=1, st_ino=10),
        )
        with pytest.raises(ValueError, match="maximum safe byte limit"):
            priv.read_safe_text_file(sample, max_bytes=32)

    # 4. web.create_app skips mounting /static when STATIC_DIR is flagged symlink/reparse
    with monkeypatch.context() as mp:
        orig_sym = web.is_symlink_or_reparse
        mp.setattr(web, "is_symlink_or_reparse", lambda p: True if str(p) == str(web.STATIC_DIR) else orig_sym(p))
        app = web.create_app(db_path=tmp_path / "static_sym.sqlite")
        client = TestClient(app)
        assert not any(getattr(r, "path", None) == "/static" for r in app.routes)
        assert client.get("/static/styles.css").status_code == 404

    # 5. audit_http_headers streams response headers without buffering huge bodies
    class _StreamBody(httpx.SyncByteStream):
        def __iter__(self):
            raise AssertionError("Body stream should not be consumed while grading headers")
            yield b""

    def _huge_body_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
                "Content-Security-Policy": "default-src 'self'",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
            },
            stream=_StreamBody(),
        )

    real_client = httpx.Client
    with monkeypatch.context() as mp:
        mp.setattr(
            http_grader.httpx,
            "Client",
            lambda **kw: real_client(transport=httpx.MockTransport(_huge_body_handler), **kw),
        )
        graded = http_grader.audit_http_headers("https://example.com/", timeout=2.0)
        assert graded["reachable"] is True
        assert graded["grade"] == "A+"
        assert graded["status_code"] == 200


def test_cycle_473_hyphen_prose_kv_dmarc_pct_and_cors_null() -> None:
    """Verify basic check-up/non-secret=keepme preservation, out-of-range DMARC pct penalty, and null-origin CORS advisories."""
    from netsentinel import dns_audit, http_grader, privacy

    sample = (
        "non-secret=keepme non-token=safe non-password=keep "
        "basic check-up complete token pre-flight passed api-key read-only mode "
        "node[foo-Bearer tokNode88] Basic Secret-Auth99 Api-Key ab_cd12 app-token=HyphenTok88 "
        "helper-203.0.113.77-token=secretVal99.cmd secret=RealPass12"
    )
    cleaned = privacy.redact_text(sample)
    assert privacy.redact_text(cleaned) == cleaned
    for kept in (
        "non-secret=keepme",
        "non-token=safe",
        "non-password=keep",
        "basic check-up complete",
        "token pre-flight passed",
        "api-key read-only mode",
    ):
        assert kept in cleaned
    for leak in ("tokNode88", "Secret-Auth99", "ab_cd12", "HyphenTok88", "secretVal99", "RealPass12", "203.0.113.77"):
        assert leak not in cleaned
    assert "node[foo-Bearer [REDACTED-TOKEN]]" in cleaned
    assert "app-token=[REDACTED-SECRET]" in cleaned
    assert "helper-[REDACTED-IP]-token=[REDACTED-SECRET]" in cleaned
    assert "secret=[REDACTED-SECRET]" in cleaned

    dmarc_bad = dns_audit.parse_dmarc_record("v=DMARC1; p=reject; pct=150; rua=mailto:sec@example.org")
    assert dmarc_bad["pct"] == 100
    assert any("Invalid DMARC 'pct=150'" in f for f in dmarc_bad["findings"])

    dmarc_nan = dns_audit.parse_dmarc_record("v=DMARC1; p=reject; pct=oops; rua=mailto:sec@example.org")
    assert dmarc_nan["pct"] == 100
    assert any("Invalid DMARC 'pct=oops'" in f for f in dmarc_nan["findings"])

    cors_null_cred = http_grader.grade_security_headers(
        {
            "Access-Control-Allow-Origin": "null",
            "Access-Control-Allow-Credentials": "true",
        },
        is_https=True,
    )
    cors_adv = next(a for a in cors_null_cred["advisories"] if a["header"] == "Access-Control-Allow-Origin")
    assert cors_adv["severity"] == "HIGH"
    assert "'null' CORS origin" in cors_adv["note"]









