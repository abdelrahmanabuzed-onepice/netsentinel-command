"""Tests for DNS / MX / SPF / DMARC parser and mocked resolver audit."""

from __future__ import annotations

from netsentinel.config import REDACTED_IP_TOKEN
from netsentinel.dns_audit import (
    lookup_dns_records,
    parse_bimi_record,
    parse_dkim_record,
    parse_dmarc_record,
    parse_mta_sts_record,
    parse_spf_record,
)


def test_parse_spf_strong_and_ip_redaction() -> None:
    res = parse_spf_record("v=spf1 ip4:198.51.100.10 include:_spf.example.com -all")
    assert res["valid"] is True
    assert res["status"] == "strong"
    assert res["all_mechanism"] == "-all"
    assert res["dns_lookups"] == 1
    assert res["score"] == 100
    assert "198.51.100.10" not in res["raw_record"]
    assert REDACTED_IP_TOKEN in res["raw_record"]


def test_parse_spf_critical_plus_all_and_lookup_limit() -> None:
    crit = parse_spf_record("v=spf1 +all")
    assert crit["status"] == "critical"
    assert crit["all_mechanism"] == "+all"
    assert crit["score"] <= 20

    too_many = parse_spf_record(
        "v=spf1 " + " ".join(f"include:s{i}.example.com" for i in range(11)) + " -all"
    )
    assert too_many["dns_lookups"] == 11
    assert any("10" in f for f in too_many["findings"])


def test_parse_dmarc_policies() -> None:
    strong = parse_dmarc_record(
        "v=DMARC1; p=reject; sp=reject; pct=100; rua=mailto:dmarc@example.com"
    )
    assert strong["valid"] is True
    assert strong["status"] == "strong"
    assert strong["score"] == 100
    assert strong["policy"] == "reject"

    weak = parse_dmarc_record("v=DMARC1; p=none; pct=50")
    assert weak["valid"] is True
    assert weak["status"] == "weak"
    assert weak["pct"] == 50
    assert weak["score"] < 50

    invalid = parse_dmarc_record("v=SPF1; p=reject")
    assert invalid["valid"] is False
    assert invalid["status"] == "invalid"

    with_ip = parse_dmarc_record("v=DMARC1; p=reject; rua=mailto:sec@198.51.100.77")
    assert "198.51.100.77" not in with_ip["raw_record"]
    assert REDACTED_IP_TOKEN in with_ip["rua"][0]


class _FakeResolver:
    def __init__(self, zone: dict[tuple[str, str], list[str]]) -> None:
        self.zone = zone

    def resolve(self, qname: str, rdtype: str) -> list[str]:
        key = (qname.lower(), rdtype.upper())
        if key not in self.zone:
            raise KeyError("NXDOMAIN")
        return self.zone[key]


def test_lookup_dns_records_with_mock_resolver_and_redaction() -> None:
    fake = _FakeResolver(
        {
            ("example.org", "A"): ["93.184.216.34"],
            ("example.org", "AAAA"): ["2606:2800:220:1:248:1893:25c8:1946"],
            ("example.org", "MX"): ["20 mx2.example.org.", "10 mx1.example.org."],
            ("example.org", "NS"): ["ns1.example.org."],
            ("example.org", "TXT"): ["v=spf1 ip4:93.184.216.34 include:_spf.example.org ~all"],
            ("_dmarc.example.org", "TXT"): ["v=DMARC1; p=quarantine; rua=mailto:sec@example.org"],
        }
    )
    report = lookup_dns_records("Example.ORG.", resolver=fake)
    assert report["domain"] == "example.org"
    assert report["records"]["A"] == [REDACTED_IP_TOKEN]
    assert report["records"]["AAAA"] == [REDACTED_IP_TOKEN]
    assert report["records"]["MX"][0]["exchange"] == "mx1.example.org"
    assert report["spf"]["status"] == "moderate"
    assert report["dmarc"]["policy"] == "quarantine"
    assert report["mail_security_score"] >= 80


def test_parse_dkim_record_and_selector_lookup() -> None:
    import base64

    key_2048 = base64.b64encode(b"x" * 290).decode("ascii")
    strong = parse_dkim_record(f"v=DKIM1; k=rsa; t=s; p={key_2048}", selector="google")
    assert strong["present"] is True
    assert strong["valid"] is True
    assert strong["status"] == "strong"
    assert strong["key_bits"] == 2048
    assert strong["score"] == 100

    key_1024 = base64.b64encode(b"y" * 160).decode("ascii")
    weak = parse_dkim_record(f"v=DKIM1; k=rsa; t=y; p={key_1024}", selector="legacy")
    assert weak["valid"] is True
    assert weak["key_bits"] == 1024
    assert weak["score"] < 65
    assert any("t=y" in f for f in weak["findings"])

    revoked = parse_dkim_record("v=DKIM1; k=rsa; p=", selector="old")
    assert revoked["revoked"] is True
    assert revoked["valid"] is False
    assert revoked["status"] == "revoked"
    assert revoked["score"] == 0

    fake = _FakeResolver(
        {
            ("example.org", "TXT"): ["v=spf1 -all"],
            ("_dmarc.example.org", "TXT"): ["v=DMARC1; p=reject; rua=mailto:sec@example.org"],
            ("google._domainkey.example.org", "TXT"): [f"v=DKIM1; k=rsa; p={key_2048}"],
        }
    )
    report = lookup_dns_records("example.org", resolver=fake, dkim_selectors=["google", "missing"])
    assert "dkim" in report
    assert report["dkim"]["found_count"] == 1
    assert report["dkim"]["best_score"] == 100
    assert report["dkim"]["results"][0]["selector"] == "google"
    assert report["dkim"]["results"][1]["status"] == "missing"
    assert report["mail_security_score"] == 100


def test_caa_and_mta_sts_audit() -> None:
    sts_ok = parse_mta_sts_record("v=STSv1; id=2026120601")
    assert sts_ok["present"] is True
    assert sts_ok["valid"] is True
    assert sts_ok["id"] == "2026120601"

    sts_bad = parse_mta_sts_record("v=STSv1;")
    assert sts_bad["present"] is True
    assert sts_bad["valid"] is False

    fake = _FakeResolver(
        {
            ("example.org", "CAA"): ['0 issue "letsencrypt.org"'],
            ("_mta-sts.example.org", "TXT"): ["v=STSv1; id=2026120601"],
            ("example.org", "TXT"): ["v=spf1 -all"],
            ("_dmarc.example.org", "TXT"): ["v=DMARC1; p=reject"],
        }
    )
    report = lookup_dns_records("example.org", resolver=fake)
    assert report["records"]["CAA"] == ['0 issue "letsencrypt.org"']
    assert report["mta_sts"]["valid"] is True
    assert report["mta_sts"]["id"] == "2026120601"


def test_dmarc_strict_alignment_bimi_and_domain_crlf_guard() -> None:
    import pytest

    strict_dmarc = parse_dmarc_record(
        "v=DMARC1; p=reject; adkim=s; aspf=s; rua=mailto:dmarc@example.org"
    )
    assert strict_dmarc["adkim"] == "s"
    assert strict_dmarc["aspf"] == "s"
    assert any("adkim=s, aspf=s" in f for f in strict_dmarc["findings"])

    bimi_ok = parse_bimi_record(
        "v=BIMI1; l=https://example.org/brand.svg; a=https://example.org/vmc.pem"
    )
    assert bimi_ok["present"] is True
    assert bimi_ok["valid"] is True

    bimi_insecure = parse_bimi_record("v=BIMI1; l=http://example.org/brand.svg")
    assert bimi_insecure["valid"] is False

    fake = _FakeResolver(
        {
            ("example.org", "TXT"): ["v=spf1 -all"],
            ("_dmarc.example.org", "TXT"): ["v=DMARC1; p=reject; adkim=s; aspf=s"],
            ("default._bimi.example.org", "TXT"): ["v=BIMI1; l=https://example.org/logo.svg"],
        }
    )
    report = lookup_dns_records("example.org", resolver=fake)
    assert report["bimi"]["valid"] is True
    assert "logo.svg" in report["bimi"]["logo_url"]

    with pytest.raises(ValueError, match="control characters"):
        lookup_dns_records("example.org\r\n", resolver=fake)


def test_cycle300_dmarc_pct0_tab_ssrf_port_bool_and_dns_timeout() -> None:
    import pytest
    from netsentinel.http_grader import audit_http_headers
    from netsentinel.privacy import validate_ssrf_target
    from netsentinel.scanner import scan_port, scan_ports
    from netsentinel.tls_inspector import inspect_tls

    # 1. DMARC p=reject/quarantine + pct=0 cannot report status='strong' or score >= 85
    dmarc_zero = parse_dmarc_record("v=DMARC1; p=reject; pct=0; rua=mailto:d@example.org")
    assert dmarc_zero["status"] == "weak"
    assert dmarc_zero["score"] <= 40
    assert any("pct=0" in f for f in dmarc_zero["findings"])

    fake = _FakeResolver({})
    for bad_dom in ("example.org\t", "example.org%09", "example.org%00"):
        with pytest.raises(ValueError, match="control characters"):
            lookup_dns_records(bad_dom, resolver=fake)
    with pytest.raises(ValueError):
        lookup_dns_records("example.org", resolver=fake, timeout=float("nan"))

    # 2. Tab / %09 SSRF validation in validate_ssrf_target & audit_http_headers
    for bad_host in ("example.org\t", "example.org%09"):
        with pytest.raises(ValueError, match="control characters"):
            validate_ssrf_target(bad_host)
        with pytest.raises(ValueError, match="control characters"):
            audit_http_headers(f"https://{bad_host}")

    # 3. scan_port, scan_ports, and inspect_tls reject bool port/max_workers & SNI control chars
    with pytest.raises(ValueError):
        scan_port("127.0.0.1", True, allow_loopback=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        scan_ports("127.0.0.1", [80], max_workers=True, allow_loopback=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        inspect_tls("127.0.0.1", True, allow_loopback=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="control characters"):
        inspect_tls("127.0.0.1", 443, server_name="evil.local\r\n", allow_loopback=True)


def test_cycle496_spf_cidrs_ptr_dmarc_sp_none_weak_exp_ciphers_and_auth_kv() -> None:
    from netsentinel.privacy import redact_text
    from netsentinel.tls_inspector import classify_tls_weaknesses

    # 1. SPF wildcard /0, overly broad /8, local CIDR, ptr, and negative exclusion safety
    wild = parse_spf_record("v=spf1 ip4:0.0.0.0/0 -all")
    assert wild["status"] == "critical"
    assert wild["score"] <= 10
    assert wild["broad_cidrs"] == ["ip4:0.0.0.0/0"]

    wild6 = parse_spf_record("v=spf1 ip6:::/0 -all")
    assert wild6["status"] == "critical"
    assert wild6["broad_cidrs"] == ["ip6:::/0"]

    broad = parse_spf_record("v=spf1 ip4:198.0.0.0/8 -all")
    assert broad["status"] == "weak"
    assert broad["score"] == 80
    assert len(broad["broad_cidrs"]) == 1

    priv = parse_spf_record("v=spf1 ip4:10.0.0.0/24 -all")
    assert priv["private_cidrs"] == [f"ip4:{REDACTED_IP_TOKEN}/24"]
    assert priv["score"] == 95

    ptr_rec = parse_spf_record("v=spf1 ptr -all")
    assert ptr_rec["score"] == 95
    assert any("ptr" in f.lower() for f in ptr_rec["findings"])

    excl_ok = parse_spf_record("v=spf1 ip4:198.51.100.10 -ip4:0.0.0.0/0 -all")
    assert excl_ok["status"] == "strong"
    assert excl_ok["score"] == 100
    assert excl_ok["broad_cidrs"] == []

    # 2. DMARC p=reject + sp=none downgrades strong posture and warns
    dmarc_sp = parse_dmarc_record("v=DMARC1; p=reject; sp=none; rua=mailto:d@example.org")
    assert dmarc_sp["status"] == "moderate"
    assert dmarc_sp["score"] == 85
    assert any("sp=none" in f for f in dmarc_sp["findings"])

    # 3. TLS weak cipher regex catches EXP-*, ADH-*, DES-CBC3-* while passing ECDHE/TLS 1.3
    for bad_cipher in ("EXP-EDH-RSA-DES-CBC-SHA", "ADH-AES256-SHA", "DES-CBC3-SHA", "RC2-CBC-MD5"):
        warns = classify_tls_weaknesses("TLSv1.2", bad_cipher, 128)
        assert any("Weak cipher suite" in w for w in warns)
    assert classify_tls_weaknesses("TLSv1.3", "TLS_AES_256_GCM_SHA384", 256) == []

    # 4. privacy.redact_text scrubs auth= and compound -auth= while preserving non-auth=keep
    sample = "non-auth=keep auth=MyAuthSecret proxy-auth=ProxyTok88 --auth=CliAuthVal"
    scrubbed = redact_text(sample)
    assert "non-auth=keep" in scrubbed
    for secret in ("MyAuthSecret", "ProxyTok88", "CliAuthVal"):
        assert secret not in scrubbed
    assert "auth=[REDACTED-SECRET]" in scrubbed
    assert "proxy-auth=[REDACTED-SECRET]" in scrubbed
    assert "--auth=[REDACTED-SECRET]" in scrubbed

