"""Tests for DNS / MX / SPF / DMARC parser and mocked resolver audit."""

from __future__ import annotations

from netsentinel.config import REDACTED_IP_TOKEN
from netsentinel.dns_audit import (
    lookup_dns_records,
    parse_dmarc_record,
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
