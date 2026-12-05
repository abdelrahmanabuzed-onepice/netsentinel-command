"""DNS, MX, SPF, and DMARC record parser and auditor."""

from __future__ import annotations

import socket
from typing import Any, Optional, Sequence

from netsentinel.config import DEFAULT_DNS_TIMEOUT
from netsentinel.privacy import redact_ip, redact_text

try:
    import dns.exception
    import dns.resolver

    HAS_DNSPYTHON = True
except ImportError:  # pragma: no cover
    dns = None  # type: ignore[assignment]
    HAS_DNSPYTHON = False

_SPF_LOOKUP_PREFIXES = ("include:", "a", "mx", "ptr", "exists:", "redirect=")


def _normalize_txt(raw: str) -> str:
    text = raw.strip()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        text = text[1:-1]
    # Join multi-chunk quoted TXT strings like '"v=spf1 " "~all"'
    if '" "' in text:
        text = text.replace('" "', "")
    return " ".join(text.split())


def parse_spf_record(record: str, *, allow_loopback: bool = False) -> dict[str, Any]:
    """Parse and audit an SPF TXT record per RFC 7208."""
    cleaned = _normalize_txt(record)
    if not cleaned:
        return {
            "present": False,
            "valid": False,
            "status": "missing",
            "score": 0,
            "all_mechanism": None,
            "dns_lookups": 0,
            "mechanisms": [],
            "modifiers": {},
            "findings": ["No SPF record provided."],
            "raw_record": "",
        }

    tokens = cleaned.split()
    if tokens[0].lower() != "v=spf1":
        return {
            "present": True,
            "valid": False,
            "status": "invalid",
            "score": 0,
            "all_mechanism": None,
            "dns_lookups": 0,
            "mechanisms": [],
            "modifiers": {},
            "findings": ["Record does not start with 'v=spf1'."],
            "raw_record": redact_text(cleaned, allow_loopback=allow_loopback),
        }

    mechanisms: list[str] = []
    modifiers: dict[str, str] = {}
    dns_lookups = 0
    all_mech: Optional[str] = None
    findings: list[str] = []

    for tok in tokens[1:]:
        low = tok.lower()
        if "=" in tok and not low.startswith(("ip4:", "ip6:", "include:", "exists:", "a:", "mx:", "ptr:")):
            key, val = tok.split("=", 1)
            modifiers[key.lower()] = val
            if key.lower() == "redirect":
                dns_lookups += 1
            continue

        mechanisms.append(tok)
        qualifier = "+"
        body = low
        if low[0] in ("+", "-", "~", "?"):
            qualifier = low[0]
            body = low[1:]

        if body == "all":
            all_mech = f"{qualifier}all"
        elif (
            body == "a"
            or body.startswith("a:")
            or body.startswith("a/")
            or body == "mx"
            or body.startswith("mx:")
            or body.startswith("mx/")
            or body == "ptr"
            or body.startswith("ptr:")
            or body.startswith("include:")
            or body.startswith("exists:")
        ):
            dns_lookups += 1

    score = 40
    status = "moderate"

    if all_mech == "-all":
        score += 45
        status = "strong"
        findings.append("Hardfail '-all' enforces strict sender rejection.")
    elif all_mech == "~all":
        score += 30
        status = "moderate"
        findings.append("Softfail '~all' marks unauthorized senders; consider '-all' once validated.")
    elif all_mech == "?all":
        score += 5
        status = "weak"
        findings.append("Neutral '?all' provides no spoofing protection.")
    elif all_mech == "+all":
        score = 5
        status = "critical"
        findings.append("CRITICAL: '+all' authorizes the entire internet to spoof this domain.")
    elif "redirect" in modifiers:
        score += 25
        status = "moderate"
        findings.append(f"Policy delegates via redirect={modifiers['redirect']}.")
    else:
        status = "weak"
        findings.append("Missing terminating 'all' mechanism; implicit neutral behavior.")

    if dns_lookups > 10:
        score = max(0, score - 25)
        if status == "strong":
            status = "weak"
        findings.append(
            f"RFC 7208 limit exceeded: {dns_lookups} DNS-lookup mechanisms (max 10)."
        )
    else:
        score += 15

    score = max(0, min(100, score))

    return {
        "present": True,
        "valid": True,
        "status": status,
        "score": score,
        "all_mechanism": all_mech,
        "dns_lookups": dns_lookups,
        "mechanisms": [redact_text(m, allow_loopback=allow_loopback) for m in mechanisms],
        "modifiers": {k: redact_text(v, allow_loopback=allow_loopback) for k, v in modifiers.items()},
        "findings": findings,
        "raw_record": redact_text(cleaned, allow_loopback=allow_loopback),
    }


def parse_dmarc_record(record: str, *, allow_loopback: bool = False) -> dict[str, Any]:
    """Parse and audit a DMARC TXT record per RFC 7489."""
    cleaned = _normalize_txt(record)
    if not cleaned:
        return {
            "present": False,
            "valid": False,
            "status": "missing",
            "score": 0,
            "policy": None,
            "subdomain_policy": None,
            "pct": 100,
            "rua": [],
            "ruf": [],
            "tags": {},
            "findings": ["No DMARC record found at _dmarc."],
            "raw_record": "",
        }

    parts = [p.strip() for p in cleaned.split(";") if p.strip()]
    tags: dict[str, str] = {}
    for part in parts:
        if "=" not in part:
            return {
                "present": True,
                "valid": False,
                "status": "invalid",
                "score": 0,
                "policy": None,
                "subdomain_policy": None,
                "pct": 100,
                "rua": [],
                "ruf": [],
                "tags": {},
                "findings": [f"Malformed DMARC tag: {redact_text(repr(part), allow_loopback=allow_loopback)}"],
                "raw_record": redact_text(cleaned, allow_loopback=allow_loopback),
            }
        key, val = part.split("=", 1)
        tags[key.strip().lower()] = val.strip()

    if tags.get("v", "").upper() != "DMARC1":
        return {
            "present": True,
            "valid": False,
            "status": "invalid",
            "score": 0,
            "policy": None,
            "subdomain_policy": None,
            "pct": 100,
            "rua": [],
            "ruf": [],
            "tags": {k: redact_text(v, allow_loopback=allow_loopback) for k, v in tags.items()},
            "findings": ["DMARC record missing valid 'v=DMARC1' version tag."],
            "raw_record": redact_text(cleaned, allow_loopback=allow_loopback),
        }

    policy = tags.get("p", "").lower()
    if policy not in ("none", "quarantine", "reject"):
        return {
            "present": True,
            "valid": False,
            "status": "invalid",
            "score": 10,
            "policy": policy or None,
            "subdomain_policy": tags.get("sp"),
            "pct": 100,
            "rua": [],
            "ruf": [],
            "tags": {k: redact_text(v, allow_loopback=allow_loopback) for k, v in tags.items()},
            "findings": ["DMARC record missing valid enforcement policy 'p=' (none|quarantine|reject)."],
            "raw_record": redact_text(cleaned, allow_loopback=allow_loopback),
        }

    pct_raw = tags.get("pct", "100")
    try:
        pct = max(0, min(100, int(pct_raw)))
    except ValueError:
        pct = 100

    rua = [redact_text(x.strip(), allow_loopback=allow_loopback) for x in tags.get("rua", "").split(",") if x.strip()]
    ruf = [redact_text(x.strip(), allow_loopback=allow_loopback) for x in tags.get("ruf", "").split(",") if x.strip()]
    sp = tags.get("sp", policy).lower()

    findings: list[str] = []
    if policy == "reject":
        score = 85
        status = "strong"
        findings.append("Policy 'p=reject' blocks unauthenticated mail.")
    elif policy == "quarantine":
        score = 70
        status = "moderate"
        findings.append("Policy 'p=quarantine' isolates failing messages; consider 'p=reject'.")
    else:
        score = 35
        status = "weak"
        findings.append("Policy 'p=none' is monitor-only and does not prevent spoofing.")

    if rua:
        score += 15
        findings.append(f"Aggregate reporting enabled ({len(rua)} RUA endpoint(s)).")
    else:
        findings.append("Missing 'rua=' aggregate reporting URI.")

    if pct < 100:
        score = max(10, score - 15)
        findings.append(f"Partial rollout 'pct={pct}' applies policy to only {pct}% of traffic.")

    score = max(0, min(100, score))

    return {
        "present": True,
        "valid": True,
        "status": status,
        "score": score,
        "policy": policy,
        "subdomain_policy": sp,
        "pct": pct,
        "rua": rua,
        "ruf": ruf,
        "tags": {k: redact_text(v, allow_loopback=allow_loopback) for k, v in tags.items()},
        "findings": findings,
        "raw_record": redact_text(cleaned, allow_loopback=allow_loopback),
    }


def _extract_answers(ans: Any) -> list[str]:
    if ans is None:
        return []
    out: list[str] = []
    for item in ans:
        if isinstance(item, str):
            out.append(item)
        elif hasattr(item, "strings"):
            joined = "".join(
                s.decode("utf-8", errors="replace") if isinstance(s, bytes) else str(s)
                for s in item.strings
            )
            out.append(joined)
        else:
            out.append(str(item))
    return out


def _resolve_type(
    resolver_obj: Any,
    qname: str,
    rdtype: str,
) -> tuple[list[str], Optional[str]]:
    try:
        ans = resolver_obj.resolve(qname, rdtype)
        return _extract_answers(ans), None
    except Exception as exc:
        exc_name = type(exc).__name__
        if exc_name in ("NXDOMAIN", "NoAnswer", "YXDOMAIN"):
            return [], None
        return [], f"{exc_name}: {exc}"


def _fallback_socket_ips(domain: str, family: int) -> list[str]:
    ips: list[str] = []
    try:
        infos = socket.getaddrinfo(domain, None, family, socket.SOCK_STREAM)
        for info in infos:
            ip = info[4][0]
            if ip not in ips:
                ips.append(ip)
    except OSError:
        pass
    return ips


def lookup_dns_records(
    domain: str,
    *,
    resolver: Optional[Any] = None,
    timeout: float = DEFAULT_DNS_TIMEOUT,
    allow_loopback: bool = False,
) -> dict[str, Any]:
    """Query DNS (A, AAAA, MX, NS, TXT) and audit SPF + DMARC policies."""
    clean_domain = domain.strip().rstrip(".").lower()
    if not clean_domain:
        raise ValueError("Domain cannot be empty.")

    active_resolver = resolver
    if active_resolver is None and HAS_DNSPYTHON:
        r = dns.resolver.Resolver()
        r.lifetime = timeout
        r.timeout = timeout
        active_resolver = r

    errors: dict[str, str] = {}
    a_records: list[str] = []
    aaaa_records: list[str] = []
    mx_records: list[dict[str, Any]] = []
    ns_records: list[str] = []
    txt_records: list[str] = []
    dmarc_txt_records: list[str] = []

    if active_resolver is not None:
        raw_a, err_a = _resolve_type(active_resolver, clean_domain, "A")
        if err_a:
            errors["A"] = redact_text(err_a, allow_loopback=allow_loopback)
        a_records = raw_a or _fallback_socket_ips(clean_domain, socket.AF_INET)

        raw_aaaa, err_aaaa = _resolve_type(active_resolver, clean_domain, "AAAA")
        if err_aaaa:
            errors["AAAA"] = redact_text(err_aaaa, allow_loopback=allow_loopback)
        aaaa_records = raw_aaaa or _fallback_socket_ips(clean_domain, socket.AF_INET6)

        raw_mx, err_mx = _resolve_type(active_resolver, clean_domain, "MX")
        if err_mx:
            errors["MX"] = redact_text(err_mx, allow_loopback=allow_loopback)
        for mx_str in raw_mx:
            parts = mx_str.strip().split(None, 1)
            if len(parts) == 2 and parts[0].isdigit():
                mx_records.append(
                    {"preference": int(parts[0]), "exchange": parts[1].rstrip(".")}
                )
            else:
                mx_records.append({"preference": 0, "exchange": mx_str.rstrip(".")})
        mx_records.sort(key=lambda m: (m["preference"], m["exchange"]))

        raw_ns, err_ns = _resolve_type(active_resolver, clean_domain, "NS")
        if err_ns:
            errors["NS"] = redact_text(err_ns, allow_loopback=allow_loopback)
        ns_records = [n.rstrip(".") for n in raw_ns]

        raw_txt, err_txt = _resolve_type(active_resolver, clean_domain, "TXT")
        if err_txt:
            errors["TXT"] = redact_text(err_txt, allow_loopback=allow_loopback)
        txt_records = [_normalize_txt(t) for t in raw_txt]

        raw_dmarc, err_dmarc = _resolve_type(
            active_resolver, f"_dmarc.{clean_domain}", "TXT"
        )
        if err_dmarc:
            errors["DMARC"] = redact_text(err_dmarc, allow_loopback=allow_loopback)
        dmarc_txt_records = [_normalize_txt(t) for t in raw_dmarc]
    else:
        a_records = _fallback_socket_ips(clean_domain, socket.AF_INET)
        aaaa_records = _fallback_socket_ips(clean_domain, socket.AF_INET6)

    spf_candidates = [t for t in txt_records if t.lower().startswith("v=spf1")]
    if spf_candidates:
        spf_audit = parse_spf_record(spf_candidates[0], allow_loopback=allow_loopback)
        if len(spf_candidates) > 1:
            spf_audit["findings"].append(
                f"Multiple SPF records detected ({len(spf_candidates)}); RFC 7208 permits only one."
            )
            spf_audit["score"] = max(0, spf_audit["score"] - 20)
            spf_audit["valid"] = False
            spf_audit["status"] = "invalid"
    else:
        spf_audit = parse_spf_record("", allow_loopback=allow_loopback)

    dmarc_candidates = [t for t in dmarc_txt_records if t.lower().startswith("v=dmarc1")]
    if dmarc_candidates:
        dmarc_audit = parse_dmarc_record(
            dmarc_candidates[0], allow_loopback=allow_loopback
        )
        if len(dmarc_candidates) > 1:
            dmarc_audit["findings"].append(
                f"Multiple DMARC records detected ({len(dmarc_candidates)}); only one is permitted."
            )
            dmarc_audit["score"] = max(0, dmarc_audit["score"] - 20)
    else:
        dmarc_audit = parse_dmarc_record("", allow_loopback=allow_loopback)

    overall_score = round((spf_audit["score"] + dmarc_audit["score"]) / 2)

    return {
        "domain": clean_domain,
        "records": {
            "A": [redact_ip(ip, allow_loopback=allow_loopback) for ip in a_records],
            "AAAA": [redact_ip(ip, allow_loopback=allow_loopback) for ip in aaaa_records],
            "MX": mx_records,
            "NS": ns_records,
            "TXT": [redact_text(t, allow_loopback=allow_loopback) for t in txt_records],
        },
        "spf": spf_audit,
        "dmarc": dmarc_audit,
        "mail_security_score": overall_score,
        "errors": errors,
    }
