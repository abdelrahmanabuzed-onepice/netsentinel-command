"""DNS, MX, SPF, and DMARC record parser and auditor."""

from __future__ import annotations

import base64
import binascii
import ipaddress
import socket
from typing import Any, Optional, Sequence

from netsentinel.config import DEFAULT_DNS_TIMEOUT
from netsentinel.privacy import (
    classify_ip,
    redact_ip,
    redact_text,
    sanitize_data,
    validate_positive_timeout,
)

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


def parse_spf_record(
    record: str,
    *,
    allow_loopback: bool = False,
    allow_private: bool = False,
) -> dict[str, Any]:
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
            "broad_cidrs": [],
            "private_cidrs": [],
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
            "broad_cidrs": [],
            "private_cidrs": [],
            "findings": ["Record does not start with 'v=spf1'."],
            "raw_record": redact_text(cleaned, allow_loopback=allow_loopback, allow_private=allow_private),
        }

    mechanisms: list[str] = []
    modifiers: dict[str, str] = {}
    dns_lookups = 0
    all_mech: Optional[str] = None
    findings: list[str] = []
    has_ptr = False
    has_wildcard_cidr = False
    broad_cidrs: list[str] = []
    private_cidrs: list[str] = []
    malformed_cidrs: list[str] = []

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
        elif body == "ptr" or body.startswith("ptr:"):
            dns_lookups += 1
            has_ptr = True
        elif body.startswith(("ip4:", "ip6:")):
            proto, raw_cidr = body.split(":", 1)
            expected_ver = 4 if proto == "ip4" else 6
            try:
                net = ipaddress.ip_network(raw_cidr, strict=False)
                if net.version != expected_ver:
                    raise ValueError("IP version mismatch")
            except ValueError:
                malformed_cidrs.append(f"{proto}:{raw_cidr}")
                continue
            if qualifier in ("+", "?"):
                label = f"{proto}:{net}"
                if net.prefixlen == 0:
                    has_wildcard_cidr = True
                    broad_cidrs.append(label)
                elif (expected_ver == 4 and net.prefixlen <= 15) or (expected_ver == 6 and net.prefixlen <= 31):
                    broad_cidrs.append(label)
                elif classify_ip(str(net.network_address)) in ("private", "loopback") or net.is_multicast:
                    private_cidrs.append(label)
        elif (
            body == "a"
            or body.startswith("a:")
            or body.startswith("a/")
            or body == "mx"
            or body.startswith("mx:")
            or body.startswith("mx/")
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

    if has_ptr:
        score = max(0, score - 5)
        findings.append("Deprecated 'ptr' mechanism triggers fragile reverse DNS lookups (RFC 7208).")
    if has_wildcard_cidr:
        score = min(score, 10)
        status = "critical"
        findings.append("CRITICAL: Wildcard SPF CIDR (/0) authorizes arbitrary internet hosts to pass.")
    elif broad_cidrs:
        score = max(0, score - 20)
        if status == "strong":
            status = "weak"
        findings.append("Overly broad SPF CIDR prefix authorizes excessive external IP space.")
    if private_cidrs:
        score = max(0, score - 5)
        findings.append("SPF authorizes non-routable/local IP network, ineffective for public delivery.")
    if malformed_cidrs:
        score = max(0, score - 10)
        findings.append("Malformed SPF 'ip4:'/'ip6:' network specification detected.")

    score = max(0, min(100, score))

    return {
        "present": True,
        "valid": True,
        "status": status,
        "score": score,
        "all_mechanism": all_mech,
        "dns_lookups": dns_lookups,
        "mechanisms": [redact_text(m, allow_loopback=allow_loopback, allow_private=allow_private) for m in mechanisms],
        "modifiers": {k: redact_text(v, allow_loopback=allow_loopback, allow_private=allow_private) for k, v in modifiers.items()},
        "broad_cidrs": [redact_text(c, allow_loopback=allow_loopback, allow_private=allow_private) for c in broad_cidrs],
        "private_cidrs": [redact_text(c, allow_loopback=allow_loopback, allow_private=allow_private) for c in private_cidrs],
        "findings": findings,
        "raw_record": redact_text(cleaned, allow_loopback=allow_loopback, allow_private=allow_private),
    }


def parse_dmarc_record(
    record: str,
    *,
    allow_loopback: bool = False,
    allow_private: bool = False,
) -> dict[str, Any]:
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
            "raw_record": redact_text(cleaned, allow_loopback=allow_loopback, allow_private=allow_private),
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
            "raw_record": redact_text(cleaned, allow_loopback=allow_loopback, allow_private=allow_private),
        }

    pct_raw = tags.get("pct", "100")
    pct_invalid_msg: Optional[str] = None
    try:
        raw_pct_val = int(pct_raw)
        if raw_pct_val < 0 or raw_pct_val > 100:
            pct_invalid_msg = (
                f"Invalid DMARC 'pct={redact_text(pct_raw, allow_loopback=allow_loopback)}' value (expected integer 0-100)."
            )
        pct = max(0, min(100, raw_pct_val))
    except ValueError:
        pct_invalid_msg = (
            f"Invalid DMARC 'pct={redact_text(pct_raw, allow_loopback=allow_loopback)}' value (expected integer 0-100)."
        )
        pct = 100

    rua = [redact_text(x.strip(), allow_loopback=allow_loopback) for x in tags.get("rua", "").split(",") if x.strip()]
    ruf = [redact_text(x.strip(), allow_loopback=allow_loopback) for x in tags.get("ruf", "").split(",") if x.strip()]
    sp = tags.get("sp", policy).lower()
    adkim = tags.get("adkim", "r").lower()
    aspf = tags.get("aspf", "r").lower()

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

    if adkim == "s" or aspf == "s":
        findings.append(f"Strict identifier alignment configured (adkim={adkim}, aspf={aspf}).")

    if pct_invalid_msg:
        score -= 10
        findings.append(pct_invalid_msg)
    if pct == 0 and policy in ("reject", "quarantine"):
        status = "weak"
        score = min(score, 40)
        findings.append(
            f"CRITICAL: 'pct=0' neutralizes 'p={policy}' enforcement (0% of mail protected)."
        )
    elif pct < 100:
        score = max(10, score - 15)
        findings.append(f"Partial rollout 'pct={pct}' applies policy to only {pct}% of traffic.")
    if policy in ("reject", "quarantine") and sp == "none":
        score = max(0, score - 15)
        if status == "strong":
            status = "moderate"
        findings.append("Subdomain policy 'sp=none' leaves subdomains unprotected despite strict root policy.")

    score = max(0, min(100, score))

    return {
        "present": True,
        "valid": True,
        "status": status,
        "score": score,
        "policy": policy,
        "subdomain_policy": sp,
        "adkim": adkim,
        "aspf": aspf,
        "pct": pct,
        "rua": rua,
        "ruf": ruf,
        "tags": {k: redact_text(v, allow_loopback=allow_loopback, allow_private=allow_private) for k, v in tags.items()},
        "findings": findings,
        "raw_record": redact_text(cleaned, allow_loopback=allow_loopback, allow_private=allow_private),
    }


def _estimate_dkim_key_bits(key_type: str, b64_key: str) -> Optional[int]:
    """Estimate key bit length from a DKIM base64 public key ('p=' tag)."""
    compact = "".join(b64_key.split())
    if not compact:
        return 0
    padded = compact + ("=" * ((4 - len(compact) % 4) % 4))
    try:
        der = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    if key_type == "ed25519":
        return len(der) * 8 if len(der) >= 32 else None
    byte_len = len(der)
    if byte_len >= 520:
        return 4096
    if byte_len >= 260:
        return 2048
    if byte_len >= 130:
        return 1024
    return max(256, byte_len * 8)


def parse_dkim_record(
    record: str,
    *,
    selector: str = "",
    allow_loopback: bool = False,
    allow_private: bool = False,
) -> dict[str, Any]:
    """Parse and audit a DKIM TXT record per RFC 6376."""
    cleaned = _normalize_txt(record)
    if not cleaned:
        return {
            "selector": selector,
            "present": False,
            "valid": False,
            "revoked": False,
            "status": "missing",
            "score": 0,
            "key_type": None,
            "key_bits": None,
            "flags": [],
            "findings": ["No DKIM TXT record found."],
            "raw_record": "",
        }

    tags: dict[str, str] = {}
    for part in cleaned.split(";"):
        chunk = part.strip()
        if not chunk or "=" not in chunk:
            continue
        k, v = chunk.split("=", 1)
        tags[k.strip().lower()] = v.strip()

    version = tags.get("v", "DKIM1")
    if tags.get("v") and version.upper() != "DKIM1":
        return {
            "selector": selector,
            "present": True,
            "valid": False,
            "revoked": False,
            "status": "invalid",
            "score": 0,
            "key_type": tags.get("k", "rsa").lower(),
            "key_bits": None,
            "flags": [],
            "findings": [f"Unsupported DKIM version 'v={redact_text(version, allow_loopback=allow_loopback)}' (expected DKIM1)."],
            "raw_record": redact_text(cleaned, allow_loopback=allow_loopback, allow_private=allow_private),
        }

    if "p" not in tags:
        return {
            "selector": selector,
            "present": True,
            "valid": False,
            "revoked": False,
            "status": "invalid",
            "score": 0,
            "key_type": tags.get("k", "rsa").lower(),
            "key_bits": None,
            "flags": [],
            "findings": ["DKIM record is missing required 'p=' public key tag."],
            "raw_record": redact_text(cleaned, allow_loopback=allow_loopback, allow_private=allow_private),
        }

    key_type = tags.get("k", "rsa").lower() or "rsa"
    pub_b64 = tags["p"]
    flags = [f.strip().lower() for f in tags.get("t", "").split(":") if f.strip()]
    findings: list[str] = []

    if pub_b64 == "":
        return {
            "selector": selector,
            "present": True,
            "valid": False,
            "revoked": True,
            "status": "revoked",
            "score": 0,
            "key_type": key_type,
            "key_bits": 0,
            "flags": flags,
            "findings": ["Empty 'p=' tag: DKIM key is explicitly revoked and cannot sign mail."],
            "raw_record": redact_text(cleaned, allow_loopback=allow_loopback, allow_private=allow_private),
        }

    key_bits = _estimate_dkim_key_bits(key_type, pub_b64)
    if key_bits is None:
        return {
            "selector": selector,
            "present": True,
            "valid": False,
            "revoked": False,
            "status": "invalid",
            "score": 10,
            "key_type": key_type,
            "key_bits": None,
            "flags": flags,
            "findings": ["Malformed base64 public key in 'p=' tag."],
            "raw_record": redact_text(cleaned, allow_loopback=allow_loopback, allow_private=allow_private),
        }

    score = 100
    status = "strong"
    if key_type == "rsa" and key_bits < 2048:
        score = 65 if key_bits >= 1024 else 25
        status = "weak" if key_bits >= 1024 else "critical"
        findings.append(f"RSA key ~{key_bits} bits detected; recommend >= 2048 bits.")
    else:
        findings.append(f"Valid {key_type.upper()} public key (~{key_bits} bits).")

    if "y" in flags:
        score = max(20, score - 25)
        if status == "strong":
            status = "moderate"
        findings.append("Testing flag 't=y' is enabled; receivers do not enforce DKIM in strict mode.")
    if "s" in flags:
        findings.append("Strict domain alignment flag 't=s' enabled.")

    return {
        "selector": selector,
        "present": True,
        "valid": True,
        "revoked": False,
        "status": status,
        "score": max(0, min(100, score)),
        "key_type": key_type,
        "key_bits": key_bits,
        "flags": flags,
        "findings": findings,
        "raw_record": redact_text(cleaned, allow_loopback=allow_loopback),
    }


def parse_mta_sts_record(
    record: str,
    *,
    allow_loopback: bool = False,
    allow_private: bool = False,
) -> dict[str, Any]:
    """Parse and audit an _mta-sts TXT record per RFC 8461."""
    cleaned = _normalize_txt(record)
    if not cleaned:
        return {
            "present": False,
            "valid": False,
            "status": "missing",
            "id": None,
            "findings": ["No MTA-STS (_mta-sts) DNS TXT record published."],
            "raw_record": "",
        }
    parts = [p.strip() for p in cleaned.split(";") if p.strip()]
    tags: dict[str, str] = {}
    for p in parts:
        if "=" in p:
            k, v = p.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    version = tags.get("v", "")
    sts_id = tags.get("id")
    findings: list[str] = []
    valid = version.upper() == "STSV1" and bool(sts_id)
    if version.upper() != "STSV1":
        findings.append("MTA-STS record does not declare v=STSv1.")
    if not sts_id:
        findings.append("MTA-STS record missing required 'id' policy serial tag.")
    elif not findings:
        findings.append(f"Valid RFC 8461 MTA-STS advertisement (id={sts_id}).")
    return {
        "present": True,
        "valid": valid,
        "status": "present" if valid else "invalid",
        "id": sts_id,
        "findings": findings,
        "raw_record": redact_text(cleaned, allow_loopback=allow_loopback),
    }


def parse_bimi_record(
    record: str,
    *,
    allow_loopback: bool = False,
    allow_private: bool = False,
) -> dict[str, Any]:
    """Parse and audit a default._bimi TXT record per the BIMI draft standard."""
    cleaned = _normalize_txt(record)
    if not cleaned:
        return {
            "present": False,
            "valid": False,
            "status": "missing",
            "logo_url": "",
            "authority_url": "",
            "findings": ["No BIMI (default._bimi) DNS TXT record published."],
            "raw_record": "",
        }
    parts = [p.strip() for p in cleaned.split(";") if p.strip()]
    tags: dict[str, str] = {}
    for p in parts:
        if "=" in p:
            k, v = p.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    version = tags.get("v", "")
    logo_url = tags.get("l", "")
    authority_url = tags.get("a", "")
    findings: list[str] = []
    valid = version.upper() == "BIMI1" and logo_url.lower().startswith("https://")
    if version.upper() != "BIMI1":
        findings.append("BIMI record does not declare v=BIMI1.")
    if not logo_url:
        findings.append("BIMI record missing 'l=' brand logo SVG URI.")
    elif not logo_url.lower().startswith("https://"):
        findings.append("BIMI 'l=' logo URI must use HTTPS.")
    if authority_url and not authority_url.lower().startswith("https://"):
        findings.append("BIMI 'a=' VMC certificate URI should use HTTPS.")
    if valid and not findings:
        findings.append("Valid BIMI advertisement published (requires DMARC p=quarantine/reject).")
    return {
        "present": True,
        "valid": valid,
        "status": "present" if valid else "invalid",
        "logo_url": redact_text(logo_url, allow_loopback=allow_loopback),
        "authority_url": redact_text(authority_url, allow_loopback=allow_loopback),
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
        if exc_name in ("NXDOMAIN", "NoAnswer", "YXDOMAIN") or (
            exc_name == "KeyError" and "NXDOMAIN" in str(exc)
        ):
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
    allow_private: bool = False,
    dkim_selectors: Optional[Sequence[str]] = None,
) -> dict[str, Any]:
    """Query DNS (A, AAAA, MX, NS, TXT) and audit SPF, DMARC, MTA-STS, BIMI, and optional DKIM selectors."""
    raw_dom = domain if isinstance(domain, str) else ""
    low_dom = raw_dom.lower()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_dom) or any(
        tok in low_dom for tok in ("%0d", "%0a", "%00", "%09")
    ):
        raise ValueError("Domain contains forbidden control characters (CRLF/NUL/TAB).")
    clean_domain = raw_dom.strip().rstrip(".").lower()
    if not clean_domain or any(ch.isspace() for ch in clean_domain):
        raise ValueError("Domain cannot be empty or contain whitespace.")
    timeout = validate_positive_timeout(timeout)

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
    caa_records: list[str] = []
    dmarc_txt_records: list[str] = []
    mta_sts_txt_records: list[str] = []
    bimi_txt_records: list[str] = []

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

        raw_caa, err_caa = _resolve_type(active_resolver, clean_domain, "CAA")
        if err_caa:
            errors["CAA"] = redact_text(err_caa, allow_loopback=allow_loopback)
        caa_records = [redact_text(c, allow_loopback=allow_loopback) for c in raw_caa]

        raw_sts, err_sts = _resolve_type(
            active_resolver, f"_mta-sts.{clean_domain}", "TXT"
        )
        if err_sts:
            errors["MTA_STS"] = redact_text(err_sts, allow_loopback=allow_loopback)
        mta_sts_txt_records = [_normalize_txt(t) for t in raw_sts]

        raw_bimi, err_bimi = _resolve_type(
            active_resolver, f"default._bimi.{clean_domain}", "TXT"
        )
        if err_bimi:
            errors["BIMI"] = redact_text(err_bimi, allow_loopback=allow_loopback)
        bimi_txt_records = [_normalize_txt(t) for t in raw_bimi]
    else:
        a_records = _fallback_socket_ips(clean_domain, socket.AF_INET)
        aaaa_records = _fallback_socket_ips(clean_domain, socket.AF_INET6)

    spf_candidates = [t for t in txt_records if t.lower().startswith("v=spf1")]
    if spf_candidates:
        spf_audit = parse_spf_record(
            spf_candidates[0], allow_loopback=allow_loopback, allow_private=allow_private
        )
        if len(spf_candidates) > 1:
            spf_audit["findings"].append(
                f"Multiple SPF records detected ({len(spf_candidates)}); RFC 7208 permits only one."
            )
            spf_audit["score"] = max(0, spf_audit["score"] - 20)
            spf_audit["valid"] = False
            spf_audit["status"] = "invalid"
    else:
        spf_audit = parse_spf_record("", allow_loopback=allow_loopback, allow_private=allow_private)

    dmarc_candidates = [t for t in dmarc_txt_records if t.lower().startswith("v=dmarc1")]
    if dmarc_candidates:
        dmarc_audit = parse_dmarc_record(
            dmarc_candidates[0], allow_loopback=allow_loopback, allow_private=allow_private
        )
        if len(dmarc_candidates) > 1:
            dmarc_audit["findings"].append(
                f"Multiple DMARC records detected ({len(dmarc_candidates)}); only one is permitted."
            )
            dmarc_audit["score"] = max(0, dmarc_audit["score"] - 20)
    else:
        dmarc_audit = parse_dmarc_record("", allow_loopback=allow_loopback, allow_private=allow_private)

    sts_candidates = [t for t in mta_sts_txt_records if "stsv1" in t.lower()]
    mta_sts_audit = parse_mta_sts_record(
        sts_candidates[0] if sts_candidates else (mta_sts_txt_records[0] if mta_sts_txt_records else ""),
        allow_loopback=allow_loopback,
        allow_private=allow_private,
    )
    bimi_candidates = [t for t in bimi_txt_records if "bimi1" in t.lower()]
    bimi_audit = parse_bimi_record(
        bimi_candidates[0] if bimi_candidates else (bimi_txt_records[0] if bimi_txt_records else ""),
        allow_loopback=allow_loopback,
        allow_private=allow_private,
    )

    overall_score = round((spf_audit["score"] + dmarc_audit["score"]) / 2)

    dkim_summary: Optional[dict[str, Any]] = None
    if dkim_selectors:
        cleaned_selectors = [s.strip() for s in dkim_selectors if s and s.strip()]
        dkim_results: list[dict[str, Any]] = []
        for sel in cleaned_selectors:
            qname = f"{sel}._domainkey.{clean_domain}"
            if active_resolver is not None:
                raw_dkim, err_dkim = _resolve_type(active_resolver, qname, "TXT")
                if err_dkim:
                    errors[f"DKIM:{sel}"] = redact_text(err_dkim, allow_loopback=allow_loopback)
                norm_dkim = [_normalize_txt(t) for t in raw_dkim]
                candidate = next(
                    (t for t in norm_dkim if "p=" in t.lower() or t.lower().startswith("v=dkim1")),
                    norm_dkim[0] if norm_dkim else "",
                )
            else:
                candidate = ""
            dkim_results.append(
                parse_dkim_record(
                    candidate,
                    selector=sel,
                    allow_loopback=allow_loopback,
                    allow_private=allow_private,
                )
            )
        valid_scores = [r["score"] for r in dkim_results if r["valid"]]
        found_count = sum(1 for r in dkim_results if r["present"])
        dkim_best = max(valid_scores) if valid_scores else 0
        overall_score = round((spf_audit["score"] + dmarc_audit["score"] + dkim_best) / 3)
        dkim_summary = {
            "selectors_checked": cleaned_selectors,
            "found_count": found_count,
            "best_score": dkim_best,
            "results": dkim_results,
        }

    result = {
        "domain": clean_domain,
        "records": {
            "A": [redact_ip(ip, allow_loopback=allow_loopback, allow_private=allow_private) for ip in a_records],
            "AAAA": [redact_ip(ip, allow_loopback=allow_loopback, allow_private=allow_private) for ip in aaaa_records],
            "MX": [
                {"preference": m.get("preference", 0), "exchange": redact_text(str(m.get("exchange", "")), allow_loopback=allow_loopback, allow_private=allow_private)}
                for m in mx_records
            ],
            "NS": [redact_text(str(ns), allow_loopback=allow_loopback, allow_private=allow_private) for ns in ns_records],
            "CAA": caa_records,
            "TXT": [redact_text(t, allow_loopback=allow_loopback, allow_private=allow_private) for t in txt_records],
        },
        "spf": spf_audit,
        "dmarc": dmarc_audit,
        "mta_sts": mta_sts_audit,
        "bimi": bimi_audit,
        "mail_security_score": overall_score,
        "errors": errors,
    }
    if dkim_summary is not None:
        result["dkim"] = dkim_summary
    return sanitize_data(result, allow_loopback=allow_loopback, allow_private=allow_private)
