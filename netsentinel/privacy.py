"""IP privacy redaction and log credential scrubbing helpers."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from netsentinel.config import REDACTED_IP_TOKEN

_RFC1918_V4_NETS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
_ULA_V6_NET = ipaddress.IPv6Network("fc00::/7")

# Match IPv4 candidates cleanly without matching partial version strings like 1.2.3
_IPV4_RE = re.compile(
    r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])"
)

# Match IPv6 candidates cleanly without swallowing preceding identifiers like 'ip6:' or 'host:'
_IPV6_RE = re.compile(
    r"(?<![A-Za-z0-9.])"
    r"(?:"
    r"::(?:[A-Fa-f0-9]{1,4}(?::[A-Fa-f0-9]{1,4})*(?::\d{1,3}(?:\.\d{1,3}){3})?|\d{1,3}(?:\.\d{1,3}){3})?"
    r"|"
    r"[A-Fa-f0-9]{1,4}(?::[A-Fa-f0-9]{0,4}){1,7}:(?:[A-Fa-f0-9]{1,4}|\d{1,3}(?:\.\d{1,3}){3}|)"
    r")"
    r"(?:%[A-Za-z0-9._-]+)?"
    r"(?![A-Za-z0-9.])"
)

_URL_USERINFO_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+:[^/\s]+)@"
)


def _strip_zone(ip_str: str) -> str:
    return ip_str.split("%", 1)[0].strip("[]")


def classify_ip(ip_str: str) -> str:
    """Classify an IP string as 'loopback', 'private', 'public', or 'invalid'."""
    cleaned = _strip_zone(ip_str.strip())
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return "invalid"

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if addr.is_loopback:
        return "loopback"

    if isinstance(addr, ipaddress.IPv4Address):
        if any(addr in net for net in _RFC1918_V4_NETS):
            return "private"
        return "public"

    if addr in _ULA_V6_NET:
        return "private"
    return "public"


def is_public_ip(ip_str: str) -> bool:
    """Return True if ip_str is a valid external/public IP address."""
    return classify_ip(ip_str) == "public"


def should_redact_ip(
    ip_str: str,
    *,
    allow_loopback: bool = False,
    allow_private: bool = False,
) -> bool:
    """Determine whether an IP string must be redacted under current policy."""
    kind = classify_ip(ip_str)
    if kind == "invalid":
        return False
    if kind == "loopback":
        return not allow_loopback
    if kind == "private":
        return not allow_private
    return True


def redact_ip(
    ip_str: str,
    *,
    allow_loopback: bool = False,
    allow_private: bool = False,
) -> str:
    """Redact an IP address string unless explicitly permitted."""
    if not ip_str:
        return ip_str
    if should_redact_ip(
        ip_str,
        allow_loopback=allow_loopback,
        allow_private=allow_private,
    ):
        return REDACTED_IP_TOKEN
    return ip_str


def scrub_credentials(text: str) -> str:
    """Scrub URL userinfo (scheme://user:pass@host) from log/error text."""
    if not text:
        return text
    return _URL_USERINFO_RE.sub(r"\1[REDACTED]@", text)


def redact_text(
    text: str,
    *,
    allow_loopback: bool = False,
    allow_private: bool = False,
) -> str:
    """Redact IPv4/IPv6 addresses and URL credentials inside arbitrary text."""
    if not text:
        return text

    scrubbed = scrub_credentials(text)

    def _replace_v4(match: re.Match[str]) -> str:
        candidate = match.group(1)
        if classify_ip(candidate) == "invalid":
            return candidate
        if should_redact_ip(
            candidate,
            allow_loopback=allow_loopback,
            allow_private=allow_private,
        ):
            return REDACTED_IP_TOKEN
        return candidate

    def _replace_v6(match: re.Match[str]) -> str:
        full_match = match.group(0)
        if classify_ip(full_match) == "invalid":
            return full_match
        if should_redact_ip(
            full_match,
            allow_loopback=allow_loopback,
            allow_private=allow_private,
        ):
            return REDACTED_IP_TOKEN
        return full_match

    result = _IPV6_RE.sub(_replace_v6, scrubbed)
    result = _IPV4_RE.sub(_replace_v4, result)
    return result


def sanitize_data(
    obj: Any,
    *,
    allow_loopback: bool = False,
    allow_private: bool = False,
) -> Any:
    """Recursively redact IP addresses and URL userinfo in dicts, lists, and strings."""
    if isinstance(obj, str):
        return redact_text(
            obj,
            allow_loopback=allow_loopback,
            allow_private=allow_private,
        )
    if isinstance(obj, list):
        return [
            sanitize_data(
                item,
                allow_loopback=allow_loopback,
                allow_private=allow_private,
            )
            for item in obj
        ]
    if isinstance(obj, tuple):
        return [
            sanitize_data(
                item,
                allow_loopback=allow_loopback,
                allow_private=allow_private,
            )
            for item in obj
        ]
    if isinstance(obj, dict):
        return {
            str(k): sanitize_data(
                v,
                allow_loopback=allow_loopback,
                allow_private=allow_private,
            )
            for k, v in obj.items()
        }
    return obj
