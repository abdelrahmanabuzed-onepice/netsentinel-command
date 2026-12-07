"""IP privacy redaction and log credential scrubbing helpers."""

from __future__ import annotations

import ipaddress
import re
import socket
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
    r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s]+)@"
)
_API_TOKEN_RE = re.compile(
    r"\b(?:sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}|"
    r"gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{12,}|nvapi-[A-Za-z0-9_-]{12,}|hf_[A-Za-z0-9_-]{12,}|"
    r"gsk_[A-Za-z0-9_-]{12,}|pplx-[A-Za-z0-9_-]{12,}|csk-[A-Za-z0-9_-]{12,}|"
    r"AQ\.[A-Za-z0-9_-]{12,}|SG\.[A-Za-z0-9._-]{12,}(?:\.[A-Za-z0-9._-]{4,})?|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16})\b"
)
_AUTH_HEADER_RE = re.compile(
    r"(?i)"
    r"("
    r"(?:Proxy-)?Authorization[\"']?\s*:\s*[\"']?(?:(?:Bearer|Basic|Token)\s+)?"
    r"|"
    r"\bBearer\s+"
    r"|"
    r"\b(?:Basic|Token)\s+(?=(?-i:[A-Za-z0-9\-._~+/=]*(?:[\d_\-~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")"
    r"(?!(?:Bearer|Basic|Token)\s+\[REDACTED\b|\[REDACTED\b)"
    r"([A-Za-z0-9\-._~+/=]{4,})"
)
_KV_SECRET_RE = re.compile(
    r"(?i)(--(?:x-goog-api-key|x-api-key|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|auth[_-]?token|token|password|passwd|pwd|secret[_-]?key|client[_-]?secret|secret)"
    r"(?:[\"']?\s*[:=]\s*[\"']?|\s+[\"']?)"
    r"|\b(?:x-goog-api-key|x-api-key|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|auth[_-]?token|token|password|passwd|pwd|secret[_-]?key|client[_-]?secret|secret)"
    r"[\"']?\s*[:=]\s*[\"']?)"
    r"(?!\[REDACTED\b)([^\s\"'&,;\]]+)"
)
_WIN_USER_PATH_RE = re.compile(
    r"(?i)([A-Z]:[\\/]+Users[\\/]+)(?!\[REDACTED-USER\]|<USER>)(?!(?:Public|Default(?:\s+User)?|All Users)(?:[\\/;>\"']|$))([^\\/:*?\"<>|\r\n';]+)"
)
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!(?:<USER>|linuxbrew|\[REDACTED-USER\])(?:/|;|>|$))([^/\s\\:*?\"<>|\r\n';]+)"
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

    if addr.is_unspecified:
        return "unspecified"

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
    if kind in ("invalid", "unspecified"):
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
    """Scrub URL userinfo, auth headers, KV secrets, API tokens, and Windows user profiles idempotently."""
    if not text:
        return text
    cleaned = _URL_USERINFO_RE.sub(r"\1[REDACTED]@", text)
    cleaned = _AUTH_HEADER_RE.sub(r"\1[REDACTED-TOKEN]", cleaned)
    cleaned = _KV_SECRET_RE.sub(r"\1[REDACTED-SECRET]", cleaned)
    cleaned = _WIN_USER_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)
    cleaned = _LINUX_HOME_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)
    return _API_TOKEN_RE.sub("[REDACTED-API-KEY]", cleaned)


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


_SSRF_METADATA_HOSTS = frozenset({"metadata.google.internal", "metadata.goog", "instance-data", "metadata"})
_SSRF_METADATA_IPS = frozenset({"169.254.169.254", "169.254.170.2", "100.100.100.200", "fd00:ec2::254"})


def _check_resolved_ip_ssrf(addr: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_loopback: bool) -> None:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if str(addr) in _SSRF_METADATA_IPS or addr.is_link_local:
        raise ValueError(f"Refusing link-local/cloud metadata target IP: {redact_ip(str(addr))}")
    if addr.is_unspecified or addr.is_multicast:
        raise ValueError("Refusing unspecified or multicast target IP.")
    if addr.is_loopback and not allow_loopback:
        raise ValueError("Loopback IP blocked unless allow_loopback=True.")


def validate_ssrf_target(host: str, *, allow_loopback: bool = False) -> str:
    """Block CRLF/NUL injection, cloud IMDS hosts/IPs, unspecified IPs, loopback when disallowed, and DNS rebinding."""
    if any(ch in host for ch in ("\r", "\n", "\x00")) or "%0d" in host.lower() or "%0a" in host.lower() or "%00" in host.lower():
        raise ValueError("Target host contains forbidden control characters (CRLF/NUL).")
    cleaned = (host or "").strip()
    if not cleaned:
        raise ValueError("Target host cannot be empty.")
    unbracketed = cleaned[1:-1] if cleaned.startswith("[") and cleaned.endswith("]") else cleaned
    low = unbracketed.rstrip(".").lower()
    if not low:
        raise ValueError("Target host cannot be empty.")
    if low in _SSRF_METADATA_HOSTS or low.endswith((".internal", ".onion", ".localdomain", ".home.arpa", ".lan", ".arpa", ".invalid")):
        raise ValueError(f"Refusing SSRF/metadata target host: {low!r}")
    if not allow_loopback and (low == "localhost" or low.endswith(".localhost")):
        raise ValueError("Loopback host 'localhost' blocked unless allow_loopback=True.")

    ip_literal = low.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(ip_literal)
        _check_resolved_ip_ssrf(addr, allow_loopback=allow_loopback)
        return unbracketed
    except ValueError as exc:
        if "Refusing" in str(exc) or "blocked" in str(exc):
            raise

    if low != "localhost":
        try:
            infos = socket.getaddrinfo(unbracketed, None, type=socket.SOCK_STREAM)
        except OSError:
            infos = []
        for info in infos:
            raw_addr = str(info[4][0]).split("%", 1)[0]
            try:
                resolved = ipaddress.ip_address(raw_addr)
            except ValueError:
                continue
            _check_resolved_ip_ssrf(resolved, allow_loopback=allow_loopback)
    return unbracketed

