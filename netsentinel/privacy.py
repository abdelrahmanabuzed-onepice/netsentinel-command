"""IP privacy redaction and log credential scrubbing helpers."""

from __future__ import annotations

import ipaddress
import math
import os
from pathlib import Path
import re
import socket
import stat
import tempfile
from typing import Any, Optional, Union

from netsentinel.config import REDACTED_IP_TOKEN

_RFC1918_V4_NETS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
_LOCAL_UNSPECIFIED_V4_NET = ipaddress.IPv4Network("0.0.0.0/8")
_ULA_V6_NET = ipaddress.IPv6Network("fc00::/7")

# Match IPv4 candidates cleanly without matching partial version strings or OIDs like 1.2.3.4.5
_IPV4_RE = re.compile(
    r"(?<!\d)(?<!\d\.)(\d{1,3}(?:\.\d{1,3}){3})(?!\d|\.\d)"
)

# Match IPv6 candidates cleanly without swallowing preceding identifiers like 'ip6:' or 'host:'
_BRACKETED_IPV6_RE = re.compile(
    r"\[([0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*)(?:%[A-Za-z0-9._-]+)?\]"
)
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
    r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s?#]+)@"
)
_NONNUMERIC_PORT_USERINFO_RE = re.compile(
    r"(nonnumeric port:\s*'?)((?!\[REDACTED\b)[^/'\"@\s]+@)",
    re.IGNORECASE,
)
_API_TOKEN_RE = re.compile(
    r"\b(?:sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}|"
    r"gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{12,}|nvapi-[A-Za-z0-9_-]{12,}|hf_[A-Za-z0-9_-]{12,}|"
    r"gsk_[A-Za-z0-9_-]{12,}|pplx-[A-Za-z0-9_-]{12,}|csk-[A-Za-z0-9_-]{12,}|"
    r"AQ\.[A-Za-z0-9_-]{12,}|SG\.(?:[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}|[A-Za-z0-9_-]{12,})|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16})\b"
)
_AUTH_HEADER_RE = re.compile(
    r"(?i)"
    r"("
    r"(?:Proxy-)?Authorization[\"']?\s*:\s*[\"']?(?:(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+)?"
    r"|(?<!-)\b(?:x-auth-token|x-csrf-token|x-xsrf-token|x-goog-api-key|x-api-key|api-key)[\"']?\s*:\s*[\"']?"
    r"|"
    r"(?<!-)\bBearer\s+"
    r"|(?<=-)\bbearer\s+(?=(?-i:[A-Za-z0-9\-._~+/=]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r"|"
    r"(?<!-)\b(?:Basic|Token|ApiKey|Api-Key)\s+(?=(?-i:[A-Za-z0-9\-._~+/=]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")"
    r"(?!(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+\[REDACTED\b|\[REDACTED\b)"
    r"([A-Za-z0-9\-._~+/=]{4,})"
)
_KV_SECRET_KEYS = (
    r"x-auth-token|x[-_]csrf[-_]token|x?[_-]?csrftoken|x?[_-]?xsrf[_-]?token|"
    r"x-goog-api-key|x-api-key|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|"
    r"auth[_-]?token|session[_-]?token|id[_-]?token|csrf[_-]?token|"
    r"proxy[_-]?pass(?:word)?|smtp[_-]?pass(?:word)?|db[_-]?password|"
    r"token|password|passwd|pwd|private[_-]?key|secret[_-]?key|client[_-]?secret|secret|auth"
)
_KV_SECRET_RE = re.compile(
    r"(?i)((?:^|(?<=[\s(\[{,;\"'=]))--?(?:" + _KV_SECRET_KEYS + r")(?:[\"']?\s*[:=]\s*[\"']?|\s+[\"']?)"
    r"|(?<![A-Za-z0-9_-])(?:" + _KV_SECRET_KEYS + r")[\"']?\s*[:=]\s*[\"']?"
    r"|(?<=-)(?<!\bnon-)\b(?:" + _KV_SECRET_KEYS + r")[\"']?\s*[:=]\s*[\"']?(?=(?-i:[^\s\"'&,;\}\])]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,})))"
    r"(?!\[REDACTED\b|(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+\[REDACTED\b)([^\s\"'&,;\}\])]+)"
)
_WIN_USER_PATH_RE = re.compile(
    r"(?i)([A-Z]:[\\/]+Users[\\/]+)(?!\[REDACTED-USER\]|<USER>)(?!(?:Public|Default(?:\s+User)?|All Users)(?:[\\/;>\"'\}\]\),\s]|$))([^\\/:*?\"<>|\r\n';\}\]\),\s]+)"
)
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!(?:<USER>|linuxbrew|\[REDACTED-USER\])(?:[/;>\"'\}\]\),\s]|$))([^/\s\\:*?\"<>|\r\n';\}\]\),]+)"
)


def _strip_zone(ip_str: str) -> str:
    return ip_str.split("%", 1)[0].strip("[]")


def classify_ip(ip_str: str) -> str:
    """Classify an IP string as 'loopback', 'private', 'public', or 'invalid'."""
    if not isinstance(ip_str, str) or not ip_str:
        return "invalid"
    cleaned = _strip_zone(ip_str.strip())
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return "invalid"

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if addr.is_unspecified or (isinstance(addr, ipaddress.IPv4Address) and addr in _LOCAL_UNSPECIFIED_V4_NET):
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
    if not isinstance(ip_str, str) or not ip_str:
        return "" if ip_str is None else str(ip_str)
    if should_redact_ip(
        ip_str,
        allow_loopback=allow_loopback,
        allow_private=allow_private,
    ):
        return REDACTED_IP_TOKEN
    return ip_str


def scrub_credentials(text: object) -> str:
    """Scrub URL/http.client userinfo, auth headers, KV secrets, API tokens, and user profiles idempotently."""
    if text is None:
        return ""
    if not isinstance(text, str):
        text = str(text)
    if not text:
        return text
    cleaned = _NONNUMERIC_PORT_USERINFO_RE.sub(r"\1[REDACTED]@", text)
    cleaned = _URL_USERINFO_RE.sub(r"\1[REDACTED]@", cleaned)
    cleaned = _AUTH_HEADER_RE.sub(r"\1[REDACTED-TOKEN]", cleaned)
    cleaned = _KV_SECRET_RE.sub(r"\1[REDACTED-SECRET]", cleaned)
    cleaned = _WIN_USER_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)
    cleaned = _LINUX_HOME_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)
    return _API_TOKEN_RE.sub("[REDACTED-API-KEY]", cleaned)


def redact_text(
    text: object,
    *,
    allow_loopback: bool = False,
    allow_private: bool = False,
) -> str:
    """Redact IPv4/IPv6 addresses and URL credentials inside arbitrary text."""
    if text is None:
        return ""
    if not isinstance(text, str):
        text = str(text)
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
        tok = match.group(1) if match.lastindex else full_match
        if classify_ip(tok) == "invalid":
            return full_match
        if should_redact_ip(
            tok,
            allow_loopback=allow_loopback,
            allow_private=allow_private,
        ):
            return REDACTED_IP_TOKEN
        return full_match

    result = _BRACKETED_IPV6_RE.sub(_replace_v6, scrubbed)
    result = _IPV6_RE.sub(_replace_v6, result)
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


_SSRF_METADATA_HOSTS = frozenset({
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "metadata.tencentyun.com",
    "instance-data",
    "metadata",
})
_SSRF_METADATA_IPS = frozenset({
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "168.63.129.16",
    "192.0.0.192",
    "fd00:ec2::254",
})


def _check_resolved_ip_ssrf(addr: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_loopback: bool) -> None:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if str(addr) in _SSRF_METADATA_IPS or addr.is_link_local:
        raise ValueError(f"Refusing link-local/cloud metadata target IP: {redact_ip(str(addr))}")
    if addr.is_unspecified or addr.is_multicast or (isinstance(addr, ipaddress.IPv4Address) and addr in _LOCAL_UNSPECIFIED_V4_NET):
        raise ValueError("Refusing unspecified or multicast target IP.")
    if addr.is_loopback and not allow_loopback:
        raise ValueError("Loopback IP blocked unless allow_loopback=True.")


def validate_and_pin_ssrf_target(
    host: str,
    *,
    allow_loopback: bool = False,
) -> tuple[str, str]:
    """Validate SSRF guards once and return (clean_host, pinned_ip_or_empty)."""
    raw_host = host if isinstance(host, str) else ""
    low_host = raw_host.lower()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_host) or any(
        tok in low_host for tok in ("%0d", "%0a", "%00", "%09")
    ):
        raise ValueError("Target host contains forbidden control characters (CRLF/NUL/TAB).")
    cleaned = raw_host.strip()
    if not cleaned:
        raise ValueError("Target host cannot be empty.")
    if any(ch in cleaned for ch in ("@", "/", "\\", "?", "#")):
        raise ValueError("Target host contains forbidden URL/path delimiters.")
    unbracketed = cleaned[1:-1] if cleaned.startswith("[") and cleaned.endswith("]") else cleaned
    low = unbracketed.rstrip(".").lower()
    if not low or any(ch.isspace() for ch in low):
        raise ValueError("Target host cannot be empty or contain internal whitespace.")
    if low in _SSRF_METADATA_HOSTS or low.endswith((".internal", ".onion", ".localdomain", ".home.arpa", ".lan", ".arpa", ".invalid")):
        raise ValueError(f"Refusing SSRF/metadata target host: {low!r}")
    if not allow_loopback and (low == "localhost" or low.endswith((".localhost", ".local"))):
        raise ValueError("Loopback host 'localhost' blocked unless allow_loopback=True.")

    ip_literal = low.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(ip_literal)
        _check_resolved_ip_ssrf(addr, allow_loopback=allow_loopback)
        pinned = unbracketed if "%" in unbracketed else str(addr)
        return unbracketed, pinned
    except ValueError as exc:
        if "Refusing" in str(exc) or "blocked" in str(exc):
            raise

    # Catch alternative integer/hex/octal IPv4 forms (e.g. 0xa9fea9fe, 2852039166, 0251.0376.0251.0376) offline.
    try:
        packed = socket.inet_aton(ip_literal)
        alt_addr = ipaddress.IPv4Address(packed)
    except OSError:
        alt_addr = None
    if alt_addr is not None:
        _check_resolved_ip_ssrf(alt_addr, allow_loopback=allow_loopback)
        return unbracketed, str(alt_addr)

    pinned_ip = ""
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
        if not pinned_ip:
            pinned_ip = str(info[4][0])
    if not pinned_ip and low == "localhost":
        pinned_ip = "127.0.0.1"
    return unbracketed, pinned_ip


def validate_ssrf_target(host: str, *, allow_loopback: bool = False) -> str:
    """Block CRLF/NUL injection, cloud IMDS hosts/IPs, unspecified IPs, loopback when disallowed, and DNS rebinding."""
    clean_host, _ = validate_and_pin_ssrf_target(host, allow_loopback=allow_loopback)
    return clean_host


def validate_positive_timeout(value: float, *, label: str = "Timeout") -> float:
    """Validate that a timeout or duration parameter is a finite positive number."""
    if isinstance(value, bool):
        raise ValueError(f"{label} must be positive.")
    val = float(value)
    if not math.isfinite(val) or val <= 0:
        raise ValueError(f"{label} must be positive.")
    return val


def _coerce_safe_path_str(path: object) -> Optional[str]:
    """Return validated filesystem path string or None on invalid/blank/control input."""
    try:
        raw = os.fspath(path)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    if not isinstance(raw, str) or not raw.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return None
    return raw


def is_symlink_or_reparse(path: object) -> bool:
    """Return True (fail-closed on blank/invalid/control paths or OSErrors) if *path* is a symlink or NTFS junction."""
    s = _coerce_safe_path_str(path)
    if s is None:
        return True
    try:
        if os.path.islink(s):
            return True
        st = os.lstat(s)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if stat.S_ISLNK(getattr(st, "st_mode", 0)):
        return True
    if not (getattr(st, "st_file_attributes", 0) & 0x400):
        return False
    tag = getattr(st, "st_reparse_tag", 0)
    return tag in (0, 0xA0000003, 0xA000000C)


def has_symlink_or_reparse_ancestor(path: object) -> bool:
    """Return True (fail-closed on blank/invalid/control paths) if any ancestor directory is a symlink or NTFS junction."""
    raw = _coerce_safe_path_str(path)
    if raw is None:
        return True
    try:
        parents = Path(os.path.abspath(raw)).parents
    except (OSError, ValueError):
        return True
    for anc in parents:
        if anc != anc.parent and is_symlink_or_reparse(str(anc)):
            return True
    return False


def read_safe_text_file(
    path: Union[str, Path],
    *,
    max_bytes: int = 2 * 1024 * 1024,
) -> str:
    """Safely read a regular UTF-8 text file after symlink/ancestor guards, dev/ino TOCTOU parity, and strict byte bounds."""
    if isinstance(max_bytes, bool) or int(max_bytes) <= 0:
        raise ValueError("max_bytes must be a positive integer.")
    limit = int(max_bytes)
    raw = _coerce_safe_path_str(path)
    if raw is None:
        raise ValueError("Invalid input path: empty, non-path, or contains control characters.")
    if is_symlink_or_reparse(raw) or has_symlink_or_reparse_ancestor(raw):
        raise ValueError(f"Refusing symlink or reparse file path: {redact_text(raw)}")
    try:
        st = os.lstat(raw)
    except (FileNotFoundError, NotADirectoryError) as exc:
        raise ValueError(f"Input file not found: {redact_text(raw)}") from exc
    except OSError as exc:
        raise ValueError(f"Cannot inspect input file: {redact_text(str(exc))}") from exc
    if not stat.S_ISREG(getattr(st, "st_mode", 0)):
        raise ValueError(f"Refusing non-regular file: {redact_text(raw)}")
    if getattr(st, "st_size", 0) > limit:
        raise ValueError(f"File exceeds maximum safe byte limit ({limit} bytes): {redact_text(raw)}")
    if is_symlink_or_reparse(raw) or has_symlink_or_reparse_ancestor(raw):
        raise ValueError(f"Refusing symlink or reparse file path: {redact_text(raw)}")
    with open(raw, "rb") as handle:
        fst = os.fstat(handle.fileno())
        if not stat.S_ISREG(getattr(fst, "st_mode", 0)):
            raise ValueError(f"Refusing non-regular file descriptor: {redact_text(raw)}")
        fd_size = getattr(fst, "st_size", None)
        if fd_size is not None and fd_size > limit:
            raise ValueError(f"File exceeds maximum safe byte limit ({limit} bytes): {redact_text(raw)}")
        l_dev = getattr(st, "st_dev", None)
        l_ino = getattr(st, "st_ino", None)
        f_dev = getattr(fst, "st_dev", None)
        f_ino = getattr(fst, "st_ino", None)
        if (
            l_dev is not None
            and l_ino is not None
            and f_dev is not None
            and f_ino is not None
            and (l_dev or l_ino or f_dev or f_ino)
            and (f_dev, f_ino) != (l_dev, l_ino)
        ):
            raise ValueError(f"File changed during read (TOCTOU mismatch): {redact_text(raw)}")
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"File exceeds maximum safe byte limit ({limit} bytes): {redact_text(raw)}")
    return data.decode("utf-8")


def atomic_write_text(path: Union[str, Path], content: str) -> Path:
    """Atomically write UTF-8 text (fsynced) after rejecting symlink/reparse files or ancestor directories."""
    raw = str(path if path is not None else "")
    if not raw.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError("Invalid output path: empty or contains control characters.")
    if is_symlink_or_reparse(raw):
        raise ValueError(f"Refusing to overwrite symlink or reparse file: {redact_text(raw)}")
    if has_symlink_or_reparse_ancestor(raw):
        raise ValueError(f"Refusing to write inside symlink or reparse directory: {redact_text(str(Path(raw).parent))}")
    dest = Path(raw)
    parent = dest.parent if (dest.parent and str(dest.parent) not in ("", ".")) else Path(".")
    parent.mkdir(parents=True, exist_ok=True)
    if is_symlink_or_reparse(raw) or has_symlink_or_reparse_ancestor(raw):
        raise ValueError(f"Refusing to write inside symlink or reparse directory: {redact_text(str(parent))}")
    fd, tmp_path = tempfile.mkstemp(dir=str(parent), prefix=".ns_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        if is_symlink_or_reparse(raw) or has_symlink_or_reparse_ancestor(raw):
            raise ValueError(f"Refusing to write inside symlink or reparse directory: {redact_text(str(parent))}")
        os.replace(tmp_path, str(dest))
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return dest


