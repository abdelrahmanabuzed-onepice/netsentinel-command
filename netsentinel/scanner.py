"""Concurrent TCP port scanner with banner grabbing and explicit timeouts."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
import ipaddress
import re
import socket
import threading
import time
from typing import Any, Optional, Sequence

from netsentinel.config import (
    DEFAULT_BANNER_BYTES,
    DEFAULT_MAX_WORKERS,
    DEFAULT_PORT_TIMEOUT,
    DEFAULT_SCAN_PORTS,
)
from netsentinel.privacy import (
    redact_ip,
    redact_text,
    validate_and_pin_ssrf_target,
    validate_positive_timeout,
    validate_ssrf_target,
)

_SERVICE_MAP: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    465: "smtps",
    587: "submission",
    993: "imaps",
    995: "pop3s",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    6379: "redis",
    8080: "http-alt",
    8443: "https-alt",
}


@dataclass(frozen=True)
class PortResult:
    """Result for a single TCP port probe."""

    port: int
    state: str
    service: str
    banner: str
    latency_ms: float
    error: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_port_spec(spec: str) -> list[int]:
    """Parse comma-separated ports and ranges (e.g. '22,80,8000-8005')."""
    if not isinstance(spec, str) or not spec.strip():
        raise ValueError("Port specification cannot be empty.")

    ports: set[int] = set()
    for raw_part in spec.split(","):
        part = raw_part.strip()
        if not part:
            continue
        if "-" in part:
            pieces = part.split("-", 1)
            if len(pieces) != 2 or not pieces[0].strip() or not pieces[1].strip():
                raise ValueError(f"Invalid port range: {part!r}")
            start = int(pieces[0].strip())
            end = int(pieces[1].strip())
            if start > end:
                raise ValueError(f"Port range start > end: {part!r}")
            if start < 1 or end > 65535:
                raise ValueError(f"Port out of bounds (1-65535): {part!r}")
            if (end - start) > 10000:
                raise ValueError("Port range too large (max 10000 ports per range).")
            ports.update(range(start, end + 1))
        else:
            port_num = int(part)
            if port_num < 1 or port_num > 65535:
                raise ValueError(f"Port out of bounds (1-65535): {port_num}")
            ports.add(port_num)

    if not ports:
        raise ValueError("No valid ports parsed from specification.")
    if len(ports) > 10000:
        raise ValueError(f"Total parsed ports ({len(ports)}) exceeds 10000-port safety limit.")
    return sorted(ports)


_CTRL_CHARS_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-Z\\-_]|[\x00-\x09\x0b-\x1f\x7f-\x9f]")


def _guess_service(port: int) -> str:
    if port in _SERVICE_MAP:
        return _SERVICE_MAP[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def _clean_banner(raw: bytes, allow_loopback: bool, allow_private: bool = False) -> str:
    if not raw:
        return ""
    text = _CTRL_CHARS_RE.sub("", raw.decode("utf-8", errors="replace"))
    # Collapse control chars except newlines, keep first meaningful lines
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    joined = " | ".join(lines[:4])
    if len(joined) > 240:
        joined = joined[:237] + "..."
    return redact_text(joined, allow_loopback=allow_loopback, allow_private=allow_private)


def resolve_host_ip(host: str) -> str:
    """Resolve hostname or IPv4/IPv6 literal to an IP string."""
    cleaned = host.strip()
    unbracketed = cleaned[1:-1] if cleaned.startswith("[") and cleaned.endswith("]") else cleaned
    try:
        addr = ipaddress.ip_address(unbracketed.split("%", 1)[0])
        return unbracketed if "%" in unbracketed else str(addr)
    except ValueError:
        pass

    infos = socket.getaddrinfo(unbracketed, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    for info in infos:
        sockaddr = info[4]
        if sockaddr and sockaddr[0]:
            return str(sockaddr[0])
    raise OSError(f"Unable to resolve host: {host}")


def _format_http_host_header(host: str) -> str:
    if any(ch in host for ch in ("\r", "\n", "\x00", "\t")):
        raise ValueError("HTTP Host header value contains forbidden control characters.")
    cleaned = host.strip()
    if ":" in cleaned and not (cleaned.startswith("[") and cleaned.endswith("]")):
        return f"[{cleaned}]"
    return cleaned


def _grab_banner(
    sock: socket.socket,
    host: str,
    timeout: float,
    banner_bytes: int,
    allow_loopback: bool,
    allow_private: bool = False,
) -> str:
    passive_timeout = max(0.1, min(timeout, 0.45))
    sock.settimeout(passive_timeout)
    try:
        data = sock.recv(banner_bytes)
        if data:
            return _clean_banner(data, allow_loopback=allow_loopback, allow_private=allow_private)
    except socket.timeout:
        pass
    except OSError:
        return ""

    # Fallback non-destructive HTTP HEAD probe for silent request/response services
    try:
        sock.settimeout(max(0.1, min(timeout, 0.6)))
        host_hdr = _format_http_host_header(host)
        probe = f"HEAD / HTTP/1.0\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n".encode("ascii", errors="ignore")
        sock.sendall(probe)
        data = sock.recv(banner_bytes)
        return _clean_banner(data, allow_loopback=allow_loopback, allow_private=allow_private)
    except (socket.timeout, OSError):
        return ""


def scan_port(
    host: str,
    port: int,
    *,
    timeout: float = DEFAULT_PORT_TIMEOUT,
    grab_banner: bool = True,
    banner_bytes: int = DEFAULT_BANNER_BYTES,
    allow_loopback: bool = False,
    allow_private: bool = False,
    http_host: Optional[str] = None,
) -> PortResult:
    """Probe a single TCP port with explicit timeout and optional banner grab."""
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Port must be between 1 and 65535, got {port!r}")
    timeout = validate_positive_timeout(timeout)

    clean_host, pinned_ip = validate_and_pin_ssrf_target(host, allow_loopback=allow_loopback)
    connect_host = pinned_ip or clean_host
    if http_host is not None and (
        not isinstance(http_host, str) or any(ch in http_host for ch in ("\r", "\n", "\x00", "\t"))
    ):
        raise ValueError("http_host contains forbidden control characters or invalid type.")

    service = _guess_service(port)
    start = time.perf_counter()
    sock: Optional[socket.socket] = None
    try:
        sock = socket.create_connection((connect_host, port), timeout=timeout)
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        banner = ""
        if grab_banner:
            banner = _grab_banner(
                sock,
                host=http_host or clean_host,
                timeout=timeout,
                banner_bytes=banner_bytes,
                allow_loopback=allow_loopback,
                allow_private=allow_private,
            )
        return PortResult(
            port=port,
            state="open",
            service=service,
            banner=banner,
            latency_ms=elapsed_ms,
        )
    except socket.timeout:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return PortResult(
            port=port,
            state="filtered",
            service=service,
            banner="",
            latency_ms=elapsed_ms,
            error="timeout",
        )
    except ConnectionRefusedError:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return PortResult(
            port=port,
            state="closed",
            service=service,
            banner="",
            latency_ms=elapsed_ms,
            error="connection_refused",
        )
    except OSError as exc:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return PortResult(
            port=port,
            state="closed",
            service=service,
            banner="",
            latency_ms=elapsed_ms,
            error=redact_text(str(exc), allow_loopback=allow_loopback, allow_private=allow_private),
        )
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def scan_ports(
    host: str,
    ports: Optional[Sequence[int]] = None,
    *,
    timeout: float = DEFAULT_PORT_TIMEOUT,
    max_workers: int = DEFAULT_MAX_WORKERS,
    grab_banner: bool = True,
    stop_event: Optional[threading.Event] = None,
    allow_loopback: bool = False,
    allow_private: bool = False,
) -> dict[str, Any]:
    """Concurrently scan multiple TCP ports on target host."""
    timeout = validate_positive_timeout(timeout)
    clean_host, pinned_ip = validate_and_pin_ssrf_target(host, allow_loopback=allow_loopback)

    raw_ports = ports if ports is not None else DEFAULT_SCAN_PORTS
    target_set: set[int] = set()
    for p in raw_ports:
        if isinstance(p, bool):
            raise ValueError(f"Invalid port: {p!r}")
        target_set.add(int(p))
    target_ports = sorted(target_set)
    if not target_ports:
        raise ValueError("At least one port must be provided.")
    if len(target_ports) > 10000:
        raise ValueError(f"Total ports ({len(target_ports)}) exceeds 10000-port safety limit.")
    for p in target_ports:
        if not (1 <= p <= 65535):
            raise ValueError(f"Invalid port: {p}")

    resolved_ip = pinned_ip
    resolve_error: Optional[str] = None
    if not resolved_ip:
        resolve_error = redact_text(
            f"Unable to resolve host: {clean_host}",
            allow_loopback=allow_loopback,
            allow_private=allow_private,
        )

    if isinstance(max_workers, bool) or not isinstance(max_workers, int) or max_workers < 1:
        raise ValueError(f"max_workers must be a positive integer, got {max_workers!r}")
    started_at = time.perf_counter()
    results: list[PortResult] = []
    worker_count = max(1, min(max_workers, len(target_ports)))

    if resolve_error is None:
        connect_target = resolved_ip or clean_host
        with ThreadPoolExecutor(max_workers=worker_count) as executor:
            futures = {}
            for port in target_ports:
                if stop_event is not None and stop_event.is_set():
                    break
                fut = executor.submit(
                    scan_port,
                    connect_target,
                    port,
                    timeout=timeout,
                    grab_banner=grab_banner,
                    allow_loopback=allow_loopback,
                    allow_private=allow_private,
                    http_host=clean_host,
                )
                futures[fut] = port

            for fut in as_completed(futures):
                if stop_event is not None and stop_event.is_set():
                    for pending in futures:
                        pending.cancel()
                    break
                results.append(fut.result())

    results.sort(key=lambda r: r.port)
    duration_ms = round((time.perf_counter() - started_at) * 1000.0, 2)
    open_ports = [r.to_dict() for r in results if r.state == "open"]

    return {
        "target": redact_text(clean_host, allow_loopback=allow_loopback, allow_private=allow_private),
        "resolved_ip": redact_ip(resolved_ip, allow_loopback=allow_loopback, allow_private=allow_private) if resolved_ip else "",
        "error": resolve_error,
        "total_scanned": len(results),
        "open_count": len(open_ports),
        "closed_count": sum(1 for r in results if r.state == "closed"),
        "filtered_count": sum(1 for r in results if r.state == "filtered"),
        "duration_ms": duration_ms,
        "open_ports": open_ports,
        "results": [r.to_dict() for r in results],
    }
