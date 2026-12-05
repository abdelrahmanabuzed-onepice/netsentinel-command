"""TCP latency and jitter prober (min / avg / max / p95 / jitter ms)."""

from __future__ import annotations

import socket
import threading
import time
from typing import Any, Optional, Sequence

from netsentinel.config import (
    DEFAULT_LATENCY_COUNT,
    DEFAULT_LATENCY_INTERVAL,
    DEFAULT_LATENCY_TIMEOUT,
)
from netsentinel.privacy import redact_ip, redact_text
from netsentinel.scanner import resolve_host_ip


def compute_latency_stats(samples_ms: Sequence[float]) -> dict[str, Optional[float]]:
    """Compute min, avg, max, p95, and consecutive-difference jitter in ms."""
    if not samples_ms:
        return {
            "min_ms": None,
            "avg_ms": None,
            "max_ms": None,
            "p95_ms": None,
            "jitter_ms": None,
        }

    ordered = sorted(float(x) for x in samples_ms)
    n = len(ordered)
    min_val = ordered[0]
    max_val = ordered[-1]
    avg_val = sum(ordered) / n

    if n == 1:
        p95_val = ordered[0]
    else:
        pos = 0.95 * (n - 1)
        lo = int(pos)
        hi = min(lo + 1, n - 1)
        frac = pos - lo
        p95_val = ordered[lo] * (1.0 - frac) + ordered[hi] * frac

    if len(samples_ms) >= 2:
        diffs = [
            abs(float(samples_ms[i]) - float(samples_ms[i - 1]))
            for i in range(1, len(samples_ms))
        ]
        jitter_val = sum(diffs) / len(diffs)
    else:
        jitter_val = 0.0

    return {
        "min_ms": round(min_val, 3),
        "avg_ms": round(avg_val, 3),
        "max_ms": round(max_val, 3),
        "p95_ms": round(p95_val, 3),
        "jitter_ms": round(jitter_val, 3),
    }


def probe_tcp_latency(
    host: str,
    port: int = 443,
    *,
    count: int = DEFAULT_LATENCY_COUNT,
    timeout: float = DEFAULT_LATENCY_TIMEOUT,
    interval: float = DEFAULT_LATENCY_INTERVAL,
    stop_event: Optional[threading.Event] = None,
    allow_loopback: bool = False,
) -> dict[str, Any]:
    """Measure TCP handshake RTT statistics across multiple probes."""
    clean_host = host.strip()
    if not clean_host:
        raise ValueError("Target host cannot be empty.")
    if not (1 <= port <= 65535):
        raise ValueError(f"Port must be between 1 and 65535, got {port}")
    if count < 1 or count > 100:
        raise ValueError("Probe count must be between 1 and 100.")
    if timeout <= 0:
        raise ValueError("Timeout must be positive.")

    resolved_ip = ""
    resolve_error: Optional[str] = None
    try:
        resolved_ip = resolve_host_ip(clean_host)
    except OSError as exc:
        resolve_error = redact_text(str(exc), allow_loopback=allow_loopback)

    samples_ms: list[float] = []
    probe_records: list[dict[str, Any]] = []

    if resolve_error is None:
        connect_target = resolved_ip or clean_host
        for seq in range(1, count + 1):
            if stop_event is not None and stop_event.is_set():
                break

            sock: Optional[socket.socket] = None
            start = time.perf_counter()
            try:
                sock = socket.create_connection((connect_target, port), timeout=timeout)
                rtt_ms = round((time.perf_counter() - start) * 1000.0, 3)
                samples_ms.append(rtt_ms)
                probe_records.append(
                    {"seq": seq, "status": "ok", "rtt_ms": rtt_ms, "error": None}
                )
            except socket.timeout:
                probe_records.append(
                    {"seq": seq, "status": "timeout", "rtt_ms": None, "error": "timeout"}
                )
            except OSError as exc:
                probe_records.append(
                    {
                        "seq": seq,
                        "status": "error",
                        "rtt_ms": None,
                        "error": redact_text(str(exc), allow_loopback=allow_loopback),
                    }
                )
            finally:
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass

            if seq < count and interval > 0:
                if stop_event is not None and stop_event.wait(interval):
                    break
                if stop_event is None:
                    time.sleep(interval)

    sent = len(probe_records)
    received = len(samples_ms)
    loss_pct = round(((sent - received) / sent) * 100.0, 2) if sent > 0 else 100.0
    stats = compute_latency_stats(samples_ms)

    return {
        "target": redact_text(clean_host, allow_loopback=allow_loopback),
        "resolved_ip": redact_ip(resolved_ip, allow_loopback=allow_loopback) if resolved_ip else "",
        "port": port,
        "sent": sent,
        "received": received,
        "loss_pct": loss_pct,
        "error": resolve_error,
        **stats,
        "probes": probe_records,
    }
