"""TCP latency and jitter prober (min / avg / max / p95 / jitter ms)."""

from __future__ import annotations

import math
import socket
import threading
import time
from typing import Any, Mapping, Optional, Sequence

from netsentinel.config import (
    DEFAULT_LATENCY_COUNT,
    DEFAULT_LATENCY_INTERVAL,
    DEFAULT_LATENCY_TIMEOUT,
)
from netsentinel.privacy import (
    redact_ip,
    redact_text,
    validate_and_pin_ssrf_target,
    validate_positive_timeout,
)


def compute_stability_index(
    loss_pct: float,
    jitter_ms: Optional[float],
    avg_ms: Optional[float],
    received: int = 1,
) -> dict[str, Any]:
    """Compute a 0-100 connection stability score and grade from loss, jitter, and RTT."""
    if received <= 0 or avg_ms is None or isinstance(loss_pct, bool):
        return {
            "score": 0,
            "grade": "OFFLINE",
            "summary": "100% packet loss (target unreachable)",
        }

    loss_cand = float(loss_pct)
    avg_cand = float(avg_ms) if not isinstance(avg_ms, bool) else float("nan")
    jitter_cand = float(jitter_ms if jitter_ms is not None and not isinstance(jitter_ms, bool) else 0.0)
    if not (math.isfinite(loss_cand) and math.isfinite(avg_cand) and math.isfinite(jitter_cand)) or loss_cand >= 100.0:
        return {
            "score": 0,
            "grade": "OFFLINE",
            "summary": "100% packet loss (target unreachable)",
        }

    loss_val = max(0.0, loss_cand)
    jitter_val = max(0.0, jitter_cand)
    avg_val = max(0.0, avg_cand)

    loss_penalty = loss_val * 1.5
    jitter_penalty = min(30.0, max(0.0, jitter_val - 5.0) * 0.6)
    latency_penalty = min(20.0, max(0.0, avg_val - 100.0) * 0.05)

    score = max(0, min(100, int(round(100.0 - loss_penalty - jitter_penalty - latency_penalty))))

    if loss_val >= 25.0 or score < 60:
        grade = "UNSTABLE"
    elif loss_val > 0.0 or score < 85:
        grade = "DEGRADED"
    else:
        grade = "STABLE"

    summary = (
        f"{grade} ({score}/100) - {loss_val:g}% loss, "
        f"avg {round(avg_val, 2)} ms, jitter {round(jitter_val, 2)} ms"
    )
    return {
        "score": score,
        "grade": grade,
        "summary": summary,
    }


def format_stability_summary(
    report: Mapping[str, Any],
    *,
    allow_loopback: bool = False,
    allow_private: bool = False,
) -> str:
    """Render a compact redaction-safe single-line latency and stability banner for CLI."""
    stability = report.get("stability")
    if not isinstance(stability, Mapping):
        raw_loss = report.get("loss_pct", 100.0)
        try:
            safe_loss = 100.0 if isinstance(raw_loss, bool) else float(raw_loss)
        except (TypeError, ValueError, OverflowError):
            safe_loss = 100.0
        raw_recv = report.get("received", 0)
        try:
            safe_recv = 0 if isinstance(raw_recv, bool) else int(raw_recv)
        except (TypeError, ValueError, OverflowError):
            safe_recv = 0
        stability = compute_stability_index(
            loss_pct=safe_loss,
            jitter_ms=report.get("jitter_ms"),
            avg_ms=report.get("avg_ms"),
            received=safe_recv,
        )
    target = redact_text(
        str(report.get("target", "-")),
        allow_loopback=allow_loopback,
        allow_private=allow_private,
    )
    port = report.get("port", "-")
    sent = report.get("sent", 0)
    received = report.get("received", 0)
    avg_ms = report.get("avg_ms")
    jitter_ms = report.get("jitter_ms")
    avg_txt = f"{avg_ms} ms" if avg_ms is not None else "N/A"
    jitter_txt = f"{jitter_ms} ms" if jitter_ms is not None else "N/A"
    return (
        f"[{stability.get('grade', 'OFFLINE')} {stability.get('score', 0)}/100] "
        f"{target}:{port} | Recv: {received}/{sent} (Loss: {report.get('loss_pct', 100.0)}%) | "
        f"Avg: {avg_txt} | Jitter: {jitter_txt}"
    )


def compute_latency_stats(samples_ms: Sequence[float]) -> dict[str, Optional[float]]:
    """Compute min, avg, max, p95, and consecutive-difference jitter in ms."""
    finite_samples = [
        float(x)
        for x in samples_ms
        if not isinstance(x, bool) and math.isfinite(float(x))
    ]
    if not finite_samples:
        return {
            "min_ms": None,
            "avg_ms": None,
            "max_ms": None,
            "p95_ms": None,
            "jitter_ms": None,
        }

    ordered = sorted(finite_samples)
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

    if len(finite_samples) >= 2:
        diffs = [
            abs(finite_samples[i] - finite_samples[i - 1])
            for i in range(1, len(finite_samples))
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
    allow_private: bool = False,
) -> dict[str, Any]:
    """Measure TCP handshake RTT statistics across multiple probes."""
    if not (host or "").strip():
        raise ValueError("Target host cannot be empty.")
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Port must be between 1 and 65535, got {port!r}")
    if isinstance(count, bool) or not isinstance(count, int) or count < 1 or count > 100:
        raise ValueError("Probe count must be between 1 and 100.")
    timeout = validate_positive_timeout(timeout)
    if isinstance(interval, bool) or not math.isfinite(float(interval)) or float(interval) < 0:
        raise ValueError("Interval must be non-negative and finite.")
    clean_host, resolved_ip = validate_and_pin_ssrf_target(host, allow_loopback=allow_loopback)

    resolve_error: Optional[str] = None
    if not resolved_ip:
        resolve_error = redact_text(
            f"Unable to resolve host: {clean_host}",
            allow_loopback=allow_loopback,
            allow_private=allow_private,
        )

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
                        "error": redact_text(str(exc), allow_loopback=allow_loopback, allow_private=allow_private),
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
    stability = compute_stability_index(
        loss_pct=loss_pct,
        jitter_ms=stats["jitter_ms"],
        avg_ms=stats["avg_ms"],
        received=received,
    )

    return {
        "target": redact_text(clean_host, allow_loopback=allow_loopback, allow_private=allow_private),
        "resolved_ip": redact_ip(resolved_ip, allow_loopback=allow_loopback, allow_private=allow_private) if resolved_ip else "",
        "port": port,
        "sent": sent,
        "received": received,
        "loss_pct": loss_pct,
        "error": resolve_error,
        **stats,
        "stability": stability,
        "probes": probe_records,
    }
