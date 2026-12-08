"""Tests for TCP latency and jitter prober."""

from __future__ import annotations

import pytest

from netsentinel.latency import (
    compute_latency_stats,
    compute_stability_index,
    format_stability_summary,
    probe_tcp_latency,
)


def test_compute_latency_stats_math() -> None:
    empty = compute_latency_stats([])
    assert empty["min_ms"] is None
    assert empty["jitter_ms"] is None

    single = compute_latency_stats([12.5])
    assert single == {
        "min_ms": 12.5,
        "avg_ms": 12.5,
        "max_ms": 12.5,
        "p95_ms": 12.5,
        "jitter_ms": 0.0,
    }

    multi = compute_latency_stats([10.0, 20.0, 10.0, 30.0])
    assert multi["min_ms"] == 10.0
    assert multi["max_ms"] == 30.0
    assert multi["avg_ms"] == 17.5
    # Consecutive diffs: |20-10|=10, |10-20|=10, |30-10|=20 -> avg 13.333
    assert multi["jitter_ms"] == 13.333
    assert multi["p95_ms"] >= 28.0


def test_probe_tcp_latency_loopback_success(tcp_banner_server) -> None:
    host, port = tcp_banner_server
    report = probe_tcp_latency(
        host,
        port=port,
        count=4,
        timeout=1.5,
        interval=0.01,
        allow_loopback=True,
    )
    assert report["target"] == "127.0.0.1"
    assert report["sent"] == 4
    assert report["received"] == 4
    assert report["loss_pct"] == 0.0
    assert report["min_ms"] is not None
    assert report["max_ms"] >= report["min_ms"]
    assert report["jitter_ms"] >= 0.0
    assert report["stability"]["grade"] in ("STABLE", "DEGRADED")
    assert report["stability"]["score"] > 0


def test_probe_tcp_latency_closed_port_loss(closed_loopback_port: int) -> None:
    report = probe_tcp_latency(
        "127.0.0.1",
        port=closed_loopback_port,
        count=2,
        timeout=0.5,
        interval=0.0,
        allow_loopback=True,
    )
    assert report["sent"] == 2
    assert report["received"] == 0
    assert report["loss_pct"] == 100.0
    assert report["avg_ms"] is None
    assert report["stability"]["grade"] == "OFFLINE"
    assert report["stability"]["score"] == 0


def test_probe_tcp_latency_validation() -> None:
    with pytest.raises(ValueError):
        probe_tcp_latency("", port=80)
    with pytest.raises(ValueError):
        probe_tcp_latency("127.0.0.1", port=0)
    with pytest.raises(ValueError):
        probe_tcp_latency("127.0.0.1", port=80, count=0)


def test_probe_tcp_latency_ipv6_loopback() -> None:
    import socket as _socket
    import threading

    srv = _socket.socket(_socket.AF_INET6, _socket.SOCK_STREAM)
    try:
        try:
            srv.bind(("::1", 0))
        except OSError:
            pytest.skip("IPv6 loopback ::1 unavailable in this environment")
        srv.listen(4)
        port = srv.getsockname()[1]
        stop = threading.Event()

        def _serve() -> None:
            srv.settimeout(0.1)
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                    conn.close()
                except _socket.timeout:
                    continue
                except OSError:
                    break

        t = threading.Thread(target=_serve, daemon=True)
        t.start()
        try:
            report = probe_tcp_latency("::1", port=port, count=2, timeout=1.0, interval=0.0, allow_loopback=True)
            assert report["error"] is None
            assert report["resolved_ip"] == "::1"
            assert report["received"] == 2
            assert report["loss_pct"] == 0.0
        finally:
            stop.set()
            t.join(timeout=2.0)
    finally:
        srv.close()


def test_compute_stability_index_and_summary() -> None:
    stable = compute_stability_index(loss_pct=0.0, jitter_ms=1.2, avg_ms=12.0, received=5)
    assert stable["grade"] == "STABLE"
    assert stable["score"] == 100

    degraded = compute_stability_index(loss_pct=10.0, jitter_ms=15.0, avg_ms=140.0, received=9)
    assert degraded["grade"] == "DEGRADED"
    assert 60 <= degraded["score"] < 85

    unstable = compute_stability_index(loss_pct=40.0, jitter_ms=50.0, avg_ms=400.0, received=3)
    assert unstable["grade"] == "UNSTABLE"
    assert unstable["score"] < 60

    offline = compute_stability_index(loss_pct=100.0, jitter_ms=None, avg_ms=None, received=0)
    assert offline["grade"] == "OFFLINE"
    assert offline["score"] == 0

    line = format_stability_summary(
        {
            "target": "203.0.113.5",
            "port": 443,
            "sent": 5,
            "received": 5,
            "loss_pct": 0.0,
            "avg_ms": 12.0,
            "jitter_ms": 1.2,
            "stability": stable,
        }
    )
    assert "[STABLE 100/100]" in line
    assert "203.0.113.5" not in line
    assert "[REDACTED-IP]:443" in line


def test_cycle279_nonfinite_latency_stability_and_scanner_module_guards() -> None:
    from netsentinel.http_grader import audit_http_headers
    from netsentinel.scanner import scan_port, scan_ports
    from netsentinel.tls_inspector import inspect_tls

    stats = compute_latency_stats([float("nan"), 10.0, float("inf"), 20.0])
    assert stats["min_ms"] == 10.0
    assert stats["max_ms"] == 20.0
    assert stats["avg_ms"] == 15.0
    assert stats["jitter_ms"] == 10.0

    empty_nan = compute_latency_stats([float("nan"), float("inf")])
    assert empty_nan["avg_ms"] is None

    nan_stab = compute_stability_index(loss_pct=float("nan"), jitter_ms=1.0, avg_ms=10.0, received=2)
    assert nan_stab["grade"] == "OFFLINE"
    assert nan_stab["score"] == 0

    for fn in (
        lambda: probe_tcp_latency("127.0.0.1", port=443, timeout=float("nan"), allow_loopback=True),
        lambda: probe_tcp_latency("127.0.0.1", port=443, interval=float("nan"), allow_loopback=True),
        lambda: scan_port("127.0.0.1", 80, timeout=float("inf"), allow_loopback=True),
        lambda: scan_ports("127.0.0.1", ports=[True], allow_loopback=True),  # type: ignore[list-item]
        lambda: audit_http_headers("https://example.com", timeout=float("nan")),
        lambda: inspect_tls("example.com", timeout=True),  # type: ignore[arg-type]
    ):
        with pytest.raises(ValueError):
            fn()

