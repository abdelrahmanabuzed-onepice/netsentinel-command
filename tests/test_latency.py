"""Tests for TCP latency and jitter prober."""

from __future__ import annotations

import pytest

from netsentinel.latency import compute_latency_stats, probe_tcp_latency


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


def test_probe_tcp_latency_validation() -> None:
    with pytest.raises(ValueError):
        probe_tcp_latency("", port=80)
    with pytest.raises(ValueError):
        probe_tcp_latency("127.0.0.1", port=0)
    with pytest.raises(ValueError):
        probe_tcp_latency("127.0.0.1", port=80, count=0)
