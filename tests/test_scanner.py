"""Tests for concurrent TCP port scanner and banner grabbing."""

from __future__ import annotations

import threading

import pytest

from netsentinel.config import REDACTED_IP_TOKEN
from netsentinel.scanner import parse_port_spec, scan_port, scan_ports


def test_parse_port_spec_valid_and_invalid() -> None:
    assert parse_port_spec("443, 22, 8000-8002, 22") == [22, 443, 8000, 8001, 8002]
    with pytest.raises(ValueError):
        parse_port_spec("")
    with pytest.raises(ValueError):
        parse_port_spec("70000")
    with pytest.raises(ValueError):
        parse_port_spec("9000-8000")


def test_scan_port_open_banner_and_redaction(tcp_banner_server) -> None:
    host, port = tcp_banner_server
    result = scan_port(host, port, timeout=1.5, grab_banner=True, allow_loopback=True)
    assert result.state == "open"
    assert result.port == port
    assert "220 NetSentinel-Banner Ready" in result.banner
    assert "198.51.100.77" not in result.banner
    assert REDACTED_IP_TOKEN in result.banner


def test_scan_port_http_fallback_banner(http_test_server) -> None:
    result = scan_port(
        http_test_server["host"],
        http_test_server["port"],
        timeout=1.5,
        grab_banner=True,
        allow_loopback=True,
    )
    assert result.state == "open"
    assert "HTTP/1." in result.banner


def test_scan_port_closed(closed_loopback_port: int) -> None:
    result = scan_port("127.0.0.1", closed_loopback_port, timeout=2.5, allow_loopback=True)
    assert result.state == "closed"
    assert result.banner == ""


def test_scan_port_filtered_on_timeout(monkeypatch) -> None:
    import socket as _socket

    def _raise_timeout(*args, **kwargs):
        raise _socket.timeout("timed out")

    monkeypatch.setattr(_socket, "create_connection", _raise_timeout)
    result = scan_port("127.0.0.1", 9999, timeout=0.2, allow_loopback=True)
    assert result.state == "filtered"
    assert result.error == "timeout"


def test_scan_ports_concurrent_mixed(tcp_banner_server, closed_loopback_port: int) -> None:
    host, open_port = tcp_banner_server
    summary = scan_ports(
        host,
        [open_port, closed_loopback_port],
        timeout=2.5,
        max_workers=4,
        allow_loopback=True,
    )
    assert summary["target"] == "127.0.0.1"
    assert summary["resolved_ip"] == "127.0.0.1"
    assert summary["total_scanned"] == 2
    assert summary["open_count"] == 1
    assert summary["closed_count"] == 1
    assert summary["open_ports"][0]["port"] == open_port


def test_scan_ports_honors_stop_event(tcp_banner_server) -> None:
    host, open_port = tcp_banner_server
    stop = threading.Event()
    stop.set()
    summary = scan_ports(host, [open_port], stop_event=stop, allow_loopback=True)
    assert summary["total_scanned"] == 0
