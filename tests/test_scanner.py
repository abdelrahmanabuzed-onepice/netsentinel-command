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


def test_scan_ports_ipv6_loopback() -> None:
    import socket as _socket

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
                except _socket.timeout:
                    continue
                except OSError:
                    break
                with conn:
                    try:
                        conn.sendall(b"220 IPv6-Ready\r\n")
                    except OSError:
                        pass

        t = threading.Thread(target=_serve, daemon=True)
        t.start()
        try:
            summary = scan_ports("::1", [port], timeout=1.5, allow_loopback=True)
            assert summary["error"] is None
            assert summary["resolved_ip"] == "::1"
            assert summary["open_count"] == 1
            assert "220 IPv6-Ready" in summary["open_ports"][0]["banner"]
        finally:
            stop.set()
            t.join(timeout=2.0)
    finally:
        srv.close()


def test_scanner_and_latency_enforce_ssrf_and_crlf_guards(monkeypatch) -> None:
    import socket as _socket
    from netsentinel.latency import probe_tcp_latency

    for target in ("169.254.169.254", "[fd00:ec2::254]", "0.0.0.0", "127.0.0.1"):
        with pytest.raises(ValueError):
            scan_port(target, 80, allow_loopback=False)
        with pytest.raises(ValueError):
            scan_ports(target, [80], allow_loopback=False)
        with pytest.raises(ValueError):
            probe_tcp_latency(target, port=80, count=1, allow_loopback=False)

    with pytest.raises(ValueError, match="control characters"):
        scan_port("127.0.0.1", 80, allow_loopback=True, http_host="127.0.0.1\r\nX-Inj: 1")

    monkeypatch.setattr(
        "netsentinel.privacy.socket.getaddrinfo",
        lambda host, port, *a, **kw: [(_socket.AF_INET, _socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))],
    )
    with pytest.raises(ValueError, match="link-local/cloud metadata"):
        scan_ports("rebind.example.org", [80], allow_loopback=True)
    with pytest.raises(ValueError, match="link-local/cloud metadata"):
        probe_tcp_latency("rebind.example.org", port=80, count=1, allow_loopback=True)
