"""Tests for NetSentinel CLI subcommands and bind pre-flight check."""

from __future__ import annotations

import json
from pathlib import Path
import socket

from netsentinel.cli import check_port_available, main


def test_cli_ports_latency_sweep_and_history(
    tmp_path: Path,
    capsys,
    tcp_banner_server,
    http_test_server,
) -> None:
    db_file = tmp_path / "cli.sqlite3"
    html_out = tmp_path / "out" / "report.html"
    json_out = tmp_path / "out" / "report.json"
    host, tcp_port = tcp_banner_server

    rc_ports = main(
        [
            "ports",
            host,
            "--ports",
            str(tcp_port),
            "--allow-loopback",
            "--db",
            str(db_file),
            "--json",
        ]
    )
    assert rc_ports == 0
    ports_payload = json.loads(capsys.readouterr().out)
    assert ports_payload["open_count"] == 1

    rc_lat = main(
        [
            "latency",
            host,
            "--port",
            str(tcp_port),
            "--count",
            "2",
            "--allow-loopback",
            "--db",
            str(db_file),
            "--json",
        ]
    )
    assert rc_lat == 0
    lat_payload = json.loads(capsys.readouterr().out)
    assert lat_payload["received"] == 2
    assert lat_payload["stability"]["grade"] in ("STABLE", "DEGRADED")

    rc_lat_summary = main(
        [
            "latency",
            host,
            "--port",
            str(tcp_port),
            "--count",
            "2",
            "--allow-loopback",
            "--no-save",
        ]
    )
    assert rc_lat_summary == 0
    summary_out = capsys.readouterr().out
    assert "[STABLE" in summary_out or "[DEGRADED" in summary_out
    assert f":{tcp_port}" in summary_out

    rc_sweep = main(
        [
            "sweep",
            host,
            "--ports",
            f"{tcp_port},{http_test_server['port']}",
            "--latency-port",
            str(tcp_port),
            "--http-url",
            http_test_server["url"],
            "--export-html",
            str(html_out),
            "--export-json",
            str(json_out),
            "--allow-loopback",
            "--db",
            str(db_file),
        ]
    )
    assert rc_sweep == 0
    capsys.readouterr()
    assert html_out.exists()
    assert json_out.exists()
    assert "#d4af37" in html_out.read_text(encoding="utf-8")

    rc_hist = main(["history", "--db", str(db_file), "--limit", "10", "--json"])
    assert rc_hist == 0
    hist_payload = json.loads(capsys.readouterr().out)
    assert hist_payload["count"] == 3


def test_check_port_available_detects_bound_socket() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    bound_port = sock.getsockname()[1]
    try:
        assert check_port_available("127.0.0.1", bound_port) is False
    finally:
        sock.close()


def test_cli_invalid_input_returns_exit_code_2(capsys) -> None:
    rc = main(["ports", "127.0.0.1", "--ports", "99999", "--no-save"])
    assert rc == 2
    assert "Error:" in capsys.readouterr().err


def test_cli_scrubs_errors_validates_bounds_blocks_bad_port_and_handles_cp1252(capsys, monkeypatch, tmp_path: Path) -> None:
    import io

    rc_bad_url = main(["http", "http://alice:SecretPw99@203.0.113.5:99999/test", "--no-save"])
    assert rc_bad_url == 2
    err = capsys.readouterr().err
    assert "SecretPw99" not in err
    assert "203.0.113.5" not in err

    assert main(["history", "--db", str(tmp_path / "none.db"), "--limit", "0"]) == 2
    capsys.readouterr()
    assert main(["ports", "127.0.0.1", "--timeout", "nan", "--no-save"]) == 2
    capsys.readouterr()

    from netsentinel.cli import _print_result

    buf = io.TextIOWrapper(io.BytesIO(), encoding="cp1252", errors="strict")
    monkeypatch.setattr("sys.stdout", buf)
    _print_result({"note": "فحص الشبكة من 203.0.113.88", "token": "Bearer Tok9988"}, True)
    buf.flush()
    out = buf.buffer.getvalue().decode("cp1252")
    assert "203.0.113.88" not in out
    assert "Tok9988" not in out
    assert "[REDACTED-IP]" in out


def test_cycle_513_ipv6_bind_check_and_redacted_serve_error(capsys, monkeypatch) -> None:
    from netsentinel.cli import _normalize_bind_host

    assert _normalize_bind_host("[::1]") == "::1"
    assert _normalize_bind_host(" 127.0.0.1 ") == "127.0.0.1"

    observed: list[tuple[int, str, int]] = []

    class _FakeV6Socket:
        def __init__(self, family: int, socktype: int) -> None:
            self.family = family
            self.socktype = socktype

        def bind(self, addr: tuple[str, int]) -> None:
            observed.append((self.family, addr[0], addr[1]))

        def close(self) -> None:
            return None

    with monkeypatch.context() as mp:
        mp.setattr(socket, "socket", lambda fam, st: _FakeV6Socket(fam, st))
        assert check_port_available("[::1]", 8080) is True
    assert observed == [(socket.AF_INET6, "::1", 8080)]

    with monkeypatch.context() as mp:
        mp.setattr("netsentinel.cli.check_port_available", lambda _h, _p: False)
        rc = main(["serve", "--host", "[203.0.113.44]", "--port", "8080"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "203.0.113.44" not in err
    assert "[REDACTED-IP]:8080" in err


def test_audit_remediations_serve_loopback_exit_codes_dns_pinning_banner_caps_and_allow_private(
    tmp_path: Path,
    capsys,
    monkeypatch,
    closed_loopback_port: int,
    http_test_server,
) -> None:
    import socket as _socket
    from unittest.mock import patch
    from fastapi.testclient import TestClient
    from netsentinel import cli, config
    from netsentinel.http_grader import audit_http_headers
    from netsentinel.latency import probe_tcp_latency
    from netsentinel.reporter import export_json_report
    from netsentinel.scanner import _clean_banner, parse_port_spec, scan_ports
    from netsentinel.tls_inspector import inspect_tls

    # 1. P1-1: serve bound to 127.0.0.1 enables allow_loopback=True by default unless --block-loopback is passed
    captured_apps = []
    with monkeypatch.context() as mp:
        mp.setattr(cli, "check_port_available", lambda _h, _p: True)
        mp.setattr(cli.uvicorn, "run", lambda app, **_kw: captured_apps.append(app))
        assert main(["serve", "--host", "127.0.0.1", "--port", "8470", "--db", str(tmp_path / "srv1.sqlite")]) == 0
        assert main(["serve", "--host", "127.0.0.1", "--port", "8470", "--block-loopback", "--db", str(tmp_path / "srv2.sqlite")]) == 0
    assert captured_apps[0].state.allow_loopback is True
    assert captured_apps[1].state.allow_loopback is False
    default_client = TestClient(captured_apps[0])
    assert default_client.post("/api/audit/http", json={"url": http_test_server["url"]}).status_code == 200

    # 2. P2-1 & P2-4: aggregate 10,000-port ceiling & ANSI/control-char banner sanitization
    import pytest as _pytest

    with _pytest.raises(ValueError, match="10000-port"):
        parse_port_spec("1-5000,5001-10001")
    with _pytest.raises(ValueError, match="10000-port"):
        scan_ports("127.0.0.1", list(range(1, 10002)), allow_loopback=True)

    dirty_banner = _clean_banner(b"\x1b[31m220 Ready\x07\x00\x1b[0m\r\nOK", allow_loopback=True)
    assert "\x1b" not in dirty_banner
    assert "\x07" not in dirty_banner
    assert "\x00" not in dirty_banner
    assert "220 Ready" in dirty_banner

    # 3. P2-3: Operational/network failures propagate non-zero exit code (1), and human summaries work without --json
    db_file = tmp_path / "fail_exit.sqlite"
    assert main(["latency", "127.0.0.1", "--port", str(closed_loopback_port), "--count", "1", "--allow-loopback", "--db", str(db_file)]) == 1
    capsys.readouterr()
    assert main(["tls", "127.0.0.1", "--port", str(closed_loopback_port), "--timeout", "0.5", "--allow-loopback", "--db", str(db_file)]) == 1
    assert "[TLS FAILED]" in capsys.readouterr().out
    assert main(["http", f"http://127.0.0.1:{closed_loopback_port}/", "--timeout", "0.5", "--allow-loopback", "--db", str(db_file)]) == 1
    assert "[HTTP UNREACHABLE]" in capsys.readouterr().out
    assert main(["ports", "127.0.0.1", "--ports", str(closed_loopback_port), "--allow-loopback", "--db", str(db_file)]) == 0
    assert "[PORTS]" in capsys.readouterr().out
    assert main(["history", "--db", str(db_file), "--allow-loopback"]) == 0
    hist_txt = capsys.readouterr().out
    assert "[HISTORY]" in hist_txt
    assert "127.0.0.1" in hist_txt

    # 4. P2-2: DNS rebinding TOCTOU pinning (second getaddrinfo for hostname would return IMDS, but pinned IP prevents it)
    lookup_calls = {"n": 0}
    real_getaddrinfo = _socket.getaddrinfo

    def _rebinding_getaddrinfo(host, port, *a, **kw):
        if host == "rebind.example.test":
            lookup_calls["n"] += 1
            if lookup_calls["n"] == 1:
                return [(_socket.AF_INET, _socket.SOCK_STREAM, 6, "", ("127.0.0.1", port or 0))]
            return [(_socket.AF_INET, _socket.SOCK_STREAM, 6, "", ("169.254.169.254", port or 0))]
        return real_getaddrinfo(host, port, *a, **kw)

    with monkeypatch.context() as mp:
        mp.setattr("netsentinel.privacy.socket.getaddrinfo", _rebinding_getaddrinfo)
        mp.setattr(_socket, "getaddrinfo", _rebinding_getaddrinfo)
        lookup_calls["n"] = 0
        http_res = audit_http_headers(
            f"http://rebind.example.test:{http_test_server['port']}/",
            timeout=1.5,
            allow_loopback=True,
        )
        assert http_res["reachable"] is True
        assert lookup_calls["n"] == 1

        lookup_calls["n"] = 0
        lat_res = probe_tcp_latency(
            "rebind.example.test",
            port=http_test_server["port"],
            count=1,
            timeout=1.0,
            allow_loopback=True,
        )
        assert lat_res["received"] == 1
        assert lookup_calls["n"] == 1

        lookup_calls["n"] = 0
        port_res = scan_ports(
            "rebind.example.test",
            [http_test_server["port"]],
            timeout=1.0,
            allow_loopback=True,
        )
        assert port_res["open_count"] == 1
        assert lookup_calls["n"] == 1

        lookup_calls["n"] = 0
        tls_res = inspect_tls(
            "rebind.example.test",
            port=closed_loopback_port,
            timeout=0.5,
            allow_loopback=True,
        )
        assert tls_res["connected"] is False
        assert lookup_calls["n"] == 1

    # 5. P2-5 & P3-3: allow_private unredacts RFC1918 LAN IPs end-to-end and Web DNS accepts dkim_selectors
    assert "192.168.10.20" not in export_json_report({"target": "192.168.10.20"}, allow_private=False)
    assert "192.168.10.20" in export_json_report({"target": "192.168.10.20"}, allow_private=True)
    rc_priv = main(["ports", "192.168.10.20", "--ports", str(closed_loopback_port), "--timeout", "0.2", "--allow-private", "--no-save", "--json"])
    assert rc_priv in (0, 1)
    assert "192.168.10.20" in capsys.readouterr().out

    with patch("netsentinel.web.lookup_dns_records", return_value={"domain": "example.test", "mail_security_score": 95, "records": {}, "spf": {}, "dmarc": {}, "errors": {}}) as m_dns:
        r_dkim = default_client.post("/api/audit/dns", json={"domain": "example.test", "dkim_selectors": ["google", "s1"]})
        assert r_dkim.status_code == 200
        assert m_dns.call_args.kwargs["dkim_selectors"] == ["google", "s1"]

    # 6. P1-2: packaged templates & static dirs live inside netsentinel package
    assert (config.TEMPLATES_DIR / "index.html").is_file()
    assert (config.STATIC_DIR / "js" / "app.js").is_file()


