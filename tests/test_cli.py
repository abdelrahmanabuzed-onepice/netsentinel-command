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

