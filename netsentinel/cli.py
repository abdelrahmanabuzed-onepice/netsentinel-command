"""Command-line interface for NetSentinel Command."""

from __future__ import annotations

import argparse
import ipaddress
import json
import math
from pathlib import Path
import socket
import sys
from typing import Any, Optional, Sequence

import uvicorn

from netsentinel import __version__
from netsentinel.config import (
    DEFAULT_DB_PATH,
    DEFAULT_DNS_TIMEOUT,
    DEFAULT_HOST,
    DEFAULT_HTTP_TIMEOUT,
    DEFAULT_LATENCY_COUNT,
    DEFAULT_LATENCY_TIMEOUT,
    DEFAULT_MAX_WORKERS,
    DEFAULT_PORT,
    DEFAULT_PORT_TIMEOUT,
    DEFAULT_TLS_TIMEOUT,
)
from netsentinel.dns_audit import lookup_dns_records
from netsentinel.http_grader import audit_http_headers
from netsentinel.latency import format_stability_summary, probe_tcp_latency
from netsentinel.privacy import atomic_write_text, redact_text, sanitize_data
from netsentinel.reporter import export_html_report, export_json_report, export_sarif_report
from netsentinel.scanner import parse_port_spec, scan_ports
from netsentinel.storage import ScanRepository
from netsentinel.tls_inspector import inspect_tls
from netsentinel.web import create_app


def _normalize_bind_host(host: str) -> str:
    cleaned = (host or "").strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        return cleaned[1:-1]
    return cleaned


def check_port_available(host: str, port: int) -> bool:
    """Pre-flight non-blocking TCP socket bind probe supporting IPv4 and IPv6 hosts."""
    bind_host = _normalize_bind_host(host)
    if not bind_host:
        return False
    family = socket.AF_INET
    bind_target = bind_host
    try:
        ip_obj = ipaddress.ip_address(bind_host.split("%", 1)[0])
        family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
    except ValueError:
        try:
            infos = socket.getaddrinfo(bind_host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
            if infos:
                family = infos[0][0]
                if infos[0][4] and infos[0][4][0]:
                    bind_target = str(infos[0][4][0])
        except OSError:
            return False

    sock: Optional[socket.socket] = None
    try:
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.bind((bind_target, port))
        return True
    except OSError:
        return False
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netsentinel",
        description="NetSentinel Command — Network & Protocol Diagnostics CLI",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    # ports
    p_ports = sub.add_parser("ports", help="Concurrent TCP port scan & banner grab")
    p_ports.add_argument("host", help="Target hostname or IP")
    p_ports.add_argument("--ports", default="22,80,443,8080", help="Port list/ranges")
    p_ports.add_argument("--timeout", type=float, default=DEFAULT_PORT_TIMEOUT)
    p_ports.add_argument("--workers", type=int, default=DEFAULT_MAX_WORKERS)
    p_ports.add_argument("--no-banner", action="store_true")
    p_ports.add_argument("--allow-loopback", action="store_true")
    p_ports.add_argument("--allow-private", action="store_true")
    p_ports.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    p_ports.add_argument("--no-save", action="store_true")
    p_ports.add_argument("--json", action="store_true")

    # latency
    p_lat = sub.add_parser("latency", help="TCP latency & jitter probe")
    p_lat.add_argument("host", help="Target hostname or IP")
    p_lat.add_argument("--port", type=int, default=443)
    p_lat.add_argument("--count", type=int, default=DEFAULT_LATENCY_COUNT)
    p_lat.add_argument("--timeout", type=float, default=DEFAULT_LATENCY_TIMEOUT)
    p_lat.add_argument("--allow-loopback", action="store_true")
    p_lat.add_argument("--allow-private", action="store_true")
    p_lat.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    p_lat.add_argument("--no-save", action="store_true")
    p_lat.add_argument("--json", action="store_true")

    # dns
    p_dns = sub.add_parser("dns", help="DNS / MX / SPF / DMARC / DKIM auditor")
    p_dns.add_argument("domain", help="Target domain name")
    p_dns.add_argument("--dkim-selector", action="append", default=[], help="DKIM selector(s) to check (repeatable or comma-separated)")
    p_dns.add_argument("--timeout", type=float, default=DEFAULT_DNS_TIMEOUT)
    p_dns.add_argument("--allow-loopback", action="store_true")
    p_dns.add_argument("--allow-private", action="store_true")
    p_dns.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    p_dns.add_argument("--no-save", action="store_true")
    p_dns.add_argument("--json", action="store_true")

    # tls
    p_tls = sub.add_parser("tls", help="SSL/TLS certificate inspector")
    p_tls.add_argument("host", help="Target hostname or IP")
    p_tls.add_argument("--port", type=int, default=443)
    p_tls.add_argument("--timeout", type=float, default=DEFAULT_TLS_TIMEOUT)
    p_tls.add_argument("--no-verify", action="store_true")
    p_tls.add_argument("--allow-loopback", action="store_true")
    p_tls.add_argument("--allow-private", action="store_true")
    p_tls.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    p_tls.add_argument("--no-save", action="store_true")
    p_tls.add_argument("--json", action="store_true")

    # http
    p_http = sub.add_parser("http", help="HTTP security headers grader")
    p_http.add_argument("url", help="Target HTTP/HTTPS URL")
    p_http.add_argument("--timeout", type=float, default=DEFAULT_HTTP_TIMEOUT)
    p_http.add_argument("--no-verify", action="store_true")
    p_http.add_argument("--allow-loopback", action="store_true")
    p_http.add_argument("--allow-private", action="store_true")
    p_http.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    p_http.add_argument("--no-save", action="store_true")
    p_http.add_argument("--json", action="store_true")

    # sweep
    p_sweep = sub.add_parser("sweep", help="Composite diagnostic sweep + report export")
    p_sweep.add_argument("host", help="Target hostname or IP")
    p_sweep.add_argument("--ports", default="22,80,443,8080")
    p_sweep.add_argument("--latency-port", type=int, default=80)
    p_sweep.add_argument("--domain", default=None)
    p_sweep.add_argument("--tls-port", type=int, default=None)
    p_sweep.add_argument("--http-url", default=None)
    p_sweep.add_argument("--timeout", type=float, default=2.0)
    p_sweep.add_argument("--export-html", type=Path, default=None)
    p_sweep.add_argument("--export-json", type=Path, default=None)
    p_sweep.add_argument("--export-sarif", type=Path, default=None)
    p_sweep.add_argument("--allow-loopback", action="store_true")
    p_sweep.add_argument("--allow-private", action="store_true")
    p_sweep.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    p_sweep.add_argument("--no-save", action="store_true")

    # serve
    p_serve = sub.add_parser("serve", help="Launch decoupled FastAPI Obsidian HUD")
    p_serve.add_argument("--host", default=DEFAULT_HOST)
    p_serve.add_argument("--port", type=int, default=DEFAULT_PORT)
    p_serve.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    p_serve.add_argument("--allow-loopback", action="store_true")
    p_serve.add_argument("--block-loopback", action="store_true")
    p_serve.add_argument("--allow-private", action="store_true")

    # history
    p_hist = sub.add_parser("history", help="Inspect SQLite scan history")
    p_hist.add_argument("--limit", type=int, default=20)
    p_hist.add_argument("--type", dest="scan_type", default=None)
    p_hist.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    p_hist.add_argument("--allow-loopback", action="store_true")
    p_hist.add_argument("--allow-private", action="store_true")
    p_hist.add_argument("--json", action="store_true")

    return parser


def _format_human_summary(data: Any) -> str:
    if not isinstance(data, dict):
        return str(data)
    if "open_count" in data and "results" in data:
        open_list = ", ".join(f"{r.get('port')}/{r.get('service')}" for r in (data.get("open_ports") or [])) or "none"
        err = f" | Error: {data['error']}" if data.get("error") else ""
        return (
            f"[PORTS] {data.get('target', '-')} | Open: {data.get('open_count', 0)}/{data.get('total_scanned', 0)} "
            f"({open_list}) | {data.get('duration_ms', 0)} ms{err}"
        )
    if "mail_security_score" in data and "spf" in data:
        spf = data.get("spf") or {}
        dmarc = data.get("dmarc") or {}
        return (
            f"[DNS] {data.get('domain', '-')} | Mail Score: {data.get('mail_security_score', 0)}/100 | "
            f"SPF: {spf.get('status', 'N/A')} ({spf.get('all_mechanism') or 'none'}) | DMARC: {dmarc.get('policy') or 'N/A'}"
        )
    if "connected" in data and "sha256_fingerprint" in data:
        status = "VERIFIED" if (data.get("connected") and data.get("verified")) else ("UNVERIFIED" if data.get("connected") else "FAILED")
        err = f" | Error: {data['error']}" if data.get("error") else ""
        return (
            f"[TLS {status}] {data.get('target', '-')}:{data.get('port', '-')} | "
            f"{data.get('protocol') or '-'} {data.get('cipher_suite') or '-'} | Days Left: {data.get('days_remaining', '-')}{err}"
        )
    if "reachable" in data and "grade" in data:
        status = f"{data.get('grade', 'F')} ({data.get('score', 0)}/100)" if data.get("reachable") else "UNREACHABLE"
        err = f" | Error: {data['error']}" if data.get("error") else ""
        return f"[HTTP {status}] {data.get('target_url', '-')} | HTTP {data.get('status_code') or '-'}{err}"
    if "scans" in data and "count" in data:
        lines = [f"[HISTORY] {data.get('count', 0)} scan(s)"]
        for item in data.get("scans") or []:
            lines.append(
                f"  #{item.get('id')} [{item.get('scan_type')}] {item.get('target')} status={item.get('status')} score={item.get('score')}"
            )
        return "\n".join(lines)
    return json.dumps(data, indent=2, ensure_ascii=False)


def _print_result(
    data: Any,
    as_json: bool,
    *,
    allow_loopback: bool = False,
    allow_private: bool = False,
) -> None:
    safe_payload = sanitize_data(
        data,
        allow_loopback=allow_loopback,
        allow_private=allow_private,
    )
    text = (
        json.dumps(safe_payload, indent=2, ensure_ascii=False)
        if as_json
        else _format_human_summary(safe_payload)
    )
    try:
        print(text)
    except UnicodeEncodeError:
        if as_json:
            print(json.dumps(safe_payload, indent=2, ensure_ascii=True))
        else:
            enc = getattr(sys.stdout, "encoding", None) or "ascii"
            print(text.encode(enc, errors="replace").decode(enc, errors="replace"))


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    allow_lb = bool(getattr(args, "allow_loopback", False))
    allow_pv = bool(getattr(args, "allow_private", False))
    try:
        return _run_command(args)
    except (ValueError, OSError) as exc:
        msg = redact_text(f"Error: {exc}", allow_loopback=allow_lb, allow_private=allow_pv)
        try:
            print(msg, file=sys.stderr)
        except UnicodeEncodeError:
            enc = getattr(sys.stderr, "encoding", None) or "ascii"
            print(msg.encode(enc, errors="replace").decode(enc, errors="replace"), file=sys.stderr)
        return 2


def _run_command(args: argparse.Namespace) -> int:
    timeout_val = getattr(args, "timeout", None)
    if timeout_val is not None and (not math.isfinite(timeout_val) or timeout_val <= 0):
        raise ValueError("--timeout must be a finite positive number.")
    allow_lb = bool(getattr(args, "allow_loopback", False))
    allow_pv = bool(getattr(args, "allow_private", False))

    if args.command == "ports":
        ports_list = parse_port_spec(args.ports)
        res = scan_ports(
            args.host,
            ports_list,
            timeout=args.timeout,
            max_workers=args.workers,
            grab_banner=not args.no_banner,
            allow_loopback=allow_lb,
            allow_private=allow_pv,
        )
        if not args.no_save:
            repo = ScanRepository(db_path=args.db, allow_loopback=allow_lb, allow_private=allow_pv)
            repo.save_scan(
                scan_type="ports",
                target=res["target"],
                payload=res,
                status="completed" if not res.get("error") else "error",
                score=float(res["open_count"]),
            )
        _print_result(res, args.json, allow_loopback=allow_lb, allow_private=allow_pv)
        return 1 if res.get("error") else 0

    if args.command == "latency":
        res = probe_tcp_latency(
            args.host,
            port=args.port,
            count=args.count,
            timeout=args.timeout,
            allow_loopback=allow_lb,
            allow_private=allow_pv,
        )
        if not args.no_save:
            repo = ScanRepository(db_path=args.db, allow_loopback=allow_lb, allow_private=allow_pv)
            repo.save_scan(
                scan_type="latency",
                target=f"{res['target']}:{args.port}",
                payload=res,
                status="completed" if res["received"] > 0 else "unreachable",
                score=res.get("avg_ms"),
            )
        if args.json:
            _print_result(res, True, allow_loopback=allow_lb, allow_private=allow_pv)
        else:
            print(redact_text(format_stability_summary(res, allow_loopback=allow_lb, allow_private=allow_pv), allow_loopback=allow_lb, allow_private=allow_pv))
        return 1 if (res.get("error") or res.get("received", 0) == 0) else 0

    if args.command == "dns":
        selectors: list[str] = []
        for entry in getattr(args, "dkim_selector", []) or []:
            selectors.extend(s.strip() for s in entry.split(",") if s.strip())
        res = lookup_dns_records(
            args.domain,
            timeout=args.timeout,
            allow_loopback=allow_lb,
            allow_private=allow_pv,
            dkim_selectors=selectors or None,
        )
        if not args.no_save:
            repo = ScanRepository(db_path=args.db, allow_loopback=allow_lb, allow_private=allow_pv)
            repo.save_scan(
                scan_type="dns",
                target=res["domain"],
                payload=res,
                score=float(res["mail_security_score"]),
            )
        _print_result(res, args.json, allow_loopback=allow_lb, allow_private=allow_pv)
        records = res.get("records") or {}
        has_any_record = any(bool(v) for v in records.values())
        return 1 if (res.get("errors") and not has_any_record) else 0

    if args.command == "tls":
        res = inspect_tls(
            args.host,
            port=args.port,
            timeout=args.timeout,
            verify=not args.no_verify,
            allow_loopback=allow_lb,
            allow_private=allow_pv,
        )
        if not args.no_save:
            repo = ScanRepository(db_path=args.db, allow_loopback=allow_lb, allow_private=allow_pv)
            repo.save_scan(
                scan_type="tls",
                target=f"{res['target']}:{args.port}",
                payload=res,
                status="completed" if res["connected"] else "error",
            )
        _print_result(res, args.json, allow_loopback=allow_lb, allow_private=allow_pv)
        return 1 if not res.get("connected") else 0

    if args.command == "http":
        res = audit_http_headers(
            args.url,
            timeout=args.timeout,
            verify_tls=not args.no_verify,
            allow_loopback=allow_lb,
            allow_private=allow_pv,
        )
        if not args.no_save:
            repo = ScanRepository(db_path=args.db, allow_loopback=allow_lb, allow_private=allow_pv)
            repo.save_scan(
                scan_type="http",
                target=res["target_url"],
                payload=res,
                status="completed" if res["reachable"] else "error",
                score=float(res["score"]),
            )
        _print_result(res, args.json, allow_loopback=allow_lb, allow_private=allow_pv)
        return 1 if not res.get("reachable") else 0

    if args.command == "sweep":
        ports_list = parse_port_spec(args.ports)
        ports_res = scan_ports(
            args.host,
            ports_list,
            timeout=args.timeout,
            allow_loopback=allow_lb,
            allow_private=allow_pv,
        )
        lat_res = probe_tcp_latency(
            args.host,
            port=args.latency_port,
            count=3,
            timeout=args.timeout,
            allow_loopback=allow_lb,
            allow_private=allow_pv,
        )
        composite: dict[str, Any] = {
            "scan_type": "full",
            "target": ports_res["target"],
            "ports": ports_res,
            "latency": lat_res,
        }
        if args.domain:
            composite["dns"] = lookup_dns_records(
                args.domain,
                timeout=args.timeout,
                allow_loopback=allow_lb,
                allow_private=allow_pv,
            )
        if args.tls_port:
            composite["tls"] = inspect_tls(
                args.host,
                port=args.tls_port,
                timeout=args.timeout,
                allow_loopback=allow_lb,
                allow_private=allow_pv,
            )
        if args.http_url:
            composite["http"] = audit_http_headers(
                args.http_url,
                timeout=args.timeout,
                allow_loopback=allow_lb,
                allow_private=allow_pv,
            )

        if not args.no_save:
            repo = ScanRepository(db_path=args.db, allow_loopback=allow_lb, allow_private=allow_pv)
            repo.save_scan(
                scan_type="full",
                target=ports_res["target"],
                payload=composite,
            )

        if args.export_html:
            atomic_write_text(
                args.export_html,
                export_html_report(composite, allow_loopback=allow_lb, allow_private=allow_pv),
            )
        if args.export_json:
            atomic_write_text(
                args.export_json,
                export_json_report(composite, allow_loopback=allow_lb, allow_private=allow_pv),
            )
        if args.export_sarif:
            atomic_write_text(
                args.export_sarif,
                export_sarif_report(composite, allow_loopback=allow_lb, allow_private=allow_pv),
            )
        _print_result(composite, True, allow_loopback=allow_lb, allow_private=allow_pv)
        sweep_failed = (
            bool(ports_res.get("error"))
            or ("tls" in composite and not composite["tls"].get("connected"))
            or ("http" in composite and not composite["http"].get("reachable"))
        )
        return 1 if sweep_failed else 0

    if args.command == "history":
        if args.limit <= 0:
            raise ValueError("--limit must be a positive integer.")
        repo = ScanRepository(db_path=args.db, allow_loopback=allow_lb, allow_private=allow_pv)
        rows = repo.list_scans(limit=args.limit, scan_type=args.scan_type)
        _print_result({"count": len(rows), "scans": rows}, args.json, allow_loopback=allow_lb, allow_private=allow_pv)
        return 0

    if args.command == "serve":
        bind_host = _normalize_bind_host(args.host)
        if not check_port_available(bind_host, args.port):
            safe_msg = redact_text(
                f"Error: {bind_host}:{args.port} is already in use or cannot be bound.",
                allow_loopback=allow_lb,
                allow_private=allow_pv,
            )
            print(safe_msg, file=sys.stderr)
            return 1
        is_local_bind = bind_host.lower() in ("127.0.0.1", "localhost", "::1")
        effective_loopback = (allow_lb or is_local_bind) and not args.block_loopback
        app = create_app(
            db_path=args.db,
            allow_loopback=effective_loopback,
            allow_private=allow_pv,
        )
        uvicorn.run(app, host=bind_host, port=args.port, log_level="info")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
