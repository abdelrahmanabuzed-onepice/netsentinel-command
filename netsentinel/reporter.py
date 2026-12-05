"""Exportable dark Obsidian HTML and JSON diagnostic report generator."""

from __future__ import annotations

from datetime import datetime, timezone
import html
import json
from string import Template
from typing import Any, Mapping

from netsentinel.config import FRAGMENTS_DIR, TEMPLATES_DIR
from netsentinel.privacy import sanitize_data


def _load_template(name: str) -> Template:
    path = TEMPLATES_DIR / name
    return Template(path.read_text(encoding="utf-8"))


def _load_fragment(name: str) -> Template:
    path = FRAGMENTS_DIR / name
    return Template(path.read_text(encoding="utf-8"))


def _esc(val: Any, fallback: str = "-") -> str:
    if val is None or val == "":
        return html.escape(fallback, quote=True)
    return html.escape(str(val), quote=True)


def export_json_report(
    report: Mapping[str, Any],
    *,
    allow_loopback: bool = False,
) -> str:
    """Serialize sanitized diagnostic report to formatted JSON."""
    sanitized = sanitize_data(dict(report), allow_loopback=allow_loopback)
    return json.dumps(sanitized, indent=2, ensure_ascii=False)


def _normalize_report_sections(data: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize either a composite sweep payload or a single-scan record."""
    payload = data.get("payload") if isinstance(data.get("payload"), Mapping) else data
    scan_type = str(data.get("scan_type") or payload.get("scan_type") or "diagnostic")
    target = str(data.get("target") or payload.get("target") or payload.get("domain") or payload.get("target_url") or "unknown")
    generated_at = str(data.get("created_at") or payload.get("generated_at") or datetime.now(timezone.utc).isoformat())

    # Extract module sections whether nested under full sweep or top-level single scan
    ports_sec = payload.get("ports") if isinstance(payload.get("ports"), Mapping) else (
        payload if "open_ports" in payload and "results" in payload else {}
    )
    latency_sec = payload.get("latency") if isinstance(payload.get("latency"), Mapping) else (
        payload if "jitter_ms" in payload and "probes" in payload else {}
    )
    dns_sec = payload.get("dns") if isinstance(payload.get("dns"), Mapping) else (
        payload if "spf" in payload and "dmarc" in payload else {}
    )
    tls_sec = payload.get("tls") if isinstance(payload.get("tls"), Mapping) else (
        payload if "sha256_fingerprint" in payload and "sans" in payload else {}
    )
    http_sec = payload.get("http") if isinstance(payload.get("http"), Mapping) else (
        payload if "checks" in payload and "grade" in payload else {}
    )

    return {
        "scan_type": scan_type,
        "target": target,
        "generated_at": generated_at,
        "ports": ports_sec,
        "latency": latency_sec,
        "dns": dns_sec,
        "tls": tls_sec,
        "http": http_sec,
        "raw": dict(data),
    }


def export_html_report(
    report: Mapping[str, Any],
    *,
    allow_loopback: bool = False,
) -> str:
    """Render a standalone dark Obsidian & Gold HTML diagnostic report."""
    sanitized = sanitize_data(dict(report), allow_loopback=allow_loopback)
    norm = _normalize_report_sections(sanitized)

    report_tpl = _load_template("report.html")
    port_row_tpl = _load_fragment("port_row.html")
    header_row_tpl = _load_fragment("header_row.html")
    finding_tpl = _load_fragment("finding_item.html")

    ports_sec = norm["ports"]
    port_results = ports_sec.get("results") or []
    port_rows_html = []
    for item in port_results:
        state = str(item.get("state", "closed")).lower()
        state_cls = state if state in ("open", "filtered", "closed") else "closed"
        port_rows_html.append(
            port_row_tpl.safe_substitute(
                PORT=_esc(item.get("port")),
                STATE_CLASS=_esc(state_cls),
                STATE=_esc(state.upper()),
                SERVICE=_esc(item.get("service")),
                LATENCY_MS=_esc(item.get("latency_ms", "-")),
                BANNER=_esc(item.get("banner"), "-"),
            )
        )
    if not port_rows_html:
        port_rows_html.append(
            port_row_tpl.safe_substitute(
                PORT="-",
                STATE_CLASS="filtered",
                STATE="N/A",
                SERVICE="-",
                LATENCY_MS="-",
                BANNER="No port scan data included",
            )
        )

    lat_sec = norm["latency"]
    lat_avg = lat_sec.get("avg_ms")
    lat_jitter = lat_sec.get("jitter_ms")
    latency_summary = (
        f"{lat_avg} / {lat_jitter} ms" if lat_avg is not None else "N/A"
    )

    dns_sec = norm["dns"]
    spf_sec = dns_sec.get("spf") or {}
    dmarc_sec = dns_sec.get("dmarc") or {}
    dns_findings_items = []
    for f in spf_sec.get("findings") or []:
        dns_findings_items.append(finding_tpl.safe_substitute(TEXT=_esc(f"SPF: {f}")))
    for f in dmarc_sec.get("findings") or []:
        dns_findings_items.append(finding_tpl.safe_substitute(TEXT=_esc(f"DMARC: {f}")))
    if not dns_findings_items:
        dns_findings_items.append(
            finding_tpl.safe_substitute(TEXT="No DNS/SPF/DMARC audit data included.")
        )

    tls_sec = norm["tls"]
    sans_list = tls_sec.get("sans") or []

    http_sec = norm["http"]
    http_checks = http_sec.get("checks") or []
    header_rows_html = []
    for chk in http_checks:
        st = str(chk.get("status", "fail")).lower()
        st_cls = st if st in ("pass", "warn", "fail") else "fail"
        header_rows_html.append(
            header_row_tpl.safe_substitute(
                HEADER_NAME=_esc(chk.get("header")),
                STATUS_CLASS=_esc(st_cls),
                STATUS=_esc(st.upper()),
                SCORE=_esc(chk.get("score", 0)),
                MAX_SCORE=_esc(chk.get("max_score", 20)),
                VALUE=_esc(chk.get("value"), "(missing)"),
                NOTE=_esc(chk.get("note")),
            )
        )
    if not header_rows_html:
        header_rows_html.append(
            header_row_tpl.safe_substitute(
                HEADER_NAME="N/A",
                STATUS_CLASS="warn",
                STATUS="N/A",
                SCORE="0",
                MAX_SCORE="100",
                VALUE="-",
                NOTE="No HTTP security header audit included.",
            )
        )

    pretty_json = json.dumps(sanitized, indent=2, ensure_ascii=False)
    safe_script_json = (
        pretty_json.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )

    http_grade = http_sec.get("grade") or "N/A"
    summary_status = "HEALTHY"
    summary_class = "pass"
    if http_grade in ("D", "F") or (tls_sec.get("is_expired") is True):
        summary_status = "ATTENTION"
        summary_class = "warn"

    return report_tpl.safe_substitute(
        TARGET=_esc(norm["target"]),
        SCAN_TYPE=_esc(norm["scan_type"].upper()),
        GENERATED_AT=_esc(norm["generated_at"]),
        SUMMARY_CLASS=_esc(summary_class),
        SUMMARY_STATUS=_esc(summary_status),
        OPEN_PORT_COUNT=_esc(ports_sec.get("open_count", 0)),
        LATENCY_SUMMARY=_esc(latency_summary),
        HTTP_GRADE=_esc(http_grade),
        HTTP_SCORE=_esc(http_sec.get("score", 0)),
        PORT_ROWS="\n".join(port_rows_html),
        LAT_SENT=_esc(lat_sec.get("sent", 0)),
        LAT_RECV=_esc(lat_sec.get("received", 0)),
        LAT_LOSS=_esc(lat_sec.get("loss_pct", "-")),
        LAT_MIN=_esc(lat_sec.get("min_ms", "-")),
        LAT_AVG=_esc(lat_avg, "-"),
        LAT_MAX=_esc(lat_sec.get("max_ms", "-")),
        LAT_P95=_esc(lat_sec.get("p95_ms", "-")),
        LAT_JITTER=_esc(lat_jitter, "-"),
        MAIL_SCORE=_esc(dns_sec.get("mail_security_score", "-")),
        SPF_STATUS=_esc(spf_sec.get("status", "N/A")),
        SPF_ALL=_esc(spf_sec.get("all_mechanism") or "none"),
        DMARC_POLICY=_esc(dmarc_sec.get("policy") or "N/A"),
        DNS_FINDINGS="\n".join(dns_findings_items),
        TLS_CONNECTED=_esc(tls_sec.get("connected", False)),
        TLS_VERIFIED=_esc(tls_sec.get("verified", False)),
        TLS_PROTOCOL=_esc(tls_sec.get("protocol"), "-"),
        TLS_CIPHER=_esc(tls_sec.get("cipher_suite"), "-"),
        TLS_CN=_esc(tls_sec.get("common_name"), "-"),
        TLS_DAYS_REMAINING=_esc(tls_sec.get("days_remaining"), "-"),
        TLS_NOT_AFTER=_esc(tls_sec.get("not_after"), "-"),
        TLS_SANS=_esc(", ".join(sans_list) if sans_list else "-"),
        HEADER_ROWS="\n".join(header_rows_html),
        PRETTY_JSON=html.escape(pretty_json, quote=False),
        SAFE_SCRIPT_JSON=safe_script_json,
    )


def export_markdown_report(
    report: Mapping[str, Any],
    *,
    allow_loopback: bool = False,
) -> str:
    """Render a redacted Markdown diagnostic summary for sharing or AI triage."""
    sanitized = sanitize_data(dict(report), allow_loopback=allow_loopback)
    norm = _normalize_report_sections(sanitized)
    lines = [
        f"# NetSentinel Diagnostic Report — `{norm['target']}`",
        "",
        f"- **Scan Type:** `{norm['scan_type'].upper()}`",
        f"- **Generated At:** `{norm['generated_at']}`",
        "",
    ]

    ports_sec = norm["ports"]
    if ports_sec:
        lines.extend([
            f"## Open Ports ({ports_sec.get('open_count', 0)})",
            "",
            "| Port | State | Service | Latency (ms) | Banner |",
            "| ---: | --- | --- | ---: | --- |",
        ])
        for item in ports_sec.get("results") or []:
            banner = str(item.get("banner") or "-").replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| {item.get('port', '-')} | {str(item.get('state', '')).upper()} | "
                f"{item.get('service', '-')} | {item.get('latency_ms', '-')} | `{banner}` |"
            )
        lines.append("")

    lat_sec = norm["latency"]
    if lat_sec:
        lines.extend([
            "## TCP Latency & Jitter",
            "",
            f"- **Sent / Received:** {lat_sec.get('sent', 0)} / {lat_sec.get('received', 0)} (Loss: {lat_sec.get('loss_pct', '-')}%)",
            f"- **Min / Avg / P95 / Max (ms):** {lat_sec.get('min_ms', '-')} / {lat_sec.get('avg_ms', '-')} / {lat_sec.get('p95_ms', '-')} / {lat_sec.get('max_ms', '-')}",
            f"- **Jitter (ms):** {lat_sec.get('jitter_ms', '-')}",
            "",
        ])

    dns_sec = norm["dns"]
    if dns_sec:
        spf = dns_sec.get("spf") or {}
        dmarc = dns_sec.get("dmarc") or {}
        lines.extend([
            "## DNS & Mail Security",
            "",
            f"- **Mail Security Score:** {dns_sec.get('mail_security_score', '-')}/100",
            f"- **SPF:** `{spf.get('status', 'N/A')}` (`{spf.get('all_mechanism', 'none')}`)",
            f"- **DMARC:** `{dmarc.get('policy', 'N/A')}`",
            "",
        ])

    tls_sec = norm["tls"]
    if tls_sec:
        lines.extend([
            "## TLS Inspection",
            "",
            f"- **Connected / Verified:** {tls_sec.get('connected', False)} / {tls_sec.get('verified', False)}",
            f"- **Protocol / Cipher:** `{tls_sec.get('protocol', '-')}` / `{tls_sec.get('cipher_suite', '-')}`",
            f"- **Days Remaining:** {tls_sec.get('days_remaining', '-')}",
            "",
        ])

    http_sec = norm["http"]
    if http_sec:
        lines.extend([
            "## HTTP Security Headers",
            "",
            f"- **Grade / Score:** **{http_sec.get('grade', 'N/A')}** ({http_sec.get('score', 0)}/100)",
            "",
        ])

    return "\n".join(lines).rstrip() + "\n"
