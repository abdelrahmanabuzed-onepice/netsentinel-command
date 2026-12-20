"""Decoupled FastAPI web HUD and diagnostic API for NetSentinel Command."""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Any, Literal, Optional
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Path as ApiPath, Query, Response
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from netsentinel import __version__
from netsentinel.config import (
    DEFAULT_DNS_TIMEOUT,
    DEFAULT_HTTP_TIMEOUT,
    DEFAULT_LATENCY_COUNT,
    DEFAULT_LATENCY_TIMEOUT,
    DEFAULT_MAX_WORKERS,
    DEFAULT_PORT_TIMEOUT,
    DEFAULT_TLS_TIMEOUT,
    STATIC_DIR,
    TEMPLATES_DIR,
)
from netsentinel.dns_audit import lookup_dns_records
from netsentinel.http_grader import audit_http_headers
from netsentinel.latency import probe_tcp_latency
from netsentinel.privacy import (
    has_symlink_or_reparse_ancestor,
    is_symlink_or_reparse,
    redact_text,
    sanitize_data,
)
from netsentinel.reporter import (
    export_html_report,
    export_json_report,
    export_markdown_report,
    export_sarif_report,
)
from netsentinel.scanner import parse_port_spec, scan_ports
from netsentinel.storage import ScanRepository
from netsentinel.tls_inspector import inspect_tls


class PortScanRequest(BaseModel):
    host: str = Field(..., min_length=1, max_length=255)
    ports: str = Field(default="22,80,443,8080", min_length=1, max_length=512)
    timeout: float = Field(default=DEFAULT_PORT_TIMEOUT, gt=0.05, le=15.0)
    max_workers: int = Field(default=DEFAULT_MAX_WORKERS, ge=1, le=128)
    grab_banner: bool = True


class LatencyProbeRequest(BaseModel):
    host: str = Field(..., min_length=1, max_length=255)
    port: int = Field(default=443, ge=1, le=65535)
    count: int = Field(default=DEFAULT_LATENCY_COUNT, ge=1, le=50)
    timeout: float = Field(default=DEFAULT_LATENCY_TIMEOUT, gt=0.05, le=15.0)


class DnsAuditRequest(BaseModel):
    domain: str = Field(..., min_length=1, max_length=255)
    dkim_selectors: Optional[list[str]] = Field(default=None, max_length=16)
    timeout: float = Field(default=DEFAULT_DNS_TIMEOUT, gt=0.1, le=15.0)


class TlsAuditRequest(BaseModel):
    host: str = Field(..., min_length=1, max_length=255)
    port: int = Field(default=443, ge=1, le=65535)
    timeout: float = Field(default=DEFAULT_TLS_TIMEOUT, gt=0.1, le=15.0)
    verify: bool = True


class HttpAuditRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=1024)
    timeout: float = Field(default=DEFAULT_HTTP_TIMEOUT, gt=0.1, le=15.0)
    verify_tls: bool = True


class FullSweepRequest(BaseModel):
    host: str = Field(..., min_length=1, max_length=255)
    ports: str = Field(default="22,80,443,8080", min_length=1, max_length=512)
    latency_port: int = Field(default=80, ge=1, le=65535)
    domain: Optional[str] = Field(default=None, max_length=255)
    tls_port: Optional[int] = Field(default=None, ge=1, le=65535)
    http_url: Optional[str] = Field(default=None, max_length=1024)
    timeout: float = Field(default=2.0, gt=0.1, le=15.0)


_TRUSTED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _is_trusted_loopback_host_header(
    host_headers: list[str],
    *,
    client_host: Optional[str] = None,
) -> bool:
    """Validate Host header on local requests to mitigate DNS-rebinding attacks."""
    if len(host_headers) != 1:
        return False
    raw_host = (host_headers[0] or "").strip()
    if not raw_host or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw_host):
        return False
    if any(ch in raw_host for ch in (",", "@", "/", "\\", "?", "#")):
        return False
    try:
        parsed = urlsplit(f"//{raw_host}")
        hostname = (parsed.hostname or "").strip(".").lower()
        port = parsed.port
    except ValueError:
        return False
    if not hostname:
        return False
    if port is not None and not (1 <= port <= 65535):
        return False
    if hostname == "testserver" and client_host in ("testclient", None):
        return True
    if hostname in _TRUSTED_LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


def create_app(
    db_path: Optional[Path] = None,
    *,
    allow_loopback: bool = False,
    allow_private: bool = False,
) -> FastAPI:
    """Build and configure the decoupled FastAPI HUD application."""
    app = FastAPI(
        title="NetSentinel Command",
        version=__version__,
        docs_url="/api/docs",
        redoc_url=None,
    )
    repo = ScanRepository(
        db_path=db_path,
        allow_loopback=allow_loopback,
        allow_private=allow_private,
    )
    app.state.repo = repo
    app.state.allow_loopback = allow_loopback
    app.state.allow_private = allow_private

    if (
        STATIC_DIR.exists()
        and not is_symlink_or_reparse(STATIC_DIR)
        and not has_symlink_or_reparse_ancestor(STATIC_DIR)
    ):
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.middleware("http")
    async def add_security_headers(request: Any, call_next: Any) -> Response:
        client_host = getattr(getattr(request, "client", None), "host", None)
        if not _is_trusted_loopback_host_header(request.headers.getlist("host"), client_host=client_host):
            response: Response = JSONResponse({"detail": "Untrusted Host header"}, status_code=403)
        else:
            response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        response.headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")
        if not request.url.path.startswith("/api/docs"):
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:;",
            )
        return response

    @app.get("/", response_class=HTMLResponse)
    def hud_index() -> HTMLResponse:
        from netsentinel.privacy import read_safe_text_file

        index_path = TEMPLATES_DIR / "index.html"
        try:
            content = read_safe_text_file(index_path, max_bytes=2 * 1024 * 1024)
        except (OSError, ValueError, UnicodeDecodeError):
            return HTMLResponse(
                content="<!DOCTYPE html><html><head><meta charset='utf-8'><title>NetSentinel Command</title></head><body><h1>NetSentinel Command</h1><p>Dashboard template unavailable.</p></body></html>",
                status_code=503,
            )
        return HTMLResponse(content=content, status_code=200)

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon() -> Response:
        return Response(status_code=204)

    @app.get("/api/health")
    def api_health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "netsentinel-command",
            "version": __version__,
        }

    @app.post("/api/scan/ports")
    def api_scan_ports(req: PortScanRequest) -> dict[str, Any]:
        try:
            port_list = parse_port_spec(req.ports)
            result = scan_ports(
                req.host,
                port_list,
                timeout=req.timeout,
                max_workers=req.max_workers,
                grab_banner=req.grab_banner,
                allow_loopback=allow_loopback,
                allow_private=allow_private,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=redact_text(str(exc), allow_loopback=allow_loopback, allow_private=allow_private)) from exc

        scan_id = repo.save_scan(
            scan_type="ports",
            target=result["target"],
            payload=result,
            status="completed" if not result.get("error") else "error",
            score=float(result["open_count"]),
        )
        return {"scan_id": scan_id, "score": result["open_count"], "result": result}

    @app.post("/api/scan/latency")
    def api_scan_latency(req: LatencyProbeRequest) -> dict[str, Any]:
        try:
            result = probe_tcp_latency(
                req.host,
                port=req.port,
                count=req.count,
                timeout=req.timeout,
                allow_loopback=allow_loopback,
                allow_private=allow_private,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=redact_text(str(exc), allow_loopback=allow_loopback, allow_private=allow_private)) from exc

        scan_id = repo.save_scan(
            scan_type="latency",
            target=f"{result['target']}:{req.port}",
            payload=result,
            status="completed" if result["received"] > 0 else "unreachable",
            score=result.get("avg_ms"),
        )
        return {"scan_id": scan_id, "score": result.get("avg_ms"), "result": result}

    @app.post("/api/audit/dns")
    def api_audit_dns(req: DnsAuditRequest) -> dict[str, Any]:
        try:
            selectors = [s.strip() for s in (req.dkim_selectors or []) if s and s.strip()]
            result = lookup_dns_records(
                req.domain,
                timeout=req.timeout,
                allow_loopback=allow_loopback,
                allow_private=allow_private,
                dkim_selectors=selectors or None,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=redact_text(str(exc), allow_loopback=allow_loopback, allow_private=allow_private)) from exc

        scan_id = repo.save_scan(
            scan_type="dns",
            target=result["domain"],
            payload=result,
            status="completed",
            score=float(result["mail_security_score"]),
        )
        return {
            "scan_id": scan_id,
            "score": result["mail_security_score"],
            "result": result,
        }

    @app.post("/api/audit/tls")
    def api_audit_tls(req: TlsAuditRequest) -> dict[str, Any]:
        try:
            result = inspect_tls(
                req.host,
                port=req.port,
                timeout=req.timeout,
                verify=req.verify,
                allow_loopback=allow_loopback,
                allow_private=allow_private,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=redact_text(str(exc), allow_loopback=allow_loopback, allow_private=allow_private)) from exc

        score = 100.0 if (result["connected"] and result["verified"]) else (50.0 if result["connected"] else 0.0)
        scan_id = repo.save_scan(
            scan_type="tls",
            target=f"{result['target']}:{req.port}",
            payload=result,
            status="completed" if result["connected"] else "error",
            score=score,
        )
        return {"scan_id": scan_id, "score": score, "result": result}

    @app.post("/api/audit/http")
    def api_audit_http(req: HttpAuditRequest) -> dict[str, Any]:
        try:
            result = audit_http_headers(
                req.url,
                timeout=req.timeout,
                verify_tls=req.verify_tls,
                allow_loopback=allow_loopback,
                allow_private=allow_private,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=redact_text(str(exc), allow_loopback=allow_loopback, allow_private=allow_private)) from exc

        scan_id = repo.save_scan(
            scan_type="http",
            target=result["target_url"],
            payload=result,
            status="completed" if result["reachable"] else "error",
            score=float(result["score"]),
        )
        return {"scan_id": scan_id, "score": result["score"], "result": result}

    @app.post("/api/scan/full")
    def api_scan_full(req: FullSweepRequest) -> dict[str, Any]:
        try:
            port_list = parse_port_spec(req.ports)
            ports_res = scan_ports(
                req.host,
                port_list,
                timeout=req.timeout,
                allow_loopback=allow_loopback,
                allow_private=allow_private,
            )
            lat_res = probe_tcp_latency(
                req.host,
                port=req.latency_port,
                count=3,
                timeout=req.timeout,
                allow_loopback=allow_loopback,
                allow_private=allow_private,
            )
            composite: dict[str, Any] = {
                "scan_type": "full",
                "target": ports_res["target"],
                "ports": ports_res,
                "latency": lat_res,
            }
            if req.domain and req.domain.strip():
                composite["dns"] = lookup_dns_records(
                    req.domain,
                    timeout=req.timeout,
                    allow_loopback=allow_loopback,
                    allow_private=allow_private,
                )
            if req.tls_port:
                composite["tls"] = inspect_tls(
                    req.host,
                    port=req.tls_port,
                    timeout=req.timeout,
                    allow_loopback=allow_loopback,
                    allow_private=allow_private,
                )
            if req.http_url and req.http_url.strip():
                composite["http"] = audit_http_headers(
                    req.http_url,
                    timeout=req.timeout,
                    allow_loopback=allow_loopback,
                    allow_private=allow_private,
                )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=redact_text(str(exc), allow_loopback=allow_loopback, allow_private=allow_private)) from exc

        score_parts = []
        if "dns" in composite:
            score_parts.append(float(composite["dns"]["mail_security_score"]))
        if "http" in composite:
            score_parts.append(float(composite["http"]["score"]))
        if "tls" in composite:
            tls_item = composite["tls"]
            score_parts.append(
                100.0
                if (tls_item["connected"] and tls_item["verified"])
                else (50.0 if tls_item["connected"] else 0.0)
            )
        composite_score = round(sum(score_parts) / len(score_parts), 1) if score_parts else None

        scan_id = repo.save_scan(
            scan_type="full",
            target=ports_res["target"],
            payload=composite,
            status="completed" if not ports_res.get("error") else "error",
            score=composite_score,
        )
        return {"scan_id": scan_id, "score": composite_score, "result": composite}

    @app.get("/api/scans")
    def api_list_scans(
        limit: int = Query(default=50, ge=1, le=500),
        scan_type: Optional[str] = Query(default=None),
    ) -> dict[str, Any]:
        scans = repo.list_scans(limit=limit, scan_type=scan_type)
        return {"count": len(scans), "scans": sanitize_data(scans, allow_loopback=allow_loopback, allow_private=allow_private)}

    @app.get("/api/scans/{scan_id}")
    def api_get_scan(scan_id: int = ApiPath(..., ge=1)) -> dict[str, Any]:
        record = repo.get_scan(scan_id)
        if record is None:
            raise HTTPException(status_code=404, detail=f"Scan #{scan_id} not found.")
        return sanitize_data(record, allow_loopback=allow_loopback, allow_private=allow_private)

    @app.delete("/api/scans/{scan_id}")
    def api_delete_scan(scan_id: int = ApiPath(..., ge=1)) -> dict[str, Any]:
        deleted = repo.delete_scan(scan_id)
        if not deleted:
            raise HTTPException(status_code=404, detail=f"Scan #{scan_id} not found.")
        return {"deleted": True, "scan_id": scan_id}

    @app.get("/api/scans/{scan_id}/export")
    def api_export_scan(
        scan_id: int = ApiPath(..., ge=1),
        format: Literal["html", "json", "md", "sarif"] = Query(default="html"),
    ) -> Response:
        record = repo.get_scan(scan_id)
        if record is None:
            raise HTTPException(status_code=404, detail=f"Scan #{scan_id} not found.")

        if format == "json":
            content = export_json_report(record, allow_loopback=allow_loopback, allow_private=allow_private)
            return Response(
                content=content,
                media_type="application/json; charset=utf-8",
                headers={
                    "Content-Disposition": f'attachment; filename="netsentinel-scan-{scan_id}.json"'
                },
            )
        if format == "md":
            md_doc = export_markdown_report(record, allow_loopback=allow_loopback, allow_private=allow_private)
            return Response(
                content=md_doc,
                media_type="text/markdown; charset=utf-8",
                headers={
                    "Content-Disposition": f'attachment; filename="netsentinel-scan-{scan_id}.md"'
                },
            )
        if format == "sarif":
            sarif_doc = export_sarif_report(record, allow_loopback=allow_loopback, allow_private=allow_private)
            return Response(
                content=sarif_doc,
                media_type="application/sarif+json; charset=utf-8",
                headers={
                    "Content-Disposition": f'attachment; filename="netsentinel-scan-{scan_id}.sarif.json"'
                },
            )

        html_doc = export_html_report(record, allow_loopback=allow_loopback, allow_private=allow_private)
        return Response(
            content=html_doc,
            media_type="text/html; charset=utf-8",
            headers={
                "Content-Disposition": f'inline; filename="netsentinel-scan-{scan_id}.html"',
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:;",
            },
        )

    return app
