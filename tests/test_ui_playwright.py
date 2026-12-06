"""Headless Playwright Chromium E2E tests for NetSentinel Command Obsidian HUD."""

from __future__ import annotations

import json
from pathlib import Path
import socket
import threading
import time
from typing import Any, Iterator
from unittest.mock import patch

import httpx
import pytest
import uvicorn

sync_api = pytest.importorskip("playwright.sync_api")
sync_playwright = sync_api.sync_playwright

from netsentinel.web import create_app


def _assert_no_horizontal_overflow(page: Any) -> None:
    overflow = page.evaluate(
        "() => document.documentElement.scrollWidth - document.documentElement.clientWidth"
    )
    assert overflow <= 0, f"Detected horizontal scroll overflow: {overflow}px"


@pytest.fixture()
def live_hud_server(tmp_path: Path) -> Iterator[dict[str, Any]]:
    """Spin up a real uvicorn server on 127.0.0.1 using an ephemeral port."""
    app = create_app(db_path=tmp_path / "e2e_hud.sqlite3", allow_loopback=True)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(128)
    port = sock.getsockname()[1]

    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_level="warning",
        ws="none",
    )
    server = uvicorn.Server(config)

    thread = threading.Thread(
        target=server.run,
        kwargs={"sockets": [sock]},
        daemon=True,
    )
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 10.0
    healthy = False
    while time.monotonic() < deadline:
        if not thread.is_alive():
            break
        try:
            resp = httpx.get(f"{base_url}/api/health", timeout=0.5)
            if resp.status_code == 200:
                healthy = True
                break
        except httpx.HTTPError:
            time.sleep(0.05)

    if not healthy:
        server.should_exit = True
        thread.join(timeout=3.0)
        sock.close()
        raise RuntimeError(f"uvicorn HUD server failed to become healthy at {base_url}")

    try:
        yield {"url": base_url, "port": port, "app": app}
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
        try:
            sock.close()
        except OSError:
            pass


def test_obsidian_hud_e2e_tabs_full_sweep_history_and_report(
    live_hud_server: dict[str, Any],
    tcp_banner_server: tuple[str, int],
    http_test_server: dict[str, Any],
) -> None:
    base_url = live_hud_server["url"]
    app = live_hud_server["app"]
    tcp_host, tcp_port = tcp_banner_server

    mocked_dns = {
        "domain": "example.test",
        "records": {"A": ["127.0.0.1"], "AAAA": [], "MX": [], "NS": [], "TXT": []},
        "spf": {
            "status": "strong",
            "all_mechanism": "-all",
            "findings": ["SPF policy verified (-all)"],
            "score": 100,
        },
        "dmarc": {
            "policy": "reject",
            "findings": ["DMARC reject policy active"],
            "score": 100,
        },
        "mail_security_score": 100,
        "errors": {},
    }
    mocked_tls = {
        "target": "vault.example.test",
        "port": 443,
        "connected": True,
        "verified": True,
        "protocol": "TLSv1.3",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
        "common_name": "vault.example.test",
        "days_remaining": 90,
        "not_after": "2027-06-01T00:00:00+00:00",
        "is_expired": False,
        "expiring_soon": False,
        "sans": ["DNS:vault.example.test"],
        "sha256_fingerprint": "a" * 64,
        "error": None,
    }

    console_errors: list[str] = []
    page_errors: list[str] = []

    with patch("netsentinel.web.lookup_dns_records", return_value=mocked_dns), patch(
        "netsentinel.web.inspect_tls", return_value=mocked_tls
    ), sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(viewport={"width": 1280, "height": 800})
        page = context.new_page()

        page.on(
            "console",
            lambda msg: console_errors.append(msg.text)
            if msg.type == "error"
            else None,
        )
        page.on("pageerror", lambda err: page_errors.append(str(err)))

        page.goto(f"{base_url}/", wait_until="networkidle")
        assert "NetSentinel Command" in page.title()

        # Verify Obsidian palette CSS loaded cleanly
        body_bg = page.evaluate("() => getComputedStyle(document.body).backgroundColor")
        assert body_bg == "rgb(15, 23, 42)"
        _assert_no_horizontal_overflow(page)

        # 1. Ports tab
        page.locator('button.tab-btn[data-mode="ports"]').click()
        assert page.locator("#form-ports").is_visible()
        page.fill("#ports-host", tcp_host)
        page.fill("#ports-spec", str(tcp_port))
        page.locator('#form-ports button[type="submit"]').click()
        page.wait_for_function(
            "() => document.getElementById('kpi-mode').textContent === 'PORTS'"
        )
        assert page.locator("#kpi-score").text_content() == "1"
        ports_output = page.locator("#diagnostic-output").text_content() or ""
        assert "[REDACTED-IP]" in ports_output
        assert "198.51.100.77" not in ports_output
        assert page.locator("#export-bar").is_visible()

        # 2. Latency tab
        page.locator('button.tab-btn[data-mode="latency"]').click()
        assert page.locator("#form-latency").is_visible()
        assert not page.locator("#form-ports").is_visible()
        page.fill("#lat-host", tcp_host)
        page.fill("#lat-port", str(tcp_port))
        page.fill("#lat-count", "3")
        page.locator('#form-latency button[type="submit"]').click()
        page.wait_for_function(
            "() => document.getElementById('kpi-mode').textContent === 'LATENCY'"
        )
        lat_output = page.locator("#diagnostic-output").text_content() or ""
        assert '"received": 3' in lat_output
        assert '"stability"' in lat_output
        assert page.locator("#diagnostic-output").get_attribute("aria-live") == "polite"
        assert page.locator(".kpi-strip").get_attribute("aria-live") == "polite"
        kpi_score_lat = page.locator("#kpi-score").text_content() or ""
        assert "/100)" in kpi_score_lat
        assert "STABLE" in kpi_score_lat or "DEGRADED" in kpi_score_lat

        # 3. DNS/SPF tab
        page.locator('button.tab-btn[data-mode="dns"]').click()
        assert page.locator("#form-dns").is_visible()
        page.fill("#dns-domain", "example.test")
        page.locator('#form-dns button[type="submit"]').click()
        page.wait_for_function(
            "() => document.getElementById('kpi-mode').textContent === 'DNS'"
        )
        assert page.locator("#kpi-score").text_content() == "100"

        # 4. TLS tab
        page.locator('button.tab-btn[data-mode="tls"]').click()
        assert page.locator("#form-tls").is_visible()
        page.fill("#tls-host", "vault.example.test")
        page.fill("#tls-port", "443")
        page.locator('#form-tls button[type="submit"]').click()
        page.wait_for_function(
            "() => document.getElementById('kpi-mode').textContent === 'TLS'"
        )
        assert page.locator("#kpi-score").text_content() == "100"

        # 5. HTTP tab (hits real local 127.0.0.1 HTTP server)
        page.locator('button.tab-btn[data-mode="http"]').click()
        assert page.locator("#form-http").is_visible()
        page.fill("#http-url", http_test_server["url"])
        page.locator('#form-http button[type="submit"]').click()
        page.wait_for_function(
            "() => document.getElementById('kpi-mode').textContent === 'HTTP'"
        )
        assert page.locator("#kpi-score").text_content() == "100"
        http_output = page.locator("#diagnostic-output").text_content() or ""
        assert '"grade": "A+"' in http_output

        # 6. Full Sweep tab (Ports + Latency + DNS + TLS + HTTP in one click)
        page.locator('button.tab-btn[data-mode="full"]').click()
        assert page.locator("#form-full").is_visible()
        page.fill("#full-host", tcp_host)
        page.fill("#full-ports", str(tcp_port))
        page.fill("#full-latency-port", str(tcp_port))
        page.fill("#full-domain", "example.test")
        page.fill("#full-tls-port", "443")
        page.fill("#full-http-url", http_test_server["url"])
        page.fill("#full-timeout", "1.25")
        page.locator('#form-full button[type="submit"]').click()
        page.wait_for_function(
            "() => document.getElementById('kpi-mode').textContent === 'FULL'"
        )
        assert page.locator("#kpi-score").text_content() == "100"
        full_output = page.locator("#diagnostic-output").text_content() or ""
        for section_key in ('"ports"', '"latency"', '"dns"', '"tls"', '"http"'):
            assert section_key in full_output
        assert page.locator("#export-bar").is_visible()

        # Verify SQLite history rendered all 6 scans safely
        page.wait_for_function(
            "() => document.querySelectorAll('#history-body tr').length === 6"
        )
        history_text = page.locator("#history-body").text_content() or ""
        assert "full" in history_text
        assert "http" in history_text
        assert "ports" in history_text

        # Verify XSS-safe history rendering with an adversarial target payload
        xss_target = '<img src=x onerror="window.__xss=1">'
        app.state.repo.save_scan(
            scan_type="ports",
            target=xss_target,
            payload={"open_count": 0, "results": []},
            score=0.0,
        )
        page.locator("#refresh-history-btn").click()
        page.wait_for_function(
            "() => document.querySelectorAll('#history-body tr').length === 7"
        )
        refreshed_history_text = page.locator("#history-body").text_content() or ""
        assert xss_target in refreshed_history_text
        assert page.locator("#history-body img").count() == 0
        assert page.evaluate("() => window.__xss || null") is None

        # Verify zero horizontal overflow on desktop & mobile viewports (with export-bar visible)
        _assert_no_horizontal_overflow(page)
        page.set_viewport_size({"width": 390, "height": 844})
        _assert_no_horizontal_overflow(page)
        page.set_viewport_size({"width": 320, "height": 568})
        _assert_no_horizontal_overflow(page)
        page.set_viewport_size({"width": 1280, "height": 800})

        # Verify unified Full Sweep JSON export endpoint
        json_href = page.locator("#export-json-link").get_attribute("href")
        assert json_href is not None
        json_resp = page.request.get(f"{base_url}{json_href}")
        assert json_resp.status == 200
        exported_json = json_resp.json()
        assert exported_json["scan_type"] == "full"
        assert "198.51.100.77" not in json.dumps(exported_json)

        # Verify unified Full Sweep Obsidian HTML report via real browser click
        report_console_errors: list[str] = []
        report_page_errors: list[str] = []

        def _attach_report_listeners(new_page: Any) -> None:
            new_page.on(
                "console",
                lambda msg: report_console_errors.append(msg.text)
                if msg.type == "error"
                else None,
            )
            new_page.on(
                "pageerror", lambda err: report_page_errors.append(str(err))
            )

        context.on("page", _attach_report_listeners)
        with page.expect_popup() as popup_info:
            page.locator("#export-html-link").click()
        report_page = popup_info.value
        report_page.wait_for_load_state("networkidle")

        assert "NetSentinel Command" in report_page.title()
        report_bg = report_page.evaluate(
            "() => getComputedStyle(document.body).backgroundColor"
        )
        assert report_bg == "rgb(15, 23, 42)"

        report_html = report_page.content()
        assert "FULL" in report_html
        assert str(tcp_port) in report_html
        assert "[REDACTED-IP]" in report_html
        assert "198.51.100.77" not in report_html
        assert "vault.example.test" in report_html
        assert "A+" in report_html

        embedded_json_raw = (
            report_page.locator("#netsentinel-report-json").text_content() or ""
        )
        embedded_json = json.loads(embedded_json_raw)
        assert embedded_json["scan_type"] == "full"

        _assert_no_horizontal_overflow(report_page)
        report_page.set_viewport_size({"width": 390, "height": 844})
        _assert_no_horizontal_overflow(report_page)
        report_page.set_viewport_size({"width": 320, "height": 568})
        _assert_no_horizontal_overflow(report_page)

        report_page.close()

        # Verify clicking HTML export directly from a history table row works cleanly
        with page.expect_popup() as hist_popup_info:
            page.locator('#history-body tr').first.locator('a', has_text="HTML").click()
        hist_report_page = hist_popup_info.value
        hist_report_page.wait_for_load_state("networkidle")
        assert "NetSentinel Command" in hist_report_page.title()
        hist_report_page.close()

        # Verify Full Sweep with optional fields left blank (ports + latency only)
        page.fill("#full-domain", "")
        page.fill("#full-tls-port", "")
        page.fill("#full-http-url", "")
        page.locator('#form-full button[type="submit"]').click()
        page.wait_for_function(
            "() => document.querySelectorAll('#history-body tr').length === 8"
        )
        assert page.locator("#kpi-mode").text_content() == "FULL"
        assert page.locator("#kpi-score").text_content() == "OK"

        # Verify public IP entered in HUD is masked in #kpi-target (uses backend sanitized target)
        with patch(
            "netsentinel.web.scan_ports",
            return_value={
                "target": "[REDACTED-IP]",
                "resolved_ip": "[REDACTED-IP]",
                "error": None,
                "total_scanned": 1,
                "open_count": 0,
                "closed_count": 1,
                "filtered_count": 0,
                "duration_ms": 1.0,
                "open_ports": [],
                "results": [],
            },
        ):
            page.locator('button.tab-btn[data-mode="ports"]').click()
            page.fill("#ports-host", "198.51.100.77")
            page.fill("#ports-spec", "80")
            page.locator('#form-ports button[type="submit"]').click()
            page.wait_for_function(
                "() => document.getElementById('kpi-target').textContent === '[REDACTED-IP]'"
            )
            assert "198.51.100.77" not in (
                page.locator("#kpi-target").text_content() or ""
            )

        browser.close()

    assert console_errors == [], f"HUD console errors: {console_errors}"
    assert page_errors == [], f"HUD page errors: {page_errors}"
    assert report_console_errors == [], f"Report console errors: {report_console_errors}"
    assert report_page_errors == [], f"Report page errors: {report_page_errors}"


def test_obsidian_hud_error_handling_no_uncaught_page_errors(
    live_hud_server: dict[str, Any],
    tcp_banner_server: tuple[str, int],
) -> None:
    """Submitting invalid diagnostic input renders clean Error text with 0 uncaught JS errors."""
    base_url = live_hud_server["url"]
    tcp_host, tcp_port = tcp_banner_server
    page_errors: list[str] = []

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1280, "height": 800})
        page.on("pageerror", lambda err: page_errors.append(str(err)))

        page.goto(f"{base_url}/", wait_until="networkidle")

        # First run a valid scan so #export-bar becomes visible
        page.locator('button.tab-btn[data-mode="ports"]').click()
        page.fill("#ports-host", tcp_host)
        page.fill("#ports-spec", str(tcp_port))
        page.locator('#form-ports button[type="submit"]').click()
        page.wait_for_function(
            "() => document.getElementById('kpi-mode').textContent === 'PORTS'"
        )
        assert page.locator("#export-bar").is_visible()

        # 400 Bad Request: invalid URL scheme hides stale export bar and shows Error
        page.locator('button.tab-btn[data-mode="full"]').click()
        page.fill("#full-host", "127.0.0.1")
        page.fill("#full-http-url", "ftp://invalid.local")
        page.locator('#form-full button[type="submit"]').click()

        page.wait_for_function(
            "() => (document.getElementById('diagnostic-output').textContent || '').startsWith('Error:')"
        )
        err_text = page.locator("#diagnostic-output").text_content() or ""
        assert "Unsupported URL scheme" in err_text
        assert "[object Object]" not in err_text
        assert page.locator("#kpi-score").text_content() == "ERROR"
        assert not page.locator("#export-bar").is_visible()

        # 422 Validation Error: whitespace host trims to "" -> FastAPI detail list formatted cleanly
        page.fill("#full-http-url", "")
        page.fill("#full-host", "   ")
        page.locator('#form-full button[type="submit"]').click()
        page.wait_for_function(
            "() => (document.getElementById('diagnostic-output').textContent || '').includes('at least 1 character')"
        )
        err_422 = page.locator("#diagnostic-output").text_content() or ""
        assert "[object Object]" not in err_422
        _assert_no_horizontal_overflow(page)

        browser.close()

    assert page_errors == [], f"Uncaught page errors: {page_errors}"
