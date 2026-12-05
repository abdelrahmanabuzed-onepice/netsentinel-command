"""Shared offline loopback fixtures for NetSentinel Command test suite."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socket
import threading
from typing import Any, Iterator

import pytest


@pytest.fixture()
def tcp_banner_server() -> Iterator[tuple[str, int]]:
    """Spin up a local 127.0.0.1 TCP server that emits an immediate banner."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    port = srv.getsockname()[1]
    stop_event = threading.Event()

    def _serve() -> None:
        srv.settimeout(0.1)
        while not stop_event.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                try:
                    conn.sendall(
                        b"220 NetSentinel-Banner Ready (relay 198.51.100.77)\r\n"
                    )
                except OSError:
                    pass

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    try:
        yield ("127.0.0.1", port)
    finally:
        stop_event.set()
        try:
            srv.close()
        except OSError:
            pass
        thread.join(timeout=2.0)


@pytest.fixture()
def closed_loopback_port() -> int:
    """Return an ephemeral 127.0.0.1 TCP port with no active listener."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


@pytest.fixture()
def http_test_server() -> Iterator[dict[str, Any]]:
    """Spin up a local 127.0.0.1 HTTP server with configurable security headers."""
    configured_headers: dict[str, str] = {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
        "Content-Security-Policy": "default-src 'self'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Server": "NetSentinel-Test/1.0",
    }

    class _Handler(BaseHTTPRequestHandler):
        def _send(self, send_body: bool) -> None:
            self.send_response(200)
            for k, v in configured_headers.items():
                self.send_header(k, v)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            if send_body:
                self.wfile.write(b'{"status":"ok"}')

        def do_GET(self) -> None:  # noqa: N802
            self._send(True)

        def do_HEAD(self) -> None:  # noqa: N802
            self._send(False)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield {
            "host": "127.0.0.1",
            "port": port,
            "url": f"http://127.0.0.1:{port}/",
            "headers": configured_headers,
        }
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)
