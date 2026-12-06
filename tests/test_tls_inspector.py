"""Tests for SSL/TLS certificate inspector."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import importlib.util
import socket
import ssl
import threading
from unittest.mock import MagicMock, patch

from netsentinel.config import REDACTED_IP_TOKEN
from netsentinel.tls_inspector import inspect_tls, parse_peer_cert


def test_parse_peer_cert_valid_expiring_and_expired() -> None:
    now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    base_cert = {
        "subject": ((("commonName", "vault.example.com"),),),
        "issuer": ((("organizationName", "Obsidian CA"),), (("commonName", "Obsidian Root"),)),
        "subjectAltName": (
            ("DNS", "vault.example.com"),
            ("IP Address", "198.51.100.88"),
            ("IP Address", "127.0.0.1"),
        ),
        "notBefore": "Jan  1 00:00:00 2026 GMT",
        "notAfter": "Dec 31 23:59:59 2026 GMT",
        "serialNumber": "DEADBEEF",
    }

    valid = parse_peer_cert(base_cert, now=now, allow_loopback=True)
    assert valid["common_name"] == "vault.example.com"
    assert valid["issuer"]["organizationName"] == "Obsidian CA"
    assert valid["is_expired"] is False
    assert valid["expiring_soon"] is False
    assert valid["days_remaining"] > 100
    assert f"IP Address:{REDACTED_IP_TOKEN}" in valid["sans"]
    assert "IP Address:127.0.0.1" in valid["sans"]

    expiring_cert = dict(base_cert, notAfter="Jun 15 12:00:00 2026 GMT")
    exp_soon = parse_peer_cert(expiring_cert, now=now)
    assert exp_soon["is_expired"] is False
    assert exp_soon["expiring_soon"] is True
    assert exp_soon["days_remaining"] == 14

    expired_cert = dict(base_cert, notAfter="May 15 12:00:00 2026 GMT")
    expired = parse_peer_cert(expired_cert, now=now)
    assert expired["is_expired"] is True
    assert expired["days_remaining"] < 0


def test_inspect_tls_with_mocked_handshake() -> None:
    future_str = (datetime.now(timezone.utc) + timedelta(days=90)).strftime("%b %d %H:%M:%S %Y GMT")
    fake_tls_sock = MagicMock()
    fake_tls_sock.getpeercert.side_effect = lambda binary_form=False: (
        b"FAKE-DER-CERT"
        if binary_form
        else {
            "subject": ((("commonName", "api.example.net"),),),
            "issuer": ((("commonName", "Test CA"),),),
            "subjectAltName": (("DNS", "api.example.net"),),
            "notBefore": "Jan  1 00:00:00 2026 GMT",
            "notAfter": future_str,
        }
    )
    fake_tls_sock.version.return_value = "TLSv1.3"
    fake_tls_sock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

    fake_ctx = MagicMock()
    fake_ctx.wrap_socket.return_value = fake_tls_sock

    with patch("netsentinel.tls_inspector.socket.create_connection", return_value=MagicMock()):
        with patch("netsentinel.tls_inspector.ssl.create_default_context", return_value=fake_ctx):
            res = inspect_tls("api.example.net", port=443, timeout=2.0)

    assert res["connected"] is True
    assert res["verified"] is True
    assert res["protocol"] == "TLSv1.3"
    assert res["cipher_suite"] == "TLS_AES_256_GCM_SHA384"
    assert res["common_name"] == "api.example.net"
    assert res["days_remaining"] >= 89
    assert len(res["sha256_fingerprint"]) == 64


def test_inspect_tls_closed_port_returns_error(closed_loopback_port: int) -> None:
    res = inspect_tls("127.0.0.1", port=closed_loopback_port, timeout=0.8, allow_loopback=True)
    assert res["connected"] is False
    assert res["verified"] is False
    assert res["error"] is not None


def test_inspect_tls_live_loopback_if_cryptography_available(tmp_path) -> None:
    if importlib.util.find_spec("cryptography") is None:
        return

    import ipaddress
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=60))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )

    cert_file = tmp_path / "cert.pem"
    key_file = tmp_path / "key.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def _serve() -> None:
        srv.settimeout(0.1)
        while not stop.is_set():
            try:
                raw, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                with ctx.wrap_socket(raw, server_side=True) as tls_conn:
                    tls_conn.recv(16)
            except OSError:
                pass

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    try:
        res = inspect_tls(
            "127.0.0.1",
            port=port,
            server_name="localhost",
            cafile=str(cert_file),
            verify=True,
            fallback_unverified=True,
            allow_loopback=True,
        )
        assert res["connected"] is True
        if res.get("tls_interception_detected"):
            assert res["verified"] is False
            assert res["tls_interception_vendor"]
            assert any("TLS inspection proxy detected" in w for w in res["tls_warnings"])
        else:
            assert res["verified"] is True
        assert res["common_name"] == "localhost"
        assert res["days_remaining"] >= 58
        assert "DNS:localhost" in res["sans"]

        # Self-signed fallback (verify=True without cafile -> fallback_unverified)
        # must still extract full cert metadata from DER bytes
        unverified = inspect_tls(
            "127.0.0.1",
            port=port,
            server_name="localhost",
            verify=True,
            fallback_unverified=True,
            allow_loopback=True,
        )
        assert unverified["connected"] is True
        assert unverified["verified"] is False
        assert unverified["verification_error"] is not None
        assert unverified["common_name"] == "localhost"
        assert unverified["days_remaining"] >= 58
        assert "DNS:localhost" in unverified["sans"]
        assert "IP Address:127.0.0.1" in unverified["sans"]
    finally:
        stop.set()
        srv.close()
        t.join(timeout=2.0)


def test_decode_der_cert_stdlib_fallback(monkeypatch) -> None:
    import builtins
    from netsentinel.tls_inspector import _decode_der_cert

    if importlib.util.find_spec("cryptography") is None:
        return

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "stdlib-fallback.test")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)

    real_import = builtins.__import__

    def _no_cryptography(name, *args, **kwargs):
        if name == "cryptography":
            raise ImportError("simulated missing cryptography")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _no_cryptography)
    decoded = _decode_der_cert(der)
    parsed = parse_peer_cert(decoded)
    assert parsed["common_name"] == "stdlib-fallback.test"
    assert parsed["days_remaining"] >= 28


def test_classify_tls_weaknesses_flags_deprecated_protocols_and_ciphers() -> None:
    from netsentinel.tls_inspector import classify_tls_weaknesses

    assert classify_tls_weaknesses("TLSv1.3", "TLS_AES_256_GCM_SHA384", 256) == []
    weak = classify_tls_weaknesses("TLSv1.0", "ECDHE-RSA-RC4-SHA", 112)
    assert any("Deprecated TLS protocol" in w for w in weak)
    assert any("Weak cipher suite" in w for w in weak)
    assert any("Short symmetric key length" in w for w in weak)


def test_detect_tls_interception_identifies_local_ssl_proxies(monkeypatch) -> None:
    from netsentinel import tls_inspector

    assert (
        tls_inspector.detect_tls_interception(
            {
                "organizationName": "Avast Web/Mail Shield",
                "commonName": "Avast Web/Mail Shield Self-signed Root",
            }
        )
        == "Avast Web/Mail Shield"
    )
    assert tls_inspector.detect_tls_interception({"organizationName": "Zscaler Inc."}) == "Zscaler Inspection Proxy"
    assert tls_inspector.detect_tls_interception({"organizationName": "Let's Encrypt", "commonName": "R11"}) is None

    class _MockInterceptSock:
        def version(self):
            return "TLSv1.3"

        def cipher(self):
            return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

        def getpeercert(self, binary_form: bool = False):
            if binary_form:
                return b"mock-avast-der"
            return {
                "subject": ((("commonName", "example.com"),),),
                "issuer": (
                    (("organizationName", "Avast Web/Mail Shield"),),
                    (("commonName", "Avast Web/Mail Shield Self-signed Root"),),
                ),
                "subjectAltName": (("DNS", "example.com"),),
                "notBefore": "Jan  1 00:00:00 2026 GMT",
                "notAfter": "Dec 31 23:59:59 2030 GMT",
                "serialNumber": "AA11BB22",
            }

        def close(self):
            return None

    class _MockCtx:
        def __init__(self):
            self.check_hostname = True
            self.verify_mode = ssl.CERT_REQUIRED

        def wrap_socket(self, sock, server_hostname=None):
            return _MockInterceptSock()

    monkeypatch.setattr(tls_inspector.ssl, "create_default_context", lambda cafile=None: _MockCtx())
    monkeypatch.setattr(tls_inspector.socket, "create_connection", lambda addr, timeout=None: _MockInterceptSock())

    res = inspect_tls("example.com", port=443)
    assert res["tls_interception_detected"] is True
    assert res["tls_interception_vendor"] == "Avast Web/Mail Shield"
    assert any("TLS inspection proxy detected (Avast Web/Mail Shield)" in w for w in res["tls_warnings"])


def test_inspect_tls_blocks_ssrf_and_warns_on_expired_cert(monkeypatch) -> None:
    import pytest

    with pytest.raises(ValueError, match="control characters"):
        inspect_tls("example.com\r\n")
    with pytest.raises(ValueError, match="SSRF/metadata"):
        inspect_tls("metadata.google.internal")
    with pytest.raises(ValueError, match="link-local/cloud metadata"):
        inspect_tls("169.254.169.254", allow_loopback=True)
    with pytest.raises(ValueError, match="allow_loopback=True"):
        inspect_tls("127.0.0.1")

    class _ExpiredSock:
        def version(self):
            return "TLSv1.3"

        def cipher(self):
            return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

        def getpeercert(self, binary_form: bool = False):
            if binary_form:
                return b"expired-der"
            return {
                "subject": ((("commonName", "expired.example.com"),),),
                "issuer": ((("commonName", "Test CA"),),),
                "subjectAltName": (("DNS", "expired.example.com"),),
                "notBefore": "Jan  1 00:00:00 2020 GMT",
                "notAfter": "Jan  1 00:00:00 2021 GMT",
            }

        def close(self):
            return None

    class _Ctx:
        def wrap_socket(self, sock, server_hostname=None):
            return _ExpiredSock()

    monkeypatch.setattr("netsentinel.tls_inspector.ssl.create_default_context", lambda cafile=None: _Ctx())
    monkeypatch.setattr("netsentinel.tls_inspector.socket.create_connection", lambda addr, timeout=None: _ExpiredSock())
    expired_res = inspect_tls("expired.example.com", port=443)
    assert expired_res["is_expired"] is True
    assert any("Certificate has expired" in w for w in expired_res["tls_warnings"])


