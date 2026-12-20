"""SSL/TLS certificate and handshake inspector."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import logging
import os
import re
import socket
import ssl
import tempfile
from typing import Any, Mapping, Optional

from netsentinel.config import DEFAULT_TLS_TIMEOUT
from netsentinel.privacy import (
    redact_ip,
    redact_text,
    validate_and_pin_ssrf_target,
    validate_positive_timeout,
)

logger = logging.getLogger("netsentinel.tls")

_CERT_DATE_FMT = "%b %d %H:%M:%S %Y %Z"
_DEPRECATED_TLS_PROTOCOLS = {"sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1"}
_WEAK_CIPHER_RE = re.compile(
    r"(?i)(?:^|[-_])(?:NULL|EXPORT|EXP\d*|RC[24]|3DES|DES-CBC3?|MD5|ANON|ADH|AECDH)(?:$|[-_])"
)
_TLS_INTERCEPTION_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("avast web/mail shield", "Avast Web/Mail Shield"),
    ("avast antivirus", "Avast Web/Mail Shield"),
    ("avg web/mail shield", "AVG Web/Mail Shield"),
    ("kaspersky", "Kaspersky Anti-Virus Personal Root"),
    ("bitdefender", "Bitdefender SSL Scan"),
    ("eset ssl", "ESET SSL Filter"),
    ("zscaler", "Zscaler Inspection Proxy"),
    ("netskope", "Netskope Proxy"),
    ("fortinet", "Fortinet SSL Inspection"),
    ("blue coat", "Blue Coat ProxySG"),
    ("sophos", "Sophos SSL CA"),
    ("do_not_trust_fiddlerroot", "Fiddler Root Proxy"),
)


def detect_tls_interception(
    issuer: Mapping[str, Any],
    *,
    allow_loopback: bool = False,
    allow_private: bool = False,
) -> Optional[str]:
    """Identify local antivirus web shields or corporate SSL inspection proxies from cert issuer fields."""
    if not isinstance(issuer, Mapping):
        return None
    parts = [
        str(issuer.get(k) or "")
        for k in ("organizationName", "commonName", "organizationalUnitName")
    ]
    joined = " ".join(parts).strip().lower()
    if not joined:
        return None
    for needle, label in _TLS_INTERCEPTION_SIGNATURES:
        if needle in joined:
            return redact_text(label, allow_loopback=allow_loopback, allow_private=allow_private)
    return None


def classify_tls_weaknesses(
    protocol: str,
    cipher_suite: str,
    cipher_bits: Optional[int],
) -> list[str]:
    """Identify deprecated TLS versions or weak cipher suites."""
    warnings: list[str] = []
    proto_norm = (protocol or "").strip().lower()
    if proto_norm in _DEPRECATED_TLS_PROTOCOLS:
        warnings.append(f"Deprecated TLS protocol negotiated: {protocol}")

    cipher_norm = (cipher_suite or "").strip()
    if cipher_norm and _WEAK_CIPHER_RE.search(cipher_norm):
        warnings.append(f"Weak cipher suite negotiated: {cipher_suite}")
    if isinstance(cipher_bits, int) and not isinstance(cipher_bits, bool) and cipher_bits < 128:
        warnings.append(f"Short symmetric key length: {cipher_bits} bits (< 128)")
    return warnings


def _flatten_rdn(rdn_seq: Any) -> dict[str, str]:
    result: dict[str, str] = {}
    if not rdn_seq:
        return result
    for rdn in rdn_seq:
        for key, value in rdn:
            result[str(key)] = str(value)
    return result


def parse_cert_datetime(date_str: str) -> Optional[datetime]:
    """Parse OpenSSL/Python SSL notBefore/notAfter timestamp to UTC datetime."""
    if not date_str:
        return None
    cleaned = " ".join(date_str.split())
    try:
        dt = datetime.strptime(cleaned, _CERT_DATE_FMT)
        return dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _decode_der_cert(der_bytes: bytes) -> dict[str, Any]:
    """Decode DER-encoded X.509 certificate when getpeercert() returns {} (CERT_NONE)."""
    if not der_bytes:
        return {}

    try:
        from cryptography import x509  # type: ignore[import-not-found]

        cert_obj = x509.load_der_x509_certificate(der_bytes)
        subject_rdns = tuple(
            ((attr.oid._name or attr.oid.dotted_string, str(attr.value)),)
            for attr in cert_obj.subject
        )
        issuer_rdns = tuple(
            ((attr.oid._name or attr.oid.dotted_string, str(attr.value)),)
            for attr in cert_obj.issuer
        )

        sans: list[tuple[str, str]] = []
        try:
            san_ext = cert_obj.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            )
            for entry in san_ext.value:
                if isinstance(entry, x509.DNSName):
                    sans.append(("DNS", str(entry.value)))
                elif isinstance(entry, x509.IPAddress):
                    sans.append(("IP Address", str(entry.value)))
                elif isinstance(entry, x509.RFC822Name):
                    sans.append(("email", str(entry.value)))
                elif isinstance(entry, x509.UniformResourceIdentifier):
                    sans.append(("URI", str(entry.value)))
        except x509.ExtensionNotFound:
            pass

        nb = getattr(cert_obj, "not_valid_before_utc", None)
        if nb is None:
            nb = cert_obj.not_valid_before.replace(tzinfo=timezone.utc)
        na = getattr(cert_obj, "not_valid_after_utc", None)
        if na is None:
            na = cert_obj.not_valid_after.replace(tzinfo=timezone.utc)

        return {
            "subject": subject_rdns,
            "issuer": issuer_rdns,
            "subjectAltName": tuple(sans),
            "notBefore": nb.astimezone(timezone.utc).strftime("%b %d %H:%M:%S %Y GMT"),
            "notAfter": na.astimezone(timezone.utc).strftime("%b %d %H:%M:%S %Y GMT"),
            "serialNumber": format(cert_obj.serial_number, "X"),
        }
    except ImportError:
        pass
    except Exception as exc:
        logger.debug("cryptography DER cert decode failed: %s", redact_text(str(exc)))
        return {}

    decoder = getattr(ssl._ssl, "_test_decode_cert", None)  # type: ignore[attr-defined]
    if decoder is None:
        return {}

    tmp_path: Optional[str] = None
    try:
        pem = ssl.DER_cert_to_PEM_cert(der_bytes)
        fd, tmp_path = tempfile.mkstemp(suffix=".pem", prefix="netsentinel_cert_")
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(pem)
        decoded = decoder(tmp_path)
        return dict(decoded) if isinstance(decoded, dict) else {}
    except Exception as exc:
        logger.debug("Fallback SSL DER cert decode failed: %s", redact_text(str(exc)))
        return {}
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def parse_peer_cert(
    cert: dict[str, Any],
    *,
    now: Optional[datetime] = None,
    allow_loopback: bool = False,
    allow_private: bool = False,
) -> dict[str, Any]:
    """Extract subject, issuer, SANs, and expiry metrics from a peer cert dict."""
    if not cert:
        return {
            "subject": {},
            "issuer": {},
            "common_name": "",
            "sans": [],
            "not_before": None,
            "not_after": None,
            "days_remaining": None,
            "is_expired": None,
            "expiring_soon": None,
            "serial_number": "",
        }

    ref_now = now or datetime.now(timezone.utc)
    subject = {
        k: redact_text(v, allow_loopback=allow_loopback, allow_private=allow_private)
        for k, v in _flatten_rdn(cert.get("subject")).items()
    }
    issuer = {
        k: redact_text(v, allow_loopback=allow_loopback, allow_private=allow_private)
        for k, v in _flatten_rdn(cert.get("issuer")).items()
    }

    sans: list[str] = []
    for kind, val in cert.get("subjectAltName", ()):
        kind_str = str(kind)
        val_str = str(val)
        if kind_str.upper() in ("IP ADDRESS", "IP"):
            val_str = redact_ip(val_str, allow_loopback=allow_loopback, allow_private=allow_private)
        else:
            val_str = redact_text(val_str, allow_loopback=allow_loopback, allow_private=allow_private)
        sans.append(f"{kind_str}:{val_str}")

    not_before_dt = parse_cert_datetime(str(cert.get("notBefore", "")))
    not_after_dt = parse_cert_datetime(str(cert.get("notAfter", "")))

    days_remaining: Optional[int] = None
    is_expired: Optional[bool] = None
    expiring_soon: Optional[bool] = None
    if not_after_dt is not None:
        delta = not_after_dt - ref_now
        days_remaining = int(delta.total_seconds() // 86400)
        is_expired = delta.total_seconds() < 0
        expiring_soon = (not is_expired) and (days_remaining <= 30)

    return {
        "subject": subject,
        "issuer": issuer,
        "common_name": subject.get("commonName", ""),
        "sans": sans,
        "not_before": not_before_dt.isoformat() if not_before_dt else None,
        "not_after": not_after_dt.isoformat() if not_after_dt else None,
        "days_remaining": days_remaining,
        "is_expired": is_expired,
        "expiring_soon": expiring_soon,
        "serial_number": str(cert.get("serialNumber", "")),
    }


def inspect_tls(
    host: str,
    port: int = 443,
    *,
    server_name: Optional[str] = None,
    timeout: float = DEFAULT_TLS_TIMEOUT,
    cafile: Optional[str] = None,
    verify: bool = True,
    fallback_unverified: bool = True,
    allow_loopback: bool = False,
    allow_private: bool = False,
) -> dict[str, Any]:
    """Connect over TLS and inspect certificate metadata, SANs, and expiry."""
    clean_host = (host or "").strip()
    validated_host, pinned_ip = validate_and_pin_ssrf_target(host, allow_loopback=allow_loopback)
    connect_host = pinned_ip or validated_host
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Port must be between 1 and 65535, got {port!r}")
    timeout = validate_positive_timeout(timeout)

    if server_name is not None and (
        any(ord(ch) < 32 or ord(ch) == 127 for ch in server_name)
        or any(tok in server_name.lower() for tok in ("%0d", "%0a", "%00", "%09"))
    ):
        raise ValueError("TLS server_name contains forbidden control characters.")
    sni_host = (server_name or "").strip() or validated_host

    def _connect(do_verify: bool) -> dict[str, Any]:
        ctx = ssl.create_default_context(cafile=cafile)
        if not do_verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

        raw_sock: Optional[socket.socket] = None
        tls_sock: Optional[ssl.SSLSocket] = None
        try:
            raw_sock = socket.create_connection((connect_host, port), timeout=timeout)
            tls_sock = ctx.wrap_socket(raw_sock, server_hostname=sni_host)
            peer_cert = tls_sock.getpeercert() or {}
            der_bytes = tls_sock.getpeercert(binary_form=True) or b""
            if not peer_cert and der_bytes:
                peer_cert = _decode_der_cert(der_bytes)
            fingerprint = (
                hashlib.sha256(der_bytes).hexdigest().upper() if der_bytes else ""
            )
            cipher = tls_sock.cipher()
            return {
                "connected": True,
                "verified": do_verify,
                "protocol": tls_sock.version() or "",
                "cipher_suite": cipher[0] if cipher else "",
                "cipher_bits": cipher[2] if cipher and len(cipher) >= 3 else None,
                "sha256_fingerprint": fingerprint,
                "peer_cert": peer_cert,
            }
        finally:
            if tls_sock is not None:
                try:
                    tls_sock.close()
                except OSError:
                    pass
            elif raw_sock is not None:
                try:
                    raw_sock.close()
                except OSError:
                    pass

    verification_error: Optional[str] = None
    connection_error: Optional[str] = None
    handshake: Optional[dict[str, Any]] = None

    try:
        handshake = _connect(verify)
    except ssl.SSLCertVerificationError as exc:
        verification_error = redact_text(str(exc), allow_loopback=allow_loopback, allow_private=allow_private)
        if fallback_unverified:
            try:
                handshake = _connect(False)
            except OSError as inner_exc:
                connection_error = redact_text(
                    str(inner_exc), allow_loopback=allow_loopback, allow_private=allow_private
                )
    except (ssl.SSLError, OSError) as exc:
        connection_error = redact_text(str(exc), allow_loopback=allow_loopback, allow_private=allow_private)

    if handshake is None:
        return {
            "target": redact_text(clean_host, allow_loopback=allow_loopback, allow_private=allow_private),
            "port": port,
            "connected": False,
            "verified": False,
            "protocol": "",
            "cipher_suite": "",
            "cipher_bits": None,
            "sha256_fingerprint": "",
            "verification_error": verification_error,
            "error": connection_error or verification_error,
            "tls_warnings": [],
            "tls_interception_detected": False,
            "tls_interception_vendor": None,
            **parse_peer_cert({}, allow_loopback=allow_loopback, allow_private=allow_private),
        }

    parsed = parse_peer_cert(
        handshake["peer_cert"],
        allow_loopback=allow_loopback,
        allow_private=allow_private,
    )
    tls_warnings = classify_tls_weaknesses(
        handshake["protocol"],
        handshake["cipher_suite"],
        handshake["cipher_bits"],
    )
    interception_vendor = detect_tls_interception(
        parsed.get("issuer") or {},
        allow_loopback=allow_loopback,
        allow_private=allow_private,
    )
    if interception_vendor:
        tls_warnings.append(
            f"TLS inspection proxy detected ({interception_vendor}); certificate chain may be locally re-signed rather than origin."
        )
    if parsed.get("is_expired") is True:
        tls_warnings.append("Certificate has expired.")
    elif parsed.get("expiring_soon") is True:
        tls_warnings.append(f"Certificate expires soon ({parsed.get('days_remaining')} day(s) remaining).")
    return {
        "target": redact_text(clean_host, allow_loopback=allow_loopback, allow_private=allow_private),
        "port": port,
        "connected": True,
        "verified": handshake["verified"],
        "protocol": handshake["protocol"],
        "cipher_suite": handshake["cipher_suite"],
        "cipher_bits": handshake["cipher_bits"],
        "sha256_fingerprint": handshake["sha256_fingerprint"],
        "verification_error": verification_error,
        "error": None,
        "tls_warnings": tls_warnings,
        "tls_interception_detected": interception_vendor is not None,
        "tls_interception_vendor": interception_vendor,
        **parsed,
    }
