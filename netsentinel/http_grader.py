"""HTTP security headers auditor and grader."""

from __future__ import annotations

import re
from typing import Any, Mapping, Optional
from urllib.parse import urljoin, urlparse, urlunparse

import httpx

from netsentinel.config import DEFAULT_HTTP_TIMEOUT
from netsentinel.privacy import (
    redact_text,
    validate_and_pin_ssrf_target,
    validate_positive_timeout,
    validate_ssrf_target,
)

_STRONG_REFERRER_POLICIES = {
    "no-referrer",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "same-origin",
}
_MODERATE_REFERRER_POLICIES = {
    "origin",
    "origin-when-cross-origin",
    "no-referrer-when-downgrade",
}

_MAX_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.IGNORECASE)
_CSP_FRAME_ANCESTORS_RE = re.compile(r"(?:^|;)\s*frame-ancestors\s+([^;]+)", re.IGNORECASE)


def _extract_csp_frame_ancestors(csp_val: str) -> str:
    m = _CSP_FRAME_ANCESTORS_RE.search(csp_val or "")
    return m.group(1).strip() if m else ""


def _score_to_grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def grade_security_headers(
    headers: Mapping[str, str],
    *,
    is_https: bool = False,
    allow_loopback: bool = False,
    allow_private: bool = False,
) -> dict[str, Any]:
    """Grade the 5 core HTTP security headers and report info disclosures."""
    norm = {str(k).strip().lower(): str(v).strip() for k, v in headers.items()}
    if hasattr(headers, "get_list"):
        cookie_list = headers.get_list("set-cookie")  # type: ignore[attr-defined]
        if cookie_list:
            norm["set-cookie"] = "\n".join(str(c).strip() for c in cookie_list if str(c).strip())
    checks: list[dict[str, Any]] = []

    # 1. Strict-Transport-Security
    hsts_val = norm.get("strict-transport-security", "")
    if not hsts_val:
        checks.append(
            {
                "header": "Strict-Transport-Security",
                "present": False,
                "value": "",
                "score": 0,
                "max_score": 20,
                "status": "fail",
                "note": (
                    "Missing HSTS header on HTTPS origin."
                    if is_https
                    else "Missing HSTS header (enforced by browsers only over HTTPS)."
                ),
            }
        )
    else:
        m = _MAX_AGE_RE.search(hsts_val)
        max_age = int(m.group(1)) if m else 0
        low_hsts = hsts_val.lower()
        if max_age >= 31536000:
            pts = 16
            if "includesubdomains" in low_hsts:
                pts += 2
            if "preload" in low_hsts:
                pts += 2
            status = "pass"
            note = f"Strong HSTS max-age={max_age}s."
        elif max_age >= 15552000:
            pts = 14
            status = "pass"
            note = f"Valid HSTS max-age={max_age}s (>=180 days)."
        elif max_age > 0:
            pts = 10
            status = "warn"
            note = f"Short HSTS max-age={max_age}s; recommend >= 31536000."
        else:
            pts = 4
            status = "warn"
            note = "HSTS header present without positive max-age."
        checks.append(
            {
                "header": "Strict-Transport-Security",
                "present": True,
                "value": redact_text(hsts_val, allow_loopback=allow_loopback),
                "score": pts,
                "max_score": 20,
                "status": status,
                "note": note,
            }
        )

    # 2. Content-Security-Policy
    csp_val = norm.get("content-security-policy", "")
    if not csp_val:
        checks.append(
            {
                "header": "Content-Security-Policy",
                "present": False,
                "value": "",
                "score": 0,
                "max_score": 20,
                "status": "fail",
                "note": "Missing CSP header; XSS mitigation weakened.",
            }
        )
    else:
        low_csp = csp_val.lower()
        pts = 20
        issues: list[str] = []
        if "'unsafe-inline'" in low_csp:
            pts -= 5
            issues.append("'unsafe-inline'")
        if "'unsafe-eval'" in low_csp:
            pts -= 5
            issues.append("'unsafe-eval'")
        if re.search(r"(default-src|script-src)\s+[^;]*\*", low_csp):
            pts -= 5
            issues.append("wildcard '*'")
        pts = max(5, pts)
        status = "pass" if pts >= 16 else "warn"
        note = (
            "Strict CSP policy configured."
            if not issues
            else f"CSP contains permissive directives: {', '.join(issues)}."
        )
        checks.append(
            {
                "header": "Content-Security-Policy",
                "present": True,
                "value": redact_text(csp_val, allow_loopback=allow_loopback),
                "score": pts,
                "max_score": 20,
                "status": status,
                "note": note,
            }
        )

    # 3. X-Frame-Options (with CSP frame-ancestors parity)
    xfo_val = norm.get("x-frame-options", "")
    frame_ancestors = _extract_csp_frame_ancestors(csp_val)
    if not xfo_val and frame_ancestors:
        fa_low = frame_ancestors.lower()
        if "*" in fa_low:
            fa_pts, fa_status, fa_note = 5, "warn", "Permissive wildcard CSP frame-ancestors allows broad framing."
        elif "'none'" in fa_low or fa_low.strip() == "'self'":
            fa_pts, fa_status, fa_note = 20, "pass", f"Protected via CSP frame-ancestors ({frame_ancestors})."
        else:
            fa_pts, fa_status, fa_note = 16, "pass", f"Restricted via CSP frame-ancestors ({frame_ancestors})."
        checks.append(
            {
                "header": "X-Frame-Options",
                "present": True,
                "value": redact_text(f"CSP frame-ancestors {frame_ancestors}", allow_loopback=allow_loopback),
                "score": fa_pts,
                "max_score": 20,
                "status": fa_status,
                "note": fa_note,
            }
        )
    elif not xfo_val:
        checks.append(
            {
                "header": "X-Frame-Options",
                "present": False,
                "value": "",
                "score": 0,
                "max_score": 20,
                "status": "fail",
                "note": "Missing X-Frame-Options; clickjacking risk unless CSP frame-ancestors is set.",
            }
        )
    elif xfo_val.upper() in ("DENY", "SAMEORIGIN"):
        checks.append(
            {
                "header": "X-Frame-Options",
                "present": True,
                "value": xfo_val.upper(),
                "score": 20,
                "max_score": 20,
                "status": "pass",
                "note": f"Framing restricted via {xfo_val.upper()}.",
            }
        )
    else:
        checks.append(
            {
                "header": "X-Frame-Options",
                "present": True,
                "value": redact_text(xfo_val, allow_loopback=allow_loopback),
                "score": 8,
                "max_score": 20,
                "status": "warn",
                "note": "Non-standard X-Frame-Options directive.",
            }
        )

    # 4. X-Content-Type-Options
    xcto_val = norm.get("x-content-type-options", "")
    if not xcto_val:
        checks.append(
            {
                "header": "X-Content-Type-Options",
                "present": False,
                "value": "",
                "score": 0,
                "max_score": 20,
                "status": "fail",
                "note": "Missing X-Content-Type-Options: nosniff.",
            }
        )
    elif xcto_val.lower() == "nosniff":
        checks.append(
            {
                "header": "X-Content-Type-Options",
                "present": True,
                "value": "nosniff",
                "score": 20,
                "max_score": 20,
                "status": "pass",
                "note": "MIME-sniffing protection enabled ('nosniff').",
            }
        )
    else:
        checks.append(
            {
                "header": "X-Content-Type-Options",
                "present": True,
                "value": redact_text(xcto_val, allow_loopback=allow_loopback),
                "score": 5,
                "max_score": 20,
                "status": "warn",
                "note": "Expected 'nosniff' value.",
            }
        )

    # 5. Referrer-Policy
    ref_val = norm.get("referrer-policy", "")
    if not ref_val:
        checks.append(
            {
                "header": "Referrer-Policy",
                "present": False,
                "value": "",
                "score": 0,
                "max_score": 20,
                "status": "fail",
                "note": "Missing Referrer-Policy header.",
            }
        )
    else:
        tokens = [t.strip().lower() for t in ref_val.split(",") if t.strip()]
        effective = tokens[-1] if tokens else ref_val.lower()
        if effective in _STRONG_REFERRER_POLICIES:
            pts, status, note = 20, "pass", f"Strong Referrer-Policy ({effective})."
        elif effective in _MODERATE_REFERRER_POLICIES:
            pts, status, note = 14, "warn", f"Moderate Referrer-Policy ({effective})."
        else:
            pts, status, note = 5, "warn", f"Permissive Referrer-Policy ({effective})."
        checks.append(
            {
                "header": "Referrer-Policy",
                "present": True,
                "value": redact_text(ref_val, allow_loopback=allow_loopback),
                "score": pts,
                "max_score": 20,
                "status": status,
                "note": note,
            }
        )

    disclosures: list[dict[str, str]] = []
    for leak_key in ("server", "x-powered-by", "x-aspnet-version"):
        if leak_key in norm and norm[leak_key]:
            disclosures.append(
                {
                    "header": leak_key,
                    "value": redact_text(norm[leak_key], allow_loopback=allow_loopback),
                }
            )

    advisories: list[dict[str, str]] = []
    if not norm.get("permissions-policy"):
        advisories.append(
            {
                "header": "Permissions-Policy",
                "severity": "LOW",
                "note": "Missing Permissions-Policy header to restrict browser APIs (camera, geolocation, mic).",
            }
        )
    if not norm.get("cross-origin-opener-policy"):
        advisories.append(
            {
                "header": "Cross-Origin-Opener-Policy",
                "severity": "LOW",
                "note": "Missing Cross-Origin-Opener-Policy (recommended: same-origin).",
            }
        )
    set_cookie = norm.get("set-cookie", "")
    if set_cookie:
        missing_flags: list[str] = []
        samesite_none_insecure = False
        for cookie_line in (line.strip() for line in set_cookie.splitlines() if line.strip()):
            attrs: dict[str, str] = {}
            for seg in cookie_line.split(";")[1:]:
                token = seg.strip()
                if not token:
                    continue
                if "=" in token:
                    k, v = token.split("=", 1)
                    attrs[k.strip().lower()] = v.strip().lower()
                else:
                    attrs[token.lower()] = ""
            if "httponly" not in attrs and "HttpOnly" not in missing_flags:
                missing_flags.append("HttpOnly")
            samesite_val = attrs.get("samesite", "")
            needs_secure = is_https or samesite_val == "none"
            if needs_secure and "secure" not in attrs:
                if "Secure" not in missing_flags:
                    missing_flags.append("Secure")
                if samesite_val == "none":
                    samesite_none_insecure = True
            if samesite_val not in ("strict", "lax", "none") and "SameSite" not in missing_flags:
                missing_flags.append("SameSite")
        if missing_flags:
            note_msg = f"Set-Cookie missing security attribute(s): {', '.join(missing_flags)}."
            if samesite_none_insecure:
                note_msg += " SameSite=None requires Secure."
            advisories.append(
                {
                    "header": "Set-Cookie",
                    "severity": "MEDIUM",
                    "note": redact_text(
                        note_msg,
                        allow_loopback=allow_loopback,
                        allow_private=allow_private,
                    ),
                }
            )
    acao_val = norm.get("access-control-allow-origin", "")
    acac_val = norm.get("access-control-allow-credentials", "").lower()
    acao_clean = acao_val.strip().lower()
    if acao_clean == "*":
        if acac_val == "true":
            advisories.append(
                {
                    "header": "Access-Control-Allow-Origin",
                    "severity": "HIGH",
                    "note": "Wildcard CORS origin '*' combined with Access-Control-Allow-Credentials: true.",
                }
            )
        else:
            advisories.append(
                {
                    "header": "Access-Control-Allow-Origin",
                    "severity": "LOW",
                    "note": "Permissive wildcard CORS origin '*' configured.",
                }
            )
    elif acao_clean == "null":
        if acac_val == "true":
            advisories.append(
                {
                    "header": "Access-Control-Allow-Origin",
                    "severity": "HIGH",
                    "note": "Untrusted 'null' CORS origin allowed with Access-Control-Allow-Credentials: true.",
                }
            )
        else:
            advisories.append(
                {
                    "header": "Access-Control-Allow-Origin",
                    "severity": "LOW",
                    "note": "Permissive 'null' CORS origin configured; avoid trusting opaque origins.",
                }
            )

    total_score = sum(c["score"] for c in checks)
    grade = _score_to_grade(total_score)

    return {
        "score": total_score,
        "max_score": 100,
        "grade": grade,
        "is_https": is_https,
        "checks": checks,
        "disclosures": disclosures,
        "advisories": advisories,
    }


def _validate_target_host(host: str, *, allow_loopback: bool = False) -> tuple[str, str]:
    """Block cloud IMDS/link-local SSRF targets, DNS rebinding, and loopback hosts when disallowed."""
    return validate_and_pin_ssrf_target(host, allow_loopback=allow_loopback)


def _normalize_and_pin_http_url(
    url: str,
    *,
    allow_loopback: bool = False,
    allow_private: bool = False,
) -> tuple[str, str, str, Optional[str]]:
    raw_in = url if isinstance(url, str) else ""
    low_url = raw_in.lower()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_in) or any(
        tok in low_url for tok in ("%0d", "%0a", "%00", "%09")
    ):
        raise ValueError("URL contains forbidden control characters (CRLF/NUL/TAB).")
    raw = raw_in.strip()
    if not raw:
        raise ValueError("URL cannot be empty.")
    if "://" not in raw:
        raw = f"https://{raw}"
    parsed = urlparse(raw)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme!r}")
    if not parsed.netloc or not parsed.hostname:
        raise ValueError(
            f"Invalid URL: {redact_text(url, allow_loopback=allow_loopback, allow_private=allow_private)!r}"
        )
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(
            f"Malformed URL port in: {redact_text(url, allow_loopback=allow_loopback, allow_private=allow_private)!r}"
        ) from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"URL port out of range (1-65535): {port}")
    orig_host, pinned_ip = _validate_target_host(parsed.hostname, allow_loopback=allow_loopback)
    connect_url = raw
    sni_host: Optional[str] = None
    if pinned_ip and pinned_ip != orig_host:
        pinned_host = f"[{pinned_ip}]" if ":" in pinned_ip and not pinned_ip.startswith("[") else pinned_ip
        auth_prefix = ""
        if parsed.username is not None:
            auth_prefix = parsed.username
            if parsed.password is not None:
                auth_prefix += f":{parsed.password}"
            auth_prefix += "@"
        port_suffix = f":{port}" if port is not None else ""
        pinned_netloc = f"{auth_prefix}{pinned_host}{port_suffix}"
        connect_url = urlunparse(parsed._replace(netloc=pinned_netloc))
        sni_host = orig_host if parsed.scheme.lower() == "https" else None
    host_header = f"[{orig_host}]" if ":" in orig_host and not orig_host.startswith("[") else orig_host
    if port is not None:
        host_header = f"{host_header}:{port}"
    return raw, connect_url, host_header, sni_host


def _normalize_http_url(url: str, *, allow_loopback: bool = False) -> str:
    raw, _, _, _ = _normalize_and_pin_http_url(url, allow_loopback=allow_loopback)
    return raw


def audit_http_headers(
    url: str,
    *,
    timeout: float = DEFAULT_HTTP_TIMEOUT,
    allow_redirects: bool = True,
    verify_tls: bool = True,
    allow_loopback: bool = False,
    allow_private: bool = False,
) -> dict[str, Any]:
    """Fetch HTTP response headers and grade security posture."""
    normalized_url, connect_url, host_hdr, sni_host = _normalize_and_pin_http_url(
        url, allow_loopback=allow_loopback, allow_private=allow_private
    )
    timeout = validate_positive_timeout(timeout)

    try:
        with httpx.Client(
            timeout=timeout,
            follow_redirects=False,
            verify=verify_tls,
        ) as client:
            cur_display_url = normalized_url
            cur_connect_url = connect_url
            cur_host_hdr = host_hdr
            cur_sni_host = sni_host
            for _hop in range(6):
                req_headers = {"Host": cur_host_hdr} if cur_connect_url != cur_display_url else None
                req_ext = {"sni_hostname": cur_sni_host} if cur_sni_host else None
                with client.stream(
                    "GET",
                    cur_connect_url,
                    headers=req_headers,
                    extensions=req_ext,
                ) as resp:
                    if allow_redirects and resp.is_redirect and "location" in resp.headers:
                        if _hop >= 5:
                            raise httpx.TooManyRedirects("Exceeded maximum redirects (5).")
                        next_url = urljoin(cur_display_url, resp.headers["location"])
                        cur_display_url, cur_connect_url, cur_host_hdr, cur_sni_host = (
                            _normalize_and_pin_http_url(
                                next_url,
                                allow_loopback=allow_loopback,
                                allow_private=allow_private,
                            )
                        )
                        continue
                    final_url = cur_display_url if cur_connect_url != cur_display_url else str(resp.url)
                    is_https = urlparse(final_url).scheme.lower() == "https"
                    headers_map = dict(resp.headers)
                    set_cookies = resp.headers.get_list("set-cookie")
                    if len(set_cookies) > 1:
                        headers_map["set-cookie"] = "\n".join(set_cookies)
                    graded = grade_security_headers(
                        headers_map,
                        is_https=is_https,
                        allow_loopback=allow_loopback,
                        allow_private=allow_private,
                    )
                    return {
                        "target_url": redact_text(normalized_url, allow_loopback=allow_loopback, allow_private=allow_private),
                        "final_url": redact_text(final_url, allow_loopback=allow_loopback, allow_private=allow_private),
                        "status_code": resp.status_code,
                        "reachable": True,
                        "error": None,
                        **graded,
                    }
            raise httpx.TooManyRedirects("Exceeded maximum redirects (5).")
    except ValueError:
        raise
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        return {
            "target_url": redact_text(normalized_url, allow_loopback=allow_loopback, allow_private=allow_private),
            "final_url": "",
            "status_code": None,
            "reachable": False,
            "error": redact_text(str(exc), allow_loopback=allow_loopback, allow_private=allow_private),
            "score": 0,
            "max_score": 100,
            "grade": "F",
            "is_https": urlparse(normalized_url).scheme.lower() == "https",
            "checks": [],
            "disclosures": [],
            "advisories": [],
        }
