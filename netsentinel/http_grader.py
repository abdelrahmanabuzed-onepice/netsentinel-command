"""HTTP security headers auditor and grader."""

from __future__ import annotations

import re
from typing import Any, Mapping, Optional
from urllib.parse import urljoin, urlparse

import httpx

from netsentinel.config import DEFAULT_HTTP_TIMEOUT
from netsentinel.privacy import redact_text, validate_ssrf_target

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
) -> dict[str, Any]:
    """Grade the 5 core HTTP security headers and report info disclosures."""
    norm = {str(k).strip().lower(): str(v).strip() for k, v in headers.items()}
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
        for cookie_line in (line.strip() for line in set_cookie.splitlines() if line.strip()):
            low_cookie = cookie_line.lower()
            if "httponly" not in low_cookie and "HttpOnly" not in missing_flags:
                missing_flags.append("HttpOnly")
            if is_https and "secure" not in low_cookie and "Secure" not in missing_flags:
                missing_flags.append("Secure")
            if "samesite" not in low_cookie and "SameSite" not in missing_flags:
                missing_flags.append("SameSite")
        if missing_flags:
            advisories.append(
                {
                    "header": "Set-Cookie",
                    "severity": "MEDIUM",
                    "note": redact_text(
                        f"Set-Cookie missing security attribute(s): {', '.join(missing_flags)}.",
                        allow_loopback=allow_loopback,
                    ),
                }
            )
    acao_val = norm.get("access-control-allow-origin", "")
    acac_val = norm.get("access-control-allow-credentials", "").lower()
    if acao_val.strip() == "*":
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


def _validate_target_host(host: str, *, allow_loopback: bool = False) -> None:
    """Block cloud IMDS/link-local SSRF targets, DNS rebinding, and loopback hosts when disallowed."""
    validate_ssrf_target(host, allow_loopback=allow_loopback)


def _normalize_http_url(url: str, *, allow_loopback: bool = False) -> str:
    low_url = url.lower()
    if any(ch in url for ch in ("\r", "\n", "\x00")) or "%0d" in low_url or "%0a" in low_url or "%00" in low_url:
        raise ValueError("URL contains forbidden control characters (CRLF/NUL).")
    raw = url.strip()
    if not raw:
        raise ValueError("URL cannot be empty.")
    if "://" not in raw:
        raw = f"https://{raw}"
    parsed = urlparse(raw)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme!r}")
    if not parsed.netloc or not parsed.hostname:
        raise ValueError(f"Invalid URL: {url!r}")
    _validate_target_host(parsed.hostname, allow_loopback=allow_loopback)
    return raw


def audit_http_headers(
    url: str,
    *,
    timeout: float = DEFAULT_HTTP_TIMEOUT,
    allow_redirects: bool = True,
    verify_tls: bool = True,
    allow_loopback: bool = False,
) -> dict[str, Any]:
    """Fetch HTTP response headers and grade security posture."""
    normalized_url = _normalize_http_url(url, allow_loopback=allow_loopback)
    if timeout <= 0:
        raise ValueError("Timeout must be positive.")

    def _check_redirect(response: httpx.Response) -> None:
        if response.is_redirect and "location" in response.headers:
            target = urljoin(str(response.url), response.headers["location"])
            _normalize_http_url(target, allow_loopback=allow_loopback)

    try:
        with httpx.Client(
            timeout=timeout,
            follow_redirects=allow_redirects,
            max_redirects=5,
            verify=verify_tls,
            event_hooks={"response": [_check_redirect]} if allow_redirects else None,
        ) as client:
            resp = client.get(normalized_url)
            final_url = str(resp.url)
            is_https = urlparse(final_url).scheme.lower() == "https"
            headers_map = dict(resp.headers)
            set_cookies = resp.headers.get_list("set-cookie")
            if len(set_cookies) > 1:
                headers_map["set-cookie"] = "\n".join(set_cookies)
            graded = grade_security_headers(
                headers_map,
                is_https=is_https,
                allow_loopback=allow_loopback,
            )
            return {
                "target_url": redact_text(normalized_url, allow_loopback=allow_loopback),
                "final_url": redact_text(final_url, allow_loopback=allow_loopback),
                "status_code": resp.status_code,
                "reachable": True,
                "error": None,
                **graded,
            }
    except ValueError:
        raise
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        return {
            "target_url": redact_text(normalized_url, allow_loopback=allow_loopback),
            "final_url": "",
            "status_code": None,
            "reachable": False,
            "error": redact_text(str(exc), allow_loopback=allow_loopback),
            "score": 0,
            "max_score": 100,
            "grade": "F",
            "is_https": urlparse(normalized_url).scheme.lower() == "https",
            "checks": [],
            "disclosures": [],
            "advisories": [],
        }
