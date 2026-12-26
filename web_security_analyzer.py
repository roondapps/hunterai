"""Passive-response and low-impact HTTP security configuration checks.

The analyzer never sends exploit payloads. The caller is responsible for enforcing
program authorization and exact scope before making the single GET request.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from urllib.parse import urlsplit


def _finding(
    rule_id: str,
    title: str,
    severity: str,
    confidence: str,
    description: str,
    remediation: str,
    evidence: list[str] | None = None,
) -> dict:
    return {
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "confidence": confidence,
        "verification_status": "unverified",
        "description": description,
        "remediation": remediation,
        "evidence": sorted(set(evidence or [])),
    }


def analyze_response_headers(
    url: str,
    status_code: int,
    headers: Mapping[str, str],
    set_cookie_headers: Sequence[str] | None = None,
    probe_origin: str = "https://hunterai.invalid",
) -> list[dict]:
    """Return unverified security configuration signals from one HTTP response."""
    normalized = {str(k).lower(): str(v).strip() for k, v in headers.items()}
    parsed = urlsplit(url)
    is_https = parsed.scheme.lower() == "https"
    findings: list[dict] = []

    if not is_https:
        findings.append(_finding(
            "WEB-TRANSPORT-001", "Target was assessed over unencrypted HTTP", "high", "high",
            "The assessment URL uses HTTP, so requests and responses may be exposed or modified in transit.",
            "Use HTTPS for the entire application, redirect HTTP to HTTPS, and enable HSTS after validating HTTPS deployment.",
            [f"scheme={parsed.scheme.lower()}", f"http_status={status_code}"],
        ))

    if is_https and "strict-transport-security" not in normalized:
        findings.append(_finding(
            "WEB-HEADER-001", "HTTP Strict Transport Security header is missing", "medium", "high",
            "The HTTPS response does not include Strict-Transport-Security. Browsers may still attempt future connections over HTTP.",
            "Configure HSTS with an appropriate max-age. Add includeSubDomains or preload only after confirming every affected subdomain is HTTPS-ready.",
            ["missing=Strict-Transport-Security"],
        ))

    if is_https and "strict-transport-security" in normalized:
        hsts = normalized["strict-transport-security"].lower()
        max_age = None
        for directive in hsts.split(";"):
            key, _, value = directive.strip().partition("=")
            if key.strip() == "max-age":
                try:
                    max_age = int(value.strip().strip('"'))
                except ValueError:
                    max_age = None
        if max_age is None or max_age < 15_552_000:
            findings.append(_finding(
                "WEB-HEADER-002", "HSTS max-age is missing or shorter than six months", "low", "medium",
                "The Strict-Transport-Security policy does not advertise a max-age of at least six months.",
                "Choose an HSTS max-age aligned with your deployment policy; increase it gradually after confirming HTTPS coverage.",
                ["header=Strict-Transport-Security"],
            ))

    csp = normalized.get("content-security-policy", "")
    if not csp:
        findings.append(_finding(
            "WEB-HEADER-003", "Content Security Policy header is missing", "medium", "high",
            "The response does not provide a Content-Security-Policy header, reducing browser-side controls over script and resource origins.",
            "Deploy a restrictive CSP, begin with report-only mode, and avoid broad script sources and unsafe-inline/unsafe-eval where possible.",
            ["missing=Content-Security-Policy"],
        ))
    else:
        csp_lower = csp.lower()
        weak_directives = []
        if "'unsafe-inline'" in csp_lower:
            weak_directives.append("unsafe-inline")
        if "'unsafe-eval'" in csp_lower:
            weak_directives.append("unsafe-eval")
        if weak_directives:
            findings.append(_finding(
                "WEB-HEADER-004", "Content Security Policy contains unsafe script directives", "medium", "medium",
                "The CSP includes directives that weaken script execution restrictions.",
                "Prefer nonces or hashes for inline scripts and remove unsafe-eval where application compatibility permits.",
                [f"directives={','.join(weak_directives)}"],
            ))

    if normalized.get("x-content-type-options", "").lower() != "nosniff":
        findings.append(_finding(
            "WEB-HEADER-005", "X-Content-Type-Options nosniff is missing", "low", "high",
            "The response does not explicitly prevent MIME type sniffing.",
            "Set X-Content-Type-Options: nosniff and serve accurate Content-Type values.",
            ["missing_or_invalid=X-Content-Type-Options"],
        ))

    csp_has_frame_ancestors = "frame-ancestors" in csp.lower()
    if "x-frame-options" not in normalized and not csp_has_frame_ancestors:
        findings.append(_finding(
            "WEB-HEADER-006", "Clickjacking protection header is missing", "medium", "high",
            "Neither X-Frame-Options nor a CSP frame-ancestors directive was observed.",
            "Set a suitable CSP frame-ancestors policy; use X-Frame-Options as a compatibility fallback where required.",
            ["missing=X-Frame-Options", "missing=CSP frame-ancestors"],
        ))

    if "referrer-policy" not in normalized:
        findings.append(_finding(
            "WEB-HEADER-007", "Referrer-Policy header is missing", "low", "high",
            "The response does not define a referrer disclosure policy.",
            "Set a privacy-conscious policy such as strict-origin-when-cross-origin, adjusted for application requirements.",
            ["missing=Referrer-Policy"],
        ))
    elif normalized["referrer-policy"].lower() in {"unsafe-url", "no-referrer-when-downgrade"}:
        findings.append(_finding(
            "WEB-HEADER-008", "Referrer-Policy may disclose full URL paths", "low", "medium",
            "The configured policy may send full referrer URLs to other origins.",
            "Prefer strict-origin-when-cross-origin or a stricter policy.",
            [f"policy={normalized['referrer-policy'].lower()}"],
        ))

    if "permissions-policy" not in normalized:
        findings.append(_finding(
            "WEB-HEADER-009", "Permissions-Policy header is missing", "low", "high",
            "The response does not declare browser feature restrictions.",
            "Define a Permissions-Policy that disables browser capabilities the application does not need.",
            ["missing=Permissions-Policy"],
        ))

    allow_origin = normalized.get("access-control-allow-origin", "")
    allow_credentials = normalized.get("access-control-allow-credentials", "").lower() == "true"
    if allow_origin == probe_origin:
        findings.append(_finding(
            "WEB-CORS-001", "CORS response reflects an arbitrary Origin", "high" if allow_credentials else "medium", "high",
            "The server returned the supplied untrusted Origin value in Access-Control-Allow-Origin. Credential support increases the potential impact.",
            "Use an explicit allowlist of trusted origins. Never reflect arbitrary Origin values; validate credentials and allowed methods/headers.",
            ["probe_origin_reflected=true", f"allow_credentials={str(allow_credentials).lower()}"],
        ))
    elif allow_origin == "*" and allow_credentials:
        # Browsers reject wildcard ACAO for credentialed requests; flag configuration for review only.
        findings.append(_finding(
            "WEB-CORS-002", "CORS wildcard is combined with credential support", "low", "low",
            "The response combines Access-Control-Allow-Origin: * with credential support. Browsers reject credentialed wildcard CORS, but the inconsistent policy merits review.",
            "Replace wildcard CORS with an explicit origin allowlist and test credential behavior.",
            ["allow_origin=*", "allow_credentials=true"],
        ))

    cookies = list(set_cookie_headers or [])
    cookie_issues: dict[str, list[str]] = {}
    for raw_cookie in cookies:
        parts = [part.strip() for part in str(raw_cookie).split(";")]
        if not parts or "=" not in parts[0]:
            continue
        cookie_name = parts[0].split("=", 1)[0][:80] or "(unnamed)"
        attrs = {part.split("=", 1)[0].strip().lower() for part in parts[1:] if part}
        if is_https and "secure" not in attrs:
            cookie_issues.setdefault("Secure", []).append(cookie_name)
        if "httponly" not in attrs:
            cookie_issues.setdefault("HttpOnly", []).append(cookie_name)
        same_site = next((part.split("=", 1)[1].strip().lower() for part in parts[1:] if part.lower().startswith("samesite=")), "")
        if not same_site:
            cookie_issues.setdefault("SameSite", []).append(cookie_name)
        elif same_site == "none" and "secure" not in attrs:
            cookie_issues.setdefault("SameSite=None without Secure", []).append(cookie_name)

    for attribute, names in sorted(cookie_issues.items()):
        findings.append(_finding(
            "WEB-COOKIE-001", f"Cookie security attribute requires review: {attribute}", "medium", "medium",
            f"One or more response cookies lack the {attribute} attribute or use an unsafe combination. Cookie names are shown, but cookie values are never recorded.",
            "Set Secure on HTTPS cookies, HttpOnly for cookies not accessed by JavaScript, and an appropriate SameSite policy based on the authentication flow.",
            [f"attribute={attribute}", *[f"cookie_name={name}" for name in sorted(set(names))]],
        ))

    server = normalized.get("server", "")
    powered_by = normalized.get("x-powered-by", "")
    disclosed = []
    if server:
        disclosed.append("Server")
    if powered_by:
        disclosed.append("X-Powered-By")
    if disclosed:
        findings.append(_finding(
            "WEB-INFO-001", "HTTP response discloses server technology headers", "informational", "high",
            "The response exposes implementation-identifying headers that may help fingerprint the software stack.",
            "Remove or minimize unnecessary Server and X-Powered-By details; keep server software patched regardless.",
            [f"headers={','.join(disclosed)}"],
        ))

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    return sorted(findings, key=lambda item: (severity_order.get(item["severity"], 9), item["rule_id"]))
