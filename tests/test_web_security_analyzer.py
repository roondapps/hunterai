from web_security_analyzer import analyze_response_headers


def test_https_missing_browser_security_headers_are_reported():
    findings = analyze_response_headers("https://app.example.test/", 200, {})
    rules = {item["rule_id"] for item in findings}

    assert {"WEB-HEADER-001", "WEB-HEADER-003", "WEB-HEADER-005", "WEB-HEADER-006", "WEB-HEADER-007", "WEB-HEADER-009"} <= rules
    assert all(item["verification_status"] == "unverified" for item in findings)


def test_http_transport_and_insecure_cookie_attributes_are_reported():
    findings = analyze_response_headers(
        "http://app.example.test/login",
        200,
        {"Content-Type": "text/html"},
        ["sessionid=secret-value; Path=/", "prefs=abc; SameSite=None"],
    )
    rules = {item["rule_id"] for item in findings}

    assert "WEB-TRANSPORT-001" in rules
    cookie = next(item for item in findings if item["rule_id"] == "WEB-COOKIE-001")
    assert "sessionid" in str(cookie["evidence"])
    assert "secret-value" not in str(cookie)


def test_arbitrary_origin_reflection_is_flagged_without_recording_cookie_values():
    findings = analyze_response_headers(
        "https://app.example.test/api",
        200,
        {
            "Access-Control-Allow-Origin": "https://hunterai.invalid",
            "Access-Control-Allow-Credentials": "true",
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=(), microphone=()",
        },
    )
    cors = next(item for item in findings if item["rule_id"] == "WEB-CORS-001")

    assert cors["severity"] == "high"
    assert cors["confidence"] == "high"


def test_csp_unsafe_directives_and_short_hsts_are_reported():
    findings = analyze_response_headers(
        "https://app.example.test/",
        200,
        {
            "Strict-Transport-Security": "max-age=3600",
            "Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline' 'unsafe-eval'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin",
            "Permissions-Policy": "camera=()",
        },
    )
    rules = {item["rule_id"] for item in findings}

    assert "WEB-HEADER-002" in rules
    assert "WEB-HEADER-004" in rules


def test_response_technology_headers_are_reported_without_values():
    findings = analyze_response_headers(
        "https://app.example.test/",
        200,
        {"Server": "ExampleServer/99.1", "X-Powered-By": "Framework/1.0"},
    )
    info = next(item for item in findings if item["rule_id"] == "WEB-INFO-001")

    assert "ExampleServer/99.1" not in str(info)
    assert "Framework/1.0" not in str(info)
