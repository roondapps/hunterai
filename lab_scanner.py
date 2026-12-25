"""Local-only XSS teaching lab helpers; never targets public hosts."""
from ipaddress import ip_address
from urllib.parse import urlsplit

import requests

from database import get_connection


def _is_loopback_url(target_url: str) -> bool:
    try:
        parsed = urlsplit(target_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return False
        if parsed.username or parsed.password:
            return False
        if parsed.hostname.lower() == "localhost":
            return True
        return ip_address(parsed.hostname).is_loopback
    except ValueError:
        return False


def test_xss_lab(target_url: str):
    """Run the intentionally harmless reflection check against loopback only."""
    if not _is_loopback_url(target_url):
        return {
            "vulnerable": False,
            "error": "Lab scanner hanya boleh digunakan pada localhost/loopback."
        }
    payload = "<script>alert('XSS')</script>"
    try:
        response = requests.get(
            target_url,
            params={"q": payload},
            timeout=5,
            allow_redirects=False
        )
        if payload in response.text:
            return {
                "vulnerable": True,
                "payload": payload,
                "evidence": f"Payload terpantul di response. URL: {response.url}"
            }
        return {"vulnerable": False}
    except requests.RequestException as exc:
        return {"vulnerable": False, "error": str(exc)}


def save_finding_to_db(program_id, scan_type, title, evidence_content):
    """Save a manually reviewed local-lab result to the database."""
    with get_connection() as conn:
        cursor = conn.execute(
            "INSERT INTO scan_jobs (program_id, scan_type, status) VALUES (?, ?, 'completed')",
            (program_id, scan_type)
        )
        job_id = cursor.lastrowid
        cursor = conn.execute(
            "INSERT INTO scan_results (scan_job_id, raw_output) VALUES (?, ?)",
            (job_id, "Local lab scan output")
        )
        result_id = cursor.lastrowid
        cursor = conn.execute(
            """INSERT INTO findings
               (program_id, scan_result_id, title, severity, description)
               VALUES (?, ?, ?, ?, ?)""",
            (
                program_id, result_id, title, "Unverified",
                "Local lab signal; requires human verification."
            )
        )
        finding_id = cursor.lastrowid
        conn.execute(
            "INSERT INTO evidence (finding_id, evidence_type, content) VALUES (?, ?, ?)",
            (finding_id, "request_response", evidence_content)
        )
        conn.commit()
        return finding_id


if __name__ == "__main__":
    target = "http://127.0.0.1:8080/"
    print("Simulasi XSS hanya untuk lab lokal:", target)
    print(test_xss_lab(target))
