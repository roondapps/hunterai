"""Fail-closed API access checks for local and token-protected deployments."""
from __future__ import annotations

import hmac
import ipaddress


def is_loopback_client(client_host: str | None) -> bool:
    if not client_host:
        return False
    try:
        return ipaddress.ip_address(client_host).is_loopback
    except ValueError:
        return False


def authorize_api_request(
    configured_token: str | None,
    supplied_token: str | None,
    client_host: str | None,
) -> tuple[bool, int, str]:
    """Return (allowed, status_code, message).

    A configured token is always required, including for loopback clients.
    Without a token, only loopback clients are allowed; remote access fails closed.
    """
    expected = (configured_token or "").strip()
    supplied = (supplied_token or "").strip()

    if expected:
        if supplied and hmac.compare_digest(expected, supplied):
            return True, 200, "authorized"
        return False, 401, "A valid HunterAI API token is required"

    if is_loopback_client(client_host):
        return True, 200, "local development access"

    return False, 503, "Remote API access is disabled until HUNTERAI_API_TOKEN is configured"
