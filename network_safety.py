"""Outbound target validation for authorized security assessments.

This is a defense-in-depth SSRF control. It rejects non-public DNS answers and
never follows redirects. DNS is still resolved again by the HTTP/C++ clients,
so this preflight is not a complete DNS-rebinding defense; production deployments
should additionally enforce outbound network policy at the host/container layer.
"""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

import requests


class UnsafeTargetError(ValueError):
    """Raised when a target could reach a non-public or invalid network address."""


def resolve_public_target(url: str) -> tuple[str, ...]:
    if not isinstance(url, str) or not url.strip():
        raise UnsafeTargetError("Target URL is empty")
    try:
        parsed = urlsplit(url.strip())
        if parsed.scheme.lower() not in {"http", "https"}:
            raise UnsafeTargetError("Only HTTP and HTTPS targets are permitted")
        if parsed.username or parsed.password or not parsed.hostname:
            raise UnsafeTargetError("Target URL credentials or hostname are invalid")
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        if not 1 <= port <= 65535:
            raise UnsafeTargetError("Target port is invalid")
        host = parsed.hostname.rstrip(".").lower()
        if host == "localhost" or host.endswith(".localhost") or host.endswith(".local"):
            raise UnsafeTargetError("Local network hostnames are not permitted")
        try:
            literal = ipaddress.ip_address(host)
            addresses = {literal}
        except ValueError:
            records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            addresses = {ipaddress.ip_address(record[4][0].split("%", 1)[0]) for record in records}
        if not addresses:
            raise UnsafeTargetError("Target hostname did not resolve")
        if any(not address.is_global for address in addresses):
            raise UnsafeTargetError("Target resolves to a non-public IP address")
        return tuple(sorted(str(address) for address in addresses))
    except UnsafeTargetError:
        raise
    except (OSError, UnicodeError, ValueError) as exc:
        raise UnsafeTargetError("Target hostname or URL could not be safely validated") from exc


def safe_get(url: str, *, timeout=(3, 8), stream: bool = True, headers=None):
    """Perform a no-redirect HTTP GET after rejecting non-public DNS answers."""
    resolve_public_target(url)
    session = requests.Session()
    session.trust_env = False  # Do not inherit proxy settings from the process environment.
    try:
        response = session.get(
            url,
            timeout=timeout,
            allow_redirects=False,
            stream=stream,
            headers=headers or {},
        )
        response._hunterai_session = session
        return response
    except requests.RequestException:
        session.close()
        raise
