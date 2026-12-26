"""Privacy-conscious authentication audit events.

Only pseudonymous identifiers and fixed event names are stored. Passwords,
session tokens, raw usernames, and client IP addresses are never persisted.
"""
from __future__ import annotations

import hashlib
import json

from database import get_connection

ALLOWED_EVENTS = {"auth.login_failed", "auth.login_succeeded"}


def _fingerprint(value: str | None) -> str | None:
    normalized = (value or "").strip().casefold()
    if not normalized:
        return None
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]


def record_auth_event(
    event: str, username: str, client_host: str | None
) -> None:
    """Persist a minimal authentication event without raw credentials or PII."""
    if event not in ALLOWED_EVENTS:
        raise ValueError("Unsupported authentication audit event")

    details = {
        "username_fingerprint": _fingerprint(username),
        "client_fingerprint": _fingerprint(client_host),
    }
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO audit_logs (actor, action, details) VALUES (?, ?, ?)",
            ("system", event, json.dumps(details, sort_keys=True)),
        )
        conn.commit()
