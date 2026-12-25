"""Opaque, revocable server-side sessions for authenticated HunterAI users.

Only a SHA-256 digest of each bearer token is persisted. Tokens are random,
short-lived, and invalidated when the account is deactivated.
"""
from __future__ import annotations

import hashlib
import secrets
import time

from database import get_connection

DEFAULT_SESSION_TTL_SECONDS = 8 * 60 * 60
MAX_SESSION_TTL_SECONDS = 24 * 60 * 60


class SessionError(ValueError):
    pass


def _token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_session(user_id: int, ttl_seconds: int = DEFAULT_SESSION_TTL_SECONDS) -> dict:
    if not isinstance(user_id, int) or isinstance(user_id, bool) or user_id <= 0:
        raise SessionError("Invalid user id")
    if not isinstance(ttl_seconds, int) or isinstance(ttl_seconds, bool) or not 1 <= ttl_seconds <= MAX_SESSION_TTL_SECONDS:
        raise SessionError("Session lifetime must be between 1 second and 24 hours")

    token = secrets.token_urlsafe(32)
    now = int(time.time())
    expires_at = now + ttl_seconds
    with get_connection() as conn:
        user = conn.execute(
            "SELECT id, is_active FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if user is None or not user["is_active"]:
            raise SessionError("Active user not found")
        conn.execute(
            "INSERT INTO user_sessions (user_id, token_hash, expires_at) VALUES (?, ?, ?)",
            (user_id, _token_digest(token), expires_at),
        )
        conn.execute(
            "INSERT INTO audit_logs (actor, action, details) VALUES (?, ?, ?)",
            (str(user_id), "session.created", f"user_id={user_id}; expires_at={expires_at}"),
        )
        conn.commit()
    return {"access_token": token, "token_type": "bearer", "expires_at": expires_at}


def resolve_session(token: str | None) -> dict | None:
    if not isinstance(token, str) or not token or len(token) > 256:
        return None
    now = int(time.time())
    with get_connection() as conn:
        row = conn.execute(
            """SELECT u.id, u.username, u.role
               FROM user_sessions s
               JOIN users u ON u.id = s.user_id
               WHERE s.token_hash = ? AND s.revoked_at IS NULL
                 AND s.expires_at > ? AND u.is_active = 1""",
            (_token_digest(token), now),
        ).fetchone()
    if row is None:
        return None
    return {"id": row["id"], "username": row["username"], "role": row["role"]}


def revoke_session(token: str | None) -> bool:
    if not isinstance(token, str) or not token or len(token) > 256:
        return False
    now = int(time.time())
    with get_connection() as conn:
        cursor = conn.execute(
            """UPDATE user_sessions SET revoked_at = ?
               WHERE token_hash = ? AND revoked_at IS NULL AND expires_at > ?""",
            (now, _token_digest(token), now),
        )
        if cursor.rowcount:
            row = conn.execute(
                "SELECT user_id FROM user_sessions WHERE token_hash = ?",
                (_token_digest(token),),
            ).fetchone()
            conn.execute(
                "INSERT INTO audit_logs (actor, action, details) VALUES (?, ?, ?)",
                (str(row["user_id"]), "session.revoked", f"user_id={row['user_id']}"),
            )
        conn.commit()
        return cursor.rowcount == 1
