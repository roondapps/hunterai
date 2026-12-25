"""Database-backed login throttling shared by workers using the same SQLite database."""
from __future__ import annotations

import hashlib
import time

from database import get_connection

MAX_ATTEMPTS = 5
WINDOW_SECONDS = 900
LOCKOUT_SECONDS = 900


def _key(username: str, client_host: str | None) -> str:
    normalized = (username or "").strip().casefold()[:80]
    host = (client_host or "unknown")[:128]
    return hashlib.sha256((host + chr(0) + normalized).encode("utf-8")).hexdigest()


def _ensure_table(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS login_attempts (
        attempt_key TEXT PRIMARY KEY,
        window_started_at INTEGER NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        locked_until INTEGER NOT NULL DEFAULT 0
    )""")


def is_login_blocked(username: str, client_host: str | None, now: int | None = None) -> bool:
    current = int(time.time()) if now is None else int(now)
    with get_connection() as conn:
        _ensure_table(conn)
        row = conn.execute(
            "SELECT locked_until FROM login_attempts WHERE attempt_key = ?",
            (_key(username, client_host),),
        ).fetchone()
        conn.commit()
    return bool(row and int(row["locked_until"]) > current)


def record_login_failure(username: str, client_host: str | None, now: int | None = None) -> None:
    current = int(time.time()) if now is None else int(now)
    key = _key(username, client_host)
    with get_connection() as conn:
        _ensure_table(conn)
        conn.commit()
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT window_started_at, attempts FROM login_attempts WHERE attempt_key = ?",
            (key,),
        ).fetchone()
        if row is None or current - int(row["window_started_at"]) >= WINDOW_SECONDS:
            started, attempts = current, 1
        else:
            started, attempts = int(row["window_started_at"]), int(row["attempts"]) + 1
        locked_until = current + LOCKOUT_SECONDS if attempts >= MAX_ATTEMPTS else 0
        conn.execute(
            """INSERT INTO login_attempts (attempt_key, window_started_at, attempts, locked_until)
               VALUES (?, ?, ?, ?)
               ON CONFLICT(attempt_key) DO UPDATE SET
                 window_started_at=excluded.window_started_at,
                 attempts=excluded.attempts,
                 locked_until=excluded.locked_until""",
            (key, started, attempts, locked_until),
        )
        conn.commit()


def clear_login_failures(username: str, client_host: str | None) -> None:
    with get_connection() as conn:
        _ensure_table(conn)
        conn.execute("DELETE FROM login_attempts WHERE attempt_key = ?", (_key(username, client_host),))
        conn.commit()
