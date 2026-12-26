"""Read-only, privacy-conscious operational diagnostics for administrators."""
from __future__ import annotations

from database import get_connection

_REQUIRED_TABLES = (
    "users",
    "user_sessions",
    "programs",
    "scan_jobs",
    "findings",
    "audit_logs",
)


class OperationalStatusError(RuntimeError):
    """Raised when operational diagnostics cannot be collected safely."""


def get_operational_status() -> dict:
    """Return database integrity and aggregate counts without exposing records."""
    try:
        with get_connection() as conn:
            integrity_rows = conn.execute("PRAGMA quick_check(1)").fetchall()
            integrity_values = [str(row[0]) for row in integrity_rows]
            table_rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
            available = {str(row[0]) for row in table_rows}
            missing = [name for name in _REQUIRED_TABLES if name not in available]

            counts = {}
            for table in _REQUIRED_TABLES:
                if table in available:
                    # Table names come only from the fixed allowlist above.
                    counts[table] = int(
                        conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                    )

            auth_events_24h = 0
            if "audit_logs" in available:
                auth_events_24h = int(conn.execute(
                    """
                    SELECT COUNT(*) FROM audit_logs
                    WHERE action IN ('auth.login_failed', 'auth.login_succeeded')
                      AND created_at >= datetime('now', '-1 day')
                    """
                ).fetchone()[0])

        integrity_ok = integrity_values == ["ok"]
        schema_ok = not missing
        return {
            "status": "healthy" if integrity_ok and schema_ok else "degraded",
            "database": {
                "integrity": "ok" if integrity_ok else "failed",
                "schema": "complete" if schema_ok else "incomplete",
                "missing_tables": missing,
            },
            "records": counts,
            "authentication": {"login_events_last_24h": auth_events_24h},
        }
    except Exception:
        # Do not return paths, SQL, driver errors, or stored data to API clients.
        raise OperationalStatusError("Operational diagnostics unavailable") from None
