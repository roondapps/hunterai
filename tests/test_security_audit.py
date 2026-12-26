import json
import sqlite3

import pytest

import security_audit


@pytest.fixture
def audit_db(monkeypatch):
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute("""
        CREATE TABLE audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor TEXT DEFAULT 'system',
            action TEXT NOT NULL,
            details TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)
    monkeypatch.setattr(security_audit, "get_connection", lambda: conn)
    yield conn
    conn.close()


def test_auth_event_stores_only_pseudonymous_identifiers(audit_db):
    security_audit.record_auth_event(
        "auth.login_failed", "Alice-Private", "203.0.113.42"
    )

    row = audit_db.execute(
        "SELECT actor, action, details FROM audit_logs"
    ).fetchone()
    details = json.loads(row["details"])

    assert row["actor"] == "system"
    assert row["action"] == "auth.login_failed"
    assert details["username_fingerprint"]
    assert details["client_fingerprint"]
    assert "Alice-Private" not in row["details"]
    assert "203.0.113.42" not in row["details"]


def test_auth_event_rejects_unrecognized_event(audit_db):
    with pytest.raises(ValueError, match="Unsupported"):
        security_audit.record_auth_event(
            "auth.password_dumped", "alice", "127.0.0.1"
        )

    assert audit_db.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0] == 0
