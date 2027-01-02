import sqlite3

import pytest

from audit_integrity import append_audit_log, verify_audit_chain


@pytest.fixture
def db():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute("""
        CREATE TABLE audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor TEXT DEFAULT 'system',
            action TEXT NOT NULL,
            details TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            integrity_prev_hash TEXT,
            integrity_hash TEXT
        )
    """)
    yield conn
    conn.close()


def test_appended_audit_rows_form_a_verified_chain(db):
    first = append_audit_log(db, "admin", "user.created", '{"user_id":1}')
    second = append_audit_log(db, "admin", "user.disabled", '{"user_id":2}')
    result = verify_audit_chain(db)

    assert [first, second] == [1, 2]
    assert result["status"] == "verified"
    assert result["verified"] == 2
    assert result["mismatch"] == 0
    rows = db.execute("SELECT integrity_prev_hash, integrity_hash FROM audit_logs ORDER BY id").fetchall()
    assert rows[0]["integrity_prev_hash"] is None
    assert rows[1]["integrity_prev_hash"] == rows[0]["integrity_hash"]


def test_audit_content_tampering_is_detected(db):
    append_audit_log(db, "admin", "user.created", '{"user_id":1}')
    append_audit_log(db, "admin", "user.disabled", '{"user_id":2}')
    db.execute("UPDATE audit_logs SET details='forged' WHERE id=1")

    result = verify_audit_chain(db)
    assert result["status"] == "mismatch"
    assert result["mismatch"] == 2


def test_legacy_rows_are_not_misrepresented_as_verified(db):
    db.execute(
        "INSERT INTO audit_logs(actor,action,details) VALUES(?,?,?)",
        ("system", "legacy.event", "old record"),
    )
    append_audit_log(db, "admin", "new.event", "new record")

    result = verify_audit_chain(db)
    assert result["status"] == "legacy_unverified"
    assert result["legacy_unverified"] == 1
    assert result["verified"] == 1
    assert result["rows"][0]["integrity_status"] == "legacy_unverified"
    assert result["rows"][1]["integrity_status"] == "verified"


def test_deleted_middle_row_breaks_following_chain(db):
    append_audit_log(db, "admin", "one", "1")
    append_audit_log(db, "admin", "two", "2")
    append_audit_log(db, "admin", "three", "3")
    db.execute("DELETE FROM audit_logs WHERE id=2")

    result = verify_audit_chain(db)
    assert result["status"] == "mismatch"
    assert result["mismatch"] == 1
