import hashlib
import json
import sqlite3

import pytest

import finding_management as fm


@pytest.fixture
def db(monkeypatch):
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript("""
        CREATE TABLE programs (id INTEGER PRIMARY KEY, authorization_confirmed INTEGER NOT NULL);
        CREATE TABLE findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT, program_id INTEGER NOT NULL,
            scan_result_id INTEGER, title TEXT NOT NULL, severity TEXT,
            cvss_score REAL DEFAULT 0.0, description TEXT,
            verification_status TEXT DEFAULT 'unverified',
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE evidence (
            id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id INTEGER NOT NULL,
            evidence_type TEXT, content TEXT, content_sha256 TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id INTEGER NOT NULL,
            report_content TEXT, status TEXT DEFAULT 'draft',
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT DEFAULT 'system',
            action TEXT NOT NULL, details TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        INSERT INTO programs (id, authorization_confirmed) VALUES (1, 1), (2, 0);
    """)
    monkeypatch.setattr(fm, "get_connection", lambda: conn)
    yield conn
    conn.close()


def test_create_finding_requires_authorized_program(db):
    item = fm.create_finding(1, "Reflected input", "Unverified signal")
    assert item["verification_status"] == "unverified"
    with pytest.raises(fm.FindingManagementError, match="authorization"):
        fm.create_finding(2, "Blocked", "Not authorized")


def test_invalid_severity_is_rejected(db):
    with pytest.raises(fm.FindingManagementError, match="severity"):
        fm.create_finding(1, "Title", "Description", "extreme")


def test_verification_requires_explicit_human_action(db):
    item = fm.create_finding(1, "Finding", "Details")
    assert item["verification_status"] == "unverified"
    updated = fm.update_verification(item["id"], "confirmed", "reviewer")
    assert updated["verification_status"] == "confirmed"
    audit = db.execute("SELECT action FROM audit_logs ORDER BY id DESC LIMIT 1").fetchone()
    assert audit["action"] == "finding.verification_updated"


def test_evidence_and_report_are_persisted(db):
    item = fm.create_finding(1, "Finding", "Description")
    evidence = fm.add_evidence(item["id"], "request", "GET /safe-test")
    assert evidence["finding_id"] == item["id"]
    report = fm.create_report(item["id"])
    assert report["status"] == "draft"
    assert "GET /safe-test" in report["content"]
    assert "SHA-256:" in report["content"]
    assert "Integrity: verified" in report["content"]
    assert db.execute("SELECT COUNT(*) FROM reports").fetchone()[0] == 1


def test_evidence_sha256_is_stored_and_verified(db):
    item = fm.create_finding(1, "Finding", "Description")
    evidence = fm.add_evidence(item["id"], "request", "GET /authorized-test")
    expected = hashlib.sha256(b"GET /authorized-test").hexdigest()
    assert evidence["content_sha256"] == expected
    listed = fm.list_evidence(item["id"])
    assert listed[0]["integrity_status"] == "verified"


def test_evidence_integrity_mismatch_is_reported(db):
    item = fm.create_finding(1, "Finding", "Description")
    evidence = fm.add_evidence(item["id"], "log", "original evidence")
    db.execute("UPDATE evidence SET content=? WHERE id=?", ("altered evidence", evidence["id"]))
    listed = fm.list_evidence(item["id"])
    assert listed[0]["integrity_status"] == "mismatch"


def test_legacy_evidence_is_not_claimed_verified(db):
    item = fm.create_finding(1, "Finding", "Description")
    cursor = db.execute(
        "INSERT INTO evidence (finding_id, evidence_type, content) VALUES (?, ?, ?)",
        (item["id"], "log", "pre-migration evidence"),
    )
    listed = fm.list_evidence(item["id"])
    assert listed[0]["id"] == cursor.lastrowid
    assert listed[0]["integrity_status"] == "legacy_unverified"


def test_missing_finding_is_rejected(db):
    with pytest.raises(fm.FindingManagementError, match="not found"):
        fm.add_evidence(999, "log", "test")


def test_evidence_type_and_size_are_validated(db):
    item = fm.create_finding(1, "Finding", "Description")
    with pytest.raises(fm.FindingManagementError, match="evidence type"):
        fm.add_evidence(item["id"], "shell", "data")
    with pytest.raises(fm.FindingManagementError, match="too long"):
        fm.add_evidence(item["id"], "log", "x" * 20001)


def test_findings_can_be_filtered(db):
    fm.create_finding(1, "One", "Details")
    item = fm.create_finding(1, "Two", "Details")
    fm.update_verification(item["id"], "needs_review")
    assert len(fm.list_findings(1, "needs_review")) == 1
    assert len(fm.list_evidence(item["id"])) == 0



def test_delete_finding_removes_evidence_and_audits_metadata_only(db):
    item = fm.create_finding(1, "Finding", "Description")
    fm.add_evidence(item["id"], "log", "sensitive evidence body")
    fm.delete_finding(item["id"], "deleter")
    assert db.execute("SELECT COUNT(*) FROM findings WHERE id = ?", (item["id"],)).fetchone()[0] == 0
    assert db.execute("SELECT COUNT(*) FROM evidence WHERE finding_id = ?", (item["id"],)).fetchone()[0] == 0
    audit = db.execute("SELECT actor, action, details FROM audit_logs ORDER BY id DESC LIMIT 1").fetchone()
    assert audit["actor"] == "deleter"
    assert audit["action"] == "finding.deleted"
    assert "sensitive evidence body" not in audit["details"]


def test_delete_missing_finding_is_rejected(db):
    with pytest.raises(fm.FindingManagementError, match="not found"):
        fm.delete_finding(999, "deleter")


def test_update_verification_rejects_invalid_status_and_missing_finding(db):
    with pytest.raises(fm.FindingManagementError, match="Invalid"):
        fm.update_verification(1, "closed")
    with pytest.raises(fm.FindingManagementError, match="not found"):
        fm.update_verification(999, "confirmed")
