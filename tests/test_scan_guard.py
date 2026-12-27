import json
import sqlite3

import pytest

import scan_guard


@pytest.fixture
def db(monkeypatch):
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript("""
        CREATE TABLE programs (
            id INTEGER PRIMARY KEY,
            authorization_confirmed INTEGER NOT NULL,
            in_scope TEXT NOT NULL,
            out_scope TEXT NOT NULL
        );
        CREATE TABLE scan_jobs (
            id INTEGER PRIMARY KEY,
            program_id INTEGER NOT NULL,
            status TEXT NOT NULL
        );
        INSERT INTO programs VALUES (7, 1, '["example.com"]', '[]');
        INSERT INTO scan_jobs VALUES (11, 7, 'running');
    """)
    conn.commit()
    monkeypatch.setattr(scan_guard, "get_connection", lambda: conn)
    yield conn
    conn.close()


def test_worker_reloads_authorization_and_scope(db):
    policy = scan_guard.assert_scan_job_authorized(7, 11)
    assert policy.is_allowed_url("https://example.com")


def test_worker_blocks_revoked_authorization(db):
    db.execute("UPDATE programs SET authorization_confirmed = 0 WHERE id = 7")
    db.commit()
    with pytest.raises(scan_guard.ScanAuthorizationError, match="revoked"):
        scan_guard.assert_scan_job_authorized(7, 11)


def test_worker_blocks_invalid_scope(db):
    db.execute("UPDATE programs SET in_scope = ? WHERE id = 7", (json.dumps(["bad scope"]),))
    db.commit()
    with pytest.raises(scan_guard.ScanAuthorizationError, match="scope"):
        scan_guard.assert_scan_job_authorized(7, 11)


def test_worker_blocks_job_program_mismatch(db):
    with pytest.raises(scan_guard.ScanAuthorizationError, match="another program"):
        scan_guard.assert_scan_job_authorized(8, 11)


def test_worker_blocks_inactive_job(db):
    db.execute("UPDATE scan_jobs SET status = 'cancelled' WHERE id = 11")
    db.commit()
    with pytest.raises(scan_guard.ScanAuthorizationError, match="no longer active"):
        scan_guard.assert_scan_job_authorized(7, 11)
