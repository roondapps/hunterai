import json
import sqlite3

import pytest

import agent_lifecycle


@pytest.fixture
def db(monkeypatch):
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript("""
        CREATE TABLE programs (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            in_scope TEXT NOT NULL,
            out_scope TEXT NOT NULL,
            authorization_confirmed INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE agent_tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            program_id INTEGER NOT NULL,
            task_name TEXT NOT NULL,
            status TEXT DEFAULT 'pending',
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(program_id) REFERENCES programs(id) ON DELETE CASCADE
        );
        CREATE TABLE approvals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            agent_task_id INTEGER NOT NULL,
            status TEXT DEFAULT 'pending',
            approved_by TEXT,
            approved_at DATETIME,
            FOREIGN KEY(agent_task_id) REFERENCES agent_tasks(id) ON DELETE CASCADE
        );
        CREATE TABLE audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor TEXT DEFAULT 'system',
            action TEXT NOT NULL,
            details TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
    """)
    conn.execute(
        "INSERT INTO programs (id, name, in_scope, out_scope, authorization_confirmed) VALUES (1, 'Lab', ?, ?, 1)",
        (json.dumps(["example.com"]), json.dumps([])),
    )
    conn.commit()
    monkeypatch.setattr(agent_lifecycle, "get_connection", lambda: conn)
    yield conn
    conn.close()


def test_task_requires_approval_and_records_audit(db):
    result = agent_lifecycle.create_agent_task(1, "passive_recon", "tester")
    assert result["status"] == "pending_approval"
    assert result["execution_started"] is False
    assert db.execute("SELECT status FROM approvals").fetchone()[0] == "pending"
    assert db.execute("SELECT action FROM audit_logs").fetchone()[0] == "agent_task.created"


def test_unapproved_program_is_blocked(db):
    db.execute("UPDATE programs SET authorization_confirmed = 0 WHERE id = 1")
    db.commit()
    with pytest.raises(agent_lifecycle.AgentLifecycleError, match="authorization"):
        agent_lifecycle.create_agent_task(1, "passive_recon")


def test_invalid_scope_fails_closed(db):
    db.execute("UPDATE programs SET in_scope = ? WHERE id = 1", (json.dumps(["bad scope"]),))
    db.commit()
    with pytest.raises(agent_lifecycle.AgentLifecycleError, match="scope"):
        agent_lifecycle.create_agent_task(1, "passive_recon")


def test_unsupported_task_type_is_rejected(db):
    with pytest.raises(agent_lifecycle.AgentLifecycleError, match="Unsupported"):
        agent_lifecycle.create_agent_task(1, "arbitrary_command")


def test_approval_decision_is_single_use(db):
    task = agent_lifecycle.create_agent_task(1, "report_generation")
    result = agent_lifecycle.decide_approval(task["approval_id"], "approved", "reviewer")
    assert result["status"] == "approved"
    assert result["execution_started"] is False
    with pytest.raises(agent_lifecycle.AgentLifecycleError, match="already"):
        agent_lifecycle.decide_approval(task["approval_id"], "rejected", "reviewer")
    assert db.execute("SELECT status FROM agent_tasks").fetchone()[0] == "approved"


def test_rejection_updates_task_and_audit(db):
    task = agent_lifecycle.create_agent_task(1, "asset_inventory")
    result = agent_lifecycle.decide_approval(task["approval_id"], "rejected", "reviewer")
    assert result["status"] == "rejected"
    assert db.execute("SELECT status FROM agent_tasks").fetchone()[0] == "rejected"
    assert db.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0] == 2


def test_approval_is_blocked_if_program_authorization_was_revoked(db):
    task = agent_lifecycle.create_agent_task(1, "passive_recon")
    db.execute("UPDATE programs SET authorization_confirmed = 0 WHERE id = 1")
    db.commit()

    with pytest.raises(agent_lifecycle.AgentLifecycleError, match="authorization"):
        agent_lifecycle.decide_approval(task["approval_id"], "approved", "reviewer")

    assert db.execute("SELECT status FROM approvals").fetchone()[0] == "pending"
    assert db.execute("SELECT status FROM agent_tasks").fetchone()[0] == "pending_approval"


def test_approval_is_blocked_if_program_scope_became_invalid(db):
    task = agent_lifecycle.create_agent_task(1, "passive_recon")
    db.execute("UPDATE programs SET in_scope = ? WHERE id = 1", (json.dumps(["bad scope"]),))
    db.commit()

    with pytest.raises(agent_lifecycle.AgentLifecycleError, match="scope"):
        agent_lifecycle.decide_approval(task["approval_id"], "approved", "reviewer")

    assert db.execute("SELECT status FROM approvals").fetchone()[0] == "pending"


def test_approval_is_blocked_if_task_is_no_longer_pending(db):
    task = agent_lifecycle.create_agent_task(1, "report_generation")
    db.execute("UPDATE agent_tasks SET status = 'rejected' WHERE id = ?", (task["task_id"],))
    db.commit()

    with pytest.raises(agent_lifecycle.AgentLifecycleError, match="already"):
        agent_lifecycle.decide_approval(task["approval_id"], "approved", "reviewer")

    assert db.execute("SELECT status FROM approvals").fetchone()[0] == "pending"


def test_audit_limit_is_bounded(db):
    for _ in range(4):
        agent_lifecycle.create_agent_task(1, "report_generation")
    assert len(agent_lifecycle.list_audit_logs(2)) == 2
