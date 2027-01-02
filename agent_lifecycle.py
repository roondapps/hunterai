"""Approval-gated agent task lifecycle for authorized HunterAI programs.

This module records plans and approvals only. It deliberately does not execute
scans or launch tools; execution remains a separate, scope-checked workflow.
"""
from __future__ import annotations

import json
from database import get_connection
from scope_policy import ScopePolicy

ALLOWED_TASK_TYPES = {
    "asset_inventory",
    "passive_recon",
    "security_assessment",
    "report_generation",
}


class AgentLifecycleError(ValueError):
    """Raised when a task or approval transition is invalid."""


def _actor(value: str) -> str:
    actor = (value or "local-operator").strip()
    if not actor or len(actor) > 120:
        raise AgentLifecycleError("Actor must contain 1 to 120 characters")
    return actor


def _audit(conn, actor: str, action: str, details: dict) -> None:
    conn.execute(
        "INSERT INTO audit_logs (actor, action, details) VALUES (?, ?, ?)",
        (actor, action, json.dumps(details, ensure_ascii=False, sort_keys=True)),
    )


def create_agent_task(program_id: int, task_type: str, actor: str = "local-operator") -> dict:
    """Create a pending task after re-validating authorization and scope."""
    if task_type not in ALLOWED_TASK_TYPES:
        raise AgentLifecycleError("Unsupported task type")
    actor = _actor(actor)

    with get_connection() as conn:
        program = conn.execute(
            "SELECT id, name, in_scope, out_scope, authorization_confirmed "
            "FROM programs WHERE id = ?", (program_id,)
        ).fetchone()
        if program is None:
            raise AgentLifecycleError("Program not found")
        if not program["authorization_confirmed"]:
            raise AgentLifecycleError("Program authorization is not confirmed")

        try:
            in_scope = json.loads(program["in_scope"])
            out_scope = json.loads(program["out_scope"])
        except (TypeError, json.JSONDecodeError):
            raise AgentLifecycleError("Program scope is invalid") from None
        policy = ScopePolicy.from_lists(in_scope, out_scope)
        if policy.invalid_entries or not policy.in_scope:
            raise AgentLifecycleError("Program scope is invalid; task blocked")

        cursor = conn.execute(
            "INSERT INTO agent_tasks (program_id, task_name, status) "
            "VALUES (?, ?, 'pending_approval')",
            (program_id, task_type),
        )
        task_id = cursor.lastrowid
        approval_cursor = conn.execute(
            "INSERT INTO approvals (agent_task_id, status) VALUES (?, 'pending')",
            (task_id,),
        )
        approval_id = approval_cursor.lastrowid
        _audit(conn, actor, "agent_task.created", {
            "task_id": task_id,
            "approval_id": approval_id,
            "program_id": program_id,
            "task_type": task_type,
            "status": "pending_approval",
        })
        conn.commit()

    return {
        "task_id": task_id,
        "approval_id": approval_id,
        "program_id": program_id,
        "task_type": task_type,
        "status": "pending_approval",
        "execution_started": False,
    }


def decide_approval(
    approval_id: int, decision: str, actor: str = "local-operator"
) -> dict:
    """Approve or reject a pending task; never execute it."""
    if decision not in {"approved", "rejected"}:
        raise AgentLifecycleError("Decision must be approved or rejected")
    actor = _actor(actor)

    with get_connection() as conn:
        # Serialize competing decisions and re-check the program's current
        # authorization boundary before accepting an approval.
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            """SELECT a.id, a.agent_task_id, a.status, t.program_id,
                      t.status AS task_status, p.authorization_confirmed,
                      p.in_scope, p.out_scope
               FROM approvals a
               JOIN agent_tasks t ON t.id = a.agent_task_id
               JOIN programs p ON p.id = t.program_id
               WHERE a.id = ?""",
            (approval_id,),
        ).fetchone()
        if row is None:
            raise AgentLifecycleError("Approval not found")
        if row["status"] != "pending" or row["task_status"] != "pending_approval":
            raise AgentLifecycleError("Approval has already been decided")
        if not row["authorization_confirmed"]:
            raise AgentLifecycleError("Program authorization is not confirmed")

        try:
            in_scope = json.loads(row["in_scope"])
            out_scope = json.loads(row["out_scope"])
        except (TypeError, json.JSONDecodeError):
            raise AgentLifecycleError("Program scope is invalid") from None
        policy = ScopePolicy.from_lists(in_scope, out_scope)
        if policy.invalid_entries or not policy.in_scope:
            raise AgentLifecycleError("Program scope is invalid; approval blocked")

        approval_update = conn.execute(
            "UPDATE approvals SET status = ?, approved_by = ?, "
            "approved_at = CURRENT_TIMESTAMP WHERE id = ? AND status = 'pending'",
            (decision, actor, approval_id),
        )
        task_update = conn.execute(
            "UPDATE agent_tasks SET status = ? "
            "WHERE id = ? AND status = 'pending_approval'",
            (decision, row["agent_task_id"]),
        )
        if approval_update.rowcount != 1 or task_update.rowcount != 1:
            raise AgentLifecycleError("Approval has already been decided")
        _audit(conn, actor, "agent_task.approval_decided", {
            "approval_id": approval_id,
            "task_id": row["agent_task_id"],
            "program_id": row["program_id"],
            "decision": decision,
            "execution_started": False,
        })
        conn.commit()

    return {
        "approval_id": approval_id,
        "task_id": row["agent_task_id"],
        "status": decision,
        "execution_started": False,
    }


def list_agent_tasks(program_id: int | None = None) -> list[dict]:
    with get_connection() as conn:
        if program_id is None:
            rows = conn.execute(
                "SELECT * FROM agent_tasks ORDER BY id DESC"
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM agent_tasks WHERE program_id = ? ORDER BY id DESC",
                (program_id,),
            ).fetchall()
    return [dict(row) for row in rows]


def list_approvals(status: str | None = None) -> list[dict]:
    if status is not None and status not in {"pending", "approved", "rejected"}:
        raise AgentLifecycleError("Invalid approval status")
    with get_connection() as conn:
        if status is None:
            rows = conn.execute(
                """SELECT a.*, t.program_id, t.task_name, t.status AS task_status
                   FROM approvals a JOIN agent_tasks t ON t.id = a.agent_task_id
                   ORDER BY a.id DESC"""
            ).fetchall()
        else:
            rows = conn.execute(
                """SELECT a.*, t.program_id, t.task_name, t.status AS task_status
                   FROM approvals a JOIN agent_tasks t ON t.id = a.agent_task_id
                   WHERE a.status = ? ORDER BY a.id DESC""",
                (status,),
            ).fetchall()
    return [dict(row) for row in rows]


def list_audit_logs(limit: int = 100) -> list[dict]:
    safe_limit = max(1, min(int(limit), 500))
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT id, actor, action, details, created_at FROM audit_logs "
            "ORDER BY id DESC LIMIT ?", (safe_limit,)
        ).fetchall()
    return [dict(row) for row in rows]
