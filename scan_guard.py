"""Execution-time authorization checks for queued scan jobs."""
from __future__ import annotations

import json

from database import get_connection
from scope_policy import ScopePolicy


class ScanAuthorizationError(ValueError):
    """Raised when a scan no longer has a valid authorization boundary."""


def assert_scan_job_authorized(program_id: int, scan_job_id: int) -> ScopePolicy:
    """Re-read persisted authorization and scope immediately before active work."""
    with get_connection() as conn:
        job = conn.execute(
            "SELECT program_id, status FROM scan_jobs WHERE id = ?", (scan_job_id,)
        ).fetchone()
        if job is None or job["program_id"] != program_id:
            raise ScanAuthorizationError("Scan job is missing or belongs to another program")
        if job["status"] not in {"running", "pending"}:
            raise ScanAuthorizationError("Scan job is no longer active")

        program = conn.execute(
            "SELECT authorization_confirmed, in_scope, out_scope "
            "FROM programs WHERE id = ?", (program_id,)
        ).fetchone()
        if program is None:
            raise ScanAuthorizationError("Program no longer exists")
        if not program["authorization_confirmed"]:
            raise ScanAuthorizationError("Program authorization was revoked")

        try:
            policy = ScopePolicy.from_lists(
                json.loads(program["in_scope"]), json.loads(program["out_scope"])
            )
        except (TypeError, ValueError):
            raise ScanAuthorizationError("Program scope is invalid") from None
        if policy.invalid_entries or not policy.in_scope:
            raise ScanAuthorizationError("Program scope is invalid; scan blocked")
        return policy
