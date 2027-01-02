"""Tamper-evident hash chain for newly appended audit log entries.

Legacy rows remain unverified. SHA-256 detects accidental or partial tampering;
it is not a signature and cannot protect against an attacker who can rewrite
the database and recompute the complete chain.
"""
from __future__ import annotations

import hashlib
import json

from database import get_connection


def _canonical_payload(row_id: int, actor: str, action: str, details: str | None,
                       created_at: str, previous_hash: str | None) -> bytes:
    return json.dumps({
        "id": row_id,
        "actor": actor,
        "action": action,
        "details": details,
        "created_at": created_at,
        "previous_hash": previous_hash,
    }, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _digest(row_id: int, actor: str, action: str, details: str | None,
            created_at: str, previous_hash: str | None) -> str:
    return hashlib.sha256(_canonical_payload(
        row_id, actor, action, details, created_at, previous_hash
    )).hexdigest()


def append_audit_log(conn, actor: str, action: str, details: str | None = None) -> int:
    """Append one audit event and calculate its hash in the same transaction."""
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(audit_logs)")}
    if not {"integrity_prev_hash", "integrity_hash"}.issubset(columns):
        # Compatibility for isolated legacy test fixtures; production schema is migrated.
        cur = conn.execute(
            "INSERT INTO audit_logs(actor, action, details) VALUES(?,?,?)",
            (actor, action, details),
        )
        return cur.lastrowid

    previous = conn.execute(
        "SELECT integrity_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
    ).fetchone()
    previous_hash = previous["integrity_hash"] if previous and previous["integrity_hash"] else None
    cur = conn.execute(
        "INSERT INTO audit_logs(actor, action, details, integrity_prev_hash, integrity_hash) "
        "VALUES(?,?,?,?,NULL)",
        (actor, action, details, previous_hash),
    )
    row_id = cur.lastrowid
    row = conn.execute(
        "SELECT actor, action, details, created_at FROM audit_logs WHERE id=?", (row_id,)
    ).fetchone()
    digest = _digest(row_id, row["actor"], row["action"], row["details"],
                     row["created_at"], previous_hash)
    conn.execute("UPDATE audit_logs SET integrity_hash=? WHERE id=?", (digest, row_id))
    return row_id


def verify_audit_chain(conn) -> dict:
    """Verify all rows in order and return counts plus per-row status."""
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(audit_logs)")}
    if not {"integrity_prev_hash", "integrity_hash"}.issubset(columns):
        rows = conn.execute(
            "SELECT id, actor, action, details, created_at FROM audit_logs ORDER BY id"
        ).fetchall()
        return {"status": "legacy_unverified", "total": len(rows),
                "verified": 0, "mismatch": 0, "legacy_unverified": len(rows), "rows": []}

    rows = conn.execute(
        "SELECT id, actor, action, details, created_at, integrity_prev_hash, integrity_hash "
        "FROM audit_logs ORDER BY id"
    ).fetchall()
    expected_previous = None
    result = []
    verified = mismatch = legacy = 0
    chain_broken = False
    for row in rows:
        item = dict(row)
        stored_hash = item.get("integrity_hash")
        if not stored_hash:
            status = "legacy_unverified"
            legacy += 1
            expected_previous = None
            chain_broken = False
        else:
            expected = _digest(item["id"], item["actor"] or "", item["action"],
                               item["details"], item["created_at"],
                               item.get("integrity_prev_hash"))
            links = item.get("integrity_prev_hash") == expected_previous
            if not links or stored_hash != expected or chain_broken:
                status = "mismatch"
                mismatch += 1
                chain_broken = True
            else:
                status = "verified"
                verified += 1
            expected_previous = stored_hash
        result.append({"id": item["id"], "integrity_status": status,
                       "integrity_hash": stored_hash,
                       "integrity_prev_hash": item.get("integrity_prev_hash")})
    status = "mismatch" if mismatch else "legacy_unverified" if legacy else "verified"
    return {"status": status, "total": len(rows), "verified": verified,
            "mismatch": mismatch, "legacy_unverified": legacy, "rows": result}
