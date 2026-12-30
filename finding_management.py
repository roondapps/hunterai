"""Human-reviewed finding, evidence, and report lifecycle for HunterAI."""
from __future__ import annotations

import hashlib
import json
from database import get_connection

SEVERITIES = {"informational", "low", "medium", "high", "critical", "unverified"}
VERIFICATION_STATUSES = {"unverified", "needs_review", "confirmed", "false_positive"}
EVIDENCE_TYPES = {"screenshot", "request", "response", "log", "proof_of_concept", "other"}
MAX_TEXT = 20000


class FindingManagementError(ValueError):
    """Raised when finding, evidence, or report data is invalid."""


def _text(value: str, label: str, maximum: int = MAX_TEXT, required: bool = True) -> str:
    if not isinstance(value, str):
        raise FindingManagementError(f"{label} must be text")
    value = value.strip()
    if required and not value:
        raise FindingManagementError(f"{label} is required")
    if len(value) > maximum:
        raise FindingManagementError(f"{label} is too long")
    return value


def _actor(value: str) -> str:
    return _text(value or "local-operator", "Actor", 120)


def _audit(conn, actor: str, action: str, details: dict) -> None:
    conn.execute(
        "INSERT INTO audit_logs (actor, action, details) VALUES (?, ?, ?)",
        (actor, action, json.dumps(details, ensure_ascii=False, sort_keys=True)),
    )


def create_finding(
    program_id: int, title: str, description: str,
    severity: str = "unverified", actor: str = "local-operator",
) -> dict:
    title = _text(title, "Title", 200)
    description = _text(description, "Description")
    severity = (severity or "unverified").strip().lower()
    if severity not in SEVERITIES:
        raise FindingManagementError("Unsupported severity")
    actor = _actor(actor)
    with get_connection() as conn:
        program = conn.execute(
            "SELECT authorization_confirmed FROM programs WHERE id = ?", (program_id,)
        ).fetchone()
        if program is None:
            raise FindingManagementError("Program not found")
        if not program["authorization_confirmed"]:
            raise FindingManagementError("Program authorization is not confirmed")
        cursor = conn.execute(
            """INSERT INTO findings
               (program_id, title, severity, description, verification_status)
               VALUES (?, ?, ?, ?, 'unverified')""",
            (program_id, title, severity, description),
        )
        finding_id = cursor.lastrowid
        _audit(conn, actor, "finding.created", {"finding_id": finding_id, "program_id": program_id})
        row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        conn.commit()
    return dict(row)


def list_findings(program_id: int | None = None, status: str | None = None) -> list[dict]:
    if status is not None and status not in VERIFICATION_STATUSES:
        raise FindingManagementError("Invalid verification status")
    query = "SELECT * FROM findings"
    clauses, params = [], []
    if program_id is not None:
        clauses.append("program_id = ?")
        params.append(program_id)
    if status is not None:
        clauses.append("verification_status = ?")
        params.append(status)
    if clauses:
        query += " WHERE " + " AND ".join(clauses)
    query += " ORDER BY id DESC"
    with get_connection() as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(row) for row in rows]


def update_verification(
    finding_id: int, status: str, actor: str = "local-operator"
) -> dict:
    if status not in VERIFICATION_STATUSES:
        raise FindingManagementError("Invalid verification status")
    actor = _actor(actor)
    with get_connection() as conn:
        row = conn.execute("SELECT id, program_id FROM findings WHERE id = ?", (finding_id,)).fetchone()
        if row is None:
            raise FindingManagementError("Finding not found")
        conn.execute(
            "UPDATE findings SET verification_status = ? WHERE id = ?", (status, finding_id)
        )
        _audit(conn, actor, "finding.verification_updated", {
            "finding_id": finding_id, "program_id": row["program_id"], "status": status
        })
        updated = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        conn.commit()
    return dict(updated)


def add_evidence(
    finding_id: int, evidence_type: str, content: str,
    actor: str = "local-operator",
) -> dict:
    if evidence_type not in EVIDENCE_TYPES:
        raise FindingManagementError("Unsupported evidence type")
    content = _text(content, "Evidence content")
    actor = _actor(actor)
    with get_connection() as conn:
        finding = conn.execute(
            "SELECT id, program_id FROM findings WHERE id = ?", (finding_id,)
        ).fetchone()
        if finding is None:
            raise FindingManagementError("Finding not found")
        content_sha256 = hashlib.sha256(content.encode("utf-8")).hexdigest()
        cursor = conn.execute(
            "INSERT INTO evidence (finding_id, evidence_type, content, content_sha256) VALUES (?, ?, ?, ?)",
            (finding_id, evidence_type, content, content_sha256),
        )
        evidence_id = cursor.lastrowid
        _audit(conn, actor, "evidence.added", {
            "finding_id": finding_id, "evidence_id": evidence_id,
            "program_id": finding["program_id"], "evidence_type": evidence_type,
            "content_sha256": content_sha256
        })
        row = conn.execute("SELECT * FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
        conn.commit()
    return dict(row)


def list_evidence(finding_id: int) -> list[dict]:
    with get_connection() as conn:
        if conn.execute("SELECT id FROM findings WHERE id = ?", (finding_id,)).fetchone() is None:
            raise FindingManagementError("Finding not found")
        rows = conn.execute(
            "SELECT * FROM evidence WHERE finding_id = ? ORDER BY id ASC", (finding_id,)
        ).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        stored_digest = item.get("content_sha256")
        if not stored_digest:
            item["integrity_status"] = "legacy_unverified"
        else:
            actual_digest = hashlib.sha256((item.get("content") or "").encode("utf-8")).hexdigest()
            item["integrity_status"] = "verified" if stored_digest == actual_digest else "mismatch"
        result.append(item)
    return result


def create_report(finding_id: int, actor: str = "local-operator") -> dict:
    actor = _actor(actor)
    with get_connection() as conn:
        finding = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        if finding is None:
            raise FindingManagementError("Finding not found")
        evidences = conn.execute(
            "SELECT evidence_type, content, content_sha256 FROM evidence WHERE finding_id = ? ORDER BY id ASC",
            (finding_id,),
        ).fetchall()
        report = (
            "# Security Finding Report\n\n"
            f"## {finding['title']}\n\n"
            f"- **Severity:** {finding['severity']}\n"
            f"- **CVSS:** {finding['cvss_score']}\n"
            f"- **Verification:** {finding['verification_status']}\n"
            f"- **Finding ID:** {finding_id}\n\n"
            "## Description\n\n"
            f"{finding['description']}\n\n"
            "## Evidence\n\n"
        )
        if evidences:
            for item in evidences:
                digest = item["content_sha256"] or "legacy-unverified"
                actual = hashlib.sha256((item["content"] or "").encode("utf-8")).hexdigest()
                integrity = "verified" if item["content_sha256"] and digest == actual else ("mismatch" if item["content_sha256"] else "legacy-unverified")
                report += f"### {item['evidence_type']}\n\n- **SHA-256:** {digest}\n- **Integrity:** {integrity}\n\n~~~text\n{item['content']}\n~~~\n\n"
        else:
            report += "No evidence has been attached.\n\n"
        report += (
            "## Verification Notice\n\n"
            "Scanner and AI output are signals only. Validate impact and reproduce safely "
            "within written authorization before treating this finding as confirmed.\n"
        )
        cursor = conn.execute(
            "INSERT INTO reports (finding_id, report_content, status) VALUES (?, ?, 'draft')",
            (finding_id, report),
        )
        report_id = cursor.lastrowid
        _audit(conn, actor, "report.created", {"finding_id": finding_id, "report_id": report_id})
        conn.commit()
    return {"report_id": report_id, "finding_id": finding_id, "status": "draft", "content": report}



def delete_finding(finding_id: int, actor: str = "local-operator") -> None:
    """Delete a finding and its evidence atomically, retaining a metadata-only audit event."""
    actor = _actor(actor)
    with get_connection() as conn:
        finding = conn.execute(
            "SELECT id, program_id FROM findings WHERE id = ?", (finding_id,)
        ).fetchone()
        if finding is None:
            raise FindingManagementError("Finding not found")
        conn.execute("DELETE FROM evidence WHERE finding_id = ?", (finding_id,))
        conn.execute("DELETE FROM findings WHERE id = ?", (finding_id,))
        _audit(conn, actor, "finding.deleted", {
            "finding_id": finding_id, "program_id": finding["program_id"]
        })
        conn.commit()


def list_promoted_findings(source_type: str, report_id: int) -> dict[str, int]:
    if source_type not in {"apk", "code"}:
        raise FindingManagementError("Unsupported report source type")
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT item_index, finding_id FROM finding_sources WHERE source_type=? AND source_report_id=?",
            (source_type, report_id),
        ).fetchall()
    return {str(row["item_index"]): row["finding_id"] for row in rows}


def promote_report_signal(
    source_type: str, report_id: int, item_index: int, actor: str = "local-operator"
) -> dict:
    if source_type not in {"apk", "code"}:
        raise FindingManagementError("Unsupported report source type")
    if not isinstance(report_id, int) or report_id <= 0 or not isinstance(item_index, int) or item_index < 0:
        raise FindingManagementError("Invalid report or finding index")
    actor = _actor(actor)
    report_table = "apk_analysis_reports" if source_type == "apk" else "source_code_analysis_reports"

    with get_connection() as conn:
        existing = conn.execute(
            "SELECT finding_id FROM finding_sources WHERE source_type=? AND source_report_id=? AND item_index=?",
            (source_type, report_id, item_index),
        ).fetchone()
        if existing:
            row = conn.execute("SELECT * FROM findings WHERE id=?", (existing["finding_id"],)).fetchone()
            return {"duplicate": True, "finding": dict(row)}

        report_row = conn.execute(
            f"SELECT id,program_id,filename,sha256,report_json FROM {report_table} WHERE id=?",
            (report_id,),
        ).fetchone()
        if report_row is None:
            raise FindingManagementError("Analysis report not found")
        program = conn.execute(
            "SELECT authorization_confirmed FROM programs WHERE id=?",
            (report_row["program_id"],),
        ).fetchone()
        if program is None or not program["authorization_confirmed"]:
            raise FindingManagementError("Program authorization is not confirmed")

        report = json.loads(report_row["report_json"])
        report_findings = report.get("findings", [])
        if not isinstance(report_findings, list) or item_index >= len(report_findings):
            raise FindingManagementError("Static finding index is out of range")
        signal = report_findings[item_index]
        if not isinstance(signal, dict):
            raise FindingManagementError("Static finding record is invalid")

        title = _text(str(signal.get("title") or signal.get("rule_id") or "Static security signal"), "Title", 200)
        description = _text(str(signal.get("description") or "Static analysis signal requires human review."), "Description")
        remediation = str(signal.get("remediation") or "Review the code and apply an appropriate fix.")[:5000]
        description += "\n\nRecommended remediation: " + remediation
        description += "\n\nOrigin: HunterAI " + source_type.upper() + " static analysis report #" + str(report_id) + ". This signal is unverified and must not be treated as a confirmed vulnerability without human validation."
        severity = str(signal.get("severity") or "unverified").lower()
        if severity not in SEVERITIES:
            severity = "unverified"

        cursor = conn.execute(
            """INSERT INTO findings(program_id,scan_result_id,title,severity,description,verification_status)
               VALUES(?,NULL,?,?,?,'unverified')""",
            (report_row["program_id"], title, severity, description),
        )
        finding_id = cursor.lastrowid
        evidence_content = json.dumps({
            "source_type": source_type,
            "report_id": report_id,
            "filename": report_row["filename"],
            "sha256": report_row["sha256"],
            "item_index": item_index,
            "rule_id": signal.get("rule_id"),
            "confidence": signal.get("confidence"),
            "evidence": signal.get("evidence", {}),
            "remediation": remediation,
        }, ensure_ascii=False, sort_keys=True)
        evidence_cursor = conn.execute(
            "INSERT INTO evidence(finding_id,evidence_type,content) VALUES(?,?,?)",
            (finding_id, "other", evidence_content),
        )
        source_cursor = conn.execute(
            """INSERT OR IGNORE INTO finding_sources
               (finding_id,program_id,source_type,source_report_id,item_index)
               VALUES(?,?,?,?,?)""",
            (finding_id, report_row["program_id"], source_type, report_id, item_index),
        )
        if source_cursor.rowcount == 0:
            conn.execute("DELETE FROM evidence WHERE id=?", (evidence_cursor.lastrowid,))
            conn.execute("DELETE FROM findings WHERE id=?", (finding_id,))
            duplicate = conn.execute(
                "SELECT finding_id FROM finding_sources WHERE source_type=? AND source_report_id=? AND item_index=?",
                (source_type, report_id, item_index),
            ).fetchone()
            row = conn.execute("SELECT * FROM findings WHERE id=?", (duplicate["finding_id"],)).fetchone()
            conn.commit()
            return {"duplicate": True, "finding": dict(row)}

        _audit(conn, actor, "finding.promoted_from_static_report", {
            "finding_id": finding_id, "program_id": report_row["program_id"],
            "source_type": source_type, "source_report_id": report_id,
            "item_index": item_index, "evidence_id": evidence_cursor.lastrowid,
        })
        row = conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
        evidence_row = conn.execute("SELECT * FROM evidence WHERE id=?", (evidence_cursor.lastrowid,)).fetchone()
        conn.commit()
    return {"duplicate": False, "finding": dict(row), "evidence": dict(evidence_row)}
