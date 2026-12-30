"""Validated endpoint telemetry ingestion and ransomware behavior correlation."""
from __future__ import annotations
import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any
from database import get_connection

_ALLOWED_TYPES = {"process_start", "file_change", "network_connection", "security_control_change", "backup_change", "identity_change"}
_ALLOWED_PLATFORMS = {"windows", "linux", "android", "macos", "unknown"}
_IDENT = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")

class SensorError(ValueError):
    pass

def _text(value: Any, limit: int, name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise SensorError(f"{name} must be a string")
    value = value.strip()
    if len(value) > limit or any(ord(c) < 32 for c in value):
        raise SensorError(f"{name} is invalid or too long")
    return value or None

def _timestamp(value: str) -> datetime:
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if result.tzinfo is None:
            raise ValueError
        result = result.astimezone(timezone.utc)
    except (TypeError, ValueError, AttributeError) as exc:
        raise SensorError("event_time must be ISO-8601 with timezone") from exc
    if result > datetime.now(timezone.utc) + timedelta(minutes=5):
        raise SensorError("event_time is too far in the future")
    return result

def normalize_event(payload: dict[str, Any]) -> dict[str, Any]:
    event_type = payload.get("event_type")
    platform = payload.get("platform", "unknown")
    hostname = _text(payload.get("hostname"), 128, "hostname")
    sensor_id = _text(payload.get("sensor_id"), 128, "sensor_id")
    if event_type not in _ALLOWED_TYPES:
        raise SensorError("Unsupported event_type")
    if platform not in _ALLOWED_PLATFORMS:
        raise SensorError("Unsupported platform")
    if not hostname or not _IDENT.fullmatch(hostname):
        raise SensorError("hostname is required and must be a safe identifier")
    if not sensor_id or not _IDENT.fullmatch(sensor_id):
        raise SensorError("sensor_id is required and must be a safe identifier")
    event_time = _timestamp(payload.get("event_time"))
    details = payload.get("details") or {}
    if not isinstance(details, dict):
        raise SensorError("details must be an object")
    allowed = {"file_extension", "file_path", "process_path", "parent_process", "remote_domain", "remote_ip", "sha256", "source_event_id", "source_channel", "source_event_code"}
    if not set(details).issubset(allowed):
        raise SensorError("details contains unsupported fields")
    clean = {}
    for key in allowed:
        if key in details:
            clean[key] = _text(details[key], 1024 if key.endswith("path") else 255, f"details.{key}")
    process_id = payload.get("process_id")
    if process_id is not None and (not isinstance(process_id, int) or process_id < 0):
        raise SensorError("process_id must be a non-negative integer")
    normalized = {
        "event_type": event_type, "platform": platform, "hostname": hostname,
        "sensor_id": sensor_id, "event_time": event_time.isoformat(),
        "process_name": _text(payload.get("process_name"), 255, "process_name"),
        "process_id": process_id, "details": clean,
    }
    canonical = json.dumps(normalized, sort_keys=True, separators=(",", ":"))
    normalized["fingerprint"] = hashlib.sha256(canonical.encode()).hexdigest()
    return normalized

def _incident(conn, event, event_id, rule_id, title, severity, confidence, summary):
    row = conn.execute(
        "SELECT id, related_event_ids FROM threat_incidents WHERE hostname=? AND rule_id=? AND status='open' ORDER BY id DESC LIMIT 1",
        (event["hostname"], rule_id),
    ).fetchone()
    if row:
        incident_id = row["id"]
        ids = json.loads(row["related_event_ids"] or "[]")
        if event_id not in ids:
            ids = (ids + [event_id])[-100:]
        conn.execute(
            "UPDATE threat_incidents SET event_count=event_count+1,last_seen=?,confidence=MAX(confidence,?),summary=?,related_event_ids=?,updated_at=CURRENT_TIMESTAMP WHERE id=?",
            (event["event_time"], confidence, summary, json.dumps(ids), incident_id),
        )
    else:
        cur = conn.execute(
            "INSERT INTO threat_incidents(rule_id,title,severity,confidence,hostname,platform,summary,event_count,status,first_seen,last_seen,related_event_ids) VALUES(?,?,?,?,?,?,?,1,'open',?,?,?)",
            (rule_id, title, severity, confidence, event["hostname"], event["platform"], summary,
             event["event_time"], event["event_time"], json.dumps([event_id])),
        )
        incident_id = cur.lastrowid
    return {"id": incident_id, "rule_id": rule_id, "severity": severity, "confidence": confidence, "title": title}

def ingest_sensor_event(payload: dict[str, Any], actor: str) -> dict:
    event = normalize_event(payload)
    details_json = json.dumps(event["details"], sort_keys=True, separators=(",", ":"))
    with get_connection() as conn:
        existing = conn.execute("SELECT id FROM sensor_events WHERE fingerprint=?", (event["fingerprint"],)).fetchone()
        if existing:
            return {"event_id": existing["id"], "duplicate": True, "alerts": []}
        cur = conn.execute(
            "INSERT INTO sensor_events(fingerprint,sensor_id,platform,hostname,event_type,event_time,process_name,process_id,details_json,received_by) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (event["fingerprint"], event["sensor_id"], event["platform"], event["hostname"],
             event["event_type"], event["event_time"], event["process_name"], event["process_id"], details_json, actor),
        )
        event_id = cur.lastrowid
        alerts = []
        if event["event_type"] == "file_change":
            since = (_timestamp(event["event_time"]) - timedelta(seconds=60)).isoformat()
            count = conn.execute(
                "SELECT COUNT(*) FROM sensor_events WHERE hostname=? AND event_type='file_change' AND event_time BETWEEN ? AND ?",
                (event["hostname"], since, event["event_time"]),
            ).fetchone()[0]
            if count >= 80:
                alerts.append(_incident(
                    conn, event, event_id, "RANSOMWARE_FILE_CHANGE_BURST",
                    "Lonjakan perubahan file tidak normal", "high", 0.82,
                    f"{count} perubahan file dalam 60 detik. Ini sinyal perilaku, bukan konfirmasi ransomware.",
                ))
        elif event["event_type"] == "identity_change":
            alerts.append(_incident(
                conn, event, event_id, "LINUX_IDENTITY_FILE_CHANGE",
                "Perubahan file identitas sistem terdeteksi", "high", 0.88,
                "Sensor melaporkan perubahan pada database akun atau grup sistem. Validasi apakah perubahan dilakukan oleh administrator yang sah.",
            ))
        elif event["event_type"] == "backup_change":
            alerts.append(_incident(
                conn, event, event_id, "BACKUP_TAMPERING_SIGNAL",
                "Perubahan atau gangguan backup terdeteksi", "critical", 0.90,
                "Sensor melaporkan perubahan pada mekanisme atau lokasi backup; validasi aktivitas pemeliharaan yang sah.",
            ))
        elif event["event_type"] == "security_control_change":
            alerts.append(_incident(
                conn, event, event_id, "SECURITY_CONTROL_CHANGE",
                "Perubahan kontrol keamanan terdeteksi", "high", 0.86,
                "Sensor melaporkan perubahan pada kontrol keamanan perangkat.",
            ))
        conn.execute(
            "INSERT INTO audit_logs(actor,action,details) VALUES(?,?,?)",
            (actor, "sensor.event_ingested", f"event_id={event_id}; sensor_id={event['sensor_id']}; platform={event['platform']}; type={event['event_type']}"),
        )
        conn.commit()
        return {"event_id": event_id, "duplicate": False, "alerts": alerts}

def list_sensor_events(limit: int = 100) -> list[dict]:
    limit = max(1, min(int(limit), 500))
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT id,sensor_id,platform,hostname,event_type,event_time,process_name,process_id,details_json,received_by,received_at FROM sensor_events ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [{**dict(row), "details": json.loads(row["details_json"] or "{}")} for row in rows]

def list_threat_incidents(status: str | None = "open", limit: int = 100) -> list[dict]:
    limit = max(1, min(int(limit), 500))
    allowed = {None, "open", "investigating", "contained", "resolved", "false_positive"}
    if status not in allowed:
        raise SensorError("Unsupported incident status")
    with get_connection() as conn:
        if status is None:
            rows = conn.execute("SELECT * FROM threat_incidents ORDER BY last_seen DESC LIMIT ?", (limit,)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM threat_incidents WHERE status=? ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,last_seen DESC LIMIT ?", (status, limit)).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["related_event_ids"] = json.loads(item["related_event_ids"] or "[]")
        result.append(item)
    return result

def sensor_summary() -> dict:
    with get_connection() as conn:
        total = conn.execute("SELECT COUNT(*) FROM sensor_events").fetchone()[0]
        active = conn.execute("SELECT COUNT(DISTINCT sensor_id) FROM sensor_events WHERE received_at >= datetime('now','-24 hours')").fetchone()[0]
        rows = conn.execute("SELECT severity,COUNT(*) AS total FROM threat_incidents WHERE status='open' GROUP BY severity").fetchall()
    counts = {row["severity"]: row["total"] for row in rows}
    return {"total_events": total, "active_sensors_24h": active, "open_incidents": sum(counts.values()),
            "critical": counts.get("critical", 0), "high": counts.get("high", 0), "medium": counts.get("medium", 0)}
