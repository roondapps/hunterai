"""Validated endpoint telemetry ingestion and ransomware behavior correlation."""
from __future__ import annotations
import hashlib
import json
import ipaddress
import re
import statistics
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

def _incident(conn, event, event_id, rule_id, title, severity, confidence, summary, related_event_ids=None):
    related = list(dict.fromkeys([event_id] + list(related_event_ids or [])))[-100:]
    row = conn.execute(
        "SELECT id, event_count, related_event_ids FROM threat_incidents WHERE hostname=? AND rule_id=? AND status='open' ORDER BY id DESC LIMIT 1",
        (event["hostname"], rule_id),
    ).fetchone()
    if row:
        incident_id = row["id"]
        ids = json.loads(row["related_event_ids"] or "[]")
        added_count = len(set(related) - set(ids))
        ids = list(dict.fromkeys(ids + related))[-100:]
        conn.execute(
            "UPDATE threat_incidents SET event_count=event_count+?,last_seen=?,confidence=MAX(confidence,?),summary=?,related_event_ids=?,updated_at=CURRENT_TIMESTAMP WHERE id=?",
            (max(1, added_count), event["event_time"], confidence, summary, json.dumps(ids), incident_id),
        )
    else:
        cur = conn.execute(
            "INSERT INTO threat_incidents(rule_id,title,severity,confidence,hostname,platform,summary,event_count,status,first_seen,last_seen,related_event_ids) VALUES(?,?,?,?,?,?,?,?,'open',?,?,?)",
            (rule_id, title, severity, confidence, event["hostname"], event["platform"], summary,
             len(related), event["event_time"], event["event_time"], json.dumps(related)),
        )
        incident_id = cur.lastrowid
    return {"id": incident_id, "rule_id": rule_id, "severity": severity, "confidence": confidence, "title": title}


def _correlate_event(conn, event, event_id):
    alerts = []
    event_time = _timestamp(event["event_time"])
    host = event["hostname"]

    if event["event_type"] == "network_connection":
        remote_ip = event["details"].get("remote_ip")
        if remote_ip:
            try:
                destination = ipaddress.ip_address(remote_ip)
            except ValueError:
                destination = None
            if destination is not None and destination.is_global:
                since_beacon = (event_time - timedelta(minutes=15)).isoformat()
                rows = conn.execute(
                    "SELECT id,event_time,details_json FROM sensor_events WHERE hostname=? "
                    "AND event_type='network_connection' AND event_time BETWEEN ? AND ? "
                    "ORDER BY event_time DESC LIMIT 500",
                    (host, since_beacon, event["event_time"]),
                ).fetchall()
                matching = []
                for row in rows:
                    try:
                        row_details = json.loads(row["details_json"] or "{}")
                        if row_details.get("remote_ip") == remote_ip:
                            matching.append((row["id"], _timestamp(row["event_time"])))
                    except (TypeError, ValueError, json.JSONDecodeError):
                        continue
                matching.sort(key=lambda item: item[1])
                if len(matching) >= 6:
                    intervals = [(matching[i][1] - matching[i - 1][1]).total_seconds() for i in range(1, len(matching))]
                    average = statistics.mean(intervals) if intervals else 0
                    deviation = statistics.pstdev(intervals) if len(intervals) > 1 else 999
                    coefficient = deviation / average if average > 0 else 999
                    median_interval = statistics.median(intervals) if intervals else 0
                    if 30 <= median_interval <= 300 and coefficient <= 0.20:
                        alerts.append(_incident(
                            conn, event, event_id, "PERIODIC_PUBLIC_NETWORK_CONNECTION",
                            "Pola koneksi periodik ke IP publik", "medium", 0.68,
                            f"Terlihat {len(matching)} koneksi ke IP publik {remote_ip} dengan interval relatif teratur dalam 15 menit. Beaconing adalah salah satu kemungkinan; layanan normal juga dapat berkomunikasi secara periodik.",
                            related_event_ids=[item[0] for item in matching],
                        ))

    if event["event_type"] == "network_connection" and event["process_id"] is not None:
        since = (event_time - timedelta(seconds=120)).isoformat()
        prior = conn.execute(
            "SELECT id,process_name FROM sensor_events WHERE hostname=? AND event_type='process_start' "
            "AND process_id=? AND event_time BETWEEN ? AND ? ORDER BY event_time DESC LIMIT 1",
            (host, event["process_id"], since, event["event_time"]),
        ).fetchone()
        if prior and (not prior["process_name"] or not event["process_name"] or prior["process_name"] == event["process_name"]):
            alerts.append(_incident(
                conn, event, event_id, "PROCESS_START_NETWORK_ACTIVITY",
                "Proses baru melakukan koneksi jaringan", "low", 0.55,
                "Proses yang baru dimulai kemudian membuat koneksi jaringan dalam 120 detik. Perilaku ini umum pada aplikasi normal; tinjau hanya jika proses atau tujuannya tidak dikenal.",
                related_event_ids=[prior["id"]],
            ))

    if event["event_type"] in {"file_change", "backup_change", "security_control_change"}:
        since = (event_time - timedelta(minutes=5)).isoformat()
        rows = conn.execute(
            "SELECT id,event_type FROM sensor_events WHERE hostname=? AND event_time BETWEEN ? AND ? "
            "AND event_type IN ('file_change','backup_change','security_control_change') ORDER BY event_time DESC LIMIT 200",
            (host, since, event["event_time"]),
        ).fetchall()
        file_ids = [row["id"] for row in rows if row["event_type"] == "file_change"]
        protective_ids = [row["id"] for row in rows if row["event_type"] in {"backup_change", "security_control_change"}]
        if len(file_ids) >= 80 and protective_ids:
            alerts.append(_incident(
                conn, event, event_id, "RANSOMWARE_MULTI_SIGNAL",
                "Kombinasi perubahan file dan gangguan kontrol/backup", "critical", 0.94,
                f"Dalam 5 menit tercatat {len(file_ids)} perubahan file serta perubahan kontrol keamanan atau backup pada host yang sama. Ini sinyal korelasi berisiko tinggi, bukan konfirmasi ransomware.",
                related_event_ids=file_ids[:80] + protective_ids[:20],
            ))

    if event["event_type"] in {"identity_change", "security_control_change"}:
        since = (event_time - timedelta(minutes=10)).isoformat()
        rows = conn.execute(
            "SELECT id,event_type FROM sensor_events WHERE hostname=? AND event_time BETWEEN ? AND ? "
            "AND event_type IN ('identity_change','security_control_change') ORDER BY event_time DESC LIMIT 100",
            (host, since, event["event_time"]),
        ).fetchall()
        kinds = {row["event_type"] for row in rows}
        if {"identity_change", "security_control_change"}.issubset(kinds):
            alerts.append(_incident(
                conn, event, event_id, "IDENTITY_SECURITY_CHANGE_CHAIN",
                "Perubahan identitas dan kontrol keamanan berdekatan", "high", 0.86,
                "Perubahan database akun/grup dan konfigurasi keamanan teramati pada host yang sama dalam 10 menit. Pastikan perubahan telah disetujui.",
                related_event_ids=[row["id"] for row in rows],
            ))
    return alerts


_ALLOWED_INCIDENT_STATUSES = {"open", "investigating", "contained", "resolved", "false_positive"}


def update_threat_incident_status(incident_id: int, status: str, actor: str) -> dict:
    if status not in _ALLOWED_INCIDENT_STATUSES:
        raise SensorError("Unsupported incident status")
    with get_connection() as conn:
        row = conn.execute("SELECT id,status FROM threat_incidents WHERE id=?", (incident_id,)).fetchone()
        if row is None:
            raise SensorError("Incident not found")
        if row["status"] != status:
            conn.execute(
                "UPDATE threat_incidents SET status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?",
                (status, incident_id),
            )
            conn.execute(
                "INSERT INTO audit_logs(actor,action,details) VALUES(?,?,?)",
                (actor, "sensor.incident_status_changed", f"incident_id={incident_id}; from={row['status']}; to={status}"),
            )
        conn.commit()
        updated = conn.execute("SELECT * FROM threat_incidents WHERE id=?", (incident_id,)).fetchone()
        result = dict(updated)
        result["related_event_ids"] = json.loads(result["related_event_ids"] or "[]")
        return result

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
                "Perubahan file identitas sistem terdeteksi", "medium", 0.68,
                "Sensor melaporkan perubahan pada database akun atau grup sistem. Aktivitas administrasi yang sah juga dapat menghasilkan sinyal ini.",
            ))
        elif event["event_type"] == "backup_change":
            alerts.append(_incident(
                conn, event, event_id, "BACKUP_TAMPERING_SIGNAL",
                "Perubahan pada lokasi backup terdeteksi", "high", 0.72,
                "Sensor melaporkan penulisan atau perubahan atribut di lokasi backup terpantau. Ini dapat merupakan aktivitas backup normal; validasi konteksnya.",
            ))
        elif event["event_type"] == "security_control_change":
            alerts.append(_incident(
                conn, event, event_id, "SECURITY_CONTROL_CHANGE",
                "Perubahan kontrol keamanan terdeteksi", "medium", 0.70,
                "Sensor melaporkan perubahan konfigurasi keamanan perangkat. Pastikan perubahan sesuai jadwal dan persetujuan.",
            ))
        alerts.extend(_correlate_event(conn, event, event_id))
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
    allowed = {None, "all", "open", "investigating", "contained", "resolved", "false_positive"}
    if status not in allowed:
        raise SensorError("Unsupported incident status")
    with get_connection() as conn:
        if status in {None, "all"}:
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
