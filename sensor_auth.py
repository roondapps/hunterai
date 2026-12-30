"""Per-endpoint bearer credentials for enrolled telemetry collectors."""
from __future__ import annotations

import hashlib
import re
import secrets
from database import get_connection

_IDENT = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_PLATFORMS = {"windows", "linux", "android", "macos"}

class SensorCredentialError(ValueError):
    pass

def _validate(sensor_id: str, hostname: str, platform: str) -> None:
    if not isinstance(sensor_id, str) or not _IDENT.fullmatch(sensor_id):
        raise SensorCredentialError("sensor_id must be a safe identifier (1-128 characters)")
    if not isinstance(hostname, str) or not _IDENT.fullmatch(hostname):
        raise SensorCredentialError("hostname must be a safe identifier (1-128 characters)")
    if platform not in _PLATFORMS:
        raise SensorCredentialError("Unsupported sensor platform")

def create_sensor_credential(sensor_id: str, hostname: str, platform: str, actor: str) -> dict:
    _validate(sensor_id, hostname, platform)
    token = secrets.token_urlsafe(48)
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with get_connection() as conn:
        existing = conn.execute(
            "SELECT revoked_at FROM sensor_credentials WHERE sensor_id=?", (sensor_id,)
        ).fetchone()
        if existing and existing["revoked_at"] is None:
            raise SensorCredentialError("sensor_id already has an active credential")
        if existing:
            conn.execute(
                "UPDATE sensor_credentials SET platform=?,hostname=?,token_hash=?,created_by=?,created_at=CURRENT_TIMESTAMP,last_seen_at=NULL,revoked_at=NULL WHERE sensor_id=?",
                (platform, hostname, digest, actor, sensor_id),
            )
        else:
            conn.execute(
                "INSERT INTO sensor_credentials(sensor_id,platform,hostname,token_hash,created_by) VALUES(?,?,?,?,?)",
                (sensor_id, platform, hostname, digest, actor),
            )
        conn.execute(
            "INSERT INTO audit_logs(actor,action,details) VALUES(?,?,?)",
            (actor, "sensor.credential_created", f"sensor_id={sensor_id}; platform={platform}; hostname={hostname}"),
        )
        conn.commit()
    # The plaintext token is returned exactly once and is never stored.
    return {"sensor_id": sensor_id, "platform": platform, "hostname": hostname, "token": token}

def authenticate_sensor_token(token: str) -> dict | None:
    if not isinstance(token, str) or not 32 <= len(token) <= 256:
        return None
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with get_connection() as conn:
        row = conn.execute(
            "SELECT sensor_id,platform,hostname FROM sensor_credentials WHERE token_hash=? AND revoked_at IS NULL",
            (digest,),
        ).fetchone()
        if row is None:
            return None
        conn.execute(
            "UPDATE sensor_credentials SET last_seen_at=CURRENT_TIMESTAMP WHERE sensor_id=? AND revoked_at IS NULL",
            (row["sensor_id"],),
        )
        conn.commit()
        return dict(row)

def revoke_sensor_credential(sensor_id: str, actor: str) -> bool:
    with get_connection() as conn:
        cur = conn.execute(
            "UPDATE sensor_credentials SET revoked_at=CURRENT_TIMESTAMP WHERE sensor_id=? AND revoked_at IS NULL",
            (sensor_id,),
        )
        if cur.rowcount:
            conn.execute(
                "INSERT INTO audit_logs(actor,action,details) VALUES(?,?,?)",
                (actor, "sensor.credential_revoked", f"sensor_id={sensor_id}"),
            )
        conn.commit()
        return cur.rowcount == 1

def list_sensor_credentials() -> list[dict]:
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT sensor_id,platform,hostname,created_by,created_at,last_seen_at,revoked_at "
            "FROM sensor_credentials ORDER BY created_at DESC"
        ).fetchall()
    return [dict(row) for row in rows]
