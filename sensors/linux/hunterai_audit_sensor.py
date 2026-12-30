#!/usr/bin/env python3
"""HunterAI Linux auditd collector. Metadata only; no command lines or file contents."""
from __future__ import annotations

import json
import ipaddress
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

POLL_SECONDS = 15
MAX_SPOOL_EVENTS = 20000
KEY_TO_TYPE = {
    "hunterai_exec": "process_start",
    "hunterai_net": "network_connection",
    "hunterai_identity": "identity_change",
    "hunterai_security": "security_control_change",
    "hunterai_backup": "backup_change",
}
AUDIT_ID = re.compile(r"msg=audit\((\d+(?:\.\d+)?):(\d+)\)")
FIELD_CACHE: dict[str, re.Pattern[str]] = {}

class CollectorError(RuntimeError):
    pass

def required_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise CollectorError(f"Missing required environment variable: {name}")
    return value

def field_value(line: str, name: str) -> str | None:
    pattern = FIELD_CACHE.get(name)
    if pattern is None:
        pattern = re.compile(r'(?:^|\s)' + re.escape(name) + r'=(?:"((?:\\.|[^"])*)"|(\S+))')
        FIELD_CACHE[name] = pattern
    match = pattern.search(line)
    if not match:
        return None
    return (match.group(1) if match.group(1) is not None else match.group(2)).replace(r'\"', '"').replace(r'\\', '\\')

def parse_sockaddr(value: str | None) -> str | None:
    if not value or not re.fullmatch(r"[0-9A-Fa-f]+", value) or len(value) % 2:
        return None
    try:
        raw = bytes.fromhex(value)
        if len(raw) < 8:
            return None
        family = int.from_bytes(raw[:2], byteorder=sys.byteorder)
        if family == 2 and len(raw) >= 8:  # AF_INET
            return str(ipaddress.ip_address(raw[4:8]))
        if family == 10 and len(raw) >= 24:  # AF_INET6
            return str(ipaddress.ip_address(raw[8:24]))
    except (ValueError, OverflowError):
        return None
    return None


def parse_event(block: str, hostname: str, sensor_id: str) -> dict[str, Any] | None:
    lines = [line.strip() for line in block.splitlines() if line.strip()]
    if not lines:
        return None
    event_match = next((AUDIT_ID.search(line) for line in lines if AUDIT_ID.search(line)), None)
    if not event_match:
        return None
    key = None
    for line in lines:
        candidate = field_value(line, "key")
        if candidate in KEY_TO_TYPE:
            key = candidate
            break
    if key is None:
        return None

    event_type = KEY_TO_TYPE[key]
    syscall_line = next((line for line in lines if "type=SYSCALL " in line), "")
    if event_type in {"process_start", "network_connection"}:
        if not syscall_line or field_value(syscall_line, "success") != "yes":
            return None

    epoch = float(event_match.group(1))
    event_time = datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="milliseconds")
    serial = event_match.group(2)
    comm = field_value(syscall_line, "comm")
    executable = field_value(syscall_line, "exe")
    pid_text = field_value(syscall_line, "pid")
    pid = None
    if pid_text and pid_text.isdigit():
        pid = int(pid_text)
    process_name = (comm or (Path(executable).name if executable else None))
    if process_name:
        process_name = process_name[:255]

    details: dict[str, str] = {
        "source_event_id": f"auditd:{event_match.group(1)}:{serial}",
        "source_channel": "linux-auditd",
        "source_event_code": key,
    }
    if executable:
        details["process_path"] = executable[:1024]
    if key in {"hunterai_identity", "hunterai_security", "hunterai_backup"}:
        path_line = next((line for line in lines if "type=PATH " in line and field_value(line, "name")), "")
        path_value = field_value(path_line, "name") if path_line else None
        if path_value and path_value not in {"(null)", "?"}:
            details["file_path"] = path_value[:1024]
    if key == "hunterai_net":
        sockaddr_line = next((line for line in lines if "type=SOCKADDR " in line), "")
        remote_ip = parse_sockaddr(field_value(sockaddr_line, "saddr")) if sockaddr_line else None
        if remote_ip:
            details["remote_ip"] = remote_ip

    return {
        "sensor_id": sensor_id,
        "platform": "linux",
        "hostname": hostname,
        "event_type": event_type,
        "event_time": event_time,
        "process_name": process_name,
        "process_id": pid,
        "details": details,
    }

def run_ausearch(checkpoint: Path, recent_baseline: bool = False) -> str:
    command = ["ausearch", "--checkpoint", str(checkpoint)]
    if recent_baseline:
        command.extend(["-ts", "recent"])
    command.extend(["--format", "raw"])
    result = subprocess.run(command, capture_output=True, text=True, timeout=45, check=False)
    # ausearch uses exit status 1 when a search returns no matching events.
    if result.returncode not in (0, 1):
        message = (result.stderr or "ausearch failed").strip().splitlines()[-1]
        raise CollectorError(f"ausearch failed: {message[:240]}")
    return result.stdout or ""

def parse_output(raw: str, hostname: str, sensor_id: str) -> list[dict[str, Any]]:
    blocks = re.split(r"(?m)^\s*----\s*$", raw)
    events = []
    for block in blocks:
        item = parse_event(block, hostname, sensor_id)
        if item is not None:
            events.append(item)
    return events

def atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=path.name + ".", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, path)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)

def load_spool(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    events = []
    with path.open("r", encoding="utf-8") as stream:
        for line in stream:
            if line.strip():
                item = json.loads(line)
                if isinstance(item, dict):
                    events.append(item)
    return events

def save_spool(path: Path, events: list[dict[str, Any]]) -> None:
    if len(events) > MAX_SPOOL_EVENTS:
        raise CollectorError("Local delivery spool reached its safety limit; investigate connectivity before continuing.")
    content = "".join(json.dumps(item, separators=(",", ":"), ensure_ascii=False) + "\n" for item in events)
    atomic_write(path, content)

def endpoint_url(base_url: str) -> str:
    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme != "https" and not (parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"}):
        raise CollectorError("Remote collector transport requires HTTPS; HTTP is allowed only for loopback development.")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise CollectorError("Base URL must not contain credentials, query strings, or fragments.")
    return base_url.rstrip("/") + "/api/v1/sensors/events"

def send_event(url: str, api_token: str, sensor_token: str, payload: dict[str, Any]) -> None:
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-HunterAI-Token": api_token,
            "X-HunterAI-Sensor-Token": sensor_token,
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            if response.status not in (200, 202):
                raise CollectorError(f"Unexpected ingestion status: {response.status}")
    except urllib.error.HTTPError as exc:
        if exc.code == 409:
            raise CollectorError("Sensor credential or event identity conflict; check endpoint enrollment.") from exc
        raise CollectorError(f"Telemetry ingestion returned HTTP {exc.code}.") from exc
    except urllib.error.URLError as exc:
        raise CollectorError(f"Telemetry transport failed: {exc.reason}") from exc

def main() -> int:
    if os.name != "posix":
        raise CollectorError("The Linux collector must run on Linux.")
    if os.geteuid() != 0:
        raise CollectorError("Run as root or grant the collector account read access to audit logs and the ausearch checkpoint.")
    if not shutil.which("ausearch"):
        raise CollectorError("ausearch is missing; install the audit userspace package.")
    base_url = required_env("HUNTERAI_BASE_URL")
    api_token = required_env("HUNTERAI_API_TOKEN")
    sensor_token = required_env("HUNTERAI_SENSOR_TOKEN")
    sensor_id = required_env("HUNTERAI_SENSOR_ID")
    hostname = os.environ.get("HUNTERAI_SENSOR_HOSTNAME", os.uname().nodename)
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", sensor_id):
        raise CollectorError("HUNTERAI_SENSOR_ID is invalid.")
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", hostname):
        raise CollectorError("HUNTERAI_SENSOR_HOSTNAME is invalid.")
    url = endpoint_url(base_url)
    state_dir = Path(os.environ.get("HUNTERAI_STATE_DIR", "/var/lib/hunterai-sensor"))
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    checkpoint = state_dir / "ausearch.checkpoint"
    spool_path = state_dir / "pending-events.jsonl"

    print(f"HunterAI Linux audit sensor started for {sensor_id} ({hostname}).", flush=True)
    while True:
        try:
            spool = load_spool(spool_path)
            # Drain the durable queue before advancing the audit checkpoint. If transport is down,
            # leave the checkpoint untouched so new audit records remain available for the next run.
            while spool:
                send_event(url, api_token, sensor_token, spool[0])
                spool.pop(0)
                save_spool(spool_path, spool)

            pending_checkpoint = state_dir / "ausearch.checkpoint.pending"
            if checkpoint.exists():
                shutil.copy2(checkpoint, pending_checkpoint)
            elif pending_checkpoint.exists():
                pending_checkpoint.unlink()

            raw = run_ausearch(pending_checkpoint, recent_baseline=not checkpoint.exists())
            discovered = parse_output(raw, hostname, sensor_id)
            seen = set()
            for event in discovered:
                source_id = event["details"]["source_event_id"]
                if source_id not in seen:
                    spool.append(event)
                    seen.add(source_id)
            save_spool(spool_path, spool)

            # Commit the ausearch checkpoint only after the corresponding events are durable locally.
            if pending_checkpoint.exists():
                os.replace(pending_checkpoint, checkpoint)

            delivered = 0
            while spool:
                send_event(url, api_token, sensor_token, spool[0])
                spool.pop(0)
                save_spool(spool_path, spool)
                delivered += 1
            if delivered:
                print(f"Delivered {delivered} endpoint event(s).", flush=True)
        except Exception as exc:
            # Preserve pending events and retry on the next interval. Never log tokens or raw audit records.
            print(f"Collector cycle failed: {str(exc)[:300]}", file=sys.stderr, flush=True)
        time.sleep(POLL_SECONDS)

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("HunterAI Linux audit sensor stopped.", flush=True)
