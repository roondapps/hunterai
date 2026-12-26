#!/usr/bin/env python3
"""Consistent SQLite backup, verification, and guarded restore utilities."""
from __future__ import annotations

import argparse
import os
import sqlite3
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path


BACKUP_PREFIX = "hunterai-"
BACKUP_SUFFIX = ".sqlite3"


def _connect_readonly(path: Path) -> sqlite3.Connection:
    if not path.is_file():
        raise FileNotFoundError(f"SQLite source does not exist: {path}")
    return sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)


def _integrity_check(path: Path) -> None:
    with _connect_readonly(path) as conn:
        result = conn.execute("PRAGMA integrity_check").fetchone()
    if not result or result[0] != "ok":
        detail = result[0] if result else "no integrity result"
        raise RuntimeError(f"SQLite integrity check failed for {path}: {detail}")


def create_backup(source: Path, destination_dir: Path, retention_days: int = 14) -> Path:
    if retention_days < 1:
        raise ValueError("retention_days must be at least 1")
    if not source.is_file():
        raise FileNotFoundError(f"Database does not exist: {source}")

    destination_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    destination = destination_dir / f"{BACKUP_PREFIX}{timestamp}{BACKUP_SUFFIX}"
    fd, temporary_name = tempfile.mkstemp(prefix=".hunterai-backup-", suffix=".tmp", dir=destination_dir)
    os.close(fd)
    temporary = Path(temporary_name)

    try:
        with _connect_readonly(source) as source_conn:
            with sqlite3.connect(temporary) as backup_conn:
                source_conn.backup(backup_conn)
                backup_conn.commit()
        _integrity_check(temporary)
        os.chmod(temporary, 0o600)
        os.replace(temporary, destination)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise

    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
    for old_backup in destination_dir.glob(f"{BACKUP_PREFIX}*{BACKUP_SUFFIX}"):
        if old_backup == destination:
            continue
        try:
            modified = datetime.fromtimestamp(old_backup.stat().st_mtime, timezone.utc)
            if modified < cutoff and old_backup.is_file():
                old_backup.unlink()
        except OSError:
            # Retention cleanup must not invalidate an already completed backup.
            continue
    return destination


def verify_backup(source: Path) -> None:
    _integrity_check(source)


def restore_backup(source: Path, destination: Path, force: bool = False) -> Path:
    if destination.exists() and not force:
        raise FileExistsError(
            f"Destination already exists: {destination}. Stop HunterAI and pass --force to replace it."
        )
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=f".{destination.name}.restore-", suffix=".tmp", dir=destination.parent)
    os.close(fd)
    temporary = Path(temporary_name)
    try:
        with _connect_readonly(source) as source_conn:
            with sqlite3.connect(temporary) as restore_conn:
                source_conn.backup(restore_conn)
                restore_conn.commit()
        _integrity_check(temporary)
        os.chmod(temporary, 0o600)
        # The application must be stopped before restore to prevent stale WAL/SHM state.
        Path(f"{destination}-wal").unlink(missing_ok=True)
        Path(f"{destination}-shm").unlink(missing_ok=True)
        os.replace(temporary, destination)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise
    return destination


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    backup = commands.add_parser("backup", help="create and verify a consistent SQLite backup")
    backup.add_argument("--source", type=Path, default=Path(os.getenv("HUNTERAI_DB_PATH", "/data/hunterai.db")))
    backup.add_argument("--destination", type=Path, default=Path("/backups"))
    backup.add_argument("--retention-days", type=int, default=14)

    verify = commands.add_parser("verify", help="verify a SQLite backup")
    verify.add_argument("--source", type=Path, required=True)

    restore = commands.add_parser("restore", help="restore a verified backup while the app is stopped")
    restore.add_argument("--source", type=Path, required=True)
    restore.add_argument("--destination", type=Path, default=Path(os.getenv("HUNTERAI_DB_PATH", "/data/hunterai.db")))
    restore.add_argument("--force", action="store_true", help="allow replacing an existing database")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "backup":
            result = create_backup(args.source, args.destination, args.retention_days)
            print(f"Backup created and verified: {result}")
        elif args.command == "verify":
            verify_backup(args.source)
            print(f"Backup integrity OK: {args.source}")
        elif args.command == "restore":
            result = restore_backup(args.source, args.destination, args.force)
            print(f"Backup restored and verified: {result}")
        return 0
    except (OSError, sqlite3.Error, RuntimeError, ValueError) as exc:
        print(f"Backup operation failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
