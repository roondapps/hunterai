import sqlite3

import pytest

from backup_restore import create_backup, restore_backup, verify_backup


def make_database(path, value="hunterai"):
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE sample (value TEXT NOT NULL)")
        conn.execute("INSERT INTO sample(value) VALUES (?)", (value,))


def test_backup_is_consistent_and_verifiable(tmp_path):
    source = tmp_path / "source.db"
    backups = tmp_path / "backups"
    make_database(source)

    backup = create_backup(source, backups)

    assert backup.is_file()
    assert backup.stat().st_mode & 0o777 == 0o600
    verify_backup(backup)
    with sqlite3.connect(backup) as conn:
        assert conn.execute("SELECT value FROM sample").fetchone()[0] == "hunterai"


def test_restore_requires_force_to_replace_existing_database(tmp_path):
    source = tmp_path / "backup.db"
    destination = tmp_path / "data" / "hunterai.db"
    make_database(source, "restored")
    make_database(destination, "existing")

    with pytest.raises(FileExistsError):
        restore_backup(source, destination)

    restore_backup(source, destination, force=True)
    with sqlite3.connect(destination) as conn:
        assert conn.execute("SELECT value FROM sample").fetchone()[0] == "restored"


def test_restore_creates_missing_destination(tmp_path):
    source = tmp_path / "backup.db"
    destination = tmp_path / "nested" / "hunterai.db"
    make_database(source, "new database")

    restore_backup(source, destination)

    with sqlite3.connect(destination) as conn:
        assert conn.execute("SELECT value FROM sample").fetchone()[0] == "new database"


def test_backup_rejects_missing_source_and_invalid_retention(tmp_path):
    with pytest.raises(FileNotFoundError):
        create_backup(tmp_path / "missing.db", tmp_path / "backups")
    source = tmp_path / "source.db"
    make_database(source)
    with pytest.raises(ValueError):
        create_backup(source, tmp_path / "backups", retention_days=0)


def test_verify_rejects_corrupt_file(tmp_path):
    corrupt = tmp_path / "corrupt.db"
    corrupt.write_text("not a sqlite database")

    with pytest.raises(sqlite3.DatabaseError):
        verify_backup(corrupt)
