import json
import sqlite3

import pytest

import asset_inventory


@pytest.fixture
def db(monkeypatch):
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript("""
        CREATE TABLE programs (
            id INTEGER PRIMARY KEY,
            in_scope TEXT NOT NULL,
            out_scope TEXT NOT NULL,
            authorization_confirmed INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE assets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            program_id INTEGER NOT NULL,
            asset_url TEXT NOT NULL,
            hostname TEXT NOT NULL,
            asset_type TEXT NOT NULL,
            discovery_source TEXT NOT NULL,
            verification_status TEXT NOT NULL,
            notes TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(program_id, asset_url)
        );
        CREATE TABLE audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor TEXT,
            action TEXT NOT NULL,
            details TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
    """)
    conn.execute(
        "INSERT INTO programs VALUES (1, ?, ?, 1)",
        (json.dumps(["example.com"]), json.dumps(["admin.example.com"])),
    )
    conn.commit()
    monkeypatch.setattr(asset_inventory, "get_connection", lambda: conn)
    yield conn
    conn.close()


def test_add_asset_normalizes_and_audits(db):
    asset = asset_inventory.add_asset(1, "EXAMPLE.COM/path", notes="manual review")
    assert asset["asset_url"] == "https://example.com/path"
    assert asset["hostname"] == "example.com"
    assert asset["verification_status"] == "in_scope_unverified"
    assert db.execute("SELECT action FROM audit_logs").fetchone()[0] == "asset.recorded"


def test_out_of_scope_asset_is_rejected(db):
    with pytest.raises(asset_inventory.AssetInventoryError, match="outside"):
        asset_inventory.add_asset(1, "admin.example.com")


def test_unconfirmed_program_is_rejected(db):
    db.execute("UPDATE programs SET authorization_confirmed = 0 WHERE id = 1")
    db.commit()
    with pytest.raises(asset_inventory.AssetInventoryError, match="authorization"):
        asset_inventory.add_asset(1, "example.com")


def test_invalid_url_is_rejected(db):
    for value in ("javascript:alert(1)", "https://user:pass@example.com", "file:///tmp/a"):
        with pytest.raises(asset_inventory.AssetInventoryError):
            asset_inventory.add_asset(1, value)


def test_duplicate_asset_is_idempotent(db):
    first = asset_inventory.add_asset(1, "example.com")
    second = asset_inventory.add_asset(1, "https://example.com/")
    assert first["id"] == second["id"]
    assert db.execute("SELECT COUNT(*) FROM assets").fetchone()[0] == 1


def test_list_and_delete_assets(db):
    asset = asset_inventory.add_asset(1, "example.com")
    assert len(asset_inventory.list_assets(1)) == 1
    assert asset_inventory.delete_asset(asset["id"])
    assert asset_inventory.list_assets(1) == []
    assert not asset_inventory.delete_asset(asset["id"])
