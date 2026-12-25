"""Scope-bound asset inventory; no active network requests are made here."""
from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

from database import get_connection
from scope_policy import ScopePolicy


class AssetInventoryError(ValueError):
    """Raised when an asset cannot be safely recorded."""


ASSET_TYPES = {"host", "url", "api", "service"}
DISCOVERY_SOURCES = {"manual", "passive_import", "policy"}
MAX_URL_LENGTH = 2048


def _normalize_asset_url(value: str) -> tuple[str, str]:
    if not isinstance(value, str) or not value.strip():
        raise AssetInventoryError("Asset URL is required")
    raw = value.strip()
    if len(raw) > MAX_URL_LENGTH:
        raise AssetInventoryError("Asset URL is too long")
    candidate = raw if "://" in raw else "https://" + raw
    try:
        parsed = urlsplit(candidate)
        if parsed.scheme.lower() not in {"http", "https"}:
            raise ValueError
        if parsed.username or parsed.password or not parsed.hostname:
            raise ValueError
        hostname = parsed.hostname.rstrip(".").lower().encode("idna").decode("ascii")
        port = parsed.port
        netloc = hostname if port is None else f"{hostname}:{port}"
        path = parsed.path or "/"
        normalized = urlunsplit((parsed.scheme.lower(), netloc, path, parsed.query, ""))
        return normalized, hostname
    except (UnicodeError, ValueError):
        raise AssetInventoryError("Asset must be a valid HTTP or HTTPS URL without credentials") from None


def add_asset(
    program_id: int,
    asset_url: str,
    asset_type: str = "host",
    discovery_source: str = "manual",
    notes: str = "",
    actor: str = "local-operator",
) -> dict:
    if asset_type not in ASSET_TYPES:
        raise AssetInventoryError("Unsupported asset type")
    if discovery_source not in DISCOVERY_SOURCES:
        raise AssetInventoryError("Unsupported discovery source")
    if len(notes) > 2000:
        raise AssetInventoryError("Notes must be 2000 characters or fewer")
    actor = (actor or "local-operator").strip()
    if not actor or len(actor) > 120:
        raise AssetInventoryError("Actor must contain 1 to 120 characters")

    normalized_url, hostname = _normalize_asset_url(asset_url)
    with get_connection() as conn:
        program = conn.execute(
            "SELECT in_scope, out_scope, authorization_confirmed FROM programs WHERE id = ?",
            (program_id,),
        ).fetchone()
        if program is None:
            raise AssetInventoryError("Program not found")
        if not program["authorization_confirmed"]:
            raise AssetInventoryError("Program authorization is not confirmed")
        try:
            policy = ScopePolicy.from_lists(
                __import__("json").loads(program["in_scope"]),
                __import__("json").loads(program["out_scope"]),
            )
        except (TypeError, ValueError):
            raise AssetInventoryError("Program scope is invalid") from None
        if not policy.is_allowed_url(normalized_url):
            raise AssetInventoryError("Asset is outside the authorized scope")

        conn.execute(
            """INSERT OR IGNORE INTO assets
               (program_id, asset_url, hostname, asset_type, discovery_source,
                verification_status, notes)
               VALUES (?, ?, ?, ?, ?, 'in_scope_unverified', ?)""",
            (program_id, normalized_url, hostname, asset_type, discovery_source, notes.strip()),
        )
        row = conn.execute(
            "SELECT * FROM assets WHERE program_id = ? AND asset_url = ?",
            (program_id, normalized_url),
        ).fetchone()
        conn.execute(
            "INSERT INTO audit_logs (actor, action, details) VALUES (?, ?, ?)",
            (actor, "asset.recorded", f'{{"program_id": {program_id}, "asset_id": {row["id"]}, "source": "{discovery_source}"}}'),
        )
        conn.commit()
    return dict(row)


def list_assets(program_id: int, status: str | None = None) -> list[dict]:
    with get_connection() as conn:
        if status is None:
            rows = conn.execute(
                "SELECT * FROM assets WHERE program_id = ? ORDER BY id DESC",
                (program_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM assets WHERE program_id = ? AND verification_status = ? ORDER BY id DESC",
                (program_id, status),
            ).fetchall()
    return [dict(row) for row in rows]


def delete_asset(asset_id: int, actor: str = "local-operator") -> bool:
    actor = (actor or "local-operator").strip()
    if not actor or len(actor) > 120:
        raise AssetInventoryError("Actor must contain 1 to 120 characters")
    with get_connection() as conn:
        row = conn.execute("SELECT program_id FROM assets WHERE id = ?", (asset_id,)).fetchone()
        if row is None:
            return False
        conn.execute("DELETE FROM assets WHERE id = ?", (asset_id,))
        conn.execute(
            "INSERT INTO audit_logs (actor, action, details) VALUES (?, ?, ?)",
            (actor, "asset.deleted", f'{{"asset_id": {asset_id}, "program_id": {row["program_id"]}}}'),
        )
        conn.commit()
    return True
