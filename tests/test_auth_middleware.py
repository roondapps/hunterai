import json
import sqlite3

import pytest
from fastapi.testclient import TestClient

import auth_sessions
import login_rate_limit
import main
import rbac
import security_audit


@pytest.fixture
def client(monkeypatch):
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.executescript("""
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
            password_salt TEXT NOT NULL, password_hash TEXT NOT NULL,
            role TEXT NOT NULL, is_active INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE user_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
            token_hash TEXT UNIQUE NOT NULL, expires_at INTEGER NOT NULL,
            revoked_at INTEGER, created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT,
            action TEXT NOT NULL, details TEXT
        );
    """)
    for module in (main, auth_sessions, login_rate_limit, rbac, security_audit):
        monkeypatch.setattr(module, "get_connection", lambda: conn)
    monkeypatch.setenv("HUNTERAI_API_TOKEN", "test-shared-token")
    monkeypatch.setattr(main, "chat_with_provider", lambda message: {"reply": "ok"})
    yield TestClient(main.app), conn
    conn.close()


def _headers(token):
    return {"X-HunterAI-Token": "test-shared-token", "Authorization": f"Bearer {token}"}


def test_middleware_requires_session_and_enforces_ai_role(client):
    http, conn = client
    viewer = rbac.create_user("viewer1", "secure-password-123", "viewer")
    viewer_token = auth_sessions.create_session(viewer["id"])["access_token"]
    denied = http.post("/api/v1/ai/chat", json={"message": "hello"}, headers=_headers(viewer_token))
    assert denied.status_code == 403

    analyst = rbac.create_user("analyst1", "secure-password-123", "analyst")
    analyst_token = auth_sessions.create_session(analyst["id"])["access_token"]
    allowed = http.post("/api/v1/ai/chat", json={"message": "hello"}, headers=_headers(analyst_token))
    assert allowed.status_code == 200
    assert allowed.json() == {"reply": "ok"}


def test_middleware_fails_closed_for_unknown_routes_and_missing_session(client):
    http, conn = client
    admin = rbac.create_user("admin1", "secure-password-123", "admin")
    token = auth_sessions.create_session(admin["id"])["access_token"]
    unknown = http.get("/api/v1/not-a-real-route", headers=_headers(token))
    assert unknown.status_code == 403
    missing = http.get("/api/v1/programs", headers={"X-HunterAI-Token": "test-shared-token"})
    assert missing.status_code == 401


def test_cors_preflight_is_handled_before_authentication(client):
    http, conn = client
    response = http.options(
        "/api/v1/auth/login",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:3000"


def test_login_success_and_failure_are_audited_without_raw_identifiers(client):
    http, conn = client
    rbac.create_user("audit-user", "secure-password-123", "analyst")
    conn.execute("DELETE FROM audit_logs")
    headers = {"X-HunterAI-Token": "test-shared-token"}

    failed = http.post(
        "/api/v1/auth/login",
        json={"username": "audit-user", "password": "wrong-password"},
        headers=headers,
    )
    assert failed.status_code == 401

    succeeded = http.post(
        "/api/v1/auth/login",
        json={"username": "audit-user", "password": "secure-password-123"},
        headers=headers,
    )
    assert succeeded.status_code == 200

    rows = conn.execute(
        "SELECT action, details FROM audit_logs WHERE action LIKE 'auth.login_%' ORDER BY id"
    ).fetchall()
    assert [row["action"] for row in rows] == [
        "auth.login_failed", "auth.login_succeeded"
    ]
    for row in rows:
        details = json.loads(row["details"])
        assert details["username_fingerprint"]
        assert details["client_fingerprint"]
        assert "audit-user" not in row["details"]
        assert "test-shared-token" not in row["details"]
        assert succeeded.json()["access_token"] not in row["details"]


def test_operational_diagnostics_are_available_only_to_admin(client, monkeypatch):
    http, _ = client
    monkeypatch.setattr(main, "get_operational_status", lambda: {
        "status": "healthy",
        "database": {"integrity": "ok", "schema": "complete", "missing_tables": []},
        "records": {"users": 2},
        "authentication": {"login_events_last_24h": 3},
    })

    admin = rbac.create_user("ops-admin", "secure-password-123", "admin")
    admin_token = auth_sessions.create_session(admin["id"])["access_token"]
    allowed = http.get(
        "/api/v1/admin/operational-status", headers=_headers(admin_token)
    )
    assert allowed.status_code == 200
    assert allowed.json()["authentication"]["login_events_last_24h"] == 3

    analyst = rbac.create_user("ops-analyst", "secure-password-123", "analyst")
    analyst_token = auth_sessions.create_session(analyst["id"])["access_token"]
    denied = http.get(
        "/api/v1/admin/operational-status", headers=_headers(analyst_token)
    )
    assert denied.status_code == 403
