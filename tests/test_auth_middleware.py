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

def test_agent_task_audit_actor_comes_from_authenticated_session(client, monkeypatch):
    http, _ = client
    analyst = rbac.create_user("trusted-analyst", "secure-password-123", "analyst")
    token = auth_sessions.create_session(analyst["id"])["access_token"]
    captured = {}
    def fake_create(program_id, task_type, actor):
        captured.update(program_id=program_id, task_type=task_type, actor=actor)
        return {"status": "pending_approval"}
    monkeypatch.setattr(main, "create_agent_task", fake_create)
    response = http.post(
        "/api/v1/agent/tasks",
        json={"program_id": 1, "task_type": "passive_recon", "actor": "forged-admin"},
        headers=_headers(token),
    )
    assert response.status_code == 201
    assert captured["actor"] == "trusted-analyst"


def test_approval_audit_actor_comes_from_authenticated_session(client, monkeypatch):
    http, _ = client
    reviewer = rbac.create_user("trusted-reviewer", "secure-password-123", "reviewer")
    token = auth_sessions.create_session(reviewer["id"])["access_token"]
    captured = {}
    def fake_decide(approval_id, decision, actor):
        captured.update(approval_id=approval_id, decision=decision, actor=actor)
        return {"status": decision}
    monkeypatch.setattr(main, "decide_approval", fake_decide)
    response = http.post(
        "/api/v1/agent/approvals/7/decision",
        json={"decision": "approved", "actor": "forged-admin"},
        headers=_headers(token),
    )
    assert response.status_code == 200
    assert captured["actor"] == "trusted-reviewer"


def test_asset_audit_actor_comes_from_authenticated_session(client, monkeypatch):
    http, _ = client
    analyst = rbac.create_user("trusted-asset-user", "secure-password-123", "analyst")
    token = auth_sessions.create_session(analyst["id"])["access_token"]
    captured = {}
    def fake_add_asset(program_id, asset_url, asset_type, discovery_source, notes, actor):
        captured.update(actor=actor, program_id=program_id)
        return {"asset_id": 1}
    monkeypatch.setattr(main, "add_asset", fake_add_asset)
    response = http.post(
        "/api/v1/assets",
        json={
            "program_id": 1,
            "asset_url": "https://authorized.example",
            "actor": "forged-admin",
        },
        headers=_headers(token),
    )
    assert response.status_code == 201
    assert captured["actor"] == "trusted-asset-user"




def test_risk_summary_endpoint_is_read_only_and_role_protected(client):
    http, conn = client
    conn.executescript("""
        CREATE TABLE programs (
            id INTEGER PRIMARY KEY, authorization_confirmed INTEGER NOT NULL
        );
        CREATE TABLE findings (
            id INTEGER PRIMARY KEY, program_id INTEGER NOT NULL,
            title TEXT NOT NULL, severity TEXT, cvss_score REAL DEFAULT 0,
            description TEXT, verification_status TEXT DEFAULT 'unverified'
        );
        INSERT INTO programs VALUES (1, 1);
        INSERT INTO findings (id, program_id, title, severity, cvss_score, verification_status)
        VALUES (1, 1, 'Critical signal', 'critical', 9.4, 'unverified'),
               (2, 1, ' critical   signal ', 'high', 8.0, 'needs_review'),
               (3, 2, 'Other program', 'low', 2.0, 'unverified');
    """)

    analyst = rbac.create_user("risk-analyst", "secure-password-123", "analyst")
    analyst_token = auth_sessions.create_session(analyst["id"])["access_token"]
    response = http.get(
        "/api/v1/risk/findings?program_id=1", headers=_headers(analyst_token)
    )
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 2
    assert body["priorities"]["critical"] == 1
    assert len(body["correlations"]) == 1
    assert body["findings"][0]["verification_status"] == "unverified"
    assert body["findings"][0]["human_verification_required"] is True
    assert body["method"]["records_modified"] is False
    assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 3

    viewer = rbac.create_user("risk-viewer", "secure-password-123", "viewer")
    viewer_token = auth_sessions.create_session(viewer["id"])["access_token"]
    denied = http.post("/api/v1/risk/findings", headers=_headers(viewer_token))
    assert denied.status_code == 403
