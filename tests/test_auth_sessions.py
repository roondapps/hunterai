import sqlite3
import time

import pytest

import auth_sessions
import rbac


@pytest.fixture
def db(monkeypatch):
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript("""
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_salt TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE user_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            expires_at INTEGER NOT NULL,
            revoked_at INTEGER,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor TEXT,
            action TEXT NOT NULL,
            details TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
    """)
    monkeypatch.setattr(rbac, "get_connection", lambda: conn)
    monkeypatch.setattr(auth_sessions, "get_connection", lambda: conn)
    yield conn
    conn.close()


def _user():
    return rbac.create_user("session-user", "a-secure-password-123", "analyst")


def test_session_token_is_opaque_and_resolves_to_active_user(db):
    user = _user()
    session = auth_sessions.create_session(user["id"])
    assert session["token_type"] == "bearer"
    assert auth_sessions.resolve_session(session["access_token"]) == {
        "id": user["id"], "username": "session-user", "role": "analyst"
    }
    stored = db.execute("SELECT token_hash FROM user_sessions").fetchone()[0]
    assert stored != session["access_token"]
    assert len(stored) == 64


def test_session_can_be_revoked_once(db):
    user = _user()
    token = auth_sessions.create_session(user["id"])["access_token"]
    assert auth_sessions.revoke_session(token) is True
    assert auth_sessions.resolve_session(token) is None
    assert auth_sessions.revoke_session(token) is False


def test_expired_session_is_rejected(db, monkeypatch):
    user = _user()
    token = auth_sessions.create_session(user["id"], ttl_seconds=1)["access_token"]
    future = time.time() + 2
    monkeypatch.setattr(auth_sessions.time, "time", lambda: future)
    assert auth_sessions.resolve_session(token) is None


def test_inactive_user_session_is_rejected(db):
    user = _user()
    token = auth_sessions.create_session(user["id"])["access_token"]
    db.execute("UPDATE users SET is_active = 0 WHERE id = ?", (user["id"],))
    assert auth_sessions.resolve_session(token) is None


@pytest.mark.parametrize("ttl", [0, -1, 86401, "60"])
def test_invalid_session_lifetime_is_rejected(db, ttl):
    user = _user()
    with pytest.raises(auth_sessions.SessionError):
        auth_sessions.create_session(user["id"], ttl_seconds=ttl)


def test_unknown_or_malformed_token_is_rejected(db):
    assert auth_sessions.resolve_session(None) is None
    assert auth_sessions.resolve_session("x" * 257) is None
    assert auth_sessions.revoke_session("unknown") is False
