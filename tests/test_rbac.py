import sqlite3

import pytest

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
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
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
    yield conn
    conn.close()


def test_password_hash_is_salted_and_verifies():
    salt1, digest1 = rbac.hash_password("correct horse battery staple")
    salt2, digest2 = rbac.hash_password("correct horse battery staple")
    assert salt1 != salt2
    assert digest1 != digest2
    assert rbac.verify_password("correct horse battery staple", salt1, digest1)
    assert not rbac.verify_password("wrong password", salt1, digest1)


def test_password_policy_rejects_short_password():
    with pytest.raises(rbac.RBACError, match="12"):
        rbac.hash_password("short")


@pytest.mark.parametrize("role,permission,expected", [
    ("admin", "users.manage", True),
    ("analyst", "scans.run", True),
    ("reviewer", "approvals.decide", True),
    ("viewer", "findings.write", False),
    ("unknown", "programs.read", False),
])
def test_role_permission_matrix(role, permission, expected):
    assert rbac.has_permission(role, permission) is expected


def test_create_and_authenticate_user(db):
    user = rbac.create_user("alice", "a-secure-password-123", "analyst", "bootstrap")
    assert user["role"] == "analyst"
    assert rbac.authenticate_user("alice", "a-secure-password-123") == {
        "id": user["id"], "username": "alice", "role": "analyst"
    }
    assert rbac.authenticate_user("alice", "incorrect-password") is None
    assert db.execute("SELECT action FROM audit_logs").fetchone()[0] == "user.created"


def test_duplicate_username_is_rejected(db):
    rbac.create_user("alice", "a-secure-password-123", "viewer")
    with pytest.raises(rbac.RBACError, match="already exists"):
        rbac.create_user("alice", "another-secure-password", "viewer")


def test_inactive_user_cannot_authenticate(db):
    user = rbac.create_user("alice", "a-secure-password-123", "viewer")
    assert rbac.set_user_active(user["id"], False)
    assert rbac.authenticate_user("alice", "a-secure-password-123") is None
    assert not rbac.set_user_active(user["id"], False)


def test_invalid_role_and_username_are_rejected(db):
    with pytest.raises(rbac.RBACError, match="Unsupported role"):
        rbac.create_user("alice", "a-secure-password-123", "root")
    with pytest.raises(rbac.RBACError, match="Username"):
        rbac.create_user("bad user", "a-secure-password-123", "viewer")
