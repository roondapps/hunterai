"""User and role primitives for HunterAI's staged RBAC rollout.

These helpers are deliberately separate from HTTP middleware until the next
integration step. They do not replace the existing shared API-token gate.
"""
import hashlib
import hmac
import secrets

from database import get_connection

ROLE_PERMISSIONS = {
    "admin": frozenset({"users.manage", "programs.read", "programs.write", "assets.read", "assets.write", "findings.read", "findings.write", "approvals.read", "approvals.decide", "audit.read", "scans.run", "ai.use", "sensors.read", "sensors.write", "sensors.manage"}),
    "analyst": frozenset({"programs.read", "programs.write", "assets.read", "assets.write", "findings.read", "findings.write", "approvals.read", "scans.run", "ai.use", "sensors.read", "sensors.write"}),
    "reviewer": frozenset({"programs.read", "assets.read", "findings.read", "approvals.read", "approvals.decide", "audit.read", "sensors.read", "sensors.manage"}),
    "viewer": frozenset({"programs.read", "assets.read", "findings.read", "approvals.read", "sensors.read"}),
}
_ITERATIONS = 310_000
_SALT_BYTES = 16


class RBACError(ValueError):
    pass


def hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    if not isinstance(password, str) or len(password) < 12 or len(password) > 1024:
        raise RBACError("Password must contain 12 to 1024 characters")
    salt = salt or secrets.token_bytes(_SALT_BYTES)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _ITERATIONS)
    return salt.hex(), digest.hex()


def verify_password(password: str, salt_hex: str, digest_hex: str) -> bool:
    try:
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
        if len(salt) != _SALT_BYTES or len(expected) != 32:
            return False
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _ITERATIONS)
        return hmac.compare_digest(actual, expected)
    except (TypeError, ValueError, AttributeError):
        return False


def has_permission(role: str, permission: str) -> bool:
    return permission in ROLE_PERMISSIONS.get(role, frozenset())


def create_user(username: str, password: str, role: str, actor: str = "system") -> dict:
    username = username.strip() if isinstance(username, str) else ""
    if not username or len(username) > 80 or any(ch.isspace() for ch in username):
        raise RBACError("Username must be 1-80 characters without whitespace")
    if role not in ROLE_PERMISSIONS:
        raise RBACError("Unsupported role")
    salt, digest = hash_password(password)
    with get_connection() as conn:
        try:
            cursor = conn.execute(
                "INSERT INTO users (username, password_salt, password_hash, role, is_active) VALUES (?, ?, ?, ?, 1)",
                (username, salt, digest, role),
            )
        except Exception as exc:
            if "UNIQUE" in str(exc).upper():
                raise RBACError("Username already exists") from exc
            raise
        user_id = cursor.lastrowid
        conn.execute(
            "INSERT INTO audit_logs (actor, action, details) VALUES (?, ?, ?)",
            (actor, "user.created", f"user_id={user_id}; role={role}"),
        )
        conn.commit()
    return {"id": user_id, "username": username, "role": role, "is_active": True}


def authenticate_user(username: str, password: str) -> dict | None:
    if not isinstance(username, str) or not isinstance(password, str):
        return None
    with get_connection() as conn:
        row = conn.execute(
            "SELECT id, username, password_salt, password_hash, role, is_active FROM users WHERE username = ?",
            (username.strip(),),
        ).fetchone()
    if row is None or not row["is_active"]:
        return None
    if not verify_password(password, row["password_salt"], row["password_hash"]):
        return None
    return {"id": row["id"], "username": row["username"], "role": row["role"]}


def set_user_active(user_id: int, active: bool, actor: str = "system") -> bool:
    if not isinstance(active, bool):
        raise RBACError("Active state must be boolean")
    with get_connection() as conn:
        cursor = conn.execute("UPDATE users SET is_active = ? WHERE id = ? AND is_active != ?", (int(active), user_id, int(active)))
        if cursor.rowcount:
            conn.execute(
                "INSERT INTO audit_logs (actor, action, details) VALUES (?, ?, ?)",
                (actor, "user.activation_changed", f"user_id={user_id}; active={int(active)}"),
            )
        conn.commit()
        return cursor.rowcount == 1
