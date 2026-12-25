"""Fail-closed route-to-permission mapping for authenticated API sessions."""
from __future__ import annotations

import re

from rbac import has_permission


def required_permission(method: str, path: str) -> str | None:
    method = method.upper()

    # Authentication endpoints are handled explicitly by the middleware.
    if path == "/api/v1/auth/login" and method == "POST":
        return None

    if path == "/api/v1/auth/logout" and method == "POST":
        return None
    if path == "/api/v1/auth/me" and method == "GET":
        return None

    if path == "/api/v1/users" and method == "POST":
        return "users.manage"
    if re.fullmatch(r"/api/v1/users/\d+/active", path) and method == "PATCH":
        return "users.manage"
    if path == "/api/v1/users" and method == "GET":
        return "users.manage"

    if path == "/api/v1/settings":
        return "users.manage"

    if path == "/api/v1/audit-logs":
        return "audit.read" if method == "GET" else "users.manage"

    if path.startswith("/api/v1/agent/approvals"):
        if method == "GET":
            return "approvals.read"
        if method == "POST":
            return "approvals.decide"
    if path.startswith("/api/v1/agent/tasks"):
        if method == "GET":
            return "approvals.read"
        if method == "POST":
            return "scans.run"

    if path == "/api/v1/assets" or re.fullmatch(r"/api/v1/assets/\d+", path):
        return "assets.write" if method in {"POST", "DELETE", "PATCH"} else "assets.read"
    if re.fullmatch(r"/api/v1/programs/\d+/assets", path):
        return "assets.read"
    if path.startswith("/api/v1/programs"):
        return "programs.write" if method in {"POST", "PUT", "PATCH", "DELETE"} else "programs.read"

    if path.startswith("/api/v1/findings"):
        if method in {"POST", "PUT", "PATCH", "DELETE"}:
            return "findings.write"
        return "findings.read"

    if path.startswith("/api/v1/scans"):
        if method == "POST" or path.endswith("/start"):
            return "scans.run"
        return "programs.read"

    if path == "/api/v1/ai/chat":
        return "programs.read"

    if path.startswith("/api/v1/ai/"):
        if path.startswith("/api/v1/ai/provider"):
            return "users.manage"
        return "programs.read"

    # Unknown API routes are denied for authenticated accounts by default.
    return "__deny__"


def permission_allowed(role: str, method: str, path: str) -> bool:
    permission = required_permission(method, path)
    if permission == "__deny__":
        return False
    if permission is None:
        return True
    return has_permission(role, permission)
