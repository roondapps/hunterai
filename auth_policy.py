"""Fail-closed route-to-permission mapping for authenticated HunterAI sessions."""
from __future__ import annotations

import re

from rbac import has_permission


def required_permission(method: str, path: str) -> str | None:
    method = method.upper()

    public_session_routes = {
        ("POST", "/api/v1/auth/login"),
        ("POST", "/api/v1/auth/logout"),
        ("GET", "/api/v1/auth/me"),
    }
    if (method, path) in public_session_routes:
        return None

    if (method, path) in {
        ("GET", "/api/v1/users"),
        ("POST", "/api/v1/users"),
    }:
        return "users.manage"
    if method == "PATCH" and re.fullmatch(r"/api/v1/users/\d+/active", path):
        return "users.manage"

    if path == "/api/v1/settings" and method in {"GET", "POST"}:
        return "users.manage"
    if path == "/api/v1/admin/operational-status" and method == "GET":
        return "users.manage"
    if path == "/api/v1/audit-logs" and method == "GET":
        return "audit.read"

    if path in {"/api/v1/sensors/enroll", "/api/v1/sensors/credentials"} and method in {"POST", "GET"}:
        return "users.manage"
    if re.fullmatch(r"/api/v1/sensors/[A-Za-z0-9_.:-]{1,128}/credential", path) and method == "DELETE":
        return "users.manage"
    if path == "/api/v1/sensors/events" and method == "POST":
        return "sensors.write"
    if path in {"/api/v1/sensors/events", "/api/v1/sensors/incidents", "/api/v1/sensors/summary"} and method == "GET":
        return "sensors.read"
    if re.fullmatch(r"/api/v1/sensors/incidents/\d+/status", path) and method == "PATCH":
        return "sensors.manage"

    if path == "/api/v1/agent/tasks":
        return {"GET": "approvals.read", "POST": "scans.run"}.get(method, "__deny__")
    if path == "/api/v1/agent/approvals" and method == "GET":
        return "approvals.read"
    if re.fullmatch(r"/api/v1/agent/approvals/\d+/decision", path) and method == "POST":
        return "approvals.decide"

    if path == "/api/v1/assets" and method == "POST":
        return "assets.write"
    if re.fullmatch(r"/api/v1/assets/\d+", path) and method == "DELETE":
        return "assets.write"
    if re.fullmatch(r"/api/v1/programs/\d+/assets", path) and method == "GET":
        return "assets.read"

    if path == "/api/v1/programs":
        return {"GET": "programs.read", "POST": "programs.write"}.get(method, "__deny__")
    if re.fullmatch(r"/api/v1/programs/\d+", path) and method == "GET":
        return "programs.read"
    if re.fullmatch(r"/api/v1/programs/\d+/(intelligence|scans)", path) and method == "GET":
        return "programs.read"

    if path == "/api/v1/risk/findings" and method == "GET":
        return "findings.read"

    if path == "/api/v1/findings" and method == "GET":
        return "findings.read"
    if re.fullmatch(r"/api/v1/findings/\d+", path):
        return {"GET": "findings.read", "DELETE": "findings.write"}.get(method, "__deny__")
    if re.fullmatch(r"/api/v1/findings/\d+/(report|pdf|evidence)", path):
        if method == "GET":
            return "findings.read"
        if path.endswith("/evidence") and method == "POST":
            return "findings.write"
    if re.fullmatch(r"/api/v1/findings/\d+/analyze", path) and method == "POST":
        return "findings.write"
    if re.fullmatch(r"/api/v1/findings/\d+/status", path) and method == "PUT":
        return "findings.write"

    if path == "/api/v1/scans" and method == "GET":
        return "programs.read"
    if path == "/api/v1/scans/start" and method == "POST":
        return "scans.run"
    if re.fullmatch(r"/api/v1/scans/\d+", path) and method == "DELETE":
        return "scans.run"
    if re.fullmatch(r"/api/v1/scans/\d+/(logs|traffic)", path) and method == "GET":
        return "programs.read"

    if path == "/api/v1/apk/analyze" and method == "POST":
        return "scans.run"
    if path == "/api/v1/apk/reports" and method == "GET":
        return "programs.read"
    if re.fullmatch(r"/api/v1/apk/reports/\d+", path) and method == "GET":
        return "programs.read"
    if path == "/api/v1/code/analyze" and method == "POST":
        return "scans.run"
    if path == "/api/v1/code/reports" and method == "GET":
        return "programs.read"
    if re.fullmatch(r"/api/v1/code/reports/\d+", path) and method == "GET":
        return "programs.read"
    if re.fullmatch(r"/api/v1/(?:apk|code)/reports/\d+/findings/\d+/promote", path) and method == "POST":
        return "findings.write"

    if path == "/api/v1/ai/chat" and method == "POST":
        return "ai.use"
    if path in {"/api/v1/ai/providers", "/api/v1/ai/provider/status"} and method == "GET":
        return "users.manage"
    if re.fullmatch(r"/api/v1/ai/analyze/\d+", path) and method == "GET":
        return "programs.read"
    if re.fullmatch(r"/api/v1/ai/external/\d+", path) and method == "POST":
        return "ai.use"

    # Every unmapped route or method is denied by default.
    return "__deny__"


def permission_allowed(role: str, method: str, path: str) -> bool:
    permission = required_permission(method, path)
    if permission in {None, "__deny__"}:
        return permission is None
    return has_permission(role, permission)
