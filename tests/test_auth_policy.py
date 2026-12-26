import pytest

from auth_policy import permission_allowed, required_permission


@pytest.mark.parametrize("role,method,path,expected", [
    ("viewer", "GET", "/api/v1/programs", True),
    ("viewer", "POST", "/api/v1/programs", False),
    ("analyst", "POST", "/api/v1/assets", True),
    ("reviewer", "POST", "/api/v1/agent/approvals/2/decision", True),
    ("viewer", "POST", "/api/v1/agent/approvals/2/decision", False),
    ("admin", "GET", "/api/v1/audit-logs", True),
    ("admin", "GET", "/api/v1/admin/operational-status", True),
    ("analyst", "GET", "/api/v1/admin/operational-status", False),
    ("viewer", "GET", "/api/v1/admin/operational-status", False),
    ("analyst", "GET", "/api/v1/audit-logs", False),
    ("analyst", "PUT", "/api/v1/findings/8/status", True),
    ("viewer", "GET", "/api/v1/risk/findings", True),
    ("analyst", "GET", "/api/v1/risk/findings", True),
    ("viewer", "POST", "/api/v1/risk/findings", False),
    ("analyst", "POST", "/api/v1/settings", False),
    ("viewer", "POST", "/api/v1/ai/chat", False),
    ("analyst", "POST", "/api/v1/ai/chat", True),
    ("admin", "POST", "/api/v1/ai/chat", True),
    ("viewer", "GET", "/api/v1/unknown-route", False),
    ("admin", "POST", "/api/v1/auth/login", True),
    ("viewer", "POST", "/api/v1/ai/external/7", False),
    ("analyst", "POST", "/api/v1/ai/external/7", True),
])
def test_route_permission_matrix(role, method, path, expected):
    assert permission_allowed(role, method, path) is expected


def test_unknown_api_route_fails_closed():
    assert required_permission("GET", "/api/v1/not-mapped") == "__deny__"
    assert required_permission("GET", "/api/v1/programs/future-endpoint") == "__deny__"
    assert required_permission("POST", "/api/v1/agent/approvals/2/decision") == "approvals.decide"
    assert required_permission("GET", "/api/v1/agent/approvals/2/decision") == "__deny__"
