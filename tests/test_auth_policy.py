import pytest

from auth_policy import permission_allowed, required_permission


@pytest.mark.parametrize("role,method,path,expected", [
    ("viewer", "GET", "/api/v1/programs", True),
    ("viewer", "POST", "/api/v1/programs", False),
    ("analyst", "POST", "/api/v1/assets", True),
    ("reviewer", "POST", "/api/v1/agent/approvals/2/decision", True),
    ("viewer", "POST", "/api/v1/agent/approvals/2/decision", False),
    ("admin", "GET", "/api/v1/audit-logs", True),
    ("analyst", "GET", "/api/v1/audit-logs", False),
    ("viewer", "GET", "/api/v1/unknown-route", False),
    ("admin", "POST", "/api/v1/auth/login", True),
])
def test_route_permission_matrix(role, method, path, expected):
    assert permission_allowed(role, method, path) is expected


def test_unknown_api_route_fails_closed():
    assert required_permission("GET", "/api/v1/not-mapped") == "__deny__"
