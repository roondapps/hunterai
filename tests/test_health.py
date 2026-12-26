from fastapi.testclient import TestClient

import main


def test_health_reports_database_ready(monkeypatch):
    class Connection:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def execute(self, query):
            assert query == "SELECT 1"
            return self

        def fetchone(self):
            return (1,)

    monkeypatch.setattr(main, "get_connection", lambda: Connection())
    response = TestClient(main.app).get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "healthy", "checks": {"database": "ok"}}


def test_health_returns_service_unavailable_when_database_fails(monkeypatch):
    def unavailable():
        raise RuntimeError("private database connection details")

    monkeypatch.setattr(main, "get_connection", unavailable)
    response = TestClient(main.app).get("/health")

    assert response.status_code == 503
    assert response.json() == {"detail": "Database unavailable"}
    assert "private database" not in response.text
