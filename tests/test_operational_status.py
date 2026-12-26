import sqlite3

import operational_status


def make_connection():
    conn = sqlite3.connect(":memory:")
    conn.executescript("""
        CREATE TABLE users (id INTEGER PRIMARY KEY);
        CREATE TABLE user_sessions (id INTEGER PRIMARY KEY);
        CREATE TABLE programs (id INTEGER PRIMARY KEY);
        CREATE TABLE scan_jobs (id INTEGER PRIMARY KEY);
        CREATE TABLE findings (id INTEGER PRIMARY KEY);
        CREATE TABLE audit_logs (
            id INTEGER PRIMARY KEY,
            action TEXT NOT NULL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        INSERT INTO users DEFAULT VALUES;
        INSERT INTO programs DEFAULT VALUES;
        INSERT INTO audit_logs (action) VALUES ('auth.login_failed');
        INSERT INTO audit_logs (action) VALUES ('auth.login_succeeded');
        INSERT INTO audit_logs (action) VALUES ('user.created');
    """)
    return conn


def test_operational_status_returns_aggregate_counts_only(monkeypatch):
    conn = make_connection()
    monkeypatch.setattr(operational_status, "get_connection", lambda: conn)

    status = operational_status.get_operational_status()

    assert status["status"] == "healthy"
    assert status["database"] == {
        "integrity": "ok",
        "schema": "complete",
        "missing_tables": [],
    }
    assert status["records"]["users"] == 1
    assert status["records"]["programs"] == 1
    assert status["authentication"]["login_events_last_24h"] == 2
    assert "username" not in status
    assert "ip_address" not in status
    conn.close()


def test_operational_status_reports_missing_tables_as_degraded(monkeypatch):
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY)")
    conn.execute("CREATE TABLE audit_logs (id INTEGER PRIMARY KEY, action TEXT, created_at DATETIME)")
    monkeypatch.setattr(operational_status, "get_connection", lambda: conn)

    status = operational_status.get_operational_status()

    assert status["status"] == "degraded"
    assert status["database"]["schema"] == "incomplete"
    assert "findings" in status["database"]["missing_tables"]
    conn.close()


def test_operational_status_hides_database_exception_details(monkeypatch):
    def unavailable():
        raise RuntimeError("private /srv/hunterai path and SQL details")

    monkeypatch.setattr(operational_status, "get_connection", unavailable)
    try:
        operational_status.get_operational_status()
    except operational_status.OperationalStatusError as exc:
        assert str(exc) == "Operational diagnostics unavailable"
        assert "/srv/hunterai" not in str(exc)
    else:
        raise AssertionError("Expected operational status failure")
