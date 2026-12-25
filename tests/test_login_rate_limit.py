import sqlite3

import login_rate_limit


def test_login_lockout_after_five_failures_and_expiry(monkeypatch):
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    monkeypatch.setattr(login_rate_limit, "get_connection", lambda: conn)

    for second in range(100, 105):
        assert not login_rate_limit.is_login_blocked("alice", "203.0.113.4", now=second)
        login_rate_limit.record_login_failure("alice", "203.0.113.4", now=second)

    assert login_rate_limit.is_login_blocked("alice", "203.0.113.4", now=105)
    assert not login_rate_limit.is_login_blocked("alice", "203.0.113.4", now=1005)
    conn.close()


def test_login_attempts_are_scoped_by_username_and_client(monkeypatch):
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    monkeypatch.setattr(login_rate_limit, "get_connection", lambda: conn)

    for second in range(5):
        login_rate_limit.record_login_failure("alice", "203.0.113.4", now=second)
    assert login_rate_limit.is_login_blocked("alice", "203.0.113.4", now=6)
    assert not login_rate_limit.is_login_blocked("bob", "203.0.113.4", now=6)
    assert not login_rate_limit.is_login_blocked("alice", "203.0.113.5", now=6)
    conn.close()


def test_successful_login_clears_failures(monkeypatch):
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    monkeypatch.setattr(login_rate_limit, "get_connection", lambda: conn)

    for second in range(4):
        login_rate_limit.record_login_failure("alice", "127.0.0.1", now=second)
    login_rate_limit.clear_login_failures("alice", "127.0.0.1")
    assert not login_rate_limit.is_login_blocked("alice", "127.0.0.1", now=5)
    row = conn.execute("SELECT COUNT(*) FROM login_attempts").fetchone()[0]
    assert row == 0
    conn.close()
