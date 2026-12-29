import sqlite3

from scan_result_store import persist_passive_discovery


def test_passive_discovery_is_recorded_without_findings():
    conn = sqlite3.connect(":memory:")
    conn.execute("""
        CREATE TABLE scan_target_results (
            id INTEGER PRIMARY KEY,
            scan_job_id INTEGER NOT NULL,
            target_url TEXT NOT NULL,
            status TEXT NOT NULL,
            summary TEXT,
            finding_ids TEXT NOT NULL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            completed_at DATETIME
        )
    """)

    result_id = persist_passive_discovery(conn, 12, "https://api.example.com")
    row = conn.execute(
        "SELECT scan_job_id, target_url, status, summary, finding_ids, completed_at "
        "FROM scan_target_results WHERE id = ?",
        (result_id,),
    ).fetchone()

    assert row[0] == 12
    assert row[1] == "https://api.example.com"
    assert row[2] == "discovered"
    assert "belum dipindai" in row[3]
    assert row[4] == "[]"
    assert row[5] is not None
    conn.close()
