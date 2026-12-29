"""Persistence helpers for passive and active scan result records."""


def persist_passive_discovery(conn, scan_job_id: int, target_url: str) -> int:
    """Record an in-scope CT candidate without implying it was actively tested."""
    cursor = conn.execute(
        """INSERT INTO scan_target_results
           (scan_job_id, target_url, status, summary, finding_ids, completed_at)
           VALUES (?, ?, 'discovered',
                   'Ditemukan melalui certificate transparency pasif; belum diverifikasi dan belum dipindai.',
                   '[]', CURRENT_TIMESTAMP)""",
        (scan_job_id, target_url),
    )
    conn.commit()
    return cursor.lastrowid
