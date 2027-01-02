import os
import sqlite3
from pathlib import Path

DB_PATH = Path(os.getenv("HUNTERAI_DB_PATH", str(Path(__file__).parent / "hunterai.db"))).expanduser()

def get_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn

def initialize_database():
    with get_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS programs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                platform TEXT,
                policy_url TEXT,
                in_scope TEXT NOT NULL,
                out_scope TEXT NOT NULL,
                authorization_confirmed INTEGER DEFAULT 0,
                review_status TEXT DEFAULT 'pending_review',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS assets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                program_id INTEGER NOT NULL,
                asset_url TEXT NOT NULL,
                hostname TEXT NOT NULL,
                asset_type TEXT NOT NULL DEFAULT 'host',
                discovery_source TEXT NOT NULL DEFAULT 'manual',
                verification_status TEXT NOT NULL DEFAULT 'unverified',
                notes TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(program_id, asset_url),
                FOREIGN KEY(program_id) REFERENCES programs(id) ON DELETE CASCADE
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS http_traffic (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_job_id INTEGER NOT NULL,
                method TEXT,
                url TEXT,
                req_headers TEXT,
                req_body TEXT,
                res_status INTEGER,
                res_headers TEXT,
                res_body TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(scan_job_id) REFERENCES scan_jobs(id) ON DELETE CASCADE
           )
       """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS scan_jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                program_id INTEGER NOT NULL,
                scan_type TEXT NOT NULL,
                status TEXT DEFAULT 'pending',
                started_at DATETIME,
                completed_at DATETIME,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(program_id) REFERENCES programs(id) ON DELETE CASCADE
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS scan_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_job_id INTEGER NOT NULL,
                raw_output TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(scan_job_id) REFERENCES scan_jobs(id) ON DELETE CASCADE
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS scan_target_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_job_id INTEGER NOT NULL,
                target_url TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'running',
                summary TEXT,
                finding_ids TEXT NOT NULL DEFAULT '[]',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                completed_at DATETIME,
                FOREIGN KEY(scan_job_id) REFERENCES scan_jobs(id) ON DELETE CASCADE
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                program_id INTEGER NOT NULL,
                scan_result_id INTEGER,
                title TEXT NOT NULL,
                severity TEXT,
                cvss_score REAL DEFAULT 0.0,
                description TEXT,
                verification_status TEXT DEFAULT 'unverified',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(program_id) REFERENCES programs(id) ON DELETE CASCADE,
                FOREIGN KEY(scan_result_id) REFERENCES scan_results(id) ON DELETE SET NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS evidence (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_id INTEGER NOT NULL,
                evidence_type TEXT,
                content TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(finding_id) REFERENCES findings(id) ON DELETE CASCADE
            )
        """)

        evidence_columns = {row["name"] for row in conn.execute("PRAGMA table_info(evidence)").fetchall()}
        if "content_sha256" not in evidence_columns:
            conn.execute("ALTER TABLE evidence ADD COLUMN content_sha256 TEXT")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS finding_sources (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_id INTEGER NOT NULL,
                program_id INTEGER NOT NULL,
                source_type TEXT NOT NULL CHECK(source_type IN ('apk', 'code')),
                source_report_id INTEGER NOT NULL,
                item_index INTEGER NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(source_type, source_report_id, item_index),
                FOREIGN KEY(finding_id) REFERENCES findings(id) ON DELETE CASCADE,
                FOREIGN KEY(program_id) REFERENCES programs(id) ON DELETE CASCADE
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_finding_sources_program ON finding_sources(program_id, source_type, source_report_id)")


        conn.execute("""
            CREATE TABLE IF NOT EXISTS ai_conversations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                program_id INTEGER,
                title TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(program_id) REFERENCES programs(id) ON DELETE SET NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS ai_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                conversation_id INTEGER NOT NULL,
                role TEXT NOT NULL,
                content TEXT NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(conversation_id) REFERENCES ai_conversations(id) ON DELETE CASCADE
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS ai_models (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                provider TEXT NOT NULL,
                model_name TEXT NOT NULL,
                is_default INTEGER DEFAULT 0
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS agent_tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                program_id INTEGER NOT NULL,
                task_name TEXT NOT NULL,
                status TEXT DEFAULT 'pending',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(program_id) REFERENCES programs(id) ON DELETE CASCADE
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS approvals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_task_id INTEGER NOT NULL,
                status TEXT DEFAULT 'pending',
                approved_by TEXT,
                approved_at DATETIME,
                FOREIGN KEY(agent_task_id) REFERENCES agent_tasks(id) ON DELETE CASCADE
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_id INTEGER NOT NULL,
                report_content TEXT,
                status TEXT DEFAULT 'draft',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(finding_id) REFERENCES findings(id) ON DELETE CASCADE
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor TEXT DEFAULT 'system',
                action TEXT NOT NULL,
                details TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)

        audit_columns = {row["name"] for row in conn.execute("PRAGMA table_info(audit_logs)").fetchall()}
        if "integrity_prev_hash" not in audit_columns:
            conn.execute("ALTER TABLE audit_logs ADD COLUMN integrity_prev_hash TEXT")
        if "integrity_hash" not in audit_columns:
            conn.execute("ALTER TABLE audit_logs ADD COLUMN integrity_hash TEXT")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_logs_integrity ON audit_logs(integrity_hash)")

        # Tabel Scan Logs (Untuk Live Terminal)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scan_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_job_id INTEGER NOT NULL,
                message TEXT NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(scan_job_id) REFERENCES scan_jobs(id) ON DELETE CASCADE
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS user_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                expires_at INTEGER NOT NULL,
                revoked_at INTEGER,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin', 'analyst', 'reviewer', 'viewer')),
                is_active INTEGER NOT NULL DEFAULT 1 CHECK(is_active IN (0, 1)),
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)


        conn.execute("""
            CREATE TABLE IF NOT EXISTS sensor_credentials (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sensor_id TEXT NOT NULL UNIQUE,
                platform TEXT NOT NULL,
                hostname TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                created_by TEXT NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                last_seen_at DATETIME,
                revoked_at DATETIME
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_sensor_credentials_active ON sensor_credentials(sensor_id, revoked_at)")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS sensor_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT NOT NULL UNIQUE,
                sensor_id TEXT NOT NULL,
                platform TEXT NOT NULL,
                hostname TEXT NOT NULL,
                event_type TEXT NOT NULL,
                event_time TEXT NOT NULL,
                process_name TEXT,
                process_id INTEGER,
                details_json TEXT NOT NULL DEFAULT '{}',
                received_by TEXT NOT NULL,
                received_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_sensor_events_host_time ON sensor_events(hostname, event_time)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_sensor_events_type_time ON sensor_events(event_type, event_time)")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS threat_incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_id TEXT NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                confidence REAL NOT NULL,
                hostname TEXT NOT NULL,
                platform TEXT NOT NULL,
                summary TEXT NOT NULL,
                event_count INTEGER NOT NULL DEFAULT 1,
                status TEXT NOT NULL DEFAULT 'open',
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                related_event_ids TEXT NOT NULL DEFAULT '[]',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_threat_incidents_status_severity ON threat_incidents(status, severity)")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS apk_analysis_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                program_id INTEGER NOT NULL,
                filename TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                finding_count INTEGER NOT NULL DEFAULT 0,
                report_json TEXT NOT NULL,
                created_by TEXT NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(program_id) REFERENCES programs(id) ON DELETE CASCADE
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_apk_reports_program_created ON apk_analysis_reports(program_id, created_at)")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS source_code_analysis_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                program_id INTEGER NOT NULL,
                filename TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                finding_count INTEGER NOT NULL DEFAULT 0,
                report_json TEXT NOT NULL,
                created_by TEXT NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(program_id) REFERENCES programs(id) ON DELETE CASCADE
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_source_reports_program_created ON source_code_analysis_reports(program_id, created_at)")



        conn.commit()
