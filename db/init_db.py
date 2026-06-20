import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), 'jobs.db')

def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with get_conn() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scan_jobs (
                job_id      TEXT PRIMARY KEY,
                status      TEXT NOT NULL DEFAULT 'running',
                progress    INTEGER DEFAULT 0,
                total       INTEGER DEFAULT 0,
                created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
                completed_at DATETIME
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scan_findings (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                job_id      TEXT NOT NULL,
                policy_name TEXT NOT NULL,
                risk_score  INTEGER DEFAULT 0,
                severity    TEXT,
                findings    TEXT,
                ai_summary  TEXT,
                ai_attack   TEXT,
                ai_remediation TEXT,
                ai_compliance  TEXT,
                created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (job_id) REFERENCES scan_jobs(job_id)
            )
        """)
        conn.commit()

if __name__ == '__main__':
    init_db()
    print("Database initialized at", DB_PATH)
