"""
api/db.py
---------
Lightweight SQLite storage for findings. SQLite is the right choice here:
zero setup (no separate DB server an org has to stand up), durable to disk,
fine for the read/write volume a SOC team generates. If this needs to scale
past one box, swap DB_PATH's sqlite3 calls for a Postgres connection --
the schema and queries below are plain SQL and will translate directly.
"""

import sqlite3
import json
import os
import threading
from contextlib import contextmanager
from datetime import datetime, timezone

DB_PATH = os.environ.get("THREAT_INTEL_DB", os.path.join(os.path.dirname(__file__), "..", "findings.db"))

_local = threading.local()


def _get_conn():
    if not hasattr(_local, "conn"):
        _local.conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        _local.conn.row_factory = sqlite3.Row
    return _local.conn


@contextmanager
def get_cursor():
    conn = _get_conn()
    cur = conn.cursor()
    try:
        yield cur
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        cur.close()


def init_db():
    with get_cursor() as cur:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,            -- 'email' | 'url' | 'image' | 'exe'
                target TEXT NOT NULL,          -- filename, URL, or email subject
                submitted_by TEXT,             -- analyst/org identifier (from API key)
                risk_score REAL NOT NULL,
                classification TEXT NOT NULL,  -- CLEAN | LOW | MEDIUM | HIGH
                detail_json TEXT NOT NULL,     -- full structured result, for drill-down
                created_at TEXT NOT NULL
            )
        """)
        cur.execute("CREATE INDEX IF NOT EXISTS idx_findings_kind ON findings(kind)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_findings_classification ON findings(classification)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_findings_created_at ON findings(created_at)")


def insert_finding(kind: str, target: str, submitted_by: str, risk_score: float,
                    classification: str, detail: dict) -> int:
    with get_cursor() as cur:
        cur.execute(
            """INSERT INTO findings (kind, target, submitted_by, risk_score, classification, detail_json, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (kind, target, submitted_by, risk_score, classification, json.dumps(detail),
             datetime.now(timezone.utc).isoformat()),
        )
        return cur.lastrowid


def list_findings(limit: int = 50, offset: int = 0, kind: str = None, classification: str = None) -> list:
    query = "SELECT * FROM findings WHERE 1=1"
    params = []
    if kind:
        query += " AND kind = ?"
        params.append(kind)
    if classification:
        query += " AND classification = ?"
        params.append(classification)
    query += " ORDER BY id DESC LIMIT ? OFFSET ?"
    params += [limit, offset]
    with get_cursor() as cur:
        cur.execute(query, params)
        return [dict(row) for row in cur.fetchall()]


def get_finding(finding_id: int) -> dict:
    with get_cursor() as cur:
        cur.execute("SELECT * FROM findings WHERE id = ?", (finding_id,))
        row = cur.fetchone()
        return dict(row) if row else None


def get_stats() -> dict:
    with get_cursor() as cur:
        cur.execute("SELECT classification, COUNT(*) as count FROM findings GROUP BY classification")
        by_classification = {r["classification"]: r["count"] for r in cur.fetchall()}
        cur.execute("SELECT kind, COUNT(*) as count FROM findings GROUP BY kind")
        by_kind = {r["kind"]: r["count"] for r in cur.fetchall()}
        cur.execute("SELECT COUNT(*) as total FROM findings")
        total = cur.fetchone()["total"]
    return {"total": total, "by_classification": by_classification, "by_kind": by_kind}
