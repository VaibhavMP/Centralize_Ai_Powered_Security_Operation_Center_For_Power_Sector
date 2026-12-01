"""SQLite persistence layer with non-destructive additive schema and backups."""

from __future__ import annotations

import shutil
import sqlite3
from contextlib import contextmanager
from typing import Iterator

from .config import DB_BACKUP_PATH, DB_DIR, DB_PATH


def ensure_schema() -> None:
    """Create tables if missing without dropping or altering historical rows."""
    DB_DIR.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(DB_PATH, timeout=10.0) as conn:
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS soc_incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_code TEXT UNIQUE NOT NULL,
                timestamp TEXT NOT NULL,
                protocol TEXT NOT NULL,
                attack_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                priority TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Open',
                source_ip TEXT NOT NULL,
                destination_ip TEXT NOT NULL,
                substation_zone TEXT NOT NULL,
                model_used TEXT NOT NULL,
                confidence_or_score REAL NOT NULL,
                score_type TEXT NOT NULL,
                description TEXT NOT NULL,
                recommended_action TEXT NOT NULL,
                cea_guideline_ref TEXT NOT NULL,
                evidence_json TEXT NOT NULL,
                source_dataset TEXT DEFAULT 'Historical OT Capture',
                source_record_index INTEGER
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS analysis_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                run_type TEXT NOT NULL,
                file_name TEXT NOT NULL,
                protocol TEXT NOT NULL,
                total_records INTEGER NOT NULL,
                flagged_records INTEGER NOT NULL,
                summary_json TEXT NOT NULL,
                llm_review_markdown TEXT
            )
            """
        )
        conn.commit()


def create_verified_backup() -> str:
    """Copy current database to backup path before additive migrations if needed."""
    DB_DIR.mkdir(parents=True, exist_ok=True)
    if DB_PATH.exists():
        shutil.copy2(DB_PATH, DB_BACKUP_PATH)
    return str(DB_BACKUP_PATH)


@contextmanager
def get_db() -> Iterator[sqlite3.Connection]:
    """Yield a SQLite connection with Row factory."""
    ensure_schema()
    conn = sqlite3.connect(DB_PATH, timeout=10.0, check_same_thread=False)
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()
