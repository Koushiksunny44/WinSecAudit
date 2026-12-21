"""SQLite storage for audit runs, so score history/trends can be shown."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from .findings import build_findings
from .scoring import score_audit

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    audit_id TEXT PRIMARY KEY,
    hostname TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    is_sample INTEGER NOT NULL DEFAULT 0,
    score REAL NOT NULL,
    grade TEXT NOT NULL,
    coverage_percent REAL NOT NULL,
    raw_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    audit_id TEXT NOT NULL REFERENCES runs(audit_id) ON DELETE CASCADE,
    control TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL,
    severity TEXT NOT NULL,
    summary TEXT NOT NULL,
    remediation TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_runs_collected ON runs(collected_at);
"""


def connect(db_path: str | Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(_SCHEMA)
    return conn


def store_run(db_path: str | Path, audit: dict[str, Any]) -> dict[str, Any]:
    """Insert (or replace) one audit run plus its findings. Returns score dict."""
    result = score_audit(audit)
    findings = build_findings(audit)
    with connect(db_path) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO runs VALUES (?,?,?,?,?,?,?,?)",
            (
                audit["audit_id"],
                audit["hostname"],
                audit["collected_at"],
                1 if audit.get("is_sample") else 0,
                result.score,
                result.grade,
                result.coverage_percent,
                json.dumps(audit),
            ),
        )
        conn.execute("DELETE FROM findings WHERE audit_id = ?", (audit["audit_id"],))
        conn.executemany(
            "INSERT INTO findings VALUES (?,?,?,?,?,?,?)",
            [
                (audit["audit_id"], f.control, f.title, f.status, f.severity, f.summary, f.remediation)
                for f in findings
            ],
        )
    return result.to_dict()


def list_runs(db_path: str | Path, hostname: str | None = None) -> list[dict[str, Any]]:
    """All stored runs, oldest first (trend order)."""
    if not Path(db_path).exists():
        return []
    query = "SELECT audit_id, hostname, collected_at, is_sample, score, grade, coverage_percent FROM runs"
    params: tuple[Any, ...] = ()
    if hostname:
        query += " WHERE hostname = ?"
        params = (hostname,)
    query += " ORDER BY collected_at ASC"
    with connect(db_path) as conn:
        return [dict(row) for row in conn.execute(query, params)]


def get_run(db_path: str | Path, audit_id: str) -> dict[str, Any] | None:
    if not Path(db_path).exists():
        return None
    with connect(db_path) as conn:
        row = conn.execute("SELECT raw_json FROM runs WHERE audit_id = ?", (audit_id,)).fetchone()
    return json.loads(row["raw_json"]) if row else None
