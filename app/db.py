"""SQLite storage layer (stdlib sqlite3, no ORM).

Design notes for investigative use:
- Investigations are evidence records: once stored they are not edited or
  deleted through the API. Only their confidence label may change, and every
  change is written to the audit log.
- The audit log is append-only: there is deliberately no update/delete path.
- Every investigation stores a SHA-256 hash of its canonical result payload
  so tampering with the stored JSON can be detected (chain of custody).
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

_LOCK = threading.Lock()


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def data_dir() -> Path:
    d = Path(os.environ.get("DATA_DIR", "data"))
    d.mkdir(parents=True, exist_ok=True)
    (d / "uploads").mkdir(parents=True, exist_ok=True)
    return d


def db_path() -> Path:
    return data_dir() / "osint.db"


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(db_path(), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    pass_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin','investigator','viewer')),
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    reference TEXT DEFAULT '',
    description TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'ανοικτή',
    legal_basis TEXT DEFAULT '',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS investigations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER REFERENCES cases(id),
    target TEXT NOT NULL,
    type TEXT NOT NULL,
    confidence TEXT NOT NULL DEFAULT 'ανεπιβεβαίωτο',
    result_json TEXT NOT NULL,
    sources_json TEXT NOT NULL DEFAULT '[]',
    sha256 TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER REFERENCES cases(id),
    investigation_id INTEGER REFERENCES investigations(id),
    body TEXT NOT NULL,
    author TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS entity_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL REFERENCES cases(id),
    source_entity TEXT NOT NULL,
    target_entity TEXT NOT NULL,
    relation TEXT DEFAULT 'συνδέεται με',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    case_id INTEGER,
    investigation_id INTEGER,
    details TEXT DEFAULT ''
);
"""


def init_db() -> None:
    with _LOCK, connect() as conn:
        conn.executescript(SCHEMA)


def canonical_hash(payload: dict) -> str:
    """SHA-256 of the canonical (sorted-keys) JSON encoding of a result."""
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def audit(actor: str, action: str, case_id=None, investigation_id=None, details: str = "") -> None:
    with _LOCK, connect() as conn:
        conn.execute(
            "INSERT INTO audit_log (ts, actor, action, case_id, investigation_id, details) VALUES (?,?,?,?,?,?)",
            (utcnow(), actor, action, case_id, investigation_id, details[:1000]),
        )


def row_to_dict(row) -> dict | None:
    return dict(row) if row is not None else None


def investigation_to_dict(row) -> dict:
    d = dict(row)
    d["result"] = json.loads(d.pop("result_json"))
    d["sources"] = json.loads(d.pop("sources_json"))
    return d
