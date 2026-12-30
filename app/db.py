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
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

_LOCK = threading.Lock()


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# DATA_DIR holds everything persistent: database, uploads, evidence and
# backups.
def data_dir() -> Path:
    d = Path(os.environ.get("DATA_DIR", "data"))
    d.mkdir(parents=True, exist_ok=True)
    (d / "uploads").mkdir(parents=True, exist_ok=True)
    (d / "evidence").mkdir(parents=True, exist_ok=True)
    return d


def db_path() -> Path:
    return data_dir() / "osint.db"


@contextmanager
def connect():
    """Yield a connection; commit on success, roll back on error, and
    ALWAYS close. (sqlite3's own ``with conn`` commits but never closes,
    which leaves osint.db locked on Windows — WinError 32.)"""
    conn = sqlite3.connect(db_path(), check_same_thread=False)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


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
CREATE TABLE IF NOT EXISTS web_evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER REFERENCES cases(id),
    url TEXT NOT NULL,
    final_url TEXT NOT NULL,
    title TEXT DEFAULT '',
    status_code INTEGER,
    content_type TEXT DEFAULT '',
    headers_json TEXT NOT NULL DEFAULT '{}',
    redirect_chain_json TEXT NOT NULL DEFAULT '[]',
    note TEXT DEFAULT '',
    text_excerpt TEXT DEFAULT '',
    html_sha256 TEXT DEFAULT '',
    screenshot_sha256 TEXT DEFAULT '',
    text_sha256 TEXT DEFAULT '',
    manifest_sha256 TEXT DEFAULT '',
    screenshot_status TEXT DEFAULT '',
    size_bytes INTEGER DEFAULT 0,
    captured_by TEXT NOT NULL,
    captured_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS pivots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER REFERENCES cases(id),
    source_investigation_id INTEGER REFERENCES investigations(id),
    source_evidence_id INTEGER REFERENCES web_evidence(id),
    source_entity TEXT DEFAULT '',
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    normalized TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','investigated','dismissed')),
    investigated_investigation_id INTEGER REFERENCES investigations(id),
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS watch_checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id INTEGER NOT NULL REFERENCES investigations(id),
    case_id INTEGER REFERENCES cases(id),
    checked_at TEXT NOT NULL,
    checked_by TEXT NOT NULL,
    changed INTEGER NOT NULL DEFAULT 0,
    diff_json TEXT NOT NULL DEFAULT '[]',
    summary TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_by TEXT DEFAULT '',
    updated_at TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS api_keys (
    provider TEXT PRIMARY KEY,
    ciphertext TEXT NOT NULL,
    last4 TEXT DEFAULT '',
    updated_by TEXT DEFAULT '',
    updated_at TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    role TEXT DEFAULT '',
    case_id INTEGER REFERENCES cases(id),
    investigation_id INTEGER REFERENCES investigations(id),
    watch_check_id INTEGER REFERENCES watch_checks(id),
    kind TEXT NOT NULL DEFAULT 'watch_change',
    title_el TEXT NOT NULL DEFAULT '',
    title_en TEXT NOT NULL DEFAULT '',
    summary_el TEXT NOT NULL DEFAULT '',
    summary_en TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'normal',
    dedupe_key TEXT NOT NULL DEFAULT '',
    is_read INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    read_at TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_notif_user ON notifications(username, is_read, id);
CREATE TABLE IF NOT EXISTS user_prefs (
    username TEXT PRIMARY KEY,
    guide_seen_version TEXT DEFAULT '',
    updated_at TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_watch_inv ON watch_checks(investigation_id);
CREATE INDEX IF NOT EXISTS idx_pivots_case_status ON pivots(case_id, status);
CREATE INDEX IF NOT EXISTS idx_evidence_case ON web_evidence(case_id);
"""


# Creates the schema and applies additive migrations to older databases. Safe
# to run on every start.
def init_db() -> None:
    with _LOCK, connect() as conn:
        conn.executescript(SCHEMA)
        # Additive migration for pre-Sprint-1 databases: normalized target
        # for cross-case "seen before" matching, backfilled once.
        columns = {row[1] for row in conn.execute("PRAGMA table_info(investigations)")}
        if "normalized_target" not in columns:
            conn.execute("ALTER TABLE investigations ADD COLUMN normalized_target TEXT DEFAULT ''")
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_inv_normalized "
            "ON investigations(normalized_target)")
        # v2.4.0 additive migrations (Sprint 4-6 parity). Existing rows
        # keep defaults; stored result_json/sha256 are never rewritten.
        case_cols = {row[1] for row in conn.execute("PRAGMA table_info(cases)")}
        for col, ddl in (
            ("priority", "TEXT NOT NULL DEFAULT 'κανονική'"),
            ("investigator_name", "TEXT DEFAULT ''"),
            ("investigator_unit", "TEXT DEFAULT ''"),
            ("executive_summary", "TEXT DEFAULT ''"),
        ):
            if col not in case_cols:
                conn.execute(f"ALTER TABLE cases ADD COLUMN {col} {ddl}")
        inv_cols = {row[1] for row in conn.execute(
            "PRAGMA table_info(investigations)")}
        for col, ddl in (
            ("pinned", "INTEGER NOT NULL DEFAULT 0"),
            ("watched", "INTEGER NOT NULL DEFAULT 0"),
            ("starred_findings_json", "TEXT NOT NULL DEFAULT '[]'"),
            ("manual_checks_json", "TEXT NOT NULL DEFAULT '[]'"),
        ):
            if col not in inv_cols:
                conn.execute(f"ALTER TABLE investigations ADD COLUMN {col} {ddl}")
        # v2.7.0 Sprint 7: manual entity links gain note/confidence/edit audit.
        link_cols = {row[1] for row in conn.execute("PRAGMA table_info(entity_links)")}
        for col, ddl in (
            ("note", "TEXT DEFAULT ''"),
            ("confidence", "TEXT NOT NULL DEFAULT 'ανεπιβεβαίωτο'"),
            ("updated_by", "TEXT DEFAULT ''"),
            ("updated_at", "TEXT DEFAULT ''"),
        ):
            if col not in link_cols:
                conn.execute(f"ALTER TABLE entity_links ADD COLUMN {col} {ddl}")
        # 1.5.2: Greek display copy of a result recorded in English.
        inv_columns = {row[1] for row in conn.execute("PRAGMA table_info(investigations)")}
        if "result_el_json" not in inv_columns:
            conn.execute("ALTER TABLE investigations ADD COLUMN result_el_json TEXT DEFAULT ''")
        # 1.5.0: which source reported a pivot, for its provenance chain.
        pivot_cols = {row[1] for row in conn.execute("PRAGMA table_info(pivots)")}
        if "source" not in pivot_cols:
            conn.execute("ALTER TABLE pivots ADD COLUMN source TEXT DEFAULT ''")
        # v2.10.0: admin user management + retention/legal hold/trash.
        user_cols = {row[1] for row in conn.execute("PRAGMA table_info(users)")}
        for col, ddl in (
            ("force_password_change", "INTEGER NOT NULL DEFAULT 0"),
            ("expires_at", "TEXT DEFAULT ''"),
            ("last_login_at", "TEXT DEFAULT ''"),
            ("password_changed_at", "TEXT DEFAULT ''"),
            ("locked_until", "TEXT DEFAULT ''"),
            ("failed_logins", "INTEGER NOT NULL DEFAULT 0"),
        ):
            if col not in user_cols:
                conn.execute(f"ALTER TABLE users ADD COLUMN {col} {ddl}")
        case_cols = {row[1] for row in conn.execute("PRAGMA table_info(cases)")}
        if "legal_hold" not in case_cols:
            conn.execute("ALTER TABLE cases ADD COLUMN legal_hold INTEGER NOT NULL DEFAULT 0")
        inv_cols = {row[1] for row in conn.execute("PRAGMA table_info(investigations)")}
        for col, ddl in (
            ("legal_hold", "INTEGER NOT NULL DEFAULT 0"),
            ("deleted_at", "TEXT DEFAULT ''"),
            ("purge_after", "TEXT DEFAULT ''"),
            ("deleted_reason", "TEXT DEFAULT ''"),
            ("retention_warned_at", "TEXT DEFAULT ''"),
            ("retention_warning_level", "INTEGER NOT NULL DEFAULT 0"),
        ):
            if col not in inv_cols:
                conn.execute(f"ALTER TABLE investigations ADD COLUMN {col} {ddl}")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_inv_deleted ON investigations(deleted_at)")
        # v2.11.0 Sprint 11 workspace: richer notes, tags, saved
        # searches, DEMO training cases. All additive.
        note_cols = {row[1] for row in conn.execute("PRAGMA table_info(notes)")}
        for col, ddl in (
            ("title", "TEXT DEFAULT ''"),
            ("tags_json", "TEXT NOT NULL DEFAULT '[]'"),
            ("pinned", "INTEGER NOT NULL DEFAULT 0"),
            ("entity_ref", "TEXT DEFAULT ''"),
            ("updated_at", "TEXT DEFAULT ''"),
            ("updated_by", "TEXT DEFAULT ''"),
        ):
            if col not in note_cols:
                conn.execute(f"ALTER TABLE notes ADD COLUMN {col} {ddl}")
        case_cols = {row[1] for row in conn.execute("PRAGMA table_info(cases)")}
        if "is_demo" not in case_cols:
            conn.execute(
                "ALTER TABLE cases ADD COLUMN is_demo INTEGER NOT NULL DEFAULT 0")
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS entity_tags (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT NOT NULL CHECK (kind IN ('case','investigation')),
            ref_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            color TEXT NOT NULL DEFAULT 'blue',
            created_by TEXT DEFAULT '',
            created_at TEXT DEFAULT '',
            UNIQUE(kind, ref_id, name)
        );
        CREATE INDEX IF NOT EXISTS idx_entity_tags_ref
            ON entity_tags(kind, ref_id);
        CREATE INDEX IF NOT EXISTS idx_entity_tags_name
            ON entity_tags(name);
        CREATE TABLE IF NOT EXISTS saved_searches (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            name TEXT NOT NULL,
            filters_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            updated_at TEXT DEFAULT '',
            UNIQUE(username, name)
        );
        CREATE INDEX IF NOT EXISTS idx_notes_case ON notes(case_id, pinned, id);
        CREATE TABLE IF NOT EXISTS map_points (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL REFERENCES cases(id),
            title TEXT NOT NULL,
            note TEXT DEFAULT '',
            lat REAL NOT NULL,
            lon REAL NOT NULL,
            place TEXT DEFAULT '',
            approximate INTEGER NOT NULL DEFAULT 0,
            investigation_id INTEGER REFERENCES investigations(id),
            entity_ref TEXT DEFAULT '',
            created_by TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT DEFAULT '',
            updated_by TEXT DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_map_points_case ON map_points(case_id);
        CREATE TABLE IF NOT EXISTS timeline_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL REFERENCES cases(id),
            title TEXT NOT NULL,
            note TEXT DEFAULT '',
            starts_at TEXT NOT NULL,
            ends_at TEXT DEFAULT '',
            investigation_id INTEGER REFERENCES investigations(id),
            entity_ref TEXT DEFAULT '',
            created_by TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT DEFAULT '',
            updated_by TEXT DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_timeline_events_case
            ON timeline_events(case_id, starts_at);
        """)
        # v2.13.0 Sprint 13: templates/checklist, collaboration
        # (assignee/members/comments), import note/confidence on pivots.
        case_cols = {row[1] for row in conn.execute("PRAGMA table_info(cases)")}
        for col, ddl in (("template_id", "TEXT DEFAULT ''"),
                         ("assignee", "TEXT DEFAULT ''")):
            if col not in case_cols:
                conn.execute(f"ALTER TABLE cases ADD COLUMN {col} {ddl}")
        pivot_cols = {row[1] for row in conn.execute("PRAGMA table_info(pivots)")}
        for col, ddl in (("note", "TEXT DEFAULT ''"),
                         ("confidence", "TEXT NOT NULL DEFAULT 'ανεπιβεβαίωτο'")):
            if col not in pivot_cols:
                conn.execute(f"ALTER TABLE pivots ADD COLUMN {col} {ddl}")
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS case_checklist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL REFERENCES cases(id),
            label_el TEXT NOT NULL,
            label_en TEXT DEFAULT '',
            note TEXT DEFAULT '',
            done INTEGER NOT NULL DEFAULT 0,
            done_by TEXT DEFAULT '',
            done_at TEXT DEFAULT '',
            sort INTEGER NOT NULL DEFAULT 0,
            created_by TEXT DEFAULT '',
            created_at TEXT DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_checklist_case
            ON case_checklist(case_id, sort);
        CREATE TABLE IF NOT EXISTS case_templates_custom (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT DEFAULT '',
            checklist_json TEXT NOT NULL DEFAULT '[]',
            suggested_json TEXT NOT NULL DEFAULT '[]',
            key_entities_json TEXT NOT NULL DEFAULT '[]',
            warnings_json TEXT NOT NULL DEFAULT '[]',
            note_skeleton TEXT DEFAULT '',
            created_by TEXT DEFAULT '',
            created_at TEXT DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS case_members (
            case_id INTEGER NOT NULL REFERENCES cases(id),
            username TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'viewer'
                CHECK (role IN ('viewer','editor')),
            added_by TEXT DEFAULT '',
            created_at TEXT DEFAULT '',
            PRIMARY KEY (case_id, username)
        );
        CREATE INDEX IF NOT EXISTS idx_case_members_user
            ON case_members(username);
        CREATE TABLE IF NOT EXISTS case_assignment_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL REFERENCES cases(id),
            from_user TEXT DEFAULT '',
            to_user TEXT DEFAULT '',
            actor TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS case_comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL REFERENCES cases(id),
            author TEXT NOT NULL,
            body TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_case_comments_case
            ON case_comments(case_id, id);
        """)
        # v2.14.0 Sprint 14: TOTP 2FA, backup codes, pending 2FA
        # challenges, session idle/scope. All additive.
        user_cols = {row[1] for row in conn.execute("PRAGMA table_info(users)")}
        for col, ddl in (
            ("totp_secret_enc", "TEXT DEFAULT ''"),
            ("totp_pending_enc", "TEXT DEFAULT ''"),
            ("totp_pending_expires", "TEXT DEFAULT ''"),
            ("totp_enabled", "INTEGER NOT NULL DEFAULT 0"),
            ("totp_enrolled_at", "TEXT DEFAULT ''"),
            ("totp_last_step", "INTEGER NOT NULL DEFAULT -1"),
            ("totp_failed", "INTEGER NOT NULL DEFAULT 0"),
            ("totp_locked_until", "TEXT DEFAULT ''"),
            ("totp_grace_until", "TEXT DEFAULT ''"),
            # v2.31.2 ephemeral test/demo accounts: no research history.
            ("is_demo", "INTEGER NOT NULL DEFAULT 0"),
        ):
            if col not in user_cols:
                conn.execute(f"ALTER TABLE users ADD COLUMN {col} {ddl}")
        sess_cols = {row[1] for row in conn.execute(
            "PRAGMA table_info(sessions)")}
        for col, ddl in (
            ("last_seen_at", "TEXT DEFAULT ''"),
            ("scope", "TEXT NOT NULL DEFAULT 'full'"),
        ):
            if col not in sess_cols:
                conn.execute(f"ALTER TABLE sessions ADD COLUMN {col} {ddl}")
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS totp_backup_codes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id),
            code_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            used_at TEXT DEFAULT '',
            created_at TEXT DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_totp_backup_user
            ON totp_backup_codes(user_id);
        CREATE TABLE IF NOT EXISTS pending_2fa (
            token_hash TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id),
            attempts INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        );
        """)
        # v2.15.0 guidance: dismissed/snoozed/done suggestions per case.
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS guidance_dismissals (
            case_id INTEGER NOT NULL REFERENCES cases(id),
            suggestion_key TEXT NOT NULL,
            state TEXT NOT NULL DEFAULT 'dismissed'
                CHECK (state IN ('dismissed','snoozed','done')),
            snooze_until TEXT DEFAULT '',
            username TEXT DEFAULT '',
            created_at TEXT DEFAULT '',
            updated_at TEXT DEFAULT '',
            PRIMARY KEY (case_id, suggestion_key)
        );
        CREATE INDEX IF NOT EXISTS idx_guidance_case
            ON guidance_dismissals(case_id);
        """)
        # v2.21.0 strict investigator privacy: per-investigation shares.
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS investigation_shares (
            investigation_id INTEGER NOT NULL
                REFERENCES investigations(id),
            username TEXT NOT NULL,
            level TEXT NOT NULL DEFAULT 'viewer'
                CHECK (level IN ('viewer','editor')),
            shared_by TEXT DEFAULT '',
            created_at TEXT DEFAULT '',
            PRIMARY KEY (investigation_id, username)
        );
        CREATE INDEX IF NOT EXISTS idx_inv_shares_user
            ON investigation_shares(username);
        """)
        rows = conn.execute(
            "SELECT id, type, target FROM investigations "
            "WHERE normalized_target IS NULL OR normalized_target=''").fetchall()
        if rows:
            from .entities import normalize_target
            for row in rows:
                conn.execute(
                    "UPDATE investigations SET normalized_target=? WHERE id=?",
                    (normalize_target(row[1], row[2]), row[0]))


def evidence_dir(evidence_id: int) -> Path:
    d = data_dir() / "evidence" / str(int(evidence_id))
    d.mkdir(parents=True, exist_ok=True)
    return d


def evidence_to_dict(row) -> dict:
    d = dict(row)
    d["headers"] = json.loads(d.pop("headers_json") or "{}")
    d["redirect_chain"] = json.loads(d.pop("redirect_chain_json") or "[]")
    d["has_screenshot"] = bool(d.get("screenshot_sha256"))
    return d


def canonical_hash(payload: dict) -> str:
    """SHA-256 of the canonical (sorted-keys) JSON encoding of a result."""
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# Activity log: who did what, and when.
def audit(actor: str, action: str, case_id=None, investigation_id=None, details: str = "") -> None:
    with _LOCK, connect() as conn:
        conn.execute(
            "INSERT INTO audit_log (ts, actor, action, case_id, investigation_id, details) VALUES (?,?,?,?,?,?)",
            (utcnow(), actor, action, case_id, investigation_id, details[:1000]),
        )


def greek_copy(investigation_id: int) -> dict | None:
    """Greek display version of a result that was recorded in English.

    The stored record and its hash stay as produced; this copy is only for
    showing the findings to a Greek-speaking reader.
    """
    with connect() as conn:
        row = conn.execute("SELECT result_el_json FROM investigations WHERE id=?",
                           (investigation_id,)).fetchone()
    return json.loads(row[0]) if row and row[0] else None


def official_checks(investigation: dict) -> list[dict]:
    """Manual records of an official lookup (foritotita, OpenCar).

    Findings recorded from a search or a link do not tick those off.
    """
    return [c for c in investigation.get("manual_checks") or []
            if c.get("kind") != "finding"]


def investigation_to_dict(row) -> dict:
    d = dict(row)
    d["result"] = json.loads(d.pop("result_json"))
    d.pop("result_el_json", None)  # display only: see greek_copy()
    d["sources"] = json.loads(d.pop("sources_json"))
    for key in ("starred_findings_json", "manual_checks_json"):
        raw = d.pop(key, "[]") or "[]"
        try:
            d[key[:-5]] = json.loads(raw)
        except Exception:
            d[key[:-5]] = []
    d["pinned"] = bool(d.get("pinned"))
    d["watched"] = bool(d.get("watched"))
    d["legal_hold"] = bool(d.get("legal_hold"))
    d["in_trash"] = bool(d.get("deleted_at"))
    return d
