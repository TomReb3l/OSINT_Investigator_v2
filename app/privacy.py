"""Strict investigator privacy (v2.21.0).

Access model:
- admin (or local open mode) sees everything: the central picture.
- an investigator/viewer sees only cases/investigations they own
  (created), are assigned, or that were explicitly shared with them
  (case_members for cases, investigation_shares for single
  investigations). Legacy cases without members are NOT open any
  more; they belong to creator/assignee/admin only.
- DEMO cases: admin, or users they were explicitly shared with.
- Sharing a case shares its contents; sharing one investigation
  shares only that investigation (plus its pivots/notes), never the
  rest of its case.
"""
from __future__ import annotations

import shutil

from . import db

LEVELS = ("viewer", "editor")


def ensure_tables() -> None:
    with db.connect() as conn:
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


def is_demo(user: dict | None) -> bool:
    return bool(user) and bool(user.get("is_demo")) and not user.get("open_mode")


# "open_mode" is the single local user when authentication is disabled.
def is_admin(user: dict | None) -> bool:
    return bool(user) and not is_demo(user) and (user.get("open_mode")
                           or user.get("role") == "admin")


# The "viewer" role never gets more than read access, whatever was granted.
def _cap(user: dict, level: str | None) -> str | None:
    if level and user.get("role") == "viewer":
        return "viewer"
    return level


def _case_row(case_id):
    if case_id is None:
        return None
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM cases WHERE id=?",
                           (case_id,)).fetchone()
    return dict(row) if row else None


def case_members(case_id: int) -> list[dict]:
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT * FROM case_members WHERE case_id=? ORDER BY username",
            (case_id,)).fetchall()
    return [dict(r) for r in rows]


def case_level(user: dict, case: dict) -> str | None:
    """'editor' | 'viewer' | None — strict, no legacy open access."""
    if is_demo(user):
        return None  # ephemeral demo: no stored cases, ever
    if is_admin(user):
        return "editor"
    if not user or not case:
        return None
    username = user.get("username")
    member_level = next((m["role"] for m in case_members(case["id"])
                         if m["username"] == username), None)
    if case.get("is_demo"):
        # DEMO: admin or explicit share only (creator alone is not
        # enough once another investigator created it).
        return _cap(user, member_level)
    if username in (case.get("created_by"), case.get("assignee") or ""):
        return _cap(user, "editor")
    return _cap(user, member_level)


def accessible_case_ids(user: dict):
    """None = all (admin/open); else set of accessible case ids."""
    if is_demo(user):
        return set()
    if is_admin(user):
        return None
    username = user.get("username")
    with db.connect() as conn:
        cases = conn.execute(
            "SELECT id, created_by, assignee, is_demo FROM cases").fetchall()
        mine = {r[0] for r in conn.execute(
            "SELECT case_id FROM case_members WHERE username=?",
            (username,)).fetchall()}
    out = set()
    for c in cases:
        if c["is_demo"]:
            if c["id"] in mine:
                out.add(c["id"])
        elif username in (c["created_by"], c["assignee"] or "") \
                or c["id"] in mine:
            out.add(c["id"])
    return out


def investigation_shares(inv_id: int) -> list[dict]:
    ensure_tables()
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT * FROM investigation_shares "
            "WHERE investigation_id=? ORDER BY username",
            (inv_id,)).fetchall()
    return [dict(r) for r in rows]


def _share_level(username: str, inv_id) -> str | None:
    if inv_id is None:
        return None
    ensure_tables()
    with db.connect() as conn:
        row = conn.execute(
            "SELECT level FROM investigation_shares "
            "WHERE investigation_id=? AND username=?",
            (inv_id, username)).fetchone()
    return row["level"] if row else None


# Central access rule. Returns "editor", "viewer" or None (no access). Other
# *_level functions follow the same convention.
def investigation_level(user: dict, inv: dict) -> str | None:
    if is_demo(user):
        return None
    if is_admin(user):
        return "editor"
    if not user or not inv:
        return None
    username = user.get("username")
    case = _case_row(inv.get("case_id")) if inv.get("case_id") else None
    if case and case.get("is_demo"):
        level = case_level(user, case) or _share_level(username, inv.get("id"))
        return _cap(user, level)
    if inv.get("created_by") == username:
        return _cap(user, "editor")
    level = _share_level(username, inv.get("id"))
    if level:
        return _cap(user, level)
    if case:
        return case_level(user, case)
    return None


# Returns the ids the user may see; None means "no restriction" (admin), an
# empty set means nothing.
def accessible_investigation_ids(user: dict):
    if is_demo(user):
        return set()
    if is_admin(user):
        return None
    username = user.get("username")
    ensure_tables()
    cases = accessible_case_ids(user) or set()
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT i.id, i.case_id, i.created_by, "
            "COALESCE(c.is_demo,0) AS is_demo FROM investigations i "
            "LEFT JOIN cases c ON c.id=i.case_id").fetchall()
        shared = {r[0] for r in conn.execute(
            "SELECT investigation_id FROM investigation_shares "
            "WHERE username=?", (username,)).fetchall()}
    out = set()
    for r in rows:
        if r["is_demo"]:
            if r["case_id"] in cases or r["id"] in shared:
                out.add(r["id"])
        elif r["created_by"] == username or r["id"] in shared \
                or r["case_id"] in cases:
            out.add(r["id"])
    return out


def _fetch(table: str, ref_id):
    if ref_id is None:
        return None
    with db.connect() as conn:
        row = conn.execute(f"SELECT * FROM {table} WHERE id=?",
                           (ref_id,)).fetchone()
    return dict(row) if row else None


# Access to a note.
def note_level(user: dict, note: dict) -> str | None:
    if is_demo(user):
        return None
    if is_admin(user):
        return "editor"
    if note.get("author") == user.get("username"):
        return _cap(user, "editor")
    if note.get("investigation_id"):
        inv = _fetch("investigations", note["investigation_id"])
        if inv:
            level = investigation_level(user, inv)
            if level:
                return level
    if note.get("case_id"):
        case = _case_row(note["case_id"])
        if case:
            return case_level(user, case)
    return None


# Access to captured web evidence.
def evidence_level(user: dict, ev: dict) -> str | None:
    if is_demo(user):
        return None
    if is_admin(user):
        return "editor"
    if ev.get("captured_by") == user.get("username"):
        # DEMO evidence follows the DEMO case rule.
        case = _case_row(ev.get("case_id")) if ev.get("case_id") else None
        if not (case and case.get("is_demo")):
            return _cap(user, "editor")
    if ev.get("case_id"):
        case = _case_row(ev["case_id"])
        if case:
            return case_level(user, case)
    return None


# Access to a pivot suggestion, inherited from where it came from.
def pivot_level(user: dict, pivot: dict) -> str | None:
    if is_demo(user):
        return None
    if is_admin(user):
        return "editor"
    if pivot.get("source_investigation_id"):
        inv = _fetch("investigations", pivot["source_investigation_id"])
        if inv:
            level = investigation_level(user, inv)
            if level:
                return level
    if pivot.get("source_evidence_id"):
        ev = _fetch("web_evidence", pivot["source_evidence_id"])
        if ev:
            level = evidence_level(user, ev)
            if level:
                return level
    if pivot.get("created_by") == user.get("username"):
        case = _case_row(pivot.get("case_id")) if pivot.get("case_id") else None
        if not (case and case.get("is_demo")):
            return _cap(user, "editor")
    if pivot.get("case_id"):
        case = _case_row(pivot["case_id"])
        if case:
            return case_level(user, case)
    return None


def row_accessible(user: dict, row: dict) -> bool:
    """Generic ACL for mixed result rows (search/dashboard/audit/...).

    A row is visible only if it belongs to the user, was shared with
    them, or sits in a case they can access. Rows with no owner/case
    linkage are admin-only."""
    if is_demo(user):
        return False
    if is_admin(user):
        return True
    if not user or not isinstance(row, dict):
        return False
    username = user.get("username")
    kind = row.get("kind")
    ref_id = row.get("ref_id")
    if kind == "case" and ref_id is not None:
        case = _case_row(ref_id)
        return bool(case and case_level(user, case))
    if kind == "investigation" and ref_id is not None:
        inv = _fetch("investigations", ref_id)
        return bool(inv and investigation_level(user, inv))
    if kind == "note" and ref_id is not None:
        note = _fetch("notes", ref_id)
        return bool(note and note_level(user, note))
    if kind in ("web_evidence", "evidence") and ref_id is not None:
        ev = _fetch("web_evidence", ref_id)
        return bool(ev and evidence_level(user, ev))
    if kind == "pivot" and ref_id is not None:
        pivot = _fetch("pivots", ref_id)
        return bool(pivot and pivot_level(user, pivot))
    # Audit rows: own actions, or accessible case/investigation.
    if "actor" in row and "action" in row:
        if row.get("actor") == username:
            return True
        if row.get("investigation_id"):
            inv = _fetch("investigations", row["investigation_id"])
            if inv and investigation_level(user, inv):
                return True
        if row.get("case_id"):
            case = _case_row(row["case_id"])
            return bool(case and case_level(user, case))
        return False
    # Investigation-like rows.
    if row.get("target") is not None and row.get("type") is not None \
            and ("created_by" in row or row.get("id") is not None):
        inv = row if row.get("created_by") else _fetch(
            "investigations", row.get("id"))
        return bool(inv and investigation_level(user, inv))
    if "author" in row and "body" in row:
        return bool(note_level(user, row))
    if "captured_by" in row:
        return bool(evidence_level(user, row))
    if "source_entity" in row or ("value" in row and "status" in row
                                  and "normalized" in row):
        return bool(pivot_level(user, row))
    if row.get("investigation_id"):
        inv = _fetch("investigations", row["investigation_id"])
        if inv and investigation_level(user, inv):
            return True
    if row.get("case_id"):
        case = _case_row(row["case_id"])
        return bool(case and case_level(user, case))
    if row.get("created_by") == username:
        return True
    return False


# Drops rows the user may not see; use it on every list returned to a user.
def filter_rows(user: dict, rows: list[dict]) -> list[dict]:
    if is_demo(user):
        return []
    if is_admin(user):
        return rows
    return [r for r in rows if row_accessible(user, r)]


def can_manage_investigation_shares(user: dict, inv: dict) -> bool:
    if is_demo(user):
        return False
    if is_admin(user):
        return True
    username = user.get("username")
    if inv.get("created_by") == username:
        case = _case_row(inv.get("case_id")) if inv.get("case_id") else None
        if not (case and case.get("is_demo")):
            return True
    case = _case_row(inv.get("case_id")) if inv.get("case_id") else None
    return bool(case and username in (case.get("created_by"),
                                       case.get("assignee") or ""))


def recipients_for_investigation(inv: dict) -> list[dict]:
    """Who may be notified about this investigation: admins, owner,
    explicit share recipients and case owner/assignee/members."""
    ensure_tables()
    names: dict[str, str] = {}
    with db.connect() as conn:
        for r in conn.execute(
                "SELECT username, role FROM users WHERE active=1 "
                "AND role='admin' AND COALESCE(is_demo,0)=0").fetchall():
            names[r["username"]] = r["role"]
        if inv.get("created_by"):
            row = conn.execute(
                "SELECT username, role FROM users WHERE username=? "
                "AND active=1 AND COALESCE(is_demo,0)=0", (inv["created_by"],)).fetchone()
            if row:
                names[row["username"]] = row["role"]
        for r in conn.execute(
                "SELECT s.username, u.role FROM investigation_shares s "
                "JOIN users u ON u.username=s.username AND u.active=1 "
                "WHERE s.investigation_id=? AND COALESCE(u.is_demo,0)=0", (inv.get("id"),)).fetchall():
            names[r["username"]] = r["role"]
        if inv.get("case_id"):
            case = _case_row(inv["case_id"])
            wanted = set()
            if case:
                wanted |= {case.get("created_by"), case.get("assignee")}
            wanted |= {m["username"] for m in case_members(inv["case_id"])}
            for name in wanted:
                if not name:
                    continue
                row = conn.execute(
                    "SELECT username, role FROM users WHERE username=? "
                    "AND active=1 AND COALESCE(is_demo,0)=0", (name,)).fetchone()
                if row:
                    names[row["username"]] = row["role"]
    if inv.get("case_id"):
        case = _case_row(inv["case_id"])
        if case and case.get("is_demo"):
            # DEMO: only admins + explicitly shared/member users.
            allowed = {m["username"] for m in case_members(case["id"])}
            allowed |= {s["username"]
                        for s in investigation_shares(inv["id"])}
            names = {k: v for k, v in names.items()
                     if v == "admin" or k in allowed}
    return [{"username": k, "role": v} for k, v in sorted(names.items())]


# ------------------------------------------------------------------ clearing
_CLEAR_TABLES_KEEP_CASES = (
    "notifications", "watch_checks", "pivots", "notes",
    "investigation_shares", "investigations", "web_evidence",
    "entity_tags", "entity_links", "map_points", "timeline_events",
    "case_comments", "case_checklist", "guidance_dismissals",
    "case_assignment_history", "saved_searches",
)
_CLEAR_TABLES_DELETE_CASES = _CLEAR_TABLES_KEEP_CASES + (
    "case_members", "cases",
)


# Counts what "clear all investigations" would delete, without deleting.
def clear_preview() -> dict:
    ensure_tables()
    counts = {}
    with db.connect() as conn:
        for table in ("investigations", "cases", "web_evidence",
                      "pivots", "notes", "notifications", "watch_checks",
                      "investigation_shares", "case_members"):
            try:
                counts[table] = conn.execute(
                    f"SELECT COUNT(*) c FROM {table}").fetchone()["c"]
            except Exception:
                counts[table] = 0
    return {"counts": counts}


def clear_all(actor: str, keep_cases: bool = True) -> dict:
    """Delete all research content; users/settings/API keys/2FA stay.

    Audit history is wiped too (it contains targets) and replaced by
    one counts-only record. Evidence/upload files are removed;
    backups are kept (that is the point of the pre-clear backup)."""
    ensure_tables()
    before = clear_preview()["counts"]
    tables = (_CLEAR_TABLES_KEEP_CASES if keep_cases
              else _CLEAR_TABLES_DELETE_CASES)
    with db.connect() as conn:
        conn.execute("PRAGMA foreign_keys=OFF")
        for table in tables:
            try:
                conn.execute(f"DELETE FROM {table}")
            except Exception:
                pass
        conn.execute("DELETE FROM audit_log")
        conn.execute("PRAGMA foreign_keys=ON")
    base = db.data_dir()
    removed_files = 0
    for sub in ("evidence", "uploads"):
        root = base / sub
        if root.exists():
            for child in list(root.iterdir()):
                if child.name == ".gitkeep":
                    continue
                if child.is_dir():
                    shutil.rmtree(child, ignore_errors=True)
                else:
                    child.unlink(missing_ok=True)
                removed_files += 1
    details = " ".join(f"{k}={v}" for k, v in sorted(before.items()))
    db.audit(actor, "all_investigations_cleared",
             details=f"keep_cases={keep_cases} files_removed="
                     f"{removed_files} {details}"[:1000])
    return {"ok": True, "keep_cases": keep_cases,
            "deleted_counts": before, "files_removed": removed_files,
            "remaining": clear_preview()["counts"]}
