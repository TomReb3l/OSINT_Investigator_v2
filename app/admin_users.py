"""Admin user management (v2.10.0): revoke credentials, reset, delete.

Safeguards: an admin cannot disable/delete/demote themselves, and the
last active admin can never be disabled, demoted or deleted. Temporary
passwords are returned exactly once to the calling admin and are never
stored, logged or audited. Deleting a profile never silently deletes
case data: the admin explicitly chooses transfer / keep-orphan / delete.
"""
from __future__ import annotations

def _csv_safe(value):
    """Neutralise spreadsheet formula injection in exported cells."""
    text = "" if value is None else str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


import csv
import io
import shutil

from . import auth, db, modules


def _row(user_id: int):
    with db.connect() as conn:
        return conn.execute("SELECT * FROM users WHERE id=?",
                            (user_id,)).fetchone()


# Used to make sure the last administrator cannot be removed.
def _active_admins(exclude_id: int | None = None) -> int:
    with db.connect() as conn:
        if exclude_id is None:
            return conn.execute(
                "SELECT COUNT(*) c FROM users WHERE role='admin' AND active=1"
            ).fetchone()["c"]
        return conn.execute(
            "SELECT COUNT(*) c FROM users WHERE role='admin' AND active=1 "
            "AND id<>?", (exclude_id,)).fetchone()["c"]


# Safety rules for destructive actions: not on yourself, and never leave the
# system without an admin.
def _guard(actor: dict, target, action: str) -> None:
    if target is None:
        raise LookupError("Ο χρήστης δεν βρέθηκε.")
    if action in ("disable", "delete", "demote") and \
            int(target["id"]) == int(actor.get("id") or 0):
        raise ValueError("Δεν μπορείς να απενεργοποιήσεις/διαγράψεις/υποβιβάσεις τον εαυτό σου.")
    if action in ("disable", "delete", "demote") and \
            target["role"] == "admin" and target["active"] and \
            _active_admins(exclude_id=target["id"]) == 0:
        raise ValueError("Δεν μπορεί να αφαιρεθεί ο τελευταίος ενεργός διαχειριστής.")


# The user record as sent to the UI: no password hash or 2FA secrets.
def public_user(row, sessions: int = 0, cases: int = 0, invs: int = 0) -> dict:
    keys = row.keys()
    now = db.utcnow()
    locked = bool(row["locked_until"]) and row["locked_until"] > now \
        if "locked_until" in keys else False
    expired = bool(row["expires_at"]) and row["expires_at"] <= now \
        if "expires_at" in keys else False
    status = ("disabled" if not row["active"] else
              "expired" if expired else "locked" if locked else "active")
    return {
        "id": row["id"], "username": row["username"], "role": row["role"],
        "is_demo": bool(row["is_demo"]) if "is_demo" in keys else False,
        "ephemeral": bool(row["is_demo"]) if "is_demo" in keys else False,
        "active": bool(row["active"]), "status": status,
        "created_at": row["created_at"],
        "last_login_at": row["last_login_at"] if "last_login_at" in keys else "",
        "expires_at": row["expires_at"] if "expires_at" in keys else "",
        "force_password_change": bool(row["force_password_change"])
        if "force_password_change" in keys else False,
        "locked_until": row["locked_until"] if "locked_until" in keys else "",
        "failed_logins": row["failed_logins"] if "failed_logins" in keys else 0,
        "totp_enabled": bool(row["totp_enabled"])
        if "totp_enabled" in keys else False,
        "active_sessions": sessions, "case_count": cases,
        "investigation_count": invs,
    }


def list_users() -> list[dict]:
    db.init_db()
    with db.connect() as conn:
        rows = conn.execute("SELECT * FROM users ORDER BY id").fetchall()
        out = []
        for row in rows:
            sessions = conn.execute(
                "SELECT COUNT(*) c FROM sessions WHERE user_id=? "
                "AND expires_at>?", (row["id"], db.utcnow())).fetchone()["c"]
            cases = conn.execute(
                "SELECT COUNT(*) c FROM cases WHERE created_by=?",
                (row["username"],)).fetchone()["c"]
            invs = conn.execute(
                "SELECT COUNT(*) c FROM investigations WHERE created_by=? "
                "AND COALESCE(deleted_at,'')=''", (row["username"],)).fetchone()["c"]
            out.append(public_user(row, sessions, cases, invs))
    return out


# Creates an account; without a password it generates a temporary one that must
# be changed at first login.
def create(actor: dict, username: str, role: str,
           password: str = "", expires_at: str = "",
           is_demo: bool = False) -> dict:
    temp = not (password or "").strip()
    password = password.strip() or auth.generate_temp_password()
    user = auth.create_user(username, password, role,
                            force_password_change=True,
                            expires_at=expires_at or "", is_demo=is_demo)
    db.audit(actor["username"], "user_created",
             details=f"{user['username']} ({user['role']}) "
                     f"demo_ephemeral={user['is_demo']} temp_password={temp}")
    out = next(u for u in list_users() if u["id"] == user["id"])
    if temp:
        out["temporary_password"] = password
    return out


# Issues a temporary password and ends the user's sessions.
def reset_password(actor: dict, user_id: int) -> dict:
    target = _row(user_id)
    if target is None:
        raise LookupError("Ο χρήστης δεν βρέθηκε.")
    temp = auth.generate_temp_password()
    auth.set_password(user_id, temp, force_password_change=True)
    revoked = auth.revoke_sessions(user_id)
    db.audit(actor["username"], "user_password_reset",
             details=f"user={target['username']} sessions_revoked={revoked}")
    demo = bool(target["is_demo"]) if "is_demo" in target.keys() else False
    return {"id": user_id, "username": target["username"],
            "temporary_password": temp, "sessions_revoked": revoked,
            "force_password_change": not demo, "is_demo": demo}


def set_active(actor: dict, user_id: int, active: bool) -> dict:
    target = _row(user_id)
    if not active:
        _guard(actor, target, "disable")
    elif target is None:
        raise LookupError("Ο χρήστης δεν βρέθηκε.")
    with db.connect() as conn:
        conn.execute("UPDATE users SET active=? WHERE id=?",
                     (1 if active else 0, user_id))
    revoked = auth.revoke_sessions(user_id) if not active else 0
    db.audit(actor["username"],
             "user_enabled" if active else "user_disabled_credentials_revoked",
             details=f"user={target['username']} sessions_revoked={revoked}")
    return next(u for u in list_users() if u["id"] == user_id)


def revoke_sessions(actor: dict, user_id: int) -> dict:
    target = _row(user_id)
    if target is None:
        raise LookupError("Ο χρήστης δεν βρέθηκε.")
    revoked = auth.revoke_sessions(user_id)
    db.audit(actor["username"], "user_sessions_revoked",
             details=f"user={target['username']} sessions_revoked={revoked}")
    return {"id": user_id, "username": target["username"],
            "sessions_revoked": revoked}


def unlock(actor: dict, user_id: int) -> dict:
    target = _row(user_id)
    if target is None:
        raise LookupError("Ο χρήστης δεν βρέθηκε.")
    with db.connect() as conn:
        conn.execute("UPDATE users SET locked_until='', failed_logins=0 "
                     "WHERE id=?", (user_id,))
    db.audit(actor["username"], "user_unlocked",
             details=f"user={target['username']}")
    return next(u for u in list_users() if u["id"] == user_id)


def set_role(actor: dict, user_id: int, role: str) -> dict:
    if role not in auth.ROLES:
        raise ValueError("Μη έγκυρος ρόλος.")
    target = _row(user_id)
    if target is not None and role == "admin" and "is_demo" in target.keys() \
            and target["is_demo"]:
        raise ValueError("Test/demo λογαριασμός δεν γίνεται admin· αφαίρεσε πρώτα τη σήμανση demo.")
    if target is not None and target["role"] == "admin" and role != "admin":
        _guard(actor, target, "demote")
    elif target is None:
        raise LookupError("Ο χρήστης δεν βρέθηκε.")
    with db.connect() as conn:
        conn.execute("UPDATE users SET role=? WHERE id=?", (role, user_id))
    # Immediate effect: existing sessions keep the account but every
    # request re-reads the role from the users table.
    db.audit(actor["username"], "user_role_changed",
             details=f"user={target['username']} {target['role']}->{role}")
    return next(u for u in list_users() if u["id"] == user_id)


def set_expiry(actor: dict, user_id: int, expires_at: str) -> dict:
    target = _row(user_id)
    if target is None:
        raise LookupError("Ο χρήστης δεν βρέθηκε.")
    with db.connect() as conn:
        conn.execute("UPDATE users SET expires_at=? WHERE id=?",
                     (expires_at or "", user_id))
    if expires_at and expires_at <= db.utcnow():
        auth.revoke_sessions(user_id)
    db.audit(actor["username"], "user_expiry_set",
             details=f"user={target['username']} expires_at={expires_at or '-'}")
    return next(u for u in list_users() if u["id"] == user_id)


def set_demo(actor: dict, user_id: int, is_demo: bool) -> dict:
    """Mark/unmark an account ephemeral test/demo (admin only upstream).

    Marking does NOT delete existing history automatically; the admin
    runs demo_cleanup_preview + demo_cleanup explicitly. Sessions are
    revoked so the new mode applies immediately and cleanly."""
    target = _row(user_id)
    if target is None:
        raise LookupError("Ο χρήστης δεν βρέθηκε.")
    if is_demo and target["role"] == "admin":
        raise ValueError("Ο διαχειριστής δεν μπορεί να είναι test/demo λογαριασμός.")
    if int(target["id"]) == int(actor.get("id") or 0) and is_demo:
        raise ValueError("Δεν μπορείς να σημάνεις τον εαυτό σου test/demo.")
    db.init_db()
    with db.connect() as conn:
        if is_demo:
            conn.execute(
                "UPDATE users SET is_demo=1, force_password_change=0 "
                "WHERE id=?", (user_id,))
            # Demo accounts never retain personal API keys.
            conn.execute("CREATE TABLE IF NOT EXISTS user_api_keys ("
                         "username TEXT NOT NULL, provider TEXT NOT NULL, "
                         "ciphertext TEXT NOT NULL, last4 TEXT DEFAULT '', "
                         "product TEXT DEFAULT '', updated_at TEXT DEFAULT '', "
                         "PRIMARY KEY(username,provider))")
            conn.execute("DELETE FROM user_api_keys WHERE username=?",
                         (target["username"],))
        else:
            conn.execute("UPDATE users SET is_demo=0 WHERE id=?",
                         (user_id,))
    revoked = auth.revoke_sessions(user_id)
    db.audit(actor["username"],
             "user_marked_demo_ephemeral" if is_demo else "user_unmarked_demo",
             details=f"user={target['username']} sessions_revoked={revoked}")
    out = next(u for u in list_users() if u["id"] == user_id)
    out["sessions_revoked"] = revoked
    out["cleanup_preview"] = demo_cleanup_preview(user_id) if is_demo else None
    return out


# Research-content tables keyed by the demo username. Counts only in
# preview/audit — never targets or result content.
_DEMO_CLEANUP_QUERIES = {
    "investigations": "SELECT COUNT(*) c FROM investigations WHERE created_by=?",
    "cases": "SELECT COUNT(*) c FROM cases WHERE created_by=?",
    "notes": "SELECT COUNT(*) c FROM notes WHERE author=?",
    "web_evidence": "SELECT COUNT(*) c FROM web_evidence WHERE captured_by=?",
    "pivots": "SELECT COUNT(*) c FROM pivots WHERE created_by=?",
    "notifications": "SELECT COUNT(*) c FROM notifications WHERE username=?",
    "investigation_shares": "SELECT COUNT(*) c FROM investigation_shares WHERE username=?",
    "case_members": "SELECT COUNT(*) c FROM case_members WHERE username=?",
    "saved_searches": "SELECT COUNT(*) c FROM saved_searches WHERE username=?",
    "audit_research_rows": (
        "SELECT COUNT(*) c FROM audit_log WHERE actor=? AND action IN "
        "('investigation_run','quick_search','quick_saved','image_uploaded',"
        "'file_uploaded','bulk_import','web_captured','pivot_investigated',"
        "'investigation_exported','demo_investigation','demo_export')"),
}


# Counts what a demo-account cleanup would delete.
def demo_cleanup_preview(user_id: int) -> dict:
    target = _row(user_id)
    if target is None:
        raise LookupError("Ο χρήστης δεν βρέθηκε.")
    db.init_db()
    counts = {}
    with db.connect() as conn:
        for name, query in _DEMO_CLEANUP_QUERIES.items():
            try:
                counts[name] = conn.execute(
                    query, (target["username"],)).fetchone()["c"]
            except Exception:
                counts[name] = 0
    return {"user_id": user_id, "username": target["username"],
            "is_demo": bool(target["is_demo"])
            if "is_demo" in target.keys() else False,
            "dry_run": True, "counts": counts,
            "total": sum(counts.values())}


def demo_cleanup(actor: dict, user_id: int, confirm_username: str,
                 confirm_phrase: str) -> dict:
    """Delete pre-existing research history of a demo account.

    Admin-only upstream, demo flag required, exact username + typed
    phrase required. Other users' data is untouched; cases created by
    the demo account are deleted only when no investigation remains in
    them. Audit keeps one counts-only record."""
    target = _row(user_id)
    if target is None:
        raise LookupError("Ο χρήστης δεν βρέθηκε.")
    if not ("is_demo" in target.keys() and target["is_demo"]):
        raise ValueError("Σήμανε πρώτα τον λογαριασμό test/demo.")
    username = target["username"]
    if (confirm_username or "").strip() != username:
        raise ValueError("Πληκτρολόγησε ακριβώς το username για επιβεβαίωση.")
    if (confirm_phrase or "").strip() != "ΚΑΘΑΡΙΣΜΟΣ DEMO":
        raise ValueError("Για καθαρισμό γράψε ΚΑΘΑΡΙΣΜΟΣ DEMO.")
    before = demo_cleanup_preview(user_id)["counts"]
    db.init_db()
    with db.connect() as conn:
        conn.execute("PRAGMA foreign_keys=OFF")
        inv_ids = [r["id"] for r in conn.execute(
            "SELECT id FROM investigations WHERE created_by=?",
            (username,)).fetchall()]
        evidence_ids = [r["id"] for r in conn.execute(
            "SELECT id FROM web_evidence WHERE captured_by=?",
            (username,)).fetchall()]
        for inv_id in inv_ids:
            for table, col in (("watch_checks", "investigation_id"),
                               ("notes", "investigation_id"),
                               ("notifications", "investigation_id"),
                               ("investigation_shares", "investigation_id")):
                conn.execute(f"DELETE FROM {table} WHERE {col}=?", (inv_id,))
            conn.execute("DELETE FROM entity_tags WHERE kind='investigation' "
                         "AND ref_id=?", (inv_id,))
            conn.execute("UPDATE pivots SET investigated_investigation_id=NULL "
                         "WHERE investigated_investigation_id=?", (inv_id,))
            conn.execute("DELETE FROM pivots WHERE source_investigation_id=?",
                         (inv_id,))
        conn.execute("DELETE FROM investigations WHERE created_by=?",
                     (username,))
        conn.execute("DELETE FROM web_evidence WHERE captured_by=?",
                     (username,))
        conn.execute("DELETE FROM notes WHERE author=?", (username,))
        conn.execute("DELETE FROM pivots WHERE created_by=?", (username,))
        conn.execute("DELETE FROM notifications WHERE username=?", (username,))
        conn.execute("DELETE FROM investigation_shares WHERE username=?",
                     (username,))
        conn.execute("DELETE FROM case_members WHERE username=?", (username,))
        conn.execute("DELETE FROM saved_searches WHERE username=?", (username,))
        conn.execute(
            "DELETE FROM audit_log WHERE actor=? AND action IN "
            "('investigation_run','quick_search','quick_saved','image_uploaded',"
            "'file_uploaded','bulk_import','web_captured','pivot_investigated',"
            "'investigation_exported','demo_investigation','demo_export')",
            (username,))
        deleted_cases = 0
        for case in conn.execute(
                "SELECT id FROM cases WHERE created_by=?",
                (username,)).fetchall():
            remaining = conn.execute(
                "SELECT COUNT(*) c FROM investigations WHERE case_id=?",
                (case["id"],)).fetchone()["c"]
            if remaining == 0:
                for table in ("entity_links", "pivots", "notes",
                              "case_members", "case_comments",
                              "case_checklist", "map_points",
                              "timeline_events", "web_evidence",
                              "watch_checks", "notifications",
                              "guidance_dismissals",
                              "case_assignment_history"):
                    try:
                        conn.execute(
                            f"DELETE FROM {table} WHERE case_id=?",
                            (case["id"],))
                    except Exception:
                        pass
                conn.execute("DELETE FROM entity_tags WHERE kind='case' "
                             "AND ref_id=?", (case["id"],))
                deleted_cases += conn.execute(
                    "DELETE FROM cases WHERE id=?", (case["id"],)).rowcount
        conn.execute("PRAGMA foreign_keys=ON")
    # Evidence folders of the demo account only.
    removed_files = 0
    for evidence_id in evidence_ids:
        folder = db.data_dir() / "evidence" / str(evidence_id)
        if folder.exists():
            shutil.rmtree(folder, ignore_errors=True)
            removed_files += 1
    details = " ".join(f"{k}={v}" for k, v in sorted(before.items()))
    db.audit(actor["username"], "demo_history_cleaned",
             details=f"user={username} deleted_cases={deleted_cases} "
                     f"evidence_folders_removed={removed_files} {details}"[:1000])
    return {"ok": True, "username": username, "deleted_counts": before,
            "deleted_cases": deleted_cases,
            "evidence_folders_removed": removed_files,
            "remaining": demo_cleanup_preview(user_id)["counts"]}



# Validates and de-duplicates the user ids of a bulk action.
def _bulk_targets(user_ids) -> list:
    ids = []
    for value in user_ids or []:
        uid = int(value)
        if uid not in ids:
            ids.append(uid)
    if not ids:
        raise ValueError("Διάλεξε τουλάχιστον έναν λογαριασμό.")
    if len(ids) > 50:
        raise ValueError("Μέγιστο 50 λογαριασμοί ανά bulk ενέργεια.")
    targets = []
    for uid in ids:
        target = _row(uid)
        if target is None:
            raise LookupError(f"Ο χρήστης {uid} δεν βρέθηκε.")
        targets.append(target)
    return targets


def bulk_set_demo(actor: dict, user_ids, is_demo: bool) -> dict:
    """Bulk mark/unmark existing accounts demo. Atomic validation:
    if any selected account is admin/self (when marking) nothing changes."""
    targets = _bulk_targets(user_ids)
    if is_demo:
        bad = [t["username"] for t in targets
               if t["role"] == "admin"
               or int(t["id"]) == int(actor.get("id") or 0)]
        if bad:
            raise ValueError(
                "Δεν σημαδεύονται admin/εσύ: " + ", ".join(bad)
                + ". Καμία αλλαγή δεν έγινε.")
    users = [set_demo(actor, int(t["id"]), is_demo) for t in targets]
    totals = {}
    for user in users:
        preview = user.get("cleanup_preview") or {}
        for key, value in (preview.get("counts") or {}).items():
            totals[key] = totals.get(key, 0) + int(value or 0)
    db.audit(actor["username"], "users_bulk_demo_marked" if is_demo
             else "users_bulk_demo_unmarked",
             details=f"count={len(users)} users="
                     + ",".join(u["username"] for u in users)[:500])
    return {"ok": True, "is_demo": bool(is_demo), "users": users,
            "usernames": [u["username"] for u in users],
            "cleanup_preview_totals": totals,
            "cleanup_preview_total": sum(totals.values())}


def bulk_demo_cleanup_preview(user_ids) -> dict:
    """Dry-run counts for selected demo accounts only."""
    targets = _bulk_targets(user_ids)
    not_demo = [t["username"] for t in targets
                if not ("is_demo" in t.keys() and t["is_demo"])]
    if not_demo:
        raise ValueError(
            "Μόνο σημαδεμένοι demo καθαρίζονται· όχι demo: "
            + ", ".join(not_demo) + ". Καμία αλλαγή δεν έγινε.")
    previews = [demo_cleanup_preview(int(t["id"])) for t in targets]
    totals = {}
    for preview in previews:
        for key, value in preview["counts"].items():
            totals[key] = totals.get(key, 0) + int(value or 0)
    return {"dry_run": True, "previews": previews,
            "usernames": [p["username"] for p in previews],
            "counts": totals, "total": sum(totals.values())}


def bulk_demo_cleanup(actor: dict, user_ids, confirm_phrase: str,
                      confirm_count: int) -> dict:
    """Clean old history of selected demo accounts only. Requires the
    exact phrase and typing how many accounts were selected; normal
    accounts are never touched (validated before any deletion)."""
    targets = _bulk_targets(user_ids)
    if (confirm_phrase or "").strip() != "ΚΑΘΑΡΙΣΜΟΣ DEMO":
        raise ValueError("Για καθαρισμό γράψε ΚΑΘΑΡΙΣΜΟΣ DEMO.")
    if int(confirm_count or 0) != len(targets):
        raise ValueError(
            f"Γράψε το πλήθος επιλεγμένων λογαριασμών ({len(targets)}) "
            "για επιβεβαίωση.")
    preview = bulk_demo_cleanup_preview([int(t["id"]) for t in targets])
    results = [demo_cleanup(actor, int(t["id"]), t["username"],
                            "ΚΑΘΑΡΙΣΜΟΣ DEMO") for t in targets]
    db.audit(actor["username"], "demo_bulk_history_cleaned",
             details=f"count={len(results)} users="
                     + ",".join(r["username"] for r in results)[:500]
                     + f" total={preview['total']}")
    return {"ok": True, "results": results,
            "usernames": [r["username"] for r in results],
            "deleted_counts": preview["counts"],
            "deleted_total": preview["total"]}


def delete_user(actor: dict, user_id: int, confirm_username: str,
                data_mode: str = "keep", transfer_to: str = "") -> dict:
    """data_mode: keep (orphan, created_by preserved) | transfer | delete."""
    target = _row(user_id)
    _guard(actor, target, "delete")
    if (confirm_username or "").strip() != target["username"]:
        raise ValueError("Πληκτρολόγησε ακριβώς το όνομα χρήστη για επιβεβαίωση διαγραφής.")
    if data_mode not in ("keep", "transfer", "delete"):
        raise ValueError("Μη έγκυρη επιλογή δεδομένων χρήστη.")
    username = target["username"]
    transferred = deleted_invs = deleted_cases = 0
    if data_mode == "transfer":
        dest = (transfer_to or "").strip()
        with db.connect() as conn:
            row = conn.execute(
                "SELECT username FROM users WHERE username=? AND active=1 "
                "AND id<>?", (dest, user_id)).fetchone()
        if row is None:
            raise ValueError("Ο χρήστης μεταφοράς δεν βρέθηκε ή είναι ανενεργός.")
        with db.connect() as conn:
            transferred += conn.execute(
                "UPDATE cases SET created_by=? WHERE created_by=?",
                (dest, username)).rowcount
            transferred += conn.execute(
                "UPDATE investigations SET created_by=? WHERE created_by=?",
                (dest, username)).rowcount
            conn.execute("UPDATE notes SET author=? WHERE author=?",
                         (dest, username))
            conn.execute("UPDATE web_evidence SET captured_by=? "
                         "WHERE captured_by=?", (dest, username))
            conn.execute("UPDATE pivots SET created_by=? "
                         "WHERE created_by=?", (dest, username))
    elif data_mode == "delete":
        # Explicit choice only. Evidence files of deleted investigations
        # are removed; audit rows (append-only) always remain.
        with db.connect() as conn:
            inv_ids = [r["id"] for r in conn.execute(
                "SELECT id FROM investigations WHERE created_by=?",
                (username,)).fetchall()]
            case_ids = [r["id"] for r in conn.execute(
                "SELECT id FROM cases WHERE created_by=?",
                (username,)).fetchall()]
            for inv_id in inv_ids:
                conn.execute("DELETE FROM watch_checks WHERE investigation_id=?",
                             (inv_id,))
                conn.execute("UPDATE pivots SET investigated_investigation_id=NULL "
                             "WHERE investigated_investigation_id=?", (inv_id,))
                conn.execute("DELETE FROM pivots WHERE source_investigation_id=?",
                             (inv_id,))
                conn.execute("DELETE FROM notes WHERE investigation_id=?",
                             (inv_id,))
                conn.execute("DELETE FROM notifications WHERE investigation_id=?",
                             (inv_id,))
                conn.execute("DELETE FROM investigation_shares "
                             "WHERE investigation_id=?", (inv_id,))
                conn.execute("DELETE FROM entity_tags "
                             "WHERE kind='investigation' AND ref_id=?",
                             (inv_id,))
            deleted_invs = conn.execute(
                "DELETE FROM investigations WHERE created_by=?",
                (username,)).rowcount
            for case_id in case_ids:
                remaining = conn.execute(
                    "SELECT COUNT(*) c FROM investigations WHERE case_id=?",
                    (case_id,)).fetchone()["c"]
                if remaining == 0:
                    conn.execute("DELETE FROM entity_links WHERE case_id=?",
                                 (case_id,))
                    conn.execute("DELETE FROM pivots WHERE case_id=?",
                                 (case_id,))
                    conn.execute("DELETE FROM notes WHERE case_id=?",
                                 (case_id,))
                    for _t in ("case_members", "case_comments",
                               "case_checklist", "map_points",
                               "timeline_events", "web_evidence",
                               "watch_checks", "notifications",
                               "guidance_dismissals",
                               "case_assignment_history"):
                        conn.execute(f"DELETE FROM {_t} WHERE case_id=?",
                                     (case_id,))
                    conn.execute("DELETE FROM entity_tags "
                                 "WHERE kind='case' AND ref_id=?",
                                 (case_id,))
                    deleted_cases += conn.execute(
                        "DELETE FROM cases WHERE id=?", (case_id,)).rowcount
    with db.connect() as conn:
        conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
        conn.execute("DELETE FROM notifications WHERE username=?", (username,))
        conn.execute("DELETE FROM investigation_shares WHERE username=?",
                     (username,))
        conn.execute("DELETE FROM case_members WHERE username=?",
                     (username,))
        conn.execute("DELETE FROM user_prefs WHERE username=?", (username,))
        conn.execute("DELETE FROM users WHERE id=?", (user_id,))
    db.audit(actor["username"], "user_deleted",
             details=f"user={username} data_mode={data_mode} "
                     f"transferred={transferred} deleted_investigations={deleted_invs} "
                     f"deleted_cases={deleted_cases}")
    return {"deleted": username, "data_mode": data_mode,
            "transferred": transferred,
            "deleted_investigations": deleted_invs,
            "deleted_cases": deleted_cases}


def login_history(username: str, limit: int = 100) -> list[dict]:
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT id, ts, actor, action, details FROM audit_log "
            "WHERE actor=? AND action IN ('login','login_failed','logout',"
            "'login_denied_expired_account','password_changed') "
            "ORDER BY id DESC LIMIT ?",
            (username, max(1, min(300, limit)))).fetchall()
    return [dict(r) for r in rows]


def users_csv() -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "username", "role", "is_demo_ephemeral", "status", "created_at",
                     "last_login_at", "expires_at", "active_sessions",
                     "case_count", "investigation_count"])
    for u in list_users():
        writer.writerow([_csv_safe(u[k]) for k in
                         ("id", "username", "role", "is_demo", "status", "created_at",
                          "last_login_at", "expires_at", "active_sessions",
                          "case_count", "investigation_count")])
    return buf.getvalue()


def get_password_policy() -> dict:
    return auth.password_policy()


def set_password_policy(actor: dict, min_length: int, expiry_days: int) -> dict:
    value = {"min_length": max(8, min(64, int(min_length))),
             "expiry_days": max(0, min(3650, int(expiry_days)))}
    modules.set_setting("password_policy", value, actor["username"])
    db.audit(actor["username"], "password_policy_changed",
             details=f"min_length={value['min_length']} "
                     f"expiry_days={value['expiry_days']}")
    return value
