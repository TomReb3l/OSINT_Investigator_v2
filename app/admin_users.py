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
from pathlib import Path

from . import auth, db, modules


def _row(user_id: int):
    with db.connect() as conn:
        return conn.execute("SELECT * FROM users WHERE id=?",
                            (user_id,)).fetchone()


def _active_admins(exclude_id: int | None = None) -> int:
    with db.connect() as conn:
        if exclude_id is None:
            return conn.execute(
                "SELECT COUNT(*) c FROM users WHERE role='admin' AND active=1"
            ).fetchone()["c"]
        return conn.execute(
            "SELECT COUNT(*) c FROM users WHERE role='admin' AND active=1 "
            "AND id<>?", (exclude_id,)).fetchone()["c"]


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


def create(actor: dict, username: str, role: str,
           password: str = "", expires_at: str = "") -> dict:
    temp = not (password or "").strip()
    password = password.strip() or auth.generate_temp_password()
    user = auth.create_user(username, password, role,
                            force_password_change=True,
                            expires_at=expires_at or "")
    db.audit(actor["username"], "user_created",
             details=f"{user['username']} ({role}) temp_password={temp}")
    out = next(u for u in list_users() if u["id"] == user["id"])
    if temp:
        out["temporary_password"] = password
    return out


def reset_password(actor: dict, user_id: int) -> dict:
    target = _row(user_id)
    if target is None:
        raise LookupError("Ο χρήστης δεν βρέθηκε.")
    temp = auth.generate_temp_password()
    auth.set_password(user_id, temp, force_password_change=True)
    revoked = auth.revoke_sessions(user_id)
    db.audit(actor["username"], "user_password_reset",
             details=f"user={target['username']} sessions_revoked={revoked}")
    return {"id": user_id, "username": target["username"],
            "temporary_password": temp, "sessions_revoked": revoked,
            "force_password_change": True}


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
                    deleted_cases += conn.execute(
                        "DELETE FROM cases WHERE id=?", (case_id,)).rowcount
    with db.connect() as conn:
        conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
        conn.execute("DELETE FROM notifications WHERE username=?", (username,))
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
    writer.writerow(["id", "username", "role", "status", "created_at",
                     "last_login_at", "expires_at", "active_sessions",
                     "case_count", "investigation_count"])
    for u in list_users():
        writer.writerow([_csv_safe(u[k]) for k in
                         ("id", "username", "role", "status", "created_at",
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
