"""User accounts, password hashing (PBKDF2-HMAC-SHA256) and sessions."""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from datetime import datetime, timedelta, timezone

from . import db

ITERATIONS = 600_000
SESSION_DAYS = 7
ROLES = ("admin", "investigator", "viewer")


# AUTH_ENABLED=false turns login off completely; any other value (or unset)
# keeps it on.
def auth_enabled() -> bool:
    return os.environ.get("AUTH_ENABLED", "true").strip().lower() not in ("false", "0", "no", "off")


# PBKDF2-SHA256 with a per-user random salt.
def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), ITERATIONS)
    return digest.hex(), salt


def verify_password(password: str, pass_hash: str, salt: str) -> bool:
    candidate, _ = hash_password(password, salt)
    return hmac.compare_digest(candidate, pass_hash)


def password_policy() -> dict:
    """Admin-set policy (app_settings); safe defaults."""
    try:
        from . import modules
        raw = modules.get_setting("password_policy", {}) or {}
    except Exception:
        raw = {}
    out = {"min_length": 8, "expiry_days": 0}
    if isinstance(raw, dict):
        try:
            out["min_length"] = max(8, min(64, int(raw.get("min_length", 8))))
        except Exception:
            pass
        try:
            out["expiry_days"] = max(0, min(3650, int(raw.get("expiry_days", 0))))
        except Exception:
            pass
    return out


_COMMON_PASSWORDS = {
    "password", "password1", "password123", "12345678", "123456789",
    "qwerty123", "letmein123", "admin123", "osint123", "changeme",
    "1234567890", "iloveyou", "football", "monkey123", "dragon123",
}


# Raises ValueError when the password breaks the policy or is a well-known weak
# one.
def validate_password(password: str) -> None:
    minimum = password_policy()["min_length"]
    password = password or ""
    if len(password) < minimum:
        raise ValueError(f"Ο κωδικός θέλει τουλάχιστον {minimum} χαρακτήρες.")
    lowered = password.lower()
    if lowered in _COMMON_PASSWORDS:
        raise ValueError("Ο κωδικός είναι πολύ συνηθισμένος — διάλεξε άλλον.")
    if len(set(password)) == 1:
        raise ValueError("Ο κωδικός δεν μπορεί να είναι ένας επαναλαμβανόμενος χαρακτήρας.")
    if len(password) < 12:
        classes = sum(bool(any(c in group for c in password)) for group in
                      ("abcdefghijklmnopqrstuvwxyz",
                       "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                       "0123456789"))
        symbols = any(not c.isalnum() for c in password)
        if classes + (1 if symbols else 0) < 2:
            raise ValueError(
                "Κωδικοί κάτω από 12 χαρακτήρες θέλουν τουλάχιστον δύο "
                "είδη χαρακτήρων (π.χ. γράμματα και αριθμούς).")


def verify_user_password(user_id: int, password: str) -> bool:
    """Password check without login side effects (reauthentication)."""
    with db.connect() as conn:
        row = conn.execute(
            "SELECT pass_hash, salt FROM users WHERE id=? AND active=1",
            (user_id,)).fetchone()
    return bool(row) and verify_password(password, row["pass_hash"],
                                          row["salt"])


def generate_temp_password() -> str:
    # Unambiguous-ish, shown once by the admin UI, never stored/audited.
    return "Osint-" + secrets.token_urlsafe(12)


# Demo accounts work normally but nothing they research is stored.
def is_demo_user(user: dict | None) -> bool:
    return bool(user) and bool(user.get("is_demo")) and not user.get("open_mode")


# The single place where accounts are created.
def create_user(username: str, password: str, role: str,
                force_password_change: bool = False,
                expires_at: str = "", is_demo: bool = False) -> dict:
    # "demo" is accepted as an admin-facing alias: an investigator whose
    # research is ephemeral (is_demo flag), never a stored-history role.
    if role == "demo":
        role, is_demo = "investigator", True
    if role not in ROLES:
        raise ValueError("Μη έγκυρος ρόλος.")
    if is_demo and role == "admin":
        raise ValueError("Ο διαχειριστής δεν μπορεί να είναι test/demo λογαριασμός.")
    if is_demo:
        # Shared test/demo accounts must never be trapped by a forced
        # self-service password change: only an admin reset changes it.
        force_password_change = False
    if len(username.strip()) < 3:
        raise ValueError("Το όνομα χρήστη θέλει ≥3 χαρακτήρες.")
    import re as _re
    if not _re.fullmatch(r"[A-Za-z0-9._-]{3,64}", username.strip()):
        raise ValueError(
            "Το όνομα χρήστη δέχεται λατινικά γράμματα, αριθμούς, "
            "τελεία, παύλα, κάτω παύλα (3–64).")
    validate_password(password)
    pass_hash, salt = hash_password(password)
    now = db.utcnow()
    with db.connect() as conn:
        cur = conn.execute(
            "INSERT INTO users (username, pass_hash, salt, role, created_at, "
            "force_password_change, expires_at, password_changed_at, is_demo) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (username.strip(), pass_hash, salt, role, now,
             1 if force_password_change else 0, expires_at or "", now,
             1 if is_demo else 0),
        )
        user_id = cur.lastrowid
    return {"id": user_id, "username": username.strip(), "role": role,
            "is_demo": bool(is_demo), "ephemeral": bool(is_demo),
            "force_password_change": bool(force_password_change),
            "expires_at": expires_at or ""}


def set_password(user_id: int, password: str,
                 force_password_change: bool = False) -> None:
    validate_password(password)
    pass_hash, salt = hash_password(password)
    with db.connect() as conn:
        row = conn.execute(
            "SELECT COALESCE(is_demo,0) AS is_demo FROM users WHERE id=?",
            (user_id,)).fetchone()
        if row is not None and row["is_demo"]:
            force_password_change = False
        conn.execute(
            "UPDATE users SET pass_hash=?, salt=?, force_password_change=?, "
            "password_changed_at=?, failed_logins=0, locked_until='' WHERE id=?",
            (pass_hash, salt, 1 if force_password_change else 0,
             db.utcnow(), user_id))


# Logs the user out everywhere.
def revoke_sessions(user_id: int) -> int:
    with db.connect() as conn:
        cur = conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
    return cur.rowcount


def user_count() -> int:
    with db.connect() as conn:
        return conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]


def bootstrap_admin() -> None:
    """Create the first admin from ADMIN_USER/ADMIN_PASS if no users exist."""
    username = os.environ.get("ADMIN_USER", "").strip()
    password = os.environ.get("ADMIN_PASS", "")
    if not username or not password or user_count() > 0:
        return
    try:
        create_user(username, password, "admin")
        db.audit("system", "admin_bootstrapped", details=f"Αρχικός διαχειριστής: {username}")
    except Exception:
        pass  # e.g. password too short; setup flow remains available


def _expired(value: str) -> bool:
    return bool(value) and value <= db.utcnow()


# Returns the user on a correct password, otherwise None. Unknown users are
# hashed too so timing does not reveal which names exist.
def authenticate(username: str, password: str) -> dict | None:
    with db.connect() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username=? AND active=1", (username.strip(),)
        ).fetchone()
    if row is None:
        # Dummy PBKDF2 so unknown users take the same time as known
        # ones (username-enumeration timing guard).
        hash_password(password, "00" * 16)
        return None
    keys = row.keys()
    if "expires_at" in keys and _expired(row["expires_at"] or ""):
        db.audit(row["username"], "login_denied_expired_account")
        return None
    if "locked_until" in keys and _expired(row["locked_until"] or "") is False \
            and (row["locked_until"] or ""):
        return None
    if not verify_password(password, row["pass_hash"], row["salt"]):
        # DB-level failure counter feeds the admin "locked" state/unlock.
        try:
            with db.connect() as conn:
                conn.execute(
                    "UPDATE users SET failed_logins=COALESCE(failed_logins,0)+1 "
                    "WHERE id=?", (row["id"],))
                fresh = conn.execute(
                    "SELECT failed_logins FROM users WHERE id=?",
                    (row["id"],)).fetchone()
                if fresh and fresh["failed_logins"] >= 10:
                    until = (datetime.now(timezone.utc)
                             + timedelta(minutes=15)).strftime(
                                 "%Y-%m-%dT%H:%M:%SZ")
                    conn.execute("UPDATE users SET locked_until=? WHERE id=?",
                                 (until, row["id"]))
        except Exception:
            pass
        return None
    demo = bool(row["is_demo"]) if "is_demo" in keys else False
    force = bool(row["force_password_change"]) \
        if "force_password_change" in keys else False
    if demo:
        # Legacy demo rows may carry a forced-change flag from before
        # v2.31.3; clear it so a shared account is never trapped.
        force = False
        if row["force_password_change"]:
            with db.connect() as conn:
                conn.execute(
                    "UPDATE users SET force_password_change=0 WHERE id=?",
                    (row["id"],))
    expiry_days = 0 if demo else password_policy()["expiry_days"]
    changed = (row["password_changed_at"] or row["created_at"]) \
        if "password_changed_at" in keys else row["created_at"]
    if expiry_days and changed:
        try:
            dt = datetime.strptime(changed, "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=timezone.utc)
            if dt + timedelta(days=expiry_days) <= datetime.now(timezone.utc):
                force = True
                with db.connect() as conn:
                    conn.execute(
                        "UPDATE users SET force_password_change=1 WHERE id=?",
                        (row["id"],))
        except Exception:
            pass
    with db.connect() as conn:
        conn.execute(
            "UPDATE users SET last_login_at=?, failed_logins=0, "
            "locked_until='' WHERE id=?", (db.utcnow(), row["id"]))
    return {"id": row["id"], "username": row["username"], "role": row["role"],
            "is_demo": demo,
            "ephemeral": demo,
            "force_password_change": force,
            "expires_at": row["expires_at"] if "expires_at" in keys else ""}


def session_policy() -> dict:
    """Idle/absolute session limits from the security policy setting."""
    try:
        from . import modules
        raw = modules.get_setting("security_policy", {}) or {}
    except Exception:
        raw = {}
    idle = 480
    absolute = SESSION_DAYS * 24
    if isinstance(raw, dict):
        try:
            idle = max(5, min(10080, int(raw.get(
                "session_idle_minutes", idle))))
        except Exception:
            pass
        try:
            absolute = max(1, min(8760, int(raw.get(
                "session_absolute_hours", absolute))))
        except Exception:
            pass
    return {"idle_minutes": idle, "absolute_hours": absolute}


# Only the SHA-256 of the token is stored, so a leaked database does not
# contain usable session cookies.
def create_session(user_id: int, scope: str = "full") -> str:
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    hours = session_policy()["absolute_hours"]
    expires = (datetime.now(timezone.utc)
               + timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
    now = db.utcnow()
    with db.connect() as conn:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(sessions)")}
        if "scope" in cols:
            conn.execute(
                "INSERT INTO sessions (token_hash, user_id, created_at, "
                "expires_at, last_seen_at, scope) VALUES (?,?,?,?,?,?)",
                (token_hash, user_id, now, expires, now, scope))
        else:
            conn.execute(
                "INSERT INTO sessions (token_hash, user_id, created_at, "
                "expires_at) VALUES (?,?,?,?)",
                (token_hash, user_id, now, expires))
    return token


def _parse_ts(value: str):
    try:
        return datetime.strptime(value or "", "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc)
    except Exception:
        return None


# Resolves a session cookie to a user; this is where sessions expire.
def user_for_token(token: str | None) -> dict | None:
    if not token:
        return None
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with db.connect() as conn:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(sessions)")}
        extra = ""
        if "last_seen_at" in cols:
            extra += ", COALESCE(s.last_seen_at,'') AS last_seen_at"
        if "scope" in cols:
            extra += ", COALESCE(s.scope,'full') AS scope"
        row = conn.execute(
            f"""SELECT u.id, u.username, u.role,
                      COALESCE(u.is_demo,0) AS is_demo,
                      COALESCE(u.force_password_change,0)
                          AS force_password_change,
                      COALESCE(u.expires_at,'') AS expires_at{extra}
               FROM sessions s JOIN users u ON u.id = s.user_id
               WHERE s.token_hash=? AND s.expires_at > ? AND u.active=1""",
            (token_hash, db.utcnow()),
        ).fetchone()
    if row is None or _expired(row["expires_at"] or ""):
        return None
    out = dict(row)
    out["force_password_change"] = bool(out["force_password_change"])
    out["is_demo"] = bool(out.get("is_demo"))
    out["ephemeral"] = out["is_demo"]
    if out["is_demo"]:
        out["force_password_change"] = False
    out.setdefault("scope", "full")
    last_seen = out.pop("last_seen_at", "") or ""
    if last_seen:
        seen_dt = _parse_ts(last_seen)
        idle = session_policy()["idle_minutes"]
        if seen_dt and datetime.now(timezone.utc) - seen_dt > \
                timedelta(minutes=idle):
            destroy_session(token)
            db.audit(out["username"], "session_idle_expired")
            return None
        # Throttled touch: at most one write per minute per session.
        if seen_dt and datetime.now(timezone.utc) - seen_dt > \
                timedelta(seconds=60):
            with db.connect() as conn:
                conn.execute(
                    "UPDATE sessions SET last_seen_at=? WHERE token_hash=?",
                    (db.utcnow(), token_hash))
    return out


def destroy_session(token: str | None) -> None:
    if not token:
        return
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with db.connect() as conn:
        conn.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))
