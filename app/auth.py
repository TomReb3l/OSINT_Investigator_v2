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


def auth_enabled() -> bool:
    return os.environ.get("AUTH_ENABLED", "true").strip().lower() not in ("false", "0", "no", "off")


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), ITERATIONS)
    return digest.hex(), salt


def verify_password(password: str, pass_hash: str, salt: str) -> bool:
    candidate, _ = hash_password(password, salt)
    return hmac.compare_digest(candidate, pass_hash)


def create_user(username: str, password: str, role: str) -> dict:
    if role not in ROLES:
        raise ValueError("Μη έγκυρος ρόλος.")
    if len(username.strip()) < 3 or len(password) < 8:
        raise ValueError("Το όνομα χρήστη θέλει ≥3 χαρακτήρες και ο κωδικός ≥8.")
    pass_hash, salt = hash_password(password)
    with db.connect() as conn:
        cur = conn.execute(
            "INSERT INTO users (username, pass_hash, salt, role, created_at) VALUES (?,?,?,?,?)",
            (username.strip(), pass_hash, salt, role, db.utcnow()),
        )
        user_id = cur.lastrowid
    return {"id": user_id, "username": username.strip(), "role": role}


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


def authenticate(username: str, password: str) -> dict | None:
    with db.connect() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username=? AND active=1", (username.strip(),)
        ).fetchone()
    if row is None or not verify_password(password, row["pass_hash"], row["salt"]):
        return None
    return {"id": row["id"], "username": row["username"], "role": row["role"]}


def create_session(user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    expires = (datetime.now(timezone.utc) + timedelta(days=SESSION_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?,?,?,?)",
            (token_hash, user_id, db.utcnow(), expires),
        )
    return token


def user_for_token(token: str | None) -> dict | None:
    if not token:
        return None
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with db.connect() as conn:
        row = conn.execute(
            """SELECT u.id, u.username, u.role FROM sessions s
               JOIN users u ON u.id = s.user_id
               WHERE s.token_hash=? AND s.expires_at > ? AND u.active=1""",
            (token_hash, db.utcnow()),
        ).fetchone()
    return dict(row) if row else None


def destroy_session(token: str | None) -> None:
    if not token:
        return
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with db.connect() as conn:
        conn.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))
