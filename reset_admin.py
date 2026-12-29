#!/usr/bin/env python3
"""Reset a user's password from the server shell (lost admin password).

Usage:
    python reset_admin.py <username> [--lang el|en]

In Docker:
    docker compose exec osint-investigator python reset_admin.py adminuser

Locally, point DATA_DIR at the app's data directory first:
    DATA_DIR=/path/to/data python reset_admin.py adminuser

The new password is read with getpass (never echoed, never logged, never
stored in plain text): it is hashed with the app's PBKDF2 routine, all
existing sessions of the user are invalidated, and an audit-log entry is
written (actor "cli", no password material). Anyone who can run this
already has shell/container access to the server, which is the trust
boundary — the same as having the database file.
"""
from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from app import auth, db  # noqa: E402

MESSAGES = {
    "el": {
        "no_user": "Δεν βρέθηκε χρήστης «{}». Υπάρχοντες χρήστες:",
        "prompt": "Νέος κωδικός για «{}» (≥8 χαρακτήρες): ",
        "prompt2": "Επιβεβαίωση κωδικού: ",
        "too_short": "Ο κωδικός θέλει τουλάχιστον 8 χαρακτήρες. Δεν άλλαξε τίποτα.",
        "mismatch": "Οι κωδικοί δεν ταιριάζουν. Δεν άλλαξε τίποτα.",
        "done": "Ο κωδικός του «{}» άλλαξε. Ακυρώθηκαν {} ενεργές συνεδρίες. "
                "Συνδέσου με τον νέο κωδικό.",
        "inactive": "Σημείωση: ο χρήστης είναι ανενεργός (active=0) και δεν "
                    "μπορεί να συνδεθεί μέχρι να ενεργοποιηθεί.",
    },
    "en": {
        "no_user": "No user “{}” found. Existing users:",
        "prompt": "New password for “{}” (≥8 characters): ",
        "prompt2": "Confirm password: ",
        "too_short": "Password must be at least 8 characters. Nothing changed.",
        "mismatch": "Passwords do not match. Nothing changed.",
        "done": "Password for “{}” changed. {} active session(s) invalidated. "
                "Sign in with the new password.",
        "inactive": "Note: the user is inactive (active=0) and cannot sign "
                    "in until reactivated.",
    },
}


def list_users() -> list[dict]:
    db.init_db()
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT username, role, active FROM users ORDER BY id").fetchall()
    return [dict(r) for r in rows]


def reset_password(username: str, password: str) -> int:
    """Set a new password, invalidate sessions, audit. Returns sessions cut.

    Raises LookupError if the user does not exist, ValueError if the
    password is too short. The password itself is never logged.
    """
    if len(password) < 8:
        raise ValueError("password too short")
    db.init_db()
    pass_hash, salt = auth.hash_password(password)
    with db.connect() as conn:
        row = conn.execute("SELECT id FROM users WHERE username=?",
                           (username.strip(),)).fetchone()
        if row is None:
            raise LookupError(username)
        conn.execute("UPDATE users SET pass_hash=?, salt=? WHERE id=?",
                     (pass_hash, salt, row["id"]))
        cur = conn.execute("DELETE FROM sessions WHERE user_id=?",
                           (row["id"],))
        sessions_cut = cur.rowcount
    db.audit("cli", "password_reset",
             details=f"Επαναφορά κωδικού μέσω CLI για χρήστη: {username.strip()}")
    return sessions_cut


# Recovery tool for a forgotten password, run on the server.
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Reset an OSINT Investigator user password (server shell).")
    parser.add_argument("username", help="username to reset, e.g. adminuser")
    parser.add_argument("--lang", choices=("el", "en"), default="el")
    args = parser.parse_args(argv)
    msg = MESSAGES[args.lang]

    users = list_users()
    match = next((u for u in users
                  if u["username"] == args.username.strip()), None)
    if match is None:
        print(msg["no_user"].format(args.username))
        for user in users:
            print(f"  - {user['username']} ({user['role']})")
        return 1

    password = getpass.getpass(msg["prompt"].format(match["username"]))
    if len(password) < 8:
        print(msg["too_short"])
        return 1
    if getpass.getpass(msg["prompt2"]) != password:
        print(msg["mismatch"])
        return 1
    sessions_cut = reset_password(match["username"], password)
    print(msg["done"].format(match["username"], sessions_cut))
    if not match["active"]:
        print(msg["inactive"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
