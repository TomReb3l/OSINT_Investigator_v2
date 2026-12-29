"""Sprint 14 (v2.14.0): TOTP two-factor authentication + security policy.

Design notes:
- TOTP is RFC 6238 (HMAC-SHA1, 30 s step, 6 digits, +/-1 step window),
  implemented with the stdlib only. It works on any host/port
  (DuckDNS:8443, localhost, custom domain) — no domain binding.
- The TOTP secret is encrypted at rest with the same mechanism as API
  keys (Fernet when ``cryptography`` is present, stdlib encrypt-then-MAC
  fallback), keyed by SETTINGS_SECRET / .settings_secret.
- Backup codes are shown exactly once; only salted SHA-256 hashes are
  stored. Each code works once.
- Replay protection: the last accepted time step is stored per user and
  a code from that step (or earlier) is never accepted again.
- QR codes are generated locally (segno, pure Python, no external
  service, no CDN). If segno is absent the UI falls back to the manual
  secret + otpauth:// URI.
- Secrets/codes never appear in audit details or logs.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import io
import re
import secrets
import struct
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

from . import auth, db, modules

ISSUER = "OSINT Investigator"
TOTP_STEP = 30
TOTP_DIGITS = 6
BACKUP_CODE_COUNT = 10
MAX_TOTP_FAILURES = 5
TOTP_LOCK_MINUTES = 15
CHALLENGE_MINUTES = 10
PENDING_ENROLL_MINUTES = 15

DEFAULT_POLICY = {
    # optional | admin_required | all_required
    "totp_mode": "admin_required",
    "grace_days": 7,
    "session_idle_minutes": 480,
    "session_absolute_hours": 168,
}


def _fmt(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(value: str) -> datetime | None:
    try:
        return datetime.strptime(value or "", "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc)
    except Exception:
        return None


# ------------------------------------------------------------------ policy
def get_policy() -> dict:
    raw = modules.get_setting("security_policy", {}) or {}
    out = dict(DEFAULT_POLICY)
    if isinstance(raw, dict):
        if raw.get("totp_mode") in ("optional", "admin_required",
                                    "all_required"):
            out["totp_mode"] = raw["totp_mode"]
        for key, lo, hi in (("grace_days", 0, 90),
                            ("session_idle_minutes", 5, 10080),
                            ("session_absolute_hours", 1, 8760)):
            try:
                out[key] = max(lo, min(hi, int(raw.get(key, out[key]))))
            except Exception:
                pass
    return out


# Admin setting for 2FA requirement, grace period and session limits; values
# are range-checked.
def set_policy(values: dict, actor: str) -> dict:
    policy = get_policy()
    mode = str(values.get("totp_mode", policy["totp_mode"]))
    if mode not in ("optional", "admin_required", "all_required"):
        raise ValueError("Μη έγκυρη πολιτική 2FA.")
    policy["totp_mode"] = mode
    for key, lo, hi in (("grace_days", 0, 90),
                        ("session_idle_minutes", 5, 10080),
                        ("session_absolute_hours", 1, 8760)):
        if key in values:
            policy[key] = max(lo, min(hi, int(values[key])))
    modules.set_setting("security_policy", policy, actor)
    # Newly-required users without 2FA get a fresh grace window.
    if mode != "optional":
        _ensure_grace_for_required(policy)
    db.audit(actor, "security_policy_set",
             details=(f"totp_mode={policy['totp_mode']} "
                      f"grace_days={policy['grace_days']} "
                      f"idle_min={policy['session_idle_minutes']} "
                      f"absolute_h={policy['session_absolute_hours']}"))
    return policy


def totp_required_for(role: str, policy: dict | None = None) -> bool:
    policy = policy or get_policy()
    if policy["totp_mode"] == "all_required":
        return True
    if policy["totp_mode"] == "admin_required":
        return role == "admin"
    return False


# When 2FA becomes mandatory, users without it get a grace period before being
# restricted.
def _ensure_grace_for_required(policy: dict) -> None:
    grace_until = _fmt(datetime.now(timezone.utc)
                       + timedelta(days=policy["grace_days"]))
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT id, role FROM users WHERE active=1 "
            "AND COALESCE(totp_enabled,0)=0 "
            "AND COALESCE(totp_grace_until,'')=''").fetchall()
        for row in rows:
            if totp_required_for(row["role"], policy):
                conn.execute(
                    "UPDATE users SET totp_grace_until=? WHERE id=?",
                    (grace_until, row["id"]))


# -------------------------------------------------------------------- TOTP
def generate_secret() -> str:
    """160-bit secret, base32 (authenticator standard)."""
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


# RFC 4226 one-time code; TOTP (RFC 6238) is the same with a time-based
# counter.
def _hotp(secret_b32: str, counter: int) -> str:
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    digest = hmac.new(key, struct.pack(">Q", counter),
                      hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** TOTP_DIGITS)).zfill(TOTP_DIGITS)


def totp_code(secret_b32: str, at: float | None = None) -> str:
    return _hotp(secret_b32, int((at or time.time()) // TOTP_STEP))


def verify_totp(secret_b32: str, code: str,
                last_step: int = -1,
                at: float | None = None) -> int | None:
    """Return the matched time step, or None. Steps <= last_step are
    rejected (replay protection)."""
    code = "".join(ch for ch in (code or "") if ch in "0123456789")
    if len(code) != TOTP_DIGITS:
        return None
    step = int((at or time.time()) // TOTP_STEP)
    for candidate in (step, step - 1, step + 1):
        if candidate <= last_step:
            continue
        if hmac.compare_digest(_hotp(secret_b32, candidate), code):
            return candidate
    return None


def otpauth_uri(username: str, secret_b32: str) -> str:
    label = quote(f"{ISSUER}:{username}", safe="")
    return (f"otpauth://totp/{label}?secret={secret_b32}"
            f"&issuer={quote(ISSUER, safe='')}"
            f"&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_STEP}")


def qr_svg(uri: str) -> str:
    """Local QR as inline SVG; '' when segno is unavailable.

    segno emits a fixed pixel width/height and NO viewBox, so CSS
    ``width:100%`` shrinks the SVG viewport without scaling the
    drawing — the code is clipped on the right/bottom and cannot be
    scanned (v2.14.1 field bug). We therefore rewrite the root tag:
    drop the fixed size, add a square viewBox covering the whole
    symbol including the quiet zone, and let CSS size it. Border is
    4 modules, the standard QR quiet zone.
    """
    try:
        import segno
    except Exception:
        return ""
    try:
        buf = io.BytesIO()
        segno.make(uri, error="m").save(
            buf, kind="svg", scale=8, border=4, dark="#111827",
            light="#ffffff", xmldecl=False, svgns=True)
        svg = buf.getvalue().decode("utf-8")
        m = re.search(r'<svg[^>]*\bwidth="(\d+)"[^>]*\bheight="(\d+)"', svg)
        if not m or m.group(1) != m.group(2):
            return ""
        size = m.group(1)
        svg = re.sub(
            r'<svg[^>]*>',
            f'<svg xmlns="http://www.w3.org/2000/svg" '
            f'viewBox="0 0 {size} {size}" '
            f'preserveAspectRatio="xMidYMid meet" '
            f'role="img" aria-label="2FA QR code">',
            svg, count=1)
        return svg
    except Exception:
        return ""


def format_secret(secret_b32: str) -> str:
    return " ".join(secret_b32[i:i + 4]
                    for i in range(0, len(secret_b32), 4))


# ------------------------------------------------------------- backup codes
def _normalize_backup(code: str) -> str:
    return "".join(ch for ch in (code or "").upper() if ch.isalnum())


def _hash_backup(code: str, salt: str) -> str:
    return hashlib.sha256(
        f"{salt}:{_normalize_backup(code)}".encode()).hexdigest()


def generate_backup_codes(user_id: int) -> list[str]:
    """Replace all backup codes; plaintext returned exactly once."""
    alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
    codes = []
    with db.connect() as conn:
        conn.execute("DELETE FROM totp_backup_codes WHERE user_id=?",
                     (user_id,))
        for _ in range(BACKUP_CODE_COUNT):
            raw = "".join(secrets.choice(alphabet) for _ in range(10))
            code = f"{raw[:5]}-{raw[5:]}"
            salt = secrets.token_hex(8)
            conn.execute(
                "INSERT INTO totp_backup_codes "
                "(user_id, code_hash, salt, used_at, created_at) "
                "VALUES (?,?,?,'',?)",
                (user_id, _hash_backup(code, salt), salt, db.utcnow()))
            codes.append(code)
    return codes


# Backup codes are single use and stored only as salted hashes.
def consume_backup_code(user_id: int, code: str) -> bool:
    if len(_normalize_backup(code)) != 10:
        return False
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT id, code_hash, salt FROM totp_backup_codes "
            "WHERE user_id=? AND COALESCE(used_at,'')=''",
            (user_id,)).fetchall()
        for row in rows:
            if hmac.compare_digest(
                    _hash_backup(code, row["salt"]), row["code_hash"]):
                updated = conn.execute(
                    "UPDATE totp_backup_codes SET used_at=? WHERE id=? "
                    "AND COALESCE(used_at,'')=''",
                    (db.utcnow(), row["id"]))
                return updated.rowcount == 1
    return False


def backup_codes_remaining(user_id: int) -> int:
    with db.connect() as conn:
        return conn.execute(
            "SELECT COUNT(*) c FROM totp_backup_codes WHERE user_id=? "
            "AND COALESCE(used_at,'')=''", (user_id,)).fetchone()["c"]


# ---------------------------------------------------------------- user state
def _user_row(user_id: int):
    with db.connect() as conn:
        return conn.execute("SELECT * FROM users WHERE id=?",
                            (user_id,)).fetchone()


def status_for(user: dict) -> dict:
    """2FA status safe for the frontend (never any secret)."""
    if not auth.auth_enabled() or not user.get("id"):
        return {"enabled": False, "required": False,
                "enrollment_required": False, "grace_until": "",
                "backup_codes_remaining": 0, "policy": get_policy()}
    row = _user_row(user["id"])
    policy = get_policy()
    enabled = bool(row["totp_enabled"]) if row is not None else False
    required = totp_required_for(user["role"], policy)
    grace_until = (row["totp_grace_until"] or "") if row is not None else ""
    in_grace = bool(grace_until) and grace_until > db.utcnow()
    return {
        "enabled": enabled,
        "required": required,
        "enrollment_required": bool(required and not enabled),
        "in_grace": bool(required and not enabled and in_grace),
        "grace_until": grace_until,
        "enrolled_at": (row["totp_enrolled_at"] or "") if row else "",
        "backup_codes_remaining": backup_codes_remaining(user["id"])
        if enabled else 0,
        "policy": policy,
    }


def ensure_grace(user: dict) -> dict:
    """Start the grace window on first sight of a required user."""
    st = status_for(user)
    if st["enrollment_required"] and not st["grace_until"]:
        grace_until = _fmt(datetime.now(timezone.utc) + timedelta(
            days=st["policy"]["grace_days"]))
        with db.connect() as conn:
            conn.execute(
                "UPDATE users SET totp_grace_until=? WHERE id=? "
                "AND COALESCE(totp_grace_until,'')=''",
                (grace_until, user["id"]))
        st = status_for(user)
    return st


# --------------------------------------------------------------- enrollment
def start_enrollment(user: dict, password: str) -> dict:
    if not auth.verify_user_password(user["id"], password):
        raise ValueError("Λάθος κωδικός.")
    row = _user_row(user["id"])
    if row is not None and row["totp_enabled"]:
        raise ValueError("Το 2FA είναι ήδη ενεργό. Απενεργοποίησέ το πρώτα.")
    secret = generate_secret()
    expires = _fmt(datetime.now(timezone.utc)
                   + timedelta(minutes=PENDING_ENROLL_MINUTES))
    with db.connect() as conn:
        conn.execute(
            "UPDATE users SET totp_pending_enc=?, totp_pending_expires=? "
            "WHERE id=?",
            (modules.encrypt_secret(secret), expires, user["id"]))
    db.audit(user["username"], "totp_enrollment_started")
    uri = otpauth_uri(user["username"], secret)
    return {"secret": format_secret(secret), "otpauth_uri": uri,
            "qr_svg": qr_svg(uri), "expires_at": expires}


# 2FA is switched on only after the user proves the authenticator app produces
# a valid code.
def confirm_enrollment(user: dict, code: str) -> dict:
    row = _user_row(user["id"])
    if row is None or not (row["totp_pending_enc"] or ""):
        raise ValueError("Δεν υπάρχει εκκρεμής εγγραφή 2FA. Ξεκίνα ξανά.")
    if (row["totp_pending_expires"] or "") <= db.utcnow():
        raise ValueError("Η εγγραφή 2FA έληξε. Ξεκίνα ξανά.")
    secret = modules.decrypt_secret(row["totp_pending_enc"])
    if not secret:
        raise ValueError("Αδυναμία ανάγνωσης εκκρεμούς μυστικού 2FA.")
    step = verify_totp(secret, code)
    if step is None:
        db.audit(user["username"], "totp_enrollment_failed")
        raise ValueError("Λάθος κωδικός επαλήθευσης. Έλεγξε την ώρα "
                         "της συσκευής και ξαναδοκίμασε.")
    with db.connect() as conn:
        conn.execute(
            "UPDATE users SET totp_secret_enc=?, totp_pending_enc='', "
            "totp_pending_expires='', totp_enabled=1, totp_enrolled_at=?, "
            "totp_last_step=?, totp_failed=0, totp_locked_until='', "
            "totp_grace_until='' WHERE id=?",
            (modules.encrypt_secret(secret), db.utcnow(), step, user["id"]))
        # A restricted enroll-only session becomes a full session.
        conn.execute(
            "UPDATE sessions SET scope='full' WHERE user_id=? "
            "AND COALESCE(scope,'full')='enroll_only'", (user["id"],))
    codes = generate_backup_codes(user["id"])
    db.audit(user["username"], "totp_enabled")
    return {"ok": True, "backup_codes": codes}


def disable(user: dict, password: str, code: str) -> dict:
    if totp_required_for(user["role"]):
        raise ValueError("Η πολιτική ασφάλειας απαιτεί 2FA για τον ρόλο "
                         "σου — δεν μπορεί να απενεργοποιηθεί.")
    if not auth.verify_user_password(user["id"], password):
        raise ValueError("Λάθος κωδικός.")
    if not verify_second_factor(user["id"], code):
        raise ValueError("Λάθος κωδικός 2FA.")
    _clear_totp(user["id"])
    db.audit(user["username"], "totp_disabled")
    return {"ok": True}


def regenerate_backup_codes(user: dict, password: str, code: str) -> dict:
    if not auth.verify_user_password(user["id"], password):
        raise ValueError("Λάθος κωδικός.")
    if not verify_second_factor(user["id"], code):
        raise ValueError("Λάθος κωδικός 2FA.")
    codes = generate_backup_codes(user["id"])
    db.audit(user["username"], "totp_backup_codes_regenerated")
    return {"ok": True, "backup_codes": codes}


def _clear_totp(user_id: int) -> None:
    with db.connect() as conn:
        conn.execute(
            "UPDATE users SET totp_secret_enc='', totp_pending_enc='', "
            "totp_pending_expires='', totp_enabled=0, totp_enrolled_at='', "
            "totp_last_step=-1, totp_failed=0, totp_locked_until='', "
            "totp_grace_until='' WHERE id=?", (user_id,))
        conn.execute("DELETE FROM totp_backup_codes WHERE user_id=?",
                     (user_id,))
        conn.execute("DELETE FROM pending_2fa WHERE user_id=?", (user_id,))


# For a user who lost their device; also ends their sessions.
def admin_reset_2fa(actor: dict, user_id: int) -> dict:
    row = _user_row(user_id)
    if row is None:
        raise LookupError("Ο χρήστης δεν βρέθηκε.")
    _clear_totp(user_id)
    revoked = auth.revoke_sessions(user_id)
    db.audit(actor["username"], "totp_reset_by_admin",
             details=f"user={row['username']} sessions_revoked={revoked}")
    return {"ok": True, "username": row["username"],
            "sessions_revoked": revoked}


# ------------------------------------------------------------ login challenge
def create_challenge(user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    expires = _fmt(datetime.now(timezone.utc)
                   + timedelta(minutes=CHALLENGE_MINUTES))
    with db.connect() as conn:
        conn.execute("DELETE FROM pending_2fa WHERE user_id=?", (user_id,))
        conn.execute(
            "INSERT INTO pending_2fa "
            "(token_hash, user_id, attempts, created_at, expires_at) "
            "VALUES (?,?,0,?,?)",
            (token_hash, user_id, db.utcnow(), expires))
    return token


def verify_second_factor(user_id: int, code: str) -> bool:
    """TOTP or backup code, with failure counting + lockout."""
    row = _user_row(user_id)
    if row is None or not row["totp_enabled"]:
        return False
    if (row["totp_locked_until"] or "") > db.utcnow():
        return False
    secret = modules.decrypt_secret(row["totp_secret_enc"] or "")
    step = verify_totp(secret, code, last_step=row["totp_last_step"] or -1) \
        if secret else None
    if step is not None:
        with db.connect() as conn:
            updated = conn.execute(
                "UPDATE users SET totp_last_step=?, totp_failed=0, "
                "totp_locked_until='' WHERE id=? AND totp_enabled=1 "
                "AND COALESCE(totp_last_step,-1)<? "
                "AND COALESCE(totp_locked_until,'')<=? "
                "AND totp_secret_enc=?",
                (step, user_id, step, db.utcnow(), row["totp_secret_enc"]))
        return updated.rowcount == 1
    if consume_backup_code(user_id, code):
        with db.connect() as conn:
            conn.execute(
                "UPDATE users SET totp_failed=0, totp_locked_until='' "
                "WHERE id=?", (user_id,))
        db.audit(row["username"], "totp_backup_code_used",
                 details=f"remaining={backup_codes_remaining(user_id)}")
        return True
    locked_until = ""
    with db.connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        current = conn.execute(
            "SELECT totp_failed, totp_locked_until, totp_enabled FROM users WHERE id=?",
            (user_id,)).fetchone()
        if current is None or not current["totp_enabled"] or (current["totp_locked_until"] or "") > db.utcnow():
            return False
        failed = (current["totp_failed"] or 0) + 1
        if failed >= MAX_TOTP_FAILURES:
            locked_until = _fmt(datetime.now(timezone.utc)
                                + timedelta(minutes=TOTP_LOCK_MINUTES))
            failed = 0
        conn.execute(
            "UPDATE users SET totp_failed=?, totp_locked_until=? WHERE id=?",
            (failed, locked_until, user_id))
    db.audit(row["username"], "totp_verification_failed",
             details="locked" if locked_until else "")
    return False


def complete_challenge(token: str, code: str) -> dict | None:
    """Exchange a pending-2FA challenge + code for the user, or None."""
    if not token:
        return None
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with db.connect() as conn:
        row = conn.execute(
            "SELECT * FROM pending_2fa WHERE token_hash=?",
            (token_hash,)).fetchone()
    if row is None or (row["expires_at"] or "") <= db.utcnow():
        return None
    if (row["attempts"] or 0) >= MAX_TOTP_FAILURES:
        with db.connect() as conn:
            conn.execute("DELETE FROM pending_2fa WHERE token_hash=?",
                         (token_hash,))
        return None
    user_row = _user_row(row["user_id"])
    if user_row is None or not user_row["active"]:
        return None
    if not verify_second_factor(row["user_id"], code):
        with db.connect() as conn:
            conn.execute(
                "UPDATE pending_2fa SET attempts=attempts+1 "
                "WHERE token_hash=?", (token_hash,))
        return None
    with db.connect() as conn:
        consumed = conn.execute(
            "DELETE FROM pending_2fa WHERE token_hash=? AND expires_at>? "
            "AND attempts<?", (token_hash, db.utcnow(), MAX_TOTP_FAILURES))
        if consumed.rowcount != 1:
            return None
    return {"id": user_row["id"], "username": user_row["username"],
            "role": user_row["role"],
            "force_password_change":
                bool(user_row["force_password_change"]),
            "expires_at": user_row["expires_at"] or ""}
