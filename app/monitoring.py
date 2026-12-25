"""Watch monitoring, notifications and optional SMTP alerts (v2.9.0).

Design:
- Watched investigations are re-checked automatically on an admin-set
  schedule by an in-app asyncio scheduler (works the same in local .exe
  mode while the app is open and on a server). A single-flight lock means
  cycles never overlap; each cycle checks at most ``max_per_cycle`` items,
  sequentially, respecting the investigation's original scan profile and
  the module registry (disabled modules / missing keys behave exactly as
  in a manual re-check).
- A notification is created ONLY for a meaningful change: volatile
  timestamps, the summary line and "source did not answer / unknown"
  transitions never notify. Identical changes are de-duplicated per user.
- Notifications go only to admins, the owner, explicit share
  recipients and case owner/assignee/members (strict privacy).
- Optional SMTP e-mail: settings are admin-only, the password is stored
  encrypted with the same vault as API keys and never returned. The
  e-mail carries only the case title, the change type and a link back to
  the app — never targets or diff values.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import smtplib
import ssl
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

from . import db, modules, privacy

INTERVALS = (1, 3, 6, 12, 24)
DEFAULT_SETTINGS = {"enabled": True, "interval_hours": 6, "max_per_cycle": 20}

SCHEMA = """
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
"""


def ensure_tables(conn=None) -> None:
    if conn is not None:
        conn.executescript(SCHEMA)
        return
    with db.connect() as c:
        c.executescript(SCHEMA)


# --------------------------------------------------------------- settings
def get_settings() -> dict:
    raw = modules.get_setting("monitoring", {}) or {}
    out = dict(DEFAULT_SETTINGS)
    if isinstance(raw, dict):
        out.update({k: raw[k] for k in DEFAULT_SETTINGS if k in raw})
    out["enabled"] = bool(out["enabled"])
    try:
        out["interval_hours"] = int(out["interval_hours"])
    except Exception:
        out["interval_hours"] = 6
    if out["interval_hours"] not in INTERVALS:
        out["interval_hours"] = min(INTERVALS,
                                     key=lambda h: abs(h - out["interval_hours"]))
    try:
        out["max_per_cycle"] = max(1, min(200, int(out["max_per_cycle"])))
    except Exception:
        out["max_per_cycle"] = 20
    return out


def set_settings(enabled: bool, interval_hours: int, max_per_cycle: int,
                 actor: str) -> dict:
    if int(interval_hours) not in INTERVALS:
        raise ValueError("Το διάστημα πρέπει να είναι 1, 3, 6, 12 ή 24 ώρες.")
    value = {"enabled": bool(enabled),
             "interval_hours": int(interval_hours),
             "max_per_cycle": max(1, min(200, int(max_per_cycle)))}
    modules.set_setting("monitoring", value, actor)
    db.audit(actor, "monitoring_settings",
             details=f"enabled={value['enabled']} "
                     f"interval_h={value['interval_hours']} "
                     f"max={value['max_per_cycle']}")
    return get_settings()


def _state() -> dict:
    raw = modules.get_setting("monitoring_state", {}) or {}
    return raw if isinstance(raw, dict) else {}


def _save_state(**kw) -> dict:
    state = _state()
    state.update(kw)
    modules.set_setting("monitoring_state", state, "system")
    return state


def status() -> dict:
    settings = get_settings()
    state = _state()
    with db.connect() as conn:
        watched = conn.execute(
            "SELECT COUNT(*) AS c FROM investigations WHERE watched=1 AND COALESCE(deleted_at,'')=''"
        ).fetchone()["c"]
    last = state.get("last_cycle_at", "")
    next_at = ""
    if settings["enabled"] and last:
        try:
            dt = datetime.strptime(last, "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=timezone.utc)
            next_at = (dt + timedelta(hours=settings["interval_hours"])
                       ).strftime("%Y-%m-%dT%H:%M:%SZ")
        except Exception:
            next_at = ""
    return {**settings, "watched_count": watched,
            "last_cycle_at": last, "next_cycle_at": next_at,
            "last_result": state.get("last_result", {}),
            "last_error": state.get("last_error", ""),
            "running": _cycle_lock.locked()}


# ------------------------------------------------------------ diff / noise
_VOLATILE = ("χρόνος ελέγχου", "ημερομηνία ελέγχου", "requestdate",
             "request date", "checked at", "check time", "ώρα ελέγχου",
             "modules που χρησιμοποιήθηκαν", "modules used",
             "modules που παραλείφθηκαν", "modules skipped",
             "προφίλ σάρωσης", "scan profile")
_UNKNOWN_MARKERS = ("άγνωστο", "δεν απάντησε", "δεν απαντά", "unknown",
                    "did not answer", "not answered", "429",
                    "απαιτείται api key", "api key required",
                    "απενεργοποιημένη από διαχειριστή",
                    "disabled by administrator", "offline",
                    "χωρίς διαδίκτυο", "no internet", "timeout",
                    "χρονικό όριο")


def flatten_result(result: dict) -> dict[str, str]:
    flat: dict[str, str] = {}
    for section in result.get("sections", []) or []:
        for item in section.get("items", []) or []:
            label = str(item.get("label", ""))
            if any(v in label.lower() for v in _VOLATILE):
                continue
            flat[f"{section.get('title', '')} · {label}"] = str(
                item.get("value", ""))
    return flat


def _is_unknown(value: str) -> bool:
    low = (value or "").lower()
    return any(m in low for m in _UNKNOWN_MARKERS)


def meaningful_diff(old_result: dict, new_result: dict) -> list[dict]:
    """Real changes only: no summary line, no volatile timestamps, and a
    source that stopped answering (unknown) is never a "change"."""
    old_flat, new_flat = flatten_result(old_result), flatten_result(new_result)
    diff = []
    for key in sorted(set(old_flat) | set(new_flat)):
        before, after = old_flat.get(key, ""), new_flat.get(key, "")
        if before == after:
            continue
        if _is_unknown(after) and not _is_unknown(before):
            continue  # source failure, not a change
        if not after.strip() and before.strip():
            continue  # field vanished: source omission, not a change
        if before.strip() == after.strip():
            continue
        diff.append({"field": key, "before": before, "after": after})
    return diff


_HIGH = ("ασφάλιση", "insurance", "κατάσταση οχήματος", "vehicle status",
         "κλεμμένο", "stolen", "ακινησία", "immobil", "έγκυρο", "valid",
         "υπόλοιπο", "balance", "συναλλαγ", "transaction", "προφίλ",
         "profile", "βρέθηκε", "found", "dns", "a record", "mx",
         "καταχώρηση", "registration", "λήξη", "expir")


def severity_for(inv_type: str, diff: list[dict]) -> str:
    text = " ".join(d["field"] for d in diff).lower()
    if inv_type in ("plate", "taxid", "wallet") or \
            any(k in text for k in _HIGH):
        return "high"
    return "normal"


# ------------------------------------------------------------ notifications
def recipients(inv: dict | None = None) -> list[dict]:
    """Strict privacy: only people entitled to this investigation."""
    ensure_tables()
    if inv is None:
        with db.connect() as conn:
            rows = conn.execute(
                "SELECT username, role FROM users WHERE active=1 "
                "AND role='admin' ORDER BY id").fetchall()
        return [dict(r) for r in rows]
    return privacy.recipients_for_investigation(inv)


def create_notifications(inv: dict, check_id: int, diff: list[dict],
                         actor: str = "system") -> int:
    """One notification per recipient; identical change de-duplicated."""
    if not diff:
        return 0
    ensure_tables()
    case_title = ""
    if inv.get("case_id"):
        with db.connect() as conn:
            row = conn.execute("SELECT title FROM cases WHERE id=?",
                               (inv["case_id"],)).fetchone()
        case_title = row["title"] if row else ""
    n = len(diff)
    fields = ", ".join(d["field"].split(" · ")[-1] for d in diff[:3])
    title_el = f"Αλλαγή σε παρακολουθούμενη έρευνα: {inv['type']}"
    title_en = f"Change in watched investigation: {inv['type']}"
    summary_el = f"{n} πεδία άλλαξαν ({fields})"
    summary_en = f"{n} fields changed ({fields})"
    severity = severity_for(inv.get("type", ""), diff)
    dedupe = hashlib.sha256(json.dumps(
        {"inv": inv["id"], "diff": diff}, sort_keys=True,
        ensure_ascii=False).encode("utf-8")).hexdigest()
    people = recipients(inv)
    if not people:  # open/local mode: single local user
        people = [{"username": "τοπικός χρήστης", "role": "admin"}]
    created = 0
    now = db.utcnow()
    with db.connect() as conn:
        for person in people:
            exists = conn.execute(
                "SELECT id FROM notifications WHERE username=? "
                "AND dedupe_key=?", (person["username"], dedupe)).fetchone()
            if exists:
                continue
            conn.execute(
                "INSERT INTO notifications (username, role, case_id, "
                "investigation_id, watch_check_id, kind, title_el, "
                "title_en, summary_el, summary_en, severity, dedupe_key, "
                "created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (person["username"], person["role"], inv.get("case_id"),
                 inv["id"], check_id, "watch_change", title_el, title_en,
                 summary_el, summary_en, severity, dedupe, now))
            created += 1
    if created:
        db.audit(actor, "notification_created", case_id=inv.get("case_id"),
                 investigation_id=inv["id"],
                 details=f"severity={severity} fields={n} "
                         f"recipients={created}")
    return created


def _visible_notifications(username: str, user: dict | None,
                           limit: int) -> list[dict]:
    ensure_tables()
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT n.*, c.title AS case_title, i.target AS target, "
            "i.type AS inv_type FROM notifications n "
            "LEFT JOIN cases c ON c.id = n.case_id "
            "LEFT JOIN investigations i ON i.id = n.investigation_id "
            "WHERE n.username=? ORDER BY n.id DESC LIMIT 1000",
            (username,)).fetchall()
    items = []
    for row in rows:
        d = dict(row)
        d["is_read"] = bool(d["is_read"])
        # Notifications never carry target/case content (v2.21.0);
        # ids remain only while the recipient is still entitled.
        d["case_title"] = ""
        d["target"] = ""
        if user is not None and not privacy.is_admin(user):
            entitled = True
            if d.get("investigation_id"):
                with db.connect() as conn:
                    inv = conn.execute(
                        "SELECT * FROM investigations WHERE id=?",
                        (d["investigation_id"],)).fetchone()
                entitled = bool(inv and privacy.investigation_level(
                    user, dict(inv)))
            elif d.get("case_id"):
                with db.connect() as conn:
                    case = conn.execute(
                        "SELECT * FROM cases WHERE id=?",
                        (d["case_id"],)).fetchone()
                entitled = bool(case and privacy.case_level(
                    user, dict(case)))
            if not entitled:
                if d.get("kind") in ("investigation_shared",
                                     "case_member", "case_assigned"):
                    # Generic share notice may stay, without any
                    # target/case title or linkable ids.
                    d["case_title"] = ""
                    d["target"] = ""
                    d["case_id"] = None
                    d["investigation_id"] = None
                else:
                    continue
        items.append(d)
        if len(items) >= limit:
            break
    return items


def list_notifications(username: str, limit: int = 100,
                       user: dict | None = None) -> dict:
    items = _visible_notifications(username, user,
                                   max(1, min(300, limit)))
    unread = sum(1 for i in _visible_notifications(username, user, 1000)
                 if not i["is_read"])
    return {"notifications": items, "unread": unread}


def unread_count(username: str, user: dict | None = None) -> int:
    try:
        return sum(1 for i in _visible_notifications(username, user, 1000)
                   if not i["is_read"])
    except Exception:
        return 0


def mark_read(username: str, notif_id: int) -> bool:
    ensure_tables()
    with db.connect() as conn:
        cur = conn.execute(
            "UPDATE notifications SET is_read=1, read_at=? "
            "WHERE id=? AND username=?",
            (db.utcnow(), notif_id, username))
    return cur.rowcount > 0


def mark_all_read(username: str) -> int:
    ensure_tables()
    with db.connect() as conn:
        cur = conn.execute(
            "UPDATE notifications SET is_read=1, read_at=? "
            "WHERE username=? AND is_read=0", (db.utcnow(), username))
    return cur.rowcount


# ---------------------------------------------------------------- re-check
async def recheck_one(inv: dict, actor: str) -> dict:
    """Rerun the lookup for one watched investigation, store the check,
    notify on a meaningful change. Original investigation never edited."""
    from . import lookups  # local import: avoids cycles at startup
    lang = (inv.get("result") or {}).get("lang", "el")
    profile = ((inv.get("result") or {}).get("scan") or {}).get("profile") \
        or (inv.get("result") or {}).get("profile") or "full"
    fresh = await lookups.investigate(inv["target"], inv["type"],
                                      lang=lang, profile=profile)
    diff = meaningful_diff(inv["result"], fresh)
    changed = bool(diff)
    summary = f"{len(diff)} αλλαγές" if changed else "Χωρίς αλλαγές"
    with db.connect() as conn:
        cur = conn.execute(
            "INSERT INTO watch_checks (investigation_id, case_id, "
            "checked_at, checked_by, changed, diff_json, summary) "
            "VALUES (?,?,?,?,?,?,?)",
            (inv["id"], inv.get("case_id"), db.utcnow(), actor,
             1 if changed else 0, json.dumps(diff, ensure_ascii=False),
             summary))
        check_id = cur.lastrowid
    db.audit(actor, "watch_rechecked", case_id=inv.get("case_id"),
             investigation_id=inv["id"], details=summary)
    notified = create_notifications(inv, check_id, diff, actor=actor) \
        if changed else 0
    return {"id": check_id, "investigation_id": inv["id"],
            "changed": changed, "diff": diff, "summary": summary,
            "checked_at": db.utcnow(), "notifications": notified}


def due_investigations(interval_hours: int, limit: int) -> list[dict]:
    # interval 0 = forced run: everything watched is due, even if it was
    # checked within the same second (timestamps have 1s precision, so a
    # "< now" cutoff would flakily exclude a just-checked item).
    if interval_hours and interval_hours > 0:
        cutoff = (datetime.now(timezone.utc)
                  - timedelta(hours=interval_hours)).strftime(
                      "%Y-%m-%dT%H:%M:%SZ")
        having, params = ("HAVING last_checked IS NULL OR last_checked < ? ",
                          (cutoff, limit))
    else:
        having, params = "", (limit,)
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT i.*, MAX(w.checked_at) AS last_checked "
            "FROM investigations i LEFT JOIN watch_checks w "
            "ON w.investigation_id = i.id "
            "WHERE i.watched=1 AND COALESCE(i.deleted_at,'')='' AND i.type NOT IN ('image','file') "
            "GROUP BY i.id "
            + having +
            "ORDER BY (last_checked IS NOT NULL), last_checked, i.id "
            "LIMIT ?", params).fetchall()
    return [db.investigation_to_dict(r) for r in rows]


_cycle_lock = asyncio.Lock()


async def run_cycle(actor: str = "system", force: bool = False) -> dict:
    """One monitoring cycle. Single-flight; sequential; rate-aware."""
    if _cycle_lock.locked():
        return {"skipped": "already_running"}
    async with _cycle_lock:
        settings = get_settings()
        if not settings["enabled"] and not force:
            return {"skipped": "disabled"}
        started = db.utcnow()
        due = due_investigations(
            0 if force else settings["interval_hours"],
            settings["max_per_cycle"])
        checked = changed = notified = errors = 0
        changed_items = []
        for inv in due:
            try:
                result = await recheck_one(inv, actor)
                checked += 1
                if result["changed"]:
                    changed += 1
                    notified += result["notifications"]
                    changed_items.append(inv)
            except Exception as exc:  # source failure: honest, no notify
                errors += 1
                _save_state(last_error=f"{inv.get('type')}: "
                                       f"{type(exc).__name__}")
            await asyncio.sleep(0.2)  # gentle on external sources
        summary = {"checked": checked, "changed": changed,
                   "notifications": notified, "errors": errors,
                   "due": len(due)}
        _save_state(last_cycle_at=started, last_result=summary,
                    last_error="" if not errors else _state().get(
                        "last_error", ""))
        db.audit(actor, "monitoring_cycle",
                 details=f"checked={checked} changed={changed} "
                         f"errors={errors}")
        if changed_items:
            await asyncio.to_thread(send_change_email, changed_items)
        return summary


_scheduler_task: asyncio.Task | None = None


async def _scheduler_loop() -> None:
    # First check shortly after startup, then every minute evaluate due
    # items (the interval itself is enforced per investigation).
    await asyncio.sleep(20)
    while True:
        try:
            if get_settings()["enabled"]:
                await run_cycle(actor="system")
            try:
                from . import retention
                await asyncio.to_thread(retention.run_retention, "system", None, True)
            except Exception:
                pass
            try:
                from . import backup as backup_mod
                await asyncio.to_thread(backup_mod.maybe_scheduled_backup)
            except Exception:
                pass
        except Exception as exc:
            try:
                _save_state(last_error=f"scheduler: {type(exc).__name__}")
            except Exception:
                pass
        await asyncio.sleep(60)


def start_scheduler() -> None:
    global _scheduler_task
    if os.environ.get("MONITORING_SCHEDULER", "true").strip().lower() \
            in ("false", "0", "no", "off"):
        return
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    if _scheduler_task is None or _scheduler_task.done():
        _scheduler_task = loop.create_task(_scheduler_loop())


# -------------------------------------------------------------------- SMTP
SMTP_FIELDS = ("enabled", "host", "port", "username", "from_addr",
               "to_addr", "use_tls", "app_url")


def smtp_settings() -> dict:
    raw = modules.get_setting("smtp", {}) or {}
    out = {"enabled": False, "host": "", "port": 587, "username": "",
           "from_addr": "", "to_addr": "", "use_tls": True, "app_url": ""}
    if isinstance(raw, dict):
        out.update({k: raw[k] for k in SMTP_FIELDS if k in raw})
    # Env fallback (server deployments).
    env_map = {"host": "SMTP_HOST", "username": "SMTP_USER",
               "from_addr": "SMTP_FROM", "to_addr": "SMTP_TO",
               "app_url": "APP_URL"}
    for field, env in env_map.items():
        if not out.get(field):
            out[field] = os.environ.get(env, "").strip()
    if os.environ.get("SMTP_PORT", "").strip().isdigit() and \
            not (isinstance(raw, dict) and raw.get("port")):
        out["port"] = int(os.environ["SMTP_PORT"])
    if os.environ.get("SMTP_HOST", "").strip():
        out["enabled"] = out["enabled"] or \
            os.environ.get("SMTP_ENABLED", "true").strip().lower() \
            not in ("false", "0", "no", "off")
    out["enabled"] = bool(out["enabled"])
    out["use_tls"] = bool(out["use_tls"])
    try:
        out["port"] = max(1, min(65535, int(out["port"])))
    except Exception:
        out["port"] = 587
    return out


def smtp_password() -> str:
    ciphertext = modules.get_setting("smtp_password_ciphertext", "") or ""
    if ciphertext:
        value = modules.decrypt_secret(ciphertext)
        if value:
            return value
    return os.environ.get("SMTP_PASS", "")


def smtp_status() -> dict:
    settings = smtp_settings()
    password = smtp_password()
    return {**settings, "password_configured": bool(password),
            "password_masked": f"…{password[-4:]}" if len(password) >= 4
            else ("…" if password else ""),
            "configured": bool(settings["host"] and settings["to_addr"])}


def set_smtp(values: dict, password: str | None, actor: str) -> dict:
    current = smtp_settings()
    for field in SMTP_FIELDS:
        if field in values and values[field] is not None:
            current[field] = values[field]
    current["enabled"] = bool(current["enabled"])
    current["use_tls"] = bool(current["use_tls"])
    try:
        current["port"] = max(1, min(65535, int(current["port"])))
    except Exception:
        raise ValueError("Μη έγκυρη θύρα SMTP.")
    for field in ("host", "username", "from_addr", "to_addr", "app_url"):
        current[field] = str(current.get(field, "")).strip()[:300]
    if current["to_addr"] and "@" not in current["to_addr"]:
        raise ValueError("Μη έγκυρη διεύθυνση παραλήπτη email.")
    modules.set_setting("smtp", current, actor)
    if password:  # empty = keep existing; never echoed back
        modules.set_setting("smtp_password_ciphertext",
                            modules.encrypt_secret(password), actor)
    db.audit(actor, "smtp_settings",
             details=f"enabled={current['enabled']} host_set="
                     f"{bool(current['host'])}")
    return smtp_status()


def _send_email(subject: str, body: str) -> dict:
    settings = smtp_settings()
    if not settings["host"] or not settings["to_addr"]:
        return {"ok": False, "status": "not_configured",
                "message": "Το SMTP δεν έχει ρυθμιστεί (host/παραλήπτης)."}
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = settings["from_addr"] or settings["username"] \
        or "osint-investigator@localhost"
    msg["To"] = settings["to_addr"]
    msg.set_content(body)
    try:
        with smtplib.SMTP(settings["host"], settings["port"],
                          timeout=20) as server:
            if settings["use_tls"]:
                server.starttls(context=ssl.create_default_context())
            password = smtp_password()
            if settings["username"] and password:
                server.login(settings["username"], password)
            server.send_message(msg)
    except Exception as exc:
        return {"ok": False, "status": "failed",
                "message": f"Η αποστολή απέτυχε: {type(exc).__name__}. "
                           "Έλεγξε host/θύρα/TLS/κωδικό."}
    return {"ok": True, "status": "sent",
            "message": "Το email στάλθηκε."}


def send_test_email() -> dict:
    settings = smtp_settings()
    link = settings["app_url"] or "(διεύθυνση εφαρμογής)"
    return _send_email(
        "OSINT Investigator — δοκιμή ειδοποιήσεων",
        "Δοκιμαστικό μήνυμα από το OSINT Investigator.\n"
        f"Εφαρμογή: {link}\n"
        "Αν το έλαβες, οι ειδοποιήσεις αλλαγών μπορούν να αποστέλλονται.")


def send_change_email(changed_investigations: list[dict]) -> dict:
    """Minimal alert: case title + change type + link. No targets/diffs."""
    settings = smtp_settings()
    if not settings["enabled"]:
        return {"ok": False, "status": "disabled"}
    lines = []
    for inv in changed_investigations[:20]:
        case_title = ""
        if inv.get("case_id"):
            with db.connect() as conn:
                row = conn.execute("SELECT title FROM cases WHERE id=?",
                                   (inv["case_id"],)).fetchone()
            case_title = row["title"] if row else ""
        lines.append("- Αλλαγή σε παρακολουθούμενη έρευνα "
                     f"(τύπος: {inv.get('type', '')})")
    link = settings["app_url"] or "(άνοιξε την εφαρμογή)"
    result = _send_email(
        "OSINT Investigator — αλλαγές σε παρακολουθούμενα στοιχεία",
        "Εντοπίστηκαν αλλαγές:\n" + "\n".join(lines)
        + f"\n\nΔες τις ειδοποιήσεις στην εφαρμογή: {link}\n"
          "Για ασφάλεια, το email δεν περιέχει στόχους ή ευρήματα.")
    db.audit("system", "smtp_alert",
             details=f"status={result.get('status')} "
                     f"items={len(changed_investigations)}")
    return result


# ------------------------------------------------------------- guide prefs
def guide_seen_version(username: str) -> str:
    ensure_tables()
    with db.connect() as conn:
        row = conn.execute(
            "SELECT guide_seen_version FROM user_prefs WHERE username=?",
            (username,)).fetchone()
    return row["guide_seen_version"] if row else ""


def set_guide_seen(username: str, version: str) -> None:
    ensure_tables()
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO user_prefs (username, guide_seen_version, "
            "updated_at) VALUES (?,?,?) ON CONFLICT(username) DO UPDATE "
            "SET guide_seen_version=excluded.guide_seen_version, "
            "updated_at=excluded.updated_at",
            (username, version, db.utcnow()))


def guide_should_show(username: str, current_version: str) -> bool:
    """First login, and again after a major (minor-version) upgrade."""
    seen = guide_seen_version(username)
    if not seen:
        return True
    def major(v: str) -> tuple:
        parts = re.findall(r"\d+", v or "")
        return tuple(int(p) for p in parts[:2]) if parts else ()
    return major(seen) != major(current_version)
