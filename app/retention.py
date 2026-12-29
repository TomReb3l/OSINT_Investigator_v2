"""Investigation retention, warnings, trash and cleanup (v2.10.0).

Policy (admin-configurable, conservative defaults): investigations
outside a case are kept 180 days, investigations in a closed/archived
case 730 days; open cases, pinned, starred and legal-hold items are
never auto-deleted. Investigators are warned 30 and 7 days before
expiry (in-app notification + dashboard banner) and a grace period
after the first warning guarantees nobody loses work without notice —
including pre-existing investigations when the policy first runs.
Expired items move to a trash (soft delete) for 30 days, restorable by
an admin, then are permanently purged with an audit record carrying
only id/hash/age/policy — never content.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import db, modules, privacy

DEFAULTS = {
    "enabled": True,
    "unassigned_days": 180,
    "closed_case_days": 730,
    "warn_days": [30, 7],
    "trash_days": 30,
    "grace_days": 7,
}
CLOSED_STATUSES = ("κλειστή", "αρχειοθετημένη", "closed", "archived")


def _parse(value: str) -> datetime | None:
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc)
    except Exception:
        return None


def _fmt(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


# Retention periods, clamped to safe ranges.
def get_settings() -> dict:
    raw = modules.get_setting("retention", {}) or {}
    out = dict(DEFAULTS)
    if isinstance(raw, dict):
        out.update({k: raw[k] for k in DEFAULTS if k in raw})
    out["enabled"] = bool(out["enabled"])
    for key, lo, hi in (("unassigned_days", 7, 3650),
                        ("closed_case_days", 30, 7300),
                        ("trash_days", 1, 365), ("grace_days", 1, 90)):
        try:
            out[key] = max(lo, min(hi, int(out[key])))
        except Exception:
            out[key] = DEFAULTS[key]
    try:
        warns = sorted({max(1, min(365, int(w))) for w in out["warn_days"]},
                       reverse=True)
    except Exception:
        warns = [30, 7]
    out["warn_days"] = warns or [30, 7]
    return out


def set_settings(values: dict, actor: str) -> dict:
    merged = {**get_settings(), **{k: v for k, v in values.items()
                                    if k in DEFAULTS}}
    modules.set_setting("retention", merged, actor)
    clean = get_settings()
    modules.set_setting("retention", clean, actor)
    db.audit(actor, "retention_settings",
             details=f"enabled={clean['enabled']} "
                     f"unassigned={clean['unassigned_days']}d "
                     f"closed={clean['closed_case_days']}d "
                     f"warn={clean['warn_days']} trash={clean['trash_days']}d")
    return clean


def _rows(include_trash: bool = False) -> list[dict]:
    db.init_db()
    where = "" if include_trash else "WHERE COALESCE(i.deleted_at,'')=''"
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT i.id, i.case_id, i.target, i.type, i.created_by, "
            "i.created_at, i.sha256, i.pinned, i.legal_hold, "
            "i.starred_findings_json, i.deleted_at, i.purge_after, "
            "i.retention_warned_at, i.retention_warning_level, "
            "LENGTH(i.result_json) AS result_bytes, "
            "c.title AS case_title, c.status AS case_status, "
            "COALESCE(c.legal_hold,0) AS case_legal_hold, "
            "COALESCE(c.is_demo,0) AS case_is_demo "
            f"FROM investigations i LEFT JOIN cases c ON c.id=i.case_id {where} "
            "ORDER BY i.id").fetchall()
    return [dict(r) for r in rows]


def classify(row: dict, settings: dict, now: datetime) -> dict | None:
    """None = exempt/never auto-deleted. Else expiry classification."""
    if row.get("pinned") or row.get("legal_hold") or row.get("case_legal_hold") or row.get("case_is_demo"):
        return None
    try:
        if json.loads(row.get("starred_findings_json") or "[]"):
            return None
    except Exception:
        pass
    if row.get("case_id") is None:
        days, basis = settings["unassigned_days"], "unassigned"
    elif (row.get("case_status") or "") in CLOSED_STATUSES:
        days, basis = settings["closed_case_days"], "closed_case"
    else:
        return None  # open case: never automatic
    created = _parse(row["created_at"])
    if created is None:
        return None
    expires = created + timedelta(days=days)
    remaining = (expires - now).days
    warned_at = _parse(row.get("retention_warned_at") or "")
    grace_ok = warned_at is not None and \
        warned_at + timedelta(days=settings["grace_days"]) <= now
    return {
        "id": row["id"], "case_id": row.get("case_id"),
        "case_title": row.get("case_title") or "",
        "target": row["target"], "type": row["type"],
        "created_by": row["created_by"], "created_at": row["created_at"],
        "sha256": row["sha256"], "basis": basis, "keep_days": days,
        "expires_at": _fmt(expires), "days_remaining": remaining,
        "warned_at": row.get("retention_warned_at") or "",
        "warning_level": row.get("retention_warning_level") or 0,
        "due": expires <= now and grace_ok,
        "overdue_awaiting_grace": expires <= now and not grace_ok,
        "result_bytes": row.get("result_bytes") or 0,
    }


# What retention would do now, without changing anything.
def preview(now: datetime | None = None) -> dict:
    settings = get_settings()
    now = now or datetime.now(timezone.utc)
    warning, due, grace = [], [], []
    for row in _rows():
        item = classify(row, settings, now)
        if item is None:
            continue
        if item["due"]:
            due.append(item)
        elif item["overdue_awaiting_grace"]:
            grace.append(item)
        elif item["days_remaining"] <= max(settings["warn_days"]):
            warning.append(item)
    trash = trash_list()
    purge_due = [t for t in trash
                 if t["purge_after"] and t["purge_after"] <= _fmt(now)]
    return {"settings": settings, "warning": warning, "due": due,
            "awaiting_grace": grace, "trash": trash,
            "purge_due": purge_due,
            "counts": {"warning": len(warning), "due": len(due),
                       "awaiting_grace": len(grace),
                       "trash": len(trash), "purge_due": len(purge_due)},
            "bytes": {"due": sum(i["result_bytes"] for i in due),
                      "warning": sum(i["result_bytes"] for i in warning),
                      "trash": sum(t["result_bytes"] for t in trash)}}


def summary_for(username: str, is_admin: bool) -> dict:
    data = preview()
    if not is_admin:
        user = {"username": username, "role": "investigator"}
        accessible = privacy.accessible_investigation_ids(user) or set()
        for key in ("warning", "due", "awaiting_grace"):
            data[key] = [i for i in data[key] if i["id"] in accessible]
        data["trash"] = []
        data["purge_due"] = []
        data["counts"] = {k: len(data[k]) for k in
                          ("warning", "due", "awaiting_grace", "trash",
                           "purge_due")}
    soon = sorted(data["warning"] + data["awaiting_grace"],
                  key=lambda i: i["days_remaining"])
    return {"settings": data["settings"], "counts": data["counts"],
            "expiring": soon[:20], "due": data["due"][:20],
            "is_admin": is_admin}


def _notify(item: dict, level: int, now: datetime) -> int:
    """Warn owner + admins. Dedupe per investigation+level+user."""
    from . import monitoring
    monitoring.ensure_tables()
    people = privacy.recipients_for_investigation(
        {"id": item["id"], "case_id": item.get("case_id"),
         "created_by": item["created_by"]})
    if not people:
        people = [{"username": item["created_by"], "role": "investigator"}]
    days = max(0, item["days_remaining"])
    title_el = "Έρευνα λήγει σύντομα (διατήρηση)"
    title_en = "Investigation expiring soon (retention)"
    summary_el = (f"{item['type']} #{item['id']} λήγει σε {days} ημέρες "
                  f"({item['expires_at']}). Εξήγαγέ την, βάλε την σε "
                  "ανοικτή υπόθεση ή καρφίτσωσέ την για να διατηρηθεί.")
    summary_en = (f"{item['type']} #{item['id']} expires in {days} days "
                  f"({item['expires_at']}). Export it, move it to an open "
                  "case or pin it to keep it.")
    dedupe = hashlib.sha256(
        f"retention:{item['id']}:{level}".encode()).hexdigest()
    created = 0
    for person in people:
        with db.connect() as conn:
            exists = conn.execute(
                "SELECT id FROM notifications WHERE username=? AND dedupe_key=?",
                (person["username"], dedupe)).fetchone()
            if exists:
                continue
            conn.execute(
                "INSERT INTO notifications (username, role, case_id, "
                "investigation_id, kind, title_el, title_en, summary_el, "
                "summary_en, severity, dedupe_key, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (person["username"], person["role"], item["case_id"],
                 item["id"], "retention_warning", title_el, title_en,
                 summary_el, summary_en,
                 "high" if days <= 7 else "normal", dedupe, _fmt(now)))
            created += 1
    return created


# First step of deletion: move to trash with a date after which it may be
# purged.
def _soft_delete(item: dict, settings: dict, now: datetime,
                 actor: str) -> None:
    purge_after = _fmt(now + timedelta(days=settings["trash_days"]))
    with db.connect() as conn:
        conn.execute(
            "UPDATE investigations SET deleted_at=?, purge_after=?, "
            "deleted_reason=?, watched=0 WHERE id=?",
            (_fmt(now), purge_after,
             f"retention:{item['basis']}:{item['keep_days']}d", item["id"]))
    age = (now - (_parse(item["created_at"]) or now)).days
    db.audit(actor, "retention_soft_deleted", case_id=item["case_id"],
             investigation_id=item["id"],
             details=f"sha256={item['sha256']} age_days={age} "
                     f"policy={item['basis']}:{item['keep_days']}d "
                     f"purge_after={purge_after}")


def delete_investigation(actor: str, inv_id: int) -> dict:
    """User-requested soft delete (v2.19.0): trash, never immediate purge.

    Protected items (pinned, starred findings, legal hold on the
    investigation or its case, DEMO) are refused with a plain-language
    reason; the investigator must remove the protection first. Audit
    carries only id/hash/purge date — never target or content.
    """
    settings = get_settings()
    now = datetime.now(timezone.utc)
    with db.connect() as conn:
        row = conn.execute(
            "SELECT i.id, i.case_id, i.sha256, i.pinned, i.legal_hold, "
            "i.starred_findings_json, COALESCE(c.legal_hold,0) AS case_legal_hold, "
            "COALESCE(c.is_demo,0) AS case_is_demo "
            "FROM investigations i LEFT JOIN cases c ON c.id=i.case_id "
            "WHERE i.id=? AND COALESCE(i.deleted_at,'')=''", (inv_id,)).fetchone()
    if row is None:
        raise LookupError("Η έρευνα δεν βρέθηκε.")
    reasons = []
    if row["pinned"]:
        reasons.append("είναι καρφιτσωμένη (📌) — ξεκαρφίτσωσέ την πρώτα")
    try:
        if json.loads(row["starred_findings_json"] or "[]"):
            reasons.append("έχει ευρήματα με αστέρι (⭐) — αφαίρεσε τα αστέρια πρώτα")
    except Exception:
        pass
    if row["legal_hold"] or row["case_legal_hold"]:
        reasons.append("έχει νομική διατήρηση (legal hold ⚖️) — πρέπει πρώτα να αρθεί")
    if row["case_is_demo"]:
        reasons.append("ανήκει στην DEMO υπόθεση εκπαίδευσης")
    if reasons:
        raise ValueError("Δεν διαγράφεται: " + "; ".join(reasons) + ".")
    purge_after = _fmt(now + timedelta(days=settings["trash_days"]))
    with db.connect() as conn:
        conn.execute(
            "UPDATE investigations SET deleted_at=?, purge_after=?, "
            "deleted_reason='user', watched=0 WHERE id=?",
            (_fmt(now), purge_after, inv_id))
    db.audit(actor, "investigation_deleted", case_id=row["case_id"],
             investigation_id=inv_id,
             details=f"sha256={row['sha256']} purge_after={purge_after}")
    return {"deleted": inv_id, "trash_days": settings["trash_days"],
            "purge_after": purge_after}


def trash_list() -> list[dict]:
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT i.id, i.case_id, i.target, i.type, i.created_by, "
            "i.created_at, i.sha256, i.deleted_at, i.purge_after, "
            "i.deleted_reason, LENGTH(i.result_json) AS result_bytes, "
            "c.title AS case_title FROM investigations i "
            "LEFT JOIN cases c ON c.id=i.case_id "
            "WHERE COALESCE(i.deleted_at,'')<>'' ORDER BY i.deleted_at DESC"
        ).fetchall()
    return [dict(r) for r in rows]


def restore(actor: str, inv_id: int) -> dict:
    with db.connect() as conn:
        row = conn.execute(
            "SELECT id, case_id, sha256 FROM investigations WHERE id=? "
            "AND COALESCE(deleted_at,'')<>''", (inv_id,)).fetchone()
        if row is None:
            raise LookupError("Η έρευνα δεν βρέθηκε στον κάδο.")
        conn.execute(
            "UPDATE investigations SET deleted_at='', purge_after='', "
            "deleted_reason='', retention_warned_at=?, "
            "retention_warning_level=0 WHERE id=?", (db.utcnow(), inv_id))
    db.audit(actor, "retention_restored", case_id=row["case_id"],
             investigation_id=inv_id, details=f"sha256={row['sha256']}")
    return {"restored": inv_id}


# Permanent deletion of a trashed item. Refused before the grace period ends
# unless `force` is given.
def purge_one(actor: str, inv_id: int, force: bool = False) -> dict:
    now = datetime.now(timezone.utc)
    with db.connect() as conn:
        row = conn.execute(
            "SELECT * FROM investigations WHERE id=? "
            "AND COALESCE(deleted_at,'')<>''", (inv_id,)).fetchone()
    if row is None:
        raise LookupError("Η έρευνα δεν βρέθηκε στον κάδο.")
    if not force and (row["purge_after"] or "") > _fmt(now):
        raise ValueError("Η περίοδος κάδου δεν έχει λήξει ακόμη.")
    age = (now - (_parse(row["created_at"]) or now)).days
    with db.connect() as conn:
        conn.execute("DELETE FROM watch_checks WHERE investigation_id=?",
                     (inv_id,))
        conn.execute("DELETE FROM notifications WHERE investigation_id=?",
                     (inv_id,))
        conn.execute("DELETE FROM notes WHERE investigation_id=?", (inv_id,))
        conn.execute("UPDATE pivots SET investigated_investigation_id=NULL "
                     "WHERE investigated_investigation_id=?", (inv_id,))
        conn.execute("DELETE FROM pivots WHERE source_investigation_id=?",
                     (inv_id,))
        conn.execute("DELETE FROM investigation_shares "
                     "WHERE investigation_id=?", (inv_id,))
        conn.execute("DELETE FROM entity_tags WHERE kind='investigation' "
                     "AND ref_id=?", (inv_id,))
        conn.execute("DELETE FROM investigations WHERE id=?", (inv_id,))
    db.audit(actor, "retention_purged", case_id=row["case_id"],
             investigation_id=inv_id,
             details=f"sha256={row['sha256']} age_days={age} "
                     f"reason={row['deleted_reason'] or 'retention'}")
    return {"purged": inv_id, "sha256": row["sha256"]}


def storage_stats() -> dict:
    base = db.data_dir()
    def size(path: Path) -> int:
        if path.is_file():
            return path.stat().st_size
        total = 0
        for root, _dirs, files in os.walk(path):
            for name in files:
                try:
                    total += (Path(root) / name).stat().st_size
                except OSError:
                    pass
        return total
    with db.connect() as conn:
        counts = {
            "investigations": conn.execute(
                "SELECT COUNT(*) c FROM investigations "
                "WHERE COALESCE(deleted_at,'')=''").fetchone()["c"],
            "trash": conn.execute(
                "SELECT COUNT(*) c FROM investigations "
                "WHERE COALESCE(deleted_at,'')<>''").fetchone()["c"],
            "cases": conn.execute("SELECT COUNT(*) c FROM cases").fetchone()["c"],
            "web_evidence": conn.execute(
                "SELECT COUNT(*) c FROM web_evidence").fetchone()["c"],
        }
    return {"db_bytes": size(base / "osint.db"),
            "uploads_bytes": size(base / "uploads"),
            "evidence_bytes": size(base / "evidence"),
            "total_bytes": size(base), "counts": counts}


def orphan_cleanup(actor: str, dry_run: bool = True) -> dict:
    """Remove only verifiably orphaned evidence dirs / upload files.

    Evidence dirs are named by web_evidence id; uploads are referenced
    by hash-named files recorded in investigation results. Anything
    still referenced is kept."""
    base = db.data_dir()
    with db.connect() as conn:
        evidence_ids = {str(r["id"]) for r in conn.execute(
            "SELECT id FROM web_evidence").fetchall()}
        referenced = set()
        for r in conn.execute(
                "SELECT result_json FROM investigations").fetchall():
            try:
                text = r["result_json"] or ""
            except Exception:
                text = ""
            for name in os.listdir(base / "uploads"):
                if name in text:
                    referenced.add(name)
    orphans = []
    ev_dir = base / "evidence"
    if ev_dir.exists():
        for child in ev_dir.iterdir():
            if child.is_dir() and child.name not in evidence_ids:
                orphans.append(child)
    up_dir = base / "uploads"
    if up_dir.exists():
        for child in up_dir.iterdir():
            if child.is_file() and child.name not in referenced \
                    and child.name != ".gitkeep":
                orphans.append(child)
    total = 0
    for path in orphans:
        if path.is_file():
            total += path.stat().st_size
        else:
            for root, _d, files in os.walk(path):
                total += sum((Path(root) / f).stat().st_size for f in files)
    removed = 0
    if not dry_run:
        for path in orphans:
            if path.is_dir():
                shutil.rmtree(path, ignore_errors=True)
            else:
                path.unlink(missing_ok=True)
            removed += 1
        if removed:
            db.audit(actor, "orphan_cleanup",
                     details=f"removed={removed} bytes={total}")
    return {"orphans": [str(p.relative_to(base)) for p in orphans],
            "count": len(orphans), "bytes": total,
            "removed": removed, "dry_run": dry_run}


def vacuum(actor: str) -> dict:
    before = storage_stats()["db_bytes"]
    with db.connect() as conn:
        conn.execute("VACUUM")
    after = storage_stats()["db_bytes"]
    db.audit(actor, "db_vacuum", details=f"before={before} after={after}")
    return {"before_bytes": before, "after_bytes": after}


def run_retention(actor: str = "system",
                  now: datetime | None = None,
                  scheduled: bool = False) -> dict:
    """Warn, soft-delete due (after grace), purge expired trash."""
    settings = get_settings()
    now = now or datetime.now(timezone.utc)
    result = {"enabled": settings["enabled"], "warned": 0,
              "notifications": 0, "soft_deleted": 0, "purged": 0,
              "awaiting_grace": 0}
    if not settings["enabled"]:
        return result
    if scheduled:
        # Scheduler evaluates every minute; retention itself runs hourly.
        last = modules.get_setting("retention_last_scheduled", "") or ""
        last_dt = _parse(last)
        if last_dt and last_dt + timedelta(hours=1) > now:
            return {**result, "skipped": "hourly"}
        modules.set_setting("retention_last_scheduled", _fmt(now), "system")
    for row in _rows():
        item = classify(row, settings, now)
        if item is None:
            continue
        remaining = item["days_remaining"]
        level = 0
        for warn in sorted(settings["warn_days"]):
            if remaining <= warn:
                level = warn
                break
        if remaining <= 0:
            level = level or min(settings["warn_days"])
        if level and (item["warning_level"] == 0 or
                      level < item["warning_level"]):
            with db.connect() as conn:
                conn.execute(
                    "UPDATE investigations SET retention_warning_level=?, "
                    "retention_warned_at=CASE WHEN COALESCE(retention_warned_at,'')='' "
                    "THEN ? ELSE retention_warned_at END WHERE id=?",
                    (level, _fmt(now), item["id"]))
            result["notifications"] += _notify(item, level, now)
            result["warned"] += 1
            item = {**item, "warning_level": level,
                    "warned_at": item["warned_at"] or _fmt(now)}
            # Re-classify grace with the just-recorded warning.
            fresh = classify({**row, "retention_warned_at": item["warned_at"]},
                             settings, now)
            if fresh:
                item = fresh
        if item["due"]:
            _soft_delete(item, settings, now, actor)
            result["soft_deleted"] += 1
        elif item["overdue_awaiting_grace"]:
            result["awaiting_grace"] += 1
    for item in trash_list():
        if item["purge_after"] and item["purge_after"] <= _fmt(now):
            purge_one(actor, item["id"])
            result["purged"] += 1
    if result["warned"] or result["soft_deleted"] or result["purged"]:
        db.audit(actor, "retention_cycle",
                 details=f"warned={result['warned']} "
                         f"soft_deleted={result['soft_deleted']} "
                         f"purged={result['purged']}")
        _email_summary(result)
    return result


def _email_summary(result: dict) -> None:
    """Optional SMTP summary: counts only, never investigation content."""
    try:
        from . import monitoring
        settings = monitoring.smtp_settings()
        if not settings.get("enabled"):
            return
        body = ("OSINT Investigator retention cycle\n"
                f"Warnings: {result['warned']}\n"
                f"Moved to trash: {result['soft_deleted']}\n"
                f"Purged: {result['purged']}\n")
        monitoring._send_email("OSINT Investigator — retention summary", body)
    except Exception:
        pass
