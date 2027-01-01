"""OSINT Investigator v2.4 — FastAPI application.

Local-first (per investigator computer):  python run_local.py
Server/Docker:  python -m app.main   (HOST/PORT env, default 0.0.0.0:3000)
"""
from __future__ import annotations

import asyncio
import csv
import hashlib
import io
import json
import os
import re
import time
import zipfile
from collections import defaultdict, deque
from contextlib import contextmanager
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from PIL import Image
from PIL.ExifTags import GPSTAGS, TAGS
from pydantic import BaseModel, Field, StringConstraints
from typing import Annotated

from . import (admin_users, api_usage, auth, backup as backup_mod, capability,
               capture, collab,
               connectivity, correlation, db, entities, geo_timeline, guide,
               guidance, i18n, keyed_sources, lookups, modules, pivot_engine,
               monitoring, privacy, redaction, reports,
               retention, security, workspace)
from .paths import VERSION, resource_base

BASE = resource_base()
CONFIDENCE = i18n.CONFIDENCE_EL  # canonical storage values (Greek)
TargetStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2048)]
MAX_UPLOAD = 15 * 1024 * 1024
RATE_LIMIT = int(os.environ.get("RATE_LIMIT_PER_MINUTE", "30"))
Image.MAX_IMAGE_PIXELS = 50_000_000  # decompression-bomb guard

# The interactive docs were already off; the machine-readable schema is off
# too. /openapi.json was served to anonymous clients and listed every route
# (admin, backup/restore, ...) and model. app.openapi() still works in-process.
app = FastAPI(title="OSINT Investigator", version=VERSION,
              docs_url=None, redoc_url=None, openapi_url=None)

_rate: dict[str, deque] = defaultdict(deque)


# In-memory sliding-window limiter (60 s). `cost` lets expensive actions use up
# more of RATE_LIMIT. State is per process and resets on restart.
def rate_check(key: str, cost: int = 1) -> None:
    now = time.time()
    bucket = _rate[key]
    while bucket and bucket[0] < now - 60:
        bucket.popleft()
    if len(bucket) + cost > RATE_LIMIT:
        raise HTTPException(429, "Υπέρβαση ορίου αιτημάτων. Περίμενε ένα λεπτό και ξαναδοκίμασε.")
    bucket.extend([now] * cost)


def _is_https(request: Request) -> bool:
    """HTTPS detection; X-Forwarded-Proto is trusted only when the
    operator declares a reverse proxy (TRUST_PROXY=true), otherwise a
    spoofed header could force Secure cookies/HSTS over plain HTTP."""
    if request.url.scheme == "https":
        return True
    if os.environ.get("TRUST_PROXY", "").strip().lower() in (
            "true", "1", "yes"):
        return request.headers.get(
            "x-forwarded-proto", "").lower() == "https"
    return False


# Runs around every request. For state-changing methods it first rejects
# oversized bodies, cross-origin calls and floods; afterwards it adds the
# browser security headers, cache policy and CSP.
@app.middleware("http")
async def security_headers(request: Request, call_next):
    # CSRF defence in depth (with SameSite=Lax session cookie): browsers
    # send Origin on mutating requests; a cross-origin Origin or an
    # explicit cross-site fetch metadata value is rejected outright.
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        # Reject oversized bodies by Content-Length before the framework
        # spools/parses them (upload/restore paths get larger ceilings).
        try:
            length = int(request.headers.get("content-length") or 0)
        except ValueError:
            length = 0
        if length:
            if request.url.path.startswith("/api/admin/backups/"):
                limit = 512 * 1024 * 1024
            elif request.url.path in ("/api/image", "/api/file"):
                limit = MAX_UPLOAD + 1024 * 1024
            else:
                limit = 4 * 1024 * 1024
            if length > limit:
                return JSONResponse(
                    status_code=413,
                    content={"detail": i18n.translate_text(
                        "Το αίτημα ξεπερνά το όριο μεγέθους.",
                        request_lang(request))})
        origin = request.headers.get("origin", "")
        if origin:
            from urllib.parse import urlparse as _urlparse
            origin_host = _urlparse(origin).netloc
            if origin_host and origin_host != request.headers.get("host", ""):
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Cross-origin request rejected."})
        if request.headers.get("sec-fetch-site", "").lower() == "cross-site":
            return JSONResponse(
                status_code=403,
                content={"detail": "Cross-site request rejected."})
        # Generous per-IP ceiling against abuse of mutating endpoints;
        # stricter limits exist on login/2FA/investigate/upload.
        try:
            ip = request.client.host if request.client else "?"
            bucket = _rate[f"api:{ip}"]
            now = time.time()
            while bucket and bucket[0] < now - 60:
                bucket.popleft()
            if len(bucket) >= 600:
                return JSONResponse(
                    status_code=429,
                    content={"detail": i18n.translate_text(
                        "Υπέρβαση ορίου αιτημάτων.",
                        request_lang(request))})
            bucket.append(now)
        except Exception:
            pass
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    elif request.url.path == "/" or request.url.path.startswith("/static/"):
        # Never mix new HTML with stale CSS/JS layout from browser cache.
        response.headers["Cache-Control"] = "no-cache"
    if _is_https(request):
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data: https://tile.openstreetmap.org; style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; "
        "base-uri 'self'; form-action 'self'; object-src 'none'"
    )
    return response


def request_lang(request: Request, explicit: str | None = None) -> str:
    """UI language: explicit body/query value, else X-Lang header, else el."""
    return i18n.normalize_lang(
        explicit or request.query_params.get("lang")
        or request.headers.get("x-lang"))


# Single place where error messages are translated to the caller's language.
@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    detail = exc.detail
    if isinstance(detail, str):
        detail = i18n.translate_text(detail, request_lang(request))
    return JSONResponse(status_code=exc.status_code, content={"detail": detail},
                        headers=getattr(exc, "headers", None))


# Creates/migrates the database and the first admin account.
@app.on_event("startup")
async def startup() -> None:
    db.init_db()
    auth.bootstrap_admin()
    monitoring.start_scheduler()


# ------------------------------------------------------------------- helpers
def current_user(request: Request) -> dict | None:
    if not auth.auth_enabled():
        return {"id": 0, "username": "τοπικός χρήστης", "role": "admin",
                "open_mode": True, "is_demo": False, "ephemeral": False}
    return auth.user_for_token(request.cookies.get("session"))


_FORCE_CHANGE_ALLOWED = ("/api/me", "/api/auth/change-password",
                         "/api/auth/logout", "/api/guide", "/api/guide/seen",
                         "/api/auth/totp", "/api/auth/totp/enroll",
                         "/api/auth/totp/confirm")
_ENROLL_ONLY_ALLOWED = _FORCE_CHANGE_ALLOWED


# Access gate 1: a logged-in user. It also restricts accounts that must first
# change their password. Raises 401/403.
# The require_* helpers below are the access checks every route starts with;
# never drop one.
def require_user(request: Request) -> dict:
    user = current_user(request)
    if user is None:
        raise HTTPException(401, "Απαιτείται σύνδεση.")
    if user.get("force_password_change") and not is_demo_user(user) and \
            request.url.path not in _FORCE_CHANGE_ALLOWED:
        raise HTTPException(
            403, "Απαιτείται αλλαγή προσωρινού κωδικού πριν συνεχίσεις.")
    if user.get("scope") == "enroll_only" and \
            request.url.path not in _ENROLL_ONLY_ALLOWED:
        raise HTTPException(
            403, "Απαιτείται ενεργοποίηση 2FA πριν συνεχίσεις.")
    return user


def require_not_demo(request: Request) -> dict:
    """Shared demo/test account: account-changing and case-export
    actions are locked even on direct API calls (v2.31.5)."""
    user = require_user(request)
    if is_demo_user(user):
        raise HTTPException(
            403, "Λογαριασμός DEMO: η ενέργεια είναι κλειδωμένη για "
                 "κοινό test λογαριασμό. Επικοινώνησε με τον διαχειριστή.")
    return user


# v2.31.2 ephemeral test/demo accounts: research runs in-session only.
_DEMO_EPHEMERAL_PATHS = {
    "/api/investigate", "/api/quick", "/api/image", "/api/file",
    "/api/bulk",
    "/api/investigations/ephemeral/export",
}


def is_demo_user(user: dict | None) -> bool:
    return auth.is_demo_user(user)


def _export_mode(protection, redacted) -> tuple[str, str]:
    """Resolve export protection; invalid values are rejected (400).

    Returns (mode, filename_suffix).  Legacy redacted=true maps to
    strict and keeps the historic ``-redacted`` filename suffix;
    explicit protection=partial/strict uses ``-partial``/``-strict``."""
    try:
        mode, _legacy = redaction.resolve_protection(protection, redacted)
    except redaction.InvalidProtectionError:
        raise HTTPException(
            400, "Invalid or conflicting protection settings (standard, partial, strict).")
    if mode == "standard":
        return mode, ""
    if protection:
        return mode, f"-{mode}"
    return mode, "-redacted"


class ExportBlocked(HTTPException):
    """422 raised because an export failed redaction validation."""


def _export_blocked(exc: "redaction.RedactionValidationError") -> HTTPException:
    """422 for an export whose redaction validation failed: generic message
    with categories only — never the surviving value. The advice matches
    the mode that failed (strict is already the most protective mode)."""
    categories = ", ".join(exc.findings)
    if getattr(exc, "mode", None) == "strict":
        return ExportBlocked(
            422, "Η εξαγωγή μπλοκαρίστηκε: ο έλεγχος ανωνυμοποίησης "
                 f"απέτυχε ({categories}) ακόμη και σε strict. Δεν μπορεί να "
                 "εγγυηθεί ασφαλής ανωνυμοποίηση· έλεγξε ή αφαίρεσε τα "
                 "σχετικά δεδομένα.")
    return ExportBlocked(
        422, "Η εξαγωγή μπλοκαρίστηκε: ο έλεγχος ανωνυμοποίησης "
             f"απέτυχε ({categories}). Δοκίμασε strict ή έλεγξε τα δεδομένα.")


def _guard_export(fn):
    """Block an export whose redaction validation fails (422)."""
    try:
        return fn()
    except redaction.RedactionValidationError as exc:
        raise _export_blocked(exc)


@contextmanager
def _export_audit(actor: str, action: str, fmt: str, mode: str,
                  case_id=None, investigation_id=None):
    """Log ``action`` only after the block has produced the export (FIX-13).

    The caller may replace ``entry["details"]``. A blocked attempt is logged
    as ``export_blocked`` with format and protection only, never content.
    Any other failure records nothing."""
    ids = {"case_id": case_id, "investigation_id": investigation_id}
    entry = {"details": f"μορφή: {fmt} protection={mode}"}
    blocked_details = entry["details"]
    try:
        yield entry
    except ExportBlocked:
        db.audit(actor, "export_blocked", details=blocked_details, **ids)
        raise
    db.audit(actor, action, details=entry["details"], **ids)


# Access gate 2: may create or change data. Demo accounts pass only on the
# ephemeral (nothing is stored) paths.
def require_write(request: Request) -> dict:
    user = require_user(request)
    if is_demo_user(user):
        if request.url.path in _DEMO_EPHEMERAL_PATHS:
            return user
        raise HTTPException(
            403, "Λογαριασμός DEMO (εφήμερος): η έρευνα δεν αποθηκεύεται "
                 "και δεν δημιουργούνται υποθέσεις/σημειώσεις/κοινοποιήσεις. "
                 "Μπορείς να εξάγεις μόνο το τρέχον αποτέλεσμα.")
    if user["role"] == "viewer":
        raise HTTPException(403, "Ο ρόλος «viewer» είναι μόνο για ανάγνωση.")
    return user


# Access gate 3: administrators only; demo accounts are never admins.
def require_admin(request: Request) -> dict:
    user = require_user(request)
    if is_demo_user(user) or user["role"] != "admin":
        raise HTTPException(403, "Απαιτείται ρόλος διαχειριστή.")
    return user


def get_case_or_404(case_id: int) -> dict:
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Η υπόθεση δεν βρέθηκε.")
    return dict(row)


def get_case_for_user(user: dict, case_id: int, write: bool = False) -> dict:
    """Strict privacy (v2.21.0): only admin/creator/assignee or
    explicitly shared members; DEMO admin/share only."""
    case = get_case_or_404(case_id)
    level = collab.case_level(user, case)
    if level is None:
        raise HTTPException(403, "Δεν έχεις πρόσβαση σε αυτή την υπόθεση.")
    if write and level != "editor":
        raise HTTPException(403, "Έχεις ρόλο μόνο ανάγνωσης σε αυτή την υπόθεση.")
    case["my_level"] = level
    return case


# Adds the fields the UI needs on a case: the caller's access level, members
# and checklist progress.
def enrich_case(case: dict, user: dict) -> dict:
    case["is_demo"] = bool(case.get("is_demo"))
    case.setdefault("assignee", "")
    case.setdefault("template_id", "")
    case["my_level"] = collab.case_level(user, case)
    case["members"] = collab.case_members(case["id"])
    case["checklist_progress"] = collab.checklist_progress_map(
        [case["id"]]).get(case["id"], {"done": 0, "total": 0, "percent": 0})
    return case


def filter_accessible(user: dict, rows: list[dict],
                      key: str = "case_id") -> list[dict]:
    """Strict row ACL: own/shared/accessible-case rows only."""
    return privacy.filter_rows(user, rows)


# The case_* readers below do not check permissions; the calling route must do
# that first. Soft-deleted investigations are skipped here.
def case_investigations(case_id: int) -> list[dict]:
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT * FROM investigations WHERE case_id=? AND COALESCE(deleted_at,'')='' ORDER BY id", (case_id,)
        ).fetchall()
    return [db.investigation_to_dict(r) for r in rows]


def case_notes(case_id: int) -> list[dict]:
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT * FROM notes WHERE case_id=? "
            "ORDER BY pinned DESC, id DESC", (case_id,)).fetchall()
    return [workspace.note_to_dict(r) for r in rows]


def case_audit(case_id: int) -> list[dict]:
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT * FROM audit_log WHERE case_id=? ORDER BY id", (case_id,)
        ).fetchall()
    return [dict(r) for r in rows]


def display_audit(rows: list[dict], lang: str) -> list[dict]:
    """Display copies of audit rows with the free-text ``details`` in ``lang``.

    The audit trail is stored exactly as recorded (Greek is the canonical
    language of generated text) and is never rewritten; only the copy that
    is returned to the UI is translated, and only for English.
    """
    if i18n.normalize_lang(lang) != "en":
        return rows
    return [{**row, "details": i18n.translate_text(row.get("details") or "", lang)}
            for row in rows]


def case_evidence(case_id: int) -> list[dict]:
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT * FROM web_evidence WHERE case_id=? ORDER BY id", (case_id,)
        ).fetchall()
    return [db.evidence_to_dict(r) for r in rows]


def case_pivots(case_id: int | None, status: str | None = None) -> list[dict]:
    query = "SELECT * FROM pivots WHERE case_id IS ?" if case_id is None \
        else "SELECT * FROM pivots WHERE case_id=?"
    params: list = [case_id]
    if status:
        query += " AND status=?"
        params.append(status)
    # Pending first: handled leads must never push open ones past the limit.
    query += " ORDER BY status='pending' DESC, id DESC LIMIT 300"
    with db.connect() as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def all_investigations(user: dict | None = None) -> list[dict]:
    with db.connect() as conn:
        rows = conn.execute(
            """SELECT i.*, c.title AS case_title FROM investigations i
               LEFT JOIN cases c ON c.id = i.case_id
               WHERE COALESCE(i.deleted_at,'')='' ORDER BY i.id""").fetchall()
    out = []
    for row in rows:
        d = db.investigation_to_dict(row)
        d["case_title"] = row["case_title"] or ""
        out.append(d)
    if user is not None:
        out = filter_accessible(user, out)
    return out


def manual_links(case_id: int) -> list[dict]:
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT * FROM entity_links WHERE case_id=? ORDER BY id",
            (case_id,)).fetchall()
    links = []
    for row in rows:
        link = dict(row)
        link["source_entity"] = correlation.canonical_entity_id(
            link["source_entity"]) or link["source_entity"]
        link["target_entity"] = correlation.canonical_entity_id(
            link["target_entity"]) or link["target_entity"]
        link.setdefault("note", "")
        link.setdefault("confidence", "ανεπιβεβαίωτο")
        links.append(link)
    return links


# Turns a username into a user dict for code that runs without a request (e.g.
# monitoring). With authentication off, everyone is an admin.
def _user_dict_for_actor(actor: str | None) -> dict | None:
    if not actor:
        return None
    if not auth.auth_enabled():
        return {"id": 0, "username": actor, "role": "admin"}
    with db.connect() as conn:
        row = conn.execute(
            "SELECT id, username, role, COALESCE(is_demo,0) AS is_demo "
            "FROM users WHERE username=?",
            (actor,)).fetchone()
    if not row:
        return None
    out = dict(row); out["is_demo"] = bool(out.get("is_demo"))
    out["ephemeral"] = out["is_demo"]
    return out


def seen_before(type_: str, target: str, exclude_id: int | None = None,
                actor: str | None = None) -> list[dict]:
    """Earlier investigations of the same normalized target, any case
    the actor may access (restricted cases never leak)."""
    if is_demo_user(_user_dict_for_actor(actor)):
        return []
    normalized = entities.normalize_target(type_, target)
    with db.connect() as conn:
        rows = conn.execute(
            """SELECT i.id, i.case_id, i.type, i.target, i.created_at, i.created_by,
                      c.title AS case_title
               FROM investigations i LEFT JOIN cases c ON c.id = i.case_id
               WHERE i.normalized_target=? AND i.type=? AND COALESCE(i.deleted_at,'')='' ORDER BY i.id DESC LIMIT 20""",
            (normalized, type_),
        ).fetchall()
    out = [dict(r) for r in rows if r["id"] != exclude_id]
    user = _user_dict_for_actor(actor)
    return filter_accessible(user, out) if user else []


def create_pivots(candidates: list[dict], case_id, actor: str,
                  source_investigation_id=None, source_evidence_id=None,
                  source_entity: str = "") -> list[dict]:
    """Store pivot suggestions, skipping anything already known in the case
    (pending, investigated or dismissed — dismissed stays dismissed)."""
    if is_demo_user(_user_dict_for_actor(actor)):
        return []
    created = []
    now = db.utcnow()
    with db.connect() as conn:
        for cand in candidates:
            existing = conn.execute(
                """SELECT id FROM pivots WHERE case_id IS ? AND type=? AND normalized=?
                   LIMIT 1""" if case_id is None else
                """SELECT id FROM pivots WHERE case_id=? AND type=? AND normalized=?
                   LIMIT 1""",
                (case_id, cand["type"], cand["normalized"]),
            ).fetchone()
            if existing:
                continue
            # Also skip targets already investigated in this case.
            investigated = conn.execute(
                """SELECT id FROM investigations WHERE case_id IS ?
                   AND type=? AND normalized_target=? LIMIT 1""" if case_id is None else
                """SELECT id FROM investigations WHERE case_id=?
                   AND type=? AND normalized_target=? LIMIT 1""",
                (case_id, cand["type"], cand["normalized"]),
            ).fetchone()
            if investigated:
                continue
            cur = conn.execute(
                """INSERT INTO pivots (case_id, source_investigation_id, source_evidence_id,
                       source_entity, type, value, normalized, status, created_by,
                       created_at, updated_at, source)
                   VALUES (?,?,?,?,?,?,?,'pending',?,?,?,?)""",
                (case_id, source_investigation_id, source_evidence_id, source_entity,
                 cand["type"], cand["value"], cand["normalized"], actor, now, now,
                 str(cand.get("source") or "")[:120]),
            )
            row = conn.execute("SELECT * FROM pivots WHERE id=?", (cur.lastrowid,)).fetchone()
            created.append(dict(row))
    return created


def ephemeral_investigation(result: dict, user: dict,
                            confidence: str = "ανεπιβεβαίωτο") -> dict:
    """In-session-only investigation payload (demo/quick)."""
    normalized = entities.normalize_target(result["type"], result["target"])
    pivots, seen_keys = [], {(result["type"], normalized)}
    for entity in result.get("entities", []) or []:
        if entity.get("pivot") is False:
            continue
        key = (entity["type"],
               entities.normalize_target(entity["type"], entity["value"]))
        if key in seen_keys:
            continue
        seen_keys.add(key)
        pivots.append({"type": entity["type"], "value": entity["value"],
                       "ephemeral": True, "reason": entity.get("reason", ""),
                       "source": entity.get("source", "")})
    variants = result.pop("result_i18n", None) or i18n.result_variants(result)
    return {
        "result_i18n": variants,
        "id": None, "ephemeral": True, "demo_ephemeral": is_demo_user(user),
        "case_id": None, "target": result["target"], "type": result["type"],
        "confidence": i18n.canonical_confidence(confidence),
        "result": result, "sources": result.get("sources", []),
        "sha256": db.canonical_hash(result),
        "created_by": user["username"], "created_at": db.utcnow(),
        "seen_before": [], "pivots": pivots, "manual_checks": [],
        "starred_findings": [], "pinned": False, "watched": False,
        "legal_hold": False, "can_share": False, "shares": [], "tags": [],
    }


def _stored_variants(inv: dict) -> dict:
    """Display variants of a stored investigation, in both languages if known."""
    variants = i18n.result_variants(inv["result"])
    if inv["result"].get("lang") == "en":
        greek = db.greek_copy(inv["id"])
        if greek:
            variants["el"] = greek
    return variants


# Persists a lookup result: stores it with a SHA-256 of its content for later
# integrity checks, writes the audit entry and, unless disabled, creates pivot
# suggestions from entities found in the result. Demo accounts are refused.
def store_investigation(result: dict, case_id, confidence: str, actor: str,
                        make_pivots: bool = True) -> dict:
    if is_demo_user(_user_dict_for_actor(actor)):
        raise HTTPException(
            403, "Λογαριασμός DEMO (εφήμερος): η έρευνα δεν αποθηκεύεται.")
    variants = result.pop("result_i18n", None) or i18n.result_variants(result)
    payload_hash = db.canonical_hash(result)
    normalized = entities.normalize_target(result["type"], result["target"])
    with db.connect() as conn:
        cur = conn.execute(
            """INSERT INTO investigations
               (case_id, target, type, confidence, result_json, sources_json, sha256,
                created_by, created_at, normalized_target, result_el_json)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (case_id, result["target"], result["type"],
             i18n.canonical_confidence(confidence),
             json.dumps(result, ensure_ascii=False), json.dumps(result.get("sources", []), ensure_ascii=False),
             payload_hash, actor, db.utcnow(), normalized,
             json.dumps(variants["el"], ensure_ascii=False)
             if result.get("lang") == "en" and "el" in variants else ""),
        )
        inv_id = cur.lastrowid
        row = conn.execute("SELECT * FROM investigations WHERE id=?", (inv_id,)).fetchone()
    db.audit(actor, "investigation_run", case_id=case_id, investigation_id=inv_id,
             details=f"{result['type']}: {result['target']}")
    inv = db.investigation_to_dict(row)
    inv["result_i18n"] = variants
    inv["seen_before"] = seen_before(result["type"], result["target"],
                                     exclude_id=inv_id, actor=actor)
    inv["pivots"] = []
    if make_pivots and result["type"] != "image":
        candidates = entities.extract_entities(
            entities.investigation_text(result),
            exclude={(result["type"], normalized)})
        # Entities the lookup itself reported (e.g. email -> its domain,
        # domain -> its IPs) are pivots too, even on platform hosts.
        seen_candidates = {(c["type"], c["normalized"]) for c in candidates}
        for entity in result.get("entities", []) or []:
            if entity.get("pivot") is False:
                continue
            ent_norm = entities.normalize_target(entity["type"], entity["value"])
            key = (entity["type"], ent_norm)
            if key != (result["type"], normalized) and key not in seen_candidates:
                candidates.append({"type": entity["type"], "value": entity["value"],
                                   "normalized": ent_norm,
                                   "source": entity.get("source", "")})
                seen_candidates.add(key)
        inv["pivots"] = create_pivots(
            candidates, case_id, actor, source_investigation_id=inv_id,
            source_entity=f"{result['type']}:{normalized}")
    return inv


# --------------------------------------------------------------------- models
class LoginIn(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)


class UserIn(BaseModel):
    username: str = Field(max_length=64)
    is_demo: bool = False
    password: str = Field(default="", max_length=256)
    role: str = Field(max_length=32)
    expires_at: str = Field(default="", max_length=40)


class UserRoleIn(BaseModel):
    role: str = Field(max_length=32)


class UserDemoIn(BaseModel):
    is_demo: bool = True


class DemoCleanupIn(BaseModel):
    confirm_username: str = Field(max_length=64)
    confirm_phrase: str = Field(max_length=64)

class BulkDemoIn(BaseModel):
    user_ids: list[int] = Field(min_length=1, max_length=50)
    is_demo: bool


class BulkDemoPreviewIn(BaseModel):
    user_ids: list[int] = Field(min_length=1, max_length=50)


class BulkDemoCleanupIn(BaseModel):
    user_ids: list[int] = Field(min_length=1, max_length=50)
    confirm_phrase: str = Field(max_length=100)
    confirm_count: int


class EphemeralExportIn(BaseModel):
    investigation: dict = Field(default_factory=dict)
    format: str = Field(default="html", max_length=10)
    lang: str = Field(default="el", max_length=5)
    redacted: bool = False
    # standard | partial | strict; legacy redacted=true means strict.
    protection: str | None = Field(default=None, max_length=20)


class UserExpiryIn(BaseModel):
    expires_at: str = Field(default="", max_length=40)


class UserDeleteIn(BaseModel):
    confirm_username: str = Field(max_length=64)
    data_mode: str = Field(default="keep", max_length=20)
    transfer_to: str = Field(default="", max_length=64)


class TotpCodeIn(BaseModel):
    code: str = Field(max_length=32)


class TotpPasswordCodeIn(BaseModel):
    password: str = Field(max_length=256)
    code: str = Field(default="", max_length=32)


class Login2faIn(BaseModel):
    challenge: str = Field(max_length=128)
    code: str = Field(max_length=32)


class SecurityPolicyIn(BaseModel):
    totp_mode: str = Field(default="admin_required", max_length=20)
    grace_days: int = Field(default=7, ge=0, le=90)
    session_idle_minutes: int = Field(default=480, ge=5, le=10080)
    session_absolute_hours: int = Field(default=168, ge=1, le=8760)


class BackupCreateIn(BaseModel):
    passphrase: str = Field(default="", max_length=512)


class BackupSettingsIn(BaseModel):
    enabled: bool = False
    interval_hours: int = Field(default=24, ge=1, le=720)
    keep: int = Field(default=7, ge=1, le=100)
    passphrase: str | None = Field(default=None, max_length=512)


class ChangePasswordIn(BaseModel):
    current_password: str = Field(max_length=256)
    new_password: str = Field(max_length=256)


class PasswordPolicyIn(BaseModel):
    min_length: int = Field(default=8, ge=8, le=64)
    expiry_days: int = Field(default=0, ge=0, le=3650)


class RetentionIn(BaseModel):
    enabled: bool = True
    unassigned_days: int = Field(default=180, ge=7, le=3650)
    closed_case_days: int = Field(default=730, ge=30, le=7300)
    warn_days: list[int] = Field(default=[30, 7])
    trash_days: int = Field(default=30, ge=1, le=365)
    grace_days: int = Field(default=7, ge=1, le=90)


class CaseIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    reference: str = Field(default="", max_length=100)
    description: str = Field(default="", max_length=4000)
    status: str = Field(default="ανοικτή", max_length=50)
    legal_basis: str = Field(default="", max_length=1000)
    priority: str = Field(default="κανονική", max_length=30)
    investigator_name: str = Field(default="", max_length=200)
    investigator_unit: str = Field(default="", max_length=200)
    executive_summary: str = Field(default="", max_length=8000)
    template_id: str = Field(default="", max_length=60)
    assignee: str = Field(default="", max_length=60)
    lang: str = Field(default="el", max_length=5)


class ChecklistItemIn(BaseModel):
    label: str = Field(default="", max_length=400)
    done: bool | None = None
    note: str = Field(default="", max_length=1000)


class TemplateApplyIn(BaseModel):
    template_id: str = Field(min_length=1, max_length=60)


class AssignCaseIn(BaseModel):
    assignee: str = Field(default="", max_length=60)


class MemberIn(BaseModel):
    username: str = Field(min_length=1, max_length=60)
    role: str = Field(default="viewer", max_length=20)


class ShareIn(BaseModel):
    username: str = Field(min_length=1, max_length=60)
    level: str = Field(default="viewer", max_length=20)


class ClearAllIn(BaseModel):
    confirm: str = Field(max_length=40)
    keep_cases: bool = True
    backup_passphrase: str = Field(default="", max_length=512)
    skip_backup: bool = False


class CommentIn(BaseModel):
    body: str = Field(min_length=1, max_length=4000)


class GuidanceDismissIn(BaseModel):
    key: str = Field(max_length=200)
    state: str = Field(default="dismissed", max_length=20)
    snooze_days: int = Field(default=7, ge=1, le=90)


class CustomTemplateIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)


class ImportIn(BaseModel):
    content: str = Field(min_length=1, max_length=2_000_000)
    format: str = Field(default="stix", max_length=10)
    confirm: bool = False


class InvestigateIn(BaseModel):
    target: TargetStr
    type: str | None = Field(default=None, max_length=20)
    case_id: int | None = None
    confidence: str = Field(default="ανεπιβεβαίωτο", max_length=30)
    lang: str = Field(default="el", max_length=5)
    force: bool = False
    country: str | None = Field(default=None, max_length=2)
    profile: str = Field(default="full", max_length=20)


class NoteIn(BaseModel):
    body: str = Field(min_length=1, max_length=8000)
    investigation_id: int | None = None
    title: str = Field(default="", max_length=200)
    tags: list = Field(default_factory=list, max_length=20)
    pinned: bool = False
    entity_ref: str = Field(default="", max_length=400)
    case_id: int | None = None


class TagsIn(BaseModel):
    tags: list = Field(default_factory=list, max_length=20)


class SavedSearchIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    filters: dict = Field(default_factory=dict)


class MapPointIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    note: str = Field(default="", max_length=2000)
    lat: float
    lon: float
    place: str = Field(default="", max_length=200)
    approximate: bool = False
    investigation_id: int | None = None
    entity_ref: str = Field(default="", max_length=400)


class TimelineEventIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    note: str = Field(default="", max_length=2000)
    starts_at: str = Field(min_length=4, max_length=40)
    ends_at: str = Field(default="", max_length=40)
    investigation_id: int | None = None
    entity_ref: str = Field(default="", max_length=400)


class CompareIn(BaseModel):
    a_kind: str = Field(max_length=20)
    a_id: int
    b_kind: str = Field(max_length=20)
    b_id: int


class ConfidenceIn(BaseModel):
    confidence: str = Field(max_length=30)


class LinkIn(BaseModel):
    source_entity: str = Field(max_length=340)
    target_entity: str = Field(max_length=340)
    relation: str = Field(default="συνδέεται με", max_length=100)
    note: str = Field(default="", max_length=2000)
    confidence: str = Field(default="ανεπιβεβαίωτο", max_length=30)


class TransformIn(BaseModel):
    entity_id: str = Field(max_length=400)
    action: str = Field(max_length=40)
    lang: str = Field(default="el", max_length=5)
    profile: str = Field(default="full", max_length=20)


class BulkIn(BaseModel):
    text: str = Field(max_length=20000)
    case_id: int | None = None
    lang: str = Field(default="el", max_length=5)
    profile: str = Field(default="full", max_length=20)


class AssignIn(BaseModel):
    case_id: int | None = None


class FlagIn(BaseModel):
    value: bool = True


class StarIn(BaseModel):
    label: str = Field(max_length=300)
    value: str = Field(max_length=2000)
    confidence: str = Field(default="ανεπιβεβαίωτο", max_length=30)
    starred: bool = True


class ManualCheckIn(BaseModel):
    source: str = Field(default="foritotita.gr", max_length=100)
    portability_provider: str = Field(default="", max_length=200)
    original_provider: str = Field(default="", max_length=200)
    ported: bool | str = False
    checked_at: str = Field(default="", max_length=40)
    checked_date: str = Field(default="", max_length=40)
    note: str = Field(default="", max_length=2000)
    # OpenCar / vehicle manual recording (v2.5.0)
    vehicle_status: str = Field(default="", max_length=100)
    insured: str = Field(default="", max_length=100)
    insurance_from: str = Field(default="", max_length=40)
    insurance_to: str = Field(default="", max_length=40)
    make: str = Field(default="", max_length=200)
    model: str = Field(default="", max_length=200)
    color: str = Field(default="", max_length=100)
    vin: str = Field(default="", max_length=32)
    first_registration: str = Field(default="", max_length=40)
    kteo_result: str = Field(default="", max_length=100)
    kteo_date: str = Field(default="", max_length=40)
    kteo_next: str = Field(default="", max_length=40)
    mileage: str = Field(default="", max_length=40)
    # Something the investigator saw through a ready query or a link.
    finding_url: str = Field(default="", max_length=2048)
    finding_result: str = Field(default="", pattern="^(|found|possible|not-found)$")
    # Guided reverse-photo candidate (v2.31.5): researcher-recorded only,
    # always possible/unverified until human confirmation.
    candidate_url: str = Field(default="", max_length=2048)
    candidate_username: str = Field(default="", max_length=200)
    candidate_confidence: str = Field(default="possible", max_length=40)


class QuickIn(BaseModel):
    target: TargetStr
    type: str | None = Field(default=None, max_length=20)
    country: str | None = Field(default=None, max_length=2)
    lang: str = Field(default="el", max_length=5)
    profile: str = Field(default="full", max_length=20)


class QuickSaveIn(BaseModel):
    target: TargetStr
    type: str | None = Field(default=None, max_length=20)
    country: str | None = Field(default=None, max_length=2)
    case_id: int | None = None
    new_case_title: str = Field(default="", max_length=200)
    confidence: str = Field(default="ανεπιβεβαίωτο", max_length=30)
    lang: str = Field(default="el", max_length=5)
    profile: str = Field(default="full", max_length=20)
    manual_checks: list[ManualCheckIn] = Field(default_factory=list, max_length=5)


class DeepPivotIn(BaseModel):
    # The number of pending pivots the user confirmed. No upper bound: a case
    # can hold far more than one run executes (see ``max_runs``).
    confirm_count: int = Field(default=-1, ge=-1)
    lang: str = Field(default="el", max_length=5)
    profile: str = Field(default="full", max_length=20)
    max_depth: int = Field(default=1, ge=1, le=pivot_engine.MAX_DEPTH)
    max_runs: int = Field(default=pivot_engine.MAX_RUNS, ge=1, le=pivot_engine.MAX_RUNS)
    max_seconds: int = Field(default=pivot_engine.MAX_SECONDS,
                             ge=pivot_engine.MIN_SECONDS, le=pivot_engine.MAX_SECONDS)
    # Return at once and report through /deep-pivot/status: a long run would
    # otherwise outlive the timeout of a reverse proxy.
    background: bool = False


class ModuleToggleIn(BaseModel):
    enabled: bool


class ApiKeyIn(BaseModel):
    key: str = Field(min_length=4, max_length=512)
    # AbstractAPI only: "intelligence" (main) or "validation" (legacy).
    product: str = Field(default="", max_length=32)


class ApiKeyTestIn(BaseModel):
    key: str = Field(default="", max_length=512)


class CapabilitySkipIn(BaseModel):
    step_id: str = Field(min_length=1, max_length=80)
    mode: str = Field(default="skip", max_length=20)


class ApiUsageLimitIn(BaseModel):
    limit: int | None = Field(default=None, ge=1, le=10000000)
    period: str = Field(default="day", max_length=10)


class CapabilityActionIn(BaseModel):
    action: str = Field(min_length=1, max_length=40)


class PivotInvestigateIn(BaseModel):
    profile: str = Field(default="full", max_length=20)
    lang: str = Field(default="el", max_length=5)


class MonitoringIn(BaseModel):
    enabled: bool = True
    interval_hours: int = Field(default=6, ge=1, le=24)
    max_per_cycle: int = Field(default=20, ge=1, le=200)


class SmtpIn(BaseModel):
    enabled: bool = False
    host: str = Field(default="", max_length=300)
    port: int = Field(default=587, ge=1, le=65535)
    username: str = Field(default="", max_length=300)
    password: str = Field(default="", max_length=512)
    from_addr: str = Field(default="", max_length=300)
    to_addr: str = Field(default="", max_length=300)
    use_tls: bool = True
    app_url: str = Field(default="", max_length=300)


class CaptureIn(BaseModel):
    url: str = Field(min_length=4, max_length=2048)
    case_id: int | None = None
    note: str = Field(default="", max_length=2000)
    lang: str = Field(default="el", max_length=5)
    profile: str = Field(default="full", max_length=20)


# ---------------------------------------------------------------------- auth
@app.get("/api/health")
def health():
    return {"ok": True, "version": VERSION, "auth_enabled": auth.auth_enabled()}


@app.get("/api/connectivity")
async def connectivity_check(request: Request, force: bool = False,
                             lang: str | None = None):
    """Online/offline for research sources (fixed public endpoints only).

    Unauthenticated so the login screen can warn too; result is cached and
    a forced recheck requires a logged-in user.
    """
    if force and current_user(request) is None:
        force = False
    return await connectivity.check_connectivity(
        force=force, lang=request_lang(request, lang))


# Who am I: used by the UI on load to decide between setup, login and the app.
@app.get("/api/me")
def me(request: Request):
    user = current_user(request)
    return {
        "auth_enabled": auth.auth_enabled(),
        "needs_setup": auth.auth_enabled() and auth.user_count() == 0,
        "user": user,
        "social_enabled": modules.is_enabled("username_probes") if user else None,
        "version": VERSION,
        "guide_should_show": bool(user) and monitoring.guide_should_show(
            user["username"], VERSION),
        "unread_notifications": (monitoring.unread_count(
            user["username"]) if user and not is_demo_user(user) else 0),
        "security": security.status_for(user) if user else None,
        "integrations": {
            "shodan": bool(os.environ.get("SHODAN_API_KEY")),
            "virustotal": bool(os.environ.get("VIRUSTOTAL_API_KEY")),
            "hibp": bool(os.environ.get("HIBP_API_KEY")),
        },
    }


_setup_lock = __import__("threading").Lock()


# First-run creation of the administrator. The lock stops two concurrent
# requests from both creating one.
@app.post("/api/auth/setup")
def setup(body: LoginIn):
    with _setup_lock:
        return _setup_locked(body)


def _setup_locked(body: LoginIn):
    if not auth.auth_enabled() or auth.user_count() > 0:
        raise HTTPException(403, "Η αρχική ρύθμιση δεν είναι διαθέσιμη.")
    try:
        user = auth.create_user(body.username, body.password, "admin")
    except ValueError as e:
        raise HTTPException(400, str(e))
    db.audit(user["username"], "admin_setup", details="Δημιουργία αρχικού διαχειριστή")
    return {"ok": True, "user": user}


# Creates the session and sets the HttpOnly cookie. `scope` can limit the
# session, e.g. to 2FA enrolment only.
def _session_response(user: dict, request: Request,
                      scope: str = "full") -> JSONResponse:
    token = auth.create_session(user["id"], scope=scope)
    response = JSONResponse({"ok": True, "user": user,
                             "scope": scope})
    response.set_cookie(
        "session", token, httponly=True, samesite="lax",
        max_age=auth.session_policy()["absolute_hours"] * 3600,
        secure=(os.environ.get("COOKIE_SECURE", "").lower() in ("true", "1", "yes")
                or _is_https(request)),
    )
    return response


# Password step of login, with lockout after repeated failures. If 2FA is
# enabled it returns a challenge instead of a session.
@app.post("/api/auth/login")
def login(body: LoginIn, request: Request):
    if not auth.auth_enabled():
        return {"ok": True, "user": current_user(request)}
    ip = request.client.host if request.client else "?"
    rate_check(f"login:{ip}", cost=2)
    # Stricter failed-login lockout per IP+username: 10 failures / 15 min.
    fail_key = f"loginfail:{ip}:{body.username[:64].lower()}"
    now = time.time()
    fails = _rate[fail_key]
    while fails and fails[0] < now - 900:
        fails.popleft()
    if len(fails) >= 10:
        raise HTTPException(429, "Πολλές αποτυχημένες προσπάθειες σύνδεσης. "
                                 "Περίμενε 15 λεπτά και ξαναδοκίμασε.")
    user = auth.authenticate(body.username, body.password)
    if user is None:
        fails.append(now)
        db.audit(body.username[:64], "login_failed")
        raise HTTPException(401, "Λάθος όνομα χρήστη ή κωδικός.")
    fails.clear()
    status = security.ensure_grace(user)
    if status["enabled"]:
        challenge = security.create_challenge(user["id"])
        db.audit(user["username"], "login_password_ok_2fa_pending")
        return {"ok": False, "requires_2fa": True, "challenge": challenge}
    if status["enrollment_required"] and not status["in_grace"]:
        # Grace expired: restricted session that can only enroll in 2FA
        # (or change password / read the guide / log out).
        db.audit(user["username"], "login_enroll_only")
        return _session_response(user, request, scope="enroll_only")
    db.audit(user["username"], "login")
    return _session_response(user, request)


# Second login step: exchanges the challenge plus a TOTP or backup code for a
# session.
@app.post("/api/auth/login/2fa")
def login_2fa(body: Login2faIn, request: Request):
    if not auth.auth_enabled():
        return {"ok": True, "user": current_user(request)}
    ip = request.client.host if request.client else "?"
    rate_check(f"login2fa:{ip}", cost=2)
    user = security.complete_challenge(body.challenge, body.code)
    if user is None:
        db.audit("unknown", "login_2fa_failed")
        raise HTTPException(
            401, "Λάθος ή ληγμένος κωδικός 2FA. Ξανασυνδέσου αν έληξε.")
    db.audit(user["username"], "login_2fa")
    return _session_response(user, request)


# --- Two-factor authentication (TOTP) and security policy ---
@app.get("/api/auth/totp")
def totp_status(request: Request):
    user = require_user(request)
    return security.status_for(user)


@app.post("/api/auth/totp/enroll")
def totp_enroll(body: TotpPasswordCodeIn, request: Request):
    user = require_not_demo(request)
    rate_check(f"totp:{user['username']}")
    try:
        return security.start_enrollment(user, body.password)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/auth/totp/confirm")
def totp_confirm(body: TotpCodeIn, request: Request):
    user = require_not_demo(request)
    rate_check(f"totp:{user['username']}")
    try:
        return security.confirm_enrollment(user, body.code)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/auth/totp/disable")
def totp_disable(body: TotpPasswordCodeIn, request: Request):
    user = require_not_demo(request)
    rate_check(f"totp:{user['username']}")
    try:
        return security.disable(user, body.password, body.code)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/auth/totp/backup-codes/regenerate")
def totp_backup_regenerate(body: TotpPasswordCodeIn, request: Request):
    user = require_not_demo(request)
    rate_check(f"totp:{user['username']}")
    try:
        return security.regenerate_backup_codes(
            user, body.password, body.code)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/settings/security")
def security_policy_get(request: Request):
    user = require_user(request)
    return {"policy": security.get_policy(),
            "can_edit": user.get("role") == "admin",
            "my_status": security.status_for(user)}


@app.put("/api/settings/security")
def security_policy_set(body: SecurityPolicyIn, request: Request):
    admin = require_admin(request)
    try:
        return {"policy": security.set_policy(
            body.model_dump(), admin["username"])}
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/users/{user_id}/reset-2fa")
def reset_user_2fa(user_id: int, request: Request):
    admin = require_admin(request)
    return _admin_user_action(
        lambda: security.admin_reset_2fa(admin, user_id))


# --- Sessions of the current user ---
@app.get("/api/auth/sessions")
def my_sessions(request: Request):
    user = require_user(request)
    current_hash = hashlib.sha256(
        (request.cookies.get("session") or "").encode()).hexdigest()
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT token_hash, created_at, expires_at, "
            "COALESCE(last_seen_at,'') last_seen_at, "
            "COALESCE(scope,'full') scope FROM sessions "
            "WHERE user_id=? AND expires_at>? ORDER BY created_at DESC",
            (user["id"], db.utcnow())).fetchall()
    return {"sessions": [
        {"created_at": r["created_at"], "expires_at": r["expires_at"],
         "last_seen_at": r["last_seen_at"], "scope": r["scope"],
         "current": hmac_compare(r["token_hash"], current_hash)}
        for r in rows],
        "policy": auth.session_policy()}


# Constant-time string comparison (avoids timing attacks).
def hmac_compare(a: str, b: str) -> bool:
    import hmac as _hmac
    return _hmac.compare_digest(a, b)


@app.post("/api/auth/sessions/revoke-others")
def revoke_other_sessions(request: Request):
    user = require_not_demo(request)
    current_hash = hashlib.sha256(
        (request.cookies.get("session") or "").encode()).hexdigest()
    with db.connect() as conn:
        cur = conn.execute(
            "DELETE FROM sessions WHERE user_id=? AND token_hash<>?",
            (user["id"], current_hash))
    db.audit(user["username"], "sessions_revoked_others",
             details=f"revoked={cur.rowcount}")
    return {"ok": True, "revoked": cur.rowcount}


# ------------------------------------------------------------ backup/admin
@app.get("/api/admin/backups")
def backups_list(request: Request):
    require_admin(request)
    return {"backups": backup_mod.list_backups(),
            "settings": backup_mod.get_settings()}


# --- Backup and restore (admin only) ---
@app.post("/api/admin/backups")
def backups_create(body: BackupCreateIn, request: Request):
    admin = require_admin(request)
    rate_check(f"backup:{admin['username']}", cost=5)
    try:
        return backup_mod.create_backup(
            passphrase=body.passphrase, actor=admin["username"])
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/admin/backups/{filename}/download")
def backups_download(filename: str, request: Request):
    admin = require_admin(request)
    try:
        path = backup_mod._backup_path(filename)
    except LookupError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise HTTPException(400, str(e))
    db.audit(admin["username"], "backup_downloaded",
             details=f"file={path.name}")
    return FileResponse(
        path, media_type="application/octet-stream",
        filename=path.name)


@app.delete("/api/admin/backups/{filename}")
def backups_delete(filename: str, request: Request):
    admin = require_admin(request)
    try:
        return backup_mod.delete_backup(filename, admin["username"])
    except LookupError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.put("/api/admin/backups/settings")
def backups_settings_set(body: BackupSettingsIn, request: Request):
    admin = require_admin(request)
    try:
        return {"settings": backup_mod.set_settings(
            body.model_dump(), admin["username"])}
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/admin/backups/preview")
async def backups_preview(request: Request,
                          file: UploadFile = File(...),
                          passphrase: str = Form(default="")):
    require_admin(request)
    data = await file.read(backup_mod.MAX_BACKUP_BYTES + 1)
    try:
        return backup_mod.preview_restore(data, passphrase)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/admin/backups/restore")
async def backups_restore(request: Request,
                          file: UploadFile = File(...),
                          passphrase: str = Form(default=""),
                          confirm: str = Form(default="")):
    admin = require_admin(request)
    if confirm != "RESTORE":
        raise HTTPException(
            400, "Για restore γράψε RESTORE στο πεδίο επιβεβαίωσης.")
    rate_check(f"backup:{admin['username']}", cost=5)
    data = await file.read(backup_mod.MAX_BACKUP_BYTES + 1)
    try:
        result = backup_mod.restore_backup(
            data, passphrase, admin["username"])
    except ValueError as e:
        raise HTTPException(400, str(e))
    # Sessions from the restored DB may not match this cookie; force
    # a fresh login (with 2FA where enabled) after restore.
    response = JSONResponse(result)
    response.delete_cookie("session")
    return response


@app.get("/api/admin/integrity")
def admin_integrity(request: Request):
    require_admin(request)
    report = backup_mod.system_integrity()
    report["auth_enabled"] = auth.auth_enabled()
    return report


@app.post("/api/auth/logout")
def logout(request: Request):
    user = current_user(request)
    auth.destroy_session(request.cookies.get("session"))
    if user:
        db.audit(user["username"], "logout")
    response = JSONResponse({"ok": True})
    response.delete_cookie("session")
    return response


# --- User administration (admin only) ---
@app.get("/api/users")
def list_users(request: Request):
    require_admin(request)
    return admin_users.list_users()


@app.post("/api/users")
def create_user(body: UserIn, request: Request):
    admin = require_admin(request)
    try:
        return admin_users.create(admin, body.username, body.role,
                                  body.password, body.expires_at,
                                  is_demo=body.is_demo)
    except ValueError as e:
        raise HTTPException(400, str(e))
    except Exception:
        raise HTTPException(400, "Το όνομα χρήστη υπάρχει ήδη.")


# Maps the errors raised by the admin modules to HTTP: LookupError to 404,
# ValueError to 400.
def _admin_user_action(fn):
    try:
        return fn()
    except LookupError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/users/{user_id}/reset-password")
def reset_user_password(user_id: int, request: Request):
    admin = require_admin(request)
    return _admin_user_action(
        lambda: admin_users.reset_password(admin, user_id))


@app.post("/api/users/{user_id}/disable")
def disable_user(user_id: int, request: Request):
    admin = require_admin(request)
    return _admin_user_action(
        lambda: admin_users.set_active(admin, user_id, False))


@app.post("/api/users/{user_id}/enable")
def enable_user(user_id: int, request: Request):
    admin = require_admin(request)
    return _admin_user_action(
        lambda: admin_users.set_active(admin, user_id, True))


@app.post("/api/users/{user_id}/revoke-sessions")
def revoke_user_sessions(user_id: int, request: Request):
    admin = require_admin(request)
    return _admin_user_action(
        lambda: admin_users.revoke_sessions(admin, user_id))


@app.post("/api/users/{user_id}/unlock")
def unlock_user(user_id: int, request: Request):
    admin = require_admin(request)
    return _admin_user_action(lambda: admin_users.unlock(admin, user_id))


@app.put("/api/users/{user_id}/role")
def set_user_role(user_id: int, body: UserRoleIn, request: Request):
    admin = require_admin(request)
    return _admin_user_action(
        lambda: admin_users.set_role(admin, user_id, body.role))


@app.put("/api/users/{user_id}/demo")
def set_user_demo(user_id: int, body: UserDemoIn, request: Request):
    admin = require_admin(request)
    return _admin_user_action(
        lambda: admin_users.set_demo(admin, user_id, body.is_demo))


@app.get("/api/users/{user_id}/demo-cleanup/preview")
def demo_cleanup_preview(user_id: int, request: Request):
    require_admin(request)
    return _admin_user_action(
        lambda: admin_users.demo_cleanup_preview(user_id))


@app.post("/api/users/{user_id}/demo-cleanup")
def demo_cleanup(user_id: int, body: DemoCleanupIn, request: Request):
    admin = require_admin(request)
    return _admin_user_action(lambda: admin_users.demo_cleanup(
        admin, user_id, body.confirm_username, body.confirm_phrase))


@app.put("/api/admin/users/demo-bulk")
def bulk_set_user_demo(body: BulkDemoIn, request: Request):
    admin = require_admin(request)
    return _admin_user_action(lambda: admin_users.bulk_set_demo(
        admin, body.user_ids, body.is_demo))


@app.post("/api/admin/users/demo-cleanup/preview")
def bulk_demo_cleanup_preview(body: BulkDemoPreviewIn, request: Request):
    require_admin(request)
    return _admin_user_action(
        lambda: admin_users.bulk_demo_cleanup_preview(body.user_ids))


@app.post("/api/admin/users/demo-cleanup")
def bulk_demo_cleanup(body: BulkDemoCleanupIn, request: Request):
    admin = require_admin(request)
    return _admin_user_action(lambda: admin_users.bulk_demo_cleanup(
        admin, body.user_ids, body.confirm_phrase, body.confirm_count))


@app.put("/api/users/{user_id}/expiry")
def set_user_expiry(user_id: int, body: UserExpiryIn, request: Request):
    admin = require_admin(request)
    return _admin_user_action(
        lambda: admin_users.set_expiry(admin, user_id, body.expires_at))


@app.delete("/api/users/{user_id}")
def delete_user(user_id: int, body: UserDeleteIn, request: Request):
    admin = require_admin(request)
    return _admin_user_action(lambda: admin_users.delete_user(
        admin, user_id, body.confirm_username, body.data_mode,
        body.transfer_to))


@app.get("/api/users/{user_id}/login-history")
def user_login_history(user_id: int, request: Request):
    require_admin(request)
    users = {u["id"]: u for u in admin_users.list_users()}
    if user_id not in users:
        raise HTTPException(404, "Ο χρήστης δεν βρέθηκε.")
    return admin_users.login_history(users[user_id]["username"])


@app.get("/api/admin/users.csv")
def users_csv(request: Request):
    require_admin(request)
    return PlainTextResponse(
        admin_users.users_csv(), media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=users.csv"})


@app.get("/api/settings/password-policy")
def password_policy_get(request: Request):
    require_admin(request)
    return admin_users.get_password_policy()


@app.put("/api/settings/password-policy")
def password_policy_set(body: PasswordPolicyIn, request: Request):
    admin = require_admin(request)
    return admin_users.set_password_policy(
        admin, body.min_length, body.expiry_days)


@app.post("/api/auth/change-password")
def change_password(body: ChangePasswordIn, request: Request):
    user = current_user(request)
    if user is None:
        raise HTTPException(401, "Απαιτείται σύνδεση.")
    if not auth.auth_enabled():
        raise HTTPException(400, "Η αλλαγή κωδικού δεν είναι διαθέσιμη χωρίς σύνδεση.")
    if is_demo_user(user):
        db.audit(user["username"], "demo_password_change_denied")
        raise HTTPException(
            403, "Λογαριασμός DEMO: η αλλαγή κωδικού είναι κλειδωμένη. "
                 "Επικοινώνησε με τον διαχειριστή για επαναφορά κωδικού.")
    verified = auth.authenticate(user["username"], body.current_password)
    if verified is None:
        raise HTTPException(401, "Λάθος τρέχων κωδικός.")
    if body.new_password == body.current_password:
        raise HTTPException(400, "Ο νέος κωδικός πρέπει να διαφέρει από τον τρέχοντα.")
    try:
        auth.set_password(user["id"], body.new_password,
                          force_password_change=False)
    except ValueError as e:
        raise HTTPException(400, str(e))
    # Keep this session, revoke all others.
    token_hash = hashlib.sha256(
        (request.cookies.get("session") or "").encode()).hexdigest()
    with db.connect() as conn:
        conn.execute("DELETE FROM sessions WHERE user_id=? AND token_hash<>?",
                     (user["id"], token_hash))
    db.audit(user["username"], "password_changed")
    return {"ok": True, "force_password_change": False}


# ------------------------------------------- retention / trash / cleanup
@app.get("/api/settings/retention")
def retention_settings(request: Request):
    user = require_user(request)
    return {"settings": retention.get_settings(),
            "can_edit": user.get("role") == "admin",
            "summary": retention.summary_for(
                user["username"], user.get("role") == "admin"),
            "storage": retention.storage_stats()
            if user.get("role") == "admin" else None}


# --- Data retention, trash and storage maintenance ---
@app.put("/api/settings/retention")
def retention_settings_set(body: RetentionIn, request: Request):
    admin = require_admin(request)
    return {"settings": retention.set_settings(
        body.model_dump(), admin["username"])}


@app.get("/api/settings/retention/preview")
def retention_preview(request: Request):
    require_admin(request)
    return retention.preview()


@app.post("/api/settings/retention/run-now")
def retention_run_now(request: Request):
    admin = require_admin(request)
    return retention.run_retention(actor=admin["username"])


@app.get("/api/retention/summary")
def retention_summary(request: Request):
    user = require_user(request)
    if is_demo_user(user):
        return {"demo_ephemeral": True, "expiring": [], "warning": []}
    return retention.summary_for(user["username"],
                                 user.get("role") == "admin")


@app.get("/api/admin/trash")
def trash_list(request: Request):
    require_admin(request)
    return retention.trash_list()


@app.post("/api/admin/trash/{inv_id}/restore")
def trash_restore(inv_id: int, request: Request):
    admin = require_admin(request)
    return _admin_user_action(
        lambda: retention.restore(admin["username"], inv_id))


@app.delete("/api/admin/trash/{inv_id}")
def trash_purge(inv_id: int, request: Request, force: bool = False):
    admin = require_admin(request)
    return _admin_user_action(
        lambda: retention.purge_one(admin["username"], inv_id, force=force))


@app.get("/api/admin/storage")
def storage_stats(request: Request):
    require_admin(request)
    return retention.storage_stats()


@app.post("/api/admin/orphan-cleanup")
def orphan_cleanup(request: Request, dry_run: bool = True):
    admin = require_admin(request)
    return retention.orphan_cleanup(admin["username"], dry_run=dry_run)


@app.post("/api/admin/vacuum")
def db_vacuum(request: Request):
    admin = require_admin(request)
    return retention.vacuum(admin["username"])


@app.get("/api/admin/clear-all/preview")
def clear_all_preview(request: Request):
    require_admin(request)
    return privacy.clear_preview()


@app.post("/api/admin/clear-all")
def clear_all_investigations(body: ClearAllIn, request: Request):
    """Fresh start: encrypted backup first (or explicit skip),
    typed confirmation, users/settings/API keys/2FA preserved."""
    admin = require_admin(request)
    if body.confirm.strip() != "ΚΑΘΑΡΙΣΜΟΣ":
        raise HTTPException(
            400, "Για καθαρισμό γράψε ΚΑΘΑΡΙΣΜΟΣ στο πεδίο επιβεβαίωσης.")
    rate_check(f"clear:{admin['username']}", cost=5)
    backup_meta = None
    if not body.skip_backup:
        if len(body.backup_passphrase) < 10:
            raise HTTPException(
                400, "Απαιτείται κρυπτογραφημένο backup πρώτα: δώσε φράση "
                     "≥10 χαρακτήρων ή επίλεξε ρητά παράκαμψη backup.")
        try:
            backup_meta = backup_mod.create_backup(
                passphrase=body.backup_passphrase,
                actor=admin["username"], kind="pre-clear")
        except ValueError as e:
            raise HTTPException(400, str(e))
    result = privacy.clear_all(admin["username"],
                               keep_cases=body.keep_cases)
    result["backup"] = backup_meta
    result["backup_skipped"] = bool(body.skip_backup)
    return result


# Legal hold protects an item from automatic deletion by retention.
@app.put("/api/investigations/{inv_id}/legal-hold")
def investigation_legal_hold(inv_id: int, body: FlagIn, request: Request):
    user = require_write(request)
    inv = get_investigation(inv_id, request, write=True)
    with db.connect() as conn:
        conn.execute("UPDATE investigations SET legal_hold=? WHERE id=?",
                     (1 if body.value else 0, inv_id))
    db.audit(user["username"],
             "legal_hold_set" if body.value else "legal_hold_released",
             case_id=inv["case_id"], investigation_id=inv_id)
    return get_investigation(inv_id, request, write=True)


@app.put("/api/cases/{case_id}/legal-hold")
def case_legal_hold(case_id: int, body: FlagIn, request: Request):
    user = require_write(request)
    get_case_for_user(user, case_id, write=True)
    with db.connect() as conn:
        conn.execute("UPDATE cases SET legal_hold=? WHERE id=?",
                     (1 if body.value else 0, case_id))
    db.audit(user["username"],
             "case_legal_hold_set" if body.value else "case_legal_hold_released",
             case_id=case_id)
    return get_case_for_user(user, case_id, write=True)


# ------------------------------------------------------ settings: modules
@app.get("/api/settings/modules")
def settings_modules(request: Request):
    """Module registry + status. Any logged-in user may view; only an
    admin may change enablement or see/manage API keys."""
    user = require_user(request)
    lang = request_lang(request)
    view = modules.registry_view(lang, user["username"] if not is_demo_user(user) else "")
    return {
        "modules": view["modules"],
        "profiles": view["profiles"],
        "categories": modules.CATEGORIES,
        "can_edit": user.get("role") == "admin",
        "encryption_backend": view["encryption"],
    }


# --- Lookup modules and API keys ---
@app.put("/api/settings/modules/{module_id}")
def settings_module_toggle(module_id: str, body: ModuleToggleIn,
                           request: Request):
    admin = require_admin(request)
    try:
        modules.set_module_enabled(module_id, body.enabled,
                                   admin["username"])
    except ValueError:
        raise HTTPException(404, "Το module δεν βρέθηκε.")
    lang = request_lang(request)
    return next(m for m in modules.registry_view(lang, admin["username"])["modules"]
                if m["id"] == module_id)


@app.get("/api/settings/api-keys")
def settings_api_keys(request: Request):
    require_admin(request)
    overview = capability.key_status_overview(include_personal_users=True)
    return {**overview,
            "encryption_backend": modules.encryption_backend()}


@app.put("/api/settings/api-keys/{provider}")
def settings_api_key_set(provider: str, body: ApiKeyIn, request: Request):
    admin = require_admin(request)
    if provider not in modules.PROVIDERS:
        raise HTTPException(404, "Ο πάροχος δεν βρέθηκε.")
    try:
        return modules.set_api_key(provider, body.key, admin["username"],
                                   product=body.product or None)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.delete("/api/settings/api-keys/{provider}")
def settings_api_key_delete(provider: str, request: Request):
    admin = require_admin(request)
    if provider not in modules.PROVIDERS:
        raise HTTPException(404, "Ο πάροχος δεν βρέθηκε.")
    return modules.delete_api_key(provider, admin["username"])


@app.post("/api/settings/api-keys/{provider}/test")
async def settings_api_key_test(provider: str, body: ApiKeyTestIn,
                                request: Request):
    """Test a candidate or stored key. The key is never echoed, logged
    or audited — only the honest provider result is returned."""
    require_admin(request)
    if provider not in modules.PROVIDERS:
        raise HTTPException(404, "Ο πάροχος δεν βρέθηκε.")
    typed = modules.normalize_api_key(body.key or "")
    stored = not typed
    candidate = typed or modules.stored_key(provider)
    if not candidate:
        return {"ok": False, "status": "not_configured",
                "message": "Δεν έχει οριστεί API key για αυτόν τον πάροχο."}
    result = await keyed_sources.test_provider_key(provider, candidate)
    admin = require_admin(request)
    saved = False
    if typed and result.get("ok"):
        # A typed key that the provider accepts is saved immediately,
        # so pressing Test cannot leave status at "no key".
        modules.set_api_key(provider, candidate, admin["username"],
                            product=result.get("product") or None)
        saved = True
        result["message"] += " Αποθηκεύτηκε κρυπτογραφημένο."
    elif provider == "abstractapi" and stored and result.get("ok") and \
            result.get("product"):
        modules.set_abstractapi_product(result["product"],
                                        admin["username"])
    if modules.key_status(provider)["configured"]:
        capability.record_key_test(provider, bool(result.get("ok")),
                                   str(result.get("status", "")))
    result["saved"] = saved
    result["configured"] = modules.key_status(provider)["configured"]
    lang = request_lang(request)
    if lang == "en":
        result["message"] = i18n.translate_text(result["message"], lang)
    return result


# Personal API keys are not available to demo or read-only (viewer) accounts.
def _require_personal_key_user(request: Request) -> dict:
    user = require_not_demo(request)
    if user["role"] == "viewer":
        raise HTTPException(403, "Ο ρόλος «viewer» δεν αποθηκεύει API keys.")
    return user


@app.get("/api/my-api-keys")
def my_api_keys(request: Request):
    """Own personal keys + central fallback status. Masked only."""
    user = _require_personal_key_user(request)
    overview = capability.key_status_overview(username=user["username"])
    return {**overview, "username": user["username"],
            "encryption_backend": modules.encryption_backend(),
            "priority": ["personal", "central"]}


@app.put("/api/my-api-keys/{provider}")
def my_api_key_set(provider: str, body: ApiKeyIn, request: Request):
    user = _require_personal_key_user(request)
    if provider not in modules.PROVIDERS:
        raise HTTPException(404, "Ο πάροχος δεν βρέθηκε.")
    rate_check(f"mykey:{user['username']}")
    try:
        return modules.set_personal_api_key(
            user["username"], provider, body.key,
            product=body.product or None)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.delete("/api/my-api-keys/{provider}")
def my_api_key_delete(provider: str, request: Request):
    user = _require_personal_key_user(request)
    if provider not in modules.PROVIDERS:
        raise HTTPException(404, "Ο πάροχος δεν βρέθηκε.")
    return modules.delete_personal_api_key(user["username"], provider)


@app.post("/api/my-api-keys/{provider}/test")
async def my_api_key_test(provider: str, body: ApiKeyTestIn,
                          request: Request):
    """Test own candidate/stored personal key; accepted typed key saves
    encrypted as personal. Never echoes/logs/audits the value."""
    user = _require_personal_key_user(request)
    if provider not in modules.PROVIDERS:
        raise HTTPException(404, "Ο πάροχος δεν βρέθηκε.")
    rate_check(f"mykeytest:{user['username']}")
    typed = modules.normalize_api_key(body.key or "")
    candidate = typed or modules.personal_stored_key(
        user["username"], provider)
    if not candidate:
        return {"ok": False, "status": "not_configured",
                "message": "Δεν έχεις προσωπικό API key για αυτόν τον πάροχο."}
    result = await keyed_sources.test_provider_key(
        provider, candidate, owner=user["username"])
    saved = False
    if typed and result.get("ok"):
        modules.set_personal_api_key(
            user["username"], provider, candidate,
            product=result.get("product") or getattr(body, "product", None) or None)
        saved = True
        result["message"] += " Αποθηκεύτηκε κρυπτογραφημένο ως προσωπικό."
    elif provider == "abstractapi" and not typed and result.get("ok") \
            and result.get("product"):
        modules.set_personal_api_key(
            user["username"], provider, candidate,
            product=result["product"])
    if modules.personal_key_status(user["username"], provider)["configured"]:
        capability.record_key_test(provider, bool(result.get("ok")),
                                   str(result.get("status", "")),
                                   username=user["username"])
    db.audit(user["username"], "personal_api_key_tested",
             details=f"provider={provider} scope=personal "
                     f"status={result.get('status', '')}")
    result["saved"] = saved
    result["configured"] = modules.personal_key_status(
        user["username"], provider)["configured"]
    result["scope"] = "personal"
    if request_lang(request) == "en":
        result["message"] = i18n.translate_text(result["message"], "en")
    return result


@app.post("/api/my-api-usage/{provider}/reset")
def my_api_usage_reset(provider: str, request: Request):
    user = _require_personal_key_user(request)
    try:
        return api_usage.reset_counter(provider, user["username"],
                                       owner=user["username"])
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/api-usage")
def api_usage_status(request: Request):
    """Remaining API-key quota: admin + investigator read-only.
    Viewer gets nothing (no key/quota detail)."""
    user = require_user(request)
    if user["role"] == "viewer":
        raise HTTPException(403, "Ο ρόλος «viewer» δεν βλέπει API keys.")
    username = "" if is_demo_user(user) else user["username"]
    effective = []
    for provider in modules.PROVIDERS:
        owner = username if username and modules.personal_stored_key(
            username, provider) else ""
        effective.append(api_usage.status(provider, owner=owner))
    return {"providers": effective,
            "central_providers": api_usage.all_status(),
            "personal_providers": api_usage.all_status(owner=username) if username else [],
            "can_edit": user["role"] == "admin", "timezone": "UTC"}


@app.put("/api/settings/api-usage/{provider}/limit")
def api_usage_limit(provider: str, body: ApiUsageLimitIn, request: Request):
    admin = require_admin(request)
    try:
        return api_usage.set_limit(provider, body.limit, body.period,
                                   admin["username"])
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/settings/api-usage/{provider}/reset")
def api_usage_reset(provider: str, request: Request):
    admin = require_admin(request)
    try:
        return api_usage.reset_counter(provider, admin["username"])
    except ValueError as e:
        raise HTTPException(400, str(e))


# ------------------------------------------- capability meter + wizard
@app.get("/api/capability")
def capability_meter(request: Request):
    """Admins get the full explainable breakdown; other roles only a
    read-only percentage summary without sensitive detail."""
    user = require_user(request)
    if user.get("role") == "admin":
        return {**capability.compute(user), "can_edit": True}
    return {**capability.summary(user), "can_edit": False}


# --- Setup wizard for provider keys ---
@app.get("/api/settings/capability-wizard")
def capability_wizard(request: Request):
    admin = require_admin(request)
    return capability.wizard_steps(admin)


@app.post("/api/settings/capability-wizard/skip")
def capability_wizard_skip(body: CapabilitySkipIn, request: Request):
    admin = require_admin(request)
    try:
        capability.wizard_skip(body.step_id, body.mode,
                               admin["username"])
    except ValueError as e:
        raise HTTPException(400, str(e))
    return capability.wizard_steps(admin)


@app.post("/api/settings/capability-wizard/reset")
def capability_wizard_reset(request: Request):
    admin = require_admin(request)
    capability.wizard_reset(admin["username"])
    return capability.wizard_steps(admin)


@app.post("/api/settings/capability-wizard/action")
def capability_wizard_action(body: CapabilityActionIn, request: Request):
    admin = require_admin(request)
    try:
        capability.wizard_action(body.action, admin["username"])
    except ValueError as e:
        raise HTTPException(400, str(e))
    return capability.wizard_steps(admin)


@app.post("/api/settings/capability-wizard/api-key/{provider}")
async def capability_wizard_api_key(provider: str, body: ApiKeyIn,
                                    request: Request):
    """Test-then-save an API key from inside the wizard. A rejected
    key is not stored; an unreachable provider stores it untested
    with an honest warning. The key is never echoed or audited."""
    admin = require_admin(request)
    if provider not in modules.PROVIDERS:
        raise HTTPException(404, "Ο πάροχος δεν βρέθηκε.")
    rate_check(f"capkey:{admin['username']}")
    candidate = modules.normalize_api_key(body.key)
    result = await keyed_sources.test_provider_key(provider, candidate)
    status = str(result.get("status", ""))
    if status == "invalid":
        capability.record_key_test(provider, False, status)
        lang = request_lang(request)
        message = result.get("message", "")
        if lang == "en":
            message = i18n.translate_text(message, lang)
        return {"ok": False, "saved": False, "status": status,
                "message": message,
                "wizard": capability.wizard_steps(admin)}
    try:
        modules.set_api_key(provider, candidate, admin["username"],
                            product=result.get("product") or body.product
                            or None)
    except ValueError as e:
        raise HTTPException(400, str(e))
    capability.record_key_test(provider, bool(result.get("ok")), status)
    lang = request_lang(request)
    message = result.get("message", "")
    if lang == "en":
        message = i18n.translate_text(message, lang)
    return {"ok": bool(result.get("ok")), "saved": True,
            "status": status, "message": message,
            "product": result.get("product", ""),
            "product_name": result.get("product_name", ""),
            "wizard": capability.wizard_steps(admin)}


# ------------------------------------------- guide / notifications / dash
@app.get("/api/guide")
def guide_content(request: Request):
    require_user(request)
    return guide.guide_view(request_lang(request))


@app.post("/api/guide/seen")
def guide_seen(request: Request):
    user = require_user(request)
    monitoring.set_guide_seen(user["username"], VERSION)
    return {"ok": True, "version": VERSION}


# --- Notifications, monitoring (watch re-checks) and e-mail ---
@app.get("/api/notifications")
def notifications_list(request: Request, limit: int = 100):
    user = require_user(request)
    if is_demo_user(user):
        return {"notifications": [], "unread": 0, "demo_ephemeral": True}
    return monitoring.list_notifications(user["username"], limit, user=user)


@app.post("/api/notifications/{notif_id}/read")
def notification_read(notif_id: int, request: Request):
    user = require_user(request)
    if is_demo_user(user):
        raise HTTPException(404, "Η ειδοποίηση δεν βρέθηκε.")
    if not monitoring.mark_read(user["username"], notif_id):
        raise HTTPException(404, "Η ειδοποίηση δεν βρέθηκε.")
    return {"ok": True,
            "unread": monitoring.unread_count(user["username"], user=user)}


@app.post("/api/notifications/read-all")
def notifications_read_all(request: Request):
    user = require_user(request)
    if is_demo_user(user):
        return {"ok": True, "marked": 0, "unread": 0}
    return {"ok": True, "marked": monitoring.mark_all_read(user["username"]),
            "unread": 0}


@app.get("/api/dashboard")
def dashboard(request: Request):
    """«Τι άλλαξε»: recent watch changes, pending correlations, recents."""
    user = require_user(request)
    if is_demo_user(user):
        return {"changes": [], "pending_correlations": [],
                "team_activity": [], "assigned_to_me": [],
                "recent_cases": [], "recent_investigations": [],
                "unread_notifications": 0, "retention": None,
                "monitoring": monitoring.status(), "demo_ephemeral": True}
    with db.connect() as conn:
        changes = [dict(r) for r in conn.execute(
            "SELECT w.*, i.target, i.type AS inv_type, c.title AS case_title "
            "FROM watch_checks w JOIN investigations i "
            "ON i.id = w.investigation_id LEFT JOIN cases c "
            "ON c.id = w.case_id WHERE w.changed=1 "
            "ORDER BY w.id DESC LIMIT 100").fetchall()]
        for change in changes:
            try:
                change["diff"] = json.loads(change.pop("diff_json") or "[]")
            except Exception:
                change["diff"] = []
        recent_cases = [dict(r) for r in conn.execute(
            "SELECT c.*, COUNT(i.id) AS investigation_count FROM cases c "
            "LEFT JOIN investigations i ON i.case_id = c.id "
            "GROUP BY c.id ORDER BY c.updated_at DESC LIMIT 100").fetchall()]
        recent_invs = [dict(r) for r in conn.execute(
            "SELECT i.id, i.case_id, i.target, i.type, i.created_at, "
            "i.created_by, i.watched, c.title AS case_title FROM investigations i "
            "LEFT JOIN cases c ON c.id = i.case_id "
            "WHERE COALESCE(i.deleted_at,'')='' "
            "ORDER BY i.id DESC LIMIT 100").fetchall()]
    changes = filter_accessible(user, changes)[:10]
    allowed = collab.accessible_case_ids(user)
    recent_cases = [c for c in recent_cases
                    if allowed is None or c["id"] in allowed][:5]
    recent_invs = filter_accessible(user, recent_invs)[:5]
    progress = collab.checklist_progress_map([c["id"] for c in recent_cases])
    for c in recent_cases:
        c["is_demo"] = bool(c.get("is_demo"))
        c.setdefault("assignee", ""); c.setdefault("template_id", "")
        c["checklist_progress"] = progress.get(
            c["id"], {"done": 0, "total": 0, "percent": 0})
    with db.connect() as conn:
        team_activity = [dict(r) for r in conn.execute(
            "SELECT a.*, c.title AS case_title FROM audit_log a "
            "LEFT JOIN cases c ON c.id=a.case_id "
            "ORDER BY a.id DESC LIMIT 200"
        ).fetchall()]
        assigned = [dict(r) for r in conn.execute(
            "SELECT c.*, COUNT(i.id) AS investigation_count FROM cases c "
            "LEFT JOIN investigations i ON i.case_id=c.id "
            "AND COALESCE(i.deleted_at,'')='' WHERE c.assignee=? "
            "GROUP BY c.id ORDER BY c.updated_at DESC LIMIT 10",
            (user["username"],)).fetchall()]
    team_activity = display_audit(
        filter_accessible(user, team_activity)[:12], request_lang(request))
    aprogress = collab.checklist_progress_map([c["id"] for c in assigned])
    for c in assigned:
        c["is_demo"] = bool(c.get("is_demo"))
        c["checklist_progress"] = aprogress.get(
            c["id"], {"done": 0, "total": 0, "percent": 0})
    pending_correlations = []
    try:
        all_invs = all_investigations(user)
        for case in recent_cases[:5]:
            items = correlation.find_correlations(case["id"], all_invs)
            if items:
                pending_correlations.append(
                    {"case_id": case["id"], "case_title": case["title"],
                     "count": len(items),
                     "confirmed": sum(1 for i in items
                                      if i.get("confidence") == "επιβεβαιωμένο")})
    except Exception:
        pending_correlations = []
    return {"changes": changes, "pending_correlations": pending_correlations,
            "team_activity": team_activity, "assigned_to_me": assigned,
            "recent_cases": recent_cases,
            "recent_investigations": recent_invs,
            "unread_notifications": monitoring.unread_count(user["username"], user=user),
            "retention": retention.summary_for(
                user["username"], user.get("role") == "admin"),
            "monitoring": monitoring.status()}


@app.get("/api/settings/monitoring")
def settings_monitoring(request: Request):
    user = require_user(request)
    return {**monitoring.status(), "can_edit": user.get("role") == "admin",
            "intervals": list(monitoring.INTERVALS)}


@app.put("/api/settings/monitoring")
def settings_monitoring_set(body: MonitoringIn, request: Request):
    admin = require_admin(request)
    try:
        monitoring.set_settings(body.enabled, body.interval_hours,
                                body.max_per_cycle, admin["username"])
    except ValueError as e:
        raise HTTPException(400, str(e))
    return {**monitoring.status(), "can_edit": True,
            "intervals": list(monitoring.INTERVALS)}


@app.post("/api/settings/monitoring/run-now")
async def settings_monitoring_run(request: Request):
    admin = require_admin(request)
    return await monitoring.run_cycle(actor=admin["username"], force=True)


@app.get("/api/settings/smtp")
def settings_smtp(request: Request):
    require_admin(request)
    return monitoring.smtp_status()


@app.put("/api/settings/smtp")
def settings_smtp_set(body: SmtpIn, request: Request):
    admin = require_admin(request)
    values = body.model_dump(exclude={"password"})
    try:
        return monitoring.set_smtp(values, body.password or None,
                                   admin["username"])
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/settings/smtp/test")
async def settings_smtp_test(request: Request):
    require_admin(request)
    return await asyncio.to_thread(monitoring.send_test_email)


# --------------------------------------------------------------------- cases
@app.get("/api/cases")
def list_cases(request: Request, tag: str = "", priority: str = "",
               status: str = "", q: str = "", mine: bool = False):
    user = require_user(request)
    clauses, params = [], []
    if mine:
        clauses.append("(c.assignee=? OR c.created_by=? OR EXISTS "
                       "(SELECT 1 FROM case_members cm WHERE "
                       "cm.case_id=c.id AND cm.username=?))")
        params += [user["username"]] * 3
    if priority:
        clauses.append("c.priority=?"); params.append(priority)
    if status:
        clauses.append("c.status=?"); params.append(status)
    if q.strip():
        clauses.append("(c.title LIKE ? OR c.reference LIKE ?)")
        params += [f"%{q.strip()}%"] * 2
    if tag.strip():
        clauses.append("EXISTS (SELECT 1 FROM entity_tags et WHERE "
                       "et.kind='case' AND et.ref_id=c.id AND et.name=? COLLATE NOCASE)")
        params.append(tag.strip())
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    with db.connect() as conn:
        rows = conn.execute(
            f"""SELECT c.*, COUNT(i.id) AS investigation_count FROM cases c
               LEFT JOIN investigations i ON i.case_id = c.id
                 AND COALESCE(i.deleted_at,'')=''
               {where} GROUP BY c.id ORDER BY c.updated_at DESC""", params
        ).fetchall()
    allowed = collab.accessible_case_ids(user)
    out = [dict(r) for r in rows
           if allowed is None or r["id"] in allowed]
    tag_map = workspace.tags_map("case", [c["id"] for c in out])
    progress = collab.checklist_progress_map([c["id"] for c in out])
    for c in out:
        c["tags"] = tag_map.get(c["id"], [])
        c["is_demo"] = bool(c.get("is_demo"))
        c.setdefault("assignee", ""); c.setdefault("template_id", "")
        c["my_level"] = collab.case_level(user, c)
        c["checklist_progress"] = progress.get(
            c["id"], {"done": 0, "total": 0, "percent": 0})
    return i18n.add_english_companions(out, request_lang(request))


# --- Cases, templates, checklist, members and comments ---
@app.post("/api/cases")
def create_case(body: CaseIn, request: Request):
    user = require_write(request)
    now = db.utcnow()
    with db.connect() as conn:
        cur = conn.execute(
            """INSERT INTO cases (title, reference, description, status, legal_basis,
                   priority, investigator_name, investigator_unit, executive_summary,
                   created_by, created_at, updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (body.title.strip(), body.reference, body.description, body.status,
             body.legal_basis, body.priority, body.investigator_name,
             body.investigator_unit, body.executive_summary,
             user["username"], now, now),
        )
        case_id = cur.lastrowid
    db.audit(user["username"], "case_created", case_id=case_id, details=body.title.strip())
    if body.template_id.strip():
        try:
            collab.apply_template(case_id, body.template_id.strip(),
                                  user["username"],
                                  lang="en" if body.lang == "en" else "el")
        except ValueError as e:
            raise HTTPException(400, str(e))
    if body.assignee.strip():
        try:
            collab.assign_case(case_id, body.assignee.strip(),
                               user["username"])
        except ValueError as e:
            raise HTTPException(400, str(e))
    return enrich_case(get_case_for_user(user, case_id, write=True), user)


@app.get("/api/cases/{case_id}")
def case_detail(case_id: int, request: Request):
    user = require_user(request)
    case = enrich_case(get_case_for_user(user, case_id), user)
    case["tags"] = workspace.tags_for("case", case_id)
    lang = request_lang(request)
    return {"case": i18n.add_english_fields(case, lang),
            "investigations": i18n.add_english_companions(
                case_investigations(case_id), lang),
            "notes": case_notes(case_id),
            "audit": display_audit(case_audit(case_id), lang),
            "evidence": case_evidence(case_id), "pivots": case_pivots(case_id),
            "checklist": collab.checklist_items(case_id, lang),
            "comments": collab.list_comments(case_id),
            "assignment_history": collab.assignment_history(case_id)}


@app.put("/api/cases/{case_id}")
def update_case(case_id: int, body: CaseIn, request: Request):
    user = require_write(request)
    get_case_for_user(user, case_id, write=True)
    with db.connect() as conn:
        conn.execute(
            """UPDATE cases SET title=?, reference=?, description=?, status=?, legal_basis=?,
                   priority=?, investigator_name=?, investigator_unit=?,
                   executive_summary=?, updated_at=?
               WHERE id=?""",
            (body.title.strip(), body.reference, body.description, body.status,
             body.legal_basis, body.priority, body.investigator_name,
             body.investigator_unit, body.executive_summary, db.utcnow(), case_id),
        )
    db.audit(user["username"], "case_updated", case_id=case_id,
             details=f"{body.title.strip()} · κατάσταση: {body.status}")
    return enrich_case(get_case_for_user(user, case_id, write=True), user)


# --------------------------------------- Sprint 13: templates/collab/STIX
@app.get("/api/users-lite")
def users_lite(request: Request):
    """Minimal directory for the assignee / case-member / investigation-share
    pickers: username (the identifier those endpoints take) and role (shown
    next to it). Only accounts that may use those actions (require_write:
    not viewers, not ephemeral DEMO accounts) can read it. No ids, emails,
    flags, timestamps or any credential material. Administrators stay
    listed: they are valid assignees, members and share targets."""
    require_write(request)
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT username, role FROM users "
            "WHERE active=1 AND COALESCE(is_demo,0)=0 "
            "ORDER BY username").fetchall()
    return {"users": [{"username": r["username"], "role": r["role"]}
                      for r in rows]}


@app.get("/api/case-templates")
def case_templates(request: Request):
    require_user(request)
    return {"templates": collab.list_templates(request_lang(request))}


@app.post("/api/cases/{case_id}/template")
def apply_case_template(case_id: int, body: TemplateApplyIn, request: Request):
    """Apply a template to an existing case (checklist + notes skeleton)."""
    user = require_write(request)
    get_case_for_user(user, case_id, write=True)
    try:
        result = collab.apply_template(
            case_id, body.template_id.strip(), user["username"],
            lang=request_lang(request))
    except ValueError as e:
        raise HTTPException(400, str(e))
    return {**result,
            "checklist": collab.checklist_items(case_id,
                                                request_lang(request))}


@app.post("/api/cases/{case_id}/save-template")
def save_case_template(case_id: int, body: CustomTemplateIn,
                       request: Request):
    admin = require_admin(request)
    get_case_for_user(admin, case_id)
    try:
        return collab.save_custom_template(case_id, body.name,
                                           admin["username"])
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/cases/{case_id}/checklist")
def get_checklist(case_id: int, request: Request):
    """Dossier completeness (Sprint 6, `items`, backward compatible)
    plus template checklist under `template` (Sprint 13)."""
    user = require_user(request)
    get_case_for_user(user, case_id)
    lang = request_lang(request)
    completeness = [
        {**i, "label": i18n.translate_text(i["label"], lang)}
        for i in case_checklist(case_id)]
    return {"case_id": case_id, "items": completeness,
            "completeness": completeness,
            "template": collab.checklist_items(case_id, lang)}


@app.post("/api/cases/{case_id}/checklist")
def add_checklist_item(case_id: int, body: ChecklistItemIn,
                       request: Request):
    user = require_write(request)
    get_case_for_user(user, case_id, write=True)
    label = body.label.strip()
    if not label:
        raise HTTPException(400, "Δώσε κείμενο βήματος.")
    with db.connect() as conn:
        pos = conn.execute(
            "SELECT COALESCE(MAX(sort),-1)+1 FROM case_checklist "
            "WHERE case_id=?", (case_id,)).fetchone()[0]
        cur = conn.execute(
            "INSERT INTO case_checklist (case_id, label_el, label_en, note, "
            "sort, created_by, created_at) VALUES (?,?,?,?,?,?,?)",
            (case_id, label, label, body.note.strip(), pos,
             user["username"], db.utcnow()))
        item_id = cur.lastrowid
    db.audit(user["username"], "checklist_item_added", case_id=case_id,
             details=label[:160])
    return {"ok": True, "id": item_id,
            **collab.checklist_items(case_id, request_lang(request))}


@app.put("/api/cases/{case_id}/checklist/{item_id}")
def update_checklist_item(case_id: int, item_id: int,
                          body: ChecklistItemIn, request: Request):
    user = require_write(request)
    get_case_for_user(user, case_id, write=True)
    with db.connect() as conn:
        row = conn.execute(
            "SELECT * FROM case_checklist WHERE id=? AND case_id=?",
            (item_id, case_id)).fetchone()
        if row is None:
            raise HTTPException(404, "Το βήμα δεν βρέθηκε.")
        done = row["done"] if body.done is None else (1 if body.done else 0)
        label_el = body.label.strip() or row["label_el"]
        label_en = body.label.strip() or row["label_en"]
        conn.execute(
            "UPDATE case_checklist SET done=?, done_by=?, done_at=?, "
            "note=?, label_el=?, label_en=? WHERE id=?",
            (done, user["username"] if done else "",
             db.utcnow() if done else "", body.note.strip(),
             label_el, label_en, item_id))
    db.audit(user["username"],
             "checklist_item_done" if done else "checklist_item_updated",
             case_id=case_id, details=label_el[:160])
    return {"ok": True,
            **collab.checklist_items(case_id, request_lang(request))}


@app.delete("/api/cases/{case_id}/checklist/{item_id}")
def delete_checklist_item(case_id: int, item_id: int, request: Request):
    user = require_write(request)
    get_case_for_user(user, case_id, write=True)
    with db.connect() as conn:
        cur = conn.execute(
            "DELETE FROM case_checklist WHERE id=? AND case_id=?",
            (item_id, case_id))
        if cur.rowcount == 0:
            raise HTTPException(404, "Το βήμα δεν βρέθηκε.")
    db.audit(user["username"], "checklist_item_deleted", case_id=case_id)
    return {"ok": True,
            **collab.checklist_items(case_id, request_lang(request))}


@app.put("/api/cases/{case_id}/assignee")
def set_case_assignee(case_id: int, body: AssignCaseIn, request: Request):
    user = require_write(request)
    case = get_case_for_user(user, case_id, write=True)
    _require_case_share_manager(user, case)
    try:
        result = collab.assign_case(case_id, body.assignee.strip(),
                                    user["username"])
    except ValueError as e:
        raise HTTPException(400, str(e))
    return {**result,
            "assignment_history": collab.assignment_history(case_id)}


# Only admins, or the creator/assignee of a non-demo case, may manage members.
def _require_case_share_manager(user: dict, case: dict) -> None:
    if privacy.is_admin(user):
        return
    if user["username"] in (case.get("created_by"),
                            case.get("assignee") or "") \
            and not case.get("is_demo"):
        return
    raise HTTPException(
        403, "Μόνο ο ιδιοκτήτης/ανατεθειμένος ή διαχειριστής "
             "κοινοποιεί την υπόθεση.")


@app.get("/api/cases/{case_id}/members")
def list_case_members(case_id: int, request: Request):
    user = require_user(request)
    case = get_case_for_user(user, case_id)
    return {"members": collab.case_members(case_id),
            "restricted": True,
            "my_level": case.get("my_level")}


@app.post("/api/cases/{case_id}/members")
def add_case_member(case_id: int, body: MemberIn, request: Request):
    """Share a case explicitly (viewer/editor). Only admin/creator/
    assignee manages sharing; notification carries no case content."""
    user = require_write(request)
    case = get_case_for_user(user, case_id, write=True)
    _require_case_share_manager(user, case)
    if body.role not in ("viewer", "editor"):
        raise HTTPException(400, "Ρόλος μέλους: viewer ή editor.")
    if not collab.user_exists(body.username.strip()):
        raise HTTPException(400, "Ο χρήστης δεν βρέθηκε ή είναι ανενεργός.")
    now = db.utcnow()
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO case_members (case_id, username, role, added_by, "
            "created_at) VALUES (?,?,?,?,?) ON CONFLICT(case_id, username) "
            "DO UPDATE SET role=excluded.role",
            (case_id, body.username.strip(), body.role,
             user["username"], now))
    db.audit(user["username"], "case_member_added", case_id=case_id,
             details=f"{body.username.strip()} ({body.role})")
    if body.username.strip() != user["username"]:
        collab.notify(body.username.strip(), "case_member",
                      "Σου κοινοποιήθηκε υπόθεση",
                      "A case was shared with you",
                      f"Από {user['username']} — επίπεδο "
                      f"{'επεξεργασία' if body.role == 'editor' else 'προβολή'}. "
                      "Άνοιξε την εφαρμογή για λεπτομέρειες.",
                      f"By {user['username']} — "
                      f"{'edit' if body.role == 'editor' else 'view'} access. "
                      "Open the app for details.",
                      case_id=case_id)
    return {"ok": True, "members": collab.case_members(case_id),
            "shares": collab.case_members(case_id),
            "restricted": True}


@app.delete("/api/cases/{case_id}/members/{username}")
def remove_case_member(case_id: int, username: str, request: Request):
    user = require_write(request)
    case = get_case_for_user(user, case_id, write=True)
    _require_case_share_manager(user, case)
    with db.connect() as conn:
        cur = conn.execute(
            "DELETE FROM case_members WHERE case_id=? AND username=?",
            (case_id, username))
        if cur.rowcount == 0:
            raise HTTPException(404, "Το μέλος δεν βρέθηκε.")
    db.audit(user["username"], "case_member_removed", case_id=case_id,
             details=username)
    members = collab.case_members(case_id)
    return {"ok": True, "members": members, "shares": members,
            "restricted": True}


@app.get("/api/cases/{case_id}/comments")
def list_case_comments(case_id: int, request: Request):
    user = require_user(request)
    get_case_for_user(user, case_id)
    return {"comments": collab.list_comments(case_id)}


@app.post("/api/cases/{case_id}/comments")
def add_case_comment(case_id: int, body: CommentIn, request: Request):
    """Comments are collaboration: per-case viewers may comment too
    (read access required; global viewer role stays read-only)."""
    user = require_write(request)
    get_case_for_user(user, case_id)
    try:
        comment = collab.add_comment(case_id, body.body, user["username"])
    except ValueError as e:
        raise HTTPException(400, str(e))
    return {"ok": True, "comment": comment,
            "comments": collab.list_comments(case_id)}


# --- Entity exports (STIX, CSV) ---
@app.get("/api/cases/{case_id}/export/stix")
def export_case_stix(case_id: int, request: Request,
                     redacted: bool = False,
                     protection: str | None = None):
    mode, suffix = _export_mode(protection, redacted)
    user = require_not_demo(request)
    case = get_case_for_user(user, case_id)
    lang = request_lang(request)
    with _export_audit(user["username"], "stix_exported", "stix", mode,
                       case_id=case_id) as entry:
        bundle = _guard_export(lambda: collab.export_stix(
            case, user["username"], protection=mode, redacted=redacted,
            lang=lang))
        entry["details"] = f"objects={len(bundle['objects'])} protection={mode}"
        return Response(
            json.dumps(bundle, ensure_ascii=False, indent=2),
            media_type="application/stix+json",
            headers={"Content-Disposition":
                     f'attachment; filename="case-{case_id}-stix{suffix}.json"'})


@app.get("/api/cases/{case_id}/export/csv")
def export_case_csv(case_id: int, request: Request,
                    redacted: bool = False,
                    protection: str | None = None):
    mode, suffix = _export_mode(protection, redacted)
    user = require_not_demo(request)
    case = get_case_for_user(user, case_id)
    lang = request_lang(request)
    with _export_audit(user["username"], "csv_exported", "csv", mode,
                       case_id=case_id) as entry:
        entry["details"] = f"protection={mode}"
        text = _guard_export(lambda: collab.export_csv(
            case, protection=mode, redacted=redacted, lang=lang))
        return Response(
            text, media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition":
                     f'attachment; filename="case-{case_id}-entities{suffix}.csv"'})


@app.post("/api/cases/{case_id}/import")
def import_case_entities(case_id: int, body: ImportIn, request: Request):
    """Preview (confirm=false) or apply STIX/CSV import with dedupe."""
    user = require_write(request)
    get_case_for_user(user, case_id, write=True)
    fmt = body.format.lower()
    if fmt == "stix":
        try:
            bundle = json.loads(body.content)
        except Exception:
            raise HTTPException(400, "Μη έγκυρο JSON για STIX bundle.")
        parsed = collab.parse_stix(bundle)
    elif fmt == "csv":
        parsed = collab.parse_csv(body.content)
    else:
        raise HTTPException(400, "Μορφή εισαγωγής: stix ή csv.")
    preview = {"format": fmt, "entities": parsed["entities"],
               "notes": parsed.get("notes", []), "links": parsed.get("relationships", []),
               "errors": parsed["errors"],
               "entity_count": len(parsed["entities"])}
    if not body.confirm:
        return {"preview": True, **preview}
    result = collab.import_entities(case_id, parsed, user["username"])
    return {"preview": False, **preview, **result}


# --- Notes, tags and saved searches ---
def _note_insert(case_id, body: NoteIn, user) -> dict:
    if body.investigation_id is not None:
        with db.connect() as conn:
            row = conn.execute(
                "SELECT * FROM investigations WHERE id=?",
                (body.investigation_id,)).fetchone()
        if row is None or not privacy.investigation_level(
                user, dict(row)):
            raise HTTPException(403, "Δεν έχεις πρόσβαση σε αυτή την έρευνα.")
    tags = workspace.clean_tags(body.tags)
    now = db.utcnow()
    with db.connect() as conn:
        cur = conn.execute(
            "INSERT INTO notes (case_id, investigation_id, title, body, "
            "tags_json, pinned, entity_ref, author, created_at, updated_at, "
            "updated_by) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (case_id, body.investigation_id, body.title.strip(),
             body.body.strip(), json.dumps(tags, ensure_ascii=False),
             1 if body.pinned else 0, body.entity_ref.strip(),
             user["username"], now, now, user["username"]))
        row = conn.execute("SELECT * FROM notes WHERE id=?",
                           (cur.lastrowid,)).fetchone()
    db.audit(user["username"], "note_added", case_id=case_id,
             investigation_id=body.investigation_id,
             details=(body.title.strip() or body.body.strip())[:200])
    return workspace.note_to_dict(row)


@app.post("/api/cases/{case_id}/notes")
def add_note(case_id: int, body: NoteIn, request: Request):
    user = require_write(request)
    get_case_for_user(user, case_id, write=True)
    return _note_insert(case_id, body, user)


@app.get("/api/notes")
def list_notes(request: Request, case_id: int | None = None,
               q: str = "", tag: str = "", pinned: bool = False):
    user = require_user(request)
    if is_demo_user(user):
        return []
    clauses, params = [], []
    if case_id is not None:
        clauses.append("case_id=?"); params.append(case_id)
    if pinned:
        clauses.append("pinned=1")
    if q.strip():
        clauses.append("(title LIKE ? OR body LIKE ? OR entity_ref LIKE ?)")
        params += [f"%{q.strip()}%"] * 3
    if tag.strip():
        clauses.append("tags_json LIKE ?")
        params.append(f"%{tag.strip()}%")
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    with db.connect() as conn:
        rows = conn.execute(
            f"SELECT * FROM notes{where} ORDER BY pinned DESC, id DESC "
            "LIMIT 500", params).fetchall()
    return filter_accessible(user, [workspace.note_to_dict(r) for r in rows])


@app.post("/api/notes")
def add_general_note(body: NoteIn, request: Request):
    user = require_write(request)
    if body.case_id is not None:
        get_case_for_user(user, body.case_id, write=True)
    return _note_insert(body.case_id, body, user)


@app.put("/api/notes/{note_id}")
def update_note(note_id: int, body: NoteIn, request: Request):
    user = require_write(request)
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM notes WHERE id=?",
                           (note_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Η σημείωση δεν βρέθηκε.")
    if user["role"] != "admin" and row["author"] != user["username"]:
        raise HTTPException(403, "Μόνο ο δημιουργός ή διαχειριστής επεξεργάζεται τη σημείωση.")
    if row["case_id"] is not None:
        get_case_for_user(user, row["case_id"], write=True)
    tags = workspace.clean_tags(body.tags)
    with db.connect() as conn:
        conn.execute(
            "UPDATE notes SET title=?, body=?, tags_json=?, pinned=?, "
            "entity_ref=?, investigation_id=?, updated_at=?, updated_by=? "
            "WHERE id=?",
            (body.title.strip(), body.body.strip(),
             json.dumps(tags, ensure_ascii=False),
             1 if body.pinned else 0, body.entity_ref.strip(),
             body.investigation_id, db.utcnow(), user["username"], note_id))
        row = conn.execute("SELECT * FROM notes WHERE id=?",
                           (note_id,)).fetchone()
    db.audit(user["username"], "note_updated", case_id=row["case_id"],
             investigation_id=row["investigation_id"],
             details=(body.title.strip() or body.body.strip())[:200])
    return workspace.note_to_dict(row)


@app.delete("/api/notes/{note_id}")
def delete_note(note_id: int, request: Request):
    user = require_write(request)
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM notes WHERE id=?",
                           (note_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Η σημείωση δεν βρέθηκε.")
    if user["role"] != "admin" and row["author"] != user["username"]:
        raise HTTPException(403, "Μόνο ο δημιουργός ή διαχειριστής διαγράφει τη σημείωση.")
    if row["case_id"] is not None:
        get_case_for_user(user, row["case_id"], write=True)
    with db.connect() as conn:
        conn.execute("DELETE FROM notes WHERE id=?", (note_id,))
    db.audit(user["username"], "note_deleted", case_id=row["case_id"],
             investigation_id=row["investigation_id"],
             details=(row["title"] or row["body"])[:200])
    return {"ok": True, "id": note_id}


# ------------------------------------------------- workspace (Sprint 11)
@app.get("/api/palette")
def command_palette(request: Request, q: str = ""):
    user = require_user(request)
    if is_demo_user(user):
        return {"query": q, "role": user["role"], "results": []}
    lang = request_lang(request)
    results = workspace.palette_search(q, user=user)
    for item in results:  # display-only: canonical Greek status/type values
        item["subtitle"] = i18n.translate_text(item.get("subtitle", ""), lang)
    return {"query": q, "role": user["role"], "results": results}


@app.get("/api/tags")
def list_tags(request: Request):
    user = require_user(request)
    if is_demo_user(user):
        return []
    return workspace.all_tags(user)


@app.put("/api/cases/{case_id}/tags")
def set_case_tags(case_id: int, body: TagsIn, request: Request):
    user = require_write(request)
    get_case_for_user(user, case_id, write=True)
    tags = workspace.set_tags("case", case_id, body.tags, user["username"])
    db.audit(user["username"], "case_tags_updated", case_id=case_id,
             details=", ".join(t["name"] for t in tags))
    return {"case_id": case_id, "tags": tags}


@app.put("/api/investigations/{inv_id}/tags")
def set_investigation_tags(inv_id: int, body: TagsIn, request: Request):
    user = require_write(request)
    inv = get_investigation(inv_id, request, write=True)
    tags = workspace.set_tags("investigation", inv_id, body.tags,
                              user["username"])
    db.audit(user["username"], "investigation_tags_updated",
             case_id=inv["case_id"], investigation_id=inv_id,
             details=", ".join(t["name"] for t in tags))
    return {"investigation_id": inv_id, "tags": tags}


@app.get("/api/saved-searches")
def list_saved_searches(request: Request):
    user = require_user(request)
    if is_demo_user(user):
        return []
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT * FROM saved_searches WHERE username=? ORDER BY name",
            (user["username"],)).fetchall()
    return [{"id": r["id"], "name": r["name"],
             "filters": json.loads(r["filters_json"] or "{}"),
             "created_at": r["created_at"]} for r in rows]


@app.post("/api/saved-searches")
def save_search(body: SavedSearchIn, request: Request):
    user = require_user(request)
    name = body.name.strip()
    filters = {str(k)[:40]: v for k, v in list(body.filters.items())[:20]
               if isinstance(v, (str, int, float, bool)) or v is None}
    now = db.utcnow()
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO saved_searches (username, name, filters_json, "
            "created_at, updated_at) VALUES (?,?,?,?,?) "
            "ON CONFLICT(username, name) DO UPDATE SET "
            "filters_json=excluded.filters_json, updated_at=excluded.updated_at",
            (user["username"], name,
             json.dumps(filters, ensure_ascii=False), now, now))
        row = conn.execute(
            "SELECT * FROM saved_searches WHERE username=? AND name=?",
            (user["username"], name)).fetchone()
    return {"id": row["id"], "name": name, "filters": filters}


@app.delete("/api/saved-searches/{search_id}")
def delete_saved_search(search_id: int, request: Request):
    user = require_user(request)
    with db.connect() as conn:
        cur = conn.execute(
            "DELETE FROM saved_searches WHERE id=? AND username=?",
            (search_id, user["username"]))
    if not cur.rowcount:
        raise HTTPException(404, "Η αποθηκευμένη αναζήτηση δεν βρέθηκε.")
    return {"ok": True, "id": search_id}


# --- Demo case with synthetic data ---
@app.post("/api/cases/demo")
def create_demo(request: Request, lang: str | None = None):
    user = require_admin(request)
    return workspace.create_demo_case(user["username"],
                                      request_lang(request, lang))


@app.delete("/api/cases/{case_id}/demo")
def delete_demo(case_id: int, request: Request):
    user = require_admin(request)
    if not workspace.delete_demo_case(case_id, user["username"]):
        raise HTTPException(400, "Μόνο DEMO υπόθεση διαγράφεται έτσι.")
    return {"ok": True, "id": case_id}



# Normalises a manual phone check typed in by the investigator.
def _manual_check_dict(body: ManualCheckIn, actor: str) -> dict:
    finding_url = body.finding_url.strip()
    if finding_url and not finding_url.lower().startswith(("http://",
                                                           "https://")):
        raise HTTPException(400, "Ο σύνδεσμος πρέπει να αρχίζει με http:// ή https://")
    ported = body.ported
    if isinstance(ported, str):
        ported = {"yes": True, "no": False}.get(ported.strip().lower(), ported)
    check = {
        "source": body.source.strip() or "foritotita.gr",
        "portability_provider": body.portability_provider.strip(),
        "original_provider": body.original_provider.strip(),
        "ported": ported,
        "checked_at": body.checked_at.strip() or body.checked_date.strip() or db.utcnow(),
        "checked_date": body.checked_date.strip(),
        "note": body.note.strip(),
        "recorded_by": actor, "by": actor,
        "recorded_at": db.utcnow(), "at": db.utcnow(),
        "method": "χειροκίνητα καταγεγραμμένο από τον ερευνητή",
    }
    for key in ("vehicle_status", "insured", "insurance_from", "insurance_to",
                "make", "model", "color", "vin", "first_registration",
                "kteo_result", "kteo_date", "kteo_next", "mileage",
                "candidate_url", "candidate_username",
                "candidate_confidence"):
        value = getattr(body, key).strip()
        if value:
            check[key] = value.upper() if key == "vin" else value
    if body.finding_result or finding_url:
        check.update(kind="finding", finding_url=finding_url,
                     finding_result=body.finding_result or "possible")
    return check


def _attach_manual_checks(inv: dict, checks_in: list, actor: str) -> dict:
    if not checks_in:
        return inv
    checks = list(inv.get("manual_checks", [])) + [
        _manual_check_dict(c, actor) for c in checks_in]
    with db.connect() as conn:
        conn.execute(
            "UPDATE investigations SET manual_checks_json=? WHERE id=?",
            (json.dumps(checks, ensure_ascii=False), inv["id"]))
    for check in checks:
        vin = (check.get("vin") or "").strip().upper()
        if vin and inv.get("case_id") is not None:
            create_pivots([{"type": "vin", "value": vin,
                            "normalized": entities.normalize_target("vin", vin)}],
                          inv["case_id"], actor,
                          source_investigation_id=inv["id"],
                          source_entity=f"{inv['type']}:{entities.normalize_target(inv['type'], inv['target'])}")
    db.audit(actor, "manual_check_recorded", case_id=inv.get("case_id"),
             investigation_id=inv["id"],
             details="χειροκίνητη καταγραφή αποτελέσματος (OpenCar/foritotita)")
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM investigations WHERE id=?",
                           (inv["id"],)).fetchone()
    out = db.investigation_to_dict(row)
    out["seen_before"] = inv.get("seen_before", [])
    out["pivots"] = inv.get("pivots", [])
    return out


# -------------------------------------------------------------- investigations
def _find_duplicate(user: dict, case_id, dup_type: str, normalized: str):
    """Duplicate only within what this user may see — another
    investigator's identical target is never revealed."""
    if dup_type == "username" and lookups.is_malformed_dotted_quad(
            normalized.lstrip("@")):
        return None  # never offered as «already investigated»: it is rejected
    with db.connect() as conn:
        rows = conn.execute(
            """SELECT * FROM investigations WHERE case_id IS ?
               AND type=? AND normalized_target=?
               AND COALESCE(deleted_at,'')='' ORDER BY id DESC"""
            if case_id is None else
            """SELECT * FROM investigations WHERE case_id=?
               AND type=? AND normalized_target=?
               AND COALESCE(deleted_at,'')='' ORDER BY id DESC""",
            (case_id, dup_type, normalized)).fetchall()
    for row in rows:
        if privacy.investigation_level(user, dict(row)):
            return row
    return None


# Main entry point of an investigation: permission and rate limit, duplicate
# detection (409 unless `force`), the lookup itself, then storage. Demo
# accounts get the result without anything being saved.
@app.post("/api/investigate")
async def investigate(body: InvestigateIn, request: Request):
    user = require_write(request)
    rate_check(f"inv:{user['username']}:{request.client.host if request.client else '?'}")
    demo = is_demo_user(user)
    if body.case_id is not None and not demo:
        get_case_for_user(user, body.case_id, write=True)
    if not body.force and not demo:
        dup_type = body.type if body.type in lookups.TYPES else lookups.detect_type(body.target)
        normalized = entities.normalize_target(dup_type, body.target.strip())
        row = _find_duplicate(user, body.case_id, dup_type, normalized)
        if row is not None:
            existing = get_investigation(row["id"], request)
            return JSONResponse(status_code=409, content={
                "detail": i18n.translate_text(
                    "Ο στόχος έχει ήδη ερευνηθεί σε αυτή την υπόθεση. "
                    "Άνοιξε την υπάρχουσα έρευνα ή τρέξε ξανά με επιβεβαίωση.",
                    request_lang(request, body.lang)),
                "duplicate": True, "existing": existing})
    try:
        result = await lookups.investigate(body.target, body.type,
                                          lang=request_lang(request, body.lang),
                                          country=body.country,
                                          profile=body.profile, username=user["username"])
    except lookups.LookupError_ as e:
        raise HTTPException(400, str(e))
    except Exception as e:
        raise HTTPException(
            502, f"Η έρευνα απέτυχε λόγω σφάλματος πηγής/δικτύου ({type(e).__name__}). "
                 "Έλεγξε τη σύνδεση στο διαδίκτυο και ξαναδοκίμασε — δεν καταγράφηκε "
                 "ως «δεν βρέθηκε».")
    if demo:
        # Ephemeral: result only in this response/session, audit type only.
        db.audit(user["username"], "demo_investigation",
                 details=f"type={result['type']}")
        inv = ephemeral_investigation(result, user, body.confidence)
        inv["hash_matches"] = []
        return inv
    inv = store_investigation(result, body.case_id, body.confidence, user["username"])
    if inv["type"] == "hash":
        inv["hash_matches"] = hash_matches(inv["target"], exclude_id=inv["id"], actor=user["username"])
    return inv


@app.post("/api/quick")
async def quick_search(body: QuickIn, request: Request):
    """Ephemeral quick search: no case, no stored investigation/history.

    Audit records only that a quick search of a given target *type* ran —
    never the target value or result content.
    """
    user = require_user(request)
    rate_check(f"quick:{user['username']}:{request.client.host if request.client else '?'}")
    try:
        result = await lookups.investigate(
            body.target, body.type, lang=request_lang(request, body.lang),
            country=body.country, profile=body.profile, username=user["username"])
    except lookups.LookupError_ as e:
        raise HTTPException(400, str(e))
    except Exception as e:
        raise HTTPException(
            502, f"Η γρήγορη αναζήτηση απέτυχε λόγω σφάλματος πηγής/δικτύου "
                 f"({type(e).__name__}) — δεν καταγράφηκε ως «δεν βρέθηκε».")
    db.audit(user["username"],
             "demo_investigation" if is_demo_user(user) else "quick_search",
             details=f"type={result['type']}")
    inv = ephemeral_investigation(result, user)
    if not is_demo_user(user):
        inv["seen_before"] = seen_before(
            result["type"], result["target"], actor=user["username"])
    return inv


@app.post("/api/quick/save")
async def quick_save(body: QuickSaveIn, request: Request):
    """Save a quick result into a case. The lookup is re-run server-side so
    the stored evidence/hash is exactly what the server produced."""
    user = require_write(request)
    rate_check(f"inv:{user['username']}")
    case_id = body.case_id
    if body.new_case_title.strip():
        now = db.utcnow()
        with db.connect() as conn:
            cur = conn.execute(
                """INSERT INTO cases (title, created_by, created_at, updated_at)
                   VALUES (?,?,?,?)""",
                (body.new_case_title.strip(), user["username"], now, now))
            case_id = cur.lastrowid
        db.audit(user["username"], "case_created", case_id=case_id,
                 details=body.new_case_title.strip())
    if case_id is not None:
        get_case_for_user(user, case_id, write=True)
    try:
        result = await lookups.investigate(
            body.target, body.type, lang=request_lang(request, body.lang),
            country=body.country, profile=body.profile, username=user["username"])
    except lookups.LookupError_ as e:
        raise HTTPException(400, str(e))
    inv = store_investigation(result, case_id, body.confidence, user["username"])
    inv = _attach_manual_checks(inv, body.manual_checks, user["username"])
    db.audit(user["username"], "quick_saved", case_id=case_id,
             investigation_id=inv["id"], details=f"type={result['type']}")
    return inv



def hash_matches(hash_value: str, exclude_id: int | None = None,
                 actor: str | None = None) -> list[dict]:
    """Stored investigations/evidence whose payload contains this hash."""
    if is_demo_user(_user_dict_for_actor(actor)):
        return []
    needle = hash_value.lower()
    matches = []
    with db.connect() as conn:
        rows = conn.execute(
            """SELECT id, case_id, type, target, created_at, created_by FROM investigations
               WHERE lower(result_json) LIKE ? ORDER BY id DESC LIMIT 20""",
            (f"%{needle}%",)).fetchall()
    for row in rows:
        if row["id"] != exclude_id:
            matches.append(dict(row))
    user = _user_dict_for_actor(actor)
    return filter_accessible(user, matches) if user else []


@app.get("/api/duplicate")
def duplicate_check(request: Request, target: str, type: str | None = None,
                    case_id: int | None = None):
    user = require_user(request)
    dup_type = type if type in lookups.TYPES else lookups.detect_type(target)
    if is_demo_user(user):
        return {"duplicate": False, "type": dup_type,
                "existing_id": None, "seen_before": []}
    if case_id is not None:
        get_case_for_user(user, case_id)
    normalized = entities.normalize_target(dup_type, target.strip())
    row = _find_duplicate(user, case_id, dup_type, normalized)
    return {"duplicate": row is not None, "type": dup_type,
            "existing_id": row["id"] if row else None,
            "seen_before": seen_before(dup_type, target, actor=user["username"])}


# History list. Only investigations the caller may access are returned, with
# tags and retention expiry added.
@app.get("/api/investigations")
def list_investigations(request: Request, case_id: int | None = None,
                        limit: int = 100, unassigned: bool = False,
                        q: str = "", type: str | None = None,
                        confidence: str | None = None, pinned: bool = False,
                        watched: bool = False, expiring: bool = False, tag: str = ""):
    user = require_user(request)
    if is_demo_user(user):
        return []
    if case_id is not None:
        get_case_for_user(user, case_id)
    limit = max(1, min(limit, 500))
    clauses, params = ["COALESCE(deleted_at,'')=''"], []
    accessible_ids = privacy.accessible_investigation_ids(user)
    if accessible_ids is not None:
        if not accessible_ids:
            return []
        marks = ",".join("?" * len(accessible_ids))
        clauses.append(f"id IN ({marks})")
        params += sorted(accessible_ids)
    if unassigned:
        clauses.append("case_id IS NULL")
    elif case_id is not None:
        clauses.append("case_id=?")
        params.append(case_id)
    if type:
        clauses.append("type=?")
        params.append(type)
    if confidence:
        clauses.append("confidence=?")
        params.append(i18n.canonical_confidence(confidence))
    if pinned:
        clauses.append("pinned=1")
    if watched:
        clauses.append("watched=1")
    if tag.strip():
        clauses.append("EXISTS (SELECT 1 FROM entity_tags et WHERE "
                       "et.kind='investigation' AND et.ref_id=investigations.id "
                       "AND et.name=?)")
        params.append(tag.strip())
    if q.strip():
        clauses.append("(target LIKE ? OR result_json LIKE ?)")
        params += [f"%{q.strip()}%", f"%{q.strip()}%"]
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    with db.connect() as conn:
        rows = conn.execute(
            f"SELECT * FROM investigations{where} "
            "ORDER BY pinned DESC, id DESC LIMIT ?",
            (*params, limit)).fetchall()
    out = filter_accessible(
        user, [db.investigation_to_dict(r) for r in rows])
    tag_map = workspace.tags_map("investigation", [i["id"] for i in out])
    for inv in out:
        inv["tags"] = tag_map.get(inv["id"], [])
        # the list shows the summary in the UI language (stored row unchanged)
        inv["result_i18n"] = _stored_variants(inv)
    if expiring:
        expiring_ids = {i["id"] for i in
                        retention.preview()["warning"]}
        out = [i for i in out if i["id"] in expiring_ids]
    # Attach retention expiry for the history badge.
    try:
        from datetime import datetime, timezone
        settings = retention.get_settings()
        now = datetime.now(timezone.utc)
        by_id = {}
        for row in retention._rows():
            item = retention.classify(row, settings, now)
            if item:
                by_id[item["id"]] = item
        for inv in out:
            item = by_id.get(inv["id"])
            inv["retention"] = (
                {"expires_at": item["expires_at"],
                 "days_remaining": item["days_remaining"],
                 "basis": item["basis"]} if item else None)
    except Exception:
        pass
    return i18n.add_english_companions(out, request_lang(request))


# Loads one investigation and enforces access to it; also used by other routes
# for that purpose (`write=True` requires editor level).
@app.get("/api/investigations/{inv_id}")
def get_investigation(inv_id: int, request: Request, write: bool = False):
    user = require_user(request)
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM investigations WHERE id=? AND COALESCE(deleted_at,'')=''", (inv_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Η έρευνα δεν βρέθηκε.")
    level = privacy.investigation_level(user, dict(row))
    if level is None:
        raise HTTPException(403, "Δεν έχεις πρόσβαση σε αυτή την έρευνα.")
    if write and level != "editor":
        raise HTTPException(
            403, "Έχεις ρόλο μόνο ανάγνωσης σε αυτή την έρευνα.")
    inv = db.investigation_to_dict(row)
    inv["result_i18n"] = _stored_variants(inv)
    inv["my_level"] = level
    inv["can_share"] = privacy.can_manage_investigation_shares(
        user, dict(row))
    inv["shares"] = (privacy.investigation_shares(inv_id)
                     if inv["can_share"] else [])
    inv["tags"] = workspace.tags_for("investigation", inv_id)
    inv["seen_before"] = seen_before(inv["type"], inv["target"],
                                     exclude_id=inv_id,
                                     actor=user["username"])
    with db.connect() as conn:
        inv["watch_history"] = [dict(r) for r in conn.execute(
            "SELECT * FROM watch_checks WHERE investigation_id=? ORDER BY id DESC",
            (inv_id,)).fetchall()]
    return i18n.add_english_fields(inv, request_lang(request))


# --- Protected (redacted) views, sharing and per-investigation actions ---
@app.post("/api/investigations/protected-summary")
def protected_summary(body: EphemeralExportIn, request: Request):
    user = require_user(request)
    mode, _ = _export_mode(body.protection, body.redacted)
    if mode == "standard":
        raise HTTPException(400, "Protected mode required")
    if len(json.dumps(body.investigation, ensure_ascii=False)) > 2_000_000:
        raise HTTPException(413, "Summary too large")
    cleaned, _ = _guard_export(lambda: redaction.redact_value(
        body.investigation, mode, known_usernames=[user["username"]]))
    return Response(content=json.dumps({"mode": mode, "record": cleaned}),
                    media_type="application/json", headers={"Cache-Control": "no-store"})


@app.post("/api/investigations/ephemeral/export")
def export_ephemeral_investigation(body: EphemeralExportIn, request: Request):
    """Export the current in-session result (demo/quick). Nothing is
    stored; audit records format/redaction only, never the target."""
    user = require_write(request) if is_demo_user(current_user(request)) \
        else require_user(request)
    mode, suffix = _export_mode(body.protection, body.redacted)
    lang = request_lang(request, body.lang)
    fmt = body.format.lower()
    if fmt not in ("html", "pdf", "json", "txt"):
        raise HTTPException(400, "Μορφή εξαγωγής έρευνας: html, pdf, json ή txt.")
    raw = body.investigation or {}
    result = raw.get("result")
    if not isinstance(result, dict) or not result.get("target") \
            or not result.get("type"):
        raise HTTPException(400, "Δεν υπάρχει τρέχον αποτέλεσμα για εξαγωγή.")
    if len(json.dumps(raw, ensure_ascii=False)) > 2_000_000:
        raise HTTPException(413, "Το τρέχον αποτέλεσμα είναι πολύ μεγάλο για εξαγωγή.")
    inv = {
        "id": 0, "case_id": None, "target": str(result["target"])[:2048],
        "type": str(result["type"])[:40],
        "confidence": i18n.canonical_confidence(
            str(raw.get("confidence") or "ανεπιβεβαίωτο")),
        "result": result, "sources": result.get("sources", []),
        "sha256": db.canonical_hash(result),
        "created_by": user["username"],
        "created_at": str(raw.get("created_at") or db.utcnow())[:40],
        "manual_checks": [], "starred_findings": [],
    }
    case = {"id": 0,
            "title": ("DEMO εφήμερη έρευνα — " if is_demo_user(user)
                      else "Εφήμερη έρευνα — ") + inv["target"],
            "reference": "EPHEMERAL", "status": "ανοιχτή",
            "created_at": inv["created_at"], "created_by": user["username"],
            "legal_basis": "", "description":
                "Εξαγωγή τρέχοντος αποτελέσματος συνεδρίας· δεν αποθηκεύτηκε ιστορικό."}
    filename = f"investigation-ephemeral{suffix}.{fmt}"
    headers = {"Content-Disposition": f'attachment; filename="{filename}"'}
    demo = is_demo_user(user)
    with _export_audit(user["username"],
                       "demo_export" if demo else "investigation_exported",
                       fmt, mode):
        if fmt == "html":
            return HTMLResponse(_guard_export(lambda: reports.report_html(
                case, [inv], [], [], [], lang=lang, protection=mode, redacted=body.redacted,
                demo=demo)), headers=headers)
        if fmt == "txt":
            return PlainTextResponse(_guard_export(lambda: reports.report_txt(
                case, [inv], [], [], [], lang=lang, protection=mode, redacted=body.redacted,
                demo=demo)), headers=headers)
        if fmt == "json":
            return Response(_guard_export(lambda: reports.report_json(
                case, [inv], [], [], [], lang=lang, protection=mode, redacted=body.redacted,
                demo=demo)), media_type="application/json", headers=headers)
        return Response(_guard_export(lambda: reports.report_pdf(
            case, [inv], [], [], [], lang=lang, protection=mode, redacted=body.redacted, demo=demo)),
            media_type="application/pdf", headers=headers)


@app.get("/api/investigations/{inv_id}/export")
def export_investigation(inv_id: int, request: Request, format: str = "html",
                         lang: str | None = None, redacted: bool = False,
                         protection: str | None = None):
    """Single-investigation export (HTML/PDF/JSON/TXT), ACL-checked.
    Protection standard/partial/strict; legacy redacted=true = strict."""
    mode, suffix = _export_mode(protection, redacted)
    lang = request_lang(request, lang)
    user = require_user(request)
    inv = get_investigation(inv_id, request)
    fmt = format.lower()
    if fmt not in ("html", "pdf", "json", "txt"):
        raise HTTPException(400, "Μορφή εξαγωγής έρευνας: html, pdf, json ή txt.")
    case, context = None, None
    if inv.get("case_id"):
        try:
            case = get_case_for_user(user, inv["case_id"])
            # the case header may name other targets of the same case
            context = case_investigations(inv["case_id"])
        except Exception:
            case = None
    if case is None:
        case = {"id": 0, "title": f"Έρευνα #{inv_id} — {inv.get('target','')}",
                "reference": f"INV-{inv_id}", "status": "ανοιχτή",
                "created_at": inv.get("created_at", ""), "created_by": inv.get("created_by", ""),
                "legal_basis": "", "description": ""}
    filename = f"investigation-{inv_id}{suffix}.{fmt}"
    headers = {"Content-Disposition": f'attachment; filename="{filename}"'}
    demo = bool(case.get("is_demo")) or is_demo_user(user)
    with _export_audit(user["username"], "investigation_exported", fmt, mode,
                       case_id=inv.get("case_id"), investigation_id=inv_id):
        if fmt == "html":
            return HTMLResponse(_guard_export(lambda: reports.report_html(
                case, [inv], [], [], [], lang=lang, protection=mode, redacted=redacted,
                demo=demo, context=context)), headers=headers)
        if fmt == "txt":
            return PlainTextResponse(_guard_export(lambda: reports.report_txt(
                case, [inv], [], [], [], lang=lang, protection=mode, redacted=redacted,
                demo=demo, context=context)), headers=headers)
        if fmt == "json":
            return Response(_guard_export(lambda: reports.report_json(
                case, [inv], [], [], [], lang=lang, protection=mode, redacted=redacted,
                demo=demo, context=context)), media_type="application/json", headers=headers)
        return Response(_guard_export(lambda: reports.report_pdf(
            case, [inv], [], [], [], lang=lang, protection=mode, redacted=redacted, demo=demo, context=context)),
            media_type="application/pdf", headers=headers)


@app.get("/api/investigations/{inv_id}/shares")
def list_investigation_shares(inv_id: int, request: Request):
    require_user(request)
    inv = get_investigation(inv_id, request)
    if not inv.get("can_share"):
        raise HTTPException(
            403, "Μόνο ο ιδιοκτήτης ή διαχειριστής βλέπει τις κοινοποιήσεις.")
    return {"shares": privacy.investigation_shares(inv_id),
            "my_level": inv.get("my_level")}


@app.post("/api/investigations/{inv_id}/shares")
def share_investigation(inv_id: int, body: ShareIn, request: Request):
    """Send one investigation to a specific investigator/admin."""
    user = require_write(request)
    inv = get_investigation(inv_id, request, write=True)
    if not inv.get("can_share"):
        raise HTTPException(
            403, "Μόνο ο ιδιοκτήτης ή διαχειριστής κοινοποιεί την έρευνα.")
    username = body.username.strip()
    if body.level not in privacy.LEVELS:
        raise HTTPException(400, "Επίπεδο κοινοποίησης: viewer ή editor.")
    if not collab.user_exists(username):
        raise HTTPException(400, "Ο χρήστης δεν βρέθηκε ή είναι ανενεργός.")
    privacy.ensure_tables()
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO investigation_shares (investigation_id, "
            "username, level, shared_by, created_at) VALUES (?,?,?,?,?) "
            "ON CONFLICT(investigation_id, username) DO UPDATE SET "
            "level=excluded.level, shared_by=excluded.shared_by",
            (inv_id, username, body.level, user["username"],
             db.utcnow()))
    db.audit(user["username"], "investigation_shared",
             case_id=inv["case_id"], investigation_id=inv_id,
             details=f"{username} ({body.level})")
    if username != user["username"]:
        collab.notify(
            username, "investigation_shared",
            "Σου κοινοποιήθηκε έρευνα", "An investigation was shared with you",
            f"Από {user['username']} — επίπεδο "
            f"{'επεξεργασία' if body.level == 'editor' else 'προβολή'}. "
            "Άνοιξε την εφαρμογή για λεπτομέρειες.",
            f"By {user['username']} — "
            f"{'edit' if body.level == 'editor' else 'view'} access. "
            "Open the app for details.",
            case_id=None, investigation_id=inv_id)
    return {"ok": True, "shares": privacy.investigation_shares(inv_id)}


@app.delete("/api/investigations/{inv_id}/shares/{username}")
def unshare_investigation(inv_id: int, username: str, request: Request):
    user = require_write(request)
    inv = get_investigation(inv_id, request, write=True)
    if not inv.get("can_share"):
        raise HTTPException(
            403, "Μόνο ο ιδιοκτήτης ή διαχειριστής ανακαλεί κοινοποιήσεις.")
    privacy.ensure_tables()
    with db.connect() as conn:
        cur = conn.execute(
            "DELETE FROM investigation_shares WHERE investigation_id=? "
            "AND username=?", (inv_id, username))
    if not cur.rowcount:
        raise HTTPException(404, "Η κοινοποίηση δεν βρέθηκε.")
    db.audit(user["username"], "investigation_unshared",
             case_id=inv["case_id"], investigation_id=inv_id,
             details=username)
    return {"ok": True, "shares": privacy.investigation_shares(inv_id)}


@app.delete("/api/investigations/{inv_id}")
def delete_investigation(inv_id: int, request: Request):
    """Soft-delete one investigation to the trash (v2.19.0).

    Write role + case write access required; viewer cannot delete.
    Pinned/starred/legal-hold items are refused with an explanation.
    """
    user = require_write(request)
    get_investigation(inv_id, request, write=True)
    try:
        return retention.delete_investigation(user["username"], inv_id)
    except LookupError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise HTTPException(409, str(e))


@app.post("/api/investigations/{inv_id}/restore")
def restore_investigation(inv_id: int, request: Request):
    """Undo a soft delete from the trash (same write/ACL rules)."""
    user = require_write(request)
    with db.connect() as conn:
        row = conn.execute(
            "SELECT * FROM investigations WHERE id=? "
            "AND COALESCE(deleted_at,'')<>''", (inv_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Η έρευνα δεν βρέθηκε στον κάδο.")
    if privacy.investigation_level(user, dict(row)) != "editor":
        raise HTTPException(403, "Δεν έχεις πρόσβαση σε αυτή την έρευνα.")
    try:
        return retention.restore(user["username"], inv_id)
    except LookupError as e:
        raise HTTPException(404, str(e))

@app.put("/api/investigations/{inv_id}/confidence")
def set_confidence(inv_id: int, body: ConfidenceIn, request: Request):
    user = require_write(request)
    if body.confidence not in CONFIDENCE and \
            body.confidence.lower() not in i18n.CONFIDENCE_EN.values():
        raise HTTPException(400, "Μη έγκυρος βαθμός βεβαιότητας.")
    canonical = i18n.canonical_confidence(body.confidence)
    inv = get_investigation(inv_id, request, write=True)
    with db.connect() as conn:
        conn.execute("UPDATE investigations SET confidence=? WHERE id=?", (canonical, inv_id))
    db.audit(user["username"], "confidence_changed", case_id=inv["case_id"],
             investigation_id=inv_id, details=f"{inv['confidence']} → {canonical}")
    return get_investigation(inv_id, request, write=True)


# Recomputes the stored SHA-256 to show the result has not been altered.
@app.post("/api/investigations/{inv_id}/verify")
def verify_evidence(inv_id: int, request: Request):
    user = require_user(request)
    inv = get_investigation(inv_id, request)
    recomputed = db.canonical_hash(inv["result"])
    match = recomputed == inv["sha256"]
    db.audit(user["username"], "evidence_verified", case_id=inv["case_id"],
             investigation_id=inv_id, details="hash OK" if match else "HASH MISMATCH")
    return {"id": inv_id, "stored_sha256": inv["sha256"],
            "recomputed_sha256": recomputed, "match": match}


# ------------------------------------------- investigator experience (S4-6)
@app.put("/api/investigations/{inv_id}/case")
def assign_investigation(inv_id: int, body: AssignIn, request: Request):
    user = require_write(request)
    inv = get_investigation(inv_id, request, write=True)
    if not inv.get("can_share"):
        raise HTTPException(
            403, "Μόνο ο ιδιοκτήτης ή διαχειριστής μετακινεί την έρευνα.")
    if body.case_id is not None:
        get_case_for_user(user, body.case_id, write=True)
    with db.connect() as conn:
        conn.execute("UPDATE investigations SET case_id=? WHERE id=?",
                     (body.case_id, inv_id))
    db.audit(user["username"], "investigation_assigned", case_id=body.case_id,
             investigation_id=inv_id,
             details=f"υπόθεση {inv['case_id']} → {body.case_id}")
    return get_investigation(inv_id, request, write=True)


@app.put("/api/investigations/{inv_id}/pin")
def pin_investigation(inv_id: int, body: FlagIn, request: Request):
    user = require_write(request)
    inv = get_investigation(inv_id, request, write=True)
    with db.connect() as conn:
        conn.execute("UPDATE investigations SET pinned=? WHERE id=?",
                     (1 if body.value else 0, inv_id))
    db.audit(user["username"], "investigation_pinned" if body.value
             else "investigation_unpinned", case_id=inv["case_id"],
             investigation_id=inv_id)
    return get_investigation(inv_id, request, write=True)


@app.put("/api/investigations/{inv_id}/watch")
def watch_investigation(inv_id: int, body: FlagIn, request: Request):
    user = require_write(request)
    inv = get_investigation(inv_id, request, write=True)
    with db.connect() as conn:
        conn.execute("UPDATE investigations SET watched=? WHERE id=?",
                     (1 if body.value else 0, inv_id))
    db.audit(user["username"], "watch_started" if body.value else "watch_stopped",
             case_id=inv["case_id"], investigation_id=inv_id,
             details=f"{inv['type']}: {inv['target']}")
    return get_investigation(inv_id, request, write=True)


@app.post("/api/investigations/{inv_id}/recheck")
async def recheck_investigation(inv_id: int, request: Request):
    """Manual watch re-check (same engine as automatic monitoring):
    rerun lookup, meaningful diff only, store history, notify on change.
    The stored original investigation is never overwritten."""
    user = require_write(request)
    rate_check(f"inv:{user['username']}")
    inv = get_investigation(inv_id, request, write=True)
    if inv["type"] in ("image", "file"):
        raise HTTPException(400, "Επανέλεγχος δεν υποστηρίζεται για αρχεία/εικόνες.")
    try:
        return await monitoring.recheck_one(inv, user["username"])
    except lookups.LookupError_ as e:
        raise HTTPException(400, str(e))


@app.put("/api/investigations/{inv_id}/star")
def star_finding(inv_id: int, body: StarIn, request: Request):
    user = require_write(request)
    inv = get_investigation(inv_id, request, write=True)
    findings = [f for f in inv.get("starred_findings", [])
                if not (f.get("label") == body.label and f.get("value") == body.value)]
    if body.starred:
        findings.append({"label": body.label, "value": body.value,
                         "confidence": i18n.canonical_confidence(body.confidence),
                         "starred_by": user["username"],
                         "starred_at": db.utcnow()})
    with db.connect() as conn:
        conn.execute(
            "UPDATE investigations SET starred_findings_json=? WHERE id=?",
            (json.dumps(findings, ensure_ascii=False), inv_id))
    db.audit(user["username"], "finding_starred" if body.starred else "finding_unstarred",
             case_id=inv["case_id"], investigation_id=inv_id,
             details=f"{body.label}: {body.value[:160]}")
    return get_investigation(inv_id, request, write=True)


@app.post("/api/investigations/{inv_id}/manual-checks")
def add_manual_check(inv_id: int, body: ManualCheckIn, request: Request):
    """Structured manual result (e.g. foritotita.gr — CAPTCHA, never auto)."""
    user = require_write(request)
    inv = get_investigation(inv_id, request, write=True)
    check = _manual_check_dict(body, user["username"])
    checks = list(inv.get("manual_checks", [])) + [check]
    with db.connect() as conn:
        conn.execute(
            "UPDATE investigations SET manual_checks_json=? WHERE id=?",
            (json.dumps(checks, ensure_ascii=False), inv_id))
    db.audit(user["username"], "manual_check_recorded", case_id=inv["case_id"],
             investigation_id=inv_id,
             details=f"{check['source']}: χειροκίνητη καταγραφή αποτελέσματος")
    return get_investigation(inv_id, request, write=True)


# Pivot runs by case (progress and outcome), kept until the next run starts,
# and the cases whose user asked a running one to stop.
_pivot_runs: dict[int, dict] = {}
_pivot_cancels: set[int] = set()


def _ranked_pivots(pivots: list[dict], actor: str) -> list[dict]:
    """Best next pivots first; "seen before" only counts accessible cases."""
    return pivot_engine.rank(
        pivots, lambda p: len(seen_before(p["type"], p["value"], actor=actor)))


def _mark_investigated(pivot_id: int, investigation_id: int | None) -> None:
    with db.connect() as conn:
        conn.execute(
            """UPDATE pivots SET status='investigated',
               investigated_investigation_id=?, updated_at=? WHERE id=?""",
            (investigation_id, db.utcnow(), pivot_id))


async def _investigate_stored_pivot(pivot: dict, user: dict, lang: str,
                                    profile: str) -> tuple[dict, dict]:
    """Look up one pivot, store it with its provenance and mark it done."""
    provenance = pivot_engine.provenance_section(pivot_engine.chain(pivot))
    result = await lookups.investigate(
        pivot["value"], pivot["type"], lang=lang, profile=profile,
        username=user["username"], provenance=provenance)
    inv = store_investigation(result, pivot["case_id"], "ανεπιβεβαίωτο",
                              user["username"])
    # No await since the store: a cancelled run never leaves them apart.
    _mark_investigated(pivot["id"], inv["id"])
    return inv, result


@app.post("/api/cases/{case_id}/deep-pivot")
async def deep_pivot(case_id: int, body: DeepPivotIn, request: Request):
    """Run the pending pivots of a case, and theirs, within a budget."""
    user = require_write(request)
    get_case_for_user(user, case_id, write=True)
    pending = case_pivots(case_id, status="pending")
    if body.confirm_count != len(pending):
        return {"needs_confirmation": True, "pending": len(pending),
                "pending_count": len(pending),
                "pivots": [{"id": p["id"], "type": p["type"], "value": p["value"],
                            "score": p["score"],
                            "why": i18n.translate_text(p["why"], request_lang(request, body.lang))}
                           for p in _ranked_pivots(pending, user["username"])]}
    if _pivot_runs.get(case_id, {}).get("running"):
        raise HTTPException(409, "Τρέχει ήδη εκτέλεση pivots σε αυτή την υπόθεση.")
    rate_check(f"bulk:{user['username']}",
               cost=max(1, min(len(pending), body.max_runs)))
    lang = request_lang(request, body.lang)

    state = {"running": True, "done": 0, "outcome": None, "error": ""}

    async def investigate(pivot: dict) -> dict:
        report = {}
        if pivot["type"] == "url" and modules.normalize_profile(body.profile) != "passive":
            evidence = await run_capture(
                pivot["value"], case_id, "Deep pivot",
                user["username"], lang=lang, profile=body.profile)
            _mark_investigated(pivot["id"], None)
            report.update(evidence_id=evidence["id"],
                          profile=modules.normalize_profile(body.profile),
                          modules_used=["capture"], modules_skipped=[])
        else:
            inv, result = await _investigate_stored_pivot(
                pivot, user, lang, body.profile)
            scan = result.get("scan") or {}
            report.update(investigation_id=inv["id"], new=inv.get("pivots", []),
                          profile=scan.get("profile"),
                          modules_used=[m["id"] for m in scan.get("modules_used", [])],
                          modules_skipped=scan.get("modules_skipped", []))
        state["done"] += 1
        await asyncio.sleep(0.2)
        return report

    async def cancelled() -> bool:
        if case_id in _pivot_cancels:
            return True
        return not body.background and await request.is_disconnected()

    async def execute() -> dict:
        try:
            outcome = await pivot_engine.run(
                pending, investigate=investigate, cancelled=cancelled,
                order=lambda pivots: _ranked_pivots(pivots, user["username"]),
                max_depth=body.max_depth, max_runs=body.max_runs,
                max_seconds=body.max_seconds)
            state["outcome"] = _pivot_report(case_id, user, body.profile, outcome)
            return state["outcome"]
        except Exception as e:
            state["error"] = str(e)
            raise
        finally:
            state["running"] = False
            _pivot_cancels.discard(case_id)

    _pivot_runs[case_id] = state
    _pivot_cancels.discard(case_id)
    if not body.background:
        return await execute()
    state["task"] = asyncio.create_task(execute())
    return {"needs_confirmation": False, "started": True}


def _pivot_report(case_id: int, user: dict, profile: str, outcome: dict) -> dict:
    """Audit a finished run and summarise it for the client."""
    results = outcome["results"]
    done = sum(1 for r in results if r["ok"])
    db.audit(user["username"], "deep_pivot_run", case_id=case_id,
             details=f"{done}/{len(results)} pivots, {outcome['stop_reason']}")
    left = len(case_pivots(case_id, status="pending"))
    return {"needs_confirmation": False, "total": len(results),
            "succeeded": done, "done": done, "failed": len(results) - done,
            "pending_count": left, "pending": left,
            "stop_reason": outcome["stop_reason"], "seconds": outcome["seconds"],
            "profile": modules.normalize_profile(profile),
            "results": results}


@app.get("/api/cases/{case_id}/deep-pivot/status")
def deep_pivot_status(case_id: int, request: Request):
    """Progress of the case's pivot run, and its outcome once finished."""
    user = require_write(request)
    get_case_for_user(user, case_id, write=True)
    state = _pivot_runs.get(case_id, {})
    return {"running": state.get("running", False), "done": state.get("done", 0),
            "outcome": state.get("outcome"), "error": state.get("error", "")}


@app.post("/api/cases/{case_id}/deep-pivot/cancel")
def cancel_deep_pivot(case_id: int, request: Request):
    """Stop the running pivot run after the lookup it is on."""
    user = require_write(request)
    get_case_for_user(user, case_id, write=True)
    if not _pivot_runs.get(case_id, {}).get("running"):
        return {"cancelling": False}
    _pivot_cancels.add(case_id)
    return {"cancelling": True}


# Recomputes all hashes of a case: investigations and captured web evidence.
def case_integrity(case_id: int) -> dict:
    investigations = case_investigations(case_id)
    evidence = case_evidence(case_id)
    items = []
    for inv in investigations:
        recomputed = db.canonical_hash(inv["result"])
        items.append({"label": f"[{inv['id']}] {inv['type']}: {inv['target']}",
                      "sha256": inv["sha256"],
                      "recomputed_sha256": recomputed,
                      "match": recomputed == inv["sha256"]})
    for ev in evidence:
        folder = db.data_dir() / "evidence" / str(ev["id"])
        for name, stored in (("page.html", ev["html_sha256"]),
                             ("text.txt", ev["text_sha256"]),
                             ("screenshot.png", ev["screenshot_sha256"])):
            if not stored:
                continue
            path = folder / name
            recomputed = capture.sha256_hex(path.read_bytes()) if path.exists() else ""
            items.append({"label": f"Καταγραφή web #{ev['id']} {name}",
                          "sha256": stored, "recomputed_sha256": recomputed,
                          "match": bool(recomputed) and recomputed == stored})
    passed = sum(1 for i in items if i["match"])
    ok = passed == len(items)
    return {"case_id": case_id, "checked_at": db.utcnow(),
            "total": len(items), "passed": passed, "ok": ok,
            "match": ok, "items": items,
            "summary": (f"Ακεραιότητα: {passed}/{len(items)} hashes ταιριάζουν"
                        if ok else
                        f"Ακεραιότητα: {passed}/{len(items)} — ΑΝΑΝΤΙΣΤΟΙΧΙΑ")}


@app.post("/api/cases/{case_id}/integrity")
def integrity_check(case_id: int, request: Request):
    user = require_user(request)
    get_case_for_user(user, case_id)
    result = case_integrity(case_id)
    lang = request_lang(request)
    result["summary"] = i18n.translate_text(result["summary"], lang)
    result["items"] = reports.localize_integrity_items(result["items"], lang)
    db.audit(user["username"], "integrity_checked", case_id=case_id,
             details=f"{result['passed']}/{result['total']} hashes OK")
    return result


# Builds the case checklist; some items are ticked automatically from what has
# already been done. Callers must check case access first.
def case_checklist(case_id: int) -> list[dict]:
    # Internal helper: callers enforce case access first.
    case = get_case_or_404(case_id)
    investigations = case_investigations(case_id)
    audit = case_audit(case_id)
    actions = {a["action"] for a in audit}
    greek_plates = [i for i in investigations if i["type"] == "plate"
                    and i["result"].get("opencar")]
    greek_phones = [i for i in investigations if i["type"] == "phone"
                    and (i["result"].get("foritotita"))]
    with db.connect() as conn:
        watch_count = conn.execute(
            "SELECT COUNT(*) AS c FROM watch_checks WHERE case_id=?",
            (case_id,)).fetchone()["c"]
    return [
        {"key": "summary", "label": "Εκτελεστική σύνοψη συμπληρωμένη",
         "done": bool((case.get("executive_summary") or "").strip())},
        {"key": "findings", "label": "Βασικά ευρήματα σημανσμένα (αστέρια)",
         "done": any(i.get("starred_findings") for i in investigations)},
        {"key": "integrity", "label": "Έλεγχος ακεραιότητας εκτελεσμένος",
         "done": "integrity_checked" in actions},
        {"key": "export", "label": "Φάκελος/ZIP εξαγόμενος",
         "done": bool(actions & {"case_exported_zip", "dossier_exported",
                                 "report_exported"})},
        {"key": "foritotita",
         "label": "Αποτέλεσμα foritotita καταγεγραμμένο για ελληνικούς αριθμούς",
         "done": bool(greek_phones) and all(db.official_checks(i) for i in greek_phones)},
        {"key": "opencar",
         "label": "Αποτέλεσμα OpenCar καταγεγραμμένο για ελληνικές πινακίδες",
         "done": bool(greek_plates) and all(db.official_checks(i) for i in greek_plates)},
        {"key": "watch", "label": "Παρακολουθούμενα στοιχεία επανελεγμένα",
         "done": watch_count > 0 or not any(i.get("watched")
                                            for i in investigations)},
        {"key": "legal", "label": "Νομική βάση/εξουσιοδότηση καταγεγραμμένη",
         "done": bool((case.get("legal_basis") or "").strip())},
    ]


# ------------------------------------------------------------- graph/timeline
def build_graph(case_id: int, user: dict | None = None) -> dict:
    investigations = case_investigations(case_id)
    nodes: dict[str, dict] = {}
    edges: dict[tuple, dict] = {}

    def ensure(type_: str, value: str) -> str:
        ent = correlation.entity_dict(type_, value)
        node = nodes.setdefault(ent["id"], {
            "id": ent["id"], "type": type_, "value": value,
            "normalized": ent["normalized"], "investigations": []})
        return node["id"]

    for inv in investigations:
        inv_entities = inv["result"].get("entities", []) or [
            {"type": inv["type"], "value": inv["target"]}]
        # The investigated target itself is always a node.
        if not any(e.get("type") == inv["type"] and
                   entities.normalize_target(inv["type"], e.get("value", "")) ==
                   entities.normalize_target(inv["type"], inv["target"])
                   for e in inv_entities if isinstance(e, dict)):
            inv_entities = [{"type": inv["type"], "value": inv["target"]}] + list(inv_entities)
        ids = []
        for entity in inv_entities:
            if not isinstance(entity, dict) or entity.get("type") not in correlation.ENTITY_TYPES:
                continue
            nid = ensure(entity["type"], str(entity["value"]))
            if nid not in ids:
                ids.append(nid)
            if inv["id"] not in nodes[nid]["investigations"]:
                nodes[nid]["investigations"].append(inv["id"])
        for i in range(len(ids)):
            for j in range(i + 1, len(ids)):
                key = tuple(sorted((ids[i], ids[j])))
                edge = edges.setdefault(key, {
                    "source": key[0], "target": key[1],
                    "relation": "συνεμφάνιση σε έρευνα", "count": 0,
                    "manual": False})
                edge["count"] += 1
    for ev in case_evidence(case_id):
        nid = ensure("url", ev["final_url"])
        nodes[nid]["evidence_id"] = ev["id"]
    for pivot in case_pivots(case_id, status="investigated"):
        if not pivot["source_entity"]:
            continue
        source_id = correlation.canonical_entity_id(pivot["source_entity"])
        target_id = correlation.canonical_entity_id(
            f"{pivot['type']}:{pivot['normalized']}")
        if not source_id or not target_id or source_id == target_id:
            continue
        for eid in (source_id, target_id):
            if eid not in nodes:
                etype, value = eid.split(":", 1)
                ensure(etype, value)
        key = tuple(sorted((source_id, target_id)))
        edges[key] = {"source": key[0], "target": key[1], "relation": "pivot",
                      "count": edges.get(key, {}).get("count", 0) + 1,
                      "explicit": True, "manual": False}
    links = manual_links(case_id)
    for link in links:
        for eid in (link["source_entity"], link["target_entity"]):
            if eid not in nodes and correlation.parse_entity_id(eid):
                etype, value = eid.split(":", 1)
                ensure(etype, value)
        key = tuple(sorted((link["source_entity"], link["target_entity"])))
        if key[0] == key[1]:
            continue
        # Manual relation wins visually over co-occurrence on the same pair.
        edges[key] = {"source": key[0], "target": key[1],
                      "relation": link["relation"],
                      "count": edges.get(key, {}).get("count", 0),
                      "explicit": True, "manual": True, "link_id": link["id"],
                      "note": link.get("note", ""),
                      "confidence": link.get("confidence", "ανεπιβεβαίωτο"),
                      "created_by": link["created_by"],
                      "created_at": link["created_at"]}
    node_list = list(nodes.values())
    edge_list = list(edges.values())
    for edge in (*edge_list, *links):  # canonical «relation» stays
        edge["relation_en"] = correlation.relation_en(edge["relation"])
    analysis = correlation.analyse_graph(node_list, edge_list)
    by_id = {a["id"]: a for a in analysis}
    for node in node_list:
        a = by_id.get(node["id"], {})
        node["degree"] = a.get("degree", 0)
        node["degree_centrality"] = a.get("degree_centrality", 0.0)
        node["betweenness"] = a.get("betweenness", 0.0)
        node["bridge"] = a.get("bridge", False)
        node["transforms"] = correlation.transforms_for(node)
    correlations = correlation.find_correlations(case_id, all_investigations(user))
    return {"nodes": node_list, "edges": edge_list, "links": links,
            "central": analysis[:10], "analysis": analysis,
            "correlations_count": len(correlations)}


# --- Entity graph, correlations, guidance and manual links ---
@app.get("/api/cases/{case_id}/graph")
def case_graph(case_id: int, request: Request):
    user = require_user(request)
    get_case_for_user(user, case_id)
    return build_graph(case_id, user)


@app.get("/api/cases/{case_id}/correlations")
def case_correlations(case_id: int, request: Request,
                      confidence: str | None = None):
    user = require_user(request)
    get_case_for_user(user, case_id)
    wanted = i18n.canonical_confidence(confidence) if confidence else None
    items = correlation.find_correlations(
        case_id, all_investigations(user), confidence=wanted)
    db.audit(user["username"], "correlations_viewed", case_id=case_id,
             details=f"συσχετίσεις: {len(items)}")
    return {"case_id": case_id, "count": len(items), "correlations": items}


# Both ends of a manual link must be "type:value" and differ from each other.
def _validate_link(body: LinkIn) -> tuple[str, str, str]:
    source = correlation.canonical_entity_id(body.source_entity)
    target = correlation.canonical_entity_id(body.target_entity)
    if not source or not target:
        raise HTTPException(400, "Οι οντότητες έχουν μορφή «τύπος:τιμή», π.χ. email:a@b.gr.")
    if source == target:
        raise HTTPException(400, "Δεν γίνεται σύνδεση οντότητας με τον εαυτό της.")
    relation = correlation.canonical_relation(body.relation)
    if relation is None:
        raise HTTPException(400, "Άγνωστος τύπος σχέσης.")
    return source, target, relation


# --------------------------------------- v2.15.0 investigation guidance
@app.get("/api/cases/{case_id}/guidance")
def case_guidance(case_id: int, request: Request, goal: str = "",
                  urgency: str = "normal", have: str = ""):
    """Rule-based next-step guidance (offline, deterministic, not AI)."""
    user = require_user(request)
    get_case_for_user(user, case_id)
    correlations = correlation.find_correlations(
        case_id, all_investigations(user))
    return guidance.analyse(
        case_id, lang=request_lang(request), goal=goal,
        urgency=urgency,
        have=[h.strip() for h in have.split(",") if h.strip()],
        correlations=correlations,
        completeness=case_checklist(case_id))


@app.post("/api/cases/{case_id}/guidance/dismiss")
def guidance_dismiss(case_id: int, body: GuidanceDismissIn,
                     request: Request):
    user = require_write(request)
    get_case_for_user(user, case_id, write=True)
    try:
        return guidance.set_dismissal(
            case_id, body.key.strip(), body.state.strip(),
            user["username"], snooze_days=body.snooze_days)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/cases/{case_id}/guidance/restore")
def guidance_restore(case_id: int, body: GuidanceDismissIn,
                     request: Request):
    user = require_write(request)
    get_case_for_user(user, case_id, write=True)
    return {"ok": guidance.clear_dismissal(
        case_id, body.key.strip(), user["username"])}


@app.get("/api/cases/{case_id}/links")
def list_links(case_id: int, request: Request):
    user = require_user(request)
    get_case_for_user(user, case_id)
    return {"links": manual_links(case_id),
            "relations": list(correlation.RELATIONS)}


@app.post("/api/cases/{case_id}/links")
def add_link(case_id: int, body: LinkIn, request: Request):
    user = require_write(request)
    get_case_for_user(user, case_id, write=True)
    source, target, relation = _validate_link(body)
    confidence = i18n.canonical_confidence(body.confidence)
    with db.connect() as conn:
        cur = conn.execute(
            """INSERT INTO entity_links
               (case_id, source_entity, target_entity, relation, note,
                confidence, created_by, created_at, updated_by, updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (case_id, source, target, relation, body.note.strip(), confidence,
             user["username"], db.utcnow(), user["username"], db.utcnow()))
        link_id = cur.lastrowid
    db.audit(user["username"], "entity_linked", case_id=case_id,
             details=f"{source} —{relation}→ {target} ({confidence})")
    link = next(l for l in manual_links(case_id) if l["id"] == link_id)
    return {"ok": True, "link": link}


@app.put("/api/cases/{case_id}/links/{link_id}")
def update_link(case_id: int, link_id: int, body: LinkIn, request: Request):
    user = require_write(request)
    get_case_for_user(user, case_id, write=True)
    source, target, relation = _validate_link(body)
    confidence = i18n.canonical_confidence(body.confidence)
    with db.connect() as conn:
        cur = conn.execute(
            """UPDATE entity_links SET source_entity=?, target_entity=?,
               relation=?, note=?, confidence=?, updated_by=?, updated_at=?
               WHERE id=? AND case_id=?""",
            (source, target, relation, body.note.strip(), confidence,
             user["username"], db.utcnow(), link_id, case_id))
        if cur.rowcount == 0:
            raise HTTPException(404, "Η σχέση δεν βρέθηκε.")
    db.audit(user["username"], "entity_link_updated", case_id=case_id,
             details=f"#{link_id} {source} —{relation}→ {target} ({confidence})")
    link = next(l for l in manual_links(case_id) if l["id"] == link_id)
    return {"ok": True, "link": link}


@app.delete("/api/cases/{case_id}/links/{link_id}")
def delete_link(case_id: int, link_id: int, request: Request):
    user = require_write(request)
    get_case_for_user(user, case_id, write=True)
    existing = [l for l in manual_links(case_id) if l["id"] == link_id]
    if not existing:
        raise HTTPException(404, "Η σχέση δεν βρέθηκε.")
    with db.connect() as conn:
        conn.execute("DELETE FROM entity_links WHERE id=? AND case_id=?",
                     (link_id, case_id))
    link = existing[0]
    db.audit(user["username"], "entity_link_deleted", case_id=case_id,
             details=f"#{link_id} {link['source_entity']} —{link['relation']}→ "
                     f"{link['target_entity']}")
    return {"ok": True, "deleted": link_id}


@app.post("/api/cases/{case_id}/transform")
async def run_transform(case_id: int, body: TransformIn, request: Request):
    """Maltego-style transform executed without leaving the case graph."""
    user = require_user(request)
    get_case_for_user(user, case_id, write=True)
    entity_id = correlation.canonical_entity_id(body.entity_id)
    if not entity_id:
        raise HTTPException(400, "Οι οντότητες έχουν μορφή «τύπος:τιμή», π.χ. email:a@b.gr.")
    type_, value = entity_id.split(":", 1)
    lang = request_lang(request, body.lang)
    action = body.action.strip().lower()
    graph = build_graph(case_id, user)
    node = next((n for n in graph["nodes"] if n["id"] == entity_id), None)
    inv_ids = node["investigations"] if node else []
    if action == "investigate":
        require_write(request)
        if type_ not in correlation.INVESTIGABLE:
            raise HTTPException(400, "Ο τύπος οντότητας δεν ερευνάται αυτόματα.")
        rate_check(f"inv:{user['username']}")
        with db.connect() as conn:
            row = conn.execute(
                """SELECT id FROM investigations WHERE case_id=? AND type=?
                   AND normalized_target=? ORDER BY id DESC LIMIT 1""",
                (case_id, type_, entities.normalize_target(type_, value))).fetchone()
        if row is not None:
            return {"action": action, "entity_id": entity_id, "duplicate": True,
                    "investigation": get_investigation(row["id"], request),
                    "graph": graph}
        try:
            result = await lookups.investigate(value, type_, lang=lang,
                                              profile=body.profile, username=user["username"])
        except lookups.LookupError_ as e:
            raise HTTPException(400, str(e))
        except Exception as e:
            raise HTTPException(
                502, f"Η έρευνα απέτυχε λόγω σφάλματος πηγής/δικτύου "
                     f"({type(e).__name__}) — δεν καταγράφηκε ως «δεν βρέθηκε».")
        inv = store_investigation(result, case_id, "ανεπιβεβαίωτο",
                                  user["username"])
        db.audit(user["username"], "graph_transform", case_id=case_id,
                 investigation_id=inv["id"],
                 details=f"transform=investigate {entity_id}")
        return {"action": action, "entity_id": entity_id, "duplicate": False,
                "investigation": inv, "graph": build_graph(case_id, user)}
    if action == "pivots":
        pending = [p for p in case_pivots(case_id, status="pending")
                   if correlation.canonical_entity_id(p["source_entity"] or "")
                   == entity_id
                   or correlation.canonical_entity_id(
                       f"{p['type']}:{p['normalized']}") == entity_id]
        db.audit(user["username"], "graph_transform", case_id=case_id,
                 details=f"transform=pivots {entity_id}")
        return {"action": action, "entity_id": entity_id, "pivots": pending,
                "graph": graph}
    if action == "cross_case":
        matches = seen_before(type_, value, actor=user["username"])
        db.audit(user["username"], "graph_transform", case_id=case_id,
                 details=f"transform=cross_case {entity_id}")
        return {"action": action, "entity_id": entity_id, "matches": matches,
                "graph": graph}
    if action == "watch":
        require_write(request)
        if not inv_ids:
            raise HTTPException(400, "Καμία έρευνα για παρακολούθηση σε αυτή την οντότητα.")
        with db.connect() as conn:
            for inv_id in inv_ids:
                conn.execute("UPDATE investigations SET watched=1 WHERE id=?",
                             (inv_id,))
        db.audit(user["username"], "graph_transform", case_id=case_id,
                 details=f"transform=watch {entity_id} έρευνες={inv_ids}")
        return {"action": action, "entity_id": entity_id,
                "watched_investigation_ids": inv_ids, "graph": graph}
    if action in ("copy", "open_investigations", "manual_link"):
        return {"action": action, "entity_id": entity_id,
                "value": node["value"] if node else value,
                "investigation_ids": inv_ids, "graph": graph}
    raise HTTPException(400, "Άγνωστο transform.")


# ------------------------------------------- map / timeline / gallery (S12)
def _point_or_404(case_id: int, point_id: int) -> dict:
    with db.connect() as conn:
        row = conn.execute(
            "SELECT * FROM map_points WHERE id=? AND case_id=?",
            (point_id, case_id)).fetchone()
    if row is None:
        raise HTTPException(404, "Το σημείο χάρτη δεν βρέθηκε.")
    d = dict(row); d["manual"] = True; d["kind"] = "manual"
    d["approximate"] = bool(d.get("approximate"))
    return d


# --- Map points and timeline ---
@app.get("/api/cases/{case_id}/map")
def case_map(case_id: int, request: Request):
    user = require_user(request)
    get_case_for_user(user, case_id)
    points = geo_timeline.all_points(case_id, i18n.display_investigations(
        case_investigations(case_id), request_lang(request)))
    return {"case_id": case_id, "points": points,
            "located": sum(1 for p in points if p.get("lat") is not None),
            "unlocated": sum(1 for p in points if p.get("lat") is None),
            "tiles_note": i18n.translate_text(
                "Τα tiles OpenStreetMap είναι προαιρετικά και κλειστά από "
                "προεπιλογή: αν τα ενεργοποιήσεις, η περιοχή του χάρτη "
                "αποκαλύπτεται στον πάροχο tiles.", request_lang(request))}


@app.post("/api/cases/{case_id}/map/points")
def create_map_point(case_id: int, body: MapPointIn, request: Request):
    user = require_write(request)
    get_case_for_user(user, case_id, write=True)
    if not geo_timeline.valid_coords(body.lat, body.lon):
        raise HTTPException(400, "Μη έγκυρες συντεταγμένες (lat -90..90, lon -180..180).")
    if body.investigation_id is not None:
        get_investigation(body.investigation_id, request)
    now = db.utcnow()
    with db.connect() as conn:
        cur = conn.execute(
            "INSERT INTO map_points (case_id, title, note, lat, lon, place, "
            "approximate, investigation_id, entity_ref, created_by, "
            "created_at, updated_at, updated_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (case_id, body.title.strip(), body.note.strip(), body.lat,
             body.lon, body.place.strip(), 1 if body.approximate else 0,
             body.investigation_id, body.entity_ref.strip(),
             user["username"], now, now, user["username"]))
        point_id = cur.lastrowid
    db.audit(user["username"], "map_point_created", case_id=case_id,
             investigation_id=body.investigation_id,
             details=f"#{point_id} {body.title.strip()} {body.lat:.5f},{body.lon:.5f}")
    return _point_or_404(case_id, point_id)


@app.put("/api/cases/{case_id}/map/points/{point_id}")
def update_map_point(case_id: int, point_id: int, body: MapPointIn,
                     request: Request):
    user = require_write(request)
    get_case_for_user(user, case_id, write=True)
    _point_or_404(case_id, point_id)
    if not geo_timeline.valid_coords(body.lat, body.lon):
        raise HTTPException(400, "Μη έγκυρες συντεταγμένες (lat -90..90, lon -180..180).")
    with db.connect() as conn:
        conn.execute(
            "UPDATE map_points SET title=?, note=?, lat=?, lon=?, place=?, "
            "approximate=?, investigation_id=?, entity_ref=?, updated_at=?, "
            "updated_by=? WHERE id=? AND case_id=?",
            (body.title.strip(), body.note.strip(), body.lat, body.lon,
             body.place.strip(), 1 if body.approximate else 0,
             body.investigation_id, body.entity_ref.strip(), db.utcnow(),
             user["username"], point_id, case_id))
    db.audit(user["username"], "map_point_updated", case_id=case_id,
             details=f"#{point_id} {body.title.strip()}")
    return _point_or_404(case_id, point_id)


@app.delete("/api/cases/{case_id}/map/points/{point_id}")
def delete_map_point(case_id: int, point_id: int, request: Request):
    user = require_write(request)
    get_case_for_user(user, case_id, write=True)
    point = _point_or_404(case_id, point_id)
    with db.connect() as conn:
        conn.execute("DELETE FROM map_points WHERE id=? AND case_id=?",
                     (point_id, case_id))
    db.audit(user["username"], "map_point_deleted", case_id=case_id,
             details=f"#{point_id} {point['title']}")
    return {"deleted": point_id}


@app.get("/api/cases/{case_id}/map/export")
def export_map(case_id: int, request: Request, format: str = "geojson",
               redacted: bool = False, protection: str | None = None):
    mode, suffix = _export_mode(protection, redacted)
    user = require_not_demo(request)
    get_case_for_user(user, case_id)
    investigations = case_investigations(case_id)
    points = geo_timeline.all_points(case_id, investigations)
    fmt = format.lower()
    if fmt not in ("csv", "geojson"):
        raise HTTPException(400, "Μορφή χάρτη: geojson ή csv.")
    with _export_audit(user["username"], "map_exported", fmt, mode,
                       case_id=case_id):
        if fmt == "csv":
            text = _guard_export(lambda: geo_timeline.points_csv(
                points, protection=mode, redacted=redacted,
                context=investigations))
            return PlainTextResponse(
                text, media_type="text/csv; charset=utf-8",
                headers={"Content-Disposition":
                         f'attachment; filename="case-{case_id}-map-points{suffix}.csv"'})
        payload = _guard_export(lambda: geo_timeline.points_geojson(
            points, protection=mode, redacted=redacted,
            context=investigations))
        text = json.dumps(payload, ensure_ascii=False, indent=2)
        return Response(text, media_type="application/geo+json",
                        headers={"Content-Disposition":
                                 f'attachment; filename="case-{case_id}-map-points{suffix}.geojson"'})


def _event_or_404(case_id: int, event_id: int) -> dict:
    with db.connect() as conn:
        row = conn.execute(
            "SELECT * FROM timeline_events WHERE id=? AND case_id=?",
            (event_id, case_id)).fetchone()
    if row is None:
        raise HTTPException(404, "Το γεγονός χρονολογίου δεν βρέθηκε.")
    return dict(row)


def _validate_event_time(value: str, required: bool = True) -> str:
    value = (value or "").strip()
    if not value:
        if required:
            raise HTTPException(400, "Δώσε χρόνο γεγονότος (π.χ. 2026-12-19T14:30).")
        return ""
    if not re.match(r"^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2})?)?Z?$", value):
        raise HTTPException(400, "Μη έγκυρος χρόνος γεγονότος (π.χ. 2026-12-19T14:30).")
    return value.replace(" ", "T")


@app.post("/api/cases/{case_id}/timeline/events")
def create_timeline_event(case_id: int, body: TimelineEventIn,
                          request: Request):
    user = require_write(request)
    get_case_for_user(user, case_id, write=True)
    starts = _validate_event_time(body.starts_at)
    ends = _validate_event_time(body.ends_at, required=False)
    if ends and ends < starts:
        raise HTTPException(400, "Το τέλος γεγονότος είναι πριν την αρχή.")
    now = db.utcnow()
    with db.connect() as conn:
        cur = conn.execute(
            "INSERT INTO timeline_events (case_id, title, note, starts_at, "
            "ends_at, investigation_id, entity_ref, created_by, created_at, "
            "updated_at, updated_by) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (case_id, body.title.strip(), body.note.strip(), starts, ends,
             body.investigation_id, body.entity_ref.strip(),
             user["username"], now, now, user["username"]))
        event_id = cur.lastrowid
    db.audit(user["username"], "timeline_event_created", case_id=case_id,
             investigation_id=body.investigation_id,
             details=f"#{event_id} {starts} {body.title.strip()}")
    return _event_or_404(case_id, event_id)


@app.put("/api/cases/{case_id}/timeline/events/{event_id}")
def update_timeline_event(case_id: int, event_id: int,
                          body: TimelineEventIn, request: Request):
    user = require_write(request)
    get_case_for_user(user, case_id, write=True)
    _event_or_404(case_id, event_id)
    starts = _validate_event_time(body.starts_at)
    ends = _validate_event_time(body.ends_at, required=False)
    if ends and ends < starts:
        raise HTTPException(400, "Το τέλος γεγονότος είναι πριν την αρχή.")
    with db.connect() as conn:
        conn.execute(
            "UPDATE timeline_events SET title=?, note=?, starts_at=?, "
            "ends_at=?, investigation_id=?, entity_ref=?, updated_at=?, "
            "updated_by=? WHERE id=? AND case_id=?",
            (body.title.strip(), body.note.strip(), starts, ends,
             body.investigation_id, body.entity_ref.strip(), db.utcnow(),
             user["username"], event_id, case_id))
    db.audit(user["username"], "timeline_event_updated", case_id=case_id,
             details=f"#{event_id} {body.title.strip()}")
    return _event_or_404(case_id, event_id)


@app.delete("/api/cases/{case_id}/timeline/events/{event_id}")
def delete_timeline_event(case_id: int, event_id: int, request: Request):
    user = require_write(request)
    get_case_for_user(user, case_id, write=True)
    event = _event_or_404(case_id, event_id)
    with db.connect() as conn:
        conn.execute("DELETE FROM timeline_events WHERE id=? AND case_id=?",
                     (event_id, case_id))
    db.audit(user["username"], "timeline_event_deleted", case_id=case_id,
             details=f"#{event_id} {event['title']}")
    return {"deleted": event_id}


# Merges everything dated in a case (creation, investigations, notes, evidence,
# watch checks, audit, manual events) into one sorted list.
@app.get("/api/cases/{case_id}/timeline")
def case_timeline(case_id: int, request: Request):
    user = require_user(request)
    lang = request_lang(request)
    case = get_case_for_user(user, case_id)
    events = [{"ts": case["created_at"], "ends_at": "", "kind": "case",
               "title": i18n.translate_text(
                   f"Δημιουργία υπόθεσης: {case['title']}", lang),
               "note": "", "actor": case["created_by"],
               "investigation_id": None, "evidence_id": None,
               "entity_ref": ""}]
    for inv in case_investigations(case_id):
        events.append({"ts": inv["created_at"], "ends_at": "",
                       "kind": "investigation",
                       "title": i18n.translate_text(
                           f"Έρευνα {inv['type']}: {inv['target']} "
                           f"({i18n.display_confidence(inv['confidence'], lang)})", lang),
                       "note": (i18n.display_result(inv.get("result"), lang)
                                or {}).get("summary", ""),
                       "actor": inv["created_by"],
                       "investigation_id": inv["id"], "evidence_id": None,
                       "entity_ref": ""})
    for note in case_notes(case_id):
        events.append({"ts": note["created_at"], "ends_at": "", "kind": "note",
                       "title": f"{i18n.translate_text('Σημείωση', lang)}: "
                                f"{note.get('title') or note['body'][:120]}",
                       "note": note["body"][:500], "actor": note["author"],
                       "investigation_id": note.get("investigation_id"),
                       "evidence_id": None,
                       "entity_ref": note.get("entity_ref", "")})
    for ev in case_evidence(case_id):
        events.append({"ts": ev["captured_at"], "ends_at": "",
                       "kind": "web_evidence",
                       "title": f"{i18n.translate_text('Καταγραφή web', lang)}: {ev['final_url']}"
                                + (f" — {ev['title'][:80]}" if ev["title"] else ""),
                       "note": ev.get("note", ""), "actor": ev["captured_by"],
                       "investigation_id": None, "evidence_id": ev["id"],
                       "entity_ref": ""})
    with db.connect() as conn:
        watch = [dict(r) for r in conn.execute(
            "SELECT * FROM watch_checks WHERE case_id=? ORDER BY id",
            (case_id,)).fetchall()]
        audit_rows = [dict(r) for r in conn.execute(
            "SELECT * FROM audit_log WHERE case_id=? ORDER BY id",
            (case_id,)).fetchall()]
    for w in watch:
        events.append({"ts": w["checked_at"], "ends_at": "", "kind": "watch",
                       "title": i18n.translate_text(
                           "Επανέλεγχος watch — αλλαγή" if w["changed"]
                           else "Επανέλεγχος watch — χωρίς αλλαγή", lang),
                       "note": w.get("summary", ""), "actor": w["checked_by"],
                       "investigation_id": w["investigation_id"],
                       "evidence_id": None, "entity_ref": ""})
    for a in audit_rows:
        events.append({"ts": a["ts"], "ends_at": "", "kind": "audit",
                       "title": a["action"],
                       "note": i18n.translate_text(a.get("details", ""), lang),
                       "actor": a["actor"],
                       "investigation_id": a.get("investigation_id"),
                       "evidence_id": None, "entity_ref": ""})
    for e in geo_timeline.manual_events(case_id):
        events.append({"ts": e["starts_at"], "ends_at": e.get("ends_at", ""),
                       "kind": "manual", "title": e["title"],
                       "note": e.get("note", ""), "actor": e["created_by"],
                       "investigation_id": e.get("investigation_id"),
                       "evidence_id": None,
                       "entity_ref": e.get("entity_ref", ""),
                       "event_id": e["id"]})
    events.sort(key=lambda e: e["ts"])
    return events


@app.get("/api/cases/{case_id}/gallery")
def case_gallery(case_id: int, request: Request):
    user = require_user(request)
    get_case_for_user(user, case_id)
    # Stored results are shown (never rewritten) in the UI language.
    items = geo_timeline.gallery_items(
        i18n.display_investigations(case_investigations(case_id),
                                    request_lang(request)),
        case_evidence(case_id))
    return {"case_id": case_id, "items": items, "count": len(items)}


# Finds the uploaded file behind an investigation by the SHA-256 in its result,
# staying inside the uploads folder.
def _upload_path_for(inv: dict) -> Path | None:
    fields = geo_timeline._result_items(inv)
    sha = next((v for k, v in fields.items()
                if "SHA-256" in k and re.fullmatch(r"[0-9a-fA-F]{64}", v or "")), "")
    if not sha:
        return None
    folder = (db.data_dir() / "uploads").resolve()
    matches = sorted(folder.glob(f"{sha[:16].lower()}-*"))
    matches = [m for m in matches if m.resolve().parent == folder]
    for candidate in matches:
        try:
            digest = hashlib.sha256()
            with candidate.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
            if digest.hexdigest() == sha.lower():
                return candidate
        except OSError:
            continue
    return None


@app.get("/api/investigations/{inv_id}/file")
def investigation_file(inv_id: int, request: Request):
    user = require_user(request)
    inv = get_investigation(inv_id, request)
    if inv["type"] not in ("image", "file"):
        raise HTTPException(404, "Δεν υπάρχει αρχείο για αυτή την έρευνα.")
    path = _upload_path_for(inv)
    if path is None:
        raise HTTPException(404, "Το αρχείο δεν υπάρχει στον δίσκο.")
    db.audit(user["username"], "evidence_downloaded", case_id=inv["case_id"],
             investigation_id=inv_id, details=f"αρχείο {path.name}")
    return FileResponse(
        path, headers={"Content-Disposition":
                       f'attachment; filename="{path.name}"',
                       "Content-Security-Policy": "sandbox",
                       "X-Content-Type-Options": "nosniff"})


@app.get("/api/investigations/{inv_id}/thumb")
def investigation_thumb(inv_id: int, request: Request):
    require_user(request)
    inv = get_investigation(inv_id, request)
    if inv["type"] != "image":
        raise HTTPException(404, "Δεν υπάρχει μικρογραφία.")
    path = _upload_path_for(inv)
    if path is None:
        raise HTTPException(404, "Το αρχείο δεν υπάρχει στον δίσκο.")
    try:
        with Image.open(path) as img:
            img = img.convert("RGB")
            img.thumbnail((320, 320))
            buf = io.BytesIO()
            img.save(buf, "JPEG", quality=80)
    except Exception:
        raise HTTPException(404, "Δεν δημιουργήθηκε μικρογραφία.")
    return Response(buf.getvalue(), media_type="image/jpeg",
                    headers={"Cache-Control": "private, max-age=3600"})


def _compare_side(kind: str, ref_id: int, request: Request) -> dict:
    if kind == "investigation":
        inv = get_investigation(ref_id, request)
        fields = geo_timeline._result_items(inv)
        sha = next((v for k, v in fields.items()
                    if "SHA-256" in k and len(v) == 64), inv.get("sha256", ""))
        return {"kind": kind, "id": ref_id,
                "title": f"{inv['type']}: {inv['target']}",
                "ts": inv["created_at"], "actor": inv["created_by"],
                "case_id": inv["case_id"],
                "image_url": (f"/api/investigations/{ref_id}/thumb"
                              if inv["type"] == "image" else ""),
                "hashes": {"sha256": sha, "result": inv.get("sha256", "")},
                "metadata": fields,
                "text": geo_timeline.investigation_text(inv)}
    if kind in ("evidence", "web_evidence"):
        ev = get_evidence_or_404(ref_id)
        if not privacy.evidence_level(require_user(request), ev):
            raise HTTPException(403, "Δεν έχεις πρόσβαση σε αυτό το αποδεικτικό.")
        text_path = db.data_dir() / "evidence" / str(ref_id) / "text.txt"
        text = (text_path.read_text(encoding="utf-8", errors="replace")
                if text_path.exists() else ev.get("text_excerpt", ""))
        return {"kind": "evidence", "id": ref_id,
                "title": ev.get("title") or ev.get("final_url", ""),
                "ts": ev["captured_at"], "actor": ev["captured_by"],
                "case_id": ev["case_id"],
                "image_url": (f"/api/evidence/{ref_id}/files/screenshot.png"
                              if ev.get("has_screenshot") else ""),
                "hashes": {"html": ev.get("html_sha256", ""),
                           "screenshot": ev.get("screenshot_sha256", ""),
                           "text": ev.get("text_sha256", ""),
                           "manifest": ev.get("manifest_sha256", "")},
                "metadata": {"url": ev["url"], "final_url": ev["final_url"],
                             "status_code": ev.get("status_code"),
                             "content_type": ev.get("content_type", ""),
                             "size_bytes": ev.get("size_bytes", 0),
                             "note": ev.get("note", "")},
                "text": text[:20000]}
    raise HTTPException(400, "Είδος σύγκρισης: investigation ή evidence.")


# --- Side-by-side comparison, audit log ---
@app.post("/api/compare")
def compare_items(body: CompareIn, request: Request):
    user = require_user(request)
    a = _compare_side(body.a_kind, body.a_id, request)
    b = _compare_side(body.b_kind, body.b_id, request)
    db.audit(user["username"], "evidence_compared",
             case_id=a.get("case_id") or b.get("case_id"),
             details=f"{a['kind']}#{a['id']} vs {b['kind']}#{b['id']}")
    return {"a": a, "b": b,
            "diff": geo_timeline.text_diff(a["text"], b["text"]),
            "same_hash": bool(
                set(a["hashes"].values()) & set(b["hashes"].values())
                - {""})}


@app.get("/api/audit")
def audit_log(request: Request, case_id: int | None = None, limit: int = 200):
    user = require_user(request)
    if is_demo_user(user):
        return []
    if case_id is not None:
        get_case_for_user(user, case_id)
    limit = max(1, min(limit, 1000))
    with db.connect() as conn:
        if case_id is not None:
            rows = conn.execute(
                "SELECT * FROM audit_log WHERE case_id=? ORDER BY id DESC LIMIT ?",
                (case_id, limit)).fetchall()
        elif user.get("role") == "admin":
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        else:
            # Non-admins see only their own actions plus audit of cases
            # they can access — not global security events.
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT 2000"
            ).fetchall()
    return display_audit(
        filter_accessible(user, [dict(r) for r in rows])[:limit],
        request_lang(request))


# -------------------------------------------------------------------- report
@app.get("/api/cases/{case_id}/report")
def export_report(case_id: int, request: Request, format: str = "html",
                  lang: str | None = None, redacted: bool = False,
                  protection: str | None = None):
    """Case report/dossier. Protection standard/partial/strict; legacy
    redacted=true means strict; unknown protection is rejected."""
    mode, suffix = _export_mode(protection, redacted)
    lang = request_lang(request, lang)
    user = require_not_demo(request)
    case = get_case_for_user(user, case_id)
    investigations, notes, audit = case_investigations(case_id), case_notes(case_id), case_audit(case_id)
    evidence = evidence_for_report(case_id)
    fmt = format.lower()
    if fmt not in ("html", "pdf", "json", "txt", "dossier"):
        raise HTTPException(400, "Μορφή αναφοράς: html, pdf, json, txt ή dossier.")
    with _export_audit(
            user["username"],
            "dossier_exported" if fmt == "dossier" else "report_exported",
            fmt, mode, case_id=case_id):
        return _case_report_response(
            case_id, request, user, case, fmt, lang, mode, suffix, redacted,
            investigations, notes, audit, evidence)


# --- Report and ZIP export ---
def _case_report_response(case_id, request, user, case, fmt, lang, mode,
                          suffix, redacted, investigations, notes, audit,
                          evidence) -> Response:
    filename = f"case-{case_id}-{'dossier' if fmt == 'dossier' else 'report'}{suffix}.{'html' if fmt == 'dossier' else fmt}"
    demo = bool(case.get("is_demo"))
    if fmt == "dossier":
        graph = case_graph(case_id, request)
        with db.connect() as conn:
            watch = [dict(r) for r in conn.execute(
                "SELECT * FROM watch_checks WHERE case_id=? ORDER BY id",
                (case_id,)).fetchall()]
        return HTMLResponse(
            _guard_export(lambda: reports.dossier_html(
                case, investigations, notes, audit, evidence, lang=lang,
                protection=mode, redacted=redacted, demo=demo,
                integrity=case_integrity(case_id),
                checklist=case_checklist(case_id), watch_checks=watch,
                entities=graph["nodes"],
                correlations=correlation.find_correlations(
                    case_id, all_investigations(user)),
                manual_links=graph["links"], central=graph["central"],
                map_points=geo_timeline.all_points(
                    case_id, i18n.display_investigations(investigations, lang)),
                timeline_events=geo_timeline.manual_events(case_id))),
            headers={"Content-Disposition": f'attachment; filename="{filename}"'})
    if fmt == "html":
        return HTMLResponse(_guard_export(lambda: reports.report_html(
            case, investigations, notes, audit, evidence, lang=lang,
            protection=mode, redacted=redacted, demo=demo)),
            headers={"Content-Disposition": f'inline; filename="{filename}"'})
    if fmt == "txt":
        return PlainTextResponse(_guard_export(lambda: reports.report_txt(
            case, investigations, notes, audit, evidence, lang=lang,
            protection=mode, redacted=redacted, demo=demo)),
            headers={"Content-Disposition": f'attachment; filename="{filename}"'})
    if fmt == "json":
        return Response(_guard_export(lambda: reports.report_json(
            case, investigations, notes, audit, evidence, lang=lang,
            protection=mode, redacted=redacted, demo=demo)),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'})
    return Response(_guard_export(lambda: reports.report_pdf(
        case, investigations, notes, audit, evidence, lang=lang,
        protection=mode, redacted=redacted, demo=demo)),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'})


def evidence_for_report(case_id: int) -> list[dict]:
    evidence = case_evidence(case_id)
    for ev in evidence:
        shot = db.data_dir() / "evidence" / str(ev["id"]) / "screenshot.png"
        ev["_screenshot_path"] = str(shot) if ev["has_screenshot"] and shot.exists() else ""
    return evidence


@app.get("/api/cases/{case_id}/export.zip")
def export_case_zip(case_id: int, request: Request, lang: str | None = None,
                    redacted: bool = False,
                    protection: str | None = None):
    """Case ZIP. Strict (incl. legacy redacted=true): masked dossier +
    manifest only. Partial: masked reports, no evidence files.
    Standard: full package with evidence/map/timeline."""
    mode, suffix = _export_mode(protection, redacted)
    user = require_not_demo(request)
    lang = request_lang(request, lang)
    case = get_case_for_user(user, case_id)
    demo = bool(case.get("is_demo"))
    with _export_audit(user["username"], "case_exported_zip", "zip", mode,
                       case_id=case_id) as entry:
        entry["details"] = (
            (f"εξαγωγή ZIP υπόθεσης: {case['title']}"
             if mode == "standard" else "εξαγωγή ZIP υπόθεσης")
            + f" protection={mode}")
        return _case_zip_response(
            case_id, request, user, case, lang, mode, suffix, redacted, demo)


# Builds the case ZIP package. "strict" contains only the masked dossier and
# manifest; raw evidence files and map/timeline data go in "standard" only.
def _case_zip_response(case_id, request, user, case, lang, mode, suffix,
                       redacted, demo) -> Response:
    investigations, notes, audit = case_investigations(case_id), case_notes(case_id), case_audit(case_id)
    evidence = evidence_for_report(case_id)
    graph = case_graph(case_id, request)
    with db.connect() as conn:
        watch_rows = [dict(r) for r in conn.execute(
            "SELECT * FROM watch_checks WHERE case_id=? ORDER BY id",
            (case_id,)).fetchall()]
    dossier = _guard_export(lambda: reports.dossier_html(
        case, investigations, notes, audit, evidence, lang=lang,
        protection=mode, redacted=redacted, demo=demo, integrity=case_integrity(case_id),
        checklist=case_checklist(case_id), watch_checks=watch_rows,
        entities=graph["nodes"],
        correlations=correlation.find_correlations(
            case_id, all_investigations(user)),
        manual_links=graph["links"], central=graph["central"],
        map_points=geo_timeline.all_points(
            case_id, i18n.display_investigations(investigations, lang)),
        timeline_events=geo_timeline.manual_events(case_id)))
    if mode == "strict":
        # A strict package must not leak unredacted reports/evidence:
        # only the masked dossier + manifest leave the system.
        files: dict[str, bytes] = {"dossier.html": dossier.encode()}
        evidence = []
    else:
        files = {
            "dossier.html": dossier.encode(),
            "report.html": _guard_export(lambda: reports.report_html(
                case, investigations, notes, audit, evidence, lang=lang,
                protection=mode, redacted=redacted, demo=demo)).encode(),
            "report.txt": _guard_export(lambda: reports.report_txt(
                case, investigations, notes, audit, evidence, lang=lang,
                protection=mode, redacted=redacted, demo=demo)).encode(),
            "report.json": _guard_export(lambda: reports.report_json(
                case, investigations, notes, audit, evidence, lang=lang,
                protection=mode, redacted=redacted, demo=demo)).encode(),
        }
        try:
            files["report.pdf"] = reports.report_pdf(
                case, investigations, notes, audit, evidence, lang=lang,
                protection=mode, redacted=redacted, demo=demo)
        except redaction.RedactionValidationError as exc:
            raise _export_blocked(exc)
        except Exception as e:  # e.g. missing font — ZIP must still succeed
            files["report-pdf-error.txt"] = i18n.translate_text(
                f"Η δημιουργία PDF απέτυχε: {e}", lang).encode()
    if mode == "standard":
        _points = geo_timeline.all_points(case_id, investigations)
        files["map-points.geojson"] = json.dumps(
            geo_timeline.points_geojson(_points),
            ensure_ascii=False, indent=2).encode()
        files["map-points.csv"] = geo_timeline.points_csv(_points).encode()
        files["timeline.csv"] = geo_timeline.events_csv(
            case_timeline(case_id, request)).encode()
    for ev in evidence if mode == "standard" else []:
        folder = db.data_dir() / "evidence" / str(ev["id"])
        for name in ("page.html", "screenshot.png", "text.txt", "metadata.json"):
            path = folder / name
            if path.exists():
                files[f"evidence/{ev['id']}/{name}"] = path.read_bytes()
    generated_at = db.utcnow()
    manifest = {
        "case": i18n.add_english_fields(case, lang),
        "lang": lang,
        "protection": mode,
        "redacted": mode != "standard",
        "demo": demo,
        "app_version": VERSION,
        "case_created_at_utc": reports.format_utc(case.get("created_at")),
        "exported_at_utc": reports.format_utc(generated_at),
        "exported_at_iso": generated_at,
        "exported_by": user["username"],
        "redaction": {
            "protection": mode,
            "screenshots_excluded": mode != "standard",
            "evidence_files_excluded": mode != "standard",
            "validation": "passed" if mode != "standard" else "n/a",
            "note": "Legacy redacted=true is treated as protection=strict.",
        },
        "investigations": len(investigations),
        "web_evidence": [
            {k: ev.get(k) for k in ("id", "url", "final_url", "title", "status_code",
                                     "captured_at", "captured_by", "html_sha256",
                                     "screenshot_sha256", "text_sha256", "manifest_sha256")}
            for ev in evidence
        ],
        "audit_summary": {
            "entries": len(audit),
            "actions": sorted({a["action"] for a in audit}),
            "audit_log": [i18n.add_english_fields(a, lang) for a in audit],
        },
        "files": [
            {"path": path, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
            for path, data in sorted(files.items())
        ],
        "note": i18n.translate_text(
            "Το manifest.json δεν περιλαμβάνει τον εαυτό του στη λίστα files.", lang),
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, data in sorted(files.items()):
            zf.writestr(path, data)
        if mode != "standard":
            _redactor = redaction.Redactor(
                mode, known_usernames={user["username"]})
            for _value in (case, investigations, notes, audit, evidence):
                _redactor.collect_context(_value)
            manifest = _redactor.redact_structure(manifest)
            _guard_export(lambda: _redactor.validate(manifest))
        manifest_text = json.dumps(manifest, ensure_ascii=False, indent=2)
        zf.writestr("manifest.json", manifest_text)
    return Response(buf.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition":
                             f'attachment; filename="case-{case_id}-export{suffix}.zip"'})


# --------------------------------------------------------------------- image
def _gps_decimal(values, ref) -> float | None:
    try:
        d, m, s = (float(v) for v in values)
        decimal = d + m / 60 + s / 3600
        return -decimal if ref in ("S", "W") else decimal
    except Exception:
        return None


# --- Image and file analysis ---
# Stores the upload (except for demo), hashes it and extracts EXIF/GPS.
@app.post("/api/image")
async def image_metadata(request: Request, file: UploadFile = File(...),
                         case_id: int | None = Form(default=None),
                         lang: str = Form(default="el")):
    lang = request_lang(request, lang)
    user = require_write(request)
    rate_check(f"img:{user['username']}")
    demo = is_demo_user(user)
    if case_id is not None and not demo:
        get_case_for_user(user, case_id, write=True)
    data = await file.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        raise HTTPException(413, "Το αρχείο ξεπερνά τα 15 MB.")
    try:
        image = Image.open(io.BytesIO(data))
        image.verify()
        image = Image.open(io.BytesIO(data))
    except Exception:
        raise HTTPException(400, "Το αρχείο δεν είναι έγκυρη εικόνα (JPEG/PNG/TIFF/WebP).")
    if image.format not in ("JPEG", "PNG", "TIFF", "WEBP", "GIF", "BMP"):
        raise HTTPException(400, f"Μη υποστηριζόμενη μορφή εικόνας: {image.format}")
    file_hash = hashlib.sha256(data).hexdigest()
    safe_name = f"{file_hash[:16]}-{re.sub(r'[^A-Za-z0-9._-]', '_', file.filename or 'image')}"[:120]
    if not demo:
        (db.data_dir() / "uploads" / safe_name).write_bytes(data)

    items = [
        {"label": "Όνομα αρχείου", "value": file.filename or "—"},
        {"label": "Μορφή / διαστάσεις", "value": f"{image.format} · {image.width}×{image.height} px · {image.mode}"},
        {"label": "Μέγεθος", "value": f"{len(data)} bytes"},
        {"label": "SHA-256 αρχείου", "value": file_hash},
        {"label": "SHA-1 αρχείου", "value": hashlib.sha1(data).hexdigest()},
        {"label": "MD5 αρχείου", "value": hashlib.md5(data).hexdigest()},
    ]
    exif_items, gps = [], None
    try:
        exif = image.getexif()
        for tag_id, value in exif.items():
            tag = TAGS.get(tag_id, str(tag_id))
            if tag == "GPSInfo":
                continue
            text = str(value).strip()
            if text and len(text) < 300:
                exif_items.append({"label": tag, "value": text})
        gps_ifd = exif.get_ifd(0x8825) if hasattr(exif, "get_ifd") else {}
        if gps_ifd:
            gps_data = {GPSTAGS.get(k, k): v for k, v in gps_ifd.items()}
            lat = _gps_decimal(gps_data.get("GPSLatitude", []), gps_data.get("GPSLatitudeRef"))
            lon = _gps_decimal(gps_data.get("GPSLongitude", []), gps_data.get("GPSLongitudeRef"))
            if lat is not None and lon is not None:
                gps = (lat, lon)
                exif_items.append({
                    "label": "GPS συντεταγμένες (EXIF)", "value": f"{lat:.6f}, {lon:.6f}",
                    "url": f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=15/{lat}/{lon}",
                })
    except Exception:
        pass
    if not exif_items:
        exif_items = [{"label": "EXIF", "value": "Δεν βρέθηκαν μεταδεδομένα EXIF (συχνό σε εικόνες από social media/messaging)."}]
    result = {
        "target": file.filename or safe_name, "type": "image",
        "summary": f"{image.format} {image.width}×{image.height}" + (f" · GPS {gps[0]:.5f},{gps[1]:.5f}" if gps else " · χωρίς GPS"),
        "sections": [
            {"title": "Αρχείο εικόνας", "items": items, "links": []},
            {"title": "Μεταδεδομένα EXIF", "items": exif_items, "links": [
                {"label": "Google Lens (χειροκίνητα)", "url": "https://lens.google.com/"},
                {"label": "TinEye (χειροκίνητα)", "url": "https://tineye.com/"},
                {"label": "Yandex Images (χειροκίνητα)", "url": "https://yandex.com/images/"},
                {"label": "Bing Visual Search (χειροκίνητα)", "url": "https://www.bing.com/images/searchbyimage/upload"},
            ]},
        ],
        "reverse_photo": {
            "engines": [
                {"name": "Google Lens", "url": "https://lens.google.com/"},
                {"name": "Yandex Images", "url": "https://yandex.com/images/"},
                {"name": "TinEye", "url": "https://tineye.com/"},
                {"name": "Bing Visual Search",
                 "url": "https://www.bing.com/images/searchbyimage/upload"},
            ],
            "steps": [
                "Ανέβασε την ίδια φωτογραφία (ή τοπικό crop περιοχής) σε κάθε μηχανή χειροκίνητα.",
                "Σύγκρινε ακριβείς/παρόμοιες εικόνες, πλαίσιο, φόντο, ρούχα, πινακίδες/σήματα — όχι πρόσωπο.",
                "Καταχώρησε πιθανό social URL/username ως υποψήφιο (possible), ποτέ ως ταυτοποίηση.",
                "Τρέξε pivot username/social έλεγχο και επιβεβαίωσε ανθρώπινα με ανεξάρτητα στοιχεία.",
            ],
            "caveat": ("Καμία αναγνώριση προσώπου/ταυτοποίηση από την "
                       "εφαρμογή· κάθε υποψήφιος είναι πιθανός μόνο και "
                       "θέλει ανθρώπινη επιβεβαίωση."),
            "demo_ephemeral": demo,
        },
        "caveats": [
            "Καμία αναγνώριση προσώπου/ταυτοποίηση· reverse photo υποψήφιοι είναι πιθανοί μόνο, με ανθρώπινη επιβεβαίωση.",
            "Τα EXIF μπορούν να έχουν αλλοιωθεί ή αφαιρεθεί· αντιμετωπίζονται ως ένδειξη, όχι απόδειξη.",
            ("DEMO εφήμερο: το αρχείο δεν αποθηκεύτηκε στον server."
             if demo else
             "Το αρχείο αποθηκεύτηκε στον server (data/uploads) με το hash του για chain of custody."),
        ],
        "sources": ["Μεταδεδομένα αρχείου (EXIF)"],
        "entities": [{"type": "image", "value": file_hash[:16]}],
    }
    _variants = i18n.result_variants(result)
    import copy as _copy
    result = _copy.deepcopy(_variants[lang if lang in _variants else "el"])
    result["result_i18n"] = _variants
    if demo:
        db.audit(user["username"], "demo_investigation", details="type=image")
        return ephemeral_investigation(result, user)
    inv = store_investigation(result, case_id, "ανεπιβεβαίωτο", user["username"])
    db.audit(user["username"], "image_uploaded", case_id=case_id,
             investigation_id=inv["id"], details=f"{file.filename} · sha256 {file_hash[:16]}…")
    return inv


@app.post("/api/file")
async def file_metadata(request: Request, file: UploadFile = File(...),
                        case_id: int | None = Form(default=None),
                        lang: str = Form(default="el")):
    """Any evidence file: hashes + stored copy; images get EXIF via /api/image."""
    lang = request_lang(request, lang)
    user = require_write(request)
    rate_check(f"img:{user['username']}")
    demo = is_demo_user(user)
    if case_id is not None and not demo:
        get_case_for_user(user, case_id, write=True)
    data = await file.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        raise HTTPException(413, "Το αρχείο ξεπερνά τα 15 MB.")
    sha256 = hashlib.sha256(data).hexdigest()
    md5 = hashlib.md5(data).hexdigest()
    sha1 = hashlib.sha1(data).hexdigest()
    safe_name = f"{sha256[:16]}-{re.sub(r'[^A-Za-z0-9._-]', '_', file.filename or 'file')}"[:120]
    if not demo:
        (db.data_dir() / "uploads" / safe_name).write_bytes(data)
    is_image = False
    try:
        with Image.open(io.BytesIO(data)) as img:
            is_image = img.format in ("JPEG", "PNG", "TIFF", "WEBP", "GIF", "BMP")
    except Exception:
        is_image = False
    result = {
        "target": file.filename or safe_name, "type": "file",
        "summary": f"Αρχείο {len(data)} bytes · SHA-256 {sha256[:16]}…",
        "sections": [
            {"title": "Αρχείο αποδεικτικού υλικού", "items": [
                {"label": "Όνομα αρχείου", "value": file.filename or "—"},
                {"label": "Μέγεθος", "value": f"{len(data)} bytes"},
                {"label": "SHA-256 αρχείου", "value": sha256},
                {"label": "SHA-1 αρχείου", "value": sha1},
                {"label": "MD5 αρχείου", "value": md5},
            ], "links": [
                {"label": "VirusTotal — αναζήτηση hash (χειροκίνητα)",
                 "url": f"https://www.virustotal.com/gui/file/{sha256}"},
            ] + ([{"label": "Google Lens (χειροκίνητα)", "url": "https://lens.google.com/"},
                  {"label": "TinEye (χειροκίνητα)", "url": "https://tineye.com/"},
                  {"label": "Yandex Images (χειροκίνητα)",
                   "url": "https://yandex.com/images/"}] if is_image else [])},
        ],
        "caveats": [
            ("DEMO εφήμερο: το αρχείο δεν αποθηκεύτηκε στον server· "
             "η ταύτιση hash αποδεικνύει ταυτόσημο περιεχόμενο, όχι προέλευση."
             if demo else
             "Το αρχείο αποθηκεύτηκε με το hash του για chain of custody· "
             "η ταύτιση hash αποδεικνύει ταυτόσημο περιεχόμενο, όχι προέλευση."),
        ],
        "sources": ["Μεταδεδομένα αρχείου (hashes)"],
        "entities": [{"type": "hash", "value": sha256}],
        "source_status": [{"name": "Μεταδεδομένα αρχείου (hashes)",
                           "status": "local"}],
        "next_steps": [{"label": "Ταύτιση hash",
                        "detail": "Αναζήτησε το SHA-256 σε αποθηκευμένο υλικό και δημόσιες βάσεις.",
                        "priority": 1}],
    }
    _variants = i18n.result_variants(result)
    import copy as _copy
    result = _copy.deepcopy(_variants[lang if lang in _variants else "el"])
    result["result_i18n"] = _variants
    if demo:
        db.audit(user["username"], "demo_investigation", details="type=file")
        inv = ephemeral_investigation(result, user)
        inv["hash_matches"] = []
        return inv
    inv = store_investigation(result, case_id, "ανεπιβεβαίωτο",
                              user["username"], make_pivots=False)
    inv["hash_matches"] = hash_matches(sha256, exclude_id=inv["id"], actor=user["username"])
    db.audit(user["username"], "file_uploaded", case_id=case_id,
             investigation_id=inv["id"],
             details=f"{file.filename} · sha256 {sha256[:16]}…")
    return inv


# ---------------------------------------------------------------------- bulk
@app.post("/api/bulk")
async def bulk_import(body: BulkIn, request: Request):
    user = require_write(request)
    lang = request_lang(request, body.lang)
    demo = is_demo_user(user)
    if body.case_id is not None and not demo:
        get_case_for_user(user, body.case_id, write=True)
    rows = []
    for raw_line in body.text.splitlines():
        line = raw_line.strip()
        if not line or line.lower().startswith(("target", "στόχος")):
            continue
        parts = next(csv.reader(io.StringIO(line)))
        # Optional trailing ",type" column; URLs may contain commas, so only
        # treat the last field as a type when it really is one.
        type_ = None
        if len(parts) > 1 and parts[-1].strip().lower() in lookups.TYPES:
            type_ = parts[-1].strip().lower()
            parts = parts[:-1]
        target = ",".join(parts).strip()
        if target:
            rows.append((target, type_))
    if not rows:
        raise HTTPException(400, "Δεν βρέθηκαν στόχοι. Ένας στόχος ανά γραμμή, προαιρετικά «στόχος,τύπος».")
    if len(rows) > 50:
        raise HTTPException(400, "Μέγιστο 50 στόχοι ανά μαζική εισαγωγή.")
    rate_check(f"bulk:{user['username']}", cost=len(rows))
    results = []
    seen_keys = set()
    for target, type_ in rows:
        dup_type = type_ if type_ in lookups.TYPES else lookups.detect_type(target)
        key = (dup_type, entities.normalize_target(dup_type, target))
        if key in seen_keys:
            results.append({"target": target, "ok": True, "duplicate": True,
                            "type": dup_type,
                            "summary": i18n.translate_text(
                                "Διπλή εγγραφή στην ίδια εισαγωγή — παραλείφθηκε", lang)})
            continue
        seen_keys.add(key)
        existing = None if demo else _find_duplicate(
            user, body.case_id, dup_type, key[1])
        if existing is not None:
            results.append({"target": target, "ok": True, "duplicate": True,
                            "type": dup_type,
                            "investigation_id": existing["id"],
                            "summary": i18n.translate_text(
                                "Ήδη ερευνημένο στην υπόθεση — παραλείφθηκε", lang)})
            continue
        try:
            result = await lookups.investigate(target, type_, lang=lang,
                                              profile=body.profile, username=user["username"])
            scan = result.get("scan") or {}
            if demo:
                results.append({"target": target, "ok": True,
                                "investigation_id": None, "ephemeral": True,
                                "type": result["type"],
                                "summary": result.get("summary", ""),
                                "profile": scan.get("profile"),
                                "modules_used": [m["id"] for m in scan.get("modules_used", [])],
                                "modules_skipped": scan.get("modules_skipped", []),
                                "seen_before": []})
                continue
            inv = store_investigation(result, body.case_id, "ανεπιβεβαίωτο", user["username"])
            results.append({"target": target, "ok": True, "investigation_id": inv["id"],
                            "type": inv["type"], "summary": result.get("summary", ""),
                            "profile": scan.get("profile"),
                            "modules_used": [m["id"] for m in scan.get("modules_used", [])],
                            "modules_skipped": scan.get("modules_skipped", []),
                            "seen_before": inv.get("seen_before", [])})
        except Exception as e:
            results.append({"target": target, "ok": False,
                            "error": i18n.translate_text(str(e), lang)})
        await asyncio.sleep(0.2)  # be polite to public sources
    db.audit(user["username"],
             "demo_investigation" if demo else "bulk_import",
             case_id=None if demo else body.case_id,
             details=(f"type=bulk count={len(results)}" if demo else
                      f"{sum(1 for r in results if r['ok'])}/{len(results)} επιτυχείς"))
    return {"total": len(results),
            "succeeded": sum(1 for r in results if r["ok"] and not r.get("duplicate")),
            "duplicates": sum(1 for r in results if r.get("duplicate")),
            "profile": modules.normalize_profile(body.profile),
            "results": results}


# ------------------------------------------------------------- web evidence
EVIDENCE_FILES = {
    "page.html": "text/html; charset=utf-8",
    "screenshot.png": "image/png",
    "text.txt": "text/plain; charset=utf-8",
    "metadata.json": "application/json",
}


# --- Web evidence capture ---
async def run_capture(url: str, case_id, note: str, actor: str,
                      lang: str = "el", profile: str = "full",
                      ephemeral: bool = False) -> dict:
    lang = i18n.normalize_lang(lang)
    ctx = modules.begin_scan(profile, "url", username=actor)
    if not modules.allowed("capture"):
        reason = ctx.skipped.get("capture", "disabled")
        raise HTTPException(403, i18n.translate_text(
            "Η καταγραφή URL παραλείφθηκε: "
            + ("παθητικό προφίλ (καμία απευθείας επαφή με τον στόχο)"
               if reason == "profile_passive"
               else "module απενεργοποιημένο από διαχειριστή"), lang))
    try:
        payload = await capture.fetch_url(url)
    except capture.CaptureError as e:
        raise HTTPException(400, str(e))
    if ephemeral:
        png, shot_status = None, "DEMO εφήμερο: χωρίς αποθηκευμένο screenshot"
    else:
        png, shot_status = await capture.screenshot_url(payload["final_url"])
    shot_status = i18n.translate_text(shot_status, lang)
    captured_at = db.utcnow()
    html_sha = capture.sha256_hex(payload["html_bytes"])
    text_bytes = payload["text"].encode()
    text_sha = capture.sha256_hex(text_bytes)
    shot_sha = capture.sha256_hex(png) if png else ""
    manifest_core = {
        "url": payload["requested_url"], "final_url": payload["final_url"],
        "title": payload["title"], "status_code": payload["status_code"],
        "content_type": payload["content_type"], "headers": payload["headers"],
        "redirect_chain": payload["redirect_chain"], "note": note,
        "captured_at": captured_at, "captured_by": actor,
        "html_sha256": html_sha, "screenshot_sha256": shot_sha,
        "text_sha256": text_sha, "screenshot_status": shot_status,
        "size_bytes": len(payload["html_bytes"]), "lang": lang,
    }
    manifest_sha = db.canonical_hash(manifest_core)
    if ephemeral:
        db.audit(actor, "demo_investigation", details="type=url_capture")
        candidates = entities.extract_entities(
            "\n".join([payload["title"], payload["text"],
                        "\n".join(payload["links"]), payload["final_url"]]),
            exclude={("url", entities.normalize_target(
                "url", payload["final_url"]))})
        return {
            "id": None, "ephemeral": True, "demo_ephemeral": True,
            "case_id": None, "url": payload["requested_url"],
            "final_url": payload["final_url"], "title": payload["title"],
            "status_code": payload["status_code"],
            "content_type": payload["content_type"],
            "headers": payload["headers"],
            "redirect_chain": payload["redirect_chain"], "note": note,
            "text_excerpt": payload["text"][:4000],
            "html_sha256": html_sha, "screenshot_sha256": "",
            "text_sha256": text_sha, "manifest_sha256": manifest_sha,
            "screenshot_status": shot_status,
            "size_bytes": len(payload["html_bytes"]),
            "captured_by": actor, "captured_at": captured_at,
            "has_screenshot": False,
            "pivots": [{"type": c["type"], "value": c["value"],
                        "ephemeral": True, "status": "pending",
                        "source_entity": "url:ephemeral"}
                       for c in candidates],
        }
    with db.connect() as conn:
        cur = conn.execute(
            """INSERT INTO web_evidence
               (case_id, url, final_url, title, status_code, content_type, headers_json,
                redirect_chain_json, note, text_excerpt, html_sha256, screenshot_sha256,
                text_sha256, manifest_sha256, screenshot_status, size_bytes,
                captured_by, captured_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (case_id, payload["requested_url"], payload["final_url"], payload["title"],
             payload["status_code"], payload["content_type"],
             json.dumps(payload["headers"], ensure_ascii=False),
             json.dumps(payload["redirect_chain"], ensure_ascii=False), note,
             payload["text"][:4000], html_sha, shot_sha, text_sha, manifest_sha,
             shot_status, len(payload["html_bytes"]), actor, captured_at),
        )
        evidence_id = cur.lastrowid
    folder = db.evidence_dir(evidence_id)
    (folder / "page.html").write_bytes(payload["html_bytes"])
    (folder / "text.txt").write_bytes(text_bytes)
    if png:
        (folder / "screenshot.png").write_bytes(png)
    metadata = {**manifest_core, "evidence_id": evidence_id, "case_id": case_id,
                "manifest_sha256": manifest_sha,
                "files": {"page.html": html_sha, "text.txt": text_sha,
                          **({"screenshot.png": shot_sha} if png else {})}}
    (folder / "metadata.json").write_text(
        json.dumps(metadata, ensure_ascii=False, indent=2), encoding="utf-8")
    db.audit(actor, "web_captured", case_id=case_id,
             details=f"#{evidence_id} {payload['final_url']} · HTTP {payload['status_code']}"
                     f" · manifest {manifest_sha[:16]}…"
                     + ("" if png else " · χωρίς screenshot"))
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM web_evidence WHERE id=?", (evidence_id,)).fetchone()
    evidence = db.evidence_to_dict(row)
    extract_source = "\n".join([payload["title"], payload["text"],
                                "\n".join(payload["links"]), payload["final_url"]])
    candidates = entities.extract_entities(
        extract_source,
        exclude={("url", entities.normalize_target("url", payload["final_url"]))})
    evidence["pivots"] = create_pivots(
        candidates, case_id, actor, source_evidence_id=evidence_id,
        source_entity=f"url:{entities.normalize_target('url', payload['final_url'])}")
    return evidence


@app.post("/api/capture")
async def capture_url(body: CaptureIn, request: Request):
    user = require_not_demo(request)
    require_write(request)
    rate_check(f"capture:{user['username']}:{request.client.host if request.client else '?'}", cost=2)
    if body.case_id is not None:
        get_case_for_user(user, body.case_id, write=True)
    return await run_capture(body.url, body.case_id,
                             body.note.strip(), user["username"],
                             lang=request_lang(request, body.lang),
                             profile=body.profile)


@app.post("/api/cases/{case_id}/capture")
async def capture_url_in_case(case_id: int, body: CaptureIn, request: Request):
    user = require_not_demo(request)
    require_write(request)
    rate_check(f"capture:{user['username']}:{request.client.host if request.client else '?'}", cost=2)
    get_case_for_user(user, case_id, write=True)
    return await run_capture(body.url, case_id, body.note.strip(),
                             user["username"], lang=request_lang(request, body.lang),
                             profile=body.profile)


@app.get("/api/evidence")
def list_evidence(request: Request, case_id: int | None = None, limit: int = 100):
    user = require_user(request)
    if is_demo_user(user):
        return []
    if case_id is not None:
        get_case_for_user(user, case_id)
    limit = max(1, min(limit, 500))
    with db.connect() as conn:
        if case_id is not None:
            rows = conn.execute(
                "SELECT * FROM web_evidence WHERE case_id=? ORDER BY id DESC LIMIT ?",
                (case_id, limit)).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM web_evidence ORDER BY id DESC LIMIT 1000").fetchall()
    return filter_accessible(
        user, [db.evidence_to_dict(r) for r in rows])[:limit]


# The get_*_or_404 helpers only check existence, not permissions.
def get_evidence_or_404(evidence_id: int) -> dict:
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM web_evidence WHERE id=?", (evidence_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Το αποδεικτικό υλικό δεν βρέθηκε.")
    return db.evidence_to_dict(row)


@app.get("/api/evidence/{evidence_id}")
def evidence_detail(evidence_id: int, request: Request):
    user = require_user(request)
    evidence = get_evidence_or_404(evidence_id)
    if not privacy.evidence_level(user, evidence):
        raise HTTPException(403, "Δεν έχεις πρόσβαση σε αυτό το αποδεικτικό.")
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT * FROM pivots WHERE source_evidence_id=? ORDER BY id",
            (evidence_id,)).fetchall()
    evidence["pivots"] = [dict(r) for r in rows]
    return evidence


@app.get("/api/evidence/{evidence_id}/files/{filename}")
def evidence_file(evidence_id: int, filename: str, request: Request):
    user = require_user(request)
    evidence = get_evidence_or_404(evidence_id)
    if not privacy.evidence_level(user, evidence):
        raise HTTPException(403, "Δεν έχεις πρόσβαση σε αυτό το αποδεικτικό.")
    if filename not in EVIDENCE_FILES:
        raise HTTPException(404, "Το αρχείο δεν βρέθηκε.")
    path = db.data_dir() / "evidence" / str(evidence_id) / filename
    if not path.exists():
        raise HTTPException(404, "Το αρχείο δεν υπάρχει στον δίσκο.")
    db.audit(user["username"], "evidence_downloaded", case_id=evidence["case_id"],
             details=f"#{evidence_id} {filename}")
    disposition = "inline" if filename == "screenshot.png" else "attachment"
    return FileResponse(path, media_type=EVIDENCE_FILES[filename],
                        headers={"Content-Disposition":
                                 f'{disposition}; filename="evidence-{evidence_id}-{filename}"',
                                 "Content-Security-Policy": "sandbox",
                                 "X-Content-Type-Options": "nosniff"})


@app.post("/api/evidence/{evidence_id}/verify")
def verify_web_evidence(evidence_id: int, request: Request):
    user = require_user(request)
    evidence = get_evidence_or_404(evidence_id)
    if not privacy.evidence_level(user, evidence):
        raise HTTPException(403, "Δεν έχεις πρόσβαση σε αυτό το αποδεικτικό.")
    folder = db.data_dir() / "evidence" / str(evidence_id)
    checks = {}
    for name, stored in (("page.html", evidence["html_sha256"]),
                         ("text.txt", evidence["text_sha256"]),
                         ("screenshot.png", evidence["screenshot_sha256"])):
        path = folder / name
        if not stored:
            checks[name] = {"stored_sha256": "", "recomputed_sha256": "",
                            "match": None, "status": "δεν καταγράφηκε"}
        elif not path.exists():
            checks[name] = {"stored_sha256": stored, "recomputed_sha256": "",
                            "match": False, "status": "λείπει από τον δίσκο"}
        else:
            recomputed = capture.sha256_hex(path.read_bytes())
            checks[name] = {"stored_sha256": stored, "recomputed_sha256": recomputed,
                            "match": recomputed == stored,
                            "status": "ok" if recomputed == stored else "MISMATCH"}
    manifest_core = {
        "url": evidence["url"], "final_url": evidence["final_url"],
        "title": evidence["title"], "status_code": evidence["status_code"],
        "content_type": evidence["content_type"], "headers": evidence["headers"],
        "redirect_chain": evidence["redirect_chain"], "note": evidence["note"],
        "captured_at": evidence["captured_at"], "captured_by": evidence["captured_by"],
        "html_sha256": evidence["html_sha256"],
        "screenshot_sha256": evidence["screenshot_sha256"],
        "text_sha256": evidence["text_sha256"],
        "screenshot_status": evidence["screenshot_status"],
        "size_bytes": evidence["size_bytes"],
    }
    manifest_recomputed = db.canonical_hash(manifest_core)
    manifest_match = manifest_recomputed == evidence["manifest_sha256"]
    all_match = manifest_match and all(
        c["match"] in (True, None) for c in checks.values())
    db.audit(user["username"], "web_evidence_verified", case_id=evidence["case_id"],
             details=f"#{evidence_id} " + ("hashes OK" if all_match else "HASH MISMATCH"))
    return {"id": evidence_id, "files": checks, "manifest_match": manifest_match,
            "stored_manifest_sha256": evidence["manifest_sha256"],
            "recomputed_manifest_sha256": manifest_recomputed, "match": all_match}


# ------------------------------------------------------------------- pivots
@app.get("/api/pivots")
def list_pivots(request: Request, case_id: int | None = None,
                status: str | None = None, all_cases: bool = False):
    user = require_user(request)
    if is_demo_user(user):
        return []
    if case_id is not None:
        get_case_for_user(user, case_id)
    if all_cases:
        with db.connect() as conn:
            query = "SELECT * FROM pivots"
            params: list = []
            if status:
                query += " WHERE status=?"
                params.append(status)
            rows = conn.execute(query + " ORDER BY id DESC LIMIT 1000", params).fetchall()
        visible = filter_accessible(user, [dict(r) for r in rows])[:300]
    else:
        visible = filter_accessible(user, case_pivots(case_id, status=status))
    return _with_ranking(visible, user["username"], request_lang(request))


def _with_ranking(pivots: list[dict], actor: str, lang: str) -> list[dict]:
    """The same list, pending pivots carrying their score and its reason."""
    ranked = {p["id"]: p for p in _ranked_pivots(
        [p for p in pivots if p["status"] == "pending"], actor)}
    return [{**p, "score": ranked[p["id"]]["score"],
             "why": i18n.translate_text(ranked[p["id"]]["why"], lang)}
            if p["id"] in ranked else p for p in pivots]


def get_pivot_or_404(pivot_id: int) -> dict:
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM pivots WHERE id=?", (pivot_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Η πρόταση pivot δεν βρέθηκε.")
    return dict(row)


# --- Pivot suggestions ---
@app.post("/api/pivots/{pivot_id}/investigate")
async def investigate_pivot(pivot_id: int, request: Request,
                            body: PivotInvestigateIn | None = None):
    user = require_write(request)
    rate_check(f"inv:{user['username']}:{request.client.host if request.client else '?'}")
    pivot = get_pivot_or_404(pivot_id)
    if privacy.pivot_level(user, pivot) != "editor":
        raise HTTPException(403, "Δεν έχεις πρόσβαση σε αυτό το pivot.")
    if pivot["status"] == "investigated" and pivot["investigated_investigation_id"]:
        raise HTTPException(409, "Αυτό το pivot έχει ήδη ερευνηθεί.")
    profile = body.profile if body else "full"
    if pivot["type"] == "url" and modules.normalize_profile(profile) != "passive":
        evidence = await run_capture(
            pivot["value"], pivot["case_id"],
            i18n.translate_text(f"Pivot από {pivot['source_entity']}",
                                request_lang(request, body.lang if body else None)),
            user["username"],
            lang=request_lang(request, body.lang if body else None),
            profile=profile)
        investigation_id = None
        result_payload = {"evidence": evidence}
    else:
        try:
            inv, _result = await _investigate_stored_pivot(
                pivot, user, request_lang(request, body.lang if body else None),
                profile)
        except lookups.LookupError_ as e:
            raise HTTPException(400, str(e))
        investigation_id = inv["id"]
        result_payload = {"investigation": inv}
    with db.connect() as conn:
        conn.execute(
            """UPDATE pivots SET status='investigated', investigated_investigation_id=?,
               updated_at=? WHERE id=?""",
            (investigation_id, db.utcnow(), pivot_id))
        if pivot["case_id"] is not None and pivot["source_entity"]:
            conn.execute(
                """INSERT INTO entity_links (case_id, source_entity, target_entity,
                       relation, created_by, created_at) VALUES (?,?,?,?,?,?)""",
                (pivot["case_id"], pivot["source_entity"],
                 f"{pivot['type']}:{pivot['normalized']}", "pivot",
                 user["username"], db.utcnow()))
    db.audit(user["username"], "pivot_investigated", case_id=pivot["case_id"],
             investigation_id=investigation_id,
             details=f"{pivot['type']}: {pivot['value']} (από {pivot['source_entity']})")
    return {"pivot": get_pivot_or_404(pivot_id), **result_payload}


@app.post("/api/pivots/{pivot_id}/dismiss")
def dismiss_pivot(pivot_id: int, request: Request):
    user = require_write(request)
    pivot = get_pivot_or_404(pivot_id)
    if privacy.pivot_level(user, pivot) != "editor":
        raise HTTPException(403, "Δεν έχεις πρόσβαση σε αυτό το pivot.")
    with db.connect() as conn:
        conn.execute("UPDATE pivots SET status='dismissed', updated_at=? WHERE id=?",
                     (db.utcnow(), pivot_id))
    db.audit(user["username"], "pivot_dismissed", case_id=pivot["case_id"],
             details=f"{pivot['type']}: {pivot['value']}")
    return get_pivot_or_404(pivot_id)


# ----------------------------------------------------------- cross-case search
def _snippet(text: str, query: str, width: int = 160) -> str:
    if not text:
        return ""
    idx = text.casefold().find(query.casefold())
    if idx < 0:
        return text[:width].replace("\n", " ")
    start = max(0, idx - width // 3)
    end = min(len(text), idx + len(query) + width * 2 // 3)
    return ("…" if start else "") + text[start:end].replace("\n", " ") + ("…" if end < len(text) else "")


# --- Global search across cases, investigations, notes, evidence and pivots
# ---
@app.get("/api/search")
def global_search(request: Request, q: str = ""):
    user = require_user(request)
    if is_demo_user(user):
        return {"query": q.strip(), "total": 0, "groups": []}
    lang = request_lang(request)
    query = q.strip()
    if len(query) < 2:
        raise HTTPException(400, "Δώσε όρο αναζήτησης τουλάχιστον 2 χαρακτήρων.")
    if len(query) > 200:
        raise HTTPException(400, "Ο όρος αναζήτησης είναι πολύ μεγάλος.")
    qfold = query.casefold()
    # Normalized variants for exact-target highlighting.
    exact_norms = {entities.normalize_target(t, query)
                   for t in ("email", "domain", "username", "phone", "ip", "url",
                             "wallet", "iban", "taxid", "company", "hash", "person", "plate", "vin", "onion")}
    results: list[dict] = []

    def add(kind, case_id, case_title, title, context, exact=False, ref_id=None, ts=""):
        results.append({"kind": kind, "case_id": case_id, "case_title": case_title,
                        "title": title, "context": context, "exact_match": exact,
                        "ref_id": ref_id, "ts": ts})

    with db.connect() as conn:
        cases = {r["id"]: dict(r) for r in conn.execute("SELECT * FROM cases").fetchall()}
        investigations = conn.execute(
            "SELECT id, case_id, target, type, normalized_target, result_json, created_at, created_by "
            "FROM investigations WHERE COALESCE(deleted_at,'')='' ORDER BY id DESC LIMIT 2000").fetchall()
        notes = conn.execute("SELECT * FROM notes ORDER BY id DESC LIMIT 2000").fetchall()
        evidence_rows = conn.execute(
            "SELECT * FROM web_evidence ORDER BY id DESC LIMIT 1000").fetchall()
        pivot_rows = conn.execute(
            "SELECT * FROM pivots ORDER BY id DESC LIMIT 2000").fetchall()

    def case_title(case_id):
        return cases[case_id]["title"] if case_id in cases else i18n.translate_text("Χωρίς υπόθεση", lang)

    for case in cases.values():
        haystack = f"{case['title']} {case.get('reference') or ''} {case.get('description') or ''}"
        if qfold in haystack.casefold():
            add("case", case["id"], case["title"],
                f"{i18n.translate_text('Υπόθεση', lang)}: {case['title']}",
                _snippet(haystack, query), ref_id=case["id"], ts=case["created_at"])
    for row in investigations:
        exact = row["normalized_target"] in exact_norms
        if exact or qfold in row["target"].casefold() or qfold in row["result_json"].casefold():
            result = i18n.display_result(json.loads(row["result_json"]), lang)
            context = result.get("summary", "")
            if not exact and qfold not in row["target"].casefold():
                context = _snippet(entities.investigation_text(result), query)
            add("investigation", row["case_id"], case_title(row["case_id"]),
                f"[{row['id']}] {row['type']}: {row['target']}", context,
                exact=exact, ref_id=row["id"], ts=row["created_at"])
    for note in notes:
        if qfold in (note["body"] + " " + (note["title"] or "") + " " + (note["tags_json"] or "")).casefold():
            add("note", note["case_id"], case_title(note["case_id"]),
                f"{i18n.translate_text('Σημείωση', lang)} ({note['author']})",
                _snippet(note["body"], query),
                ref_id=note["id"], ts=note["created_at"])
    for row in evidence_rows:
        ev = db.evidence_to_dict(row)
        haystack = f"{ev['url']} {ev['final_url']} {ev['title']} {ev['note']} {ev['text_excerpt']}"
        exact = entities.normalize_target("url", query) == \
            entities.normalize_target("url", ev["final_url"])
        if exact or qfold in haystack.casefold():
            add("web_evidence", ev["case_id"], case_title(ev["case_id"]),
                f"{i18n.translate_text('Καταγραφή web', lang)} #{ev['id']}: "
                f"{ev['title'] or ev['final_url']}",
                _snippet(haystack, query), exact=exact, ref_id=ev["id"],
                ts=ev["captured_at"])
    for pivot in pivot_rows:
        exact = pivot["normalized"] in exact_norms
        if exact or qfold in pivot["value"].casefold():
            add("pivot", pivot["case_id"], case_title(pivot["case_id"]),
                f"Pivot {pivot['type']}: {pivot['value']} ({pivot['status']})",
                f"{i18n.translate_text('Από', lang)}: {pivot['source_entity'] or '—'}",
                exact=exact,
                ref_id=pivot["id"], ts=pivot["created_at"])

    results = filter_accessible(user, results)
    results.sort(key=lambda r: (not r["exact_match"], r["ts"]), reverse=False)
    groups: dict = {}
    for item in results[:300]:
        key = item["case_id"]
        groups.setdefault(key, {"case_id": key, "case_title": item["case_title"],
                                "results": []})["results"].append(item)
    return {"query": query, "total": len(results),
            "groups": sorted(groups.values(),
                             key=lambda g: (g["case_id"] is None, g["case_title"]))}


# -------------------------------------------------------------------- static
@app.get("/")
def index():
    return FileResponse(BASE / "static" / "index.html")


app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=os.environ.get("HOST", "0.0.0.0"),
                port=int(os.environ.get("PORT", "3000")))
