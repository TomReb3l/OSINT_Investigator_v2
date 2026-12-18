"""OSINT Investigator v2.3 — FastAPI application.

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
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from PIL import Image
from PIL.ExifTags import GPSTAGS, TAGS
from pydantic import BaseModel, Field

from . import auth, capture, connectivity, db, entities, i18n, lookups, reports
from .paths import VERSION, resource_base

BASE = resource_base()
CONFIDENCE = i18n.CONFIDENCE_EL  # canonical storage values (Greek)
MAX_UPLOAD = 15 * 1024 * 1024
RATE_LIMIT = int(os.environ.get("RATE_LIMIT_PER_MINUTE", "30"))

app = FastAPI(title="OSINT Investigator", version=VERSION, docs_url=None, redoc_url=None)

_rate: dict[str, deque] = defaultdict(deque)


def rate_check(key: str, cost: int = 1) -> None:
    now = time.time()
    bucket = _rate[key]
    while bucket and bucket[0] < now - 60:
        bucket.popleft()
    if len(bucket) + cost > RATE_LIMIT:
        raise HTTPException(429, "Υπέρβαση ορίου αιτημάτων. Περίμενε ένα λεπτό και ξαναδοκίμασε.")
    bucket.extend([now] * cost)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; connect-src 'self'; frame-ancestors 'none'"
    )
    return response


def request_lang(request: Request, explicit: str | None = None) -> str:
    """UI language: explicit body/query value, else X-Lang header, else el."""
    return i18n.normalize_lang(
        explicit or request.query_params.get("lang")
        or request.headers.get("x-lang"))


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    detail = exc.detail
    if isinstance(detail, str):
        detail = i18n.translate_text(detail, request_lang(request))
    return JSONResponse(status_code=exc.status_code, content={"detail": detail},
                        headers=getattr(exc, "headers", None))


@app.on_event("startup")
def startup() -> None:
    db.init_db()
    auth.bootstrap_admin()


# ------------------------------------------------------------------- helpers
def current_user(request: Request) -> dict | None:
    if not auth.auth_enabled():
        return {"id": 0, "username": "τοπικός χρήστης", "role": "admin", "open_mode": True}
    return auth.user_for_token(request.cookies.get("session"))


def require_user(request: Request) -> dict:
    user = current_user(request)
    if user is None:
        raise HTTPException(401, "Απαιτείται σύνδεση.")
    return user


def require_write(request: Request) -> dict:
    user = require_user(request)
    if user["role"] == "viewer":
        raise HTTPException(403, "Ο ρόλος «viewer» είναι μόνο για ανάγνωση.")
    return user


def require_admin(request: Request) -> dict:
    user = require_user(request)
    if user["role"] != "admin":
        raise HTTPException(403, "Απαιτείται ρόλος διαχειριστή.")
    return user


def get_case_or_404(case_id: int) -> dict:
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Η υπόθεση δεν βρέθηκε.")
    return dict(row)


def case_investigations(case_id: int) -> list[dict]:
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT * FROM investigations WHERE case_id=? ORDER BY id", (case_id,)
        ).fetchall()
    return [db.investigation_to_dict(r) for r in rows]


def case_notes(case_id: int) -> list[dict]:
    with db.connect() as conn:
        rows = conn.execute("SELECT * FROM notes WHERE case_id=? ORDER BY id", (case_id,)).fetchall()
    return [dict(r) for r in rows]


def case_audit(case_id: int) -> list[dict]:
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT * FROM audit_log WHERE case_id=? ORDER BY id", (case_id,)
        ).fetchall()
    return [dict(r) for r in rows]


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
    query += " ORDER BY id DESC LIMIT 300"
    with db.connect() as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def seen_before(type_: str, target: str, exclude_id: int | None = None) -> list[dict]:
    """Earlier investigations of the same normalized target, any case."""
    normalized = entities.normalize_target(type_, target)
    with db.connect() as conn:
        rows = conn.execute(
            """SELECT i.id, i.case_id, i.type, i.target, i.created_at, i.created_by,
                      c.title AS case_title
               FROM investigations i LEFT JOIN cases c ON c.id = i.case_id
               WHERE i.normalized_target=? AND i.type=? ORDER BY i.id DESC LIMIT 20""",
            (normalized, type_),
        ).fetchall()
    return [dict(r) for r in rows if r["id"] != exclude_id]


def create_pivots(candidates: list[dict], case_id, actor: str,
                  source_investigation_id=None, source_evidence_id=None,
                  source_entity: str = "") -> list[dict]:
    """Store pivot suggestions, skipping anything already known in the case
    (pending, investigated or dismissed — dismissed stays dismissed)."""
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
                       created_at, updated_at)
                   VALUES (?,?,?,?,?,?,?,'pending',?,?,?)""",
                (case_id, source_investigation_id, source_evidence_id, source_entity,
                 cand["type"], cand["value"], cand["normalized"], actor, now, now),
            )
            row = conn.execute("SELECT * FROM pivots WHERE id=?", (cur.lastrowid,)).fetchone()
            created.append(dict(row))
    return created


def store_investigation(result: dict, case_id, confidence: str, actor: str,
                        make_pivots: bool = True) -> dict:
    payload_hash = db.canonical_hash(result)
    normalized = entities.normalize_target(result["type"], result["target"])
    with db.connect() as conn:
        cur = conn.execute(
            """INSERT INTO investigations
               (case_id, target, type, confidence, result_json, sources_json, sha256,
                created_by, created_at, normalized_target)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (case_id, result["target"], result["type"],
             i18n.canonical_confidence(confidence),
             json.dumps(result, ensure_ascii=False), json.dumps(result.get("sources", []), ensure_ascii=False),
             payload_hash, actor, db.utcnow(), normalized),
        )
        inv_id = cur.lastrowid
        row = conn.execute("SELECT * FROM investigations WHERE id=?", (inv_id,)).fetchone()
    db.audit(actor, "investigation_run", case_id=case_id, investigation_id=inv_id,
             details=f"{result['type']}: {result['target']}")
    inv = db.investigation_to_dict(row)
    inv["seen_before"] = seen_before(result["type"], result["target"], exclude_id=inv_id)
    inv["pivots"] = []
    if make_pivots and result["type"] != "image":
        candidates = entities.extract_entities(
            entities.investigation_text(result),
            exclude={(result["type"], normalized)})
        # Entities the lookup itself reported (e.g. email -> its domain,
        # domain -> its IPs) are pivots too, even on platform hosts.
        seen_candidates = {(c["type"], c["normalized"]) for c in candidates}
        for entity in result.get("entities", []) or []:
            ent_norm = entities.normalize_target(entity["type"], entity["value"])
            key = (entity["type"], ent_norm)
            if key != (result["type"], normalized) and key not in seen_candidates:
                candidates.append({"type": entity["type"], "value": entity["value"],
                                   "normalized": ent_norm})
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
    password: str = Field(max_length=256)
    role: str = Field(max_length=32)


class CaseIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    reference: str = Field(default="", max_length=100)
    description: str = Field(default="", max_length=4000)
    status: str = Field(default="ανοικτή", max_length=50)
    legal_basis: str = Field(default="", max_length=1000)


class InvestigateIn(BaseModel):
    target: str = Field(min_length=1, max_length=2048)
    type: str | None = Field(default=None, max_length=20)
    case_id: int | None = None
    confidence: str = Field(default="ανεπιβεβαίωτο", max_length=30)
    lang: str = Field(default="el", max_length=5)


class NoteIn(BaseModel):
    body: str = Field(min_length=1, max_length=4000)
    investigation_id: int | None = None


class ConfidenceIn(BaseModel):
    confidence: str = Field(max_length=30)


class LinkIn(BaseModel):
    source_entity: str = Field(max_length=340)
    target_entity: str = Field(max_length=340)
    relation: str = Field(default="συνδέεται με", max_length=100)


class BulkIn(BaseModel):
    text: str = Field(max_length=20000)
    case_id: int | None = None
    lang: str = Field(default="el", max_length=5)


class CaptureIn(BaseModel):
    url: str = Field(min_length=4, max_length=2048)
    case_id: int | None = None
    note: str = Field(default="", max_length=2000)
    lang: str = Field(default="el", max_length=5)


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


@app.get("/api/me")
def me(request: Request):
    user = current_user(request)
    return {
        "auth_enabled": auth.auth_enabled(),
        "needs_setup": auth.auth_enabled() and auth.user_count() == 0,
        "user": user,
        "integrations": {
            "shodan": bool(os.environ.get("SHODAN_API_KEY")),
            "virustotal": bool(os.environ.get("VIRUSTOTAL_API_KEY")),
            "hibp": bool(os.environ.get("HIBP_API_KEY")),
        },
    }


@app.post("/api/auth/setup")
def setup(body: LoginIn):
    if not auth.auth_enabled() or auth.user_count() > 0:
        raise HTTPException(403, "Η αρχική ρύθμιση δεν είναι διαθέσιμη.")
    try:
        user = auth.create_user(body.username, body.password, "admin")
    except ValueError as e:
        raise HTTPException(400, str(e))
    db.audit(user["username"], "admin_setup", details="Δημιουργία αρχικού διαχειριστή")
    return {"ok": True, "user": user}


@app.post("/api/auth/login")
def login(body: LoginIn, request: Request):
    if not auth.auth_enabled():
        return {"ok": True, "user": current_user(request)}
    rate_check(f"login:{request.client.host if request.client else '?'}", cost=2)
    user = auth.authenticate(body.username, body.password)
    if user is None:
        db.audit(body.username[:64], "login_failed")
        raise HTTPException(401, "Λάθος όνομα χρήστη ή κωδικός.")
    token = auth.create_session(user["id"])
    db.audit(user["username"], "login")
    response = JSONResponse({"ok": True, "user": user})
    response.set_cookie(
        "session", token, httponly=True, samesite="lax", max_age=7 * 24 * 3600,
        secure=os.environ.get("COOKIE_SECURE", "").lower() in ("true", "1", "yes"),
    )
    return response


@app.post("/api/auth/logout")
def logout(request: Request):
    user = current_user(request)
    auth.destroy_session(request.cookies.get("session"))
    if user:
        db.audit(user["username"], "logout")
    response = JSONResponse({"ok": True})
    response.delete_cookie("session")
    return response


@app.get("/api/users")
def list_users(request: Request):
    require_admin(request)
    with db.connect() as conn:
        rows = conn.execute("SELECT id, username, role, active, created_at FROM users ORDER BY id").fetchall()
    return [dict(r) for r in rows]


@app.post("/api/users")
def create_user(body: UserIn, request: Request):
    admin = require_admin(request)
    try:
        user = auth.create_user(body.username, body.password, body.role)
    except ValueError as e:
        raise HTTPException(400, str(e))
    except Exception:
        raise HTTPException(400, "Το όνομα χρήστη υπάρχει ήδη.")
    db.audit(admin["username"], "user_created", details=f"{user['username']} ({user['role']})")
    return user


# --------------------------------------------------------------------- cases
@app.get("/api/cases")
def list_cases(request: Request):
    require_user(request)
    with db.connect() as conn:
        rows = conn.execute(
            """SELECT c.*, COUNT(i.id) AS investigation_count FROM cases c
               LEFT JOIN investigations i ON i.case_id = c.id
               GROUP BY c.id ORDER BY c.updated_at DESC"""
        ).fetchall()
    return [dict(r) for r in rows]


@app.post("/api/cases")
def create_case(body: CaseIn, request: Request):
    user = require_write(request)
    now = db.utcnow()
    with db.connect() as conn:
        cur = conn.execute(
            """INSERT INTO cases (title, reference, description, status, legal_basis, created_by, created_at, updated_at)
               VALUES (?,?,?,?,?,?,?,?)""",
            (body.title.strip(), body.reference, body.description, body.status,
             body.legal_basis, user["username"], now, now),
        )
        case_id = cur.lastrowid
    db.audit(user["username"], "case_created", case_id=case_id, details=body.title.strip())
    return get_case_or_404(case_id)


@app.get("/api/cases/{case_id}")
def case_detail(case_id: int, request: Request):
    require_user(request)
    case = get_case_or_404(case_id)
    return {"case": case, "investigations": case_investigations(case_id),
            "notes": case_notes(case_id), "audit": case_audit(case_id),
            "evidence": case_evidence(case_id), "pivots": case_pivots(case_id)}


@app.put("/api/cases/{case_id}")
def update_case(case_id: int, body: CaseIn, request: Request):
    user = require_write(request)
    get_case_or_404(case_id)
    with db.connect() as conn:
        conn.execute(
            """UPDATE cases SET title=?, reference=?, description=?, status=?, legal_basis=?, updated_at=?
               WHERE id=?""",
            (body.title.strip(), body.reference, body.description, body.status,
             body.legal_basis, db.utcnow(), case_id),
        )
    db.audit(user["username"], "case_updated", case_id=case_id,
             details=f"{body.title.strip()} · κατάσταση: {body.status}")
    return get_case_or_404(case_id)


@app.post("/api/cases/{case_id}/notes")
def add_note(case_id: int, body: NoteIn, request: Request):
    user = require_write(request)
    get_case_or_404(case_id)
    with db.connect() as conn:
        cur = conn.execute(
            "INSERT INTO notes (case_id, investigation_id, body, author, created_at) VALUES (?,?,?,?,?)",
            (case_id, body.investigation_id, body.body.strip(), user["username"], db.utcnow()),
        )
        note_id = cur.lastrowid
        row = conn.execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    db.audit(user["username"], "note_added", case_id=case_id,
             investigation_id=body.investigation_id, details=body.body.strip()[:200])
    return dict(row)


# -------------------------------------------------------------- investigations
@app.post("/api/investigate")
async def investigate(body: InvestigateIn, request: Request):
    user = require_write(request)
    rate_check(f"inv:{user['username']}:{request.client.host if request.client else '?'}")
    if body.case_id is not None:
        get_case_or_404(body.case_id)
    try:
        result = await lookups.investigate(body.target, body.type,
                                          lang=request_lang(request, body.lang))
    except lookups.LookupError_ as e:
        raise HTTPException(400, str(e))
    except Exception as e:
        raise HTTPException(
            502, f"Η έρευνα απέτυχε λόγω σφάλματος πηγής/δικτύου ({type(e).__name__}). "
                 "Έλεγξε τη σύνδεση στο διαδίκτυο και ξαναδοκίμασε — δεν καταγράφηκε "
                 "ως «δεν βρέθηκε».")
    return store_investigation(result, body.case_id, body.confidence, user["username"])


@app.get("/api/investigations")
def list_investigations(request: Request, case_id: int | None = None, limit: int = 100):
    require_user(request)
    limit = max(1, min(limit, 500))
    with db.connect() as conn:
        if case_id is not None:
            rows = conn.execute(
                "SELECT * FROM investigations WHERE case_id=? ORDER BY id DESC LIMIT ?",
                (case_id, limit)).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM investigations ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [db.investigation_to_dict(r) for r in rows]


@app.get("/api/investigations/{inv_id}")
def get_investigation(inv_id: int, request: Request):
    require_user(request)
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM investigations WHERE id=?", (inv_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Η έρευνα δεν βρέθηκε.")
    return db.investigation_to_dict(row)


@app.put("/api/investigations/{inv_id}/confidence")
def set_confidence(inv_id: int, body: ConfidenceIn, request: Request):
    user = require_write(request)
    if body.confidence not in CONFIDENCE and \
            body.confidence.lower() not in i18n.CONFIDENCE_EN.values():
        raise HTTPException(400, "Μη έγκυρος βαθμός βεβαιότητας.")
    canonical = i18n.canonical_confidence(body.confidence)
    inv = get_investigation(inv_id, request)
    with db.connect() as conn:
        conn.execute("UPDATE investigations SET confidence=? WHERE id=?", (canonical, inv_id))
    db.audit(user["username"], "confidence_changed", case_id=inv["case_id"],
             investigation_id=inv_id, details=f"{inv['confidence']} → {canonical}")
    return get_investigation(inv_id, request)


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


# ------------------------------------------------------------- graph/timeline
@app.get("/api/cases/{case_id}/graph")
def case_graph(case_id: int, request: Request):
    require_user(request)
    get_case_or_404(case_id)
    investigations = case_investigations(case_id)
    nodes: dict[str, dict] = {}
    edges: dict[tuple, dict] = {}

    def node_id(entity: dict) -> str:
        return f"{entity['type']}:{entity['value']}"

    for inv in investigations:
        inv_entities = inv["result"].get("entities", []) or [{"type": inv["type"], "value": inv["target"]}]
        ids = []
        for entity in inv_entities:
            nid = node_id(entity)
            ids.append(nid)
            node = nodes.setdefault(nid, {"id": nid, "type": entity["type"],
                                          "value": entity["value"], "investigations": []})
            if inv["id"] not in node["investigations"]:
                node["investigations"].append(inv["id"])
        for i in range(len(ids)):
            for j in range(i + 1, len(ids)):
                key = tuple(sorted((ids[i], ids[j])))
                edge = edges.setdefault(key, {"source": key[0], "target": key[1],
                                              "relation": "συνεμφάνιση σε έρευνα", "count": 0})
                edge["count"] += 1
    for ev in case_evidence(case_id):
        nid = f"url:{entities.normalize_target('url', ev['final_url'])}"
        nodes.setdefault(nid, {"id": nid, "type": "url", "value": ev["final_url"],
                               "investigations": [], "evidence_id": ev["id"]})
    for pivot in case_pivots(case_id, status="investigated"):
        if not pivot["source_entity"]:
            continue
        target_id = f"{pivot['type']}:{pivot['normalized']}"
        for entity_id in (pivot["source_entity"], target_id):
            if entity_id not in nodes and ":" in entity_id:
                etype, value = entity_id.split(":", 1)
                nodes[entity_id] = {"id": entity_id, "type": etype, "value": value,
                                    "investigations": []}
        key = tuple(sorted((pivot["source_entity"], target_id)))
        if key[0] != key[1]:
            edges[key] = {"source": key[0], "target": key[1], "relation": "pivot",
                          "count": edges.get(key, {}).get("count", 0) + 1, "explicit": True}
    with db.connect() as conn:
        links = conn.execute("SELECT * FROM entity_links WHERE case_id=?", (case_id,)).fetchall()
    for link in links:
        for entity_id in (link["source_entity"], link["target_entity"]):
            if entity_id not in nodes and ":" in entity_id:
                etype, value = entity_id.split(":", 1)
                nodes[entity_id] = {"id": entity_id, "type": etype, "value": value, "investigations": []}
        key = tuple(sorted((link["source_entity"], link["target_entity"])))
        edges[key] = {"source": key[0], "target": key[1],
                      "relation": link["relation"], "count": edges.get(key, {}).get("count", 0), "explicit": True}
    return {"nodes": list(nodes.values()), "edges": list(edges.values())}


@app.post("/api/cases/{case_id}/links")
def add_link(case_id: int, body: LinkIn, request: Request):
    user = require_write(request)
    get_case_or_404(case_id)
    for entity in (body.source_entity, body.target_entity):
        if not re.match(r"^(username|email|domain|ip|phone|image|url|wallet|iban):.+", entity):
            raise HTTPException(400, "Οι οντότητες έχουν μορφή «τύπος:τιμή», π.χ. email:a@b.gr.")
    with db.connect() as conn:
        conn.execute(
            """INSERT INTO entity_links (case_id, source_entity, target_entity, relation, created_by, created_at)
               VALUES (?,?,?,?,?,?)""",
            (case_id, body.source_entity, body.target_entity, body.relation,
             user["username"], db.utcnow()),
        )
    db.audit(user["username"], "entity_linked", case_id=case_id,
             details=f"{body.source_entity} —{body.relation}→ {body.target_entity}")
    return {"ok": True}


@app.get("/api/cases/{case_id}/timeline")
def case_timeline(case_id: int, request: Request):
    require_user(request)
    lang = request_lang(request)
    case = get_case_or_404(case_id)
    events = [{"ts": case["created_at"], "kind": "case",
               "title": i18n.translate_text(
                   f"Δημιουργία υπόθεσης: {case['title']}", lang),
               "actor": case["created_by"]}]
    for inv in case_investigations(case_id):
        events.append({"ts": inv["created_at"], "kind": "investigation",
                       "title": i18n.translate_text(
                           f"Έρευνα {inv['type']}: {inv['target']} "
                           f"({i18n.display_confidence(inv['confidence'], lang)})", lang),
                       "actor": inv["created_by"], "investigation_id": inv["id"]})
    for note in case_notes(case_id):
        events.append({"ts": note["created_at"], "kind": "note",
                       "title": f"{i18n.translate_text('Σημείωση', lang)}: {note['body'][:120]}",
                       "actor": note["author"]})
    for ev in case_evidence(case_id):
        events.append({"ts": ev["captured_at"], "kind": "web_evidence",
                       "title": f"{i18n.translate_text('Καταγραφή web', lang)}: {ev['final_url']}"
                                + (f" — {ev['title'][:80]}" if ev["title"] else ""),
                       "actor": ev["captured_by"], "evidence_id": ev["id"]})
    events.sort(key=lambda e: e["ts"])
    return events


@app.get("/api/audit")
def audit_log(request: Request, case_id: int | None = None, limit: int = 200):
    require_user(request)
    limit = max(1, min(limit, 1000))
    with db.connect() as conn:
        if case_id is not None:
            rows = conn.execute(
                "SELECT * FROM audit_log WHERE case_id=? ORDER BY id DESC LIMIT ?",
                (case_id, limit)).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


# -------------------------------------------------------------------- report
@app.get("/api/cases/{case_id}/report")
def export_report(case_id: int, request: Request, format: str = "html",
                  lang: str | None = None):
    lang = request_lang(request, lang)
    user = require_user(request)
    case = get_case_or_404(case_id)
    investigations, notes, audit = case_investigations(case_id), case_notes(case_id), case_audit(case_id)
    evidence = evidence_for_report(case_id)
    fmt = format.lower()
    if fmt not in ("html", "pdf", "json", "txt"):
        raise HTTPException(400, "Μορφή αναφοράς: html, pdf, json ή txt.")
    db.audit(user["username"], "report_exported", case_id=case_id, details=f"μορφή: {fmt}")
    filename = f"case-{case_id}-report.{fmt}"
    if fmt == "html":
        return HTMLResponse(reports.report_html(case, investigations, notes, audit, evidence, lang=lang),
                            headers={"Content-Disposition": f'inline; filename="{filename}"'})
    if fmt == "txt":
        return PlainTextResponse(reports.report_txt(case, investigations, notes, audit, evidence, lang=lang),
                                 headers={"Content-Disposition": f'attachment; filename="{filename}"'})
    if fmt == "json":
        return Response(reports.report_json(case, investigations, notes, audit, evidence, lang=lang),
                        media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{filename}"'})
    return Response(reports.report_pdf(case, investigations, notes, audit, evidence, lang=lang),
                    media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


def evidence_for_report(case_id: int) -> list[dict]:
    evidence = case_evidence(case_id)
    for ev in evidence:
        shot = db.data_dir() / "evidence" / str(ev["id"]) / "screenshot.png"
        ev["_screenshot_path"] = str(shot) if ev["has_screenshot"] and shot.exists() else ""
    return evidence


@app.get("/api/cases/{case_id}/export.zip")
def export_case_zip(case_id: int, request: Request, lang: str | None = None):
    user = require_user(request)
    lang = request_lang(request, lang)
    case = get_case_or_404(case_id)
    db.audit(user["username"], "case_exported_zip", case_id=case_id,
             details=f"εξαγωγή ZIP υπόθεσης: {case['title']}")
    investigations, notes, audit = case_investigations(case_id), case_notes(case_id), case_audit(case_id)
    evidence = evidence_for_report(case_id)
    files: dict[str, bytes] = {
        "report.html": reports.report_html(case, investigations, notes, audit, evidence, lang=lang).encode(),
        "report.txt": reports.report_txt(case, investigations, notes, audit, evidence, lang=lang).encode(),
        "report.json": reports.report_json(case, investigations, notes, audit, evidence, lang=lang).encode(),
    }
    try:
        files["report.pdf"] = reports.report_pdf(case, investigations, notes, audit, evidence, lang=lang)
    except Exception as e:  # e.g. missing font — ZIP must still succeed
        files["report-pdf-error.txt"] = i18n.translate_text(
            f"Η δημιουργία PDF απέτυχε: {e}", lang).encode()
    for ev in evidence:
        folder = db.data_dir() / "evidence" / str(ev["id"])
        for name in ("page.html", "screenshot.png", "text.txt", "metadata.json"):
            path = folder / name
            if path.exists():
                files[f"evidence/{ev['id']}/{name}"] = path.read_bytes()
    manifest = {
        "case": case,
        "lang": lang,
        "exported_at_utc": db.utcnow(),
        "exported_by": user["username"],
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
            "audit_log": audit,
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
        zf.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2))
    return Response(buf.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition":
                             f'attachment; filename="case-{case_id}-export.zip"'})


# --------------------------------------------------------------------- image
def _gps_decimal(values, ref) -> float | None:
    try:
        d, m, s = (float(v) for v in values)
        decimal = d + m / 60 + s / 3600
        return -decimal if ref in ("S", "W") else decimal
    except Exception:
        return None


@app.post("/api/image")
async def image_metadata(request: Request, file: UploadFile = File(...),
                         case_id: int | None = Form(default=None),
                         lang: str = Form(default="el")):
    lang = request_lang(request, lang)
    user = require_write(request)
    rate_check(f"img:{user['username']}")
    if case_id is not None:
        get_case_or_404(case_id)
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
    (db.data_dir() / "uploads" / safe_name).write_bytes(data)

    items = [
        {"label": "Όνομα αρχείου", "value": file.filename or "—"},
        {"label": "Μορφή / διαστάσεις", "value": f"{image.format} · {image.width}×{image.height} px · {image.mode}"},
        {"label": "Μέγεθος", "value": f"{len(data)} bytes"},
        {"label": "SHA-256 αρχείου", "value": file_hash},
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
            ]},
        ],
        "caveats": [
            "Τα EXIF μπορούν να έχουν αλλοιωθεί ή αφαιρεθεί· αντιμετωπίζονται ως ένδειξη, όχι απόδειξη.",
            "Το αρχείο αποθηκεύτηκε στον server (data/uploads) με το hash του για chain of custody.",
        ],
        "sources": ["Μεταδεδομένα αρχείου (EXIF)"],
        "entities": [{"type": "image", "value": file_hash[:16]}],
    }
    result = i18n.translate_result(result, lang)
    inv = store_investigation(result, case_id, "ανεπιβεβαίωτο", user["username"])
    db.audit(user["username"], "image_uploaded", case_id=case_id,
             investigation_id=inv["id"], details=f"{file.filename} · sha256 {file_hash[:16]}…")
    return inv


# ---------------------------------------------------------------------- bulk
@app.post("/api/bulk")
async def bulk_import(body: BulkIn, request: Request):
    user = require_write(request)
    lang = request_lang(request, body.lang)
    if body.case_id is not None:
        get_case_or_404(body.case_id)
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
    for target, type_ in rows:
        try:
            result = await lookups.investigate(target, type_, lang=lang)
            inv = store_investigation(result, body.case_id, "ανεπιβεβαίωτο", user["username"])
            results.append({"target": target, "ok": True, "investigation_id": inv["id"],
                            "type": inv["type"], "summary": result.get("summary", ""),
                            "seen_before": inv.get("seen_before", [])})
        except Exception as e:
            results.append({"target": target, "ok": False,
                            "error": i18n.translate_text(str(e), lang)})
        await asyncio.sleep(0.2)  # be polite to public sources
    db.audit(user["username"], "bulk_import", case_id=body.case_id,
             details=f"{sum(1 for r in results if r['ok'])}/{len(results)} επιτυχείς")
    return {"total": len(results), "succeeded": sum(1 for r in results if r["ok"]), "results": results}


# ------------------------------------------------------------- web evidence
EVIDENCE_FILES = {
    "page.html": "text/html; charset=utf-8",
    "screenshot.png": "image/png",
    "text.txt": "text/plain; charset=utf-8",
    "metadata.json": "application/json",
}


async def run_capture(url: str, case_id, note: str, actor: str,
                      lang: str = "el") -> dict:
    lang = i18n.normalize_lang(lang)
    try:
        payload = await capture.fetch_url(url)
    except capture.CaptureError as e:
        raise HTTPException(400, str(e))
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
    user = require_write(request)
    rate_check(f"capture:{user['username']}:{request.client.host if request.client else '?'}", cost=2)
    if body.case_id is not None:
        get_case_or_404(body.case_id)
    return await run_capture(body.url, body.case_id, body.note.strip(),
                             user["username"], lang=request_lang(request, body.lang))


@app.post("/api/cases/{case_id}/capture")
async def capture_url_in_case(case_id: int, body: CaptureIn, request: Request):
    user = require_write(request)
    rate_check(f"capture:{user['username']}:{request.client.host if request.client else '?'}", cost=2)
    get_case_or_404(case_id)
    return await run_capture(body.url, case_id, body.note.strip(),
                             user["username"], lang=request_lang(request, body.lang))


@app.get("/api/evidence")
def list_evidence(request: Request, case_id: int | None = None, limit: int = 100):
    require_user(request)
    limit = max(1, min(limit, 500))
    with db.connect() as conn:
        if case_id is not None:
            rows = conn.execute(
                "SELECT * FROM web_evidence WHERE case_id=? ORDER BY id DESC LIMIT ?",
                (case_id, limit)).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM web_evidence ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [db.evidence_to_dict(r) for r in rows]


def get_evidence_or_404(evidence_id: int) -> dict:
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM web_evidence WHERE id=?", (evidence_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Το αποδεικτικό υλικό δεν βρέθηκε.")
    return db.evidence_to_dict(row)


@app.get("/api/evidence/{evidence_id}")
def evidence_detail(evidence_id: int, request: Request):
    require_user(request)
    evidence = get_evidence_or_404(evidence_id)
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
    require_user(request)
    if all_cases:
        with db.connect() as conn:
            query = "SELECT * FROM pivots"
            params: list = []
            if status:
                query += " WHERE status=?"
                params.append(status)
            rows = conn.execute(query + " ORDER BY id DESC LIMIT 300", params).fetchall()
        return [dict(r) for r in rows]
    return case_pivots(case_id, status=status)


def get_pivot_or_404(pivot_id: int) -> dict:
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM pivots WHERE id=?", (pivot_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Η πρόταση pivot δεν βρέθηκε.")
    return dict(row)


@app.post("/api/pivots/{pivot_id}/investigate")
async def investigate_pivot(pivot_id: int, request: Request):
    user = require_write(request)
    rate_check(f"inv:{user['username']}:{request.client.host if request.client else '?'}")
    pivot = get_pivot_or_404(pivot_id)
    if pivot["status"] == "investigated" and pivot["investigated_investigation_id"]:
        raise HTTPException(409, "Αυτό το pivot έχει ήδη ερευνηθεί.")
    if pivot["type"] == "url":
        evidence = await run_capture(
            pivot["value"], pivot["case_id"],
            i18n.translate_text(f"Pivot από {pivot['source_entity']}",
                                request_lang(request)),
            user["username"], lang=request_lang(request))
        investigation_id = None
        result_payload = {"evidence": evidence}
    else:
        try:
            result = await lookups.investigate(pivot["value"], pivot["type"],
                                              lang=request_lang(request))
        except lookups.LookupError_ as e:
            raise HTTPException(400, str(e))
        inv = store_investigation(result, pivot["case_id"], "ανεπιβεβαίωτο", user["username"])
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


@app.get("/api/search")
def global_search(request: Request, q: str = ""):
    require_user(request)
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
                             "wallet", "iban")}
    results: list[dict] = []

    def add(kind, case_id, case_title, title, context, exact=False, ref_id=None, ts=""):
        results.append({"kind": kind, "case_id": case_id, "case_title": case_title,
                        "title": title, "context": context, "exact_match": exact,
                        "ref_id": ref_id, "ts": ts})

    with db.connect() as conn:
        cases = {r["id"]: dict(r) for r in conn.execute("SELECT * FROM cases").fetchall()}
        investigations = conn.execute(
            "SELECT id, case_id, target, type, normalized_target, result_json, created_at "
            "FROM investigations ORDER BY id DESC LIMIT 2000").fetchall()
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
            result = json.loads(row["result_json"])
            context = result.get("summary", "")
            if not exact and qfold not in row["target"].casefold():
                context = _snippet(entities.investigation_text(result), query)
            add("investigation", row["case_id"], case_title(row["case_id"]),
                f"[{row['id']}] {row['type']}: {row['target']}", context,
                exact=exact, ref_id=row["id"], ts=row["created_at"])
    for note in notes:
        if qfold in note["body"].casefold():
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
