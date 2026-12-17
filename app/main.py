"""OSINT Investigator v2 — FastAPI application.

Run:  uvicorn app.main:app --host 0.0.0.0 --port 3000
or:   python -m app.main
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
from collections import defaultdict, deque
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from PIL import Image
from PIL.ExifTags import GPSTAGS, TAGS
from pydantic import BaseModel, Field

from . import auth, db, lookups, reports

BASE = Path(__file__).resolve().parent.parent
CONFIDENCE = ("επιβεβαιωμένο", "πιθανό", "ανεπιβεβαίωτο")
MAX_UPLOAD = 15 * 1024 * 1024
RATE_LIMIT = int(os.environ.get("RATE_LIMIT_PER_MINUTE", "30"))

app = FastAPI(title="OSINT Investigator", version="2.0.0", docs_url=None, redoc_url=None)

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


def store_investigation(result: dict, case_id, confidence: str, actor: str) -> dict:
    payload_hash = db.canonical_hash(result)
    with db.connect() as conn:
        cur = conn.execute(
            """INSERT INTO investigations
               (case_id, target, type, confidence, result_json, sources_json, sha256, created_by, created_at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (case_id, result["target"], result["type"],
             confidence if confidence in CONFIDENCE else "ανεπιβεβαίωτο",
             json.dumps(result, ensure_ascii=False), json.dumps(result.get("sources", []), ensure_ascii=False),
             payload_hash, actor, db.utcnow()),
        )
        inv_id = cur.lastrowid
        row = conn.execute("SELECT * FROM investigations WHERE id=?", (inv_id,)).fetchone()
    db.audit(actor, "investigation_run", case_id=case_id, investigation_id=inv_id,
             details=f"{result['type']}: {result['target']}")
    return db.investigation_to_dict(row)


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
    target: str = Field(min_length=1, max_length=320)
    type: str | None = Field(default=None, max_length=20)
    case_id: int | None = None
    confidence: str = Field(default="ανεπιβεβαίωτο", max_length=30)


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


# ---------------------------------------------------------------------- auth
@app.get("/api/health")
def health():
    return {"ok": True, "version": "2.0.0", "auth_enabled": auth.auth_enabled()}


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
            "notes": case_notes(case_id), "audit": case_audit(case_id)}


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
        result = await lookups.investigate(body.target, body.type)
    except lookups.LookupError_ as e:
        raise HTTPException(400, str(e))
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
    if body.confidence not in CONFIDENCE:
        raise HTTPException(400, "Μη έγκυρος βαθμός βεβαιότητας.")
    inv = get_investigation(inv_id, request)
    with db.connect() as conn:
        conn.execute("UPDATE investigations SET confidence=? WHERE id=?", (body.confidence, inv_id))
    db.audit(user["username"], "confidence_changed", case_id=inv["case_id"],
             investigation_id=inv_id, details=f"{inv['confidence']} → {body.confidence}")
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
        entities = inv["result"].get("entities", []) or [{"type": inv["type"], "value": inv["target"]}]
        ids = []
        for entity in entities:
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
        if not re.match(r"^(username|email|domain|ip|phone|image):.+", entity):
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
    case = get_case_or_404(case_id)
    events = [{"ts": case["created_at"], "kind": "case",
               "title": f"Δημιουργία υπόθεσης: {case['title']}", "actor": case["created_by"]}]
    for inv in case_investigations(case_id):
        events.append({"ts": inv["created_at"], "kind": "investigation",
                       "title": f"Έρευνα {inv['type']}: {inv['target']} ({inv['confidence']})",
                       "actor": inv["created_by"], "investigation_id": inv["id"]})
    for note in case_notes(case_id):
        events.append({"ts": note["created_at"], "kind": "note",
                       "title": f"Σημείωση: {note['body'][:120]}", "actor": note["author"]})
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
def export_report(case_id: int, request: Request, format: str = "html"):
    user = require_user(request)
    case = get_case_or_404(case_id)
    investigations, notes, audit = case_investigations(case_id), case_notes(case_id), case_audit(case_id)
    fmt = format.lower()
    if fmt not in ("html", "pdf", "json", "txt"):
        raise HTTPException(400, "Μορφή αναφοράς: html, pdf, json ή txt.")
    db.audit(user["username"], "report_exported", case_id=case_id, details=f"μορφή: {fmt}")
    filename = f"case-{case_id}-report.{fmt}"
    if fmt == "html":
        return HTMLResponse(reports.report_html(case, investigations, notes, audit),
                            headers={"Content-Disposition": f'inline; filename="{filename}"'})
    if fmt == "txt":
        return PlainTextResponse(reports.report_txt(case, investigations, notes, audit),
                                 headers={"Content-Disposition": f'attachment; filename="{filename}"'})
    if fmt == "json":
        return Response(reports.report_json(case, investigations, notes, audit),
                        media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{filename}"'})
    return Response(reports.report_pdf(case, investigations, notes, audit),
                    media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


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
                         case_id: int | None = Form(default=None)):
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
    inv = store_investigation(result, case_id, "ανεπιβεβαίωτο", user["username"])
    db.audit(user["username"], "image_uploaded", case_id=case_id,
             investigation_id=inv["id"], details=f"{file.filename} · sha256 {file_hash[:16]}…")
    return inv


# ---------------------------------------------------------------------- bulk
@app.post("/api/bulk")
async def bulk_import(body: BulkIn, request: Request):
    user = require_write(request)
    if body.case_id is not None:
        get_case_or_404(body.case_id)
    rows = []
    for raw_line in body.text.splitlines():
        line = raw_line.strip()
        if not line or line.lower().startswith(("target", "στόχος")):
            continue
        parts = next(csv.reader(io.StringIO(line)))
        target = parts[0].strip()
        type_ = parts[1].strip().lower() if len(parts) > 1 else None
        if target:
            rows.append((target, type_ if type_ in lookups.TYPES else None))
    if not rows:
        raise HTTPException(400, "Δεν βρέθηκαν στόχοι. Ένας στόχος ανά γραμμή, προαιρετικά «στόχος,τύπος».")
    if len(rows) > 50:
        raise HTTPException(400, "Μέγιστο 50 στόχοι ανά μαζική εισαγωγή.")
    rate_check(f"bulk:{user['username']}", cost=len(rows))
    results = []
    for target, type_ in rows:
        try:
            result = await lookups.investigate(target, type_)
            inv = store_investigation(result, body.case_id, "ανεπιβεβαίωτο", user["username"])
            results.append({"target": target, "ok": True, "investigation_id": inv["id"],
                            "type": inv["type"], "summary": result.get("summary", "")})
        except Exception as e:
            results.append({"target": target, "ok": False, "error": str(e)})
        await asyncio.sleep(0.2)  # be polite to public sources
    db.audit(user["username"], "bulk_import", case_id=body.case_id,
             details=f"{sum(1 for r in results if r['ok'])}/{len(results)} επιτυχείς")
    return {"total": len(results), "succeeded": sum(1 for r in results if r["ok"]), "results": results}


# -------------------------------------------------------------------- static
@app.get("/")
def index():
    return FileResponse(BASE / "static" / "index.html")


app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=os.environ.get("HOST", "0.0.0.0"),
                port=int(os.environ.get("PORT", "3000")))
