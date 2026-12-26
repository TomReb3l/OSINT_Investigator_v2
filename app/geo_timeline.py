"""Sprint 12: case map points, manual timeline events, evidence gallery.

Points are derived only from data already stored in investigation
results (EXIF GPS, IP geolocation coordinates, declared city/place
labels) plus investigator-added manual points. Nothing is geocoded
by guessing: a city label without coordinates stays unlocated, and
IP coordinates are always labelled approximate.
"""
from __future__ import annotations

def _csv_safe(value):
    """Neutralise spreadsheet formula injection in exported cells."""
    text = "" if value is None else str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


import csv
import difflib
import io
import json
import re

from . import db

_COORD_RE = re.compile(
    r"(-?\d{1,2}(?:\.\d+)?)\s*,\s*(-?\d{1,3}(?:\.\d+)?)")
_COORD_LABELS = ("gps", "συντεταγμένεσ", "coordinates", "latitude")
_PLACE_LABELS = ("πόλη", "city", "τοποθεσία", "location", "περιοχή / πόλη",
                 "region / city", "διεύθυνση", "address")
_SKIP_PLACES = {"", "—", "-", "unknown", "άγνωστο", "none"}


def valid_coords(lat, lon) -> bool:
    try:
        lat, lon = float(lat), float(lon)
    except (TypeError, ValueError):
        return False
    return -90 <= lat <= 90 and -180 <= lon <= 180 and not (lat == 0 and lon == 0)


def _items(inv: dict):
    for section in (inv.get("result") or {}).get("sections") or []:
        for item in section.get("items") or []:
            yield section, item


def derived_points(investigations: list[dict]) -> list[dict]:
    """Map points from stored results only — never guessed."""
    points, seen = [], set()
    for inv in investigations:
        for _section, item in _items(inv):
            label = str(item.get("label") or "")
            value = str(item.get("value") or "").strip()
            low = label.casefold().replace("ς", "σ")
            if any(k in low for k in _COORD_LABELS):
                m = _COORD_RE.search(value)
                if not m:
                    continue
                lat, lon = float(m.group(1)), float(m.group(2))
                if not valid_coords(lat, lon):
                    continue
                kind = ("exif" if inv["type"] == "image"
                        else "ip_approx" if inv["type"] == "ip"
                        else "source")
                key = (kind, round(lat, 6), round(lon, 6), inv["id"])
                if key in seen:
                    continue
                seen.add(key)
                points.append({
                    "id": f"derived-{inv['id']}-{len(points)}",
                    "kind": kind, "manual": False,
                    "title": f"{inv['type']}: {inv['target']}",
                    "note": label, "lat": lat, "lon": lon, "place": "",
                    "approximate": kind == "ip_approx",
                    "investigation_id": inv["id"], "entity_ref": "",
                    "created_at": inv.get("created_at", ""),
                    "created_by": inv.get("created_by", "")})
            elif any(k in low for k in _PLACE_LABELS):
                place = value.strip(" /—-")
                if place.casefold() in _SKIP_PLACES or len(place) < 2:
                    continue
                # City labels are shown unlocated: no invented coords.
                key = ("place", place.casefold(), inv["id"])
                if key in seen:
                    continue
                seen.add(key)
                points.append({
                    "id": f"place-{inv['id']}-{len(points)}",
                    "kind": "place", "manual": False,
                    "title": f"{inv['type']}: {inv['target']}",
                    "note": label, "lat": None, "lon": None,
                    "place": place, "approximate": True,
                    "investigation_id": inv["id"], "entity_ref": "",
                    "created_at": inv.get("created_at", ""),
                    "created_by": inv.get("created_by", "")})
    return points


def manual_points(case_id: int) -> list[dict]:
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT * FROM map_points WHERE case_id=? ORDER BY id",
            (case_id,)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["manual"] = True
        d["kind"] = "manual"
        d["approximate"] = bool(d.get("approximate"))
        out.append(d)
    return out


def all_points(case_id: int, investigations: list[dict]) -> list[dict]:
    return derived_points(investigations) + manual_points(case_id)


def redact_point(point: dict, mode: str = "strict") -> dict:
    """Protected copy (app/redaction.py): partial rounds coordinates to
    2 decimals and masks identifiers/investigator; strict rounds to
    1 decimal (~11 km grid) and removes them."""
    from .redaction import Redactor
    redactor = Redactor(mode)
    redactor.collect_context(point)
    p = redactor.redact_structure(dict(point))
    if p.get("lat") is not None:
        p["approximate"] = True
    redactor.validate(p)
    return p


def _protected_points(points, redacted, protection):
    from .redaction import Redactor, is_redacted, resolve_protection
    mode, _legacy = resolve_protection(protection, redacted)
    if not is_redacted(mode):
        return points, mode
    redactor = Redactor(mode)
    redactor.collect_context(points)
    out = []
    for raw in points:
        p = redactor.redact_structure(dict(raw))
        if p.get("lat") is not None:
            p["approximate"] = True
        out.append(p)
    redactor.validate(out)
    return out, mode


def points_geojson(points: list[dict], redacted: bool = False,
                   protection: str | None = None) -> dict:
    points, mode = _protected_points(points, redacted, protection)
    features = []
    for p in points:
        if p.get("lat") is None:
            continue
        features.append({
            "type": "Feature",
            "geometry": {"type": "Point",
                         "coordinates": [p["lon"], p["lat"]]},
            "properties": {k: p.get(k) for k in (
                "id", "kind", "title", "note", "place", "approximate",
                "investigation_id", "entity_ref", "created_at",
                "created_by")}})
    return {"type": "FeatureCollection", "features": features,
            "protection": mode}


def points_csv(points: list[dict], redacted: bool = False,
               protection: str | None = None) -> str:
    points, mode = _protected_points(points, redacted, protection)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "kind", "title", "note", "place", "lat", "lon",
                     "approximate", "investigation_id", "entity_ref",
                     "created_at", "created_by", "protection"])
    for p in points:
        writer.writerow([_csv_safe(p.get(k, "")) for k in (
            "id", "kind", "title", "note", "place", "lat", "lon",
            "approximate", "investigation_id", "entity_ref",
            "created_at", "created_by")] + [mode])
    return buf.getvalue()


def manual_events(case_id: int) -> list[dict]:
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT * FROM timeline_events WHERE case_id=? "
            "ORDER BY starts_at, id", (case_id,)).fetchall()
    return [dict(r) for r in rows]


def events_csv(events: list[dict]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ts", "ends_at", "kind", "title", "note", "actor",
                     "investigation_id", "evidence_id", "entity_ref"])
    for e in events:
        writer.writerow([_csv_safe(e.get(k, "")) for k in (
            "ts", "ends_at", "kind", "title", "note", "actor",
            "investigation_id", "evidence_id", "entity_ref")])
    return buf.getvalue()


# ------------------------------------------------------------- gallery
def _result_items(inv: dict) -> dict:
    out = {}
    for _s, item in _items(inv):
        out[str(item.get("label") or "")] = str(item.get("value") or "")
    return out


def gallery_items(investigations: list[dict],
                  evidence: list[dict]) -> list[dict]:
    """Evidence gallery model: web captures + uploaded image/file
    investigations, with hashes and EXIF summary where stored."""
    items = []
    for ev in evidence:
        items.append({
            "kind": "web_evidence", "id": ev["id"],
            "title": ev.get("title") or ev.get("final_url") or "",
            "subtitle": ev.get("final_url") or "",
            "ts": ev.get("captured_at", ""), "actor": ev.get("captured_by", ""),
            "is_image": bool(ev.get("has_screenshot")),
            "thumb_url": (f"/api/evidence/{ev['id']}/files/screenshot.png"
                          if ev.get("has_screenshot") else ""),
            "download_url": f"/api/evidence/{ev['id']}/files/page.html",
            "hashes": {"html": ev.get("html_sha256", ""),
                       "screenshot": ev.get("screenshot_sha256", ""),
                       "text": ev.get("text_sha256", ""),
                       "manifest": ev.get("manifest_sha256", "")},
            "exif": {}, "size_bytes": ev.get("size_bytes", 0),
            "investigation_id": None, "evidence_id": ev["id"]})
    for inv in investigations:
        if inv["type"] not in ("image", "file"):
            continue
        fields = _result_items(inv)
        sha = next((v for k, v in fields.items()
                    if "SHA-256" in k and len(v) == 64), "")
        exif = {k: v for k, v in fields.items()
                if k not in ("Όνομα αρχείου", "Μέγεθος")
                and "SHA-" not in k and "MD5" not in k}
        items.append({
            "kind": inv["type"], "id": inv["id"],
            "title": inv["target"],
            "subtitle": (inv.get("result") or {}).get("summary", ""),
            "ts": inv.get("created_at", ""), "actor": inv.get("created_by", ""),
            "is_image": inv["type"] == "image",
            "thumb_url": (f"/api/investigations/{inv['id']}/thumb"
                          if inv["type"] == "image" else ""),
            "download_url": f"/api/investigations/{inv['id']}/file",
            "hashes": {"sha256": sha or inv.get("sha256", "")},
            "exif": exif, "size_bytes": 0,
            "investigation_id": inv["id"], "evidence_id": None})
    items.sort(key=lambda x: x["ts"], reverse=True)
    return items


def investigation_text(inv: dict) -> str:
    result = inv.get("result") or {}
    lines = [f"{inv['type']}: {inv['target']}", result.get("summary", "")]
    for section in result.get("sections") or []:
        lines.append(f"## {section.get('title', '')}")
        for item in section.get("items") or []:
            lines.append(f"{item.get('label', '')}: {item.get('value', '')}")
    return "\n".join(lines)


def text_diff(a: str, b: str, limit: int = 400) -> list[dict]:
    """Line diff for side-by-side compare; capped for safety."""
    diff = difflib.unified_diff(
        a.splitlines(), b.splitlines(), lineterm="", n=2)
    out = []
    for line in diff:
        if line.startswith(("---", "+++")):
            continue
        kind = ("add" if line.startswith("+")
                else "del" if line.startswith("-")
                else "ctx")
        out.append({"kind": kind, "text": line[1:] if kind != "ctx"
                    else line[1:] if line.startswith(" ") else line})
        if len(out) >= limit:
            out.append({"kind": "ctx", "text": "… (diff truncated)"})
            break
    return out
