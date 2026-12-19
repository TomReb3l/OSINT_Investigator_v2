"""Sprint 11 investigator workspace: notes, tags, saved searches,
command-palette search and the clearly-labelled DEMO training case.

Notes are investigator-authored content stored as markdown-lite plain
text; rendering is XSS-safe in the frontend (escape first, then apply
**bold**, lists and http(s) links). Demo data is fabricated
(example.com / 555 numbers) and created without any external calls.
"""
from __future__ import annotations

import json
import re

from . import db, entities

TAG_COLORS = ("blue", "green", "amber", "red", "purple", "teal", "pink", "gray")
_HEX = re.compile(r"^#[0-9a-fA-F]{6}$")


def clean_tags(raw) -> list[dict]:
    """Normalise tag input: list of strings or {name,color} dicts."""
    out, seen = [], set()
    for item in (raw or [])[:20]:
        if isinstance(item, dict):
            name = str(item.get("name") or "").strip()[:40]
            color = str(item.get("color") or "blue").strip().lower()
        else:
            name, color = str(item).strip()[:40], "blue"
        if not name or name.casefold() in seen:
            continue
        if color not in TAG_COLORS and not _HEX.match(color):
            color = "blue"
        seen.add(name.casefold())
        out.append({"name": name, "color": color})
    return out


def note_to_dict(row) -> dict:
    d = dict(row)
    try:
        d["tags"] = clean_tags(json.loads(d.pop("tags_json", "[]") or "[]"))
    except Exception:
        d["tags"] = []
    d["pinned"] = bool(d.get("pinned"))
    d.setdefault("title", "")
    d.setdefault("entity_ref", "")
    d.setdefault("updated_at", "")
    d.setdefault("updated_by", "")
    return d


def tags_for(kind: str, ref_id: int) -> list[dict]:
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT name, color FROM entity_tags WHERE kind=? AND ref_id=? "
            "ORDER BY name", (kind, ref_id)).fetchall()
    return [dict(r) for r in rows]


def tags_map(kind: str, ref_ids: list[int]) -> dict[int, list[dict]]:
    if not ref_ids:
        return {}
    marks = ",".join("?" * len(ref_ids))
    with db.connect() as conn:
        rows = conn.execute(
            f"SELECT ref_id, name, color FROM entity_tags "
            f"WHERE kind=? AND ref_id IN ({marks}) ORDER BY name",
            (kind, *ref_ids)).fetchall()
    out: dict[int, list[dict]] = {}
    for r in rows:
        out.setdefault(r["ref_id"], []).append(
            {"name": r["name"], "color": r["color"]})
    return out


def set_tags(kind: str, ref_id: int, tags: list[dict], actor: str) -> list[dict]:
    tags = clean_tags(tags)
    with db.connect() as conn:
        conn.execute("DELETE FROM entity_tags WHERE kind=? AND ref_id=?",
                     (kind, ref_id))
        for tag in tags:
            conn.execute(
                "INSERT OR IGNORE INTO entity_tags "
                "(kind, ref_id, name, color, created_by, created_at) "
                "VALUES (?,?,?,?,?,?)",
                (kind, ref_id, tag["name"], tag["color"], actor, db.utcnow()))
    return tags


def all_tags() -> list[dict]:
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT name, color, COUNT(*) AS uses FROM entity_tags "
            "GROUP BY name, color ORDER BY uses DESC, name").fetchall()
    return [dict(r) for r in rows]


def palette_search(query: str, limit: int = 30,
                   accessible: set[int] | None = None) -> list[dict]:
    """Fast cross-case palette results. Read model matches the existing
    global search: every signed-in user may read cases/investigations;
    viewers get the same read-only results, no write actions are
    implied. Trashed investigations are excluded."""
    q = (query or "").strip()
    qfold = q.casefold()
    like = f"%{q}%"
    results: list[dict] = []

    def add(kind, title, subtitle, case_id=None, ref_id=None, entity=""):
        results.append({"kind": kind, "title": title, "subtitle": subtitle,
                        "case_id": case_id, "ref_id": ref_id,
                        "entity": entity})

    with db.connect() as conn:
        if q:
            cases = conn.execute(
                "SELECT id, title, reference, status, is_demo FROM cases "
                "WHERE title LIKE ? OR reference LIKE ? OR description LIKE ? "
                "ORDER BY updated_at DESC LIMIT 12",
                (like, like, like)).fetchall()
            invs = conn.execute(
                "SELECT i.id, i.case_id, i.type, i.target, c.title AS case_title "
                "FROM investigations i LEFT JOIN cases c ON c.id=i.case_id "
                "WHERE COALESCE(i.deleted_at,'')='' AND "
                "(i.target LIKE ? OR i.normalized_target LIKE ?) "
                "ORDER BY i.id DESC LIMIT 12", (like, like)).fetchall()
            pivots = conn.execute(
                "SELECT p.case_id, p.type, p.value, c.title AS case_title "
                "FROM pivots p LEFT JOIN cases c ON c.id=p.case_id "
                "WHERE p.value LIKE ? OR p.normalized LIKE ? "
                "ORDER BY p.id DESC LIMIT 40", (like, like)).fetchall()
            notes = conn.execute(
                "SELECT n.id, n.case_id, n.title, n.body, n.author, "
                "c.title AS case_title FROM notes n "
                "LEFT JOIN cases c ON c.id=n.case_id "
                "WHERE n.title LIKE ? OR n.body LIKE ? OR n.tags_json LIKE ? "
                "ORDER BY n.pinned DESC, n.id DESC LIMIT 8",
                (like, like, like)).fetchall()
            tag_rows = conn.execute(
                "SELECT DISTINCT name, color FROM entity_tags "
                "WHERE name LIKE ? LIMIT 8", (like,)).fetchall()
        else:
            cases = conn.execute(
                "SELECT id, title, reference, status, is_demo FROM cases "
                "ORDER BY updated_at DESC LIMIT 6").fetchall()
            invs = conn.execute(
                "SELECT i.id, i.case_id, i.type, i.target, c.title AS case_title "
                "FROM investigations i LEFT JOIN cases c ON c.id=i.case_id "
                "WHERE COALESCE(i.deleted_at,'')='' "
                "ORDER BY i.id DESC LIMIT 6").fetchall()
            pivots, notes, tag_rows = [], [], []

    for c in cases:
        add("case", ("DEMO · " if c["is_demo"] else "") + c["title"],
            " · ".join(x for x in (c["reference"], c["status"]) if x),
            case_id=c["id"], ref_id=c["id"])
    for i in invs:
        add("investigation", f"{i['type']}: {i['target']}",
            i["case_title"] or "", case_id=i["case_id"], ref_id=i["id"],
            entity=f"{i['type']}:{entities.normalize_target(i['type'], i['target'])}")
    seen_entities = set()
    for p in pivots:
        key = (p["type"], p["value"].casefold(), p["case_id"])
        if key in seen_entities:
            continue
        seen_entities.add(key)
        add("entity", f"{p['type']}: {p['value']}", p["case_title"] or "",
            case_id=p["case_id"],
            entity=f"{p['type']}:{entities.normalize_target(p['type'], p['value'])}")
        if len(seen_entities) >= 10:
            break
    for n in notes:
        add("note", n["title"] or n["body"][:80],
            " · ".join(x for x in (n["case_title"], n["author"]) if x),
            case_id=n["case_id"], ref_id=n["id"])
    for t in tag_rows:
        add("tag", f"#{t['name']}", t["color"])
    if accessible is not None:
        results = [r for r in results
                   if r.get("case_id") is None or r["case_id"] in accessible]
    if qfold:
        results.sort(key=lambda r: (qfold not in r["title"].casefold(),))
    return results[:limit]


# ---------------------------------------------------------------- demo case
def _demo_result(type_, target, summary, items, ents, lang="el"):
    return {"target": target, "type": type_, "summary": summary,
            "sections": [{"title": "DEMO — ψεύτικα δεδομένα εκπαίδευσης",
                          "items": [{"label": k, "value": v} for k, v in items],
                          "links": []}],
            "caveats": ["DEMO: όλα τα δεδομένα είναι κατασκευασμένα για "
                        "εκπαίδευση· καμία εξωτερική πηγή δεν κλήθηκε."],
            "sources": [{"name": "DEMO (τοπικά κατασκευασμένο)",
                         "status": "ok"}],
            "entities": ents, "lang": lang, "demo": True}


def create_demo_case(actor: str) -> dict:
    """Fabricated training case; no external calls. Marked is_demo so
    retention/statistics can treat it explicitly."""
    now = db.utcnow()
    with db.connect() as conn:
        cur = conn.execute(
            "INSERT INTO cases (title, reference, description, status, "
            "legal_basis, priority, executive_summary, is_demo, legal_hold, "
            "created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            ("DEMO — Υπόθεση εκπαίδευσης", "DEMO-001",
             "Σαφώς ψεύτικη υπόθεση για εκπαίδευση νέων ερευνητών. "
             "Όλα τα πρόσωπα/στοιχεία είναι κατασκευασμένα.",
             "σε εξέλιξη", "DEMO — εκπαίδευση, καμία πραγματική έρευνα",
             "κανονική",
             "DEMO: παράδειγμα ροής έρευνας με domain example.com, "
             "τηλέφωνο 555 και ψεύτικο πρόσωπο.",
             1, 1, actor, now, now))
        case_id = cur.lastrowid
    specs = [
        ("domain", "example.com",
         "DEMO domain example.com (κατασκευασμένο)",
         [("Domain", "example.com"), ("Κατάσταση", "DEMO — δεν κλήθηκε πηγή")],
         [{"type": "email", "value": "demo.user@example.com"},
          {"type": "username", "value": "demo_investigator"}]),
        ("email", "demo.user@example.com",
         "DEMO email demo.user@example.com",
         [("Email", "demo.user@example.com"), ("Domain", "example.com")],
         [{"type": "domain", "value": "example.com"},
          {"type": "username", "value": "demo_investigator"}]),
        ("phone", "+1 555 010 1234",
         "DEMO τηλέφωνο 555 (αριθμός εκπαίδευσης)",
         [("Τηλέφωνο", "+1 555 010 1234"), ("Σημείωση", "555 = ψεύτικος")],
         [{"type": "person", "value": "Demo Person"}]),
        ("person", "Demo Person | Athens | Trainer",
         "DEMO πρόσωπο Demo Person",
         [("Όνομα", "Demo Person"), ("Πόλη", "Athens (DEMO)")],
         [{"type": "username", "value": "demo_investigator"},
          {"type": "email", "value": "demo.user@example.com"}]),
        ("company", "Demo Training Ltd",
         "DEMO εταιρεία Demo Training Ltd",
         [("Εταιρεία", "Demo Training Ltd"), ("Domain", "example.com")],
         [{"type": "domain", "value": "example.com"}]),
    ]
    inv_ids = []
    for type_, target, summary, items, ents in specs:
        result = _demo_result(type_, target, summary, items, ents)
        normalized = entities.normalize_target(type_, target)
        with db.connect() as conn:
            cur = conn.execute(
                "INSERT INTO investigations (case_id, target, type, confidence, "
                "result_json, sources_json, sha256, created_by, created_at, "
                "normalized_target, legal_hold) VALUES (?,?,?,?,?,?,?,?,?,?,1)",
                (case_id, target, type_, "πιθανό",
                 json.dumps(result, ensure_ascii=False),
                 json.dumps(result["sources"], ensure_ascii=False),
                 db.canonical_hash(result), actor, now, normalized))
            inv_ids.append(cur.lastrowid)
            for ent in ents:
                conn.execute(
                    "INSERT INTO pivots (case_id, source_investigation_id, "
                    "source_entity, type, value, normalized, status, "
                    "created_by, created_at, updated_at) "
                    "VALUES (?,?,?,?,?,?,'pending',?,?,?)",
                    (case_id, cur.lastrowid, f"{type_}:{normalized}",
                     ent["type"], ent["value"],
                     entities.normalize_target(ent["type"], ent["value"]),
                     actor, now, now))
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO entity_links (case_id, source_entity, target_entity, "
            "relation, note, confidence, created_by, created_at) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (case_id, "person:demo person", "email:demo.user@example.com",
             "συνδεδεμένος λογαριασμός", "DEMO σχέση εκπαίδευσης",
             "πιθανό", actor, now))
        conn.execute(
            "INSERT INTO notes (case_id, investigation_id, title, body, "
            "tags_json, pinned, entity_ref, author, created_at, updated_at, "
            "updated_by) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (case_id, inv_ids[0], "DEMO — πώς να διαβάσεις την υπόθεση",
             "**DEMO σημείωση.** Ξεκίνα από το domain, ακολούθησε τα "
             "pivots προς email/username και δες το γράφημα.\n"
             "- Όλα είναι ψεύτικα\n- Καμία εξωτερική κλήση δεν έγινε",
             json.dumps([{"name": "demo", "color": "amber"},
                         {"name": "εκπαίδευση", "color": "teal"}],
                        ensure_ascii=False),
             1, "domain:example.com", actor, now, now, actor))
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO map_points (case_id, title, note, lat, lon, place, "
            "approximate, investigation_id, entity_ref, created_by, "
            "created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (case_id, "DEMO σημείο — Αθήνα (εκπαίδευση)",
             "DEMO: χειροκίνητο σημείο ενδιαφέροντος, ψεύτικα δεδομένα.",
             37.9838, 23.7275, "Athens (DEMO)", 1, inv_ids[3],
             "person:demo person", actor, now))
        conn.execute(
            "INSERT INTO timeline_events (case_id, title, note, starts_at, "
            "ends_at, investigation_id, entity_ref, created_by, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (case_id, "DEMO γεγονός — πρώτη αναφορά",
             "DEMO: χειροκίνητο γεγονός χρονολογίου εκπαίδευσης.",
             now, "", inv_ids[0], "domain:example.com", actor, now))
    set_tags("case", case_id,
             [{"name": "demo", "color": "amber"},
              {"name": "εκπαίδευση", "color": "teal"}], actor)
    db.audit(actor, "demo_case_created", case_id=case_id,
             details="DEMO υπόθεση εκπαίδευσης (ψεύτικα δεδομένα)")
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM cases WHERE id=?",
                           (case_id,)).fetchone()
    case = dict(row)
    case["tags"] = tags_for("case", case_id)
    case["investigation_ids"] = inv_ids
    return case


def delete_demo_case(case_id: int, actor: str) -> bool:
    """Hard-delete a DEMO case and only its demo content."""
    with db.connect() as conn:
        row = conn.execute("SELECT is_demo FROM cases WHERE id=?",
                           (case_id,)).fetchone()
        if row is None or not row["is_demo"]:
            return False
        inv_ids = [r[0] for r in conn.execute(
            "SELECT id FROM investigations WHERE case_id=?",
            (case_id,)).fetchall()]
        for table, col in (("notes", "case_id"), ("pivots", "case_id"),
                           ("map_points", "case_id"),
                           ("timeline_events", "case_id"),
                           ("entity_links", "case_id"),
                           ("web_evidence", "case_id"),
                           ("watch_checks", "case_id"),
                           ("notifications", "case_id")):
            conn.execute(f"DELETE FROM {table} WHERE {col}=?", (case_id,))
        for inv_id in inv_ids:
            conn.execute("DELETE FROM entity_tags WHERE kind='investigation' "
                         "AND ref_id=?", (inv_id,))
            conn.execute("DELETE FROM watch_checks WHERE investigation_id=?",
                         (inv_id,))
        conn.execute("DELETE FROM investigations WHERE case_id=?", (case_id,))
        conn.execute("DELETE FROM entity_tags WHERE kind='case' AND ref_id=?",
                     (case_id,))
        conn.execute("DELETE FROM cases WHERE id=?", (case_id,))
    db.audit(actor, "demo_case_deleted", case_id=case_id,
             details="DEMO υπόθεση διαγράφηκε")
    return True
