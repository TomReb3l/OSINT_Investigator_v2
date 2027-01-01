"""Sprint 7: correlation engine + graph analysis (Maltego-style).

Correlations are *observations*, never identity conclusions. Confidence:
- ``επιβεβαιωμένο`` only for exact matches of a normalized identifier/hash.
- ``πιθανό`` for username / person / company / avatar / profile-URL matches.
Stored investigations are only read, never rewritten.
"""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict, deque
from urllib.parse import urlparse

from . import entities, entity_resolution

EXACT_TYPES = {"email", "phone", "domain", "ip", "wallet", "iban", "taxid",
               "plate", "vin", "hash", "url"}
# .onion: same address across cases is only a possible mention link,
# never identity/ownership (v2.18.0).
PROBABLE_TYPES = {"username", "person", "company", "onion"}
LABELS_EL = {
    "phone": "Τηλέφωνο", "domain": "Όνομα τομέα", "ip": "IP", "wallet": "Πορτοφόλι",
    "iban": "IBAN", "taxid": "ΑΦΜ", "email": "Ηλεκτρονικό ταχυδρομείο", "plate": "Πινακίδα",
    "vin": "Αριθμός πλαισίου", "hash": "Αποτύπωμα", "url": "URL", "username": "Όνομα χρήστη",
    "person": "Πρόσωπο", "company": "Εταιρεία", "onion": "Διεύθυνση .onion",
    "image": "Εικόνα", "file": "Αρχείο", "bridge": "Γέφυρα", "shared_entity": "Κοινή οντότητα",
    "similar_name": "Παρόμοιο όνομα", "same_hash": "Ίδιο αποτύπωμα",
    "avatar_url": "Εικόνα προφίλ", "profile_url": "Σύνδεσμος προφίλ",
}
ENTITY_TYPES = EXACT_TYPES | PROBABLE_TYPES | {"image", "file"}
_SERVICE_HOSTS = ("sig" + "nal.me", "vib" + "er.com")

RELATIONS = (
    "συνεργάζεται με", "ιδιοκτήτης", "συγγενής", "συνδεδεμένος λογαριασμός",
    "ίδιο πρόσωπο (πιθανό)", "συνδέεται με", "άλλο",
)
_RELATION_FROM_EN = {
    "works with": "συνεργάζεται με", "owner": "ιδιοκτήτης",
    "relative": "συγγενής", "linked account": "συνδεδεμένος λογαριασμός",
    "same person (probable)": "ίδιο πρόσωπο (πιθανό)",
    "connected to": "συνδέεται με", "other": "άλλο",
}
RELATION_EN = {v: k for k, v in _RELATION_FROM_EN.items()}
# relations the graph itself creates
_GRAPH_RELATION_EN = {"συνεμφάνιση σε έρευνα": "co-occurrence in investigation"}


def relation_en(relation: str) -> str:
    """English reading of a graph relation; an investigator's own wording is
    returned verbatim."""
    return (_GRAPH_RELATION_EN.get(relation)
            or RELATION_EN.get(relation, relation))


def canonical_relation(value: str) -> str | None:
    v = (value or "").strip()
    if v in RELATIONS:
        return v
    return _RELATION_FROM_EN.get(v.lower())


def parse_entity_id(entity_id: str) -> tuple[str, str] | None:
    if not entity_id or ":" not in entity_id:
        return None
    type_, value = entity_id.split(":", 1)
    type_, value = type_.strip().lower(), value.strip()
    if type_ not in ENTITY_TYPES or not value:
        return None
    return type_, value


# Entities are identified as "type:normalised value".
def canonical_entity_id(entity_id: str) -> str | None:
    parsed = parse_entity_id(entity_id)
    if not parsed:
        return None
    type_, value = parsed
    return f"{type_}:{entities.normalize_target(type_, value)}"


def entity_dict(type_: str, value: str) -> dict:
    normalized = entities.normalize_target(type_, value)
    return {"id": f"{type_}:{normalized}", "type": type_, "value": value,
            "normalized": normalized}


_AVATAR_HINT = re.compile(r"avatar|profile[_ -]?(?:photo|image|picture)|"
                          r"φωτογραφία προφίλ|εικόνα προφίλ", re.IGNORECASE)
_PROFILE_HINT = re.compile(r"profile|προφίλ", re.IGNORECASE)
_URL_RE = re.compile(r"https?://[^\s<>\"'\)\]}]+")


def _special_urls(inv: dict) -> list[tuple[str, str]]:
    """(kind, url) for avatar/profile URLs mentioned in a result."""
    out = []
    result = inv.get("result") or {}
    for section in result.get("sections", []) or []:
        for item in section.get("items", []) or []:
            label = str(item.get("label", ""))
            urls = _URL_RE.findall(str(item.get("value", "")))
            if item.get("url"):
                urls.append(item["url"])
            for url in urls:
                if _AVATAR_HINT.search(label):
                    out.append(("avatar_url", url))
                elif _PROFILE_HINT.search(label):
                    out.append(("profile_url", url))
        for link in section.get("links", []) or []:
            label = str(link.get("label", ""))
            if link.get("url") and _AVATAR_HINT.search(label):
                out.append(("avatar_url", link["url"]))
    # Gravatar/social results may carry an explicit avatar field.
    for key in ("avatar_url", "avatar", "profile_image_url"):
        if result.get(key):
            out.append(("avatar_url", str(result[key])))
    return out


def observations(investigations: list[dict]) -> dict[str, dict]:
    """entity-id -> {entity, investigation_ids, case_ids, evidence}."""
    obs: dict[str, dict] = {}

    def add(type_: str, value: str, inv: dict, via: str) -> None:
        if type_ not in ENTITY_TYPES or not str(value).strip():
            return
        ent = entity_dict(type_, str(value).strip())
        slot = obs.setdefault(ent["id"], {"entity": ent, "investigation_ids": [],
                                          "case_ids": [], "evidence": []})
        if inv["id"] not in slot["investigation_ids"]:
            slot["investigation_ids"].append(inv["id"])
            slot["evidence"].append({
                "investigation_id": inv["id"], "case_id": inv.get("case_id"),
                "case_title": inv.get("case_title", ""), "type": inv["type"],
                "target": inv["target"], "created_at": inv.get("created_at", ""),
                "via": via})
        if inv.get("case_id") is not None and inv["case_id"] not in slot["case_ids"]:
            slot["case_ids"].append(inv["case_id"])

    for inv in investigations:
        add(inv["type"], inv["target"], inv, "target")
        result = inv.get("result") or {}
        for ent in result.get("entities", []) or []:
            if isinstance(ent, dict) and ent.get("type") and ent.get("value"):
                if ent.get("pivot") is False:
                    continue
                if (inv["type"] == "company" and ent["type"] == "person"
                        and entities.normalize_target("person", ent["value"])
                        == entities.normalize_target("company", inv["target"])):
                    continue
                via = "candidate" if ent.get("status") in ("pending", "possible") else "reported"
                add(ent["type"], ent["value"], inv, via)
        for cand in entities.extract_entities(
                entities.investigation_text(result), limit=60):
            if cand["type"] in ("domain", "url") and any(
                    host in cand["value"] for host in _SERVICE_HOSTS):
                continue
            add(cand["type"], cand["value"], inv, "extracted")
        for kind, url in _special_urls(inv):
            # Stored under a synthetic type so avatar/profile matches stay
            # probable even though the URL itself matches exactly.
            host = (urlparse(url).hostname or "").lower()
            if host:
                ent = {"id": f"{kind}:{entities.normalize_target('url', url)}",
                       "type": kind, "value": url,
                       "normalized": entities.normalize_target("url", url)}
                slot = obs.setdefault(ent["id"], {
                    "entity": ent, "investigation_ids": [], "case_ids": [],
                    "evidence": []})
                if inv["id"] not in slot["investigation_ids"]:
                    slot["investigation_ids"].append(inv["id"])
                    slot["evidence"].append({
                        "investigation_id": inv["id"],
                        "case_id": inv.get("case_id"),
                        "case_title": inv.get("case_title", ""),
                        "type": inv["type"], "target": inv["target"],
                        "created_at": inv.get("created_at", ""), "via": kind})
                if inv.get("case_id") is not None and \
                        inv["case_id"] not in slot["case_ids"]:
                    slot["case_ids"].append(inv["case_id"])
    return obs


# "Confirmed" means only an exact match of a value or hash, never a proven
# identity.
def _confidence_for(type_: str) -> str:
    return "επιβεβαιωμένο" if type_ in EXACT_TYPES else "πιθανό"


def _corr_id(kind: str, key: str) -> str:
    return hashlib.sha256(f"{kind}|{key}".encode()).hexdigest()[:16]


def _similar_names(case_id: int, obs: dict, by_inv: dict) -> list[dict]:
    """Persons/companies whose names differ only in spelling or script."""
    groups: dict[tuple, list] = defaultdict(list)
    for eid, slot in sorted(obs.items()):
        type_ = slot["entity"]["type"]
        if type_ in ("person", "company"):
            key = entity_resolution.name_key(slot["entity"]["value"])
            if key:
                groups[(type_, key)].append(eid)
    found = []
    for (type_, key), eids in groups.items():
        slots = [obs[e] for e in eids]
        inv_ids = sorted({i for slot in slots for i in slot["investigation_ids"]})
        case_ids = sorted({c for slot in slots for c in slot["case_ids"]})
        if len(eids) < 2 or not any(by_inv[i].get("case_id") == case_id
                                    for i in inv_ids):
            continue
        names = " / ".join(slot["entity"]["value"] for slot in slots)
        found.append({
            "id": _corr_id("similar_name", f"{type_}:{key}"),
            "kind": "similar_name", "confidence": "πιθανό",
            "entities": [slot["entity"] for slot in slots],
            "investigation_ids": inv_ids, "case_ids": case_ids,
            "cross_case": len(case_ids) > 1,
            "evidence": [e for slot in slots for e in slot["evidence"]],
            "explanation_el": (f"Παρόμοια ονόματα (μεταγραφή/φωνητική): {names}. "
                               "Δεν συγχωνεύονται· δεν αποδεικνύει ταυτότητα."),
            "explanation_en": (f"Similar names (transliteration/sound): {names}. "
                               "They are not merged; this does not prove identity."),
        })
    return found


def find_correlations(case_id: int, investigations: list[dict],
                      confidence: str | None = None) -> list[dict]:
    """Correlations touching ``case_id`` across all given investigations."""
    obs = observations(investigations)
    by_inv = {inv["id"]: inv for inv in investigations}
    # Which person/company entities co-occur with each entity (bridges).
    cooccur: dict[str, set[str]] = defaultdict(set)
    inv_entities: dict[int, set[str]] = defaultdict(set)
    for eid, slot in obs.items():
        for inv_id in slot["investigation_ids"]:
            inv_entities[inv_id].add(eid)
    for eids in inv_entities.values():
        anchors = {e for e in eids
                   if obs[e]["entity"]["type"] in ("person", "company")}
        for eid in eids:
            cooccur[eid] |= anchors - {eid}

    correlations = []
    for eid, slot in sorted(obs.items()):
        ent = slot["entity"]
        inv_ids = slot["investigation_ids"]
        in_case = any(by_inv[i].get("case_id") == case_id for i in inv_ids)
        if not in_case or len(inv_ids) < 2:
            continue
        cross_case = len(slot["case_ids"]) > 1
        # A name searched under both types is not two independent anchors.
        anchors = cooccur.get(eid, set())
        bridges = sorted(a for a in anchors if not (
            a.startswith("person:") and "company:" + a.partition(":")[2] in anchors))
        is_bridge = cross_case or len(bridges) >= 2
        if ent["type"] in ("avatar_url", "profile_url"):
            kind = ent["type"]
        elif ent["type"] == "hash":
            kind = "same_hash"
        elif is_bridge:
            kind = "bridge"
        else:
            kind = "shared_entity"
        conf = _confidence_for(ent["type"])
        # Text matches are pivot suggestions, not exact evidence for a link.
        if (not any(ev["via"] == "target" for ev in slot["evidence"])
                or any(ev["via"] in ("extracted", "candidate") for ev in slot["evidence"])):
            conf = "πιθανό"
        label = f"{ent['type']}: {ent['value']}"
        label_el = f"{LABELS_EL[ent['type']]}: {ent['value']}"
        if kind == "bridge" and cross_case:
            expl_el = (f"Η οντότητα {label_el} εμφανίζεται σε έρευνες "
                       f"{len(slot['case_ids'])} διαφορετικών υποθέσεων — "
                       "πιθανή γέφυρα μεταξύ τους. Δεν αποδεικνύει ταυτότητα.")
            expl_en = (f"Entity {label} appears in investigations of "
                       f"{len(slot['case_ids'])} different cases — a possible "
                       "bridge between them. It does not prove identity.")
        elif kind == "bridge":
            expl_el = (f"Η οντότητα {label_el} συνδέει {len(bridges)} "
                       "πρόσωπα/εταιρείες μέσα στην υπόθεση. "
                       "Δεν αποδεικνύει ταυτότητα.")
            expl_en = (f"Entity {label} links {len(bridges)} persons/companies "
                       "inside the case. It does not prove identity.")
        elif kind in ("avatar_url", "profile_url"):
            what_el = "εικονίδιο προφίλ" if kind == "avatar_url" else "URL προφίλ"
            what_en = "avatar" if kind == "avatar_url" else "profile URL"
            expl_el = (f"Ίδιο {what_el} ({ent['value']}) σε {len(inv_ids)} "
                       "έρευνες — πιθανή ένδειξη ίδιου λογαριασμού, "
                       "όχι απόδειξη ταυτότητας.")
            expl_en = (f"Same {what_en} ({ent['value']}) in {len(inv_ids)} "
                       "investigations — a probable sign of the same account, "
                       "not proof of identity.")
        elif conf == "επιβεβαιωμένο":
            expl_el = (f"Ακριβής ταύτιση κανονικοποιημένης τιμής {label_el} σε "
                       f"{len(inv_ids)} έρευνες.")
            expl_en = (f"Exact match of normalized value {label} in "
                       f"{len(inv_ids)} investigations.")
        else:
            expl_el = (f"Ίδια τιμή {label_el} σε {len(inv_ids)} έρευνες — "
                       "πιθανή συσχέτιση, απαιτεί επιβεβαίωση· "
                       "δεν αποδεικνύει ταυτότητα.")
            expl_en = (f"Same value {label} in {len(inv_ids)} investigations — "
                       "a probable correlation needing confirmation; "
                       "it does not prove identity.")
        correlations.append({
            "id": _corr_id(kind, eid), "kind": kind, "confidence": conf,
            "entities": [ent] + [obs[b]["entity"] for b in bridges
                                 if kind == "bridge"],
            "investigation_ids": inv_ids, "case_ids": slot["case_ids"],
            "cross_case": cross_case, "evidence": slot["evidence"],
            "explanation_el": expl_el, "explanation_en": expl_en,
        })
    correlations += _similar_names(case_id, obs, by_inv)
    if confidence:
        correlations = [c for c in correlations
                        if c["confidence"] == confidence]
    order = {"επιβεβαιωμένο": 0, "πιθανό": 1}
    correlations.sort(key=lambda c: (order.get(c["confidence"], 2),
                                     -len(c["investigation_ids"]),
                                     c["entities"][0]["id"]))
    return correlations


# ------------------------------------------------------------ graph analysis
def analyse_graph(nodes: list[dict], edges: list[dict]) -> list[dict]:
    """Degree centrality, Brandes betweenness, articulation points."""
    ids = [n["id"] for n in nodes]
    adjacency: dict[str, set[str]] = {i: set() for i in ids}
    for edge in edges:
        s, t = edge.get("source"), edge.get("target")
        if s in adjacency and t in adjacency and s != t:
            adjacency[s].add(t)
            adjacency[t].add(s)
    n = len(ids)
    betweenness = {i: 0.0 for i in ids}
    for source in ids:  # Brandes, unweighted
        stack, pred = [], {i: [] for i in ids}
        sigma = dict.fromkeys(ids, 0.0)
        sigma[source] = 1.0
        dist = dict.fromkeys(ids, -1)
        dist[source] = 0
        queue = deque([source])
        while queue:
            v = queue.popleft()
            stack.append(v)
            for w in adjacency[v]:
                if dist[w] < 0:
                    queue.append(w)
                    dist[w] = dist[v] + 1
                if dist[w] == dist[v] + 1:
                    sigma[w] += sigma[v]
                    pred[w].append(v)
        delta = dict.fromkeys(ids, 0.0)
        while stack:
            w = stack.pop()
            for v in pred[w]:
                if sigma[w]:
                    delta[v] += (sigma[v] / sigma[w]) * (1 + delta[w])
            if w != source:
                betweenness[w] += delta[w]
    if n > 2:
        scale = 1.0 / ((n - 1) * (n - 2))
        betweenness = {k: v * scale for k, v in betweenness.items()}

    articulation: set[str] = set()
    disc, low, parent, timer = {}, {}, {}, [0]

    def dfs(u: str) -> None:
        timer[0] += 1
        disc[u] = low[u] = timer[0]
        children = 0
        for v in adjacency[u]:
            if v not in disc:
                parent[v] = u
                children += 1
                dfs(v)
                low[u] = min(low[u], low[v])
                if parent.get(u) is None and children > 1:
                    articulation.add(u)
                if parent.get(u) is not None and low[v] >= disc[u]:
                    articulation.add(u)
            elif v != parent.get(u):
                low[u] = min(low[u], disc[v])

    for i in ids:
        if i not in disc:
            parent[i] = None
            dfs(i)

    by_id = {node["id"]: node for node in nodes}
    analysis = []
    for i in ids:
        degree = len(adjacency[i])
        analysis.append({
            "id": i, "type": by_id[i].get("type", ""),
            "value": by_id[i].get("value", ""), "degree": degree,
            "degree_centrality": round(degree / (n - 1), 4) if n > 1 else 0.0,
            "betweenness": round(betweenness[i], 4),
            "bridge": i in articulation or betweenness[i] > 0,
            "articulation": i in articulation,
        })
    analysis.sort(key=lambda a: (-a["degree"], -a["betweenness"], a["id"]))
    return analysis


INVESTIGABLE = {"username", "email", "domain", "ip", "phone", "url", "wallet",
                "iban", "taxid", "company", "hash", "plate", "vin", "person"}


def transforms_for(node: dict) -> list[str]:
    """Available Maltego-style transforms for a graph node."""
    actions = []
    if node.get("type") in INVESTIGABLE:
        actions.append("investigate")
    actions += ["pivots", "cross_case", "watch", "copy",
                "open_investigations", "manual_link"]
    return actions
