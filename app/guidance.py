"""Investigation guidance engine (v2.15.0) — offline, rule-based.

Honest by design: this is NOT an AI. It is a deterministic rule engine
that reads what is already in the case (investigations, entities,
pending pivots, template checklist, evidence, watch state, manual
checks, correlations, dossier completeness) and proposes ranked next
steps with an explicit "why", the expected gain, the effort, and —
where possible — a one-click action. Every suggestion can be traced
to a named rule; nothing is invented, and probable findings are never
presented as identification.

Dismissed / snoozed / done suggestions are remembered per case in
``guidance_dismissals`` so the investigator is not nagged twice.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone

from . import collab, db, entities

GOALS = ("identity", "location", "connection", "evidence", "monitoring")
URGENCIES = ("low", "normal", "high", "critical")
HAVE_TYPES = ("phone", "email", "username", "person", "domain", "url",
              "plate", "wallet", "iban", "image", "document", "nothing")

# Pivot value by entity type: identifiers that unlock identity/infra first.
_TYPE_VALUE = {
    "email": 95, "phone": 92, "username": 90, "wallet": 88, "iban": 86,
    "domain": 84, "person": 82, "taxid": 80, "plate": 78, "url": 76,
    "ip": 72, "company": 70, "vin": 68, "hash": 64, "image": 50,
    "file": 48,
}


def _l(lang, el, en):
    return en if lang == "en" else el


def _key(rule: str, subject: str = "") -> str:
    digest = hashlib.sha256(
        f"{rule}|{subject}".encode("utf-8")).hexdigest()[:12]
    return f"{rule}:{digest}"


# One "next step" suggestion; score decides priority.
def _sug(lang, rule, subject, score, effort, value, title, why, learn,
         action=None, manual_steps=None, warning=None, category="gap"):
    return {
        "key": _key(rule, subject), "rule": rule, "category": category,
        "score": int(score),
        "priority": 1 if score >= 85 else 2 if score >= 65 else 3,
        "effort": effort, "value": value,
        "title": title, "why": why, "learn": learn,
        "action": action or {"kind": "manual"},
        "manual_steps": manual_steps or [],
        "warning": warning or "",
    }


# ------------------------------------------------------------------ dismissals
def dismissals(case_id: int) -> dict:
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT * FROM guidance_dismissals WHERE case_id=?",
            (case_id,)).fetchall()
    return {r["suggestion_key"]: dict(r) for r in rows}


# The investigator can dismiss, snooze or complete a suggestion.
def set_dismissal(case_id: int, key: str, state: str, actor: str,
                  snooze_days: int = 7) -> dict:
    if state not in ("dismissed", "snoozed", "done"):
        raise ValueError("state: dismissed|snoozed|done")
    now = db.utcnow()
    until = ""
    if state == "snoozed":
        until = (datetime.now(timezone.utc)
                 + timedelta(days=max(1, min(90, snooze_days)))
                 ).strftime("%Y-%m-%dT%H:%M:%SZ")
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO guidance_dismissals (case_id, suggestion_key, "
            "state, snooze_until, username, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?,?) ON CONFLICT(case_id, suggestion_key) "
            "DO UPDATE SET state=excluded.state, "
            "snooze_until=excluded.snooze_until, "
            "username=excluded.username, updated_at=excluded.updated_at",
            (case_id, key, state, until, actor, now, now))
    db.audit(actor, f"guidance_{state}", case_id=case_id, details=key)
    return {"key": key, "state": state, "snooze_until": until}


def clear_dismissal(case_id: int, key: str, actor: str) -> bool:
    with db.connect() as conn:
        cur = conn.execute(
            "DELETE FROM guidance_dismissals WHERE case_id=? "
            "AND suggestion_key=?", (case_id, key))
    if cur.rowcount:
        db.audit(actor, "guidance_restored", case_id=case_id, details=key)
    return bool(cur.rowcount)


def _is_hidden(entry: dict | None) -> bool:
    if not entry:
        return False
    if entry["state"] in ("dismissed", "done"):
        return True
    if entry["state"] == "snoozed":
        return (entry.get("snooze_until") or "") > db.utcnow()
    return False


# ------------------------------------------------------------------ case state
def _case_state(case_id: int) -> dict:
    with db.connect() as conn:
        case = conn.execute("SELECT * FROM cases WHERE id=?",
                            (case_id,)).fetchone()
        inv_rows = conn.execute(
            "SELECT * FROM investigations WHERE case_id=? "
            "AND COALESCE(deleted_at,'')='' ORDER BY id",
            (case_id,)).fetchall()
        pivot_rows = conn.execute(
            "SELECT * FROM pivots WHERE case_id=? ORDER BY id",
            (case_id,)).fetchall()
        evidence = conn.execute(
            "SELECT COUNT(*) AS c FROM web_evidence WHERE case_id=?",
            (case_id,)).fetchone()["c"]
        notes = conn.execute(
            "SELECT COUNT(*) AS c FROM notes WHERE case_id=?",
            (case_id,)).fetchone()["c"]
        links = conn.execute(
            "SELECT COUNT(*) AS c FROM entity_links WHERE case_id=?",
            (case_id,)).fetchone()["c"]
        audit_actions = {r[0] for r in conn.execute(
            "SELECT DISTINCT action FROM audit_log WHERE case_id=?",
            (case_id,)).fetchall()}
        map_points = conn.execute(
            "SELECT COUNT(*) AS c FROM map_points WHERE case_id=?",
            (case_id,)).fetchone()["c"]
        timeline_events = conn.execute(
            "SELECT COUNT(*) AS c FROM timeline_events WHERE case_id=?",
            (case_id,)).fetchone()["c"]
    investigations = [db.investigation_to_dict(r) for r in inv_rows]
    pivots = [dict(r) for r in pivot_rows]
    investigated = {(i["type"],
                     entities.normalize_target(i["type"], i["target"]))
                    for i in investigations}
    types_done = {i["type"] for i in investigations}
    ents: dict[tuple, dict] = {}
    statuses = {"found": 0, "possible": 0, "unknown": 0, "not-found": 0}
    for inv in investigations:
        result = inv.get("result") or {}
        for ent in result.get("entities") or []:
            if isinstance(ent, dict) and ent.get("type") and ent.get("value"):
                norm = entities.normalize_target(ent["type"],
                                                 str(ent["value"]))
                ents.setdefault((ent["type"], norm),
                                {"type": ent["type"],
                                 "value": str(ent["value"]),
                                 "normalized": norm,
                                 "from_investigation": inv["id"]})
        for section in result.get("sections") or []:
            for item in section.get("items") or []:
                st = item.get("status")
                if st in statuses:
                    statuses[st] += 1
    return {
        "case": dict(case) if case else {},
        "investigations": investigations, "pivots": pivots,
        "pending_pivots": [p for p in pivots if p["status"] == "pending"],
        "investigated": investigated, "types_done": types_done,
        "entities": ents, "statuses": statuses,
        "evidence_count": evidence, "notes_count": notes,
        "links_count": links, "audit_actions": audit_actions,
        "map_points": map_points, "timeline_events": timeline_events,
        "checklist": collab.checklist_items(case_id),
    }


def _pending_pivot_for(state, type_, value):
    norm = entities.normalize_target(type_, value)
    for p in state["pending_pivots"]:
        if p["type"] == type_ and p["normalized"] == norm:
            return p
    return None


def _investigate_action(state, type_, value):
    pivot = _pending_pivot_for(state, type_, value)
    if pivot:
        return {"kind": "pivot", "pivot_id": pivot["id"],
                "type": type_, "value": value}
    return {"kind": "investigate", "type": type_, "value": value}


def _has_entity(state, type_):
    return [e for e in state["entities"].values() if e["type"] == type_]


# ------------------------------------------------------------------ playbooks
# Each step: (id, el, en, done_when(state)->bool). Done steps are never
# re-suggested; the playbook adapts to what already happened.
def _done_types(*types):
    return lambda s: bool(s["types_done"] & set(types))


def _done_manual(s):
    return any(i.get("manual_checks") for i in s["investigations"])


_PLAYBOOKS = {
    "fraud": [
        ("preserve", "Διατήρησε αποδείξεις θύματος (μηνύματα, αποδείξεις συναλλαγών) πριν διαγραφούν",
         "Preserve victim evidence (messages, transaction receipts) before deletion",
         lambda s: s["evidence_count"] > 0 or s["notes_count"] > 0),
        ("money", "Έρευνα IBAN/wallet παραλήπτη",
         "Investigate recipient IBAN/wallet", _done_types("iban", "wallet")),
        ("contact", "Έρευνα τηλεφώνου/email δράστη (+ foritotita χειροκίνητα)",
         "Investigate suspect phone/email (+ foritotita manually)",
         _done_types("phone", "email")),
        ("listing", "Domain/URL αγγελίας + καταγραφή web αποδεικτικού",
         "Listing domain/URL + web evidence capture",
         lambda s: bool(s["types_done"] & {"domain", "url"})
         and s["evidence_count"] > 0),
        ("seller", "Username/social πωλητή και συσχετίσεις",
         "Seller username/social and correlations", _done_types("username")),
        ("company", "ΑΦΜ/VAT τυχόν «εταιρείας» στο VIES",
         "Tax ID/VAT of any claimed company in VIES", _done_types("taxid")),
        ("watch", "Watch σε wallet/domain για νέες κινήσεις",
         "Watch wallet/domain for new activity",
         lambda s: any(i.get("watched") for i in s["investigations"])),
        ("dossier", "Φάκελος με χρονολόγιο και ποσά ζημίας",
         "Dossier with timeline and loss amounts",
         lambda s: bool(s["audit_actions"] & {"case_exported_zip",
                                              "dossier_exported"})),
    ],
    "missing": [
        ("authorities", "Ενημέρωση αρμόδιων αρχών — ο χρόνος είναι κρίσιμος, μην περιμένεις την OSINT έρευνα",
         "Notify competent authorities — time is critical, do not wait for OSINT",
         lambda s: s["checklist"]["done"] > 0),
        ("profiles", "Username/social προφίλ, τελευταία δημόσια δραστηριότητα",
         "Username/social profiles, last public activity",
         _done_types("username", "person")),
        ("contact", "Τηλέφωνο/email: πάροχος (foritotita) και συνδεδεμένα social",
         "Phone/email: provider (foritotita) and linked socials",
         _done_types("phone", "email")),
        ("photo", "Φωτογραφίες: EXIF/GPS και reverse image",
         "Photos: EXIF/GPS and reverse image", _done_types("image")),
        ("map", "Χάρτης τελευταίας θέασης + χρονολόγιο 72 ωρών",
         "Last-sighting map + 72-hour timeline",
         lambda s: s["map_points"] > 0 or s["timeline_events"] > 0),
        ("watch", "Watch σε προφίλ για νέα δραστηριότητα",
         "Watch profiles for new activity",
         lambda s: any(i.get("watched") for i in s["investigations"])),
    ],
    "cyber": [
        ("hashes", "Hashes ύποπτων αρχείων + δημόσιες βάσεις",
         "Suspicious file hashes + public databases", _done_types("hash", "file")),
        ("infra", "Domain/IP υποδομής: DNS, RDAP, Shodan, crt.sh",
         "Infrastructure domain/IP: DNS, RDAP, Shodan, crt.sh",
         _done_types("domain", "ip")),
        ("url", "URL phishing/C2: urlscan, Wayback, αποδεικτικό",
         "Phishing/C2 URL: urlscan, Wayback, evidence",
         lambda s: "url" in s["types_done"] and s["evidence_count"] > 0),
        ("sender", "Email αποστολέα: headers, domain, SPF/DMARC",
         "Sender email: headers, domain, SPF/DMARC", _done_types("email")),
        ("watch", "Watch σε domain/IP για αλλαγές",
         "Watch domain/IP for changes",
         lambda s: any(i.get("watched") for i in s["investigations"])),
        ("stix", "Εξαγωγή STIX/CSV δεικτών για ανταλλαγή",
         "Export STIX/CSV indicators for sharing",
         lambda s: bool(s["audit_actions"] & {"stix_exported", "csv_exported"})),
    ],
    "vehicle": [
        ("plate", "Πινακίδα + OpenCar χειροκίνητα (κατάσταση/ασφάλιση/ΚΤΕΟ)",
         "Plate + OpenCar manually (status/insurance/KTEO)",
         lambda s: "plate" in s["types_done"] and _done_manual(s)),
        ("vin", "Αποκωδικοποίηση VIN", "Decode VIN", _done_types("vin")),
        ("listings", "Αγγελίες πώλησης: username/τηλέφωνο πωλητή",
         "Sale listings: seller username/phone",
         _done_types("username", "phone")),
        ("map", "Χάρτης κλοπής/θεάσεων + χρονολόγιο",
         "Theft/sighting map + timeline",
         lambda s: s["map_points"] > 0 or s["timeline_events"] > 0),
        ("watch", "Watch σε username/τηλέφωνο πωλητή",
         "Watch seller username/phone",
         lambda s: any(i.get("watched") for i in s["investigations"])),
    ],
    "extortion": [
        ("preserve", "Διατήρηση απειλών με hash (χωρίς ευαίσθητο υλικό)· στήριξε το θύμα: μην πληρώνει, μην διαγράφει",
         "Preserve threats with hash (no sensitive material); support victim: no payment, no deletion",
         lambda s: s["evidence_count"] > 0 or s["notes_count"] > 0),
        ("username", "Username δράστη σε όλες τις πλατφόρμες",
         "Suspect username across platforms", _done_types("username")),
        ("contact", "Email/τηλέφωνο δράστη, συνδεδεμένα social",
         "Suspect email/phone, linked socials", _done_types("email", "phone")),
        ("money", "Wallet/IBAN απαίτησης: συναλλαγές, συσχετίσεις",
         "Demand wallet/IBAN: transactions, correlations",
         _done_types("wallet", "iban")),
        ("watch", "Watch σε προφίλ/wallet δράστη",
         "Watch suspect profile/wallet",
         lambda s: any(i.get("watched") for i in s["investigations"])),
    ],
    "trafficking": [
        ("listings", "Καταγραφή αγγελιών + web αποδεικτικό (μόνο δημόσιες πηγές, καμία επαφή)",
         "Record listings + web evidence (public sources only, no contact)",
         lambda s: s["evidence_count"] > 0),
        ("sellers", "Username πωλητών σε πλατφόρμες",
         "Seller usernames across platforms", _done_types("username")),
        ("contact", "Τηλέφωνο/email πωλητή, foritotita χειροκίνητα",
         "Seller phone/email, foritotita manually",
         _done_types("phone", "email")),
        ("money", "Wallet/IBAN πληρωμών, ροές συναλλαγών",
         "Payment wallet/IBAN, transaction flows",
         _done_types("wallet", "iban")),
        ("network", "Γράφημα δικτύου + συσχετίσεις υποθέσεων",
         "Network graph + cross-case correlations",
         lambda s: s["links_count"] > 0),
        ("watch", "Watch σε προφίλ/wallet για νέες αγγελίες",
         "Watch profiles/wallets for new listings",
         lambda s: any(i.get("watched") for i in s["investigations"])),
    ],
    "general": [
        ("goal", "Ορισμός στόχου και νομικής βάσης",
         "Define goal and legal basis",
         lambda s: bool((s["case"].get("legal_basis") or "").strip())),
        ("first", "Πρώτες έρευνες κεντρικών στόχων",
         "First lookups of central targets",
         lambda s: len(s["investigations"]) > 0),
        ("pivots", "Pivots και βαθύτερες έρευνες",
         "Pivots and deeper lookups",
         lambda s: any(p["status"] == "investigated" for p in s["pivots"])),
        ("graph", "Γράφημα οντοτήτων και χειροκίνητες σχέσεις",
         "Entity graph and manual relationships",
         lambda s: s["links_count"] > 0),
        ("dossier", "Φάκελος + έλεγχος ακεραιότητας",
         "Dossier + integrity check",
         lambda s: "integrity_checked" in s["audit_actions"]),
    ],
}


# Progress through the checklist of the case's template.
def playbook_view(state, lang):
    template_id = (state["case"].get("template_id") or "general")
    steps = _PLAYBOOKS.get(template_id) or _PLAYBOOKS["general"]
    out = []
    for sid, el, en, done_when in steps:
        try:
            done = bool(done_when(state))
        except Exception:
            done = False
        out.append({"id": sid, "label": _l(lang, el, en), "done": done})
    return {"scenario": template_id if template_id in _PLAYBOOKS
            else "general", "steps": out,
            "done": sum(1 for s in out if s["done"]), "total": len(out)}


# ------------------------------------------------------------------ progress
def progress_view(state, lang, completeness=None):
    case = state["case"]
    invs = state["investigations"]
    pivots = state["pivots"]
    resolved = sum(1 for p in pivots if p["status"] != "pending")
    checklist = state["checklist"]
    comp = {c["key"]: bool(c["done"]) for c in (completeness or [])}
    parts = []

    def part(pid, el, en, done, total, weight):
        if total <= 0:
            return
        parts.append({"id": pid, "label": _l(lang, el, en),
                      "done": done, "total": total, "weight": weight,
                      "percent": round(100 * done / total)})

    part("legal", "Νομική βάση", "Legal basis",
         1 if (case.get("legal_basis") or "").strip() else 0, 1, 5)
    part("investigations", "Έρευνες ξεκίνησαν", "Investigations started",
         1 if invs else 0, 1, 10)
    part("pivots", "Pivots διερευνημένα/απορριφθέντα",
         "Pivots investigated/dismissed", resolved, len(pivots), 20)
    part("checklist", "Checklist προτύπου", "Template checklist",
         checklist["done"], checklist["total"], 25)
    part("evidence", "Αποδεικτικά διατηρημένα", "Evidence preserved",
         1 if state["evidence_count"] else 0, 1, 10)
    part("starred", "Σημαντικά ευρήματα με αστέρι", "Starred key findings",
         1 if any(i.get("starred_findings") for i in invs) else 0, 1, 5)
    part("summary", "Εκτελεστική σύνοψη", "Executive summary",
         1 if (case.get("executive_summary") or "").strip()
         else 0, 1, 10)
    part("integrity", "Έλεγχος ακεραιότητας", "Integrity check",
         1 if comp.get("integrity") or
         "integrity_checked" in state["audit_actions"] else 0, 1, 5)
    part("export", "Φάκελος/ZIP εξαγόμενος", "Dossier/ZIP exported",
         1 if comp.get("export") or state["audit_actions"] &
         {"case_exported_zip", "dossier_exported", "report_exported"}
         else 0, 1, 10)
    total_weight = sum(p["weight"] for p in parts) or 1
    percent = round(sum(p["weight"] * p["done"] / p["total"]
                        for p in parts) * 100 / total_weight)
    return {"percent": percent, "parts": parts}


# ------------------------------------------------------------------ rules
def _rules(state, lang, correlations, completeness):
    case = state["case"]
    invs = state["investigations"]
    types = state["types_done"]
    out = []
    add = out.append

    # --- empty case -------------------------------------------------------
    if not invs:
        template_id = case.get("template_id") or ""
        suggested = []
        tpl = collab.get_template(template_id)
        if tpl:
            suggested = collab._template_view(tpl, lang)["suggested"]
        add(_sug(
            lang, "start_first", str(case.get("id")), 90, "low", "high",
            _l(lang, "Ξεκίνα με το πρώτο στοιχείο που έχεις",
               "Start with the first lead you have"),
            _l(lang, "Η υπόθεση δεν έχει ακόμη καμία έρευνα. "
                     "Κάθε στοιχείο (τηλέφωνο, email, username, "
                     "πινακίδα…) ανοίγει αλυσίδα pivots.",
               "The case has no investigations yet. Every lead "
               "(phone, email, username, plate…) opens a pivot chain."),
            _l(lang, "Πρώτες οντότητες και κατεύθυνση έρευνας.",
               "First entities and investigation direction."),
            action={"kind": "focus_target"},
            manual_steps=[_l(
                lang,
                "Επικόλλησε το στοιχείο στην κεντρική μπάρα — ο τύπος "
                "ανιχνεύεται αυτόματα." +
                ((" Για αυτό το πρότυπο προτείνονται: " +
                  ", ".join(s["hint"] for s in suggested[:4]) + ".")
                 if suggested else ""),
                "Paste the lead into the central bar — the type is "
                "detected automatically." +
                ((" For this template, suggested: " +
                  ", ".join(s["hint"] for s in suggested[:4]) + ".")
                 if suggested else ""))],
            category="start"))
        if not template_id:
            add(_sug(
                lang, "start_template", str(case.get("id")), 70, "low",
                "medium",
                _l(lang, "Διάλεξε πρότυπο υπόθεσης (απάτη, αγνοούμενος…)",
                   "Pick a case template (fraud, missing person…)"),
                _l(lang, "Το πρότυπο δίνει checklist βημάτων και "
                         "προτεινόμενες έρευνες για το σενάριό σου.",
                   "A template gives a step checklist and suggested "
                   "lookups for your scenario."),
                _l(lang, "Δομημένο πλάνο αντί για κενή σελίδα.",
                   "A structured plan instead of a blank page."),
                action={"kind": "tab", "tab": "summary"},
                category="start"))
        return out

    # --- pending pivots (top by type value) -------------------------------
    pending = sorted(state["pending_pivots"],
                     key=lambda p: -_TYPE_VALUE.get(p["type"], 40))
    for pivot in pending[:5]:
        add(_sug(
            lang, "pending_pivot", f"{pivot['type']}:{pivot['normalized']}",
            55 + _TYPE_VALUE.get(pivot["type"], 40) // 3, "low", "high",
            _l(lang, f"Τρέξε το pivot {pivot['type']}: {pivot['value']}",
               f"Run pivot {pivot['type']}: {pivot['value']}"),
            _l(lang, "Η οντότητα βρέθηκε μέσα σε ευρήματα αλλά δεν έχει "
                     "ερευνηθεί ακόμη — είναι ο πιο άμεσος δρόμος "
                     "επέκτασης της αλυσίδας.",
               "This entity appeared in findings but has not been "
               "investigated yet — the most direct way to extend "
               "the chain."),
            _l(lang, "Νέες οντότητες/συνδέσεις γύρω από αυτό το στοιχείο.",
               "New entities/links around this lead."),
            action={"kind": "pivot", "pivot_id": pivot["id"],
                    "type": pivot["type"], "value": pivot["value"]},
            category="pivot"))

    # --- per-type gaps ------------------------------------------------------
    for inv in invs:
        result = inv.get("result") or {}
        t, target = inv["type"], inv["target"]
        if t == "phone" and result.get("foritotita") \
                and not inv.get("manual_checks"):
            add(_sug(
                lang, "phone_foritotita", target, 88, "medium", "high",
                _l(lang, f"Κατάγραψε πάροχο για {target} (foritotita.gr)",
                   f"Record provider for {target} (foritotita.gr)"),
                _l(lang, "Το πρόθεμα δείχνει μόνο αρχική εκχώρηση. Ο "
                         "τρέχων πάροχος φορητότητας είναι κρίσιμος για "
                         "επίσημο αίτημα άρσης/στοιχείων.",
                   "The prefix only shows original allocation. The "
                   "current portability provider is key for an official "
                   "data request."),
                _l(lang, "Τρέχων πάροχος + αν έγινε φορητότητα.",
                   "Current provider + whether it was ported."),
                action={"kind": "open_investigation",
                        "investigation_id": inv["id"]},
                manual_steps=[
                    _l(lang, "Άνοιξε την έρευνα τηλεφώνου, πάτα "
                             "«foritotita.gr», λύσε το CAPTCHA εσύ "
                             "(δεν αυτοματοποιείται).",
                       "Open the phone investigation, press "
                       "“foritotita.gr”, solve the CAPTCHA yourself "
                       "(it is never automated)."),
                    _l(lang, "Γράψε πάροχο φορητότητας/αρχικής εκχώρησης "
                             "και αποθήκευσε τη χειροκίνητη καταγραφή.",
                       "Enter portability/original provider and save "
                       "the manual recording.")],
                category="manual"))
        if t == "plate" and result.get("opencar") \
                and not inv.get("manual_checks"):
            add(_sug(
                lang, "plate_opencar", target, 88, "medium", "high",
                _l(lang, f"Κατάγραψε OpenCar για {target}",
                   f"Record OpenCar for {target}"),
                _l(lang, "Κατάσταση/ασφάλιση/ΚΤΕΟ/VIN από επίσημη πηγή "
                         "δεν έχουν καταγραφεί. Η πινακίδα μόνη της δεν "
                         "ταυτοποιεί κάτοχο.",
                   "Status/insurance/KTEO/VIN from the official source "
                   "are not recorded. A plate alone never identifies "
                   "an owner."),
                _l(lang, "Κατάσταση οχήματος, ασφάλιση, ΚΤΕΟ, πιθανό VIN.",
                   "Vehicle status, insurance, KTEO, possible VIN."),
                action={"kind": "open_investigation",
                        "investigation_id": inv["id"]},
                manual_steps=[
                    _l(lang, "Άνοιξε την έρευνα πινακίδας → OpenCar/gov.gr.",
                       "Open the plate investigation → OpenCar/gov.gr."),
                    _l(lang, "Συμπλήρωσε τα πεδία και αποθήκευσε.",
                       "Fill the fields and save.")],
                category="manual"))
        if t == "image":
            summary = (result.get("summary") or "")
            has_gps = "GPS" in summary and "χωρίς GPS" not in summary \
                and "no GPS" not in summary.lower()
            if not has_gps:
                add(_sug(
                    lang, "image_reverse", str(inv["id"]), 72, "medium",
                    "medium",
                    _l(lang, "Reverse image search για την εικόνα",
                       "Reverse image search for the photo"),
                    _l(lang, "Χωρίς GPS/EXIF, η αντίστροφη αναζήτηση "
                             "εικόνας είναι ο δρόμος για προέλευση/"
                             "παλαιότερες εμφανίσεις.",
                       "Without GPS/EXIF, reverse image search is the "
                       "route to origin/earlier appearances."),
                    _l(lang, "Πού αλλού εμφανίστηκε η εικόνα και από πότε.",
                       "Where else the image appeared and since when."),
                    action={"kind": "open_investigation",
                            "investigation_id": inv["id"]},
                    manual_steps=[_l(
                        lang, "Στην έρευνα εικόνας άνοιξε Lens/TinEye/"
                              "Yandex και κατέγραψε ευρήματα σε σημείωση.",
                        "In the image investigation open Lens/TinEye/"
                        "Yandex and record findings in a note.")],
                    warning=_l(lang, "Τα EXIF είναι ένδειξη, όχι απόδειξη· "
                                     "μπορούν να αλλοιωθούν.",
                               "EXIF is an indication, not proof; it can "
                               "be altered."),
                    category="manual"))
            else:
                add(_sug(
                    lang, "image_gps_map", str(inv["id"]), 80, "low",
                    "high",
                    _l(lang, "Βάλε το GPS της εικόνας στον χάρτη υπόθεσης",
                       "Put the photo GPS on the case map"),
                    _l(lang, "Η εικόνα έχει συντεταγμένες EXIF — στον "
                             "χάρτη συνδέονται με υπόλοιπα σημεία.",
                       "The photo has EXIF coordinates — on the map "
                       "they connect with other points."),
                    _l(lang, "Τοποθεσία λήψης σε σχέση με την υπόθεση.",
                       "Capture location in case context."),
                    action={"kind": "tab", "tab": "map"},
                    warning=_l(lang, "EXIF = ένδειξη, επαλήθευσε με "
                                     "δεύτερη πηγή.",
                               "EXIF = indication, verify with a second "
                               "source."),
                    category="location"))
        if t == "url" and state["evidence_count"] == 0:
            add(_sug(
                lang, "url_capture", target, 90, "low", "high",
                _l(lang, "Κατάγραψε τη σελίδα ως αποδεικτικό τώρα",
                   "Capture the page as evidence now"),
                _l(lang, "Οι σελίδες αλλάζουν/κατεβαίνουν. Screenshot + "
                         "HTML + SHA-256 κλειδώνουν το περιεχόμενο με "
                         "χρονική σήμανση.",
                   "Pages change/disappear. Screenshot + HTML + "
                   "SHA-256 lock the content with a timestamp."),
                _l(lang, "Αποδεικτικό με hash, έτοιμο για φάκελο.",
                   "Hashed evidence, dossier-ready."),
                action={"kind": "capture", "value": target},
                category="evidence"))

    # email -> username / domain
    for inv in invs:
        if inv["type"] != "email":
            continue
        local = inv["target"].split("@")[0]
        domain = inv["target"].split("@")[-1]
        if ("username", entities.normalize_target("username", local)) \
                not in state["investigated"]:
            add(_sug(
                lang, "email_username", inv["target"], 78, "low", "high",
                _l(lang, f"Έρευνα username «{local}» από το email",
                   f"Investigate username “{local}” from the email"),
                _l(lang, "Το τοπικό μέρος email συχνά επαναχρησιμοποιείται "
                         "ως username σε πλατφόρμες.",
                   "The email local part is often reused as a "
                   "platform username."),
                _l(lang, "Πιθανά προφίλ του ίδιου προσώπου (πιθανά, όχι "
                         "επιβεβαιωμένα).",
                   "Possible profiles of the same person (probable, "
                   "not confirmed)."),
                action=_investigate_action(state, "username", local),
                warning=_l(lang, "Ίδιο username ≠ ίδιο πρόσωπο. "
                                 "Επαλήθευσε χειροκίνητα.",
                           "Same username ≠ same person. Verify manually."),
                category="identity"))
        if ("domain", entities.normalize_target("domain", domain)) \
                not in state["investigated"] \
                and domain.lower() not in (
                    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com",
                    "icloud.com", "proton.me", "protonmail.com"):
            add(_sug(
                lang, "email_domain", inv["target"], 74, "low", "medium",
                _l(lang, f"Έρευνα domain {domain} του email",
                   f"Investigate email domain {domain}"),
                _l(lang, "Ιδιωτικό domain = υποδομή: WHOIS, DNS, "
                         "πιστοποιητικά, άλλα email του ίδιου domain.",
                   "A private domain is infrastructure: WHOIS, DNS, "
                   "certificates, other mailboxes on it."),
                _l(lang, "Ιδιοκτήτης/υποδομή πίσω από το email.",
                   "Owner/infrastructure behind the email."),
                action=_investigate_action(state, "domain", domain),
                category="connection"))

    # domain -> ip / capture
    for inv in invs:
        if inv["type"] != "domain":
            continue
        ips = [e for e in _has_entity(state, "ip")
               if ("ip", e["normalized"]) not in state["investigated"]]
        if ips and "ip" not in types:
            add(_sug(
                lang, "domain_ip", inv["target"], 76, "low", "medium",
                _l(lang, f"Έρευνα IP {ips[0]['value']} του domain",
                   f"Investigate domain IP {ips[0]['value']}"),
                _l(lang, "Η IP δείχνει hosting/πάροχο και άλλα domain "
                         "στον ίδιο server (shared hosting = προσοχή).",
                   "The IP shows hosting/provider and other domains "
                   "on the same server (shared hosting = caution)."),
                _l(lang, "Υποδομή και πιθανά συνδεδεμένα domain.",
                   "Infrastructure and possibly linked domains."),
                action=_investigate_action(state, "ip", ips[0]["value"]),
                category="connection"))
        if state["evidence_count"] == 0:
            add(_sug(
                lang, "domain_capture", inv["target"], 82, "low", "high",
                _l(lang, f"Καταγραφή αποδεικτικού https://{inv['target']}",
                   f"Capture evidence https://{inv['target']}"),
                _l(lang, "Πριν αλλάξει/κατέβει το site, κλείδωσέ το με "
                         "screenshot+hash.",
                   "Before the site changes/disappears, lock it with "
                   "screenshot+hash."),
                _l(lang, "Αποδεικτικό περιεχομένου με χρονική σήμανση.",
                   "Timestamped content evidence."),
                action={"kind": "capture",
                        "value": f"https://{inv['target']}"},
                category="evidence"))

    # username probable profiles -> manual verification
    if "username" in types and state["statuses"]["possible"] >= 3:
        add(_sug(
            lang, "username_verify", "possible", 84, "medium", "high",
            _l(lang, "Επαλήθευσε χειροκίνητα τα «πιθανά» προφίλ",
               "Manually verify the “probable” profiles"),
            _l(lang, f"Υπάρχουν {state['statuses']['possible']} πιθανά "
                     "ευρήματα. Πιθανό προφίλ δεν είναι ταυτοποίηση — "
                     "άνοιξε τα ισχυρότερα και σύγκρινε avatar, "
                     "περιγραφή, συνδέσμους, ύφος.",
               f"There are {state['statuses']['possible']} probable "
               "findings. A probable profile is not identification — "
               "open the strongest and compare avatar, bio, links, "
               "style."),
            _l(lang, "Ποια προφίλ είναι πραγματικά του ίδιου προσώπου.",
               "Which profiles truly belong to the same person."),
            action={"kind": "tab", "tab": "investigations"},
            manual_steps=[
                _l(lang, "Άνοιξε κάθε πιθανό προφίλ σε νέα καρτέλα.",
                   "Open each probable profile in a new tab."),
                _l(lang, "Σημείωσε ⭐ μόνο όσα επαληθεύσεις με 2+ "
                         "ανεξάρτητα στοιχεία.",
                   "Star ⭐ only those verified by 2+ independent "
                   "signals.")],
            warning=_l(lang, "Μην ταυτοποιείς από πιθανά. Δεύτερη πηγή "
                             "πάντα.",
                       "Never identify from probable matches. Always a "
                       "second source."),
            category="identity"))

    # person -> candidate usernames
    if "person" in types and "username" not in types:
        candidates = [e for e in _has_entity(state, "username")
                      if ("username", e["normalized"])
                      not in state["investigated"]]
        if candidates:
            add(_sug(
                lang, "person_usernames", candidates[0]["value"], 80,
                "low", "high",
                _l(lang, f"Έρευνα υποψήφιου username "
                         f"«{candidates[0]['value']}»",
                   f"Investigate candidate username "
                   f"“{candidates[0]['value']}”"),
                _l(lang, "Από το όνομα προέκυψαν παραλλαγές "
                         "transliteration· τα υποψήφια usernames είναι "
                         "ο δρόμος προς λογαριασμούς.",
                   "Name transliteration variants produced candidate "
                   "usernames — the route to accounts."),
                _l(lang, "Πιθανοί λογαριασμοί (ομώνυμοι συχνοί).",
                   "Possible accounts (namesakes are common)."),
                action=_investigate_action(state, "username",
                                           candidates[0]["value"]),
                warning=_l(lang, "Ομώνυμοι είναι συχνοί — πιθανό ≠ "
                                 "επιβεβαιωμένο.",
                           "Namesakes are common — probable ≠ confirmed."),
                category="identity"))

    # company <-> taxid
    if "company" in types and "taxid" not in types:
        add(_sug(
            lang, "company_taxid", "company", 72, "medium", "medium",
            _l(lang, "Βρες ΑΦΜ εταιρείας (ΓΕΜΗ) και επαλήθευσε VIES",
               "Find company tax ID (GEMI) and verify in VIES"),
            _l(lang, "Χωρίς ΑΦΜ η εταιρεία μένει όνομα. Το VIES δίνει "
                     "επίσημη επιβεβαίωση και δηλωμένα στοιχεία.",
               "Without a tax ID the company is just a name. VIES "
               "gives official confirmation and declared details."),
            _l(lang, "Επίσημη ταυτότητα εταιρείας.",
               "Official company identity."),
            action={"kind": "focus_target", "type": "taxid"},
            manual_steps=[_l(lang, "Αναζήτησε στο ΓΕΜΗ (link-only) "
                                   "→ ΑΦΜ → έρευνα ΑΦΜ εδώ.",
                             "Search GEMI (link-only) → tax ID → "
                             "investigate it here.")],
            category="identity"))
    if "taxid" in types and "company" not in types:
        add(_sug(
            lang, "taxid_company", "taxid", 70, "low", "medium",
            _l(lang, "Έρευνα εταιρείας από επωνυμία VIES",
               "Company lookup from the VIES name"),
            _l(lang, "Η επωνυμία από VIES ανοίγει Διαύγεια/ΓΕΜΗ και "
                     "δημόσιες αναφορές.",
               "The VIES name opens Diavgeia/GEMI and public mentions."),
            _l(lang, "Δραστηριότητα και δημόσια ίχνη εταιρείας.",
               "Company activity and public traces."),
            action={"kind": "focus_target", "type": "company"},
            category="identity"))

    # wallet / iban
    for inv in invs:
        if inv["type"] == "wallet" and not inv.get("watched"):
            add(_sug(
                lang, "wallet_watch", inv["target"], 78, "low", "high",
                _l(lang, "Βάλε watch στο wallet για νέες κινήσεις",
                   "Watch the wallet for new movements"),
                _l(lang, "Νέα συναλλαγή = νέο στοιχείο (αντισυμβαλλόμενος, "
                         "χρόνος, ποσό). Το monitoring σε ειδοποιεί.",
                   "A new transaction is new evidence (counterparty, "
                   "time, amount). Monitoring notifies you."),
                _l(lang, "Ειδοποίηση σε κάθε πραγματική αλλαγή.",
                   "Notification on every real change."),
                action={"kind": "watch", "investigation_id": inv["id"]},
                warning=_l(lang, "Διεύθυνση wallet δεν ταυτοποιεί "
                                 "πρόσωπο.",
                           "A wallet address does not identify a person."),
                category="monitoring"))
        if inv["type"] == "iban":
            add(_sug(
                lang, "iban_crosscheck", inv["target"], 66, "medium",
                "medium",
                _l(lang, "Διασταύρωσε IBAN με έγγραφα/άλλες υποθέσεις",
                   "Cross-check IBAN with documents/other cases"),
                _l(lang, "Το mod-97 αποδεικνύει μόνο εγκυρότητα μορφής, "
                         "όχι ύπαρξη λογαριασμού ή κάτοχο. Η αξία του "
                         "IBAN είναι ως γέφυρα μεταξύ υποθέσεων.",
                   "Mod-97 only proves format validity, not account "
                   "existence or owner. The IBAN's value is as a "
                   "bridge between cases."),
                _l(lang, "Σύνδεση με θύματα/υποθέσεις που πλήρωσαν εκεί.",
                   "Link to victims/cases that paid there."),
                action={"kind": "tab", "tab": "correlations"},
                category="connection"))

    # correlations
    if correlations:
        confirmed = [c for c in correlations
                     if c.get("confidence") in ("επιβεβαιωμένο",
                                                "confirmed")]
        add(_sug(
            lang, "correlations_review", str(len(correlations)),
            92 if confirmed else 80, "medium", "high",
            _l(lang, f"Έλεγξε {len(correlations)} συσχετίσεις "
                     f"({len(confirmed)} επιβεβαιωμένες)",
               f"Review {len(correlations)} correlations "
               f"({len(confirmed)} confirmed)"),
            _l(lang, "Κοινές οντότητες μεταξύ ερευνών/υποθέσεων είναι "
                     "συχνά το σημείο που «δένει» η υπόθεση. "
                     "Επιβεβαιωμένη = ακριβής ταύτιση τιμής.",
               "Shared entities across investigations/cases are often "
               "where the case ties together. Confirmed = exact value "
               "match."),
            _l(lang, "Γέφυρες μεταξύ προσώπων/υποθέσεων με αποδείξεις.",
               "Bridges between persons/cases with evidence."),
            action={"kind": "tab", "tab": "correlations"},
            warning=_l(lang, "Συσχέτιση ≠ ταυτότητα. Διάβασε την "
                             "εξήγηση κάθε συσχέτισης.",
                       "Correlation ≠ identity. Read each correlation's "
                       "explanation."),
            category="connection"))

    # graph links / notes
    if len(invs) >= 3 and state["links_count"] == 0:
        add(_sug(
            lang, "graph_links", "links", 62, "medium", "medium",
            _l(lang, "Πρόσθεσε χειροκίνητες σχέσεις στο γράφημα",
               "Add manual relationships in the graph"),
            _l(lang, "Η συνεμφάνιση δεν λέει πώς συνδέονται οι "
                     "οντότητες. Μια σχέση με σημείωση+βεβαιότητα "
                     "κάνει τον φάκελο κατανοητό σε τρίτους.",
               "Co-occurrence does not say how entities relate. A "
               "relationship with note+confidence makes the dossier "
               "understandable to others."),
            _l(lang, "Τεκμηριωμένη εικόνα δικτύου.",
               "Documented network picture."),
            action={"kind": "tab", "tab": "graph"},
            category="connection"))
    if len(invs) >= 2 and state["notes_count"] == 0:
        add(_sug(
            lang, "notes_start", "notes", 58, "low", "medium",
            _l(lang, "Γράψε σημείωση: τι ξέρεις, τι σου λείπει",
               "Write a note: what you know, what is missing"),
            _l(lang, "Χωρίς σημειώσεις, η συλλογιστική χάνεται. Μια "
                     "καρφιτσωμένη σημείωση με ανοιχτά ερωτήματα "
                     "καθοδηγεί και τον επόμενο ερευνητή.",
               "Without notes, reasoning is lost. A pinned note with "
               "open questions also guides the next investigator."),
            _l(lang, "Συνέχεια έρευνας χωρίς απώλεια πλαισίου.",
               "Investigation continuity without losing context."),
            action={"kind": "tab", "tab": "notes"},
            category="evidence"))

    # checklist remaining
    checklist = state["checklist"]
    remaining = [i for i in checklist["items"] if not i["done"]]
    for item in remaining[:3]:
        add(_sug(
            lang, "checklist_step", str(item["id"]), 68, "medium",
            "medium",
            _l(lang, f"Checklist: {item['label_el']}",
               f"Checklist: {item['label_en'] or item['label_el']}"),
            _l(lang, "Βήμα του προτύπου που δεν έχει ολοκληρωθεί "
                     f"({checklist['done']}/{checklist['total']}).",
               "Template step not yet completed "
               f"({checklist['done']}/{checklist['total']})."),
            _l(lang, "Πρόοδος σεναρίου και πληρότητα φακέλου.",
               "Scenario progress and dossier completeness."),
            action={"kind": "checklist_done", "item_id": item["id"]},
            category="playbook"))

    # completeness / dossier
    comp = {c["key"]: bool(c["done"]) for c in (completeness or [])}
    if comp and not comp.get("legal", True):
        add(_sug(
            lang, "legal_basis", "legal", 95, "low", "high",
            _l(lang, "Συμπλήρωσε νομική βάση/εξουσιοδότηση",
               "Fill in legal basis/authorisation"),
            _l(lang, "Χωρίς τεκμηριωμένη νομική βάση, τα ευρήματα "
                     "κινδυνεύουν να μην μπορούν να χρησιμοποιηθούν.",
               "Without a documented legal basis, findings may be "
               "unusable."),
            _l(lang, "Νομική κάλυψη έρευνας.", "Legal cover."),
            action={"kind": "tab", "tab": "summary"},
            category="evidence"))
    if len(invs) >= 3 and comp and not comp.get("summary", True):
        add(_sug(
            lang, "exec_summary", "summary", 64, "medium", "medium",
            _l(lang, "Γράψε εκτελεστική σύνοψη",
               "Write the executive summary"),
            _l(lang, "Η σύνοψη είναι η πρώτη σελίδα του φακέλου — "
                     "τι έγινε, τι βρέθηκε, τι μένει.",
               "The summary is the dossier's first page — what "
               "happened, what was found, what remains."),
            _l(lang, "Φάκελος έτοιμος για προϊστάμενο/εισαγγελέα.",
               "Dossier ready for supervisor/prosecutor."),
            action={"kind": "tab", "tab": "summary"},
            category="evidence"))
    if len(invs) >= 3 and comp and not comp.get("integrity", True):
        add(_sug(
            lang, "integrity", "integrity", 60, "low", "medium",
            _l(lang, "Τρέξε έλεγχο ακεραιότητας SHA-256",
               "Run the SHA-256 integrity check"),
            _l(lang, "Αποδεικνύει ότι τα αποθηκευμένα αποτελέσματα δεν "
                     "αλλοιώθηκαν (chain of custody).",
               "Proves stored results were not altered (chain of "
               "custody)."),
            _l(lang, "Τεκμηριωμένη ακεραιότητα αποδεικτικών.",
               "Documented evidence integrity."),
            action={"kind": "tab", "tab": "dossier"},
            category="evidence"))
    if not any(i.get("watched") for i in invs) and \
            types & {"domain", "username", "wallet", "url"}:
        candidate = next(i for i in invs
                         if i["type"] in ("domain", "username",
                                          "wallet", "url"))
        add(_sug(
            lang, "watch_start", candidate["target"], 66, "low",
            "medium",
            _l(lang, f"Watch: {candidate['type']} {candidate['target']}",
               f"Watch: {candidate['type']} {candidate['target']}"),
            _l(lang, "Τίποτα δεν παρακολουθείται. Το watch επανελέγχει "
                     "αυτόματα και ειδοποιεί μόνο σε πραγματική αλλαγή.",
               "Nothing is watched. Watch re-checks automatically "
               "and notifies only on real change."),
            _l(lang, "Έγκαιρη ειδοποίηση αλλαγής δραστηριότητας.",
               "Timely notice of activity change."),
            action={"kind": "watch",
                    "investigation_id": candidate["id"]},
            category="monitoring"))

    # unknown sources -> retry later
    if state["statuses"]["unknown"] >= 3:
        add(_sug(
            lang, "retry_unknown", "unknown", 56, "low", "medium",
            _l(lang, "Ξαναδοκίμασε πηγές που δεν απάντησαν",
               "Retry sources that did not answer"),
            _l(lang, f"{state['statuses']['unknown']} ευρήματα είναι "
                     "«άγνωστο» (timeout/rate limit). Άγνωστο δεν "
                     "σημαίνει «δεν υπάρχει» — ένας επανέλεγχος αργότερα "
                     "μπορεί να τα κλείσει.",
               f"{state['statuses']['unknown']} findings are "
               "“unknown” (timeout/rate limit). Unknown does not mean "
               "“does not exist” — a later re-check may close them."),
            _l(lang, "Κλείσιμο κενών από προσωρινές αστοχίες πηγών.",
               "Closing gaps from temporary source failures."),
            action={"kind": "tab", "tab": "investigations"},
            category="gap"))
    return out


_GOAL_BOOST = {
    "identity": {"identity": 18, "pivot": 8},
    "location": {"location": 22, "manual": 8, "identity": 6},
    "connection": {"connection": 18, "pivot": 10},
    "evidence": {"evidence": 20, "manual": 8},
    "monitoring": {"monitoring": 22, "pivot": 4},
}


def analyse(case_id: int, lang: str = "el", goal: str = "",
            urgency: str = "normal", have: list | None = None,
            correlations: list | None = None,
            completeness: list | None = None) -> dict:
    """Full guidance view for a case. Deterministic, offline."""
    lang = "en" if lang == "en" else "el"
    goal = goal if goal in GOALS else ""
    urgency = urgency if urgency in URGENCIES else "normal"
    have = [h for h in (have or []) if h in HAVE_TYPES]
    state = _case_state(case_id)
    case = state["case"]
    suggestions = _rules(state, lang, correlations or [], completeness)

    # Wizard: leads the investigator says they have but are not in case.
    for item in have:
        if item == "nothing" or item == "document":
            continue
        if item not in state["types_done"]:
            suggestions.append(_sug(
                lang, "wizard_have", item, 86, "low", "high",
                _l(lang, f"Βάλε στην υπόθεση το στοιχείο: {item}",
                   f"Add your lead to the case: {item}"),
                _l(lang, "Δήλωσες ότι έχεις αυτό το στοιχείο αλλά δεν "
                         "υπάρχει έρευνα αυτού του τύπου στην υπόθεση.",
                   "You said you have this lead but there is no "
                   "investigation of this type in the case."),
                _l(lang, "Νέα αλυσίδα pivots από δικό σου στοιχείο.",
                   "A new pivot chain from your own lead."),
                action={"kind": "focus_target", "type": item},
                category="start"))
    if "document" in have:
        suggestions.append(_sug(
            lang, "wizard_document", "document", 84, "low", "high",
            _l(lang, "Ανέβασε το έγγραφο/εικόνα για hash + EXIF",
               "Upload the document/image for hash + EXIF"),
            _l(lang, "Το αρχείο αποθηκεύεται με SHA-256 (chain of "
                     "custody) και εξάγονται μεταδεδομένα.",
               "The file is stored with SHA-256 (chain of custody) "
               "and metadata is extracted."),
            _l(lang, "Hash, EXIF/GPS, reverse-image σύνδεσμοι.",
               "Hash, EXIF/GPS, reverse-image links."),
            action={"kind": "tab", "tab": "bulk"},
            category="evidence"))

    # Ranking: goal + urgency adjustments, explained in the output.
    boosts = _GOAL_BOOST.get(goal, {})
    for s in suggestions:
        s["score"] += boosts.get(s["category"], 0)
        if urgency in ("high", "critical") and s["category"] in (
                "evidence", "manual", "monitoring"):
            s["score"] += 10 if urgency == "high" else 18
        s["priority"] = 1 if s["score"] >= 85 else 2 if s["score"] >= 65 else 3
    suggestions.sort(key=lambda s: (-s["score"], s["key"]))

    hidden = dismissals(case_id)
    visible, dismissed = [], []
    seen_keys = set()
    seen_actions = set()
    for s in suggestions:
        if s["key"] in seen_keys:
            continue
        # Same one-click target from two rules (e.g. pending pivot and
        # person->username): keep only the higher-ranked suggestion.
        action = s.get("action") or {}
        action_id = None
        if action.get("kind") == "pivot":
            action_id = ("pivot", action.get("pivot_id"))
        elif action.get("kind") == "investigate":
            action_id = ("investigate", action.get("type"),
                         entities.normalize_target(
                             action.get("type", ""),
                             action.get("value", "")))
        if action_id and action_id in seen_actions:
            continue
        seen_keys.add(s["key"])
        if action_id:
            seen_actions.add(action_id)
        entry = hidden.get(s["key"])
        if _is_hidden(entry):
            dismissed.append({**s, "dismissal": entry})
        else:
            visible.append(s)
    visible = visible[:12]

    playbook = playbook_view(state, lang)
    next_playbook = next((s for s in playbook["steps"] if not s["done"]),
                          None)

    warnings = [
        _l(lang, "Πιθανό ≠ επιβεβαιωμένο: μην ταυτοποιείς πρόσωπο από "
                 "πιθανά ευρήματα· επαλήθευσε με δεύτερη, ανεξάρτητη πηγή.",
           "Probable ≠ confirmed: never identify a person from "
           "probable findings; verify with a second, independent source."),
        _l(lang, "Διατήρησε αποδεικτικά (καταγραφή+hash) πριν αλλάξουν "
                 "ή κατέβουν οι σελίδες/αγγελίες.",
           "Preserve evidence (capture+hash) before pages/listings "
           "change or disappear."),
        _l(lang, "Μόνο δημόσιες πηγές και νόμιμη εξουσιοδότηση· ο "
                 "καθοδηγητής προτείνει, εσύ αποφασίζεις και ευθύνεσαι.",
           "Public sources and lawful authorisation only; the guide "
           "suggests, you decide and are responsible."),
    ]
    template_id = case.get("template_id") or ""
    if template_id == "missing" or urgency == "critical":
        warnings.insert(0, _l(
            lang, "⏱️ Επείγον/αγνοούμενος: ενημέρωσε πρώτα τις αρμόδιες "
                  "αρχές — η OSINT έρευνα δεν αντικαθιστά την επίσημη "
                  "αναζήτηση.",
            "⏱️ Urgent/missing person: alert the competent authorities "
            "first — OSINT does not replace the official search."))
    if template_id == "extortion":
        warnings.insert(0, _l(
            lang, "Εκβιασμός: το θύμα να μην πληρώνει και να μην "
                  "διαγράφει συνομιλίες. Ευαίσθητο υλικό ανηλίκου = "
                  "άμεση παραπομπή αρχών, ποτέ στο εργαλείο.",
            "Extortion: victim must not pay or delete chats. Sensitive "
            "material involving a minor = immediate authority referral, "
            "never in the tool."))
    if template_id == "trafficking":
        warnings.insert(0, _l(
            lang, "Διακίνηση: καμία επαφή/αγορά/παραγγελία χωρίς "
                  "επιχειρησιακή έγκριση· μόνο δημόσιες πηγές.",
            "Trafficking: no contact/purchase/order without operational "
            "approval; public sources only."))

    plan = None
    if goal or have or urgency != "normal":
        plan = {
            "goal": goal, "urgency": urgency, "have": have,
            "intro": _l(
                lang,
                "Πλάνο με βάση τον στόχο σου — ξεκίνα από το βήμα 1. "
                "Κάθε βήμα λέει γιατί προτείνεται και τι θα μάθεις. "
                "Αν ένα βήμα δεν ταιριάζει, απόρριψέ το και θα "
                "θυμάμαι να μην στο ξαναπροτείνω σε αυτή την υπόθεση.",
                "Plan based on your goal — start at step 1. Each step "
                "says why it is suggested and what you will learn. If "
                "a step does not fit, dismiss it and I will remember "
                "not to suggest it again in this case."),
            "steps": visible[:7],
        }

    return {
        "case_id": case_id, "lang": lang,
        "engine": "rules",  # honest: deterministic rules, not AI
        "progress": progress_view(state, lang, completeness),
        "playbook": playbook, "next_playbook_step": next_playbook,
        "suggestions": visible, "dismissed": dismissed,
        "warnings": warnings, "plan": plan,
        "stats": {
            "investigations": len(state["investigations"]),
            "types": sorted(state["types_done"]),
            "entities": len(state["entities"]),
            "pending_pivots": len(state["pending_pivots"]),
            "statuses": state["statuses"],
            "evidence": state["evidence_count"],
            "correlations": len(correlations or []),
        },
    }
