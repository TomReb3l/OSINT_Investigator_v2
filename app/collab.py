"""Sprint 13 v2.13.0: case templates, collaboration, STIX/CSV exchange.

Access model (v2.21.0 strict privacy): only admin, the creator, the
assignee and explicitly shared members can access a case — legacy
open access is gone. DEMO cases: admin or explicit share only. The
global viewer role always caps at read-only. See app/privacy.py.
"""
from __future__ import annotations

def _csv_safe(value):
    """Neutralise spreadsheet formula injection in exported cells."""
    text = "" if value is None else str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


import csv
import io
import json
import re
import uuid

from . import db, entities, privacy

# ---------------------------------------------------------------- templates
# (id, icon, name_el, name_en, desc_el, desc_en, warnings_el, warnings_en,
#  checklist [(el,en)], suggested [(type, hint_el, hint_en)],
#  key_entities_el, key_entities_en, note_el, note_en)
_T = [
 ("fraud", "💸", "Απάτη", "Fraud",
  "Οικονομική απάτη: ψεύτικες αγγελίες/επενδύσεις, phishing, απάτη πληρωμών.",
  "Financial fraud: fake listings/investments, phishing, payment fraud.",
  ["Μην επικοινωνείς με τον ύποπτο από υπηρεσιακούς λογαριασμούς χωρίς έγκριση.",
   "Ζήτα από το θύμα να μην διαγράψει μηνύματα/αποδείξεις συναλλαγών."],
  ["Do not contact the suspect from official accounts without approval.",
   "Ask the victim not to delete messages/transaction receipts."],
  [("Καταγραφή στοιχείων θύματος και χρονολογίου γεγονότων", "Record victim details and event timeline"),
   ("Συλλογή IBAN/wallet/τηλεφώνων/email που δόθηκαν στο θύμα", "Collect IBAN/wallet/phones/emails given to the victim"),
   ("Έλεγχος IBAN (τράπεζα) και wallet (συναλλαγές)", "Check IBAN (bank) and wallet (transactions)"),
   ("Έρευνα τηλεφώνου + foritotita.gr χειροκίνητα", "Phone lookup + foritotita.gr manually"),
   ("Έρευνα domain/URL αγγελίας ή phishing σελίδας", "Domain/URL lookup of listing or phishing page"),
   ("Καταγραφή web αποδεικτικού (screenshot+hash) αγγελίας/σελίδας", "Capture web evidence (screenshot+hash) of listing/page"),
   ("Username/social προφίλ δράστη, συσχετίσεις με άλλες υποθέσεις", "Suspect username/social profiles, cross-case correlations"),
   ("ΑΦΜ/VAT τυχόν «εταιρείας» στο VIES", "Tax ID/VAT of any claimed company in VIES"),
   ("Watch σε wallet/domain για νέες κινήσεις", "Watch wallet/domain for new activity"),
   ("Φάκελος με χρονολόγιο και ποσά ζημίας", "Dossier with timeline and loss amounts")],
  [("iban", "Λογαριασμός παραλήπτη", "Recipient account"),
   ("wallet", "Crypto διεύθυνση πληρωμής", "Crypto payment address"),
   ("phone", "Τηλέφωνο επικοινωνίας", "Contact phone"),
   ("email", "Email επικοινωνίας", "Contact email"),
   ("url", "Σύνδεσμος αγγελίας/phishing", "Listing/phishing link"),
   ("username", "Προφίλ πωλητή", "Seller profile"),
   ("taxid", "ΑΦΜ «εταιρείας»", "Claimed company tax ID")],
  ["IBAN/wallet παραλήπτη", "Τηλέφωνο/email δράστη", "Domain/URL", "Username πωλητή"],
  ["Recipient IBAN/wallet", "Suspect phone/email", "Domain/URL", "Seller username"],
  "Θύμα:\nΠοσό/ημερομηνίες:\nΤρόπος προσέγγισης:\nΣτοιχεία που δόθηκαν (IBAN/τηλέφωνο/email):\nΑποδεικτικά που διατηρήθηκαν:",
  "Victim:\nAmount/dates:\nApproach method:\nDetails given (IBAN/phone/email):\nEvidence preserved:"),
 ("missing", "🧭", "Αγνοούμενος", "Missing person",
  "Εξαφάνιση προσώπου: δημόσια ίχνη, τελευταία γνωστή δραστηριότητα, επαφές.",
  "Missing person: public traces, last known activity, contacts.",
  ["Ο χρόνος είναι κρίσιμος — ενημέρωσε άμεσα τις αρμόδιες αρχές/κέντρο αγνοουμένων, μην περιμένεις την OSINT έρευνα.",
   "Μην δημοσιεύεις στοιχεία χωρίς έγκριση οικογένειας/αρχών."],
  ["Time is critical — alert the competent authorities/missing-persons centre immediately, do not wait for OSINT.",
   "Do not publish details without family/authority approval."],
  [("Καταγραφή στοιχείων αγνοουμένου και τελευταίας θέασης", "Record missing person details and last sighting"),
   ("Ενημέρωση αρμόδιων αρχών (καταγραφή ώρας/αριθμού αναφοράς)", "Notify competent authorities (record time/reference)"),
   ("Username/social προφίλ, τελευταία δημόσια δραστηριότητα", "Username/social profiles, last public activity"),
   ("Email→συνδεδεμένα social", "Email→linked socials"),
   ("Τηλέφωνο: πάροχος (foritotita) και δημόσιες αναφορές", "Phone: provider (foritotita) and public reports"),
   ("Φωτογραφίες: EXIF/GPS και reverse image links", "Photos: EXIF/GPS and reverse image links"),
   ("Χάρτης σημείων τελευταίας θέασης/δραστηριότητας", "Map of last sighting/activity points"),
   ("Χρονολόγιο τελευταίων 72 ωρών", "Timeline of the last 72 hours"),
   ("Watch σε προφίλ για νέα δραστηριότητα", "Watch profiles for new activity"),
   ("Συντονισμός με οικογένεια/εθελοντές, καταγραφή πληροφοριών", "Coordinate with family/volunteers, log tips")],
  [("person", "Όνομα + πόλη", "Name + city"),
   ("username", "Γνωστά usernames", "Known usernames"),
   ("phone", "Τηλέφωνο αγνοουμένου", "Missing person's phone"),
   ("email", "Email αγνοουμένου", "Missing person's email"),
   ("image", "Φωτογραφία με EXIF", "Photo with EXIF")],
  ["Username/social", "Τηλέφωνο", "Τελευταία τοποθεσία", "Επαφές/συνοδοί"],
  ["Username/social", "Phone", "Last location", "Contacts/companions"],
  "Αγνοούμενος/η:\nΤελευταία θέαση (τόπος/ώρα):\nΡούχα/χαρακτηριστικά:\nΓνωστοί λογαριασμοί:\nΑρχές που ενημερώθηκαν:",
  "Missing person:\nLast sighting (place/time):\nClothing/features:\nKnown accounts:\nAuthorities notified:"),
 ("cyber", "🖥️", "Κυβερνοεπίθεση", "Cyberattack",
  "Εισβολή/κακόβουλο λογισμικό/phishing υποδομή: δείκτες (IOC), υποδομή δράστη.",
  "Intrusion/malware/phishing infrastructure: indicators (IOC), attacker infrastructure.",
  ["Μην ανοίγεις ύποπτα αρχεία/URL σε υπηρεσιακό σταθμό χωρίς sandbox.",
   "Διατήρησε hashes και logs πριν από οποιαδήποτε αποκατάσταση."],
  ["Do not open suspicious files/URLs on a work station without a sandbox.",
   "Preserve hashes and logs before any remediation."],
  [("Καταγραφή περιστατικού: χρόνοι, συστήματα, επιπτώσεις", "Record incident: times, systems, impact"),
   ("Hashes ύποπτων αρχείων (VirusTotal/MalwareBazaar links)", "Hashes of suspicious files (VirusTotal/MalwareBazaar links)"),
   ("Domain/IP υποδομής: DNS, RDAP, Shodan, crt.sh", "Infrastructure domain/IP: DNS, RDAP, Shodan, crt.sh"),
   ("URL phishing/C2: urlscan, Wayback, καταγραφή αποδεικτικού", "Phishing/C2 URL: urlscan, Wayback, evidence capture"),
   ("Email αποστολέα: headers, domain, SPF/DMARC", "Sender email: headers, domain, SPF/DMARC"),
   ("Συσχετίσεις IOC με άλλες υποθέσεις", "Correlate IOCs with other cases"),
   ("Watch σε domain/IP για αλλαγές", "Watch domain/IP for changes"),
   ("Εξαγωγή STIX/CSV δεικτών για ανταλλαγή", "Export STIX/CSV indicators for sharing"),
   ("Φάκελος με χρονολόγιο επίθεσης", "Dossier with attack timeline")],
  [("hash", "Hash αρχείου", "File hash"),
   ("domain", "Domain υποδομής", "Infrastructure domain"),
   ("ip", "IP C2/αποστολέα", "C2/sender IP"),
   ("url", "Phishing/C2 URL", "Phishing/C2 URL"),
   ("email", "Email αποστολέα", "Sender email")],
  ["Domain/IP C2", "Hashes", "Email αποστολέα", "Wallet λύτρων"],
  ["C2 domain/IP", "Hashes", "Sender email", "Ransom wallet"],
  "Περιστατικό:\nΧρόνοι (UTC):\nΣυστήματα που επηρεάστηκαν:\nIOC (hash/domain/IP):\nΕνέργειες περιορισμού:",
  "Incident:\nTimes (UTC):\nAffected systems:\nIOCs (hash/domain/IP):\nContainment actions:"),
 ("vehicle", "🚗", "Κλοπή οχήματος", "Vehicle theft",
  "Κλοπή/υπεξαίρεση οχήματος: πινακίδα, VIN, αγγελίες πώλησης, ανταλλακτικά.",
  "Vehicle theft: plate, VIN, sale listings, parts.",
  ["Η πινακίδα μπορεί να έχει αλλαχθεί — έλεγξε και VIN/χαρακτηριστικά.",
   "Μην προσεγγίζεις ύποπτο όχημα/πωλητή χωρίς επιχειρησιακή έγκριση."],
  ["Plates may have been swapped — check VIN/features too.",
   "Do not approach a suspect vehicle/seller without operational approval."],
  [("Καταγραφή οχήματος: πινακίδα, VIN, μάρκα/μοντέλο/χρώμα, φωτογραφίες", "Record vehicle: plate, VIN, make/model/colour, photos"),
   ("Έλεγχος πινακίδας OpenCar χειροκίνητα (κατάσταση/ασφάλιση/ΚΤΕΟ)", "Plate check via OpenCar manually (status/insurance/KTEO)"),
   ("Αποκωδικοποίηση VIN", "Decode VIN"),
   ("Αναζήτηση αγγελιών πώλησης (username/τηλέφωνο πωλητή)", "Search sale listings (seller username/phone)"),
   ("Τηλέφωνο/email αγγελίας, συσχετίσεις", "Listing phone/email, correlations"),
   ("Χάρτης: τόπος κλοπής, θεάσεις, τόπος αγγελίας", "Map: theft place, sightings, listing place"),
   ("Χρονολόγιο κλοπής και θεάσεων", "Timeline of theft and sightings"),
   ("Watch σε username/τηλέφωνο πωλητή", "Watch seller username/phone"),
   ("Φάκελος με φωτογραφίες και διακριτικά σημεία", "Dossier with photos and distinguishing marks")],
  [("plate", "Πινακίδα οχήματος", "Vehicle plate"),
   ("vin", "Αριθμός πλαισίου", "VIN"),
   ("phone", "Τηλέφωνο αγγελίας", "Listing phone"),
   ("username", "Προφίλ πωλητή", "Seller profile")],
  ["Πινακίδα", "VIN", "Τηλέφωνο πωλητή", "Username αγγελίας"],
  ["Plate", "VIN", "Seller phone", "Listing username"],
  "Όχημα (πινακίδα/VIN/μάρκα/χρώμα):\nΤόπος/ώρα κλοπής:\nΔιακριτικά σημεία:\nΑγγελίες που βρέθηκαν:",
  "Vehicle (plate/VIN/make/colour):\nTheft place/time:\nDistinguishing marks:\nListings found:"),
 ("extortion", "⚠️", "Εκβιασμός / sextortion", "Extortion / sextortion",
  "Εκβιασμός με απειλή δημοσίευσης υλικού ή απαίτηση χρημάτων μέσω social/crypto.",
  "Extortion threatening to publish material or demanding money via social/crypto.",
  ["Στήριξε το θύμα: μην πληρώνει, μην διαγράφει συνομιλίες, μην στέλνει άλλο υλικό.",
   "Ευαίσθητο υλικό ανηλίκου = άμεση παραπομπή στις αρμόδιες αρχές, καμία διακίνηση/αποθήκευση στο εργαλείο."],
  ["Support the victim: do not pay, do not delete chats, do not send more material.",
   "Sensitive material involving a minor = immediate referral to competent authorities, never store/share it in the tool."],
  [("Καταγραφή απειλών: πλατφόρμα, username, χρόνοι, απαιτήσεις", "Record threats: platform, username, times, demands"),
   ("Διατήρηση αποδεικτικών: screenshots συνομιλιών με hash (χωρίς ευαίσθητο υλικό)", "Preserve evidence: chat screenshots with hash (no sensitive material)"),
   ("Username σε όλες τις πλατφόρμες (46 έλεγχοι)", "Username across platforms (46 checks)"),
   ("Email/τηλέφωνο δράστη, συνδεδεμένα social", "Suspect email/phone, linked socials"),
   ("Wallet/IBAN απαίτησης: συναλλαγές και συσχετίσεις", "Demand wallet/IBAN: transactions and correlations"),
   ("Αναφορά πλατφόρμας για κατάργηση/διατήρηση δεδομένων", "Platform report for removal/data preservation"),
   ("Watch σε προφίλ/wallet δράστη", "Watch suspect profile/wallet"),
   ("Φάκελος με χρονολόγιο απειλών", "Dossier with threat timeline")],
  [("username", "Username δράστη", "Suspect username"),
   ("wallet", "Wallet απαίτησης", "Demand wallet"),
   ("email", "Email δράστη", "Suspect email"),
   ("phone", "Τηλέφωνο δράστη", "Suspect phone")],
  ["Username δράστη", "Wallet/IBAN", "Email/τηλέφωνο", "Πλατφόρμα πρώτης επαφής"],
  ["Suspect username", "Wallet/IBAN", "Email/phone", "First-contact platform"],
  "Θύμα (κωδικοποιημένα στοιχεία):\nΠλατφόρμα/username δράστη:\nΑπαίτηση/προθεσμία:\nΑναφορές σε πλατφόρμα/αρχές:",
  "Victim (coded details):\nPlatform/suspect username:\nDemand/deadline:\nPlatform/authority reports:"),
 ("trafficking", "📦", "Διακίνηση / παράνομο εμπόριο", "Trafficking / illicit trade",
  "Διακίνηση αγαθών/παράνομο εμπόριο: δημόσιες αγγελίες, δίκτυα πωλητών, πληρωμές. Μόνο καθοδήγηση δημόσιων πηγών.",
  "Goods trafficking/illicit trade: public listings, seller networks, payments. Public-source guidance only.",
  ["Μόνο δημόσιες πηγές — καμία αγορά/επαφή/παραγγελία χωρίς επιχειρησιακή έγκριση και νομική κάλυψη.",
   "Μην κατεβάζεις παράνομο περιεχόμενο· κατέγραψε μόνο μεταδεδομένα αγγελίας."],
  ["Public sources only — no purchase/contact/order without operational approval and legal cover.",
   "Do not download illegal content; record listing metadata only."],
  [("Καταγραφή αγγελιών: πλατφόρμα, username, χρόνοι, τιμές", "Record listings: platform, username, times, prices"),
   ("Καταγραφή web αποδεικτικού αγγελιών (screenshot+hash)", "Capture web evidence of listings (screenshot+hash)"),
   ("Username σε πλατφόρμες, συνδεδεμένα προφίλ", "Username across platforms, linked profiles"),
   ("Τηλέφωνο/email πωλητή, foritotita χειροκίνητα", "Seller phone/email, foritotita manually"),
   ("Wallet/IBAN πληρωμών, ροές συναλλαγών", "Payment wallet/IBAN, transaction flows"),
   ("Γράφημα δικτύου πωλητών και συσχετίσεις υποθέσεων", "Seller network graph and cross-case correlations"),
   ("Χάρτης δηλωμένων τοποθεσιών/αποστολών", "Map of declared locations/shipments"),
   ("Watch σε προφίλ/wallet για νέες αγγελίες", "Watch profiles/wallets for new listings"),
   ("Φάκελος δικτύου με ρόλους και αποδείξεις", "Network dossier with roles and evidence")],
  [("username", "Username πωλητή", "Seller username"),
   ("phone", "Τηλέφωνο πωλητή", "Seller phone"),
   ("wallet", "Wallet πληρωμών", "Payment wallet"),
   ("url", "Σύνδεσμος αγγελίας", "Listing link"),
   ("company", "Εταιρεία-βιτρίνα", "Front company")],
  ["Username πωλητών", "Wallet/IBAN", "Τηλέφωνα", "Domain/εταιρείες-βιτρίνες"],
  ["Seller usernames", "Wallet/IBAN", "Phones", "Front domains/companies"],
  "Είδος/δίκτυο:\nΑγγελίες (πλατφόρμα/username):\nΤρόποι πληρωμής:\nΔηλωμένες τοποθεσίες:",
  "Goods/network:\nListings (platform/username):\nPayment methods:\nDeclared locations:"),
 ("general", "🗂️", "Γενική έρευνα", "General investigation",
  "Γενικό πρότυπο για κάθε υπόθεση χωρίς ειδική κατηγορία.",
  "General template for any case without a specific category.",
  ["Τεκμηρίωσε νομική βάση πριν από έρευνες σε πρόσωπα."],
  ["Document the legal basis before researching persons."],
  [("Ορισμός στόχου έρευνας και νομικής βάσης", "Define investigation goal and legal basis"),
   ("Καταγραφή αρχικών στοιχείων/οντοτήτων-κλειδιών", "Record initial leads/key entities"),
   ("Πρώτες έρευνες κεντρικών στόχων", "First lookups of central targets"),
   ("Pivots και βαθύτερες έρευνες", "Pivots and deeper lookups"),
   ("Γράφημα οντοτήτων και χειροκίνητες σχέσεις", "Entity graph and manual relationships"),
   ("Συσχετίσεις με άλλες υποθέσεις", "Cross-case correlations"),
   ("Σημειώσεις και αστερισμένα ευρήματα", "Notes and starred findings"),
   ("Φάκελος υπόθεσης και έλεγχος ακεραιότητας", "Case dossier and integrity check")],
  [("person", "Πρόσωπο ενδιαφέροντος", "Person of interest"),
   ("username", "Username", "Username"),
   ("email", "Email", "Email"),
   ("domain", "Domain", "Domain")],
  ["Κεντρικά πρόσωπα", "Λογαριασμοί", "Υποδομή (domain/IP)"],
  ["Key persons", "Accounts", "Infrastructure (domain/IP)"],
  "Στόχος έρευνας:\nΑρχικά στοιχεία:\nΑνοιχτά ερωτήματα:",
  "Investigation goal:\nInitial leads:\nOpen questions:"),
]


def _template_view(t, lang):
    (tid, icon, name_el, name_en, desc_el, desc_en, warn_el, warn_en,
     checklist, suggested, keys_el, keys_en, note_el, note_en) = t
    en = lang == "en"
    return {
        "id": tid, "icon": icon, "custom": False,
        "name": name_en if en else name_el, "name_el": name_el, "name_en": name_en,
        "description": desc_en if en else desc_el,
        "warnings": warn_en if en else warn_el,
        "checklist": [c[1] if en else c[0] for c in checklist],
        "suggested": [{"type": s[0], "hint": s[2] if en else s[1]}
                      for s in suggested],
        "key_entities": keys_en if en else keys_el,
        "note_skeleton": note_en if en else note_el,
    }


# Built-in case templates (_T) plus the ones saved by admins.
def list_templates(lang="el"):
    out = [_template_view(t, lang) for t in _T]
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT * FROM case_templates_custom ORDER BY id").fetchall()
    for r in rows:
        out.append({
            "id": f"custom-{r['id']}", "icon": "🧩", "custom": True,
            "name": r["name"], "description": r["description"] or "",
            "warnings": json.loads(r["warnings_json"] or "[]"),
            "checklist": json.loads(r["checklist_json"] or "[]"),
            "suggested": json.loads(r["suggested_json"] or "[]"),
            "key_entities": json.loads(r["key_entities_json"] or "[]"),
            "note_skeleton": r["note_skeleton"] or "",
            "created_by": r["created_by"]})
    return out


def get_template(template_id: str):
    for t in _T:
        if t[0] == template_id:
            return t
    return None


def apply_template(case_id: int, template_id: str, actor: str, lang="el"):
    """Populate checklist + skeleton note from a builtin/custom template."""
    now = db.utcnow()
    items, note_body, name = [], "", template_id
    builtin = get_template(template_id)
    if builtin:
        view = _template_view(builtin, lang)
        name, note_body = view["name"], view["note_skeleton"]
        items = [(c[0], c[1]) for c in builtin[8]]
    elif str(template_id).startswith("custom-"):
        cid = int(str(template_id).split("-", 1)[1])
        with db.connect() as conn:
            row = conn.execute(
                "SELECT * FROM case_templates_custom WHERE id=?",
                (cid,)).fetchone()
        if row is None:
            raise ValueError("Το πρότυπο δεν βρέθηκε.")
        name = row["name"]
        note_body = row["note_skeleton"] or ""
        items = [(x, x) for x in json.loads(row["checklist_json"] or "[]")]
    else:
        raise ValueError("Το πρότυπο δεν βρέθηκε.")
    with db.connect() as conn:
        conn.execute("UPDATE cases SET template_id=?, updated_at=? WHERE id=?",
                     (template_id, now, case_id))
        for i, (el, en) in enumerate(items):
            conn.execute(
                "INSERT INTO case_checklist (case_id, label_el, label_en, "
                "sort, created_by, created_at) VALUES (?,?,?,?,?,?)",
                (case_id, el, en, i, actor, now))
        if note_body:
            title = ("Σκελετός σημειώσεων — " if lang != "en"
                     else "Notes skeleton — ") + name
            conn.execute(
                "INSERT INTO notes (case_id, title, body, tags_json, pinned, "
                "author, created_at, updated_at, updated_by) "
                "VALUES (?,?,?,'[]',1,?,?,?,?)",
                (case_id, title, note_body, actor, now, now, actor))
    db.audit(actor, "template_applied", case_id=case_id, details=template_id)
    return {"template_id": template_id, "checklist_items": len(items)}


def checklist_items(case_id: int, lang="el"):
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT * FROM case_checklist WHERE case_id=? "
            "ORDER BY sort, id", (case_id,)).fetchall()
    items = []
    for r in rows:
        d = dict(r)
        d["label"] = d["label_en"] if lang == "en" and d["label_en"] \
            else d["label_el"]
        d["done"] = bool(d["done"])
        items.append(d)
    done = sum(1 for i in items if i["done"])
    return {"items": items, "done": done, "total": len(items),
            "percent": round(100 * done / len(items)) if items else 0}


# Fetches progress for many cases in one query.
def checklist_progress_map(case_ids):
    if not case_ids:
        return {}
    marks = ",".join("?" * len(case_ids))
    with db.connect() as conn:
        rows = conn.execute(
            f"SELECT case_id, COUNT(*) AS total, SUM(done) AS done "
            f"FROM case_checklist WHERE case_id IN ({marks}) "
            f"GROUP BY case_id", case_ids).fetchall()
    return {r["case_id"]: {"done": r["done"] or 0, "total": r["total"],
                           "percent": round(100 * (r["done"] or 0)
                                            / r["total"]) if r["total"] else 0}
            for r in rows}


# Saves a case's checklist as a reusable template.
def save_custom_template(case_id: int, name: str, actor: str):
    with db.connect() as conn:
        case = conn.execute("SELECT * FROM cases WHERE id=?",
                            (case_id,)).fetchone()
        if case is None:
            raise ValueError("Η υπόθεση δεν βρέθηκε.")
        items = [r["label_el"] for r in conn.execute(
            "SELECT label_el FROM case_checklist WHERE case_id=? "
            "ORDER BY sort, id", (case_id,)).fetchall()]
        types = [r[0] for r in conn.execute(
            "SELECT DISTINCT type FROM investigations WHERE case_id=?",
            (case_id,)).fetchall()]
        cur = conn.execute(
            "INSERT INTO case_templates_custom (name, description, "
            "checklist_json, suggested_json, key_entities_json, "
            "warnings_json, note_skeleton, created_by, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (name.strip()[:120], case["description"] or "",
             json.dumps(items, ensure_ascii=False),
             json.dumps([{"type": t, "hint": ""} for t in types],
                        ensure_ascii=False),
             "[]", "[]", "", actor, db.utcnow()))
        tid = cur.lastrowid
    db.audit(actor, "template_saved", case_id=case_id, details=name.strip())
    return {"id": f"custom-{tid}", "name": name.strip(),
            "checklist_items": len(items)}


# ------------------------------------------------------------------- access
def case_members(case_id: int):
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT * FROM case_members WHERE case_id=? ORDER BY username",
            (case_id,)).fetchall()
    return [dict(r) for r in rows]


def case_level(user: dict, case: dict):
    """'editor' | 'viewer' | None — strict privacy (app/privacy.py)."""
    return privacy.case_level(user, case)


def accessible_case_ids(user: dict):
    """None = all cases (admin/open); else accessible case ids."""
    return privacy.accessible_case_ids(user)


# In-app notification; `dedupe_key` prevents repeating the same one.
def notify(username, kind, title_el, title_en, summary_el, summary_en,
           case_id=None, dedupe_key="", investigation_id=None):
    if not username:
        return
    with db.connect() as conn:
        if conn.execute(
                "SELECT 1 FROM users WHERE username=? "
                "AND COALESCE(is_demo,0)=1", (username,)).fetchone():
            return  # demo ephemeral: no stored notifications
        if dedupe_key and conn.execute(
                "SELECT 1 FROM notifications WHERE username=? "
                "AND dedupe_key=? AND is_read=0",
                (username, dedupe_key)).fetchone():
            return
        conn.execute(
            "INSERT INTO notifications (username, case_id, "
            "investigation_id, kind, title_el, title_en, summary_el, "
            "summary_en, dedupe_key, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (username, case_id, investigation_id, kind, title_el,
             title_en, summary_el, summary_en, dedupe_key,
             db.utcnow()))


def user_exists(username: str) -> bool:
    with db.connect() as conn:
        return conn.execute(
            "SELECT 1 FROM users WHERE username=? AND active=1 "
            "AND COALESCE(is_demo,0)=0",
            (username,)).fetchone() is not None


# Changes the case owner and keeps the assignment history.
def assign_case(case_id: int, assignee: str, actor: str):
    assignee = (assignee or "").strip()
    if assignee and not user_exists(assignee):
        raise ValueError("Ο χρήστης ανάθεσης δεν βρέθηκε ή είναι ανενεργός.")
    with db.connect() as conn:
        row = conn.execute("SELECT assignee, title FROM cases WHERE id=?",
                           (case_id,)).fetchone()
        old = row["assignee"] or ""
        conn.execute("UPDATE cases SET assignee=?, updated_at=? WHERE id=?",
                     (assignee, db.utcnow(), case_id))
        conn.execute(
            "INSERT INTO case_assignment_history (case_id, from_user, "
            "to_user, actor, created_at) VALUES (?,?,?,?,?)",
            (case_id, old, assignee, actor, db.utcnow()))
    db.audit(actor, "case_assigned", case_id=case_id,
             details=f"{old or '—'} → {assignee or '—'}")
    if assignee and assignee != actor:
        notify(assignee, "case_assigned",
               "Σου ανατέθηκε υπόθεση", "A case was assigned to you",
               f"Από {actor}. Άνοιξε την εφαρμογή για λεπτομέρειες.",
               f"By {actor}. Open the app for details.",
               case_id=case_id,
               dedupe_key=f"assign:{case_id}:{assignee}:{db.utcnow()[:16]}")
    return {"case_id": case_id, "assignee": assignee, "previous": old}


def assignment_history(case_id: int):
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT * FROM case_assignment_history WHERE case_id=? "
            "ORDER BY id DESC", (case_id,)).fetchall()
    return [dict(r) for r in rows]


MENTION_RE = re.compile(r"@([A-Za-z0-9._-]{2,64})")


# Stores a comment and notifies the users mentioned in it.
def add_comment(case_id: int, body: str, actor: str):
    body = body.strip()
    with db.connect() as conn:
        cur = conn.execute(
            "INSERT INTO case_comments (case_id, author, body, created_at) "
            "VALUES (?,?,?,?)", (case_id, actor, body, db.utcnow()))
        cid = cur.lastrowid
        row = conn.execute("SELECT * FROM case_comments WHERE id=?",
                           (cid,)).fetchone()
    db.audit(actor, "case_comment", case_id=case_id, details=body[:200])
    mentioned = []
    with db.connect() as conn:
        case_row = conn.execute("SELECT * FROM cases WHERE id=?",
                                (case_id,)).fetchone()
        users = {r["username"]: dict(r) for r in conn.execute(
            "SELECT username, role FROM users WHERE active=1").fetchall()}
    for name in dict.fromkeys(MENTION_RE.findall(body)):
        # Only users who can already access the case are notified;
        # a mention never grants access or leaks content.
        if name != actor and name in users and case_row is not None \
                and privacy.case_level(users[name], dict(case_row)):
            mentioned.append(name)
            notify(name, "case_mention",
                   "Αναφέρθηκες σε σχόλιο υπόθεσης",
                   "You were mentioned in a case comment",
                   f"Από {actor}. Άνοιξε την εφαρμογή για λεπτομέρειες.",
                   f"By {actor}. Open the app for details.",
                   case_id=case_id,
                   dedupe_key=f"mention:{cid}:{name}")
    return {**dict(row), "mentioned": mentioned}


def list_comments(case_id: int):
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT * FROM case_comments WHERE case_id=? ORDER BY id",
            (case_id,)).fetchall()
    return [dict(r) for r in rows]


# ------------------------------------------------------------- STIX / CSV
ENTITY_TYPES = ("username", "email", "domain", "ip", "phone", "url",
                "wallet", "iban", "taxid", "company", "hash", "plate",
                "vin", "person")
_NS = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")


# STIX 2.1 ids are derived from the content, so re-exporting gives the same
# ids.
def _stix_id(kind: str, key: str) -> str:
    return f"{kind}--{uuid.uuid5(_NS, kind + ':' + key)}"


def _stix_ts(ts: str) -> str:
    ts = (ts or db.utcnow()).replace(" ", "T")
    if ts.endswith("Z") and "." not in ts:
        ts = ts[:-1] + ".000Z"
    return ts


def case_entities(case_id: int):
    """Unique entities: investigation targets + pivots + manual links."""
    out, seen = [], set()

    def add(type_, value, confidence="ανεπιβεβαίωτο", note="",
            relation="", source=""):
        type_ = (type_ or "").strip().lower()
        value = (value or "").strip()
        if not type_ or not value:
            return
        key = (type_, entities.normalize_target(type_, value)
               if type_ in ENTITY_TYPES else value.casefold())
        if key in seen:
            return
        seen.add(key)
        out.append({"type": type_, "value": value,
                    "confidence": confidence or "ανεπιβεβαίωτο",
                    "note": note or "", "relation": relation or "",
                    "source": source})

    with db.connect() as conn:
        for r in conn.execute(
                "SELECT type, target, confidence FROM investigations "
                "WHERE case_id=? AND COALESCE(deleted_at,'')='' ORDER BY id",
                (case_id,)).fetchall():
            add(r["type"], r["target"], r["confidence"],
                source="investigation")
        pivot_cols = {row[1] for row in conn.execute(
            "PRAGMA table_info(pivots)")}
        extra = ", note, confidence" if "note" in pivot_cols else ""
        for r in conn.execute(
                f"SELECT type, value{extra} FROM pivots WHERE case_id=? "
                f"ORDER BY id", (case_id,)).fetchall():
            add(r["type"], r["value"],
                r["confidence"] if "note" in pivot_cols else "ανεπιβεβαίωτο",
                note=r["note"] if "note" in pivot_cols else "",
                source="pivot")
        links = conn.execute(
            "SELECT * FROM entity_links WHERE case_id=? ORDER BY id",
            (case_id,)).fetchall()
    link_rows = []
    for r in links:
        link_rows.append(dict(r))
        for ref in (r["source_entity"], r["target_entity"]):
            if ":" in (ref or ""):
                t, v = ref.split(":", 1)
                add(t, v, r["confidence"] or "ανεπιβεβαίωτο",
                    note=r["note"] or "", relation=r["relation"] or "",
                    source="link")
    return out, link_rows


_PATTERN = {
    "domain": "[domain-name:value = '{v}']",
    "ip": "[ipv4-addr:value = '{v}']",
    "email": "[email-addr:value = '{v}']",
    "url": "[url:value = '{v}']",
}


# STIX indicator pattern for an entity.
def _pattern(ent):
    v = ent["value"].replace("'", "\\'")
    if ent["type"] in _PATTERN:
        if ent["type"] == "ip" and ":" in v:
            return f"[ipv6-addr:value = '{v}']"
        return _PATTERN[ent["type"]].format(v=v)
    if ent["type"] == "hash":
        algo = {32: "MD5", 40: "SHA-1", 64: "SHA-256"}.get(len(v), "SHA-256")
        return f"[file:hashes.'{algo}' = '{v}']"
    return None


def _en_field(name, value, lang) -> dict:
    shown = _en_value(value, lang)
    return {name: shown} if shown else {}


def _en_value(value, lang):
    """English reading of a canonical Greek tool value (``None`` when the
    export is not English or there is nothing to translate)."""
    from . import i18n
    if i18n.normalize_lang(lang) != "en" or not isinstance(value, str) \
            or not value:
        return None
    shown = i18n.translate_text(value, "en")
    return shown if shown != value else None


def _case_targets(case_id: int) -> list[dict]:
    """Investigation targets and run audit rows, for strict target removal."""
    with db.connect() as conn:
        return [{"type": r["type"], "target": r["target"], "result": json.loads(r["result_json"])}
                for r in conn.execute(
            "SELECT type, target, result_json FROM investigations WHERE case_id=?",
            (case_id,))] + [dict(r) for r in conn.execute(
            "SELECT action, details FROM audit_log WHERE case_id=? "
            "AND action='investigation_run'", (case_id,))]


def export_stix(case: dict, actor: str, redacted: bool = False,
                protection: str | None = None, lang: str = "el"):
    """STIX 2.1 bundle. Protection standard/partial/strict; legacy
    redacted=true means strict (see app/redaction.py)."""
    from .redaction import Redactor, is_redacted, resolve_protection
    mode, _legacy = resolve_protection(protection, redacted)
    redacted = is_redacted(mode)
    redactor = Redactor(mode, known_usernames={actor})
    redactor.collect_context(case)
    ents, links = case_entities(case["id"])
    redactor.collect_context(ents)
    redactor.collect_context(links)
    redactor.collect_context(_case_targets(case["id"]))
    now = _stix_ts(db.utcnow())
    created = _stix_ts(case.get("created_at") or "")
    identity_id = _stix_id("identity", "osint-investigator:" + actor)
    report_id = _stix_id("report", f"case:{case['id']}")
    objects = [{
        "type": "identity", "spec_version": "2.1", "id": identity_id,
        "created": now, "modified": now,
        "name": "OSINT Investigator", "identity_class": "organization",
        "description": "Exported by " + (
            redactor.redact_structure({"created_by": actor})["created_by"]
            if redacted else actor)
        + (f" (protection={mode})" if redacted else ""),
        "x_osint_redacted": bool(redacted),
        "x_osint_protection": mode,
    }]
    refs, by_ref = [], {}
    for ent in ents:
        value = redactor.redact_typed(
            ent["value"],
            {"email": "email", "phone": "phone", "iban": "iban",
             "plate": "plate", "vin": "vin", "ip": "ip",
             "username": "username", "person": "name", "domain": "domain",
             "url": "url", "wallet": "wallet", "onion": "onion",
             "taxid": "taxid", "hash": "hash"}.get(ent["type"], "value")
        ) if redacted else ent["value"]
        pattern = _pattern({**ent, "value": value})
        key = f"case:{case['id']}:{ent['type']}:{'redacted:' if redacted else ''}"
        key += entities.normalize_target(ent["type"], ent["value"]) \
            if ent["type"] in ENTITY_TYPES else ent["value"].casefold()
        # key only feeds a uuid5 hash; the raw value never leaves
        if pattern:
            oid = _stix_id("indicator", key)
            objects.append({
                "type": "indicator", "spec_version": "2.1", "id": oid,
                "created": created, "modified": now,
                "created_by_ref": identity_id,
                "name": f"{ent['type']}: {value}",
                "pattern": pattern, "pattern_type": "stix",
                "valid_from": created,
                "labels": [ent["type"]],
                "confidence": {"επιβεβαιωμένο": 90, "πιθανό": 60}.get(
                    ent["confidence"], 30),
                "x_osint_type": ent["type"],
                "x_osint_confidence": ent["confidence"],
                **_en_field("x_osint_confidence_en", ent["confidence"], lang),
                "x_osint_source": ent["source"],
            })
        else:
            oid = _stix_id("observed-data", key)
            objects.append({
                "type": "observed-data", "spec_version": "2.1", "id": oid,
                "created": created, "modified": now,
                "created_by_ref": identity_id,
                "first_observed": created, "last_observed": now,
                "number_observed": 1,
                "objects": {"0": {"type": "x-osint-entity",
                                  "x_osint_type": ent["type"],
                                  "value": value}},
                "x_osint_type": ent["type"],
                "x_osint_confidence": ent["confidence"],
                **_en_field("x_osint_confidence_en", ent["confidence"], lang),
                "x_osint_source": ent["source"],
            })
        refs.append(oid)
        by_ref[f"{ent['type']}:{entities.normalize_target(ent['type'], ent['value']) if ent['type'] in ENTITY_TYPES else ent['value'].casefold()}"] = oid
    for link in links:
        src = by_ref.get(_canon_ref(link["source_entity"]))
        dst = by_ref.get(_canon_ref(link["target_entity"]))
        if src and dst:
            objects.append({
                "type": "relationship", "spec_version": "2.1",
                "id": _stix_id("relationship",
                               f"link:{link['id']}:{src}:{dst}"),
                "created": _stix_ts(link.get("created_at") or ""),
                "modified": now, "created_by_ref": identity_id,
                "relationship_type": "related-to",
                "x_osint_relation": link["relation"],
                **_en_field("x_osint_relation_en", link["relation"], lang),
                "source_ref": src, "target_ref": dst,
                "description": (redactor.redact_text(
                    f"{link['relation']}: {link.get('note') or ''}")
                    if redacted else
                    f"{link['relation']}: {link.get('note') or ''}"),
            })
    with db.connect() as conn:
        notes = conn.execute(
            "SELECT title, body, author, created_at FROM notes "
            "WHERE case_id=? ORDER BY id", (case["id"],)).fetchall()
    for i, n in enumerate(notes):
        content = (n["title"] + "\n" if n["title"] else "") + n["body"]
        objects.append({
            "type": "note", "spec_version": "2.1",
            "id": _stix_id("note", f"case:{case['id']}:note:{i}:{n['created_at']}"),
            "created": _stix_ts(n["created_at"]), "modified": now,
            "created_by_ref": identity_id,
            "content": redactor.redact_text(content) if redacted else content,
            "object_refs": [report_id],
            "authors": [redactor.redact_structure(
                {"author": n["author"]})["author"] if redacted
                else n["author"]],
        })
    title = redactor.redact_text(case["title"]) if redacted else case["title"]
    objects.insert(1, {
        "type": "report", "spec_version": "2.1", "id": report_id,
        "created": created, "modified": now,
        "created_by_ref": identity_id, "name": title,
        "description": redactor.redact_text(case.get("description") or "")
        if redacted else (case.get("description") or ""),
        "published": now, "report_types": ["threat-report"],
        "object_refs": refs or [identity_id],
        "labels": ["osint-investigator"] + (["redacted"] if redacted else []),
        "x_osint_redacted": bool(redacted),
        "x_osint_protection": mode,
        "x_osint_redaction": redactor.summary(legacy_redacted=_legacy),
        "x_osint_masked_fields": redactor.masked_fields,
    })
    bundle = {"type": "bundle",
              "id": _stix_id("bundle", f"case:{case['id']}:{now}"),
              "objects": objects}
    redactor.validate(bundle)
    return bundle


# Normalises "type:value" so the same entity matches however it was typed.
def _canon_ref(ref: str) -> str:
    if ":" not in (ref or ""):
        return ref or ""
    t, v = ref.split(":", 1)
    t = t.strip().lower()
    norm = entities.normalize_target(t, v) if t in ENTITY_TYPES \
        else v.strip().casefold()
    return f"{t}:{norm}"


_SCO_TYPE = {"domain-name": "domain", "ipv4-addr": "ip",
             "ipv6-addr": "ip", "email-addr": "email", "url": "url"}
_PATTERN_RE = re.compile(
    r"\[\s*([a-z0-9-]+)(?::[a-zA-Z0-9_.'-]+)?\s*=\s*'([^']+)'\s*\]")


def parse_stix(bundle) -> dict:
    """Parse a STIX 2.1 bundle into entities/notes/relationships."""
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle" \
            or not isinstance(bundle.get("objects"), list):
        raise ValueError("Μη έγκυρο STIX bundle (αναμένεται type=bundle).")
    ents, notes, rels, errors = [], [], [], []
    id_to_ent = {}
    for obj in bundle["objects"][:2000]:
        if not isinstance(obj, dict):
            continue
        kind = obj.get("type")
        try:
            if kind == "indicator":
                ent = None
                if obj.get("x_osint_type") in ENTITY_TYPES:
                    name = str(obj.get("name") or "")
                    value = name.split(": ", 1)[1] if ": " in name else name
                    ent = {"type": obj["x_osint_type"], "value": value}
                else:
                    m = _PATTERN_RE.search(str(obj.get("pattern") or ""))
                    if m:
                        sco, value = m.group(1), m.group(2)
                        if sco == "file":
                            ent = {"type": "hash", "value": value}
                        elif sco in _SCO_TYPE:
                            ent = {"type": _SCO_TYPE[sco], "value": value}
                if ent and ent["value"].strip():
                    ent["confidence"] = obj.get("x_osint_confidence") \
                        or "ανεπιβεβαίωτο"
                    ent["note"] = str(obj.get("description") or "")[:500]
                    ent["relation"] = ""
                    ents.append(ent)
                    if obj.get("id"):
                        id_to_ent[obj["id"]] = ent
                else:
                    errors.append(f"indicator {obj.get('id', '?')}: "
                                  "δεν αναγνωρίστηκε pattern")
            elif kind == "observed-data":
                for sco in (obj.get("objects") or {}).values():
                    if not isinstance(sco, dict):
                        continue
                    t = sco.get("x_osint_type") or _SCO_TYPE.get(
                        sco.get("type"), "")
                    v = str(sco.get("value") or "").strip()
                    if t in ENTITY_TYPES and v:
                        ent = {"type": t, "value": v,
                               "confidence": obj.get("x_osint_confidence")
                               or "ανεπιβεβαίωτο",
                               "note": "", "relation": ""}
                        ents.append(ent)
                        if obj.get("id"):
                            id_to_ent[obj["id"]] = ent
            elif kind in _SCO_TYPE or kind == "file":
                v = str(obj.get("value") or "").strip()
                if kind == "file" and isinstance(obj.get("hashes"), dict):
                    v = next(iter(obj["hashes"].values()), "")
                    t = "hash"
                else:
                    t = _SCO_TYPE.get(kind, "")
                if t and v:
                    ent = {"type": t, "value": v,
                           "confidence": "ανεπιβεβαίωτο", "note": "",
                           "relation": ""}
                    ents.append(ent)
                    if obj.get("id"):
                        id_to_ent[obj["id"]] = ent
            elif kind == "note":
                content = str(obj.get("content") or "").strip()
                if content:
                    notes.append({"title": "STIX note",
                                  "body": content[:8000]})
            elif kind == "relationship":
                rels.append(obj)
        except Exception as e:  # per-object errors, never crash import
            errors.append(f"{kind} {obj.get('id', '?')}: {e}")
    relationships = []
    for rel in rels:
        src = id_to_ent.get(rel.get("source_ref"))
        dst = id_to_ent.get(rel.get("target_ref"))
        if src and dst:
            relationships.append({
                "source": f"{src['type']}:{src['value']}",
                "target": f"{dst['type']}:{dst['value']}",
                "relation": str(rel.get("description")
                                or rel.get("relationship_type")
                                or "συνδέεται με")[:200]})
    # dedupe entities
    seen, unique = set(), []
    for e in ents:
        key = (e["type"], entities.normalize_target(e["type"], e["value"]))
        if key not in seen:
            seen.add(key)
            unique.append(e)
    return {"entities": unique, "notes": notes,
            "relationships": relationships, "errors": errors}


def export_csv(case: dict, redacted: bool = False,
               protection: str | None = None, lang: str = "el") -> str:
    """Entity CSV. Protection standard/partial/strict; legacy
    redacted=true means strict (see app/redaction.py)."""
    from .redaction import Redactor, is_redacted, resolve_protection
    mode, _legacy = resolve_protection(protection, redacted)
    redacted = is_redacted(mode)
    redactor = Redactor(mode)
    redactor.collect_context(case)
    ents, _links = case_entities(case["id"])
    redactor.collect_context(ents)
    redactor.collect_context(_case_targets(case["id"]))
    buf = io.StringIO()
    writer = csv.writer(buf)
    english = _en_value("ανεπιβεβαίωτο", lang) is not None
    # English export: canonical Greek columns stay (the importer reads them);
    # readable English values are appended as extra columns.
    writer.writerow(["type", "value", "relation", "confidence", "note",
                     "redacted", "protection"]
                    + (["relation_en", "confidence_en"] if english else []))
    for e in ents:
        value = redactor.redact_typed(
            e["value"],
            {"email": "email", "phone": "phone", "iban": "iban",
             "plate": "plate", "vin": "vin", "ip": "ip",
             "username": "username", "person": "name", "domain": "domain",
             "url": "url", "wallet": "wallet", "onion": "onion",
             "taxid": "taxid", "hash": "hash"}.get(e["type"], "value")
        ) if redacted else e["value"]
        note = redactor.redact_text(e["note"]) if redacted else e["note"]
        writer.writerow([_csv_safe(e["type"]), _csv_safe(value),
                         _csv_safe(e["relation"]),
                         _csv_safe(e["confidence"]), _csv_safe(note),
                         "yes" if redacted else "no", mode]
                        + ([_csv_safe(_en_value(e["relation"], lang) or ""),
                            _csv_safe(_en_value(e["confidence"], lang) or "")]
                           if english else []))
    text = buf.getvalue()
    redactor.validate(text)
    return text


def parse_csv(text: str) -> dict:
    """Parse entity CSV; per-line errors, never raises on bad rows."""
    ents, errors = [], []
    reader = csv.DictReader(io.StringIO(text or ""))
    if not reader.fieldnames or "type" not in [
            (f or "").strip().lower() for f in reader.fieldnames] or \
            "value" not in [(f or "").strip().lower()
                            for f in reader.fieldnames]:
        return {"entities": [], "notes": [], "relationships": [],
                "errors": ["Λείπουν στήλες type,value στην κεφαλίδα CSV."]}
    reader.fieldnames = [(f or "").strip().lower()
                         for f in reader.fieldnames]
    for lineno, row in enumerate(reader, start=2):
        if lineno > 2001:
            errors.append("Όριο 2000 γραμμών — υπόλοιπες αγνοήθηκαν.")
            break
        type_ = str(row.get("type") or "").strip().lower()
        value = str(row.get("value") or "").strip()
        if not type_ and not value:
            continue
        if type_ not in ENTITY_TYPES:
            errors.append(f"Γραμμή {lineno}: άγνωστος τύπος «{type_}».")
            continue
        if not value or len(value) > 500:
            errors.append(f"Γραμμή {lineno}: κενή/υπερβολικά μεγάλη τιμή.")
            continue
        conf = str(row.get("confidence") or "").strip()
        conf = {"confirmed": "επιβεβαιωμένο", "probable": "πιθανό",
                "unverified": "ανεπιβεβαίωτο"}.get(conf.lower(), conf)
        if conf not in ("επιβεβαιωμένο", "πιθανό", "ανεπιβεβαίωτο"):
            if conf:
                errors.append(
                    f"Γραμμή {lineno}: άγνωστη βεβαιότητα «{conf}», "
                    "χρησιμοποιήθηκε ανεπιβεβαίωτο.")
            conf = "ανεπιβεβαίωτο"
        ents.append({"type": type_, "value": value, "confidence": conf,
                     "relation": str(row.get("relation") or "")[:200],
                     "note": str(row.get("note") or "")[:1000]})
    seen, unique = set(), []
    for e in ents:
        key = (e["type"], entities.normalize_target(e["type"], e["value"]))
        if key not in seen:
            seen.add(key)
            unique.append(e)
    return {"entities": unique, "notes": [], "relationships": [],
            "errors": errors}


def import_entities(case_id: int, parsed: dict, actor: str) -> dict:
    """Imported entities become pending pivots (dedupe vs existing)."""
    now = db.utcnow()
    created, skipped = 0, 0
    with db.connect() as conn:
        for ent in parsed["entities"]:
            norm = entities.normalize_target(ent["type"], ent["value"])
            exists = conn.execute(
                "SELECT 1 FROM pivots WHERE case_id=? AND type=? "
                "AND normalized=? UNION SELECT 1 FROM investigations "
                "WHERE case_id=? AND type=? AND normalized_target=?",
                (case_id, ent["type"], norm, case_id, ent["type"], norm)
            ).fetchone()
            if exists:
                skipped += 1
                continue
            conn.execute(
                "INSERT INTO pivots (case_id, source_entity, type, value, "
                "normalized, status, note, confidence, created_by, "
                "created_at, updated_at) VALUES (?,?,?,?,?,'pending',?,?,?,?,?)",
                (case_id, "import", ent["type"], ent["value"], norm,
                 (ent.get("relation", "") + " " + ent.get("note", "")).strip(),
                 ent.get("confidence") or "ανεπιβεβαίωτο", actor, now, now))
            created += 1
        notes_created = 0
        for note in parsed.get("notes", []):
            conn.execute(
                "INSERT INTO notes (case_id, title, body, tags_json, "
                "author, created_at, updated_at, updated_by) "
                "VALUES (?,?,?,'[]',?,?,?,?)",
                (case_id, note["title"], note["body"], actor, now, now,
                 actor))
            notes_created += 1
        links_created = 0
        for rel in parsed.get("relationships", []):
            src = _canon_ref(rel["source"])
            dst = _canon_ref(rel["target"])
            if conn.execute(
                    "SELECT 1 FROM entity_links WHERE case_id=? AND "
                    "source_entity=? AND target_entity=?",
                    (case_id, src, dst)).fetchone():
                continue
            conn.execute(
                "INSERT INTO entity_links (case_id, source_entity, "
                "target_entity, relation, note, confidence, created_by, "
                "created_at) VALUES (?,?,?,?,?,'ανεπιβεβαίωτο',?,?)",
                (case_id, src, dst, rel["relation"][:100], "", actor, now))
            links_created += 1
    db.audit(actor, "entities_imported", case_id=case_id,
             details=f"created={created} skipped={skipped} "
                     f"notes={notes_created} links={links_created}")
    return {"created": created, "skipped_duplicates": skipped,
            "notes_created": notes_created, "links_created": links_created,
            "errors": parsed.get("errors", [])}
