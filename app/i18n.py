"""Bilingual EL/EN support (Sprint 3).

Greek is the canonical/source language: lookup, report and API code keeps
producing Greek strings, and this module translates them to English when
``lang="en"`` is requested. Stored evidence is never rewritten — a result
keeps the language it was produced in (recorded as ``result["lang"]``).

Translation data lives in ``EN`` below: exact Greek strings and f-string
templates (``{}`` placeholders) mapped to English. ``translate_text``
tries, in order: exact match, template-pattern match (longest template
first), then a small curated phrase list for composite strings built by
concatenation. Unknown strings (user data, source data, proper names)
pass through unchanged.
"""
from __future__ import annotations

import copy
import re

LANGS = ("el", "en")
DEFAULT_LANG = "el"

# Confidence is stored canonically in Greek in the database; the API also
# accepts the English values and maps them back.
CONFIDENCE_EL = ("επιβεβαιωμένο", "πιθανό", "ανεπιβεβαίωτο")
CONFIDENCE_EN = {
    "επιβεβαιωμένο": "confirmed",
    "πιθανό": "probable",
    "ανεπιβεβαίωτο": "unverified",
}
_CONFIDENCE_FROM_EN = {v: k for k, v in CONFIDENCE_EN.items()}

CASE_STATUS_EN = {
    "ανοικτή": "open",
    "σε εξέλιξη": "in progress",
    "κλειστή": "closed",
    "αρχειοθετημένη": "archived",
}


def normalize_lang(lang: str | None) -> str:
    lang = (lang or "").strip().lower()
    return lang if lang in LANGS else DEFAULT_LANG


def canonical_confidence(value: str | None) -> str:
    """Map an EL or EN confidence value to the canonical Greek storage form."""
    value = (value or "").strip()
    if value in CONFIDENCE_EL:
        return value
    return _CONFIDENCE_FROM_EN.get(value.lower(), "ανεπιβεβαίωτο")


def display_confidence(value: str, lang: str) -> str:
    if normalize_lang(lang) == "en":
        return CONFIDENCE_EN.get(value, value)
    return value


# --------------------------------------------------------------------------
# Translation table: Greek source string/template -> English.
# Filled from lookups.py / main.py / reports.py / capture.py /
# connectivity.py user-facing strings. Templates keep {} placeholders.
EN: dict[str, str] = {
    '\n        <section class="inv">\n          <h3>[{}] {} — {}</h3>\n          <p class="meta">Χρόνος (UTC): {} · Ερευνητής: {}\n             · Βεβαιότητα: <b>{}</b><br>SHA-256: <code>{}</code></p>\n          <p>{}</p>\n          {}\n          {}\n          <p class="meta">Πηγές: {}</p>\n        </section>': '\n        <section class="inv">\n          <h3>[{}] {} — {}</h3>\n          <p class="meta">Time (UTC): {} · Investigator: {}\n             · Confidence: <b>{}</b><br>SHA-256: <code>{}</code></p>\n          <p>{}</p>\n          {}\n          {}\n          <p class="meta">Sources: {}</p>\n        </section>',
    '\n        <section class="inv">\n          <h3>[{}] Καταγραφή web — {}</h3>\n          <table>{}</table>\n          {}\n          <p class="meta">Απόσπασμα κειμένου: {}</p>\n        </section>': '\n        <section class="inv">\n          <h3>[{}] Web capture — {}</h3>\n          <table>{}</table>\n          {}\n          <p class="meta">Text excerpt: {}</p>\n        </section>',
    '      - Σύνδεσμος:': '      - Link:',
    '      - Σύνδεσμος: {}: {}': '      - Link: {}: {}',
    '    ! Επιφύλαξη:': '    ! Caveat:',
    '    ! Επιφύλαξη: {}': '    ! Caveat: {}',
    '    SHA-256 κειμένου: {}': '    Text SHA-256: {}',
    '    Ζητήθηκε: {} · HTTP {} · Καταγραφή: {} (UTC) από {}': '    Requested: {} · HTTP {} · Captured: {} (UTC) by {}',
    '    Περίληψη:': '    Summary:',
    '    Περίληψη: {}': '    Summary: {}',
    '    Πηγές:': '    Sources:',
    '    Πηγές: {}': '    Sources: {}',
    '    Σημείωση: {}': '    Note: {}',
    '    Τίτλος: {}': '    Title: {}',
    '    Χρόνος (UTC): {} · Ερευνητής: {} · Βεβαιότητα: {}': '    Time (UTC): {} · Investigator: {} · Confidence: {}',
    ' <a href="{}">σύνδεσμος</a>': ' <a href="{}">link</a>',
    ' · IP τότε: {}': ' · IP at the time: {}',
    ' · τίτλος: {}': ' · title: {}',
    ' · τελευταία: {}': ' · last: {}',
    ' · χωρίς GPS': ' · no GPS',
    ' · χωρίς screenshot': ' · no screenshot',
    ' — άγνωστος/μη καταχωρημένος στη λίστα': ' — unknown/not in the list',
    '11888 — κατάλογος': '11888 — directory',
    '<!DOCTYPE html>\n<html lang="el"><head><meta charset="utf-8">\n<title>Αναφορά υπόθεσης — {}</title>\n<style>\n body { font-family: "DejaVu Sans", sans-serif; margin: 2rem; color: #111; line-height: 1.5; }\n table { border-collapse: collapse; width: 100%; margin: .5rem 0 1rem; }\n td, th { border: 1px solid #bbb; padding: .35rem .5rem; vertical-align: top; font-size: .92rem; }\n td:first-child { width: 30%; font-weight: 600; background: #f4f4f4; }\n .inv { border: 1px solid #999; border-radius: 6px; padding: 1rem; margin: 1rem 0; page-break-inside: avoid; }\n .meta { color: #444; font-size: .88rem; } code { word-break: break-all; }\n @media print { body { margin: 1cm; } a { color: #111; text-decoration: none; } }\n</style></head><body>\n<h1>OSINT Investigator — Αναφορά υπόθεσης</h1>\n<table>\n <tr><td>Υπόθεση</td><td>{}</td></tr>\n <tr><td>Αριθμός αναφοράς</td><td>{}</td></tr>\n <tr><td>Κατάσταση</td><td>{}</td></tr>\n <tr><td>Δημιουργία</td><td>{} (UTC) από {}</td></tr>\n <tr><td>Νομική βάση / εξουσιοδότηση</td><td>{}</td></tr>\n <tr><td>Περιγραφή</td><td>{}</td></tr>\n <tr><td>Εξαγωγή αναφοράς</td><td>{} (UTC)</td></tr>\n</table>\n<h2>Μεθοδολογία</h2><p>{}</p>\n<h2>Έρευνες / αποδεικτικό υλικό ({})</h2>\n{}\n<h2>Αποδεικτικό υλικό web ({})</h2>\n{}\n<h2>Σημειώσεις ({})</h2><ul>{}</ul>\n<h2>Σύνοψη audit log ({} εγγραφές)</h2>\n<table><tr><th>Χρόνος (UTC)</th><th>Χρήστης</th><th>Ενέργεια</th><th>Λεπτομέρειες</th></tr>{}</table>\n</body></html>': '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">\n<title>Case report — {}</title>\n<style>\n body { font-family: "DejaVu Sans", sans-serif; margin: 2rem; color: #111; line-height: 1.5; }\n table { border-collapse: collapse; width: 100%; margin: .5rem 0 1rem; }\n td, th { border: 1px solid #bbb; padding: .35rem .5rem; vertical-align: top; font-size: .92rem; }\n td:first-child { width: 30%; font-weight: 600; background: #f4f4f4; }\n .inv { border: 1px solid #999; border-radius: 6px; padding: 1rem; margin: 1rem 0; page-break-inside: avoid; }\n .meta { color: #444; font-size: .88rem; } code { word-break: break-all; }\n @media print { body { margin: 1cm; } a { color: #111; text-decoration: none; } }\n</style></head><body>\n<h1>OSINT Investigator — Case report</h1>\n<table>\n <tr><td>Case</td><td>{}</td></tr>\n <tr><td>Reference number</td><td>{}</td></tr>\n <tr><td>Status</td><td>{}</td></tr>\n <tr><td>Created</td><td>{} (UTC) by {}</td></tr>\n <tr><td>Legal basis / authorisation</td><td>{}</td></tr>\n <tr><td>Description</td><td>{}</td></tr>\n <tr><td>Report exported</td><td>{} (UTC)</td></tr>\n</table>\n<h2>Methodology</h2><p>{}</p>\n<h2>Investigations / evidence ({})</h2>\n{}\n<h2>Web evidence ({})</h2>\n{}\n<h2>Notes ({})</h2><ul>{}</ul>\n<h2>Audit log summary ({} entries)</h2>\n<table><tr><th>Time (UTC)</th><th>User</th><th>Action</th><th>Details</th></tr>{}</table>\n</body></html>',
    '<p><b>Επιφυλάξεις:</b></p><ul>{}</ul>': '<p><b>Caveats:</b></p><ul>{}</ul>',
    '<p><img alt="Screenshot καταγραφής #{}" style="max-width:100%;border:1px solid #999" src="data:image/png;base64,{}"></p>': '<p><img alt="Capture screenshot #{}" style="max-width:100%;border:1px solid #999" src="data:image/png;base64,{}"></p>',
    '<p>Καμία έρευνα.</p>': '<p>No investigations.</p>',
    '<p>Καμία καταγραφή web.</p>': '<p>No web captures.</p>',
    'Behance (χειροκίνητος έλεγχος)': 'Behance (manual check)',
    'Bing — όλες οι μορφές': 'Bing — all formats',
    'Bitbucket (χειροκίνητος έλεγχος)': 'Bitbucket (manual check)',
    'Blockscout API (eth.blockscout.com, δημόσιο)': 'Blockscout API (eth.blockscout.com, public)',
    'CrediaBank (πρώην Attica Bank)': 'CrediaBank (formerly Attica Bank)',
    'DNS εγγραφές': 'DNS records',
    'ENS όνομα': 'ENS name',
    'Explorers & αναζητήσεις': 'Explorers & searches',
    'Facebook (χειροκίνητος έλεγχος)': 'Facebook (manual check)',
    'Facebook/LinkedIn/Snapchat και Bitbucket/npm/PyPI/Behance δεν ελέγχονται αυτόματα (απαιτούν σύνδεση ή μπλοκάρουν/αλλοιώνουν τον αυτόματο έλεγχο) — δίνονται μόνο ως χειροκίνητοι σύνδεσμοι.': 'Facebook/LinkedIn/Snapchat and Bitbucket/npm/PyPI/Behance are not checked automatically (they require sign-in or block/distort automated checks) — they are provided only as manual links.',
    'GPS συντεταγμένες (EXIF)': 'GPS coordinates (EXIF)',
    'GitHub API (δημόσια στοιχεία προφίλ)': 'GitHub API (public profile data)',
    'GitHub — δημόσια στοιχεία προφίλ (API)': 'GitHub — public profile data (API)',
    'Google Lens (χειροκίνητα)': 'Google Lens (manual)',
    'Google — «ποιος με κάλεσε / spam»': 'Google — "who called me / spam"',
    'Google — έγγραφα (filetype:pdf/doc)': 'Google — documents (filetype:pdf/doc)',
    'Google — προφίλ (site:)': 'Google — profiles (site:)',
    'Google — τοπικό μέρος ως username': 'Google — local part as username',
    'Google — όλες οι μορφές': 'Google — all formats',
    'Gravatar (προφίλ JSON)': 'Gravatar (profile JSON)',
    'Gravatar προφίλ': 'Gravatar profile',
    'Gravatar — εμφανιζόμενο όνομα': 'Gravatar — display name',
    'Gravatar — προφίλ': 'Gravatar — profile',
    'Have I Been Pwned (χειροκίνητα)': 'Have I Been Pwned (manual)',
    'IBAN (μορφοποιημένο)': 'IBAN (formatted)',
    'IBAN checker (χειροκίνητα)': 'IBAN checker (manual)',
    'InternetDB — ανοικτές θύρες': 'InternetDB — open ports',
    'InternetDB — γνωστά CVEs': 'InternetDB — known CVEs',
    'LinkedIn (χειροκίνητος έλεγχος)': 'LinkedIn (manual check)',
    'MX εγγραφές': 'MX records',
    'Nova (πρώην Q Telecom/Wind)': 'Nova (formerly Q Telecom/Wind)',
    'Nova (πρώην Wind)': 'Nova (formerly Wind)',
    'OSINT INVESTIGATOR — ΑΝΑΦΟΡΑ ΥΠΟΘΕΣΗΣ': 'OSINT INVESTIGATOR — CASE REPORT',
    'OSINT Investigator — Αναφορά υπόθεσης': 'OSINT Investigator — Case report',
    'On-chain στοιχεία': 'On-chain data',
    'On-chain στοιχεία (δημόσια)': 'On-chain data (public)',
    'Pivot από {}': 'Pivot from {}',
    'PyPI (χειροκίνητος έλεγχος)': 'PyPI (manual check)',
    'RIPEstat — αρμόδιο RIR': 'RIPEstat — responsible RIR',
    'RIPEstat — επαφή abuse': 'RIPEstat — abuse contact',
    'RIPEstat — πρόθεμα δικτύου': 'RIPEstat — network prefix',
    'SHA-256 αρχείου': 'File SHA-256',
    'Screenshot καταγραφής #{} · {} (UTC) · SHA-256: {}': 'Capture screenshot #{} · {} (UTC) · SHA-256: {}',
    'Screenshot μη διαθέσιμο ({}: {})': 'Screenshot unavailable ({}: {})',
    'Screenshot μη διαθέσιμο (αποτυχία πλοήγησης: {})': 'Screenshot unavailable (navigation failed: {})',
    'Screenshot μη διαθέσιμο (δεν ξεκίνησε browser: {})': 'Screenshot unavailable (browser failed to start: {})',
    'Screenshot μη διαθέσιμο: το Playwright δεν είναι εγκατεστημένο (τοπική εγκατάσταση χωρίς requirements-capture.txt). Η καταγραφή HTML/κειμένου ολοκληρώθηκε κανονικά.': 'Screenshot unavailable: Playwright is not installed (local installation without requirements-capture.txt). The HTML/text capture completed successfully.',
    'Screenshot: δεν ήταν δυνατή η ενσωμάτωση στο PDF.': 'Screenshot: it could not be embedded in the PDF.',
    'Shodan InternetDB (δωρεάν, χωρίς key)': 'Shodan InternetDB (free, no key)',
    'Shodan — ανοικτές θύρες': 'Shodan — open ports',
    'Shodan — τελευταία ενημέρωση': 'Shodan — last updated',
    'Snapchat (χειροκίνητος έλεγχος)': 'Snapchat (manual check)',
    'TinEye (χειροκίνητα)': 'TinEye (manual)',
    'URL (καθαρισμένο)': 'URL (cleaned)',
    'URL με ενσωματωμένα διαπιστευτήρια δεν επιτρέπονται.': 'URLs with embedded credentials are not allowed.',
    'VirusTotal ανάλυση': 'VirusTotal analysis',
    'VirusTotal — URL (χειροκίνητα)': 'VirusTotal — URL (manual)',
    'Vodafone Ελλάδος': 'Vodafone Greece',
    'Wayback Machine — καταγραφές': 'Wayback Machine — snapshots',
    'Wayback — καταγραφές (CDX)': 'Wayback — snapshots (CDX)',
    'Wayback — πλησιέστερη καταγραφή': 'Wayback — closest snapshot',
    'WhatsApp (άνοιγμα συνομιλίας)': 'WhatsApp (open chat)',
    'Yandex Images (χειροκίνητα)': 'Yandex Images (manual)',
    '[{}] ΚΑΤΑΓΡΑΦΗ WEB — {}': '[{}] WEB CAPTURE — {}',
    '[{}] Καταγραφή web — {}': '[{}] Web capture — {}',
    'crt.sh (πιστοποιητικά)': 'crt.sh (certificates)',
    'crt.sh υποτομείς': 'crt.sh subdomains',
    'npm (χειροκίνητος έλεγχος)': 'npm (manual check)',
    'urlscan.io (δημόσια αναζήτηση)': 'urlscan.io (public search)',
    'urlscan.io — αναζήτηση': 'urlscan.io — search',
    '{} (UTC) από {}': '{} (UTC) by {}',
    '{} (κωδικός {})': '{} (code {})',
    '{} API (δημόσιο)': '{} API (public)',
    '{} · κατάσταση: {}': '{} · status: {}',
    '{} δημόσιες σαρώσεις': '{} public scans',
    '{} πιθανά/βρέθηκαν προφίλ σε {} πλατφόρμες': '{} probable/found profiles on {} platforms',
    '{} χαρακτήρες': '{} characters',
    '{} — {} διεύθυνση, δεν δρομολογείται στο δημόσιο internet': '{} — {} address, not routable on the public internet',
    '{} — αρχική εκχώρηση προθέματος {}': '{} — original prefix allocation {}',
    '{}/{} επιτυχείς': '{}/{} succeeded',
    '{}: {} (από {})': '{}: {} (from {})',
    '«Πιθανό» σημαίνει ότι η σελίδα απάντησε, αλλά η πλατφόρμα μπορεί να επιστρέφει το ίδιο και για ανύπαρκτα ονόματα — απαιτείται χειροκίνητη επαλήθευση.': '"Probable" means the page responded, but the platform may return the same response for non-existent names — manual verification is required.',
    'Άγιος Νικόλαος': 'Agios Nikolaos',
    'Άγνωστο': 'Unknown',
    'Άγνωστο (HTTP {})': 'Unknown (HTTP {})',
    'Άγνωστο (timeout/σφάλμα δικτύου)': 'Unknown (timeout/network error)',
    'Άγνωστο (η πλατφόρμα μπλόκαρε τον έλεγχο: HTTP {})': 'Unknown (the platform blocked the check: HTTP {})',
    'Άγνωστο (σφάλμα API ή δεν υπάρχουν δεδομένα)': 'Unknown (API error or no data available)',
    'Άγνωστο (σφάλμα API)': 'Unknown (API error)',
    'Άγνωστο (σφάλμα δικτύου)': 'Unknown (network error)',
    'Άγνωστο — η DNS πηγή δεν απάντησε': 'Unknown — the DNS source did not respond',
    'Άγνωστο — η πηγή Blockscout δεν απάντησε· έλεγξε χειροκίνητα από τους explorers': 'Unknown — the Blockscout source did not respond; check manually via the explorers',
    'Άγνωστο — η πηγή δεν απάντησε': 'Unknown — the source did not respond',
    'Άγνωστο — η πηγή δεν απάντησε ({}) — έλεγξε χειροκίνητα από τους συνδέσμους.': 'Unknown — the source did not respond ({}) — check manually via the links.',
    'Άγνωστο — η υπηρεσία ipwho.is δεν απάντησε· έλεγξε χειροκίνητα.': 'Unknown — the ipwho.is service did not respond; check manually.',
    'Άγνωστο — η υπηρεσία δεν απάντησε (συχνό φαινόμενο) — δοκίμασε τον σύνδεσμο χειροκίνητα.': 'Unknown — the service did not respond (this is common) — try the link manually.',
    'Άγνωστο — καμία πηγή δεν απάντησε': 'Unknown — no source responded',
    'Άγνωστος τύπος': 'Unknown type',
    'Άργος': 'Argos',
    'Έγκυρο': 'Valid',
    'Έγκυρος αριθμός': 'Valid number',
    'Έκδοση': 'Version',
    'Έρευνα {}: {} ({})': 'Investigation {}: {} ({})',
    'Έρευνες / αποδεικτικό υλικό': 'Investigations / evidence',
    'Έρευνες / αποδεικτικό υλικό ({})': 'Investigations / evidence ({})',
    'Ίδιο username σε πολλές πλατφόρμες δεν σημαίνει απαραίτητα ίδιο πρόσωπο.': 'The same username on multiple platforms does not necessarily mean the same person.',
    'Όνομα (GitHub)': 'Name (GitHub)',
    'Όνομα contract (Blockscout)': 'Contract name (Blockscout)',
    'Όνομα αρχείου': 'File name',
    'ΑΠΟΔΕΙΚΤΙΚΟ ΥΛΙΚΟ WEB': 'WEB EVIDENCE',
    'ΑΠΟΔΕΙΚΤΙΚΟ ΥΛΙΚΟ WEB ({})': 'WEB EVIDENCE ({})',
    'Αγρίνιο': 'Agrinio',
    'Αθήνα': 'Athens',
    'Ακόλουθοι / ακολουθεί': 'Followers / following',
    'Αλβανία': 'Albania',
    'Αλεξανδρούπολη': 'Alexandroupoli',
    'Ανάλυση IBAN (τοπική επικύρωση)': 'IBAN analysis (local validation)',
    'Ανάλυση URL (χωρίς επίσκεψη στη σελίδα)': 'URL analysis (without visiting the page)',
    'Ανάλυση email & domain': 'Email & domain analysis',
    'Ανάλυση αριθμού (βιβλιοθήκη phonenumbers)': 'Number analysis (phonenumbers library)',
    'Ανάλυση δομής URL (τοπικά)': 'URL structure analysis (local)',
    'Αναζητήσεις & ελληνικές πηγές': 'Searches & Greek sources',
    'Αναζητήσεις & σύνδεσμοι': 'Searches & links',
    'Αναζητήσεις στο web & ελληνικές πηγές': 'Web searches & Greek sources',
    'Αναφορά υπόθεσης': 'Case report',
    'Αναφορά υπόθεσης — {}': 'Case report — {}',
    'Απαγορεύεται η καταγραφή ιδιωτικών/δεσμευμένων IP (SSRF προστασία).': 'Capturing private/reserved IPs is not allowed (SSRF protection).',
    'Απαγορεύεται η καταγραφή τοπικών/internal διευθύνσεων.': 'Capturing local/internal addresses is not allowed.',
    'Απαιτείται ρόλος διαχειριστή.': 'Administrator role required.',
    'Απαιτείται σύνδεση.': 'Sign-in required.',
    'Αποδεικτικό υλικό web': 'Web evidence',
    'Αποδεικτικό υλικό web ({})': 'Web evidence ({})',
    'Αποτυχία σύνδεσης με τη σελίδα ({}).': 'Failed to connect to the page ({}).',
    'Από': 'From',
    'Από: {}': 'From: {}',
    'Απόσπασμα κειμένου': 'Text excerpt',
    'Αργοστόλι': 'Argostoli',
    'Αριθμός αναφοράς': 'Reference number',
    'Αριθμός αναφοράς: {}': 'Reference number: {}',
    'Αρχείο εικόνας': 'Image file',
    'Ατελής κλήση': 'Toll-free',
    'Αυστρία': 'Austria',
    'Αυτό το pivot έχει ήδη ερευνηθεί.': 'This pivot has already been investigated.',
    'Βέλγιο': 'Belgium',
    'Βέροια': 'Veria',
    'Βεβαιότητα': 'Confidence',
    'Βουλγαρία': 'Bulgaria',
    'Βρέθηκε': 'Found',
    'Βόλος': 'Volos',
    'ΓΕΜΗ — Δημοσιότητα εταιρειών': 'GEMI (Greek business registry) — company publicity',
    'Γαλλία': 'France',
    'Γερμανία': 'Germany',
    'Γεωεντοπισμός': 'Geolocation',
    'Γεωεντοπισμός & δίκτυο': 'Geolocation & network',
    'Για ιδιωτικές διευθύνσεις δεν υπάρχουν δημόσια στοιχεία γεωεντοπισμού/παρόχου.': 'No public geolocation/carrier data exists for private addresses.',
    'Δίκτυο & επαφή abuse (RIPEstat)': 'Network & abuse contact (RIPEstat)',
    'Δανία': 'Denmark',
    'Δεν ήταν δυνατή η επίλυση DNS για το {}.': 'DNS resolution failed for {}.',
    'Δεν αναγνωρίστηκε έγκυρος τηλεφωνικός αριθμός. Δώσε τον με κωδικό χώρας, π.χ. +30 6971234567.': 'No valid phone number was recognised. Enter it with a country code, e.g. +30 6971234567.',
    'Δεν βρέθηκαν δημόσιες σαρώσεις': 'No public scans found',
    'Δεν βρέθηκαν διευθύνσεις για το {}.': 'No addresses found for {}.',
    'Δεν βρέθηκαν εγγραφές DS/DNSKEY (πιθανώς χωρίς DNSSEC)': 'No DS/DNSKEY records found (probably without DNSSEC)',
    'Δεν βρέθηκαν μεταδεδομένα EXIF (συχνό σε εικόνες από social media/messaging).': 'No EXIF metadata found (common in images from social media/messaging apps).',
    'Δεν βρέθηκαν πιστοποιητικά': 'No certificates found',
    'Δεν βρέθηκαν στοιχεία': 'No data found',
    'Δεν βρέθηκαν στοιχεία δικτύου/abuse': 'No network/abuse data found',
    'Δεν βρέθηκαν στόχοι. Ένας στόχος ανά γραμμή, προαιρετικά «στόχος,τύπος».': 'No targets found. One target per line, optionally "target,type".',
    'Δεν βρέθηκε': 'Not found',
    'Δεν βρέθηκε γραμματοσειρά με ελληνικά (DejaVu Sans ή Arial). Εγκαταστήστε το πακέτο fonts-dejavu-core ή τοποθετήστε τα DejaVuSans.ttf / DejaVuSans-Bold.ttf στον φάκελο assets/fonts/.': 'No font with Greek support was found (DejaVu Sans or Arial). Install the fonts-dejavu-core package or place DejaVuSans.ttf / DejaVuSans-Bold.ttf in the assets/fonts/ folder.',
    'Δεν βρέθηκε καταγραφή στο Wayback Machine': 'No snapshot found in the Wayback Machine',
    'Δεν βρέθηκε σε γνωστές παραβιάσεις': 'Not found in known breaches',
    'Δεν γίνεται ταυτοποίηση κατόχου. Οι σύνδεσμοι ανοίγουν δημόσιες αναζητήσεις/υπηρεσίες τρίτων.': 'No subscriber identification is performed. The links open public third-party searches/services.',
    'Δεν εμφανίζονται κωδικοί ή δεδομένα διαρροών· τυχόν έλεγχος παραβιάσεων δείχνει μόνο ονόματα/ημερομηνίες.': 'No passwords or leak data are displayed; any breach check shows only names/dates.',
    'Δεν υπάρχουν δημόσια δεδομένα για αυτή την IP': 'No public data is available for this IP',
    'Δημιουργία': 'Created',
    'Δημιουργία αρχικού διαχειριστή': 'Initial administrator created',
    'Δημιουργία υπόθεσης: {}': 'Case created: {}',
    'Δημόσια repositories': 'Public repositories',
    'Δημόσιες αναζητήσεις & εφαρμογές': 'Public searches & apps',
    'Δημόσιες μηχανές αναζήτησης (σύνδεσμοι)': 'Public search engines (links)',
    'Δημόσιες σελίδες προφίλ {} πλατφορμών': 'Public profile pages on {} platforms',
    'Διαδρομή (path)': 'Path',
    'Διαύγεια — αναζήτηση': 'Diavgeia (Greek transparency portal) — search',
    'Διεθνής μορφή': 'International format',
    'Διεύθυνση': 'Address',
    'Διεύθυνση BTC': 'BTC address',
    'Διεύθυνση Bitcoin': 'Bitcoin address',
    'Διεύθυνση ETH': 'ETH address',
    'Διεύθυνση Ethereum': 'Ethereum address',
    'Δράμα': 'Drama',
    'Δωρεάν πάροχος': 'Free provider',
    'Δώσε έγκυρο URL έως 2048 χαρακτήρες.': 'Enter a valid URL of up to 2048 characters.',
    'Δώσε στόχο έως 2048 χαρακτήρες.': 'Enter a target of up to 2048 characters.',
    'Δώσε όρο αναζήτησης τουλάχιστον 2 χαρακτήρων.': 'Enter a search term of at least 2 characters.',
    'ΕΡΕΥΝΕΣ / ΑΠΟΔΕΙΚΤΙΚΟ ΥΛΙΚΟ': 'INVESTIGATIONS / EVIDENCE',
    'ΕΡΕΥΝΕΣ / ΑΠΟΔΕΙΚΤΙΚΟ ΥΛΙΚΟ ({})': 'INVESTIGATIONS / EVIDENCE ({})',
    'Εγκυρότητα': 'Validity',
    'Εθνική Τράπεζα της Ελλάδος': 'National Bank of Greece',
    'Εθνική μορφή': 'National format',
    'Εκκρεμείς συναλλαγές (mempool)': 'Pending transactions (mempool)',
    'Εκτεθειμένες υπηρεσίες (Shodan API, με key)': 'Exposed services (Shodan API, with key)',
    'Εκτεθειμένες υπηρεσίες (Shodan InternetDB, χωρίς key)': 'Exposed services (Shodan InternetDB, no key)',
    'Ελβετία': 'Switzerland',
    'Ελλάδα': 'Greece',
    'Ενέργεια': 'Action',
    'Ενδείξεις ενεργού DNSSEC (υπάρχουν εγγραφές DS/DNSKEY)': 'Indications of active DNSSEC (DS/DNSKEY records exist)',
    'Εξαγωγή αναφοράς': 'Report exported',
    'Εξαγωγή αναφοράς: {} (UTC)': 'Report exported: {} (UTC)',
    'Επικύρωση ISO 13616 mod-97 (τοπικά)': 'ISO 13616 mod-97 validation (local)',
    'Επικύρωση mod-97': 'mod-97 validation',
    'Επικύρωση μορφής (τοπικά)': 'Format validation (local)',
    'Επικύρωση μορφής/checksum (τοπικά)': 'Format/checksum validation (local)',
    'Επιτρέπονται μόνο http:// και https:// URL.': 'Only http:// and https:// URLs are allowed.',
    'Επιφυλάξεις': 'Caveats',
    'Επιφύλαξη': 'Caveat',
    'Επόμενο βήμα & σύνδεσμοι': 'Next step & links',
    'Ερευνητής': 'Investigator',
    'Εταιρεία/οργανισμός (GitHub)': 'Company/organisation (GitHub)',
    'Ζάκυνθος': 'Zakynthos',
    'Ζητήθηκε': 'Requested',
    'Ζώνη ώρας': 'Time zone',
    'Η ένδειξη παρόχου βασίζεται στην αρχική εκχώρηση του προθέματος. Λόγω φορητότητας, ο τρέχων πάροχος μπορεί να διαφέρει.': 'The carrier indication is based on the original prefix allocation. Due to number portability, the current carrier may differ.',
    'Η έρευνα URL δεν επισκέπτεται τη σελίδα. Για διατήρηση του περιεχομένου ως αποδεικτικό υλικό, χρησιμοποίησε την «Καταγραφή web αποδεικτικού υλικού» (HTML/screenshot με SHA-256) ως επόμενο βήμα.': 'The URL investigation does not visit the page. To preserve the content as evidence, use "Capture web evidence" (HTML/screenshot with SHA-256) as the next step.',
    'Η έρευνα απέτυχε λόγω σφάλματος πηγής/δικτύου ({}). Έλεγξε τη σύνδεση στο διαδίκτυο και ξαναδοκίμασε — δεν καταγράφηκε ως «δεν βρέθηκε».': 'The investigation failed due to a source/network error ({}). Check your internet connection and try again — it was not recorded as "not found".',
    'Η έρευνα βασίστηκε αποκλειστικά σε δημόσια διαθέσιμες πηγές (OSINT): δημόσιες σελίδες προφίλ, DNS/RDAP, certificate transparency, δημόσιες υπηρεσίες γεωεντοπισμού IP, Wayback Machine, urlscan.io, Shodan InternetDB, RIPEstat, δημόσια on-chain δεδομένα wallet και ανάλυση μορφής τηλεφωνικών αριθμών/IBAN. Δεν έγινε πρόσβαση σε μη δημόσια δεδομένα, δεν ταυτοποιείται κάτοχος τηλεφώνου/email/IBAN/wallet και δεν εμφανίζονται κωδικοί ή δεδομένα διαρροών. Όταν μια πηγή δεν απάντησε, αυτό δηλώνεται ρητά ως «άγνωστο» και όχι ως απουσία ευρήματος. Κάθε εύρημα φέρει βαθμό βεβαιότητας (επιβεβαιωμένο / πιθανό / ανεπιβεβαίωτο) και hash SHA-256 του αποθηκευμένου αποτελέσματος για έλεγχο ακεραιότητας (chain of custody). Οι καταγραφές web διατηρούν HTML, κείμενο και screenshot της σελίδας όπως εμφανίστηκε τη στιγμή της καταγραφής (UTC), το καθένα με δικό του SHA-256 και manifest hash.': 'The investigation relied exclusively on publicly available sources (OSINT): public profile pages, DNS/RDAP, certificate transparency, public IP geolocation services, the Wayback Machine, urlscan.io, Shodan InternetDB, RIPEstat, public on-chain wallet data, and format analysis of phone numbers/IBANs. No non-public data was accessed, no holder of a phone number/email/IBAN/wallet is identified, and no passwords or breach data are shown. When a source did not respond, this is stated explicitly as "unknown" rather than as an absence of findings. Each finding carries a confidence level (confirmed / probable / unverified) and a SHA-256 hash of the stored result for integrity verification (chain of custody). Web captures preserve the HTML, text and screenshot of the page as it appeared at the time of capture (UTC), each with its own SHA-256 and a manifest hash.',
    'Η έρευνα δεν βρέθηκε.': 'Investigation not found.',
    'Η ανάλυση αριθμού γίνεται τοπικά· οι σύνδεσμοι αναζήτησης απαιτούν διαδίκτυο.': 'Number analysis is performed locally; the search links require internet access.',
    'Η ανάλυση γίνεται τοπικά χωρίς διαδίκτυο· οι σύνδεσμοι αναζήτησης το απαιτούν.': 'The analysis is performed locally without internet access; the search links require it.',
    'Η απάντηση της πηγής ξεπερνά το όριο μεγέθους.': 'The source response exceeds the size limit.',
    'Η αρχική ρύθμιση δεν είναι διαθέσιμη.': 'Initial setup is not available.',
    'Η δημιουργία PDF απέτυχε: {}': 'PDF generation failed: {}',
    'Η επικύρωση mod-97 επιβεβαιώνει μόνο ότι ο αριθμός είναι σωστά σχηματισμένος — όχι ότι ο λογαριασμός υπάρχει, είναι ενεργός ή ποιος είναι ο κάτοχός του. Καμία ταυτοποίηση κατόχου δεν γίνεται.': 'mod-97 validation only confirms that the number is correctly formed — not that the account exists, is active, or who its holder is. No holder identification is performed.',
    'Η καταγραφή απέτυχε.': 'The capture failed.',
    'Η πηγή «{}» δεν απάντησε (δίκτυο/timeout/σφάλμα υπηρεσίας) — το αντίστοιχο αποτέλεσμα είναι άγνωστο, όχι «δεν βρέθηκε». Οι έρευνες απαιτούν σύνδεση στο διαδίκτυο.': 'The source "{}" did not respond (network/timeout/service error) — the corresponding result is unknown, not "not found". Investigations require an internet connection.',
    'Η πρόταση pivot δεν βρέθηκε.': 'Pivot suggestion not found.',
    'Η σελίδα ξεπερνά το όριο μεγέθους ({} MB).': 'The page exceeds the size limit ({} MB).',
    'Η υπόθεση δεν βρέθηκε.': 'Case not found.',
    'Η ύπαρξη MX/Gravatar δεν αποδεικνύει ότι το συγκεκριμένο mailbox υπάρχει ή ποιος το χρησιμοποιεί.': 'The existence of MX/Gravatar does not prove that this specific mailbox exists or who uses it.',
    'Ημερομηνία παραβίασης: {}': 'Breach date: {}',
    'Ηνωμένο Βασίλειο': 'United Kingdom',
    'Ηράκλειο Κρήτης': 'Heraklion, Crete',
    'Θεσσαλονίκη': 'Thessaloniki',
    'Θύρα': 'Port',
    'Ιδιωτικό/εταιρικό domain (πιθανό)': 'Private/corporate domain (probable)',
    'Ιρλανδία': 'Ireland',
    'Ισπανία': 'Spain',
    'Ιστορικό & δημόσιες σαρώσεις (Wayback / urlscan.io)': 'History & public scans (Wayback / urlscan.io)',
    'Ιστότοπος (GitHub)': 'Website (GitHub)',
    'Ιταλία': 'Italy',
    'Ιωάννινα': 'Ioannina',
    'ΚΑΤΑΓΡΑΦΗ WEB': 'WEB CAPTURE',
    'Κέρκυρα': 'Corfu',
    'Καβάλα': 'Kavala',
    'Καλαμάτα': 'Kalamata',
    'Καμία έρευνα.': 'No investigations.',
    'Καμία γνωστή': 'None known',
    'Καμία καταγραφή': 'No snapshots',
    'Καμία καταγραφή web.': 'No web captures.',
    'Καμία — το domain ίσως δεν δέχεται email': 'None — the domain may not accept email',
    'Καρδίτσα': 'Karditsa',
    'Κατάσταση': 'Status',
    'Κατάσταση: {} · Δημιουργία: {} (UTC) από {}': 'Status: {} · Created: {} (UTC) by {}',
    'Καταγραφή': 'Captured',
    'Καταγραφή web': 'Web capture',
    'Καταγραφή web #{}: {}': 'Web capture #{}: {}',
    'Καταγραφή web: {}': 'Web capture: {}',
    'Καταγραφή ως αποδεικτικό': 'Capture as evidence',
    'Καταστάσεις': 'Statuses',
    'Καταχωρητής (registrar)': 'Registrar',
    'Καταχώρηση': 'Registration',
    'Καταχώρηση (RDAP/WHOIS)': 'Registration (RDAP/WHOIS)',
    'Κατερίνη': 'Katerini',
    'Κινητό': 'Mobile',
    'Κοζάνη': 'Kozani',
    'Κομοτηνή': 'Komotini',
    'Κροατία': 'Croatia',
    'Κωδικός καταστήματος': 'Branch code',
    'Κωδικός τράπεζας (HEBIC)': 'Bank code (HEBIC)',
    'Κως': 'Kos',
    'Κόρινθος': 'Corinth',
    'Κύπρος': 'Cyprus',
    'Λάθος όνομα χρήστη ή κωδικός.': 'Incorrect username or password.',
    'Λάρισα': 'Larissa',
    'Λήξη': 'Expiry',
    'Λήξη χρόνου αναμονής κατά την καταγραφή της σελίδας.': 'Timed out while capturing the page.',
    'Λαμία': 'Lamia',
    'Λεπτομέρειες': 'Details',
    'Λιβαδειά': 'Livadeia',
    'Λογαριασμός (EOA) — ένδειξη': 'Account (EOA) — indication',
    'Λογαριασμός από': 'Account since',
    'Λουξεμβούργο': 'Luxembourg',
    'ΜΕΘΟΔΟΛΟΓΙΑ': 'METHODOLOGY',
    'Μάλτα': 'Malta',
    'Μέγαρα': 'Megara',
    'Μέγεθος': 'Size',
    'Μέγιστο 50 στόχοι ανά μαζική εισαγωγή.': 'Maximum of 50 targets per bulk import.',
    'Μήκος': 'Length',
    'Μαρκόπουλο/Μεσόγεια': 'Markopoulo/Mesogeia',
    'Μεθοδολογία': 'Methodology',
    'Μεσολόγγι': 'Messolonghi',
    'Μεταδεδομένα EXIF': 'EXIF metadata',
    'Μεταδεδομένα αρχείου (EXIF)': 'File metadata (EXIF)',
    'Μη HTML περιεχόμενο ({}) — η καταγραφή αφορά ιστοσελίδες HTML/κειμένου.': 'Non-HTML content ({}) — capture is for HTML/text web pages.',
    'Μη έγκυρη διεύθυνση IP.': 'Invalid IP address.',
    'Μη έγκυρη διεύθυνση wallet. Υποστηρίζονται BTC (legacy 1…/3…, SegWit/Taproot bc1…) με έλεγχο checksum και ETH (0x + 40 hex).': 'Invalid wallet address. Supported: BTC (legacy 1…/3…, SegWit/Taproot bc1…) with checksum validation and ETH (0x + 40 hex).',
    'Μη έγκυρη διεύθυνση από DNS.': 'Invalid address returned by DNS.',
    'Μη έγκυρη θύρα στο URL.': 'Invalid port in the URL.',
    'Μη έγκυρη μορφή IBAN (χώρα 2 γράμματα + 2 ψηφία ελέγχου + BBAN).': 'Invalid IBAN format (2-letter country + 2 check digits + BBAN).',
    'Μη έγκυρη μορφή email.': 'Invalid email format.',
    'Μη έγκυρο URL (απαιτείται http:// ή https:// με host).': 'Invalid URL (http:// or https:// with a host is required).',
    'Μη έγκυρο domain (π.χ. example.com).': 'Invalid domain (e.g. example.com).',
    'Μη έγκυρο username (γράμματα, αριθμοί, τελεία, παύλα, κάτω παύλα· 2–64 χαρακτήρες).': 'Invalid username (letters, numbers, dot, hyphen, underscore; 2–64 characters).',
    'Μη έγκυρο όνομα host.': 'Invalid host name.',
    'Μη έγκυρος βαθμός βεβαιότητας.': 'Invalid confidence level.',
    'Μη υποστηριζόμενη μορφή εικόνας: {}': 'Unsupported image format: {}',
    'Μητρώο .gr (ICS-FORTH) — WHOIS': '.gr registry (ICS-FORTH) — WHOIS',
    'Μια διεύθυνση wallet δεν ταυτοποιεί πρόσωπο. Το ίδιο πρόσωπο μπορεί να ελέγχει πολλές διευθύνσεις και μια διεύθυνση μπορεί να ανήκει σε ανταλλακτήριο/υπηρεσία με πολλούς χρήστες.': 'A wallet address does not identify a person. The same person may control many addresses, and one address may belong to an exchange/service with many users.',
    'Μορφή': 'Format',
    'Μορφή / διαστάσεις': 'Format / dimensions',
    'Μορφή αναφοράς: html, pdf, json ή txt.': 'Report format: html, pdf, json or txt.',
    'Μυτιλήνη': 'Mytilene',
    'Ναύπλιο': 'Nafplio',
    'Νομική βάση / εξουσιοδότηση': 'Legal basis / authorisation',
    'Νομική βάση / εξουσιοδότηση: {}': 'Legal basis / authorisation: {}',
    'Νορβηγία': 'Norway',
    'Ξάνθη': 'Xanthi',
    'Ο αριθμός δεν έχει έγκυρο μήκος/μορφή για τη χώρα του.': 'The number does not have a valid length/format for its country.',
    'Ο γεωεντοπισμός IP είναι κατά προσέγγιση και συχνά δείχνει το κέντρο του παρόχου, όχι το πρόσωπο. VPN/proxy/Tor αλλοιώνουν την εικόνα.': "IP geolocation is approximate and often shows the provider's hub, not the person. VPN/proxy/Tor distort the picture.",
    'Ο κωδικός τράπεζας δείχνει το ίδρυμα έκδοσης του IBAN· λόγω συγχωνεύσεων η τρέχουσα επωνυμία μπορεί να διαφέρει.': 'The bank code indicates the IBAN issuing institution; due to mergers, the current name may differ.',
    'Ο ρόλος «viewer» είναι μόνο για ανάγνωση.': 'The "viewer" role is read-only.',
    'Ο όρος αναζήτησης είναι πολύ μεγάλος.': 'The search term is too long.',
    'Οι οντότητες έχουν μορφή «τύπος:τιμή», π.χ. email:a@b.gr.': 'Entities use the format "type:value", e.g. email:a@b.gr.',
    'Ολλανδία': 'Netherlands',
    'Οργανισμός': 'Organisation',
    'Ουγγαρία': 'Hungary',
    'Πάροχος (ένδειξη προθέματος)': 'Carrier (prefix indication)',
    'Πάτρα': 'Patras',
    'Παράμετροι query (κλειδιά)': 'Query parameters (keys)',
    'Παραβιάσεις (Have I Been Pwned API)': 'Breaches (Have I Been Pwned API)',
    'Περίληψη': 'Summary',
    'Περιγραφή': 'Description',
    'Περιγραφή: {}': 'Description: {}',
    'Περιοχή / Πόλη': 'Region / City',
    'Περιοχή σταθερού': 'Landline area',
    'Πηγές': 'Sources',
    'Πιθανό': 'Probable',
    'Πιθανό (η πλατφόρμα απαντά 200 ακόμη και για ανύπαρκτα προφίλ ή μπλοκάρει bots)': 'Probable (the platform returns 200 even for non-existent profiles or blocks bots)',
    'Πιθανός αλλά όχι πλήρως έγκυρος για τη χώρα': 'Possible, but not fully valid for the country',
    'Πλήθος συναλλαγών': 'Transaction count',
    'Πλήθος: {} · πρώτη: {} · τελευταία: {}': 'Count: {} · first: {} · last: {}',
    'Πολωνία': 'Poland',
    'Πορτογαλία': 'Portugal',
    'Προσωρινός/disposable πάροχος (ένδειξη)': 'Temporary/disposable provider (indication)',
    'Προφίλ πλατφορμών ({}/{})': 'Platform profiles ({}/{})',
    'Πρόθεμα {} — εκτός γνωστών ζωνών κινητής': 'Prefix {} — outside the known mobile ranges',
    'Πύργος': 'Pyrgos',
    'Ρέθυμνο': 'Rethymno',
    'Ραφήνα': 'Rafina',
    'Ρουμανία': 'Romania',
    'Ρόδος': 'Rhodes',
    'ΣΗΜΕΙΩΣΕΙΣ': 'NOTES',
    'ΣΗΜΕΙΩΣΕΙΣ ({})': 'NOTES ({})',
    'ΣΥΝΟΨΗ AUDIT LOG': 'AUDIT LOG SUMMARY',
    'ΣΥΝΟΨΗ AUDIT LOG ({} εγγραφές)': 'AUDIT LOG SUMMARY ({} entries)',
    'Σάμος': 'Samos',
    'Σέρρες': 'Serres',
    'Σημείωση': 'Note',
    'Σημείωση ({})': 'Note ({})',
    'Σημείωση γλώσσας: τα ενσωματωμένα αποτελέσματα ερευνών παρατίθενται στη γλώσσα που αποθηκεύτηκαν και δεν ξαναμεταφράζονται.': 'Language note: embedded investigation results are quoted in the language they were stored in and are not re-translated.',
    'Σημείωση: {}': 'Note: {}',
    'Σημειώσεις': 'Notes',
    'Σημειώσεις ({})': 'Notes ({})',
    'Σλοβακία': 'Slovakia',
    'Σουηδία': 'Sweden',
    'Σπάρτη': 'Sparta',
    'Σταθερό': 'Landline',
    'Σταθερό ή κινητό': 'Landline or mobile',
    'Συνδεδεμένο στο διαδίκτυο — οι πηγές έρευνας είναι διαθέσιμες.': 'Connected to the internet — investigation sources are available.',
    'Συντεταγμένες (κατά προσέγγιση)': 'Coordinates (approximate)',
    'Σχήμα': 'Scheme',
    'Σύνδεσμοι επαλήθευσης': 'Verification links',
    'Σύνδεσμοι επαλήθευσης & ελληνικές πηγές': 'Verification links & Greek sources',
    'Σύνδεσμος': 'Link',
    'Σύνολο εισροών': 'Total inflows',
    'Σύνολο εκροών': 'Total outflows',
    'Σύνοψη audit log': 'Audit log summary',
    'Σύνοψη audit log ({} εγγραφές)': 'Audit log summary ({} entries)',
    'Σύρος': 'Syros',
    'Τίτλος': 'Title',
    'Τα EXIF μπορούν να έχουν αλλοιωθεί ή αφαιρεθεί· αντιμετωπίζονται ως ένδειξη, όχι απόδειξη.': 'EXIF data may have been altered or removed; treat it as an indication, not proof.',
    'Τα στοιχεία InternetDB/RIPEstat προέρχονται από δημόσιες σαρώσεις/μητρώα και μπορεί να είναι παλιά ή ελλιπή· ανοικτή θύρα δεν σημαίνει ευπάθεια.': 'InternetDB/RIPEstat data comes from public scans/registries and may be outdated or incomplete; an open port does not mean a vulnerability.',
    'Τα στοιχεία RDAP μπορεί να είναι περιορισμένα λόγω GDPR/privacy υπηρεσιών καταχωρητή.': 'RDAP data may be limited due to GDPR/registrar privacy services.',
    'Τα στοιχεία Wayback/urlscan αφορούν παρελθούσες καταγραφές/σαρώσεις τρίτων, όχι την τρέχουσα κατάσταση της σελίδας.': 'Wayback/urlscan data concerns past third-party snapshots/scans, not the current state of the page.',
    'Ταξινόμηση': 'Classification',
    'Ταξινόμηση IANA (τοπικά)': 'IANA classification (local)',
    'Τελευταία αλλαγή': 'Last changed',
    'Το IBAN {} πρέπει να έχει {} χαρακτήρες (δόθηκαν {}).': 'The IBAN {} must have {} characters ({} were given).',
    'Το IBAN απέτυχε στον έλεγχο mod-97 — πιθανό τυπογραφικό λάθος.': 'The IBAN failed the mod-97 check — possible typo.',
    'Το URL δεν έχει έγκυρο host.': 'The URL does not have a valid host.',
    'Το URL περιείχε ενσωματωμένα διαπιστευτήρια — αφαιρέθηκαν και δεν αποθηκεύτηκαν.': 'The URL contained embedded credentials — they were removed and not stored.',
    'Το host επιλύεται σε ιδιωτική/δεσμευμένη IP — η καταγραφή απορρίφθηκε για προστασία SSRF.': 'The host resolves to a private/reserved IP — the capture was rejected for SSRF protection.',
    'Το host του URL δεν είναι έγκυρο domain ή IP.': 'The URL host is not a valid domain or IP.',
    'Το manifest.json δεν περιλαμβάνει τον εαυτό του στη λίστα files.': 'The manifest.json file does not include itself in the files list.',
    'Το screenshot ξεπέρασε το όριο μεγέθους και απορρίφθηκε.': 'The screenshot exceeded the size limit and was discarded.',
    'Το άνοιγμα WhatsApp/Telegram/Viber μπορεί να δείξει αν ο αριθμός είναι εγγεγραμμένος εκεί — χρησιμοποίησέ το υπεύθυνα και τεκμηριωμένα.': 'Opening WhatsApp/Telegram/Viber may show whether the number is registered there — use this responsibly and in a documented manner.',
    'Το αποδεικτικό υλικό δεν βρέθηκε.': 'Evidence not found.',
    'Το αρχείο αποθηκεύτηκε στον server (data/uploads) με το hash του για chain of custody.': 'The file was stored on the server (data/uploads) with its hash for chain of custody.',
    'Το αρχείο δεν βρέθηκε.': 'File not found.',
    'Το αρχείο δεν είναι έγκυρη εικόνα (JPEG/PNG/TIFF/WebP).': 'The file is not a valid image (JPEG/PNG/TIFF/WebP).',
    'Το αρχείο δεν υπάρχει στον δίσκο.': 'The file does not exist on disk.',
    'Το αρχείο ξεπερνά τα 15 MB.': 'The file exceeds 15 MB.',
    'Το όνομα χρήστη υπάρχει ήδη.': 'Username already exists.',
    'Τοπικό μέρος': 'Local part',
    'Τοποθεσία (GitHub)': 'Location (GitHub)',
    'Τουρκία': 'Türkiye',
    'Τράπεζα Πειραιώς': 'Piraeus Bank',
    'Τράπεζα της Ελλάδος': 'Bank of Greece',
    'Τρίκαλα': 'Trikala',
    'Τρίπολη': 'Tripoli',
    'Τσεχία': 'Czechia',
    'Τύπος': 'Type',
    'Τύπος διεύθυνσης': 'Address type',
    'Τύπος λογαριασμού': 'Account type',
    'Τύπος παρόχου': 'Provider type',
    'Υπάρχει avatar/προφίλ': 'Avatar/profile exists',
    'Υπέρβαση ορίου αιτημάτων. Περίμενε ένα λεπτό και ξαναδοκίμασε.': 'Request rate limit exceeded. Wait a minute and try again.',
    'Υπερβολικές ανακατευθύνσεις (πάνω από 5).': 'Too many redirects (more than 5).',
    'Υπηρεσία πρόσθετης χρέωσης': 'Premium-rate service',
    'Υποτέθηκε ελληνικός αριθμός (+30) επειδή δόθηκε 10ψήφιος εθνικός αριθμός.': 'Assumed to be a Greek number (+30) because a 10-digit national number was entered.',
    'Υποτομείς': 'Subdomains',
    'Υποτομείς (certificate transparency)': 'Subdomains (certificate transparency)',
    'Υποτομείς από πιστοποιητικά ({})': 'Subdomains from certificates ({})',
    'Υπόθεση': 'Case',
    'Υπόθεση: {}': 'Case: {}',
    'Υπόλοιπα/συναλλαγές είναι δημόσια on-chain δεδομένα τη στιγμή της έρευνας.': 'Balances/transactions are public on-chain data at the time of the investigation.',
    'Υπόλοιπο (on-chain)': 'Balance (on-chain)',
    'Φήμη (VirusTotal API)': 'Reputation (VirusTotal API)',
    'Φινλανδία': 'Finland',
    'Χίος': 'Chios',
    'Χαλκίδα': 'Chalkida',
    'Χανιά': 'Chania',
    'Χειροκίνητοι έλεγχοι (δεν ελέγχονται αυτόματα)': 'Manual checks (not checked automatically)',
    'Χρήστης': 'User',
    'Χρησιμοποίησε την κάρτα «Καταγραφή web αποδεικτικού υλικού» με αυτό το URL για HTML/screenshot με hashes.': 'Use the "Capture web evidence" card with this URL for HTML/screenshot with hashes.',
    'Χρόνος (UTC)': 'Time (UTC)',
    'Χωρίς σύνδεση στο διαδίκτυο. Οι έρευνες και οι πηγές απαιτούν διαδίκτυο· οι υποθέσεις, οι σημειώσεις, οι αναφορές και το αποθηκευμένο υλικό παραμένουν διαθέσιμα τοπικά.': 'No internet connection. Investigations and sources require internet access; cases, notes, reports and stored material remain available locally.',
    'Χωρίς υπόθεση': 'No case',
    'Χώρα': 'Country',
    'Χώρα / περιοχή': 'Country / region',
    'Ψηφία ελέγχου': 'Check digits',
    'άγνωστο': 'unknown',
    'ανεπιβεβαίωτο': 'unverified',
    'ανοικτή': 'open',
    'από': 'by',
    'δεν καταγράφηκε': 'not recorded',
    'δεσμευμένη': 'reserved',
    'δημόσια': 'public',
    'εγγραφές': 'entries',
    'εξαγωγή ZIP υπόθεσης: {}': 'case ZIP export: {}',
    'επιβεβαιωμένο': 'confirmed',
    'ιδιωτική (RFC1918)': 'private (RFC1918)',
    'ιδιωτική/δεσμευμένη': 'private/reserved',
    'κειμένου': 'text',
    'λείπει από τον δίσκο': 'missing from disk',
    'μορφή: {}': 'format: {}',
    'ναι': 'yes',
    'πιθανό': 'probable',
    'πλατφόρμες προφίλ (όλες)': 'profile platforms (all)',
    'προεπιλεγμένη': 'default',
    'συνδέεται με': 'linked to',
    'συνεμφάνιση σε έρευνα': 'co-occurrence in an investigation',
    'σύνδεσμος': 'link',
    'τοπικός χρήστης': 'local user',
    'όχι': 'no',
    '— (μη διαθέσιμο)': '— (unavailable)',
    '≥1001 (όριο ελέγχου)': '≥1001 (check limit)',
}

# Curated phrase replacements for composite strings (concatenations and
# values embedding a known Greek phrase inside dynamic data). Applied
# longest-first, only when exact/template matching did not fire.
PHRASES: list[tuple[str, str]] = [
    ("Άγνωστο — η πηγή δεν απάντησε", "Unknown — the source did not answer"),
    ("δεν απάντησε (δίκτυο/timeout/σφάλμα υπηρεσίας)",
     "did not answer (network/timeout/service error)"),
    ("χειροκίνητος έλεγχος", "manual check"),
    ("χειροκίνητα", "manual"),
    ("δημόσια αναζήτηση", "public search"),
    ("χωρίς screenshot", "without screenshot"),
    ("Screenshot μη διαθέσιμο", "Screenshot unavailable"),
    ("μη διαθέσιμο", "unavailable"),
    ("δεν βρέθηκε", "not found"),
    ("Δεν βρέθηκε", "Not found"),
    ("βρέθηκε", "found"),
    ("Βρέθηκε", "Found"),
    ("πιθανό", "probable"),
    ("Πιθανό", "Probable"),
    ("άγνωστο", "unknown"),
    ("Άγνωστο", "Unknown"),
    ("επιβεβαιωμένο", "confirmed"),
    ("ανεπιβεβαίωτο", "unverified"),
]

_template_cache: list[tuple[re.Pattern, str]] | None = None


def _templates() -> list[tuple[re.Pattern, str]]:
    global _template_cache
    if _template_cache is None:
        compiled = []
        for src, dst in EN.items():
            if "{}" not in src:
                continue
            pattern = "^" + "(.+?)".join(re.escape(p) for p in src.split("{}")) + "$"
            compiled.append((len(src), re.compile(pattern, re.DOTALL), dst))
        compiled.sort(key=lambda x: -x[0])
        _template_cache = [(rx, dst) for _, rx, dst in compiled]
    return _template_cache


def translate_text(text, lang: str = DEFAULT_LANG):
    """Translate one Greek UI string to English; pass data through."""
    if normalize_lang(lang) != "en" or not isinstance(text, str) or not text:
        return text
    if text in EN:
        return EN[text]
    if text in CONFIDENCE_EN:
        return CONFIDENCE_EN[text]
    if text in CASE_STATUS_EN:
        return CASE_STATUS_EN[text]
    for rx, dst in _templates():
        m = rx.match(text)
        if m:
            out = dst
            for group in m.groups():
                out = out.replace("{}", translate_text(group, lang), 1)
            return out
    out = text
    # Composite strings (e.g. summaries) embed known Greek values such as
    # country/bank/phone-type names; replace exact known phrases,
    # longest first, only at word boundaries (never inside a Greek word).
    # Unknown data passes through untouched.
    pairs = list(PHRASES) + [(k, v) for k, v in EN.items()
                             if len(k) >= 3 and "{}" not in k]
    for src, dst in sorted(pairs, key=lambda p: -len(p[0])):
        if src in out:
            out = re.sub(r"(?<![Ͱ-Ͽ])" + re.escape(src) + r"(?![Ͱ-Ͽ])",
                         lambda _m, d=dst: d, out)
    return out


def translate_result(result: dict, lang: str = DEFAULT_LANG) -> dict:
    """Return a copy of a lookup/image result in the requested language.

    Only chrome is translated (summary, section titles, item labels and
    descriptive values, link labels, caveats, source names). Targets,
    URLs and entity values are data and stay untouched.
    """
    lang = normalize_lang(lang)
    result = copy.deepcopy(result)
    result["lang"] = lang
    if lang != "en":
        return result
    if result.get("summary"):
        result["summary"] = translate_text(result["summary"], lang)
    for section in result.get("sections", []):
        section["title"] = translate_text(section.get("title", ""), lang)
        for item in section.get("items", []):
            item["label"] = translate_text(item.get("label", ""), lang)
            if isinstance(item.get("value"), str):
                item["value"] = translate_text(item["value"], lang)
        for link in section.get("links", []):
            link["label"] = translate_text(link.get("label", ""), lang)
    result["caveats"] = [translate_text(c, lang) for c in result.get("caveats", [])]
    result["sources"] = [translate_text(s, lang) for s in result.get("sources", [])]
    return result
