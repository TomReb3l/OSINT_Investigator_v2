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
import json
import re

LANGS = ("el", "en")
DEFAULT_LANG = "en"  # public/Europol edition first-run default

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
    'Λογαριασμός DEMO: η αλλαγή κωδικού είναι κλειδωμένη. Επικοινώνησε με τον διαχειριστή για επαναφορά κωδικού.': 'DEMO account: password change is locked. Contact the administrator for a password reset.',
    'Λογαριασμός DEMO: η ενέργεια είναι κλειδωμένη για κοινό test λογαριασμό. Επικοινώνησε με τον διαχειριστή.': 'DEMO account: this action is locked for a shared test account. Contact the administrator.',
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
    'χωρίς GPS': 'no GPS',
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
    'Ερυθρές αγγελίες της INTERPOL (χειροκίνητος έλεγχος)': 'INTERPOL Red Notices (manual check)',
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
    'Ευρήματα': 'Findings',
    '{} δημόσιες σαρώσεις': '{} public scans',
    '{} πιθανά/βρέθηκαν προφίλ σε {} πλατφόρμες': '{} probable/found profiles on {} platforms',
    '{} βρέθηκε προφίλ: {} · {} αυτόματοι έλεγχοι επιβεβαιωμένης κατηγορίας + {} χειροκίνητοι = {} πλατφόρμες': '{} confirmed profile found: {} · {} automatic confirmed-category checks + {} manual = {} platforms',
    '{} βρέθηκαν προφίλ: {} · {} αυτόματοι έλεγχοι επιβεβαιωμένης κατηγορίας + {} χειροκίνητοι = {} πλατφόρμες': '{} confirmed profiles found: {} · {} automatic confirmed-category checks + {} manual = {} platforms',
    '{} βρέθηκαν προφίλ · {} αυτόματοι έλεγχοι επιβεβαιωμένης κατηγορίας + {} χειροκίνητοι = {} πλατφόρμες': '{} confirmed profiles found · {} automatic confirmed-category checks + {} manual = {} platforms',
    'Άνοιξε τα επιβεβαιωμένα προφίλ ({})': 'Open the confirmed profiles ({})',
    'Σύγκρινε φωτογραφία/bio/συνδέσμους και κατέγραψε χειροκίνητα· ίδιο username δεν αποδεικνύει ίδιο πρόσωπο. Μετά έλεγξε τις χειροκίνητες πλατφόρμες.': 'Compare photo/bio/links and record manually; the same username does not prove the same person. Then check the manual platforms.',
    'Έλεγξε χειροκίνητα τις υπόλοιπες πλατφόρμες': 'Check the remaining platforms manually',
    'Κανένα επιβεβαιωμένο αυτόματο προφίλ· άνοιξε τους χειροκίνητους συνδέσμους με ουδέτερο λογαριασμό έρευνας και κατέγραψε μόνο ό,τι δεις.': 'No confirmed automatic profile; open the manual links with a neutral research account and record only what you see.',
    'Έλεγξε αντιγραφή και πηγή του ΑΦΜ/VAT': 'Check the tax ID/VAT transcription and source',
    'Το αποτέλεσμα είναι άκυρο, άρα μην ψάχνεις εταιρεία από ανύπαρκτη επωνυμία VIES. Σύγκρινε κάθε ψηφίο με το έγγραφο/πηγή και ζήτα σωστό ΑΦΜ/VAT.': 'The result is invalid, so do not search for a company from a nonexistent VIES name. Compare every digit with the document/source and ask for the correct tax ID/VAT.',
    'Επανάλαβε ή έλεγξε χειροκίνητα στο VIES': 'Retry or check manually in VIES',
    'Άγνωστο/παραλείφθηκε δεν σημαίνει άκυρο. Δοκίμασε ξανά αργότερα ή χειροκίνητα στο VIES πριν συμπεράνεις.': 'Unknown/skipped does not mean invalid. Retry later or check manually in VIES before concluding.',
    'Μην ψάχνεις πάροχο/abuse για ειδική IP': 'Do not look for a provider/abuse contact for a special IP',
    'Είναι ειδική/μη δημόσια διεύθυνση, όχι πραγματικός host στο internet. Έλεγξε από πού προήλθε στο έγγραφο/log και ζήτα τη δημόσια IP αν υπάρχει.': 'It is a special/non-public address, not a real internet host. Check where it came from in the document/log and ask for the public IP if one exists.',
    'Άγνωστο (Roblox API HTTP {})': 'Unknown (Roblox API HTTP {})',
    'Άγνωστο (μη αναμενόμενη απάντηση Roblox API)': 'Unknown (unexpected Roblox API response)',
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
    'Η έρευνα βασίστηκε αποκλειστικά σε δημόσια διαθέσιμες πηγές (OSINT): δημόσιες σελίδες προφίλ, DNS/RDAP, certificate transparency, δημόσιες υπηρεσίες γεωεντοπισμού IP, Wayback Machine, urlscan.io, Shodan InternetDB, RIPEstat, δημόσια on-chain δεδομένα wallet και ανάλυση μορφής τηλεφωνικών αριθμών/IBAN. Δεν έγινε πρόσβαση σε μη δημόσια δεδομένα, δεν ταυτοποιείται κάτοχος τηλεφώνου/email/IBAN/wallet/πινακίδας οχήματος και δεν εμφανίζονται κωδικοί ή δεδομένα διαρροών. Όταν μια πηγή δεν απάντησε, αυτό δηλώνεται ρητά ως «άγνωστο» και όχι ως απουσία ευρήματος. Κάθε εύρημα φέρει βαθμό βεβαιότητας (επιβεβαιωμένο / πιθανό / ανεπιβεβαίωτο) και hash SHA-256 του αποθηκευμένου αποτελέσματος για έλεγχο ακεραιότητας (chain of custody). Οι καταγραφές web διατηρούν HTML, κείμενο και screenshot της σελίδας όπως εμφανίστηκε τη στιγμή της καταγραφής (UTC), το καθένα με δικό του SHA-256 και manifest hash.': 'The investigation relied exclusively on publicly available sources (OSINT): public profile pages, DNS/RDAP, certificate transparency, public IP geolocation services, the Wayback Machine, urlscan.io, Shodan InternetDB, RIPEstat, public on-chain wallet data, and format analysis of phone numbers/IBANs. No non-public data was accessed, no holder of a phone number/email/IBAN/wallet/vehicle plate is identified, and no passwords or breach data are shown. When a source did not respond, this is stated explicitly as "unknown" rather than as an absence of findings. Each finding carries a confidence level (confirmed / probable / unverified) and a SHA-256 hash of the stored result for integrity verification (chain of custody). Web captures preserve the HTML, text and screenshot of the page as it appeared at the time of capture (UTC), each with its own SHA-256 and a manifest hash.',
    'Η έρευνα δεν βρέθηκε.': 'Investigation not found.',
    'Η ανάλυση αριθμού γίνεται τοπικά· οι σύνδεσμοι αναζήτησης απαιτούν διαδίκτυο.': 'Number analysis is performed locally; the search links require internet access.',
    'χειροκίνητοι σύνδεσμοι': 'manual links',
    'Δημόσιες αναζητήσεις τηλεφώνου': 'Public phone searches',
    'μορφή/χώρα/τύπος/αρχική εκχώρηση χωρίς δίκτυο': 'format/country/type/original allocation, no network',
    'χειροκίνητοι σύνδεσμοι + foritotita.gr (CAPTCHA)': 'manual links + foritotita.gr (CAPTCHA)',
    'χειροκίνητοι σύνδεσμοι αναφορών': 'manual mention links',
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
    'Ιχνηλασιμότητα': 'Traceability',
    'Μεσολόγγι': 'Messolonghi',
    'Μεταδεδομένα EXIF': 'EXIF metadata',
    'Μεταδεδομένα αρχείου (EXIF)': 'File metadata (EXIF)',
    'Μη HTML περιεχόμενο ({}) — η καταγραφή αφορά ιστοσελίδες HTML/κειμένου.': 'Non-HTML content ({}) — capture is for HTML/text web pages.',
    'Μη έγκυρη διεύθυνση IP.': 'Invalid IP address.',
    'Η τιμή έχει μορφή διεύθυνσης IPv4 αλλά δεν είναι έγκυρη, οπότε δεν αναζητείται ως username. Διόρθωσέ την ή διάλεξε την καρτέλα «Domain / IP».': 'This value looks like an IPv4 address but is not a valid one, so it is not searched as a username. Correct it or choose the “Domain / IP” card.',
    'Μη έγκυρη διεύθυνση wallet. Υποστηρίζονται BTC (legacy 1…/3…, SegWit/Taproot bc1…) με έλεγχο checksum και ETH (0x + 40 hex).': 'Invalid wallet address. Supported: BTC (legacy 1…/3…, SegWit/Taproot bc1…) with checksum validation and ETH (0x + 40 hex).',
    'Μη έγκυρη διεύθυνση από DNS.': 'Invalid address returned by DNS.',
    'Μη έγκυρη θύρα στο URL.': 'Invalid port in the URL.',
    'Μη έγκυρη μορφή IBAN (χώρα 2 γράμματα + 2 ψηφία ελέγχου + BBAN).': 'Invalid IBAN format (2-letter country + 2 check digits + BBAN).',
    'Μη έγκυρη μορφή email.': 'Invalid email format.',
    'Μη έγκυρο URL (απαιτείται http:// ή https:// με host).': 'Invalid URL (http:// or https:// with a host is required).',
    'Μη έγκυρο domain (π.χ. example.com).': 'Invalid domain (e.g. example.com).',
    'Μη έγκυρο username (γράμματα, αριθμοί, τελεία, παύλα, κάτω παύλα· 2–64 χαρακτήρες). Αν είναι όνομα/επώνυμο, διάλεξε καρτέλα «Όνομα / Εταιρεία».': 'Invalid username (letters, numbers, dot, hyphen, underscore; 2–64 characters). If this is a name/surname, pick the “Name / Company” card.',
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
    'Περιεχόμενο ερευνητή — οι σημειώσεις είναι δικές του καταγραφές, όχι ευρήματα πηγών.': 'Investigator-authored content — notes are the investigator\'s own records, not source findings.',
    'Η σημείωση δεν βρέθηκε.': 'Note not found.',
    'Μόνο ο δημιουργός ή διαχειριστής επεξεργάζεται τη σημείωση.': 'Only the author or an administrator may edit this note.',
    'Μόνο ο δημιουργός ή διαχειριστής διαγράφει τη σημείωση.': 'Only the author or an administrator may delete this note.',
    'Η αποθηκευμένη αναζήτηση δεν βρέθηκε.': 'Saved search not found.',
    'Μόνο DEMO υπόθεση διαγράφεται έτσι.': 'Only a DEMO case can be deleted this way.',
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
    'τεκμηρίωσης TEST-NET-1 (RFC 5737)': 'documentation TEST-NET-1 (RFC 5737)',
    'τεκμηρίωσης TEST-NET-2 (RFC 5737)': 'documentation TEST-NET-2 (RFC 5737)',
    'τεκμηρίωσης TEST-NET-3 (RFC 5737)': 'documentation TEST-NET-3 (RFC 5737)',
    'τεκμηρίωσης (RFC 3849)': 'documentation (RFC 3849)',
    'ιδιωτική IPv6 ULA (RFC 4193)': 'private IPv6 ULA (RFC 4193)',
    'κοινόχρηστη CGNAT (RFC 6598)': 'shared CGNAT (RFC 6598)',
    'benchmarking (RFC 2544)': 'benchmarking (RFC 2544)',
    'ειδικού σκοπού IETF (RFC 6890)': 'IETF special-purpose (RFC 6890)',
    'παλαιού 6to4 relay anycast (RFC 7526)': 'deprecated 6to4 relay anycast (RFC 7526)',
    'δεσμευμένη (RFC 1112)': 'reserved (RFC 1112)',
    'μη καθορισμένη (unspecified)': 'unspecified',
    'ειδικού σκοπού/μη δημόσια (IANA)': 'special-purpose/non-global (IANA)',
    'Για διευθύνσεις ειδικού σκοπού δεν υπάρχουν δημόσια στοιχεία γεωεντοπισμού/παρόχου· η ταξινόμηση είναι τοπική IANA, χωρίς εξωτερική κλήση.': 'No public geolocation/carrier data exists for special-purpose addresses; classification is local IANA with no external call.',
    'Συνθετική burn/inert διεύθυνση επίδειξης — δεν είναι genesis και δεν έγινε εξωτερική κλήση': 'Synthetic burn/inert demo address — not the genesis address and no external call was made',
    'Δεν ελέγχθηκε εξωτερικά για το DEMO παράδειγμα': 'Not checked externally for the DEMO example',
    'AbstractAPI — συνθετικός αριθμός DEMO': 'AbstractAPI — synthetic DEMO number',
    'Αναμενόμενο για πλασματικό/DEMO αριθμό: το «μη έγκυρος» της πηγής δεν αναιρεί την τοπική ανάλυση μορφής και δεν αποδεικνύει συνδρομητή ή πάροχο.': 'Expected for a fictional/DEMO number: the source “invalid” does not override local format analysis and proves no subscriber or carrier.',
    'ιδιωτική/δεσμευμένη': 'private/reserved',
    'κειμένου': 'text',
    'λείπει από τον δίσκο': 'missing from disk',
    'μορφή: {}': 'format: {}',
    'ναι': 'yes',
    'πιθανό': 'probable',
    'πλατφόρμες προφίλ (όλες)': 'profile platforms (all)',
    'προεπιλεγμένη': 'default',
    'σύνδεσμος': 'link',
    'τοπικός χρήστης': 'local user',
    'όχι': 'no',
    '— (μη διαθέσιμο)': '— (unavailable)',
    '≥1001 (όριο ελέγχου)': '≥1001 (check limit)',
    # Sprint 7 graph / correlations / manual links
    'Συσχετίσεις': 'Correlations',
    'Χειροκίνητες σχέσεις': 'Manual relations',
    'Κεντρικές οντότητες': 'Central entities',
    'Καμία συσχέτιση.': 'No correlations.',
    'Καμία χειροκίνητη σχέση.': 'No manual relations.',
    'Οντότητα': 'Entity', 'Βαθμός': 'Degree',
    'Κεντρικότητα βαθμού': 'Degree centrality', 'Γέφυρα': 'Bridge',
    'Από': 'From', 'Προς': 'To', 'Σχέση': 'Relation',
    'Εξήγηση': 'Explanation', 'Έρευνες': 'Investigations',
    'Δημιουργός': 'Created by',
    'Οι συσχετίσεις είναι παρατηρήσεις, όχι συμπεράσματα ταυτότητας. «Επιβεβαιωμένο» σημαίνει μόνο ακριβή ταύτιση κανονικοποιημένης τιμής/hash.':
        'Correlations are observations, not identity conclusions. “Confirmed” means only an exact match of a normalized value/hash.',
    'συνεργάζεται με': 'works with', 'ιδιοκτήτης': 'owner',
    'συγγενής': 'relative', 'συνδεδεμένος λογαριασμός': 'linked account',
    'ίδιο πρόσωπο (πιθανό)': 'same person (probable)',
    'συνδέεται με': 'connected to', 'άλλο': 'other',
    'συνεμφάνιση σε έρευνα': 'co-occurrence in investigation',
    'Δεν γίνεται σύνδεση οντότητας με τον εαυτό της.':
        'An entity cannot be linked to itself.',
    'Άγνωστος τύπος σχέσης.': 'Unknown relation type.',
    'Η σχέση δεν βρέθηκε.': 'Relation not found.',
    'Άγνωστο transform.': 'Unknown transform.',
    'Ο τύπος οντότητας δεν ερευνάται αυτόματα.':
        'This entity type cannot be investigated automatically.',
    'Καμία έρευνα για παρακολούθηση σε αυτή την οντότητα.':
        'No investigation to watch for this entity.',

}


# v2.4.0 additions (Sprint 4-6 parity + taxid/company/hash).
EN.update({
    'Αρχική εκχώρηση (ένδειξη από πρόθεμα)': 'Original allocation (prefix hint)',
    'Επόμενο βήμα — τρέχων πάροχος (foritotita.gr)': 'Next step — current provider (foritotita.gr)',
    'Σύσταση ερευνητή': 'Investigator recommendation',
    'Έλεγξε τον ακριβή τρέχοντα πάροχο στο foritotita.gr (επίσημη εφαρμογή ΕΕΤΤ/ΕΒΔΑΦ): λόγω φορητότητας το πρόθεμα δείχνει μόνο την αρχική εκχώρηση, όχι το σημερινό δίκτυο. Η φόρμα προστατεύεται από CAPTCHA και δεν καλείται αυτόματα — αντίγραψε τον 10ψήφιο αριθμό, άνοιξε τον σύνδεσμο και κατάγραψε χειροκίνητα το αποτέλεσμα παρακάτω.': 'Check the exact current provider at foritotita.gr (official EETT/EBDAF application): due to portability the prefix shows only the original allocation, not the current network. The form is CAPTCHA-protected and is never called automatically — copy the 10-digit number, open the link and record the result manually below.',
    '10ψήφιος αριθμός για αντιγραφή': '10-digit number to copy',
    'Τι επιστρέφει': 'What it returns',
    'Πάροχο φορητότητας (τρέχων πάροχος στην ΕΒΔΑΦ), πάροχο αρχικής εκχώρησης από την ΕΕΤΤ και αν ο αριθμός βρίσκεται σε φορητότητα.': 'The portability provider (current provider in EBDAF), the originally allocated provider (EETT allocation) and whether the number is ported.',
    'Πάροχοι που συνδέονται έμμεσα μέσω τρίτου παρόχου εμφανίζονται με τον τρίτο πάροχο. Η ΕΒΔΑΦ δεν έχει στοιχεία συνδρομητή και ο αριθμός μπορεί να μην έχει εκχωρηθεί σε συνδρομητή. Αναζήτηση μόνο για 10ψήφιους αριθμούς, όχι σύντομους κωδικούς (1/54) ή σειρά 807.': 'Providers connected indirectly via a third provider are shown as that third provider. EBDAF holds no subscriber data and the number may not be assigned to a subscriber. Search works only for 10-digit numbers, not short codes (1/54) or the 807 series.',
    'foritotita.gr — Αναζήτηση Αριθμού (ΕΕΤΤ/ΕΒΔΑΦ)': 'foritotita.gr — Number Search (EETT/EBDAF)',
    'Η ένδειξη παρόχου βασίζεται στην αρχική εκχώρηση του προθέματος. Λόγω φορητότητας, ο τρέχων πάροχος μπορεί να διαφέρει — για ελληνικούς αριθμούς έλεγξε το foritotita.gr και κατάγραψε χειροκίνητα το αποτέλεσμα.': 'The provider hint is based on the original prefix allocation. Due to portability, the current provider may differ — for Greek numbers check foritotita.gr and record the result manually.',
    'Η ζωντανή λήψη γίνεται με προστασία SSRF (μόνο δημόσιες διευθύνσεις, επανέλεγχος σε κάθε ανακατεύθυνση) και δεν αποθηκεύει αποδεικτικό. Για διατήρηση του περιεχομένου ως αποδεικτικό υλικό, χρησιμοποίησε την «Καταγραφή web αποδεικτικού υλικού» (HTML/screenshot με SHA-256) ως επόμενο βήμα.': 'The live fetch is SSRF-guarded (public addresses only, re-validated on every redirect) and stores no evidence. To preserve the content as evidence, use “Web evidence capture” (HTML/screenshot with SHA-256) as the next step.',
    'Ζωντανή κατάσταση (ασφαλής λήψη)': 'Live status (safe fetch)',
    'Ζωντανή λήψη SSRF-guarded': 'SSRF-guarded live fetch',
    'TLS, headers & επιφάνεια επίθεσης': 'TLS, headers & attack surface',
    'TLS πιστοποιητικό': 'TLS certificate',
    'Αρχική σελίδα/headers (ασφαλής λήψη)': 'Homepage/headers (safe fetch)',
    'Ενδείξεις δικτύου (VPN/hosting/Tor)': 'Network flags (VPN/hosting/Tor)',
    'ip-api (ενδείξεις proxy/hosting)': 'ip-api (proxy/hosting flags)',
    'Δημόσια API προφίλ (GitLab/Keybase/Hacker News/Reddit)': 'Public profile APIs (GitLab/Keybase/Hacker News/Reddit)',
    'Δημόσια στοιχεία προφίλ (API)': 'Public profile data (API)',
    'Πάροχος MX (ένδειξη)': 'MX provider (hint)',
    'Role-based διεύθυνση (ένδειξη, π.χ. info/support)': 'Role-based address (hint, e.g. info/support)',
    'Έλεγξε τον τρέχοντα πάροχο (foritotita.gr)': 'Check the current provider (foritotita.gr)',
    'Για ελληνικούς αριθμούς κατάγραψε χειροκίνητα πάροχο φορητότητας/αρχικής εκχώρησης.': 'For Greek numbers, manually record the portability/original provider.',
    'Καταγραφή ως αποδεικτικό': 'Capture as evidence',
    'Διατήρησε HTML/screenshot με SHA-256 πριν αλλάξει η σελίδα.': 'Preserve HTML/screenshot with SHA-256 before the page changes.',
    'Έρευνα IP/υποτομέων': 'Investigate IPs/subdomains',
    'Τρέξε pivots για A/AAAA και υποτομείς από πιστοποιητικά.': 'Run pivots for A/AAAA records and certificate subdomains.',
    'Έρευνα domain και username': 'Investigate domain and username',
    'Το domain και το τοπικό μέρος είναι pivots υψηλής αξίας.': 'The domain and local part are high-value pivots.',
    'Επαλήθευση προφίλ χειροκίνητα': 'Verify profiles manually',
    'Τα «πιθανά» προφίλ χρειάζονται χειροκίνητη επιβεβαίωση ταυτότητας.': '“Possible” profiles need manual identity confirmation.',
    'Έλεγχος hostnames/abuse επαφής': 'Check hostnames/abuse contact',
    'Reverse DNS και επαφή abuse οδηγούν σε πάροχο/υποδομή.': 'Reverse DNS and the abuse contact lead to provider/infrastructure.',
    'Ακολουθία αντισυμβαλλομένων': 'Follow counterparties',
    'Οι αντισυμβαλλόμενοι είναι pivots· διεύθυνση δεν ταυτοποιεί πρόσωπο.': 'Counterparties are pivots; an address does not identify a person.',
    'Διασταύρωση με έγγραφα υπόθεσης': 'Cross-check with case documents',
    'Το mod-97 δεν αποδεικνύει ύπαρξη λογαριασμού ή κάτοχο.': 'Mod-97 does not prove account existence or holder.',
    'Έρευνα εταιρείας/ΓΕΜΗ': 'Company/GEMI (Greek business registry) investigation',
    'Από την επωνυμία VIES τρέξε έρευνα εταιρείας και χειροκίνητο ΓΕΜΗ.': 'From the VIES name, run a company investigation and manual GEMI check.',
    'Έρευνα ΑΦΜ/VAT': 'Tax ID / VAT investigation',
    'Εντόπισε ΑΦΜ από ΓΕΜΗ/έγγραφα και επαλήθευσέ το στο VIES.': 'Find the tax ID from GEMI/documents and verify it in VIES.',
    'Ταύτιση και δημόσιες βάσεις': 'Matching and public databases',
    'Έλεγξε ταύτιση σε αποθηκευμένο υλικό και VirusTotal/MalwareBazaar χειροκίνητα.': 'Check matches in stored material and VirusTotal/MalwareBazaar manually.',
    'Reverse image search': 'Reverse image search',
    'Χειροκίνητος έλεγχος Lens/TinEye/Yandex και τεκμηρίωση EXIF ως ένδειξης.': 'Manual Lens/TinEye/Yandex check; treat EXIF as a hint.',
    'Ταύτιση hash': 'Hash matching',
    'Αναζήτησε το SHA-256 σε αποθηκευμένο υλικό και δημόσιες βάσεις.': 'Search the SHA-256 in stored material and public databases.',
    'Σχετική οντότητα από τα ευρήματα — τρέξε την ως ξεχωριστή έρευνα στην ίδια υπόθεση.': 'Related entity from the findings — run it as a separate investigation in the same case.',
    # registry.py
    'Εσθονία': 'Estonia', 'Λετονία': 'Latvia', 'Λιθουανία': 'Lithuania',
    'Σλοβενία': 'Slovenia', 'Βόρεια Ιρλανδία': 'Northern Ireland', 'ΗΠΑ': 'USA',
    'Η εγκυρότητα ΦΠΑ στο VIES επιβεβαιώνει εγγραφή ΦΠΑ για ενδοκοινοτικές συναλλαγές τη στιγμή του ελέγχου — όχι φορολογική ενημερότητα, δραστηριότητα ή ιδιοκτησία.': 'VIES VAT validity confirms VAT registration for intra-EU trade at check time — not tax compliance, activity or ownership.',
    'Επωνυμία/διεύθυνση από VIES είναι δημόσια στοιχεία μητρώου για εγγεγραμμένους στο ΦΠΑ· για ατομικές επιχειρήσεις αποτελούν προσωπικά δεδομένα και χειρίζονται σύμφωνα με τους κανόνες της υπόθεσης.': 'VIES name/address is public registry data for VAT-registered traders; for sole traders it is personal data and must be handled per case rules.',
    'Επικύρωση μορφής/ψηφίου ελέγχου (τοπικά)': 'Format/check-digit validation (local)',
    'Η αναζήτηση εταιρείας/ονόματος βασίζεται σε δημόσιες πηγές και συνδέσμους μητρώων· ομοιότητα επωνυμίας δεν αποδεικνύει ταυτότητα.': 'Company/name search uses public sources and registry links; name similarity does not prove identity.',
    'Το ΓΕΜΗ δίνεται ως σύνδεσμος χειροκίνητου ελέγχου (link-only)· η Διαύγεια αναζητείται ζωντανά.': 'GEMI (Greek business registry) is a manual-check link only; Diavgeia (Greek transparency portal) is searched live.',
    'Διαύγεια (ζωντανή αναζήτηση)': 'Diavgeia (live search)',
    'Διαύγεια — απόφαση': 'Diavgeia — decision',
    'ΑΑΔΕ — αναζήτηση στοιχείων μητρώου επιχειρήσεων (χειροκίνητα)': 'AADE — business registry search (manual)',
    'Δεν αναγνωρίστηκε ΑΦΜ/αριθμός ΦΠΑ. Δώσε ελληνικό ΑΦΜ (9 ψηφία, προαιρετικά EL), ευρωπαϊκό αριθμό ΦΠΑ με πρόθεμα χώρας (π.χ. DE123456789), GB/CHE/NO αριθμό ή EIN (XX-XXXXXXX).': 'Tax ID/VAT number not recognised. Give a Greek AFM (9 digits, optional EL), an EU VAT number with country prefix (e.g. DE123456789), a GB/CHE/NO number or an EIN (XX-XXXXXXX).',
    'Αριθμός (κανονική μορφή)': 'Number (canonical form)',
    'Ανάλυση αριθμού φορολογικού μητρώου': 'Tax registration number analysis',
    'Ανάλυση ΑΦΜ': 'AFM analysis',
    'Ψηφίο ελέγχου ΑΦΜ': 'AFM check digit',
    'Μη έγκυρο — πιθανό τυπογραφικό λάθος': 'Invalid — likely a typo',
    'Μη έγκυρο': 'Invalid',
    'Το ψηφίο ελέγχου απέτυχε, οπότε δεν έγινε ερώτημα στο VIES: έγκυρη μορφή δεν σημαίνει υπαρκτό/ενεργό ΑΦΜ, αλλά άκυρο ψηφίο ελέγχου σημαίνει σχεδόν βέβαιο λάθος αντιγραφής.': 'The check digit failed, so VIES was not queried: a valid format does not mean an existing/active AFM, but an invalid check digit means an almost certain transcription error.',
    'ΑΦΜ {} · μη έγκυρο ψηφίο ελέγχου': 'AFM {} · invalid check digit',
    'Μορφή αριθμού ΦΠΑ': 'VAT number format',
    'Έγκυρη μορφή για τη χώρα': 'Valid format for the country',
    'Ψηφίο ελέγχου (IT)': 'Check digit (IT)',
    'Ψηφίο ελέγχου UID': 'UID check digit',
    'Ψηφίο ελέγχου (mod-11)': 'Check digit (mod-11)',
    'Έγκυρη μορφή (XX-XXXXXXX)': 'Valid format (XX-XXXXXXX)',
    'VIES (Ευρωπαϊκή Επιτροπή, ζωντανός έλεγχος ΦΠΑ)': 'VIES (European Commission, live VAT check)',
    'Έλεγχος VIES (Ευρωπαϊκή Επιτροπή)': 'VIES check (European Commission)',
    'VIES — εγκυρότητα ΦΠΑ': 'VIES — VAT validity',
    'Έγκυρος αριθμός ΦΠΑ': 'Valid VAT number',
    'Μη έγκυρος αριθμός ΦΠΑ': 'Invalid VAT number',
    '{} · έγκυρος στο VIES': '{} · valid in VIES',
    '{} · μη έγκυρος στο VIES': '{} · invalid in VIES',
    '{} · VIES άγνωστο (δεν απάντησε)': '{} · VIES unknown (no answer)',
    'Άγνωστο — η υπηρεσία VIES δεν απάντησε ({}), όχι «μη έγκυρος»': 'Unknown — the VIES service did not answer ({}), not “invalid”',
    'σφάλμα': 'error',
    'Επωνυμία (VIES)': 'Registered name (VIES)',
    'Διεύθυνση μητρώου (VIES)': 'Registry address (VIES)',
    'Χρόνος ελέγχου VIES': 'VIES check time',
    'Επωνυμία/διεύθυνση (VIES)': 'Name/address (VIES)',
    'Η χώρα δεν κοινοποιεί επωνυμία/διεύθυνση μέσω VIES': 'The country does not disclose name/address via VIES',
    'Διαύγεια (δημόσιες αποφάσεις)': 'Diavgeia (public decisions)',
    'Δεν βρέθηκαν αποφάσεις για τον όρο': 'No decisions found for the term',
    'Βρέθηκαν αποφάσεις (εμφανίζονται έως {})': 'Decisions found (showing up to {})',
    'Εκτός ΕΕ δεν γίνεται ζωντανή επαλήθευση από αυτό το εργαλείο: ελέγχθηκε μόνο η μορφή/το ψηφίο ελέγχου. Χρησιμοποίησε τον επίσημο σύνδεσμο για χειροκίνητο έλεγχο.': 'Outside the EU this tool performs no live verification: only format/check digit was checked. Use the official link for a manual check.',
    'Για τον αμερικανικό EIN δεν υπάρχει δημόσιο μητρώο ελέγχου· η έγκυρη μορφή δεν αποδεικνύει έκδοση ή κάτοχο.': 'There is no public registry check for a US EIN; a valid format does not prove issuance or holder.',
    'Επίσημος έλεγχος (χειροκίνητα)': 'Official check (manual)',
    'Ζωντανή επαλήθευση': 'Live verification',
    'Δεν πραγματοποιήθηκε (εκτός VIES)': 'Not performed (outside VIES)',
    '{} · έλεγχος μορφής μόνο': '{} · format check only',
    'HMRC — έλεγχος αριθμού ΦΠΑ (χειροκίνητα)': 'HMRC — VAT number check (manual)',
    'UID-Register Ελβετίας (χειροκίνητα)': 'Swiss UID register (manual)',
    'IRS — EIN (χωρίς δημόσιο μητρώο ελέγχου)': 'IRS — EIN (no public registry check)',
    'Αναζητήσεις & μητρώα': 'Searches & registries',
    'Δώσε επωνυμία/όνομα 3–200 χαρακτήρων.': 'Give a company/name of 3–200 characters.',
    'Εταιρεία/όνομα: {}': 'Company/name: {}',
    'Μητρώα & αναζητήσεις': 'Registries & searches',
    'Πρότυπο σημείωσης ερευνητή': 'Investigator note template',
    'Επωνυμία': 'Registered name',
    'ΑΦΜ/ΓΕΜΗ': 'AFM/GEMI',
    'Συμπλήρωσε από ΓΕΜΗ/ΑΑΔΕ και τρέξε έρευνα ΑΦΜ/VAT': 'Fill in from GEMI/AADE and run a tax ID/VAT investigation',
    'Έδρα/διεύθυνση': 'Seat/address',
    'Συμπλήρωσε από δημόσιο μητρώο': 'Fill in from a public registry',
    'Κατάσταση': 'Status',
    'Συμπλήρωσε από ΓΕΜΗ (ενεργή/διαγραμμένη/άγνωστο)': 'Fill in from GEMI (active/deleted/unknown)',
    'Google — ειδήσεις': 'Google — news',
    'LinkedIn — εταιρείες (χειροκίνητα)': 'LinkedIn — companies (manual)',
    'Δεν αναγνωρίστηκε hash (MD5 32, SHA-1 40, SHA-256 64 ή SHA-512 128 hex χαρακτήρες).': 'Hash not recognised (MD5 32, SHA-1 40, SHA-256 64 or SHA-512 128 hex characters).',
    'Η ταύτιση hash αποδεικνύει ταυτόσημο περιεχόμενο αρχείου, όχι προέλευση ή πρόσωπο. Οι εξωτερικές βάσεις δίνονται ως σύνδεσμοι χειροκίνητου ελέγχου (χωρίς API key).': 'A hash match proves identical file content, not origin or person. External databases are manual-check links (no API key).',
    'Ανάλυση μορφής hash (τοπικά)': 'Hash format analysis (local)',
    'Δημόσιες βάσεις hash (σύνδεσμοι)': 'Public hash databases (links)',
    'Ανάλυση hash': 'Hash analysis',
    'Δημόσιες βάσεις (χειροκίνητα)': 'Public databases (manual)',
    'Τύπος hash': 'Hash type',
    'Τιμή': 'Value',
    'Ταύτιση σε αποθηκευμένο υλικό': 'Match in stored material',
    'Ελέγχεται αυτόματα στις έρευνες/αποδεικτικά της εφαρμογής': 'Checked automatically against stored investigations/evidence',
    'VirusTotal — αναζήτηση hash (χειροκίνητα)': 'VirusTotal — hash search (manual)',
    'MalwareBazaar — αναζήτηση (χειροκίνητα)': 'MalwareBazaar — search (manual)',
    'URLhaus — αναζήτηση (χειροκίνητα)': 'URLhaus — search (manual)',
    # deep.py
    'Ένδειξη κινδύνου subdomain takeover': 'Subdomain takeover risk hint',
    'CNAME προς {} ({}) — αν η υπηρεσία δεν διεκδικείται πλέον, το subdomain μπορεί να καταληφθεί. Απαιτείται χειροκίνητη επαλήθευση, δεν είναι απόδειξη ευπάθειας.': 'CNAME to {} ({}) — if the service is no longer claimed, the subdomain may be takeover-able. Manual verification required; not proof of vulnerability.',
    'Άγνωστο — το host δεν επιλύεται σε δημόσια διεύθυνση': 'Unknown — host does not resolve to a public address',
    'TLS — εκδότης': 'TLS — issuer',
    'TLS — ισχύς': 'TLS — validity',
    '{} έως {}': '{} to {}',
    'TLS — πρωτόκολλο/cipher': 'TLS — protocol/cipher',
    'TLS — SAN ονόματα': 'TLS — SAN names',
    'TLS (σύνδεση 443)': 'TLS (port 443 connection)',
    'Αρχική σελίδα (ασφαλής λήψη)': 'Homepage (safe fetch)',
    'Αρχική σελίδα / security headers': 'Homepage / security headers',
    'Αρχική σελίδα domain (HTTPS)': 'Domain homepage (HTTPS)',
    'Security headers παρόντα': 'Security headers present',
    'Security headers που λείπουν': 'Security headers missing',
    'Κανένα από τα βασικά': 'None of the basics',
    'Κανένα': 'None',
    'Ενδείξεις τεχνολογίας (headers)': 'Technology hints (headers)',
    'Υπάρχει (HTTP 200)': 'Present (HTTP 200)',
    'Δεν βρέθηκε (HTTP {})': 'Not found (HTTP {})',
    'proxy/VPN (ένδειξη)': 'proxy/VPN (hint)',
    'hosting/datacenter (ένδειξη)': 'hosting/datacenter (hint)',
    'κινητή σύνδεση (ένδειξη)': 'mobile connection (hint)',
    'Ενδείξεις δικτύου (ip-api)': 'Network flags (ip-api)',
    'Καμία ένδειξη proxy/hosting/mobile': 'No proxy/hosting/mobile flag',
    'ASN/οργανισμός (ip-api)': 'ASN/organisation (ip-api)',
    'Tor exit node': 'Tor exit node',
    'Ναι — βρίσκεται στη δημόσια λίστα Tor exit nodes': 'Yes — on the public Tor exit-node list',
    'Όχι στη δημόσια λίστα Tor exit nodes': 'Not on the public Tor exit-node list',
    'Ηλικία domain (RDAP)': 'Domain age (RDAP)',
    'Άγνωστο — δεν δηλώνεται ημερομηνία καταχώρησης': 'Unknown — no registration date disclosed',
    'Καταχώρηση domain (RDAP)': 'Domain registration (RDAP)',
    '{} · ηλικία ~{} έτη ({} ημέρες)': '{} · age ~{} years ({} days)',
    'RDAP (ηλικία domain)': 'RDAP (domain age)',
    'GitLab — δημόσια στοιχεία': 'GitLab — public data',
    'Keybase — δημόσια στοιχεία': 'Keybase — public data',
    'Hacker News — δημόσια στοιχεία': 'Hacker News — public data',
    'Reddit — δημόσια στοιχεία': 'Reddit — public data',
    'Άγνωστο — η πλατφόρμα μπλόκαρε τον έλεγχο': 'Unknown — the platform blocked the check',
    'αποδείξεις: {}': 'proofs: {}',
    'Πρόσφατες συναλλαγές (δείγμα)': 'Recent transactions (sample)',
    'Κορυφαίοι αντισυμβαλλόμενοι (δείγμα)': 'Top counterparties (sample)',
    '{} συναλλαγές · {} έως {}': '{} transactions · {} to {}',
    '{} συναλλαγές': '{} transactions',
    'Συναλλαγές wallet': 'Wallet transactions',
    'Πρόσφατες συναλλαγές wallet': 'Recent wallet transactions',
    'Ζωντανή λήψη (SSRF-guarded)': 'Live fetch (SSRF-guarded)',
    'Άγνωστο — δεν ολοκληρώθηκε ή απορρίφθηκε': 'Unknown — not completed or rejected',
    'Η ζωντανή λήψη του URL δεν ολοκληρώθηκε ({}) — η τρέχουσα κατάσταση είναι άγνωστη, όχι «δεν υπάρχει». Ιδιωτικές/internal διευθύνσεις απορρίπτονται για προστασία SSRF.': 'The live URL fetch did not complete ({}) — current status is unknown, not “does not exist”. Private/internal addresses are rejected for SSRF protection.',
    'Ζωντανή λήψη — τελικό URL': 'Live fetch — final URL',
    'Ζωντανή λήψη — HTTP κατάσταση': 'Live fetch — HTTP status',
    'Αλυσίδα ανακατευθύνσεων': 'Redirect chain',
    'Τίτλος σελίδας': 'Page title',
    'Βασικά headers': 'Key headers',
    'Απόσπασμα κειμένου': 'Text excerpt',
    'Favicon (χειροκίνητος έλεγχος hash)': 'Favicon (manual hash check)',
    'Υπολόγισε favicon hash και αναζήτησέ το σε Shodan για συσχετισμό υποδομής': 'Compute the favicon hash and search it on Shodan for infrastructure correlation',
    # main.py / dossier
    'κανονική': 'normal', 'υψηλή': 'high', 'χαμηλή': 'low',
    'Χωρίς αλλαγές': 'No changes',
    '{} αλλαγές': '{} changes',
    'χειροκίνητα καταγεγραμμένο από τον ερευνητή': 'manually recorded by the investigator',
    'Επανέλεγχος δεν υποστηρίζεται για αρχεία/εικόνες.': 'Re-check is not supported for files/images.',
    'Εκτελεστική σύνοψη συμπληρωμένη': 'Executive summary completed',
    'Βασικά ευρήματα σημανσμένα (αστέρια)': 'Key findings starred',
    'Έλεγχος ακεραιότητας εκτελεσμένος': 'Integrity check performed',
    'Φάκελος/ZIP εξαγόμενος': 'Dossier/ZIP exported',
    'Αποτέλεσμα foritotita καταγεγραμμένο για ελληνικούς αριθμούς': 'Foritotita result recorded for Greek numbers',
    'Παρακολουθούμενα στοιχεία επανελεγμένα': 'Watched items re-checked',
    'Νομική βάση/εξουσιοδότηση καταγεγραμμένη': 'Legal basis/authorisation recorded',
    'Μορφή αναφοράς: html, pdf, json, txt ή dossier.': 'Report format: html, pdf, json, txt or dossier.',
    'SHA-1 αρχείου': 'File SHA-1', 'MD5 αρχείου': 'File MD5',
    'Αρχείο {} bytes · SHA-256 {}…': 'File {} bytes · SHA-256 {}…',
    'Το αρχείο αποθηκεύτηκε με το hash του για chain of custody· η ταύτιση hash αποδεικνύει ταυτόσημο περιεχόμενο, όχι προέλευση.': 'The file was stored with its hash for chain of custody; a hash match proves identical content, not origin.',
    'Μεταδεδομένα αρχείου (hashes)': 'File metadata (hashes)',
    'Αρχείο αποδεικτικού υλικού': 'Evidence file',
    'Διπλή εγγραφή στην ίδια εισαγωγή — παραλείφθηκε': 'Duplicate in the same import — skipped',
    'Ήδη ερευνημένο στην υπόθεση — παραλείφθηκε': 'Already investigated in the case — skipped',
    'Ο στόχος έχει ήδη ερευνηθεί σε αυτή την υπόθεση. Άνοιξε την υπάρχουσα έρευνα ή τρέξε ξανά με επιβεβαίωση.': 'The target has already been investigated in this case. Open the existing investigation or re-run with confirmation.',
    'Φάκελος υπόθεσης': 'Case dossier',
    'Εκτελεστική σύνοψη': 'Executive summary',
    'Βασικά ευρήματα': 'Key findings',
    'Οντότητες': 'Entities',
    'Χρονολόγιο': 'Timeline',
    'Χάρτης — σημεία': 'Map — points',
    'Συντεταγμένες': 'Coordinates',
    'Τοποθεσία': 'Place',
    'κατά προσέγγιση': 'approximate',
    'Κανένα σημείο χάρτη.': 'No map points.',
    'Χειροκίνητο γεγονός': 'Manual event',
    'Σημεία από EXIF GPS, γεωεντοπισμό IP (κατά προσέγγιση, ποτέ ακριβής διεύθυνση), δηλωμένες τοποθεσίες και χειροκίνητα σημεία ερευνητή. Στην ανωνυμοποιημένη έκδοση οι συντεταγμένες στρογγυλοποιούνται.': 'Points from EXIF GPS, IP geolocation (approximate, never an exact address), declared places and manual investigator points. In the redacted version coordinates are rounded.',
    'Το σημείο χάρτη δεν βρέθηκε.': 'Map point not found.',
    'Μη έγκυρες συντεταγμένες (lat -90..90, lon -180..180).': 'Invalid coordinates (lat -90..90, lon -180..180).',
    'Μορφή χάρτη: geojson ή csv.': 'Map format: geojson or csv.',
    'Το γεγονός χρονολογίου δεν βρέθηκε.': 'Timeline event not found.',
    'Δώσε χρόνο γεγονότος (π.χ. 2026-12-19T14:30).': 'Give an event time (e.g. 2026-12-19T14:30).',
    'Μη έγκυρος χρόνος γεγονότος (π.χ. 2026-12-19T14:30).': 'Invalid event time (e.g. 2026-12-19T14:30).',
    'Το τέλος γεγονότος είναι πριν την αρχή.': 'Event end is before its start.',
    'Επανέλεγχος watch — αλλαγή': 'Watch re-check — change',
    'Επανέλεγχος watch — χωρίς αλλαγή': 'Watch re-check — no change',
    'Δεν υπάρχει αρχείο για αυτή την έρευνα.': 'No file for this investigation.',
    'Το αρχείο δεν υπάρχει στον δίσκο.': 'The file does not exist on disk.',
    'Δεν υπάρχει μικρογραφία.': 'No thumbnail.',
    'Δεν δημιουργήθηκε μικρογραφία.': 'Thumbnail could not be created.',
    'Είδος σύγκρισης: investigation ή evidence.': 'Compare kind: investigation or evidence.',
    'Τα tiles OpenStreetMap είναι προαιρετικά και κλειστά από προεπιλογή: αν τα ενεργοποιήσεις, η περιοχή του χάρτη αποκαλύπτεται στον πάροχο tiles.': 'OpenStreetMap tiles are optional and off by default: if you enable them, the map area is revealed to the tile provider.',
    'Παραρτήματα ερευνών': 'Investigation annexes',
    'Απογραφή αποδεικτικού υλικού': 'Evidence inventory',
    'Χειροκίνητοι έλεγχοι (foritotita.gr)': 'Manual checks (foritotita.gr)',
    'Παρακολούθηση αλλαγών': 'Change monitoring',
    'Έλεγχος ακεραιότητας': 'Integrity check',
    'Λίστα πληρότητας': 'Completeness checklist',
    'Μεθοδολογία & περιορισμοί': 'Methodology & limitations',
    'Δήλωση ερευνητή': 'Investigator declaration',
    'Περιεχόμενα': 'Contents',
    'Προτεραιότητα': 'Priority',
    'Εξαγωγή φακέλου': 'Dossier exported',
    'Έρευνα': 'Investigation',
    'Εύρημα': 'Finding',
    'Τύπος': 'Type',
    'Γεγονός': 'Event',
    'Στοιχείο': 'Item',
    'Στόχος/URL': 'Target/URL',
    'Αποτέλεσμα': 'Result',
    'Σύνοψη': 'Summary',
    'ΑΝΩΝΥΜΟΠΟΙΗΜΕΝΟ': 'REDACTED',
    'Αντίγραφο με κάλυψη προσωπικών αναγνωριστικών (τηλέφωνο/email/IBAN/wallet/ΑΦΜ-VAT). Τα αποθηκευμένα δεδομένα δεν άλλαξαν.': 'Copy with personal identifiers masked (phone/email/IBAN/wallet/tax ID-VAT). Stored data was not changed.',
    'Δεν έχουν σημανθεί βασικά ευρήματα (αστέρια).': 'No key findings starred yet.',
    'Καμία οντότητα.': 'No entities.',
    'Κανένας επανέλεγχος παρακολούθησης.': 'No watch re-checks.',
    'Δεν έχει εκτελεστεί έλεγχος ακεραιότητας για αυτόν τον φάκελο.': 'No integrity check was run for this dossier.',
    'Χειροκίνητος έλεγχος': 'Manual check',
    'ΕΠΙΤΥΧΗΣ': 'PASSED',
    'ΜΕ ΠΡΟΒΛΗΜΑΤΑ': 'WITH PROBLEMS',
    'ΑΠΟΤΥΧΙΑ/ΑΓΝΩΣΤΟ': 'FAIL/UNKNOWN',
    'Ναι': 'Yes', 'Όχι': 'No',
    'Αριθμός': 'Number',
    'Πηγή': 'Source',
    'Πάροχος φορητότητας': 'Portability provider',
    'Πάροχος αρχικής εκχώρησης': 'Originally allocated provider',
    'Σε φορητότητα': 'Ported',
    'Ημερομηνία ελέγχου': 'Check date',
    'Χειροκίνητα καταγεγραμμένο από τον ερευνητή από το foritotita.gr (επίσημη εφαρμογή ΕΕΤΤ/ΕΒΔΑΦ)· δεν έγινε αυτόματη κλήση λόγω CAPTCHA.': 'Manually recorded by the investigator from foritotita.gr (official EETT/EBDAF application); no automated call was made due to CAPTCHA.',
    'Κανένας χειροκίνητος έλεγχος.': 'No manual checks.',
    'Αλλαγές': 'Changes',
    'Περιορισμοί: δημόσιες πηγές μόνο· «άγνωστο» δεν σημαίνει «δεν βρέθηκε»· λόγω φορητότητας το πρόθεμα τηλεφώνου δείχνει αρχική εκχώρηση και ο τρέχων πάροχος ελέγχεται χειροκίνητα στο foritotita.gr· η εγκυρότητα VIES αφορά εγγραφή ΦΠΑ, όχι φορολογική ενημερότητα· δεν ταυτοποιείται κάτοχος τηλεφώνου/email/IBAN/wallet.': 'Limitations: public sources only; “unknown” does not mean “not found”; due to portability the phone prefix shows the original allocation and the current provider is checked manually through foritotita.gr; VIES validity concerns VAT registration, not tax compliance; no phone/email/IBAN/wallet holder is identified.',
    'Δηλώνω ότι τα παραπάνω προέρχονται από δημόσιες πηγές, καταγράφηκαν με τους αναφερόμενους χρόνους UTC και hashes, και οι επιφυλάξεις/άγνωστα δηλώνονται ρητά.': 'I declare that the above comes from public sources, was recorded with the stated UTC times and hashes, and caveats/unknowns are stated explicitly.',
    'Ονοματεπώνυμο': 'Full name',
    'Υπηρεσία/μονάδα': 'Service/unit',
    'Ημερομηνία': 'Date',
    'Υπογραφή': 'Signature',
    'Αυτόματο προσχέδιο: η υπόθεση περιλαμβάνει {} έρευνες και {} καταγραφές web. Συμπλήρωσε την εκτελεστική σύνοψη από την εφαρμογή πριν την παράδοση.': 'Auto-draft: the case contains {} investigations and {} web captures. Complete the executive summary in the app before delivery.',
})

EN.update({
    'Πολλές αποτυχημένες προσπάθειες σύνδεσης. Περίμενε 15 λεπτά και ξαναδοκίμασε.':
        'Too many failed sign-in attempts. Wait 15 minutes and try again.',
})

EN.update({
    'Ακεραιότητα: {}/{} hashes ταιριάζουν': 'Integrity: {}/{} hashes match',
    'Ακεραιότητα: {}/{} — ΑΝΑΝΤΙΣΤΟΙΧΙΑ': 'Integrity: {}/{} — MISMATCH',
})

EN.update({
    # v2.5.0 plate / VIN / quick search
    'Πινακίδα': 'Plate', 'Χώρα έκδοσης (επιλεγμένη/ανιχνευμένη)': 'Issuing country (selected/detected)',
    'Μορφή': 'Format', 'Έλεγχος μορφής': 'Format check',
    'Συμβατή μορφή': 'Compatible format',
    'Δεν ταιριάζει στην αναμενόμενη μορφή — έλεγξε χώρα/πληκτρολόγηση': 'Does not match the expected format — check country/typing',
    'Ανάλυση πινακίδας': 'Plate analysis',
    'Περιοχή έκδοσης (ένδειξη από πρόθεμα)': 'Issuing region (prefix indication)',
    'Άγνωστη/μη καταχωρημένη σειρά': 'Unknown/unlisted series',
    'Επόμενο βήμα — OpenCar (gov.gr, χειροκίνητα)': 'Next step — OpenCar (gov.gr, manual)',
    'Έλεγξε κίνηση/ακινησία/κλαπέν, ασφάλιση και ημερομηνίες, κατασκευαστή/τύπο/χρώμα και, όπου διαθέσιμα, VIN, πρώτη ταξινόμηση, ΚΤΕΟ και χιλιόμετρα τελευταίου ΚΤΕΟ στο OpenCar και κατάγραψε χειροκίνητα το αποτέλεσμα.':
        'Check circulation/off-road/stolen status, insurance and dates, make/type/colour and, where available, VIN, first registration, KTEO inspection and last KTEO mileage in OpenCar and record the result manually.',
    'OpenCar — αναζήτηση οχήματος (opencar.data.gov.gr)': 'OpenCar — vehicle lookup (opencar.data.gov.gr)',
    'Open Car — πληροφορίες οχημάτων (gov.gr)': 'Open Car — vehicle information (gov.gr)',
    'Η πινακίδα δεν ταυτοποιεί ιδιοκτήτη/κάτοχο και δεν δίνεται στοιχείο ταυτότητας ή ΑΦΜ κατόχου από καμία πηγή εδώ.':
        'A plate does not identify the owner/keeper and no identity or tax-id data of the keeper is provided by any source here.',
    'Ο έλεγχος μορφής επιβεβαιώνει μόνο σχήμα, όχι ότι το όχημα υπάρχει.':
        'The format check confirms shape only, not that the vehicle exists.',
    'Η περιοχή έκδοσης είναι ένδειξη από τα δύο πρώτα γράμματα· οι σειρές εξελίσσονται και το όχημα μπορεί να έχει μετακινηθεί/μεταβιβαστεί — δεν αποδεικνύει τρέχουσα τοποθεσία ή κάτοχο.':
        'The issuing region is an indication from the first two letters; series evolve and the vehicle may have moved/been transferred — it does not prove current location or keeper.',
    'Το OpenCar δεν καλείται αυτόματα: δεν επαληθεύτηκε δημόσιο API χωρίς ταυτοποίηση/διαδικασία ένταξης (το API απευθύνεται σε επιχειρήσεις), οπότε η καταγραφή γίνεται χειροκίνητα από τον ερευνητή, όπως στο foritotita.gr.':
        'OpenCar is never called automatically: no public API without authentication/onboarding was verified (the API targets businesses), so recording is manual by the investigator, as with foritotita.gr.',
    'Ανάλυση μορφής πινακίδας (τοπικά)': 'Plate format analysis (local)',
    'OpenCar gov.gr (χειροκίνητος έλεγχος, σύνδεσμος)': 'OpenCar gov.gr (manual check, link)',
    'Πινακίδα {} (Ελλάδα) · ένδειξη περιοχής: {}': 'Plate {} (Greece) · region indication: {}',
    'Πινακίδα {} (Ελλάδα)': 'Plate {} (Greece)',
    'Πινακίδα {} (Ολλανδία) · βρέθηκε στο RDW': 'Plate {} (Netherlands) · found in RDW',
    'Πινακίδα {} (Ολλανδία) · RDW: άγνωστο/δεν βρέθηκε': 'Plate {} (Netherlands) · RDW: unknown/not found',
    'Πινακίδα {} ({}) · μορφή + επίσημος σύνδεσμος': 'Plate {} ({}) · format + official link',
    'RDW open data (Ολλανδία)': 'RDW open data (Netherlands)',
    'RDW open data (opendata.rdw.nl, δημόσιο API)': 'RDW open data (opendata.rdw.nl, public API)',
    'Δεν βρέθηκε εγγραφή για αυτή την πινακίδα': 'No record found for this plate',
    'άγνωστο — η πηγή δεν απάντησε': 'unknown — the source did not answer',
    'Η πηγή «RDW open data» δεν απάντησε (δίκτυο/timeout/σφάλμα υπηρεσίας) — το αποτέλεσμα είναι άγνωστο, όχι «δεν βρέθηκε».':
        'The “RDW open data” source did not answer (network/timeout/service error) — the result is unknown, not “not found”.',
    'Κατασκευαστής': 'Make', 'Μοντέλο/εμπορική ονομασία': 'Model/trade name',
    'Τύπος οχήματος': 'Vehicle type', 'Χρώμα': 'Colour',
    'Πρώτη ταξινόμηση': 'First registration',
    'Τελευταία μεταβίβαση (ημερομηνία)': 'Last transfer (date)',
    'Λήξη ΚΤΕΟ (APK)': 'Inspection expiry (APK)', 'Ασφαλισμένο (WAM)': 'Insured (WAM)',
    'Εξαγωγή': 'Export', 'Ταξί': 'Taxi', 'Ανοικτή ανάκληση': 'Open recall',
    'Κυβισμός (cc)': 'Engine capacity (cc)', 'Θέσεις': 'Seats',
    'Απόβαρο (kg)': 'Kerb weight (kg)', 'Κρίση χιλιομετρητή': 'Odometer judgement',
    'Έτος τελευταίας καταγραφής χιλιομέτρων': 'Year of last odometer registration',
    'Επίσημη πηγή χώρας (χειροκίνητα)': 'Official country source (manual)',
    'Διαθεσιμότητα δημόσιας πηγής': 'Public source availability',
    'Επίσημη υπηρεσία μέσω συνδέσμου· δεν καλείται αυτόματα.': 'Official service via link; never called automatically.',
    'Για αυτή τη χώρα δεν καλείται αυτόματα καμία πηγή (απαιτείται κλειδί/ταυτοποίηση ή δεν υπάρχει δημόσιο API) — ο έλεγχος γίνεται χειροκίνητα στην επίσημη υπηρεσία.':
        'No source is called automatically for this country (a key/authentication is required or there is no public API) — check manually in the official service.',
    'Τα DVLA/DVSA APIs απαιτούν εκδοθέν κλειδί/OAuth· δίνονται οι επίσημες δημόσιες υπηρεσίες web.':
        'The DVLA/DVSA APIs require an issued key/OAuth; the official public web services are linked.',
    'Στη Γαλλία το ιστορικό (HistoVec) δίνεται μόνο μέσω ιδιοκτήτη.':
        'In France the history (HistoVec) is provided only via the owner.',
    'Η πολωνική υπηρεσία θέλει πινακίδα + VIN + ημερομηνία πρώτης ταξινόμησης.':
        'The Polish service requires plate + VIN + first registration date.',
    'Δεν βρέθηκε επίσημη δημόσια πηγή για αυτή τη χώρα.': 'No official public source was found for this country.',
    'Στη Γερμανία δεν υπάρχει δημόσια αναζήτηση πινακίδας (KBA/ZFZR μόνο για εξουσιοδοτημένους φορείς).':
        'Germany has no public plate lookup (KBA/ZFZR for authorised bodies only).',
    'Δεν βρέθηκε επίσημη δημόσια αναζήτηση πινακίδας για τη Βόρεια Μακεδονία.':
        'No official public plate lookup was found for North Macedonia.',
    'Google — πινακίδα σε εισαγωγικά': 'Google — quoted plate',
    'Bing — πινακίδα σε εισαγωγικά': 'Bing — quoted plate',
    'Αναζητήσεις & σύνδεσμοι': 'Searches & links',
    'Ελλάδα': 'Greece', 'Ολλανδία': 'Netherlands', 'Ηνωμένο Βασίλειο': 'United Kingdom',
    'Ιταλία': 'Italy', 'Γαλλία': 'France', 'Γερμανία': 'Germany', 'Ισπανία': 'Spain',
    'Πολωνία': 'Poland', 'Σουηδία': 'Sweden', 'Δανία': 'Denmark', 'Φινλανδία': 'Finland',
    'Νορβηγία': 'Norway', 'Κύπρος': 'Cyprus', 'Βουλγαρία': 'Bulgaria', 'Ρουμανία': 'Romania',
    'Αλβανία': 'Albania', 'Τουρκία': 'Türkiye', 'Βόρεια Μακεδονία': 'North Macedonia',
    'Βέλγιο': 'Belgium', 'Αυστρία': 'Austria', 'Ελβετία': 'Switzerland',
    'Πορτογαλία': 'Portugal', 'Ιρλανδία': 'Ireland', 'Τσεχία': 'Czechia',
    'Ουγγαρία': 'Hungary', 'Κροατία': 'Croatia',
    'Αθήνα': 'Athens', 'Πειραιάς': 'Piraeus', 'Θεσσαλονίκη': 'Thessaloniki',
    'Δυτική Αττική (Ελευσίνα)': 'West Attica (Elefsina)',
    'Ανατολική Αττική (Παλλήνη)': 'East Attica (Pallini)',
    'Αχαΐα (Πάτρα)': 'Achaia (Patras)', 'Ηράκλειο': 'Heraklion', 'Χανιά': 'Chania',
    'Χίος': 'Chios', 'Κυκλάδες (Ερμούπολη)': 'Cyclades (Ermoupoli)',
    'Λευκάδα': 'Lefkada', 'Λάρισα': 'Larissa', 'Ιωάννινα': 'Ioannina',
    'Λέσβος (Μυτιλήνη)': 'Lesbos (Mytilene)',
    'Αιτωλοακαρνανία (Μεσολόγγι)': 'Aetolia-Acarnania (Messolonghi)',
    'Αιτωλοακαρνανία (Αγρίνιο)': 'Aetolia-Acarnania (Agrinio)', 'Ζάκυνθος': 'Zakynthos',
    '3 γράμματα + 4 ψηφία (XXX-0000)': '3 letters + 4 digits (XXX-0000)',
    'ολλανδική μορφή kenteken (6 χαρακτήρες)': 'Dutch kenteken format (6 characters)',
    'Έλεγχος OpenCar/επίσημης πηγής χώρας': 'Check OpenCar/official country source',
    'Κατάγραψε χειροκίνητα κατάσταση/ασφάλιση/ΚΤΕΟ· η πινακίδα δεν ταυτοποιεί κάτοχο.':
        'Record status/insurance/inspection manually; a plate does not identify the keeper.',
    'Διασταύρωση VIN με έγγραφα/πινακίδα': 'Cross-check VIN against documents/plate',
    'Σύγκρινε το VIN με άδεια κυκλοφορίας και φυσική σήμανση οχήματος.':
        'Compare the VIN with the registration certificate and the physical vehicle marking.',
    'Ανάλυση VIN': 'VIN analysis', 'Ψηφίο ελέγχου (ISO 3779)': 'Check digit (ISO 3779)',
    'Έγκυρο': 'Valid', 'Δεν επαληθεύεται (δεν το εφαρμόζουν όλες οι αγορές)':
        'Not verified (not all markets enforce it)',
    'WMI (κατασκευαστής/χώρα, 3 πρώτοι χαρακτήρες)': 'WMI (manufacturer/country, first 3 characters)',
    'Έτος μοντέλου (κωδικός θέσης 10)': 'Model year (position 10 code)',
    'Μοντέλο': 'Model', 'Έτος μοντέλου': 'Model year', 'Αμάξωμα': 'Body class',
    'Καύσιμο': 'Fuel', 'Χώρα παραγωγής': 'Plant country',
    'Το VIN δεν ταυτοποιεί ιδιοκτήτη· η αποκωδικοποίηση δίνει μόνο τεχνικά χαρακτηριστικά κατασκευαστή.':
        'A VIN does not identify the owner; decoding gives manufacturer technical characteristics only.',
    'Ανάλυση VIN (τοπικά)': 'VIN analysis (local)',
    'NHTSA vPIC (δημόσιο API αποκωδικοποίησης VIN)': 'NHTSA vPIC (public VIN decoding API)',
    'Η πηγή «NHTSA vPIC» δεν απάντησε — η αποκωδικοποίηση είναι άγνωστη, όχι «δεν βρέθηκε».':
        'The “NHTSA vPIC” source did not answer — decoding is unknown, not “not found”.',
    'NHTSA vPIC — αποκωδικοποίηση VIN': 'NHTSA vPIC — VIN decoder',
    'Η πινακίδα πρέπει να έχει 4–10 γράμματα/ψηφία.': 'The plate must have 4–10 letters/digits.',
    'Μη υποστηριζόμενη χώρα πινακίδας: {}.': 'Unsupported plate country: {}.',
    'Το VIN πρέπει να έχει 17 χαρακτήρες χωρίς I, O, Q.': 'The VIN must have 17 characters without I, O, Q.',
    'Αποτέλεσμα OpenCar καταγεγραμμένο για ελληνικές πινακίδες':
        'OpenCar result recorded for Greek plates',
    'Χειροκίνητοι έλεγχοι (foritotita.gr / OpenCar)': 'Manual checks (foritotita.gr / OpenCar)',
    'Χειροκίνητα καταγεγραμμένο από τον ερευνητή (π.χ. foritotita.gr, OpenCar ή αναζήτηση)· δεν έγινε αυτόματη κλήση.':
        'Recorded by hand by the investigator (e.g. foritotita.gr, OpenCar or a search); no automatic call was made.',
    'Αντίγραφο με κάλυψη προσωπικών αναγνωριστικών (τηλέφωνο/email/IBAN/wallet/ΑΦΜ-VAT/πινακίδα/VIN). Τα αποθηκευμένα δεδομένα δεν άλλαξαν.':
        'Copy with personal identifiers masked (phone/email/IBAN/wallet/tax ID-VAT/plate/VIN). Stored data was not changed.',
    'Κατάσταση οχήματος': 'Vehicle status', 'Ασφάλιση': 'Insurance',
    'Ασφάλιση από': 'Insurance from', 'Ασφάλιση έως': 'Insurance to',
    'Τύπος/μοντέλο': 'Type/model', 'ΚΤΕΟ': 'KTEO inspection',
    'Ημερομηνία ΚΤΕΟ': 'KTEO date', 'Επόμενο ΚΤΕΟ': 'Next KTEO',
    'Χιλιόμετρα ΚΤΕΟ': 'KTEO mileage',
})


EN.update({
    # v2.6.0 social / person
    'Επιβεβαιωμένα δημόσια προφίλ ({})': 'Confirmed public profiles ({})',
    'Πιθανά προφίλ — χειροκίνητη επιβεβαίωση ({})': 'Possible profiles — manual confirmation ({})',
    'Άγνωστο / δεν βρέθηκε ({})': 'Unknown / not found ({})',
    'Παραλλαγές username (επόμενα βήματα)': 'Username variants (next steps)',
    'Υποψήφιες παραλλαγές': 'Candidate variants',
    'Δημόσια API προφίλ (GitLab/Keybase/Hacker News/Reddit/Bluesky/Mastodon/Chess.com/Roblox)':
        'Public profile APIs (GitLab/Keybase/Hacker News/Reddit/Bluesky/Mastodon/Chess.com/Roblox)',
    'Facebook/LinkedIn/Snapchat/Threads/VK/OK.ru/Discord/Strava/Untappd/Linktree/Beacons/OnlyFans/Fansly και Bitbucket/npm/PyPI/Behance δεν ελέγχονται αυτόματα (απαιτούν σύνδεση, μπλοκάρουν/αλλοιώνουν τον αυτόματο έλεγχο ή θέλουν αριθμητικό ID) — δίνονται μόνο ως χειροκίνητοι σύνδεσμοι.':
        'Facebook/LinkedIn/Snapchat/Threads/VK/OK.ru/Discord/Strava/Untappd/Linktree/Beacons/OnlyFans/Fansly and Bitbucket/npm/PyPI/Behance are not checked automatically (they require sign-in, block/distort automated checks, or need a numeric ID) — they are provided only as manual links.',
    'Bluesky — δημόσια στοιχεία': 'Bluesky — public data',
    'Mastodon (mastodon.social) — δημόσια στοιχεία': 'Mastodon (mastodon.social) — public data',
    'Chess.com — δημόσια στοιχεία': 'Chess.com — public data',
    'Roblox — δημόσια στοιχεία': 'Roblox — public data',
    'Telegram — δημόσια προεπισκόπηση': 'Telegram — public preview',
    'Η πηγή «Bluesky API» δεν απάντησε — το αποτέλεσμα είναι άγνωστο, όχι «δεν βρέθηκε».':
        'The “Bluesky API” source did not answer — the result is unknown, not “not found”.',
    'Η πηγή «Mastodon API» δεν απάντησε — το αποτέλεσμα είναι άγνωστο, όχι «δεν βρέθηκε».':
        'The “Mastodon API” source did not answer — the result is unknown, not “not found”.',
    'Η πηγή «Chess.com API» δεν απάντησε — το αποτέλεσμα είναι άγνωστο, όχι «δεν βρέθηκε».':
        'The “Chess.com API” source did not answer — the result is unknown, not “not found”.',
    'Η πηγή «Roblox API» δεν απάντησε — το αποτέλεσμα είναι άγνωστο, όχι «δεν βρέθηκε».':
        'The “Roblox API” source did not answer — the result is unknown, not “not found”.',
    'ακόλουθοι {}': 'followers {}', 'αναρτήσεις {}': 'posts {}', 'από {}': 'since {}',
    'Πρόσωπο: {}': 'Person: {}',
    'Όνομα: {}': 'Name: {}',
    'Όνομα/επώνυμο': 'Name/surname',
    'Στένεμα αναζήτησης': 'Narrowed search',
    'Στένεμα (προαιρετικό)': 'Narrow down (optional)',
    'Πρόσθεσε πόλη/επάγγελμα: «Όνομα Επώνυμο | Πόλη | Επάγγελμα» ή στα πεδία του αποτελέσματος':
        'Add city/profession: “First Last | City | Profession” or in the result fields',
    'Δώσε όνομα ή επώνυμο (προαιρετικά «Όνομα Επώνυμο | Πόλη | Επάγγελμα»).':
        'Give a name or surname (optionally “First Last | City | Profession”).',
    'Λατινικές εκδοχές ονόματος': 'Latin name variants',
    'Πόλη (φίλτρο ερευνητή)': 'City (investigator filter)',
    'Επάγγελμα (φίλτρο ερευνητή)': 'Profession (investigator filter)',
    'Ηλικία/εύρος (φίλτρο ερευνητή)': 'Age/range (investigator filter)',
    'Υποψήφια usernames (pivots)': 'Candidate usernames (pivots)',
    'Ανάλυση ονόματος & υποψήφιοι λογαριασμοί': 'Name analysis & candidate accounts',
    'Αναζητήσεις ανά πλατφόρμα (χειροκίνητα)': 'Per-platform searches (manual)',
    'Dorks & δημόσιες αναφορές': 'Dorks & public mentions',
    'Ελληνικές πηγές': 'Greek sources',
    'Διαύγεια — αναζήτηση ονόματος': 'Diavgeia — name search',
    'ΓΕΜΗ — Δημοσιότητα (εταιρικό σκέλος, χειροκίνητα)': 'GEMI — Publicity (company side, manual)',
    'Αναζητήσεις πλατφορμών/social (σύνδεσμοι)': 'Platform/social searches (links)',
    'Transliteration ονόματος (τοπικά)': 'Name transliteration (local)',
    'Προειδοποίηση ομωνύμων: ίδιο ονοματεπώνυμο δεν σημαίνει ίδιο πρόσωπο. Κανένα αποτέλεσμα εδώ δεν ταυτοποιεί πρόσωπο χωρίς επιβεβαίωση του ερευνητή από ανεξάρτητα στοιχεία (φωτογραφία, πόλη, επάγγελμα, γνωστούς).':
        'Namesake warning: the same full name does not mean the same person. Nothing here identifies a person without investigator confirmation from independent elements (photo, city, profession, acquaintances).',
    'Μόνο δημόσιες πηγές και έτοιμοι σύνδεσμοι αναζήτησης· καμία παράκαμψη σύνδεσης/CAPTCHA, κανένα δεδομένο διαρροών, καμία αναγνώριση προσώπου από φωτογραφία.':
        'Public sources and ready search links only; no sign-in/CAPTCHA bypass, no breach data, no facial recognition from photos.',
    'Οι υποψήφιοι λογαριασμοί (usernames) είναι παραγόμενες εκδοχές ονόματος, όχι ευρήματα — έλεγξέ τους ως ξεχωριστές έρευνες username.':
        'Candidate accounts (usernames) are generated name variants, not findings — check them as separate username investigations.',
    'Δώσε ονοματεπώνυμο (προαιρετικά «Όνομα Επώνυμο | Πόλη | Επάγγελμα»).':
        'Enter a full name (optionally “First Last | City | Profession”).',
    'Έλεγχος υποψήφιων λογαριασμών': 'Check candidate accounts',
    'Τρέξε τα υποψήφια usernames και τις αναζητήσεις πλατφορμών· ομώνυμοι είναι συχνοί.':
        'Run the candidate usernames and platform searches; namesakes are common.',
    'Google — αγγελίες/δημόσιες αναρτήσεις': 'Google — listings/public posts',
    'Google — link-in-bio / social προφίλ': 'Google — link-in-bio / social profiles',
    'Το άνοιγμα WhatsApp/Telegram/Viber/Signal μπορεί να δείξει αν ο αριθμός είναι εγγεγραμμένος εκεί — η ύπαρξη λογαριασμού δεν επιβεβαιώνεται χωρίς άνοιγμα της εφαρμογής· χρησιμοποίησέ το υπεύθυνα και τεκμηριωμένα.':
        'Opening WhatsApp/Telegram/Viber/Signal may show whether the number is registered there — account existence is not confirmed without opening the app; use responsibly and documented.',
})

EN.update({
    # v2.6.1 email -> social
    'Συνδεδεμένα social (email)': 'Linked social accounts (email)',
    'συνδεδεμένα social: {}': 'linked social: {}',
    'Gravatar — username': 'Gravatar — username',
    'Gravatar — βιογραφικό': 'Gravatar — bio',
    'Gravatar — τοποθεσία (δηλωμένη)': 'Gravatar — location (declared)',
    'Gravatar — θέση εργασίας (δηλωμένη)': 'Gravatar — job title (declared)',
    'Gravatar — εταιρεία (δηλωμένη)': 'Gravatar — company (declared)',
    'Gravatar — δημόσιος σύνδεσμος': 'Gravatar — public link',
    'Συνδεδεμένο social — {}': 'Linked social — {}',
    '{} · βεβαιότητα: επιβεβαιωμένο από Gravatar': '{} · confidence: verified by Gravatar',
    '{} · βεβαιότητα: δηλωμένο, μη επαληθευμένο': '{} · confidence: declared, unverified',
    'GitHub — αναζήτηση με email': 'GitHub — search by email',
    'Άγνωστο — όριο ρυθμού GitHub API': 'Unknown — GitHub API rate limit',
    'Δεν βρέθηκε δημόσιο προφίλ με αυτό το email': 'No public profile found with this email',
    '@{} · βεβαιότητα: ισχυρή ένδειξη — το δημόσιο email του προφίλ ταυτίζεται':
        '@{} · confidence: strong indication — the profile public email matches',
    '@{} · βεβαιότητα: πιθανό — υποψήφιο από αναζήτηση, το δημόσιο email δεν ταυτίστηκε':
        '@{} · confidence: probable — search candidate, public email did not match',
    'Η πηγή «GitHub API» δεν απάντησε — το αποτέλεσμα είναι άγνωστο, όχι «δεν βρέθηκε».':
        'The “GitHub API” source did not answer — the result is unknown, not “not found”.',
    'Η πηγή «Keybase API» δεν απάντησε — το αποτέλεσμα είναι άγνωστο, όχι «δεν βρέθηκε».':
        'The “Keybase API” source did not answer — the result is unknown, not “not found”.',
    'Keybase — απόδειξη domain': 'Keybase — domain proof',
    'Δεν βρέθηκε λογαριασμός με απόδειξη για αυτό το domain':
        'No account found with a proof for this domain',
    '@{} · βεβαιότητα: πιθανό — απόδειξη ιδιοκτησίας domain, όχι του mailbox':
        '@{} · confidence: probable — domain ownership proof, not mailbox proof',
    ' · αποδείξεις: {}': ' · proofs: {}',
    'Gmail — ισοδύναμες παραλλαγές': 'Gmail — equivalent variants',
    '{} · οι τελείες και το +tag αγνοούνται από το Gmail — ίδιο mailbox, χρήσιμο για αναζητήσεις':
        '{} · dots and +tag are ignored by Gmail — same mailbox, useful for searches',
    'Έλεγχοι εγγραφής σε υπηρεσίες': 'Service registration checks',
    'Δεν εκτελούνται (Holehe-style): βασίζονται σε ροές εγγραφής/ανάκτησης κωδικού, είναι συχνά αναξιόπιστοι και μπορεί να ειδοποιήσουν τον κάτοχο. Μόνο δημόσια API και έτοιμες αναζητήσεις.':
        'Not performed (Holehe-style): they rely on registration/password-reset flows, are often unreliable, and may alert the owner. Public APIs and ready searches only.',
    'Google — αγγελίες/δημόσιες αναρτήσεις με email': 'Google — listings/public posts with email',
    'Bing — δημόσιες αναρτήσεις με email': 'Bing — public posts with email',
    'Google — τοπικό μέρος + domain χωριστά': 'Google — local part + domain separately',
    'GitHub API (αναζήτηση email)': 'GitHub API (email search)',
    'Keybase API (απόδειξη domain)': 'Keybase API (domain proof)',
})


# Sprint 8 additions (modules / scan profiles / API keys / keyed sources).
EN.update({
    "Προφίλ σάρωσης & modules": "Scan profile & modules",
    "Προφίλ σάρωσης": "Scan profile",
    "Modules που χρησιμοποιήθηκαν": "Modules used",
    "Modules που παραλείφθηκαν": "Modules skipped",
    "    Προφίλ σάρωσης:": "    Scan profile:",
    "    Modules που χρησιμοποιήθηκαν:": "    Modules used:",
    "    Modules που παραλείφθηκαν:": "    Modules skipped:",
    "Κανένα": "None",
    "Dork packs (Google/Bing/Yandex, χειροκίνητα)":
        "Dork packs (Google/Bing/Yandex, manual)",
    "Dark-web αναφορές (μόνο δημόσιο ευρετήριο)":
        "Dark-web mentions (public index only)",
    "Ahmia (δημόσιο ευρετήριο .onion)": "Ahmia (public .onion index)",
    "Μόνο σύνδεσμος αναζήτησης στο δημόσιο ευρετήριο Ahmia. Δεν γίνεται πρόσβαση σε .onion υπηρεσίες από αυτό το εργαλείο· αναφορά δεν αποδεικνύει εμπλοκή.":
        "Search link to the public Ahmia index only. This tool never accesses .onion services; a mention does not prove involvement.",
    "Ahmia — αναζήτηση αναφορών (δημόσιο ευρετήριο, χωρίς πρόσβαση .onion)":
        "Ahmia — mention search (public index, no .onion access)",
    "Παραλείφθηκε (module απενεργοποιημένο/εκτός προφίλ)":
        "Skipped (module disabled/outside profile)",
    "Παραλείφθηκε — module απενεργοποιημένο/εκτός προφίλ.":
        "Skipped — module disabled/outside profile.",
    "Απαιτείται API key (ρυθμίσεις)": "API key required (settings)",
    "Ο διαχειριστής μπορεί να ορίσει κλειδί {} στις Ρυθμίσεις πηγών. Χωρίς κλειδί η πηγή δεν ερωτήθηκε — αυτό δεν σημαίνει απουσία ευρήματος.":
        "The administrator can set a {} key in Source settings. Without a key the source was not queried — this does not mean absence of findings.",
    "Εκτεθειμένες υπηρεσίες (Shodan API)": "Exposed services (Shodan API)",
    "Φήμη (VirusTotal)": "Reputation (VirusTotal)",
    "Αναφορές κατάχρησης (AbuseIPDB)": "Abuse reports (AbuseIPDB)",
    "Υποτομείς (SecurityTrails)": "Subdomains (SecurityTrails)",
    "Passive DNS (ενδείξεις, link-only)": "Passive DNS (hints, link-only)",
    "Δημόσια passive-DNS ιστορικά": "Public passive-DNS history",
    "Μόνο σύνδεσμοι χειροκίνητου ελέγχου: δεν επαληθεύτηκε δωρεάν passive-DNS API χωρίς κλειδί από αυτό το περιβάλλον. Με κλειδί SecurityTrails οι υποτομείς έρχονται αυτόματα.":
        "Manual-check links only: no free keyless passive-DNS API was verified from this environment. With a SecurityTrails key, subdomains are fetched automatically.",
    "Robtex — passive DNS (χειροκίνητα)": "Robtex — passive DNS (manual)",
    "HackerTarget — host search (χειροκίνητα)":
        "HackerTarget — host search (manual)",
    "SecurityTrails — ιστορικό DNS (χειροκίνητα)":
        "SecurityTrails — DNS history (manual)",
    "Εκδότες πιστοποιητικών (crt.sh)": "Certificate issuers (crt.sh)",
    "Λήξη πιστοποιητικών (crt.sh)": "Certificate expiry (crt.sh)",
    "Εγγραφές CT (crt.sh)": "CT records (crt.sh)",
    "Πιστοποιητικά (crt.sh)": "Certificates (crt.sh)",
    "Υποτομείς από πιστοποιητικά": "Subdomains from certificates",
    "wildcard: {}": "wildcard: {}",
    "πρώτη: {} · τελευταία: {}": "earliest: {} · latest: {}",
    "Ανοιχτές θύρες (Shodan)": "Open ports (Shodan)",
    "Υπηρεσίες (Shodan)": "Services (Shodan)",
    "Γνωστά CVE (Shodan)": "Known CVEs (Shodan)",
    "Hostnames (Shodan)": "Hostnames (Shodan)",
    "Οργάνωση/ISP (Shodan)": "Organisation/ISP (Shodan)",
    "Τελευταία σάρωση Shodan": "Last Shodan scan",
    "Υποτομείς (Shodan)": "Subdomains (Shodan)",
    "DNS εγγραφές (Shodan)": "DNS records (Shodan)",
    "Shodan: κανένα δεδομένο για τον στόχο (404) — δεν αποδεικνύει απουσία υπηρεσιών.":
        "Shodan: no data for the target (404) — does not prove absence of services.",
    "Shodan: άγνωστο — όριο ρυθμού (429). Περίμενε και ξαναδοκίμασε· δεν σημαίνει «δεν βρέθηκε».":
        "Shodan: unknown — rate limit (429). Wait and retry; does not mean “not found”.",
    "Shodan: άγνωστο — το API key απορρίφθηκε ({}). Έλεγξε το κλειδί στις ρυθμίσεις.":
        "Shodan: unknown — the API key was rejected ({}). Check the key in settings.",
    "Shodan: άγνωστο — η πηγή δεν απάντησε ({}).":
        "Shodan: unknown — the source did not answer ({}).",
    "Shodan: άγνωστο — σφάλμα δικτύου/timeout.":
        "Shodan: unknown — network error/timeout.",
    "VirusTotal: κανένα δεδομένο για τον στόχο (404).":
        "VirusTotal: no data for the target (404).",
    "VirusTotal: άγνωστο — όριο ρυθμού (429). Περίμενε και ξαναδοκίμασε· δεν σημαίνει «καθαρό».":
        "VirusTotal: unknown — rate limit (429). Wait and retry; does not mean “clean”.",
    "VirusTotal: άγνωστο — το API key απορρίφθηκε ({}).":
        "VirusTotal: unknown — the API key was rejected ({}).",
    "VirusTotal: άγνωστο — η πηγή δεν απάντησε ({}).":
        "VirusTotal: unknown — the source did not answer ({}).",
    "VirusTotal: άγνωστο — σφάλμα δικτύου/timeout.":
        "VirusTotal: unknown — network error/timeout.",
    "Ανιχνεύσεις VirusTotal": "VirusTotal detections",
    "κακόβουλο: {} · ύποπτο: {} · αβλαβές: {} · μη ανιχνευμένο: {}":
        "malicious: {} · suspicious: {} · harmless: {} · undetected: {}",
    "Φήμη VirusTotal": "VirusTotal reputation",
    "Κατηγορίες VirusTotal": "VirusTotal categories",
    "Τελευταία ανάλυση VirusTotal": "Last VirusTotal analysis",
    "HIBP: το email δεν εμφανίζεται σε γνωστές διαρροές της βάσης.":
        "HIBP: the email does not appear in known breaches in the database.",
    "HIBP: άγνωστο — όριο ρυθμού (429). Περίμενε και ξαναδοκίμασε.":
        "HIBP: unknown — rate limit (429). Wait and retry.",
    "HIBP: άγνωστο — το API key απορρίφθηκε ({}).":
        "HIBP: unknown — the API key was rejected ({}).",
    "HIBP: άγνωστο — η πηγή δεν απάντησε ({}).":
        "HIBP: unknown — the source did not answer ({}).",
    "HIBP: άγνωστο — σφάλμα δικτύου/timeout.":
        "HIBP: unknown — network error/timeout.",
    "Διαρροές (HIBP)": "Breaches (HIBP)",
    "{} διαρροή/ές — μόνο ονόματα/ημερομηνίες, ποτέ κωδικοί":
        "{} breach(es) — names/dates only, never passwords",
    "Διαρροή": "Breach",
    "AbuseIPDB: άγνωστο — όριο ρυθμού (429). Περίμενε και ξαναδοκίμασε.":
        "AbuseIPDB: unknown — rate limit (429). Wait and retry.",
    "AbuseIPDB: άγνωστο — το API key απορρίφθηκε ({}).":
        "AbuseIPDB: unknown — the API key was rejected ({}).",
    "AbuseIPDB: άγνωστο — η πηγή δεν απάντησε ({}).":
        "AbuseIPDB: unknown — the source did not answer ({}).",
    "AbuseIPDB: άγνωστο — σφάλμα δικτύου/timeout.":
        "AbuseIPDB: unknown — network error/timeout.",
    "Abuse confidence (AbuseIPDB)": "Abuse confidence (AbuseIPDB)",
    "Αναφορές κατάχρησης": "Abuse reports",
    "Τελευταία αναφορά": "Last report",
    "ISP/χώρα (AbuseIPDB)": "ISP/country (AbuseIPDB)",
    "SecurityTrails: άγνωστο — όριο ρυθμού (429). Περίμενε και ξαναδοκίμασε.":
        "SecurityTrails: unknown — rate limit (429). Wait and retry.",
    "SecurityTrails: άγνωστο — το API key απορρίφθηκε ({}).":
        "SecurityTrails: unknown — the API key was rejected ({}).",
    "SecurityTrails: άγνωστο — η πηγή δεν απάντησε ({}).":
        "SecurityTrails: unknown — the source did not answer ({}).",
    "SecurityTrails: άγνωστο — σφάλμα δικτύου/timeout.":
        "SecurityTrails: unknown — network error/timeout.",
    "Το module δεν βρέθηκε.": "Module not found.",
    "Ο πάροχος δεν βρέθηκε.": "Provider not found.",
    "Δεν έχει οριστεί API key για αυτόν τον πάροχο.":
        "No API key is configured for this provider.",
    "Το API key φαίνεται έγκυρο (ο πάροχος απάντησε).":
        "The API key looks valid (the provider answered).",
    "Όριο ρυθμού παρόχου (429) — δοκίμασε αργότερα· το κλειδί δεν απορρίφθηκε ρητά.":
        "Provider rate limit (429) — try later; the key was not explicitly rejected.",
    "Το API key απορρίφθηκε από τον πάροχο ({}).":
        "The API key was rejected by the provider ({}).",
    "Άγνωστο — ο πάροχος απάντησε {}.": "Unknown — the provider answered {}.",
    "Άγνωστο — σφάλμα δικτύου/timeout κατά τη δοκιμή.":
        "Unknown — network error/timeout during the test.",
    "Η καταγραφή URL παραλείφθηκε: ": "URL capture skipped: ",
    "παθητικό προφίλ (καμία απευθείας επαφή με τον στόχο)":
        "passive profile (no direct contact with the target)",
    "module απενεργοποιημένο από διαχειριστή":
        "module disabled by administrator",
    "Ετυμηγορίες urlscan": "urlscan verdicts",
    "κακόβουλο: {} · βαθμός: {}": "malicious: {} · score: {}",
    "Servers urlscan": "urlscan servers",
    "urlscan: άγνωστο — όριο ρυθμού (429). Περίμενε και ξαναδοκίμασε.":
        "urlscan: unknown — rate limit (429). Wait and retry.",
    "urlscan: άγνωστο — η πηγή δεν απάντησε.":
        "urlscan: unknown — the source did not answer.",
    "Πρόσφατες δημόσιες σαρώσεις urlscan: {}":
        "Recent public urlscan scans: {}",
    "Δεν βρέθηκε δημόσια σάρωση urlscan για αυτόν τον στόχο.":
        "No public urlscan scan found for this target.",
    "Για κάθε έρευνα καταγράφονται το προφίλ σάρωσης (γρήγορο/πλήρες/παθητικό) και τα modules που χρησιμοποιήθηκαν ή παραλείφθηκαν και γιατί (απενεργοποιημένα από διαχειριστή, εκτός προφίλ ή χωρίς API key). Τα API keys δεν περιλαμβάνονται ποτέ σε αναφορές.":
        "For each investigation the scan profile (fast/full/passive) and the modules used or skipped and why (disabled by administrator, outside profile, or no API key) are recorded. API keys are never included in reports.",
})



EN.update({
    "Απαιτείται API key (ρυθμίσεις διαχειριστή) — χωρίς αυτό η πηγή μένει σύνδεσμος χειροκίνητου ελέγχου":
        "API key required (administrator settings) — without it the source remains a manual-check link",
    "Άγνωστο — όριο ρυθμού παρόχου (HTTP 429)· περίμενε και ξαναδοκίμασε αργότερα (backoff), δεν είναι «δεν βρέθηκε»":
        "Unknown — provider rate limit (HTTP 429); wait and retry later (backoff), this is not “not found”",
    "Crypto bonus πηγές (με API key)": "Crypto bonus sources (API key)",
    "Zerion — σύνολο portfolio (USD)": "Zerion — portfolio total (USD)",
    "Zerion — tokens/positions": "Zerion — tokens/positions",
    "Zerion — portfolio": "Zerion — portfolio",
    "⚠️ Zerion — πιθανά spam/trash tokens": "⚠️ Zerion — possible spam/trash tokens",
    "Alchemy — σύνολο tokens (USD)": "Alchemy — tokens total (USD)",
    "Alchemy — token balances": "Alchemy — token balances",
    "Alchemy — tokens": "Alchemy — tokens",
    "Alchemy — μερική απάντηση": "Alchemy — partial response",
    "⚠️ Alchemy — tokens χωρίς metadata/τιμή (πιθανό spam/μη επαληθευμένο)": "⚠️ Alchemy — tokens without metadata/price (possible spam/unverified)",
    "Etherscan — πρόσφατες συναλλαγές Ethereum": "Etherscan — recent Ethereum transactions",
    "Etherscan — συναλλαγές Ethereum": "Etherscan — Ethereum transactions",
    "εκτίμηση Zerion": "Zerion estimate",
    "εκτίμηση Alchemy": "Alchemy estimate",
    "spam/trash εκτός συνόλου": "spam/trash excluded from total",
    "wallet ≠ ταυτότητα": "wallet ≠ identity",
    "tokens με τιμή USD": "tokens with USD price",
    "σημασμένα trash από τη Zerion· μην αλληλεπιδράς με άγνωστα tokens/airdrops.": "flagged trash by Zerion; do not interact with unknown tokens/airdrops.",
    "χωρίς metadata/τιμή από την Alchemy· μην αλληλεπιδράς με άγνωστα tokens/airdrops.": "no metadata/price from Alchemy; do not interact with unknown tokens/airdrops.",
    "token χωρίς metadata": "token without metadata",
    "άγνωστο token": "unknown token",
    "τιμή USD άγνωστη": "USD price unknown",
    "εξερχόμενη": "outgoing",
    "εισερχόμενη": "incoming",
    "αποτυχημένη": "failed",
    "χρόνος άγνωστος": "time unknown",
    "Ethereum μόνο· free πλάνο επιλεγμένες chains, χωρίς PRO token list": "Ethereum only; free plan selected chains, no PRO token list",
    "Δεν αναφέρθηκαν positions από τη Zerion για αυτή τη διεύθυνση (όχι απόδειξη ότι δεν υπάρχουν περιουσιακά στοιχεία αλλού).": "Zerion reported no positions for this address (not proof that no assets exist elsewhere).",
    "Δεν αναφέρθηκαν token balances από την Alchemy στις ελεγχθείσες chains (Ethereum/Base/Arbitrum/Optimism/Polygon)· όχι απόδειξη ότι δεν υπάρχουν αλλού.": "Alchemy reported no token balances on the checked chains (Ethereum/Base/Arbitrum/Optimism/Polygon); not proof that none exist elsewhere.",
    "Δεν αναφέρθηκαν συναλλαγές Ethereum από την Etherscan για αυτή τη διεύθυνση (άλλες chains δεν ελέγχθηκαν εδώ).": "Etherscan reported no Ethereum transactions for this address (other chains were not checked here).",
    "Δεν αναφέρθηκαν συναλλαγές Ethereum από την Etherscan για αυτή τη διεύθυνση.": "Etherscan reported no Ethereum transactions for this address.",
    "Crypto bonus πηγές (Zerion/Alchemy/Etherscan): η διεύθυνση wallet στάλθηκε στον πάροχο επειδή ο διαχειριστής έχει ρυθμίσει API key και το module είναι ενεργό. Τιμές USD = εκτιμήσεις παρόχου τη στιγμή του ελέγχου, όχι εγγυημένη αξία εκτέλεσης· wallet ≠ ταυτότητα· spam σήμανση = ένδειξη παρόχου, όχι απόδειξη.": "Crypto bonus sources (Zerion/Alchemy/Etherscan): the wallet address was sent to the provider because the administrator configured an API key and the module is enabled. USD prices are provider estimates at check time, not guaranteed execution value; wallet ≠ identity; spam labelling is a provider hint, not proof.",
    "AbstractAPI — εγκυρότητα": "AbstractAPI — validity",
    "AbstractAPI — πάροχος (όπως αναφέρεται)": "AbstractAPI — carrier (as reported)",
    "AbstractAPI — τύπος γραμμής": "AbstractAPI — line type",
    "AbstractAPI — χώρα": "AbstractAPI — country",
    "AbstractAPI — τοποθεσία (ένδειξη)": "AbstractAPI — location (hint)",
    "AbstractAPI — κατάσταση γραμμής (ένδειξη)": "AbstractAPI — line status (hint)",
    "AbstractAPI — ελάχιστη ηλικία αριθμού (ένδειξη)": "AbstractAPI — minimum number age (hint)",
    "AbstractAPI — επίπεδο risk (ένδειξη)": "AbstractAPI — risk level (hint)",
    "AbstractAPI — disposable/προσωρινός (ένδειξη)": "AbstractAPI — disposable/temporary (hint)",
    "AbstractAPI — abuse/spam (ένδειξη)": "AbstractAPI — abuse/spam (hint)",
    "Έγκυρος σύμφωνα με την πηγή ({})": "Valid according to the source ({})",
    "Μη έγκυρος σύμφωνα με την πηγή ({})": "Invalid according to the source ({})",
    "Άγνωστο — το API key απορρίφθηκε (HTTP 401) από το {}. Πιθανότατα είναι κλειδί του άλλου προϊόντος ({}): κάθε προϊόν AbstractAPI έχει ξεχωριστό κλειδί. Πήγαινε Ρυθμίσεις → Modules & API keys → AbstractAPI → «Δοκιμή κλειδιού» για αυτόματη αναγνώριση προϊόντος, ή πάρε το σωστό κλειδί από τη σελίδα {} στο AbstractAPI dashboard. Δεν είναι «δεν βρέθηκε».": "Unknown — the API key was rejected (HTTP 401) by {}. It is probably a key for the other product ({}): every AbstractAPI product has a separate key. Go to Settings → Modules & API keys → AbstractAPI → “Test key” for auto-detection, or get the right key from the {} page in the AbstractAPI dashboard. This is not “not found”.",
    "Το API key έγινε δεκτό — προϊόν: {}. Αυτό το προϊόν θα χρησιμοποιείται στις έρευνες.": "The API key was accepted — product: {}. This product will be used in investigations.",
    "Το API key απορρίφθηκε (HTTP 401) και από τα δύο προϊόντα AbstractAPI (Phone Intelligence και Phone Validation). Κάθε προϊόν έχει ξεχωριστό κλειδί: έλεγξε στο AbstractAPI dashboard ότι αντιγράφεις το κλειδί από τη σελίδα Phone Intelligence (κύριο) ή Phone Validation, χωρίς κενά.": "The API key was rejected (HTTP 401) by both AbstractAPI products (Phone Intelligence and Phone Validation). Each product has a separate key: check in the AbstractAPI dashboard that you copied the key from the Phone Intelligence (main) or Phone Validation page, with no spaces.",
    "Άγνωστο — το API key απορρίφθηκε (HTTP {})· έλεγξε το κλειδί στις ρυθμίσεις":
        "Unknown — the API key was rejected (HTTP {}); check the key in settings",
    "Άγνωστο — η πηγή δεν απάντησε (HTTP {})":
        "Unknown — the source did not answer (HTTP {})",
    "Άγνωστο — η πηγή δεν απάντησε (δίκτυο/timeout)":
        "Unknown — the source did not answer (network/timeout)",
    "Shodan — ανοικτές θύρες": "Shodan — open ports",
    "Shodan — hostnames": "Shodan — hostnames",
    "Shodan — οργανισμός/ISP": "Shodan — organisation/ISP",
    "Shodan — λειτουργικό (ένδειξη)": "Shodan — operating system (indication)",
    "Shodan — υπηρεσίες (banners)": "Shodan — services (banners)",
    "Shodan — γνωστά CVEs": "Shodan — known CVEs",
    "Shodan — τελευταία ενημέρωση": "Shodan — last update",
    "Shodan — υποτομείς (DNS)": "Shodan — subdomains (DNS)",
    "Shodan — DNS εγγραφές": "Shodan — DNS records",
    "Δεν υπάρχουν δεδομένα Shodan για αυτόν τον στόχο":
        "No Shodan data for this target",
    "VirusTotal — ανάλυση μηχανών": "VirusTotal — engine analysis",
    "VirusTotal — όνομα αρχείου": "VirusTotal — file name",
    "VirusTotal — τύπος": "VirusTotal — type",
    "VirusTotal — κατηγορίες": "VirusTotal — categories",
    "VirusTotal — τελευταία ανάλυση": "VirusTotal — last analysis",
    "Δεν υπάρχουν στοιχεία ανάλυσης": "No analysis data",
    "Δεν βρέθηκε στο VirusTotal (καμία καταγραφή)":
        "Not found in VirusTotal (no record)",
    "Ημερομηνία παραβίασης: {}": "Breach date: {}",
    "Δεν βρέθηκε σε γνωστές παραβιάσεις": "Not found in known breaches",
    "AbuseIPDB — πλήθος αναφορών": "AbuseIPDB — report count",
    "AbuseIPDB — τελευταία αναφορά": "AbuseIPDB — last report",
    "AbuseIPDB — τύπος χρήσης": "AbuseIPDB — usage type",
    "Δεν υπάρχουν αναφορές για αυτή την IP": "No reports for this IP",
    "SecurityTrails — υποτομείς ({})": "SecurityTrails — subdomains ({})",
    "Δεν βρέθηκαν δεδομένα για αυτό το domain":
        "No data found for this domain",
})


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


# The UI text is written in Greek; English comes from the EN dictionary.
# Entries with {} are templates matched by regular expression.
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


# v2.18.0 dark-web mentions section.
EN.update({
    '🧅 Dark Web — αναφορές μόνο': '🧅 Dark Web — mentions only',
    '⚠️ Dark Web — αναφορές μόνο: το εργαλείο ΔΕΝ ανοίγει .onion, ΔΕΝ κατεβάζει αρχεία/credentials και ΔΕΝ συνδέεται μέσω Tor. Εμφανίζονται μόνο μεταδεδομένα/αναφορές από clearnet ευρετήρια και χειροκίνητοι σύνδεσμοι. Τυχόν επίσκεψη γίνεται μόνο με Tor Browser σε απομονωμένο περιβάλλον, με νομική βάση και διαδικασίες της υπηρεσίας. Αναφορά = πιθανή/ανεπιβεβαίωτη ένδειξη, ποτέ απόδειξη ταυτότητας ή εμπλοκής.': '⚠️ Dark Web — mentions only: this tool does NOT open .onion services, does NOT download files/credentials and does NOT connect via Tor. Only metadata/mentions from clearnet indexes and manual links are shown. Any visit must use Tor Browser in an isolated environment, with a legal basis and agency procedures. A mention is a possible/unverified indicator, never proof of identity or involvement.',
    'Χειροκίνητοι έλεγχοι αναφορών': 'Manual mention checks',
    'Ahmia/Intelligence X/ransomware.live μόνο με κλικ ερευνητή (χωρίς API/scraping κατά τους όρους τους)· το ερώτημα φεύγει τότε σε τρίτο. Ισχυρισμοί ransomware = ανεπιβεβαίωτοι.': 'Ahmia/Intelligence X/ransomware.live only on investigator click (no API/scraping per their terms); the query then leaves to a third party. Ransomware claims are unverified.',
    'Hudson Rock Cavalier (community, μεταδεδομένα)': 'Hudson Rock Cavalier (community, metadata)',
    'Ο στόχος της έρευνας (email, username ή domain) στάλθηκε ως παράμετρος αιτήματος στην Hudson Rock Cavalier — τρίτο μέρος εκτός της εφαρμογής — για έλεγχο μεταδεδομένων infostealer. Η Hudson Rock βλέπει επίσης τη διεύθυνση IP του διακομιστή (ή του proxy) και το αναγνωριστικό της εφαρμογής· δεν στέλνονται στοιχεία υπόθεσης ή ερευνητή. Ισχύει και στο προφίλ «Μόνο χωρίς επαφή με τον στόχο» (παραλείπεται μόνο στο «Γρήγορο» ή αν ο διαχειριστής απενεργοποιήσει το module). Επανάληψη εντός 30 λεπτών μπορεί να χρησιμοποιήσει τοπική cache αντί για νέο αίτημα.': "The investigation target (email, username or domain) was sent as a request parameter to Hudson Rock Cavalier — a third party outside the application — to check infostealer metadata. Hudson Rock also sees the server's IP address (or the proxy's) and the application identifier; no case or investigator details are sent. This also applies to the “No contact with the target” profile (it is skipped only in the “Fast” profile or when the administrator disables the module). A repeat within 30 minutes may use the local cache instead of a new request.",
    'Ahmia/Intelligence X/ransomware.live (χειροκίνητοι σύνδεσμοι)': 'Ahmia/Intelligence X/ransomware.live (manual links)',
    'Άγνωστο — η πηγή δεν έδωσε μετρήσιμο αποτέλεσμα (όχι «δεν βρέθηκε»).': "Unknown — the source gave no measurable result (not 'not found').",
    'Καμία αναφορά στο ευρετήριο infostealer logs κατά τον έλεγχο (δεν αποδεικνύει απουσία έκθεσης).': 'No mention in the infostealer-log index at check time (does not prove absence of exposure).',
    'Οικογένειες stealer (Hudson Rock)': 'Stealer families (Hudson Rock)',
    'Ημερομηνίες παραβίασης (Hudson Rock)': 'Compromise dates (Hudson Rock)',
    'Infostealer αναφορά (Hudson Rock)': 'Infostealer mention (Hudson Rock)',
    'Hosts σύνδεσης από logs (Hudson Rock)': 'Login hosts from logs (Hudson Rock)',
    'Άγνωστο — η πηγή δεν απάντησε (δίκτυο/timeout/όριο). Όχι «δεν βρέθηκε».': "Unknown — the source did not answer (network/timeout/limit). Not 'not found'.",
    'Άγνωστο — η Hudson Rock δεν απάντησε (δίκτυο/timeout/όριο). Όχι «δεν βρέθηκε».': "Unknown — Hudson Rock did not answer (network/timeout/limit). Not 'not found'.",
    'Άγνωστο — η Hudson Rock δεν απάντησε (HTTP {}). Όχι «δεν βρέθηκε».': "Unknown — Hudson Rock did not answer (HTTP {}). Not 'not found'.",
    'Τοπική ανάλυση .onion (offline, χωρίς σύνδεση)': 'Local .onion analysis (offline, no connection)',
    'Διεύθυνση .onion': '.onion address',
    'Έλεγχος μορφής v3': 'v3 format check',
    'Τι σημαίνει': 'What it means',
    'Έγκυρη v3 (56 χαρακτήρες, checksum OK)': 'Valid v3 (56 chars, checksum OK)',
    'Το checksum πιάνει τυπογραφικά λάθη· δεν αποδεικνύει νομιμότητα, ιδιοκτησία ή ότι η υπηρεσία είναι online.': 'The checksum catches typos; it does not prove legality, ownership, or that the service is online.',
    'Έγκυρη μορφή διεύθυνσης Tor onion v3 (offline έλεγχος checksum/version). Δεν έγινε καμία σύνδεση.': 'Valid Tor onion v3 address format (offline checksum/version check). No connection was made.',
    'Παλιά διεύθυνση Tor onion v2 (16 χαρακτήρες, deprecated/μη λειτουργική). Δεν έγινε καμία σύνδεση.': 'Legacy Tor onion v2 address (16 chars, deprecated/non-functional). No connection was made.',
    'Μη έγκυρη μορφή διεύθυνσης .onion v3 (offline έλεγχος). Δεν έγινε καμία σύνδεση.': 'Invalid .onion v3 address format (offline check). No connection was made.',
    'Καμία σύνδεση σε .onion από αυτό το εργαλείο. Τυχόν επίσκεψη μόνο με Tor Browser σε απομονωμένο περιβάλλον, με νομική βάση.': 'No .onion connection from this tool. Any visit only with Tor Browser in an isolated environment, with a legal basis.',
    'Τοπικά (offline Tor v3 checksum)': 'Local (offline Tor v3 checksum)',
    'Πιθανή αναφορά σε infostealer logs — ': 'Possible infostealer-log mention — ',
    'αναφορές: ': 'mentions: ',
    'εργαζόμενοι: ': 'employees: ',
    'χρήστες: ': 'users: ',
    'τρίτοι: ': 'third parties: ',
    '. Μεταδεδομένα μόνο· κανένα credential δεν ανακτήθηκε/αποθηκεύτηκε.': '. Metadata only; no credential was retrieved/stored.',
    'εταιρικές υπηρεσίες: ': 'corporate services: ',
    'προσωπικές υπηρεσίες: ': 'personal services: ',
})

# Catalogue as it was before FIX-01; see _legacy_forms().
_PRE_FIX01_KEYS = frozenset(EN)

# FIX-01 (EPE stabilization): complete English catalogue for strings that
# previously leaked Greek in English mode (lookups, API/backend messages,
# DEMO samples, exports, activity). Greek stays the canonical source.
EN.update({
    'Δεν αναγνωρίστηκε έγκυρος τηλεφωνικός αριθμός. Δώσε τον με κωδικό χώρας, π.χ. +1 202-555-0123.': 'No valid phone number was recognised. Enter it with the country code, e.g. +1 202-555-0123.',
    'Συνθετικός αριθμός DEMO (ΗΠΑ)': 'Synthetic DEMO number (USA)',
    '555-01xx είναι δεσμευμένο πλασματικό εύρος ΗΠΑ για παραδείγματα/DEMO· έγκυρη μορφή και χώρα ΗΠΑ, χωρίς συνδρομητή ή πάροχο.': '555-01xx is a reserved fictional US range for examples/DEMO; valid format and US country, with no subscriber or carrier.',
    'Πιθανός πλασματικός/μη εκχωρημένος αριθμός': 'Possibly fictional/unassigned number',
    'Η μορφή μπορεί να είναι έγκυρη, αλλά τα επαναλαμβανόμενα/μηδενικά ψηφία δείχνουν πιθανό DEMO ή μη εκχωρημένο αριθμό· η εγκυρότητα μορφής δεν αποδεικνύει συνδρομητή.': 'The format may be valid, but repeated/zero digits suggest a possible DEMO or unassigned number; format validity does not prove a subscriber.',
    'Ελλάδα (Greece)': 'Greece',
    'ΗΠΑ (USA)': 'USA',
    'Ηνωμένο Βασίλειο (UK)': 'United Kingdom',
    '{} ποιος κάλεσε OR spam OR απάτη': '{} who called OR spam OR scam',
    'Σύγκριση παρόχου (τοπικά)': 'Carrier comparison (local)',
    '{} — σύγκριση με αρχική εκχώρηση': '{} — comparison with original allocation',
    'Ο πάροχος όπως αναφέρεται ({}) διαφέρει από την αρχική εκχώρηση προθέματος ({}) — πιθανή φορητότητα ή σφάλμα/παλιά καταχώριση τρίτης πηγής, όχι βεβαιότητα. Επιβεβαίωση τρέχοντος παρόχου μόνο μέσω foritotita.gr.': 'The carrier as reported ({}) differs from the original prefix allocation ({}) — possible number portability or an error/outdated entry in a third-party source, not certain. Confirm the current carrier only via foritotita.gr.',
    'Συμφωνεί με την αρχική εκχώρηση προθέματος — αυτό δεν αποδεικνύει τον τρέχοντα πάροχο· για Ελλάδα επιβεβαίωση μέσω foritotita.gr.': 'Consistent with the original prefix allocation — this does not prove the current carrier; for Greece confirm via foritotita.gr.',
    'Επικύρωση τηλεφώνου ({}, με API key)': 'Phone validation ({}, with API key)',
    'Ο αριθμός στάλθηκε σε τρίτο πάροχο επικύρωσης τηλεφώνου ({}) επειδή ο διαχειριστής ρύθμισε API key και το module είναι ενεργό. Ο πάροχος που αναφέρεται δεν εγγυάται τρέχοντα/φορητότητα· για ελληνικούς αριθμούς επιβεβαίωση μόνο μέσω foritotita.gr. Για ευαίσθητες υποθέσεις ο admin απενεργοποιεί το module.': 'The number was sent to a third-party phone validation provider ({}) because the administrator configured an API key and the module is enabled. The reported carrier does not guarantee current/ported status; for Greek numbers confirm only via foritotita.gr. For sensitive cases the admin disables the module.',
    'Discord (χειροκίνητος έλεγχος — θέλει αριθμητικό ID, όχι username)': 'Discord (manual check — needs a numeric ID, not a username)',
    'Strava (χειροκίνητος έλεγχος — αναζήτηση αθλητή)': 'Strava (manual check — athlete search)',
    'Άγνωστο (λείπει username)': 'Unknown (username missing)',
    'Δεν βρέθηκε δημόσιος χρήστης': 'No public user found',
    'Άγνωστο (μη αναμενόμενη απάντηση Hacker News API)': 'Unknown (unexpected Hacker News API response)',
    'Άγνωστο (ανακατεύθυνση σε αρχική/σύνδεση)': 'Unknown (redirected to home/sign-in page)',
    'Πλατφόρμες που απαντούν 200 ακόμη και για ανύπαρκτα προφίλ (Reddit, X, Instagram, TikTok, YouTube, Twitch, Pinterest, Medium, Steam, Spotify, SoundCloud, Flickr, Gravatar, About.me) ελέγχονται μόνο χειροκίνητα — κανένα αυτόματο «πιθανό» εύρημα.': 'Platforms that answer 200 even for non-existent profiles (Reddit, X, Instagram, TikTok, YouTube, Twitch, Pinterest, Medium, Steam, Spotify, SoundCloud, Flickr, Gravatar, About.me) are checked manually only — no automatic "probable" finding.',
    'Reddit/X/Instagram/TikTok/YouTube/Twitch/Pinterest/Medium/Steam/Spotify/SoundCloud/Flickr/Gravatar/About.me και Facebook/LinkedIn/Snapchat/Threads/VK/OK.ru/Discord/Strava/Untappd/Linktree/Beacons/OnlyFans/Fansly και Bitbucket/npm/PyPI/Behance δεν ελέγχονται αυτόματα (απαιτούν σύνδεση, μπλοκάρουν/αλλοιώνουν τον αυτόματο έλεγχο ή θέλουν αριθμητικό ID) — δίνονται μόνο ως χειροκίνητοι σύνδεσμοι.': 'Reddit/X/Instagram/TikTok/YouTube/Twitch/Pinterest/Medium/Steam/Spotify/SoundCloud/Flickr/Gravatar/About.me and Facebook/LinkedIn/Snapchat/Threads/VK/OK.ru/Discord/Strava/Untappd/Linktree/Beacons/OnlyFans/Fansly and Bitbucket/npm/PyPI/Behance are not checked automatically (they require sign-in, block/distort automated checks, or need a numeric ID) — they are provided only as manual links.',
    'Αυτόματοι έλεγχοι πλατφορμών': 'Automatic platform checks',
    'δηλωμένος ιστότοπος στο επιβεβαιωμένο GitHub προφίλ': 'website declared in the confirmed GitHub profile',
    'Δημόσια API προφίλ (GitLab/Keybase/Hacker News/Mastodon/Chess.com)': 'Public profile APIs (GitLab/Keybase/Hacker News/Mastodon/Chess.com)',
    'υποψήφια παραλλαγή username — πιθανό, όχι ίδιο πρόσωπο': 'candidate username variant — probable; not evidence of the same person',
    'Έλεγχος πλατφορμών παραλείφθηκε (προφίλ/module) — χειροκίνητοι σύνδεσμοι': 'Platform check skipped (profile/module) — manual links',
    '{}/{} πλατφόρμες': '{}/{} platforms',
    '{}/{} πλατφόρμες; {}': '{}/{} platforms; {}',
    'Χειροκίνητοι έλεγχοι πλατφορμών': 'Manual platform checks',
    'soft-200/sign-in/CAPTCHA πλατφόρμες, μόνο σύνδεσμοι': 'soft-200/sign-in/CAPTCHA platforms, links only',
    '{} · {} · MX: {} · συνδεδεμένα social: {}': '{} · {} · MX: {} · linked social: {}',
    ' · συνδεδεμένα social: {}': ' · linked social: {}',
    'Τοπική ανάλυση email': 'Local email analysis',
    'μορφή/πάροχος/role-based χωρίς δίκτυο': 'format/provider/role-based, no network',
    'Αναζητήσεις email (χειροκίνητα)': 'Email searches (manual)',
    'έτοιμοι σύνδεσμοι αναζήτησης': 'ready-made search links',
    'Άγνωστο — μη αναμενόμενη απάντηση crt.sh': 'Unknown — unexpected crt.sh response',
    'DNS ονόματα από πιστοποιητικά ({})': 'DNS names from certificates ({})',
    'Wildcard DNS ονόματα ({})': 'Wildcard DNS names ({})',
    'Email σε πιστοποιητικά (SAN) ({})': 'Emails in certificates (SAN) ({})',
    'Άλλα SAN (όχι DNS ονόματα) ({})': 'Other SANs (not DNS names) ({})',
    'Common names πιστοποιητικών': 'Certificate common names',
    'Εκδότες πιστοποιητικών (CA)': 'Certificate issuers (CA)',
    'Ισχύς πιστοποιητικών': 'Certificate validity',
    'έναρξη από: {} · πλησιέστερη λήξη: {} · απώτερη λήξη: {}': 'valid from: {} · nearest expiry: {} · furthest expiry: {}',
    'Αναφορές πιστοποιητικών (crt.sh ID / serial)': 'Certificate references (crt.sh ID / serial)',
    'Πλήθος εγγραφών CT': 'CT record count',
    '{} εγγραφές · {} πιστοποιητικά · {} DNS ονόματα · {} email SAN': '{} records · {} certificates · {} DNS names · {} email SANs',
    'Καμία — null MX / χωρίς υπηρεσία email': 'None — null MX / no email service',
    'Δεν βρέθηκε καταχώρηση RDAP για το domain.': 'No RDAP record was found for the domain.',
    'Αρχική σελίδα': 'Home page',
    'Αρχική σελίδα/headers': 'Home page/headers',
    'Ενδείξεις τεχνολογίας': 'Technology indicators',
    'Ζωντανή λήψη URL': 'Live URL fetch',
    'SecurityTrails API (επί πληρωμή, προαιρετικό)': 'SecurityTrails API (paid, optional)',
    'SecurityTrails / passive DNS (επί πληρωμή, προαιρετικό)': 'SecurityTrails / passive DNS (paid, optional)',
    'Φήμη & passive DNS (AlienVault OTX)': 'Reputation & passive DNS (AlienVault OTX)',
    'Φήμη (AlienVault OTX)': 'Reputation (AlienVault OTX)',
    'Φήμη (Pulsedive)': 'Reputation (Pulsedive)',
    'Passive DNS (σύνδεσμοι, link-only)': 'Passive DNS (links, link-only)',
    'Με δωρεάν κλειδί AlienVault OTX βλέπεις passive DNS παραπάνω· αλλιώς έλεγξε χειροκίνητα από τους συνδέσμους (ιστορικό A/NS/MX εγγραφών)': 'With a free AlienVault OTX key you see passive DNS above; otherwise check manually from the links (A/NS/MX record history)',
    'link-only ιστορικό DNS': 'link-only DNS history',
    'RIPEstat (μέρος)': 'RIPEstat (part)',
    'επαφή abuse': 'abuse contact',
    'δημόσια διεύθυνση (IANA)': 'public address (IANA)',
    'χειροκίνητος έλεγχος σε τρίτες υπηρεσίες': 'manual check on third-party services',
    'Ανάλυση δομής URL': 'URL structure analysis',
    'σχήμα/host/path/query χωρίς επίσκεψη': 'scheme/host/path/query, no visit',
    'χειροκίνητη καταγραφή/επαλήθευση από ερευνητή': 'manual capture/verification by the investigator',
    'Wayback Machine (CDX τελευταία καταγραφή)': 'Wayback Machine (CDX latest capture)',
    'urlscan.io — verdicts (με API key)': 'urlscan.io — verdicts (with API key)',
    'urlscan.io — servers (με API key)': 'urlscan.io — servers (with API key)',
    'Κανένα malicious verdict στα πρόσφατα αποτελέσματα': 'No malicious verdict in the recent results',
    'Κατάσταση λογαριασμού': 'Account status',
    'Δεν βρέθηκε ενεργοποιημένος λογαριασμός TRON (πιθανό νέο/κενό wallet) — έλεγξε Tronscan': 'No activated TRON account found (probably a new/empty wallet) — check Tronscan',
    '{} (μικρότερη μονάδα token — δεκαδικά ανά token στο Tronscan)': '{} (smallest token unit — decimals per token on Tronscan)',
    'Δεν υπάρχει checksum στη Solana — επαλήθευσε χαρακτήρα-χαρακτήρα': 'Solana has no checksum — verify character by character',
    'On-chain πηγή {}': 'On-chain source {}',
    'On-chain πηγή BTC': 'On-chain source BTC',
    'Παραλείφθηκε (module απενεργοποιημένο/εκτός προφίλ) — άνοιξε explorer παρακάτω': 'Skipped (module disabled/outside profile) — open an explorer below',
    'Άγνωστο — η δημόσια πηγή δεν απάντησε· το wallet αναγνωρίστηκε, έλεγξε υπόλοιπο/συναλλαγές χειροκίνητα από τους explorers': 'Unknown — the public source did not answer; the wallet was recognised, check the balance/transactions manually in the explorers',
    'Επικύρωση μορφής/checksum wallet': 'Wallet format/checksum validation',
    '{} μορφή/checksum χωρίς δίκτυο': '{} format/checksum, no network',
    'Μη έγκυρη διεύθυνση wallet. Υποστηρίζονται BTC, ETH, TRON (USDT-TRC20), LTC, DOGE, XRP και SOL με έλεγχο checksum όπου υπάρχει. Έλεγξε ότι αντέγραψες ολόκληρη τη διεύθυνση χωρίς κενά/χαρακτήρες που λείπουν.': 'Invalid wallet address. BTC, ETH, TRON (USDT-TRC20), LTC, DOGE, XRP and SOL are supported, with checksum validation where one exists. Check that you copied the whole address with no spaces or missing characters.',
    'Μια διεύθυνση wallet δεν ταυτοποιεί πρόσωπο.': 'A wallet address does not identify a person.',
    'BTC DEMO burn/inert, καμία εξωτερική κλήση': 'BTC DEMO burn/inert address, no external call',
    'DEMO παράδειγμα, δεν ελέγχθηκε εξωτερικά': 'DEMO example, not checked externally',
    'Συναλλαγές από τη διεύθυνση (nonce)': 'Transactions sent from the address (nonce)',
    'Ethereum public RPC (fallback, Blockscout δεν απάντησε)': 'Ethereum public RPC (fallback, Blockscout did not answer)',
    'Άγνωστο — καμία πηγή δεν απάντησε· έλεγξε χειροκίνητα από τους explorers': 'Unknown — no source answered; check manually in the explorers',
    'Επικύρωση μορφής wallet': 'Wallet format validation',
    'ETH μορφή χωρίς δίκτυο (χωρίς checksum έλεγχο)': 'ETH format, no network (no checksum check)',
    ' API (δημόσιο)': ' API (public)',
    'Δεν βρέθηκαν συναλλαγές στο δείγμα': 'No transactions found in the sample',
    'Επικύρωση ISO 13616 mod-97': 'ISO 13616 mod-97 validation',
    'μορφή/μήκος/mod-97/κωδικός τράπεζας χωρίς δίκτυο· δεν αποδεικνύει ύπαρξη λογαριασμού/κάτοχο': 'format/length/mod-97/bank code, no network; does not prove the account exists or who holds it',
    'Αναζητήσεις IBAN (χειροκίνητα)': 'IBAN searches (manual)',
    'Μη έγκυρη μορφή ({})': 'Invalid format ({})',
    'μορφή/checksum/version χωρίς καμία σύνδεση': 'format/checksum/version, no connection at all',
    'Αναζήτηση αναφορών Dark Web (mentions only) για {}: μεταδεδομένα/χειροκίνητοι σύνδεσμοι μόνο — αναφορά, όχι επιβεβαιωμένο εύρημα. Καμία σύνδεση Tor/.onion.': 'Dark Web mentions search (mentions only) for {}: metadata/manual links only — a mention, not a confirmed finding. No Tor/.onion connection.',
    'Αναφορά, όχι επιβεβαιωμένο εύρημα· θέλει διασταύρωση και νομική βάση.': 'A mention, not a confirmed finding; it needs cross-checking and a legal basis.',
    'Dark Web αναφορές': 'Dark Web mentions',
    'Άγνωστο — καμία πηγή αναφορών δεν απάντησε/δεν είναι ενεργή για αυτόν τον selector (όχι «δεν βρέθηκε»).': "Unknown — no mention source answered or is active for this selector (not 'not found').",
    'δίκτυο/timeout/όριο': 'network/timeout/limit',
    'Άγνωστο — η Hudson Rock δεν απάντησε ({}). Όχι «δεν βρέθηκε».': "Unknown — Hudson Rock did not answer ({}). Not 'not found'.",
    ' Προτεινόμενος selector από ευρήματα: {}.': ' Suggested selector from findings: {}.',
    'Χειροκίνητος έλεγχος αναφορών (Ahmia/Intelligence X)': 'Manual mention check (Ahmia/Intelligence X)',
    'Χειροκίνητος έλεγχος αναφορών (Ahmia)': 'Manual mention check (Ahmia)',
    'Μόνο χειροκίνητα, σε απομονωμένο περιβάλλον με νομική βάση· ποτέ σύνδεση .onion από το εργαλείο.': 'Manual only, in an isolated environment with a legal basis; the tool never connects to .onion.',
    '{} — τρέξε την ως ξεχωριστή έρευνα στην ίδια υπόθεση.': '{} — run it as a separate investigation in the same case.',
    'Σχετική οντότητα από τα ευρήματα': 'Related entity from the findings',
    'Facebook — αναζήτηση {}': 'Facebook — search {}',
    'TikTok — αναζήτηση {}': 'TikTok — search {}',
    'LinkedIn — αναζήτηση {}': 'LinkedIn — search {}',
    'X — αναζήτηση {}': 'X — search {}',
    'YouTube — αναζήτηση {}': 'YouTube — search {}',
    'Google — προφίλ social {}': 'Google — social profiles {}',
    'Google — ειδήσεις/αναφορές {}': 'Google — news/mentions {}',
    'Transliteration ονόματος': 'Name transliteration',
    'παραλλαγές ονόματος/usernames χωρίς δίκτυο': 'name/username variants, no network',
    'Αναζητήσεις πλατφορμών/social': 'Platform/social searches',
    'χειροκίνητοι σύνδεσμοι αναζήτησης': 'manual search links',
    'σύνδεσμος σε bio προφίλ — όχι τεκμηριωμένο pivot': 'link in a profile bio — not a documented pivot',
    'email σε bio προφίλ — όχι τεκμηριωμένο pivot': 'email in a profile bio — not a documented pivot',
    'δηλωμένο, μη επαληθευμένο': 'declared, unverified',
    '{} · βεβαιότητα: {}': '{} · confidence: {}',
    'σύνδεσμος σε δημόσιο προφίλ — όχι τεκμηριωμένο pivot': 'link in a public profile — not a documented pivot',
    '@{} · βεβαιότητα: {}': '@{} · confidence: {}',
    'ισχυρή ένδειξη — το δημόσιο email του προφίλ ταυτίζεται': 'strong indication — the profile public email matches',
    'πιθανό — υποψήφιο από αναζήτηση, το δημόσιο email δεν ταυτίστηκε': 'probable — candidate from search, the public email did not match',
    '@{} · βεβαιότητα: πιθανό — απόδειξη ιδιοκτησίας domain, όχι του mailbox{}': '@{} · confidence: probable — proof of domain ownership, not of the mailbox{}',
    ' · οι τελείες και το +tag αγνοούνται από το Gmail — ίδιο mailbox, χρήσιμο για αναζητήσεις': ' · Gmail ignores dots and +tag — same mailbox, useful for searches',
    'DVLA — έλεγχος οχήματος (gov.uk)': 'DVLA — vehicle check (gov.uk)',
    'DVSA — ιστορικό MOT (gov.uk)': 'DVSA — MOT history (gov.uk)',
    "Portale dell'Automobilista — έλεγχος οχήματος": "Portale dell'Automobilista — vehicle check",
    'historiapojazdu.gov.pl — ιστορικό οχήματος (θέλει VIN + ημερομηνία πρώτης ταξινόμησης)': 'historiapojazdu.gov.pl — vehicle history (needs VIN + first registration date)',
    'HistoVec — ιστορικό μόνο μέσω ιδιοκτήτη': 'HistoVec — history only via the owner',
    'DGT — informe de vehículo (θέλει ταυτοποίηση/τέλος)': 'DGT — informe de vehículo (needs identification/fee)',
    'Traficom — έλεγχος οχήματος': 'Traficom — vehicle check',
    'Τμήμα Οδικών Μεταφορών Κύπρου': 'Cyprus Department of Road Transport',
    'ИА «Автомобилна администрация» — έλεγχοι': 'Bulgarian Automotive Administration — checks',
    'e-Devlet — sorgulama οχήματος (θέλει ταυτοποίηση)': 'e-Devlet — vehicle query (needs identification)',
    'ASTRA — έλεγχος πινακίδας (καντονικά μητρώα)': 'ASTRA — plate check (cantonal registers)',
    'NCTS / motor tax — έλεγχος': 'NCTS / motor tax — check',
    '2–3 γράμματα + 4–5 χαρακτήρες': '2–3 letters + 4–5 characters',
    'περιφερειακός κωδικός + αριθμός': 'regional code + number',
    'καντόνι + αριθμός': 'canton + number',
    'AA-00-AA κ.λπ.': 'AA-00-AA etc.',
    'έτος-κομητεία-αριθμός': 'year-county-number',
    'περιφέρεια + γράμματα + αριθμός': 'region + letters + number',
    ' · ένδειξη περιοχής: {}': ' · region indication: {}',
    'βρέθηκε στο RDW': 'found in the RDW',
    'Επίσημη υπηρεσία {} (χειροκίνητος έλεγχος, σύνδεσμος)': 'Official {} service (manual check, link)',
    'Παραλείφθηκε — module απενεργοποιημένο/εκτός προφίλ': 'Skipped — module disabled/outside profile',
    'Παραλείφθηκε — ενεργό module εκτός προφίλ/απενεργοποιημένο': 'Skipped — active module outside profile/disabled',
    'Tor Project — επίσημη λήψη Tor Browser': 'Tor Project — official Tor Browser download',
    'Tor Project — εγχειρίδιο/υποστήριξη Tor Browser': 'Tor Project — Tor Browser manual/support',
    'Tor Project — ασφάλεια Tor Browser': 'Tor Project — Tor Browser security',
    'Αναφορά, όχι επιβεβαιωμένο εύρημα: χρειάζεται διασταύρωση και νομική βάση.': 'A mention, not a confirmed finding: it needs cross-checking and a legal basis.',
    "Το Intelligence X δέχεται μόνο συγκεκριμένους selectors: email, domain, URL, IP/CIDR, τηλέφωνο διεθνής μορφής (+…), Bitcoin/Ethereum, MAC, IPFS hash, IBAN. Όνομα, username, εταιρεία, πινακίδα, ΑΦΜ και γενικό hash απορρίπτονται — γι' αυτό δεν δόθηκε σύνδεσμος που θα απέτυχε. Αναζήτησε email/domain/IP/τηλέφωνο που προκύπτει από τα ευρήματα της υπόθεσης.": 'Intelligence X accepts only specific selectors: email, domain, URL, IP/CIDR, phone in international format (+…), Bitcoin/Ethereum, MAC, IPFS hash, IBAN. Name, username, company, plate, tax ID and generic hash are rejected — so no link that would fail was provided. Search for an email/domain/IP/phone that comes from the case findings.',
    'Ημερομηνία αναφοράς infostealer log': 'Infostealer log mention date',
    'Αναφορά infostealer': 'Infostealer mention',
    'Χειροκίνητοι έλεγχοι αναφορών έτοιμοι· η εφαρμογή δεν συνέλεξε αποτέλεσμα': 'Manual mention checks are ready; the application did not collect a result',
    'Ahmia — χειροκίνητη αναζήτηση αναφορών (δημόσιο ευρετήριο, χωρίς API)': 'Ahmia — manual mention search (public index, no API)',
    'Intelligence X — χειροκίνητη αναζήτηση selector (δωρεάν όρια· χωρίς API integration)': 'Intelligence X — manual selector search (free limits; no API integration)',
    'Intelligence X — προτεινόμενος selector από ευρήματα: {}': 'Intelligence X — suggested selector from findings: {}',
    'Ransomware.live — χειροκίνητη αναζήτηση ισχυρισμών θυμάτων (ανεπιβεβαίωτοι ισχυρισμοί· Source: Ransomware.live)': 'Ransomware.live — manual search of victim claims (unverified claims; Source: Ransomware.live)',
    'Ένδειξη subdomain takeover': 'Subdomain takeover indicator',
    'Άγνωστο — παραλείφθηκε λόγω proxy': 'Unknown — skipped because of the proxy',
    '{} συναλλαγές{}': '{} transactions{}',
    ' (ΑΔΑ: {})': ' (ADA: {})',
    '{} · VIES παραλείφθηκε': '{} · VIES skipped',
    ' · VIES παραλείφθηκε': ' · VIES skipped',
    'Η οντότητα {} εμφανίζεται σε έρευνες {} διαφορετικών υποθέσεων — πιθανή γέφυρα μεταξύ τους. Δεν αποδεικνύει ταυτότητα.': 'Entity {} appears in investigations of {} different cases — a possible bridge between them. It does not prove identity.',
    'Η οντότητα {} συνδέει {} πρόσωπα/εταιρείες μέσα στην υπόθεση. Δεν αποδεικνύει ταυτότητα.': 'Entity {} links {} people/companies within the case. It does not prove identity.',
    'URL προφίλ': 'Profile URL',
    'Ίδιο {} ({}) σε {} έρευνες — πιθανή ένδειξη ίδιου λογαριασμού, όχι απόδειξη ταυτότητας.': 'Same {} ({}) in {} investigations — a possible indication of the same account, not proof of identity.',
    'Ακριβής ταύτιση κανονικοποιημένης τιμής {} σε {} έρευνες.': 'Exact match of the normalised value {} in {} investigations.',
    'Ίδια τιμή {} σε {} έρευνες — πιθανή συσχέτιση, απαιτεί επιβεβαίωση· δεν αποδεικνύει ταυτότητα.': 'Same value {} in {} investigations — a possible correlation that requires confirmation; it does not prove identity.',
    'Έρευνα λήγει σύντομα (διατήρηση)': 'Investigation expires soon (retention)',
    '{} #{} λήγει σε {} ημέρες ({}). Εξήγαγέ την, βάλε την σε ανοικτή υπόθεση ή καρφίτσωσέ την για να διατηρηθεί.': '{} #{} expires in {} days ({}). Export it, add it to an open case or pin it to keep it.',
    'είναι καρφιτσωμένη (📌) — ξεκαρφίτσωσέ την πρώτα': 'is pinned (📌) — unpin it first',
    'έχει ευρήματα με αστέρι (⭐) — αφαίρεσε τα αστέρια πρώτα': 'has starred findings (⭐) — remove the stars first',
    'έχει νομική διατήρηση (legal hold ⚖️) — πρέπει πρώτα να αρθεί': 'is under legal hold (⚖️) — the hold must be lifted first',
    'ανήκει στην DEMO υπόθεση εκπαίδευσης': 'belongs to the DEMO training case',
    'Δεν διαγράφεται: {}.': 'Cannot be deleted: {}.',
    'Η έρευνα δεν βρέθηκε στον κάδο.': 'The investigation was not found in the trash.',
    'Η περίοδος κάδου δεν έχει λήξει ακόμη.': 'The trash period has not expired yet.',
    'Υπερβολικές ανακατευθύνσεις.': 'Too many redirects.',
    'Η λήψη απέτυχε.': 'The capture failed.',
    'Δεν βρέθηκε ελεύθερη θύρα από {} έως {}.': 'No free port found from {} to {}.',
    'Άγνωστος πάροχος.': 'Unknown provider.',
    'Μη έγκυρη περίοδος ορίου.': 'Invalid limit period.',
    'Το όριο πρέπει να είναι θετικός αριθμός.': 'The limit must be a positive number.',
    'DEMO — ψεύτικα δεδομένα εκπαίδευσης': 'DEMO — fictitious training data',
    'DEMO: όλα τα δεδομένα είναι κατασκευασμένα για εκπαίδευση· καμία εξωτερική πηγή δεν κλήθηκε.': 'DEMO: all data is fabricated for training; no external source was called.',
    'DEMO (τοπικά κατασκευασμένο)': 'DEMO (locally fabricated)',
    'DEMO — Υπόθεση εκπαίδευσης': 'DEMO — Training case',
    'Σαφώς ψεύτικη υπόθεση για εκπαίδευση νέων ερευνητών. Όλα τα πρόσωπα/στοιχεία είναι κατασκευασμένα.': 'A clearly fictitious case for training new investigators. All people/data are fabricated.',
    'DEMO — εκπαίδευση, καμία πραγματική έρευνα': 'DEMO — training, no real investigation',
    'DEMO: παράδειγμα ροής έρευνας με domain example.com, τηλέφωνο 555 και ψεύτικο πρόσωπο.': 'DEMO: example investigation flow with the domain example.com, a 555 phone number and a fictitious person.',
    'DEMO domain example.com (κατασκευασμένο)': 'DEMO domain example.com (fabricated)',
    'DEMO — δεν κλήθηκε πηγή': 'DEMO — no source was called',
    'DEMO τηλέφωνο 555 (αριθμός εκπαίδευσης)': 'DEMO phone 555 (training number)',
    '555-01xx = συνθετικός ΗΠΑ': '555-01xx = synthetic US number',
    'DEMO πρόσωπο Demo Person': 'DEMO person Demo Person',
    'DEMO εταιρεία Demo Training Ltd': 'DEMO company Demo Training Ltd',
    'DEMO σχέση εκπαίδευσης': 'DEMO training relationship',
    'DEMO — πώς να διαβάσεις την υπόθεση': 'DEMO — how to read the case',
    '**DEMO σημείωση.** Ξεκίνα από το domain, ακολούθησε τα pivots προς email/username και δες το γράφημα.\n- Όλα είναι ψεύτικα\n- Καμία εξωτερική κλήση δεν έγινε': '**DEMO note.** Start from the domain, follow the pivots to email/username and look at the graph.\n- Everything is fictitious\n- No external call was made',
    'DEMO σημείο — Αθήνα (εκπαίδευση)': 'DEMO point — Athens (training)',
    'DEMO: χειροκίνητο σημείο ενδιαφέροντος, ψεύτικα δεδομένα.': 'DEMO: manual point of interest, fictitious data.',
    'DEMO γεγονός — πρώτη αναφορά': 'DEMO event — first mention',
    'DEMO: χειροκίνητο γεγονός χρονολογίου εκπαίδευσης.': 'DEMO: manual training timeline event.',
    'DEMO υπόθεση εκπαίδευσης (ψεύτικα δεδομένα)': 'DEMO training case (fictitious data)',
    'DEMO υπόθεση διαγράφηκε': 'DEMO case deleted',
    'DEMO εφήμερο: χωρίς αποθηκευμένο screenshot': 'DEMO ephemeral: no stored screenshot',
    'Το αίτημα ξεπερνά το όριο μεγέθους.': 'The request exceeds the size limit.',
    'Υπέρβαση ορίου αιτημάτων.': 'Request rate limit exceeded.',
    'Απαιτείται αλλαγή προσωρινού κωδικού πριν συνεχίσεις.': 'You must change your temporary password before continuing.',
    'Απαιτείται ενεργοποίηση 2FA πριν συνεχίσεις.': 'You must enable 2FA before continuing.',
    'Η εξαγωγή μπλοκαρίστηκε: ο έλεγχος ανωνυμοποίησης απέτυχε ({}). Δοκίμασε strict ή έλεγξε τα δεδομένα.': 'Export blocked: the anonymisation check failed ({}). Try strict mode or review the data.',
    'Η εξαγωγή μπλοκαρίστηκε: ο έλεγχος ανωνυμοποίησης απέτυχε.': 'Export blocked: the anonymisation check failed.',
    'Η εξαγωγή μπλοκαρίστηκε: ο έλεγχος ανωνυμοποίησης απέτυχε ({}) ακόμη και σε strict. Δεν μπορεί να εγγυηθεί ασφαλής ανωνυμοποίηση· έλεγξε ή αφαίρεσε τα σχετικά δεδομένα.': 'Export blocked: the anonymisation check failed ({}) even in strict mode. Safe anonymisation cannot be guaranteed; review or remove the affected data.',
    'Λογαριασμός DEMO (εφήμερος): η έρευνα δεν αποθηκεύεται και δεν δημιουργούνται υποθέσεις/σημειώσεις/κοινοποιήσεις. Μπορείς να εξάγεις μόνο το τρέχον αποτέλεσμα.': 'DEMO account (ephemeral): the investigation is not saved and no cases/notes/shares are created. You can export only the current result.',
    'Λογαριασμός DEMO (εφήμερος): η έρευνα δεν αποθηκεύεται.': 'DEMO account (ephemeral): the investigation is not saved.',
    'Δεν έχεις πρόσβαση σε αυτή την υπόθεση.': 'You do not have access to this case.',
    'Έχεις ρόλο μόνο ανάγνωσης σε αυτή την υπόθεση.': 'You have a read-only role in this case.',
    'Λάθος ή ληγμένος κωδικός 2FA. Ξανασυνδέσου αν έληξε.': 'Wrong or expired 2FA code. Sign in again if it expired.',
    'Για restore γράψε RESTORE στο πεδίο επιβεβαίωσης.': 'To restore, type RESTORE in the confirmation field.',
    'Ο χρήστης δεν βρέθηκε.': 'User not found.',
    'Η αλλαγή κωδικού δεν είναι διαθέσιμη χωρίς σύνδεση.': 'Password change is not available without signing in.',
    'Λάθος τρέχων κωδικός.': 'Wrong current password.',
    'Ο νέος κωδικός πρέπει να διαφέρει από τον τρέχοντα.': 'The new password must differ from the current one.',
    'Για καθαρισμό γράψε ΚΑΘΑΡΙΣΜΟΣ στο πεδίο επιβεβαίωσης.': 'To clear, type the Greek confirmation word ΚΑΘΑΡΙΣΜΟΣ (“CLEAR”) in the confirmation field.',
    'Απαιτείται κρυπτογραφημένο backup πρώτα: δώσε φράση ≥10 χαρακτήρων ή επίλεξε ρητά παράκαμψη backup.': 'An encrypted backup is required first: enter a passphrase of at least 10 characters or explicitly choose to skip the backup.',
    ' Αποθηκεύτηκε κρυπτογραφημένο.': ' Stored encrypted.',
    ' Αποθηκεύτηκε κρυπτογραφημένο ως προσωπικό.': ' Stored encrypted as personal.',
    'Ο ρόλος «viewer» δεν αποθηκεύει API keys.': 'The "viewer" role cannot store API keys.',
    'Δεν έχεις προσωπικό API key για αυτόν τον πάροχο.': 'You have no personal API key for this provider.',
    'Ο ρόλος «viewer» δεν βλέπει API keys.': 'The "viewer" role cannot view API keys.',
    'Η ειδοποίηση δεν βρέθηκε.': 'Notification not found.',
    'Δώσε κείμενο βήματος.': 'Enter the step text.',
    'Το βήμα δεν βρέθηκε.': 'Step not found.',
    'Μόνο ο ιδιοκτήτης/ανατεθειμένος ή διαχειριστής κοινοποιεί την υπόθεση.': 'Only the owner/assignee or an administrator can share the case.',
    'Ρόλος μέλους: viewer ή editor.': 'Member role: viewer or editor.',
    'Ο χρήστης δεν βρέθηκε ή είναι ανενεργός.': 'User not found or inactive.',
    'Σου κοινοποιήθηκε υπόθεση': 'A case was shared with you',
    'Σου κοινοποιήθηκε έρευνα': 'An investigation was shared with you',
    'Από {} — επίπεδο {}. Άνοιξε την εφαρμογή για λεπτομέρειες.': 'From {} — level {}. Open the application for details.',
    'Το μέλος δεν βρέθηκε.': 'Member not found.',
    'Μη έγκυρο JSON για STIX bundle.': 'Invalid JSON for the STIX bundle.',
    'Μορφή εισαγωγής: stix ή csv.': 'Import format: stix or csv.',
    'Δεν έχεις πρόσβαση σε αυτή την έρευνα.': 'You do not have access to this investigation.',
    'Έχεις ρόλο μόνο ανάγνωσης σε αυτή την έρευνα.': 'You have a read-only role on this investigation.',
    'χειροκίνητη καταγραφή αποτελέσματος (OpenCar/foritotita)': 'manual result capture (OpenCar/foritotita)',
    '{}: χειροκίνητη καταγραφή αποτελέσματος': '{}: manual result capture',
    'Η γρήγορη αναζήτηση απέτυχε λόγω σφάλματος πηγής/δικτύου ({}) — δεν καταγράφηκε ως «δεν βρέθηκε».': "The quick search failed because of a source/network error ({}) — it was not recorded as 'not found'.",
    'Η έρευνα απέτυχε λόγω σφάλματος πηγής/δικτύου ({}) — δεν καταγράφηκε ως «δεν βρέθηκε».': "The investigation failed because of a source/network error ({}) — it was not recorded as 'not found'.",
    'Μορφή εξαγωγής έρευνας: html, pdf, json ή txt.': 'Investigation export format: html, pdf, json or txt.',
    'Δεν υπάρχει τρέχον αποτέλεσμα για εξαγωγή.': 'There is no current result to export.',
    'Το τρέχον αποτέλεσμα είναι πολύ μεγάλο για εξαγωγή.': 'The current result is too large to export.',
    'DEMO εφήμερη έρευνα — ': 'DEMO ephemeral investigation — ',
    'Εφήμερη έρευνα — ': 'Ephemeral investigation — ',
    'Εξαγωγή τρέχοντος αποτελέσματος συνεδρίας· δεν αποθηκεύτηκε ιστορικό.': 'Export of the current session result; no history was saved.',
    'Μόνο ο ιδιοκτήτης ή διαχειριστής βλέπει τις κοινοποιήσεις.': 'Only the owner or an administrator can see the shares.',
    'Μόνο ο ιδιοκτήτης ή διαχειριστής κοινοποιεί την έρευνα.': 'Only the owner or an administrator can share the investigation.',
    'Επίπεδο κοινοποίησης: viewer ή editor.': 'Sharing level: viewer or editor.',
    'Μόνο ο ιδιοκτήτης ή διαχειριστής ανακαλεί κοινοποιήσεις.': 'Only the owner or an administrator can revoke shares.',
    'Η κοινοποίηση δεν βρέθηκε.': 'Share not found.',
    'Μόνο ο ιδιοκτήτης ή διαχειριστής μετακινεί την έρευνα.': 'Only the owner or an administrator can move the investigation.',
    'υπόθεση {} → {}': 'case {} → {}',
    'συσχετίσεις: {}': 'correlations: {}',
    'transform=watch {} έρευνες={}': 'transform=watch {} investigations={}',
    'αρχείο {}': 'file {}',
    'εξαγωγή ZIP υπόθεσης': 'case ZIP export',
    'Δεν έχεις πρόσβαση σε αυτό το αποδεικτικό.': 'You do not have access to this evidence item.',
    'Δεν έχεις πρόσβαση σε αυτό το pivot.': 'You do not have access to this pivot.',
    'Ανέβασε την ίδια φωτογραφία (ή τοπικό crop περιοχής) σε κάθε μηχανή χειροκίνητα.': 'Upload the same photo (or a local crop of a region) to each engine manually.',
    'Σύγκρινε ακριβείς/παρόμοιες εικόνες, πλαίσιο, φόντο, ρούχα, πινακίδες/σήματα — όχι πρόσωπο.': 'Compare exact/similar images, context, background, clothing, plates/signs — not the face.',
    'Καταχώρησε πιθανό social URL/username ως υποψήφιο (possible), ποτέ ως ταυτοποίηση.': 'Record a possible social URL/username as a candidate (possible), never as an identification.',
    'Τρέξε pivot username/social έλεγχο και επιβεβαίωσε ανθρώπινα με ανεξάρτητα στοιχεία.': 'Run a username/social pivot check and confirm by a human with independent evidence.',
    'Καμία αναγνώριση προσώπου/ταυτοποίηση από την εφαρμογή· κάθε υποψήφιος είναι πιθανός μόνο και θέλει ανθρώπινη επιβεβαίωση.': 'No face recognition/identification by the application; every candidate is only probable and needs human confirmation.',
    'Καμία αναγνώριση προσώπου/ταυτοποίηση· reverse photo υποψήφιοι είναι πιθανοί μόνο, με ανθρώπινη επιβεβαίωση.': 'No face recognition/identification; reverse-photo candidates are only probable, with human confirmation.',
    'DEMO εφήμερο: το αρχείο δεν αποθηκεύτηκε στον server.': 'DEMO ephemeral: the file was not stored on the server.',
    'DEMO εφήμερο: το αρχείο δεν αποθηκεύτηκε στον server· η ταύτιση hash αποδεικνύει ταυτόσημο περιεχόμενο, όχι προέλευση.': 'DEMO ephemeral: the file was not stored on the server; a hash match proves identical content, not origin.',
    'Ακεραιότητα: {} hashes ταιριάζουν': 'Integrity: {} hashes match',
    'Ακεραιότητα: {} — ΑΝΑΝΤΙΣΤΟΙΧΙΑ': 'Integrity: {} — MISMATCH',
    'μορφή: {} protection={}': 'format: {} protection={}',
    'Ο κωδικός θέλει τουλάχιστον {} χαρακτήρες.': 'The password needs at least {} characters.',
    'Ο κωδικός είναι πολύ συνηθισμένος — διάλεξε άλλον.': 'The password is too common — choose another.',
    'Ο κωδικός δεν μπορεί να είναι ένας επαναλαμβανόμενος χαρακτήρας.': 'The password cannot be a single repeated character.',
    'Κωδικοί κάτω από 12 χαρακτήρες θέλουν τουλάχιστον δύο είδη χαρακτήρων (π.χ. γράμματα και αριθμούς).': 'Passwords shorter than 12 characters need at least two kinds of characters (e.g. letters and numbers).',
    'Μη έγκυρος ρόλος.': 'Invalid role.',
    'Ο διαχειριστής δεν μπορεί να είναι test/demo λογαριασμός.': 'An administrator cannot be a test/demo account.',
    'Το όνομα χρήστη θέλει ≥3 χαρακτήρες.': 'The username needs at least 3 characters.',
    'Το όνομα χρήστη δέχεται λατινικά γράμματα, αριθμούς, τελεία, παύλα, κάτω παύλα (3–64).': 'The username accepts Latin letters, digits, dot, hyphen and underscore (3–64).',
    'Αρχικός διαχειριστής: {}': 'Initial administrator: {}',
    'Μη έγκυρη πολιτική 2FA.': 'Invalid 2FA policy.',
    'Λάθος κωδικός.': 'Wrong password.',
    'Το 2FA είναι ήδη ενεργό. Απενεργοποίησέ το πρώτα.': '2FA is already enabled. Disable it first.',
    'Δεν υπάρχει εκκρεμής εγγραφή 2FA. Ξεκίνα ξανά.': 'There is no pending 2FA enrolment. Start again.',
    'Η εγγραφή 2FA έληξε. Ξεκίνα ξανά.': 'The 2FA enrolment expired. Start again.',
    'Αδυναμία ανάγνωσης εκκρεμούς μυστικού 2FA.': 'Unable to read the pending 2FA secret.',
    'Λάθος κωδικός επαλήθευσης. Έλεγξε την ώρα της συσκευής και ξαναδοκίμασε.': 'Wrong verification code. Check the device clock and try again.',
    'Η πολιτική ασφάλειας απαιτεί 2FA για τον ρόλο σου — δεν μπορεί να απενεργοποιηθεί.': 'The security policy requires 2FA for your role — it cannot be disabled.',
    'Λάθος κωδικός 2FA.': 'Wrong 2FA code.',
    'Δεν μπορείς να απενεργοποιήσεις/διαγράψεις/υποβιβάσεις τον εαυτό σου.': 'You cannot disable/delete/demote yourself.',
    'Δεν μπορεί να αφαιρεθεί ο τελευταίος ενεργός διαχειριστής.': 'The last active administrator cannot be removed.',
    'Test/demo λογαριασμός δεν γίνεται admin· αφαίρεσε πρώτα τη σήμανση demo.': 'A test/demo account cannot become admin; remove the demo flag first.',
    'Δεν μπορείς να σημάνεις τον εαυτό σου test/demo.': 'You cannot mark yourself as test/demo.',
    'Σήμανε πρώτα τον λογαριασμό test/demo.': 'Mark the account as test/demo first.',
    'Πληκτρολόγησε ακριβώς το username για επιβεβαίωση.': 'Type the exact username to confirm.',
    'Για καθαρισμό γράψε ΚΑΘΑΡΙΣΜΟΣ DEMO.': 'To clean up, type the Greek confirmation phrase ΚΑΘΑΡΙΣΜΟΣ DEMO (“DEMO CLEANUP”).',
    'Διάλεξε τουλάχιστον έναν λογαριασμό.': 'Select at least one account.',
    'Μέγιστο 50 λογαριασμοί ανά bulk ενέργεια.': 'Maximum 50 accounts per bulk action.',
    'Ο χρήστης {} δεν βρέθηκε.': 'User {} not found.',
    'Δεν σημαδεύονται admin/εσύ: {}. Καμία αλλαγή δεν έγινε.': 'Admins/yourself cannot be flagged: {}. No change was made.',
    'Μόνο σημαδεμένοι demo καθαρίζονται· όχι demo: {}. Καμία αλλαγή δεν έγινε.': 'Only accounts flagged as demo are cleaned; not demo: {}. No change was made.',
    'Γράψε το πλήθος επιλεγμένων λογαριασμών ({}) για επιβεβαίωση.': 'Type the number of selected accounts ({}) to confirm.',
    'Πληκτρολόγησε ακριβώς το όνομα χρήστη για επιβεβαίωση διαγραφής.': 'Type the exact username to confirm deletion.',
    'Μη έγκυρη επιλογή δεδομένων χρήστη.': 'Invalid user data choice.',
    'Ο χρήστης μεταφοράς δεν βρέθηκε ή είναι ανενεργός.': 'The transfer target user was not found or is inactive.',
    'Η φράση κρυπτογράφησης backup θέλει ≥10 χαρακτήρες.': 'The backup encryption passphrase needs at least 10 characters.',
    'Απαιτείται φράση κρυπτογράφησης για αυτό το backup.': 'An encryption passphrase is required for this backup.',
    'Λείπει η βιβλιοθήκη cryptography για αποκρυπτογράφηση αυτού του backup.': 'The cryptography library is missing, so this backup cannot be decrypted.',
    'Λάθος φράση κρυπτογράφησης ή κατεστραμμένο backup.': 'Wrong encryption passphrase or corrupted backup.',
    'Μη έγκυρο όνομα backup.': 'Invalid backup name.',
    'Το backup δεν βρέθηκε.': 'Backup not found.',
    'Το backup ξεπερνά το όριο μεγέθους.': 'The backup exceeds the size limit.',
    'Δεν είναι έγκυρο αρχείο backup (.osintbak).': 'Not a valid backup file (.osintbak).',
    'Κατεστραμμένη κεφαλίδα backup.': 'Corrupted backup header.',
    'Το backup δεν περιέχει βάση δεδομένων.': 'The backup contains no database.',
    'Κατεστραμμένο αρχείο backup (zip).': 'Corrupted backup file (zip).',
    'Μη ασφαλής διαδρομή στο backup: {}': 'Unsafe path in the backup: {}',
    'Απρόσμενο αρχείο στο backup: {}': 'Unexpected file in the backup: {}',
    'Λείπει αρχείο από το backup: {}': 'File missing from the backup: {}',
    'Ασυμφωνία hash στο backup: {} — δεν έγινε restore.': 'Hash mismatch in the backup: {} — no restore was performed.',
    'Ακεραιότητα βάσης (SQLite)': 'Database integrity (SQLite)',
    'Ξένα κλειδιά': 'Foreign keys',
    'Hashes ερευνών (SHA-256)': 'Investigation hashes (SHA-256)',
    'Δικαιώματα .settings_secret': '.settings_secret permissions',
    'Ελεύθερος χώρος δίσκου': 'Free disk space',
    'Το διάστημα πρέπει να είναι 1, 3, 6, 12 ή 24 ώρες.': 'The interval must be 1, 3, 6, 12 or 24 hours.',
    'Αλλαγή σε παρακολουθούμενη έρευνα: {}': 'Change in a watched investigation: {}',
    '{} πεδία άλλαξαν ({})': '{} fields changed ({})',
    'Μη έγκυρη θύρα SMTP.': 'Invalid SMTP port.',
    'Μη έγκυρη διεύθυνση παραλήπτη email.': 'Invalid recipient email address.',
    'Το SMTP δεν έχει ρυθμιστεί (host/παραλήπτης).': 'SMTP is not configured (host/recipient).',
    'Η αποστολή απέτυχε: {}. Έλεγξε host/θύρα/TLS/κωδικό.': 'Sending failed: {}. Check host/port/TLS/password.',
    'Το email στάλθηκε.': 'The email was sent.',
    '(διεύθυνση εφαρμογής)': '(application address)',
    '(άνοιξε την εφαρμογή)': '(open the application)',
    'OSINT Investigator — δοκιμή ειδοποιήσεων': 'OSINT Investigator — notification test',
    'Δοκιμαστικό μήνυμα από το OSINT Investigator.\nΕφαρμογή: {}\nΑν το έλαβες, οι ειδοποιήσεις αλλαγών μπορούν να αποστέλλονται.': 'Test message from OSINT Investigator.\nApplication: {}\nIf you received it, change notifications can be delivered.',
    '- Αλλαγή σε παρακολουθούμενη έρευνα (τύπος: {})': '- Change in a watched investigation (type: {})',
    'OSINT Investigator — αλλαγές σε παρακολουθούμενα στοιχεία': 'OSINT Investigator — changes in watched items',
    'Εντοπίστηκαν αλλαγές:\n{}\n\nΔες τις ειδοποιήσεις στην εφαρμογή: {}\nΓια ασφάλεια, το email δεν περιέχει στόχους ή ευρήματα.': 'Changes detected:\n{}\n\nSee the notifications in the application: {}\nFor security, this email contains no targets or findings.',
})

# FIX-01 (EPE stabilization): complete English catalogue for strings that
# previously leaked Greek in English mode (lookups, API/backend messages,
# DEMO samples, exports, activity). Greek stays the canonical source.
EN.update({
    'Άγνωστο — εξαντλήθηκαν τα credits/όριο ρυθμού του παρόχου (HTTP {})· περίμενε και ξαναδοκίμασε αργότερα (backoff), δεν είναι «δεν βρέθηκε»': "Unknown — the provider's credits/rate limit are exhausted (HTTP {}); wait and retry later (backoff); this is not 'not found'",
    'Άγνωστο — ο πάροχος αρνήθηκε την πρόσβαση (HTTP 403) χωρίς τεκμηριωμένη αιτία κλειδιού/quota· δεν είναι «δεν βρέθηκε»': "Unknown — the provider denied access (HTTP 403) without a documented key/quota cause; this is not 'not found'",
    'Άγνωστο — η πηγή δεν απάντησε εγκαίρως (timeout)': 'Unknown — the source did not answer in time (timeout)',
    'OTX — pulses (αναφορές κοινότητας)': 'OTX — pulses (community reports)',
    'OTX — pulses με ορατή αναφορά στον στόχο (αναφορές κοινότητας, όχι επιβεβαίωση σύνδεσης)': 'OTX — pulses with a visible reference to the target (community reports, not confirmation of a link)',
    '{} — ονόματα pulses, όχι pivots· επαλήθευσε σύνδεση με τον στόχο πριν χρήση.': '{} — pulse names, not pivots; verify the link to the target before use.',
    'OTX — pulses χωρίς ορατή σύνδεση': 'OTX — pulses without a visible link',
    '{} pulse(s) δεν εμφανίζονται ονομαστικά: καμία ορατή αναφορά στον στόχο σε όνομα/tags/adversary· θόρυβος κοινότητας, όχι εύρημα και όχι pivot.': '{} pulse(s) are not listed by name: no visible reference to the target in the name/tags/adversary; community noise, not a finding and not a pivot.',
    'OTX — adversary (ένδειξη)': 'OTX — adversary (indicator)',
    'OTX — χώρα': 'OTX — country',
    ' (έως {})': ' (up to {})',
    'Δεν βρέθηκε indicator στο OTX': 'No indicator found in OTX',
    'Δεν βρέθηκε passive DNS στο OTX': 'No passive DNS found in OTX',
    'Δεν βρέθηκε indicator στο Pulsedive': 'No indicator found in Pulsedive',
    'Pulsedive — παράγοντες risk': 'Pulsedive — risk factors',
    'Pulsedive — threats (ένδειξη)': 'Pulsedive — threats (indicator)',
    'Pulsedive — τελευταία ενημέρωση': 'Pulsedive — last update',
    'Δεν υπάρχουν στοιχεία φήμης': 'No reputation data',
    'Δεν υπάρχουν': 'None',
    'Έγκυρος σύμφωνα με την πηγή': 'Valid according to the source',
    'Μη έγκυρος σύμφωνα με την πηγή': 'Invalid according to the source',
    'Μη έγκυρος/ανύπαρκτος σύμφωνα με την πηγή': 'Invalid/non-existent according to the source',
    '{} — πάροχος όπως αναφέρεται από την πηγή, όχι εγγύηση τρέχοντος/φορητότητας': '{} — carrier as reported by the source, not a guarantee of current/ported status',
    '≥{} ημέρες (εκτίμηση πηγής)': '≥{} days (source estimate)',
    '{} — σκορ παρόχου, όχι απόδειξη απάτης': '{} — provider score, not proof of fraud',
    'Άγνωστο — εξαντλήθηκαν τα δωρεάν credits (insufficient credits)· δεν είναι «δεν βρέθηκε». Θέμα admin: έλεγχος/ανανέωση credits ή πλάνου IPQualityScore στις Ρυθμίσεις — ο ερευνητής/DEMO δεν μπορεί να το διορθώσει.': "Unknown — the free credits are exhausted (insufficient credits); this is not 'not found'. Admin issue: check/renew the IPQualityScore credits or plan in Settings — the investigator/DEMO user cannot fix it.",
    'IPQualityScore — εγκυρότητα': 'IPQualityScore — validity',
    'Άγνωστο — το API key απορρίφθηκε από την IPQualityScore· έλεγξε το κλειδί στις ρυθμίσεις. Δεν είναι «δεν βρέθηκε».': "Unknown — the API key was rejected by IPQualityScore; check the key in Settings. This is not 'not found'.",
    'Άγνωστο — όριο ρυθμού IPQualityScore· περίμενε και ξαναδοκίμασε αργότερα. Δεν είναι «δεν βρέθηκε».': "Unknown — IPQualityScore rate limit; wait and retry later. This is not 'not found'.",
    'Άγνωστο — η IPQualityScore δεν έδωσε αποτέλεσμα (σφάλμα παρόχου/credits). Δεν είναι «δεν βρέθηκε».': "Unknown — IPQualityScore returned no result (provider error/credits). This is not 'not found'.",
    'IPQualityScore — πάροχος (όπως αναφέρεται)': 'IPQualityScore — carrier (as reported)',
    'IPQualityScore — τύπος γραμμής': 'IPQualityScore — line type',
    'IPQualityScore — fraud score (ένδειξη)': 'IPQualityScore — fraud score (indicator)',
    '{}/100 — σκορ φήμης παρόχου, όχι απόδειξη απάτης': '{}/100 — provider reputation score, not proof of fraud',
    'IPQualityScore — πρόσφατη κατάχρηση (ένδειξη)': 'IPQualityScore — recent abuse (indicator)',
    'IPQualityScore — risky (ένδειξη)': 'IPQualityScore — risky (indicator)',
    'IPQualityScore — spammer (ένδειξη)': 'IPQualityScore — spammer (indicator)',
    'IPQualityScore — leaked (ένδειξη)': 'IPQualityScore — leaked (indicator)',
    'IPQualityScore — ενεργή γραμμή (ένδειξη)': 'IPQualityScore — active line (indicator)',
    'IPQualityScore — χώρα/περιοχή (ένδειξη)': 'IPQualityScore — country/region (indicator)',
    'πάροχος (όπως αναφέρεται)': 'carrier (as reported)',
    ', έλεγχος {} UTC': ', checked {} UTC',
    ', έλεγχος ': ', checked ',
    ' σε {} chains: {}': ' on {} chains: {}',
    'Άγνωστο / μη εφαρμόσιμο — η zero/burn διεύθυνση δεν παρακολουθείται από τη Zerion· δεν έγινε κλήση και δεν είναι «δεν βρέθηκαν περιουσιακά στοιχεία».': "Unknown / not applicable — the zero/burn address is not tracked by Zerion; no call was made and this is not 'no assets found'.",
    'Άγνωστο — η Zerion δεν επέστρεψε παρακολουθήσιμο portfolio για αυτή τη διεύθυνση (όχι «δεν βρέθηκε»).': "Unknown — Zerion returned no trackable portfolio for this address (not 'not found').",
    'Δεν αναφέρθηκαν': 'None reported',
    'Άγνωστο για μέρος των chains{} — η Alchemy ανέφερε partial errors· το portfolio παραπάνω μπορεί να είναι ελλιπές, δεν είναι «δεν βρέθηκε».': "Unknown for some of the chains{} — Alchemy reported partial errors; the portfolio above may be incomplete; this is not 'not found'.",
    'Άγνωστο — το API key απορρίφθηκε από την Etherscan· έλεγξε το κλειδί στις ρυθμίσεις': 'Unknown — the API key was rejected by Etherscan; check the key in Settings',
    'Άγνωστο — η Etherscan δεν έδωσε συναλλαγές (πιθανό όριο free πλάνου/chain)· δεν είναι «δεν βρέθηκε»': "Unknown — Etherscan returned no transactions (possible free-plan/chain limit); this is not 'not found'",
    'προς': 'to',
    'Άγνωστο — η AbstractAPI δεν απάντησε (δίκτυο/timeout)· το κλειδί δεν επαληθεύτηκε.': 'Unknown — AbstractAPI did not answer (network/timeout); the key was not verified.',
    'Το API key απορρίφθηκε από την AbstractAPI.': 'The API key was rejected by AbstractAPI.',
    'Άγνωστο — όριο ρυθμού AbstractAPI (HTTP 429)· ξαναδοκίμασε αργότερα.': 'Unknown — AbstractAPI rate limit (HTTP 429); try again later.',
    'Άγνωστο — εξαντλήθηκαν τα credits {} (HTTP 422)· το κλειδί δεν επαληθεύτηκε.': 'Unknown — {} credits are exhausted (HTTP 422); the key was not verified.',
    'Άγνωστο — απάντηση AbstractAPI HTTP {}· το κλειδί δεν επαληθεύτηκε.': 'Unknown — AbstractAPI HTTP {} response; the key was not verified.',
    'Δεν έχει οριστεί API key.': 'No API key has been set.',
    'Άγνωστο — ο πάροχος δεν απάντησε (δίκτυο/timeout)· το κλειδί δεν επαληθεύτηκε.': 'Unknown — the provider did not answer (network/timeout); the key was not verified.',
    'Άγνωστο — όριο ρυθμού Etherscan· ξαναδοκίμασε αργότερα.': 'Unknown — Etherscan rate limit; try again later.',
    'Το API key απορρίφθηκε από την Etherscan{}': 'The API key was rejected by Etherscan{}',
    'Άγνωστο — η Etherscan απάντησε με σφάλμα, όχι απόρριψη κλειδιού{}': 'Unknown — Etherscan answered with an error, not a key rejection{}',
    'Άγνωστο — η Zerion απάντησε με σφάλμα{}': 'Unknown — Zerion answered with an error{}',
    'Το API key απορρίφθηκε από την Alchemy.': 'The API key was rejected by Alchemy.',
    'Άγνωστο — εξαντλήθηκαν τα credits· το κλειδί δεν επαληθεύτηκε.': 'Unknown — the credits are exhausted; the key was not verified.',
    'Το API key απορρίφθηκε από τον πάροχο.': 'The API key was rejected by the provider.',
    'Το API key έγινε δεκτό από τον πάροχο.': 'The API key was accepted by the provider.',
    'Άγνωστο — όριο ρυθμού (HTTP 429)· ξαναδοκίμασε αργότερα.': 'Unknown — rate limit (HTTP 429); try again later.',
    'Το API key απορρίφθηκε (HTTP {}){}': 'The API key was rejected (HTTP {}){}',
    'Το API key απορρίφθηκε (HTTP {})': 'The API key was rejected (HTTP {})',
    'Άγνωστο — απάντηση παρόχου HTTP {}{}· το κλειδί δεν επαληθεύτηκε.': 'Unknown — provider HTTP {}{} response; the key was not verified.',
    'Άγνωστο — απάντηση παρόχου HTTP {}': 'Unknown — provider HTTP {} response',
    'Μη έγκυρος/ανύπαρκτος': 'Invalid/non-existent',
    '@{} · βεβαιότητα: ': '@{} · confidence: ',
})

def _is_bare_word(key: str) -> bool:
    """True for a single lower-case Greek word such as «από», «όχι», «δημόσια».

    These are valid as complete labels/values (exact match) but must never
    be substituted *inside* a Greek sentence by the fallback pass: doing so
    produced mixed-language hybrids ("manual check — θέλει … no username").
    Proper nouns (countries, cities: upper-case initial) and multi-word
    phrases remain eligible.
    """
    return (" " not in key and key[:1].islower()
            and re.match(r"[Ͱ-Ͽ]", key) is not None)


# Complete one-word labels/values that are translated only when they are the
# whole string. Unlike ``EN`` they are never substituted inside a longer
# Greek text (a user-entered title or note may legitimately contain them).
EN_EXACT: dict[str, str] = {
    'Δίκτυο': 'Network',
    'Υπάρχει': 'Exists',
    'Συνδεδεμένο social': 'Linked social account',
    'Όνομα': 'Name',
    'Πόλη': 'City',
    'Εταιρεία': 'Company',
    'Τηλέφωνο': 'Phone',
    'εκπαίδευση': 'training',
    'επεξεργασία': 'edit',
    'προβολή': 'view',
    'στόχος': 'target',
    'ανοιχτή': 'open',
    'χρήστες': 'users',
    'τρίτοι': 'third parties',
    'εργαζόμενοι': 'employees',
}


# Display-only EL->EN pairs supplied by a data source at run time (e.g. the
# libphonenumber geocoder knows both the Greek and the English name of a
# region). Bounded so a long-running server cannot grow without limit.
_LEARNED: dict[str, str] = {}
_LEARNED_MAX = 4096


def learn(greek: str, english: str) -> None:
    """Register a source-provided translation for later ``translate_text``."""
    if (isinstance(greek, str) and isinstance(english, str)
            and greek and english and greek != english
            and (greek in _LEARNED or len(_LEARNED) < _LEARNED_MAX)):
        _LEARNED[greek] = english


# FIX-01 (EPE stabilization): complete English catalogue for strings that
# previously leaked Greek in English mode (lookups, API/backend messages,
# DEMO samples, exports, activity). Greek stays the canonical source.
EN.update({
    'Περιορισμοί: δημόσιες πηγές μόνο· «άγνωστο» δεν σημαίνει «δεν βρέθηκε»· λόγω φορητότητας το πρόθεμα τηλεφώνου δείχνει αρχική εκχώρηση και ο τρέχων πάροχος ελέγχεται χειροκίνητα στο foritotita.gr· η εγκυρότητα VIES αφορά εγγραφή ΦΠΑ, όχι φορολογική ενημερότητα· δεν ταυτοποιείται κάτοχος τηλεφώνου/email/IBAN/wallet/πινακίδας οχήματος.': 'Limitations: public sources only; "unknown" does not mean "not found"; because of number portability the phone prefix shows the original allocation and the current carrier is checked manually through foritotita.gr; VIES validity concerns VAT registration, not tax clearance; no phone/email/IBAN/wallet/vehicle-plate holder is identified.',
    'Ενεργητικοί έλεγχοι': 'Active checks',
})

# FIX-01 (EPE stabilization): complete English catalogue for strings that
# previously leaked Greek in English mode (lookups, API/backend messages,
# DEMO samples, exports, activity). Greek stays the canonical source.
EN.update({
    'εξερχόμενη {} ETH': 'outgoing {} ETH',
    'εισερχόμενη {} ETH': 'incoming {} ETH',
    'προς {}': 'to {}',
    'επιβεβαιωμένο από Gravatar': 'confirmed by Gravatar',
})

_GREEK = re.compile(r"[\u0370-\u03ff\u1f00-\u1fff]")


def _replace_phrases(text: str, pairs) -> str:
    """Replace known phrases, longest first, only at Greek word boundaries."""
    for src, dst in pairs:
        if src in text:
            # Boundary guards only where the phrase itself starts/ends
            # with a Greek letter; phrases ending in space/punctuation
            # (e.g. "…logs — ") must still match before Greek text.
            pre = r"(?<![Ͱ-Ͽ])" if re.match(r"[Ͱ-Ͽ]", src) else ""
            post = r"(?![Ͱ-Ͽ])" if re.search(r"[Ͱ-Ͽ]$", src) else ""
            text = re.sub(pre + re.escape(src) + post,
                          lambda _m, d=dst: d, text)
    return text


_legacy_cache: tuple[dict, list] | None = None


def _legacy_forms() -> tuple[dict, list]:
    """Mixed-language forms that English runs stored before FIX-01.

    The old fallback turned «DNS ονόματα από πιστοποιητικά» into «DNS
    ονόματα by πιστοποιητικά» and that text is part of stored results. The
    same replacement is applied here to every catalogue entry added since,
    which gives each mixed form together with its proper English text.
    """
    global _legacy_cache
    if _legacy_cache is None:
        pairs = list(PHRASES) + [(k, EN[k]) for k in _PRE_FIX01_KEYS
                                 if len(k) >= 3 and "{}" not in k]
        pairs.sort(key=lambda p: (-len(p[0]), p[0]))
        exact, templates = {}, []
        for src, dst in EN.items():
            if src in _PRE_FIX01_KEYS:
                continue
            mixed = _replace_phrases(src, pairs)
            if mixed == src or not _GREEK.search(mixed):
                continue
            if "{}" in src:
                pattern = "(.+?)".join(re.escape(p) for p in mixed.split("{}"))
                templates.append((re.compile(f"^{pattern}$", re.DOTALL), dst))
            else:
                exact[mixed] = dst
        templates.sort(key=lambda t: -len(t[0].pattern))
        _legacy_cache = exact, templates
    return _legacy_cache


def _fill(match: re.Match, dst: str, lang: str) -> str:
    out = dst
    for group in match.groups():
        out = out.replace("{}", translate_text(group, lang), 1)
    return out


def translate_text(text, lang: str = DEFAULT_LANG):
    """Translate one Greek UI string to English; pass data through."""
    if normalize_lang(lang) != "en" or not isinstance(text, str) or not text:
        return text
    if text in EN:
        return EN[text]
    if text in EN_EXACT:
        return EN_EXACT[text]
    if text in _LEARNED:
        return _LEARNED[text]
    if text in CONFIDENCE_EN:
        return CONFIDENCE_EN[text]
    if text in CASE_STATUS_EN:
        return CASE_STATUS_EN[text]
    for rx, dst in _templates():
        m = rx.match(text)
        if m:
            return _fill(m, dst, lang)
    if not _GREEK.search(text):
        return text
    exact, legacy_templates = _legacy_forms()
    if text in exact:
        return exact[text]
    for rx, dst in legacy_templates:
        m = rx.match(text)
        if m:
            return _fill(m, dst, lang)
    for separator in ("\n", " · ", "; "):
        # Composites: give every segment the full exact/template treatment
        # instead of relying on loose substring replacement.
        if separator in text:
            return separator.join(translate_text(part, lang)
                                  for part in text.split(separator))
    # Composite strings (e.g. summaries) embed known Greek values such as
    # country/bank/phone-type names; replace exact known phrases,
    # longest first, only at word boundaries (never inside a Greek word).
    # Unknown data passes through untouched.
    pairs = list(PHRASES) + [(k, v) for k, v in EN.items()
                             if len(k) >= 3 and "{}" not in k
                             and not _is_bare_word(k)]
    pairs += [(k, v) for k, v in _LEARNED.items() if len(k) >= 3]
    out = _replace_phrases(text, sorted(pairs, key=lambda p: -len(p[0])))
    # Greek left over means the segment is not ours: a company name, a page
    # title or an investigator's words that merely contain a known name.
    # Changing part of it would falsify the source, so it stays verbatim.
    return text if _GREEK.search(out) else out


# Items whose value is copied from a source or typed by the investigator.
# It is never translated, even when it happens to equal a catalogue entry.
_SOURCE_VALUE_LABELS = frozenset((
    "Επωνυμία", "Επωνυμία (VIES)", "Διεύθυνση μητρώου (VIES)",
    "Τίτλος σελίδας", "Όνομα αρχείου", "Όνομα/επώνυμο", "ENS όνομα",
    "Όνομα contract (Blockscout)", "Gravatar — εμφανιζόμενο όνομα",
    "VirusTotal — όνομα αρχείου"))


def _is_source_value(label) -> bool:
    return (label in _SOURCE_VALUE_LABELS
            or label in {EN.get(x) for x in _SOURCE_VALUE_LABELS})


# urlscan summary: «N scans · last · IP then · page title». The title is source
# data and may itself contain « · » or Greek, so it is matched last and kept.
_URLSCAN_VALUE = re.compile(
    r"(?P<head>\d+ (?:δημόσιες σαρώσεις|public scans))"
    r"(?: · (?:τελευταία|last): (?P<last>.*?))?"
    r"(?: · (?:IP τότε|IP at the time): (?P<ip>.*?))?"
    r"(?: · (?:τίτλος|title): (?P<title>.*))?", re.DOTALL)


def _urlscan_value_en(value: str) -> str | None:
    match = _URLSCAN_VALUE.fullmatch(value)
    if not match:
        return None
    parts = [translate_text(match["head"], "en")]
    for label, group in (("last", "last"), ("IP at the time", "ip"),
                         ("title", "title")):
        if match[group] is not None:
            parts.append(f"{label}: {match[group]}")
    return " · ".join(parts)


_HOMEPAGE_TITLE = re.compile(r"^(HTTP [^·]*· [^ ]* · )τίτλος: ")

_SCAN_SECTION_TITLE = "Προφίλ σάρωσης & modules"


def _dork_prefixes() -> tuple:
    from . import modules
    return modules.DORK_LABEL_PREFIXES


def _translate_scan(result: dict, lang: str) -> None:
    """Localize the recorded scan profile/module summary in place.

    ``scan`` records stable ids (module id, profile key, skip reason), so
    the English names come from the bilingual tables in ``modules`` rather
    than from string matching. The «Προφίλ σάρωσης & modules» section is
    rebuilt from the translated scan so its composite values stay consistent.
    """
    scan = result.get("scan")
    if not isinstance(scan, dict) or lang != "en":
        return
    from . import modules  # lazy: modules does not depend on i18n
    names = {m["id"]: m["name_en"] for m in modules.MODULES}
    if scan.get("profile") in modules.PROFILE_EN:
        scan["profile_name"] = modules.PROFILE_EN[scan["profile"]]
    for entry in scan.get("modules_used", []) or []:
        if isinstance(entry, dict) and entry.get("id") in names:
            entry["name"] = names[entry["id"]]
    for entry in scan.get("modules_skipped", []) or []:
        if not isinstance(entry, dict):
            continue
        if entry.get("id") in names:
            entry["name"] = names[entry["id"]]
        if entry.get("reason") in modules.REASON_EN:
            entry["reason_label"] = modules.REASON_EN[entry["reason"]]
    for section in result.get("sections", []) or []:
        if section.get("title") not in (
                _SCAN_SECTION_TITLE, translate_text(_SCAN_SECTION_TITLE, lang)):
            continue
        values = (
            f"{scan.get('profile_name', '')} ({scan.get('profile', '')})",
            ", ".join(m["name"] for m in scan.get("modules_used", [])) or "—",
            "; ".join(f"{m['name']}: {m['reason_label']}"
                      for m in scan.get("modules_skipped", []))
            or translate_text("Κανένα", lang),
        )
        for item, value in zip(section.get("items", []), values):
            item["value"] = value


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
        if section.get("warning"):
            section["warning"] = translate_text(section["warning"], lang)
        for item in section.get("items", []):
            verbatim = _is_source_value(item.get("label"))
            item["label"] = translate_text(item.get("label", ""), lang)
            if isinstance(item.get("value"), str) and not verbatim:
                urlscan = (_urlscan_value_en(item["value"])
                           if str(item["label"]).startswith("urlscan.io")
                           else None)
                item["value"] = (urlscan if urlscan is not None
                                 else translate_text(item["value"], lang))
                if str(item["label"]).startswith("Homepage"):
                    # «HTTP 200 · <url> · τίτλος: <page title>»: only the label
                    item["value"] = _HOMEPAGE_TITLE.sub(
                        r"\1title: ", item["value"], count=1)
            if isinstance(item.get("caveat"), str):
                item["caveat"] = translate_text(item["caveat"], lang)
            if isinstance(item.get("provider"), str):
                item["provider"] = translate_text(item["provider"], lang)
        for key in ("links", "tor_links", "timeline"):
            for entry in section.get(key, []) or []:
                if not isinstance(entry, dict):
                    continue
                for field in ("label", "caveat"):
                    if isinstance(entry.get(field), str):
                        entry[field] = translate_text(entry[field], lang)
                label = entry.get("label")
                if isinstance(label, str) and label.startswith(_dork_prefixes()):
                    # Query terms are part of the visible label: use the same
                    # English terms as results produced in English.
                    from . import modules
                    entry["label"] = modules.english_dork_query(label)
    _translate_scan(result, lang)
    result["caveats"] = [translate_text(c, lang) for c in result.get("caveats", [])]
    result["sources"] = [translate_text(s, lang) for s in result.get("sources", [])]
    from . import modules  # lazy: modules does not depend on i18n
    module_names = {m["name_el"]: m["name_en"] for m in modules.MODULES}

    def _translate_provider_entries(obj):
        if isinstance(obj, dict):
            for key in ("provider_status", "source_status"):
                for src in obj.get(key, []) or []:
                    if isinstance(src, dict):
                        if src.get("name"): src["name"] = module_names.get(src["name"]) or translate_text(src["name"], lang)
                        if src.get("detail"): src["detail"] = translate_text(src["detail"], lang)
            for v in obj.values(): _translate_provider_entries(v)
        elif isinstance(obj, list):
            for v in obj: _translate_provider_entries(v)
    _translate_provider_entries(result)
    for src in result.get("source_status", []) or []:
        if isinstance(src, dict) and src.get("name"):
            src["name"] = module_names.get(src["name"]) or translate_text(src["name"], lang)
            if src.get("detail"): src["detail"] = translate_text(src["detail"], lang)
    for entity in result.get("entities", []) or []:
        if isinstance(entity, dict) and isinstance(entity.get("reason"), str):
            entity["reason"] = translate_text(entity["reason"], lang)
    photo = result.get("reverse_photo")
    if isinstance(photo, dict):
        # tool-written guidance of the image result; engine names/URLs stay
        if isinstance(photo.get("caveat"), str):
            photo["caveat"] = translate_text(photo["caveat"], lang)
        if isinstance(photo.get("steps"), list):
            photo["steps"] = [translate_text(x, lang) if isinstance(x, str)
                              else x for x in photo["steps"]]
    for step in result.get("next_steps", []) or []:
        if isinstance(step, dict):
            for key in ("label", "detail"):
                if step.get(key):
                    step[key] = translate_text(step[key], lang)
    return result


def display_result(result, lang: str = DEFAULT_LANG):
    """Result as it should be *shown* in ``lang``.

    Stored evidence is never rewritten: an English view of a result that
    was produced in Greek is a translated display copy, and so is one that
    an English run stored with Greek leftovers before FIX-01. A result
    already in English, or any Greek view, is returned unchanged.
    """
    if (normalize_lang(lang) == "en" and isinstance(result, dict)
            and (result.get("lang") != "en" or _GREEK.search(
                json.dumps(result, ensure_ascii=False)))):
        return translate_result(result, "en")
    return result


def display_investigations(investigations, lang: str = DEFAULT_LANG):
    """Display copies of stored investigation dicts (result + sources)."""
    if normalize_lang(lang) != "en":
        return investigations
    shown_list = []
    for inv in investigations or []:
        result = inv.get("result") if isinstance(inv, dict) else None
        shown = display_result(result, lang)
        if shown is not result:
            inv = {**inv, "result": shown}
            if isinstance(inv.get("sources"), list):
                inv["sources"] = [translate_text(x, lang) if isinstance(x, str)
                                  else x for x in inv["sources"]]
        shown_list.append(inv)
    return shown_list


_AUTO_CASE_TITLE = re.compile(r"Έρευνα #(\d+) — (.*)", re.DOTALL)


def auto_case_title_en(case) -> str | None:
    """English reading of the title the tool generates for an export of an
    investigation that belongs to no case ("Έρευνα #N — <target>", case id
    0).  Only that tool-made title is translated; the target stays verbatim
    and a real case title is never touched."""
    if not isinstance(case, dict) or case.get("id") != 0:
        return None
    match = _AUTO_CASE_TITLE.fullmatch(str(case.get("title") or ""))
    return f"Investigation #{match.group(1)} — {match.group(2)}" if match else None


def add_english_fields(record, lang: str = DEFAULT_LANG):
    """Copy of an exported case/investigation/audit record with English text.

    Status, priority, confidence and audit details are stored in Greek and
    keep their canonical value, which importers rely on. An English export
    adds the readable text next to each one as ``<field>_en``; the stored
    sources and result of an investigation get ``sources_en`` and
    ``result_en`` (display copies — stored evidence and hashes untouched).
    """
    if normalize_lang(lang) != "en" or not isinstance(record, dict):
        return record
    out = dict(record)
    for field in ("status", "priority", "confidence", "details"):
        value = record.get(field)
        if (isinstance(value, str) and _GREEK.search(value)
                and f"{field}_en" not in record):
            out[f"{field}_en"] = translate_text(value, lang)
    title_en = auto_case_title_en(record)
    if title_en:
        out["title_en"] = title_en
    sources = record.get("sources")
    if "sources_en" not in record and isinstance(sources, list) and any(
            isinstance(x, str) and _GREEK.search(x) for x in sources):
        out["sources_en"] = [translate_text(x, lang) if isinstance(x, str)
                             else x for x in sources]
    result = record.get("result")
    if (isinstance(result, dict) and "result_i18n" not in record
            and "result_en" not in record):
        shown = display_result(result, lang)
        if shown is not result and _GREEK.search(
                json.dumps(result, ensure_ascii=False)):
            out["result_en"] = shown
    return out


def add_english_companions(records, lang: str = DEFAULT_LANG):
    """``add_english_fields`` for every dict of a list (API responses and
    exports); Greek and non-dict items are returned unchanged."""
    if normalize_lang(lang) != "en" or not isinstance(records, list):
        return records
    return [add_english_fields(r, lang) for r in records]


def result_variants(result: dict) -> dict:
    """Display variants {el, en} for QA-005 language switching.

    Greek is canonical: an EL result yields both variants.  A stored EN
    result cannot be reverse-translated honestly, so only ``en`` is
    returned and the UI re-renders chrome only for that case.  Variants
    are display copies; stored evidence is never rewritten.
    """
    clean = {k: v for k, v in (result or {}).items() if k != "result_i18n"}
    if clean.get("lang") == "en":
        return {"en": translate_result(clean, "en")}
    return {"el": translate_result(clean, "el"),
            "en": translate_result(clean, "en")}


# 1.1.0 research sources (GLEIF, Bluesky, GitHub repositories, OFAC,
# security.txt).
EN.update({
    'GLEIF (μητρώο LEI)': 'GLEIF (LEI register)',
    'GLEIF — μητρώο LEI': 'GLEIF — LEI register',
    'GLEIF — νομική επωνυμία & LEI': 'GLEIF — legal name & LEI',
    'GLEIF — χώρα & κατάσταση εγγραφής': 'GLEIF — country & registration status',
    'Καμία εγγραφή LEI με αυτή την επωνυμία (πολλές εταιρείες δεν έχουν LEI)': 'No LEI record with this legal name (many companies have no LEI)',
    'GLEIF API (δημόσιο)': 'GLEIF API (public)',
    'Νομική οντότητα (GLEIF)': 'Legal entity (GLEIF)',
    'Bluesky — δημόσια στοιχεία': 'Bluesky — public data',
    'GitHub — πρόσφατα δημόσια repositories': 'GitHub — recent public repositories',
    'Δεν βρέθηκαν δημόσια repositories': 'No public repositories found',
    'Δημόσια API προφίλ (GitLab/Keybase/Hacker News/Mastodon/Bluesky/Chess.com)': 'Public profile APIs (GitLab/Keybase/Hacker News/Mastodon/Bluesky/Chess.com)',
    'Λίστα κυρώσεων OFAC SDN': 'OFAC SDN sanctions list',
    'OFAC SDN (τοπική λίστα)': 'OFAC SDN (local list)',
    'Παραλείφθηκε — δεν υπάρχει τοπική λίστα και η λήψη λιστών είναι απενεργοποιημένη': 'Skipped — there is no local list and list downloads are disabled',
    'Καμία ακριβής ταύτιση στη λίστα της {} — δεν αποτελεί βεβαίωση μη κύρωσης (άλλες γραφές ή λίστες δεν ελέγχθηκαν)': 'No exact match in the list dated {} — this is not a clearance (other spellings and lists were not checked)',
    'διεύθυνση {} στη λίστα': '{} address on the list',
    'ασθενές ψευδώνυμο': 'weak alias',
    'ακριβής ταύτιση ονόματος': 'exact name match',
    'Ταύτιση με λίστα κυρώσεων: ίδιο όνομα δεν σημαίνει ίδιο πρόσωπο ή οντότητα — επαλήθευσε με ημερομηνία γέννησης, χώρα και τα υπόλοιπα στοιχεία της καταχώρησης.': 'Sanctions list match: the same name does not mean the same person or entity — verify with date of birth, country and the other details of the entry.',
    'Δεν βρέθηκε έγκυρο security.txt': 'No valid security.txt found',
})


# 1.2.0 research sources (EU list, TED, Telegram, Diavgeia tax ids).
_LISTS = (("OFAC SDN", "OFAC SDN"), ("Λίστα ΕΕ", "EU list"),
          ("Λίστα ΟΗΕ", "UN list"), ("Λίστα Ην. Βασιλείου", "UK list"))
for _el, _en in _LISTS:
    EN.update({
        f"{_el} — έλεγχος λίστας κυρώσεων": f"{_en} — sanctions list check",
        f"{_el} — όνομα στη λίστα": f"{_en} — listed name",
        f"{_el} — πρόγραμμα & είδος ταύτισης": f"{_en} — programme & match type",
        f"{_el} (τοπική λίστα)": f"{_en} (local list)",
        f"Η τοπική λίστα {_el} είναι {{}} ημερών (η ανανέωση δεν έγινε) — νεότερες καταχωρήσεις δεν ελέγχθηκαν.": f"The local {_en} is {{}} days old (it was not refreshed) — newer entries were not checked.",
    })
EN.update({
    'Λίστα ΕΕ': 'EU list',
    'Λίστα ΟΗΕ': 'UN list',
    'Λίστα Ην. Βασιλείου': 'UK list',
    'Λίστα κυρώσεων ΟΗΕ': 'UN sanctions list',
    'Λίστα κυρώσεων Ην. Βασιλείου': 'UK sanctions list',
    'Λίστα κυρώσεων (OFAC SDN)': 'Sanctions list (OFAC SDN)',
    'Λίστα κυρώσεων ΕΕ': 'EU sanctions list',
    'Λίστες κυρώσεων (OFAC, ΕΕ)': 'Sanctions lists (OFAC, EU)',
    'Λίστες κυρώσεων (OFAC, ΕΕ, ΟΗΕ, Ην. Βασίλειο)': 'Sanctions lists (OFAC, EU, UN, UK)',
    'διεύθυνση σε λίστα κυρώσεων': 'address on a sanctions list',
    'πιθανή ταύτιση σε λίστα κυρώσεων': 'possible match on a sanctions list',
    'TED (ευρωπαϊκές προμήθειες)': 'TED (EU procurement)',
    'TED API (δημόσιο)': 'TED API (public)',
    'TED — ευρωπαϊκές δημόσιες συμβάσεις': 'TED — EU public contracts',
    'TED — σύμβαση με ίδια επωνυμία αναδόχου': 'TED — contract, same winner name',
    'TED — σύμβαση με παρόμοια επωνυμία αναδόχου': 'TED — contract, similar winner name',
    'Δημόσιες συμβάσεις ΕΕ (TED)': 'EU public contracts (TED)',
    'Δεν βρέθηκαν ανακοινώσεις με αυτή την επωνυμία ως ανάδοχο': 'No notices naming this company as winner',
    'Ανακοινώσεις συνολικά: {} (εμφανίζονται έως {})': 'Notices in total: {} (showing up to {})',
    'Telegram — δημόσιο κανάλι': 'Telegram — public channel',
    'συνδρομητές {}': '{} subscribers',
    'Χωρίς δημόσια προεπισκόπηση καναλιού (μπορεί να υπάρχει λογαριασμός ή ιδιωτικό κανάλι — έλεγξε χειροκίνητα)': 'No public channel preview (an account or a private channel may exist — check manually)',
    'Άγνωστο — μη αναγνωρίσιμη απάντηση της πηγής': 'Unknown — unrecognised answer from the source',
    'Δημόσια API προφίλ (GitLab/Keybase/Hacker News/Mastodon/Bluesky/Telegram/Chess.com)': 'Public profile APIs (GitLab/Keybase/Hacker News/Mastodon/Bluesky/Telegram/Chess.com)',
    'Διαύγεια — ΑΦΜ δίπλα στην ίδια επωνυμία': 'Diavgeia — VAT number next to the same name',
    'ΑΦΜ δίπλα στην ίδια επωνυμία σε απόφαση — πιθανό, επαλήθευσέ το': 'VAT number next to the same name in a decision — probable, verify it',
})


# 1.3.0: favicon fingerprint and Common Crawl.
EN.update({
    'Favicon — αποτύπωμα': 'Favicon — fingerprint',
    'Δεν βρέθηκε favicon στο /favicon.ico': 'No favicon found at /favicon.ico',
    'Common Crawl — αρχείο ιστού': 'Common Crawl — web archive',
    '{} καταγραφές στο {}': '{} captures in {}',
    'Καμία καταγραφή στο ευρετήριο {} (καλύπτει μόνο ένα διάστημα συλλογής)':
        'No captures in index {} (it covers one crawl period only)',
    'Common Crawl — hosts που εμφανίζονται': 'Common Crawl — hosts seen',
    'Common Crawl (δημόσιο ευρετήριο)': 'Common Crawl (public index)',
    'Ιστορικό & δημόσιες σαρώσεις (Wayback / urlscan.io / Common Crawl)':
        'History & public scans (Wayback / urlscan.io / Common Crawl)',
})


# 1.4.0: extended username platforms.
EN.update({
    'Εκτεταμένος έλεγχος πλατφορμών': 'Extended platform check',
    'Εκτεταμένος έλεγχος πλατφορμών (κατάλογος Sherlock, MIT)':
        'Extended platform check (Sherlock list, MIT)',
    'Εκτεταμένος έλεγχος πλατφορμών (κατάλογοι Sherlock & Maigret, MIT)':
        'Extended platform check (Sherlock & Maigret lists, MIT)',
    'Προφίλ σε άλλες πλατφόρμες (εκτεταμένος έλεγχος)':
        'Profiles on other platforms (extended check)',
    'Επιπλέον χειροκίνητοι έλεγχοι': 'Further manual checks',
    'εκτεταμένος έλεγχος βρήκε {} προφίλ σε σύνολο {} ακόμη σελίδων':
        'extended check: {} profiles on {} further sites',
    'Άγνωστο ({})': 'Unknown ({})',
    'Δεν βρέθηκε ({})': 'Not found ({})',
    '{}/{} απάντησαν': '{}/{} answered',
})

# 1.5.0: pivot engine (budget, ranking and provenance chain).
EN.update({
    'Προέλευση (αλυσίδα pivot)': 'Provenance (pivot chain)',
    'Βήμα {}': 'Step {}',
    'πηγή: {}': 'source: {}',
    'αναμενόμενο κέρδος {}, κόστος {}': 'expected gain {}, cost {}',
    'αναμενόμενο κέρδος {}, κόστος {}, ήδη σε {} προηγούμενες έρευνες':
        'expected gain {}, cost {}, already in {} earlier investigations',
    'Τρέχει ήδη εκτέλεση pivots σε αυτή την υπόθεση.':
        'A pivot run is already in progress for this case.',
})
EN.update({
    'Αντιφάσεις χρονολογίου (πιθανές)': 'Timeline contradictions (possible)',
    'Αντίφαση χρονολογίου': 'Timeline contradiction',
    'πριν την καταχώρηση {}': 'before the registration of {}',
    'πιθανή επανακαταχώρηση ή προηγούμενος κάτοχος': 'possibly re-registered or previously owned',
})
# 1.5.1: hits confirmed through a site's API.
EN.update({
    'απόδειξη: η απάντηση του API του site, η σελίδα προφίλ δεν δείχνει τον λογαριασμό':
        "evidence: the site's API answer; the profile page does not show the account",
    'επιβεβαίωση από το API του site, η σελίδα ίσως δεν δείχνει προφίλ':
        "confirmed by the site's API, its page may not show a profile",
})

# Recent USDT transfers of a TRON address.
EN.update({
    'Πρόσφατες μεταφορές USDT (TRC20)': 'Recent USDT (TRC20) transfers',
    'Εισερχόμενη μεταφορά USDT': 'Incoming USDT transfer',
    'Εξερχόμενη μεταφορά USDT': 'Outgoing USDT transfer',
    'Μεταφορές USDT': 'USDT transfers',
    'TronGrid — μεταφορές USDT': 'TronGrid — USDT transfers',
    'από {}': 'from {}',
    'προς {}': 'to {}',
    'Η πηγή δεν επέστρεψε επιβεβαιωμένες μεταφορές USDT': 'The source returned no confirmed USDT transfers',
    'Άγνωστο — μη αναμενόμενη μορφή απάντησης': 'Unknown — unexpected answer format',
})

# Findings recorded by hand from a search or a link.
EN.update({
    'Ο σύνδεσμος πρέπει να αρχίζει με http:// ή https://': 'The link must start with http:// or https://',
    'Χειροκίνητοι έλεγχοι': 'Manual checks',
})

# What a homepage's HTML says about how it was built.
EN.update({
    'Ενδείξεις τεχνολογίας (HTML)': 'Technology indications (HTML)',
    'Αναγνωριστικά analytics/tag manager': 'Analytics/tag manager ids',
})


# 1.7.0: local wallet and IP lists.
EN.update({
    'Ransomwhere — αναφορές ransomware': 'Ransomwhere — ransomware reports',
    'Ransomwhere — διεύθυνση σε αναφορά ransomware': 'Ransomwhere — address in a ransomware report',
    'Ransomwhere (αναφορές ransomware)': 'Ransomwhere (ransomware reports)',
    'Ransomwhere (τοπική λίστα)': 'Ransomwhere (local list)',
    'Αναφορές ransomware': 'Ransomware reports',
    'Η διεύθυνση δεν υπάρχει στη λίστα — δεν αποδεικνύει ότι είναι καθαρή': 'The address is not in the list — this does not prove it is clean',
    'άγνωστη οικογένεια': 'unknown family',
    'διεύθυνση σε αναφορά ransomware': 'address in a ransomware report',
    'Οι αναφορές Ransomwhere είναι συλλογικές και όχι δικαστικό εύρημα — επιβεβαίωσε με την αρχική πηγή.': 'Ransomwhere reports are crowdsourced, not a judicial finding — confirm with the original source.',
    'Τοπικές λίστες δικτύων': 'Local network lists',
    'Spamhaus DROP (τοπική λίστα)': 'Spamhaus DROP (local list)',
    'AWS / Cloudflare (τοπική λίστα)': 'AWS / Cloudflare (local list)',
    'Spamhaus DROP — δίκτυα υψηλού κινδύνου': 'Spamhaus DROP — high-risk networks',
    'Η IP ανήκει στο {}': 'The IP belongs to {}',
    'Η IP δεν ανήκει σε δίκτυο της λίστας': 'The IP is not in a listed network',
    'Εύρη IP των AWS / Cloudflare': 'AWS / Cloudflare IP ranges',
    '{} — υποδομή παρόχου, όχι διεύθυνση τελικού χρήστη': '{} — provider infrastructure, not an end user address',
    'Η IP δεν ανήκει στα εύρη των AWS ή Cloudflare': 'The IP is not in the AWS or Cloudflare ranges',
})
for _name in ("Ransomwhere", "Spamhaus DROP", "AWS / Cloudflare"):
    EN[f"Η τοπική λίστα {_name} είναι {{}} ημερών (η ανανέωση δεν έγινε) — νεότερες καταχωρήσεις δεν ελέγχθηκαν."] = \
        f"The local {_name} list is {{}} days old (it was not refreshed) — newer entries were not checked."


# 1.8.0: FBI Wanted and lookalike domains.
EN.update({
    'FBI Wanted (τοπική λίστα)': 'FBI Wanted (local list)',
    'Δημόσιες αναζητήσεις FBI': 'FBI public notices',
    'FBI Wanted — έλεγχος ονόματος': 'FBI Wanted — name check',
    'FBI Wanted — πιθανή ταύτιση ονόματος': 'FBI Wanted — possible name match',
    'FBI Wanted — κατηγορία': 'FBI Wanted — category',
    'καταζητούμενος': 'wanted',
    'στους δέκα πλέον καταζητούμενους': 'on the ten most wanted list',
    'αγνοούμενος': 'missing person',
    'αναζητούνται πληροφορίες (όχι κατηγορούμενος)': 'sought for information (not accused)',
    'Καμία ακριβής ταύτιση ονόματος στη λίστα του FBI': 'No exact name match on the FBI list',
    'Ταύτιση ονόματος με λίστα του FBI δεν σημαίνει ίδιο πρόσωπο — σύγκρινε ημερομηνία γέννησης, φωτογραφία και στοιχεία στη σελίδα.': 'A name match on an FBI list does not mean the same person — compare date of birth, photo and the details on the page.',
    'Η τοπική λίστα FBI Wanted είναι {} ημερών (η ανανέωση δεν έγινε) — νεότερες καταχωρήσεις δεν ελέγχθηκαν.': 'The local FBI Wanted list is {} days old (it was not refreshed) — newer entries were not checked.',
    'Παρόμοια domains': 'Lookalike domains',
    'Παραλείφθηκε — οι έλεγχοι DNS είναι απενεργοποιημένοι': 'Skipped — DNS checks are disabled',
    'Παρόμοια domains (typosquatting)': 'Lookalike domains (typosquatting)',
    'DNS παρόμοια domains': 'DNS lookalike domains',
    'Πιθανό παραπλανητικό: παρόμοιο domain στο DNS': 'Possible lookalike: similar domain resolves in DNS',
    'Παρόμοια domains — χωρίς απάντηση': 'Lookalike domains — no answer',
    '{} από {} ονόματα': '{} of {} names',
    'Κανένα από τα {} ονόματα που δοκιμάστηκαν δεν απαντά': 'None of the {} names tried resolves',
})
