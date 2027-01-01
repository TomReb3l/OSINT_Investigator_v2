"""Case report export: printable HTML, PDF (Greek via embedded DejaVu),
JSON and TXT. Reports are the court-facing artefact, so they include case
metadata, methodology, findings with confidence, sources, UTC timestamps,
evidence SHA-256 hashes and an audit summary.

Protection modes (v2.31.23, see app/redaction.py): ``standard`` full,
``partial`` partially masked, ``strict`` identifiers removed.  The legacy
boolean ``redacted=true`` is treated as ``strict`` (documented in the
redaction summary); an explicit ``protection`` value takes precedence and
an unknown value is rejected.  Every format carries traceability: app
version, case creation time, generation time (UTC), protection mode and
DEMO status."""
from __future__ import annotations

import base64
import html
from urllib.parse import urlsplit
import io
import json
import re
from pathlib import Path

from . import i18n
from .correlation import LABELS_EL
from .db import greek_copy, utcnow
from .paths import VERSION, resource_base
from .redaction import (_DATE_RE, _SHA_RE, _TYPE_CATEGORY, _UUID_RE, _WAYBACK_RE,
                        InvalidProtectionError, RedactionValidationError,
                        Redactor, is_redacted, resolve_protection)

__all__ = ["report_txt", "report_json", "report_html", "report_pdf",
           "dossier_html", "mask_identifiers", "safe_href", "format_utc",
           "InvalidProtectionError", "RedactionValidationError"]


def format_utc(value) -> str:
    """Normalize a stored timestamp to ``YYYY-MM-DD HH:MM:SS UTC``."""
    text = str(value or "").strip()
    if not text:
        return "—"
    if text.endswith(" UTC"):
        return text
    m = re.match(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}(?::\d{2})?)Z?$",
                 text)
    if m:
        time = m.group(2)
        if len(time) == 5:
            time += ":00"
        return f"{m.group(1)} {time} UTC"
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        return f"{text} UTC"
    return text


# Provenance data printed on every report: app version, timestamps, export
# protection.
def _traceability(case, info, demo, generated_at) -> dict:
    return {
        "app": "OSINT Investigator",
        "app_version": VERSION,
        "case_created_at_utc": format_utc(case.get("created_at")),
        "generated_at_utc": format_utc(generated_at),
        "generated_at_iso": str(generated_at),
        "protection": info["protection"],
        "demo": bool(demo or case.get("is_demo")),
    }


def _traceability_lines(trace, info, lang) -> list:
    labels = {
        "el": ("Ιχνηλασιμότητα", "Έκδοση εφαρμογής", "Δημιουργία υπόθεσης",
               "Δημιουργία αναφοράς", "Προστασία εξαγωγής", "DEMO"),
        "en": ("Traceability", "App version", "Case created",
               "Report generated", "Export protection", "DEMO"),
    }[lang if lang in ("el", "en") else "el"]
    yes = "Ναι" if lang == "el" else "Yes"
    no = "Όχι" if lang == "el" else "No"
    return [
        (labels[1], trace["app_version"]),
        (labels[2], trace["case_created_at_utc"]),
        (labels[3], trace["generated_at_utc"]),
        (labels[4], trace["protection"]),
        (labels[5], yes if trace["demo"] else no),
    ]

METHODOLOGY = (
    "Η έρευνα βασίστηκε αποκλειστικά σε δημόσια διαθέσιμες πηγές (OSINT): δημόσιες σελίδες "
    "προφίλ, DNS/RDAP, certificate transparency, δημόσιες υπηρεσίες γεωεντοπισμού IP, "
    "Wayback Machine, urlscan.io, Shodan InternetDB, RIPEstat, δημόσια on-chain δεδομένα "
    "wallet και ανάλυση μορφής τηλεφωνικών αριθμών/IBAN. Δεν έγινε πρόσβαση σε μη δημόσια "
    "δεδομένα, δεν ταυτοποιείται κάτοχος τηλεφώνου/email/IBAN/wallet/πινακίδας οχήματος και δεν εμφανίζονται "
    "κωδικοί ή δεδομένα διαρροών. Όταν μια πηγή δεν απάντησε, αυτό δηλώνεται ρητά ως "
    "«άγνωστο» και όχι ως απουσία ευρήματος. "
    "Κάθε εύρημα φέρει βαθμό βεβαιότητας (επιβεβαιωμένο / πιθανό / ανεπιβεβαίωτο) και hash "
    "SHA-256 του αποθηκευμένου αποτελέσματος για έλεγχο ακεραιότητας (chain of custody). "
    "Οι καταγραφές web διατηρούν HTML, κείμενο και screenshot της σελίδας όπως εμφανίστηκε "
    "τη στιγμή της καταγραφής (UTC), το καθένα με δικό του SHA-256 και manifest hash. "
    "Για κάθε έρευνα καταγράφονται το προφίλ σάρωσης (γρήγορο/πλήρες/παθητικό) και τα "
    "modules που χρησιμοποιήθηκαν ή παραλείφθηκαν και γιατί (απενεργοποιημένα από "
    "διαχειριστή, εκτός προφίλ ή χωρίς API key). Τα API keys δεν περιλαμβάνονται "
    "ποτέ σε αναφορές."
)


def safe_href(url) -> str:
    """Only http/https (and relative) URLs become links; anything else
    (javascript:, data:, file:) is dropped."""
    text = str(url or "").strip()
    if text.lower().startswith(("http://", "https://", "/", "#")):
        return text
    return ""


def _methodology(lang: str) -> str:
    text = i18n.translate_text(METHODOLOGY, lang)
    note = ("Σημείωση γλώσσας: τα ενσωματωμένα αποτελέσματα ερευνών "
            "παρατίθενται στη γλώσσα που αποθηκεύτηκαν και δεν "
            "ξαναμεταφράζονται.")
    return text + " " + i18n.translate_text(note, lang)


def _t(text, lang):
    return i18n.translate_text(text, lang)


def _logo_data_uri() -> str:
    """Small embedded neutral icon for standalone HTML reports/dossiers."""
    try:
        data = (resource_base() / "static" / "logo-osint-128.png").read_bytes()
    except Exception:
        return ""
    if len(data) > 64 * 1024:
        return ""
    return "data:image/png;base64," + base64.b64encode(data).decode()


def _logo_img(size: int = 72) -> str:
    uri = _logo_data_uri()
    if not uri:
        return ""
    return (f'<img alt="OSINT Investigator" width="{size}" '
            f'height="{size}" style="border-radius:50%;vertical-align:middle" '
            f'src="{uri}">')


# Fields of a manual record and their labels, in the order they are printed.
_MANUAL_LABELS = (
    ("portability_provider", "Πάροχος φορητότητας"),
    ("original_provider", "Πάροχος αρχικής εκχώρησης"),
    ("vehicle_status", "Κατάσταση οχήματος"),
    ("insured", "Ασφάλιση"), ("insurance_from", "Ασφάλιση από"),
    ("insurance_to", "Ασφάλιση έως"), ("make", "Κατασκευαστής"),
    ("model", "Τύπος/μοντέλο"), ("color", "Χρώμα"), ("vin", "VIN"),
    ("first_registration", "Πρώτη ταξινόμηση"), ("kteo_result", "ΚΤΕΟ"),
    ("kteo_date", "Ημερομηνία ΚΤΕΟ"), ("kteo_next", "Επόμενο ΚΤΕΟ"),
    ("mileage", "Χιλιόμετρα ΚΤΕΟ"),
)
_FINDING_RESULTS = {"found": "Βρέθηκε", "possible": "Πιθανό",
                    "not-found": "Δεν βρέθηκε"}


def _manual_detail(check: dict, lang: str) -> str:
    """The filled-in fields of one manual record, on one line."""
    parts = []
    if check.get("finding_result") in _FINDING_RESULTS:
        parts.append(_t(_FINDING_RESULTS[check["finding_result"]], lang))
    if check.get("finding_url"):
        parts.append(check["finding_url"])
    parts += [f"{_t(label, lang)}: {check[key]}"
              for key, label in _MANUAL_LABELS if check.get(key)]
    if check.get("ported") not in (None, "", False):
        ported = check["ported"] in (True, "yes")
        parts.append(f"{_t('Σε φορητότητα', lang)}: "
                     f"{_t('Ναι' if ported else 'Όχι', lang)}")
    return " · ".join(parts) or "—"


def _manual_lines(inv: dict, lang: str = "el") -> list[str]:
    """What the investigator recorded by hand, for every export format."""
    checks = inv.get("manual_checks") or []
    if not checks:
        return []
    out = [f"    {_t('Χειροκίνητοι έλεγχοι', lang)}:"]
    for check in checks:
        note = f" · {check['note']}" if check.get("note") else ""
        out.append(
            f"      - {check.get('source', '')} "
            f"({format_utc(check.get('at') or check.get('checked_at'))}, "
            f"{check.get('by') or '—'}): {_manual_detail(check, lang)}{note}")
    return out


def _inv_lines(inv: dict, lang: str = "el") -> list[str]:
    result = inv["result"]
    lines = [
        f"[{inv['id']}] {inv['type'].upper()} — {inv['target']}",
        f"    {_t('Χρόνος (UTC)', lang)}: {format_utc(inv.get('created_at'))} · "
        f"{_t('Ερευνητής', lang)}: {inv['created_by']} · "
        f"{_t('Βεβαιότητα', lang)}: {i18n.display_confidence(inv['confidence'], lang)}",
        f"    SHA-256: {inv['sha256']}",
        _t("    Περίληψη:", lang) + f" {result.get('summary', '')}",
    ]
    for section in result.get("sections", []):
        lines.append(f"    [{section['title']}]")
        if section.get("kind") == "darkweb" and section.get("warning"):
            lines.append(f"      ! {section['warning']}")
        for item in section.get("items", []):
            lines.append(f"      - {item['label']}: {item['value']}" + (f" ({item['url']})" if item.get("url") else ""))
        for link in section.get("links", []):
            lines.append(_t("      - Σύνδεσμος:", lang) + f" {link['label']}: {link['url']}")
    for caveat in result.get("caveats", []):
        lines.append(_t("    ! Επιφύλαξη:", lang) + f" {caveat}")
    if inv.get("sources"):
        lines.append(_t("    Πηγές:", lang) + f" {', '.join(inv['sources'])}")
    lines += _source_status_lines(inv, lang)
    lines += _scan_lines(inv, lang)
    lines += _manual_lines(inv, lang)
    return lines


_STATUS_LABELS = {
    "el": {"success": "επιτυχία", "no-result": "χωρίς αποτέλεσμα",
           "timeout": "timeout", "unavailable": "μη διαθέσιμη",
           "authentication-error": "σφάλμα κλειδιού/πιστοποίησης",
           "quota-exceeded": "εξαντλήθηκε όριο/credits",
           "skipped": "παραλείφθηκε", "failed": "δεν απάντησε",
           "answered": "απάντησε", "link-only": "σύνδεσμος",
           "local": "τοπικός έλεγχος"},
    "en": {"success": "success", "no-result": "no result",
           "timeout": "timeout", "unavailable": "unavailable",
           "authentication-error": "key/authentication error",
           "quota-exceeded": "quota/credits exceeded",
           "skipped": "skipped", "failed": "did not answer",
           "answered": "answered", "link-only": "link only",
           "local": "local check"},
}


def _source_status_lines(inv: dict, lang: str = "el") -> list[str]:
    """QA-008: structured provider statuses in permitted exports."""
    statuses = (inv.get("result") or {}).get("source_status") or []
    if not statuses:
        return []
    labels = _STATUS_LABELS.get(lang, _STATUS_LABELS["el"])
    head = "    Source statuses:" if lang == "en" else "    Κατάσταση πηγών:"
    out = [head]
    for src in statuses:
        if not isinstance(src, dict):
            continue
        label = labels.get(src.get("status"), src.get("status", ""))
        http = f" (HTTP {src['http_status']})" if src.get("http_status") else ""
        out.append(f"      - {src.get('name', '')}: {label}{http}")
    return out


def _has_scan_section(result: dict) -> bool:
    """True when the result already carries the visible «Scan profile &
    modules» section (Greek canonical or English display title)."""
    titles = {i18n._SCAN_SECTION_TITLE,
              i18n.translate_text(i18n._SCAN_SECTION_TITLE, "en")}
    return any(isinstance(s, dict) and s.get("title") in titles
               for s in result.get("sections") or [])


def _scan_lines(inv: dict, lang: str = "el") -> list[str]:
    """Scan profile + modules used/skipped (never any API key).

    Fallback only: investigations store the same facts as a visible
    «Scan profile & modules» section, which every export already renders.
    Printing these lines as well duplicated that section (FIX-08); they
    are emitted just for stored results that lack the section."""
    result = inv.get("result") or {}
    scan = result.get("scan") or {}
    if not scan or _has_scan_section(result):
        return []
    used = ", ".join(m.get("name", m.get("id", ""))
                     for m in scan.get("modules_used", [])) or "—"
    skipped = "; ".join(
        f"{m.get('name', m.get('id', ''))}: {m.get('reason_label', m.get('reason', ''))}"
        for m in scan.get("modules_skipped", [])) or _t("Κανένα", lang)
    return [
        _t("    Προφίλ σάρωσης:", lang)
        + f" {scan.get('profile_name', '')} ({scan.get('profile', '')})",
        _t("    Modules που χρησιμοποιήθηκαν:", lang) + f" {used}",
        _t("    Modules που παραλείφθηκαν:", lang) + f" {skipped}",
    ]


def _evidence_lines(ev: dict, lang: str = "el") -> list[str]:
    return [
        f"[{ev['id']}] {_t('ΚΑΤΑΓΡΑΦΗ WEB', lang)} — {ev['final_url']}",
        f"    {_t('Τίτλος', lang)}: {ev.get('title') or '—'}",
        f"    {_t('Ζητήθηκε', lang)}: {ev['url']} · HTTP {ev.get('status_code')} · "
        f"{_t('Καταγραφή', lang)}: {format_utc(ev.get('captured_at'))} "
        f"{_t('από', lang)} {ev['captured_by']}",
        f"    SHA-256 HTML: {ev.get('html_sha256') or '—'}",
        f"    SHA-256 screenshot: {ev.get('screenshot_sha256') or _t('— (μη διαθέσιμο)', lang)}",
        f"    SHA-256 {_t('κειμένου', lang)}: {ev.get('text_sha256') or '—'}",
        f"    SHA-256 manifest: {ev.get('manifest_sha256') or '—'}",
        f"    {_t('Σημείωση', lang)}: {ev.get('note') or '—'}",
    ]


def _public_evidence(evidence: list | None) -> list[dict]:
    """Evidence dicts without internal filesystem paths, for JSON export."""
    return [{k: v for k, v in ev.items() if not k.startswith("_")}
            for ev in (evidence or [])]


def _note_label(n: dict, lang: str) -> str:
    """Investigator-authored note heading: pin/title/tags/entity."""
    parts = []
    if n.get("pinned"):
        parts.append("📌")
    if n.get("title"):
        parts.append(str(n["title"]))
    tags = n.get("tags") or []
    if isinstance(tags, str):
        tags = []
    names = [t.get("name", "") if isinstance(t, dict) else str(t)
             for t in tags]
    if names:
        parts.append(" ".join("#" + x for x in names if x))
    if n.get("entity_ref"):
        parts.append(str(n["entity_ref"]))
    if n.get("investigation_id"):
        parts.append(f"#{n['investigation_id']}")
    return " · ".join(parts)


def _note_sep(label: str) -> str:
    """Colon between a note heading and its body, unless the heading already
    ends in one: a title «Findings:» must not render as «Findings::», which
    the validator reads as the IPv6 address «::» (FIX-17)."""
    return "" if label.rstrip().endswith(":") else ":"


def _in_greek(investigation: dict) -> dict:
    """The investigation with its Greek display copy, where one was stored."""
    if (investigation.get("result") or {}).get("lang") != "en":
        return investigation
    greek = greek_copy(investigation["id"])
    return {**investigation, "result": greek} if greek else investigation


def _localize_for_export(investigations, audit, lang):
    """Display copies of stored investigations/audit rows in ``lang``.

    Stored evidence keeps the language it was produced in, so an English
    export of an investigation that was run in Greek would otherwise mix
    English report chrome with Greek findings. Human-readable exports
    (TXT/HTML/PDF/dossier) therefore render the English display variant;
    stored rows, hashes and the machine-readable JSON record are untouched.
    """
    if i18n.normalize_lang(lang) != "en":
        return [_in_greek(i) for i in investigations or []], audit
    localized = i18n.display_investigations(investigations, lang)
    rows = [({**a, "details": i18n.translate_text(a.get("details") or "", "en")}
             if isinstance(a, dict) else a) for a in audit or []]
    return localized, rows


_SECTION_CONTENT_KEYS = ("items", "links", "tor_links", "timeline",
                         "ready_queries", "warning")


def _query_masked(original, redacted) -> bool:
    """True when masking changed the query string or fragment of a URL,
    i.e. the link searches for a masked identifier."""
    if not isinstance(original, str) or not isinstance(redacted, str) \
            or original == redacted:
        return False
    a, b = urlsplit(original), urlsplit(redacted)
    return (a.query, a.fragment) != (b.query, b.fragment)


def _omit_masked_search_links(originals, redacted):
    """Partial/strict exports: drop search links whose query is a masked
    identifier (FIX-03, option 2).

    The query of such a link is e.g. ``GR16 ** ** 0695``: it cannot find
    anything, it only exposes a fragment of the identifier to a third-party
    search engine on click, and its URL-encoded digits sit next to the next
    row in the PDF text layer, where the (unchanged) phone check
    mis-reads them as a phone number. Only links are removed, never data:
    ``originals`` and the stored investigations are not modified, links
    whose masking touched only the path (profile pages) are kept, and a
    section left with no content because of this is dropped."""
    out = []
    for before, after in zip(originals, redacted):
        # ``result_en`` is the English display copy of ``result`` (FIX-23)
        # and carries the same links, so it gets the same treatment.
        for key in ("result", "result_en"):
            after = _omit_links_of(before, after, key)
        out.append(after)
    return out


# Protected exports drop search links whose query contains a masked identifier.
def _omit_links_of(before, after, key):
    result = after.get(key) if isinstance(after, dict) else None
    sections = result.get("sections") if isinstance(result, dict) else None
    if not isinstance(sections, list):
        return after
    old_sections = ((before.get(key) or {}).get("sections")
                    if isinstance(before, dict) else None) or []
    kept = []
    for index, section in enumerate(sections):
        old = old_sections[index] if index < len(old_sections) else {}
        links = section.get("links") if isinstance(section, dict) else None
        if not isinstance(links, list) or not links:
            kept.append(section)
            continue
        old_links = old.get("links") or []
        keep = [link for i, link in enumerate(links)
                if not (isinstance(link, dict) and i < len(old_links)
                        and _query_masked(old_links[i].get("url"),
                                          link.get("url")))]
        if len(keep) == len(links):
            kept.append(section)
            continue
        section = {**section, "links": keep}
        if any(section.get(k) for k in _SECTION_CONTENT_KEYS):
            kept.append(section)
    return {**after, key: {**result, "sections": kept}}


# Keys the redactor deliberately leaves untouched (and the structure check
# skips) but whose value is typed by the investigator.  The rendered prose is
# no longer matched against usernames word by word (see _body_redactor), so
# these are checked here, on the data itself.
_USER_CONTROLLED_PRESERVED = frozenset({"reference"})


# Extra pass over free text typed by users before a protected export is
# released.
def _check_user_controlled_fields(value, redactor, _key=""):
    if not is_redacted(redactor.mode):
        return
    if isinstance(value, dict):
        for key, item in value.items():
            _check_user_controlled_fields(item, redactor, str(key).lower())
    elif isinstance(value, (list, tuple)):
        for item in value:
            _check_user_controlled_fields(item, redactor, _key)
    elif isinstance(value, str) and _key in _USER_CONTROLLED_PRESERVED:
        redactor.validate(value)


def _prepare(case, investigations, notes, audit, evidence,
             protection=None, redacted=False, extra=None, lang=None,
             context=None):
    """Field-aware redaction + validation for one export.

    Returns (case, investigations, notes, audit, evidence, extra, info,
    redactor).  Raises InvalidProtectionError for an unknown mode and
    RedactionValidationError when a full identifier would survive a
    partial/strict export (the export is then blocked)."""
    mode, legacy = resolve_protection(protection, redacted)
    redactor = Redactor(mode)
    redactor.demo_case = case.get("is_demo") == 1
    extra = extra or {}
    if lang is not None and i18n.normalize_lang(lang) == "en":
        title_en = i18n.auto_case_title_en(case)
        if title_en:  # tool-made title of a case-less investigation export
            case = {**case, "title": title_en}
    if lang is not None:
        # Display copies may omit the original target labels and source URLs.
        if is_redacted(mode):
            redactor.collect_context((investigations, audit))
        investigations, audit = _localize_for_export(
            investigations, audit, lang)
    for value in (case, investigations, notes, audit, evidence,
                  *extra.values(), context):
        redactor.collect_context(value)
    ev = []
    for item in evidence or []:
        item = dict(item)
        if is_redacted(mode):
            item["_screenshot_path"] = ""
            item["has_screenshot"] = False
        ev.append(item)
    prepared = [redactor.redact_structure(v) for v in
                (case, investigations, notes, audit, ev)]
    if is_redacted(mode):
        prepared[1] = _omit_masked_search_links(investigations, prepared[1])
    prepared_extra = {k: redactor.redact_structure(v)
                      for k, v in extra.items()}
    for value in (*prepared, *prepared_extra.values()):
        redactor.validate(value)
        _check_user_controlled_fields(value, redactor)
    info = redactor.summary(legacy_redacted=legacy)
    return (*prepared, prepared_extra, info, redactor)


def _redaction_banner(info, lang: str) -> str:
    if not info or not info.get("redacted"):
        return ""
    categories = ", ".join(f"{k}:{v}" for k, v in
                           info.get("categories", {}).items())
    if lang == "en":
        head = ("PARTIALLY REDACTED EXPORT (partial)"
                if info["protection"] == "partial"
                else "REDACTED EXPORT (strict)")
        return (f"{head} — {info['masked_fields']} field(s) masked"
                + (f" ({categories})" if categories else "")
                + "; screenshots excluded; stored data unchanged.")
    head = ("ΜΕΡΙΚΩΣ ΑΝΩΝΥΜΟΠΟΙΗΜΕΝΗ ΕΞΑΓΩΓΗ (partial)"
            if info["protection"] == "partial"
            else "ΑΝΩΝΥΜΟΠΟΙΗΜΕΝΗ ΕΞΑΓΩΓΗ (strict)")
    return (f"{head} — καλύφθηκαν {info['masked_fields']} πεδία"
            + (f" ({categories})" if categories else "")
            + "· screenshots εκτός· τα αποθηκευμένα δεδομένα δεν άλλαξαν.")


def _demo_banner(trace, lang: str) -> str:
    if not trace.get("demo"):
        return ""
    return ("DEMO EXPORT — demo/ephemeral data, not a real case."
            if lang == "en" else
            "ΕΞΑΓΩΓΗ DEMO — δεδομένα επίδειξης/εφήμερα, όχι πραγματική υπόθεση.")


_URL_IN_TEXT = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
_URL_ATTRS = frozenset({"href", "src", "action", "formaction", "poster",
                        "data", "cite", "srcset"})


def _body_redactor(redactor):
    """Validator for the *prose* of a rendered document.

    Known investigator/target usernames are matched as whole words, so in the
    rendered prose they collide with the export's own fixed vocabulary
    (labels such as "DEMO"/"Status"/"Case", JSON keys such as "id"/"type",
    redaction categories such as "email:2", CSS classes): an e-mail target
    ``demo@example.com`` registers the username ``demo`` and then every
    protected export of it was blocked.  Every data string has already been
    scrubbed and strictly validated field by field in ``_prepare`` (username
    check included), so the rendered prose can only contain such a word from
    the template.  Every other category (e-mail, phone, IBAN, ...) and the
    investigator names are still enforced here, and usernames remain enforced
    on every link destination (``_check_text``)."""
    body = Redactor(redactor.mode, (), redactor.known_names)
    body.known_phones = redactor.known_phones
    # Also check derived spellings in prose. The template supplies the literal
    # type "person" itself. Raw fields and destinations retain all fragments.
    template_words = {"person", "demo"} if redactor.demo_case else {"person"}
    body.persons.words.update(redactor.persons.words - template_words)
    body.persons.inside.update(redactor.persons.inside - template_words)
    body.persons.initials.update(redactor.persons.initials)
    body.known_targets = {name: kind for name, kind in redactor.known_targets.items()
                          if kind in ("company", "registry", "registry_word")}
    return body


def _check_text(text, redactor, body=None):
    """Validate rendered ``text``: prose with the body validator, every URL
    inside it with the full validator (usernames included)."""
    body = body or _body_redactor(redactor)
    body.validate(text)
    # same placeholder handling as the validator ("…/[removed]" is not a path)
    scan = _PLACEHOLDER.sub(" ", text)
    for url in _URL_IN_TEXT.findall(scan):
        _check_destination(url, redactor)


def _check_destination(value, redactor):
    """Full validation (usernames included) of a link destination, also
    after repeated percent-decoding."""
    from urllib.parse import unquote
    text = str(value)
    for _ in range(4):
        redactor.validate(text)
        decoded = unquote(text)
        if decoded == text:
            return
        text = decoded
    raise RedactionValidationError(["encoding"], redactor.mode)


def _strip_title_prefix(value):
    """PDF /Title is "<fixed prefix> — <case title>": validate (with the
    usernames) the case title only; the fixed prefix is template text."""
    text = str(value)
    for lang in ("el", "en"):
        prefix = f"{_t('Αναφορά υπόθεσης', lang)} — "
        if text.startswith(prefix):
            return text[len(prefix):]
    return text


def _scalars(value):
    """Every key and scalar value of a decoded JSON payload, as text."""
    if isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _scalars(item)
    elif isinstance(value, list):
        for item in value:
            yield from _scalars(item)
    elif value is not None and not isinstance(value, bool):
        yield str(value)


_PLACEHOLDER = re.compile(r"\[[a-z]+ removed\]|\[removed\]|\[file removed\]")
# Technical values the validator recognises and ignores when they are whole.
_WRAPPABLE = (_WAYBACK_RE, _UUID_RE, _SHA_RE,
              _DATE_RE, re.compile(r"\d{4}-\d{2}-\d{2}"), _PLACEHOLDER)


def _wrappable_tokens(source) -> set:
    return {m.group(0) for text in _scalars(source) for rx in _WRAPPABLE
            for m in rx.finditer(text)}


def _unwrap(text: str, tokens: set) -> str:
    """Rejoin ``tokens`` that the PDF layout broke across lines.

    A wrapped Wayback timestamp reads as a phone number, a wrapped UUID as an
    IBAN and a wrapped "/[removed]" as a surviving URL path. Only exact values
    present in the export data are rejoined; every other line break, and every
    validation pattern, stays as it is."""
    for token in sorted(tokens, key=len, reverse=True):
        pattern = r"(?:[ \t]*\n[ \t]*)?".join(map(re.escape, token))
        text = re.sub(pattern, lambda _m: token, text)
    return text


def _validate_rendered(document, redactor, source=None):
    """Check user-visible output and link destinations before delivery.

    ``source`` is the redacted data behind a PDF (see ``_unwrap``)."""
    if not is_redacted(redactor.mode):
        return document
    from urllib.parse import unquote

    body = _body_redactor(redactor)

    def check(value, destination=False):
        if destination:
            return _check_destination(value, redactor)
        text = str(value)
        for _ in range(4):
            _check_text(text, redactor, body)
            decoded = unquote(text)
            if decoded == text:
                return
            text = decoded
        raise RedactionValidationError(["encoding"], redactor.mode)

    try:
        if isinstance(document, bytes):
            from pypdf import PdfReader
            reader = PdfReader(io.BytesIO(document), strict=True)
            if not reader.pages:
                raise ValueError("empty PDF")
            for key, value in (reader.metadata or {}).items():
                if key == "/Title":  # the only metadata field with case data
                    check(_strip_title_prefix(value), destination=True)
                elif key not in ("/CreationDate", "/ModDate"):
                    check(value)
            tokens = _wrappable_tokens(source)
            for page in reader.pages:
                check(_unwrap(page.extract_text(), tokens))
                for ref in page.get("/Annots", []):
                    annotation = ref.get_object()
                    check(annotation.get("/Contents", ""), destination=True)
                    action = annotation.get("/A")
                    if action:
                        check(action.get_object().get("/URI", ""),
                              destination=True)
        else:
            from html.parser import HTMLParser

            class Inspect(HTMLParser):
                style = False

                def handle_endtag(self, tag):
                    if tag == "style":
                        self.style = False
                def handle_starttag(self, tag, attrs):
                    self.style = tag == "style"
                    for key, value in attrs:
                        if value and not (key == "src" and value.startswith("data:image/")):
                            check(value, destination=key in _URL_ATTRS)

                def handle_data(self, data):
                    if not self.style:
                        check(data)

                handle_comment = handle_data

            parser = Inspect()
            parser.feed(document)
            parser.close()
    except RedactionValidationError:
        raise
    except Exception as exc:
        raise RedactionValidationError(["rendered-output"],
                                       redactor.mode) from exc
    return document


# --- Plain text, JSON and HTML renderings of the same case data ---
# All of them go through _prepare, where redaction is applied.
def report_txt(case: dict, investigations: list, notes: list, audit: list,
               evidence: list | None = None, lang: str = "el",
               redacted: bool = False, protection: str | None = None,
               demo: bool = False, generated_at: str | None = None,
               context: list | None = None) -> str:
    lang = i18n.normalize_lang(lang)
    generated_at = generated_at or utcnow()
    (case, investigations, notes, audit, evidence, _extra, redaction,
     _redactor) = _prepare(case, investigations, notes, audit, evidence,
                           context=context,
                           protection=protection, redacted=redacted,
                           lang=lang)
    trace = _traceability(case, redaction, demo, generated_at)
    out = [
        _t("OSINT INVESTIGATOR — ΑΝΑΦΟΡΑ ΥΠΟΘΕΣΗΣ", lang),
        *([_demo_banner(trace, lang)] if trace["demo"] else []),
        *([_redaction_banner(redaction, lang)]
          if redaction["redacted"] else []),
        "=" * 60,
        f"{_t('Υπόθεση', lang)}: {case['title']}",
        f"{_t('Αριθμός αναφοράς', lang)}: {case.get('reference') or '—'}",
        f"{_t('Κατάσταση', lang)}: {_t(case['status'], lang)} · {_t('Δημιουργία', lang)}: {format_utc(case.get('created_at'))} {_t('από', lang)} {case.get('created_by') or '—'}",
        f"{_t('Νομική βάση / εξουσιοδότηση', lang)}: {case.get('legal_basis') or '—'}",
        f"{_t('Περιγραφή', lang)}: {case.get('description') or '—'}",
        "",
        _t("ΙΧΝΗΛΑΣΙΜΟΤΗΤΑ", lang) if lang == "el" else "TRACEABILITY",
        *[f"{label}: {value}"
          for label, value in _traceability_lines(trace, redaction, lang)],
        "",
        _t("ΜΕΘΟΔΟΛΟΓΙΑ", lang),
        _methodology(lang),
        "",
        f"{_t('ΕΡΕΥΝΕΣ / ΑΠΟΔΕΙΚΤΙΚΟ ΥΛΙΚΟ', lang)} ({len(investigations)})",
        "-" * 60,
    ]
    for inv in investigations:
        out += _inv_lines(inv, lang) + [""]
    evidence = evidence or []
    out += [f"{_t('ΑΠΟΔΕΙΚΤΙΚΟ ΥΛΙΚΟ WEB', lang)} ({len(evidence)})", "-" * 60]
    for ev in evidence:
        out += _evidence_lines(ev, lang) + [""]
    out += [f"{_t('ΣΗΜΕΙΩΣΕΙΣ', lang)} ({len(notes)})", "-" * 60]
    out.append(_t("Περιεχόμενο ερευνητή — οι σημειώσεις είναι δικές του καταγραφές, όχι ευρήματα πηγών.", lang))
    for n in notes:
        label = _note_label(n, lang)
        out.append(f"- [{format_utc(n.get('created_at'))}] {n.get('author') or '—'}"
                   + (f" · {label}" if label else "")
                   + f"{_note_sep(label)} {n['body']}")
    out += ["", f"{_t('ΣΥΝΟΨΗ AUDIT LOG', lang)} ({len(audit)} {_t('εγγραφές', lang)})", "-" * 60]
    for a in audit:
        out.append(f"- [{format_utc(a.get('ts'))}] {a.get('actor') or '—'} · {a['action']} · {_t(a.get('details', ''), lang)}")
    text = "\n".join(out) + "\n"
    _check_text(text, _redactor)
    return text


def report_json(case: dict, investigations: list, notes: list, audit: list,
                evidence: list | None = None, lang: str = "el",
                redacted: bool = False, protection: str | None = None,
               demo: bool = False, generated_at: str | None = None,
               context: list | None = None) -> str:
    lang = i18n.normalize_lang(lang)
    generated_at = generated_at or utcnow()
    # English companions are made from the stored text *before* masking and
    # then masked with the rest of the record: translating text that already
    # holds "[ip removed]" or "***37" cannot match the sentence templates.
    investigations = i18n.add_english_companions(investigations, lang)
    audit = i18n.add_english_companions(audit, lang)
    (case, investigations, notes, audit, evidence, _extra, redaction,
     _redactor) = _prepare(case, investigations, notes, audit, evidence,
                           context=context,
                           protection=protection, redacted=redacted)
    trace = _traceability(case, redaction, demo, generated_at)
    payload = {
        "case": i18n.add_english_fields(case, lang),
        "lang": lang, "methodology": _methodology(lang),
        "exported_at_utc": trace["generated_at_utc"],
        "exported_at_iso": trace["generated_at_iso"],
        "traceability": trace, "protection": redaction["protection"],
        "demo": trace["demo"], "redaction": redaction,
        "investigations": [i18n.add_english_fields(inv, lang)
                           for inv in investigations],
        "web_evidence": _public_evidence(evidence),
        "notes": notes,
        "audit_log": [i18n.add_english_fields(a, lang) for a in audit]}
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    # Validate the decoded keys and values, not the serialized text: there the
    # escape "\\n" glues an "n" to the next word ("\\nat 2026" reads as a plate)
    # and also hides a real identifier that starts a line.
    body = _body_redactor(_redactor)
    for item in _scalars(json.loads(text)):
        _check_text(item, _redactor, body)
    return text


def report_html(case: dict, investigations: list, notes: list, audit: list,
                evidence: list | None = None, lang: str = "el",
                redacted: bool = False, protection: str | None = None,
               demo: bool = False, generated_at: str | None = None,
               context: list | None = None) -> str:
    lang = i18n.normalize_lang(lang)
    generated_at = generated_at or utcnow()
    (case, investigations, notes, audit, evidence, _extra, redaction,
     _redactor) = _prepare(case, investigations, notes, audit, evidence,
                           context=context,
                           protection=protection, redacted=redacted,
                           lang=lang)
    trace = _traceability(case, redaction, demo, generated_at)
    e = html.escape
    inv_html = ""
    for inv in investigations:
        result = inv["result"]
        sections = ""
        for section in result.get("sections", []):
            rows = "".join(
                f"<tr><td>{e(i['label'])}</td><td>{e(i['value'])}"
                + (f' <a href="{e(safe_href(i["url"]))}">{e(_t("σύνδεσμος", lang))}</a>' if safe_href(i.get("url")) else "") + "</td></tr>"
                for i in section.get("items", [])
            )
            links = "".join(f'<li><a href="{e(safe_href(l["url"]))}">{e(l["label"])}</a> — {e(l["url"])}</li>'
                            for l in section.get("links", []))
            if section.get("kind") == "darkweb":
                warn = (f'<p class="darkweb-warning">{e(section.get("warning", ""))}</p>'
                        if section.get("warning") else "")
                sections += (f'<div class="darkweb-section">'
                             f"<h4>{e(section['title'])}</h4>{warn}")
            else:
                sections += f"<h4>{e(section['title'])}</h4>"
            if section.get("kind") == "darkweb":
                queries = "".join(
                    f"<li><code>{e(q)}</code></li>"
                    for q in section.get("ready_queries", []))
                if queries:
                    sections += f"<ul>{queries}</ul>"
                timeline = "".join(
                    f"<li><b>{e(row.get('date', ''))}</b> · "
                    f"{e(row.get('source', ''))} · "
                    f"{e(row.get('label', ''))} · "
                    f"{e(row.get('confidence', 'unknown'))} · "
                    f"{e(row.get('caveat', ''))}</li>"
                    for row in section.get("timeline", []))
                if timeline:
                    sections += f"<ol>{timeline}</ol>"
            if rows:
                sections += f"<table>{rows}</table>"
            if links:
                sections += f"<ul>{links}</ul>"
            if section.get("kind") == "darkweb":
                tor_links = "".join(
                    f'<li><a href="{e(safe_href(l["url"]))}">'
                    f'{e(l["label"])}</a> — {e(l["url"])}</li>'
                    for l in section.get("tor_links", []))
                if tor_links:
                    sections += f"<ul>{tor_links}</ul>"
                sections += "</div>"
        caveats = "".join(f"<li>{e(c)}</li>" for c in result.get("caveats", []))
        inv_html += f"""
        <section class="inv">
          <h3>[{inv['id']}] {e(inv['type'].upper())} — {e(inv['target'])}</h3>
          <p class="meta">{e(_t('Χρόνος (UTC)', lang))}: {e(format_utc(inv.get('created_at')))} · {e(_t('Ερευνητής', lang))}: {e(inv.get('created_by') or '—')}
             · {e(_t('Βεβαιότητα', lang))}: <b>{e(i18n.display_confidence(inv['confidence'], lang))}</b><br>SHA-256: <code>{e(inv['sha256'])}</code></p>
          <p>{e(result.get('summary', ''))}</p>
          {sections}
          {f'<p><b>{e(_t("Επιφυλάξεις", lang))}:</b></p><ul>{caveats}</ul>' if caveats else ''}
          <p class="meta">{e(_t('Πηγές', lang))}: {e(', '.join(inv.get('sources', [])))}<br>
          {e(' · '.join(line.strip() for line in _source_status_lines(inv, lang)))}<br>
          {e(' · '.join(line.strip() for line in _scan_lines(inv, lang)))}</p>
          {"".join(f"<p class='meta'>{e(line.strip())}</p>" for line in _manual_lines(inv, lang))}
        </section>"""
    evidence = evidence or []
    evidence_html = ""
    for ev in evidence:
        shot_html = ""
        shot_path = ev.get("_screenshot_path") or ""
        if shot_path:
            try:
                data = Path(shot_path).read_bytes()
                if len(data) <= 2 * 1024 * 1024:
                    shot_html = (f'<p><img alt="Screenshot #{ev["id"]}" '
                                 f'style="max-width:100%;border:1px solid #999" '
                                 f'src="data:image/png;base64,{base64.b64encode(data).decode()}"></p>')
            except Exception:
                shot_html = ""
        rows = "".join(f"<tr><td>{e(line.split(':', 1)[0].strip())}</td>"
                       f"<td>{e(line.split(':', 1)[1].strip()) if ':' in line else ''}</td></tr>"
                       for line in _evidence_lines(ev, lang)[1:])
        evidence_html += f"""
        <section class="inv">
          <h3>[{ev['id']}] {e(_t('Καταγραφή web', lang))} — {e(ev['final_url'])}</h3>
          <table>{rows}</table>
          {shot_html}
          <p class="meta">{e(_t('Απόσπασμα κειμένου', lang))}: {e((ev.get('text_excerpt') or '')[:600])}</p>
        </section>"""
    notes_html = "".join(
        f"<li>[{e(format_utc(n.get('created_at')))}] <b>{e(n.get('author') or '—')}</b>"
        + (f" · {e(_note_label(n, lang))}" if _note_label(n, lang) else "")
        + f"{_note_sep(_note_label(n, lang))} {e(n['body'])}</li>" for n in notes)
    audit_html = "".join(
        f"<tr><td>{e(format_utc(a.get('ts')))}</td><td>{e(a.get('actor') or '—')}</td><td>{e(a['action'])}</td><td>{e(_t(a.get('details', ''), lang))}</td></tr>"
        for a in audit)
    document = f"""<!DOCTYPE html>
<html lang="{lang}"><head><meta charset="utf-8">
<title>{e(_t('Αναφορά υπόθεσης', lang))} — {e(case['title'])}</title>
<style>
 body {{ font-family: "DejaVu Sans", sans-serif; margin: 2rem; color: #111; line-height: 1.5; }}
 .darkweb-section {{ border: 2px solid #7c3aed; border-radius: 8px; padding: .6rem; margin: .8rem 0; background: #f5f0ff; }}
 .darkweb-warning {{ border: 1px solid #b45309; padding: .5rem; background: #fffbeb; font-weight: 600; overflow-wrap: anywhere; }}

 table {{ border-collapse: collapse; width: 100%; max-width: 100%; table-layout: fixed; margin: .5rem 0 1rem; }}
 td, th {{ border: 1px solid #bbb; padding: .35rem .5rem; vertical-align: top; font-size: .92rem; min-width: 0; overflow-wrap: anywhere; }}
 td:first-child {{ width: 30%; font-weight: 600; background: #f4f4f4; }}
 .inv {{ border: 1px solid #999; border-radius: 6px; padding: 1rem; margin: 1rem 0; page-break-inside: avoid; }}
 .meta {{ color: #444; font-size: .88rem; }} code {{ word-break: break-all; }}
 @media print {{ body {{ margin: 1cm; }} a {{ color: #111; text-decoration: none; }} }}
</style></head><body>
<h1>{_logo_img(64)} OSINT Investigator — {e(_t('Αναφορά υπόθεσης', lang))}</h1>
{f'<p class="demo-banner" style="border:2px solid #1d4ed8;background:#eff6ff;padding:.7rem;font-weight:700">{e(_demo_banner(trace, lang))}</p>' if trace["demo"] else ''}
{f'<p class="redacted-banner" style="border:2px solid #b45309;background:#fffbeb;padding:.7rem;font-weight:700">{e(_redaction_banner(redaction, lang))}</p>' if redaction["redacted"] else ''}
<table>
 <tr><td>{e(_t('Υπόθεση', lang))}</td><td>{e(case['title'])}</td></tr>
 <tr><td>{e(_t('Αριθμός αναφοράς', lang))}</td><td>{e(case.get('reference') or '—')}</td></tr>
 <tr><td>{e(_t('Κατάσταση', lang))}</td><td>{e(_t(case['status'], lang))}</td></tr>
 <tr><td>{e(_t('Δημιουργία', lang))}</td><td>{e(format_utc(case.get('created_at')))} {e(_t('από', lang))} {e(case.get('created_by') or '—')}</td></tr>
 <tr><td>{e(_t('Νομική βάση / εξουσιοδότηση', lang))}</td><td>{e(case.get('legal_basis') or '—')}</td></tr>
 <tr><td>{e(_t('Περιγραφή', lang))}</td><td>{e(case.get('description') or '—')}</td></tr>
</table>
<h2>{e(_t('Ιχνηλασιμότητα', lang))}</h2>
<table>{''.join(f"<tr><td>{e(label)}</td><td>{e(value)}</td></tr>" for label, value in _traceability_lines(trace, redaction, lang))}</table>
<h2>{e(_t('Μεθοδολογία', lang))}</h2><p>{e(_methodology(lang))}</p>
<h2>{e(_t('Έρευνες / αποδεικτικό υλικό', lang))} ({len(investigations)})</h2>
{inv_html or f'<p>{e(_t("Καμία έρευνα.", lang))}</p>'}
<h2>{e(_t('Αποδεικτικό υλικό web', lang))} ({len(evidence)})</h2>
{evidence_html or f'<p>{e(_t("Καμία καταγραφή web.", lang))}</p>'}
<h2>{e(_t('Σημειώσεις', lang))} ({len(notes)})</h2><ul>{notes_html or '<li>—</li>'}</ul>
<h2>{e(_t('Σύνοψη audit log', lang))} ({len(audit)} {e(_t('εγγραφές', lang))})</h2>
<table><tr><th>{e(_t('Χρόνος (UTC)', lang))}</th><th>{e(_t('Χρήστης', lang))}</th><th>{e(_t('Ενέργεια', lang))}</th><th>{e(_t('Λεπτομέρειες', lang))}</th></tr>{audit_html}</table>
</body></html>"""
    return _validate_rendered(document, _redactor)


def _pdf_clean(text) -> str:
    """Plain text for PDF: no markdown, no emoji/missing-glyph symbols."""
    out = str(text if text is not None else "")
    out = out.replace("📌", "[pinned]").replace("✓", "[done]") \
        .replace("☐", "[ ]").replace("⚠", "!").replace("★", "*") \
        .replace("☆", "*")
    out = re.sub(r"[\U0001F000-\U0001FAFF☀-➿]", "", out)
    # exact «**» pairs only: longer runs are masks («fe80:****», FIX-18)
    out = re.sub(r"(?<!\*)\*\*(?!\*)(.+?)(?<!\*)\*\*(?!\*)", r"\1", out,
                 flags=re.DOTALL)
    out = re.sub(r"__(.+?)__", r"\1", out, flags=re.DOTALL)
    out = out.replace("`", "")
    out = re.sub(r"(?m)^\s{0,3}#{1,6}\s+", "", out)
    return out.strip()


def report_pdf(case: dict, investigations: list, notes: list, audit: list,
               evidence: list | None = None, lang: str = "el",
               redacted: bool = False, protection: str | None = None,
               demo: bool = False,
               generated_at: str | None = None,
               context: list | None = None) -> bytes:
    """Professional PDF: headings, tables, header/footer, page numbers,
    wrapped long URLs, embedded DejaVu Sans so Greek renders anywhere."""
    lang = i18n.normalize_lang(lang)
    generated_at = generated_at or utcnow()
    (case, investigations, notes, audit, evidence, _extra, redaction,
     _redactor) = _prepare(case, investigations, notes, audit, evidence,
                           context=context,
                           protection=protection, redacted=redacted,
                           lang=lang)
    trace = _traceability(case, redaction, demo, generated_at)
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import cm
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.pdfgen import canvas as pdf_canvas
    from reportlab.platypus import (HRFlowable, Image as RLImage,
                                    KeepTogether, ListFlowable, ListItem,
                                    Paragraph, SimpleDocTemplate, Spacer,
                                    Table, TableStyle)

    # Font lookup: FONT_DIR override, bundled assets, system DejaVu
    # (Docker image installs fonts-dejavu-core), then Windows Arial —
    # the CI-built .exe has no bundled DejaVu (binary fonts stay out of
    # the Git repository), but every Windows PC ships Arial with Greek.
    import os
    windir = Path(os.environ.get("WINDIR", r"C:\Windows"))
    candidates = [
        (resource_base() / "assets" / "fonts",
         "DejaVuSans.ttf", "DejaVuSans-Bold.ttf"),
        (Path("/usr/share/fonts/truetype/dejavu"),
         "DejaVuSans.ttf", "DejaVuSans-Bold.ttf"),
        (Path("/usr/share/fonts/dejavu"),
         "DejaVuSans.ttf", "DejaVuSans-Bold.ttf"),
        (windir / "Fonts", "arial.ttf", "arialbd.ttf"),
        (Path("/Library/Fonts"), "Arial.ttf", "Arial Bold.ttf"),
    ]
    if os.environ.get("FONT_DIR"):
        candidates.insert(
            0, (Path(os.environ["FONT_DIR"]),
                "DejaVuSans.ttf", "DejaVuSans-Bold.ttf"))
    found = next(
        ((d / normal, d / bold) for d, normal, bold in candidates
         if (d / normal).exists() and (d / bold).exists()),
        None,
    )
    if found is None:
        raise RuntimeError(
            "Δεν βρέθηκε γραμματοσειρά με ελληνικά (DejaVu Sans ή Arial). "
            "Εγκαταστήστε το πακέτο fonts-dejavu-core ή τοποθετήστε τα "
            "DejaVuSans.ttf / DejaVuSans-Bold.ttf στον φάκελο assets/fonts/."
        )
    pdfmetrics.registerFont(TTFont("DejaVu", str(found[0])))
    pdfmetrics.registerFont(TTFont("DejaVu-Bold", str(found[1])))
    pdfmetrics.registerFontFamily("DejaVu", normal="DejaVu",
                                  bold="DejaVu-Bold")

    def style(name, size, bold=False, space_after=6, space_before=0,
              wrap="CJK"):
        # CJK wrap breaks long URLs/hashes anywhere; labels/headers use
        # normal word wrap so words are not split mid-word.
        return ParagraphStyle(
            name, fontName="DejaVu-Bold" if bold else "DejaVu",
            fontSize=size, leading=size * 1.45, spaceAfter=space_after,
            spaceBefore=space_before, wordWrap=wrap)

    h1 = style("h1", 17, bold=True, space_after=4)
    h2 = style("h2", 13, bold=True, space_before=14, space_after=6)
    h3 = style("h3", 11, bold=True, space_before=10, space_after=4)
    h4 = style("h4", 10, bold=True, space_before=8, space_after=3)
    body = style("body", 9.5)
    small = style("small", 8.5)
    cell = style("cell", 8.5, space_after=0)
    cell_label = style("celllabel", 8.5, space_after=0, wrap="LTR")
    cell_bold = style("cellb", 8.5, bold=True, space_after=0, wrap="LTR")
    e = lambda s: html.escape(_pdf_clean(s))

    usable = A4[0] - 3.6 * cm

    def kv_table(rows, label_w=4.6 * cm):
        data = [[Paragraph(f"<b>{e(label)}</b>", cell_label),
                 Paragraph(e(value), cell)] for label, value in rows]
        table = Table(data, colWidths=[label_w, usable - label_w],
                      repeatRows=0)
        table.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#bbbbbb")),
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f4f4f4")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        return table

    def grid_table(headers, rows, widths):
        data = [[Paragraph(f"<b>{e(h)}</b>", cell_bold) for h in headers]]
        data += [[Paragraph(e(v), cell) for v in row] for row in rows]
        table = Table(data, colWidths=widths, repeatRows=1)
        table.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#bbbbbb")),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8e8e8")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        return table

    story = []
    _logo_path = resource_base() / "static" / "logo-osint-128.png"
    if _logo_path.exists():
        try:
            story.append(RLImage(str(_logo_path), width=56, height=56))
        except Exception:
            pass
    story.append(Paragraph(
        f"OSINT Investigator — {e(_t('Αναφορά υπόθεσης', lang))}", h1))
    story.append(HRFlowable(width="100%", thickness=1.2,
                            color=colors.HexColor("#333333"),
                            spaceAfter=8))
    if trace["demo"]:
        story.append(Paragraph(f"<b>{e(_demo_banner(trace, lang))}</b>",
                               body))
    if redaction["redacted"]:
        story.append(Paragraph(
            f"<b>{e(_redaction_banner(redaction, lang))}</b>", body))
    story.append(kv_table([
        (_t("Υπόθεση", lang), case.get("title") or "—"),
        (_t("Αριθμός αναφοράς", lang), case.get("reference") or "—"),
        (_t("Κατάσταση", lang), _t(case.get("status") or "", lang)),
        (_t("Δημιουργία", lang),
         f"{format_utc(case.get('created_at'))} {_t('από', lang)} "
         f"{case.get('created_by') or '—'}"),
        (_t("Νομική βάση / εξουσιοδότηση", lang),
         case.get("legal_basis") or "—"),
        (_t("Περιγραφή", lang), case.get("description") or "—"),
    ]))
    story.append(Paragraph(e(_t("Ιχνηλασιμότητα", lang)), h2))
    story.append(kv_table(_traceability_lines(trace, redaction, lang)))
    story.append(Paragraph(e(_t("Μεθοδολογία", lang)), h2))
    story.append(Paragraph(e(_methodology(lang)), body))

    story.append(Paragraph(
        f"{e(_t('Έρευνες / αποδεικτικό υλικό', lang))} "
        f"({len(investigations)})", h2))
    if not investigations:
        story.append(Paragraph(e(_t("Καμία έρευνα.", lang)), body))
    for inv in investigations:
        result = inv.get("result") or {}
        story.append(KeepTogether([
            Paragraph(f"[{inv.get('id')}] "
                      f"{e(str(inv.get('type') or '').upper())} — "
                      f"{e(inv.get('target') or '')}", h3),
            kv_table([
                (_t("Χρόνος (UTC)", lang),
                 format_utc(inv.get("created_at"))),
                (_t("Ερευνητής", lang), inv.get("created_by") or "—"),
                (_t("Βεβαιότητα", lang),
                 i18n.display_confidence(inv.get("confidence") or "", lang)),
                ("SHA-256", inv.get("sha256") or "—"),
            ]),
        ]))
        if result.get("summary"):
            story.append(Spacer(1, 4))
            story.append(Paragraph(e(result["summary"]), body))
        for section in result.get("sections", []):
            story.append(Paragraph(e(section.get("title") or ""), h4))
            if section.get("kind") == "darkweb" and section.get("warning"):
                story.append(Paragraph(
                    f"<b>{e(section['warning'])}</b>", body))
            rows = []
            for item in section.get("items", []):
                value = str(item.get("value") or "")
                if item.get("url"):
                    value += f" ({item['url']})"
                rows.append([item.get("label") or "", value])
            if rows:
                story.append(kv_table(rows))
            link_rows = [[link.get("label") or "", link.get("url") or ""]
                         for link in section.get("links", [])]
            link_rows += [[link.get("label") or "", link.get("url") or ""]
                          for link in section.get("tor_links", [])]
            if link_rows:
                story.append(grid_table(
                    [_t("Σύνδεσμος", lang), "URL"], link_rows,
                    [5 * cm, usable - 5 * cm]))
            queries = [str(q) for q in section.get("ready_queries", [])]
            if queries:
                story.append(ListFlowable(
                    [ListItem(Paragraph(e(q), small)) for q in queries],
                    bulletType="bullet", leftIndent=14))
            timeline = section.get("timeline", [])
            if timeline:
                story.append(grid_table(
                    [_t("Ημερομηνία", lang), _t("Πηγή", lang),
                     _t("Εύρημα", lang)],
                    [[row.get("date") or "", row.get("source") or "",
                      " · ".join(str(row.get(k) or "") for k in
                                 ("label", "confidence", "caveat")
                                 if row.get(k))]
                     for row in timeline],
                    [3 * cm, 3.5 * cm, usable - 6.5 * cm]))
        caveats = result.get("caveats", [])
        if caveats:
            story.append(Paragraph(e(_t("Επιφυλάξεις", lang)), h4))
            story.append(ListFlowable(
                [ListItem(Paragraph(e(c), body)) for c in caveats],
                bulletType="bullet", leftIndent=14))
        meta_rows = []
        if inv.get("sources"):
            meta_rows.append((_t("Πηγές", lang),
                              ", ".join(inv["sources"])))
        for line in _source_status_lines(inv, lang)[1:]:
            meta_rows.append((_t("Κατάσταση πηγής", lang)
                              if lang == "el" else "Source status",
                              line.strip().lstrip("- ")))
        for line in _scan_lines(inv, lang):
            label, _, value = line.strip().partition(":")
            meta_rows.append((label, value.strip()))
        for line in _manual_lines(inv, lang)[1:]:
            meta_rows.append((_t("Χειροκίνητος έλεγχος", lang),
                              line.strip().lstrip("- ")))
        if meta_rows:
            story.append(Spacer(1, 4))
            story.append(kv_table(meta_rows))
        story.append(Spacer(1, 8))

    evidence = evidence or []
    story.append(Paragraph(
        f"{e(_t('Αποδεικτικό υλικό web', lang))} ({len(evidence)})", h2))
    if not evidence:
        story.append(Paragraph(e(_t("Καμία καταγραφή web.", lang)), body))
    for ev in evidence:
        story.append(Paragraph(
            f"[{ev.get('id')}] {e(_t('Καταγραφή web', lang))} — "
            f"{e(ev.get('final_url') or '')}", h3))
        rows = []
        for line in _evidence_lines(ev, lang)[1:]:
            label, _, value = line.strip().partition(":")
            rows.append((label, value.strip()))
        story.append(kv_table(rows))
        shot_path = ev.get("_screenshot_path") or ""
        if shot_path and Path(shot_path).exists():
            try:
                from PIL import Image as PILImage
                with PILImage.open(shot_path) as img:
                    width_px, height_px = img.size
                max_w, max_h = 15 * cm, 18 * cm
                scale = min(max_w / width_px, max_h / height_px)
                story.append(Spacer(1, 4))
                story.append(RLImage(shot_path, width=width_px * scale,
                                     height=height_px * scale))
                story.append(Paragraph(
                    f"Screenshot #{ev.get('id')} · "
                    f"{e(format_utc(ev.get('captured_at')))} · "
                    f"SHA-256: {e(ev.get('screenshot_sha256') or '—')}",
                    small))
            except Exception:
                story.append(Paragraph(
                    e(_t("Screenshot: δεν ήταν δυνατή η ενσωμάτωση στο PDF.",
                         lang)), small))
        story.append(Spacer(1, 8))

    story.append(Paragraph(
        f"{e(_t('Σημειώσεις', lang))} ({len(notes)})", h2))
    if notes:
        story.append(grid_table(
            [_t("Χρόνος (UTC)", lang), _t("Χρήστης", lang),
             _t("Σημείωση", lang)],
            [[format_utc(n.get("created_at")), n.get("author") or "—",
              ((_note_label(n, lang) + _note_sep(_note_label(n, lang)) + " ")
               if _note_label(n, lang) else "")
              + str(n.get("body") or "")] for n in notes],
            [3.4 * cm, 3 * cm, usable - 6.4 * cm]))
    else:
        story.append(Paragraph("—", body))

    story.append(Paragraph(
        f"{e(_t('Σύνοψη audit log', lang))} ({len(audit)} "
        f"{e(_t('εγγραφές', lang))})", h2))
    if audit:
        story.append(grid_table(
            [_t("Χρόνος (UTC)", lang), _t("Χρήστης", lang),
             _t("Ενέργεια", lang), _t("Λεπτομέρειες", lang)],
            [[format_utc(a.get("ts")), a.get("actor") or "—",
              a.get("action") or "",
              _t(a.get("details", ""), lang)] for a in audit],
            [3.4 * cm, 2.8 * cm, 3.6 * cm, usable - 9.8 * cm]))
    else:
        story.append(Paragraph("—", body))

    header_text = (f"OSINT Investigator — {_t('Αναφορά υπόθεσης', lang)}"
                   f" · protection: {redaction['protection']}"
                   + (" · DEMO" if trace["demo"] else ""))
    footer_left = (f"v{VERSION} · {trace['generated_at_utc']}")

    class _NumberedCanvas(pdf_canvas.Canvas):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._saved = []

        def showPage(self):
            self._saved.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            total = len(self._saved)
            for state in self._saved:
                self.__dict__.update(state)
                self._draw_chrome(total)
                super().showPage()
            super().save()

        def _draw_chrome(self, total):
            self.saveState()
            self.setFont("DejaVu", 7.5)
            self.setFillColor(colors.HexColor("#555555"))
            self.drawString(1.8 * cm, A4[1] - 1.15 * cm,
                            _pdf_clean(header_text))
            self.setStrokeColor(colors.HexColor("#bbbbbb"))
            self.line(1.8 * cm, A4[1] - 1.3 * cm,
                      A4[0] - 1.8 * cm, A4[1] - 1.3 * cm)
            self.line(1.8 * cm, 1.35 * cm, A4[0] - 1.8 * cm, 1.35 * cm)
            self.drawString(1.8 * cm, 1.05 * cm, footer_left)
            page_label = ("Σελίδα" if lang == "el" else "Page")
            of_label = ("από" if lang == "el" else "of")
            self.drawRightString(
                A4[0] - 1.8 * cm, 1.05 * cm,
                f"{page_label} {self._pageNumber} {of_label} {total}")
            self.restoreState()

    buf = io.BytesIO()
    SimpleDocTemplate(
        buf, pagesize=A4, leftMargin=1.8 * cm, rightMargin=1.8 * cm,
        topMargin=1.8 * cm, bottomMargin=1.8 * cm,
        title=_pdf_clean(f"{_t('Αναφορά υπόθεσης', lang)} — "
                         f"{case.get('title') or ''}"),
        author="OSINT Investigator",
        subject=f"protection={redaction['protection']}"
                + (" demo" if trace["demo"] else ""),
        keywords=f"osint-investigator {VERSION} "
                 f"{redaction['protection']}",
    ).build(story, canvasmaker=_NumberedCanvas)
    return _validate_rendered(
        buf.getvalue(), _redactor,
        source=[case, investigations, notes, audit, evidence, trace])


# ------------------------------------------------------- redaction
def mask_identifiers(text: str, mode: str = "partial",
                     known_usernames=(), known_names=()) -> str:
    """Mask personal identifiers in free text (see app/redaction.py).

    Default ``partial`` preserves the historic masking shape; legacy
    redacted exports pass ``strict``.  SHA-256 hashes, dates and Wayback
    timestamps are deliberately left untouched."""
    from .redaction import mask_text
    if not isinstance(text, str):
        return text
    return mask_text(text, mode, known_usernames, known_names)


def _redact_text(text, mode):
    """Already-prepared structures need no second pass; this only guards
    strings built during rendering (e.g. dossier summary text)."""
    if isinstance(text, str) and mode in ("partial", "strict"):
        return mask_identifiers(text, mode)
    return text


def localize_integrity_items(items: list, lang: str) -> list:
    """Display copies of integrity rows: the tool-made «Καταγραφή web #N file»
    label in the UI language; investigation labels hold targets and stay."""
    prefix = "Καταγραφή web #"
    return [{**item, "label": f"{_t('Καταγραφή web', lang)} #"
             + item["label"][len(prefix):]}
            if str(item.get("label", "")).startswith(prefix) else item
            for item in items]


def _mask_integrity_targets(integrity: dict, originals: list,
                            shown: list, mode: str) -> dict:
    """Integrity rows are labelled «[id] type: target»; in partial/strict the
    target is masked for every type (FIX-15). The value already masked for the
    investigation heading is reused; where the protection policy leaves a type
    readable (e.g. domain in partial) it is masked here. Only the
    label changes: stored data and hashes are untouched."""
    labels = {}
    for before, after in zip(originals, shown):
        kind, target = before["type"], str(before["target"])
        value = str(after["target"])
        if value == target or _TYPE_CATEGORY.get(kind) in (None, "hash"):
            value = (f"[{kind} removed]" if mode == "strict"
                     else target[:1] + "***")
        labels[f"[{before['id']}] {kind}: "] = value
    items = []
    for item in integrity.get("items", []):
        label = str(item.get("label", ""))
        for prefix, value in labels.items():
            if label.startswith(prefix):
                item = {**item, "label": prefix + value}
                break
        items.append(item)
    return {**integrity, "items": items}


def dossier_html(case: dict, investigations: list, notes: list, audit: list,
                 evidence: list | None = None, lang: str = "el",
                 redacted: bool = False, integrity: dict | None = None,
                 checklist: list | None = None,
                 watch_checks: list | None = None,
                 entities: list | None = None,
                 correlations: list | None = None,
                 manual_links: list | None = None,
                 central: list | None = None,
                 map_points: list | None = None,
                 timeline_events: list | None = None,
                 protection: str | None = None, demo: bool = False,
                 generated_at: str | None = None) -> str:
    """Print-ready case dossier (Sprint 6): cover, contents, executive
    summary, key findings, entities, timeline, annexes, evidence inventory,
    watch history, integrity, audit, methodology, declaration."""
    lang = i18n.normalize_lang(lang)
    generated_at = generated_at or utcnow()
    originals, raw_integrity = list(investigations), integrity
    (case, investigations, notes, audit, evidence, _extra, redaction,
     _redactor) = _prepare(
        case, investigations, notes, audit, evidence,
        protection=protection, redacted=redacted, lang=lang,
        extra={"integrity": integrity, "checklist": checklist,
               "watch_checks": watch_checks, "entities": entities,
               "correlations": correlations, "manual_links": manual_links,
               "central": central, "map_points": map_points,
               "timeline_events": timeline_events})
    integrity = _extra["integrity"]
    checklist = _extra["checklist"]
    watch_checks = _extra["watch_checks"]
    entities = _extra["entities"]
    correlations = _extra["correlations"]
    manual_links = _extra["manual_links"]
    central = _extra["central"]
    map_points = _extra["map_points"]
    timeline_events = _extra["timeline_events"]
    mode = redaction["protection"]
    if integrity and is_redacted(mode):
        # raw labels: _prepare's text masking cannot know the target type
        integrity = _mask_integrity_targets(
            raw_integrity, originals, investigations, mode)
    if integrity:
        integrity = {**integrity, "items": localize_integrity_items(
            integrity.get("items", []), lang)}
    trace = _traceability(case, redaction, demo, generated_at)
    e = html.escape

    def R(text):
        return e(_redact_text(str(text), mode))

    evidence = evidence or []
    watch_checks = watch_checks or []
    starred = []
    for inv in investigations:
        for finding in inv.get("starred_findings") or []:
            starred.append((inv, finding))
    manual = []
    for inv in investigations:
        for check in inv.get("manual_checks") or []:
            manual.append((inv, check))
    summary_text = (case.get("executive_summary") or "").strip()
    if not summary_text:
        summary_text = _t(
            "Αυτόματο προσχέδιο: η υπόθεση περιλαμβάνει {n} έρευνες και {m} "
            "καταγραφές web. Συμπλήρωσε την εκτελεστική σύνοψη από την "
            "εφαρμογή πριν την παράδοση.", lang).format(
                n=len(investigations), m=len(evidence)) \
            if lang == "en" else (
                f"Αυτόματο προσχέδιο: η υπόθεση περιλαμβάνει "
                f"{len(investigations)} έρευνες και {len(evidence)} καταγραφές "
                "web. Συμπλήρωσε την εκτελεστική σύνοψη από την εφαρμογή "
                "πριν την παράδοση.")
    watermark = ""
    if trace["demo"]:
        watermark = (f'<p class="redacted-note">{e(_demo_banner(trace, lang))}</p>')
    if redaction["redacted"]:
        mark = ("ΜΕΡΙΚΩΣ ΑΝΩΝΥΜΟΠΟΙΗΜΕΝΟ" if mode == "partial"
                else "ΑΝΩΝΥΜΟΠΟΙΗΜΕΝΟ")
        english = "PARTIALLY REDACTED" if mode == "partial" else "REDACTED"
        # bilingual on a Greek dossier, English only on an English one
        shown = english if lang == "en" else f"{e(mark)} / {english}"
        watermark += (f'<div class="watermark">{shown}</div>'
                     f'<p class="redacted-note">{e(_redaction_banner(redaction, lang))} '
                     f'{e(_t("Αντίγραφο με κάλυψη προσωπικών αναγνωριστικών (τηλέφωνο/email/IBAN/wallet/ΑΦΜ-VAT/πινακίδα/VIN). Τα αποθηκευμένα δεδομένα δεν άλλαξαν.", lang))}</p>')
    findings_rows = "".join(
        f"<tr><td>[{inv['id']}] {R(inv['type'])} — {R(inv['target'])}</td>"
        f"<td>{R(f.get('label', ''))}: {R(f.get('value', ''))}</td>"
        f"<td>{e(i18n.display_confidence(f.get('confidence') or inv['confidence'], lang))}</td></tr>"
        for inv, f in starred) or \
        f'<tr><td colspan="3">{e(_t("Δεν έχουν σημανθεί βασικά ευρήματα (αστέρια).", lang))}</td></tr>'
    entity_rows = "".join(
        f"<tr><td>{R(en.get('type', ''))}</td><td>{R(en.get('value', ''))}</td></tr>"
        for en in (entities or [])) or \
        f'<tr><td colspan="2">{e(_t("Καμία οντότητα.", lang))}</td></tr>'
    timeline = []
    for inv in investigations:
        timeline.append((inv["created_at"],
                         f"[{inv['id']}] {inv['type']}: {inv['target']}"))
    for ev in evidence:
        timeline.append((ev["captured_at"],
                         f"{_t('Καταγραφή web', lang)}: {ev['final_url']}"))
    for inv, check in manual:
        timeline.append((check.get("checked_at", ""),
                         f"{_t('Χειροκίνητος έλεγχος', lang)} "
                         f"{check.get('source', '')}: {inv['target']}"))
    for ev in timeline_events or []:
        timeline.append((ev.get("starts_at", ""),
                         f"{_t('Χειροκίνητο γεγονός', lang)}: {ev.get('title', '')}"
                         + (f" — {ev.get('note', '')}" if ev.get("note") else "")))
    timeline.sort()
    timeline_rows = "".join(
        f"<tr><td>{e(format_utc(ts))}</td><td>{R(title)}</td></tr>"
        for ts, title in timeline)
    annexes = ""
    for inv in investigations:
        lines = _inv_lines(inv, lang)
        body = "<br>".join(R(line.strip()) for line in lines[1:])
        annexes += (f'<section class="inv"><h3>{R(lines[0])}</h3>'
                    f"<p>{body}</p></section>")
    inventory_rows = ""
    for inv in investigations:
        inventory_rows += (
            f"<tr><td>[{inv['id']}] {R(inv['type'])}</td><td>{R(inv['target'])}</td>"
            f"<td><code>{e(inv['sha256'])}</code></td></tr>")
    for ev in evidence:
        inventory_rows += (
            f"<tr><td>{e(_t('Καταγραφή web', lang))} #{ev['id']}</td>"
            f"<td>{R(ev['final_url'])}</td>"
            f"<td><code>{e(ev.get('manifest_sha256') or '—')}</code></td></tr>")
    watch_rows = "".join(
        f"<tr><td>{e(format_utc(w.get('checked_at')))}</td>"
        f"<td>#{w.get('investigation_id')}</td>"
        f"<td>{e(_t('Αλλαγές', lang) if w.get('changed') else _t('Χωρίς αλλαγές', lang))}</td>"
        f"<td>{R(w.get('summary', ''))}</td></tr>"
        for w in watch_checks) or \
        f'<tr><td colspan="4">{e(_t("Κανένας επανέλεγχος παρακολούθησης.", lang))}</td></tr>'
    integrity_html = ""
    if integrity:
        rows = "".join(
            f"<tr><td>{R(item.get('label', ''))}</td>"
            f"<td>{e(_t('OK', lang) if item.get('match') else _t('ΑΠΟΤΥΧΙΑ/ΑΓΝΩΣΤΟ', lang))}</td>"
            f"<td><code>{e(item.get('sha256', ''))}</code></td></tr>"
            for item in integrity.get("items", []))
        integrity_html = (
            f"<p>{e(_t('Έλεγχος ακεραιότητας', lang))}: "
            f"<b>{e(_t('ΕΠΙΤΥΧΗΣ', lang) if integrity.get('match') else _t('ΜΕ ΠΡΟΒΛΗΜΑΤΑ', lang))}</b> "
            f"({integrity.get('passed', 0)}/{integrity.get('total', 0)}) · "
            f"{e(format_utc(integrity.get('checked_at')))}</p>"
            f"<table>{rows}</table>")
    else:
        integrity_html = f"<p>{e(_t('Δεν έχει εκτελεστεί έλεγχος ακεραιότητας για αυτόν τον φάκελο.', lang))}</p>"
    checklist_html = ""
    if checklist:
        checklist_html = "<ul>" + "".join(
            f"<li>{'✓' if item.get('done') else '☐'} "
            f"{e(_t(item.get('label', ''), lang))}</li>"
            for item in checklist) + "</ul>"
    manual_rows = "".join(
        f"<tr><td>{R(inv['target'])}</td><td>{R(c.get('source', ''))}</td>"
        f"<td colspan=\"3\">{R(_manual_detail(c, lang))}</td>"
        f"<td>{e(c.get('checked_at') or c.get('checked_date', ''))}</td>"
        f"<td>{R(c.get('note', ''))}</td></tr>"
        for inv, c in manual)
    audit_rows = "".join(
        f"<tr><td>{e(format_utc(a.get('ts')))}</td><td>{R(a.get('actor') or '—')}</td>"
        f"<td>{e(a['action'])}</td><td>{R(_t(a.get('details', ''), lang))}</td></tr>"
        for a in audit)
    notes_html = "".join(
        f"<li>[{e(format_utc(n.get('created_at')))}] <b>{R(n.get('author') or '—')}</b>"
        + (f" · {R(_note_label(n, lang))}" if _note_label(n, lang) else "")
        + f"{_note_sep(R(_note_label(n, lang)))} {R(n['body'])}</li>"
        for n in notes) or "<li>—</li>"

    def correlation_label(key):
        return LABELS_EL.get(key, key) if lang == "el" else key

    corr_rows = ""
    for corr in correlations or []:
        ents = ", ".join(f"{correlation_label(en.get('type'))}: {en.get('value')}"
                         for en in corr.get("entities", []))
        expl = corr.get("explanation_en") if lang == "en" else corr.get("explanation_el")
        corr_rows += (
            f"<tr><td>{R(correlation_label(corr.get('kind', '')))}</td><td>{R(ents)}</td>"
            f"<td>{e(i18n.display_confidence(corr.get('confidence', ''), lang))}</td>"
            f"<td>{R(expl or '')}</td>"
            f"<td>{e(', '.join('#' + str(i) for i in corr.get('investigation_ids', [])))}</td></tr>")
    link_rows = "".join(
        f"<tr><td>{R(l.get('source_entity', ''))}</td>"
        f"<td>{R(_t(l.get('relation', ''), lang))}</td>"
        f"<td>{R(l.get('target_entity', ''))}</td>"
        f"<td>{e(i18n.display_confidence(l.get('confidence', ''), lang))}</td>"
        f"<td>{R(l.get('note', ''))}</td>"
        f"<td>{R(l.get('created_by', ''))} · {e(format_utc(l.get('created_at')))}</td></tr>"
        for l in manual_links or [])
    central_rows = "".join(
        f"<tr><td>{R(c.get('type', ''))}: {R(c.get('value', ''))}</td>"
        f"<td>{e(str(c.get('degree', 0)))}</td><td>{e(str(c.get('degree_centrality', 0)))}</td>"
        f"<td>{e(str(c.get('betweenness', 0)))}</td>"
        f"<td>{e(_t('Ναι', lang) if c.get('bridge') else _t('Όχι', lang))}</td></tr>"
        for c in central or [])
    def _sec_table(headers, rows_html, empty_key):
        if not rows_html:
            return f"<p>{e(_t(empty_key, lang))}</p>"
        th = "".join(f"<th>{e(_t(h, lang))}</th>" for h in headers)
        return f"<table><tr>{th}</tr>{rows_html}</table>"
    sprint7_html = (
        f"<h2>{e(_t('Συσχετίσεις', lang))} ({len(correlations or [])})</h2>"
        f"<p class=\"meta\">{e(_t('Οι συσχετίσεις είναι παρατηρήσεις, όχι συμπεράσματα ταυτότητας. «Επιβεβαιωμένο» σημαίνει μόνο ακριβή ταύτιση κανονικοποιημένης τιμής/hash.', lang))}</p>"
        + _sec_table(["Τύπος", "Οντότητες", "Βεβαιότητα", "Εξήγηση", "Έρευνες"], corr_rows, "Καμία συσχέτιση.")
        + f"<h2>{e(_t('Χειροκίνητες σχέσεις', lang))} ({len(manual_links or [])})</h2>"
        + _sec_table(["Από", "Σχέση", "Προς", "Βεβαιότητα", "Σημείωση", "Δημιουργός"], link_rows, "Καμία χειροκίνητη σχέση.")
        + f"<h2>{e(_t('Κεντρικές οντότητες', lang))}</h2>"
        + _sec_table(["Οντότητα", "Βαθμός", "Κεντρικότητα βαθμού", "Betweenness", "Γέφυρα"], central_rows, "Καμία οντότητα."))
    def _coords(pt):
        if pt.get("lat") is None:
            return pt.get("place") or "—"
        lat, lon = float(pt["lat"]), float(pt["lon"])
        places = {"standard": 5, "partial": 2, "strict": 1}[mode]
        approx = _t("κατά προσέγγιση", lang) if (
            pt.get("approximate") or mode != "standard") else ""
        return (f"{lat:.{places}f}, {lon:.{places}f}"
                + (f" ({approx})" if approx else ""))
    map_rows = "".join(
        f"<tr><td>{R(pt.get('kind', ''))}</td><td>{R(pt.get('title', ''))}</td>"
        f"<td>{R(_coords(pt))}</td><td>{R(pt.get('place', ''))}</td>"
        f"<td>{R(pt.get('note', ''))}</td>"
        f"<td>{R(pt.get('created_by', ''))} · {e(format_utc(pt.get('created_at')))}</td></tr>"
        for pt in map_points or [])
    map_html = (
        f"<h2>{e(_t('Χάρτης — σημεία', lang))} ({len(map_points or [])})</h2>"
        f"<p class=\"meta\">{e(_t('Σημεία από EXIF GPS, γεωεντοπισμό IP (κατά προσέγγιση, ποτέ ακριβής διεύθυνση), δηλωμένες τοποθεσίες και χειροκίνητα σημεία ερευνητή. Στην ανωνυμοποιημένη έκδοση οι συντεταγμένες στρογγυλοποιούνται.', lang))}</p>"
        + _sec_table(["Τύπος", "Τίτλος", "Συντεταγμένες", "Τοποθεσία", "Σημείωση", "Δημιουργός"],
                     map_rows, "Κανένα σημείο χάρτη."))
    toc = [
        "Εκτελεστική σύνοψη", "Βασικά ευρήματα", "Οντότητες", "Συσχετίσεις", "Χειροκίνητες σχέσεις", "Κεντρικές οντότητες", "Χρονολόγιο", "Χάρτης — σημεία",
        "Παραρτήματα ερευνών", "Απογραφή αποδεικτικού υλικού",
        "Χειροκίνητοι έλεγχοι (foritotita.gr / OpenCar)", "Παρακολούθηση αλλαγών",
        "Έλεγχος ακεραιότητας", "Λίστα πληρότητας", "Σημειώσεις",
        "Audit log", "Μεθοδολογία & περιορισμοί", "Δήλωση ερευνητή",
    ]
    toc_html = "<ol>" + "".join(f"<li>{e(_t(item, lang))}</li>" for item in toc) + "</ol>"
    document = f"""<!DOCTYPE html>
<html lang="{lang}"><head><meta charset="utf-8">
<title>{e(_t('Φάκελος υπόθεσης', lang))} — {R(case['title'])}</title>
<style>
 body {{ font-family: "DejaVu Sans", sans-serif; margin: 2rem; color: #111; line-height: 1.5; }}
 .darkweb-section {{ border: 2px solid #7c3aed; border-radius: 8px; padding: .6rem; margin: .8rem 0; background: #f5f0ff; }}
 .darkweb-warning {{ border: 1px solid #b45309; padding: .5rem; background: #fffbeb; font-weight: 600; overflow-wrap: anywhere; }}

 table {{ border-collapse: collapse; width: 100%; max-width: 100%; table-layout: fixed; margin: .5rem 0 1rem; }}
 td, th {{ border: 1px solid #bbb; padding: .35rem .5rem; vertical-align: top; font-size: .92rem; min-width: 0; overflow-wrap: anywhere; }}
 td:first-child {{ font-weight: 600; background: #f4f4f4; }}
 .cover {{ text-align: center; margin: 4rem 0; page-break-after: always; }}
 .cover h1 {{ font-size: 1.8rem; }}
 .inv {{ border: 1px solid #999; border-radius: 6px; padding: 1rem; margin: 1rem 0; page-break-inside: avoid; }}
 .meta {{ color: #444; font-size: .88rem; }} code {{ word-break: break-all; font-size: .8rem; }}
 .watermark {{ position: fixed; top: 40%; left: 0; right: 0; text-align: center;
   font-size: 3rem; font-weight: 700; color: rgba(200,0,0,.18); transform: rotate(-24deg);
   pointer-events: none; }}
 .redacted-note {{ border: 2px solid #c00; padding: .6rem; font-weight: 600; }}
 h2 {{ page-break-before: auto; border-bottom: 2px solid #333; padding-bottom: .2rem; }}
 @media print {{ body {{ margin: 1.2cm; }} a {{ color: #111; text-decoration: none; }}
   @page {{ margin: 1.5cm; @bottom-center {{ content: counter(page); }} }} }}
</style></head><body>
{watermark}
<div class="cover">
 <p>{_logo_img(128)}</p>
 <h1>OSINT Investigator</h1>
 <h2 style="border:none">{e(_t('Φάκελος υπόθεσης', lang))}</h2>
 <p><b>{R(case['title'])}</b></p>
 <p>{e(_t('Αριθμός αναφοράς', lang))}: {R(case.get('reference') or '—')}<br>
 {e(_t('Κατάσταση', lang))}: {e(_t(case['status'], lang))} ·
 {e(_t('Προτεραιότητα', lang))}: {e(_t(case.get('priority') or 'κανονική', lang))}<br>
 {e(_t('Ερευνητής', lang))}: {R(case.get('investigator_name') or case['created_by'])}
 {('· ' + R(case.get('investigator_unit'))) if case.get('investigator_unit') else ''}<br>
 {e(_t('Δημιουργία', lang))}: {e(format_utc(case.get('created_at')))}<br>
 {e(_t('Εξαγωγή φακέλου', lang))}: {e(trace['generated_at_utc'])}</p>
 <p class="meta">{'<br>'.join(f"{e(label)}: {e(value)}" for label, value in _traceability_lines(trace, redaction, lang))}</p>
 <p class="meta">{e(_t('Νομική βάση / εξουσιοδότηση', lang))}: {R(case.get('legal_basis') or '—')}</p>
</div>
<h2>{e(_t('Περιεχόμενα', lang))}</h2>{toc_html}
<h2>{e(_t('Εκτελεστική σύνοψη', lang))}</h2><p>{R(summary_text)}</p>
<p>{R(case.get('description') or '')}</p>
<h2>{e(_t('Βασικά ευρήματα', lang))}</h2>
<table><tr><th>{e(_t('Έρευνα', lang))}</th><th>{e(_t('Εύρημα', lang))}</th><th>{e(_t('Βεβαιότητα', lang))}</th></tr>{findings_rows}</table>
<h2>{e(_t('Οντότητες', lang))}</h2>
<table><tr><th>{e(_t('Τύπος', lang))}</th><th>{e(_t('Τιμή', lang))}</th></tr>{entity_rows}</table>
{sprint7_html}
<h2>{e(_t('Χρονολόγιο', lang))}</h2>
<table><tr><th>{e(_t('Χρόνος (UTC)', lang))}</th><th>{e(_t('Γεγονός', lang))}</th></tr>{timeline_rows}</table>
{map_html}
<h2>{e(_t('Παραρτήματα ερευνών', lang))} ({len(investigations)})</h2>
{annexes or f"<p>{e(_t('Καμία έρευνα.', lang))}</p>"}
<h2>{e(_t('Απογραφή αποδεικτικού υλικού', lang))}</h2>
<table><tr><th>{e(_t('Στοιχείο', lang))}</th><th>{e(_t('Στόχος/URL', lang))}</th><th>SHA-256</th></tr>{inventory_rows}</table>
<h2>{e(_t('Χειροκίνητοι έλεγχοι (foritotita.gr / OpenCar)', lang))}</h2>
{f'''<table><tr><th>{e(_t('Αριθμός', lang))}</th><th>{e(_t('Πηγή', lang))}</th><th>{e(_t('Πάροχος φορητότητας', lang))}</th><th>{e(_t('Πάροχος αρχικής εκχώρησης', lang))}</th><th>{e(_t('Σε φορητότητα', lang))}</th><th>{e(_t('Ημερομηνία ελέγχου', lang))}</th><th>{e(_t('Σημείωση', lang))}</th></tr>{manual_rows}</table>
<p class="meta">{e(_t('Χειροκίνητα καταγεγραμμένο από τον ερευνητή (π.χ. foritotita.gr, OpenCar ή αναζήτηση)· δεν έγινε αυτόματη κλήση.', lang))}</p>''' if manual_rows else f"<p>{e(_t('Κανένας χειροκίνητος έλεγχος.', lang))}</p>"}
<h2>{e(_t('Παρακολούθηση αλλαγών', lang))}</h2>
<table><tr><th>{e(_t('Χρόνος (UTC)', lang))}</th><th>{e(_t('Έρευνα', lang))}</th><th>{e(_t('Αποτέλεσμα', lang))}</th><th>{e(_t('Σύνοψη', lang))}</th></tr>{watch_rows}</table>
<h2>{e(_t('Έλεγχος ακεραιότητας', lang))}</h2>{integrity_html}
<h2>{e(_t('Λίστα πληρότητας', lang))}</h2>{checklist_html or f"<p>{e(_t('—', lang))}</p>"}
<h2>{e(_t('Σημειώσεις', lang))} ({len(notes)})</h2><ul>{notes_html}</ul>
<h2>Audit log ({len(audit)} {e(_t('εγγραφές', lang))})</h2>
<table><tr><th>{e(_t('Χρόνος (UTC)', lang))}</th><th>{e(_t('Χρήστης', lang))}</th><th>{e(_t('Ενέργεια', lang))}</th><th>{e(_t('Λεπτομέρειες', lang))}</th></tr>{audit_rows}</table>
<h2>{e(_t('Μεθοδολογία & περιορισμοί', lang))}</h2><p>{e(_methodology(lang))}</p>
<p>{e(_t('Περιορισμοί: δημόσιες πηγές μόνο· «άγνωστο» δεν σημαίνει «δεν βρέθηκε»· λόγω φορητότητας το πρόθεμα τηλεφώνου δείχνει αρχική εκχώρηση και ο τρέχων πάροχος ελέγχεται χειροκίνητα στο foritotita.gr· η εγκυρότητα VIES αφορά εγγραφή ΦΠΑ, όχι φορολογική ενημερότητα· δεν ταυτοποιείται κάτοχος τηλεφώνου/email/IBAN/wallet/πινακίδας οχήματος.', lang))}</p>
<h2>{e(_t('Δήλωση ερευνητή', lang))}</h2>
<p>{e(_t('Δηλώνω ότι τα παραπάνω προέρχονται από δημόσιες πηγές, καταγράφηκαν με τους αναφερόμενους χρόνους UTC και hashes, και οι επιφυλάξεις/άγνωστα δηλώνονται ρητά.', lang))}</p>
<p>{e(_t('Ονοματεπώνυμο', lang))}: {R(case.get('investigator_name') or '________________________')}<br>
{e(_t('Υπηρεσία/μονάδα', lang))}: {R(case.get('investigator_unit') or '________________________')}<br>
{e(_t('Ημερομηνία', lang))}: ________________________ &nbsp; {e(_t('Υπογραφή', lang))}: ________________________</p>
</body></html>"""
    return _validate_rendered(document, _redactor)
