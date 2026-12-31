"""Tax-registration (ΑΦΜ/VAT), company/name and hash lookups (v2.4.0).

Public sources only:
- EU VIES REST API (European Commission, no key) for EU VAT validity.
  A timeout / MS_UNAVAILABLE is reported as UNKNOWN, never as invalid.
- Diavgeia (Διαύγεια) opendata search (term=) for company/name + ΑΦΜ.
- GEMI / AADE are link-only (no public keyless API used here).
- Non-EU identifiers (GB VAT, CH UID, NO org number, US EIN) get format /
  check-digit validation plus official check links — no live verification
  is claimed where none exists.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from urllib.parse import quote

import httpx

from . import modules
from . import extra_sources, sanctions
from .source_items import name_key
from .paths import VERSION, http_client_kwargs

UA = {"User-Agent": f"OSINT-Investigator/{VERSION} (public-source research tool)"}
VIES_URL = "https://ec.europa.eu/taxation_customs/vies/rest-api/check-vat-number"
DIAVGEIA_URL = "https://diavgeia.gov.gr/luminapi/opendata/search.json"
TRANSIENT_VIES = {"MS_UNAVAILABLE", "SERVICE_UNAVAILABLE", "TIMEOUT",
                  "MS_MAX_CONCURRENT_REQ", "GLOBAL_MAX_CONCURRENT_REQ"}


class RegistryError(ValueError):
    """User-facing validation error (HTTP 400)."""


# ------------------------------------------------------------- ΑΦΜ / VAT
def afm_check_digit_valid(afm: str) -> bool:
    """Greek ΑΦΜ: first 8 digits weighted 256..2, sum mod 11 mod 10 == 9th."""
    if not re.fullmatch(r"\d{9}", afm or ""):
        return False
    total = sum(int(d) * (2 ** (8 - i)) for i, d in enumerate(afm[:8]))
    return total % 11 % 10 == int(afm[8])


# EU VAT national formats (after the 2-letter prefix). Greece = EL in VIES.
VAT_FORMATS = {
    "AT": r"U\d{8}", "BE": r"[01]\d{9}", "BG": r"\d{9,10}",
    "HR": r"\d{11}", "CY": r"\d{8}[A-Z]", "CZ": r"\d{8,10}",
    "DK": r"\d{8}", "EE": r"\d{9}", "FI": r"\d{8}",
    "FR": r"[0-9A-HJ-NP-Z]{2}\d{9}", "DE": r"\d{9}", "EL": r"\d{9}",
    "HU": r"\d{8}", "IE": r"\d{7}[A-Z]{1,2}|\d[A-Z]\d{5}[A-Z]",
    "IT": r"\d{11}", "LV": r"\d{11}", "LT": r"\d{9}|\d{12}",
    "LU": r"\d{8}", "MT": r"\d{8}", "NL": r"\d{9}B\d{2}",
    "PL": r"\d{10}", "PT": r"\d{9}", "RO": r"\d{2,10}",
    "SK": r"\d{10}", "SI": r"\d{8}", "ES": r"[A-Z]\d{7}[A-Z0-9]|\d{8}[A-Z]|[A-Z]\d{8}",
    "SE": r"\d{12}", "XI": r"\d{9}|\d{12}|GD\d{3}|HA\d{3}",
}
EU_COUNTRIES_EL = {
    "AT": "Αυστρία", "BE": "Βέλγιο", "BG": "Βουλγαρία", "HR": "Κροατία",
    "CY": "Κύπρος", "CZ": "Τσεχία", "DK": "Δανία", "EE": "Εσθονία",
    "FI": "Φινλανδία", "FR": "Γαλλία", "DE": "Γερμανία", "EL": "Ελλάδα",
    "HU": "Ουγγαρία", "IE": "Ιρλανδία", "IT": "Ιταλία", "LV": "Λετονία",
    "LT": "Λιθουανία", "LU": "Λουξεμβούργο", "MT": "Μάλτα",
    "NL": "Ολλανδία", "PL": "Πολωνία", "PT": "Πορτογαλία", "RO": "Ρουμανία",
    "SK": "Σλοβακία", "SI": "Σλοβενία", "ES": "Ισπανία", "SE": "Σουηδία",
    "XI": "Βόρεια Ιρλανδία", "GB": "Ηνωμένο Βασίλειο", "CH": "Ελβετία",
    "NO": "Νορβηγία", "US": "ΗΠΑ",
}


def _clean_taxid(target: str) -> str:
    return re.sub(r"[\s.\-]", "", (target or "").strip()).upper()


def parse_taxid(target: str) -> dict | None:
    """Parse an ΑΦΜ/VAT/EIN/UID/org-number. None if not recognisable.

    Returns {country, number, canonical, kind} where kind is one of
    'afm' (Greek), 'eu-vat', 'gb-vat', 'ch-uid', 'no-org', 'us-ein'.
    """
    raw = (target or "").strip()
    cleaned = _clean_taxid(raw)
    # US EIN is written XX-XXXXXXX; require the dash or explicit prefix so a
    # bare 9-digit number stays Greek ΑΦΜ territory.
    m = re.fullmatch(r"(?:EIN[:\s]?)?(\d{2})-(\d{7})", raw.upper())
    if m:
        return {"country": "US", "number": m.group(1) + m.group(2),
                "canonical": f"EIN {m.group(1)}-{m.group(2)}", "kind": "us-ein"}
    if re.fullmatch(r"\d{9}", cleaned):
        return {"country": "EL", "number": cleaned,
                "canonical": f"EL{cleaned}", "kind": "afm"}
    m = re.fullmatch(r"(EL|GR)(\d{9})", cleaned)
    if m:
        return {"country": "EL", "number": m.group(2),
                "canonical": f"EL{m.group(2)}", "kind": "afm"}
    m = re.fullmatch(r"CHE(\d{9})(?:MWST|TVA|IVA)?", cleaned)
    if m:
        return {"country": "CH", "number": m.group(1),
                "canonical": f"CHE-{m.group(1)[:3]}.{m.group(1)[3:6]}.{m.group(1)[6:]}",
                "kind": "ch-uid"}
    m = re.fullmatch(r"GB(\d{9}|\d{12}|GD\d{3}|HA\d{3})", cleaned)
    if m:
        return {"country": "GB", "number": m.group(1),
                "canonical": f"GB{m.group(1)}", "kind": "gb-vat"}
    m = re.fullmatch(r"NO(\d{9})(?:MVA)?", cleaned)
    if m:
        return {"country": "NO", "number": m.group(1),
                "canonical": f"NO{m.group(1)}", "kind": "no-org"}
    m = re.fullmatch(r"([A-Z]{2})([A-Z0-9]{2,14})", cleaned)
    if m and m.group(1) in VAT_FORMATS:
        country, number = m.group(1), m.group(2)
        if re.fullmatch(VAT_FORMATS[country], number):
            return {"country": country, "number": number,
                    "canonical": f"{country}{number}", "kind": "eu-vat"}
    return None


def detect_taxid(target: str) -> bool:
    """True when the target is unambiguously a tax id for auto-detection.

    A bare 9-digit number counts only with a valid ΑΦΜ check digit, so
    random 9-digit strings are not silently treated as ΑΦΜ.
    """
    cleaned = _clean_taxid(target)
    if re.fullmatch(r"\d{9}", cleaned):
        return afm_check_digit_valid(cleaned)
    parsed = parse_taxid(target)
    return parsed is not None


# --- National business number checksums (Italy, Norway, Switzerland) ---
def _it_vat_check_valid(number: str) -> bool:
    if not re.fullmatch(r"\d{11}", number):
        return False
    total = 0
    for i, ch in enumerate(number[:10]):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return (10 - total % 10) % 10 == int(number[10])


def _no_org_check_valid(number: str) -> bool:
    if not re.fullmatch(r"\d{9}", number):
        return False
    weights = (3, 2, 7, 6, 5, 4, 3, 2)
    total = sum(int(d) * w for d, w in zip(number[:8], weights))
    check = 11 - total % 11
    if check == 11:
        check = 0
    return check != 10 and check == int(number[8])


def _ch_uid_check_valid(number: str) -> bool:
    if not re.fullmatch(r"\d{9}", number):
        return False
    weights = (5, 4, 3, 2, 7, 6, 5, 4)
    total = sum(int(d) * w for d, w in zip(number[:8], weights))
    check = 11 - total % 11
    if check == 11:
        check = 0
    return check != 10 and check == int(number[8])


def parse_vies_response(data: dict) -> dict:
    """VIES REST response -> {state, name, address, request_date, error}."""
    data = data or {}
    error = str(data.get("userError") or "")
    if error in TRANSIENT_VIES:
        return {"state": "unknown", "name": "", "address": "",
                "request_date": data.get("requestDate", ""), "error": error}
    valid = data.get("valid")
    if valid is None:
        valid = data.get("isValid")
    if valid is None and error not in ("VALID", "INVALID"):
        return {"state": "unknown", "name": "", "address": "",
                "request_date": data.get("requestDate", ""),
                "error": error or "NO_ANSWER"}
    name = str(data.get("name") or "").strip()
    address = " ".join(str(data.get("address") or "").split())
    return {
        "state": "valid" if valid else "invalid",
        "name": "" if name in ("---", "") else name,
        "address": "" if address in ("---", "") else address,
        "request_date": data.get("requestDate", ""),
        "error": error,
    }


async def vies_check(country: str, number: str,
                     client: httpx.AsyncClient | None = None) -> dict:
    """Live VIES check; one retry on transient errors; unknown on failure."""
    own_client = client is None
    if own_client:
        client = httpx.AsyncClient(
            timeout=httpx.Timeout(15.0, connect=5.0), headers=UA,
            **http_client_kwargs())
    try:
        last = {"state": "unknown", "name": "", "address": "",
                "request_date": "", "error": "NO_ANSWER"}
        for _attempt in range(2):
            try:
                r = await client.post(
                    VIES_URL,
                    json={"countryCode": country, "vatNumber": number},
                    timeout=httpx.Timeout(15.0, connect=5.0))
                if r.status_code != 200 or len(r.content) > 512 * 1024:
                    last = {**last, "error": f"HTTP {r.status_code}"}
                    continue
                last = parse_vies_response(r.json())
                if last["state"] != "unknown":
                    return last
            except Exception as e:  # timeout / network: unknown, not invalid
                last = {**last, "error": type(e).__name__}
        return last
    finally:
        if own_client:
            await client.aclose()


# ---------------------------------------------------------------- Diavgeia
def parse_diavgeia(data: dict, limit: int = 5) -> list[dict]:
    items = []
    for dec in ((data or {}).get("decisions") or [])[:limit]:
        subject = str(dec.get("subject") or "").strip()
        ada = str(dec.get("ada") or "").strip()
        if not subject and not ada:
            continue
        date = ""
        ts = dec.get("issueDate")
        if isinstance(ts, (int, float)) and ts > 0:
            date = datetime.fromtimestamp(
                ts / 1000, tz=timezone.utc).strftime("%Y-%m-%d")
        elif isinstance(ts, str):
            date = ts[:10]
        item = {"label": "Διαύγεια — απόφαση",
                "value": (f"{date} · " if date else "") + subject[:220]
                         + (f" (ΑΔΑ: {ada})" if ada else "")}
        if ada:
            item["url"] = f"https://diavgeia.gov.gr/doc/{quote(ada)}"
        items.append(item)
    return items


# Diavgeia is the Greek government's public registry of decisions.
def _diavgeia_parties(decision: dict) -> list[dict]:
    """The ``{name, afm}`` records of a decision (sponsors and persons)."""
    fields = decision.get("extraFieldValues") or {}
    parties = [row.get("sponsorAFMName")
               for row in fields.get("sponsor") or [] if isinstance(row, dict)]
    parties += fields.get("person") or []
    return [party for party in parties if isinstance(party, dict)]


def diavgeia_taxids(data: dict, name: str) -> list[str]:
    """Tax ids that the decisions give next to exactly this company name."""
    wanted = name_key(name)
    found: list[str] = []
    for decision in (data or {}).get("decisions") or []:
        for party in _diavgeia_parties(decision):
            afm = str(party.get("afm") or "")
            if name_key(party.get("name")) == wanted \
                    and afm_check_digit_valid(afm) and afm not in found:
                found.append(afm)
    return found[:3]


async def diavgeia_items(client: httpx.AsyncClient, term: str,
                         caveats: list[str],
                         taxids: list[str] | None = None) -> list[dict]:
    if not modules.allowed("diavgeia"):
        return []
    try:
        r = await client.get(DIAVGEIA_URL, params={"term": term, "size": 5})
        r.raise_for_status()
        if len(r.content) > 2 * 1024 * 1024:
            raise ValueError("oversized")
        data = r.json()
        items = parse_diavgeia(data)
        if taxids is not None:
            taxids += diavgeia_taxids(data, term)
    except Exception:
        caveats.append(
            "Η πηγή «Διαύγεια» δεν απάντησε (δίκτυο/timeout/σφάλμα υπηρεσίας) — "
            "το αντίστοιχο αποτέλεσμα είναι άγνωστο, όχι «δεν βρέθηκε». "
            "Οι έρευνες απαιτούν σύνδεση στο διαδίκτυο.")
        return [{"label": "Διαύγεια (ζωντανή αναζήτηση)",
                 "value": "Άγνωστο — η πηγή δεν απάντησε", "status": "unknown"}]
    if not items:
        return [{"label": "Διαύγεια (ζωντανή αναζήτηση)",
                 "value": "Δεν βρέθηκαν αποφάσεις για τον όρο"}]
    return [{"label": "Διαύγεια (ζωντανή αναζήτηση)",
             "value": f"Βρέθηκαν αποφάσεις (εμφανίζονται έως {len(items)})"}] + items


def _search_links(query: str) -> list[dict]:
    q = quote(query)
    return [
        {"label": "Google", "url": f"https://www.google.com/search?q={q}"},
        {"label": "Bing", "url": f"https://www.bing.com/search?q={q}"},
        {"label": "DuckDuckGo", "url": f"https://duckduckgo.com/?q={q}"},
    ]


def _greek_registry_links(term: str) -> list[dict]:
    q = quote(term)
    return [
        {"label": "ΓΕΜΗ — Δημοσιότητα εταιρειών (χειροκίνητα)",
         "url": f"https://publicity.businessportal.gr/?q={q}"},
        {"label": "Διαύγεια — αναζήτηση (χειροκίνητα)",
         "url": f"https://diavgeia.gov.gr/search?query={q}"},
        {"label": "ΑΑΔΕ — αναζήτηση στοιχείων μητρώου επιχειρήσεων (χειροκίνητα)",
         "url": "https://www.aade.gr/epiheiriseis/forologikes-ypiresies/"
                "mitroo/anazitisi-stoiheion-mitrooy-epiheiriseon"},
    ]


# --------------------------------------------------------------- taxid lookup
async def lookup_taxid(target: str) -> dict:
    parsed = parse_taxid(target)
    if parsed is None:
        raise RegistryError(
            "Δεν αναγνωρίστηκε ΑΦΜ/αριθμός ΦΠΑ. Δώσε ελληνικό ΑΦΜ (9 ψηφία, "
            "προαιρετικά EL), ευρωπαϊκό αριθμό ΦΠΑ με πρόθεμα χώρας "
            "(π.χ. DE123456789), GB/CHE/NO αριθμό ή EIN (XX-XXXXXXX).")
    country, number, kind = parsed["country"], parsed["number"], parsed["kind"]
    canonical = parsed["canonical"]
    country_el = EU_COUNTRIES_EL.get(country, country)
    items = [
        {"label": "Αριθμός (κανονική μορφή)", "value": canonical},
        {"label": "Χώρα", "value": f"{country_el} ({country})"},
    ]
    caveats = [
        "Η εγκυρότητα ΦΠΑ στο VIES επιβεβαιώνει εγγραφή ΦΠΑ για ενδοκοινοτικές "
        "συναλλαγές τη στιγμή του ελέγχου — όχι φορολογική ενημερότητα, "
        "δραστηριότητα ή ιδιοκτησία.",
        "Επωνυμία/διεύθυνση από VIES είναι δημόσια στοιχεία μητρώου για "
        "εγγεγραμμένους στο ΦΠΑ· για ατομικές επιχειρήσεις αποτελούν "
        "προσωπικά δεδομένα και χειρίζονται σύμφωνα με τους κανόνες της υπόθεσης.",
    ]
    sources = ["Επικύρωση μορφής/ψηφίου ελέγχου (τοπικά)"]
    entities = [{"type": "taxid", "value": canonical}]
    sections = []
    summary = canonical

    if kind == "afm":
        check_ok = afm_check_digit_valid(number)
        items.append({"label": "Ψηφίο ελέγχου ΑΦΜ",
                      "value": "Έγκυρο" if check_ok else
                      "Μη έγκυρο — πιθανό τυπογραφικό λάθος",
                      "status": "found" if check_ok else "not-found"})
        if not check_ok:
            caveats.append(
                "Το ψηφίο ελέγχου απέτυχε, οπότε δεν έγινε ερώτημα στο VIES: "
                "έγκυρη μορφή δεν σημαίνει υπαρκτό/ενεργό ΑΦΜ, αλλά άκυρο "
                "ψηφίο ελέγχου σημαίνει σχεδόν βέβαιο λάθος αντιγραφής.")
            sections.append({"title": "Ανάλυση ΑΦΜ", "items": items, "links": []})
            summary = f"ΑΦΜ {number} · μη έγκυρο ψηφίο ελέγχου"
            return _finish(canonical, summary, sections, caveats, sources,
                           entities, term=number)
    elif kind == "eu-vat":
        items.append({"label": "Μορφή αριθμού ΦΠΑ",
                      "value": "Έγκυρη μορφή για τη χώρα", "status": "found"})
        if country == "IT":
            ok = _it_vat_check_valid(number)
            items.append({"label": "Ψηφίο ελέγχου (IT)",
                          "value": "Έγκυρο" if ok else "Μη έγκυρο",
                          "status": "found" if ok else "not-found"})
    elif kind == "ch-uid":
        ok = _ch_uid_check_valid(number)
        items.append({"label": "Ψηφίο ελέγχου UID",
                      "value": "Έγκυρο" if ok else "Μη έγκυρο",
                      "status": "found" if ok else "not-found"})
    elif kind == "no-org":
        ok = _no_org_check_valid(number)
        items.append({"label": "Ψηφίο ελέγχου (mod-11)",
                      "value": "Έγκυρο" if ok else "Μη έγκυρο",
                      "status": "found" if ok else "not-found"})
    elif kind == "gb-vat":
        items.append({"label": "Μορφή αριθμού ΦΠΑ",
                      "value": "Έγκυρη μορφή για τη χώρα", "status": "found"})
    elif kind == "us-ein":
        items.append({"label": "Μορφή EIN",
                      "value": "Έγκυρη μορφή (XX-XXXXXXX)", "status": "found"})

    sections.append({"title": "Ανάλυση αριθμού φορολογικού μητρώου",
                     "items": items, "links": []})

    if kind in ("afm", "eu-vat"):
        async with httpx.AsyncClient(
                timeout=httpx.Timeout(15.0, connect=5.0), headers=UA,
                **http_client_kwargs()) as client:
            if modules.allowed("vies"):
                vies = await vies_check(country, number, client=client)
                sources.append("VIES (Ευρωπαϊκή Επιτροπή, ζωντανός έλεγχος ΦΠΑ)")
            else:
                vies = {"state": "skipped", "name": "", "address": "",
                        "request_date": "", "error": "module"}
            vies_items = []
            if vies["state"] == "valid":
                vies_items.append({"label": "VIES — εγκυρότητα ΦΠΑ",
                                   "value": "Έγκυρος αριθμός ΦΠΑ",
                                   "status": "found"})
                summary = f"{canonical} · έγκυρος στο VIES"
            elif vies["state"] == "invalid":
                vies_items.append({"label": "VIES — εγκυρότητα ΦΠΑ",
                                   "value": "Μη έγκυρος αριθμός ΦΠΑ",
                                   "status": "not-found"})
                summary = f"{canonical} · μη έγκυρος στο VIES"
            elif vies["state"] == "skipped":
                vies_items.append({
                    "label": "VIES — εγκυρότητα ΦΠΑ",
                    "value": "Παραλείφθηκε — module απενεργοποιημένο/εκτός προφίλ",
                    "status": "unknown"})
                summary = f"{canonical} · VIES παραλείφθηκε"
            else:
                vies_items.append({
                    "label": "VIES — εγκυρότητα ΦΠΑ",
                    "value": "Άγνωστο — η υπηρεσία VIES δεν απάντησε "
                             f"({vies['error'] or 'σφάλμα'}), όχι «μη έγκυρος»",
                    "status": "unknown"})
                caveats.append(
                    "Η πηγή «VIES» δεν απάντησε (δίκτυο/timeout/σφάλμα "
                    "υπηρεσίας) — το αντίστοιχο αποτέλεσμα είναι άγνωστο, "
                    "όχι «δεν βρέθηκε». Οι έρευνες απαιτούν σύνδεση στο διαδίκτυο.")
                summary = f"{canonical} · VIES άγνωστο (δεν απάντησε)"
            if vies["name"]:
                vies_items.append({"label": "Επωνυμία (VIES)",
                                   "value": vies["name"]})
                entities.append({"type": "company", "value": vies["name"]})
            elif vies["state"] == "valid":
                vies_items.append({
                    "label": "Επωνυμία/διεύθυνση (VIES)",
                    "value": "Η χώρα δεν κοινοποιεί επωνυμία/διεύθυνση μέσω VIES"})
            if vies["address"]:
                vies_items.append({"label": "Διεύθυνση μητρώου (VIES)",
                                   "value": vies["address"]})
            if vies["request_date"]:
                vies_items.append({"label": "Χρόνος ελέγχου VIES",
                                   "value": str(vies["request_date"])})
            sections.append({"title": "Έλεγχος VIES (Ευρωπαϊκή Επιτροπή)",
                             "items": vies_items, "links": [
                                 {"label": "VIES — χειροκίνητος έλεγχος",
                                  "url": "https://ec.europa.eu/taxation_customs/vies/"}]})
            if country == "EL":
                dia_items = await diavgeia_items(client, number, caveats)
                sources.append("Διαύγεια (ζωντανή αναζήτηση)")
                sections.append({"title": "Διαύγεια (δημόσιες αποφάσεις)",
                                 "items": dia_items, "links": []})
    else:
        # Non-EU: format-only, official links, no false live verification.
        official = {
            "gb-vat": ("HMRC — έλεγχος αριθμού ΦΠΑ (χειροκίνητα)",
                       "https://www.gov.uk/check-uk-vat-number"),
            "ch-uid": ("UID-Register Ελβετίας (χειροκίνητα)",
                       "https://www.uid.admin.ch/Search.aspx"),
            "no-org": ("Brønnøysundregistrene (χειροκίνητα)",
                       "https://www.brreg.no/en/"),
            "us-ein": ("IRS — EIN (χωρίς δημόσιο μητρώο ελέγχου)",
                       "https://www.irs.gov/businesses/small-businesses-self-employed/employer-id-numbers"),
        }[kind]
        caveats.append(
            "Εκτός ΕΕ δεν γίνεται ζωντανή επαλήθευση από αυτό το εργαλείο: "
            "ελέγχθηκε μόνο η μορφή/το ψηφίο ελέγχου. Χρησιμοποίησε τον "
            "επίσημο σύνδεσμο για χειροκίνητο έλεγχο.")
        if kind == "us-ein":
            caveats.append(
                "Για τον αμερικανικό EIN δεν υπάρχει δημόσιο μητρώο ελέγχου· "
                "η έγκυρη μορφή δεν αποδεικνύει έκδοση ή κάτοχο.")
        sections.append({
            "title": "Επίσημος έλεγχος (χειροκίνητα)",
            "items": [{"label": "Ζωντανή επαλήθευση",
                       "value": "Δεν πραγματοποιήθηκε (εκτός VIES)",
                       "status": "unknown"}],
            "links": [{"label": official[0], "url": official[1]}]})
        summary = f"{canonical} · έλεγχος μορφής μόνο"

    links = _search_links(f'"{canonical}"')
    if country == "EL":
        links += _greek_registry_links(number)
    sections.append({"title": "Αναζητήσεις & μητρώα", "items": [], "links": links})
    return _finish(canonical, summary, sections, caveats, sources, entities,
                   term=number)


def _finish(canonical, summary, sections, caveats, sources, entities, term):
    return {
        "target": canonical, "type": "taxid", "summary": summary,
        "sections": sections, "caveats": caveats, "sources": sources,
        "entities": entities,
    }


# ------------------------------------------------------------- company/name
async def lookup_company(target: str) -> dict:
    name = " ".join((target or "").strip().split())
    if len(name) < 3 or len(name) > 200:
        raise RegistryError("Δώσε επωνυμία/όνομα 3–200 χαρακτήρων.")
    caveats = [
        "Η αναζήτηση εταιρείας/ονόματος βασίζεται σε δημόσιες πηγές και "
        "συνδέσμους μητρώων· ομοιότητα επωνυμίας δεν αποδεικνύει ταυτότητα.",
        "Το ΓΕΜΗ δίνεται ως σύνδεσμος χειροκίνητου ελέγχου (link-only)· "
        "η Διαύγεια αναζητείται ζωντανά.",
    ]
    sources = []
    async with httpx.AsyncClient(timeout=httpx.Timeout(12.0, connect=5.0),
                                 headers=UA, **http_client_kwargs()) as client:
        taxids: list[str] = []
        dia_items = await diavgeia_items(client, name, caveats, taxids)
        lei_items = await extra_sources.gleif_items(client, name, caveats)
        ted_items = await extra_sources.ted_items(client, name, caveats)
    listed = await sanctions.sanctions_items(caveats, names=[name])

    if dia_items:
        sources.append("Διαύγεια (ζωντανή αναζήτηση)")
    if lei_items:
        sources.append("GLEIF API (δημόσιο)")
    if ted_items:
        sources.append("TED API (δημόσιο)")
    sources += sanctions.list_sources(listed)

    dia_items = dia_items + [
        {"label": "Διαύγεια — ΑΦΜ δίπλα στην ίδια επωνυμία", "value": afm,
         "status": "possible"} for afm in taxids]
    # A source that was switched off returns nothing and gets no section.
    extra_sections = [
        {"title": title, "items": items, "links": []}
        for title, items in (
            ("Νομική οντότητα (GLEIF)", lei_items),
            ("Δημόσιες συμβάσεις ΕΕ (TED)", ted_items),
            ("Λίστες κυρώσεων (OFAC, ΕΕ, ΟΗΕ, Ην. Βασίλειο)", listed))
        if items]
    links = _search_links(f'"{name}"') + _greek_registry_links(name) + [
        {"label": "11888 — κατάλογος",
         "url": f"https://www.11888.gr/search/?query={quote(name)}"},
        {"label": "Google — ειδήσεις",
         "url": f"https://www.google.com/search?tbm=nws&q={quote(name)}"},
        {"label": "LinkedIn — εταιρείες (χειροκίνητα)",
         "url": f"https://www.linkedin.com/search/results/companies/?keywords={quote(name)}"},
    ]
    return {
        "target": name, "type": "company",
        "summary": f"Εταιρεία/όνομα: {name}"
                   + sanctions.sanctions_headline(listed),
        "sections": [
            {"title": "Διαύγεια (δημόσιες αποφάσεις)", "items": dia_items,
             "links": []},
            *extra_sections,
            {"title": "Μητρώα & αναζητήσεις", "items": [], "links": links},
            {"title": "Πρότυπο σημείωσης ερευνητή",
             "items": [
                 {"label": "Επωνυμία", "value": name},
                 {"label": "ΑΦΜ/ΓΕΜΗ", "value": "Συμπλήρωσε από ΓΕΜΗ/ΑΑΔΕ και τρέξε έρευνα ΑΦΜ/VAT"},
                 {"label": "Έδρα/διεύθυνση", "value": "Συμπλήρωσε από δημόσιο μητρώο"},
                 {"label": "Κατάσταση", "value": "Συμπλήρωσε από ΓΕΜΗ (ενεργή/διαγραμμένη/άγνωστο)"},
             ], "links": []},
        ],
        "caveats": caveats, "sources": sources,
        "entities": [{"type": "company", "value": name}] + [
            {"type": "taxid", "value": afm, "source": "Διαύγεια",
             "reason": "ΑΦΜ δίπλα στην ίδια επωνυμία σε απόφαση — πιθανό, "
                       "επαλήθευσέ το"} for afm in taxids],
    }


# -------------------------------------------------------------------- hash
HASH_KINDS = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}


def classify_hash(target: str) -> str | None:
    cleaned = re.sub(r"\s", "", (target or "").strip()).lower()
    if re.fullmatch(r"[0-9a-f]+", cleaned) and len(cleaned) in HASH_KINDS:
        return HASH_KINDS[len(cleaned)]
    return None


# Classifies a file hash by length and asks the hash reputation sources.
async def lookup_hash(target: str) -> dict:
    cleaned = re.sub(r"\s", "", (target or "").strip()).lower()
    kind = classify_hash(cleaned)
    if kind is None:
        raise RegistryError(
            "Δεν αναγνωρίστηκε hash (MD5 32, SHA-1 40, SHA-256 64 ή "
            "SHA-512 128 hex χαρακτήρες).")
    from . import keyed_sources
    if modules.allowed("virustotal"):
        vt_items = await keyed_sources.virustotal_items("hash", cleaned)
    elif modules.current().skipped.get("virustotal") == "requires_key":
        vt_items = [keyed_sources.requires_key_item("VirusTotal")]
    else:
        vt_items = []
    if modules.allowed("otx"):
        otx_items = await keyed_sources.otx_items("hash", cleaned)
    elif modules.current().skipped.get("otx") == "requires_key":
        otx_items = [keyed_sources.requires_key_item("AlienVault OTX")]
    else:
        otx_items = []
    if modules.allowed("pulsedive"):
        pd_items = await keyed_sources.pulsedive_items(cleaned)
    elif modules.current().skipped.get("pulsedive") == "requires_key":
        pd_items = [keyed_sources.requires_key_item("Pulsedive")]
    else:
        pd_items = []
    links = [
        {"label": "VirusTotal — αναζήτηση hash (χειροκίνητα)",
         "url": f"https://www.virustotal.com/gui/file/{cleaned}"},
        {"label": "MalwareBazaar — αναζήτηση (χειροκίνητα)",
         "url": f"https://bazaar.abuse.ch/browse.php?search=sha256%3A{cleaned}"},
        {"label": "URLhaus — αναζήτηση (χειροκίνητα)",
         "url": f"https://urlhaus.abuse.ch/browse.php?search={cleaned}"},
    ] + _search_links(f'"{cleaned}"')
    return {
        "target": cleaned, "type": "hash",
        "summary": f"{kind} hash · {cleaned[:16]}…",
        "sections": [
            {"title": "Ανάλυση hash",
             "items": [
                 {"label": "Τύπος hash", "value": kind},
                 {"label": "Τιμή", "value": cleaned},
                 {"label": "Ταύτιση σε αποθηκευμένο υλικό",
                  "value": "Ελέγχεται αυτόματα στις έρευνες/αποδεικτικά της εφαρμογής"},
             ], "links": []},
            {"title": "Φήμη (VirusTotal)", "items": vt_items, "links": []},
            {"title": "Φήμη (AlienVault OTX)", "items": otx_items, "links": []},
            {"title": "Φήμη (Pulsedive)", "items": pd_items, "links": []},
            {"title": "Δημόσιες βάσεις (χειροκίνητα)", "items": [], "links": links},
        ],
        "caveats": [
            "Η ταύτιση hash αποδεικνύει ταυτόσημο περιεχόμενο αρχείου, όχι "
            "προέλευση ή πρόσωπο. Οι εξωτερικές βάσεις δίνονται ως σύνδεσμοι "
            "χειροκίνητου ελέγχου (χωρίς API key).",
        ],
        "sources": ["Ανάλυση μορφής hash (τοπικά)",
                    "Δημόσιες βάσεις hash (σύνδεσμοι)"],
        "entities": [{"type": "hash", "value": cleaned}],
    }
