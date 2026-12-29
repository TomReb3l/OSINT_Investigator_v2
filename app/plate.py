"""Vehicle registration plate + VIN lookups (v2.5.0).

Public sources only, no owner identification ever:
- GR: format/region locally; OpenCar (opencar.data.gov.gr /
  opencar.services.gov.gr) is a public no-auth service, but no documented
  public API endpoint callable without the web flow was verified
  (2026-12-18; the business API requires onboarding), so — exactly like
  foritotita.gr — we never automate it: recommendation + copy + structured
  manual recording by the investigator.
- NL: RDW open data (opendata.rdw.nl, Socrata) — keyless public API,
  verified live 2026-12-18.
- UK DVLA/DVSA APIs require an issued key/OAuth, so link-only to the
  official public web services. Other countries: official link-only flows
  or an honest "no public source".
"""
from __future__ import annotations

import re
from urllib.parse import quote

import httpx

from . import modules
from .paths import VERSION, http_client_kwargs

UA = {"User-Agent": f"OSINT-Investigator/{VERSION} (public-source research tool)"}
TIMEOUT = httpx.Timeout(10.0, connect=5.0)
MAX_JSON_BYTES = 1024 * 1024


class PlateError(ValueError):
    """User-facing validation error (HTTP 400)."""


# Greek plates use only letters common to Greek/Latin alphabets.
_GREEK_TO_LATIN = str.maketrans({
    "Α": "A", "Β": "B", "Γ": "G", "Δ": "D", "Ε": "E", "Ζ": "Z", "Η": "H", "Θ": "Q", "Ι": "I", "Κ": "K", "Λ": "L",
    "Μ": "M", "Ν": "N", "Ξ": "J", "Ο": "O", "Π": "P", "Ρ": "P", "Σ": "S", "Τ": "T", "Υ": "Y", "Φ": "F", "Χ": "X", "Ψ": "C", "Ω": "W",
    "α": "A", "β": "B", "γ": "G", "δ": "D", "ε": "E", "ζ": "Z", "η": "H", "θ": "Q", "ι": "I", "κ": "K", "λ": "L",
    "μ": "M", "ν": "N", "ξ": "J", "ο": "O", "π": "P", "ρ": "P", "σ": "S", "ς": "S", "τ": "T", "υ": "Y", "φ": "F", "χ": "X", "ψ": "C", "ω": "W",
})

# First-two-letter issuing region (indicative; series evolve over time and
# plates move with vehicles — never proof of current location/owner).
GR_REGIONS = {
    "YA": "Αθήνα", "YB": "Αθήνα", "YE": "Αθήνα", "YZ": "Αθήνα", "YH": "Αθήνα",
    "ZZ": "Αθήνα", "ZH": "Αθήνα", "ZK": "Αθήνα", "ZM": "Αθήνα", "ZE": "Αθήνα",
    "ZI": "Αθήνα", "ZO": "Αθήνα", "IB": "Αθήνα", "IE": "Αθήνα", "IZ": "Αθήνα",
    "IH": "Αθήνα", "IK": "Αθήνα", "IM": "Αθήνα", "IO": "Αθήνα", "IP": "Αθήνα",
    "IT": "Αθήνα", "IY": "Αθήνα", "XE": "Αθήνα", "XZ": "Αθήνα", "XH": "Αθήνα",
    "XP": "Αθήνα", "XT": "Αθήνα", "XY": "Αθήνα", "XX": "Αθήνα", "HB": "Αθήνα",
    "OA": "Αθήνα", "OB": "Αθήνα", "OE": "Αθήνα", "OZ": "Αθήνα", "OH": "Αθήνα",
    "OI": "Αθήνα", "OK": "Αθήνα", "OM": "Αθήνα", "ON": "Αθήνα", "OO": "Αθήνα",
    "OT": "Αθήνα", "OY": "Αθήνα", "OX": "Αθήνα", "XM": "Αθήνα",
    "YI": "Πειραιάς", "YK": "Πειραιάς", "YM": "Πειραιάς", "YN": "Πειραιάς",
    "ZN": "Πειραιάς", "ZP": "Πειραιάς", "BE": "Πειραιάς", "BZ": "Πειραιάς",
    "BH": "Πειραιάς", "BX": "Πειραιάς", "TZ": "Πειραιάς",
    "YO": "Δυτική Αττική (Ελευσίνα)", "YP": "Δυτική Αττική (Ελευσίνα)",
    "YT": "Δυτική Αττική (Ελευσίνα)", "ZT": "Δυτική Αττική (Ελευσίνα)",
    "BN": "Δυτική Αττική (Ελευσίνα)", "BP": "Δυτική Αττική (Ελευσίνα)",
    "YY": "Ανατολική Αττική (Παλλήνη)", "YX": "Ανατολική Αττική (Παλλήνη)",
    "ZY": "Ανατολική Αττική (Παλλήνη)", "ZX": "Ανατολική Αττική (Παλλήνη)",
    "BK": "Ανατολική Αττική (Παλλήνη)", "BM": "Ανατολική Αττική (Παλλήνη)",
    "NA": "Θεσσαλονίκη", "NB": "Θεσσαλονίκη", "NE": "Θεσσαλονίκη",
    "NZ": "Θεσσαλονίκη", "NH": "Θεσσαλονίκη", "NI": "Θεσσαλονίκη",
    "NK": "Θεσσαλονίκη", "NM": "Θεσσαλονίκη", "NN": "Θεσσαλονίκη",
    "NO": "Θεσσαλονίκη", "NP": "Θεσσαλονίκη", "NT": "Θεσσαλονίκη",
    "NY": "Θεσσαλονίκη", "NX": "Θεσσαλονίκη",
    "AX": "Αχαΐα (Πάτρα)", "AZ": "Αχαΐα (Πάτρα)", "AO": "Αχαΐα (Πάτρα)",
    "AA": "Αχαΐα (Πάτρα)", "AY": "Αχαΐα (Πάτρα)",
    "HP": "Ηράκλειο", "HK": "Ηράκλειο", "HZ": "Ηράκλειο", "HH": "Ηράκλειο",
    "HI": "Ηράκλειο", "HT": "Ηράκλειο",
    "XN": "Χανιά", "XB": "Χανιά", "TY": "Χανιά",
    "XI": "Χίος", "XO": "Χίος",
    "EM": "Κυκλάδες (Ερμούπολη)", "EZ": "Κυκλάδες (Ερμούπολη)",
    "EN": "Κυκλάδες (Ερμούπολη)", "EO": "Κυκλάδες (Ερμούπολη)",
    "EY": "Λευκάδα",
    "PI": "Λάρισα", "PP": "Λάρισα", "PT": "Λάρισα",
    "IN": "Ιωάννινα", "II": "Ιωάννινα",
    "MY": "Λέσβος (Μυτιλήνη)", "MT": "Λέσβος (Μυτιλήνη)",
    "ME": "Αιτωλοακαρνανία (Μεσολόγγι)", "AI": "Αιτωλοακαρνανία (Αγρίνιο)",
    "TH": "Αιτωλοακαρνανία (Αγρίνιο)",
    "ZA": "Ζάκυνθος", "ZB": "Ζάκυνθος",
}

COUNTRIES = {
    "GR": "Ελλάδα", "NL": "Ολλανδία", "GB": "Ηνωμένο Βασίλειο",
    "IT": "Ιταλία", "FR": "Γαλλία", "DE": "Γερμανία", "ES": "Ισπανία",
    "PL": "Πολωνία", "SE": "Σουηδία", "DK": "Δανία", "FI": "Φινλανδία",
    "NO": "Νορβηγία", "CY": "Κύπρος", "BG": "Βουλγαρία", "RO": "Ρουμανία",
    "AL": "Αλβανία", "TR": "Τουρκία", "MK": "Βόρεια Μακεδονία",
    "BE": "Βέλγιο", "AT": "Αυστρία", "CH": "Ελβετία", "PT": "Πορτογαλία",
    "IE": "Ιρλανδία", "CZ": "Τσεχία", "HU": "Ουγγαρία", "HR": "Κροατία",
}

# Official public flows (link-only unless a keyless API is verified).
OFFICIAL_LINKS = {
    "GB": [
        ("DVLA — έλεγχος οχήματος (gov.uk)",
         "https://www.gov.uk/get-vehicle-information-from-dvla"),
        ("DVSA — ιστορικό MOT (gov.uk)",
         "https://www.gov.uk/check-mot-history"),
    ],
    "IT": [("Portale dell'Automobilista — έλεγχος οχήματος",
            "https://www.ilportaledellautomobilista.it/")],
    "PL": [("historiapojazdu.gov.pl — ιστορικό οχήματος (θέλει VIN + ημερομηνία πρώτης ταξινόμησης)",
            "https://historiapojazdu.gov.pl/")],
    "FR": [("HistoVec — ιστορικό μόνο μέσω ιδιοκτήτη",
            "https://histovec.interieur.gouv.fr/")],
    "ES": [("DGT — informe de vehículo (θέλει ταυτοποίηση/τέλος)",
            "https://www.dgt.es/conoce-el-estado-de-tu-vehiculo/informe-de-vehiculo/")],
    "SE": [("Transportstyrelsen — fordonsuppgifter",
            "https://www.transportstyrelsen.se/en/road/Vehicles/vehicle-lookup/")],
    "DK": [("Motorregisteret — opslag (SKAT)",
            "https://motorregister.skat.dk/")],
    "FI": [("Traficom — έλεγχος οχήματος",
            "https://www.traficom.fi/en/services/check-vehicle-information")],
    "NO": [("Statens vegvesen — kjøretøyopplysninger",
            "https://www.vegvesen.no/kjoretoy/kjop-og-salg/kjoretoyopplysninger/")],
    "CY": [("Τμήμα Οδικών Μεταφορών Κύπρου",
            "https://www.gov.cy/mcw/transport/")],
    "BG": [("ИА «Автомобилна администрация» — έλεγχοι",
            "https://rta.government.bg/")],
    "RO": [("RAR — verificare vehicul",
            "https://www.rarom.ro/")],
    "AL": [("DPSHTRR — shërbime online",
            "https://www.dpshtrr.al/")],
    "TR": [("e-Devlet — sorgulama οχήματος (θέλει ταυτοποίηση)",
            "https://www.turkiye.gov.tr/")],
    "BE": [("DIV — immatriculation",
            "https://mobilit.belgium.be/fr/route/immatriculation")],
    "AT": [("BMK — Zulassung",
            "https://www.bmk.gv.at/themen/verkehr/strasse/kfz/zulassung.html")],
    "CH": [("ASTRA — έλεγχος πινακίδας (καντονικά μητρώα)",
            "https://www.astra.admin.ch/")],
    "PT": [("IMT — registo de veículos",
            "https://www.imt-ip.pt/")],
    "IE": [("NCTS / motor tax — έλεγχος",
            "https://www.motortax.ie/")],
    "CZ": [("Ministerstvo dopravy — registr vozidel",
            "https://www.mdcr.cz/")],
    "HU": [("Közlekedési Hatóság — járműnyilvántartás",
            "https://www.kozlekedesihatosag.kormany.hu/")],
    "HR": [("MUP — registracija vozila",
            "https://mup.gov.hr/")],
}

NO_PUBLIC_SOURCE = {
    "DE": "Στη Γερμανία δεν υπάρχει δημόσια αναζήτηση πινακίδας (KBA/ZFZR μόνο για εξουσιοδοτημένους φορείς).",
    "MK": "Δεν βρέθηκε επίσημη δημόσια αναζήτηση πινακίδας για τη Βόρεια Μακεδονία.",
}

# Conservative format patterns per country (format only, never existence).
FORMATS = {
    "GR": (re.compile(r"^[A-Z]{3}\d{4}$"),
           "3 γράμματα + 4 ψηφία (XXX-0000)"),
    "NL": (re.compile(r"^(\d{2}[A-Z]{3}\d|[A-Z]{2}\d{3}[A-Z]|\d[A-Z]{3}\d{2}|"
                      r"[A-Z]{3}\d{2}[A-Z]|\d{2}[A-Z]{2}\d{2}|[A-Z]{2}\d{2}[A-Z]{2}|"
                      r"\d{4}[A-Z]{2}|[A-Z]{2}\d{4})$"),
           "ολλανδική μορφή kenteken (6 χαρακτήρες)"),
    "GB": (re.compile(r"^[A-Z]{2}\d{2}[A-Z]{3}$"), "AA00 AAA"),
    "IT": (re.compile(r"^[A-Z]{2}\d{3}[A-Z]{2}$"), "AA000AA"),
    "FR": (re.compile(r"^[A-Z]{2}\d{3}[A-Z]{2}$"), "AA-000-AA (SIV)"),
    "ES": (re.compile(r"^\d{4}[BCDFGHJKLMNPRSTVWXYZ]{3}$"), "0000 BBB"),
    "PL": (re.compile(r"^[A-Z]{2,3}[A-Z0-9]{4,5}$"), "2–3 γράμματα + 4–5 χαρακτήρες"),
    "SE": (re.compile(r"^[A-Z]{3}\d{2}[A-Z0-9]$"), "AAA00A"),
    "DK": (re.compile(r"^[A-Z]{2}\d{5}$"), "AA00000"),
    "FI": (re.compile(r"^[A-Z]{2,3}\d{1,3}$"), "AA(A)-000"),
    "NO": (re.compile(r"^[A-Z]{2}\d{5}$"), "AA00000"),
    "CY": (re.compile(r"^[A-Z]{3}\d{3}$"), "AAA000"),
    "BG": (re.compile(r"^[A-Z]{1,2}\d{4}[A-Z]{2}$"), "A(A)0000AA"),
    "RO": (re.compile(r"^[A-Z]{1,2}\d{2,3}[A-Z]{3}$"), "B000AAA / AA00AAA"),
    "AL": (re.compile(r"^[A-Z]{2}\d{3}[A-Z]{2}$"), "AA000AA"),
    "TR": (re.compile(r"^\d{2}[A-Z]{1,3}\d{2,4}$"), "00 AAA 000"),
    "MK": (re.compile(r"^[A-Z]{2}\d{4}[A-Z]{2}$"), "AA0000AA"),
    "BE": (re.compile(r"^\d[A-Z]{3}\d{3}$"), "0-AAA-000"),
    "AT": (re.compile(r"^[A-Z]{1,2}\d{3,5}[A-Z]{0,2}$"), "περιφερειακός κωδικός + αριθμός"),
    "CH": (re.compile(r"^[A-Z]{2}\d{1,6}$"), "καντόνι + αριθμός"),
    "PT": (re.compile(r"^([A-Z]{2}\d{2}[A-Z]{2}|\d{2}[A-Z]{2}\d{2}|[A-Z]{2}\d{2}\d{2})$"),
           "AA-00-AA κ.λπ."),
    "IE": (re.compile(r"^\d{2,3}[A-Z]{1,2}\d{1,6}$"), "έτος-κομητεία-αριθμός"),
    "CZ": (re.compile(r"^[A-Z0-9]{7}$"), "7 χαρακτήρες"),
    "HU": (re.compile(r"^[A-Z]{2,3}\d{3}$"), "AA(A)-000"),
    "HR": (re.compile(r"^[A-Z]{2}\d{3,4}[A-Z]{1,2}$"), "AA000(0)AA"),
    "DE": (re.compile(r"^[A-Z]{1,3}[A-Z]{1,2}\d{1,4}$"), "περιφέρεια + γράμματα + αριθμός"),
}


def normalize_plate(target: str, country: str | None = None) -> dict:
    """Parse 'ABC-1234', 'ΑΒΓ 1234', 'GR:ABC1234', 'NL:69VPF3' etc."""
    raw = (target or "").strip()
    cc = (country or "").strip().upper()
    m = re.match(r"^([A-Za-z]{2})[:/]\s*(.+)$", raw)
    if m and m.group(1).upper() in COUNTRIES:
        cc = cc or m.group(1).upper()
        raw = m.group(2)
    compact = re.sub(r"[\s\-.]", "", raw.translate(_GREEK_TO_LATIN)).upper()
    if not cc:
        cc = detect_country(compact) or "GR"
    if cc not in COUNTRIES:
        raise PlateError(f"Μη υποστηριζόμενη χώρα πινακίδας: {cc}.")
    if not re.fullmatch(r"[A-Z0-9]{4,10}", compact):
        raise PlateError("Η πινακίδα πρέπει να έχει 4–10 γράμματα/ψηφία.")
    display = compact
    if cc == "GR" and len(compact) == 7:
        display = f"{compact[:3]}-{compact[3:]}"
    return {"country": cc, "plate": compact, "display": display,
            "canonical": f"{cc}:{compact}"}


def detect_country(compact: str) -> str | None:
    """Unambiguous auto-detection only; otherwise the caller picks GR/UI."""
    if re.fullmatch(r"[A-Z]{3}\d{4}", compact):
        return "GR"
    if re.fullmatch(r"[A-Z]{2}\d{2}[A-Z]{3}", compact):
        return "GB"
    if re.fullmatch(r"\d{4}[BCDFGHJKLMNPRSTVWXYZ]{3}", compact):
        return "ES"
    nl = FORMATS["NL"][0]
    if nl.match(compact) and not re.fullmatch(r"[A-Z]{2}\d{4}", compact):
        return "NL"
    return None


# True when the text looks like a licence plate; "XX:PLATE" forces the country.
def is_plate_target(target: str) -> bool:
    compact = re.sub(r"[\s\-.]", "", (target or "").translate(_GREEK_TO_LATIN)).upper()
    m = re.match(r"^([A-Z]{2})[:/]([A-Z0-9]+)$", compact)
    if m and m.group(1) in COUNTRIES:
        compact = m.group(2)
        cc = m.group(1)
        fmt = FORMATS.get(cc)
        return bool(fmt and fmt[0].match(compact))
    return detect_country(compact) is not None


def gr_region(plate: str) -> str | None:
    return GR_REGIONS.get(plate[:2])


def _fmt_date8(value: str) -> str:
    v = re.sub(r"\D", "", value or "")
    return f"{v[0:4]}-{v[4:6]}-{v[6:8]}" if len(v) == 8 else (value or "—")


async def _rdw_lookup(plate: str) -> tuple[list[dict], list[str]]:
    """RDW open data; returns (items, caveats). Never raises."""
    if not modules.allowed("plate_official"):
        return [], []
    url = "https://opendata.rdw.nl/resource/m9d7-ebf2.json"
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT, headers=UA,
                                     **http_client_kwargs()) as client:
            r = await client.get(url, params={"kenteken": plate})
            r.raise_for_status()
            if len(r.content) > MAX_JSON_BYTES:
                raise ValueError("oversize")
            rows = r.json()
    except Exception:
        return ([{"label": "RDW open data", "status": "unknown",
                   "value": "άγνωστο — η πηγή δεν απάντησε"}], [
            "Η πηγή «RDW open data» δεν απάντησε (δίκτυο/timeout/σφάλμα "
            "υπηρεσίας) — το αποτέλεσμα είναι άγνωστο, όχι «δεν βρέθηκε»."])
    if not rows:
        return ([{"label": "RDW open data", "status": "not-found",
                   "value": "Δεν βρέθηκε εγγραφή για αυτή την πινακίδα"}], [])
    row = rows[0]
    fields = [
        ("merk", "Κατασκευαστής"), ("handelsbenaming", "Μοντέλο/εμπορική ονομασία"),
        ("voertuigsoort", "Τύπος οχήματος"), ("eerste_kleur", "Χρώμα"),
        ("datum_eerste_toelating", "Πρώτη ταξινόμηση"),
        ("datum_tenaamstelling", "Τελευταία μεταβίβαση (ημερομηνία)"),
        ("vervaldatum_apk", "Λήξη ΚΤΕΟ (APK)"),
        ("wam_verzekerd", "Ασφαλισμένο (WAM)"),
        ("export_indicator", "Εξαγωγή"), ("taxi_indicator", "Ταξί"),
        ("openstaande_terugroepactie_indicator", "Ανοικτή ανάκληση"),
        ("cilinderinhoud", "Κυβισμός (cc)"), ("aantal_zitplaatsen", "Θέσεις"),
        ("massa_ledig_voertuig", "Απόβαρο (kg)"),
        ("tellerstandoordeel", "Κρίση χιλιομετρητή"),
        ("jaar_laatste_registratie_tellerstand", "Έτος τελευταίας καταγραφής χιλιομέτρων"),
    ]
    items = []
    for key, label in fields:
        value = str(row.get(key) or "").strip()
        if not value or value in ("N.v.t.", "0"):
            continue
        if key.startswith(("datum_", "vervaldatum_")):
            value = _fmt_date8(value)
        items.append({"label": label, "value": value, "status": "found"})
    return items, []


# Offline format analysis plus manual links; official data only where a public
# source exists.
async def lookup_plate(target: str, country: str | None = None) -> dict:
    modules.allowed("plate_official")
    parsed = normalize_plate(target, country)
    cc, plate, display = parsed["country"], parsed["plate"], parsed["display"]
    fmt, fmt_label = FORMATS.get(cc, (None, "—"))
    format_ok = bool(fmt and fmt.match(plate))
    country_name = COUNTRIES[cc]
    items = [
        {"label": "Πινακίδα", "value": display, "status": "found"},
        {"label": "Χώρα έκδοσης (επιλεγμένη/ανιχνευμένη)",
         "value": f"{country_name} ({cc})"},
        {"label": "Μορφή", "value": fmt_label,
         "status": "found" if format_ok else "possible"},
        {"label": "Έλεγχος μορφής",
         "value": "Συμβατή μορφή" if format_ok else
                  "Δεν ταιριάζει στην αναμενόμενη μορφή — έλεγξε χώρα/πληκτρολόγηση",
         "status": "found" if format_ok else "possible"},
    ]
    sections = [{"title": "Ανάλυση πινακίδας", "items": items, "links": []}]
    caveats = [
        "Η πινακίδα δεν ταυτοποιεί ιδιοκτήτη/κάτοχο και δεν δίνεται "
        "στοιχείο ταυτότητας ή ΑΦΜ κατόχου από καμία πηγή εδώ.",
        "Ο έλεγχος μορφής επιβεβαιώνει μόνο σχήμα, όχι ότι το όχημα υπάρχει.",
    ]
    sources = ["Ανάλυση μορφής πινακίδας (τοπικά)"]
    entities = [{"type": "plate", "value": parsed["canonical"]}]
    result_extra: dict = {"plate_country": cc, "plate_compact": plate}

    if cc == "GR":
        region = gr_region(plate)
        items.append({"label": "Περιοχή έκδοσης (ένδειξη από πρόθεμα)",
                      "value": region or "Άγνωστη/μη καταχωρημένη σειρά",
                      "status": "possible"})
        caveats.append(
            "Η περιοχή έκδοσης είναι ένδειξη από τα δύο πρώτα γράμματα· "
            "οι σειρές εξελίσσονται και το όχημα μπορεί να έχει μετακινηθεί/"
            "μεταβιβαστεί — δεν αποδεικνύει τρέχουσα τοποθεσία ή κάτοχο.")
        sections.append({
            "title": "Επόμενο βήμα — OpenCar (gov.gr, χειροκίνητα)",
            "items": [{
                "label": "OpenCar",
                "value": "Έλεγξε κίνηση/ακινησία/κλαπέν, ασφάλιση και "
                         "ημερομηνίες, κατασκευαστή/τύπο/χρώμα και, όπου "
                         "διαθέσιμα, VIN, πρώτη ταξινόμηση, ΚΤΕΟ και "
                         "χιλιόμετρα τελευταίου ΚΤΕΟ στο OpenCar και "
                         "κατάγραψε χειροκίνητα το αποτέλεσμα.",
                "status": "possible"}],
            "links": [
                {"label": "OpenCar — αναζήτηση οχήματος (opencar.data.gov.gr)",
                 "url": "https://opencar.data.gov.gr/"},
                {"label": "Open Car — πληροφορίες οχημάτων (gov.gr)",
                 "url": "https://opencar.services.gov.gr"},
            ]})
        result_extra["opencar"] = {
            "plate": plate, "display": display,
            "url": "https://opencar.data.gov.gr/",
            "url_alt": "https://opencar.services.gov.gr",
        }
        caveats.append(
            "Το OpenCar δεν καλείται αυτόματα: δεν επαληθεύτηκε δημόσιο "
            "API χωρίς ταυτοποίηση/διαδικασία ένταξης (το API απευθύνεται "
            "σε επιχειρήσεις), οπότε η καταγραφή γίνεται χειροκίνητα από "
            "τον ερευνητή, όπως στο foritotita.gr.")
        sources.append("OpenCar gov.gr (χειροκίνητος έλεγχος, σύνδεσμος)")
        summary = f"Πινακίδα {display} (Ελλάδα)" + (
            f" · ένδειξη περιοχής: {region}" if region else "")
    elif cc == "NL":
        rdw_items, rdw_caveats = await _rdw_lookup(plate)
        sections.append({"title": "RDW open data (Ολλανδία)",
                         "items": rdw_items,
                         "links": [{"label": "RDW — kenteken check",
                                    "url": "https://ovi.rdw.nl/"}]})
        caveats += rdw_caveats
        sources.append("RDW open data (opendata.rdw.nl, δημόσιο API)")
        found = any(i.get("status") == "found" for i in rdw_items)
        summary = (f"Πινακίδα {display} (Ολλανδία) · "
                   + ("βρέθηκε στο RDW" if found else "RDW: άγνωστο/δεν βρέθηκε"))
    else:
        links = [{"label": label, "url": url}
                 for label, url in OFFICIAL_LINKS.get(cc, [])]
        note = NO_PUBLIC_SOURCE.get(cc)
        if cc == "GB":
            note = ("Τα DVLA/DVSA APIs απαιτούν εκδοθέν κλειδί/OAuth· "
                    "δίνονται οι επίσημες δημόσιες υπηρεσίες web.")
        elif cc == "FR":
            note = "Στη Γαλλία το ιστορικό (HistoVec) δίνεται μόνο μέσω ιδιοκτήτη."
        elif cc == "PL":
            note = ("Η πολωνική υπηρεσία θέλει πινακίδα + VIN + ημερομηνία "
                    "πρώτης ταξινόμησης.")
        elif not links and not note:
            note = "Δεν βρέθηκε επίσημη δημόσια πηγή για αυτή τη χώρα."
        sections.append({
            "title": "Επίσημη πηγή χώρας (χειροκίνητα)",
            "items": [{"label": "Διαθεσιμότητα δημόσιας πηγής",
                       "value": note or "Επίσημη υπηρεσία μέσω συνδέσμου· "
                                        "δεν καλείται αυτόματα.",
                       "status": "possible"}],
            "links": links})
        if links:
            sources.append(f"Επίσημη υπηρεσία {cc} (χειροκίνητος έλεγχος, σύνδεσμος)")
        caveats.append(
            "Για αυτή τη χώρα δεν καλείται αυτόματα καμία πηγή (απαιτείται "
            "κλειδί/ταυτοποίηση ή δεν υπάρχει δημόσιο API) — ο έλεγχος "
            "γίνεται χειροκίνητα στην επίσημη υπηρεσία.")
        summary = f"Πινακίδα {display} ({country_name}) · μορφή + επίσημος σύνδεσμος"

    # Generic web search links (quoted plate) — manual verification aid.
    q = quote(f'"{display}"')
    sections.append({"title": "Αναζητήσεις & σύνδεσμοι", "items": [], "links": [
        {"label": "Google — πινακίδα σε εισαγωγικά",
         "url": f"https://www.google.com/search?q={q}"},
        {"label": "Bing — πινακίδα σε εισαγωγικά",
         "url": f"https://www.bing.com/search?q={q}"},
    ]})
    return {
        "target": parsed["canonical"], "type": "plate", "summary": summary,
        "sections": sections, "caveats": caveats, "sources": sources,
        "entities": entities, **result_extra,
    }


# --------------------------------------------------------------------- VIN
VIN_RE = re.compile(r"^[A-HJ-NPR-Z0-9]{17}$")


def vin_check_digit_valid(vin: str) -> bool:
    """ISO 3779 check digit (position 9); not all markets enforce it."""
    values = {c: i for i, c in enumerate("0123456789")}
    values.update(dict(zip("ABCDEFGH", range(1, 9))))
    values.update(dict(zip("JKLMN", range(1, 6))))
    values.update({"P": 7, "R": 9})
    values.update(dict(zip("STUVWXYZ", range(2, 10))))
    weights = [8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2]
    try:
        total = sum(values[c] * w for c, w in zip(vin, weights))
    except KeyError:
        return False
    expected = "X" if total % 11 == 10 else str(total % 11)
    return vin[8] == expected


# Validates the VIN and its ISO 3779 check digit, then decodes it.
async def lookup_vin(target: str) -> dict:
    vin = re.sub(r"[\s\-]", "", (target or "")).upper()
    if not VIN_RE.match(vin):
        raise PlateError("Το VIN πρέπει να έχει 17 χαρακτήρες χωρίς I, O, Q.")
    check_ok = vin_check_digit_valid(vin)
    items = [
        {"label": "VIN", "value": vin, "status": "found"},
        {"label": "Ψηφίο ελέγχου (ISO 3779)",
         "value": "Έγκυρο" if check_ok else
                  "Δεν επαληθεύεται (δεν το εφαρμόζουν όλες οι αγορές)",
         "status": "found" if check_ok else "possible"},
        {"label": "WMI (κατασκευαστής/χώρα, 3 πρώτοι χαρακτήρες)",
         "value": vin[:3]},
        {"label": "Έτος μοντέλου (κωδικός θέσης 10)", "value": vin[9]},
    ]
    # NHTSA vPIC: free public API, no key (decode only, no owner data).
    caveats = [
        "Το VIN δεν ταυτοποιεί ιδιοκτήτη· η αποκωδικοποίηση δίνει μόνο "
        "τεχνικά χαρακτηριστικά κατασκευαστή.",
    ]
    sources = ["Ανάλυση VIN (τοπικά)"]
    if not modules.allowed("vin_decode"):
        items.append({"label": "NHTSA vPIC", "status": "unknown",
                      "value": "Παραλείφθηκε — module απενεργοποιημένο/εκτός προφίλ"})
        return {
            "target": vin, "type": "vin",
            "summary": f"VIN {vin[:3]}…{vin[-4:]}",
            "sections": [{"title": "Ανάλυση VIN", "items": items, "links": [
                {"label": "NHTSA vPIC — αποκωδικοποίηση VIN",
                 "url": "https://vpic.nhtsa.dot.gov/decoder/"}]}],
            "caveats": caveats, "sources": sources,
            "entities": [{"type": "vin", "value": vin}],
        }
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT, headers=UA,
                                     **http_client_kwargs()) as client:
            r = await client.get(
                f"https://vpic.nhtsa.dot.gov/api/vehicles/DecodeVinValues/"
                f"{quote(vin)}", params={"format": "json"})
            r.raise_for_status()
            if len(r.content) > MAX_JSON_BYTES:
                raise ValueError("oversize")
            rows = (r.json() or {}).get("Results") or []
        if rows:
            row = rows[0]
            for key, label in (("Make", "Κατασκευαστής"), ("Model", "Μοντέλο"),
                               ("ModelYear", "Έτος μοντέλου"),
                               ("VehicleType", "Τύπος οχήματος"),
                               ("BodyClass", "Αμάξωμα"),
                               ("FuelTypePrimary", "Καύσιμο"),
                               ("PlantCountry", "Χώρα παραγωγής")):
                value = str(row.get(key) or "").strip()
                if value:
                    items.append({"label": label, "value": value,
                                  "status": "found"})
            sources.append("NHTSA vPIC (δημόσιο API αποκωδικοποίησης VIN)")
    except Exception:
        items.append({"label": "NHTSA vPIC", "status": "unknown",
                      "value": "άγνωστο — η πηγή δεν απάντησε"})
        caveats.append("Η πηγή «NHTSA vPIC» δεν απάντησε — η αποκωδικοποίηση "
                       "είναι άγνωστη, όχι «δεν βρέθηκε».")
    return {
        "target": vin, "type": "vin",
        "summary": f"VIN {vin[:3]}…{vin[-4:]}",
        "sections": [{"title": "Ανάλυση VIN", "items": items, "links": [
            {"label": "NHTSA vPIC — αποκωδικοποίηση VIN",
             "url": "https://vpic.nhtsa.dot.gov/decoder/"}]}],
        "caveats": caveats, "sources": sources,
        "entities": [{"type": "vin", "value": vin}],
    }
