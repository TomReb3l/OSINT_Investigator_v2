"""Safe dark-web *mentions* (v2.18.0) — metadata only, never .onion access.

Hard rules enforced here:
- No Tor proxy, no fetching/downloading .onion services, no purchases,
  no bypass. The only automated outbound call is to the Hudson Rock
  Cavalier *community* clearnet endpoints (the provider publicly invites
  integration of these complimentary endpoints; limit 50 req/10 s — we
  stay far below with a local rate limit + cache).
- Ahmia / Intelligence X / ransomware.live are manual links only:
  Ahmia publishes no API/scraping licence; IntelX terms forbid free-tier
  API integration into services; ransomware.live legacy API is
  personal-use/relay-restricted and its PRO paths were not officially
  verified, so we do not relay queries to it from distributed installs.
- Whitelist parsers: only counts/dates/families/OS metadata survive.
  Passwords, credentials, cookies, computer names, IPs, malware paths,
  third-party e-mails/usernames and leaked content are discarded and
  never stored, shown or exported.
- A mention is a possible/unverified indicator, never identity or proof
  of involvement. Source failure is "unknown", never "not found".
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import hmac
import re
import time
import unicodedata
from urllib.parse import quote, urlparse

import httpx

from .paths import VERSION, proxy_from_env

UA = {"User-Agent": f"OSINT-Investigator/{VERSION} (public-source research tool)"}
TIMEOUT = httpx.Timeout(12.0, connect=5.0)
MAX_JSON_BYTES = 512 * 1024

WARNING_EL = (
    "⚠️ Dark Web — αναφορές μόνο: το εργαλείο ΔΕΝ ανοίγει .onion, ΔΕΝ "
    "κατεβάζει αρχεία/credentials και ΔΕΝ συνδέεται μέσω Tor. Εμφανίζονται "
    "μόνο μεταδεδομένα/αναφορές από clearnet ευρετήρια και χειροκίνητοι "
    "σύνδεσμοι. Τυχόν επίσκεψη γίνεται μόνο με Tor Browser σε απομονωμένο "
    "περιβάλλον, με νομική βάση και διαδικασίες της υπηρεσίας. Αναφορά = "
    "πιθανή/ανεπιβεβαίωτη ένδειξη, ποτέ απόδειξη ταυτότητας ή εμπλοκής.")
# Privacy disclosure recorded in every result where the Hudson Rock call is
# attempted (FIX-09). Exact Greek string: the i18n layer translates it.
THIRD_PARTY_DISCLOSURE_EL = (
    "Ο στόχος της έρευνας (email, username ή domain) στάλθηκε ως "
    "παράμετρος αιτήματος στην Hudson Rock Cavalier — τρίτο μέρος εκτός "
    "της εφαρμογής — για έλεγχο μεταδεδομένων infostealer. Η Hudson Rock "
    "βλέπει επίσης τη διεύθυνση IP του διακομιστή (ή του proxy) και το "
    "αναγνωριστικό της εφαρμογής· δεν στέλνονται στοιχεία υπόθεσης ή "
    "ερευνητή. Ισχύει και στο προφίλ «Μόνο χωρίς επαφή με τον στόχο» "
    "(παραλείπεται μόνο στο «Γρήγορο» ή αν ο διαχειριστής απενεργοποιήσει "
    "το module). Επανάληψη εντός 30 λεπτών μπορεί να χρησιμοποιήσει τοπική "
    "cache αντί για νέο αίτημα.")

SECTION_TITLE_EL = "🧅 Dark Web — αναφορές μόνο"
SECTION_TITLE_EN = "🧅 Dark Web — mentions only"

# Official Tor Project links, verified 2026-12-24 against the Tor
# Browser Manual / support pages. The app only links to them; it never
# connects through Tor and never opens an .onion service.
TOR_OFFICIAL_LINKS = [
    {"label_el": "Tor Project — επίσημη λήψη Tor Browser",
     "label_en": "Tor Project — official Tor Browser download",
     "url": "https://www.torproject.org/download"},
    {"label_el": "Tor Project — εγχειρίδιο/υποστήριξη Tor Browser",
     "label_en": "Tor Project — Tor Browser manual/support",
     "url": "https://support.torproject.org/tor-browser/"},
    {"label_el": "Tor Project — ασφάλεια Tor Browser",
     "label_en": "Tor Project — Tor Browser security",
     "url": "https://support.torproject.org/tor-browser/security/"},
]

MENTION_CAVEAT_EL = ("Αναφορά, όχι επιβεβαιωμένο εύρημα: χρειάζεται "
                     "διασταύρωση και νομική βάση.")
MENTION_CAVEAT_EN = ("A mention, not a confirmed finding: corroborate "
                     "it and document the legal basis.")

# ---------------------------------------------------------------- .onion v3
_ONION_LABEL_RE = re.compile(r"^[a-z2-7]{56}$")
_ONION_V2_RE = re.compile(r"^[a-z2-7]{16}$")


def onion_label(target: str) -> str | None:
    """Extract the label immediately before .onion, or None."""
    t = (target or "").strip().lower()
    if not t:
        return None
    host = t
    if "://" in t:
        host = urlparse(t).hostname or ""
    else:
        host = t.split("/")[0].split(":")[0].split("@")[-1]
    if not host.endswith(".onion"):
        return None
    label = host[:-len(".onion")].split(".")[-1]
    return label or None


# Dark web support reads mentions from clearnet indexes only; the app never
# connects to Tor.
def is_onion_target(target: str) -> bool:
    label = onion_label(target)
    return bool(label and (_ONION_LABEL_RE.match(label)
                           or _ONION_V2_RE.match(label)))


def validate_onion_v3(target: str) -> dict:
    """Offline Tor v3 validation: base32(pubkey|checksum|version).

    CHECKSUM = SHA3-256(".onion checksum" | PUBKEY | VERSION)[:2],
    VERSION = 0x03, total 35 bytes -> 56 base32 chars (Tor rend-spec).
    """
    label = onion_label(target) or ""
    out = {"label": label, "version": None, "valid": False,
           "legacy_v2": bool(_ONION_V2_RE.match(label)), "reason": ""}
    if out["legacy_v2"]:
        out["version"] = 2
        out["reason"] = "legacy_v2"
        return out
    if not _ONION_LABEL_RE.match(label):
        out["reason"] = "format"
        return out
    try:
        raw = base64.b32decode(label.upper())
    except Exception:
        out["reason"] = "base32"
        return out
    if len(raw) != 35:
        out["reason"] = "length"
        return out
    pubkey, checksum, version = raw[:32], raw[32:34], raw[34]
    out["version"] = version
    if version != 0x03:
        out["reason"] = "version"
        return out
    expected = hashlib.sha3_256(
        b".onion checksum" + pubkey + bytes([0x03])).digest()[:2]
    if not hmac.compare_digest(checksum, expected):
        out["reason"] = "checksum"
        return out
    out["valid"] = True
    out["reason"] = "ok"
    return out


def make_onion_v3(pubkey: bytes) -> str:
    """Build a valid v3 address from a 32-byte pubkey (tests/DEMO only)."""
    checksum = hashlib.sha3_256(
        b".onion checksum" + pubkey + bytes([0x03])).digest()[:2]
    return base64.b32encode(pubkey + checksum + b"\x03").decode().lower() \
        + ".onion"


# ------------------------------------------------------- Intelligence X
# Official IntelX product page (checked 2026-12-23): selector search only
# for email, domain (wildcards), URL, IP/CIDR (v4+v6), phone, Bitcoin,
# Ethereum, MAC, IPFS hash, credit card, SSN, IBAN and internal
# UUID/Storage ID/Simhash. Names, usernames, companies, plates, tax IDs
# and generic hashes are rejected ("search only supports selectors…"),
# so we validate/normalise first and never hand out a failing link.
_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)(\*\.)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z]{2,63}$")
_BTC_RE = re.compile(
    r"^(bc1[ac-hj-np-z02-9]{11,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$")
_ETH_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_MAC_RE = re.compile(r"^(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_IPFS_RE = re.compile(r"^(Qm[1-9A-HJ-NP-Za-km-z]{44}|bafy[a-z2-7]{50,})$")


def _valid_domain(host: str) -> str | None:
    host = (host or "").strip().lower().rstrip(".")
    if not host or host.endswith(".onion") or " " in host:
        return None
    try:
        host = host.encode("idna").decode()
    except Exception:
        return None
    return host if _DOMAIN_RE.match(host) else None


def _valid_iban(value: str) -> str | None:
    v = re.sub(r"\s+", "", value or "").upper()
    if not re.match(r"^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$", v):
        return None
    rearranged = v[4:] + v[:4]
    digits = "".join(str(int(c, 36)) for c in rearranged)
    return v if int(digits) % 97 == 1 else None


def intelx_selector(target: str, type_: str = "") -> str | None:
    """Normalised IntelX strong selector, or None if IntelX would reject
    it. Recognition is by value shape, so a MAC/UUID/IPFS/IBAN typed as
    username/hash still works; a name/company/plate never does."""
    t = (target or "").strip()
    if not t or len(t) > 512:
        return None
    if _EMAIL_RE.match(t):
        return t.lower()
    if _ETH_RE.match(t) or _BTC_RE.match(t) or _MAC_RE.match(t) \
            or _UUID_RE.match(t) or _IPFS_RE.match(t):
        return t
    iban = _valid_iban(t)
    if iban:
        return iban
    # IP / CIDR (v4+v6)
    try:
        return str(ipaddress.ip_address(t))
    except ValueError:
        pass
    if "/" in t and "://" not in t:
        try:
            return str(ipaddress.ip_network(t, strict=False))
        except ValueError:
            pass
    # URL: http(s), real host, never .onion
    if type_ != "domain" and re.match(r"^https?://", t, re.I) and " " not in t:
        host = urlparse(t).hostname or ""
        if _valid_domain(host) or _is_ip(host):
            return t
        return None
    # Domain: strip scheme/path/port if the investigator pasted one
    if type_ == "domain" or (" " not in t and "." in t
                             and type_ not in ("person", "company",
                                               "username", "plate",
                                               "vin", "taxid", "onion")):
        host = t
        if "://" in host:
            host = urlparse(host).hostname or ""
        host = host.split("/")[0].split(":")[0].split("@")[-1]
        domain = _valid_domain(host)
        if domain:
            return domain
    # Phone: international form only (Greek national -> +30)
    if type_ == "phone" or re.match(r"^\+[\d\s().-]+$", t):
        digits = re.sub(r"\D", "", t)
        if t.startswith("00"):
            digits = digits[2:]
            t = "+" + digits
        if not t.startswith("+") and re.match(r"^(69\d{8}|2\d{9})$", digits):
            digits = "30" + digits
            t = "+" + digits
        if t.startswith("+") and 7 <= len(digits) <= 15 \
                and not digits.startswith("0"):
            return "+" + digits
    return None


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


INTELX_GUIDANCE_EL = (
    "Το Intelligence X δέχεται μόνο συγκεκριμένους selectors: email, "
    "domain, URL, IP/CIDR, τηλέφωνο διεθνής μορφής (+…), Bitcoin/"
    "Ethereum, MAC, IPFS hash, IBAN. Όνομα, username, εταιρεία, "
    "πινακίδα, ΑΦΜ και γενικό hash απορρίπτονται — γι' αυτό δεν δόθηκε "
    "σύνδεσμος που θα απέτυχε. Αναζήτησε email/domain/IP/τηλέφωνο που "
    "προκύπτει από τα ευρήματα της υπόθεσης.")
INTELX_GUIDANCE_EN = (
    "Intelligence X accepts only specific selectors: email, domain, "
    "URL, IP/CIDR, international phone (+…), Bitcoin/Ethereum, MAC, "
    "IPFS hash, IBAN. Names, usernames, companies, plates, tax IDs and "
    "generic hashes are rejected — so no failing link was given. Search "
    "an email/domain/IP/phone that emerges from the case findings.")


def intelx_suggestion(candidates) -> str | None:
    """First valid IntelX selector among finding entities, if any."""
    for cand in candidates or []:
        if isinstance(cand, dict):
            value, ctype = cand.get("value", ""), cand.get("type", "")
        else:
            value, ctype = str(cand), ""
        selector = intelx_selector(value, ctype)
        if selector:
            return selector
    return None


def _unaccented(value: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFKD", value)
                   if not unicodedata.combining(c))


def name_variants(target: str) -> list[str]:
    """The same spellings must be recognised by protected exports."""
    plain = _unaccented(target)
    words = plain.split()
    return [plain, " ".join(reversed(words))] if len(words) >= 2 else [plain]


def ready_queries(target: str, type_: str = "") -> list[str]:
    """Ready exact-mention queries for manual clearnet indexes.

    These are only strings for the investigator to use/click. Nothing is
    sent anywhere by building them, and no .onion service is contacted.
    """
    t = (target or "").strip()
    if not t:
        return []
    values = [t]
    if type_ == "phone":
        digits = re.sub(r"\D", "", t)
        if digits.startswith("0030"):
            digits = digits[2:]
        national = digits[2:] if digits.startswith("30") and len(digits) == 12 else digits
        values += ["+" + digits if digits else "", "00" + digits,
                   national,
                   national[:3] + " " + national[3:6] + " " + national[6:]
                   if len(national) == 10 else ""]
    elif type_ == "email" and "@" in t:
        local, domain = t.rsplit("@", 1)
        values += [local, domain]
    elif type_ in ("person", "company"):
        values.extend(name_variants(t))
    elif type_ == "username":
        values.append(t.lstrip("@"))
    elif type_ == "onion":
        label = onion_label(t)
        if label:
            values = [label + ".onion"]
    out = []
    for value in values:
        value = " ".join(str(value or "").split()).strip()
        if value and value not in out:
            out.append(value)
    return [f'"{value}"' for value in out[:6]]


def mention_timeline(parsed: dict | None, checked_at: str,
                     lang: str = "el") -> list[dict]:
    """Metadata-only timeline rows: date/source/confidence/caveat."""
    en = lang == "en"
    caveat = MENTION_CAVEAT_EN if en else MENTION_CAVEAT_EL
    rows = []
    parsed = parsed or {}
    for date in sorted(set(parsed.get("dates") or [])):
        rows.append({
            "date": date, "source": "Hudson Rock Cavalier",
            "label": ("Infostealer-log mention date" if en else
                      "Ημερομηνία αναφοράς infostealer log"),
            "confidence": "possible", "caveat": caveat})
    for stealer in parsed.get("stealers") or []:
        if stealer.get("date"):
            bits = [stealer.get("family"), stealer.get("os")]
            rows.append({
                "date": stealer["date"], "source": "Hudson Rock Cavalier",
                "label": " · ".join(x for x in bits if x) or
                         ("Infostealer mention" if en else
                          "Αναφορά infostealer"),
                "confidence": "possible", "caveat": caveat})
    # Manual sources have no result until the investigator clicks; record
    # that honestly as an unknown check, never as a finding.
    rows.append({
        "date": (checked_at or "")[:10],
        "source": "Ahmia / Intelligence X / ransomware.live",
        "label": ("Manual mention checks prepared; no result collected "
                  "by the app" if en else
                  "Χειροκίνητοι έλεγχοι αναφορών έτοιμοι· η εφαρμογή "
                  "δεν συνέλεξε αποτέλεσμα"),
        "confidence": "unknown", "caveat": caveat})
    seen, unique = set(), []
    for row in sorted(rows, key=lambda r: (r["date"], r["source"],
                                           r["label"])):
        key = (row["date"], row["source"], row["label"])
        if key not in seen:
            seen.add(key); unique.append(row)
    return unique[-12:]


# ------------------------------------------------------------- manual links
def manual_links(target: str, type_: str, lang: str = "el",
                 candidates=None) -> list[dict]:
    """Manual clearnet links only. Query leaves to a third party when the
    investigator clicks — the section warning says so."""
    q = quote((target or "").strip())
    en = lang == "en"
    links = [{
        "label": ("Ahmia — manual mention search (public index, no API)"
                  if en else
                  "Ahmia — χειροκίνητη αναζήτηση αναφορών (δημόσιο "
                  "ευρετήριο, χωρίς API)"),
        "url": f"https://ahmia.fi/search/?q={q}",
        "source": "Ahmia", "confidence": "unknown",
        "caveat": MENTION_CAVEAT_EN if en else MENTION_CAVEAT_EL,
    }]
    # IntelX accepts strong selectors only — validated/normalised first,
    # never a link IntelX would reject. Unsupported target: guidance is
    # added by the caller; here we only offer a suggested selector link
    # taken from the findings, when one exists.
    selector = intelx_selector(target, type_)
    suggested = None if selector else intelx_suggestion(candidates)
    if selector or suggested:
        value = selector or suggested
        links.append({
            "label": (("Intelligence X — manual selector search "
                       "(free tier limited; no API integration)")
                      if selector else
                      (f"Intelligence X — suggested selector from "
                       f"findings: {value}"))
                     if en else
                     (("Intelligence X — χειροκίνητη αναζήτηση selector "
                       "(δωρεάν όρια· χωρίς API integration)")
                      if selector else
                      (f"Intelligence X — προτεινόμενος selector από "
                       f"ευρήματα: {value}")),
            "url": f"https://intelx.io/?s={quote(value)}",
            "source": "Intelligence X", "confidence": "unknown",
            "caveat": MENTION_CAVEAT_EN if en else MENTION_CAVEAT_EL,
        })
    if type_ in ("company", "domain", "person"):
        links.append({
            "label": ("Ransomware.live — manual victim-claim search "
                      "(unverified attacker claims; Source: "
                      "Ransomware.live)" if en else
                      "Ransomware.live — χειροκίνητη αναζήτηση ισχυρισμών "
                      "θυμάτων (ανεπιβεβαίωτοι ισχυρισμοί· Source: "
                      "Ransomware.live)"),
            "url": f"https://www.ransomware.live/#/search?q={q}",
            "source": "Ransomware.live", "confidence": "unknown",
            "caveat": MENTION_CAVEAT_EN if en else MENTION_CAVEAT_EL,
        })
    return links


# ------------------------------------------------------- Hudson Rock parser
# Whitelist only. Anything credential-shaped is dropped by construction:
# we never copy unknown keys, and string values are length-capped and
# screened for e-mail/password-like content.
_FORBIDDEN_KEYS = ("password", "passwd", "credential", "cookie", "token",
                   "secret", "computer_name", "malware_path", "ip",
                   "username", "email", "login", "antiviruses")
_EMAILISH = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


# Only short, known-safe values are copied from the provider; anything that
# looks like an e-mail is dropped.
def _clean(value, limit=80) -> str:
    text = str(value or "").strip()[:limit]
    if _EMAILISH.search(text):
        return ""
    return text


def _count(value) -> int | None:
    try:
        return max(0, int(value))
    except Exception:
        return None


def parse_hudsonrock(data, type_: str) -> dict:
    """Whitelist-parse a Cavalier community response into metadata only.

    Returns {total, employees, users, third_parties, families[],
    dates[], urls[] (domain only, host part), stealers: [{date, family,
    os, total_user_services, total_corporate_services}]}.
    """
    out = {"total": None, "employees": None, "users": None,
           "third_parties": None, "families": [], "dates": [],
           "urls": [], "stealers": []}
    if not isinstance(data, dict):
        return out
    out["total"] = _count(data.get("total", data.get("totalStealers")))
    out["employees"] = _count(data.get("employees"))
    out["users"] = _count(data.get("users"))
    out["third_parties"] = _count(data.get("third_parties"))
    inner = data.get("data") if isinstance(data.get("data"), dict) else {}
    families = inner.get("stealer_families") or data.get("stealer_families") \
        or []
    if isinstance(families, list):
        for fam in families[:10]:
            if isinstance(fam, dict):
                name = _clean(fam.get("name") or fam.get("family")
                              or fam.get("stealer_family"), 40)
                occ = _count(fam.get("occurrence") or fam.get("count"))
                if name:
                    out["families"].append(
                        f"{name} ({occ})" if occ is not None else name)
            elif isinstance(fam, str) and _clean(fam, 40):
                out["families"].append(_clean(fam, 40))
    dates = inner.get("dates_compromised") or data.get("dates_compromised") \
        or []
    if isinstance(dates, list):
        for d in dates[:10]:
            if isinstance(d, dict):
                d = d.get("date") or d.get("date_compromised") or ""
            text = _clean(d, 32)
            if re.match(r"^\d{4}-\d{2}-\d{2}", text):
                out["dates"].append(text[:10])
    if type_ == "domain":
        for key in ("employees_urls", "clients_urls"):
            rows = inner.get(key) or []
            if not isinstance(rows, list):
                continue
            for row in rows[:10]:
                if not isinstance(row, dict):
                    continue
                url = _clean(row.get("url"), 200)
                host = urlparse(url if "://" in url else f"https://{url}") \
                    .hostname or ""
                # Host only: paths may carry tokens/identifiers.
                if host and "*" not in host and host not in out["urls"]:
                    out["urls"].append(host)
    stealers = data.get("stealers") or inner.get("stealers") or []
    if isinstance(stealers, list):
        for s in stealers[:10]:
            if not isinstance(s, dict):
                continue
            date = _clean(s.get("date_compromised"), 32)
            out["stealers"].append({
                "date": date[:10] if re.match(r"^\d{4}-\d{2}-\d{2}", date)
                        else "",
                "family": _clean(s.get("stealer_family"), 40),
                "os": _clean(s.get("operating_system"), 60),
                "total_user_services": _count(s.get("total_user_services")),
                "total_corporate_services": _count(
                    s.get("total_corporate_services")),
            })
        if out["total"] is None and stealers:
            out["total"] = len(stealers)
    return out


# ------------------------------------------------------------- rate / cache
_CACHE: dict[tuple, tuple[float, dict]] = {}
_CACHE_TTL = 1800.0          # 30 min, like fair-use guidance elsewhere
_MIN_INTERVAL = 1.0          # our own cap: 1 req/s (provider: 50/10 s)
_last_call = 0.0


async def hudsonrock_lookup(client: httpx.AsyncClient, target: str,
                            type_: str) -> dict:
    """One community-endpoint call. Raises on transport/HTTP failure so
    the caller can report 'unknown' honestly."""
    global _last_call
    endpoint = {"email": "search-by-email", "username": "search-by-username",
                "domain": "search-by-domain"}[type_]
    param = {"email": "email", "username": "username",
             "domain": "domain"}[type_]
    key = (endpoint, target.strip().lower())
    now = time.monotonic()
    hit = _CACHE.get(key)
    if hit and now - hit[0] < _CACHE_TTL:
        return hit[1]
    wait = _MIN_INTERVAL - (now - _last_call)
    if wait > 0:
        import asyncio
        await asyncio.sleep(wait)
    _last_call = time.monotonic()
    from . import capture
    url = ("https://cavalier.hudsonrock.com/api/json/v2/osint-tools/"
           + endpoint)
    r = await capture.safe_get(client, url, headers=UA,
                               params={param: target.strip()},
                               max_bytes=MAX_JSON_BYTES,
                               proxy_resolves=bool(proxy_from_env()))
    r.raise_for_status()
    parsed = parse_hudsonrock(r.json(), type_)
    _CACHE[key] = (time.monotonic(), parsed)
    return parsed


# Every mention carries its source, confidence and a caveat.
def _with_mention_meta(items: list[dict], lang: str) -> list[dict]:
    caveat = MENTION_CAVEAT_EN if lang == "en" else MENTION_CAVEAT_EL
    for item in items:
        item.setdefault("source", "Hudson Rock Cavalier")
        item.setdefault("confidence", item.get("status", "unknown"))
        item.setdefault("caveat", caveat)
    return items


def hudsonrock_items(parsed: dict, lang: str = "el") -> list[dict]:
    """Render parsed metadata as section items (EL source strings; the
    i18n layer translates chrome for EN)."""
    items = []
    total = parsed.get("total")
    if total is None and not parsed.get("stealers"):
        items.append({"label": "Hudson Rock Cavalier (infostealer logs)",
                      "value": "Άγνωστο — η πηγή δεν έδωσε μετρήσιμο "
                               "αποτέλεσμα (όχι «δεν βρέθηκε»).",
                      "status": "unknown"})
        return _with_mention_meta(items, lang)
    if total == 0 and not parsed.get("stealers"):
        items.append({"label": "Hudson Rock Cavalier (infostealer logs)",
                      "value": "Καμία αναφορά στο ευρετήριο infostealer "
                               "logs κατά τον έλεγχο (δεν αποδεικνύει "
                               "απουσία έκθεσης).",
                      "status": "not-found"})
        return _with_mention_meta(items, lang)
    bits = []
    if total is not None:
        bits.append(f"αναφορές: {total}")
    for label, key in (("εργαζόμενοι", "employees"), ("χρήστες", "users"),
                       ("τρίτοι", "third_parties")):
        if parsed.get(key) is not None:
            bits.append(f"{label}: {parsed[key]}")
    items.append({"label": "Hudson Rock Cavalier (infostealer logs)",
                  "value": "Πιθανή αναφορά σε infostealer logs — "
                           + ", ".join(bits)
                           + ". Μεταδεδομένα μόνο· κανένα credential "
                             "δεν ανακτήθηκε/αποθηκεύτηκε.",
                  "status": "possible"})
    if parsed.get("families"):
        items.append({"label": "Οικογένειες stealer (Hudson Rock)",
                      "value": ", ".join(parsed["families"]),
                      "status": "possible"})
    if parsed.get("dates"):
        items.append({"label": "Ημερομηνίες παραβίασης (Hudson Rock)",
                      "value": ", ".join(sorted(set(parsed["dates"]))[-10:]),
                      "status": "possible"})
    for s in parsed.get("stealers", [])[:5]:
        parts = [p for p in (s.get("date"), s.get("family"), s.get("os"))
                 if p]
        if s.get("total_corporate_services") is not None:
            parts.append("εταιρικές υπηρεσίες: "
                         f"{s['total_corporate_services']}")
        if s.get("total_user_services") is not None:
            parts.append(f"προσωπικές υπηρεσίες: {s['total_user_services']}")
        if parts:
            items.append({"label": "Infostealer αναφορά (Hudson Rock)",
                          "value": " · ".join(parts), "status": "possible"})
    if parsed.get("urls"):
        items.append({"label": "Hosts σύνδεσης από logs (Hudson Rock)",
                      "value": ", ".join(parsed["urls"][:10]),
                      "status": "possible"})
    return _with_mention_meta(items, lang)
