"""OSINT lookups against public sources only.

Every lookup returns a uniform structure:
    {target, type, summary, sections[{title, items[], links[]}],
     caveats[], sources[], entities[{type, value}]}
Items: {label, value, status?, url?}. Links: {label, url}.

Safety: we never fetch arbitrary user-supplied URLs in a lookup (that is what
the SSRF-protected capture feature is for). All outbound requests go to fixed
public services (platform profile patterns, RDAP, crt.sh, ipwho.is, Gravatar,
DNS-over-HTTPS, Wayback Machine, urlscan.io search, Shodan InternetDB,
RIPEstat, mempool.space/Blockstream, Blockscout, GitHub API) with validated
inputs, timeouts and size caps. No owner identification is claimed for
phone/email/IBAN/wallet; no breach/password data is shown (the optional HIBP
integration shows breach names/dates only).

Offline honesty: when a source does not answer, the result says so
("άγνωστο — η πηγή δεν απάντησε") with a caveat. A source failure is never
reported as "not found".
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import os
import re
from urllib.parse import quote, urlparse

import httpx
import phonenumbers
from phonenumbers import PhoneNumberType, geocoder, timezone as pn_timezone

from . import deep, i18n, keyed_sources, modules, plate as plate_mod, registry, social
from .paths import VERSION, http_client_kwargs

try:
    import dns.asyncresolver
    import dns.exception
    import dns.resolver
except Exception:  # pragma: no cover
    dns = None

UA = {"User-Agent": f"OSINT-Investigator/{VERSION} (public-source research tool)"}
TIMEOUT = httpx.Timeout(10.0, connect=5.0)
TYPES = ("username", "email", "domain", "ip", "phone", "url", "wallet", "iban",
         "taxid", "company", "hash", "plate", "vin", "person")
MAX_JSON_BYTES = 1024 * 1024

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$")
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9._\-]{2,64}$")
ETH_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
BTC_BECH32_RE = re.compile(r"^bc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{11,71}$", re.IGNORECASE)
BTC_LEGACY_RE = re.compile(r"^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$")


class _ModuleSkipped(Exception):
    pass


class LookupError_(ValueError):
    """User-facing validation error (HTTP 400)."""


# ------------------------------------------------------- wallet validation
_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _base58check_valid(address: str) -> bool:
    """Legacy/P2SH BTC address: 25-byte payload, double-SHA256 checksum."""
    try:
        n = 0
        for ch in address:
            n = n * 58 + _B58_ALPHABET.index(ch)
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
        pad = len(address) - len(address.lstrip("1"))
        raw = b"\x00" * pad + raw
    except Exception:
        return False
    if len(raw) != 25 or raw[0] not in (0x00, 0x05):
        return False
    payload, checksum = raw[:21], raw[21:]
    digest = hashlib.sha256(hashlib.sha256(payload).digest()).digest()
    return digest[:4] == checksum


def _bech32_polymod(values) -> int:
    generators = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1ffffff) << 5) ^ value
        for i in range(5):
            if (top >> i) & 1:
                chk ^= generators[i]
    return chk


def _bech32_valid(address: str) -> bool:
    """SegWit/Taproot BTC address (BIP-173 bech32 / BIP-350 bech32m)."""
    addr = address.lower()
    if not addr.startswith("bc1") or len(addr) < 14 or len(addr) > 74:
        return False
    data_part = addr[3:]
    if any(c not in _BECH32_CHARSET for c in data_part):
        return False
    hrp_expand = [ord(c) >> 5 for c in "bc"] + [0] + [ord(c) & 31 for c in "bc"]
    values = [_BECH32_CHARSET.index(c) for c in data_part]
    # First data value is the witness version: 0 -> bech32 (const 1),
    # 1 (taproot) -> bech32m (const 0x2bc830a3).
    polymod = _bech32_polymod(hrp_expand + values)
    if values and values[0] == 0:
        return polymod == 1
    if values and values[0] == 1:
        return polymod == 0x2bc830a3
    return False


def classify_wallet(target: str) -> str | None:
    """'btc' / 'eth' if the target is a checksum-valid wallet address."""
    t = target.strip()
    if ETH_RE.match(t):
        return "eth"
    if BTC_BECH32_RE.match(t) and _bech32_valid(t):
        return "btc"
    if BTC_LEGACY_RE.match(t) and _base58check_valid(t):
        return "btc"
    return None


# --------------------------------------------------------- IBAN validation
# IBAN total lengths for common countries (ISO 13616 registry subset).
IBAN_LENGTHS = {
    "GR": 27, "CY": 28, "DE": 22, "GB": 22, "FR": 27, "IT": 27, "ES": 24,
    "NL": 18, "BE": 16, "CH": 21, "AT": 20, "IE": 22, "PT": 25, "LU": 20,
    "MT": 31, "AL": 28, "BG": 22, "RO": 24, "HR": 21, "TR": 26, "PL": 28,
    "CZ": 24, "SK": 24, "HU": 28, "DK": 18, "SE": 24, "NO": 15, "FI": 18,
}
# Greek institution codes (positions 5-7 of a GR IBAN) for well-known banks.
GR_BANK_CODES = {
    "010": "Τράπεζα της Ελλάδος",
    "011": "Εθνική Τράπεζα της Ελλάδος",
    "014": "Alpha Bank",
    "016": "CrediaBank (πρώην Attica Bank)",
    "017": "Τράπεζα Πειραιώς",
    "026": "Eurobank",
    "034": "Optima Bank",
}
COUNTRY_EL = {
    "GR": "Ελλάδα", "CY": "Κύπρος", "DE": "Γερμανία", "GB": "Ηνωμένο Βασίλειο",
    "FR": "Γαλλία", "IT": "Ιταλία", "ES": "Ισπανία", "NL": "Ολλανδία",
    "BE": "Βέλγιο", "CH": "Ελβετία", "AT": "Αυστρία", "IE": "Ιρλανδία",
    "PT": "Πορτογαλία", "LU": "Λουξεμβούργο", "MT": "Μάλτα", "AL": "Αλβανία",
    "BG": "Βουλγαρία", "RO": "Ρουμανία", "HR": "Κροατία", "TR": "Τουρκία",
    "PL": "Πολωνία", "CZ": "Τσεχία", "SK": "Σλοβακία", "HU": "Ουγγαρία",
    "DK": "Δανία", "SE": "Σουηδία", "NO": "Νορβηγία", "FI": "Φινλανδία",
}


def normalize_iban(target: str) -> str:
    return re.sub(r"[\s\-]", "", target or "").upper()


def iban_mod97_valid(iban: str) -> bool:
    """ISO 13616 mod-97 check (rearranged IBAN mod 97 == 1)."""
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", iban or ""):
        return False
    rearranged = iban[4:] + iban[:4]
    remainder = 0
    for ch in rearranged:
        digits = ch if ch.isdigit() else str(ord(ch) - 55)  # A=10 … Z=35
        for d in digits:
            remainder = (remainder * 10 + int(d)) % 97
    return remainder == 1


def is_valid_iban(target: str) -> bool:
    iban = normalize_iban(target)
    expected = IBAN_LENGTHS.get(iban[:2])
    if expected is not None and len(iban) != expected:
        return False
    return iban_mod97_valid(iban)


def format_iban(iban: str) -> str:
    return " ".join(iban[i:i + 4] for i in range(0, len(iban), 4))


def detect_type(target: str) -> str:
    t = target.strip()
    if re.match(r"^https?://", t, re.IGNORECASE) and urlparse(t).hostname:
        return "url"
    if EMAIL_RE.match(t):
        return "email"
    try:
        ipaddress.ip_address(t)
        return "ip"
    except ValueError:
        pass
    if classify_wallet(t):
        return "wallet"
    if is_valid_iban(t):
        return "iban"
    if registry.classify_hash(t):
        return "hash"
    if registry.detect_taxid(t):
        return "taxid"
    if plate_mod.VIN_RE.match(re.sub(r"[\s\-]", "", t).upper()):
        return "vin"
    if plate_mod.is_plate_target(t):
        return "plate"
    digits = re.sub(r"\D", "", t)
    if re.fullmatch(r"\+?[\d\s().\-/]+", t) and 7 <= len(digits) <= 15 and (
        t.startswith("+") or (len(digits) == 10 and digits[0] in "62") or digits.startswith("30")
    ):
        return "phone"
    # Bare host/path (example.com/some/page) is a URL, not a domain.
    if "/" in t and DOMAIN_RE.match(t.split("/")[0]):
        return "url"
    if DOMAIN_RE.match(t):
        return "domain"
    if "|" in t or len(t.split()) >= 2:
        return "company" if social.looks_like_company(t) else "person"
    return "username"


def _links_search(query: str) -> list[dict]:
    q = quote(query)
    return [
        {"label": "Google", "url": f"https://www.google.com/search?q={q}"},
        {"label": "Bing", "url": f"https://www.bing.com/search?q={q}"},
        {"label": "DuckDuckGo", "url": f"https://duckduckgo.com/?q={q}"},
    ]


def _greek_links(query: str) -> list[dict]:
    q = quote(query)
    return [
        {"label": "ΓΕΜΗ — Δημοσιότητα εταιρειών", "url": f"https://publicity.businessportal.gr/?q={q}"},
        {"label": "Διαύγεια — αναζήτηση", "url": f"https://diavgeia.gov.gr/search?query={q}"},
        {"label": "11888 — κατάλογος", "url": f"https://www.11888.gr/search/?query={q}"},
    ]


async def _get_json(client: httpx.AsyncClient, url: str, **kw):
    from . import capture
    r = await capture.safe_get(client, url, headers=kw.get("headers"),
                               params=kw.get("params"),
                               max_bytes=MAX_JSON_BYTES)
    r.raise_for_status()
    return r.json()


def _source_failed_caveat(source: str) -> str:
    return (f"Η πηγή «{source}» δεν απάντησε (δίκτυο/timeout/σφάλμα υπηρεσίας) — "
            "το αντίστοιχο αποτέλεσμα είναι άγνωστο, όχι «δεν βρέθηκε». "
            "Οι έρευνες απαιτούν σύνδεση στο διαδίκτυο.")


async def _run_keyed(module_id: str, provider_name: str, factory):
    """Run a keyed source, or surface an honest requires-key item."""
    if modules.allowed(module_id):
        return await factory()
    if modules.current().skipped.get(module_id) == "requires_key":
        return [keyed_sources.requires_key_item(provider_name)]
    return []


async def _run_paid_optional(module_id: str, provider: str, factory):
    """Paid-optional source (HIBP/SecurityTrails): runs ONLY if the admin
    voluntarily configured a key; never prompts for one (v2.16.1)."""
    if not modules.api_key(provider):
        return []
    if modules.allowed(module_id):
        return await factory()
    return []


def _fmt_ts14(ts: str) -> str:
    """Wayback CDX timestamp YYYYMMDDHHMMSS -> readable UTC."""
    ts = re.sub(r"\D", "", ts or "")
    if len(ts) >= 8:
        return f"{ts[0:4]}-{ts[4:6]}-{ts[6:8]}" + (
            f" {ts[8:10]}:{ts[10:12]}:{ts[12:14]} UTC" if len(ts) >= 14 else "")
    return ts or "—"


def parse_wayback_cdx(rows) -> dict:
    """CDX JSON rows [[timestamp, original, statuscode], ...] -> summary."""
    data = [r for r in (rows or []) if isinstance(r, (list, tuple)) and len(r) >= 1
            and str(r[0]).isdigit()]
    if not data:
        return {"count": 0, "first": "", "last": ""}
    stamps = sorted(str(r[0]) for r in data)
    return {"count": len(data), "first": stamps[0], "last": stamps[-1]}


def parse_urlscan(data: dict) -> dict:
    """urlscan.io public search response -> small honest summary."""
    results = (data or {}).get("results") or []
    first = results[0] if results else {}
    task = first.get("task") or {}
    page = first.get("page") or {}
    return {
        "total": (data or {}).get("total"),
        "latest_time": task.get("time", ""),
        "latest_url": page.get("url") or task.get("url", ""),
        "latest_ip": page.get("ip", ""),
        "latest_title": page.get("title", ""),
        "latest_uuid": task.get("uuid", ""),
    }


async def _wayback_items(client: httpx.AsyncClient, target_url: str,
                         caveats: list[str]) -> list[dict]:
    """Wayback availability + CDX first/last/count (capped count)."""
    if not modules.allowed("wayback"):
        return []
    items = []
    try:
        data = await _get_json(
            client, "https://archive.org/wayback/available",
            params={"url": target_url})
        closest = ((data or {}).get("archived_snapshots") or {}).get("closest") or {}
        if closest.get("available"):
            items.append({
                "label": "Wayback — πλησιέστερη καταγραφή",
                "value": f"{_fmt_ts14(str(closest.get('timestamp', '')))} · HTTP {closest.get('status', '?')}",
                "url": closest.get("url", ""),
            })
        else:
            items.append({"label": "Wayback — πλησιέστερη καταγραφή",
                          "value": "Δεν βρέθηκε καταγραφή στο Wayback Machine"})
    except Exception:
        items.append({"label": "Wayback Machine",
                      "value": "Άγνωστο — η πηγή δεν απάντησε"})
        caveats.append(_source_failed_caveat("Wayback Machine (availability)"))
    try:
        rows = await _get_json(
            client, "https://web.archive.org/cdx/search/cdx",
            params={"url": target_url, "output": "json",
                    "fl": "timestamp,original,statuscode", "limit": "1001"})
        summary = parse_wayback_cdx(rows)
        if summary["count"]:
            count_text = ("≥1001 (όριο ελέγχου)" if summary["count"] > 1000
                          else str(summary["count"]))
            last = summary["last"]
            if summary["count"] > 1000:
                # First page was capped; ask CDX for the very last capture.
                try:
                    last_rows = await _get_json(
                        client, "https://web.archive.org/cdx/search/cdx",
                        params={"url": target_url, "output": "json",
                                "fl": "timestamp,original,statuscode",
                                "limit": "-1"})
                    last_summary = parse_wayback_cdx(last_rows)
                    if last_summary["last"]:
                        last = last_summary["last"]
                except Exception:
                    pass
            items.append({"label": "Wayback — καταγραφές (CDX)",
                          "value": f"Πλήθος: {count_text} · πρώτη: {_fmt_ts14(summary['first'])}"
                                   f" · τελευταία: {_fmt_ts14(last)}"})
        else:
            items.append({"label": "Wayback — καταγραφές (CDX)",
                          "value": "Καμία καταγραφή"})
    except Exception:
        items.append({"label": "Wayback — καταγραφές (CDX)",
                      "value": "Άγνωστο — η πηγή δεν απάντησε"})
        caveats.append(_source_failed_caveat("Wayback Machine (CDX)"))
    return items


async def _urlscan_items(client: httpx.AsyncClient, query: str,
                         caveats: list[str]) -> list[dict]:
    """urlscan.io search summary; deeper with an API key when configured."""
    if not modules.allowed("urlscan"):
        return []
    key = modules.api_key("urlscan")
    headers = {"API-Key": key} if key else {}
    try:
        data = await _get_json(
            client, "https://urlscan.io/api/v1/search/",
            params={"q": query, "size": "10" if key else "3"},
            headers=headers)
    except Exception:
        caveats.append(_source_failed_caveat("urlscan.io"))
        return [{"label": "urlscan.io (δημόσια αναζήτηση)",
                 "value": "Άγνωστο — η πηγή δεν απάντησε"}]
    summary = parse_urlscan(data)
    if not summary["total"]:
        return [{"label": "urlscan.io (δημόσια αναζήτηση)",
                 "value": "Δεν βρέθηκαν δημόσιες σαρώσεις"}]
    value = f"{summary['total']} δημόσιες σαρώσεις"
    if summary["latest_time"]:
        value += f" · τελευταία: {summary['latest_time']}"
    if summary["latest_ip"]:
        value += f" · IP τότε: {summary['latest_ip']}"
    if summary["latest_title"]:
        value += f" · τίτλος: {summary['latest_title'][:80]}"
    item = {"label": "urlscan.io (δημόσια αναζήτηση)", "value": value}
    if summary["latest_uuid"]:
        item["url"] = f"https://urlscan.io/result/{summary['latest_uuid']}/"
    items = [item]
    if key:
        verdicts = []
        for res in (data.get("results") or [])[:10]:
            verdict = ((res.get("verdicts") or {}).get("overall") or {})
            if verdict.get("malicious"):
                verdicts.append("malicious")
            elif verdict.get("score") is not None:
                verdicts.append(f"score {verdict['score']}")
        items.append({"label": "urlscan.io — verdicts (με API key)",
                      "value": ", ".join(verdicts) or
                      "Κανένα malicious verdict στα πρόσφατα αποτελέσματα"})
        servers = sorted({((res.get("page") or {}).get("server") or "")
                          for res in (data.get("results") or [])} - {""})
        if servers:
            items.append({"label": "urlscan.io — servers (με API key)",
                          "value": ", ".join(servers[:6])})
    return items


# ---------------------------------------------------------------- DNS helpers
async def dns_records_status(domain: str, rtype: str) -> tuple[list[str], bool]:
    """(records, source_failed). NXDOMAIN/no-answer is a real empty result;
    a resolver/network failure is flagged so callers can say "unknown"
    instead of falsely reporting that no records exist."""
    if not modules.allowed("dns"):
        return [], True
    no_answer = ()
    if dns is not None:
        no_answer = (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer,
                     dns.resolver.NoNameservers)
        try:
            resolver = dns.asyncresolver.Resolver()
            resolver.lifetime = 6
            answer = await resolver.resolve(domain, rtype)
            out = []
            for rdata in answer:
                if rtype == "MX":
                    out.append(f"{rdata.preference} {str(rdata.exchange).rstrip('.')}")
                elif rtype == "TXT":
                    out.append("".join(s.decode(errors="ignore") for s in rdata.strings))
                else:
                    out.append(str(rdata).rstrip("."))
            return out, False
        except no_answer:
            return [], False
        except Exception:
            pass  # fall through to DNS-over-HTTPS
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT, headers=UA, **http_client_kwargs()) as client:
            data = await _get_json(
                client, "https://dns.google/resolve",
                params={"name": domain, "type": rtype},
                headers={"Accept": "application/dns-json"},
            )
        # Status 0 = NOERROR, 3 = NXDOMAIN: both are real answers.
        if data.get("Status") not in (0, 3):
            return [], True
        return [a["data"].strip('"') for a in data.get("Answer", [])], False
    except Exception:
        return [], True


async def dns_records(domain: str, rtype: str) -> list[str]:
    records, _failed = await dns_records_status(domain, rtype)
    return records


# ------------------------------------------------------------------- phone
GR_MOBILE_CARRIERS = {
    "690": "Nova (πρώην Wind)", "693": "Nova (πρώην Wind)", "699": "Nova (πρώην Q Telecom/Wind)",
    "694": "Vodafone Ελλάδος", "695": "Vodafone Ελλάδος",
    "697": "Cosmote / Telekom Greece", "698": "Cosmote / Telekom Greece",
}
GR_AREA_CODES = [
    ("210", "Αθήνα"), ("211", "Αθήνα"), ("212", "Αθήνα"), ("213", "Αθήνα"), ("214", "Αθήνα"),
    ("215", "Αθήνα"), ("216", "Αθήνα"), ("217", "Αθήνα"), ("218", "Αθήνα"),
    ("2310", "Θεσσαλονίκη"), ("2311", "Θεσσαλονίκη"), ("2312", "Θεσσαλονίκη"), ("2313", "Θεσσαλονίκη"),
    ("2314", "Θεσσαλονίκη"), ("2315", "Θεσσαλονίκη"), ("2316", "Θεσσαλονίκη"),
    ("2610", "Πάτρα"), ("2611", "Πάτρα"), ("2612", "Πάτρα"), ("2613", "Πάτρα"), ("2614", "Πάτρα"),
    ("2810", "Ηράκλειο Κρήτης"), ("2811", "Ηράκλειο Κρήτης"), ("2812", "Ηράκλειο Κρήτης"),
    ("2410", "Λάρισα"), ("2411", "Λάρισα"), ("2412", "Λάρισα"), ("24210", "Βόλος"),
    ("26510", "Ιωάννινα"), ("2510", "Καβάλα"), ("25210", "Δράμα"), ("25310", "Κομοτηνή"),
    ("25410", "Ξάνθη"), ("25510", "Αλεξανδρούπολη"), ("23210", "Σέρρες"), ("23310", "Βέροια"),
    ("23510", "Κατερίνη"), ("24610", "Κοζάνη"), ("24310", "Τρίκαλα"), ("24410", "Καρδίτσα"),
    ("22210", "Χαλκίδα"), ("22310", "Λαμία"), ("22610", "Λιβαδειά"), ("26210", "Πύργος"),
    ("26310", "Μεσολόγγι"), ("26410", "Αγρίνιο"), ("26610", "Κέρκυρα"), ("26710", "Αργοστόλι"),
    ("26950", "Ζάκυνθος"), ("2710", "Τρίπολη"), ("27210", "Καλαμάτα"), ("27310", "Σπάρτη"),
    ("27410", "Κόρινθος"), ("27510", "Άργος"), ("27520", "Ναύπλιο"), ("28210", "Χανιά"),
    ("28310", "Ρέθυμνο"), ("28410", "Άγιος Νικόλαος"), ("22410", "Ρόδος"), ("22420", "Κως"),
    ("22710", "Χίος"), ("22510", "Μυτιλήνη"), ("22730", "Σάμος"), ("22810", "Σύρος"),
    ("22910", "Μαρκόπουλο/Μεσόγεια"), ("22940", "Ραφήνα"), ("22950", "Μέγαρα"),
]
TYPE_EL = {
    PhoneNumberType.MOBILE: "Κινητό",
    PhoneNumberType.FIXED_LINE: "Σταθερό",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "Σταθερό ή κινητό",
    PhoneNumberType.TOLL_FREE: "Ατελής κλήση",
    PhoneNumberType.PREMIUM_RATE: "Υπηρεσία πρόσθετης χρέωσης",
    PhoneNumberType.VOIP: "VoIP",
    PhoneNumberType.UNKNOWN: "Άγνωστος τύπος",
}


async def lookup_phone(target: str) -> dict:
    modules.allowed("local_analysis")
    modules.allowed("search_links")
    modules.allowed("greek_registries")
    raw = target.strip()
    digits = re.sub(r"\D", "", raw)
    assumed_gr = False
    if not raw.startswith("+") and not raw.startswith("00"):
        if len(digits) == 10 and digits[0] in "62":
            raw = "+30" + digits
            assumed_gr = True
        elif len(digits) == 12 and digits.startswith("30"):
            raw = "+" + digits
            assumed_gr = True
    try:
        number = phonenumbers.parse(raw, None)
    except phonenumbers.NumberParseException:
        raise LookupError_("Δεν αναγνωρίστηκε έγκυρος τηλεφωνικός αριθμός. Δώσε τον με κωδικό χώρας, π.χ. +30 6971234567.")
    valid = phonenumbers.is_valid_number(number)
    possible = phonenumbers.is_possible_number(number)
    if not possible:
        raise LookupError_("Ο αριθμός δεν έχει έγκυρο μήκος/μορφή για τη χώρα του.")
    e164 = phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.E164)
    national = phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.NATIONAL)
    international = phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    region = phonenumbers.region_code_for_number(number) or "—"
    description = geocoder.description_for_number(number, "el") or geocoder.description_for_number(number, "en")
    tz = ", ".join(pn_timezone.time_zones_for_number(number))
    ntype = TYPE_EL.get(phonenumbers.number_type(number), "Άγνωστος τύπος")
    national_digits = str(number.national_number)

    items = [
        {"label": "E.164", "value": e164},
        {"label": "Εθνική μορφή", "value": national},
        {"label": "Διεθνής μορφή", "value": international},
        {"label": "Χώρα / περιοχή", "value": f"{description or region} ({region}, +{number.country_code})"},
        {"label": "Τύπος", "value": ntype},
        {"label": "Εγκυρότητα", "value": "Έγκυρος αριθμός" if valid else "Πιθανός αλλά όχι πλήρως έγκυρος για τη χώρα"},
    ]
    if tz:
        items.append({"label": "Ζώνη ώρας", "value": tz})
    if assumed_gr:
        items.append({"label": "Σημείωση", "value": "Υποτέθηκε ελληνικός αριθμός (+30) επειδή δόθηκε 10ψήφιος εθνικός αριθμός."})
    if region == "GR" and national_digits.startswith("69"):
        prefix = national_digits[:3]
        carrier = GR_MOBILE_CARRIERS.get(prefix)
        items.append({
            "label": "Αρχική εκχώρηση (ένδειξη από πρόθεμα)",
            "value": f"{carrier} — αρχική εκχώρηση προθέματος {prefix}" if carrier
                     else f"Πρόθεμα {prefix} — εκτός γνωστών ζωνών κινητής",
        })
    if region == "GR" and national_digits.startswith("2"):
        hit = next(((c, a) for c, a in GR_AREA_CODES if national_digits.startswith(c)), None)
        if hit:
            items.append({"label": "Περιοχή σταθερού", "value": f"{hit[1]} (κωδικός {hit[0]})"})

    variants = list(dict.fromkeys([f'"{e164}"', f'"{international}"', f'"{national}"', f'"{national_digits}"']))
    links = [
        {"label": "WhatsApp (άνοιγμα συνομιλίας)", "url": f"https://wa.me/{e164[1:]}"},
        {"label": "Telegram", "url": f"https://t.me/{e164}"},
        {"label": "Viber", "url": f"viber://chat?number={quote(e164)}"},
        {"label": "Signal", "url": "https://signal" + ".me/#p/" + e164},
        {"label": "Google — όλες οι μορφές", "url": f"https://www.google.com/search?q={quote(' OR '.join(variants))}"},
        {"label": "Bing — όλες οι μορφές", "url": f"https://www.bing.com/search?q={quote(' OR '.join(variants))}"},
        {"label": "DuckDuckGo", "url": f"https://duckduckgo.com/?q={quote(' OR '.join(variants))}"},
        {"label": "Truecaller (web)", "url": f"https://www.truecaller.com/search/{region.lower()}/{national_digits}"},
        {"label": "Sync.me (web)", "url": f"https://sync.me/search/?number={quote(e164)}"},
    ]
    if region == "GR":
        links += [
            {"label": "11888 — κατάλογος", "url": f"https://www.11888.gr/search/?query={quote(national_digits)}"},
            {"label": "Google — «ποιος με κάλεσε / spam»",
             "url": f"https://www.google.com/search?q={quote(chr(34)+national_digits+chr(34)+' ποιος κάλεσε OR spam OR απάτη')}"},
        ]
    sections = [
            {"title": "Ανάλυση αριθμού (βιβλιοθήκη phonenumbers)", "items": items, "links": []},
            {"title": "Δημόσιες αναζητήσεις & εφαρμογές", "items": [], "links": links},
        ]
    foritotita = None
    if region == "GR" and len(national_digits) == 10:
        foritotita = {"national": national_digits,
                      "url": "https://www.foritotita.gr/?page_id=362"}
        sections.insert(1, {
            "title": "Επόμενο βήμα — τρέχων πάροχος (foritotita.gr)",
            "items": [
                {"label": "Σύσταση ερευνητή",
                 "value": "Έλεγξε τον ακριβή τρέχοντα πάροχο στο foritotita.gr "
                          "(επίσημη εφαρμογή ΕΕΤΤ/ΕΒΔΑΦ): λόγω φορητότητας το "
                          "πρόθεμα δείχνει μόνο την αρχική εκχώρηση, όχι το "
                          "σημερινό δίκτυο. Η φόρμα προστατεύεται από CAPTCHA "
                          "και δεν καλείται αυτόματα — αντίγραψε τον 10ψήφιο "
                          "αριθμό, άνοιξε τον σύνδεσμο και κατάγραψε χειροκίνητα "
                          "το αποτέλεσμα παρακάτω."},
                {"label": "10ψήφιος αριθμός για αντιγραφή", "value": national_digits},
                {"label": "Τι επιστρέφει",
                 "value": "Πάροχο φορητότητας (τρέχων πάροχος στην ΕΒΔΑΦ), "
                          "πάροχο αρχικής εκχώρησης από την ΕΕΤΤ και αν ο "
                          "αριθμός βρίσκεται σε φορητότητα."},
                {"label": "Επιφυλάξεις",
                 "value": "Πάροχοι που συνδέονται έμμεσα μέσω τρίτου παρόχου "
                          "εμφανίζονται με τον τρίτο πάροχο. Η ΕΒΔΑΦ δεν έχει "
                          "στοιχεία συνδρομητή και ο αριθμός μπορεί να μην έχει "
                          "εκχωρηθεί σε συνδρομητή. Αναζήτηση μόνο για 10ψήφιους "
                          "αριθμούς, όχι σύντομους κωδικούς (1/54) ή σειρά 807."},
            ],
            "links": [{"label": "foritotita.gr — Αναζήτηση Αριθμού (ΕΕΤΤ/ΕΒΔΑΦ)",
                       "url": "https://www.foritotita.gr/?page_id=362"}],
        })
    return {
        "target": e164, "type": "phone",
        "foritotita": foritotita,
        "summary": f"{international} · {description or region} · {ntype}",
        "sections": sections,
        "caveats": [
            "Η ένδειξη παρόχου βασίζεται στην αρχική εκχώρηση του προθέματος. Λόγω φορητότητας, ο τρέχων πάροχος μπορεί να διαφέρει — για ελληνικούς αριθμούς έλεγξε το foritotita.gr και κατάγραψε χειροκίνητα το αποτέλεσμα.",
            "Δεν γίνεται ταυτοποίηση κατόχου. Οι σύνδεσμοι ανοίγουν δημόσιες αναζητήσεις/υπηρεσίες τρίτων.",
            "Το άνοιγμα WhatsApp/Telegram/Viber/Signal μπορεί να δείξει αν ο αριθμός είναι εγγεγραμμένος εκεί — η ύπαρξη λογαριασμού δεν επιβεβαιώνεται χωρίς άνοιγμα της εφαρμογής· χρησιμοποίησέ το υπεύθυνα και τεκμηριωμένα.",
            "Η ανάλυση αριθμού γίνεται τοπικά· οι σύνδεσμοι αναζήτησης απαιτούν διαδίκτυο.",
        ],
        "sources": ["phonenumbers (Google libphonenumber data)", "Δημόσιες μηχανές αναζήτησης (σύνδεσμοι)"],
        "entities": [{"type": "phone", "value": e164}],
    }


# ---------------------------------------------------------------- username
# Automatic checks: reliable=True only where a public API or verified
# status response distinguishes existing/nonexistent without sign-in or
# CAPTCHA (GitHub/GitLab/Dev.to/HN/Keybase/Codeberg/Tumblr/WordPress/
# Docker Hub verified live 2026-12-18; Patreon 200 vs 404 verified live
# 2026-12-18; Bluesky/Mastodon/Chess.com/Roblox via public APIs in
# social.py). reliable=False platforms answer 200/block bots for both
# cases, so a 200 is only "possible" and needs manual confirmation.
PLATFORMS = [
    ("GitHub", "https://github.com/{u}", True),
    ("GitLab", "https://gitlab.com/{u}", True),
    ("Codeberg", "https://codeberg.org/{u}", True),
    ("Dev.to", "https://dev.to/{u}", True),
    ("Hacker News", "https://news.ycombinator.com/user?id={u}", True),
    ("Keybase", "https://keybase.io/{u}", True),
    ("Mastodon (mastodon.social)", "https://mastodon.social/@{u}", True),
    ("Tumblr", "https://{u}.tumblr.com/", True),
    ("WordPress.com", "https://{u}.wordpress.com/", True),
    ("Docker Hub", "https://hub.docker.com/u/{u}", True),
    ("Patreon", "https://www.patreon.com/{u}", True),
    ("Chess.com", "https://www.chess.com/member/{u}", True),
    ("Bluesky", "https://bsky.app/profile/{u}.bsky.social", False),
    ("Reddit", "https://www.reddit.com/user/{u}", False),
    ("X (Twitter)", "https://x.com/{u}", False),
    ("Instagram", "https://www.instagram.com/{u}/", False),
    ("TikTok", "https://www.tiktok.com/@{u}", False),
    ("YouTube", "https://www.youtube.com/@{u}", False),
    ("Telegram", "https://t.me/{u}", False),
    ("Twitch", "https://www.twitch.tv/{u}", False),
    ("Pinterest", "https://www.pinterest.com/{u}/", False),
    ("Medium", "https://medium.com/@{u}", False),
    ("Steam", "https://steamcommunity.com/id/{u}", False),
    ("Spotify", "https://open.spotify.com/user/{u}", False),
    ("SoundCloud", "https://soundcloud.com/{u}", False),
    ("Flickr", "https://www.flickr.com/people/{u}/", False),
    ("Gravatar", "https://gravatar.com/{u}", False),
    ("About.me", "https://about.me/{u}", False),
]
# Manual-only: sign-in walls, CAPTCHA/bot distortion, numeric-ID-only
# profiles, or adult platforms where only existence of the link is shown
# with a neutral label. Verified/unreliable behaviour noted in README.
MANUAL_PROFILE_LINKS = [
    ("Facebook (χειροκίνητος έλεγχος)", "https://www.facebook.com/{u}"),
    ("LinkedIn (χειροκίνητος έλεγχος)", "https://www.linkedin.com/in/{u}/"),
    ("Snapchat (χειροκίνητος έλεγχος)", "https://www.snapchat.com/add/{u}"),
    ("Threads (χειροκίνητος έλεγχος)", "https://www.threads.net/@{u}"),
    ("VK (χειροκίνητος έλεγχος)", "https://vk.com/{u}"),
    ("OK.ru (χειροκίνητος έλεγχος)", "https://ok.ru/{u}"),
    ("Discord (χειροκίνητος έλεγχος)", "https://discord.com/users/{u}"),
    ("Roblox (χειροκίνητος έλεγχος)", "https://www.roblox.com/search/users?keyword={u}"),
    ("Strava (χειροκίνητος έλεγχος)", "https://www.strava.com/athletes/{u}"),
    ("Untappd (χειροκίνητος έλεγχος)", "https://untappd.com/user/{u}"),
    ("Linktree (χειροκίνητος έλεγχος)", "https://linktr.ee/{u}"),
    ("Beacons (χειροκίνητος έλεγχος)", "https://beacons.ai/{u}"),
    ("OnlyFans (χειροκίνητος έλεγχος)", "https://onlyfans.com/{u}"),
    ("Fansly (χειροκίνητος έλεγχος)", "https://fansly.com/{u}"),
    ("Bitbucket (χειροκίνητος έλεγχος)", "https://bitbucket.org/{u}/"),
    ("npm (χειροκίνητος έλεγχος)", "https://www.npmjs.com/~{u}"),
    ("PyPI (χειροκίνητος έλεγχος)", "https://pypi.org/user/{u}/"),
    ("Behance (χειροκίνητος έλεγχος)", "https://www.behance.net/{u}"),
]
STATUS_EL = {"found": "Βρέθηκε", "possible": "Πιθανό", "unknown": "Άγνωστο", "not-found": "Δεν βρέθηκε"}


async def _check_profile(client, name, url, reliable):
    try:
        from . import capture
        r = await capture.safe_get(client, url, max_bytes=512 * 1024)
        if name == "WordPress.com" and "/typo/" in str(r.url):
            # Nonexistent subdomain redirected to the typo page (HTTP 200).
            return {"label": name, "value": "Δεν βρέθηκε", "status": "not-found",
                    "url": url}
        if r.status_code == 200:
            status = "found" if reliable else "possible"
            note = "Βρέθηκε" if reliable else "Πιθανό (η πλατφόρμα απαντά 200 ακόμη και για ανύπαρκτα προφίλ ή μπλοκάρει bots)"
        elif r.status_code == 404:
            status, note = "not-found", "Δεν βρέθηκε"
        elif r.status_code in (401, 403, 429):
            status, note = "unknown", f"Άγνωστο (η πλατφόρμα μπλόκαρε τον έλεγχο: HTTP {r.status_code})"
        else:
            status, note = "unknown", f"Άγνωστο (HTTP {r.status_code})"
    except Exception:
        status, note = "unknown", "Άγνωστο (timeout/σφάλμα δικτύου)"
    return {"label": name, "value": note, "status": status, "url": url}


def parse_github_profile(data: dict) -> list[dict]:
    """Public GitHub API user object -> display items (verified fields)."""
    fields = [
        ("Όνομα (GitHub)", data.get("name")),
        ("Εταιρεία/οργανισμός (GitHub)", data.get("company")),
        ("Τοποθεσία (GitHub)", data.get("location")),
        ("Ιστότοπος (GitHub)", data.get("blog")),
        ("Δημόσια repositories", data.get("public_repos")),
        ("Ακόλουθοι / ακολουθεί",
         f"{data.get('followers')} / {data.get('following')}"
         if data.get("followers") is not None else None),
        ("Λογαριασμός από", (data.get("created_at") or "")[:10] or None),
        ("Τύπος λογαριασμού", data.get("type")),
    ]
    return [{"label": label, "value": str(value)}
            for label, value in fields if value not in (None, "")]


async def lookup_username(target: str) -> dict:
    username = target.strip().lstrip("@")
    if not USERNAME_RE.match(username):
        raise LookupError_("Μη έγκυρο username (γράμματα, αριθμοί, τελεία, παύλα, κάτω παύλα· 2–64 χαρακτήρες).")
    caveats = [
        "«Πιθανό» σημαίνει ότι η σελίδα απάντησε, αλλά η πλατφόρμα μπορεί να επιστρέφει το ίδιο και για ανύπαρκτα ονόματα — απαιτείται χειροκίνητη επαλήθευση.",
        "Ίδιο username σε πολλές πλατφόρμες δεν σημαίνει απαραίτητα ίδιο πρόσωπο.",
        "Facebook/LinkedIn/Snapchat/Threads/VK/OK.ru/Discord/Strava/Untappd/"
        "Linktree/Beacons/OnlyFans/Fansly και Bitbucket/npm/PyPI/Behance δεν "
        "ελέγχονται αυτόματα (απαιτούν σύνδεση, μπλοκάρουν/αλλοιώνουν τον "
        "αυτόματο έλεγχο ή θέλουν αριθμητικό ID) — δίνονται μόνο ως χειροκίνητοι σύνδεσμοι.",
    ]
    sources = []
    entities = [{"type": "username", "value": username}]
    github_items: list[dict] = []
    items: list[dict] = []
    if modules.allowed("username_probes"):
        async with httpx.AsyncClient(timeout=httpx.Timeout(modules.timeout_for("username_probes", 8.0), connect=5.0), headers=UA, **http_client_kwargs()) as client:
            items = await asyncio.gather(*[
                _check_profile(client, name, tpl.format(u=quote(username)), reliable)
                for name, tpl, reliable in PLATFORMS
            ])
        github = next((i for i in items if i["label"] == "GitHub"), None)
        if github and github["status"] == "found" and modules.allowed("profile_apis"):
            try:
                async with httpx.AsyncClient(timeout=TIMEOUT, headers=UA, **http_client_kwargs()) as client:
                    data = await _get_json(
                        client, f"https://api.github.com/users/{quote(username)}",
                        headers={"Accept": "application/vnd.github+json"})
                github_items = parse_github_profile(data)
                sources.append("GitHub API (δημόσια στοιχεία προφίλ)")
                blog = (data.get("blog") or "").strip()
                if blog:
                    host = urlparse(blog if "://" in blog else f"https://{blog}").hostname
                    if host and DOMAIN_RE.match(host):
                        entities.append({"type": "domain", "value": host.lower()})
            except Exception:
                caveats.append(_source_failed_caveat("GitHub API"))
    order = {"found": 0, "possible": 1, "unknown": 2, "not-found": 3}
    items = sorted(items, key=lambda i: order[i["status"]])
    if items and all(i["status"] == "unknown" for i in items):
        caveats.append(_source_failed_caveat("πλατφόρμες προφίλ (όλες)"))
    if items:
        sources.append(f"Δημόσιες σελίδες προφίλ {len(PLATFORMS)} πλατφορμών")
    hits = sum(1 for i in items if i["status"] in ("found", "possible"))
    links = _links_search(f'"{username}"') + [
        {"label": "Google — προφίλ (site:)", "url": f"https://www.google.com/search?q={quote(chr(34)+username+chr(34)+' (site:github.com OR site:reddit.com OR site:instagram.com OR site:x.com OR site:tiktok.com)')}"},
    ] + _greek_links(username)
    manual_links = [{"label": label, "url": tpl.format(u=quote(username))}
                    for label, tpl in MANUAL_PROFILE_LINKS]
    meta_items = await deep.username_metadata_items(username, caveats)
    social_items, bio_entities = await social.social_metadata_items(username, caveats)
    meta_items = meta_items + social_items
    for ent in bio_entities:
        if ent not in entities:
            entities.append(ent)
    if meta_items:
        sources.append("Δημόσια API προφίλ (GitLab/Keybase/Hacker News/Reddit/Bluesky/Mastodon/Chess.com/Roblox)")
    # Grouping: confirmed public profiles vs possible vs unknown/not-found.
    confirmed = [i for i in items if i["status"] == "found"]
    possible = [i for i in items if i["status"] == "possible"]
    rest = [i for i in items if i["status"] in ("unknown", "not-found")]
    sections = []
    if confirmed:
        sections.append({"title": f"Επιβεβαιωμένα δημόσια προφίλ ({len(confirmed)})",
                         "items": confirmed, "links": []})
    if possible:
        sections.append({"title": f"Πιθανά προφίλ — χειροκίνητη επιβεβαίωση ({len(possible)})",
                         "items": possible, "links": []})
    sections.append({"title": f"Άγνωστο / δεν βρέθηκε ({len(rest)})",
                     "items": rest, "links": []})
    if meta_items:
        sections.append({"title": "Δημόσια στοιχεία προφίλ (API)",
                         "items": meta_items, "links": []})
    variants = social.username_variants(username)
    if variants:
        sections.append({
            "title": "Παραλλαγές username (επόμενα βήματα)",
            "items": [{"label": "Υποψήφιες παραλλαγές",
                       "value": ", ".join(variants)}],
            "links": []})
        for variant in variants[:4]:
            entities.append({"type": "username", "value": variant})
    if github_items:
        sections.append({"title": "GitHub — δημόσια στοιχεία προφίλ (API)",
                         "items": github_items, "links": []})
    sections.append({"title": "Χειροκίνητοι έλεγχοι (δεν ελέγχονται αυτόματα)",
                     "items": [], "links": manual_links})
    sections.append({"title": "Αναζητήσεις στο web & ελληνικές πηγές", "items": [], "links": links})
    return {
        "target": username, "type": "username",
        "summary": (f"{hits} πιθανά/βρέθηκαν προφίλ σε {len(items)} πλατφόρμες"
                    if items else
                    "Έλεγχος πλατφορμών παραλείφθηκε (προφίλ/module) — χειροκίνητοι σύνδεσμοι"),
        "sections": sections,
        "caveats": caveats,
        "sources": sources,
        "entities": entities,
    }


# ------------------------------------------------------------------- email
FREE_PROVIDERS = {"gmail.com", "yahoo.com", "yahoo.gr", "hotmail.com", "outlook.com", "live.com",
                  "icloud.com", "me.com", "proton.me", "protonmail.com", "aol.com", "gmx.com",
                  "yandex.com", "mail.com", "zoho.com", "tutanota.com", "freemail.gr", "in.gr"}
DISPOSABLE = {"mailinator.com", "tempmail.com", "temp-mail.org", "guerrillamail.com",
              "10minutemail.com", "yopmail.com", "throwawaymail.com", "getnada.com",
              "sharklasers.com", "maildrop.cc", "dispostable.com", "fakeinbox.com",
              "trashmail.com", "mohmal.com", "emailondeck.com"}


def parse_gravatar_profile(data: dict) -> list[dict]:
    """Gravatar profile JSON -> display name / profile URL only.

    Kept for compatibility; lookup_email uses
    social.parse_gravatar_social, which also surfaces the public linked
    accounts the profile owner published.
    """
    entry = ((data or {}).get("entry") or [{}])[0]
    items = []
    if entry.get("displayName"):
        items.append({"label": "Gravatar — εμφανιζόμενο όνομα",
                      "value": str(entry["displayName"])[:120]})
    if entry.get("profileUrl"):
        items.append({"label": "Gravatar — προφίλ",
                      "value": str(entry["profileUrl"]),
                      "url": str(entry["profileUrl"])})
    return items


async def lookup_email(target: str) -> dict:
    email = target.strip().lower()
    if not EMAIL_RE.match(email) or len(email) > 254:
        raise LookupError_("Μη έγκυρη μορφή email.")
    local, domain = email.rsplit("@", 1)
    (mx, mx_failed), (txt, txt_failed), (dmarc, dmarc_failed) = await asyncio.gather(
        dns_records_status(domain, "MX"), dns_records_status(domain, "TXT"),
        dns_records_status(f"_dmarc.{domain}", "TXT"),
    )
    dns_failed = mx_failed or txt_failed or dmarc_failed
    spf = [t for t in txt if t.lower().startswith("v=spf1")]
    md5 = hashlib.md5(email.encode()).hexdigest()
    gravatar = "Άγνωστο — η πηγή δεν απάντησε"
    gravatar_items: list[dict] = []
    gravatar_entities: list[dict] = []
    caveats = [
        "Η ύπαρξη MX/Gravatar δεν αποδεικνύει ότι το συγκεκριμένο mailbox υπάρχει ή ποιος το χρησιμοποιεί.",
        "Δεν εμφανίζονται κωδικοί ή δεδομένα διαρροών· τυχόν έλεγχος παραβιάσεων δείχνει μόνο ονόματα/ημερομηνίες.",
    ]
    if dns_failed:
        caveats.append(_source_failed_caveat("DNS"))
    if modules.allowed("gravatar"):
        async with httpx.AsyncClient(timeout=TIMEOUT, headers=UA, **http_client_kwargs()) as client:
            try:
                r = await client.get(f"https://gravatar.com/avatar/{md5}?d=404")
                gravatar = "Υπάρχει avatar/προφίλ" if r.status_code == 200 else "Δεν βρέθηκε"
            except Exception:
                caveats.append(_source_failed_caveat("Gravatar"))
            if gravatar.startswith("Υπάρχει"):
                try:
                    data = await _get_json(client, f"https://gravatar.com/{md5}.json")
                    gravatar_items, gravatar_entities = social.parse_gravatar_social(data)
                except Exception:
                    caveats.append(_source_failed_caveat("Gravatar (προφίλ JSON)"))
    else:
        gravatar = "Παραλείφθηκε (module απενεργοποιημένο/εκτός προφίλ)"
    hibp_items = await _run_paid_optional(
        "hibp", "hibp", lambda: keyed_sources.hibp_items(email))
    provider = ("Προσωρινός/disposable πάροχος (ένδειξη)" if domain in DISPOSABLE
                else "Δωρεάν πάροχος" if domain in FREE_PROVIDERS else "Ιδιωτικό/εταιρικό domain (πιθανό)")
    items = [
        {"label": "Τοπικό μέρος", "value": local},
        {"label": "Domain", "value": domain},
        {"label": "Τύπος παρόχου", "value": provider},
        {"label": "MX εγγραφές", "value": "; ".join(mx) if mx else
         "Άγνωστο — η DNS πηγή δεν απάντησε" if mx_failed else
         "Καμία — το domain ίσως δεν δέχεται email"},
        {"label": "SPF", "value": spf[0] if spf else
         "Άγνωστο — η DNS πηγή δεν απάντησε" if txt_failed else "Δεν βρέθηκε"},
        {"label": "DMARC", "value": dmarc[0] if dmarc else
         "Άγνωστο — η DNS πηγή δεν απάντησε" if dmarc_failed else "Δεν βρέθηκε"},
        {"label": "Gravatar", "value": gravatar, "url": f"https://gravatar.com/{md5}"},
    ] + gravatar_items
    provider_name = deep.mx_provider(mx)
    if provider_name:
        items.append({"label": "Πάροχος MX (ένδειξη)", "value": provider_name})
    if local.lower() in deep.ROLE_LOCALS:
        items.append({"label": "Τύπος mailbox",
                      "value": "Role-based διεύθυνση (ένδειξη, π.χ. info/support)"})
    age_items = await deep.domain_age_items(domain, caveats)
    items += age_items
    social_items, social_entities, social_sources = await social.email_social_items(
        email, domain, domain in FREE_PROVIDERS or domain in DISPOSABLE, caveats)
    linked = [i for i in gravatar_items + social_items
              if i.get("label", "").startswith("Συνδεδεμένο social")]
    sections = [{"title": "Ανάλυση email & domain", "items": items, "links": []},
                {"title": "Συνδεδεμένα social (email)",
                 "items": social_items, "links": []}]
    if hibp_items:
        sections.append({"title": "Παραβιάσεις (Have I Been Pwned API)", "items": hibp_items, "links": []})
    q = quote(f'"{email}"')
    links = _links_search(f'"{email}"') + [
        {"label": "Google — έγγραφα (filetype:pdf/doc)",
         "url": f"https://www.google.com/search?q={q}+(filetype%3Apdf+OR+filetype%3Adoc+OR+filetype%3Axls)"},
        {"label": "Google — GitHub/LinkedIn/Facebook",
         "url": f"https://www.google.com/search?q={q}+(site%3Agithub.com+OR+site%3Alinkedin.com+OR+site%3Afacebook.com)"},
        {"label": "Google — τοπικό μέρος ως username",
         "url": f"https://www.google.com/search?q={quote(chr(34) + local + chr(34))}"},
        {"label": "Gravatar προφίλ", "url": f"https://gravatar.com/{md5}"},
        {"label": "Have I Been Pwned (χειροκίνητα)", "url": "https://haveibeenpwned.com/"},
        {"label": "Google — link-in-bio / social προφίλ",
         "url": f"https://www.google.com/search?q={q}+(site%3Alinktr.ee+OR+site%3Abeacons.ai+OR+site%3Ainstagram.com+OR+site%3Atiktok.com+OR+site%3Afacebook.com)"},
        {"label": "Google — αγγελίες/δημόσιες αναρτήσεις με email",
         "url": f"https://www.google.com/search?q={q}+(αγγελία+OR+πωλείται+OR+ενοικιάζεται+OR+site%3Axe.gr+OR+site%3Acar.gr)"},
        {"label": "Bing — δημόσιες αναρτήσεις με email",
         "url": f"https://www.bing.com/search?q={q}"},
        {"label": "Google — τοπικό μέρος + domain χωριστά",
         "url": f"https://www.google.com/search?q={quote(chr(34) + local + chr(34))}+{quote(domain)}"},
    ] + _greek_links(email)
    return {
        "target": email, "type": "email",
        "summary": f"{domain} · {provider} · MX: "
                   + ("ναι" if mx else "άγνωστο" if mx_failed else "όχι")
                   + f" · συνδεδεμένα social: {len(linked)}",
        "sections": sections + [{"title": "Αναζητήσεις & ελληνικές πηγές", "items": [], "links": links}],
        "caveats": caveats,
        "sources": (["DNS (MX/TXT/DMARC)"] if "dns" in modules.current().used else [])
                   + (["Gravatar"] if "gravatar" in modules.current().used else [])
                   + social_sources
                   + (["Have I Been Pwned API"] if hibp_items and modules.api_key("hibp") else []),
        "entities": [{"type": "email", "value": email},
                     {"type": "domain", "value": domain}]
                    + ([{"type": "username", "value": local}]
                       if USERNAME_RE.match(local)
                       and local.lower() not in deep.ROLE_LOCALS else [])
                    + gravatar_entities + social_entities,
    }


def parse_crtsh(data) -> list[dict]:
    """crt.sh JSON -> subdomains, issuers, expiry window, wildcards."""
    entries = data if isinstance(data, list) else []
    subs, issuers, expiries = set(), set(), []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        for name in str(entry.get("name_value", "")).split("\n"):
            name = name.strip().lower()
            if name:
                subs.add(name)
        issuer = str(entry.get("issuer_name", "")).strip()
        if issuer:
            issuers.add(issuer)
        not_after = str(entry.get("not_after", ""))[:10]
        if not_after:
            expiries.append(not_after)
    if not subs:
        return [{"label": "Υποτομείς", "value": "Δεν βρέθηκαν πιστοποιητικά"}]
    subs_sorted = sorted(subs)
    items = [{"label": f"Υποτομείς από πιστοποιητικά ({len(subs_sorted)})",
              "value": ", ".join(subs_sorted[:50])
                       + (" …" if len(subs_sorted) > 50 else "")}]
    wildcards = [x for x in subs_sorted if x.startswith("*.")]
    if wildcards:
        items.append({"label": "Wildcard πιστοποιητικά",
                      "value": ", ".join(wildcards[:10])})
    if issuers:
        items.append({"label": "Εκδότες πιστοποιητικών (CA)",
                      "value": "; ".join(sorted(issuers)[:6])})
    if expiries:
        items.append({"label": "Λήξεις πιστοποιητικών",
                      "value": f"πλησιέστερη: {min(expiries)} · "
                               f"απώτερη: {max(expiries)}"})
    items.append({"label": "Πλήθος εγγραφών CT",
                  "value": str(len(entries))})
    return items


# ------------------------------------------------------------------ domain
async def lookup_domain(target: str) -> dict:
    domain = target.strip().lower().removeprefix("http://").removeprefix("https://").split("/")[0].rstrip(".")
    if not DOMAIN_RE.match(domain):
        raise LookupError_("Μη έγκυρο domain (π.χ. example.com).")
    types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "CAA", "DS", "DNSKEY"]
    status_results = await asyncio.gather(
        *[dns_records_status(domain, t) for t in types])
    results = [vals for vals, _failed in status_results]
    dns_failed = any(failed for _vals, failed in status_results)
    dns_items = [
        {"label": t, "value": "; ".join(v[:220] for v in vals[:10]) if vals else
         "Άγνωστο — η DNS πηγή δεν απάντησε" if failed else "—"}
        for t, (vals, failed) in zip(types, status_results)
    ]
    ds_vals, dnskey_vals = results[7], results[8]
    if ds_vals or dnskey_vals:
        dnssec = "Ενδείξεις ενεργού DNSSEC (υπάρχουν εγγραφές DS/DNSKEY)"
    elif dns_failed:
        dnssec = "Άγνωστο — η DNS πηγή δεν απάντησε"
    else:
        dnssec = "Δεν βρέθηκαν εγγραφές DS/DNSKEY (πιθανώς χωρίς DNSSEC)"
    dns_items.append({"label": "DNSSEC", "value": dnssec})
    caveats = ["Τα στοιχεία RDAP μπορεί να είναι περιορισμένα λόγω GDPR/privacy υπηρεσιών καταχωρητή."]
    if dns_failed:
        caveats.append(_source_failed_caveat("DNS"))
    entities = [{"type": "domain", "value": domain}]
    for ip in results[0][:5] + results[1][:5]:
        try:
            ipaddress.ip_address(ip)
            entities.append({"type": "ip", "value": ip})
        except ValueError:
            pass

    rdap_items, sub_items, history_items = [], [], []
    sources = []
    if "dns" in modules.current().used:
        sources.append("DNS")
    async with httpx.AsyncClient(timeout=httpx.Timeout(12.0, connect=5.0), headers=UA, **http_client_kwargs()) as client:
        try:
            if not modules.allowed("rdap"):
                raise _ModuleSkipped
            data = await _get_json(client, f"https://rdap.org/domain/{quote(domain)}")
            sources.append("RDAP (rdap.org)")
            events = {e.get("eventAction"): e.get("eventDate", "")[:10] for e in data.get("events", [])}
            registrar = ""
            for ent in data.get("entities", []):
                if "registrar" in (ent.get("roles") or []):
                    for v in (ent.get("vcardArray") or [[], []])[1]:
                        if v and v[0] == "fn":
                            registrar = v[3]
            rdap_items = [
                {"label": "Καταχωρητής (registrar)", "value": registrar or "—"},
                {"label": "Καταχώρηση", "value": events.get("registration", "—")},
                {"label": "Λήξη", "value": events.get("expiration", "—")},
                {"label": "Τελευταία αλλαγή", "value": events.get("last changed", "—")},
                {"label": "Καταστάσεις", "value": ", ".join(data.get("status", [])) or "—"},
            ]
        except _ModuleSkipped:
            rdap_items = [{"label": "RDAP",
                           "value": "Παραλείφθηκε (module απενεργοποιημένο/εκτός προφίλ)",
                           "status": "unknown"}]
        except Exception as e:
            rdap_items = [{"label": "RDAP", "value": f"Άγνωστο — η πηγή δεν απάντησε ({type(e).__name__}) — έλεγξε χειροκίνητα από τους συνδέσμους."}]
            caveats.append(_source_failed_caveat("RDAP"))
        try:
            if not modules.allowed("crtsh"):
                raise _ModuleSkipped
            data = await _get_json(client, "https://crt.sh/", params={"q": f"%.{domain}", "output": "json"})
            sub_items = parse_crtsh(data)
            sources.append("crt.sh (πιστοποιητικά)")
            for item in sub_items:
                if item["label"].startswith("Υποτομείς από"):
                    for sub in item["value"].replace(" …", "").split(", ")[:10]:
                        if DOMAIN_RE.match(sub) and sub != domain:
                            entities.append({"type": "domain", "value": sub})
        except _ModuleSkipped:
            sub_items = [{"label": "crt.sh",
                          "value": "Παραλείφθηκε (module απενεργοποιημένο/εκτός προφίλ)",
                          "status": "unknown"}]
        except Exception:
            sub_items = [{"label": "crt.sh", "value": "Άγνωστο — η υπηρεσία δεν απάντησε (συχνό φαινόμενο) — δοκίμασε τον σύνδεσμο χειροκίνητα."}]
            caveats.append(_source_failed_caveat("crt.sh"))
        history_items = await _wayback_items(client, domain, caveats)
        if "wayback" in modules.current().used:
            sources.append("Wayback Machine")
        history_items += await _urlscan_items(client, f"domain:{domain}", caveats)
        if "urlscan" in modules.current().used:
            sources.append("urlscan.io (δημόσια αναζήτηση)")
    vt_items = await _run_keyed(
        "virustotal", "VirusTotal",
        lambda: keyed_sources.virustotal_items("domain", domain))
    if vt_items and modules.api_key("virustotal"):
        sources.append("VirusTotal API")
    shodan_items = await _run_keyed(
        "shodan_api", "Shodan",
        lambda: keyed_sources.shodan_items("domain", domain))
    if shodan_items and modules.api_key("shodan"):
        sources.append("Shodan API")
    st_items = await _run_paid_optional(
        "securitytrails", "securitytrails",
        lambda: keyed_sources.securitytrails_items(domain))
    if st_items and modules.api_key("securitytrails"):
        sources.append("SecurityTrails API (επί πληρωμή, προαιρετικό)")
    otx_items = await _run_keyed(
        "otx", "AlienVault OTX",
        lambda: keyed_sources.otx_items("domain", domain))
    if otx_items and modules.api_key("otx"):
        sources.append("AlienVault OTX API")
    pd_items = await _run_keyed(
        "pulsedive", "Pulsedive",
        lambda: keyed_sources.pulsedive_items(domain))
    if pd_items and modules.api_key("pulsedive"):
        sources.append("Pulsedive API")

    deep_items = await deep.domain_deep_items(
        domain, results[5], results[0], caveats)
    if "domain_active" in modules.current().used:
        sources += ["TLS πιστοποιητικό", "Αρχική σελίδα/headers (ασφαλής λήψη)"]
    links = [
        {"label": "RDAP (rdap.org)", "url": f"https://rdap.org/domain/{quote(domain)}"},
        {"label": "WHOIS (who.is)", "url": f"https://who.is/whois/{quote(domain)}"},
        {"label": "crt.sh υποτομείς", "url": f"https://crt.sh/?q={quote('%.' + domain)}"},
        {"label": "SecurityTrails", "url": f"https://securitytrails.com/domain/{quote(domain)}/dns"},
        {"label": "VirusTotal", "url": f"https://www.virustotal.com/gui/domain/{quote(domain)}"},
        {"label": "urlscan.io", "url": f"https://urlscan.io/search/#domain%3A{quote(domain)}"},
        {"label": "Wayback Machine", "url": f"https://web.archive.org/web/*/{quote(domain)}"},
    ]
    if domain.endswith(".gr"):
        links.append({"label": "Μητρώο .gr (ICS-FORTH) — WHOIS", "url": "https://grweb.ics.forth.gr/"})
    links += _greek_links(domain)
    sections = [
        {"title": "DNS εγγραφές", "items": dns_items, "links": []},
        {"title": "Καταχώρηση (RDAP/WHOIS)", "items": rdap_items, "links": []},
        {"title": "Υποτομείς (certificate transparency)", "items": sub_items, "links": []},
        {"title": "Ιστορικό & δημόσιες σαρώσεις (Wayback / urlscan.io)",
         "items": history_items, "links": []},
    ]
    sections.append({"title": "TLS, headers & επιφάνεια επίθεσης",
                     "items": deep_items, "links": []})
    if vt_items:
        sections.append({"title": "Φήμη (VirusTotal)", "items": vt_items, "links": []})
    if shodan_items:
        sections.append({"title": "Shodan (DNS/host)", "items": shodan_items, "links": []})
    if st_items:
        sections.append({"title": "SecurityTrails / passive DNS "
                                  "(επί πληρωμή, προαιρετικό)",
                         "items": st_items, "links": []})
    if otx_items:
        sections.append({"title": "Φήμη & passive DNS (AlienVault OTX)",
                         "items": otx_items, "links": []})
    if pd_items:
        sections.append({"title": "Φήμη (Pulsedive)",
                         "items": pd_items, "links": []})
    if modules.allowed("passive_dns"):
        sections.append({
            "title": "Passive DNS (σύνδεσμοι, link-only)",
            "items": [{"label": "Passive DNS",
                       "value": "Με δωρεάν κλειδί AlienVault OTX βλέπεις "
                                "passive DNS παραπάνω· αλλιώς έλεγξε "
                                "χειροκίνητα από τους συνδέσμους "
                                "(ιστορικό A/NS/MX εγγραφών)",
                       "status": "unknown"}],
            "links": [
                {"label": "Robtex — passive DNS",
                 "url": f"https://www.robtex.com/dns-lookup/{quote(domain)}"},
                {"label": "HackerTarget — host search",
                 "url": "https://hackertarget.com/hostsearch/"},
                {"label": "SecurityTrails — DNS history",
                 "url": f"https://securitytrails.com/domain/{quote(domain)}/history/a"},
            ]})
    sections.append({"title": "Σύνδεσμοι επαλήθευσης & ελληνικές πηγές", "items": [], "links": links})
    return {
        "target": domain, "type": "domain",
        "summary": f"A: {', '.join(results[0][:3]) or '—'} · NS: {len(results[3])}",
        "sections": sections,
        "caveats": caveats,
        "sources": sources,
        "entities": entities,
    }


# ---------------------------------------------------------------------- IP
def parse_internetdb(data: dict) -> list[dict]:
    """Shodan InternetDB (free, no key) response -> items.

    Verified live fields: ip, ports[], hostnames[], tags[], vulns[], cpes[].
    """
    items = [
        {"label": "InternetDB — ανοικτές θύρες",
         "value": ", ".join(str(p) for p in (data or {}).get("ports", [])) or "Καμία γνωστή"},
        {"label": "InternetDB — hostnames",
         "value": ", ".join((data or {}).get("hostnames", [])) or "—"},
    ]
    if (data or {}).get("tags"):
        items.append({"label": "InternetDB — tags",
                      "value": ", ".join(data["tags"])})
    if (data or {}).get("vulns"):
        items.append({"label": "InternetDB — γνωστά CVEs",
                      "value": ", ".join(data["vulns"][:20])})
    if (data or {}).get("cpes"):
        items.append({"label": "InternetDB — CPEs",
                      "value": ", ".join(data["cpes"][:10])})
    return items


def parse_ripestat(network_data: dict, abuse_data: dict) -> list[dict]:
    """RIPEstat network-info + abuse-contact-finder -> items.

    Verified live: data.asns[], data.prefix, data.abuse_contacts[],
    data.authoritative_rir.
    """
    items = []
    net = (network_data or {}).get("data") or {}
    abuse = (abuse_data or {}).get("data") or {}
    if net.get("prefix"):
        items.append({"label": "RIPEstat — πρόθεμα δικτύου", "value": net["prefix"]})
    if net.get("asns"):
        items.append({"label": "RIPEstat — ASN",
                      "value": ", ".join(f"AS{a}" for a in net["asns"])})
    if abuse.get("abuse_contacts"):
        items.append({"label": "RIPEstat — επαφή abuse",
                      "value": ", ".join(abuse["abuse_contacts"])})
    if abuse.get("authoritative_rir"):
        items.append({"label": "RIPEstat — αρμόδιο RIR",
                      "value": str(abuse["authoritative_rir"]).upper()})
    return items


async def lookup_ip(target: str) -> dict:
    raw = target.strip()
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        raise LookupError_("Μη έγκυρη διεύθυνση IP.")
    if ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_link_local:
        kind = ("ιδιωτική (RFC1918)" if ip.is_private else "loopback" if ip.is_loopback
                else "δεσμευμένη" if ip.is_reserved else "link-local")
        return {
            "target": str(ip), "type": "ip",
            "summary": f"{ip} — {kind} διεύθυνση, δεν δρομολογείται στο δημόσιο internet",
            "sections": [{"title": "Ταξινόμηση", "items": [
                {"label": "Διεύθυνση", "value": str(ip)},
                {"label": "Έκδοση", "value": f"IPv{ip.version}"},
                {"label": "Τύπος", "value": kind},
            ], "links": []}],
            "caveats": ["Για ιδιωτικές διευθύνσεις δεν υπάρχουν δημόσια στοιχεία γεωεντοπισμού/παρόχου."],
            "sources": ["Ταξινόμηση IANA (τοπικά)"],
            "entities": [{"type": "ip", "value": str(ip)}],
        }
    items = []
    sources = []
    modules.allowed("local_analysis")
    caveats = ["Ο γεωεντοπισμός IP είναι κατά προσέγγιση και συχνά δείχνει το κέντρο του παρόχου, όχι το πρόσωπο. VPN/proxy/Tor αλλοιώνουν την εικόνα.",
               "Τα στοιχεία InternetDB/RIPEstat προέρχονται από δημόσιες σαρώσεις/μητρώα και μπορεί να είναι παλιά ή ελλιπή· ανοικτή θύρα δεν σημαίνει ευπάθεια."]
    internetdb_items: list[dict] = []
    ripestat_items: list[dict] = []
    hostname = ""
    if modules.allowed("reverse_dns"):
        sources.append("Reverse DNS")
        try:
            import socket
            hostname = await asyncio.to_thread(lambda: socket.gethostbyaddr(str(ip))[0])
        except Exception:
            hostname = ""
    async with httpx.AsyncClient(timeout=TIMEOUT, headers=UA, **http_client_kwargs()) as client:
        try:
            if not modules.allowed("ip_geo"):
                raise _ModuleSkipped
            sources.append("ipwho.is")
            data = await _get_json(client, f"https://ipwho.is/{quote(str(ip))}")
            if data.get("success"):
                conn = data.get("connection", {})
                tz = data.get("timezone", {})
                items = [
                    {"label": "Χώρα", "value": f"{data.get('country', '—')} ({data.get('country_code', '')})"},
                    {"label": "Περιοχή / Πόλη", "value": f"{data.get('region', '—')} / {data.get('city', '—')}"},
                    {"label": "Συντεταγμένες (κατά προσέγγιση)", "value": f"{data.get('latitude')}, {data.get('longitude')}",
                     "url": f"https://www.openstreetmap.org/?mlat={data.get('latitude')}&mlon={data.get('longitude')}#map=10/{data.get('latitude')}/{data.get('longitude')}"},
                    {"label": "ISP", "value": conn.get("isp", "—")},
                    {"label": "Οργανισμός", "value": conn.get("org", "—")},
                    {"label": "ASN", "value": f"AS{conn.get('asn')}" if conn.get("asn") else "—"},
                    {"label": "Ζώνη ώρας", "value": tz.get("id", "—")},
                ]
            else:
                items = [{"label": "ipwho.is", "value": data.get("message", "Δεν βρέθηκαν στοιχεία")}]
        except _ModuleSkipped:
            items = [{"label": "Γεωεντοπισμός",
                      "value": "Παραλείφθηκε (module απενεργοποιημένο/εκτός προφίλ)",
                      "status": "unknown"}]
        except Exception:
            items = [{"label": "Γεωεντοπισμός", "value": "Άγνωστο — η υπηρεσία ipwho.is δεν απάντησε· έλεγξε χειροκίνητα."}]
            caveats.append(_source_failed_caveat("ipwho.is"))
        # Shodan InternetDB: free, no API key (distinct from Shodan API below).
        try:
            if not modules.allowed("internetdb"):
                raise _ModuleSkipped
            sources.append("Shodan InternetDB (δωρεάν, χωρίς key)")
            r = await client.get(f"https://internetdb.shodan.io/{quote(str(ip))}")
            if r.status_code == 404:
                internetdb_items = [{"label": "Shodan InternetDB",
                                     "value": "Δεν υπάρχουν δημόσια δεδομένα για αυτή την IP"}]
            else:
                r.raise_for_status()
                if len(r.content) > MAX_JSON_BYTES:
                    raise ValueError("oversized response")
                internetdb_items = parse_internetdb(r.json())
        except _ModuleSkipped:
            internetdb_items = [{"label": "Shodan InternetDB",
                                 "value": "Παραλείφθηκε (module απενεργοποιημένο/εκτός προφίλ)",
                                 "status": "unknown"}]
        except Exception:
            internetdb_items = [{"label": "Shodan InternetDB",
                                 "value": "Άγνωστο — η πηγή δεν απάντησε"}]
            caveats.append(_source_failed_caveat("Shodan InternetDB"))
        # RIPEstat network + abuse contact (no key).
        try:
            if not modules.allowed("ripestat"):
                raise _ModuleSkipped
            sources.append("RIPEstat")
            network_data = await _get_json(
                client, "https://stat.ripe.net/data/network-info/data.json",
                params={"resource": str(ip)})
            abuse_data = await _get_json(
                client, "https://stat.ripe.net/data/abuse-contact-finder/data.json",
                params={"resource": str(ip)})
            ripestat_items = parse_ripestat(network_data, abuse_data) or [
                {"label": "RIPEstat", "value": "Δεν βρέθηκαν στοιχεία δικτύου/abuse"}]
        except _ModuleSkipped:
            ripestat_items = [{"label": "RIPEstat",
                               "value": "Παραλείφθηκε (module απενεργοποιημένο/εκτός προφίλ)",
                               "status": "unknown"}]
        except Exception:
            ripestat_items = [{"label": "RIPEstat",
                               "value": "Άγνωστο — η πηγή δεν απάντησε"}]
            caveats.append(_source_failed_caveat("RIPEstat"))
    shodan_items = await _run_keyed(
        "shodan_api", "Shodan",
        lambda: keyed_sources.shodan_items("ip", str(ip)))
    if shodan_items and modules.api_key("shodan"):
        sources.append("Shodan API")
    vt_items = await _run_keyed(
        "virustotal", "VirusTotal",
        lambda: keyed_sources.virustotal_items("ip", str(ip)))
    if vt_items and modules.api_key("virustotal"):
        sources.append("VirusTotal API")
    abuse_items = await _run_keyed(
        "abuseipdb", "AbuseIPDB",
        lambda: keyed_sources.abuseipdb_items(str(ip)))
    if abuse_items and modules.api_key("abuseipdb"):
        sources.append("AbuseIPDB API")
    otx_items = await _run_keyed(
        "otx", "AlienVault OTX",
        lambda: keyed_sources.otx_items("ip", str(ip)))
    if otx_items and modules.api_key("otx"):
        sources.append("AlienVault OTX API")
    pd_items = await _run_keyed(
        "pulsedive", "Pulsedive",
        lambda: keyed_sources.pulsedive_items(str(ip)))
    if pd_items and modules.api_key("pulsedive"):
        sources.append("Pulsedive API")
    if hostname:
        items.append({"label": "Reverse DNS", "value": hostname})
    links = [
        {"label": "ipwho.is", "url": f"https://ipwho.is/{quote(str(ip))}"},
        {"label": "AbuseIPDB", "url": f"https://www.abuseipdb.com/check/{quote(str(ip))}"},
        {"label": "VirusTotal", "url": f"https://www.virustotal.com/gui/ip-address/{quote(str(ip))}"},
        {"label": "Shodan", "url": f"https://www.shodan.io/host/{quote(str(ip))}"},
        {"label": "BGP / ASN (bgp.tools)", "url": f"https://bgp.tools/search?q={quote(str(ip))}"},
        {"label": "RIPEstat", "url": f"https://stat.ripe.net/{quote(str(ip))}"},
    ]
    deep_ip_items = await deep.ip_deep_items(str(ip), caveats)
    if "ip_geo" in modules.current().used:
        sources.append("ip-api (ενδείξεις proxy/hosting)")
    if "tor_flags" in modules.current().used:
        sources.append("Tor exit list")
    sections = [{"title": "Γεωεντοπισμός & δίκτυο", "items": items, "links": []},
                {"title": "Ενδείξεις δικτύου (VPN/hosting/Tor)",
                 "items": deep_ip_items, "links": []},
                {"title": "Εκτεθειμένες υπηρεσίες (Shodan InternetDB, χωρίς key)",
                 "items": internetdb_items, "links": []},
                {"title": "Δίκτυο & επαφή abuse (RIPEstat)",
                 "items": ripestat_items, "links": []}]
    if shodan_items:
        sections.append({"title": "Εκτεθειμένες υπηρεσίες (Shodan API)", "items": shodan_items, "links": []})
    if vt_items:
        sections.append({"title": "Φήμη (VirusTotal)", "items": vt_items, "links": []})
    if abuse_items:
        sections.append({"title": "Αναφορές κατάχρησης (AbuseIPDB)",
                         "items": abuse_items, "links": []})
    if otx_items:
        sections.append({"title": "Φήμη & passive DNS (AlienVault OTX)",
                         "items": otx_items, "links": []})
    if pd_items:
        sections.append({"title": "Φήμη (Pulsedive)",
                         "items": pd_items, "links": []})
    sections.append({"title": "Σύνδεσμοι επαλήθευσης", "items": [], "links": links})
    entities = [{"type": "ip", "value": str(ip)}]
    if hostname and DOMAIN_RE.match(hostname):
        entities.append({"type": "domain", "value": hostname})
    for item in ripestat_items:
        if item["label"].endswith("επαφή abuse"):
            for addr in item["value"].split(", "):
                if EMAIL_RE.match(addr):
                    entities.append({"type": "email", "value": addr})
    return {
        "target": str(ip), "type": "ip",
        "summary": next((i["value"] for i in items if i["label"] == "Χώρα"), str(ip)),
        "sections": sections,
        "caveats": caveats,
        "sources": sources,
        "entities": entities,
    }


# --------------------------------------------------------------------- URL
async def lookup_url(target: str) -> dict:
    """Analyse a URL WITHOUT fetching it: structure + archive/scan history.

    Fetching the page itself is the capture feature's job (SSRF-protected,
    hashed evidence). Here we only ask Wayback/urlscan about the URL.
    """
    raw = target.strip()
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise LookupError_("Μη έγκυρο URL (απαιτείται http:// ή https:// με host).")
    host = parsed.hostname.lower().rstrip(".")
    try:
        port = parsed.port
    except ValueError:
        raise LookupError_("Μη έγκυρη θύρα στο URL.")
    caveats = [
        "Η ζωντανή λήψη γίνεται με προστασία SSRF (μόνο δημόσιες διευθύνσεις, "
        "επανέλεγχος σε κάθε ανακατεύθυνση) και δεν αποθηκεύει αποδεικτικό. "
        "Για διατήρηση του περιεχομένου "
        "ως αποδεικτικό υλικό, χρησιμοποίησε την «Καταγραφή web αποδεικτικού υλικού» "
        "(HTML/screenshot με SHA-256) ως επόμενο βήμα.",
        "Τα στοιχεία Wayback/urlscan αφορούν παρελθούσες καταγραφές/σαρώσεις τρίτων, "
        "όχι την τρέχουσα κατάσταση της σελίδας.",
    ]
    if parsed.username or parsed.password:
        caveats.append("Το URL περιείχε ενσωματωμένα διαπιστευτήρια — αφαιρέθηκαν "
                       "και δεν αποθηκεύτηκαν.")
    # Rebuild without credentials/fragment; keep path+query as given.
    netloc = host + (f":{port}" if port else "")
    clean_url = f"{parsed.scheme.lower()}://{netloc}{parsed.path or '/'}"
    if parsed.query:
        clean_url += f"?{parsed.query}"
    try:
        ip = ipaddress.ip_address(host)
        host_entity = {"type": "ip", "value": str(ip)}
        host_kind = f"IP ({'δημόσια' if ip.is_global else 'ιδιωτική/δεσμευμένη'})"
    except ValueError:
        if not DOMAIN_RE.match(host):
            raise LookupError_("Το host του URL δεν είναι έγκυρο domain ή IP.")
        host_entity = {"type": "domain", "value": host}
        host_kind = "domain"
    query_keys = sorted({kv.split("=", 1)[0] for kv in parsed.query.split("&") if kv})
    items = [
        {"label": "URL (καθαρισμένο)", "value": clean_url},
        {"label": "Σχήμα", "value": parsed.scheme.lower()},
        {"label": "Host", "value": f"{host} ({host_kind})"},
        {"label": "Θύρα", "value": str(port) if port else "προεπιλεγμένη"},
        {"label": "Διαδρομή (path)", "value": parsed.path or "/"},
    ]
    if query_keys:
        items.append({"label": "Παράμετροι query (κλειδιά)",
                      "value": ", ".join(query_keys[:20])})
    if parsed.fragment:
        items.append({"label": "Fragment", "value": parsed.fragment[:120]})
    history_items: list[dict] = []
    async with httpx.AsyncClient(timeout=httpx.Timeout(12.0, connect=5.0),
                                 headers=UA,
                                 **http_client_kwargs()) as client:
        history_items += await _wayback_items(client, clean_url, caveats)
        history_items += await _urlscan_items(
            client, f'page.url:"{clean_url}"', caveats)
    fetch_items = await deep.url_fetch_items(clean_url, caveats)
    vt_items = await _run_keyed(
        "virustotal", "VirusTotal",
        lambda: keyed_sources.virustotal_items("url", clean_url))
    pd_items = await _run_keyed(
        "pulsedive", "Pulsedive",
        lambda: keyed_sources.pulsedive_items(clean_url))
    links = [
        {"label": "Wayback Machine — καταγραφές",
         "url": f"https://web.archive.org/web/*/{quote(clean_url)}"},
        {"label": "urlscan.io — αναζήτηση",
         "url": f"https://urlscan.io/search/#page.url%3A%22{quote(clean_url)}%22"},
        {"label": "VirusTotal — URL (χειροκίνητα)",
         "url": "https://www.virustotal.com/gui/home/url"},
    ] + _links_search(f'"{clean_url}"')
    return {
        "target": clean_url, "type": "url",
        "summary": f"{host}{parsed.path or '/'} · {parsed.scheme.lower()}",
        "sections": [
            {"title": "Ανάλυση URL (χωρίς επίσκεψη στη σελίδα)",
             "items": items, "links": []},
            {"title": "Ζωντανή κατάσταση (ασφαλής λήψη)",
             "items": fetch_items, "links": []},
            {"title": "Ιστορικό & δημόσιες σαρώσεις (Wayback / urlscan.io)",
             "items": history_items, "links": []},
            {"title": "Φήμη (VirusTotal)", "items": vt_items, "links": []},
            {"title": "Φήμη (Pulsedive)", "items": pd_items, "links": []},
            {"title": "Επόμενο βήμα & σύνδεσμοι",
             "items": [{"label": "Καταγραφή ως αποδεικτικό",
                        "value": "Χρησιμοποίησε την κάρτα «Καταγραφή web αποδεικτικού "
                                 "υλικού» με αυτό το URL για HTML/screenshot με hashes."}],
             "links": links},
        ],
        "caveats": caveats,
        "sources": ["Ανάλυση δομής URL (τοπικά)"]
                   + (["Ζωντανή λήψη SSRF-guarded"]
                      if "url_fetch" in modules.current().used else [])
                   + (["Wayback Machine"]
                      if "wayback" in modules.current().used else [])
                   + (["urlscan.io (δημόσια αναζήτηση)"]
                      if "urlscan" in modules.current().used else [])
                   + (["VirusTotal API"]
                      if vt_items and modules.api_key("virustotal") else [])
                   + (["Pulsedive API"]
                      if pd_items and modules.api_key("pulsedive") else []),
        "entities": [{"type": "url", "value": clean_url}, host_entity],
    }


# ------------------------------------------------------------------ wallet
def parse_btc_address(data: dict) -> list[dict]:
    """mempool.space / Blockstream address response -> items.

    Verified live fields: chain_stats.{funded,spent}_txo_sum (satoshis),
    chain_stats.tx_count, mempool_stats.tx_count.
    """
    chain = (data or {}).get("chain_stats") or {}
    mempool = (data or {}).get("mempool_stats") or {}
    funded = int(chain.get("funded_txo_sum") or 0)
    spent = int(chain.get("spent_txo_sum") or 0)
    balance_sat = funded - spent
    items = [
        {"label": "Υπόλοιπο (on-chain)",
         "value": f"{balance_sat / 1e8:.8f} BTC ({balance_sat} sat)"},
        {"label": "Σύνολο εισροών", "value": f"{funded / 1e8:.8f} BTC"},
        {"label": "Σύνολο εκροών", "value": f"{spent / 1e8:.8f} BTC"},
        {"label": "Πλήθος συναλλαγών", "value": str(chain.get("tx_count", "—"))},
    ]
    if mempool.get("tx_count"):
        items.append({"label": "Εκκρεμείς συναλλαγές (mempool)",
                      "value": str(mempool["tx_count"])})
    return items


def parse_eth_address(data: dict, counters: dict | None = None) -> list[dict]:
    """Blockscout (eth.blockscout.com) address response -> items.

    Verified live fields: coin_balance (wei string), is_contract,
    ens_domain_name, name; counters.transactions_count.
    """
    items = []
    wei = (data or {}).get("coin_balance")
    if wei is not None:
        try:
            items.append({"label": "Υπόλοιπο (on-chain)",
                          "value": f"{int(wei) / 1e18:.6f} ETH"})
        except (TypeError, ValueError):
            pass
    if counters and counters.get("transactions_count") is not None:
        items.append({"label": "Πλήθος συναλλαγών",
                      "value": str(counters["transactions_count"])})
    items.append({"label": "Τύπος διεύθυνσης",
                  "value": "Smart contract" if (data or {}).get("is_contract")
                           else "Λογαριασμός (EOA) — ένδειξη"})
    if (data or {}).get("ens_domain_name"):
        items.append({"label": "ENS όνομα", "value": str(data["ens_domain_name"])})
    if (data or {}).get("name"):
        items.append({"label": "Όνομα contract (Blockscout)",
                      "value": str(data["name"])[:120]})
    return items


async def lookup_wallet(target: str) -> dict:
    address = target.strip()
    kind = classify_wallet(address)
    if kind is None:
        raise LookupError_(
            "Μη έγκυρη διεύθυνση wallet. Υποστηρίζονται BTC (legacy 1…/3…, "
            "SegWit/Taproot bc1…) με έλεγχο checksum και ETH (0x + 40 hex).")
    caveats = [
        "Μια διεύθυνση wallet δεν ταυτοποιεί πρόσωπο. Το ίδιο πρόσωπο μπορεί να "
        "ελέγχει πολλές διευθύνσεις και μια διεύθυνση μπορεί να ανήκει σε "
        "ανταλλακτήριο/υπηρεσία με πολλούς χρήστες.",
        "Υπόλοιπα/συναλλαγές είναι δημόσια on-chain δεδομένα τη στιγμή της έρευνας.",
    ]
    if kind == "btc":
        addr = address.lower() if address.lower().startswith("bc1") else address
        fmt = ("SegWit/Taproot (bech32)" if addr.startswith("bc1")
               else "P2SH (3…)" if addr.startswith("3") else "Legacy P2PKH (1…)")
        items = [{"label": "Διεύθυνση BTC", "value": addr},
                 {"label": "Μορφή", "value": fmt},
                 {"label": "Checksum", "value": "Έγκυρο"}]
        sources = ["Επικύρωση μορφής/checksum (τοπικά)"]
        chain_items: list[dict] = []
        if not modules.allowed("wallet_chain"):
            chain_items = [{"label": "On-chain στοιχεία",
                            "value": "Παραλείφθηκε (module απενεργοποιημένο/εκτός προφίλ)",
                            "status": "unknown"}]
        else:
            async with httpx.AsyncClient(timeout=TIMEOUT, headers=UA, **http_client_kwargs()) as client:
                for name, base in (("mempool.space", "https://mempool.space/api/address/"),
                                   ("Blockstream", "https://blockstream.info/api/address/")):
                    try:
                        data = await _get_json(client, base + quote(addr))
                        chain_items = parse_btc_address(data)
                        sources.append(f"{name} API (δημόσιο)")
                        break
                    except Exception:
                        continue
                if not chain_items:
                    chain_items = [{"label": "On-chain στοιχεία",
                                    "value": "Άγνωστο — καμία πηγή δεν απάντησε"}]
                    caveats.append(_source_failed_caveat("mempool.space / Blockstream"))
        tx_items, counterparties = await deep.wallet_tx_items("btc", addr, caveats)
        chain_items += tx_items
        links = [
            {"label": "mempool.space", "url": f"https://mempool.space/address/{quote(addr)}"},
            {"label": "Blockstream explorer",
             "url": f"https://blockstream.info/address/{quote(addr)}"},
            {"label": "Blockchair", "url": f"https://blockchair.com/bitcoin/address/{quote(addr)}"},
        ] + _links_search(f'"{addr}"')
        return {
            "target": addr, "type": "wallet",
            "summary": f"BTC {fmt} · {addr[:12]}…{addr[-6:]}",
            "sections": [
                {"title": "Διεύθυνση Bitcoin", "items": items, "links": []},
                {"title": "On-chain στοιχεία (δημόσια)", "items": chain_items, "links": []},
                {"title": "Explorers & αναζητήσεις", "items": [], "links": links},
            ],
            "caveats": caveats, "sources": sources,
            "entities": [{"type": "wallet", "value": addr}] +
                        [{"type": "wallet", "value": c} for c in counterparties],
        }
    # Ethereum
    addr = "0x" + address[2:].lower()
    items = [{"label": "Διεύθυνση ETH", "value": addr},
             {"label": "Μορφή", "value": "Ethereum (0x + 40 hex)"}]
    sources = ["Επικύρωση μορφής (τοπικά)"]
    chain_items = []
    if not modules.allowed("wallet_chain"):
        chain_items = [{"label": "On-chain στοιχεία",
                        "value": "Παραλείφθηκε (module απενεργοποιημένο/εκτός προφίλ)",
                        "status": "unknown"}]
    else:
        async with httpx.AsyncClient(timeout=TIMEOUT, headers=UA, **http_client_kwargs()) as client:
            try:
                data = await _get_json(
                    client, f"https://eth.blockscout.com/api/v2/addresses/{addr}")
                counters = None
                try:
                    counters = await _get_json(
                        client, f"https://eth.blockscout.com/api/v2/addresses/{addr}/counters")
                except Exception:
                    counters = None
                chain_items = parse_eth_address(data, counters)
                sources.append("Blockscout API (eth.blockscout.com, δημόσιο)")
            except Exception:
                chain_items = [{"label": "On-chain στοιχεία",
                                "value": "Άγνωστο — η πηγή Blockscout δεν απάντησε· "
                                         "έλεγξε χειροκίνητα από τους explorers"}]
                caveats.append(_source_failed_caveat("Blockscout"))
    tx_items, counterparties = await deep.wallet_tx_items("eth", addr, caveats)
    chain_items += tx_items
    links = [
        {"label": "Etherscan", "url": f"https://etherscan.io/address/{addr}"},
        {"label": "Blockscout", "url": f"https://eth.blockscout.com/address/{addr}"},
        {"label": "Blockchair", "url": f"https://blockchair.com/ethereum/address/{addr}"},
    ] + _links_search(f'"{addr}"')
    return {
        "target": addr, "type": "wallet",
        "summary": f"ETH · {addr[:10]}…{addr[-6:]}",
        "sections": [
            {"title": "Διεύθυνση Ethereum", "items": items, "links": []},
            {"title": "On-chain στοιχεία (δημόσια)", "items": chain_items, "links": []},
            {"title": "Explorers & αναζητήσεις", "items": [], "links": links},
        ],
        "caveats": caveats, "sources": sources,
        "entities": [{"type": "wallet", "value": addr}] +
                    [{"type": "wallet", "value": c} for c in counterparties],
    }


# -------------------------------------------------------------------- IBAN
async def lookup_iban(target: str) -> dict:
    """Local IBAN validation only — no network call, no owner claim."""
    modules.allowed("local_analysis")
    modules.allowed("search_links")
    iban = normalize_iban(target)
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", iban):
        raise LookupError_("Μη έγκυρη μορφή IBAN (χώρα 2 γράμματα + 2 ψηφία ελέγχου + BBAN).")
    country = iban[:2]
    expected = IBAN_LENGTHS.get(country)
    if expected is not None and len(iban) != expected:
        raise LookupError_(
            f"Το IBAN {country} πρέπει να έχει {expected} χαρακτήρες (δόθηκαν {len(iban)}).")
    if not iban_mod97_valid(iban):
        raise LookupError_("Το IBAN απέτυχε στον έλεγχο mod-97 — πιθανό τυπογραφικό λάθος.")
    items = [
        {"label": "IBAN (μορφοποιημένο)", "value": format_iban(iban)},
        {"label": "Χώρα", "value": f"{COUNTRY_EL.get(country, country)} ({country})"},
        {"label": "Ψηφία ελέγχου", "value": iban[2:4]},
        {"label": "Επικύρωση mod-97", "value": "Έγκυρο"},
        {"label": "Μήκος", "value": f"{len(iban)} χαρακτήρες"},
    ]
    bank = ""
    if country == "GR":
        bank_code, branch = iban[4:7], iban[7:11]
        bank = GR_BANK_CODES.get(bank_code, "")
        items.append({"label": "Κωδικός τράπεζας (HEBIC)",
                      "value": f"{bank_code}" + (f" — {bank}" if bank
                                                  else " — άγνωστος/μη καταχωρημένος στη λίστα")})
        items.append({"label": "Κωδικός καταστήματος", "value": branch})
    links = _links_search(f'"{format_iban(iban)}"') + _links_search(f'"{iban}"')[:1] + [
        {"label": "IBAN checker (χειροκίνητα)", "url": "https://www.iban.com/iban-checker"},
    ]
    if country == "GR":
        links += _greek_links(iban)
    return {
        "target": iban, "type": "iban",
        "summary": f"IBAN {country}" + (f" · {bank}" if bank else "")
                   + f" · …{iban[-4:]}",
        "sections": [
            {"title": "Ανάλυση IBAN (τοπική επικύρωση)", "items": items, "links": []},
            {"title": "Αναζητήσεις & σύνδεσμοι", "items": [], "links": links},
        ],
        "caveats": [
            "Η επικύρωση mod-97 επιβεβαιώνει μόνο ότι ο αριθμός είναι σωστά "
            "σχηματισμένος — όχι ότι ο λογαριασμός υπάρχει, είναι ενεργός ή ποιος "
            "είναι ο κάτοχός του. Καμία ταυτοποίηση κατόχου δεν γίνεται.",
            "Ο κωδικός τράπεζας δείχνει το ίδρυμα έκδοσης του IBAN· λόγω συγχωνεύσεων "
            "η τρέχουσα επωνυμία μπορεί να διαφέρει.",
            "Η ανάλυση γίνεται τοπικά χωρίς διαδίκτυο· οι σύνδεσμοι αναζήτησης το απαιτούν.",
        ],
        "sources": ["Επικύρωση ISO 13616 mod-97 (τοπικά)"],
        "entities": [{"type": "iban", "value": iban}],
    }


async def _lookup_taxid(target: str) -> dict:
    try:
        return await registry.lookup_taxid(target)
    except registry.RegistryError as e:
        raise LookupError_(str(e)) from e


async def _lookup_company(target: str) -> dict:
    try:
        return await registry.lookup_company(target)
    except registry.RegistryError as e:
        raise LookupError_(str(e)) from e


async def _lookup_plate(target: str, country: str | None = None) -> dict:
    try:
        return await plate_mod.lookup_plate(target, country)
    except plate_mod.PlateError as e:
        raise LookupError_(str(e)) from e


async def _lookup_vin(target: str) -> dict:
    try:
        return await plate_mod.lookup_vin(target)
    except plate_mod.PlateError as e:
        raise LookupError_(str(e)) from e


async def _lookup_person(target: str) -> dict:
    try:
        return await social.lookup_person(target)
    except social.SocialError as e:
        raise LookupError_(str(e)) from e


async def _lookup_hash(target: str) -> dict:
    try:
        return await registry.lookup_hash(target)
    except registry.RegistryError as e:
        raise LookupError_(str(e)) from e


LOOKUP_FUNCS = {
    "phone": lookup_phone,
    "username": lookup_username,
    "email": lookup_email,
    "domain": lookup_domain,
    "ip": lookup_ip,
    "url": lookup_url,
    "wallet": lookup_wallet,
    "iban": lookup_iban,
    "taxid": _lookup_taxid,
    "company": _lookup_company,
    "hash": _lookup_hash,
    "plate": _lookup_plate,
    "vin": _lookup_vin,
    "person": _lookup_person,
}


async def investigate(target: str, type_: str | None = None,
                      lang: str = "el", country: str | None = None,
                      profile: str | None = None) -> dict:
    """Run a lookup; result chrome is in ``lang`` (el default, or en).

    The result records the language it was produced in (``result["lang"]``)
    and is stored as-is — stored evidence is never re-translated. The
    scan profile (fast/full/passive, default full) and the modules
    used/skipped with reasons are recorded in ``result["scan"]``.
    """
    lang = i18n.normalize_lang(lang)
    target = (target or "").strip()
    if not target or len(target) > 2048:
        raise LookupError_(i18n.translate_text(
            "Δώσε στόχο έως 2048 χαρακτήρες.", lang))
    resolved = type_ if type_ in TYPES else detect_type(target)
    ctx = modules.begin_scan(profile, resolved)
    modules.allowed("local_analysis")
    modules.allowed("search_links")
    try:
        if resolved == "plate":
            result = await _lookup_plate(target, country)
        else:
            result = await LOOKUP_FUNCS[resolved](target)
    except LookupError_ as e:
        raise LookupError_(i18n.translate_text(str(e), lang)) from e
    # Dork packs + dark-web mention links (manual links only).
    if modules.allowed("dork_packs"):
        result.setdefault("sections", []).append({
            "title": "Dork packs (Google/Bing/Yandex, χειροκίνητα)",
            "items": [], "links": modules.dork_links(
                result.get("target", target), resolved, lang)})
    if modules.allowed("darkweb_mentions"):
        result.setdefault("sections", []).append({
            "title": "Dark-web αναφορές (μόνο δημόσιο ευρετήριο)",
            "items": [{"label": "Ahmia (δημόσιο ευρετήριο .onion)",
                       "value": "Μόνο σύνδεσμος αναζήτησης στο δημόσιο "
                                "ευρετήριο Ahmia. Δεν γίνεται πρόσβαση σε "
                                ".onion υπηρεσίες από αυτό το εργαλείο· "
                                "αναφορά δεν αποδεικνύει εμπλοκή.",
                       "status": "unknown"}],
            "links": modules.darkweb_links(result.get("target", target), lang)})
    scan = ctx.summary(lang)
    result["scan"] = scan
    result["profile"] = scan["profile"]
    result.setdefault("sections", []).append({
        "title": "Προφίλ σάρωσης & modules",
        "items": [
            {"label": "Προφίλ σάρωσης",
             "value": f"{scan['profile_name']} ({scan['profile']})"},
            {"label": "Modules που χρησιμοποιήθηκαν",
             "value": ", ".join(m["name"] for m in scan["modules_used"])
                      or "—"},
            {"label": "Modules που παραλείφθηκαν",
             "value": "; ".join(
                 f"{m['name']}: {m['reason_label']}"
                 for m in scan["modules_skipped"]) or "Κανένα"},
        ],
        "links": []})
    result["source_status"] = _source_status(result, ctx, lang)
    result["next_steps"] = _next_steps(result)
    translated = i18n.translate_result(result, lang)
    # Scan metadata is already in the requested language; keep it exact.
    translated["scan"] = scan
    translated["profile"] = scan["profile"]
    if lang == "en":
        for step in translated.get("next_steps", []):
            step["label"] = i18n.translate_text(step.get("label", ""), lang)
            step["detail"] = i18n.translate_text(step.get("detail", ""), lang)
        for src in translated.get("source_status", []):
            src["name"] = i18n.translate_text(src.get("name", ""), lang)
    return translated


def _source_status(result: dict, ctx=None, lang: str = "el") -> list[dict]:
    """Per-source badges: answered / failed / link-only / local, plus
    honest skipped badges (disabled / profile / requires-key)."""
    caveats = " ".join(result.get("caveats", []))
    out = []
    for source in result.get("sources", []):
        core = source.split("(")[0].strip()
        if "σύνδεσμ" in source or "χειροκίνητ" in source:
            status = "link-only"
        elif "τοπικά" in source:
            status = "local"
        elif core and core in caveats and "δεν απάντησε" in caveats:
            status = "failed"
        else:
            status = "answered"
        out.append({"name": source, "status": status})
    if ctx is not None:
        names = {m["id"]: (m["name_en"] if lang == "en" else m["name_el"])
                 for m in modules.MODULES}
        status_by_reason = {"disabled": "disabled",
                            "profile_passive": "skipped-profile",
                            "profile_fast": "skipped-profile",
                            "requires_key": "requires-key"}
        for module_id, reason in ctx.skipped.items():
            out.append({"name": names.get(module_id, module_id),
                        "status": status_by_reason.get(reason, "skipped-profile"),
                        "module": module_id, "reason": reason})
    return out


_NEXT_STEP_TEXT = {
    "phone": ("Έλεγξε τον τρέχοντα πάροχο (foritotita.gr)",
              "Για ελληνικούς αριθμούς κατάγραψε χειροκίνητα πάροχο φορητότητας/αρχικής εκχώρησης."),
    "url": ("Καταγραφή ως αποδεικτικό",
            "Διατήρησε HTML/screenshot με SHA-256 πριν αλλάξει η σελίδα."),
    "domain": ("Έρευνα IP/υποτομέων",
               "Τρέξε pivots για A/AAAA και υποτομείς από πιστοποιητικά."),
    "email": ("Έρευνα domain και username",
              "Το domain και το τοπικό μέρος είναι pivots υψηλής αξίας."),
    "username": ("Επαλήθευση προφίλ χειροκίνητα",
                 "Τα «πιθανά» προφίλ χρειάζονται χειροκίνητη επιβεβαίωση ταυτότητας."),
    "person": ("Έλεγχος υποψήφιων λογαριασμών",
               "Τρέξε τα υποψήφια usernames και τις αναζητήσεις πλατφορμών· ομώνυμοι είναι συχνοί."),
    "ip": ("Έλεγχος hostnames/abuse επαφής",
           "Reverse DNS και επαφή abuse οδηγούν σε πάροχο/υποδομή."),
    "wallet": ("Ακολουθία αντισυμβαλλομένων",
               "Οι αντισυμβαλλόμενοι είναι pivots· διεύθυνση δεν ταυτοποιεί πρόσωπο."),
    "iban": ("Διασταύρωση με έγγραφα υπόθεσης",
             "Το mod-97 δεν αποδεικνύει ύπαρξη λογαριασμού ή κάτοχο."),
    "taxid": ("Έρευνα εταιρείας/ΓΕΜΗ",
              "Από την επωνυμία VIES τρέξε έρευνα εταιρείας και χειροκίνητο ΓΕΜΗ."),
    "company": ("Έρευνα ΑΦΜ/VAT",
                "Εντόπισε ΑΦΜ από ΓΕΜΗ/έγγραφα και επαλήθευσέ το στο VIES."),
    "plate": ("Έλεγχος OpenCar/επίσημης πηγής χώρας",
              "Κατάγραψε χειροκίνητα κατάσταση/ασφάλιση/ΚΤΕΟ· η πινακίδα δεν ταυτοποιεί κάτοχο."),
    "vin": ("Διασταύρωση VIN με έγγραφα/πινακίδα",
            "Σύγκρινε το VIN με άδεια κυκλοφορίας και φυσική σήμανση οχήματος."),
    "hash": ("Ταύτιση και δημόσιες βάσεις",
             "Έλεγξε ταύτιση σε αποθηκευμένο υλικό και VirusTotal/MalwareBazaar χειροκίνητα."),
    "image": ("Reverse image search",
              "Χειροκίνητος έλεγχος Lens/TinEye/Yandex και τεκμηρίωση EXIF ως ένδειξης."),
    "file": ("Ταύτιση hash",
             "Αναζήτησε το SHA-256 σε αποθηκευμένο υλικό και δημόσιες βάσεις."),
}


def _next_steps(result: dict) -> list[dict]:
    steps = []
    text = _NEXT_STEP_TEXT.get(result.get("type", ""))
    if text:
        steps.append({"label": text[0], "detail": text[1], "priority": 1})
    for entity in (result.get("entities") or [])[1:4]:
        steps.append({
            "label": f"Pivot: {entity.get('type')} {entity.get('value')}",
            "detail": "Σχετική οντότητα από τα ευρήματα — τρέξε την ως ξεχωριστή έρευνα στην ίδια υπόθεση.",
            "priority": 2,
            "pivot_type": entity.get("type"), "pivot_value": entity.get("value"),
        })
    return steps
