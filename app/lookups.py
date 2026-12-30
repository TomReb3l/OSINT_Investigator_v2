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
import re
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlparse

import httpx
import phonenumbers
from phonenumbers import PhoneNumberType, geocoder, timezone as pn_timezone

from . import api_usage, darkweb, deep, i18n, keyed_sources, modules, plate as plate_mod, provider_status, registry, social
from . import (address_lists, extra_sources, entity_resolution, lookalikes,
               platforms, sanctions, tron)
from .paths import VERSION, http_client_kwargs, proxy_from_env

try:
    import dns.asyncresolver
    import dns.exception
    import dns.resolver
except Exception:  # pragma: no cover
    dns = None

UA = {"User-Agent": f"OSINT-Investigator/{VERSION} (public-source research tool)"}
TIMEOUT = httpx.Timeout(10.0, connect=5.0)
TYPES = ("username", "email", "domain", "ip", "phone", "url", "wallet", "iban",
         "taxid", "company", "hash", "plate", "vin", "person", "onion",
         "darkweb")
MAX_JSON_BYTES = 1024 * 1024

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$")
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9._\-]{2,64}$")
DEMO_WALLET = "1111111111111111111114oLvT2"
ETH_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
BTC_BECH32_RE = re.compile(r"^bc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{11,71}$", re.IGNORECASE)
class _ModuleSkipped(Exception):
    pass


class LookupError_(ValueError):
    """User-facing validation error (HTTP 400)."""


# ------------------------------------------------------- wallet validation
_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


# --- Offline checksum validation of wallet addresses and IBANs ---
def _base58_decode(address: str, alphabet: str = _B58_ALPHABET) -> bytes | None:
    try:
        n = 0
        for ch in address:
            n = n * 58 + alphabet.index(ch)
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
        pad = len(address) - len(address.lstrip(alphabet[0]))
        return b"\x00" * pad + raw
    except Exception:
        return None


def _base58check_version(address: str,
                         alphabet: str = _B58_ALPHABET) -> int | None:
    """Version byte of a 25-byte base58check address, else None."""
    raw = _base58_decode(address, alphabet)
    if raw is None or len(raw) != 25:
        return None
    payload, checksum = raw[:21], raw[21:]
    digest = hashlib.sha256(hashlib.sha256(payload).digest()).digest()
    return raw[0] if digest[:4] == checksum else None


_XRP_ALPHABET = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"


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


def _bech32_valid(address: str, hrp: str = "bc") -> bool:
    """SegWit/Taproot bech32/bech32m address for the given HRP."""
    addr = address.lower()
    if not addr.startswith(hrp + "1") or len(addr) < 14 or len(addr) > 74:
        return False
    data_part = addr[len(hrp) + 1:]
    if any(c not in _BECH32_CHARSET for c in data_part):
        return False
    hrp_expand = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    values = [_BECH32_CHARSET.index(c) for c in data_part]
    # First data value is the witness version: 0 -> bech32 (const 1),
    # 1 (taproot) -> bech32m (const 0x2bc830a3).
    polymod = _bech32_polymod(hrp_expand + values)
    if values and values[0] == 0:
        return polymod == 1
    if values and values[0] == 1:
        return polymod == 0x2bc830a3
    return False


def normalize_wallet_target(target: str) -> str:
    """Strip wallet URI schemes / whitespace users paste from apps/QR."""
    t = re.sub(r"\s+", "", (target or "").strip())
    t = re.sub(r"^(?:bitcoin|ethereum|litecoin|dogecoin|tron|solana|ripple):",
               "", t, flags=re.IGNORECASE)
    return t.split("?")[0]


def classify_wallet(target: str) -> str | None:
    """Chain id if the target is a checksum-valid wallet address.

    BTC/ETH plus the chains most seen in fraud reports: TRON (USDT),
    LTC, DOGE, XRP and SOL.  Before v2.24.1 only BTC/ETH were known,
    so e.g. a TRON address fell through to a username scan and the
    investigator saw «no results».
    """
    t = normalize_wallet_target(target)
    if ETH_RE.match(t):
        return "eth"
    if BTC_BECH32_RE.match(t) and _bech32_valid(t):
        return "btc"
    if re.match(r"^ltc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{11,71}$", t,
                re.IGNORECASE) and _bech32_valid(t, "ltc"):
        return "ltc"
    version = _base58check_version(t) if 26 <= len(t) <= 35 else None
    if version is not None:
        chain = {0x00: "btc", 0x05: "btc", 0x30: "ltc", 0x32: "ltc",
                 0x1e: "doge", 0x41: "trx"}.get(version)
        if chain:
            return chain
    if t.startswith("r") and 25 <= len(t) <= 35 and \
            _base58check_version(t, _XRP_ALPHABET) == 0x00:
        return "xrp"
    # Solana: base58-encoded 32-byte public key, no checksum exists.
    if 40 <= len(t) <= 44 and re.fullmatch(
            r"[1-9A-HJ-NP-Za-km-z]+", t):
        raw = _base58_decode(t)
        if raw is not None and len(raw) == 32:
            return "sol"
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


# Country-specific length (when known) plus the mod-97 checksum.
def is_valid_iban(target: str) -> bool:
    iban = normalize_iban(target)
    expected = IBAN_LENGTHS.get(iban[:2])
    if expected is not None and len(iban) != expected:
        return False
    return iban_mod97_valid(iban)


def format_iban(iban: str) -> str:
    return " ".join(iban[i:i + 4] for i in range(0, len(iban), 4))


DOTTED_QUAD_RE = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")


MALFORMED_IP_AS_USERNAME = (
    "Η τιμή έχει μορφή διεύθυνσης IPv4 αλλά δεν είναι έγκυρη, οπότε δεν "
    "αναζητείται ως username. Διόρθωσέ την ή διάλεξε την καρτέλα «Domain / IP».")


def is_malformed_dotted_quad(value: str) -> bool:
    """Four groups of 1-3 digits that do not form a valid IPv4 address."""
    t = (value or "").strip()
    if not DOTTED_QUAD_RE.fullmatch(t):
        return False
    try:
        ipaddress.IPv4Address(t)
    except ValueError:
        return True
    return False


# Guesses what kind of target was typed. The order of the tests matters: the
# more specific formats are tried first.
def detect_type(target: str) -> str:
    t = target.strip()
    if darkweb.is_onion_target(t):
        return "onion"
    if re.match(r"^https?://", t, re.IGNORECASE) and urlparse(t).hostname:
        return "url"
    if EMAIL_RE.match(t):
        return "email"
    try:
        ipaddress.ip_address(t)
        return "ip"
    except ValueError:
        pass
    if DOTTED_QUAD_RE.fullmatch(t):
        # Four dot-separated numbers are an IPv4 *attempt* (999.999.999.999,
        # 256.1.1.1): keep it an IP so the explicit IP validation rejects it
        # instead of silently falling through to a username investigation.
        return "ip"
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
    # v2.25.1: a bare name/surname is a person search, never a username
    # error. Greek (any case, tonos, hyphen/apostrophe) always; Latin
    # Titlecase/ALL-CAPS or accented/apostrophe/hyphenated-capitalised
    # names too (Papadopoulos, PAPADOPOULOS, O'Brien, Jean-Luc). A lowercase
    # Latin token without spaces (torvalds, demo-investigator, user_1)
    # stays a username — use the Username card to force that reading.
    # v2.29.0: any non-Latin Unicode script (Greek, Cyrillic, Arabic,
    # Hebrew, Armenian, Georgian, CJK, kana, Hangul, ...) is a person
    # name suggestion, never a username. Username only by explicit card.
    if re.fullmatch(r"[^\W\d_]+(?:[-'\u2019][^\W\d_]+)*", t, re.UNICODE) and \
            any(ord(c) > 127 and c.isalpha() for c in t):
        return "company" if social.looks_like_company(t) else "person"
    if re.fullmatch(r"[^\W\d_]+(?:[-'\u2019][^\W\d_]+)*", t, re.UNICODE):
        letters = [c for c in t if c.isalpha()]
        accented = any(ord(c) > 127 for c in letters)
        capitalised = t[:1].isupper() and (t[1:].islower() or t.isupper()
                                           or "-" in t or "'" in t
                                           or "\u2019" in t)
        if len(letters) >= 2 and (accented or capitalised):
            return "person"
    return "username"


# Manual-search links. These are only shown to the investigator; the app does
# not fetch them.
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


# Goes through capture.safe_get, which blocks internal addresses (SSRF) and
# limits the response size.
async def _get_json(client: httpx.AsyncClient, url: str, **kw):
    from . import capture
    r = await capture.safe_get(client, url, headers=kw.get("headers"),
                               params=kw.get("params"),
                               max_bytes=MAX_JSON_BYTES,
                               proxy_resolves=bool(proxy_from_env()))
    r.raise_for_status()
    return r.json()


# A source that does not answer means "unknown", never "not found". Keep that
# distinction in every lookup.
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


def _carrier_family(name: str) -> str:
    """Normalise Greek carrier names for prefix-vs-reported comparison."""
    n = (name or "").lower()
    if any(x in n for x in ("cosmote", "telekom", "ote", "οτε")):
        return "cosmote"
    if "vodafone" in n:
        return "vodafone"
    if any(x in n for x in ("nova", "wind", "q telecom", "qtelecom")):
        return "nova"
    return ""


async def _run_free_optional(module_id: str, provider: str, factory):
    """Free-optional source: runs only if admin configured a key and the
    module is enabled; silent otherwise (no requires-key prompt)."""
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

    def tag(item, status):
        item.update({"provider": "Wayback Machine", "module": "wayback",
                     "provider_status": status})
        return item

    try:
        data = await _get_json(
            client, "https://archive.org/wayback/available",
            params={"url": target_url})
        closest = ((data or {}).get("archived_snapshots") or {}).get("closest") or {}
        if closest.get("available"):
            items.append(tag({
                "label": "Wayback — πλησιέστερη καταγραφή",
                "value": f"{_fmt_ts14(str(closest.get('timestamp', '')))} · HTTP {closest.get('status', '?')}",
                "url": closest.get("url", ""),
            }, "success"))
        else:
            items.append(tag({"label": "Wayback — πλησιέστερη καταγραφή",
                              "value": "Δεν βρέθηκε καταγραφή στο Wayback Machine",
                              "status": "not-found"}, "no-result"))
    except Exception as exc:
        items.append(tag({"label": "Wayback Machine",
                          "value": "Άγνωστο — η πηγή δεν απάντησε",
                          "status": "unknown"},
                         _provider_error_status(exc)))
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
            cdx_status = "success"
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
                    # Count/first are known, last capture is not: partial,
                    # never silently presented as complete (QA-011).
                    cdx_status = "partial"
                    caveats.append(_source_failed_caveat(
                        "Wayback Machine (CDX τελευταία καταγραφή)"))
            items.append(tag({"label": "Wayback — καταγραφές (CDX)",
                              "value": f"Πλήθος: {count_text} · πρώτη: {_fmt_ts14(summary['first'])}"
                                       f" · τελευταία: {_fmt_ts14(last)}"},
                             cdx_status))
        else:
            items.append(tag({"label": "Wayback — καταγραφές (CDX)",
                              "value": "Καμία καταγραφή",
                              "status": "not-found"}, "no-result"))
    except Exception as exc:
        items.append(tag({"label": "Wayback — καταγραφές (CDX)",
                          "value": "Άγνωστο — η πηγή δεν απάντησε",
                          "status": "unknown"},
                         _provider_error_status(exc)))
        caveats.append(_source_failed_caveat("Wayback Machine (CDX)"))
    return items


def _items_status_entry(name: str, items: list[dict], module: str = "",
                        detail: str = "") -> dict:
    """One authoritative entry aggregated from tagged sub-check items."""
    statuses = [i.get("provider_status") for i in items or []
                if i.get("provider_status")]
    entry = {"name": name,
             "status": (provider_status.aggregate_status(statuses)
                        if statuses else "skipped")}
    if module:
        entry["module"] = module
    parts = [detail] if detail else []
    if statuses:
        parts.append(", ".join(statuses))
    if parts:
        entry["detail"] = "; ".join(parts)
    return entry


async def _urlscan_items(client: httpx.AsyncClient, query: str,
                         caveats: list[str]) -> tuple[list[dict], str]:
    """urlscan.io search summary + explicit provider status.

    The status is the single source of truth for source badges/summary:
    success / no-result / timeout / unavailable / skipped / failed.
    """
    if not modules.allowed("urlscan"):
        return [], "skipped"
    key = modules.api_key("urlscan")
    headers = {"API-Key": key} if key else {}
    try:
        from . import capture as _capture
        _r = await _capture.safe_get(
            client, "https://urlscan.io/api/v1/search/",
            params={"q": query, "size": "10" if key else "3"},
            headers=headers, max_bytes=MAX_JSON_BYTES,
            proxy_resolves=bool(proxy_from_env()))
        if key:  # only keyed calls count against the key quota
            api_usage.record("urlscan", _r.status_code, getattr(_r, "headers", None))
        _r.raise_for_status()
        data = _r.json()
    except Exception as e:
        caveats.append(_source_failed_caveat("urlscan.io"))
        status = _provider_error_status(e)
        return ([{"label": "urlscan.io (δημόσια αναζήτηση)",
                  "value": "Άγνωστο — η πηγή δεν απάντησε",
                  "status": "unknown", "provider": "urlscan.io",
                  "module": "urlscan", "provider_status": status}],
                status)
    summary = parse_urlscan(data)
    if not summary["total"]:
        return ([{"label": "urlscan.io (δημόσια αναζήτηση)",
                  "value": "Δεν βρέθηκαν δημόσιες σαρώσεις",
                  "status": "not-found", "provider": "urlscan.io",
                  "module": "urlscan", "provider_status": "no-result"}],
                "no-result")
    value = f"{summary['total']} δημόσιες σαρώσεις"
    if summary["latest_time"]:
        value += f" · τελευταία: {summary['latest_time']}"
    if summary["latest_ip"]:
        value += f" · IP τότε: {summary['latest_ip']}"
    if summary["latest_title"]:
        value += f" · τίτλος: {summary['latest_title'][:80]}"
    item = {"label": "urlscan.io (δημόσια αναζήτηση)", "value": value,
            "provider": "urlscan.io", "module": "urlscan",
            "provider_status": "success"}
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
                          "provider": "urlscan.io", "module": "urlscan",
                          "provider_status": "success",
                          "value": ", ".join(servers[:6])})
    return items, "success"


# ---------------------------------------------------------------- DNS helpers
PROVIDER_STATUSES = provider_status.PROVIDER_STATUSES

def _provider_error_status(exc: Exception) -> str:
    """Evidence-based provider classification; no timeout/provider change."""
    if dns is not None and isinstance(exc, dns.exception.Timeout):
        return "timeout"
    return provider_status.classify_exception(exc)

def _aggregate_provider_status(statuses: list[str]) -> str:
    """QA-011 aggregate: data + failure/skip = partial (see
    provider_status.aggregate_status for the full rule)."""
    return provider_status.aggregate_status(statuses)


async def dns_records_provider_status(domain: str, rtype: str) -> tuple[list[str], str]:
    """(records, status). NXDOMAIN/no-answer is no-result; resolver or
    network failure is timeout/unavailable/failed; disabled is skipped.
    Native resolver first, DNS-over-HTTPS fallback as before."""
    if not modules.allowed("dns"):
        return [], "skipped"
    if dns is not None:
        try:
            resolver = dns.asyncresolver.Resolver()
            resolver.lifetime = 6
            answer = await resolver.resolve(domain, rtype)
            out = []
            for rdata in answer:
                if rtype == "MX":
                    exchange = str(rdata.exchange).strip()
                    out.append(f"{rdata.preference} {exchange}" if exchange == "."
                               else f"{rdata.preference} {exchange.rstrip('.')}")
                elif rtype == "TXT":
                    out.append("".join(x.decode(errors="ignore") for x in rdata.strings))
                else:
                    out.append(str(rdata).rstrip("."))
            return out, ("success" if out else "no-result")
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return [], "no-result"
        except dns.resolver.NoNameservers:
            pass  # unavailable natively; DoH fallback may still answer
        except Exception:
            pass  # fall through to DNS-over-HTTPS, as before
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT, headers=UA, **http_client_kwargs()) as client:
            data = await _get_json(
                client, "https://dns.google/resolve",
                params={"name": domain, "type": rtype},
                headers={"Accept": "application/dns-json"},
            )
        code = data.get("Status")
        if code == 3:
            return [], "no-result"
        if code in (2, 5):
            return [], "unavailable"
        if code != 0:
            return [], "failed"
        records = [a["data"].strip('"') for a in data.get("Answer", [])]
        return records, ("success" if records else "no-result")
    except Exception as exc:
        return [], _provider_error_status(exc)

async def dns_records_status(domain: str, rtype: str) -> tuple[list[str], bool]:
    """Compatibility wrapper: bool means result is unknown (not a real
    empty answer). Structured callers use dns_records_provider_status."""
    records, status = await dns_records_provider_status(domain, rtype)
    return records, status not in ("success", "no-result")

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


# --- One lookup_* function per target type. Each returns the same result dict:
# target, type, summary, sections, sources, caveats ... ---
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
        raise LookupError_("Δεν αναγνωρίστηκε έγκυρος τηλεφωνικός αριθμός. Δώσε τον με κωδικό χώρας, π.χ. +1 202-555-0123.")
    valid = phonenumbers.is_valid_number(number)
    possible = phonenumbers.is_possible_number(number)
    if not possible:
        raise LookupError_("Ο αριθμός δεν έχει έγκυρο μήκος/μορφή για τη χώρα του.")
    e164 = phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.E164)
    national = phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.NATIONAL)
    international = phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    region = phonenumbers.region_code_for_number(number) or "—"
    description = geocoder.description_for_number(number, "el") or geocoder.description_for_number(number, "en")
    # The region name comes from the geocoder in Greek (canonical); remember
    # its English counterpart so English mode shows a real place name.
    i18n.learn(geocoder.description_for_number(number, "el"),
               geocoder.description_for_number(number, "en"))
    tz = ", ".join(pn_timezone.time_zones_for_number(number))
    ntype = TYPE_EL.get(phonenumbers.number_type(number), "Άγνωστος τύπος")
    national_digits = str(number.national_number)

    country_names = {"US": "ΗΠΑ (USA)", "GR": "Ελλάδα (Greece)",
                     "GB": "Ηνωμένο Βασίλειο (UK)", "DE": "Γερμανία",
                     "FR": "Γαλλία", "IT": "Ιταλία", "ES": "Ισπανία",
                     "CY": "Κύπρος", "AL": "Αλβανία", "BG": "Βουλγαρία",
                     "TR": "Τουρκία"}
    country_label = country_names.get(region, description or region)
    place_label = (f"{country_label} · {description}"
                   if description and description not in country_label
                   else country_label)
    items = [
        {"label": "E.164", "value": e164},
        {"label": "Εθνική μορφή", "value": national},
        {"label": "Διεθνής μορφή", "value": international},
        {"label": "Χώρα / περιοχή", "value": f"{place_label} ({region}, +{number.country_code})"},
        {"label": "Τύπος", "value": ntype},
        {"label": "Εγκυρότητα", "value": "Έγκυρος αριθμός" if valid else "Πιθανός αλλά όχι πλήρως έγκυρος για τη χώρα"},
    ]
    if tz:
        items.append({"label": "Ζώνη ώρας", "value": tz})
    # NANP fictional range 555-0100..555-0199 (e.g. +1 202-555-0123):
    # valid format + USA country, but synthetic — no subscriber.
    if (number.country_code == 1 and len(national_digits) == 10
            and national_digits[3:6] == "555"
            and national_digits[6:8] == "01"):
        items.append({"label": "Συνθετικός αριθμός DEMO (ΗΠΑ)",
                      "value": "555-01xx είναι δεσμευμένο πλασματικό εύρος "
                               "ΗΠΑ για παραδείγματα/DEMO· έγκυρη μορφή και "
                               "χώρα ΗΠΑ, χωρίς συνδρομητή ή πάροχο."})
    if re.search(r"(\d)\1{5,}$", national_digits) or national_digits.endswith("000000"):
        items.append({"label": "Πιθανός πλασματικός/μη εκχωρημένος αριθμός", "value": "Η μορφή μπορεί να είναι έγκυρη, αλλά τα επαναλαμβανόμενα/μηδενικά ψηφία δείχνουν πιθανό DEMO ή μη εκχωρημένο αριθμό· η εγκυρότητα μορφής δεν αποδεικνύει συνδρομητή."})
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
    # Free-optional phone validation (v2.17.0): only when admin configured
    # a key + module enabled; silent without key. The number is sent to
    # the provider (third party, no target contact => passive profile OK;
    # admin can disable the module for sensitive cases). Quick search uses
    # the same lookup, same rule as other keyed sources.
    phone_sources = []
    prefix_carrier = ""
    if region == "GR" and national_digits.startswith("69"):
        prefix_carrier = GR_MOBILE_CARRIERS.get(national_digits[:3], "")
    for module_id, provider, label, factory in (
            ("abstractapi_phone", "abstractapi", "AbstractAPI",
             lambda: keyed_sources.abstractapi_phone_items(e164, region)),
            ("ipqs_phone", "ipqualityscore", "IPQualityScore",
             lambda: keyed_sources.ipqs_phone_items(e164, region))):
        prov_items = await _run_free_optional(module_id, provider, factory)
        if not prov_items:
            continue
        reported = keyed_sources.reported_carrier(prov_items)
        if reported and prefix_carrier:
            fam_r, fam_p = _carrier_family(reported), _carrier_family(prefix_carrier)
            if reported.casefold() not in prefix_carrier.casefold() and (not fam_r or not fam_p or fam_r != fam_p):
                prov_items.append({
                    "provider": "Σύγκριση παρόχου (τοπικά)",
                    "provider_status": "local",
                    "check": {"kind": "local", "network_request": False,
                              "provider_answered": False,
                              "method": "prefix-carrier-compare"},
                    "label": f"{label} — σύγκριση με αρχική εκχώρηση",
                    "value": f"Ο πάροχος όπως αναφέρεται ({reported}) διαφέρει "
                             f"από την αρχική εκχώρηση προθέματος "
                             f"({prefix_carrier}) — πιθανή φορητότητα ή σφάλμα/παλιά καταχώριση τρίτης πηγής, όχι "
                             "βεβαιότητα. Επιβεβαίωση τρέχοντος παρόχου "
                             "μόνο μέσω foritotita.gr."})
            elif fam_r and fam_p:
                prov_items.append({
                    "provider": "Σύγκριση παρόχου (τοπικά)",
                    "provider_status": "local",
                    "check": {"kind": "local", "network_request": False,
                              "provider_answered": False,
                              "method": "prefix-carrier-compare"},
                    "label": f"{label} — σύγκριση με αρχική εκχώρηση",
                    "value": "Συμφωνεί με την αρχική εκχώρηση προθέματος — "
                             "αυτό δεν αποδεικνύει τον τρέχοντα πάροχο· "
                             "για Ελλάδα επιβεβαίωση μέσω foritotita.gr."})
        sections.insert(1, {
            "title": f"Επικύρωση τηλεφώνου ({label}, με API key)",
            "items": prov_items, "links": []})
        phone_sources.append(f"{label} Phone API" if label == "AbstractAPI"
                             else f"{label} Phone Validation API")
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
        "caveats": ([
            "Ο αριθμός στάλθηκε σε τρίτο πάροχο επικύρωσης τηλεφώνου "
            "(" + ", ".join(phone_sources) + ") επειδή ο διαχειριστής "
            "ρύθμισε API key και το module είναι ενεργό. Ο πάροχος που "
            "αναφέρεται δεν εγγυάται τρέχοντα/φορητότητα· για ελληνικούς "
            "αριθμούς επιβεβαίωση μόνο μέσω foritotita.gr. Για ευαίσθητες "
            "υποθέσεις ο admin απενεργοποιεί το module.",
        ] if phone_sources else []) + [
            "Η ένδειξη παρόχου βασίζεται στην αρχική εκχώρηση του προθέματος. Λόγω φορητότητας, ο τρέχων πάροχος μπορεί να διαφέρει — για ελληνικούς αριθμούς έλεγξε το foritotita.gr και κατάγραψε χειροκίνητα το αποτέλεσμα.",
            "Δεν γίνεται ταυτοποίηση κατόχου. Οι σύνδεσμοι ανοίγουν δημόσιες αναζητήσεις/υπηρεσίες τρίτων.",
            "Το άνοιγμα WhatsApp/Telegram/Viber/Signal μπορεί να δείξει αν ο αριθμός είναι εγγεγραμμένος εκεί — η ύπαρξη λογαριασμού δεν επιβεβαιώνεται χωρίς άνοιγμα της εφαρμογής· χρησιμοποίησέ το υπεύθυνα και τεκμηριωμένα.",
            "Η ανάλυση αριθμού γίνεται τοπικά· οι σύνδεσμοι αναζήτησης απαιτούν διαδίκτυο.",
        ],
        "provider_status": [
            provider_status.local_entry(
                "phonenumbers (Google libphonenumber data)",
                detail="μορφή/χώρα/τύπος/αρχική εκχώρηση χωρίς δίκτυο",
                module="local_analysis", method="libphonenumber"),
            provider_status.manual_entry(
                "Δημόσιες αναζητήσεις τηλεφώνου", count=len(links),
                detail="χειροκίνητοι σύνδεσμοι"
                       + (" + foritotita.gr (CAPTCHA)" if foritotita else ""))],
        "sources": ["phonenumbers (Google libphonenumber data)",
                    "Δημόσιες μηχανές αναζήτησης (σύνδεσμοι)"] + phone_sources,
        "entities": [{"type": "phone", "value": e164}],
    }


# ---------------------------------------------------------------- username
# Automatic checks: reliable=True only where a public API or verified
# status/body response distinguishes existing/nonexistent without sign-in
# or CAPTCHA. Platforms that answer 200/block bots for both existing and
# nonexistent profiles (Reddit, X, Instagram, TikTok, YouTube,
# Telegram, Twitch, Pinterest, Medium, Steam, Spotify, SoundCloud,
# Flickr, Gravatar, About.me) are MANUAL-ONLY since v2.31.15: a soft-200
# "possible" misled investigators (e.g. kofas13), so no automatic
# found/possible is ever reported for them. Hacker News profile HTML is NOT reliable (HTTP 200 with
# "No such user."), so HN is checked through the official Firebase API:
# a user object with the exact case-sensitive id means found, JSON null
# means not found, anything else is unknown. Other reliable platforms
# also get soft-404 body/redirect checks below.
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
    ("Roblox", "https://www.roblox.com/search/users?keyword={u}", True),
]
# Manual-only: soft-200/unreliable auto answers, sign-in walls,
# CAPTCHA/bot distortion, numeric-ID-only
# profiles, or adult platforms where only existence of the link is shown
# with a neutral label. Verified/unreliable behaviour noted in README.
MANUAL_PROFILE_LINKS = [
    ("Bluesky (χειροκίνητος έλεγχος)", "https://bsky.app/profile/{u}.bsky.social"),
    ("Reddit (χειροκίνητος έλεγχος)", "https://www.reddit.com/user/{u}"),
    ("X (Twitter) (χειροκίνητος έλεγχος)", "https://x.com/{u}"),
    ("Instagram (χειροκίνητος έλεγχος)", "https://www.instagram.com/{u}/"),
    ("TikTok (χειροκίνητος έλεγχος)", "https://www.tiktok.com/@{u}"),
    ("YouTube (χειροκίνητος έλεγχος)", "https://www.youtube.com/@{u}"),
    ("Telegram (χειροκίνητος έλεγχος)", "https://t.me/{u}"),
    ("Twitch (χειροκίνητος έλεγχος)", "https://www.twitch.tv/{u}"),
    ("Pinterest (χειροκίνητος έλεγχος)", "https://www.pinterest.com/{u}/"),
    ("Medium (χειροκίνητος έλεγχος)", "https://medium.com/@{u}"),
    ("Steam (χειροκίνητος έλεγχος)", "https://steamcommunity.com/id/{u}"),
    ("Spotify (χειροκίνητος έλεγχος)", "https://open.spotify.com/user/{u}"),
    ("SoundCloud (χειροκίνητος έλεγχος)", "https://soundcloud.com/{u}"),
    ("Flickr (χειροκίνητος έλεγχος)", "https://www.flickr.com/people/{u}/"),
    ("Gravatar (χειροκίνητος έλεγχος)", "https://gravatar.com/{u}"),
    ("About.me (χειροκίνητος έλεγχος)", "https://about.me/{u}"),
    ("Facebook (χειροκίνητος έλεγχος)", "https://www.facebook.com/{u}"),
    ("LinkedIn (χειροκίνητος έλεγχος)", "https://www.linkedin.com/in/{u}/"),
    ("Snapchat (χειροκίνητος έλεγχος)", "https://www.snapchat.com/add/{u}"),
    ("Threads (χειροκίνητος έλεγχος)", "https://www.threads.net/@{u}"),
    ("VK (χειροκίνητος έλεγχος)", "https://vk.com/{u}"),
    ("OK.ru (χειροκίνητος έλεγχος)", "https://ok.ru/{u}"),
    ("Discord (χειροκίνητος έλεγχος — θέλει αριθμητικό ID, όχι username)", "https://discord.com/app"),
    ("Strava (χειροκίνητος έλεγχος — αναζήτηση αθλητή)", "https://www.strava.com/athletes/search?query={u}"),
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
def _manual_platform_name(label: str) -> str:
    return re.sub(r"\s*\(χειροκίνητος έλεγχος.*\)$", "", label).strip()


def social_platform_config(username: str = "",
                           auto_items: list[dict] | None = None) -> dict:
    """QA-018 authoritative social platform config/status data.

    Single backend source for auto vs manual platforms and their counts;
    the UI must not hard-code its own list/counts.  Manual platforms are
    status ``manual`` (never found/possible/answered); auto platforms
    carry the actual check outcome when items are supplied, else
    ``skipped`` (not run yet / module off).
    """
    by_label = {i.get("label"): i for i in (auto_items or [])}
    outcome = {"found": "success", "not-found": "no-result",
               "unknown": "failed", "possible": "partial"}
    auto = []
    for name, tpl, _reliable in PLATFORMS:
        item = by_label.get(name) or {}
        auto.append({
            "name": name, "mode": "auto",
            "url": tpl.format(u=quote(username)) if username else tpl,
            "check_status": item.get("status", "skipped"),
            "provider_status": item.get("provider_status") or
                               outcome.get(item.get("status"), "skipped")})
    manual = [{"name": _manual_platform_name(label), "mode": "manual",
               "url": tpl.format(u=quote(username)) if username else tpl,
               "check_status": "manual", "provider_status": "manual"}
              for label, tpl in MANUAL_PROFILE_LINKS]
    return {"auto": auto, "manual": manual,
            "counts": {"auto": len(auto), "manual": len(manual),
                       "total": len(auto) + len(manual),
                       "found": sum(1 for x in auto
                                    if x["check_status"] == "found"),
                       "not_found": sum(1 for x in auto
                                        if x["check_status"] == "not-found"),
                       "unknown": sum(1 for x in auto
                                      if x["check_status"] == "unknown")}}


_SOFT_NOT_FOUND_MARKERS = (
    "no such user", "user not found", "profile not found",
    "account not found", "page not found", "404: page not found",
    "this account doesn't exist", "this account does not exist",
    "sorry, this page isn't available", "there's nothing here",
    "player not found", "member not found",
)


def _soft_not_found(text: str) -> bool:
    """Strong not-found wording in title/headings (soft-404 pages).

    Only title/h1/h2 text is inspected, so a real profile whose bio
    happens to contain such a phrase is not downgraded.
    """
    head = re.findall(r"<(?:title|h1|h2)[^>]*>(.*?)</(?:title|h1|h2)>",
                      text or "", flags=re.I | re.S)
    blob = re.sub(r"<[^>]+>", " ", " ".join(head)).lower()
    blob = " ".join(blob.split())
    return any(marker in blob for marker in _SOFT_NOT_FOUND_MARKERS)


def hacker_news_status(data, username: str) -> str:
    """Official HN Firebase user payload -> found/not-found/unknown.

    Usernames are case-sensitive and only users with public activity are
    in the API. JSON null is the documented missing-user response; a
    payload without the exact id is never treated as confirmation.
    """
    if data is None:
        return "not-found"
    if isinstance(data, dict) and data.get("id") in (username, True):
        return "found"
    return "unknown"


async def _check_hacker_news(client, profile_url: str) -> dict:
    username = (parse_qs(urlparse(profile_url).query).get("id") or [""])[0]
    username = unquote(username)
    if not username:
        return {"label": "Hacker News", "value": "Άγνωστο (λείπει username)",
                "status": "unknown", "url": profile_url}
    try:
        from . import capture
        r = await capture.safe_get(
            client,
            f"https://hacker-news.firebaseio.com/v0/user/{quote(username, safe='')}.json?shallow=true",
            max_bytes=64 * 1024,
            proxy_resolves=bool(proxy_from_env()))
        if r.status_code != 200:
            status, note = "unknown", f"Άγνωστο (Hacker News API HTTP {r.status_code})"
        else:
            try:
                data = r.json()
            except Exception:
                data = object()
            status = hacker_news_status(data, username)
            note = {"found": "Βρέθηκε",
                    "not-found": "Δεν βρέθηκε δημόσιος χρήστης",
                    "unknown": "Άγνωστο (μη αναμενόμενη απάντηση Hacker News API)"}[status]
    except Exception:
        status, note = "unknown", "Άγνωστο (timeout/σφάλμα δικτύου)"
    return {"label": "Hacker News", "value": note, "status": status,
            "url": profile_url}


async def _check_roblox(client, profile_url: str) -> dict:
    """Official Roblox username API: exact returned name = found.

    Roblox is automatic confirmed-category only; it must never also be
    listed as a manual platform (v2.31.17 double-classification fix).
    """
    username = (parse_qs(urlparse(profile_url).query).get("keyword") or [""])[0]
    username = unquote(username)
    if not username:
        return {"label": "Roblox", "value": "Άγνωστο (λείπει username)",
                "status": "unknown", "url": profile_url}
    try:
        r = await client.post(
            "https://users.roblox.com/v1/usernames/users",
            json={"usernames": [username], "excludeBannedUsers": False})
        if r.status_code != 200:
            return {"label": "Roblox",
                    "value": f"Άγνωστο (Roblox API HTTP {r.status_code})",
                    "status": "unknown", "url": profile_url}
        data = (r.json() or {}).get("data") or []
        if not isinstance(data, list):
            return {"label": "Roblox",
                    "value": "Άγνωστο (μη αναμενόμενη απάντηση Roblox API)",
                    "status": "unknown", "url": profile_url}
        if not data:
            return {"label": "Roblox", "value": "Δεν βρέθηκε",
                    "status": "not-found", "url": profile_url}
        # Never trust data[0]/an ID blindly: exactly one record whose
        # requestedUsername AND name both exactly match (case-insensitive),
        # then verify that ID resolves back to the same exact name.
        exact = [u for u in data if isinstance(u, dict)
                 and str(u.get("requestedUsername") or "").casefold() == username.casefold()
                 and str(u.get("name") or "").casefold() == username.casefold()]
        if len(exact) != 1:
            return {"label": "Roblox",
                    "value": "Άγνωστο (μη αναμενόμενη απάντηση Roblox API)",
                    "status": "unknown", "url": profile_url}
        user = exact[0]
        uid = user.get("id")
        if not isinstance(uid, int) or isinstance(uid, bool) or uid <= 0:
            return {"label": "Roblox",
                    "value": "Άγνωστο (μη αναμενόμενη απάντηση Roblox API)",
                    "status": "unknown", "url": profile_url}
        verify = await client.get(f"https://users.roblox.com/v1/users/{uid}")
        if verify.status_code != 200:
            return {"label": "Roblox",
                    "value": f"Άγνωστο (Roblox API HTTP {verify.status_code})",
                    "status": "unknown", "url": profile_url}
        verified = verify.json() or {}
        if (verified.get("id") != uid
                or str(verified.get("name") or "").casefold() != username.casefold()):
            return {"label": "Roblox",
                    "value": "Άγνωστο (μη αναμενόμενη απάντηση Roblox API)",
                    "status": "unknown", "url": profile_url}
        bits = ["Βρέθηκε", verified.get("displayName") or user.get("displayName"),
                f"ID {uid}"]
        return {"label": "Roblox",
                "value": " · ".join(str(b) for b in bits if b),
                "status": "found",
                "url": f"https://www.roblox.com/users/{uid}/profile"}
    except Exception:
        return {"label": "Roblox",
                "value": "Άγνωστο (timeout/σφάλμα δικτύου)",
                "status": "unknown", "url": profile_url}


# Checks whether a username exists on one platform, with per-site special cases
# for misleading HTTP responses.
async def _check_profile(client, name, url, reliable):
    if name == "Roblox":
        return await _check_roblox(client, url)
    if name == "Hacker News":
        return await _check_hacker_news(client, url)
    try:
        from . import capture
        r = await capture.safe_get(client, url, max_bytes=512 * 1024,
                                   proxy_resolves=bool(proxy_from_env()))
        if name == "WordPress.com" and "/typo/" in str(r.url):
            # Nonexistent subdomain redirected to the typo page (HTTP 200).
            return {"label": name, "value": "Δεν βρέθηκε", "status": "not-found",
                    "url": url, "provider_status": "no-result"}
        final_path = urlparse(str(r.url)).path.rstrip("/").lower()
        original_path = urlparse(url).path.rstrip("/").lower()
        if reliable and original_path and final_path in ("", "/login", "/signin", "/sign-in",
                                       "/signup", "/sign-up", "/register"):
            # A profile URL that lands on home/login proves nothing.
            status, note = "unknown", "Άγνωστο (ανακατεύθυνση σε αρχική/σύνδεση)"
        elif r.status_code == 200 and reliable and _soft_not_found(r.text):
            status, note = "not-found", "Δεν βρέθηκε"
        elif r.status_code == 200:
            status, note = "found", "Βρέθηκε"
        elif r.status_code == 404:
            status, note = "not-found", "Δεν βρέθηκε"
        elif r.status_code in (401, 403, 429):
            status, note = "unknown", f"Άγνωστο (η πλατφόρμα μπλόκαρε τον έλεγχο: HTTP {r.status_code})"
        else:
            status, note = "unknown", f"Άγνωστο (HTTP {r.status_code})"
        provider_status_value = (
            "success" if status == "found" else
            "no-result" if status == "not-found" else
            provider_status.classify_http_status(
                r.status_code, (getattr(r, "text", "") or "")[:2000]))
        return {"label": name, "value": note, "status": status, "url": url,
                "provider_status": provider_status_value,
                **({"http_status": r.status_code}
                   if status == "unknown" else {})}
    except Exception as exc:
        return {"label": name,
                "value": "Άγνωστο (timeout/σφάλμα δικτύου)",
                "status": "unknown", "url": url,
                "provider_status": _provider_error_status(exc)}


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


# Checks the username across the platform list.
async def lookup_username(target: str) -> dict:
    username = target.strip().lstrip("@")
    if is_malformed_dotted_quad(username):
        # An explicit Username choice is honoured, but four dot-separated
        # numbers that are not a valid IPv4 (999.999.999.999) are a typo for
        # an IP, never a handle: reject before any platform request.
        raise LookupError_(MALFORMED_IP_AS_USERNAME)
    if not USERNAME_RE.match(username):
        raise LookupError_("Μη έγκυρο username (γράμματα, αριθμοί, τελεία, παύλα, κάτω παύλα· 2–64 χαρακτήρες). Αν είναι όνομα/επώνυμο, διάλεξε καρτέλα «Όνομα / Εταιρεία».")
    caveats = [
        "Πλατφόρμες που απαντούν 200 ακόμη και για ανύπαρκτα προφίλ (Reddit, X, Instagram, TikTok, YouTube, Twitch, Pinterest, Medium, Steam, Spotify, SoundCloud, Flickr, Gravatar, About.me) ελέγχονται μόνο χειροκίνητα — κανένα αυτόματο «πιθανό» εύρημα.",
        "Ίδιο username σε πολλές πλατφόρμες δεν σημαίνει απαραίτητα ίδιο πρόσωπο.",
        "Reddit/X/Instagram/TikTok/YouTube/Twitch/Pinterest/"
        "Medium/Steam/Spotify/SoundCloud/Flickr/Gravatar/About.me και "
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
            for item in items:
                item["provider"] = "Αυτόματοι έλεγχοι πλατφορμών"
                item["module"] = "username_probes"
                if not item.get("provider_status"):
                    item["provider_status"] = (
                        provider_status.classify_item_text(
                            str(item.get("value", "")))
                        if item.get("status") == "unknown" else None) or {
                        "found": "success", "not-found": "no-result",
                        "unknown": "failed"}.get(item.get("status"), "failed")
        github = next((i for i in items if i["label"] == "GitHub"), None)
        if github and github["status"] == "found" and modules.allowed("profile_apis"):
            try:
                async with httpx.AsyncClient(timeout=TIMEOUT, headers=UA, **http_client_kwargs()) as client:
                    data = await _get_json(
                        client, f"https://api.github.com/users/{quote(username)}",
                        headers={"Accept": "application/vnd.github+json"})
                github_items = parse_github_profile(data)
                for item in github_items:
                    item.update({"provider": "GitHub API",
                                 "provider_status": "success"})
                sources.append("GitHub API (δημόσια στοιχεία προφίλ)")
                async with httpx.AsyncClient(timeout=TIMEOUT, headers=UA, **http_client_kwargs()) as client:
                    github_items += await extra_sources.github_repo_items(
                        client, username, caveats)
                blog = (data.get("blog") or "").strip()
                if blog:
                    host = urlparse(blog if "://" in blog else f"https://{blog}").hostname
                    if host and DOMAIN_RE.match(host):
                        entities.append({
                            "type": "domain", "value": host.lower(),
                            "reason": "δηλωμένος ιστότοπος στο επιβεβαιωμένο GitHub προφίλ",
                            "source": "GitHub profile blog"})
            except Exception as exc:
                github_items = [{
                    "label": "GitHub API",
                    "value": "Άγνωστο — η πηγή δεν απάντησε",
                    "status": "unknown", "provider": "GitHub API",
                    "provider_status": _provider_error_status(exc)}]
                caveats.append(_source_failed_caveat("GitHub API"))
    async with httpx.AsyncClient(
            timeout=httpx.Timeout(8.0, connect=5.0), headers=UA,
            **http_client_kwargs()) as client:
        extended = await platforms.extended_lookup(client, username)
    if extended["items"]:
        sources.append("Εκτεταμένος έλεγχος πλατφορμών (κατάλογοι Sherlock & Maigret, MIT)")
    order = {"found": 0, "possible": 1, "unknown": 2, "not-found": 3}
    items = sorted(items, key=lambda i: order[i["status"]])
    if items and all(i["status"] == "unknown" for i in items):
        caveats.append(_source_failed_caveat("πλατφόρμες προφίλ (όλες)"))
    if items:
        sources.append("Αυτόματοι έλεγχοι πλατφορμών")
    found_labels = [i["label"] for i in items if i["status"] == "found"]
    hits = len(found_labels)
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
        sources.append("Δημόσια API προφίλ (GitLab/Keybase/Hacker News/Mastodon/Bluesky/Telegram/Chess.com)")
    # Grouping: confirmed public profiles vs unknown/not-found. No
    # "possible" group: unreliable platforms are manual-only.
    confirmed = [i for i in items if i["status"] == "found"]
    rest = [i for i in items if i["status"] in ("unknown", "not-found")]
    sections = []
    if confirmed:
        sections.append({"title": f"Επιβεβαιωμένα δημόσια προφίλ ({len(confirmed)})",
                         "items": confirmed, "links": []})
    sections.append({"title": f"Άγνωστο / δεν βρέθηκε ({len(rest)})",
                     "items": rest, "links": []})
    if extended["items"]:
        sections.append({"title": "Προφίλ σε άλλες πλατφόρμες (εκτεταμένος έλεγχος)",
                         "items": extended["items"], "links": []})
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
            entities.append({"type": "username", "value": variant,
                             "reason": "υποψήφια παραλλαγή username — πιθανό, όχι ίδιο πρόσωπο",
                             "source": "username variants"})
    if github_items:
        sections.append({"title": "GitHub — δημόσια στοιχεία προφίλ (API)",
                         "items": github_items, "links": []})
    sections.append({"title": "Χειροκίνητοι έλεγχοι (δεν ελέγχονται αυτόματα)",
                     "items": [], "links": manual_links})
    if extended["links"]:
        sections.append({"title": "Επιπλέον χειροκίνητοι έλεγχοι",
                         "items": [], "links": extended["links"]})
    sections.append({"title": "Αναζητήσεις στο web & ελληνικές πηγές", "items": [], "links": links})
    return {
        "target": username, "type": "username",
        "summary": (f"{hits} {'βρέθηκε προφίλ' if hits == 1 else 'βρέθηκαν προφίλ'}{': ' + ', '.join(found_labels) if found_labels else ''} · {len(items)} αυτόματοι έλεγχοι επιβεβαιωμένης κατηγορίας + {len(MANUAL_PROFILE_LINKS)} χειροκίνητοι = {len(items)+len(MANUAL_PROFILE_LINKS)} πλατφόρμες"
                    if items else
                    "Έλεγχος πλατφορμών παραλείφθηκε (προφίλ/module) — χειροκίνητοι σύνδεσμοι")
                   + (f"\n{extended['summary']}" if extended["summary"] else ""),
        "sections": sections,
        "caveats": caveats,
        "provider_status": [
            _items_status_entry(
                "Αυτόματοι έλεγχοι πλατφορμών", items,
                module="username_probes",
                detail=f"{len(items)}/{len(PLATFORMS)} πλατφόρμες"),
            provider_status.manual_entry(
                "Χειροκίνητοι έλεγχοι πλατφορμών",
                count=len(MANUAL_PROFILE_LINKS),
                detail="soft-200/sign-in/CAPTCHA πλατφόρμες, μόνο σύνδεσμοι")]
            + ([extended["status"]] if extended["status"] else []),
        "social_platforms": social_platform_config(username, items),
        "sources": sources,
        "entities": entities,
    }


# ------------------------------------------------------------------- email
FREE_PROVIDERS = {"gmail.com", "yahoo.com", "yahoo.gr", "hotmail.com", "outlook.com", "live.com",
                  "icloud.com", "me.com", "proton.me", "protonmail.com", "aol.com", "gmx.com",
                  "yandex.com", "mail.com", "zoho.com", "tutanota.com", "freemail.gr", "in.gr"}
# Temporary-mail domains: the CC0 list of the disposable-email-domains project
# (copied 2026-12-30), plus the few this app knew that the list lacks.
DISPOSABLE = frozenset(
    (Path(__file__).with_name("disposable_domains.txt")
     .read_text(encoding="utf-8").split())
) | {"tempmail.com", "temp-mail.org", "throwawaymail.com", "emailondeck.com"}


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


# Syntax check plus DNS records (MX, SPF, DMARC) and the optional email
# sources.
async def lookup_email(target: str) -> dict:
    email = target.strip().lower()
    if not EMAIL_RE.match(email) or len(email) > 254:
        raise LookupError_("Μη έγκυρη μορφή email.")
    local, domain = email.rsplit("@", 1)
    (mx, mx_status), (txt, txt_status), (dmarc, dmarc_status) = await asyncio.gather(
        dns_records_provider_status(domain, "MX"),
        dns_records_provider_status(domain, "TXT"),
        dns_records_provider_status(f"_dmarc.{domain}", "TXT"),
    )
    mx_failed = mx_status not in ("success", "no-result")
    txt_failed = txt_status not in ("success", "no-result")
    dmarc_failed = dmarc_status not in ("success", "no-result")
    # RFC 7505 null MX ("0 .") explicitly means no mail service.
    mx = [r for r in mx if not re.fullmatch(r"0(?:\s+\.?)?", r.strip())]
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
    gravatar_status = "skipped"
    if modules.allowed("gravatar"):
        async with httpx.AsyncClient(timeout=TIMEOUT, headers=UA, **http_client_kwargs()) as client:
            try:
                r = await client.get(f"https://gravatar.com/avatar/{md5}?d=404")
                if r.status_code == 200:
                    gravatar, gravatar_status = "Υπάρχει avatar/προφίλ", "success"
                elif r.status_code == 404:
                    gravatar, gravatar_status = "Δεν βρέθηκε", "no-result"
                else:
                    gravatar = "Άγνωστο — η πηγή δεν απάντησε"
                    gravatar_status = provider_status.classify_http_status(
                        r.status_code, (r.text or "")[:2000])
                    caveats.append(_source_failed_caveat("Gravatar"))
            except Exception as exc:
                gravatar_status = _provider_error_status(exc)
                caveats.append(_source_failed_caveat("Gravatar"))
            if gravatar.startswith("Υπάρχει"):
                try:
                    data = await _get_json(client, f"https://gravatar.com/{md5}.json")
                    gravatar_items, gravatar_entities = social.parse_gravatar_social(data)
                except Exception:
                    # Avatar answered, profile JSON did not: partial.
                    gravatar_status = "partial"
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
        {"label": "Gravatar", "value": gravatar, "url": f"https://gravatar.com/{md5}",
         "provider": "Gravatar", "module": "gravatar",
         "provider_status": gravatar_status},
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
        "provider_status": [{
            "name": "DNS (MX/TXT/DMARC)",
            "status": _aggregate_provider_status(
                [mx_status, txt_status, dmarc_status]),
            "detail": f"MX={mx_status}, TXT={txt_status}, DMARC={dmarc_status}",
            "module": "dns"},
            {"name": "Gravatar", "status": gravatar_status,
             "module": "gravatar"},
            provider_status.local_entry(
                "Τοπική ανάλυση email",
                detail="μορφή/πάροχος/role-based χωρίς δίκτυο",
                module="local_analysis", method="email-format"),
            provider_status.manual_entry(
                "Αναζητήσεις email (χειροκίνητα)", count=len(links),
                detail="έτοιμοι σύνδεσμοι αναζήτησης")],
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


def _crtsh_dns_name(value: str) -> str:
    """Normalised DNS name from a SAN/common-name, or "" if not DNS.

    Emails, URIs, IPs and free text in name_value are NOT DNS names and
    must never be counted/reported as subdomains (QA-019).
    """
    name = (value or "").strip().lower().rstrip(".")
    if not name or "@" in name or "://" in name or "/" in name or " " in name:
        return ""
    bare = name[2:] if name.startswith("*.") else name
    if not DOMAIN_RE.match(bare):
        return ""
    try:
        ipaddress.ip_address(bare)
        return ""
    except ValueError:
        return name


def parse_crtsh_details(data) -> dict:
    """crt.sh JSON -> separated DNS/email/other SANs + cert metadata.

    QA-019: DNS names, wildcard names, email SANs and other SAN values
    are kept apart; issuers, common names, validity window and the
    certificate references (crt.sh id + serial) are metadata of their
    own, never mixed into the subdomain list.
    """
    entries = data if isinstance(data, list) else []
    dns_names, wildcards, emails, other_sans = set(), set(), set(), set()
    issuers, common_names, certificates = set(), set(), []
    seen_certs = set()
    not_befores, not_afters = [], []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        cert_dns, cert_emails = set(), set()
        raw_names = str(entry.get("name_value", "")).split("\n")
        common = str(entry.get("common_name", "")).strip()
        if common:
            common_names.add(common.lower().rstrip("."))
            raw_names.append(common)
        for raw in raw_names:
            value = raw.strip()
            if not value:
                continue
            dns_name = _crtsh_dns_name(value)
            if dns_name:
                dns_names.add(dns_name)
                cert_dns.add(dns_name)
                if dns_name.startswith("*."):
                    wildcards.add(dns_name)
            elif EMAIL_RE.match(value.lower()):
                emails.add(value.lower())
                cert_emails.add(value.lower())
            else:
                other_sans.add(value[:160])
        issuer = str(entry.get("issuer_name", "")).strip()
        if issuer:
            issuers.add(issuer)
        not_before = str(entry.get("not_before", ""))[:10]
        not_after = str(entry.get("not_after", ""))[:10]
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", not_before):
            not_befores.append(not_before)
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", not_after):
            not_afters.append(not_after)
        cert_id = entry.get("id")
        serial = str(entry.get("serial_number", "")).strip()
        key = (str(cert_id), serial, issuer, not_before, not_after)
        if key in seen_certs:
            continue
        seen_certs.add(key)
        ref = {"id": cert_id, "serial_number": serial,
               "issuer": issuer, "common_name": common,
               "not_before": not_before, "not_after": not_after,
               "entry_timestamp": str(entry.get("entry_timestamp", ""))[:19],
               "dns_names": sorted(cert_dns),
               "emails": sorted(cert_emails)}
        if cert_id is not None and str(cert_id).isdigit():
            ref["url"] = f"https://crt.sh/?id={cert_id}"
        certificates.append(ref)
    return {
        "dns_names": sorted(dns_names), "wildcards": sorted(wildcards),
        "emails": sorted(emails), "other_sans": sorted(other_sans),
        "issuers": sorted(issuers), "common_names": sorted(common_names),
        "certificates": certificates,
        "validity": {"earliest_not_before": min(not_befores) if not_befores else "",
                     "latest_not_after": max(not_afters) if not_afters else "",
                     "nearest_not_after": min(not_afters) if not_afters else ""},
        "counts": {"ct_records": len(entries),
                   "certificates": len(certificates),
                   "dns_names": len(dns_names),
                   "wildcards": len(wildcards), "emails": len(emails),
                   "other_sans": len(other_sans),
                   "issuers": len(issuers)},
    }


def parse_crtsh(data) -> list[dict]:
    """crt.sh JSON -> separated display items (QA-019).

    Every item carries provider metadata; a malformed payload is a
    failure, an empty list is no-result — never the same thing.
    """
    def tag(item, status):
        item.update({"provider": "crt.sh", "module": "crtsh",
                     "provider_status": status})
        return item

    if not isinstance(data, list):
        return [tag({"label": "crt.sh",
                     "value": "Άγνωστο — μη αναμενόμενη απάντηση crt.sh",
                     "status": "unknown"}, "failed")]
    details = parse_crtsh_details(data)
    counts = details["counts"]
    if not counts["certificates"]:
        return [tag({"label": "Υποτομείς",
                     "value": "Δεν βρέθηκαν πιστοποιητικά",
                     "status": "not-found"}, "no-result")]
    dns_names = details["dns_names"]
    items = [tag({
        "label": f"DNS ονόματα από πιστοποιητικά ({len(dns_names)})",
        "value": (", ".join(dns_names[:50])
                  + (" …" if len(dns_names) > 50 else "")) or "—",
        "dns_names": dns_names[:50],
        "shown": min(len(dns_names), 50), "total": len(dns_names),
        "truncated": len(dns_names) > 50}, "success")]
    if details["wildcards"]:
        items.append(tag({
            "label": f"Wildcard DNS ονόματα ({len(details['wildcards'])})",
            "value": ", ".join(details["wildcards"][:10]),
            "dns_names": details["wildcards"][:10]}, "success"))
    if details["emails"]:
        items.append(tag({
            "label": f"Email σε πιστοποιητικά (SAN) ({len(details['emails'])})",
            "value": ", ".join(details["emails"][:20]),
            "emails": details["emails"][:20],
            "shown": min(len(details["emails"]), 20),
            "total": len(details["emails"]),
            "truncated": len(details["emails"]) > 20}, "success"))
    if details["other_sans"]:
        items.append(tag({
            "label": f"Άλλα SAN (όχι DNS ονόματα) ({len(details['other_sans'])})",
            "value": ", ".join(details["other_sans"][:10])}, "success"))
    if details["common_names"]:
        items.append(tag({
            "label": "Common names πιστοποιητικών",
            "value": ", ".join(details["common_names"][:10])}, "success"))
    if details["issuers"]:
        items.append(tag({
            "label": "Εκδότες πιστοποιητικών (CA)",
            "value": "; ".join(details["issuers"][:6])}, "success"))
    validity = details["validity"]
    if validity["nearest_not_after"] or validity["earliest_not_before"]:
        items.append(tag({
            "label": "Ισχύς πιστοποιητικών",
            "value": (f"έναρξη από: {validity['earliest_not_before'] or '—'} · "
                      f"πλησιέστερη λήξη: {validity['nearest_not_after'] or '—'} · "
                      f"απώτερη λήξη: {validity['latest_not_after'] or '—'}")},
            "success"))
    refs = details["certificates"][:20]
    ref_text = "; ".join(
        (f"crt.sh #{r['id']}" if r.get("id") is not None else "crt.sh")
        + (f" serial {r['serial_number']}" if r.get("serial_number") else "")
        for r in refs)
    items.append(tag({
        "label": "Αναφορές πιστοποιητικών (crt.sh ID / serial)",
        "value": ref_text or "—",
        "url": refs[0].get("url", "") if refs else "",
        "references": refs, "shown": len(refs),
        "total": counts["certificates"],
        "truncated": counts["certificates"] > len(refs)}, "success"))
    items.append(tag({
        "label": "Πλήθος εγγραφών CT",
        "value": (f"{counts['ct_records']} εγγραφές · "
                  f"{counts['certificates']} πιστοποιητικά · "
                  f"{counts['dns_names']} DNS ονόματα · "
                  f"{counts['emails']} email SAN"),
        "counts": counts}, "success"))
    return items


# ------------------------------------------------------------------ domain
async def lookup_domain(target: str) -> dict:
    domain = target.strip().lower().removeprefix("http://").removeprefix("https://").split("/")[0].rstrip(".")
    if not DOMAIN_RE.match(domain):
        raise LookupError_("Μη έγκυρο domain (π.χ. example.com).")
    types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "CAA", "DS", "DNSKEY"]
    status_results = await asyncio.gather(
        *[dns_records_provider_status(domain, t) for t in types])
    results = [vals for vals, _status in status_results]
    dns_statuses = [status for _vals, status in status_results]
    dns_provider_status = _aggregate_provider_status(dns_statuses)
    dns_failed = any(status not in ("success", "no-result")
                     for status in dns_statuses)
    dns_items = []
    for t, (vals, dns_status) in zip(types, status_results):
        failed = dns_status not in ("success", "no-result")
        if t == "MX":
            vals = [v for v in vals if not re.fullmatch(r"0(?:\s+\.?)?", v.strip())]
            value = "; ".join(vals[:10]) if vals else (
                "Άγνωστο — η DNS πηγή δεν απάντησε" if failed else
                "Καμία — null MX / χωρίς υπηρεσία email")
        else:
            value = "; ".join(v[:220] for v in vals[:10]) if vals else (
                "Άγνωστο — η DNS πηγή δεν απάντησε" if failed else "—")
        dns_items.append({"label": t, "value": value})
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
    rdap_provider_status = "failed"
    sources = []
    sources.append("DNS")
    async with httpx.AsyncClient(timeout=httpx.Timeout(12.0, connect=5.0), headers=UA, **http_client_kwargs()) as client:
        try:
            if not modules.allowed("rdap"):
                raise _ModuleSkipped
            data = await _get_json(client, f"https://rdap.org/domain/{quote(domain)}")
            rdap_provider_status = "success" if data else "no-result"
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
            rdap_provider_status = "skipped"
            rdap_items = [{"label": "RDAP",
                           "value": "Παραλείφθηκε (module απενεργοποιημένο/εκτός προφίλ)",
                           "status": "unknown", "provider": "RDAP (rdap.org)",
                           "module": "rdap", "provider_status": "skipped"}]
        except Exception as e:
            rdap_provider_status = _provider_error_status(e)
            sources.append("RDAP (rdap.org)")
            value = ("Δεν βρέθηκε καταχώρηση RDAP για το domain."
                     if rdap_provider_status == "no-result" else
                     f"Άγνωστο — η πηγή δεν απάντησε ({type(e).__name__}) — έλεγξε χειροκίνητα από τους συνδέσμους.")
            rdap_items = [{"label": "RDAP", "value": value,
                           "status": "unknown" if rdap_provider_status != "no-result" else "not-found",
                           "provider": "RDAP (rdap.org)", "module": "rdap",
                           "provider_status": rdap_provider_status}]
            if rdap_provider_status != "no-result":
                caveats.append(_source_failed_caveat("RDAP"))
        crtsh_status = "failed"
        try:
            if not modules.allowed("crtsh"):
                raise _ModuleSkipped
            data = await _get_json(client, "https://crt.sh/", params={"q": f"%.{domain}", "output": "json"})
            sub_items = parse_crtsh(data)
            crtsh_status = _items_status_entry("crt.sh", sub_items)["status"]
            sources.append("crt.sh (πιστοποιητικά)")
            # QA-019: entities from structured details, never by parsing
            # the display string (emails are email pivots, wildcards and
            # other SANs are not subdomain pivots).
            details = parse_crtsh_details(data)
            for sub in details["dns_names"][:10]:
                if not sub.startswith("*.") and sub != domain:
                    entities.append({"type": "domain", "value": sub,
                                     "source": "crt.sh DNS SAN"})
            for addr in details["emails"][:5]:
                entities.append({"type": "email", "value": addr,
                                 "source": "crt.sh email SAN"})
        except _ModuleSkipped:
            crtsh_status = "skipped"
            sub_items = [{"label": "crt.sh",
                          "value": "Παραλείφθηκε (module απενεργοποιημένο/εκτός προφίλ)",
                          "status": "unknown", "provider": "crt.sh",
                          "module": "crtsh", "provider_status": "skipped"}]
        except Exception as exc:
            crtsh_status = _provider_error_status(exc)
            sub_items = [{"label": "crt.sh",
                          "value": "Άγνωστο — η υπηρεσία δεν απάντησε (συχνό φαινόμενο) — δοκίμασε τον σύνδεσμο χειροκίνητα.",
                          "status": "unknown", "provider": "crt.sh",
                          "module": "crtsh",
                          "provider_status": crtsh_status}]
            sources.append("crt.sh (πιστοποιητικά)")
            caveats.append(_source_failed_caveat("crt.sh"))
        history_items = await _wayback_items(client, domain, caveats)
        wayback_entry = _items_status_entry(
            "Wayback Machine", history_items, module="wayback")
        if "wayback" in modules.current().used:
            sources.append("Wayback Machine")
        _urlscan, urlscan_provider_status = await _urlscan_items(
            client, f"domain:{domain}", caveats)
        history_items += _urlscan
        if "urlscan" in modules.current().used:
            sources.append("urlscan.io (δημόσια αναζήτηση)")
        crawl_items, crawl_hosts = await extra_sources.commoncrawl_items(
            client, domain, caveats)
        history_items += crawl_items
        deep.add_san_pivots(entities, crawl_hosts, domain,
                            source="Common Crawl")
        if crawl_items:
            sources.append("Common Crawl (δημόσιο ευρετήριο)")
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
        domain, results[5], results[0], caveats, entities)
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
        {"title": "Ιστορικό & δημόσιες σαρώσεις (Wayback / urlscan.io / Common Crawl)",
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
                       "status": "unknown", "provider": "Passive DNS",
                       "module": "passive_dns",
                       "provider_status": "manual",
                       "check": {"kind": "manual",
                                 "network_request": False,
                                 "provider_answered": False}}],
            "links": [
                {"label": "Robtex — passive DNS",
                 "url": f"https://www.robtex.com/dns-lookup/{quote(domain)}"},
                {"label": "HackerTarget — host search",
                 "url": "https://hackertarget.com/hostsearch/"},
                {"label": "SecurityTrails — DNS history",
                 "url": f"https://securitytrails.com/domain/{quote(domain)}/history/a"},
            ]})
    similar = await lookalikes.lookalike_items(domain,
                                               dns_records_provider_status)
    if similar:
        sections.append({"title": "Παρόμοια domains (typosquatting)",
                         "items": similar, "links": []})
    conflicts = entity_resolution.timeline_conflicts(sections)
    if conflicts:
        sections.append({"title": "Αντιφάσεις χρονολογίου (πιθανές)",
                         "items": conflicts, "links": []})
    sections.append({"title": "Σύνδεσμοι επαλήθευσης & ελληνικές πηγές", "items": [], "links": links})
    return {
        "target": domain, "type": "domain",
        "summary": f"A: {', '.join(results[0][:3]) or '—'} · NS: {len(results[3])}",
        "sections": sections,
        "caveats": caveats,
        "provider_status": [
            {"name": "DNS", "status": dns_provider_status,
             "detail": ", ".join(f"{t}={status}" for t, status
                                  in zip(types, dns_statuses)),
             "module": "dns"},
            {"name": "RDAP (rdap.org)", "status": rdap_provider_status,
             "module": "rdap"},
            {"name": "crt.sh", "status": crtsh_status, "module": "crtsh"},
            wayback_entry,
            {"name": "urlscan.io (δημόσια αναζήτηση)",
             "status": urlscan_provider_status, "module": "urlscan"}]
            + ([provider_status.manual_entry(
                    "Passive DNS", count=3, module="passive_dns",
                    detail="link-only ιστορικό DNS")]
               if modules.allowed("passive_dns") else []),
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


_IP_SPECIAL_RANGES = (
    ("192.0.2.0/24", "τεκμηρίωσης TEST-NET-1 (RFC 5737)"),
    ("198.51.100.0/24", "τεκμηρίωσης TEST-NET-2 (RFC 5737)"),
    ("203.0.113.0/24", "τεκμηρίωσης TEST-NET-3 (RFC 5737)"),
    ("2001:db8::/32", "τεκμηρίωσης (RFC 3849)"),
    ("10.0.0.0/8", "ιδιωτική (RFC1918)"),
    ("172.16.0.0/12", "ιδιωτική (RFC1918)"),
    ("192.168.0.0/16", "ιδιωτική (RFC1918)"),
    ("fc00::/7", "ιδιωτική IPv6 ULA (RFC 4193)"),
    ("100.64.0.0/10", "κοινόχρηστη CGNAT (RFC 6598)"),
    ("198.18.0.0/15", "benchmarking (RFC 2544)"),
    ("192.0.0.0/24", "ειδικού σκοπού IETF (RFC 6890)"),
    ("192.88.99.0/24", "παλαιού 6to4 relay anycast (RFC 7526)"),
    ("240.0.0.0/4", "δεσμευμένη (RFC 1112)"),
)


def classify_special_ip(ip) -> str | None:
    """IANA special-purpose label, or None for a global address.

    ipaddress.is_private deliberately includes documentation, CGNAT and
    benchmarking ranges; calling all of them RFC1918 is wrong (the DEMO
    192.0.2.1 address is TEST-NET-1 documentation space)."""
    if ip.is_unspecified:
        return "μη καθορισμένη (unspecified)"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link-local"
    if ip.is_multicast:
        return "multicast"
    for cidr, label in _IP_SPECIAL_RANGES:
        if ip in ipaddress.ip_network(cidr):
            return label
    if ip.is_reserved:
        return "δεσμευμένη"
    if ip.is_private or not ip.is_global:
        return "ειδικού σκοπού/μη δημόσια (IANA)"
    return None


# Special and private ranges are explained locally and never sent to external
# services.
async def lookup_ip(target: str) -> dict:
    raw = target.strip()
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        raise LookupError_("Μη έγκυρη διεύθυνση IP.")
    kind = classify_special_ip(ip)
    if kind:
        return {
            "target": str(ip), "type": "ip",
            "summary": f"{ip} — {kind} διεύθυνση, δεν δρομολογείται στο δημόσιο internet",
            "sections": [{"title": "Ταξινόμηση", "items": [
                {"label": "Διεύθυνση", "value": str(ip)},
                {"label": "Έκδοση", "value": f"IPv{ip.version}"},
                {"label": "Τύπος", "value": kind},
            ], "links": []}],
            "caveats": ["Για διευθύνσεις ειδικού σκοπού δεν υπάρχουν δημόσια στοιχεία γεωεντοπισμού/παρόχου· η ταξινόμηση είναι τοπική IANA, χωρίς εξωτερική κλήση."],
            "provider_status": [provider_status.local_entry(
                "Ταξινόμηση IANA", detail=kind,
                module="local_analysis", method="iana-special-ranges")],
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
    reverse_dns_status = "skipped"
    if modules.allowed("reverse_dns"):
        sources.append("Reverse DNS")
        try:
            import socket
            hostname = await asyncio.to_thread(lambda: socket.gethostbyaddr(str(ip))[0])
            reverse_dns_status = "success" if hostname else "no-result"
        except Exception as exc:
            hostname = ""
            reverse_dns_status = _provider_error_status(exc)
    ipwho_status = "skipped"
    internetdb_status = "skipped"
    ripestat_status = "skipped"
    async with httpx.AsyncClient(timeout=TIMEOUT, headers=UA, **http_client_kwargs()) as client:
        try:
            if not modules.allowed("ip_geo"):
                raise _ModuleSkipped
            sources.append("ipwho.is")
            data = await _get_json(client, f"https://ipwho.is/{quote(str(ip))}")
            if data.get("success"):
                ipwho_status = "success"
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
                ipwho_status = "no-result"
                items = [{"label": "ipwho.is", "value": data.get("message", "Δεν βρέθηκαν στοιχεία"),
                          "status": "not-found", "provider": "ipwho.is",
                          "provider_status": "no-result"}]
        except _ModuleSkipped:
            items = [{"label": "Γεωεντοπισμός",
                      "value": "Παραλείφθηκε (module απενεργοποιημένο/εκτός προφίλ)",
                      "status": "unknown", "provider": "ipwho.is",
                      "provider_status": "skipped"}]
        except Exception as exc:
            ipwho_status = _provider_error_status(exc)
            sources.append("ipwho.is") if "ipwho.is" not in sources else None
            items = [{"label": "Γεωεντοπισμός", "value": "Άγνωστο — η υπηρεσία ipwho.is δεν απάντησε· έλεγξε χειροκίνητα.",
                      "status": "unknown", "provider": "ipwho.is",
                      "provider_status": ipwho_status}]
            caveats.append(_source_failed_caveat("ipwho.is"))
        # Shodan InternetDB: free, no API key (distinct from Shodan API below).
        try:
            if not modules.allowed("internetdb"):
                raise _ModuleSkipped
            sources.append("Shodan InternetDB (δωρεάν, χωρίς key)")
            r = await client.get(f"https://internetdb.shodan.io/{quote(str(ip))}")
            if r.status_code == 404:
                internetdb_status = "no-result"
                internetdb_items = [{"label": "Shodan InternetDB",
                                     "value": "Δεν υπάρχουν δημόσια δεδομένα για αυτή την IP",
                                     "status": "not-found",
                                     "provider": "Shodan InternetDB",
                                     "module": "internetdb",
                                     "provider_status": "no-result"}]
            else:
                r.raise_for_status()
                if len(r.content) > MAX_JSON_BYTES:
                    raise ValueError("oversized response")
                internetdb_status = "success"
                internetdb_items = parse_internetdb(r.json())
                for item in internetdb_items:
                    item.update({"provider": "Shodan InternetDB",
                                 "module": "internetdb",
                                 "provider_status": "success"})
        except _ModuleSkipped:
            internetdb_items = [{"label": "Shodan InternetDB",
                                 "value": "Παραλείφθηκε (module απενεργοποιημένο/εκτός προφίλ)",
                                 "status": "unknown",
                                 "provider": "Shodan InternetDB",
                                 "module": "internetdb",
                                 "provider_status": "skipped"}]
        except Exception as exc:
            internetdb_status = _provider_error_status(exc)
            internetdb_items = [{"label": "Shodan InternetDB",
                                 "value": "Άγνωστο — η πηγή δεν απάντησε",
                                 "status": "unknown",
                                 "provider": "Shodan InternetDB",
                                 "module": "internetdb",
                                 "provider_status": internetdb_status}]
            caveats.append(_source_failed_caveat("Shodan InternetDB"))
        # RIPEstat network + abuse contact (no key).
        try:
            if not modules.allowed("ripestat"):
                raise _ModuleSkipped
            sources.append("RIPEstat")
            sub_statuses = []
            network_data, abuse_data = {}, {}
            for key, url in (
                    ("network", "https://stat.ripe.net/data/network-info/data.json"),
                    ("abuse", "https://stat.ripe.net/data/abuse-contact-finder/data.json")):
                try:
                    payload = await _get_json(
                        client, url, params={"resource": str(ip)})
                    if key == "network":
                        network_data = payload
                    else:
                        abuse_data = payload
                    sub_statuses.append("success")
                except Exception as exc:
                    sub_statuses.append(_provider_error_status(exc))
            ripestat_items = parse_ripestat(network_data, abuse_data)
            if ripestat_items:
                ripestat_status = _aggregate_provider_status(sub_statuses)
                for item in ripestat_items:
                    item.update({"provider": "RIPEstat",
                                 "module": "ripestat",
                                 "provider_status": ripestat_status})
            elif "success" in sub_statuses:
                ripestat_status = _aggregate_provider_status(
                    ["no-result" if x == "success" else x
                     for x in sub_statuses])
                ripestat_items = [{"label": "RIPEstat",
                                   "value": "Δεν βρέθηκαν στοιχεία δικτύου/abuse",
                                   "status": "not-found",
                                   "provider": "RIPEstat",
                                   "module": "ripestat",
                                   "provider_status": ripestat_status}]
            else:
                ripestat_status = _aggregate_provider_status(sub_statuses)
                ripestat_items = [{"label": "RIPEstat",
                                   "value": "Άγνωστο — η πηγή δεν απάντησε",
                                   "status": "unknown",
                                   "provider": "RIPEstat",
                                   "module": "ripestat",
                                   "provider_status": ripestat_status}]
                caveats.append(_source_failed_caveat("RIPEstat"))
            if ripestat_status == "partial":
                caveats.append(_source_failed_caveat("RIPEstat (μέρος)"))
        except _ModuleSkipped:
            ripestat_items = [{"label": "RIPEstat",
                               "value": "Παραλείφθηκε (module απενεργοποιημένο/εκτός προφίλ)",
                               "status": "unknown", "provider": "RIPEstat",
                               "module": "ripestat",
                               "provider_status": "skipped"}]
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
    list_items = await address_lists.ip_list_items(str(ip), caveats)
    sources += [f"{p} (τοπική λίστα)"
                for p in dict.fromkeys(i["provider"] for i in list_items)]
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
    if list_items:
        sections.append({"title": "Τοπικές λίστες δικτύων",
                         "items": list_items, "links": []})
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
        "provider_status": [
            provider_status.local_entry(
                "Ταξινόμηση IP", detail="δημόσια διεύθυνση (IANA)",
                module="local_analysis", method="iana-special-ranges"),
            {"name": "Reverse DNS", "status": reverse_dns_status,
             "module": "reverse_dns"},
            {"name": "ipwho.is", "status": ipwho_status, "module": "ip_geo"},
            {"name": "Shodan InternetDB", "status": internetdb_status,
             "module": "internetdb"},
            {"name": "RIPEstat", "status": ripestat_status,
             "module": "ripestat"},
            provider_status.manual_entry(
                "Σύνδεσμοι επαλήθευσης IP", count=len(links),
                detail="χειροκίνητος έλεγχος σε τρίτες υπηρεσίες")],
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
    netloc = (f"[{host}]" if ":" in host else host) + (f":{port}" if port else "")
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
        wayback_items = await _wayback_items(client, clean_url, caveats)
        history_items += wayback_items
        _urlscan, urlscan_provider_status = await _urlscan_items(
            client, f'page.url:"{clean_url}"', caveats)
        history_items += _urlscan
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
        "provider_status": [
            provider_status.local_entry(
                "Ανάλυση δομής URL",
                detail="σχήμα/host/path/query χωρίς επίσκεψη",
                module="local_analysis", method="url-parse"),
            _items_status_entry("Wayback Machine", wayback_items,
                                module="wayback"),
            {"name": "urlscan.io (δημόσια αναζήτηση)",
             "status": urlscan_provider_status, "module": "urlscan"},
            provider_status.manual_entry(
                "Καταγραφή ως αποδεικτικό", count=len(links),
                detail="χειροκίνητη καταγραφή/επαλήθευση από ερευνητή")],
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


WALLET_CHAINS = {
    "trx": ("TRON (TRX/USDT-TRC20)", "TRX",
            [("Tronscan", "https://tronscan.org/#/address/{a}"),
             ("Blockchair", "https://blockchair.com/tron/address/{a}")]),
    "ltc": ("Litecoin (LTC)", "LTC",
            [("Blockchair", "https://blockchair.com/litecoin/address/{a}"),
             ("Litecoin explorer", "https://litecoinspace.org/address/{a}")]),
    "doge": ("Dogecoin (DOGE)", "DOGE",
             [("Blockchair", "https://blockchair.com/dogecoin/address/{a}"),
              ("Doge explorer", "https://dogechain.info/address/{a}")]),
    "xrp": ("XRP Ledger (XRP)", "XRP",
            [("XRPScan", "https://xrpscan.com/account/{a}"),
             ("Blockchair", "https://blockchair.com/ripple/address/{a}")]),
    "sol": ("Solana (SOL)", "SOL",
            [("Solscan", "https://solscan.io/account/{a}"),
             ("Solana explorer", "https://explorer.solana.com/address/{a}")]),
}


async def _generic_wallet_items(kind: str, addr: str) -> tuple[list, str]:
    """Best-effort public API balance; explorers remain the fallback."""
    async with httpx.AsyncClient(timeout=TIMEOUT, headers=UA,
                                 **http_client_kwargs()) as client:
        if kind == "trx":
            data = await _get_json(
                client, f"https://api.trongrid.io/v1/accounts/{quote(addr)}")
            rows = (data or {}).get("data") or []
            if not rows:
                return ([{"label": "Κατάσταση λογαριασμού",
                          "value": "Δεν βρέθηκε ενεργοποιημένος λογαριασμός TRON "
                                   "(πιθανό νέο/κενό wallet) — έλεγξε Tronscan",
                          "status": "unknown"}], "TronGrid API (δημόσιο)")
            row = rows[0]
            items = [{"label": "Υπόλοιπο (on-chain)",
                      "value": f"{int(row.get('balance') or 0) / 1e6:.6f} TRX"}]
            for tok in (row.get("trc20") or [])[:5]:
                for contract, amount in tok.items():
                    try:
                        shown = f"{int(amount):,}".replace(",", ".")
                    except (TypeError, ValueError):
                        shown = str(amount)
                    items.append({
                        "label": f"Token TRC20 {contract[:10]}…",
                        "value": shown + " (μικρότερη μονάδα token — "
                                 "δεκαδικά ανά token στο Tronscan)"})
            return items, "TronGrid API (δημόσιο)"
        if kind in ("ltc", "doge"):
            unit = "LTC" if kind == "ltc" else "DOGE"
            # Blockchair blacklists datacenter IPs (HTTP 430, seen live
            # 2026-12-23); try chain-native public APIs first.
            if kind == "ltc":
                try:
                    data = await _get_json(
                        client, "https://litecoinspace.org/api/address/"
                                + quote(addr))
                    items = parse_btc_address(data)
                    for it in items:
                        it["value"] = re.sub(r" \(\d+ sat\)", "",
                                         it["value"].replace(" BTC", " LTC"))
                    return items, "litecoinspace.org API (δημόσιο)"
                except Exception:
                    pass
            try:
                data = await _get_json(
                    client, f"https://api.blockcypher.com/v1/{kind}/main/"
                            f"addrs/{quote(addr)}/balance")
                if (data or {}).get("balance") is None:
                    raise ValueError("empty")
                return ([{"label": "Υπόλοιπο (on-chain)",
                          "value": f"{int(data['balance']) / 1e8:.8f} {unit}"},
                         {"label": "Πλήθος συναλλαγών",
                          "value": str(data.get("n_tx", "—"))}],
                        "BlockCypher API (δημόσιο)")
            except Exception:
                pass
            chain = "litecoin" if kind == "ltc" else "dogecoin"
            data = await _get_json(
                client, f"https://api.blockchair.com/{chain}/dashboards/"
                        f"address/{quote(addr)}")
            info = (((data or {}).get("data") or {}).get(addr) or {})
            addr_info = info.get("address") or {}
            if not addr_info:
                raise ValueError("empty")
            return ([{"label": "Υπόλοιπο (on-chain)",
                      "value": f"{int(addr_info.get('balance') or 0) / 1e8:.8f} {unit}"},
                     {"label": "Πλήθος συναλλαγών",
                      "value": str(addr_info.get("transaction_count", "—"))}],
                    "Blockchair API (δημόσιο)")
        if kind == "xrp":
            data = await _get_json(
                client, f"https://api.xrpscan.com/api/v1/account/{quote(addr)}")
            bal = (data or {}).get("Balance") or (data or {}).get("balance")
            if bal is None:
                raise ValueError("empty")
            return ([{"label": "Υπόλοιπο (on-chain)",
                      "value": f"{int(bal) / 1e6:.6f} XRP"}],
                    "XRPScan API (δημόσιο)")
        # sol: public JSON-RPC getBalance (lamports)
        r = await client.post("https://api.mainnet-beta.solana.com", json={
            "jsonrpc": "2.0", "id": 1, "method": "getBalance",
            "params": [addr]})
        r.raise_for_status()
        value = ((r.json() or {}).get("result") or {}).get("value")
        if value is None:
            raise ValueError("empty")
        return ([{"label": "Υπόλοιπο (on-chain)",
                  "value": f"{int(value) / 1e9:.9f} SOL"}],
                "Solana public RPC")


async def _tron_transfer_section(addr: str, caveats: list) -> tuple[dict, dict]:
    """``(result section, source row)`` of the address's USDT transfers."""
    async with httpx.AsyncClient(timeout=TIMEOUT, headers=UA,
                                 **http_client_kwargs()) as client:
        items, state = await tron.usdt_transfers(
            lambda url: _get_json(client, url), addr,
            lambda other: classify_wallet(other) == "trx", caveats)
    return ({"title": "Πρόσφατες μεταφορές USDT (TRC20)", "items": items,
             "links": []},
            {"name": tron.PROVIDER, "status": state, "module": tron.MODULE})


async def _lookup_generic_wallet(kind: str, addr: str,
                                 caveats: list) -> dict:
    name, unit, explorers = WALLET_CHAINS[kind]
    items = [{"label": f"Διεύθυνση {unit}", "value": addr},
             {"label": "Δίκτυο", "value": name},
             {"label": "Checksum", "value": "Έγκυρο" if kind != "sol"
              else "Δεν υπάρχει checksum στη Solana — επαλήθευσε χαρακτήρα-χαρακτήρα"}]
    sources = ["Επικύρωση μορφής/checksum (τοπικά)"]
    chain_entry = {"name": f"On-chain πηγή {unit}", "status": "skipped",
                   "module": "wallet_chain"}
    if not modules.allowed("wallet_chain"):
        chain_items = [{"label": "On-chain στοιχεία",
                        "value": "Παραλείφθηκε (module απενεργοποιημένο/εκτός προφίλ) "
                                 "— άνοιξε explorer παρακάτω",
                        "status": "unknown",
                        "provider": f"On-chain πηγή {unit}",
                        "module": "wallet_chain",
                        "provider_status": "skipped"}]
    else:
        try:
            chain_items, source = await _generic_wallet_items(kind, addr)
            sources.append(source)
            chain_status = ("no-result" if chain_items and
                            chain_items[0].get("status") == "unknown"
                            else "success")
            chain_entry = {"name": source, "status": chain_status,
                           "module": "wallet_chain"}
            for item in chain_items:
                item.update({"provider": source, "module": "wallet_chain",
                             "provider_status": chain_status})
        except Exception as exc:
            chain_entry = {"name": f"On-chain πηγή {unit}",
                           "status": _provider_error_status(exc),
                           "module": "wallet_chain"}
            chain_items = [{"label": "On-chain στοιχεία",
                            "value": "Άγνωστο — η δημόσια πηγή δεν απάντησε· "
                                     "το wallet αναγνωρίστηκε, έλεγξε υπόλοιπο/"
                                     "συναλλαγές χειροκίνητα από τους explorers",
                            "status": "unknown",
                            "provider": chain_entry["name"],
                            "module": "wallet_chain",
                            "provider_status": chain_entry["status"]}]
            caveats.append(_source_failed_caveat(name))
    links = [{"label": label, "url": tpl.format(a=quote(addr))}
             for label, tpl in explorers] + _links_search(f'"{addr}"')
    transfer_sections, transfer_entries = [], []
    if kind == "trx" and modules.allowed(tron.MODULE):
        section, entry = await _tron_transfer_section(addr, caveats)
        transfer_sections, transfer_entries = [section], [entry]
        sources.append(tron.PROVIDER)
    return {
        "target": addr, "type": "wallet",
        "summary": f"{unit} · {addr[:12]}…{addr[-6:]}",
        "sections": [
            {"title": f"Διεύθυνση {name}", "items": items, "links": []},
            {"title": "On-chain στοιχεία (δημόσια)", "items": chain_items,
             "links": []},
            *transfer_sections,
            {"title": "Explorers & αναζητήσεις", "items": [], "links": links},
        ],
        "caveats": caveats,
        "provider_status": [
            provider_status.local_entry(
                "Επικύρωση μορφής/checksum wallet",
                detail=f"{name} μορφή/checksum χωρίς δίκτυο",
                module="local_analysis", method="wallet-checksum"),
            chain_entry,
            *transfer_entries,
            provider_status.manual_entry(
                "Explorers wallet (χειροκίνητα)", count=len(links),
                detail="χειροκίνητος έλεγχος explorer")],
        "sources": sources,
        "entities": [{"type": "wallet", "value": addr}],
    }


# Validates the address checksum first, then reads public chain explorers.
async def lookup_wallet(target: str) -> dict:
    """On-chain lookup of the address, then the sanctions list check."""
    result = await _lookup_wallet_chain(target)
    # The synthetic DEMO address is never checked anywhere.
    if result["target"] == DEMO_WALLET:
        return result
    # Of the sanctions lists only OFAC publishes wallet addresses. Extra
    # sections go before the last one (explorer links).
    matches = await sanctions.list_items(
        sanctions.OFAC, result["caveats"], wallet=result["target"])
    if matches:
        result["sections"].insert(-1, {"title": "Λίστα κυρώσεων (OFAC SDN)",
                                       "items": matches, "links": []})
        result["sources"] += sanctions.list_sources(matches)
        result["summary"] += sanctions.sanctions_headline(matches)
    if classify_wallet(result["target"]) == "btc":
        await _add_ransomware_section(result)
    return result


async def _add_ransomware_section(result: dict) -> None:
    items = await address_lists.ransomware_items(result["target"],
                                                 result["caveats"])
    if not items:
        return
    result["sections"].insert(-1, {"title": "Αναφορές ransomware",
                                   "items": items, "links": []})
    result["sources"].append("Ransomwhere (τοπική λίστα)")
    if items[0]["status"] == "found":
        result["summary"] += " · διεύθυνση σε αναφορά ransomware"


async def _lookup_wallet_chain(target: str) -> dict:
    address = normalize_wallet_target(target)
    kind = classify_wallet(address)
    if kind is None:
        raise LookupError_(
            "Μη έγκυρη διεύθυνση wallet. Υποστηρίζονται BTC, ETH, TRON "
            "(USDT-TRC20), LTC, DOGE, XRP και SOL με έλεγχο checksum όπου "
            "υπάρχει. Έλεγξε ότι αντέγραψες ολόκληρη τη διεύθυνση χωρίς "
            "κενά/χαρακτήρες που λείπουν.")
    if address == DEMO_WALLET:
        # DEMO example: hash160-zero burn/inert address, never the genesis
        # address and no external chain/provider call for a synthetic demo.
        return {
            "target": address, "type": "wallet",
            "summary": "BTC DEMO burn/inert · 111111111111…4oLvT2",
            "sections": [
                {"title": "Διεύθυνση Bitcoin", "items": [
                    {"label": "Διεύθυνση BTC", "value": address},
                    {"label": "Μορφή", "value": "Legacy P2PKH (1…)"},
                    {"label": "Checksum", "value": "Έγκυρο"},
                    {"label": "DEMO", "value": "Συνθετική burn/inert διεύθυνση επίδειξης — δεν είναι genesis και δεν έγινε εξωτερική κλήση"},
                ], "links": []},
                {"title": "On-chain στοιχεία (δημόσια)", "items": [
                    {"label": "On-chain στοιχεία",
                     "value": "Δεν ελέγχθηκε εξωτερικά για το DEMO παράδειγμα",
                     "status": "unknown"}], "links": []},
            ],
            "caveats": ["Μια διεύθυνση wallet δεν ταυτοποιεί πρόσωπο."],
            "provider_status": [
                provider_status.local_entry(
                    "Επικύρωση μορφής/checksum wallet",
                    detail="BTC DEMO burn/inert, καμία εξωτερική κλήση",
                    module="local_analysis", method="wallet-checksum"),
                {"name": "On-chain πηγή BTC", "status": "skipped",
                 "module": "wallet_chain",
                 "detail": "DEMO παράδειγμα, δεν ελέγχθηκε εξωτερικά"}],
            "sources": ["Επικύρωση μορφής/checksum (τοπικά)"],
            "entities": [{"type": "wallet", "value": address}],
        }
    caveats = [
        "Μια διεύθυνση wallet δεν ταυτοποιεί πρόσωπο. Το ίδιο πρόσωπο μπορεί να "
        "ελέγχει πολλές διευθύνσεις και μια διεύθυνση μπορεί να ανήκει σε "
        "ανταλλακτήριο/υπηρεσία με πολλούς χρήστες.",
        "Υπόλοιπα/συναλλαγές είναι δημόσια on-chain δεδομένα τη στιγμή της έρευνας.",
    ]
    if kind in WALLET_CHAINS:
        return await _lookup_generic_wallet(kind, address, caveats)
    if kind == "btc":
        addr = address.lower() if address.lower().startswith("bc1") else address
        fmt = ("SegWit/Taproot (bech32)" if addr.startswith("bc1")
               else "P2SH (3…)" if addr.startswith("3") else "Legacy P2PKH (1…)")
        items = [{"label": "Διεύθυνση BTC", "value": addr},
                 {"label": "Μορφή", "value": fmt},
                 {"label": "Checksum", "value": "Έγκυρο"}]
        sources = ["Επικύρωση μορφής/checksum (τοπικά)"]
        chain_items: list[dict] = []
        chain_entry = {"name": "mempool.space / Blockstream",
                       "status": "skipped", "module": "wallet_chain"}
        if not modules.allowed("wallet_chain"):
            chain_items = [{"label": "On-chain στοιχεία",
                            "value": "Παραλείφθηκε (module απενεργοποιημένο/εκτός προφίλ)",
                            "status": "unknown",
                            "provider": "mempool.space / Blockstream",
                            "module": "wallet_chain",
                            "provider_status": "skipped"}]
        else:
            attempts = []
            async with httpx.AsyncClient(timeout=TIMEOUT, headers=UA, **http_client_kwargs()) as client:
                for name, base in (("mempool.space", "https://mempool.space/api/address/"),
                                   ("Blockstream", "https://blockstream.info/api/address/")):
                    try:
                        data = await _get_json(client, base + quote(addr))
                        chain_items = parse_btc_address(data)
                        sources.append(f"{name} API (δημόσιο)")
                        attempts.append((name, "success"))
                        break
                    except Exception as exc:
                        attempts.append((name, _provider_error_status(exc)))
                        continue
                if chain_items:
                    status = _aggregate_provider_status(
                        [x[1] for x in attempts])
                    chain_entry = {
                        "name": attempts[-1][0], "status": status,
                        "module": "wallet_chain",
                        "detail": ", ".join(f"{n}={x}" for n, x in attempts)}
                    for item in chain_items:
                        item.update({"provider": attempts[-1][0],
                                     "module": "wallet_chain",
                                     "provider_status": status})
                else:
                    status = _aggregate_provider_status(
                        [x[1] for x in attempts])
                    chain_entry = {
                        "name": "mempool.space / Blockstream",
                        "status": status, "module": "wallet_chain",
                        "detail": ", ".join(f"{n}={x}" for n, x in attempts)}
                    chain_items = [{"label": "On-chain στοιχεία",
                                    "value": "Άγνωστο — καμία πηγή δεν απάντησε",
                                    "status": "unknown",
                                    "provider": chain_entry["name"],
                                    "module": "wallet_chain",
                                    "provider_status": status}]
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
            "caveats": caveats,
            "provider_status": [
                provider_status.local_entry(
                    "Επικύρωση μορφής/checksum wallet",
                    detail="BTC μορφή/checksum χωρίς δίκτυο",
                    module="local_analysis", method="wallet-checksum"),
                chain_entry,
                provider_status.manual_entry(
                    "Explorers wallet (χειροκίνητα)", count=len(links),
                    detail="χειροκίνητος έλεγχος explorer")],
            "sources": sources,
            "entities": [{"type": "wallet", "value": addr}] +
                        [{"type": "wallet", "value": c} for c in counterparties],
        }
    # Ethereum
    addr = "0x" + address[2:].lower()
    items = [{"label": "Διεύθυνση ETH", "value": addr},
             {"label": "Μορφή", "value": "Ethereum (0x + 40 hex)"}]
    sources = ["Επικύρωση μορφής (τοπικά)"]
    chain_items = []
    chain_entry = {"name": "Blockscout", "status": "skipped",
                   "module": "wallet_chain"}
    if not modules.allowed("wallet_chain"):
        chain_items = [{"label": "On-chain στοιχεία",
                        "value": "Παραλείφθηκε (module απενεργοποιημένο/εκτός προφίλ)",
                        "status": "unknown", "provider": "Blockscout",
                        "module": "wallet_chain",
                        "provider_status": "skipped"}]
    else:
        async with httpx.AsyncClient(timeout=TIMEOUT, headers=UA, **http_client_kwargs()) as client:
            try:
                data = await _get_json(
                    client, f"https://eth.blockscout.com/api/v2/addresses/{addr}")
                counters = None
                counters_status = "success"
                try:
                    counters = await _get_json(
                        client, f"https://eth.blockscout.com/api/v2/addresses/{addr}/counters")
                except Exception as exc:
                    counters = None
                    counters_status = _provider_error_status(exc)
                chain_items = parse_eth_address(data, counters)
                chain_status = _aggregate_provider_status(
                    ["success", counters_status])
                chain_entry = {"name": "Blockscout", "status": chain_status,
                               "module": "wallet_chain",
                               "detail": f"address=success, counters={counters_status}"}
                for item in chain_items:
                    item.update({"provider": "Blockscout",
                                 "module": "wallet_chain",
                                 "provider_status": chain_status})
                sources.append("Blockscout API (eth.blockscout.com, δημόσιο)")
            except Exception as blockscout_exc:
                # Blockscout often Cloudflare-blocks datacenter IPs (403);
                # fall back to a public JSON-RPC for balance/nonce.
                try:
                    async def _rpc(method):
                        last = None
                        for rpc_url in ("https://cloudflare-eth.com",
                                        "https://ethereum-rpc.publicnode.com"):
                            try:
                                r = await client.post(rpc_url, json={
                                    "jsonrpc": "2.0", "id": 1,
                                    "method": method,
                                    "params": [addr, "latest"]})
                                r.raise_for_status()
                                return int((r.json() or {})["result"], 16)
                            except Exception as exc:  # try next public RPC
                                last = exc
                        raise last or ValueError("rpc")
                    wei = await _rpc("eth_getBalance")
                    nonce = await _rpc("eth_getTransactionCount")
                    chain_items = [
                        {"label": "Υπόλοιπο (on-chain)",
                         "value": f"{wei / 1e18:.6f} ETH"},
                        {"label": "Συναλλαγές από τη διεύθυνση (nonce)",
                         "value": str(nonce)}]
                    # Fallback answered after Blockscout failed: partial.
                    chain_entry = {
                        "name": "Ethereum public RPC", "status": "partial",
                        "module": "wallet_chain",
                        "detail": "Blockscout="
                                  + _provider_error_status(blockscout_exc)
                                  + ", RPC=success"}
                    for item in chain_items:
                        item.update({"provider": "Ethereum public RPC",
                                     "module": "wallet_chain",
                                     "provider_status": "partial"})
                    sources.append("Ethereum public RPC (fallback, Blockscout "
                                   "δεν απάντησε)")
                except Exception as rpc_exc:
                    status = _aggregate_provider_status([
                        _provider_error_status(blockscout_exc),
                        _provider_error_status(rpc_exc)])
                    chain_entry = {"name": "Blockscout / ETH RPC",
                                   "status": status,
                                   "module": "wallet_chain"}
                    chain_items = [{"label": "On-chain στοιχεία",
                                    "value": "Άγνωστο — καμία πηγή δεν απάντησε· "
                                             "έλεγξε χειροκίνητα από τους explorers",
                                    "status": "unknown",
                                    "provider": "Blockscout / ETH RPC",
                                    "module": "wallet_chain",
                                    "provider_status": status}]
                    caveats.append(_source_failed_caveat("Blockscout / ETH RPC"))
    tx_items, counterparties = await deep.wallet_tx_items("eth", addr, caveats)
    chain_items += tx_items
    # Crypto bonus keys (v2.25.0): Zerion/Alchemy/Etherscan free plans.
    # Silent without a key; one call per provider; the address is sent
    # to the provider only when the admin configured a key + module on.
    bonus_items: list[dict] = []
    for module_id, provider, source_name, factory in (
            ("zerion_wallet", "zerion", "Zerion API (bonus key)",
             lambda: keyed_sources.zerion_wallet_items(addr)),
            ("alchemy_wallet", "alchemy", "Alchemy API (bonus key)",
             lambda: keyed_sources.alchemy_wallet_items(addr)),
            ("etherscan_wallet", "etherscan", "Etherscan API V2 (bonus key)",
             lambda: keyed_sources.etherscan_wallet_items(addr))):
        got = await _run_paid_optional(module_id, provider, factory)
        if got:
            bonus_items += got
            sources.append(source_name)
    if bonus_items:
        caveats.append(
            "Crypto bonus πηγές (Zerion/Alchemy/Etherscan): η διεύθυνση "
            "wallet στάλθηκε στον πάροχο επειδή ο διαχειριστής έχει "
            "ρυθμίσει API key και το module είναι ενεργό. Τιμές USD = "
            "εκτιμήσεις παρόχου τη στιγμή του ελέγχου, όχι εγγυημένη "
            "αξία εκτέλεσης· wallet ≠ ταυτότητα· spam σήμανση = "
            "ένδειξη παρόχου, όχι απόδειξη.")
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
        ] + ([{"title": "Crypto bonus πηγές (με API key)",
               "items": bonus_items, "links": []}] if bonus_items else [])
        + [{"title": "Explorers & αναζητήσεις", "items": [], "links": links}],
        "caveats": caveats,
        "provider_status": [
            provider_status.local_entry(
                "Επικύρωση μορφής wallet",
                detail="ETH μορφή χωρίς δίκτυο (χωρίς checksum έλεγχο)",
                module="local_analysis", method="wallet-format"),
            chain_entry,
            provider_status.manual_entry(
                "Explorers wallet (χειροκίνητα)", count=len(links),
                detail="χειροκίνητος έλεγχος explorer")],
        "sources": sources,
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
        "provider_status": [
            provider_status.local_entry(
                "Επικύρωση ISO 13616 mod-97",
                detail="μορφή/μήκος/mod-97/κωδικός τράπεζας χωρίς δίκτυο· "
                       "δεν αποδεικνύει ύπαρξη λογαριασμού/κάτοχο",
                module="local_analysis", method="iban-mod97"),
            provider_status.manual_entry(
                "Αναζητήσεις IBAN (χειροκίνητα)", count=len(links),
                detail="χειροκίνητοι σύνδεσμοι")],
        "sources": ["Επικύρωση ISO 13616 mod-97 (τοπικά)"],
        "entities": [{"type": "iban", "value": iban}],
    }


# Thin wrappers: they turn each module's own error type into LookupError_.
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


async def lookup_onion(target: str) -> dict:
    """Offline .onion validation only — never any network contact."""
    v = darkweb.validate_onion_v3(target)
    label = v["label"]
    host = f"{label}.onion" if label else target.strip().lower()
    if v["valid"]:
        summary = ("Έγκυρη μορφή διεύθυνσης Tor onion v3 (offline έλεγχος "
                   "checksum/version). Δεν έγινε καμία σύνδεση.")
        status, value = "found", "Έγκυρη v3 (56 χαρακτήρες, checksum OK)"
    elif v["legacy_v2"]:
        summary = ("Παλιά διεύθυνση Tor onion v2 (16 χαρακτήρες, "
                   "deprecated/μη λειτουργική). Δεν έγινε καμία σύνδεση.")
        status, value = "unknown", "Legacy v2 — deprecated"
    else:
        summary = ("Μη έγκυρη μορφή διεύθυνσης .onion v3 (offline έλεγχος). "
                   "Δεν έγινε καμία σύνδεση.")
        status, value = "not-found", f"Μη έγκυρη μορφή ({v['reason']})"
    return {
        "target": host, "type": "onion", "summary": summary,
        "sections": [{
            "title": "Τοπική ανάλυση .onion (offline, χωρίς σύνδεση)",
            "items": [
                {"label": "Διεύθυνση .onion", "value": host, "status": status},
                {"label": "Έλεγχος μορφής v3", "value": value,
                 "status": status},
                {"label": "Τι σημαίνει",
                 "value": "Το checksum πιάνει τυπογραφικά λάθη· δεν "
                          "αποδεικνύει νομιμότητα, ιδιοκτησία ή ότι η "
                          "υπηρεσία είναι online."},
            ], "links": []}],
        "caveats": ["Καμία σύνδεση σε .onion από αυτό το εργαλείο. Τυχόν "
                    "επίσκεψη μόνο με Tor Browser σε απομονωμένο "
                    "περιβάλλον, με νομική βάση."],
        "provider_status": [provider_status.local_entry(
            "Offline Tor v3 checksum",
            detail="μορφή/checksum/version χωρίς καμία σύνδεση",
            module="local_analysis", method="onion-v3-checksum")],
        "sources": ["Τοπικά (offline Tor v3 checksum)"],
        "entities": [{"type": "onion", "value": host}],
    }


async def lookup_darkweb(target: str, lang: str = "el") -> dict:
    """Standalone Dark Web mentions search (v2.31.5).

    Runs ONLY the mentions section the UI promises — Hudson Rock
    metadata where supported plus manual Ahmia/Intelligence X/
    ransomware.live links, ready queries and timeline. It never runs
    the normal email/domain/username lookup, never connects to Tor
    and never opens a .onion service. A .onion selector additionally
    gets the offline v3 format check.
    """
    selector_type = detect_type(target)
    result = {
        "target": target.strip(), "type": "darkweb",
        "selector_type": selector_type,
        "summary": ("Αναζήτηση αναφορών Dark Web (mentions only) για "
                    f"{selector_type}: μεταδεδομένα/χειροκίνητοι σύνδεσμοι "
                    "μόνο — αναφορά, όχι επιβεβαιωμένο εύρημα. Καμία "
                    "σύνδεση Tor/.onion."),
        "sections": [], "caveats": [
            "Αναφορά, όχι επιβεβαιωμένο εύρημα· θέλει διασταύρωση και "
            "νομική βάση."],
        "sources": [], "entities": [],
    }
    if selector_type == "onion":
        onion = await lookup_onion(target)
        result["sections"].extend(onion.get("sections", []))
        result["sources"].extend(onion.get("sources", []))
        result["entities"] = onion.get("entities", [])
    section = await _darkweb_section(result, target, selector_type, lang)
    if section:
        result["sections"].append(section)
    else:
        def unanswered_section(lang: str) -> dict:
            return {
                "title": darkweb.SECTION_TITLE_EL, "kind": "darkweb",
                "warning": darkweb.WARNING_EL,
                "items": [{"label": "Dark Web αναφορές",
                           "value": "Άγνωστο — καμία πηγή αναφορών δεν "
                                    "απάντησε/δεν είναι ενεργή για αυτόν τον "
                                    "selector (όχι «δεν βρέθηκε»).",
                           "status": "unknown"}],
                "links": darkweb.manual_links(target, selector_type, lang),
                "ready_queries": darkweb.ready_queries(target, selector_type),
                "timeline": []}

        result["sections"].append({**unanswered_section("el"),
                                   "english": unanswered_section("en")})
        result["provider_status"] = [provider_status.manual_entry(
            "Ahmia/Intelligence X/ransomware.live",
            detail="χειροκίνητοι σύνδεσμοι αναφορών",
            module="darkweb_mentions")]
    return result


async def _darkweb_section(result: dict, target: str, type_: str,
                           lang: str) -> dict | None:
    """Separate, clearly-labelled dark-web mentions section (v2.18.0).

    Hudson Rock community metadata is the only automated call (clearnet
    third party, passive: no target/.onion contact, runs also in passive
    profile). Ahmia/IntelX/ransomware.live are manual links per their
    terms. Findings stay in this section, marked possible/unverified.
    """
    hudson_failure, hudson_status, sources = None, "", []
    parsed = None
    checked = __import__("datetime").datetime.now(
        __import__("datetime").timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    if type_ in ("email", "username", "domain") and \
            modules.allowed("hudsonrock_infostealer"):
        sources.append("Hudson Rock Cavalier (community, μεταδεδομένα)")
        # The target leaves the application here: say so in the result
        # (and therefore in every export), whatever the outcome.
        caveats = result.setdefault("caveats", [])
        if darkweb.THIRD_PARTY_DISCLOSURE_EL not in caveats:
            caveats.append(darkweb.THIRD_PARTY_DISCLOSURE_EL)
        try:
            async with httpx.AsyncClient(
                    timeout=darkweb.TIMEOUT,
                    **http_client_kwargs()) as client:
                parsed = await darkweb.hudsonrock_lookup(
                    client, result.get("target", target), type_)
            hudson_items = darkweb.hudsonrock_items(parsed, "el")
            hudson_status = ("no-result" if hudson_items and all(
                i.get("status") in ("not-found", "unknown")
                for i in hudson_items) else "success")
        except Exception as exc:
            status = getattr(getattr(exc, "response", None),
                             "status_code", None)
            detail = (f"HTTP {status}" if status else
                      "δίκτυο/timeout/όριο")
            hudson_failure = {
                "label": "Hudson Rock Cavalier (infostealer logs)",
                "value": f"Άγνωστο — η Hudson Rock δεν απάντησε "
                         f"({detail}). Όχι «δεν βρέθηκε».",
                "status": "unknown", "provider": "Hudson Rock Cavalier",
                "module": "hudsonrock_infostealer",
                "provider_status": _provider_error_status(exc)}
            result.setdefault("caveats", []).append(
                _source_failed_caveat("Hudson Rock Cavalier"))
    mentions = modules.allowed("darkweb_mentions")
    value = result.get("target", target)

    def render(lang: str) -> dict | None:
        """The section with the texts darkweb.py provides in ``lang``."""
        items, links = [], []
        if parsed is not None:
            items = darkweb.hudsonrock_items(parsed, lang)
            for item in items:
                item.update({"provider": "Hudson Rock Cavalier",
                             "module": "hudsonrock_infostealer",
                             "provider_status": hudson_status})
        elif hudson_failure:
            items = [dict(hudson_failure)]
        if mentions:
            candidates = result.get("entities") or []
            links = darkweb.manual_links(value, type_, lang,
                                         candidates=candidates)
            if not darkweb.intelx_selector(value, type_):
                suggested = darkweb.intelx_suggestion(candidates)
                guidance = (darkweb.INTELX_GUIDANCE_EN if lang == "en"
                            else darkweb.INTELX_GUIDANCE_EL)
                if suggested:
                    guidance += (f" Suggested selector from findings: "
                                 f"{suggested}." if lang == "en" else
                                 f" Προτεινόμενος selector από ευρήματα: "
                                 f"{suggested}.")
                items.append({
                    "label": "Intelligence X",
                    "value": guidance,
                    "status": "unknown",
                    "provider": "Ahmia/Intelligence X/ransomware.live",
                    "module": "darkweb_mentions",
                    "provider_status": "manual"})
            items.append({
                "provider": "Ahmia/Intelligence X/ransomware.live",
                "module": "darkweb_mentions", "provider_status": "manual",
                "label": "Χειροκίνητοι έλεγχοι αναφορών",
                "value": "Ahmia/Intelligence X/ransomware.live μόνο με κλικ "
                         "ερευνητή (χωρίς API/scraping κατά τους όρους τους)· "
                         "το ερώτημα φεύγει τότε σε τρίτο. Ισχυρισμοί "
                         "ransomware = ανεπιβεβαίωτοι.",
                "status": "unknown"})
        if not items and not links:
            return None
        return {
            "title": darkweb.SECTION_TITLE_EL, "kind": "darkweb",
            "warning": darkweb.WARNING_EL,
            "checked_at": checked,
            "items": items, "links": links,
            "ready_queries": darkweb.ready_queries(value, type_),
            "timeline": darkweb.mention_timeline(parsed, checked, lang),
            "tor_links": [{
                "label": link["label_en" if lang == "en" else "label_el"],
                "url": link["url"], "source": "Tor Project",
                "confidence": "unknown",
                "caveat": (darkweb.MENTION_CAVEAT_EN if lang == "en"
                           else darkweb.MENTION_CAVEAT_EL),
            } for link in darkweb.TOR_OFFICIAL_LINKS],
        }

    section = render("el")
    if section is None:
        return None
    if mentions:
        sources.append("Ahmia/Intelligence X/ransomware.live "
                       "(χειροκίνητοι σύνδεσμοι)")
    for src in sources:
        if src not in result.setdefault("sources", []):
            result["sources"].append(src)
    return {**section, "english": render("en")}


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
    "onion": lookup_onion,
}


async def investigate(target: str, type_: str | None = None,
                      lang: str = "el", country: str | None = None,
                      profile: str | None = None,
                      username: str = "",
                      provenance: dict | None = None) -> dict:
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
    # v2.29.0: explicit investigator choice locks the type and is never
    # overridden; autodetect is only a suggestion (Greek name => person).
    resolved = type_ if type_ in TYPES else detect_type(target)
    # v2.31.0 live DEMO fixes: Domain/IP card accepts an IP; Dark Web
    # card accepts mention selectors (email/username/domain/etc.) and
    # must not force them through .onion validation.
    if resolved in ("person", "company") and detect_type(target) == "taxid":
        resolved = "taxid"
    if resolved == "wallet" and is_valid_iban(target):
        resolved = "iban"
    elif resolved == "iban" and classify_wallet(target):
        resolved = "wallet"
    if resolved == "domain":
        # The Domain/IP card also takes a URL or a bracketed IPv6 address.
        try:
            host = urlparse(target if "://" in target else f"//{target}").hostname or ""
            if ":" in target and "://" not in target and not target.startswith("["):
                host = target
            ipaddress.ip_address(host)
            resolved = "ip"
            target = host
        except ValueError:
            pass
    if resolved == "onion" and not darkweb.is_onion_target(target):
        resolved = detect_type(target)
    darkweb_standalone = resolved == "darkweb"
    ctx = modules.begin_scan(profile, resolved, username=username)
    modules.allowed("local_analysis")
    modules.allowed("search_links")
    try:
        if darkweb_standalone:
            result = await lookup_darkweb(target, lang)
        elif resolved == "plate":
            result = await _lookup_plate(target, country)
        else:
            result = await LOOKUP_FUNCS[resolved](target)
    except LookupError_ as e:
        raise LookupError_(i18n.translate_text(str(e), lang)) from e
    # Sections are added below; a lookup's own list is left as it was.
    result = {**result, "sections": list(result.get("sections", []))}
    # Dork packs + dark-web mention links (manual links only).
    if not darkweb_standalone and resolved != "onion" and modules.allowed("dork_packs"):
        result.setdefault("sections", []).append({
            "title": "Dork packs (Google/Bing/Yandex, χειροκίνητα)",
            "items": [], "links": modules.dork_links(
                result.get("target", target), resolved, lang)})
    dark_section = None if darkweb_standalone else await _darkweb_section(
        result, target, resolved, lang)
    if dark_section:
        result.setdefault("sections", []).append(dark_section)
    scan = ctx.summary(lang)
    _used_providers = sorted({
        modules.MODULE_BY_ID[m]["requires_key"]
        for m in ctx.used
        if modules.MODULE_BY_ID.get(m, {}).get("requires_key")})
    scan["api_usage_warnings"] = api_usage.warnings_for(_used_providers, username=username)
    scan["api_key_sources"] = {p: ctx.key_sources.get(p, "") for p in _used_providers}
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
    if provenance:
        result["sections"].append(provenance)
    result["source_status"] = _source_status(result, ctx, lang)
    result["source_status_counts"] = provider_status.status_counts(
        result["source_status"])
    result["next_steps"] = _next_steps(result)
    # QA-005: both display variants from the canonical result, so the UI
    # can re-render in EL/EN without repeating any external request.
    # Scan metadata is language-specific; rebuild it per variant.
    # The dark web section also carries darkweb.py's own English texts.
    sections = result["sections"]
    canonical = {"el": [{k: v for k, v in x.items() if k != "english"}
                        for x in sections],
                 "en": [x.get("english") or x for x in sections]}
    result["sections"] = canonical["el"]
    variants = {}
    for variant_lang in ("el", "en"):
        variant = i18n.translate_result(
            {**result, "sections": canonical[variant_lang]}, variant_lang)
        variant_scan = ctx.summary(variant_lang)
        variant_scan["api_usage_warnings"] = scan["api_usage_warnings"]
        variant_scan["api_key_sources"] = scan["api_key_sources"]
        variant["scan"] = variant_scan
        variant["profile"] = variant_scan["profile"]
        variants[variant_lang] = variant
    import copy as _copy
    translated = _copy.deepcopy(variants[lang if lang in variants else "el"])
    translated["result_i18n"] = variants
    return translated


def _source_name_key(name: str) -> str:
    key = re.sub(r"\s+", " ", str(name or "")).strip().casefold()
    key = re.sub(r"\s+(api|\(.*\))$", "", key).strip()
    return key


def _source_status(result: dict, ctx=None, lang: str = "el") -> list[dict]:
    """Authoritative per-source statuses (QA-011): no duplicates, no
    missing provider, partial/local/manual kept distinct.

    Explicit provider_status entries win; tagged items fold into them
    (aggregating to partial when sub-checks disagree); remaining
    ``sources`` strings are classified local/manual/failed/success —
    never the legacy answered/link-only spellings.  Skipped modules
    keep their precise reason unless the provider already appears.
    """
    caveats = " ".join(result.get("caveats", []))
    explicit = [dict(x) for x in result.get("provider_status", [])
                if provider_status.normalize_status(x.get("status"))]
    for entry in explicit:
        entry["status"] = provider_status.normalize_status(entry["status"])
    entries = list(explicit)
    for sec in result.get("sections", []):
        for item in sec.get("items", []):
            status = provider_status.normalize_status(
                item.get("provider_status"))
            if status is None and item.get("status") == "unknown":
                status = provider_status.classify_item_text(
                    str(item.get("value", "")))
            if status is None:
                continue
            name = str(item.get("provider") or
                       str(item.get("label", "")).split(" — ")[0]).strip()
            if not name:
                continue
            entry = {"name": name, "status": status}
            if item.get("module"):
                entry["module"] = item["module"]
            if item.get("http_status"):
                entry["http_status"] = item["http_status"]
            if item.get("check"):
                entry["check"] = item["check"]
            if item.get("verified"):
                entry["verified"] = item["verified"]
            entries.append(entry)
    merged = provider_status.merge_entries(entries)
    known_keys = {_source_name_key(x["name"]) for x in merged}
    known_modules = {x.get("module") for x in merged if x.get("module")}
    for source in result.get("sources", []):
        key = _source_name_key(source)
        if not key or key in known_keys:
            continue
        # A source string naming an already-listed provider (e.g.
        # "crt.sh (πιστοποιητικά)" vs "crt.sh") is the same provider.
        if any(key.startswith(k) or k.startswith(key)
               for k in known_keys if len(k) >= 4):
            continue
        # Enumerated source ("Public APIs (GitLab/Keybase/...)") whose
        # providers are already listed individually is not a new source.
        paren = re.search(r"\(([^)]+)\)", source)
        if paren:
            parts = [_source_name_key(x) for x in
                     re.split(r"[/,]", paren.group(1)) if x.strip()]
            if len(parts) >= 2 and all(
                    any(part == k or part.startswith(k) or k.startswith(part)
                        for k in known_keys if len(k) >= 4)
                    for part in parts):
                continue
        low = source.casefold()
        core = source.split("(")[0].strip()
        if any(m in low for m in ("σύνδεσμ", "χειροκίνητ", "link-only",
                                  "manual")):
            entry = provider_status.manual_entry(source)
        elif any(m in low for m in ("τοπικά", "local", "offline",
                                    "checksum", "mod-97", "phonenumbers",
                                    "transliteration")):
            entry = provider_status.local_entry(source)
        elif core and core in caveats and "δεν απάντησε" in caveats:
            entry = {"name": source, "status": "failed"}
        elif any((item.get("status") == "unknown"
                  or "Άγνωστο" in str(item.get("value", ""))
                  or "Unknown" in str(item.get("value", "")))
                 and core and (core.casefold() in
                               (str(item.get("label", "")) + " "
                                + str(sec.get("title", ""))).casefold()
                               or any(tok.casefold() in
                                      (str(item.get("label", "")) + " "
                                       + str(sec.get("title", ""))).casefold()
                                      for tok in re.findall(
                                          r"[A-Za-z][A-Za-z0-9]{2,}", core)))
                 for sec in result.get("sections", [])
                 for item in sec.get("items", [])):
            entry = {"name": source, "status": "failed"}
        else:
            entry = {"name": source, "status": "success"}
        merged.append(entry)
        known_keys.add(key)
    if ctx is not None:
        names = {m["id"]: (m["name_en"] if lang == "en" else m["name_el"])
                 for m in modules.MODULES}
        status_by_reason = {"disabled": "disabled",
                            "profile_passive": "skipped-profile",
                            "profile_fast": "skipped-profile",
                            "requires_key": "requires-key"}
        for module_id, reason in ctx.skipped.items():
            if module_id in known_modules:
                continue
            merged.append({"name": names.get(module_id, module_id),
                           "status": status_by_reason.get(
                               reason, "skipped-profile"),
                           "module": module_id, "reason": reason})
    return provider_status.merge_entries(merged)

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
    "darkweb": ("Χειροκίνητος έλεγχος αναφορών (Ahmia/Intelligence X)",
              "Μόνο χειροκίνητα, σε απομονωμένο περιβάλλον με νομική βάση· ποτέ σύνδεση .onion από το εργαλείο."),
    "onion": ("Χειροκίνητος έλεγχος αναφορών (Ahmia)",
              "Μόνο χειροκίνητα, σε απομονωμένο περιβάλλον με νομική βάση· ποτέ σύνδεση .onion από το εργαλείο."),
    "image": ("Reverse image search",
              "Χειροκίνητος έλεγχος Lens/TinEye/Yandex και τεκμηρίωση EXIF ως ένδειξης."),
    "file": ("Ταύτιση hash",
             "Αναζήτησε το SHA-256 σε αποθηκευμένο υλικό και δημόσιες βάσεις."),
}


# Builds the "suggested next steps" list shown with a result.
def _next_steps(result: dict) -> list[dict]:
    steps = []
    text = _NEXT_STEP_TEXT.get(result.get("type", ""))
    summary = str(result.get("summary") or "")
    all_items = [i for sec in result.get("sections") or []
                 for i in sec.get("items") or []]
    if result.get("type") == "username":
        found = [i["label"] for i in all_items
                 if i.get("status") == "found" and i.get("label")]
        # Metadata rows repeat some confirmed platforms; unique labels only.
        found = list(dict.fromkeys(
            label.split(" — ")[0].split(" (")[0] for label in found))
        if found:
            text = (f"Άνοιξε τα επιβεβαιωμένα προφίλ ({', '.join(found)})",
                    "Σύγκρινε φωτογραφία/bio/συνδέσμους και κατέγραψε χειροκίνητα· ίδιο username δεν αποδεικνύει ίδιο πρόσωπο. Μετά έλεγξε τις χειροκίνητες πλατφόρμες.")
        else:
            text = ("Έλεγξε χειροκίνητα τις υπόλοιπες πλατφόρμες",
                    "Κανένα επιβεβαιωμένο αυτόματο προφίλ· άνοιξε τους χειροκίνητους συνδέσμους με ουδέτερο λογαριασμό έρευνας και κατέγραψε μόνο ό,τι δεις.")
    elif result.get("type") == "taxid":
        if "μη έγκυρο ψηφίο" in summary or "μη έγκυρος στο VIES" in summary:
            text = ("Έλεγξε αντιγραφή και πηγή του ΑΦΜ/VAT",
                    "Το αποτέλεσμα είναι άκυρο, άρα μην ψάχνεις εταιρεία από ανύπαρκτη επωνυμία VIES. Σύγκρινε κάθε ψηφίο με το έγγραφο/πηγή και ζήτα σωστό ΑΦΜ/VAT.")
        elif "άγνωστο" in summary.casefold() or "παραλείφθηκε" in summary:
            text = ("Επανάλαβε ή έλεγξε χειροκίνητα στο VIES",
                    "Άγνωστο/παραλείφθηκε δεν σημαίνει άκυρο. Δοκίμασε ξανά αργότερα ή χειροκίνητα στο VIES πριν συμπεράνεις.")
    elif result.get("type") == "ip" and any(
            marker in summary + " " + " ".join(str(i.get("value") or "") for i in all_items)
            for marker in ("TEST-NET", "τεκμηρίωσης", "ιδιωτική", "loopback",
                           "link-local", "CGNAT", "benchmarking")):
        text = ("Μην ψάχνεις πάροχο/abuse για ειδική IP",
                "Είναι ειδική/μη δημόσια διεύθυνση, όχι πραγματικός host στο internet. Έλεγξε από πού προήλθε στο έγγραφο/log και ζήτα τη δημόσια IP αν υπάρχει.")
    if text:
        steps.append({"label": text[0], "detail": text[1], "priority": 1})
    for entity in [e for e in (result.get("entities") or [])[1:]
                   if e.get("pivot") is not False][:3]:
        steps.append({
            "label": f"Pivot: {entity.get('type')} {str(entity.get('value'))[:80]}",
            "detail": (entity.get("reason") or
                       "Σχετική οντότητα από τα ευρήματα")
                      + " — τρέξε την ως ξεχωριστή έρευνα στην ίδια υπόθεση.",
            "priority": 2,
            "pivot_type": entity.get("type"), "pivot_value": entity.get("value"),
        })
    return steps
