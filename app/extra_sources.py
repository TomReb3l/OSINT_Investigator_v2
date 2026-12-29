"""Free, key-less research sources added in 1.1.0.

GLEIF (legal entities), Bluesky (official public API), GitHub public
repositories and the OFAC SDN list. Every source reports an authoritative
provider status, a failure is "unknown" (never "not found") and our own
request rate is capped per provider.

The OFAC list is downloaded whole and searched on this computer, so the
investigation target is never sent to OFAC. A name match is never an
identification: it is reported as "possible".
"""
from __future__ import annotations

import asyncio
import os
import re
import threading
import time
import unicodedata
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import quote

import httpx

from . import db, modules, provider_status
from .paths import http_client_kwargs, proxy_from_env

# Date on which each source's endpoint and response shape were last checked
# against the live service. Shown to the investigator with the result.
LAST_VERIFIED = {
    "GLEIF": "2026-12-29",
    "Bluesky API": "2026-12-29",
    "GitHub API": "2026-12-29",
    "OFAC SDN": "2026-12-29",
}

# Our own minimum spacing between requests (seconds), below each provider's
# published limit (GLEIF: 60/minute).
_MIN_INTERVAL = {"GLEIF": 1.1, "Bluesky API": 0.2, "GitHub API": 1.0}
_next_slot: dict[str, float] = {}


async def throttle(provider: str) -> None:
    now = time.monotonic()
    slot = max(now, _next_slot.get(provider, 0.0))
    _next_slot[provider] = slot + _MIN_INTERVAL.get(provider, 0.0)
    if slot > now:
        await asyncio.sleep(slot - now)


def _item(provider: str, module: str, provider_state: str, label: str,
          value: str, **extra) -> dict:
    """``provider_state`` is how the source answered; an optional ``status``
    in ``extra`` is what it says about the target."""
    return {"label": label, "value": value, "provider": provider,
            "module": module, "provider_status": provider_state,
            "verified": LAST_VERIFIED[provider], **extra}


def _unanswered(provider: str, module: str, label: str, caveats: list,
                *, response=None, exc: Exception | None = None) -> dict:
    extra = {}
    if exc is not None:
        status = provider_status.classify_exception(exc)
    else:
        status = provider_status.classify_http_status(
            response.status_code, (response.text or "")[:2000])
        extra["http_status"] = response.status_code
    caveats.append(
        f"Η πηγή «{provider}» δεν απάντησε (δίκτυο/timeout/σφάλμα υπηρεσίας) — "
        "το αντίστοιχο αποτέλεσμα είναι άγνωστο, όχι «δεν βρέθηκε». "
        "Οι έρευνες απαιτούν σύνδεση στο διαδίκτυο.")
    return _item(provider, module, status, label,
                 "Άγνωστο — η πηγή δεν απάντησε", status="unknown", **extra)


# -------------------------------------------------------------------- GLEIF
GLEIF_URL = "https://api.gleif.org/api/v1/lei-records"


def parse_gleif(data: dict, limit: int = 5) -> list[dict]:
    """LEI records -> items. Name and LEI sit in their own item so that
    protected exports can mask them."""
    items: list[dict] = []
    for record in ((data or {}).get("data") or [])[:limit]:
        attributes = record.get("attributes") or {}
        entity = attributes.get("entity") or {}
        name = (entity.get("legalName") or {}).get("name")
        lei = attributes.get("lei") or record.get("id")
        if not name or not lei:
            continue
        registered = entity.get("registeredAs")
        address = entity.get("legalAddress") or {}
        identity = " · ".join(
            str(x) for x in (name, f"LEI {lei}",
                             f"№ {registered}" if registered else "") if x)
        details = " · ".join(
            str(x) for x in (address.get("country"), entity.get("status")) if x)
        items.append(_item(
            "GLEIF", "gleif", "success", "GLEIF — νομική επωνυμία & LEI",
            identity, status="possible",
            url=f"https://search.gleif.org/#/record/{quote(str(lei))}"))
        if details:
            items.append(_item(
                "GLEIF", "gleif", "success",
                "GLEIF — χώρα & κατάσταση εγγραφής", details))
    return items


async def gleif_items(client: httpx.AsyncClient, name: str,
                      caveats: list) -> list[dict]:
    if not modules.allowed("gleif"):
        return []
    label = "GLEIF — μητρώο LEI"
    try:
        await throttle("GLEIF")
        response = await client.get(
            GLEIF_URL, params={"filter[entity.legalName]": name,
                               "page[size]": "5"},
            headers={"Accept": "application/vnd.api+json"})
        if response.status_code != 200:
            return [_unanswered("GLEIF", "gleif", label, caveats,
                                response=response)]
        items = parse_gleif(response.json())
    except Exception as exc:
        return [_unanswered("GLEIF", "gleif", label, caveats, exc=exc)]
    if not items:
        return [_item("GLEIF", "gleif", "no-result", label,
                      "Καμία εγγραφή LEI με αυτή την επωνυμία (πολλές "
                      "εταιρείες δεν έχουν LEI)", status="not-found")]
    return items


# ------------------------------------------------------------------ Bluesky
BLUESKY_URL = "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile"
_HANDLE_RE = re.compile(
    r"^(?=.{4,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z][a-zA-Z0-9-]*$")


def bluesky_handle(username: str) -> str | None:
    """A username with a dot is a full (domain) handle; otherwise the default
    ``.bsky.social`` one. Characters Bluesky does not allow give None."""
    handle = username if "." in username else f"{username}.bsky.social"
    return handle.lower() if _HANDLE_RE.match(handle) else None


async def bluesky_lookup(client: httpx.AsyncClient, username: str,
                         caveats: list) -> tuple[list[dict], str]:
    """(items, profile description) for the handle derived from username."""
    handle = bluesky_handle(username)
    if handle is None:
        return [], ""
    label = "Bluesky — δημόσια στοιχεία"
    try:
        await throttle("Bluesky API")
        response = await client.get(BLUESKY_URL, params={"actor": handle})
        if response.status_code == 400 and \
                "profile not found" in (response.text or "").lower():
            return [_item("Bluesky API", "profile_apis", "no-result", label,
                          "Δεν βρέθηκε", status="not-found")], ""
        if response.status_code != 200:
            return [_unanswered("Bluesky API", "profile_apis", label, caveats,
                                response=response)], ""
        data = response.json()
        description = " ".join(str(data.get("description") or "").split())
        followers = data.get("followersCount")
        created = str(data.get("createdAt") or "")[:10]
        bits = [data.get("displayName"), description[:160],
                f"ακόλουθοι {followers}" if followers is not None else "",
                f"από {created}" if created else ""]
        return [_item("Bluesky API", "profile_apis", "success", label,
                      " · ".join(str(b) for b in bits if b) or "—",
                      status="found",
                      url=f"https://bsky.app/profile/{quote(handle)}")], \
            description
    except Exception as exc:
        return [_unanswered("Bluesky API", "profile_apis", label, caveats,
                            exc=exc)], ""


# ------------------------------------------------------------------- GitHub
def parse_github_repos(data, limit: int = 5) -> str:
    names = []
    for repo in (data or [])[:limit]:
        name = str(repo.get("name") or "")[:100]
        if not name:
            continue
        extra = [str(x) for x in (repo.get("language"),
                                  str(repo.get("pushed_at") or "")[:10]) if x]
        if repo.get("fork"):
            extra.append("fork")
        names.append(f"{name} ({', '.join(extra)})" if extra else name)
    return " · ".join(names)


async def github_repo_items(client: httpx.AsyncClient, username: str,
                            caveats: list) -> list[dict]:
    """Most recently pushed public repositories of a confirmed GitHub user."""
    label = "GitHub — πρόσφατα δημόσια repositories"
    try:
        await throttle("GitHub API")
        response = await client.get(
            f"https://api.github.com/users/{quote(username)}/repos",
            params={"sort": "pushed", "per_page": "5"},
            headers={"Accept": "application/vnd.github+json"})
        if response.status_code != 200:
            return [_unanswered("GitHub API", "profile_apis", label, caveats,
                                response=response)]
        summary = parse_github_repos(response.json())
    except Exception as exc:
        return [_unanswered("GitHub API", "profile_apis", label, caveats,
                            exc=exc)]
    if not summary:
        return [_item("GitHub API", "profile_apis", "no-result", label,
                      "Δεν βρέθηκαν δημόσια repositories",
                      status="not-found")]
    return [_item("GitHub API", "profile_apis", "success", label, summary,
                  url=f"https://github.com/{quote(username)}?tab=repositories")]


# ----------------------------------------------------------------- OFAC SDN
OFAC_URL = "https://www.treasury.gov/ofac/downloads/sdn.xml"
OFAC_MAX_BYTES = 80 * 1024 * 1024
OFAC_REFRESH_SECONDS = 24 * 3600
# After a failed download, do not retry on every investigation.
OFAC_RETRY_SECONDS = 15 * 60
_WALLET_ID_PREFIX = "Digital Currency Address - "

_ofac_lock = threading.Lock()
_ofac_cache: dict = {"key": None, "index": None}
_ofac_failed_at = float("-inf")


def list_downloads_enabled() -> bool:
    """``OSINT_LIST_DOWNLOADS=false`` for offline installations and tests."""
    return os.environ.get("OSINT_LIST_DOWNLOADS", "true").strip().lower() \
        not in ("0", "false", "no", "off")


def ofac_path() -> Path:
    return Path(db.data_dir()) / "lists" / "ofac_sdn.xml"


def name_key(name: str) -> str:
    """Order- and punctuation-independent form of a name."""
    text = unicodedata.normalize("NFKD", str(name or "")).casefold()
    text = "".join(c for c in text if not unicodedata.combining(c))
    return " ".join(sorted(re.findall(r"[^\W_]+", text)))


def _wallet_key(address: str) -> str:
    # Hex (EVM) addresses are case-insensitive; base58 ones are not.
    address = address.strip()
    return address.lower() if address.lower().startswith("0x") else address


def parse_ofac(source) -> dict:
    """Stream the SDN XML into ``{published, names, wallets}``."""
    names: dict[str, list] = {}
    wallets: dict[str, list] = {}
    published = ""
    count = 0

    def tag(element) -> str:
        return element.tag.rsplit("}", 1)[-1]

    def child(element, name: str) -> str:
        for sub in element:
            if tag(sub) == name:
                return (sub.text or "").strip()
        return ""

    for _event, element in ET.iterparse(source, events=("end",)):
        kind = tag(element)
        if kind == "Publish_Date":
            published = (element.text or "").strip()
        if kind != "sdnEntry":
            continue
        count += 1
        primary = " ".join(x for x in (child(element, "firstName"),
                                       child(element, "lastName")) if x)
        entry = {"uid": child(element, "uid"), "name": primary,
                 "type": child(element, "sdnType"), "programs": []}
        aliases = [(primary, False)]
        for sub in element.iter():
            sub_kind = tag(sub)
            if sub_kind == "program" and sub.text:
                entry["programs"].append(sub.text.strip())
            elif sub_kind == "aka":
                alias = " ".join(x for x in (child(sub, "firstName"),
                                             child(sub, "lastName")) if x)
                aliases.append((alias, child(sub, "category") == "weak"))
            elif sub_kind == "id":
                id_type = child(sub, "idType")
                number = child(sub, "idNumber")
                if id_type.startswith(_WALLET_ID_PREFIX) and number:
                    wallets.setdefault(_wallet_key(number), []).append(
                        (entry, id_type[len(_WALLET_ID_PREFIX):]))
        for alias, weak in aliases:
            key = name_key(alias)
            if key:
                names.setdefault(key, []).append((entry, weak))
        element.clear()
    if not count:
        raise ValueError("no SDN entries")
    return {"published": published, "names": names, "wallets": wallets}


async def _download_ofac(path: Path) -> None:
    from . import capture
    async with httpx.AsyncClient(
            timeout=httpx.Timeout(90.0, connect=10.0),
            headers={"User-Agent": "OSINT-Investigator (sanctions list)"},
            **http_client_kwargs()) as client:
        response = await capture.safe_get(
            client, OFAC_URL, max_bytes=OFAC_MAX_BYTES,
            proxy_resolves=bool(proxy_from_env()))
    response.raise_for_status()
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_suffix(f".{os.getpid()}.part")
    partial.write_bytes(response.content)
    try:
        # A truncated or wrong document never replaces a good copy.
        await asyncio.to_thread(parse_ofac, str(partial))
        partial.replace(path)
    finally:
        partial.unlink(missing_ok=True)


def _load(path: Path) -> dict:
    key = (str(path), path.stat().st_mtime_ns)
    with _ofac_lock:
        if _ofac_cache["key"] != key:
            _ofac_cache.update(index=parse_ofac(str(path)), key=key)
        return _ofac_cache["index"]


async def ofac_index() -> tuple[dict | None, int, Exception | None]:
    """(index, age of the local copy in days, download error)."""
    global _ofac_failed_at
    path = ofac_path()
    error: Exception | None = None
    stale = not path.exists() or \
        time.time() - path.stat().st_mtime > OFAC_REFRESH_SECONDS
    if stale and list_downloads_enabled():
        if time.monotonic() - _ofac_failed_at < OFAC_RETRY_SECONDS:
            error = TimeoutError("recent download failure")
        else:
            try:
                await _download_ofac(path)
            except Exception as exc:
                _ofac_failed_at = time.monotonic()
                error = exc
    if not path.exists():
        return None, 0, error
    try:
        index = await asyncio.to_thread(_load, path)
    except Exception as exc:
        return None, 0, exc
    return index, int((time.time() - path.stat().st_mtime) // 86400), error


def _ofac_entry_items(entry: dict, note: str, status: str) -> list[dict]:
    # The uid identifies the entry as much as the name does, so it stays in
    # the item that protected exports mask.
    details = " · ".join(x for x in (
        ", ".join(entry["programs"]), entry["type"], note) if x)
    url = "https://sanctionssearch.ofac.treas.gov/Details.aspx?id=" \
        + quote(entry["uid"])
    return [
        _item("OFAC SDN", "ofac", "success", "OFAC SDN — όνομα στη λίστα",
              f"{entry['name']} · uid {entry['uid']}", status=status, url=url),
        _item("OFAC SDN", "ofac", "success",
              "OFAC SDN — πρόγραμμα & είδος ταύτισης", details, url=url),
    ]


def ofac_headline(items: list[dict]) -> str:
    """Short addition to the result summary, so that a hit is not buried."""
    statuses = {i.get("status") for i in items}
    if "found" in statuses:
        return " · διεύθυνση στη λίστα κυρώσεων OFAC"
    if "possible" in statuses:
        return " · πιθανή ταύτιση στη λίστα κυρώσεων OFAC"
    return ""


async def ofac_items(caveats: list, *, names=(), wallet: str = "",
                     person: bool = False) -> list[dict]:
    """Exact matches of a name (any order) or wallet address in the SDN list."""
    if not modules.allowed("ofac"):
        return []
    label = "OFAC SDN — έλεγχος λίστας κυρώσεων"
    index, age_days, error = await ofac_index()
    if index is None:
        if error is None:
            return [_item("OFAC SDN", "ofac", "skipped", label,
                          "Παραλείφθηκε — δεν υπάρχει τοπική λίστα και η λήψη "
                          "λιστών είναι απενεργοποιημένη", status="unknown")]
        return [_unanswered("OFAC SDN", "ofac", label, caveats, exc=error)]
    if age_days >= 2:
        caveats.append(
            f"Η τοπική λίστα OFAC είναι {age_days} ημερών (η ανανέωση δεν "
            "έγινε) — νεότερες καταχωρήσεις δεν ελέγχθηκαν.")
    matches: dict[str, list[dict]] = {}
    if wallet:
        for entry, currency in index["wallets"].get(_wallet_key(wallet), []):
            matches[entry["uid"]] = _ofac_entry_items(
                entry, f"διεύθυνση {currency} στη λίστα", "found")
    keys = {name_key(n) for n in names}
    for key in keys:
        # A single word is too common to mean anything for a person.
        if not key or (person and " " not in key):
            continue
        for entry, weak in index["names"].get(key, []):
            if person != (entry["type"] == "Individual"):
                continue
            note = "ασθενές ψευδώνυμο" if weak else "ακριβής ταύτιση ονόματος"
            matches.setdefault(entry["uid"],
                               _ofac_entry_items(entry, note, "possible"))
    published = index["published"] or "—"
    if not matches:
        return [_item(
            "OFAC SDN", "ofac", "no-result", label,
            f"Καμία ακριβής ταύτιση στη λίστα της {published} — δεν αποτελεί "
            "βεβαίωση μη κύρωσης (άλλες γραφές ή λίστες δεν ελέγχθηκαν)",
            status="not-found")]
    caveats.append(
        "Ταύτιση με λίστα κυρώσεων: ίδιο όνομα δεν σημαίνει ίδιο πρόσωπο ή "
        "οντότητα — επαλήθευσε με ημερομηνία γέννησης, χώρα και τα υπόλοιπα "
        "στοιχεία της καταχώρησης.")
    items = [item for found in list(matches.values())[:5] for item in found]
    return items
