"""Free, key-less research sources added in 1.1.0 and 1.2.0.

GLEIF (legal entities), Bluesky (official public API), GitHub public
repositories, Telegram channel previews, TED procurement notices and the OFAC
SDN and EU sanctions lists. Every source reports an authoritative
provider status, a failure is "unknown" (never "not found") and our own
request rate is capped per provider.

The sanctions lists are downloaded whole and searched on this computer, so
the investigation target is never sent to their publishers. A name match is never an
identification: it is reported as "possible".
"""
from __future__ import annotations

import asyncio
import html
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
    "Λίστα ΕΕ": "2026-12-29",
    "TED": "2026-12-29",
    "Telegram": "2026-12-29",
}

# Our own minimum spacing between requests (seconds), below each provider's
# published limit (GLEIF: 60/minute).
_MIN_INTERVAL = {"GLEIF": 1.1, "Bluesky API": 0.2, "GitHub API": 1.0,
                 "TED": 1.0, "Telegram": 1.0}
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


# ---------------------------------------------------------- sanctions lists
OFAC_URL = "https://www.treasury.gov/ofac/downloads/sdn.xml"
# The token is the public one the European Commission publishes in its own
# feed: https://webgate.ec.europa.eu/fsd/fsf/public/rss
EU_URL = ("https://webgate.ec.europa.eu/fsd/fsf/public/files/"
          "xmlFullSanctionsList_1_1/content?token=dG9rZW4tMjAxNw")
LIST_MAX_BYTES = 80 * 1024 * 1024
LIST_REFRESH_SECONDS = 24 * 3600
# After a failed download, do not retry on every investigation.
LIST_RETRY_SECONDS = 15 * 60
_WALLET_ID_PREFIX = "Digital Currency Address - "


def list_downloads_enabled() -> bool:
    """``OSINT_LIST_DOWNLOADS=false`` for offline installations and tests."""
    return os.environ.get("OSINT_LIST_DOWNLOADS", "true").strip().lower() \
        not in ("0", "false", "no", "off")


def name_key(name: str) -> str:
    """Order- and punctuation-independent form of a name («Α.Ε.» = «ΑΕ»)."""
    text = unicodedata.normalize("NFKD", str(name or "")).casefold()
    text = "".join(c for c in text if not unicodedata.combining(c))
    return " ".join(sorted(re.findall(r"[^\W_]+", text.replace(".", ""))))


def _wallet_key(address: str) -> str:
    # Hex (EVM) addresses are case-insensitive; base58 ones are not.
    address = address.strip()
    return address.lower() if address.lower().startswith("0x") else address


def _tag_name(element) -> str:
    return element.tag.rsplit("}", 1)[-1]


def _child(element, name: str) -> str:
    for sub in element:
        if _tag_name(sub) == name:
            return (sub.text or "").strip()
    return ""


def parse_ofac(source) -> dict:
    """Stream the SDN XML into ``{published, names, wallets}``."""
    names: dict[str, list] = {}
    wallets: dict[str, list] = {}
    published = ""
    count = 0
    for _event, element in ET.iterparse(source, events=("end",)):
        kind = _tag_name(element)
        if kind == "Publish_Date":
            published = (element.text or "").strip()
        if kind != "sdnEntry":
            continue
        count += 1
        primary = " ".join(x for x in (_child(element, "firstName"),
                                       _child(element, "lastName")) if x)
        entry = {"ref": f"uid {_child(element, 'uid')}", "name": primary,
                 "person": _child(element, "sdnType") == "Individual",
                 "type": _child(element, "sdnType"), "programs": [],
                 "url": "https://sanctionssearch.ofac.treas.gov/Details.aspx?id="
                        + quote(_child(element, "uid"))}
        aliases = [(primary, False)]
        for sub in element.iter():
            sub_kind = _tag_name(sub)
            if sub_kind == "program" and sub.text:
                entry["programs"].append(sub.text.strip())
            elif sub_kind == "aka":
                alias = " ".join(x for x in (_child(sub, "firstName"),
                                             _child(sub, "lastName")) if x)
                aliases.append((alias, _child(sub, "category") == "weak"))
            elif sub_kind == "id":
                id_type = _child(sub, "idType")
                number = _child(sub, "idNumber")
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


def parse_eu(source) -> dict:
    """Stream the EU consolidated list (XML 1.1) into the same shape."""
    names: dict[str, list] = {}
    published = ""
    count = 0
    for event, element in ET.iterparse(source, events=("start", "end")):
        kind = _tag_name(element)
        if event == "start":
            if kind == "export":
                published = str(element.get("generationDate") or "")[:10]
            continue
        if kind != "sanctionEntity":
            continue
        count += 1
        entry = {"ref": element.get("euReferenceNumber") or
                        f"id {element.get('logicalId')}",
                 "name": "", "person": False, "type": "", "programs": [],
                 "url": "https://www.sanctionsmap.eu/"}
        aliases = []
        for sub in element:
            sub_kind = _tag_name(sub)
            if sub_kind == "subjectType":
                entry["type"] = sub.get("code") or ""
                entry["person"] = entry["type"] == "person"
            elif sub_kind == "regulation" and sub.get("programme"):
                if sub.get("programme") not in entry["programs"]:
                    entry["programs"].append(sub.get("programme"))
            elif sub_kind == "nameAlias" and sub.get("wholeName"):
                aliases.append((sub.get("wholeName").strip(),
                                sub.get("strong") == "false"))
        if aliases:
            entry["name"] = aliases[0][0]
        for alias, weak in aliases:
            key = name_key(alias)
            if key and (entry, weak) not in names.get(key, []):
                names.setdefault(key, []).append((entry, weak))
        element.clear()
    if not count:
        raise ValueError("no EU sanction entities")
    return {"published": published, "names": names, "wallets": {}}


class LocalList:
    """A public list kept as a local file and searched on this computer."""

    def __init__(self, module: str, provider: str, url: str, filename: str,
                 parse):
        self.module, self.provider, self.url = module, provider, url
        self.filename, self.parse = filename, parse
        self._lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        self._key, self._index = None, None
        self._failed_at = float("-inf")

    def path(self) -> Path:
        return Path(db.data_dir()) / "lists" / self.filename

    async def download(self, path: Path) -> None:
        from . import capture
        async with httpx.AsyncClient(
                timeout=httpx.Timeout(90.0, connect=10.0),
                headers={"User-Agent": "OSINT-Investigator (sanctions list)"},
                **http_client_kwargs()) as client:
            response = await capture.safe_get(
                client, self.url, max_bytes=LIST_MAX_BYTES,
                proxy_resolves=bool(proxy_from_env()))
        response.raise_for_status()
        path.parent.mkdir(parents=True, exist_ok=True)
        partial = path.with_suffix(f".{os.getpid()}.part")
        partial.write_bytes(response.content)
        try:
            # A truncated or wrong document never replaces a good copy.
            await asyncio.to_thread(self.parse, str(partial))
            partial.replace(path)
        finally:
            partial.unlink(missing_ok=True)

    def _load(self, path: Path) -> dict:
        key = (str(path), path.stat().st_mtime_ns)
        with self._lock:
            if self._key != key:
                self._index, self._key = self.parse(str(path)), key
            return self._index

    async def index(self) -> tuple[dict | None, int, Exception | None]:
        """(index, age of the local copy in days, download error)."""
        path = self.path()
        error: Exception | None = None
        stale = not path.exists() or \
            time.time() - path.stat().st_mtime > LIST_REFRESH_SECONDS
        if stale and list_downloads_enabled():
            if time.monotonic() - self._failed_at < LIST_RETRY_SECONDS:
                error = TimeoutError("recent download failure")
            else:
                try:
                    await self.download(path)
                except Exception as exc:
                    self._failed_at = time.monotonic()
                    error = exc
        if not path.exists():
            return None, 0, error
        try:
            index = await asyncio.to_thread(self._load, path)
        except Exception as exc:
            return None, 0, exc
        return index, int((time.time() - path.stat().st_mtime) // 86400), error


OFAC = LocalList("ofac", "OFAC SDN", OFAC_URL, "ofac_sdn.xml", parse_ofac)
EU = LocalList("eu_sanctions", "Λίστα ΕΕ", EU_URL, "eu_sanctions.xml",
               parse_eu)


def _entry_items(source: LocalList, entry: dict, note: str,
                 status: str) -> list[dict]:
    # The reference identifies the entry as much as the name does, so it
    # stays in the item that protected exports mask.
    details = " · ".join(x for x in (
        ", ".join(entry["programs"]), entry["type"], note) if x)
    return [
        _item(source.provider, source.module, "success",
              f"{source.provider} — όνομα στη λίστα",
              f"{entry['name']} · {entry['ref']}", status=status,
              url=entry["url"]),
        _item(source.provider, source.module, "success",
              f"{source.provider} — πρόγραμμα & είδος ταύτισης", details,
              url=entry["url"]),
    ]


async def list_items(source: LocalList, caveats: list, *, names=(),
                     wallet: str = "", person: bool = False) -> list[dict]:
    """Exact matches of a name (any order) or wallet address in one list."""
    if not modules.allowed(source.module):
        return []
    provider = source.provider
    label = f"{provider} — έλεγχος λίστας κυρώσεων"
    index, age_days, error = await source.index()
    if index is None:
        if error is None:
            return [_item(provider, source.module, "skipped", label,
                          "Παραλείφθηκε — δεν υπάρχει τοπική λίστα και η λήψη "
                          "λιστών είναι απενεργοποιημένη", status="unknown")]
        return [_unanswered(provider, source.module, label, caveats,
                            exc=error)]
    if age_days >= 2:
        caveats.append(
            f"Η τοπική λίστα {provider} είναι {age_days} ημερών (η ανανέωση "
            "δεν έγινε) — νεότερες καταχωρήσεις δεν ελέγχθηκαν.")
    matches: dict[str, list[dict]] = {}
    if wallet:
        for entry, currency in index["wallets"].get(_wallet_key(wallet), []):
            matches[entry["ref"]] = _entry_items(
                source, entry, f"διεύθυνση {currency} στη λίστα", "found")
    for key in {name_key(n) for n in names}:
        # A single word is too common to mean anything for a person.
        if not key or (person and " " not in key):
            continue
        for entry, weak in index["names"].get(key, []):
            if person != entry["person"]:
                continue
            note = "ασθενές ψευδώνυμο" if weak else "ακριβής ταύτιση ονόματος"
            matches.setdefault(entry["ref"], _entry_items(
                source, entry, note, "possible"))
    published = index["published"] or "—"
    if not matches:
        return [_item(
            provider, source.module, "no-result", label,
            f"Καμία ακριβής ταύτιση στη λίστα της {published} — δεν αποτελεί "
            "βεβαίωση μη κύρωσης (άλλες γραφές ή λίστες δεν ελέγχθηκαν)",
            status="not-found")]
    caveat = (
        "Ταύτιση με λίστα κυρώσεων: ίδιο όνομα δεν σημαίνει ίδιο πρόσωπο ή "
        "οντότητα — επαλήθευσε με ημερομηνία γέννησης, χώρα και τα υπόλοιπα "
        "στοιχεία της καταχώρησης.")
    if caveat not in caveats:
        caveats.append(caveat)
    return [item for found in list(matches.values())[:5] for item in found]


async def sanctions_items(caveats: list, *, names=(), person: bool = False
                          ) -> list[dict]:
    """Name check against the OFAC and EU lists."""
    items: list[dict] = []
    for source in (OFAC, EU):
        items += await list_items(source, caveats, names=names, person=person)
    return items


def list_sources(items: list[dict]) -> list[str]:
    """«Sources» entries for the lists that produced items."""
    return [f"{p} (τοπική λίστα)"
            for p in dict.fromkeys(i["provider"] for i in items)]


def sanctions_headline(items: list[dict]) -> str:
    """Short addition to the result summary, so that a hit is not buried."""
    statuses = {i.get("status") for i in items}
    if "found" in statuses:
        return " · διεύθυνση σε λίστα κυρώσεων"
    if "possible" in statuses:
        return " · πιθανή ταύτιση σε λίστα κυρώσεων"
    return ""


# ---------------------------------------------------------------------- TED
TED_URL = "https://api.ted.europa.eu/v3/notices/search"


def _ted_text(value) -> str:
    """TED fields are ``{language: text | [text]}``; English first."""
    if isinstance(value, dict):
        value = value.get("eng") or next(iter(value.values()), "")
    if isinstance(value, list):
        value = value[0] if value else ""
    return " ".join(str(value or "").split())


def parse_ted(data: dict, name: str) -> list[dict]:
    items = []
    for notice in (data or {}).get("notices") or []:
        number = str(notice.get("publication-number") or "")
        winners = notice.get("winner-name") or {}
        winners = [w for v in (winners.values() if isinstance(winners, dict)
                               else [winners])
                   for w in (v if isinstance(v, list) else [v])]
        exact = any(name_key(w) == name_key(name) for w in winners)
        value = " · ".join(x for x in (
            str(notice.get("publication-date") or "")[:10],
            _ted_text(notice.get("buyer-name")),
            _ted_text(notice.get("notice-title"))[:160]) if x)
        items.append(_item(
            "TED", "ted", "success",
            "TED — σύμβαση με ίδια επωνυμία αναδόχου" if exact
            else "TED — σύμβαση με παρόμοια επωνυμία αναδόχου",
            value, status="possible",
            url=f"https://ted.europa.eu/en/notice/-/detail/{quote(number)}"))
    return items


async def ted_items(client: httpx.AsyncClient, name: str,
                    caveats: list) -> list[dict]:
    """EU public procurement notices naming the company as winner."""
    if not modules.allowed("ted"):
        return []
    label = "TED — ευρωπαϊκές δημόσιες συμβάσεις"
    term = " ".join(re.sub(r'["\\]', " ", name).split())
    try:
        await throttle("TED")
        response = await client.post(TED_URL, json={
            "query": f'winner-name ~ "{term}" SORT BY publication-date DESC',
            "fields": ["publication-number", "publication-date", "buyer-name",
                       "notice-title", "winner-name"],
            "limit": 5})
        if response.status_code != 200:
            return [_unanswered("TED", "ted", label, caveats,
                                response=response)]
        data = response.json()
        items = parse_ted(data, name)
    except Exception as exc:
        return [_unanswered("TED", "ted", label, caveats, exc=exc)]
    if not items:
        return [_item("TED", "ted", "no-result", label,
                      "Δεν βρέθηκαν ανακοινώσεις με αυτή την επωνυμία ως "
                      "ανάδοχο", status="not-found")]
    total = data.get("totalNoticeCount")
    return [_item("TED", "ted", "success", label,
                  f"Ανακοινώσεις συνολικά: {total} (εμφανίζονται έως "
                  f"{len(items)})")] + items


# ----------------------------------------------------------------- Telegram
_TELEGRAM_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{3,31}$")
_TELEGRAM_FIELD = (
    r'class="tgme_channel_info_{}"[^>]*>(.*?)</div>')


def _telegram_text(page: str, field: str) -> str:
    match = re.search(_TELEGRAM_FIELD.format(field), page, re.DOTALL)
    if not match:
        return ""
    text = re.sub(r"<br\s*/?>", " ", match.group(1))
    return " ".join(html.unescape(re.sub(r"<[^>]+>", "", text)).split())


async def telegram_lookup(client: httpx.AsyncClient, username: str,
                          caveats: list) -> tuple[list[dict], str]:
    """(items, description) from the public web preview of a channel. A user
    account or a private channel has no preview, so that is never read as
    «no such account»."""
    if not _TELEGRAM_RE.match(username):
        return [], ""
    label = "Telegram — δημόσιο κανάλι"
    try:
        await throttle("Telegram")
        response = await client.get(f"https://t.me/s/{quote(username)}",
                                    follow_redirects=False)
        page = response.text or ""
        title = _telegram_text(page, "header_title") \
            if response.status_code == 200 else ""
        if response.status_code in (301, 302):
            return [_item(
                "Telegram", "profile_apis", "no-result", label,
                "Χωρίς δημόσια προεπισκόπηση καναλιού (μπορεί να υπάρχει "
                "λογαριασμός ή ιδιωτικό κανάλι — έλεγξε χειροκίνητα)",
                status="not-found")], ""
        if not title:
            if response.status_code != 200:
                return [_unanswered("Telegram", "profile_apis", label,
                                    caveats, response=response)], ""
            return [_item("Telegram", "profile_apis", "failed", label,
                          "Άγνωστο — μη αναγνωρίσιμη απάντηση της πηγής",
                          status="unknown")], ""
        description = _telegram_text(page, "description")
        counter = re.search(
            r'counter_value">([^<]+)</span>\s*<span class="counter_type">'
            r"subscribers?<", page)
        bits = [title, description[:160],
                f"συνδρομητές {counter.group(1)}" if counter else ""]
        return [_item("Telegram", "profile_apis", "success", label,
                      " · ".join(b for b in bits if b), status="found",
                      url=f"https://t.me/s/{quote(username)}")], description
    except Exception as exc:
        return [_unanswered("Telegram", "profile_apis", label, caveats,
                            exc=exc)], ""
