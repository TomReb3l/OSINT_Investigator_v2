"""Sanctions screening against local copies of the OFAC, EU, UN and UK lists.

Each list is downloaded whole and searched on this computer, so the
investigation target is never sent to its publisher. A name match is never an
identification: it is reported as "possible". Only an exact wallet address on
the OFAC list is reported as "found".
"""
from __future__ import annotations

import asyncio
import csv
import os
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import quote

import httpx

from . import db, modules
from .paths import http_client_kwargs, proxy_from_env
from .source_items import name_key, source_item, unanswered

OFAC_URL = "https://www.treasury.gov/ofac/downloads/sdn.xml"
# The token is the public one the European Commission publishes in its own
# feed: https://webgate.ec.europa.eu/fsd/fsf/public/rss
EU_URL = ("https://webgate.ec.europa.eu/fsd/fsf/public/files/"
          "xmlFullSanctionsList_1_1/content?token=dG9rZW4tMjAxNw")
UN_URL = "https://scsanctions.un.org/resources/xml/en/consolidated.xml"
UK_URL = "https://sanctionslist.fcdo.gov.uk/docs/UK-Sanctions-List.csv"
_UN_PAGE = "https://main.un.org/securitycouncil/en/content/un-sc-consolidated-list"
_UK_PAGE = "https://www.gov.uk/government/publications/the-uk-sanctions-list"
_UK_NAME_COLUMNS = tuple(f"Name {i}" for i in range(1, 7))
LIST_MAX_BYTES = 80 * 1024 * 1024
LIST_REFRESH_SECONDS = 24 * 3600
# After a failed download, do not retry on every investigation.
LIST_RETRY_SECONDS = 15 * 60
_WALLET_ID_PREFIX = "Digital Currency Address - "


def list_downloads_enabled() -> bool:
    """``OSINT_LIST_DOWNLOADS=false`` for offline installations and tests."""
    return os.environ.get("OSINT_LIST_DOWNLOADS", "true").strip().lower() \
        not in ("0", "false", "no", "off")


def _wallet_key(address: str) -> str:
    # Hex (EVM) addresses are case-insensitive; base58 ones are not.
    address = address.strip()
    return address.lower() if address.lower().startswith("0x") else address


def _tag_name(element) -> str:
    """XML tag without its namespace."""
    return element.tag.rsplit("}", 1)[-1]


def _child(element, name: str) -> str:
    """Text of the first direct child called ``name``, or ""."""
    for sub in element:
        if _tag_name(sub) == name:
            return (sub.text or "").strip()
    return ""


def parse_ofac(source) -> dict:
    """Stream the SDN XML into the search index.

    The index is ``{published, names, wallets}``: ``names`` maps a
    :func:`name_key` to ``(entry, is_weak_alias)`` pairs and ``wallets`` maps an
    address to ``(entry, currency)`` pairs.
    """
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


def _index_aliases(names: dict, entry: dict, aliases: list) -> None:
    """Add every ``(alias, is_weak)`` spelling of an entry to the name index."""
    for alias, weak in aliases:
        key = name_key(alias)
        if key and (entry, weak) not in names.get(key, []):
            names.setdefault(key, []).append((entry, weak))


def _un_name(element, parts) -> str:
    return " ".join(x for x in (_child(element, part) for part in parts) if x)


def parse_un(source) -> dict:
    """Stream the UN Security Council consolidated list (XML)."""
    names: dict[str, list] = {}
    published = ""
    count = 0
    for event, element in ET.iterparse(source, events=("start", "end")):
        kind = _tag_name(element)
        if event == "start":
            if kind == "CONSOLIDATED_LIST":
                published = str(element.get("dateGenerated") or "")[:10]
            continue
        if kind not in ("INDIVIDUAL", "ENTITY"):
            continue
        count += 1
        primary = _un_name(element, ("FIRST_NAME", "SECOND_NAME",
                                     "THIRD_NAME", "FOURTH_NAME"))
        entry = {"ref": _child(element, "REFERENCE_NUMBER") or
                        f"id {_child(element, 'DATAID')}",
                 "name": primary, "person": kind == "INDIVIDUAL",
                 "type": kind.capitalize(),
                 "programs": [x for x in (_child(element, "UN_LIST_TYPE"),) if x],
                 "url": _UN_PAGE}
        aliases = [(primary, False)] + [
            (_child(sub, "ALIAS_NAME"), _child(sub, "QUALITY") == "Low")
            for sub in element if _tag_name(sub) == f"{kind}_ALIAS"]
        _index_aliases(names, entry, aliases)
        element.clear()
    if not count:
        raise ValueError("no UN list entries")
    return {"published": published, "names": names, "wallets": {}}


def parse_uk(source) -> dict:
    """Read the UK Sanctions List (CSV, one row per name and address).

    The first line is a report date and the second the column headers.
    """
    entries: dict[str, dict] = {}
    aliases: dict[str, list] = {}
    with open(source, encoding="utf-8-sig", errors="replace", newline="") as fh:
        published = fh.readline().partition(":")[2].strip().strip(",")
        rows = csv.DictReader(fh)
        if not {"Unique ID", "Name 6", "Name type"} <= set(rows.fieldnames or ()):
            raise ValueError("not the UK sanctions list")
        for row in rows:
            ref = (row.get("Unique ID") or "").strip()
            name = " ".join(x for x in ((row.get(c) or "").strip()
                                        for c in _UK_NAME_COLUMNS) if x)
            if not ref or not name:
                continue
            kind = (row.get("Designation Type") or "").strip()
            entry = entries.setdefault(ref, {
                "ref": ref, "name": name, "person": kind == "Individual",
                "type": kind,
                "programs": [x for x in (
                    (row.get("Regime Name") or "").strip(),) if x],
                "url": _UK_PAGE})
            if (row.get("Name type") or "").strip().lower() == "primary name":
                entry["name"] = name
            weak = (row.get("Alias strength") or "").startswith("Low")
            aliases.setdefault(ref, []).append((name, weak))
    if not entries:
        raise ValueError("no UK list entries")
    names: dict[str, list] = {}
    for ref, entry in entries.items():
        _index_aliases(names, entry, aliases[ref])
    return {"published": published, "names": names, "wallets": {}}


class LocalList:
    """A public list kept as a local file and searched on this computer."""

    def __init__(self, module: str, provider: str, url: str, filename: str,
                 parse):
        """Describe one list; ``parse`` turns the file into the search index."""
        self.module, self.provider, self.url = module, provider, url
        self.filename, self.parse = filename, parse
        self._lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        """Forget the parsed index and any recent download failure."""
        self._key, self._index = None, None
        self._failed_at = float("-inf")

    def path(self) -> Path:
        """Where the local copy lives, inside the data directory."""
        return Path(db.data_dir()) / "lists" / self.filename

    async def download(self, path: Path) -> None:
        """Fetch the list and replace the local copy only if it parses."""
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
        """Parse the local copy, reusing the index while the file is unchanged."""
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
UN = LocalList("un_sanctions", "Λίστα ΟΗΕ", UN_URL, "un_sanctions.xml",
               parse_un)
UK = LocalList("uk_sanctions", "Λίστα Ην. Βασιλείου", UK_URL,
               "uk_sanctions.csv", parse_uk)


def _entry_items(source: LocalList, entry: dict, note: str,
                 status: str) -> list[dict]:
    # The reference identifies the entry as much as the name does, so it
    # stays in the item that protected exports mask.
    details = " · ".join(x for x in (
        ", ".join(entry["programs"]), entry["type"], note) if x)
    return [
        source_item(source.provider, source.module, "success",
              f"{source.provider} — όνομα στη λίστα",
              f"{entry['name']} · {entry['ref']}", status=status,
              url=entry["url"]),
        source_item(source.provider, source.module, "success",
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
            return [source_item(provider, source.module, "skipped", label,
                          "Παραλείφθηκε — δεν υπάρχει τοπική λίστα και η λήψη "
                          "λιστών είναι απενεργοποιημένη", status="unknown")]
        return [unanswered(provider, source.module, label, caveats,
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
        return [source_item(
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
    """Name check against the OFAC, EU, UN and UK lists."""
    items: list[dict] = []
    for source in (OFAC, EU, UN, UK):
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
