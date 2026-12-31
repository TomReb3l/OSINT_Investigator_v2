"""Name check against a local copy of the public FBI Wanted list.

The API is paged, so the whole list is collected and searched on this computer:
the name under investigation is never sent to the FBI. A name match is only
"possible". The list also holds missing people and people sought for
information, so every hit states its category.
"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import httpx

from . import modules
from .paths import http_client_kwargs
from .sanctions import LocalList
from .source_items import name_key, source_item, unanswered

API_URL = "https://api.fbi.gov/wanted/v1/list"
PAGE_SIZE = 50
# Guard against a paging answer that never ends (about 1,300 entries today).
MAX_PAGES = 80
_CATEGORIES = {
    "default": "καταζητούμενος",
    "ten": "στους δέκα πλέον καταζητούμενους",
    "missing": "αγνοούμενος",
    "information": "αναζητούνται πληροφορίες (όχι κατηγορούμενος)",
}


def parse(path) -> dict:
    """``{names: {name_key: [entry]}}`` from the collected file."""
    with open(path, encoding="utf-8") as handle:
        rows = json.load(handle)["items"]
    names: dict[str, list] = {}
    for row in rows:
        entry = {"name": str(row.get("title") or ""),
                 "category": str(row.get("poster_classification") or ""),
                 "url": str(row.get("url") or "")}
        for alias in [entry["name"], *(row.get("aliases") or [])]:
            key = name_key(str(alias))
            if key and entry not in names.get(key, []):
                names.setdefault(key, []).append(entry)
    if not names:
        raise ValueError("no FBI entries")
    return {"names": names}


class PagedList(LocalList):
    """A local list that is collected from a paged JSON API."""

    async def download(self, path: Path) -> None:
        """Collect every page; a failed page keeps the previous copy."""
        items: list = []
        async with httpx.AsyncClient(
                timeout=httpx.Timeout(30.0, connect=10.0),
                headers={"User-Agent": "OSINT-Investigator (public list)"},
                **http_client_kwargs()) as client:
            for page in range(1, MAX_PAGES + 1):
                response = await client.get(
                    self.url, params={"page": page, "pageSize": PAGE_SIZE})
                response.raise_for_status()
                data = response.json()
                batch = data["items"]
                items += batch
                if not batch or len(items) >= int(data["total"]):
                    break
                await asyncio.sleep(0.2)
            else:
                raise ValueError("the list did not end")
        path.parent.mkdir(parents=True, exist_ok=True)
        partial = path.with_suffix(f".{os.getpid()}.part")
        partial.write_text(json.dumps({"items": items}), encoding="utf-8")
        partial.replace(path)


FBI = PagedList("fbi_wanted", "FBI Wanted", API_URL, "fbi_wanted.json", parse)


async def wanted_items(caveats: list, *, names=()) -> list[dict]:
    """Exact full-name matches (any word order) on the FBI list."""
    if not modules.allowed(FBI.module):
        return []
    label = "FBI Wanted — έλεγχος ονόματος"
    index, age_days, error = await FBI.index()
    if index is None:
        if error is None:
            return [source_item(
                FBI.provider, FBI.module, "skipped", label,
                "Παραλείφθηκε — δεν υπάρχει τοπική λίστα και η λήψη "
                "λιστών είναι απενεργοποιημένη", status="unknown")]
        return [unanswered(FBI.provider, FBI.module, label, caveats,
                           exc=error)]
    if age_days >= 2:
        caveats.append(
            f"Η τοπική λίστα {FBI.provider} είναι {age_days} ημερών (η "
            "ανανέωση δεν έγινε) — νεότερες καταχωρήσεις δεν ελέγχθηκαν.")
    matches: list[dict] = []
    # A single word is too common to mean anything for a person.
    for key in {name_key(n) for n in names}:
        if " " in key:
            matches += [e for e in index["names"].get(key, [])
                        if e not in matches]
    if not matches:
        return [source_item(
            FBI.provider, FBI.module, "no-result", label,
            "Καμία ακριβής ταύτιση ονόματος στη λίστα του FBI",
            status="not-found")]
    caveats.append(
        "Ταύτιση ονόματος με λίστα του FBI δεν σημαίνει ίδιο πρόσωπο — "
        "σύγκρινε ημερομηνία γέννησης, φωτογραφία και στοιχεία στη σελίδα.")
    items: list[dict] = []
    for entry in matches[:5]:
        items += [
            source_item(FBI.provider, FBI.module, "success",
                        "FBI Wanted — πιθανή ταύτιση ονόματος", entry["name"],
                        status="possible", url=entry["url"]),
            source_item(FBI.provider, FBI.module, "success",
                        "FBI Wanted — κατηγορία",
                        _CATEGORIES.get(entry["category"], entry["category"]),
                        url=entry["url"])]
    return items
