"""Wallet and IP checks against local copies of public lists.

Like the sanctions lists, each file is downloaded whole and searched on this
computer, so the address under investigation is never sent to its publisher.

- Ransomwhere (CC BY 4.0): Bitcoin addresses reported as ransomware payments.
- Spamhaus DROP: networks Spamhaus advises not to route or peer with.
- AWS and Cloudflare: the address ranges each company publishes.
"""
from __future__ import annotations

import ipaddress
import json

from . import modules
from .sanctions import LocalList
from .source_items import source_item, unanswered

RANSOMWHERE_URL = "https://api.ransomwhe.re/export"
_DROP_PAGE = "https://www.spamhaus.org/drop/"
_AWS_URL = "https://ip-ranges.amazonaws.com/ip-ranges.json"
_CLOUDFLARE_URL = "https://www.cloudflare.com/ips-v{}"


def parse_ransomwhere(path) -> dict:
    """``{wallets: {address: family}}`` from the export."""
    with open(path, encoding="utf-8") as handle:
        rows = json.load(handle)["result"]
    wallets = {row["address"]: str(row.get("family") or "") for row in rows
               if row.get("blockchain") == "bitcoin" and row.get("address")}
    if not wallets:
        raise ValueError("no Ransomwhere addresses")
    return {"wallets": wallets}


def _networks(cidrs, note: str = "") -> dict:
    """``{networks: [(network, note)]}``; an empty file is a broken one."""
    networks = [(ipaddress.ip_network(cidr), note) for cidr in cidrs]
    if not networks:
        raise ValueError("no address ranges")
    return {"networks": networks}


def parse_drop(path) -> dict:
    """One JSON object per line; the closing metadata line has no ``cidr``."""
    networks = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            row = json.loads(line) if line.strip() else {}
            if row.get("cidr"):
                networks.append((ipaddress.ip_network(row["cidr"]),
                                 str(row.get("sblid") or "")))
    if not networks:
        raise ValueError("no DROP ranges")
    return {"networks": networks}


def parse_aws(path) -> dict:
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    rows = data["prefixes"] + data.get("ipv6_prefixes", [])
    return _networks(row.get("ip_prefix") or row["ipv6_prefix"] for row in rows)


def parse_cidr_lines(path) -> dict:
    with open(path, encoding="utf-8") as handle:
        return _networks(line.strip() for line in handle if line.strip())


RANSOMWHERE = LocalList("ransomwhere", "Ransomwhere", RANSOMWHERE_URL,
                        "ransomwhere.json", parse_ransomwhere)
DROP = tuple(
    LocalList("spamhaus_drop", "Spamhaus DROP",
              f"https://www.spamhaus.org/drop/drop_v{version}.json",
              f"spamhaus_drop_v{version}.json", parse_drop)
    for version in (4, 6))
# Each cloud list is (company name, list).
CLOUDS = (
    ("AWS", LocalList("cloud_ranges", "AWS / Cloudflare", _AWS_URL,
                      "aws_ranges.json", parse_aws)),
    *(("Cloudflare", LocalList("cloud_ranges", "AWS / Cloudflare",
                               _CLOUDFLARE_URL.format(version),
                               f"cloudflare_v{version}.txt", parse_cidr_lines))
      for version in (4, 6)),
)


async def _load(source: LocalList, label: str, caveats: list):
    """``(index, None)``, or ``(None, item)`` when the list is unavailable."""
    index, age_days, error = await source.index()
    if index is None:
        if error is None:
            return None, source_item(
                source.provider, source.module, "skipped", label,
                "Παραλείφθηκε — δεν υπάρχει τοπική λίστα και η λήψη "
                "λιστών είναι απενεργοποιημένη", status="unknown")
        return None, unanswered(source.provider, source.module, label,
                                caveats, exc=error)
    if age_days >= 2:
        caveats.append(
            f"Η τοπική λίστα {source.provider} είναι {age_days} ημερών (η "
            "ανανέωση δεν έγινε) — νεότερες καταχωρήσεις δεν ελέγχθηκαν.")
    return index, None


async def ransomware_items(address: str, caveats: list) -> list[dict]:
    """Was this Bitcoin address reported as a ransomware payment address?"""
    if not modules.allowed(RANSOMWHERE.module):
        return []
    provider, label = RANSOMWHERE.provider, "Ransomwhere — αναφορές ransomware"
    index, problem = await _load(RANSOMWHERE, label, caveats)
    if problem:
        return [problem]
    family = index["wallets"].get(address.strip())
    if family is None:
        return [source_item(
            provider, RANSOMWHERE.module, "no-result", label,
            "Η διεύθυνση δεν υπάρχει στη λίστα — δεν αποδεικνύει ότι είναι "
            "καθαρή", status="not-found")]
    caveats.append(
        "Οι αναφορές Ransomwhere είναι συλλογικές και όχι δικαστικό εύρημα — "
        "επιβεβαίωσε με την αρχική πηγή.")
    return [source_item(
        provider, RANSOMWHERE.module, "success",
        "Ransomwhere — διεύθυνση σε αναφορά ransomware",
        family or "άγνωστη οικογένεια", status="found",
        url="https://ransomwhe.re/")]


async def _matches(sources, address, label: str, caveats: list):
    """Search several range files.

    Returns ``(hits, problem)``: hits are ``(source position, network, note)``.
    A file that cannot be read is a problem even if the others have no hit.
    """
    hits, problem = [], None
    for position, source in enumerate(sources):
        index, failed = await _load(source, label, caveats)
        if failed:
            problem = problem or failed
            continue
        hits += [(position, network, note)
                 for network, note in index["networks"] if address in network]
    return hits, problem


async def _drop_items(address, caveats: list) -> list[dict]:
    if not modules.allowed("spamhaus_drop"):
        return []
    label = "Spamhaus DROP — δίκτυα υψηλού κινδύνου"
    hits, problem = await _matches(DROP, address, label, caveats)
    if hits:
        _position, network, ref = hits[0]
        return [source_item(
            "Spamhaus DROP", "spamhaus_drop", "success", label,
            " · ".join(x for x in (f"Η IP ανήκει στο {network}", ref) if x),
            status="found", url=_DROP_PAGE)]
    return [problem or source_item(
        "Spamhaus DROP", "spamhaus_drop", "no-result", label,
        "Η IP δεν ανήκει σε δίκτυο της λίστας", status="not-found")]


async def _cloud_items(address, caveats: list) -> list[dict]:
    if not modules.allowed("cloud_ranges"):
        return []
    label = "Εύρη IP των AWS / Cloudflare"
    hits, problem = await _matches(
        [source for _name, source in CLOUDS], address, label, caveats)
    if hits:
        position, network, _note = hits[0]
        return [source_item(
            "AWS / Cloudflare", "cloud_ranges", "success", label,
            f"{CLOUDS[position][0]} · {network} — υποδομή παρόχου, όχι "
            "διεύθυνση τελικού χρήστη", status="found")]
    return [problem or source_item(
        "AWS / Cloudflare", "cloud_ranges", "no-result", label,
        "Η IP δεν ανήκει στα εύρη των AWS ή Cloudflare", status="not-found")]


async def ip_list_items(ip: str, caveats: list) -> list[dict]:
    """Local range checks for one public IP address."""
    address = ipaddress.ip_address(ip)
    return (await _drop_items(address, caveats)
            + await _cloud_items(address, caveats))
