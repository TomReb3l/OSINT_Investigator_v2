"""Social-media / person search helpers (v2.6.0).

Public sources only. Automated profile checks happen only where a public
API or a verified status response reliably distinguishes existing from
nonexistent profiles without sign-in or CAPTCHA; everything else is a
clearly labelled manual link. No breach/password data, no facial
recognition, no identity claim: the same username or name does not prove
the same person.
"""
from __future__ import annotations

import asyncio
import html
import re
import unicodedata
from datetime import datetime, timezone
from urllib.parse import quote

import httpx

from . import modules, provider_status
from . import extra_sources, fbi_wanted, sanctions
from .paths import VERSION, http_client_kwargs

UA = {"User-Agent": f"OSINT-Investigator/{VERSION} (public-source research tool)"}
TIMEOUT = httpx.Timeout(8.0, connect=5.0)


def _provider_item(provider: str, status: str, item: dict) -> dict:
    """Attach authoritative provider metadata (QA-011/QA-018)."""
    item = dict(item)
    item["provider"] = provider
    item["provider_status"] = status
    return item


# A provider error gives "unknown", not "not found".
def _http_unknown(provider: str, label: str, response) -> dict:
    code = getattr(response, "status_code", None)
    body = (getattr(response, "text", "") or "")[:2000]
    status = provider_status.classify_http_status(code, body)
    item = {"label": label,
            "value": f"Άγνωστο — η πηγή δεν απάντησε (HTTP {code})",
            "status": "unknown"}
    if code:
        item["http_status"] = code
    return _provider_item(provider, status, item)


def _exc_unknown(provider: str, label: str, exc: Exception) -> dict:
    return _provider_item(provider, provider_status.classify_exception(exc),
                          {"label": label,
                           "value": "Άγνωστο — η πηγή δεν απάντησε",
                           "status": "unknown"})


class SocialError(ValueError):
    """User-facing validation error (HTTP 400)."""


# ------------------------------------------------------------ transliteration
# Greek -> Latin, primary mapping plus common alternates. Digraphs first.
_DIGRAPHS = [
    ("ου", ["ou", "u"]), ("ει", ["i", "ei"]), ("οι", ["i", "oi"]),
    ("αι", ["e", "ai"]), ("αυ", ["av", "af"]), ("ευ", ["ev", "ef"]),
    ("μπ", ["b", "mp"]), ("ντ", ["d", "nt"]), ("γκ", ["g", "gk"]),
    ("τσ", ["ts"]), ("τζ", ["tz", "j"]), ("γγ", ["ng"]), ("γχ", ["nch"]),
    ("ξ", ["x", "ks"]), ("ψ", ["ps"]),
]
_LETTERS = {
    "α": ["a"], "β": ["v", "b"], "γ": ["g", "y"], "δ": ["d"], "ε": ["e"],
    "ζ": ["z"], "η": ["i", "e"], "θ": ["th"], "ι": ["i"], "κ": ["k", "c"],
    "λ": ["l"], "μ": ["m"], "ν": ["n"], "ο": ["o"], "π": ["p"],
    "ρ": ["r"], "σ": ["s"], "ς": ["s"], "τ": ["t"], "υ": ["y", "i", "u"],
    "φ": ["f", "ph"], "χ": ["ch", "h", "x"], "ω": ["o"],
}


def _strip_accents(text: str) -> str:
    decomposed = unicodedata.normalize("NFD", text or "")
    return "".join(c for c in decomposed if not unicodedata.combining(c))


def transliterate_variants(word: str, limit: int = 6) -> list[str]:
    """Greek word -> plausible Latin spellings (primary first, deduped).

    Latin input passes through lowercased. Variants cover the common
    investigator-relevant alternates (ου=ou/u, ει=i, αι=e, χ=ch/h/x,
    ξ=x/ks, ψ=ps, τζ=tz/j, μπ=b/mp, ντ=d/nt, γκ=g/gk, -πουλος=-poulos/-pulos).
    """
    w = _strip_accents((word or "").strip().lower())
    if not w:
        return []
    if not re.search(r"[α-ω]", w):
        latin = script_transliterate(w)
        if latin:
            return [latin]
        trans = script_transliterate(w)
        return [trans] if len(trans) >= 2 else []
    # Tokenise into units with alternate spellings.
    units: list[list[str]] = []
    i = 0
    while i < len(w):
        matched = False
        for digraph, options in _DIGRAPHS:
            if w.startswith(digraph, i):
                units.append(options)
                i += len(digraph)
                matched = True
                break
        if matched:
            continue
        ch = w[i]
        if ch in _LETTERS:
            units.append(_LETTERS[ch])
        elif ch.isalnum():
            units.append([ch])
        i += 1
    # Primary spelling, then single-unit alternate swaps (bounded).
    primary = "".join(u[0] for u in units)
    variants = [primary]
    for idx, options in enumerate(units):
        for alt in options[1:]:
            cand = "".join(u[0] if j != idx else alt
                           for j, u in enumerate(units))
            if cand not in variants:
                variants.append(cand)
            if len(variants) >= limit:
                break
        if len(variants) >= limit:
            break
    # -poulos -> -pulos style shortening is a very common variant.
    extra = []
    for v in variants:
        if "ou" in v:
            extra.append(v.replace("ou", "u"))
    for v in extra:
        if v not in variants and len(variants) < limit:
            variants.append(v)
    return variants[:limit]

# v2.29.0 safe transliteration for other scripts. CJK/kana/Hangul have
# no safe letter-by-letter Latin reading without a dictionary, so they
# stay exact-name only (no invented romanisation).
_SCRIPT_MAPS = [
    # Cyrillic (Russian/Ukrainian/Bulgarian/Serbian common)
    dict(zip("абвгдеёжзийклмнопрстуфхцчшщъыьэюяєіїґђѓєѕјљњћќџ",
             ["a","b","v","g","d","e","yo","zh","z","i","y","k","l","m","n","o","p","r","s","t","u","f","kh","ts","ch","sh","shch","","y","","e","yu","ya","ye","i","yi","g","dj","gj","e","dz","j","lj","nj","tj","kj","dzh"])),
    # Arabic (consonantal, common)
    dict(zip("ابتثجحخدذرزسشصضطظعغفقكلمنهويةؤئءآأإ",
             ["a","b","t","th","j","h","kh","d","dh","r","z","s","sh","s","d","t","z","","gh","f","q","k","l","m","n","h","w","y","a","w","y","","a","a","i"])),
    # Hebrew
    dict(zip("אבגדהוזחטיכךלמםנןסעפףצץקרשת",
             ["","b","g","d","h","v","z","kh","t","y","k","kh","l","m","m","n","n","s","","p","f","ts","ts","q","r","sh","t"])),
    # Armenian
    dict(zip("աբգդեզէըթժիլխծկհձղճմնշոչպջռսվտրցւփքօֆ",
             ["a","b","g","d","e","z","e","y","t","zh","i","l","kh","ts","k","h","dz","gh","tch","m","n","sh","o","ch","p","j","r","s","v","t","r","ts","v","p","k","o","f"])),
    # Georgian
    dict(zip("აბგდევზთიკლმნოპჟრსტუფქღყშჩცძწჭხჯჰ",
             ["a","b","g","d","e","v","z","t","i","k","l","m","n","o","p","zh","r","s","t","u","p","k","gh","q","sh","ch","ts","dz","ts","tch","kh","j","h"])),
]
_SCRIPT_MAP = {"յ": "y", "ł": "l", "đ": "d", "ø": "o", "æ": "ae", "œ": "oe", "ß": "ss", "þ": "th", "ð": "d"}
for _m in _SCRIPT_MAPS:
    _SCRIPT_MAP.update(_m)

# Greek to Latin spelling variants help find the same person online.
def script_transliterate(word: str) -> str:
    w = _strip_accents((word or "").strip().lower())
    out = "".join(_SCRIPT_MAP.get(c, c if c.isascii() and c.isalnum() else "")
                  for c in w)
    return out


def username_variants(username: str, limit: int = 10) -> list[str]:
    """Plausible username variants as next-step pivots."""
    base = re.sub(r"[^A-Za-z0-9._-]", "", (username or "").strip().lstrip("@"))
    if not base:
        return []
    core = re.sub(r"[._-]", "", base)
    out: list[str] = []
    candidates = [
        core, base.replace(".", "_"), base.replace("_", "."),
        base.replace(".", ""), f"{core}1", f"{core}123", f"the{core}",
        f"{core}_official", f"_{core}", f"{core}.gr", f"{core}gr",
        f"{core}_gr",
    ]
    for cand in candidates:
        cand = cand.strip("._-")[:64]
        if len(cand) >= 2 and cand.lower() != base.lower() and cand not in out:
            out.append(cand)
        if len(out) >= limit:
            break
    return out


def person_usernames(first: str, last: str, limit: int = 12) -> list[str]:
    """Candidate usernames from a person's name (Latin spellings)."""
    firsts = transliterate_variants(first, 3)
    lasts = transliterate_variants(last, 4)
    out: list[str] = []
    for f in firsts:
        for l in lasts:
            for cand in (f"{f}.{l}", f"{f}{l}", f"{f}_{l}", f"{f[0]}{l}",
                         f"{l}.{f}", f"{l}{f[0]}", f"{f}.{l[0]}"):
                if 2 <= len(cand) <= 64 and cand not in out:
                    out.append(cand)
                if len(out) >= limit:
                    return out
    return out


# ------------------------------------------------------------------- person
_COMPANY_HINTS = re.compile(
    r"\b(ΑΕ|ΟΕ|ΕΕ|ΙΚΕ|ΜΟΝΟΠΡΟΣΩΠΗ|Α\.Ε\.|Ο\.Ε\.|Ε\.Ε\.|Ι\.Κ\.Ε\.|"
    r"ΕΤΑΙΡΕΙΑ|GROUP|HOLDINGS|LTD|LLC|GMBH|INC|COMPANY|ΤΡΑΠΕΖΑ|"
    r"ΔΗΜΟΣ|ΥΠΟΥΡΓΕΙΟ|ΝΟΣΟΚΟΜΕΙΟ|ΠΑΝΕΠΙΣΤΗΜΙΟ)\b", re.IGNORECASE)


def looks_like_company(text: str) -> bool:
    return bool(_COMPANY_HINTS.search(text or ""))


def parse_person_target(target: str) -> dict:
    """'Όνομα Επώνυμο | Πόλη | Επάγγελμα | 30-40' -> structured parts."""
    parts = [p.strip() for p in (target or "").split("|")]
    name = " ".join(parts[0].split()) if parts else ""
    extra = [p for p in parts[1:] if p]
    age = ""
    rest = []
    for part in extra:
        if re.fullmatch(r"\d{1,3}\s*[-–]\s*\d{1,3}|\d{1,3}\+", part):
            age = part
        else:
            rest.append(part)
    return {"name": name, "city": rest[0] if rest else "",
            "profession": rest[1] if len(rest) > 1 else "", "age": age}


def _search_links(label_query: list[tuple[str, str]]) -> list[dict]:
    return [{"label": label, "url": url} for label, url in label_query]


# Person search: name variants and manual search links.
async def lookup_person(target: str) -> dict:
    parsed = parse_person_target(target)
    name = parsed["name"]
    words = name.split()
    if (len(name) < 2 and not re.search(r"[\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7af]", name)) or len(name) > 200 or not words:
        raise SocialError("Δώσε όνομα ή επώνυμο (προαιρετικά «Όνομα Επώνυμο | Πόλη | Επάγγελμα»).")
    first, last = words[0], words[-1] if len(words) > 1 else ""
    latin_first = transliterate_variants(first, 4)
    latin_last = transliterate_variants(last, 6) if last else []
    latin_names = []
    for f in latin_first[:2]:
        for l in (latin_last[:3] or [""]):
            cand = f"{f} {l}".strip().title()
            if cand and cand not in latin_names:
                latin_names.append(cand)
    usernames = (person_usernames(first, last) if last
                 else transliterate_variants(first, 6))
    context = " ".join(p for p in (parsed["city"], parsed["profession"]) if p)
    caveats = [
        "Προειδοποίηση ομωνύμων: ίδιο ονοματεπώνυμο δεν σημαίνει ίδιο πρόσωπο. "
        "Κανένα αποτέλεσμα εδώ δεν ταυτοποιεί πρόσωπο χωρίς επιβεβαίωση του ερευνητή "
        "από ανεξάρτητα στοιχεία (φωτογραφία, πόλη, επάγγελμα, γνωστούς).",
        "Μόνο δημόσιες πηγές και έτοιμοι σύνδεσμοι αναζήτησης· καμία παράκαμψη "
        "σύνδεσης/CAPTCHA, κανένα δεδομένο διαρροών, καμία αναγνώριση προσώπου από φωτογραφία.",
        "Οι υποψήφιοι λογαριασμοί (usernames) είναι παραγόμενες εκδοχές ονόματος, "
        "όχι ευρήματα — έλεγξέ τους ως ξεχωριστές έρευνες username.",
    ]
    items = [
        {"label": "Όνομα/επώνυμο", "value": name},
    ]
    if latin_names:
        items.append({"label": "Λατινικές εκδοχές ονόματος",
                      "value": " · ".join(latin_names)})
    if parsed["city"]:
        items.append({"label": "Πόλη (φίλτρο ερευνητή)", "value": parsed["city"]})
    if parsed["profession"]:
        items.append({"label": "Επάγγελμα (φίλτρο ερευνητή)",
                      "value": parsed["profession"]})
    if parsed["age"]:
        items.append({"label": "Ηλικία/εύρος (φίλτρο ερευνητή)",
                      "value": parsed["age"]})
    if usernames:
        items.append({"label": "Υποψήφια usernames (pivots)",
                      "value": ", ".join(usernames)})

    # v2.25.1 ready queries: exact name, reversed order, unaccented
    # Greek, Greeklish variants; city/profession narrows when given.
    name_variants = [name]
    if len(words) >= 2:
        name_variants.append(" ".join(reversed(words)))
    unaccented = _strip_accents(name)
    if unaccented.lower() != name.lower():
        name_variants.append(unaccented)
    name_variants += [n for n in latin_names[:3] if n not in name_variants]
    queries_el = [f'"{n}"' + (f" {context}" if context else "")
                  for n in name_variants[:3]]
    queries_en = [f'"{n}"' + (f" {context}" if context else "")
                  for n in latin_names[:2]]
    if context:
        items.append({"label": "Στένεμα αναζήτησης",
                      "value": f'"{name}" {context}'})
    else:
        items.append({"label": "Στένεμα (προαιρετικό)",
                      "value": "Πρόσθεσε πόλη/επάγγελμα: «Όνομα Επώνυμο | Πόλη | Επάγγελμα» ή στα πεδία του αποτελέσματος"})
    platform_links = _search_links([
        ("Ερυθρές αγγελίες της INTERPOL (χειροκίνητος έλεγχος)",
         "https://www.interpol.int/How-we-work/Notices/Red-Notices/View-Red-Notices"),
    ])
    for q in queries_el + queries_en:
        qq = quote(q)
        platform_links += _search_links([
            (f"Facebook — αναζήτηση {q}",
             f"https://www.facebook.com/search/people/?q={quote(q.strip(chr(34)))}"),
            (f"Instagram — Google site: {q}",
             f"https://www.google.com/search?q={qq}+site%3Ainstagram.com"),
            (f"TikTok — αναζήτηση {q}",
             f"https://www.tiktok.com/search/user?q={quote(q.strip(chr(34)))}"),
            (f"LinkedIn — αναζήτηση {q}",
             f"https://www.linkedin.com/search/results/people/?keywords={quote(q.strip(chr(34)))}"),
            (f"X — αναζήτηση {q}",
             f"https://x.com/search?q={qq}&f=user"),
            (f"YouTube — αναζήτηση {q}",
             f"https://www.youtube.com/results?search_query={quote(q.strip(chr(34)))}"),
        ])
    dorks: list[dict] = []
    for q in queries_el + queries_en:
        qq = quote(q)
        dorks += _search_links([
            (f"Google — προφίλ social {q}",
             f"https://www.google.com/search?q={qq}+(site%3Afacebook.com+OR+site%3Ainstagram.com+OR+site%3Atiktok.com+OR+site%3Alinkedin.com+OR+site%3Ax.com)"),
            (f"Bing — {q}", f"https://www.bing.com/search?q={qq}"),
            (f"DuckDuckGo — {q}", f"https://duckduckgo.com/?q={qq}"),
            (f"Yandex — {q}", f"https://yandex.com/search/?text={qq}"),
            (f"Google — ειδήσεις/αναφορές {q}",
             f"https://www.google.com/search?tbm=nws&q={qq}"),
        ])
    # Diavgeia live (public decisions may mention the person).
    modules.allowed("person_search")
    dia_items = []
    diavgeia_allowed = modules.allowed("diavgeia")
    if diavgeia_allowed:
        from .registry import diavgeia_items
        async with httpx.AsyncClient(timeout=httpx.Timeout(12.0, connect=5.0),
                                     headers=UA, **http_client_kwargs()) as client:
            dia_items = await diavgeia_items(client, name, caveats)
    listed = await sanctions.sanctions_items(
        caveats, names=[name, *latin_names], person=True)
    wanted = await fbi_wanted.wanted_items(caveats, names=[name, *latin_names])
    greek_links = _search_links([
        ("Διαύγεια — αναζήτηση ονόματος",
         f"https://diavgeia.gov.gr/search?query={quote(name)}"),
        ("11888 — κατάλογος", f"https://www.11888.gr/search/?query={quote(name)}"),
        ("ΓΕΜΗ — Δημοσιότητα (εταιρικό σκέλος, χειροκίνητα)",
         f"https://publicity.businessportal.gr/?q={quote(name)}"),
    ])
    entities = [{"type": "person", "value": name}]
    entities += [{"type": "username", "value": u} for u in usernames[:6]]
    return {
        "target": name, "type": "person",
        "name_queries": [f'"{n}"' for n in name_variants],
        "summary": f"Όνομα: {name}"
                   + (f" · {latin_names[0]}" if latin_names else "")
                   + (f" · {context}" if context else "")
                   + sanctions.sanctions_headline(listed),
        "sections": [
            {"title": "Ανάλυση ονόματος & υποψήφιοι λογαριασμοί",
             "items": items, "links": []},
            {"title": "Αναζητήσεις ανά πλατφόρμα (χειροκίνητα)",
             "items": [], "links": platform_links},
            {"title": "Διαύγεια (δημόσιες αποφάσεις)", "items": dia_items,
             "links": []},
            *([{"title": "Λίστες κυρώσεων (OFAC, ΕΕ, ΟΗΕ, Ην. Βασίλειο)", "items": listed,
                "links": []}] if listed else []),
            *([{"title": "Δημόσιες αναζητήσεις FBI", "items": wanted,
                "links": []}] if wanted else []),
            {"title": "Dorks & δημόσιες αναφορές", "items": [], "links": dorks},
            {"title": "Ελληνικές πηγές", "items": [], "links": greek_links},
        ],
        "caveats": caveats,
        # QA-011/QA-012: local transliteration and manual platform
        # searches are neither provider answers nor failures; Diavgeia
        # is explicit even when skipped/failed/empty (never missing).
        "provider_status": [
            provider_status.local_entry(
                "Transliteration ονόματος",
                detail="παραλλαγές ονόματος/usernames χωρίς δίκτυο",
                module="local_analysis", method="transliteration"),
            provider_status.manual_entry(
                "Αναζητήσεις πλατφορμών/social",
                count=len(platform_links) + len(dorks) + len(greek_links),
                detail="χειροκίνητοι σύνδεσμοι αναζήτησης"),
            {"name": "Διαύγεια", "module": "diavgeia",
             "status": ("skipped" if not diavgeia_allowed else
                        "failed" if any(i.get("status") == "unknown"
                                        for i in dia_items) else
                        "success" if len(dia_items) > 1 else "no-result")}],
        "sources": ((["Διαύγεια (ζωντανή αναζήτηση)"]
                     if diavgeia_allowed else [])
                    + sanctions.list_sources(listed)
                    + (["FBI Wanted (τοπική λίστα)"] if wanted else [])
                    + ["Αναζητήσεις πλατφορμών/social (σύνδεσμοι)",
                       "Transliteration ονόματος (τοπικά)"]),
        "entities": entities,
    }


# ------------------------------------------------------- public profile APIs
def _clean_text(value, limit: int = 300) -> str:
    text = html.unescape(re.sub(r"<[^>]+>", " ", str(value or "")))
    return " ".join(text.split())[:limit]


def _bio_links(text: str) -> list[str]:
    return re.findall(r"https?://[^\s<>\"')\]]+", text or "")[:5]


# Returns (items, entities) from public profile APIs.
async def social_metadata_items(username: str, caveats: list[str]) -> tuple[list[dict], list[dict]]:
    if not modules.allowed("profile_apis"):
        return [], []
    """Public-API profile metadata: Mastodon, Chess.com.
    Bluesky is read from its official public API and Telegram from the public
    channel preview. Returns (items, entities)."""
    items: list[dict] = []
    entities: list[dict] = []
    u = quote(username)

    def add_entities_from(text: str) -> None:
        for link in _bio_links(text):
            host = re.sub(r"^https?://", "", link).split("/")[0].lower()
            if host and "." in host:
                entities.append({"type": "domain",
                                 "value": host.removeprefix("www."),
                                 "pivot": False,
                                 "reason": "σύνδεσμος σε bio προφίλ — όχι τεκμηριωμένο pivot",
                                 "source": "social bio"})
        for email in re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text or ""):
            entities.append({"type": "email", "value": email.lower(),
                             "pivot": False,
                             "reason": "email σε bio προφίλ — όχι τεκμηριωμένο pivot",
                             "source": "social bio"})

    async with httpx.AsyncClient(timeout=TIMEOUT, headers=UA,
                                 **http_client_kwargs()) as client:
        async def mastodon():
            label = "Mastodon (mastodon.social) — δημόσια στοιχεία"
            try:
                r = await client.get(
                    "https://mastodon.social/api/v1/accounts/lookup",
                    params={"acct": username})
                if r.status_code == 200:
                    d = r.json()
                    fields = " ".join(_clean_text(f.get("value"), 120)
                                      for f in (d.get("fields") or []))
                    bits = [d.get("display_name"), _clean_text(d.get("note"), 160),
                            f"ακόλουθοι {d.get('followers_count')}" if d.get("followers_count") is not None else "",
                            f"από {(d.get('created_at') or '')[:10]}" if d.get("created_at") else ""]
                    items.append(_provider_item("Mastodon API", "success", {
                        "label": label,
                        "value": " · ".join(b for b in bits if b) or "—",
                        "url": d.get("url") or f"https://mastodon.social/@{u}",
                        "status": "found"}))
                    add_entities_from((d.get("note") or "") + " " + fields)
                elif r.status_code == 404:
                    items.append(_provider_item("Mastodon API", "no-result", {
                        "label": label, "value": "Δεν βρέθηκε",
                        "status": "not-found"}))
                else:
                    items.append(_http_unknown("Mastodon API", label, r))
                    caveats.append("Η πηγή «Mastodon API» δεν απάντησε — το αποτέλεσμα είναι άγνωστο, όχι «δεν βρέθηκε».")
            except Exception as exc:
                items.append(_exc_unknown("Mastodon API", label, exc))
                caveats.append("Η πηγή «Mastodon API» δεν απάντησε — το αποτέλεσμα είναι άγνωστο, όχι «δεν βρέθηκε».")

        async def chess():
            label = "Chess.com — δημόσια στοιχεία"
            try:
                r = await client.get(f"https://api.chess.com/pub/player/{u}")
                if r.status_code == 200:
                    d = r.json()
                    joined = (datetime.fromtimestamp(d["joined"], tz=timezone.utc)
                              .strftime("%Y-%m-%d") if d.get("joined") else "")
                    bits = [d.get("name"), d.get("location"),
                            f"ακόλουθοι {d.get('followers')}" if d.get("followers") is not None else "",
                            f"από {joined}" if joined else ""]
                    items.append(_provider_item("Chess.com API", "success", {
                        "label": label,
                        "value": " · ".join(b for b in bits if b) or "—",
                        "url": d.get("url") or f"https://www.chess.com/member/{u}",
                        "status": "found"}))
                elif r.status_code == 404:
                    items.append(_provider_item("Chess.com API", "no-result", {
                        "label": label, "value": "Δεν βρέθηκε",
                        "status": "not-found"}))
                else:
                    items.append(_http_unknown("Chess.com API", label, r))
                    caveats.append("Η πηγή «Chess.com API» δεν απάντησε — το αποτέλεσμα είναι άγνωστο, όχι «δεν βρέθηκε».")
            except Exception as exc:
                items.append(_exc_unknown("Chess.com API", label, exc))
                caveats.append("Η πηγή «Chess.com API» δεν απάντησε — το αποτέλεσμα είναι άγνωστο, όχι «δεν βρέθηκε».")

        async def bluesky():
            found, description = await extra_sources.bluesky_lookup(
                client, username, caveats)
            items.extend(found)
            add_entities_from(description)

        async def telegram():
            found, description = await extra_sources.telegram_lookup(
                client, username, caveats)
            items.extend(found)
            add_entities_from(description)

        await asyncio.gather(mastodon(), chess(), bluesky(), telegram())
    # Dedupe entities, cap.
    seen, unique = set(), []
    for e in entities:
        key = (e["type"], e["value"])
        if key not in seen:
            seen.add(key)
            unique.append(e)
    return items, unique[:8]


# ------------------------------------------------------- email -> social
def parse_gravatar_social(data: dict) -> tuple[list[dict], list[dict]]:
    """Gravatar public profile JSON -> linked social accounts + entities.

    Only fields the profile owner published: verified/unverified linked
    accounts (hidden ones skipped), display name, about, location, job,
    company and public URLs. The profile's own email list is NOT echoed
    back beyond the queried address.
    """
    entry = ((data or {}).get("entry") or [{}])[0]
    items: list[dict] = []
    entities: list[dict] = []
    if entry.get("displayName"):
        items.append({"label": "Gravatar — εμφανιζόμενο όνομα",
                      "value": _clean_text(entry["displayName"], 120),
                      "status": "found"})
    if entry.get("preferredUsername"):
        uname = str(entry["preferredUsername"])[:80]
        items.append({"label": "Gravatar — username", "value": uname,
                      "status": "found"})
        entities.append({"type": "username", "value": uname})
    for key, label in (("aboutMe", "Gravatar — βιογραφικό"),
                       ("currentLocation", "Gravatar — τοποθεσία (δηλωμένη)"),
                       ("job_title", "Gravatar — θέση εργασίας (δηλωμένη)"),
                       ("company", "Gravatar — εταιρεία (δηλωμένη)")):
        if entry.get(key):
            items.append({"label": label,
                          "value": _clean_text(entry[key], 240),
                          "status": "found"})
    if entry.get("profileUrl"):
        items.append({"label": "Gravatar — προφίλ",
                      "value": str(entry["profileUrl"]),
                      "url": str(entry["profileUrl"]), "status": "found"})
    for account in entry.get("accounts") or []:
        if not isinstance(account, dict) or account.get("is_hidden"):
            continue
        name = _clean_text(account.get("name") or account.get("shortname")
                           or account.get("domain"), 60)
        username = _clean_text(account.get("username")
                               or account.get("display"), 80)
        url = str(account.get("url") or "")
        if not name or not (username or url):
            continue
        verified = bool(account.get("verified"))
        confidence = ("επιβεβαιωμένο από Gravatar" if verified
                      else "δηλωμένο, μη επαληθευμένο")
        items.append({
            "label": f"Συνδεδεμένο social — {name}",
            "value": f"{username} · βεβαιότητα: {confidence}",
            "url": url or None,
            "status": "found" if verified else "possible",
        })
        if username and re.fullmatch(r"[A-Za-z0-9._-]{2,80}",
                                     username.lstrip("@")):
            entities.append({"type": "username",
                             "value": username.lstrip("@")})
    for link in entry.get("urls") or []:
        if not isinstance(link, dict):
            continue
        url = str(link.get("value") or "")
        if url.startswith(("http://", "https://")):
            items.append({"label": "Gravatar — δημόσιος σύνδεσμος",
                          "value": _clean_text(link.get("title") or url, 120),
                          "url": url, "status": "found"})
            host = re.sub(r"^https?://", "", url).split("/")[0].lower()
            if host and "." in host:
                entities.append({"type": "domain",
                                 "value": host.removeprefix("www."),
                                 "pivot": False,
                                 "reason": "σύνδεσμος σε δημόσιο προφίλ — όχι τεκμηριωμένο pivot",
                                 "source": "public profile"})
    return [_provider_item("Gravatar", "success", i) for i in items], entities


def gmail_variants(email: str) -> list[str]:
    """Gmail dot/plus variants that deliver to the same mailbox."""
    local, _, domain = (email or "").partition("@")
    if domain.lower() not in ("gmail.com", "googlemail.com"):
        return []
    base = local.split("+")[0]
    nodots = base.replace(".", "")
    variants = []
    if nodots != base:
        variants.append(f"{nodots}@gmail.com")
    if "+" in local:
        variants.append(f"{base}@gmail.com")
    return variants


async def email_social_items(email: str, domain: str, is_free_domain: bool,
                             caveats: list[str]
                             ) -> tuple[list[dict], list[dict], list[str]]:
    """Email -> linked social accounts from public APIs only.

    GitHub: public user search by email is tokenised and returns false
    positives (verified live 2026-12-18), so a candidate counts as a
    strong match only when its public profile email equals the target;
    other candidates stay clearly labelled possible. Keybase has no
    email lookup (verified live: MISSING_PARAMETER; docs list username/
    domain/social proofs), so for non-free domains we use the public
    domain-proof lookup instead. No registration-probing (Holehe-style)
    checks: they rely on password-reset/registration flows, are often
    unreliable, and are deliberately not performed.
    """
    items: list[dict] = []
    entities: list[dict] = []
    sources: list[str] = []
    if not modules.allowed("email_social"):
        return [], [], []
    async with httpx.AsyncClient(timeout=TIMEOUT, headers=UA,
                                 **http_client_kwargs()) as client:
        async def github():
            try:
                r = await client.get(
                    "https://api.github.com/search/users",
                    params={"q": f"{email} in:email", "per_page": 5},
                    headers={"Accept": "application/vnd.github+json"})
                if r.status_code != 200:
                    # 403 is quota/auth only with body evidence (QA-011).
                    item = _http_unknown(
                        "GitHub API", "GitHub — αναζήτηση με email", r)
                    if item["provider_status"] == "quota-exceeded":
                        item["value"] = ("Άγνωστο — όριο ρυθμού GitHub API "
                                         f"(HTTP {r.status_code})")
                    items.append(item)
                    sources.append("GitHub API (αναζήτηση email)")
                    return
                sources.append("GitHub API (αναζήτηση email)")
                candidates = (r.json() or {}).get("items") or []
                if not candidates:
                    items.append(_provider_item("GitHub API", "no-result", {
                        "label": "GitHub — αναζήτηση με email",
                        "value": "Δεν βρέθηκε δημόσιο προφίλ με αυτό το email",
                        "status": "not-found"}))
                    return
                for cand in candidates[:5]:
                    login = cand.get("login") or ""
                    if not login:
                        continue
                    verified = False
                    try:
                        pr = await client.get(
                            f"https://api.github.com/users/{quote(login)}",
                            headers={"Accept": "application/vnd.github+json"})
                        if pr.status_code == 200:
                            profile = pr.json() or {}
                            verified = ((profile.get("email") or "").lower()
                                        == email.lower())
                    except Exception:
                        pass
                    items.append(_provider_item("GitHub API", "success", {
                        "label": "Συνδεδεμένο social — GitHub",
                        "value": (f"@{login} · βεβαιότητα: "
                                  + ("ισχυρή ένδειξη — το δημόσιο email του προφίλ ταυτίζεται"
                                     if verified else
                                     "πιθανό — υποψήφιο από αναζήτηση, το δημόσιο email δεν ταυτίστηκε")),
                        "url": cand.get("html_url")
                               or f"https://github.com/{login}",
                        "status": "found" if verified else "possible",
                    }))
                    entities.append({"type": "username", "value": login})
            except Exception as exc:
                items.append(_exc_unknown(
                    "GitHub API", "GitHub — αναζήτηση με email", exc))
                sources.append("GitHub API (αναζήτηση email)")
                caveats.append("Η πηγή «GitHub API» δεν απάντησε — το αποτέλεσμα είναι άγνωστο, όχι «δεν βρέθηκε».")

        async def keybase_domain():
            if is_free_domain:
                return
            try:
                r = await client.get(
                    "https://keybase.io/_/api/1.0/user/lookup.json",
                    params={"domain": domain,
                            "fields": "basics,proofs_summary"})
                sources.append("Keybase API (απόδειξη domain)")
                if r.status_code != 200:
                    items.append(_http_unknown(
                        "Keybase API", "Keybase — απόδειξη domain", r))
                    caveats.append("Η πηγή «Keybase API» δεν απάντησε — το αποτέλεσμα είναι άγνωστο, όχι «δεν βρέθηκε».")
                    return
                them = [t for t in ((r.json() or {}).get("them") or []) if t]
                if not them:
                    items.append(_provider_item("Keybase API", "no-result", {
                        "label": "Keybase — απόδειξη domain",
                        "value": "Δεν βρέθηκε λογαριασμός με απόδειξη για αυτό το domain",
                        "status": "not-found"}))
                    return
                for user in them[:3]:
                    username = ((user.get("basics") or {}).get("username")
                                or "")
                    if not username:
                        continue
                    proofs = ((user.get("proofs_summary") or {})
                              .get("all") or [])
                    proof_names = ", ".join(
                        sorted({p.get("proof_type", "") for p in proofs
                                if p.get("proof_type")}))[:160]
                    items.append(_provider_item("Keybase API", "success", {
                        "label": "Συνδεδεμένο social — Keybase",
                        "value": (f"@{username} · βεβαιότητα: πιθανό — "
                                  "απόδειξη ιδιοκτησίας domain, όχι του mailbox"
                                  + (f" · αποδείξεις: {proof_names}"
                                     if proof_names else "")),
                        "url": f"https://keybase.io/{username}",
                        "status": "possible",
                    }))
                    entities.append({"type": "username", "value": username})
            except Exception as exc:
                items.append(_exc_unknown(
                    "Keybase API", "Keybase — απόδειξη domain", exc))
                sources.append("Keybase API (απόδειξη domain)")
                caveats.append("Η πηγή «Keybase API» δεν απάντησε — το αποτέλεσμα είναι άγνωστο, όχι «δεν βρέθηκε».")

        await asyncio.gather(github(), keybase_domain())
    variants = gmail_variants(email)
    if variants:
        items.append({
            "label": "Gmail — ισοδύναμες παραλλαγές",
            "value": ("; ".join(variants)
                      + " · οι τελείες και το +tag αγνοούνται από το Gmail — "
                        "ίδιο mailbox, χρήσιμο για αναζητήσεις"),
            "status": "info", "provider": "Τοπική ανάλυση email",
            "provider_status": "local",
            "check": {"kind": "local", "network_request": False,
                      "provider_answered": False, "method": "gmail-variants"},
        })
    items.append({
        "label": "Έλεγχοι εγγραφής σε υπηρεσίες",
        "value": ("Δεν εκτελούνται (Holehe-style): βασίζονται σε ροές "
                  "εγγραφής/ανάκτησης κωδικού, είναι συχνά αναξιόπιστοι "
                  "και μπορεί να ειδοποιήσουν τον κάτοχο. Μόνο δημόσια "
                  "API και έτοιμες αναζητήσεις."),
        "status": "info", "provider": "Έλεγχοι εγγραφής σε υπηρεσίες",
        "provider_status": "manual",
        "check": {"kind": "manual", "network_request": False,
                  "provider_answered": False},
    })
    seen, unique = set(), []
    for e in entities:
        key = (e["type"], e["value"].lower())
        if key not in seen:
            seen.add(key)
            unique.append(e)
    return items, unique[:10], sources
