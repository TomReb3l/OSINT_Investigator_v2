"""OSINT lookups against public sources only.

Every lookup returns a uniform structure:
    {target, type, summary, sections[{title, items[], links[]}],
     caveats[], sources[], entities[{type, value}]}
Items: {label, value, status?, url?}. Links: {label, url}.

Safety: we never fetch arbitrary user-supplied URLs. All outbound requests go
to fixed public services (platform profile patterns, RDAP, crt.sh, ipwho.is,
Gravatar, DNS-over-HTTPS) with validated inputs, timeouts and size caps.
No owner identification is claimed for phone/email; no breach/password data
is shown (the optional HIBP integration shows breach names/dates only).
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import os
import re
from urllib.parse import quote

import httpx
import phonenumbers
from phonenumbers import PhoneNumberType, geocoder, timezone as pn_timezone

try:
    import dns.asyncresolver
    import dns.exception
except Exception:  # pragma: no cover
    dns = None

UA = {"User-Agent": "OSINT-Investigator/2.0 (public-source research tool)"}
TIMEOUT = httpx.Timeout(10.0, connect=5.0)
TYPES = ("username", "email", "domain", "ip", "phone")

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$")
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9._\-]{2,64}$")


class LookupError_(ValueError):
    """User-facing validation error (HTTP 400)."""


def detect_type(target: str) -> str:
    t = target.strip()
    if EMAIL_RE.match(t):
        return "email"
    try:
        ipaddress.ip_address(t)
        return "ip"
    except ValueError:
        pass
    digits = re.sub(r"\D", "", t)
    if re.fullmatch(r"\+?[\d\s().\-/]+", t) and 7 <= len(digits) <= 15 and (
        t.startswith("+") or (len(digits) == 10 and digits[0] in "62") or digits.startswith("30")
    ):
        return "phone"
    if DOMAIN_RE.match(t):
        return "domain"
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
    r = await client.get(url, **kw)
    r.raise_for_status()
    return r.json()


# ---------------------------------------------------------------- DNS helpers
async def dns_records(domain: str, rtype: str) -> list[str]:
    """Resolve via dnspython, falling back to DNS-over-HTTPS (dns.google)."""
    if dns is not None:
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
            return out
        except Exception:
            pass
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT, headers=UA) as client:
            data = await _get_json(
                client, "https://dns.google/resolve",
                params={"name": domain, "type": rtype},
                headers={"Accept": "application/dns-json"},
            )
        return [a["data"].strip('"') for a in data.get("Answer", [])]
    except Exception:
        return []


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
            "label": "Πάροχος (ένδειξη προθέματος)",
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
    return {
        "target": e164, "type": "phone",
        "summary": f"{international} · {description or region} · {ntype}",
        "sections": [
            {"title": "Ανάλυση αριθμού (βιβλιοθήκη phonenumbers)", "items": items, "links": []},
            {"title": "Δημόσιες αναζητήσεις & εφαρμογές", "items": [], "links": links},
        ],
        "caveats": [
            "Η ένδειξη παρόχου βασίζεται στην αρχική εκχώρηση του προθέματος. Λόγω φορητότητας, ο τρέχων πάροχος μπορεί να διαφέρει.",
            "Δεν γίνεται ταυτοποίηση κατόχου. Οι σύνδεσμοι ανοίγουν δημόσιες αναζητήσεις/υπηρεσίες τρίτων.",
            "Το άνοιγμα WhatsApp/Telegram/Viber μπορεί να δείξει αν ο αριθμός είναι εγγεγραμμένος εκεί — χρησιμοποίησέ το υπεύθυνα και τεκμηριωμένα.",
        ],
        "sources": ["phonenumbers (Google libphonenumber data)", "Δημόσιες μηχανές αναζήτησης (σύνδεσμοι)"],
        "entities": [{"type": "phone", "value": e164}],
    }


# ---------------------------------------------------------------- username
PLATFORMS = [
    ("GitHub", "https://github.com/{u}", True),
    ("GitLab", "https://gitlab.com/{u}", True),
    ("Reddit", "https://www.reddit.com/user/{u}", False),
    ("X (Twitter)", "https://x.com/{u}", False),
    ("Instagram", "https://www.instagram.com/{u}/", False),
    ("TikTok", "https://www.tiktok.com/@{u}", False),
    ("YouTube", "https://www.youtube.com/@{u}", False),
    ("Telegram", "https://t.me/{u}", False),
    ("Twitch", "https://www.twitch.tv/{u}", False),
    ("Pinterest", "https://www.pinterest.com/{u}/", False),
    ("Medium", "https://medium.com/@{u}", False),
    ("Dev.to", "https://dev.to/{u}", True),
    ("Hacker News", "https://news.ycombinator.com/user?id={u}", True),
    ("Steam", "https://steamcommunity.com/id/{u}", False),
    ("Spotify", "https://open.spotify.com/user/{u}", False),
    ("SoundCloud", "https://soundcloud.com/{u}", False),
    ("Flickr", "https://www.flickr.com/people/{u}/", False),
    ("Keybase", "https://keybase.io/{u}", True),
    ("Mastodon (mastodon.social)", "https://mastodon.social/@{u}", True),
    ("Bluesky", "https://bsky.app/profile/{u}.bsky.social", False),
    ("Gravatar", "https://gravatar.com/{u}", False),
    ("About.me", "https://about.me/{u}", False),
    ("Patreon", "https://www.patreon.com/{u}", False),
    ("Docker Hub", "https://hub.docker.com/u/{u}", True),
]
STATUS_EL = {"found": "Βρέθηκε", "possible": "Πιθανό", "unknown": "Άγνωστο", "not-found": "Δεν βρέθηκε"}


async def _check_profile(client, name, url, reliable):
    try:
        r = await client.get(url, follow_redirects=True)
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


async def lookup_username(target: str) -> dict:
    username = target.strip().lstrip("@")
    if not USERNAME_RE.match(username):
        raise LookupError_("Μη έγκυρο username (γράμματα, αριθμοί, τελεία, παύλα, κάτω παύλα· 2–64 χαρακτήρες).")
    async with httpx.AsyncClient(timeout=httpx.Timeout(8.0, connect=5.0), headers=UA) as client:
        items = await asyncio.gather(*[
            _check_profile(client, name, tpl.format(u=quote(username)), reliable)
            for name, tpl, reliable in PLATFORMS
        ])
    order = {"found": 0, "possible": 1, "unknown": 2, "not-found": 3}
    items = sorted(items, key=lambda i: order[i["status"]])
    hits = sum(1 for i in items if i["status"] in ("found", "possible"))
    links = _links_search(f'"{username}"') + [
        {"label": "Google — προφίλ (site:)", "url": f"https://www.google.com/search?q={quote(chr(34)+username+chr(34)+' (site:github.com OR site:reddit.com OR site:instagram.com OR site:x.com OR site:tiktok.com)')}"},
    ] + _greek_links(username)
    return {
        "target": username, "type": "username",
        "summary": f"{hits} πιθανά/βρέθηκαν προφίλ σε {len(items)} πλατφόρμες",
        "sections": [
            {"title": f"Προφίλ πλατφορμών ({hits}/{len(items)})", "items": items, "links": []},
            {"title": "Αναζητήσεις στο web & ελληνικές πηγές", "items": [], "links": links},
        ],
        "caveats": [
            "«Πιθανό» σημαίνει ότι η σελίδα απάντησε, αλλά η πλατφόρμα μπορεί να επιστρέφει το ίδιο και για ανύπαρκτα ονόματα — απαιτείται χειροκίνητη επαλήθευση.",
            "Ίδιο username σε πολλές πλατφόρμες δεν σημαίνει απαραίτητα ίδιο πρόσωπο.",
        ],
        "sources": [f"Δημόσιες σελίδες προφίλ {len(PLATFORMS)} πλατφορμών"],
        "entities": [{"type": "username", "value": username}],
    }


# ------------------------------------------------------------------- email
FREE_PROVIDERS = {"gmail.com", "yahoo.com", "yahoo.gr", "hotmail.com", "outlook.com", "live.com",
                  "icloud.com", "me.com", "proton.me", "protonmail.com", "aol.com", "gmx.com",
                  "yandex.com", "mail.com", "zoho.com", "tutanota.com", "freemail.gr", "in.gr"}
DISPOSABLE = {"mailinator.com", "tempmail.com", "temp-mail.org", "guerrillamail.com",
              "10minutemail.com", "yopmail.com", "throwawaymail.com", "getnada.com",
              "sharklasers.com", "maildrop.cc", "dispostable.com", "fakeinbox.com",
              "trashmail.com", "mohmal.com", "emailondeck.com"}


async def lookup_email(target: str) -> dict:
    email = target.strip().lower()
    if not EMAIL_RE.match(email) or len(email) > 254:
        raise LookupError_("Μη έγκυρη μορφή email.")
    local, domain = email.rsplit("@", 1)
    mx, txt, dmarc = await asyncio.gather(
        dns_records(domain, "MX"), dns_records(domain, "TXT"),
        dns_records(f"_dmarc.{domain}", "TXT"),
    )
    spf = [t for t in txt if t.lower().startswith("v=spf1")]
    md5 = hashlib.md5(email.encode()).hexdigest()
    gravatar = "Άγνωστο"
    async with httpx.AsyncClient(timeout=TIMEOUT, headers=UA) as client:
        try:
            r = await client.get(f"https://gravatar.com/avatar/{md5}?d=404")
            gravatar = "Υπάρχει avatar/προφίλ" if r.status_code == 200 else "Δεν βρέθηκε"
        except Exception:
            pass
        hibp_items = []
        hibp_key = os.environ.get("HIBP_API_KEY", "").strip()
        if hibp_key:
            try:
                r = await client.get(
                    f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(email)}",
                    headers={"hibp-api-key": hibp_key},
                )
                if r.status_code == 200:
                    for b in r.json()[:20]:
                        hibp_items.append({"label": b.get("Name", "?"),
                                           "value": f"Ημερομηνία παραβίασης: {b.get('BreachDate', '?')}"})
                elif r.status_code == 404:
                    hibp_items.append({"label": "Have I Been Pwned", "value": "Δεν βρέθηκε σε γνωστές παραβιάσεις"})
                else:
                    hibp_items.append({"label": "Have I Been Pwned", "value": f"Άγνωστο (HTTP {r.status_code})"})
            except Exception:
                hibp_items.append({"label": "Have I Been Pwned", "value": "Άγνωστο (σφάλμα δικτύου)"})

    provider = ("Προσωρινός/disposable πάροχος (ένδειξη)" if domain in DISPOSABLE
                else "Δωρεάν πάροχος" if domain in FREE_PROVIDERS else "Ιδιωτικό/εταιρικό domain (πιθανό)")
    items = [
        {"label": "Τοπικό μέρος", "value": local},
        {"label": "Domain", "value": domain},
        {"label": "Τύπος παρόχου", "value": provider},
        {"label": "MX εγγραφές", "value": "; ".join(mx) if mx else "Καμία — το domain ίσως δεν δέχεται email"},
        {"label": "SPF", "value": spf[0] if spf else "Δεν βρέθηκε"},
        {"label": "DMARC", "value": dmarc[0] if dmarc else "Δεν βρέθηκε"},
        {"label": "Gravatar", "value": gravatar, "url": f"https://gravatar.com/{md5}"},
    ]
    sections = [{"title": "Ανάλυση email & domain", "items": items, "links": []}]
    if hibp_items:
        sections.append({"title": "Παραβιάσεις (Have I Been Pwned API)", "items": hibp_items, "links": []})
    links = _links_search(f'"{email}"') + [
        {"label": "Gravatar προφίλ", "url": f"https://gravatar.com/{md5}"},
        {"label": "Have I Been Pwned (χειροκίνητα)", "url": "https://haveibeenpwned.com/"},
    ] + _greek_links(email)
    return {
        "target": email, "type": "email",
        "summary": f"{domain} · {provider} · MX: {'ναι' if mx else 'όχι'}",
        "sections": sections + [{"title": "Αναζητήσεις & ελληνικές πηγές", "items": [], "links": links}],
        "caveats": [
            "Η ύπαρξη MX/Gravatar δεν αποδεικνύει ότι το συγκεκριμένο mailbox υπάρχει ή ποιος το χρησιμοποιεί.",
            "Δεν εμφανίζονται κωδικοί ή δεδομένα διαρροών· τυχόν έλεγχος παραβιάσεων δείχνει μόνο ονόματα/ημερομηνίες.",
        ],
        "sources": ["DNS (MX/TXT/DMARC)", "Gravatar"] + (["Have I Been Pwned API"] if hibp_items else []),
        "entities": [{"type": "email", "value": email}, {"type": "domain", "value": domain}],
    }


# ------------------------------------------------------------------ domain
async def lookup_domain(target: str) -> dict:
    domain = target.strip().lower().removeprefix("http://").removeprefix("https://").split("/")[0].rstrip(".")
    if not DOMAIN_RE.match(domain):
        raise LookupError_("Μη έγκυρο domain (π.χ. example.com).")
    types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]
    results = await asyncio.gather(*[dns_records(domain, t) for t in types])
    dns_items = [
        {"label": t, "value": "; ".join(vals[:10]) if vals else "—"}
        for t, vals in zip(types, results)
    ]
    entities = [{"type": "domain", "value": domain}]
    for ip in results[0][:5] + results[1][:5]:
        try:
            ipaddress.ip_address(ip)
            entities.append({"type": "ip", "value": ip})
        except ValueError:
            pass

    rdap_items, sub_items = [], []
    sources = ["DNS", "RDAP (rdap.org)", "crt.sh (πιστοποιητικά)"]
    async with httpx.AsyncClient(timeout=httpx.Timeout(12.0, connect=5.0), headers=UA, follow_redirects=True) as client:
        try:
            data = await _get_json(client, f"https://rdap.org/domain/{quote(domain)}")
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
        except Exception as e:
            rdap_items = [{"label": "RDAP", "value": f"Μη διαθέσιμο αυτή τη στιγμή ({type(e).__name__}) — έλεγξε χειροκίνητα από τους συνδέσμους."}]
        try:
            data = await _get_json(client, "https://crt.sh/", params={"q": f"%.{domain}", "output": "json"})
            subs = sorted({s.strip().lower() for entry in data for s in str(entry.get("name_value", "")).split("\n") if s.strip()})
            sub_items = [{"label": f"Υποτομείς από πιστοποιητικά ({len(subs)})",
                          "value": ", ".join(subs[:50]) + (" …" if len(subs) > 50 else "")}] if subs else \
                        [{"label": "Υποτομείς", "value": "Δεν βρέθηκαν πιστοποιητικά"}]
        except Exception:
            sub_items = [{"label": "crt.sh", "value": "Η υπηρεσία δεν απάντησε (συχνό φαινόμενο) — δοκίμασε τον σύνδεσμο χειροκίνητα."}]
        vt_key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
        vt_items = []
        if vt_key:
            try:
                data = await _get_json(client, f"https://www.virustotal.com/api/v3/domains/{quote(domain)}",
                                       headers={"x-apikey": vt_key})
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                vt_items = [{"label": "VirusTotal ανάλυση",
                             "value": ", ".join(f"{k}: {v}" for k, v in stats.items()) or "—"}]
                sources.append("VirusTotal API")
            except Exception:
                vt_items = [{"label": "VirusTotal", "value": "Άγνωστο (σφάλμα API)"}]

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
    ]
    if vt_items:
        sections.append({"title": "Φήμη (VirusTotal API)", "items": vt_items, "links": []})
    sections.append({"title": "Σύνδεσμοι επαλήθευσης & ελληνικές πηγές", "items": [], "links": links})
    return {
        "target": domain, "type": "domain",
        "summary": f"A: {', '.join(results[0][:3]) or '—'} · NS: {len(results[3])}",
        "sections": sections,
        "caveats": ["Τα στοιχεία RDAP μπορεί να είναι περιορισμένα λόγω GDPR/privacy υπηρεσιών καταχωρητή."],
        "sources": sources,
        "entities": entities,
    }


# ---------------------------------------------------------------------- IP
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
    items, sources = [], ["ipwho.is", "Reverse DNS"]
    hostname = ""
    try:
        import socket
        hostname = await asyncio.to_thread(lambda: socket.gethostbyaddr(str(ip))[0])
    except Exception:
        hostname = ""
    async with httpx.AsyncClient(timeout=TIMEOUT, headers=UA) as client:
        try:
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
        except Exception:
            items = [{"label": "Γεωεντοπισμός", "value": "Η υπηρεσία ipwho.is δεν απάντησε — έλεγξε χειροκίνητα."}]
        shodan_key = os.environ.get("SHODAN_API_KEY", "").strip()
        shodan_items = []
        if shodan_key:
            try:
                data = await _get_json(client, f"https://api.shodan.io/shodan/host/{quote(str(ip))}",
                                       params={"key": shodan_key})
                ports = ", ".join(str(p) for p in data.get("ports", []))
                shodan_items = [
                    {"label": "Shodan — ανοικτές θύρες", "value": ports or "—"},
                    {"label": "Shodan — hostnames", "value": ", ".join(data.get("hostnames", [])) or "—"},
                    {"label": "Shodan — τελευταία ενημέρωση", "value": data.get("last_update", "—")},
                ]
                sources.append("Shodan API")
            except Exception:
                shodan_items = [{"label": "Shodan", "value": "Άγνωστο (σφάλμα API ή δεν υπάρχουν δεδομένα)"}]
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
    sections = [{"title": "Γεωεντοπισμός & δίκτυο", "items": items, "links": []}]
    if shodan_items:
        sections.append({"title": "Εκτεθειμένες υπηρεσίες (Shodan API)", "items": shodan_items, "links": []})
    sections.append({"title": "Σύνδεσμοι επαλήθευσης", "items": [], "links": links})
    entities = [{"type": "ip", "value": str(ip)}]
    if hostname and DOMAIN_RE.match(hostname):
        entities.append({"type": "domain", "value": hostname})
    return {
        "target": str(ip), "type": "ip",
        "summary": next((i["value"] for i in items if i["label"] == "Χώρα"), str(ip)),
        "sections": sections,
        "caveats": ["Ο γεωεντοπισμός IP είναι κατά προσέγγιση και συχνά δείχνει το κέντρο του παρόχου, όχι το πρόσωπο. VPN/proxy/Tor αλλοιώνουν την εικόνα."],
        "sources": sources,
        "entities": entities,
    }


LOOKUP_FUNCS = {
    "phone": lookup_phone,
    "username": lookup_username,
    "email": lookup_email,
    "domain": lookup_domain,
    "ip": lookup_ip,
}


async def investigate(target: str, type_: str | None = None) -> dict:
    target = (target or "").strip()
    if not target or len(target) > 320:
        raise LookupError_("Δώσε στόχο έως 320 χαρακτήρες.")
    resolved = type_ if type_ in TYPES else detect_type(target)
    return await LOOKUP_FUNCS[resolved](target)
