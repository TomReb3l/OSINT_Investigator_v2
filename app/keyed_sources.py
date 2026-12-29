"""Keyed reputation sources: free-plan VirusTotal, AbuseIPDB, urlscan,
Shodan, AlienVault OTX, Pulsedive, AbstractAPI/IPQualityScore phone
validation; crypto bonus Zerion/Alchemy/Etherscan EVM wallet
(2026-12-24); paid-optional HIBP, SecurityTrails (plan tiers verified
on official pages 2026-12-20; phone providers 2026-12-22).

AbstractAPI phone is TWO products with separate keys (docs checked
2026-12-23): Phone Intelligence (phoneintelligence.abstractapi.com/v1,
main; Bearer header auth; grouped phone_validation/phone_carrier/
phone_location/phone_risk blocks) and Phone Validation
(phonevalidation.abstractapi.com/v1, legacy; api_key param; flat
valid/type/carrier/country/location). A key for one gets HTTP 401 on
the other. Research calls only the stored product (default
Intelligence); key test auto-detects. Registration name, messaging
e-mail and breach content are never requested/stored (fields whitelist).

Phone-provider honesty (v2.17.0): AbstractAPI documents carrier as "the
carrier that the number is registered with" and IPQualityScore as the
carrier the number "has been assigned to" (while marketing current carrier
data). Neither guarantees the current/ported carrier, so results always say
"carrier as reported by the source" and Greek numbers still need
foritotita.gr confirmation. Owner name / associated e-mails returned by
IPQualityScore are discarded by whitelist parsing — never shown or stored.

Honesty rules, same as everywhere in this tool:
- 429 / 401 / 403 / 5xx / network failure => «Άγνωστο», never "not found".
  429 is reported with backoff guidance (rate limit), not retried in a
  hot loop.
- 404 means "no data" only where the provider documents that meaning
  (HIBP account, Shodan host, VirusTotal object).
- HIBP shows breach names/dates only — never passwords or leaked data.
- API keys travel only in provider headers/params to the provider
  itself; they are never included in returned items, caveats or logs.
"""
from __future__ import annotations

import base64
import re
from urllib.parse import quote

import httpx

from . import api_usage, modules, provider_status
from .paths import VERSION, http_client_kwargs

UA = {"User-Agent": f"OSINT-Investigator/{VERSION} (public-source research tool)"}
MAX_BYTES = 1024 * 1024


# Standard result item for a source that failed, with the reason classified
# (quota, auth, network ...).
def _unknown(provider: str, status: int | None = None,
             body: str = "", exc: Exception | None = None,
             provider_status_override: str | None = None) -> dict:
    classified = provider_status_override or (
        "quota-exceeded" if provider == "AbstractAPI" and status == 422 else
        provider_status.classify_http_status(status, body) if status else
        provider_status.classify_exception(exc) if exc is not None
        else "failed")
    if classified == "quota-exceeded":
        value = (f"Άγνωστο — εξαντλήθηκαν τα credits/όριο ρυθμού του "
                 f"παρόχου (HTTP {status})· περίμενε και ξαναδοκίμασε "
                 "αργότερα (backoff), δεν είναι «δεν βρέθηκε»")
    elif classified == "authentication-error":
        value = (f"Άγνωστο — το API key απορρίφθηκε (HTTP {status})· "
                 "έλεγξε το κλειδί στις ρυθμίσεις")
    elif status == 403:
        # A bare 403 is not evidence the key was rejected (QA-011).
        value = ("Άγνωστο — ο πάροχος αρνήθηκε την πρόσβαση (HTTP 403) "
                 "χωρίς τεκμηριωμένη αιτία κλειδιού/quota· δεν είναι "
                 "«δεν βρέθηκε»")
    elif status:
        value = f"Άγνωστο — η πηγή δεν απάντησε (HTTP {status})"
    elif classified == "timeout":
        value = "Άγνωστο — η πηγή δεν απάντησε εγκαίρως (timeout)"
    else:
        value = "Άγνωστο — η πηγή δεν απάντησε (δίκτυο/timeout)"
    item = {"label": provider, "value": value, "status": "unknown",
            "provider": provider, "provider_status": classified}
    if status:
        item["http_status"] = status
    return item


# Stamps provider and status on items that do not set their own.
def _tag(items: list[dict], provider: str, status: str) -> list[dict]:
    for item in items:
        item.setdefault("provider", provider)
        item.setdefault("provider_status", status)
    return items


def _no_result(provider: str, value: str) -> list[dict]:
    return [{"label": provider, "value": value, "status": "not-found",
             "provider": provider, "provider_status": "no-result"}]

MODULE_PROVIDER = {
    "shodan_api": "shodan", "virustotal": "virustotal", "hibp": "hibp",
    "abuseipdb": "abuseipdb", "securitytrails": "securitytrails",
    "otx": "otx", "pulsedive": "pulsedive",
    "abstractapi_phone": "abstractapi", "ipqs_phone": "ipqualityscore",
    "zerion_wallet": "zerion", "alchemy_wallet": "alchemy",
    "etherscan_wallet": "etherscan",
}


async def _request(method: str, url: str, provider: str, module_id: str,
                   **kw) -> tuple[dict | list | None, dict | None]:
    """Return (json, None) or (None, unknown-item). 404 -> ('__404__', None)
    is handled by callers via status in the unknown item when needed."""
    timeout = httpx.Timeout(modules.timeout_for(module_id), connect=5.0)
    try:
        async with httpx.AsyncClient(timeout=timeout, headers=UA,
                                     **http_client_kwargs()) as client:
            r = await client.request(method, url, **kw)
        api_usage.record(MODULE_PROVIDER.get(module_id, ""),
                         r.status_code, getattr(r, "headers", None))
        if r.status_code == 404:
            return {"__status__": 404}, None
        if r.status_code != 200:
            # Body is classification evidence only; never shown/stored.
            return None, _unknown(provider, r.status_code,
                                  body=(getattr(r, "text", "") or "")[:2000])
        if len(r.content) > MAX_BYTES:
            return None, _unknown(provider)
        return r.json(), None
    except Exception as exc:
        api_usage.record(MODULE_PROVIDER.get(module_id, ""), None)
        return None, _unknown(provider, exc=exc)


# Placeholder shown when a source needs an API key that is not configured.
def requires_key_item(provider_name: str) -> dict:
    return {"label": provider_name,
            "value": "Απαιτείται API key (ρυθμίσεις διαχειριστή) — "
                     "χωρίς αυτό η πηγή μένει σύνδεσμος χειροκίνητου ελέγχου",
            "status": "unknown", "provider": provider_name,
            "provider_status": "skipped"}


# ------------------------------------------------------------------- Shodan
def parse_shodan_host(data: dict) -> list[dict]:
    data = data or {}
    items = [
        {"label": "Shodan — ανοικτές θύρες",
         "value": ", ".join(str(p) for p in data.get("ports", [])) or "—"},
        {"label": "Shodan — hostnames",
         "value": ", ".join(data.get("hostnames", [])) or "—"},
    ]
    if data.get("org") or data.get("isp"):
        items.append({"label": "Shodan — οργανισμός/ISP",
                      "value": data.get("org") or data.get("isp")})
    if data.get("os"):
        items.append({"label": "Shodan — λειτουργικό (ένδειξη)",
                      "value": str(data["os"])})
    services = []
    for svc in (data.get("data") or [])[:12]:
        label = f"{svc.get('port')}/{svc.get('transport', 'tcp')}"
        product = " ".join(x for x in (svc.get("product"),
                                       svc.get("version")) if x)
        services.append(f"{label} {product}".strip())
    if services:
        items.append({"label": "Shodan — υπηρεσίες (banners)",
                      "value": "; ".join(services)})
    vulns = data.get("vulns") or []
    if isinstance(vulns, dict):
        vulns = sorted(vulns.keys())
    if vulns:
        items.append({"label": "Shodan — γνωστά CVEs",
                      "value": ", ".join(vulns[:20])})
    if data.get("last_update"):
        items.append({"label": "Shodan — τελευταία ενημέρωση",
                      "value": str(data["last_update"])[:19]})
    return items


def parse_shodan_domain(data: dict) -> list[dict]:
    data = data or {}
    subs = data.get("subdomains") or []
    items = [{"label": "Shodan — υποτομείς (DNS)",
              "value": ", ".join(subs[:50]) or "—"}]
    records = []
    for rec in (data.get("data") or [])[:15]:
        records.append(f"{rec.get('subdomain', '@')} {rec.get('type', '')} "
                       f"{rec.get('value', '')}".strip())
    if records:
        items.append({"label": "Shodan — DNS εγγραφές",
                      "value": "; ".join(records)})
    return items


# --- One *_items function per provider that needs an API key. parse_*
# functions only transform the response and can be tested offline ---
async def shodan_items(kind: str, value: str) -> list[dict]:
    key = modules.api_key("shodan")
    if not key:
        return [requires_key_item("Shodan")]
    if kind == "domain":
        url = f"https://api.shodan.io/dns/domain/{quote(value)}"
        parser = parse_shodan_domain
    else:
        url = f"https://api.shodan.io/shodan/host/{quote(value)}"
        parser = parse_shodan_host
    data, unknown = await _request("GET", url, "Shodan", "shodan_api",
                                   params={"key": key})
    if unknown:
        return [unknown]
    if isinstance(data, dict) and data.get("__status__") == 404:
        return _no_result("Shodan",
                          "Δεν υπάρχουν δεδομένα Shodan για αυτόν τον στόχο")
    return _tag(parser(data if isinstance(data, dict) else {}),
                "Shodan", "success")


# --------------------------------------------------------------- VirusTotal
def parse_virustotal(data: dict) -> list[dict]:
    attrs = ((data or {}).get("data") or {}).get("attributes") or {}
    items = []
    stats = attrs.get("last_analysis_stats") or {}
    if stats:
        items.append({"label": "VirusTotal — ανάλυση μηχανών",
                      "value": ", ".join(f"{k}: {v}"
                                         for k, v in stats.items())})
    if attrs.get("reputation") is not None:
        items.append({"label": "VirusTotal — reputation score",
                      "value": str(attrs["reputation"])})
    if attrs.get("meaningful_name"):
        items.append({"label": "VirusTotal — όνομα αρχείου",
                      "value": str(attrs["meaningful_name"])[:160]})
    if attrs.get("type_description"):
        items.append({"label": "VirusTotal — τύπος",
                      "value": str(attrs["type_description"])})
    cats = attrs.get("categories") or {}
    if cats:
        items.append({"label": "VirusTotal — κατηγορίες",
                      "value": ", ".join(sorted(set(cats.values())))[:300]})
    if attrs.get("last_analysis_date"):
        from datetime import datetime, timezone
        try:
            ts = datetime.fromtimestamp(
                int(attrs["last_analysis_date"]), timezone.utc)
            items.append({"label": "VirusTotal — τελευταία ανάλυση",
                          "value": ts.strftime("%Y-%m-%d")})
        except Exception:
            pass
    return items or [{"label": "VirusTotal",
                      "value": "Δεν υπάρχουν στοιχεία ανάλυσης"}]


async def virustotal_items(kind: str, value: str) -> list[dict]:
    key = modules.api_key("virustotal")
    if not key:
        return [requires_key_item("VirusTotal")]
    if kind == "domain":
        path = f"domains/{quote(value)}"
    elif kind == "ip":
        path = f"ip_addresses/{quote(value)}"
    elif kind == "hash":
        path = f"files/{quote(value.lower())}"
    elif kind == "url":
        url_id = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
        path = f"urls/{url_id}"
    else:
        return []
    data, unknown = await _request(
        "GET", f"https://www.virustotal.com/api/v3/{path}",
        "VirusTotal", "virustotal", headers={"x-apikey": key})
    if unknown:
        return [unknown]
    if isinstance(data, dict) and data.get("__status__") == 404:
        return _no_result("VirusTotal",
                          "Δεν βρέθηκε στο VirusTotal (καμία καταγραφή)")
    items = parse_virustotal(data if isinstance(data, dict) else {})
    empty = len(items) == 1 and items[0]["value"] == "Δεν υπάρχουν στοιχεία ανάλυσης"
    return _tag(items, "VirusTotal", "no-result" if empty else "success")


# --------------------------------------------------------------------- HIBP
def parse_hibp(data) -> list[dict]:
    items = []
    for breach in (data or [])[:20]:
        if not isinstance(breach, dict):
            continue
        name = breach.get("Name") or breach.get("Title") or "?"
        date = breach.get("BreachDate") or "?"
        items.append({"label": f"HIBP — {name}",
                      "value": f"Ημερομηνία παραβίασης: {date}"})
    return items


async def hibp_items(email: str) -> list[dict]:
    key = modules.api_key("hibp")
    if not key:
        return [requires_key_item("Have I Been Pwned")]
    data, unknown = await _request(
        "GET",
        f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(email)}",
        "Have I Been Pwned", "hibp",
        headers={"hibp-api-key": key},
        params={"truncateResponse": "false"})
    if unknown:
        return [unknown]
    if isinstance(data, dict) and data.get("__status__") == 404:
        return _no_result("Have I Been Pwned",
                          "Δεν βρέθηκε σε γνωστές παραβιάσεις")
    items = parse_hibp(data)
    return (_tag(items, "Have I Been Pwned", "success") if items else
            _no_result("Have I Been Pwned",
                       "Δεν βρέθηκε σε γνωστές παραβιάσεις"))


# ---------------------------------------------------------------- AbuseIPDB
def parse_abuseipdb(data: dict) -> list[dict]:
    payload = (data or {}).get("data") or {}
    items = [
        {"label": "AbuseIPDB — confidence score",
         "value": f"{payload.get('abuseConfidenceScore', '—')}/100"},
        {"label": "AbuseIPDB — πλήθος αναφορών",
         "value": str(payload.get("totalReports", "—"))},
    ]
    if payload.get("lastReportedAt"):
        items.append({"label": "AbuseIPDB — τελευταία αναφορά",
                      "value": str(payload["lastReportedAt"])[:19]})
    if payload.get("usageType"):
        items.append({"label": "AbuseIPDB — τύπος χρήσης",
                      "value": str(payload["usageType"])})
    if payload.get("isp"):
        items.append({"label": "AbuseIPDB — ISP",
                      "value": str(payload["isp"])})
    return items


async def abuseipdb_items(ip: str) -> list[dict]:
    key = modules.api_key("abuseipdb")
    if not key:
        return [requires_key_item("AbuseIPDB")]
    data, unknown = await _request(
        "GET", "https://api.abuseipdb.com/api/v2/check",
        "AbuseIPDB", "abuseipdb",
        headers={"Key": key, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": 365})
    if unknown:
        return [unknown]
    if isinstance(data, dict) and data.get("__status__") == 404:
        return _no_result("AbuseIPDB",
                          "Δεν υπάρχουν αναφορές για αυτή την IP")
    return _tag(parse_abuseipdb(data if isinstance(data, dict) else {}),
                "AbuseIPDB", "success")


# ------------------------------------------------------------ SecurityTrails
def parse_securitytrails(data: dict) -> list[dict]:
    subs = (data or {}).get("subdomains") or []
    return [{"label": f"SecurityTrails — υποτομείς ({len(subs)})",
             "value": ", ".join(subs[:50]) or "—"}]


async def securitytrails_items(domain: str) -> list[dict]:
    key = modules.api_key("securitytrails")
    if not key:
        return [requires_key_item("SecurityTrails")]
    data, unknown = await _request(
        "GET",
        f"https://api.securitytrails.com/v1/domain/{quote(domain)}/subdomains",
        "SecurityTrails", "securitytrails",
        headers={"APIKEY": key, "Accept": "application/json"})
    if unknown:
        return [unknown]
    if isinstance(data, dict) and data.get("__status__") == 404:
        return _no_result("SecurityTrails",
                          "Δεν βρέθηκαν δεδομένα για αυτό το domain")
    items = parse_securitytrails(data if isinstance(data, dict) else {})
    empty = items[0]["value"] == "—" if items else True
    return _tag(items, "SecurityTrails",
                "no-result" if empty else "success")



# ------------------------------------------------------- AlienVault OTX (free)
OTX_TYPES = {"domain": "domain", "ip": "IPv4", "hash": "file"}


# Keeps only community reports that are relevant to the target, to cut noise.
def parse_otx_general(data: dict, target: str = "") -> list[dict]:
    data = data or {}
    pulse_info = data.get("pulse_info") or {}
    pulses = pulse_info.get("pulses") or []
    count = pulse_info.get("count", len(pulses))
    items = [{"label": "OTX — pulses (αναφορές κοινότητας)",
              "value": str(count)}]
    target_l = (target or "").strip().lower()
    def _relevant(pulse):
        if not target_l:
            return False
        hay = " ".join([str(pulse.get("name") or ""),
                        str(pulse.get("adversary") or ""),
                        " ".join(str(t) for t in (pulse.get("tags") or []))]).lower()
        return target_l in hay
    relevant = [x for x in pulses if _relevant(x)]
    names = [str(x.get("name"))[:100] for x in relevant[:8] if x.get("name")]
    if names:
        items.append({"label": "OTX — pulses με ορατή αναφορά στον στόχο (αναφορές κοινότητας, όχι επιβεβαίωση σύνδεσης)",
                      "value": "; ".join(names) + " — ονόματα pulses, όχι pivots· επαλήθευσε σύνδεση με τον στόχο πριν χρήση."})
    elif pulses:
        items.append({"label": "OTX — pulses χωρίς ορατή σύνδεση",
                      "value": f"{len(pulses)} pulse(s) δεν εμφανίζονται ονομαστικά: "
                               "καμία ορατή αναφορά στον στόχο σε όνομα/tags/adversary· "
                               "θόρυβος κοινότητας, όχι εύρημα και όχι pivot."})
    adversaries = sorted({str(x.get("adversary")) for x in relevant
                          if x.get("adversary")})
    if adversaries:
        items.append({"label": "OTX — adversary (ένδειξη)",
                      "value": ", ".join(adversaries[:8])})
    tags = sorted({str(t) for x in relevant for t in (x.get("tags") or [])})
    if tags:
        items.append({"label": "OTX — tags", "value": ", ".join(tags[:15])})
    for field, label in (("asn", "OTX — ASN"), ("country_name", "OTX — χώρα"),
                         ("reputation", "OTX — reputation score")):
        if data.get(field) not in (None, "", 0):
            items.append({"label": label, "value": str(data[field])})
    return items


def parse_otx_passive_dns(data: dict) -> list[dict]:
    rows = (data or {}).get("passive_dns") or []
    if not rows:
        return []
    seen = []
    for row in rows[:15]:
        host = row.get("hostname") or ""
        addr = row.get("address") or ""
        when = str(row.get("last") or "")[:10]
        seen.append(f"{host} → {addr}" + (f" (έως {when})" if when else ""))
    return [{"label": f"OTX — passive DNS ({len(rows)})",
             "value": "; ".join(seen)}]


async def otx_items(kind: str, value: str) -> list[dict]:
    key = modules.api_key("otx")
    if not key:
        return [requires_key_item("AlienVault OTX")]
    otype = OTX_TYPES.get(kind)
    if not otype:
        return []
    headers = {"X-OTX-API-KEY": key, "Accept": "application/json"}
    base = f"https://otx.alienvault.com/api/v1/indicators/{otype}/{quote(value)}"
    data, unknown = await _request("GET", base + "/general",
                                   "AlienVault OTX", "otx", headers=headers)
    if unknown:
        return [unknown]
    if isinstance(data, dict) and data.get("__status__") == 404:
        return _no_result("AlienVault OTX",
                          "Δεν βρέθηκε indicator στο OTX")
    items = _tag(parse_otx_general(data if isinstance(data, dict) else {},
                                   target=value),
                 "AlienVault OTX", "success")
    if kind in ("domain", "ip"):
        pdns, pdns_unknown = await _request(
            "GET", base + "/passive_dns", "AlienVault OTX", "otx",
            headers=headers)
        if pdns_unknown:
            # General answered + passive DNS failed = partial (QA-011),
            # via merge of success + failure item statuses.
            items.append(pdns_unknown)
        elif isinstance(pdns, dict) and pdns.get("__status__") == 404:
            items += _no_result("AlienVault OTX",
                                "Δεν βρέθηκε passive DNS στο OTX")
        elif isinstance(pdns, dict):
            pdns_items = parse_otx_passive_dns(pdns)
            items += (_tag(pdns_items, "AlienVault OTX", "success")
                      if pdns_items else
                      _no_result("AlienVault OTX",
                                 "Δεν βρέθηκε passive DNS στο OTX"))
    return items


# ---------------------------------------------------------- Pulsedive (free)
def parse_pulsedive(data: dict) -> list[dict]:
    data = data or {}
    if data.get("error"):
        return [{"label": "Pulsedive",
                 "value": "Δεν βρέθηκε indicator στο Pulsedive"}]
    items = []
    if data.get("risk"):
        items.append({"label": "Pulsedive — risk",
                      "value": str(data["risk"])})
    factors = data.get("riskfactors") or []
    if factors:
        items.append({"label": "Pulsedive — παράγοντες risk",
                      "value": "; ".join(str(f)[:120] for f in factors[:8])})
    threats = [str(t.get("name")) for t in (data.get("threats") or [])
               if isinstance(t, dict) and t.get("name")]
    if threats:
        items.append({"label": "Pulsedive — threats (ένδειξη)",
                      "value": ", ".join(threats[:10])})
    feeds = [str(f.get("name")) for f in (data.get("feeds") or [])
             if isinstance(f, dict) and f.get("name")]
    if feeds:
        items.append({"label": "Pulsedive — feeds",
                      "value": ", ".join(feeds[:10])})
    if data.get("stamp_updated"):
        items.append({"label": "Pulsedive — τελευταία ενημέρωση",
                      "value": str(data["stamp_updated"])[:19]})
    return items or [{"label": "Pulsedive",
                      "value": "Δεν υπάρχουν στοιχεία φήμης"}]


# The key is sent only to the provider and must never appear in items, caveats
# or logs (applies to all sources here).
async def pulsedive_items(value: str) -> list[dict]:
    key = modules.api_key("pulsedive")
    if not key:
        return [requires_key_item("Pulsedive")]
    # Key travels as query param to Pulsedive only (documented auth);
    # never echoed in items/logs.
    data, unknown = await _request(
        "GET", "https://pulsedive.com/api/indicator.php",
        "Pulsedive", "pulsedive",
        params={"indicator": value, "key": key})
    if unknown:
        return [unknown]
    if isinstance(data, dict) and data.get("__status__") == 404:
        return _no_result("Pulsedive",
                          "Δεν βρέθηκε indicator στο Pulsedive")
    items = parse_pulsedive(data if isinstance(data, dict) else {})
    empty = len(items) == 1 and "Δεν βρέθηκε" in items[0]["value"] or \
        len(items) == 1 and "Δεν υπάρχουν" in items[0]["value"]
    return _tag(items, "Pulsedive", "no-result" if empty else "success")


# ------------------------------------------------- phone validation (free)
def _clean(value) -> str:
    value = str(value or "").strip()
    return "" if value.upper() in ("", "N/A", "NA", "NULL", "NONE") else value


def _bool_el(value) -> str:
    return "Ναι" if value is True else "Όχι" if value is False else "Άγνωστο"


# AbstractAPI keys are per product, so a 401 usually means the other product is
# selected.
def _abstractapi_401_item(product: str) -> dict:
    name = modules.ABSTRACTAPI_PRODUCTS[product]["name"]
    other = "validation" if product == "intelligence" else "intelligence"
    other_name = modules.ABSTRACTAPI_PRODUCTS[other]["name"]
    return {"label": "AbstractAPI", "provider": "AbstractAPI",
            "provider_status": "authentication-error", "http_status": 401,
            "value": (f"Άγνωστο — το API key απορρίφθηκε (HTTP 401) από το "
                      f"{name}. Πιθανότατα είναι κλειδί του άλλου προϊόντος "
                      f"({other_name}): κάθε προϊόν AbstractAPI έχει "
                      "ξεχωριστό κλειδί. Πήγαινε Ρυθμίσεις → Modules & API "
                      "keys → AbstractAPI → «Δοκιμή κλειδιού» για αυτόματη "
                      "αναγνώριση προϊόντος, ή πάρε το σωστό κλειδί από τη "
                      f"σελίδα {name} στο AbstractAPI dashboard. Δεν είναι "
                      "«δεν βρέθηκε»."),
            "status": "unknown"}


def parse_abstractapi_phone(data: dict, product: str = "", phone: str = "") -> list[dict]:
    """Whitelist parse for BOTH AbstractAPI phone products.

    Intelligence: phone_validation/phone_carrier/phone_location/
    phone_risk blocks. Validation: flat valid/type/carrier/country/
    location. Registration name, messaging e-mail, breach domains and
    any owner/e-mail fields are discarded — never shown or stored."""
    data = data or {}
    if not product:
        product = ("intelligence" if isinstance(
            data.get("phone_validation"), dict) else "validation")
    pname = modules.ABSTRACTAPI_PRODUCTS.get(
        product, modules.ABSTRACTAPI_PRODUCTS["intelligence"])["name"]
    if product == "intelligence":
        val = data.get("phone_validation") or {}
        car = data.get("phone_carrier") or {}
        loc = data.get("phone_location") or {}
        risk = data.get("phone_risk") or {}
        valid = val.get("is_valid") if isinstance(val, dict) else None
        carrier = _clean(car.get("name")) if isinstance(car, dict) else ""
        line_type = _clean(car.get("line_type")) if isinstance(car, dict) else ""
        country_name = _clean(loc.get("country_name")) if isinstance(loc, dict) else ""
        country_code = _clean(loc.get("country_code")) if isinstance(loc, dict) else ""
        place = ", ".join(x for x in (
            _clean(loc.get("city")) if isinstance(loc, dict) else "",
            _clean(loc.get("region")) if isinstance(loc, dict) else "") if x)
    else:
        val, risk = {}, {}
        valid = data.get("valid")
        carrier = _clean(data.get("carrier"))
        line_type = _clean(data.get("type"))
        country = data.get("country") or {}
        country_name = _clean(country.get("name")) if isinstance(country, dict) else ""
        country_code = _clean(country.get("code")) if isinstance(country, dict) else ""
        place = _clean(data.get("location"))
    items = [{"label": "AbstractAPI — εγκυρότητα",
              "value": (("Έγκυρος σύμφωνα με την πηγή" if valid
                         else "Μη έγκυρος σύμφωνα με την πηγή")
                        + f" ({pname})")}]
    digits = "".join(ch for ch in str(phone or "") if ch.isdigit())
    synthetic = (
        # NANP fictional range: any area code, 555-0100..555-0199
        # (e.g. +1 202-555-0123); legacy +1 555-010-xxxx also synthetic.
        (digits.startswith("1") and len(digits) == 11
         and digits[4:7] == "555" and digits[7:9] == "01")
        or (digits.startswith("1") and len(digits) == 11
            and digits[1:4] == "555" and digits[4:7] == "010")
        or digits in ("6900000000", "306900000000")
        or bool(re.search(r"(\d)\1{5,}$", digits)))
    if valid is False and synthetic:
        items.append({
            "label": "AbstractAPI — συνθετικός αριθμός DEMO",
            "value": "Αναμενόμενο για πλασματικό/DEMO αριθμό: το «μη έγκυρος» "
                     "της πηγής δεν αναιρεί την τοπική ανάλυση μορφής και "
                     "δεν αποδεικνύει συνδρομητή ή πάροχο."})
    if carrier:
        items.append({"label": "AbstractAPI — πάροχος (όπως αναφέρεται)",
                      "value": carrier + " — πάροχος όπως αναφέρεται από "
                               "την πηγή, όχι εγγύηση τρέχοντος/φορητότητας"})
    if line_type:
        items.append({"label": "AbstractAPI — τύπος γραμμής",
                      "value": line_type})
    if country_name:
        items.append({"label": "AbstractAPI — χώρα",
                      "value": country_name +
                               (f" ({country_code})" if country_code else "")})
    if place:
        items.append({"label": "AbstractAPI — τοποθεσία (ένδειξη)",
                      "value": place})
    if isinstance(val, dict):
        if _clean(val.get("line_status")):
            items.append({"label": "AbstractAPI — κατάσταση γραμμής (ένδειξη)",
                          "value": _clean(val.get("line_status"))})
        if isinstance(val.get("is_voip"), bool):
            items.append({"label": "AbstractAPI — VoIP",
                          "value": _bool_el(val["is_voip"])})
        if isinstance(val.get("minimum_age"), int):
            items.append({"label": "AbstractAPI — ελάχιστη ηλικία αριθμού (ένδειξη)",
                          "value": f"≥{val['minimum_age']} ημέρες (εκτίμηση πηγής)"})
    if isinstance(risk, dict):
        if _clean(risk.get("risk_level")):
            items.append({"label": "AbstractAPI — επίπεδο risk (ένδειξη)",
                          "value": _clean(risk.get("risk_level")) +
                                   " — σκορ παρόχου, όχι απόδειξη απάτης"})
        if isinstance(risk.get("is_disposable"), bool):
            items.append({"label": "AbstractAPI — disposable/προσωρινός (ένδειξη)",
                          "value": _bool_el(risk["is_disposable"])})
        if isinstance(risk.get("is_abuse_detected"), bool):
            items.append({"label": "AbstractAPI — abuse/spam (ένδειξη)",
                          "value": _bool_el(risk["is_abuse_detected"])})
    return items


def _abstractapi_request_parts(product: str, key: str, phone: str,
                               region: str = "") -> tuple[str, dict]:
    """(endpoint, httpx kwargs) per official docs for each product."""
    endpoint = modules.ABSTRACTAPI_PRODUCTS[product]["endpoint"]
    params = {"phone": phone}
    if region and len(region) == 2:
        params["country"] = region
    if product == "intelligence":
        # Bearer header keeps key out of URL; fields whitelist excludes
        # registration/messaging/breaches at the source.
        params["fields"] = ("phone_validation,phone_carrier,"
                            "phone_location,phone_risk")
        return endpoint, {"params": params,
                          "headers": {"Authorization": f"Bearer {key}",
                                      "Accept": "application/json"}}
    params["api_key"] = key
    return endpoint, {"params": params}


async def abstractapi_phone_items(e164: str, region: str = "") -> list[dict]:
    key = modules.api_key("abstractapi")
    if not key:
        return []  # silent without key (free-optional phone source)
    product = modules.abstractapi_product()
    endpoint, kw = _abstractapi_request_parts(
        product, key, e164.lstrip("+"), region)
    data, unknown = await _request(
        "GET", endpoint, "AbstractAPI", "abstractapi_phone", **kw)
    if unknown:
        if unknown.get("provider_status") == "authentication-error":
            return [_abstractapi_401_item(product)]
        return [unknown]
    if isinstance(data, dict) and data.get("__status__") == 404:
        # Undocumented 404 here is a failure, not a phone no-result.
        return [_unknown("AbstractAPI", 404,
                         provider_status_override="failed")]
    if isinstance(data, dict) and data.get("error"):
        err = str(data.get("error") or "")
        classified = provider_status.classify_http_status(403, err)
        if classified == "authentication-error":
            return [_abstractapi_401_item(product)]
        return [_unknown("AbstractAPI", 403, body=err)]
    return _tag(parse_abstractapi_phone(
        data if isinstance(data, dict) else {}, product, e164),
        "AbstractAPI", "success")


def parse_ipqs_phone(data: dict) -> list[dict]:
    """Whitelist parse. Owner name / associated e-mails are discarded."""
    data = data or {}
    message = _clean(data.get("message")).lower()
    if data.get("success") is False and any(
            k in message for k in ("insufficient credits", "credits",
                                   "quota", "limit exceeded",
                                   "out of credits")):
        return [{"label": "IPQualityScore", "provider": "IPQualityScore",
                 "provider_status": "quota-exceeded",
                 "value": "Άγνωστο — εξαντλήθηκαν τα δωρεάν credits "
                          "(insufficient credits)· δεν είναι «δεν βρέθηκε». "
                          "Θέμα admin: έλεγχος/ανανέωση credits ή πλάνου "
                          "IPQualityScore στις Ρυθμίσεις — ο ερευνητής/DEMO "
                          "δεν μπορεί να το διορθώσει.",
                 "status": "unknown"}]
    if data.get("success") is False and data.get("valid") is False and any(
            k in message for k in ("invalid/nonexistent phone",
                                   "invalid phone number",
                                   "nonexistent phone")):
        return [{"label": "IPQualityScore — εγκυρότητα",
                 "value": "Μη έγκυρος/ανύπαρκτος σύμφωνα με την πηγή",
                 "provider": "IPQualityScore",
                 "provider_status": "success"}]
    if data.get("success") is False:
        # Any provider-side failure (credits/quota/auth/rate/message)
        # is unknown, never a negative phone finding.
        if any(k in message for k in ("invalid key", "api key", "unauthorized",
                                      "authentication")):
            return [{"label": "IPQualityScore", "provider": "IPQualityScore",
                     "provider_status": "authentication-error",
                     "value": "Άγνωστο — το API key απορρίφθηκε από την "
                              "IPQualityScore· έλεγξε το κλειδί στις "
                              "ρυθμίσεις. Δεν είναι «δεν βρέθηκε».",
                     "status": "unknown"}]
        if any(k in message for k in ("rate", "too many", "throttle")):
            return [{"label": "IPQualityScore", "provider": "IPQualityScore",
                     "provider_status": "quota-exceeded",
                     "value": "Άγνωστο — όριο ρυθμού IPQualityScore· "
                              "περίμενε και ξαναδοκίμασε αργότερα. "
                              "Δεν είναι «δεν βρέθηκε».",
                     "status": "unknown"}]
        return [{"label": "IPQualityScore", "provider": "IPQualityScore",
                 "provider_status": "failed",
                 "value": "Άγνωστο — η IPQualityScore δεν έδωσε "
                          "αποτέλεσμα (σφάλμα παρόχου/credits). "
                          "Δεν είναι «δεν βρέθηκε».",
                 "status": "unknown"}]
    items = [{"label": "IPQualityScore — εγκυρότητα",
              "value": ("Έγκυρος σύμφωνα με την πηγή" if data.get("valid")
                        else "Μη έγκυρος/ανύπαρκτος σύμφωνα με την πηγή")}]
    carrier = _clean(data.get("carrier"))
    if carrier:
        items.append({"label": "IPQualityScore — πάροχος (όπως αναφέρεται)",
                      "value": carrier + " — πάροχος όπως αναφέρεται από "
                               "την πηγή, όχι εγγύηση τρέχοντος/φορητότητας"})
    if _clean(data.get("line_type")):
        items.append({"label": "IPQualityScore — τύπος γραμμής",
                      "value": _clean(data.get("line_type"))})
    if data.get("fraud_score") is not None:
        items.append({"label": "IPQualityScore — fraud score (ένδειξη)",
                      "value": f"{data['fraud_score']}/100 — σκορ φήμης "
                               "παρόχου, όχι απόδειξη απάτης"})
    for field, label in (("VOIP", "IPQualityScore — VoIP"),
                         ("prepaid", "IPQualityScore — prepaid"),
                         ("recent_abuse", "IPQualityScore — πρόσφατη κατάχρηση (ένδειξη)"),
                         ("risky", "IPQualityScore — risky (ένδειξη)"),
                         ("spammer", "IPQualityScore — spammer (ένδειξη)"),
                         ("leaked", "IPQualityScore — leaked (ένδειξη)")):
        if isinstance(data.get(field), bool):
            items.append({"label": label, "value": _bool_el(data[field])})
    if isinstance(data.get("active"), bool):
        items.append({"label": "IPQualityScore — ενεργή γραμμή (ένδειξη)",
                      "value": _bool_el(data["active"])})
    place = ", ".join(x for x in (_clean(data.get("city")),
                                  _clean(data.get("region")),
                                  _clean(data.get("country"))) if x)
    if place:
        items.append({"label": "IPQualityScore — χώρα/περιοχή (ένδειξη)",
                      "value": place})
    return items


async def ipqs_phone_items(e164: str, region: str = "") -> list[dict]:
    key = modules.api_key("ipqualityscore")
    if not key:
        return []  # silent without key (free-optional phone source)
    # Documented header auth keeps the key out of the URL.
    params = {"phone": e164.lstrip("+")}
    if region and len(region) == 2:
        params["country[]"] = region
    data, unknown = await _request(
        "GET", "https://www.ipqualityscore.com/api/json/phone",
        "IPQualityScore", "ipqs_phone",
        headers={"IPQS-KEY": key, "Accept": "application/json"},
        params=params)
    if unknown:
        return [unknown]
    if isinstance(data, dict) and data.get("__status__") == 404:
        return [_unknown("IPQualityScore", 404,
                         provider_status_override="failed")]
    return _tag(parse_ipqs_phone(data if isinstance(data, dict) else {}),
                "IPQualityScore", "success")


def reported_carrier(items: list[dict]) -> str:
    """Carrier name from a phone-provider item list (before the caveat)."""
    for item in items or []:
        if "πάροχος (όπως αναφέρεται)" in str(item.get("label", "")):
            return str(item.get("value", "")).split(" — ")[0].strip()
    return ""


# ------------------------------------------------- crypto bonus (v2.25.0)
# Zerion / Alchemy / Etherscan free-plan bonus keys for EVM wallets
# (official docs/pricing checked 2026-12-24). One call per provider per
# investigation; silent without a key; provider failure = unknown.
# Wallet address is sent to the provider only when the admin configured
# a key and the module is enabled. Wallet != identity; USD values are
# provider estimates at check time. Whitelist parsing only: icon URLs,
# identity-like fields and full contract lists are never stored/shown.
ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"
ALCHEMY_NETWORKS = ["eth-mainnet", "base-mainnet", "arb-mainnet",
                    "opt-mainnet", "polygon-mainnet"]
_NETWORK_NAMES = {"eth-mainnet": "Ethereum", "base-mainnet": "Base",
                  "arb-mainnet": "Arbitrum", "opt-mainnet": "Optimism",
                  "polygon-mainnet": "Polygon", "ethereum": "Ethereum"}


def _checked_now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")


def _num(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _fmt_usd(value) -> str:
    if value is None:
        return "τιμή USD άγνωστη"
    if abs(value) >= 1000:
        return f"${value:,.2f}"
    if abs(value) >= 0.01 or value == 0:
        return f"${value:,.4f}".rstrip("0").rstrip(".")
    return f"${value:.8f}".rstrip("0").rstrip(".")


def _fmt_qty(value) -> str:
    if value is None:
        return "?"
    if value == 0:
        return "0"
    if abs(value) >= 1000:
        return f"{value:,.2f}"
    return f"{value:,.6f}".rstrip("0").rstrip(".")


def _short_addr(value: str) -> str:
    value = _clean(value)
    return f"{value[:8]}…{value[-6:]}" if len(value) > 16 else value


def parse_zerion_positions(data: dict, checked_at: str = "") -> list[dict]:
    """Whitelist parse of Zerion positions (JSON:API). Trash/spam flagged
    by Zerion is labelled and excluded from the USD total."""
    rows = []
    for entry in (data or {}).get("data") or []:
        if not isinstance(entry, dict):
            continue
        attrs = entry.get("attributes") or {}
        info = attrs.get("fungible_info") or {}
        flags = attrs.get("flags") or info.get("flags") or {}
        chain = (((entry.get("relationships") or {}).get("chain") or {})
                 .get("data") or {}).get("id") or ""
        name = _clean(info.get("name"))[:60]
        symbol = _clean(info.get("symbol"))[:20]
        if not (name or symbol):
            continue
        qty = _num((attrs.get("quantity") or {}).get("float"))
        rows.append({
            "name": name, "symbol": symbol or name,
            "chain": _clean(chain)[:30], "qty": qty,
            "price": _num(attrs.get("price")),
            "value": _num(attrs.get("value")),
            "type": _clean(attrs.get("position_type"))[:20],
            "trash": bool(flags.get("is_trash")),
        })
    rows.sort(key=lambda r: (r["value"] is None, -(r["value"] or 0)))
    if not rows:
        return [{"label": "Zerion — portfolio",
                 "value": "Δεν αναφέρθηκαν positions από τη Zerion για "
                          "αυτή τη διεύθυνση (όχι απόδειξη ότι δεν "
                          "υπάρχουν περιουσιακά στοιχεία αλλού)."}]
    good = [r for r in rows if not r["trash"]]
    spam = [r for r in rows if r["trash"]]
    total = sum(r["value"] for r in good if r["value"] is not None)
    chains = sorted({r["chain"] for r in good if r["chain"]})
    when = f", έλεγχος {checked_at} UTC" if checked_at else ""
    items = [{"label": "Zerion — σύνολο portfolio (USD)",
              "value": f"{_fmt_usd(total)} (εκτίμηση Zerion{when}· "
                       f"{len(good)} positions"
                       + (f" σε {len(chains)} chains: "
                          f"{', '.join(chains[:8])}" if chains else "")
                       + "· spam/trash εκτός συνόλου· wallet ≠ ταυτότητα)"}]
    lines = []
    for r in good[:15]:
        line = f"{r['symbol']}"
        if r["chain"]:
            line += f" ({r['chain']})"
        line += f" {_fmt_qty(r['qty'])}"
        if r["value"] is not None:
            line += f" · {_fmt_usd(r['value'])}"
        if r["type"] and r["type"] != "wallet":
            line += f" · {r['type']}"
        lines.append(line)
    if lines:
        items.append({"label": "Zerion — tokens/positions",
                      "value": "; ".join(lines)
                               + ("; …" if len(good) > 15 else "")})
    if spam:
        items.append({
            "label": "⚠️ Zerion — πιθανά spam/trash tokens",
            "value": "; ".join(
                f"{r['symbol']}" + (f" ({r['chain']})" if r["chain"] else "")
                for r in spam[:10])
                + " — σημασμένα trash από τη Zerion· μην αλληλεπιδράς "
                  "με άγνωστα tokens/airdrops."})
    return items


# --- Wallet portfolio sources (bonus keys, silent when no key is set) ---
async def zerion_wallet_items(address: str) -> list[dict]:
    key = modules.api_key("zerion")
    if not key:
        return []  # silent without key (free bonus)
    if (address or "").strip().lower() == ZERO_ADDRESS:
        # Zerion rejects zero/burn as untrackable (HTTP 400, checked
        # 2026-12-24): clean unknown/not-applicable, no provider call,
        # no quota spent, never "no assets found".
        return [{"label": "Zerion — portfolio",
                 "value": "Άγνωστο / μη εφαρμόσιμο — η zero/burn "
                          "διεύθυνση δεν παρακολουθείται από τη Zerion· "
                          "δεν έγινε κλήση και δεν είναι «δεν βρέθηκαν "
                          "περιουσιακά στοιχεία».",
                 "status": "unknown", "provider": "Zerion",
                 "provider_status": "skipped",
                 "check": {"kind": "local", "network_request": False,
                           "provider_answered": False,
                           "method": "zero-address-not-applicable"}}]
    # Official auth: HTTP Basic, API key as username, empty password.
    auth = base64.b64encode(f"{key}:".encode()).decode()
    data, unknown = await _request(
        "GET", f"https://api.zerion.io/v1/wallets/{quote(address)}/positions/",
        "Zerion", "zerion_wallet",
        headers={"Authorization": f"Basic {auth}",
                 "Accept": "application/json"},
        params={"filter[positions]": "no_filter",
                "filter[trash]": "no_filter",
                "sort": "-value", "currency": "usd"})
    if unknown:
        return [unknown]
    if isinstance(data, dict) and data.get("__status__") == 404:
        return [_unknown("Zerion", 404, provider_status_override="failed")]
    if not isinstance(data, dict) or data.get("errors"):
        return [{"label": "Zerion — portfolio",
                 "value": "Άγνωστο — η Zerion δεν επέστρεψε "
                          "παρακολουθήσιμο portfolio για αυτή τη "
                          "διεύθυνση (όχι «δεν βρέθηκε»).",
                 "status": "unknown", "provider": "Zerion",
                 "provider_status": "failed"}]
    items = parse_zerion_positions(data, _checked_now())
    empty = bool(items) and "Δεν αναφέρθηκαν" in items[0]["value"]
    return _tag(items, "Zerion", "no-result" if empty else "success")


def parse_alchemy_tokens(data: dict, checked_at: str = "") -> list[dict]:
    """Whitelist parse of Alchemy Tokens By Wallet. Partial network
    errors stay unknown; missing metadata/price is labelled possible
    spam/unverified, never asserted spam and never zero value."""
    data = data or {}
    root = data.get("data") if isinstance(data.get("data"), dict) else {}
    partial = []
    for src in ((data.get("error") or {}), (root.get("error") or {})):
        if isinstance(src, dict) and src.get("partialErrors"):
            partial = src["partialErrors"]
    rows = []
    for tok in root.get("tokens") or []:
        if not isinstance(tok, dict):
            continue
        meta = tok.get("tokenMetadata") or {}
        symbol = _clean(meta.get("symbol"))[:20]
        name = _clean(meta.get("name"))[:60]
        decimals = meta.get("decimals")
        qty = None
        raw = tok.get("tokenBalance")
        try:
            qty = int(str(raw), 16) / (10 ** int(decimals)) \
                if raw is not None and decimals is not None else None
        except (TypeError, ValueError):
            qty = None
        price = None
        price_at = ""
        for p in tok.get("tokenPrices") or []:
            if isinstance(p, dict) and str(p.get("currency", "")).lower() == "usd":
                price = _num(p.get("value"))
                price_at = _clean(p.get("lastUpdatedAt"))[:25]
        rows.append({
            "network": _NETWORK_NAMES.get(_clean(tok.get("network")),
                                          _clean(tok.get("network"))[:25]),
            "symbol": symbol, "name": name, "qty": qty, "price": price,
            "price_at": price_at,
            "value": qty * price if qty is not None and price is not None
                     else None,
            "native": tok.get("tokenAddress") is None,
            "contract": _clean(tok.get("tokenAddress")),
            "error": bool(tok.get("error")),
        })
    rows = [r for r in rows if r["qty"] is None or r["qty"] > 0]
    rows.sort(key=lambda r: (r["value"] is None, -(r["value"] or 0)))
    items = []
    if not rows:
        items.append({"label": "Alchemy — tokens",
                      "value": "Δεν αναφέρθηκαν token balances από την "
                               "Alchemy στις ελεγχθείσες chains "
                               "(Ethereum/Base/Arbitrum/Optimism/Polygon)· "
                               "όχι απόδειξη ότι δεν υπάρχουν αλλού."})
    else:
        total = sum(r["value"] for r in rows if r["value"] is not None)
        priced = sum(1 for r in rows if r["value"] is not None)
        when = f", έλεγχος {checked_at} UTC" if checked_at else ""
        items.append({"label": "Alchemy — σύνολο tokens (USD)",
                      "value": f"{_fmt_usd(total)} (εκτίμηση Alchemy{when}· "
                               f"{priced}/{len(rows)} tokens με τιμή USD· "
                               "Ethereum/Base/Arbitrum/Optimism/Polygon· "
                               "wallet ≠ ταυτότητα)"})
        lines = []
        for r in rows[:15]:
            label = r["symbol"] or r["name"] or "token χωρίς metadata"
            line = f"{label} ({r['network']}) {_fmt_qty(r['qty'])}"
            if r["value"] is not None:
                line += f" · {_fmt_usd(r['value'])}"
            if r["native"]:
                line += " · native"
            lines.append(line)
        items.append({"label": "Alchemy — token balances",
                      "value": "; ".join(lines)
                               + ("; …" if len(rows) > 15 else "")})
        unverified = [r for r in rows
                      if not r["symbol"] or r["price"] is None or r["error"]]
        if unverified:
            items.append({
                "label": "⚠️ Alchemy — tokens χωρίς metadata/τιμή "
                         "(πιθανό spam/μη επαληθευμένο)",
                "value": "; ".join(
                    f"{r['symbol'] or r['name'] or 'άγνωστο token'} "
                    f"({r['network']})" for r in unverified[:10])
                    + " — χωρίς metadata/τιμή από την Alchemy· μην "
                      "αλληλεπιδράς με άγνωστα tokens/airdrops."})
    if partial:
        nets = []
        for err in partial[:5]:
            if isinstance(err, dict):
                nets.append(_NETWORK_NAMES.get(
                    _clean(err.get("network")), _clean(err.get("network"))))
        items.append({
            "label": "Alchemy — μερική απάντηση",
            "value": "Άγνωστο για μέρος των chains"
                     + (f" ({', '.join(n for n in nets if n)})" if nets else "")
                     + " — η Alchemy ανέφερε partial errors· το portfolio "
                       "παραπάνω μπορεί να είναι ελλιπές, δεν είναι "
                       "«δεν βρέθηκε».",
            "status": "unknown", "provider": "Alchemy",
            "provider_status": "partial"})
    return items


async def alchemy_wallet_items(address: str) -> list[dict]:
    key = modules.api_key("alchemy")
    if not key:
        return []  # silent without key (free bonus)
    # Data API key travels in the URL path server-side only; it is never
    # included in items, caveats or logs.
    data, unknown = await _request(
        "POST", f"https://api.g.alchemy.com/data/v1/{quote(key, safe='')}"
                "/assets/tokens/by-address",
        "Alchemy", "alchemy_wallet",
        headers={"Accept": "application/json"},
        json={"addresses": [{"address": address,
                             "networks": ALCHEMY_NETWORKS}],
              "withMetadata": True, "withPrices": True,
              "includeNativeTokens": True, "includeErc20Tokens": True})
    if unknown:
        return [unknown]
    if isinstance(data, dict) and data.get("__status__") == 404:
        return [_unknown("Alchemy", 404, provider_status_override="failed")]
    if not isinstance(data, dict):
        return [_unknown("Alchemy")]
    items = parse_alchemy_tokens(data, _checked_now())
    empty = bool(items) and items[0]["label"] == "Alchemy — tokens"
    return _tag(items, "Alchemy", "no-result" if empty else "success")


def parse_etherscan_txlist(data: dict, address: str,
                           checked_at: str = "") -> list[dict]:
    """Whitelist parse of Etherscan API V2 txlist (Ethereum). Error
    bodies (status=0) are unknown, except documented no-transactions."""
    data = data or {}
    if str(data.get("status")) != "1":
        blob = (str(data.get("message") or "") + " "
                + str(data.get("result") or "")).lower()
        if "no transactions found" in blob:
            return [{"label": "Etherscan — συναλλαγές Ethereum",
                     "value": "Δεν αναφέρθηκαν συναλλαγές Ethereum από "
                              "την Etherscan για αυτή τη διεύθυνση "
                              "(άλλες chains δεν ελέγχθηκαν εδώ).",
                     "status": "not-found", "provider": "Etherscan",
                     "provider_status": "no-result"}]
        if "invalid api key" in blob or "invalid apikey" in blob:
            return [{"label": "Etherscan", "provider": "Etherscan",
                     "provider_status": "authentication-error",
                     "value": "Άγνωστο — το API key απορρίφθηκε από την "
                              "Etherscan· έλεγξε το κλειδί στις ρυθμίσεις",
                     "status": "unknown"}]
        if "rate limit" in blob:
            return [_unknown("Etherscan", 429)]
        return [{"label": "Etherscan", "provider": "Etherscan",
                 "provider_status": "failed",
                 "value": "Άγνωστο — η Etherscan δεν έδωσε συναλλαγές "
                          "(πιθανό όριο free πλάνου/chain)· δεν είναι "
                          "«δεν βρέθηκε»",
                 "status": "unknown"}]
    from datetime import datetime, timezone
    addr = (address or "").lower()
    lines = []
    for tx in (data.get("result") or [])[:10]:
        if not isinstance(tx, dict):
            continue
        try:
            when = datetime.fromtimestamp(
                int(tx.get("timeStamp")), timezone.utc
            ).strftime("%Y-%m-%d %H:%M UTC")
        except (TypeError, ValueError, OSError):
            when = "χρόνος άγνωστος"
        direction = "εξερχόμενη" if _clean(tx.get("from")).lower() == addr \
            else "εισερχόμενη"
        other = tx.get("to") if direction == "εξερχόμενη" else tx.get("from")
        eth = _num(tx.get("value"))
        eth = eth / 1e18 if eth is not None else None
        line = f"{when} · {direction} {_fmt_qty(eth)} ETH"
        if other:
            line += f" · {'προς' if direction == 'εξερχόμενη' else 'από'} " \
                    f"{_short_addr(other)}"
        if _clean(tx.get("hash")):
            line += f" · tx {_short_addr(tx['hash'])}"
        if str(tx.get("isError")) == "1":
            line += " · αποτυχημένη"
        lines.append(line)
    if not lines:
        return [{"label": "Etherscan — συναλλαγές Ethereum",
                 "value": "Δεν αναφέρθηκαν συναλλαγές Ethereum από την "
                          "Etherscan για αυτή τη διεύθυνση.",
                 "status": "not-found", "provider": "Etherscan",
                 "provider_status": "no-result"}]
    return [{"label": "Etherscan — πρόσφατες συναλλαγές Ethereum",
             "value": "; ".join(lines)
                      + " (Ethereum μόνο· free πλάνο επιλεγμένες chains, "
                        "χωρίς PRO token list· wallet ≠ ταυτότητα)"}]


async def etherscan_wallet_items(address: str) -> list[dict]:
    key = modules.api_key("etherscan")
    if not key:
        return []  # silent without key (free bonus)
    data, unknown = await _request(
        "GET", "https://api.etherscan.io/v2/api",
        "Etherscan", "etherscan_wallet",
        headers={"Accept": "application/json"},
        params={"chainid": 1, "module": "account", "action": "txlist",
                "address": address, "startblock": 0,
                "endblock": 99999999, "page": 1, "offset": 10,
                "sort": "desc", "apikey": key})
    if unknown:
        return [unknown]
    if isinstance(data, dict) and data.get("__status__") == 404:
        return [_unknown("Etherscan", 404,
                         provider_status_override="failed")]
    if not isinstance(data, dict):
        return [_unknown("Etherscan")]
    return _tag(parse_etherscan_txlist(data, address, _checked_now()),
                "Etherscan", "success")


# ------------------------------------------------------------- key test calls
async def _test_abstractapi_key(key: str, owner: str = "") -> dict:
    """Detect which AbstractAPI phone product a key belongs to.

    Tries Phone Intelligence (main) first with a fictional reserved
    +1 555 number; only on 401/403 falls back to Phone Validation.
    This is the ONLY place both endpoints may be called — research
    uses the stored product, one call, no double quota. Each test
    call that reaches a product counts against that product's quota
    (documented metered billing); a 401 on the wrong product is not
    a successful lookup."""
    timeout = httpx.Timeout(12.0, connect=5.0)
    for product in ("intelligence", "validation"):
        endpoint, kw = _abstractapi_request_parts(
            product, key, "12025550123", "US")
        try:
            async with httpx.AsyncClient(
                    timeout=timeout, headers=UA,
                    **http_client_kwargs()) as client:
                r = await client.request("GET", endpoint, **kw)
        except Exception:
            return {"ok": False, "status": "unreachable",
                    "message": "Άγνωστο — η AbstractAPI δεν απάντησε "
                               "(δίκτυο/timeout)· το κλειδί δεν επαληθεύτηκε."}
        api_usage.record("abstractapi", r.status_code,
                         getattr(r, "headers", None), owner=owner)
        pname = modules.ABSTRACTAPI_PRODUCTS[product]["name"]
        if r.status_code == 200:
            try:
                body = r.json()
            except Exception:
                body = {}
            if isinstance(body, dict) and body.get("error"):
                err = body.get("error") or {}
                code = str(err.get("code") or "") if isinstance(err, dict) else ""
                if code in ("unauthorized", "invalid_api_key") or \
                        product == "intelligence":
                    if product == "intelligence":
                        continue
                return {"ok": False, "status": "invalid",
                        "message": "Το API key απορρίφθηκε από την AbstractAPI."}
            return {"ok": True, "status": "valid", "product": product,
                    "product_name": pname,
                    "message": f"Το API key έγινε δεκτό — προϊόν: {pname}. "
                               "Αυτό το προϊόν θα χρησιμοποιείται στις έρευνες."}
        if r.status_code in (401, 403):
            continue  # probably the other product's key; try it once
        if r.status_code == 429:
            return {"ok": False, "status": "rate_limited", "product": product,
                    "product_name": pname,
                    "message": "Άγνωστο — όριο ρυθμού AbstractAPI (HTTP 429)· "
                               "ξαναδοκίμασε αργότερα."}
        if r.status_code == 422:
            return {"ok": False, "status": "quota", "product": product,
                    "product_name": pname,
                    "message": f"Άγνωστο — εξαντλήθηκαν τα credits {pname} "
                               "(HTTP 422)· το κλειδί δεν επαληθεύτηκε."}
        return {"ok": False, "status": f"http_{r.status_code}",
                "product": product, "product_name": pname,
                "message": f"Άγνωστο — απάντηση AbstractAPI HTTP "
                           f"{r.status_code}· το κλειδί δεν επαληθεύτηκε."}
    return {"ok": False, "status": "invalid",
            "message": "Το API key απορρίφθηκε (HTTP 401) και από τα δύο "
                       "προϊόντα AbstractAPI (Phone Intelligence και Phone "
                       "Validation). Κάθε προϊόν έχει ξεχωριστό κλειδί: "
                       "έλεγξε στο AbstractAPI dashboard ότι αντιγράφεις το "
                       "κλειδί από τη σελίδα Phone Intelligence (κύριο) ή "
                       "Phone Validation, χωρίς κενά."}


def _provider_detail(body, key: str) -> str:
    """Short sanitized provider error detail; never echoes the key."""
    texts = []
    if isinstance(body, dict):
        for err in body.get("errors") or []:
            if isinstance(err, dict):
                texts += [err.get("detail"), err.get("title")]
        texts += [body.get("result"), body.get("message"),
                  body.get("detail"), body.get("error")]
    for text in texts:
        if isinstance(text, str) and text.strip() and text.strip().upper() != "NOTOK":
            clean = " ".join(text.split()).replace(key, "…")[:180]
            return clean
    return ""


async def test_provider_key(provider: str, key: str,
                            owner: str = "") -> dict:
    """Honest key validation against the provider. Never echoes the key."""
    key = modules.normalize_api_key(key)
    if not key:
        return {"ok": False, "status": "missing",
                "message": "Δεν έχει οριστεί API key."}
    if provider == "abstractapi":
        return await _test_abstractapi_key(key, owner)
    checks = {
        # Shodan api-info: plan/credits, no scan credit consumed.
        "shodan": ("GET", "https://api.shodan.io/api-info",
                   {"params": {"key": key}}),
        # VirusTotal: current user quotas endpoint.
        "virustotal": ("GET", "https://www.virustotal.com/api/v3/users/me",
                       {"headers": {"x-apikey": key}}),
        # HIBP: subscription status.
        "hibp": ("GET", "https://haveibeenpwned.com/api/v3/subscription/status",
                 {"headers": {"hibp-api-key": key}}),
        # urlscan: user quotas endpoint.
        "urlscan": ("GET", "https://urlscan.io/user/quotas/",
                    {"headers": {"API-Key": key}}),
        # AbuseIPDB: check a well-known IP (read-only).
        "abuseipdb": ("GET", "https://api.abuseipdb.com/api/v2/check",
                      {"headers": {"Key": key, "Accept": "application/json"},
                       "params": {"ipAddress": "8.8.8.8", "maxAgeInDays": 30}}),
        # OTX: current user (documented /user/me).
        "otx": ("GET", "https://otx.alienvault.com/api/v1/user/me",
                {"headers": {"X-OTX-API-KEY": key,
                             "Accept": "application/json"}}),
        # Pulsedive: indicator lookup of a well-known IP.
        "pulsedive": ("GET", "https://pulsedive.com/api/indicator.php",
                      {"params": {"indicator": "8.8.8.8", "key": key}}),
        # IPQualityScore phone: header auth, fictional reserved number.
        "ipqualityscore": ("GET",
                           "https://www.ipqualityscore.com/api/json/phone",
                           {"headers": {"IPQS-KEY": key,
                                        "Accept": "application/json"},
                            "params": {"phone": "12025550123",
                                       "country[]": "US"}}),
        # Zerion: authenticated chain lookup. The zero/burn address is
        # now rejected with HTTP 400 as untrackable (official changelog
        # 2026-12-15), so it must not be used to validate a key. Basic
        # auth: key as username + empty password per official docs.
        "zerion": ("GET", "https://api.zerion.io/v1/chains/ethereum",
                   {"headers": {
                       "Authorization": "Basic " + base64.b64encode(
                           f"{key}:".encode()).decode(),
                       "Accept": "application/json"}}),
        # Alchemy: tokens of the zero address, Ethereum only (low CU).
        "alchemy": ("POST",
                    f"https://api.g.alchemy.com/data/v1/{quote(key, safe='')}"
                    "/assets/tokens/by-address",
                    {"headers": {"Accept": "application/json"},
                     "json": {"addresses": [{"address": ZERO_ADDRESS,
                                             "networks": ["eth-mainnet"]}],
                              "withMetadata": True, "withPrices": True,
                              "includeNativeTokens": True,
                              "includeErc20Tokens": True}}),
        # Etherscan API V2: official remaining-quota endpoint.
        "etherscan": ("GET", "https://api.etherscan.io/v2/api",
                      {"headers": {"Accept": "application/json"},
                       "params": {"chainid": 1,
                                  "module": "getapilimit",
                                  "action": "getapilimit",
                                  "apikey": key}}),
        # SecurityTrails: account usage.
        "securitytrails": ("GET", "https://api.securitytrails.com/v1/account/usage",
                           {"headers": {"APIKEY": key,
                                        "Accept": "application/json"}}),
    }
    if provider not in checks:
        return {"ok": False, "status": "unknown_provider",
                "message": "Άγνωστος πάροχος."}
    method, url, kw = checks[provider]
    timeout = httpx.Timeout(12.0, connect=5.0)
    try:
        async with httpx.AsyncClient(timeout=timeout, headers=UA,
                                     **http_client_kwargs()) as client:
            r = await client.request(method, url, **kw)
    except Exception:
        return {"ok": False, "status": "unreachable",
                "message": "Άγνωστο — ο πάροχος δεν απάντησε "
                           "(δίκτυο/timeout)· το κλειδί δεν επαληθεύτηκε."}
    # A key test is a real provider call: count it (no key/target stored)
    # and harvest documented quota snapshots where the endpoint gives one.
    api_usage.record(provider, r.status_code, getattr(r, "headers", None), owner=owner)
    if r.status_code == 200:
        try:
            _body = r.json()
        except Exception:
            _body = {}
        if provider == "shodan" and isinstance(_body, dict):
            credits = _body.get("query_credits")
            limit = ((_body.get("usage_limits") or {})
                     .get("query_credits"))
            if isinstance(credits, int):
                api_usage.set_official(
                    provider, limit_value=limit, remaining=credits,
                    used=(limit - credits if isinstance(limit, int)
                          else None), period="month", source="quota", owner=owner)
        if provider == "securitytrails" and isinstance(_body, dict):
            allowed = _body.get("allowed_monthly_usage")
            current = _body.get("current_monthly_usage")
            if isinstance(allowed, int) and isinstance(current, int):
                api_usage.set_official(
                    provider, limit_value=allowed,
                    remaining=max(0, allowed - current), used=current,
                    period="month", source="quota", owner=owner)
        if provider == "etherscan" and isinstance(_body, dict):
            if str(_body.get("status")) != "1":
                blob = (str(_body.get("message") or "") + " "
                        + str(_body.get("result") or "")).lower()
                if "rate limit" in blob:
                    return {"ok": False, "status": "rate_limited",
                            "message": "Άγνωστο — όριο ρυθμού Etherscan· "
                                       "ξαναδοκίμασε αργότερα."}
                detail = _provider_detail(_body, key)
                if "invalid api key" in blob or "invalid apikey" in blob:
                    return {"ok": False, "status": "invalid",
                            "message": "Το API key απορρίφθηκε από την "
                                       "Etherscan"
                                       + (f": {detail}" if detail else ".")}
                return {"ok": False, "status": "provider_error",
                        "message": "Άγνωστο — η Etherscan απάντησε με "
                                   "σφάλμα, όχι απόρριψη κλειδιού"
                                   + (f": {detail}" if detail else ".")}
            result = _body.get("result") or {}
            if isinstance(result, dict):
                def _int(v):
                    try:
                        return int(v)
                    except (TypeError, ValueError):
                        return None
                limit = _int(result.get("creditLimit"))
                remaining = _int(result.get("creditsAvailable"))
                used = _int(result.get("creditsUsed"))
                if remaining is not None:
                    api_usage.set_official(
                        provider, limit_value=limit, remaining=remaining,
                        used=used, period="day", source="getapilimit", owner=owner)
        if provider == "zerion" and isinstance(_body, dict) \
                and _body.get("errors"):
            detail = _provider_detail(_body, key)
            return {"ok": False, "status": "provider_error",
                    "message": "Άγνωστο — η Zerion απάντησε με σφάλμα"
                               + (f": {detail}" if detail else ".")}
        if provider == "alchemy" and isinstance(_body, dict) \
                and _body.get("error") and not _body.get("data"):
            return {"ok": False, "status": "invalid",
                    "message": "Το API key απορρίφθηκε από την Alchemy."}
        if provider in ("pulsedive", "ipqualityscore"):
            try:
                body = r.json()
            except Exception:
                body = {}
            if provider == "ipqualityscore" and isinstance(body, dict):
                msg = str(body.get("message") or "").lower()
                if "insufficient credits" in msg:
                    return {"ok": False, "status": "quota",
                            "message": "Άγνωστο — εξαντλήθηκαν τα credits· "
                                       "το κλειδί δεν επαληθεύτηκε."}
                if body.get("success") is False and \
                        body.get("valid") is not False:
                    return {"ok": False, "status": "invalid",
                            "message": "Το API key απορρίφθηκε από τον πάροχο."}
        if provider == "pulsedive":
            try:
                body = r.json()
            except Exception:
                body = {}
            if isinstance(body, dict) and body.get("error"):
                return {"ok": False, "status": "invalid",
                        "message": "Το API key απορρίφθηκε από τον πάροχο."}
        return {"ok": True, "status": "valid",
                "message": "Το API key έγινε δεκτό από τον πάροχο."}
    if r.status_code == 429:
        return {"ok": False, "status": "rate_limited",
                "message": "Άγνωστο — όριο ρυθμού (HTTP 429)· "
                           "ξαναδοκίμασε αργότερα."}
    try:
        _err_body = r.json()
    except Exception:
        _err_body = {}
    detail = _provider_detail(_err_body, key)
    if r.status_code in (401, 403):
        return {"ok": False, "status": "invalid",
                "message": f"Το API key απορρίφθηκε (HTTP {r.status_code})"
                           + (f": {detail}" if detail else ".")}
    return {"ok": False, "status": f"http_{r.status_code}",
            "message": f"Άγνωστο — απάντηση παρόχου HTTP {r.status_code}"
                       + (f": {detail}" if detail else "")
                       + "· το κλειδί δεν επαληθεύτηκε."}
