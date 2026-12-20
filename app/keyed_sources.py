"""Keyed reputation sources: free-plan VirusTotal, AbuseIPDB, urlscan,
Shodan, AlienVault OTX, Pulsedive; paid-optional HIBP, SecurityTrails
(v2.16.1 — plan tiers verified on official pages 2026-12-20).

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
from urllib.parse import quote

import httpx

from . import modules
from .paths import VERSION, http_client_kwargs

UA = {"User-Agent": f"OSINT-Investigator/{VERSION} (public-source research tool)"}
MAX_BYTES = 1024 * 1024


def _unknown(provider: str, status: int | None = None) -> dict:
    if status == 429:
        value = ("Άγνωστο — όριο ρυθμού παρόχου (HTTP 429)· περίμενε και "
                 "ξαναδοκίμασε αργότερα (backoff), δεν είναι «δεν βρέθηκε»")
    elif status in (401, 403):
        value = (f"Άγνωστο — το API key απορρίφθηκε (HTTP {status})· "
                 "έλεγξε το κλειδί στις ρυθμίσεις")
    elif status:
        value = f"Άγνωστο — η πηγή δεν απάντησε (HTTP {status})"
    else:
        value = "Άγνωστο — η πηγή δεν απάντησε (δίκτυο/timeout)"
    return {"label": provider, "value": value, "status": "unknown"}


async def _request(method: str, url: str, provider: str, module_id: str,
                   **kw) -> tuple[dict | list | None, dict | None]:
    """Return (json, None) or (None, unknown-item). 404 -> ('__404__', None)
    is handled by callers via status in the unknown item when needed."""
    timeout = httpx.Timeout(modules.timeout_for(module_id), connect=5.0)
    try:
        async with httpx.AsyncClient(timeout=timeout, headers=UA,
                                     **http_client_kwargs()) as client:
            r = await client.request(method, url, **kw)
        if r.status_code == 404:
            return {"__status__": 404}, None
        if r.status_code != 200:
            return None, _unknown(provider, r.status_code)
        if len(r.content) > MAX_BYTES:
            return None, _unknown(provider)
        return r.json(), None
    except Exception:
        return None, _unknown(provider)


def requires_key_item(provider_name: str) -> dict:
    return {"label": provider_name,
            "value": "Απαιτείται API key (ρυθμίσεις διαχειριστή) — "
                     "χωρίς αυτό η πηγή μένει σύνδεσμος χειροκίνητου ελέγχου",
            "status": "unknown"}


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
        return [{"label": "Shodan",
                 "value": "Δεν υπάρχουν δεδομένα Shodan για αυτόν τον στόχο"}]
    return parser(data if isinstance(data, dict) else {})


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
        return [{"label": "VirusTotal",
                 "value": "Δεν βρέθηκε στο VirusTotal (καμία καταγραφή)"}]
    return parse_virustotal(data if isinstance(data, dict) else {})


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
        return [{"label": "Have I Been Pwned",
                 "value": "Δεν βρέθηκε σε γνωστές παραβιάσεις"}]
    items = parse_hibp(data)
    return items or [{"label": "Have I Been Pwned",
                      "value": "Δεν βρέθηκε σε γνωστές παραβιάσεις"}]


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
        return [{"label": "AbuseIPDB",
                 "value": "Δεν υπάρχουν αναφορές για αυτή την IP"}]
    return parse_abuseipdb(data if isinstance(data, dict) else {})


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
        return [{"label": "SecurityTrails",
                 "value": "Δεν βρέθηκαν δεδομένα για αυτό το domain"}]
    return parse_securitytrails(data if isinstance(data, dict) else {})



# ------------------------------------------------------- AlienVault OTX (free)
OTX_TYPES = {"domain": "domain", "ip": "IPv4", "hash": "file"}


def parse_otx_general(data: dict) -> list[dict]:
    data = data or {}
    pulse_info = data.get("pulse_info") or {}
    pulses = pulse_info.get("pulses") or []
    count = pulse_info.get("count", len(pulses))
    items = [{"label": "OTX — pulses (αναφορές κοινότητας)",
              "value": str(count)}]
    names = [str(x.get("name"))[:100] for x in pulses[:8] if x.get("name")]
    if names:
        items.append({"label": "OTX — πρόσφατα pulses",
                      "value": "; ".join(names)})
    adversaries = sorted({str(x.get("adversary")) for x in pulses
                          if x.get("adversary")})
    if adversaries:
        items.append({"label": "OTX — adversary (ένδειξη)",
                      "value": ", ".join(adversaries[:8])})
    tags = sorted({str(t) for x in pulses for t in (x.get("tags") or [])})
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
        return [{"label": "AlienVault OTX",
                 "value": "Δεν βρέθηκε indicator στο OTX"}]
    items = parse_otx_general(data if isinstance(data, dict) else {})
    if kind in ("domain", "ip"):
        pdns, pdns_unknown = await _request(
            "GET", base + "/passive_dns", "AlienVault OTX", "otx",
            headers=headers)
        if pdns_unknown:
            items.append(pdns_unknown)
        elif isinstance(pdns, dict) and pdns.get("__status__") != 404:
            items += parse_otx_passive_dns(pdns)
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
        return [{"label": "Pulsedive",
                 "value": "Δεν βρέθηκε indicator στο Pulsedive"}]
    return parse_pulsedive(data if isinstance(data, dict) else {})


# ------------------------------------------------------------- key test calls
async def test_provider_key(provider: str, key: str) -> dict:
    """Honest key validation against the provider. Never echoes the key."""
    key = (key or "").strip()
    if not key:
        return {"ok": False, "status": "missing",
                "message": "Δεν έχει οριστεί API key."}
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
    if r.status_code == 200:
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
    if r.status_code in (401, 403):
        return {"ok": False, "status": "invalid",
                "message": f"Το API key απορρίφθηκε (HTTP {r.status_code})."}
    return {"ok": False, "status": f"http_{r.status_code}",
            "message": f"Άγνωστο — απάντηση παρόχου HTTP {r.status_code}· "
                       "το κλειδί δεν επαληθεύτηκε."}
