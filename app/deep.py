"""Deeper public sources (Sprint 5 parity): TLS/headers/robots/takeover
hints, Tor/VPN/hosting flags, wallet transactions/counterparties, MX
provider + domain age, extra username metadata, SSRF-guarded URL fetch.

Every helper is honest on failure: it returns an «Άγνωστο» item and a
caveat instead of raising or claiming absence.
"""
from __future__ import annotations

import asyncio
import socket
import ssl
import time
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import quote

import httpx

from . import favicon, modules, provider_status, web_fingerprint
from .paths import VERSION, http_client_kwargs, proxy_from_env

UA = {"User-Agent": f"OSINT-Investigator/{VERSION} (public-source research tool)"}
TIMEOUT = httpx.Timeout(10.0, connect=5.0)


class _SkipModule(Exception):
    pass


def _failed(source: str) -> str:
    return (f"Η πηγή «{source}» δεν απάντησε (δίκτυο/timeout/σφάλμα υπηρεσίας) — "
            "το αντίστοιχο αποτέλεσμα είναι άγνωστο, όχι «δεν βρέθηκε». "
            "Οι έρευνες απαιτούν σύνδεση στο διαδίκτυο.")


# Standard item for a source that failed; see provider_status for the
# categories.
def _unknown(label: str, provider: str = "", status: str = "failed",
             exc: Exception | None = None,
             http_status: int | None = None, body: str = "") -> dict:
    if exc is not None:
        status = provider_status.classify_exception(exc)
    elif http_status is not None:
        status = provider_status.classify_http_status(http_status, body)
    item = {"label": label, "value": "Άγνωστο — η πηγή δεν απάντησε",
            "status": "unknown", "provider_status": status}
    if provider:
        item["provider"] = provider
    if http_status:
        item["http_status"] = http_status
    return item


def _tag(items: list[dict], provider: str, status: str) -> list[dict]:
    for item in items:
        item.setdefault("provider", provider)
        item.setdefault("provider_status", status)
    return items

def provider_error_status(exc: Exception) -> str:
    return provider_status.classify_exception(exc)


# ------------------------------------------------------------------- domain
TAKEOVER_SERVICES = (
    ("github.io", "GitHub Pages"), ("herokuapp.com", "Heroku"),
    ("s3.amazonaws.com", "Amazon S3"), ("azurewebsites.net", "Azure"),
    ("cloudfront.net", "CloudFront"), ("bitbucket.io", "Bitbucket"),
    ("ghost.io", "Ghost"), ("surge.sh", "Surge"), ("netlify.app", "Netlify"),
    ("vercel.app", "Vercel"), ("firebaseapp.com", "Firebase"),
    ("wpengine.com", "WP Engine"), ("pantheonsite.io", "Pantheon"),
    ("zendesk.com", "Zendesk"), ("readthedocs.io", "Read the Docs"),
    ("fastly.net", "Fastly"), ("shopify.com", "Shopify"),
)


# Flags CNAMEs that point to services where an abandoned name could be taken
# over. A hint only.
def takeover_hints(cname_values: list[str], a_values: list[str]) -> list[dict]:
    items = []
    for cname in cname_values or []:
        host = cname.lower().rstrip(".")
        for suffix, service in TAKEOVER_SERVICES:
            if host == suffix or host.endswith("." + suffix):
                items.append({
                    "label": "Ένδειξη κινδύνου subdomain takeover",
                    "value": f"CNAME προς {host} ({service}) — αν η υπηρεσία "
                             "δεν διεκδικείται πλέον, το subdomain μπορεί να "
                             "καταληφθεί. Απαιτείται χειροκίνητη επαλήθευση, "
                             "δεν είναι απόδειξη ευπάθειας.",
                    "status": "possible",
                    "provider": "Ένδειξη subdomain takeover",
                    "provider_status": "local",
                    "check": {"kind": "local", "network_request": False,
                              "provider_answered": False,
                              "method": "cname-suffix-match"}})
    return items


# Reads the certificate in a thread, because the socket API is blocking.
async def _tls_cert(domain: str) -> dict:
    def _fetch() -> dict:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as tls:
                cert = tls.getpeercert() or {}
                return {"cert": cert, "version": tls.version(),
                        "cipher": (tls.cipher() or ("",))[0]}
    return await asyncio.wait_for(asyncio.to_thread(_fetch), timeout=9)


def _cert_name(pairs) -> str:
    for rdn in pairs or []:
        for key, value in rdn:
            if key in ("commonName", "organizationName"):
                return str(value)
    return ""


def add_san_pivots(entities: list[dict], sans: list[str], domain: str,
                   limit: int = 10, source: str = "TLS SAN") -> None:
    """Host names (by default certificate names) as domain pivots: no
    wildcards, no duplicates."""
    known = {e.get("value") for e in entities if e.get("type") == "domain"}
    added = 0
    for name in sans:
        name = str(name).strip().lower().rstrip(".")
        if added >= limit:
            break
        if not name or "*" in name or name == domain.lower() or name in known:
            continue
        entities.append({"type": "domain", "value": name, "source": source})
        known.add(name)
        added += 1


async def security_txt_item(domain: str) -> dict:
    """RFC 9116 file. A page without a «Contact:» field is not one (many
    sites answer 200 with an HTML page for any path)."""
    from . import capture
    label = "security.txt"
    try:
        payload = await capture.fetch_url(
            f"https://{domain}/.well-known/security.txt")
    except Exception as exc:
        return _unknown(label, label, exc=exc)
    status = payload.get("status_code") or 0
    lines = str(payload.get("html_text") or "").splitlines()
    fields = [line.strip() for line in lines
              if line.strip().lower().startswith(("contact:", "expires:",
                                                  "policy:"))]
    if status == 200 and any(f.lower().startswith("contact:") for f in fields):
        value, provider_state = " · ".join(fields)[:300], "success"
    elif status in (200, 404, 410):
        value, provider_state = "Δεν βρέθηκε έγκυρο security.txt", "no-result"
    else:
        return _unknown(label, label, http_status=status or None)
    return {"label": label, "value": value, "provider": label,
            "provider_status": provider_state, "http_status": status}


async def domain_deep_items(domain: str, cname_values: list[str],
                            a_values: list[str],
                            caveats: list[str],
                            entities: list[dict] | None = None) -> list[dict]:
    """TLS certificate, security headers, robots/sitemap/security.txt,
    favicon fingerprint and takeover hints. Certificate names are added to ``entities`` as pivots.

    Homepage/robots fetches go through capture.fetch_url, which re-validates
    every redirect hop against SSRF policy (public addresses only).
    """
    if not modules.allowed("domain_active"):
        return []
    from . import capture
    items: list[dict] = []
    # TLS certificate (direct socket; only after public-host validation).
    try:
        if capture.proxy_url():
            # Direct socket would bypass the egress proxy (and its DNS).
            items.append({"label": "TLS πιστοποιητικό",
                          "value": "Άγνωστο — παραλείφθηκε λόγω proxy",
                          "status": "unknown"})
        elif not await capture._host_is_public(domain):
            items.append({"label": "TLS πιστοποιητικό",
                          "value": "Άγνωστο — το host δεν επιλύεται σε δημόσια διεύθυνση",
                          "status": "unknown", "provider": "TLS πιστοποιητικό",
                          "provider_status": "skipped"})
        else:
            data = await _tls_cert(domain)
            cert = data["cert"]
            sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
            items.append({"label": "TLS — εκδότης",
                          "value": _cert_name(cert.get("issuer")) or "—"})
            items.append({"label": "TLS — ισχύς",
                          "value": f"{cert.get('notBefore', '—')} έως {cert.get('notAfter', '—')}"})
            items.append({"label": "TLS — πρωτόκολλο/cipher",
                          "value": f"{data.get('version') or '—'} · {data.get('cipher') or '—'}"})
            if sans:
                items.append({"label": "TLS — SAN ονόματα",
                              "value": ", ".join(sans[:20])})
                if entities is not None:
                    add_san_pivots(entities, sans, domain)
            _tag(items, "TLS πιστοποιητικό", "success")
    except Exception as exc:
        items.append(_unknown("TLS πιστοποιητικό", "TLS πιστοποιητικό",
                              exc=exc))
        caveats.append(_failed("TLS (σύνδεση 443)"))
    # Security headers + technology hints from the homepage (SSRF-guarded).
    try:
        payload = await capture.fetch_url(f"https://{domain}/")
        headers = {k.lower(): v for k, v in (payload.get("headers") or {}).items()}
        checks = [
            ("strict-transport-security", "HSTS"),
            ("content-security-policy", "Content-Security-Policy"),
            ("x-frame-options", "X-Frame-Options"),
            ("x-content-type-options", "X-Content-Type-Options"),
            ("referrer-policy", "Referrer-Policy"),
            ("permissions-policy", "Permissions-Policy"),
        ]
        present = [label for key, label in checks if headers.get(key)]
        missing = [label for key, label in checks if not headers.get(key)]
        items.append({"label": "Αρχική σελίδα (ασφαλής λήψη)",
                      "value": f"HTTP {payload.get('status_code')} · "
                               f"{payload.get('final_url', '')}"
                               + (f" · τίτλος: {payload['title'][:80]}"
                                  if payload.get("title") else "")})
        items.append({"label": "Security headers παρόντα",
                      "value": ", ".join(present) or "Κανένα από τα βασικά"})
        items.append({"label": "Security headers που λείπουν",
                      "value": ", ".join(missing) or "Κανένα"})
        tech = []
        for key in ("server", "x-powered-by", "x-generator", "via"):
            if headers.get(key):
                tech.append(f"{key}: {headers[key][:80]}")
        if tech:
            items.append({"label": "Ενδείξεις τεχνολογίας (headers)",
                          "value": "; ".join(tech)})
        html_text = payload.get("html_text") or ""
        if hints := web_fingerprint.technology_hints(html_text):
            items.append({"label": "Ενδείξεις τεχνολογίας (HTML)",
                          "value": "; ".join(hints)})
        if trackers := web_fingerprint.tracker_ids(html_text):
            items.append({"label": "Αναγνωριστικά analytics/tag manager",
                          "value": ", ".join(trackers)})
        for item in items:
            if item["label"].startswith(("Αρχική σελίδα", "Security headers",
                                         "Ενδείξεις τεχνολογίας")):
                item.setdefault("provider", "Αρχική σελίδα/headers")
                item.setdefault("provider_status", "success")
                if payload.get("status_code"):
                    item.setdefault("http_status", payload["status_code"])
    except Exception as exc:
        items.append(_unknown("Αρχική σελίδα / security headers",
                              "Αρχική σελίδα/headers", exc=exc))
        caveats.append(_failed("Αρχική σελίδα domain (HTTPS)"))
    # robots.txt / sitemap presence.
    for path, label in (("/robots.txt", "robots.txt"),
                        ("/sitemap.xml", "sitemap.xml")):
        try:
            payload = await capture.fetch_url(f"https://{domain}{path}")
            status = payload.get("status_code") or 0
            if status == 200:
                excerpt = " ".join((payload.get("text") or "").split())[:160]
                items.append({"label": label,
                              "value": "Υπάρχει (HTTP 200)"
                                       + (f" · {excerpt}" if excerpt else ""),
                              "provider": "robots.txt/sitemap.xml",
                              "provider_status": "success",
                              "http_status": status})
            else:
                items.append({"label": label,
                              "value": f"Δεν βρέθηκε (HTTP {status})",
                              "provider": "robots.txt/sitemap.xml",
                              "provider_status": ("no-result" if status == 404
                                                  else "failed"),
                              "http_status": status or None})
        except Exception as exc:
            items.append(_unknown(label, "robots.txt/sitemap.xml", exc=exc))
    items.append(await security_txt_item(domain))
    items.append(await favicon.favicon_item(domain))
    items += takeover_hints(cname_values, a_values)
    return items


# ----------------------------------------------------------------------- IP
_tor_cache: dict = {"at": 0.0, "ips": set()}


# Extra IP information: proxy/hosting flags and Tor exit status.
async def ip_deep_items(ip: str, caveats: list[str]) -> list[dict]:
    items: list[dict] = []
    geo_ok = modules.allowed("ip_geo")
    tor_ok = modules.allowed("tor_flags")
    if not geo_ok and not tor_ok:
        return []
    async with httpx.AsyncClient(timeout=TIMEOUT, headers=UA,
                                 **http_client_kwargs()) as client:
        # ip-api flags: proxy / hosting / mobile (free, http endpoint).
        try:
            if not geo_ok:
                raise _SkipModule
            r = await client.get(
                f"http://ip-api.com/json/{quote(ip)}",
                params={"fields": "status,country,isp,org,as,proxy,hosting,mobile"})
            r.raise_for_status()
            data = r.json()
            if data.get("status") == "success":
                flags = []
                if data.get("proxy"):
                    flags.append("proxy/VPN (ένδειξη)")
                if data.get("hosting"):
                    flags.append("hosting/datacenter (ένδειξη)")
                if data.get("mobile"):
                    flags.append("κινητή σύνδεση (ένδειξη)")
                items.append({"label": "Ενδείξεις δικτύου (ip-api)",
                              "value": ", ".join(flags) or
                              "Καμία ένδειξη proxy/hosting/mobile",
                              "provider": "ip-api",
                              "provider_status": "success"})
                if data.get("as"):
                    items.append({"label": "ASN/οργανισμός (ip-api)",
                                  "value": str(data["as"]), "provider": "ip-api",
                                  "provider_status": "success"})
            else:
                items.append(_unknown("Ενδείξεις δικτύου (ip-api)", "ip-api",
                                      status="no-result"))
        except _SkipModule:
            pass
        except Exception as exc:
            items.append(_unknown("Ενδείξεις δικτύου (ip-api)", "ip-api",
                                  exc=exc))
            caveats.append(_failed("ip-api"))
        # Tor exit-node list (cached 1h in-process).
        try:
            if not tor_ok:
                raise _SkipModule
            if time.time() - _tor_cache["at"] > 3600 or not _tor_cache["ips"]:
                r = await client.get("https://check.torproject.org/torbulkexitlist")
                r.raise_for_status()
                if len(r.content) > 4 * 1024 * 1024:
                    raise ValueError("oversized")
                _tor_cache["ips"] = {line.strip() for line in r.text.splitlines()
                                     if line.strip()}
                _tor_cache["at"] = time.time()
            is_exit = ip in _tor_cache["ips"]
            items.append({"label": "Tor exit node",
                          "value": "Ναι — βρίσκεται στη δημόσια λίστα Tor exit nodes"
                                   if is_exit else
                                   "Όχι στη δημόσια λίστα Tor exit nodes",
                          "status": "possible" if is_exit else "not-found",
                          "provider": "Tor exit list",
                          "provider_status": "success" if is_exit else "no-result"})
        except _SkipModule:
            pass
        except Exception as exc:
            items.append(_unknown("Tor exit node", "Tor exit list", exc=exc))
            caveats.append(_failed("Tor exit list"))
    return items


# -------------------------------------------------------------------- email
MX_PROVIDERS = (
    ("google.com", "Google Workspace"), ("googlemail.com", "Google Workspace"),
    ("outlook.com", "Microsoft 365"), ("protection.outlook.com", "Microsoft 365"),
    ("yahoodns.net", "Yahoo"), ("icloud.com", "Apple iCloud"),
    ("protonmail.ch", "Proton Mail"), ("zoho.com", "Zoho Mail"),
    ("mimecast.com", "Mimecast"), ("pphosted.com", "Proofpoint"),
    ("mailgun.org", "Mailgun"), ("sendgrid.net", "SendGrid"),
    ("amazonses.com", "Amazon SES"), ("ovh.net", "OVH"),
    ("hostinger.com", "Hostinger"), ("ionos.", "IONOS"),
    ("yandex.net", "Yandex"), ("mail.ru", "Mail.ru"),
)
ROLE_LOCALS = {"admin", "info", "support", "sales", "contact", "office",
               "help", "noreply", "no-reply", "webmaster", "postmaster",
               "abuse", "security", "billing", "hr", "jobs", "press"}


def mx_provider(mx_records: list[str]) -> str:
    joined = " ".join(mx_records or []).lower()
    for needle, name in MX_PROVIDERS:
        if needle in joined:
            return name
    return ""


async def domain_age_items(domain: str, caveats: list[str]) -> list[dict]:
    if not modules.allowed("domain_age"):
        return []
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT, headers=UA,
                                     **http_client_kwargs()) as client:
            from . import capture
            r = await capture.safe_get(
                client, f"https://rdap.org/domain/{quote(domain)}",
                proxy_resolves=bool(proxy_from_env()))
            r.raise_for_status()
            data = r.json()
        events = {e.get("eventAction"): e.get("eventDate", "")
                  for e in data.get("events", [])}
        registered = (events.get("registration") or "")[:10]
        if not registered:
            return [{"label": "Ηλικία domain (RDAP)",
                     "value": "Άγνωστο — δεν δηλώνεται ημερομηνία καταχώρησης",
                     "status": "unknown", "provider": "RDAP (ηλικία domain)", "provider_status": "no-result"}]
        days = (datetime.now(timezone.utc).date()
                - datetime.strptime(registered, "%Y-%m-%d").date()).days
        years = days / 365.25
        return [{"label": "Καταχώρηση domain (RDAP)",
                 "value": f"{registered} · ηλικία ~{years:.1f} έτη ({days} ημέρες)",
                 "provider": "RDAP (ηλικία domain)", "provider_status": "success"}]
    except Exception as exc:
        status = provider_error_status(exc)
        if status != "no-result":
            caveats.append(_failed("RDAP (ηλικία domain)"))
        item = _unknown("Ηλικία domain (RDAP)", "RDAP (ηλικία domain)")
        item["provider_status"] = status
        if status == "no-result":
            item["value"] = "Δεν βρέθηκε καταχώρηση RDAP για το domain."
        return [item]


# ----------------------------------------------------------------- username
async def username_metadata_items(username: str,
                                  caveats: list[str]) -> list[dict]:
    """Public JSON metadata: GitLab, Keybase, Hacker News. Reddit manual-only."""
    if not modules.allowed("profile_apis"):
        return []
    items: list[dict] = []
    u = quote(username)
    async with httpx.AsyncClient(timeout=httpx.Timeout(8.0, connect=5.0),
                                 headers=UA, **http_client_kwargs()) as client:
        # GitLab public user search.
        try:
            r = await client.get("https://gitlab.com/api/v4/users",
                                 params={"username": username})
            if r.status_code == 200 and r.json():
                user = r.json()[0]
                bits = [user.get("name"), user.get("public_email"),
                        f"από {(user.get('created_at') or '')[:10]}"
                        if user.get("created_at") else ""]
                items.append({"label": "GitLab — δημόσια στοιχεία",
                              "value": " · ".join(b for b in bits if b) or "—",
                              "url": user.get("web_url", ""),
                              "status": "found", "provider": "GitLab API",
                              "provider_status": "success"})
            elif r.status_code == 200:
                items.append({"label": "GitLab — δημόσια στοιχεία",
                              "value": "Δεν βρέθηκε", "status": "not-found",
                              "provider": "GitLab API",
                              "provider_status": "no-result"})
            else:
                items.append(_unknown("GitLab — δημόσια στοιχεία",
                                      "GitLab API", http_status=r.status_code,
                                      body=(r.text or "")[:2000]))
                caveats.append(_failed("GitLab API"))
        except Exception as exc:
            items.append(_unknown("GitLab — δημόσια στοιχεία", "GitLab API",
                                  exc=exc))
            caveats.append(_failed("GitLab API"))
        # Keybase lookup.
        try:
            r = await client.get(
                "https://keybase.io/_/api/1.0/user/lookup.json",
                params={"usernames": username})
            if r.status_code != 200:
                items.append(_unknown("Keybase — δημόσια στοιχεία",
                                      "Keybase API", http_status=r.status_code,
                                      body=(r.text or "")[:2000]))
                caveats.append(_failed("Keybase API"))
            else:
                them = ((r.json() or {}).get("them") or [None])[0]
                if them:
                    profile = them.get("profile") or {}
                    proofs = [p.get("proof_type") for p in
                              ((them.get("proofs_summary") or {}).get("all") or [])]
                    bits = [profile.get("full_name"), profile.get("location"),
                            ("αποδείξεις: " + ", ".join(proofs[:6])) if proofs else ""]
                    items.append({"label": "Keybase — δημόσια στοιχεία",
                                  "value": " · ".join(b for b in bits if b) or "—",
                                  "url": f"https://keybase.io/{u}",
                                  "status": "found", "provider": "Keybase API",
                                  "provider_status": "success"})
                else:
                    items.append({"label": "Keybase — δημόσια στοιχεία",
                                  "value": "Δεν βρέθηκε", "status": "not-found",
                                  "provider": "Keybase API",
                                  "provider_status": "no-result"})
        except Exception as exc:
            items.append(_unknown("Keybase — δημόσια στοιχεία", "Keybase API",
                                  exc=exc))
            caveats.append(_failed("Keybase API"))
        # Hacker News (official Firebase API). Profile HTML returns
        # HTTP 200 "No such user." for missing users, so never use it
        # as proof: JSON null = not found, exact case-sensitive id =
        # found, anything else = unknown.
        try:
            r = await client.get(
                f"https://hacker-news.firebaseio.com/v0/user/{u}.json")
            if r.status_code != 200:
                items.append(_unknown(
                    "Hacker News — δημόσια στοιχεία", "Hacker News API",
                    http_status=r.status_code, body=(r.text or "")[:2000]))
            else:
                try:
                    data = r.json()
                except Exception:
                    data = object()
                if data is None:
                    items.append({"label": "Hacker News — δημόσια στοιχεία",
                                  "value": "Δεν βρέθηκε δημόσιος χρήστης",
                                  "status": "not-found",
                                  "provider": "Hacker News API",
                                  "provider_status": "no-result"})
                elif isinstance(data, dict) and data.get("id") == username:
                    created = datetime.fromtimestamp(
                        data.get("created", 0), tz=timezone.utc).strftime("%Y-%m-%d") \
                        if data.get("created") else ""
                    items.append({"label": "Hacker News — δημόσια στοιχεία",
                                  "value": f"karma {data.get('karma', '—')}"
                                           + (f" · από {created}" if created else ""),
                                  "url": f"https://news.ycombinator.com/user?id={u}",
                                  "status": "found",
                                  "provider": "Hacker News API",
                                  "provider_status": "success"})
                else:
                    items.append(_unknown(
                        "Hacker News — δημόσια στοιχεία", "Hacker News API"))
        except Exception as exc:
            items.append(_unknown("Hacker News — δημόσια στοιχεία",
                                  "Hacker News API", exc=exc))
            caveats.append(_failed("Hacker News API"))
    return items


# ------------------------------------------------------------------- wallet
def parse_btc_txs(txs: list, address: str) -> tuple[list[dict], list[str]]:
    items, counterparties = [], Counter()
    dates = []
    for tx in (txs or [])[:25]:
        status = tx.get("status") or {}
        if status.get("block_time"):
            dates.append(datetime.fromtimestamp(
                status["block_time"], tz=timezone.utc).strftime("%Y-%m-%d"))
        for vin in tx.get("vin") or []:
            addr = ((vin.get("prevout") or {}).get("scriptpubkey_address"))
            if addr and addr != address:
                counterparties[addr] += 1
        for vout in tx.get("vout") or []:
            addr = vout.get("scriptpubkey_address")
            if addr and addr != address:
                counterparties[addr] += 1
    if dates:
        items.append({"label": "Πρόσφατες συναλλαγές (δείγμα)",
                      "value": f"{len(txs[:25])} συναλλαγές · "
                               f"{min(dates)} έως {max(dates)}"})
    top = [addr for addr, _ in counterparties.most_common(5)]
    if top:
        items.append({"label": "Κορυφαίοι αντισυμβαλλόμενοι (δείγμα)",
                      "value": ", ".join(top)})
    return items, top


# Summarises recent transactions and returns the most frequent counterparties,
# offered as pivots.
def parse_eth_txs(data: dict, address: str) -> tuple[list[dict], list[str]]:
    items, counterparties = [], Counter()
    rows = (data or {}).get("items") or []
    dates = []
    for tx in rows[:25]:
        if tx.get("timestamp"):
            dates.append(str(tx["timestamp"])[:10])
        for side in ("from", "to"):
            addr = ((tx.get(side) or {}).get("hash") or "").lower()
            if addr and addr != address.lower():
                counterparties[addr] += 1
    if rows:
        items.append({"label": "Πρόσφατες συναλλαγές (δείγμα)",
                      "value": f"{len(rows[:25])} συναλλαγές"
                               + (f" · {min(dates)} έως {max(dates)}" if dates else "")})
    top = [addr for addr, _ in counterparties.most_common(5)]
    if top:
        items.append({"label": "Κορυφαίοι αντισυμβαλλόμενοι (δείγμα)",
                      "value": ", ".join(top)})
    return items, top


# Returns (result items, counterparty addresses) for BTC or ETH. A failure
# returns an "unknown" item and a caveat.
async def wallet_tx_items(kind: str, address: str,
                          caveats: list[str]) -> tuple[list[dict], list[str]]:
    if not modules.allowed("wallet_txs"):
        return [], []
    async with httpx.AsyncClient(timeout=TIMEOUT, headers=UA,
                                 **http_client_kwargs()) as client:
        try:
            if kind == "btc":
                r = await client.get(
                    f"https://mempool.space/api/address/{quote(address)}/txs")
                r.raise_for_status()
                if len(r.content) > 2 * 1024 * 1024:
                    raise ValueError("oversized")
                items, top = parse_btc_txs(r.json(), address)
                return (_tag(items, "mempool.space", "success") or
                        [{"label": "Πρόσφατες συναλλαγές wallet",
                          "value": "Δεν βρέθηκαν συναλλαγές στο δείγμα",
                          "status": "not-found", "provider": "mempool.space",
                          "provider_status": "no-result"}]), top
            r = await client.get(
                f"https://eth.blockscout.com/api/v2/addresses/{address}/transactions")
            r.raise_for_status()
            if len(r.content) > 2 * 1024 * 1024:
                raise ValueError("oversized")
            items, top = parse_eth_txs(r.json(), address)
            return (_tag(items, "Blockscout", "success") or
                    [{"label": "Πρόσφατες συναλλαγές wallet",
                      "value": "Δεν βρέθηκαν συναλλαγές στο δείγμα",
                      "status": "not-found", "provider": "Blockscout",
                      "provider_status": "no-result"}]), top
        except Exception as exc:
            caveats.append(_failed("Συναλλαγές wallet"))
            provider = "mempool.space" if kind == "btc" else "Blockscout"
            return [_unknown("Πρόσφατες συναλλαγές wallet", provider,
                             exc=exc)], []


# ---------------------------------------------------------------------- URL
async def url_fetch_items(url: str, caveats: list[str]) -> list[dict]:
    """SSRF-guarded live fetch: status, redirect chain, title, headers."""
    if not modules.allowed("url_fetch"):
        return [{"label": "Ζωντανή λήψη (SSRF-guarded)",
                 "value": "Παραλείφθηκε — ενεργό module εκτός προφίλ/απενεργοποιημένο",
                 "status": "unknown", "provider": "Ζωντανή λήψη URL",
                 "provider_status": "skipped", "module": "url_fetch"}]
    from . import capture
    try:
        payload = await capture.fetch_url(url)
    except Exception as e:
        caveats.append(
            "Η ζωντανή λήψη του URL δεν ολοκληρώθηκε "
            f"({type(e).__name__}) — η τρέχουσα κατάσταση είναι άγνωστη, "
            "όχι «δεν υπάρχει». Ιδιωτικές/internal διευθύνσεις απορρίπτονται "
            "για προστασία SSRF.")
        item = _unknown("Ζωντανή λήψη (SSRF-guarded)", "Ζωντανή λήψη URL",
                        exc=e)
        item["value"] = "Άγνωστο — δεν ολοκληρώθηκε ή απορρίφθηκε"
        item["module"] = "url_fetch"
        return [item]
    chain = payload.get("redirect_chain") or []
    headers = {k.lower(): v for k, v in (payload.get("headers") or {}).items()}
    items = [
        {"label": "Ζωντανή λήψη — τελικό URL", "value": payload.get("final_url", "")},
        {"label": "Ζωντανή λήψη — HTTP κατάσταση",
         "value": str(payload.get("status_code") or "—")},
    ]
    if chain:
        items.append({"label": "Αλυσίδα ανακατευθύνσεων",
                      "value": " → ".join(
                          f"{h.get('status')} {h.get('url')}" for h in chain)[:600]})
    if payload.get("title"):
        items.append({"label": "Τίτλος σελίδας", "value": payload["title"][:200]})
    key_headers = [f"{k}: {headers[k][:100]}" for k in
                   ("content-type", "server", "x-powered-by",
                    "strict-transport-security", "content-security-policy")
                   if headers.get(k)]
    if key_headers:
        items.append({"label": "Βασικά headers", "value": "; ".join(key_headers)})
    excerpt = " ".join((payload.get("text") or "").split())[:300]
    if excerpt:
        items.append({"label": "Απόσπασμα κειμένου", "value": excerpt})
    _tag(items, "Ζωντανή λήψη URL", "success")
    for item in items:
        item["module"] = "url_fetch"
        if payload.get("status_code"):
            item.setdefault("http_status", payload["status_code"])
    # Favicon hash link (Shodan-style pivot, manual).
    items.append({"label": "Favicon (χειροκίνητος έλεγχος hash)",
                  "value": "Υπολόγισε favicon hash και αναζήτησέ το σε Shodan "
                           "για συσχετισμό υποδομής",
                  "url": "https://www.shodan.io/search?query=http.favicon.hash%3A",
                  "provider": "Favicon hash (Shodan)",
                  "provider_status": "manual",
                  "check": {"kind": "manual", "network_request": False,
                            "provider_answered": False}})
    return items
