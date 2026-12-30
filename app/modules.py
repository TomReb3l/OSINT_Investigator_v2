"""SpiderFoot-style module registry, scan profiles and API-key vault (v2.8.0).

Design:
- Every research source/family is a *module* with metadata (target types,
  category, passive/active, optional/required API key, default on/off,
  timeout, whether it belongs to the fast profile).
- Admins can disable modules and store provider API keys. Keys are
  encrypted at rest (Fernet when the ``cryptography`` package is present,
  otherwise an authenticated stdlib construction: HMAC-SHA256 keystream
  with encrypt-then-MAC and a random nonce). The encryption secret comes
  from ``SETTINGS_SECRET`` or a generated file in DATA_DIR (mode 0600).
  Plain keys are never returned to the frontend, logged, audited or put
  in reports — only a masked ``…last4`` status.
- A scan runs inside a :class:`ScanContext` (ContextVar) carrying the
  chosen profile (fast/full/passive), the enabled-module set and the
  decrypted keys (server-side only). Lookup code asks
  :func:`allowed` before touching a source; skipped modules are recorded
  with an honest reason (disabled by admin / profile / missing key) and
  surfaced as badges + in the stored ``result["scan"]`` metadata.
- Passive profile = no direct contact with the target: no URL fetch,
  no capture, no username platform probes / profile APIs. Only
  registries, DNS, archives and third-party scan data.
"""
from __future__ import annotations

import base64
import contextvars
import hashlib
import hmac
import json
import os
import secrets
from dataclasses import dataclass, field

from . import db

PROFILES = ("fast", "full", "passive")
PROFILE_EL = {"fast": "Γρήγορο", "full": "Πλήρες", "passive": "Παθητικό μόνο"}
PROFILE_EN = {"fast": "Fast", "full": "Full", "passive": "Passive only"}

# Provider -> env var fallback (back-compat with pre-v2.8 deployments).
# Plan tiers verified on official pages 2026-12-20 (see pricing_url):
# free = free key, free_limits = free plan with quotas/restrictions,
# paid = API key needs a paid plan (optional only, never prompted).
PLAN_CHECKED = "2026-12-20"
PROVIDERS = {
    "virustotal": {"name": "VirusTotal", "env": "VIRUSTOTAL_API_KEY",
                   "url": "https://www.virustotal.com/gui/my-apikey",
                   "tier": "free_limits",
                   "pricing_url": "https://docs.virustotal.com/reference/public-vs-premium-api",
                   "limits_el": "Public API δωρεάν: 500 αιτήματα/ημέρα, 4/λεπτό· μη εμπορική χρήση",
                   "limits_en": "Public API free: 500 requests/day, 4/minute; non-commercial use"},
    "abuseipdb": {"name": "AbuseIPDB", "env": "ABUSEIPDB_API_KEY",
                  "url": "https://www.abuseipdb.com/account/api",
                  "tier": "free_limits",
                  "pricing_url": "https://www.abuseipdb.com/pricing",
                  "limits_el": "Individual δωρεάν (χωρίς κάρτα): 1.000 έλεγχοι IP/ημέρα· μη εμπορική χρήση",
                  "limits_en": "Individual free (no card): 1,000 IP checks/day; non-commercial use"},
    "urlscan": {"name": "urlscan.io", "env": "URLSCAN_API_KEY",
                "url": "https://urlscan.io/user/profile/",
                "tier": "free_limits",
                "pricing_url": "https://urlscan.io/pricing/",
                "limits_el": "API Only δωρεάν με ημερήσιες ποσοστώσεις (αναζητήσεις/σαρώσεις)",
                "limits_en": "API Only free with daily quotas (searches/scans)"},
    "shodan": {"name": "Shodan", "env": "SHODAN_API_KEY",
               "url": "https://account.shodan.io/",
               "tier": "free_limits",
               "pricing_url": "https://account.shodan.io/billing",
               "limits_el": "Δωρεάν API plan με περιορισμένα credits· Membership/επί πληρωμή επεκτείνουν",
               "limits_en": "Free API plan with limited credits; Membership/paid plans expand them"},
    "otx": {"name": "AlienVault OTX", "env": "OTX_API_KEY",
            "url": "https://otx.alienvault.com/",
            "tier": "free_limits",
            "pricing_url": "https://otx.alienvault.com/api",
            "limits_el": "Δωρεάν λογαριασμός+κλειδί: έως 10.000 αιτήματα/ώρα",
            "limits_en": "Free account+key: up to 10,000 requests/hour"},
    "pulsedive": {"name": "Pulsedive", "env": "PULSEDIVE_API_KEY",
                  "url": "https://pulsedive.com/about/api",
                  "tier": "free_limits",
                  "pricing_url": "https://pulsedive.com/about/api",
                  "limits_el": "Free Account: 50 αιτήματα/ημέρα, 500/μήνα· μη εμπορική χρήση",
                  "limits_en": "Free Account: 50 requests/day, 500/month; non-commercial use"},
    "abstractapi": {"name": "AbstractAPI Phone Intelligence",
                    "env": "ABSTRACTAPI_PHONE_API_KEY",
                    "url": "https://docs.abstractapi.com/api/phone-intelligence",
                    "tier": "free_limits", "checked": "2026-12-23",
                    "pricing_url": "https://www.abstractapi.com/api/phone-validation-api",
                    "limits_el": "Κύριο προϊόν Phone Intelligence (phoneintelligence.abstractapi.com/v1). Free: 100 αιτήματα στο signup χωρίς κάρτα (μηνιαία ανανέωση δεν υπόσχεται η σελίδα), 3/δευτ., 190+ χώρες. ΠΡΟΣΟΧΗ: κάθε προϊόν AbstractAPI έχει ΞΕΧΩΡΙΣΤΟ κλειδί — κλειδί Phone Validation (phonevalidation.abstractapi.com/v1) δεν δουλεύει στο Intelligence και αντίστροφα (HTTP 401). Η «Δοκιμή κλειδιού» αναγνωρίζει αυτόματα ποιο προϊόν έχεις και το αποθηκεύει· κάθε έρευνα κάνει μία μόνο κλήση στο σωστό προϊόν. Ο αριθμός αποστέλλεται στην AbstractAPI· όνομα κατόχου/email απορρίπτονται.",
                    "limits_en": "Main product Phone Intelligence (phoneintelligence.abstractapi.com/v1). Free: 100 requests at signup, no card (monthly renewal not promised), 3/sec, 190+ countries. NOTE: every AbstractAPI product has a SEPARATE key — a Phone Validation key (phonevalidation.abstractapi.com/v1) does not work on Intelligence and vice versa (HTTP 401). “Test key” auto-detects which product you have and stores it; each investigation makes one call to the right product. The number is sent to AbstractAPI; owner name/e-mails are discarded."},
    "ipqualityscore": {"name": "IPQualityScore Phone Validation",
                       "env": "IPQUALITYSCORE_API_KEY",
                       "url": "https://www.ipqualityscore.com/solutions/phone-validation",
                       "tier": "free_limits", "checked": "2026-12-22",
                       "pricing_url": "https://www.ipqualityscore.com/plans",
                       "limits_el": "Free: 1.000 lookups/μήνα, 35/ημέρα (κοινό όριο προϊόντων IPQS), απαιτείται business email· 150+ χώρες. Ο αριθμός αποστέλλεται στην IPQualityScore· όνομα κατόχου/associated emails απορρίπτονται πάντα.",
                       "limits_en": "Free: 1,000 lookups/month, 35/day (shared IPQS product allowance), business e-mail required; 150+ countries. The number is sent to IPQualityScore; owner name/associated e-mails are always discarded."},
    "zerion": {"name": "Zerion Wallet API (crypto bonus)",
               "env": "ZERION_API_KEY",
               "url": "https://developers.zerion.io/",
               "tier": "free_limits", "checked": "2026-12-24",
               "pricing_url": "https://zerion.io/api",
               "limits_el": "Developer δωρεάν: 2.000 αιτήματα/ημέρα, 3/δευτ. (DeFi positions/PnL/chart έως 25% της ποσόστωσης). Portfolio/tokens/positions EVM wallet σε πολλές chains με τιμές USD. Η διεύθυνση wallet αποστέλλεται στη Zerion· wallet ≠ ταυτότητα. Σιωπή χωρίς key.",
               "limits_en": "Developer free: 2,000 requests/day, 3/sec (DeFi positions/PnL/chart up to 25% of quota). EVM wallet portfolio/tokens/positions across chains with USD prices. The wallet address is sent to Zerion; wallet ≠ identity. Silent without a key."},
    "alchemy": {"name": "Alchemy Token API (crypto bonus)",
                "env": "ALCHEMY_API_KEY",
                "url": "https://dashboard.alchemy.com/",
                "tier": "free_limits", "checked": "2026-12-24",
                "pricing_url": "https://www.alchemy.com/pricing",
                "limits_el": "Free: 30M Compute Units/μήνα, 15 αιτήματα/δευτ. Token balances EVM σε Ethereum/Base/Arbitrum/Optimism/Polygon με metadata και τιμές USD. Η διεύθυνση wallet αποστέλλεται στην Alchemy· wallet ≠ ταυτότητα. Σιωπή χωρίς key.",
                "limits_en": "Free: 30M Compute Units/month, 15 requests/sec. EVM token balances on Ethereum/Base/Arbitrum/Optimism/Polygon with metadata and USD prices. The wallet address is sent to Alchemy; wallet ≠ identity. Silent without a key."},
    "etherscan": {"name": "Etherscan API V2 (crypto bonus)",
                  "env": "ETHERSCAN_API_KEY",
                  "url": "https://etherscan.io/apis",
                  "tier": "free_limits", "checked": "2026-12-24",
                  "pricing_url": "https://etherscan.io/apis",
                  "limits_el": "Free: 3 κλήσεις/δευτ., έως 100.000/ημέρα, επιλεγμένες chains μόνο (π.χ. Base/BNB θέλουν επί πληρωμή), χωρίς PRO endpoints. Ένα key για 50+ chains (API V2). Πρόσφατες συναλλαγές Ethereum· η διεύθυνση αποστέλλεται στην Etherscan· wallet ≠ ταυτότητα. Σιωπή χωρίς key.",
                  "limits_en": "Free: 3 calls/sec, up to 100,000/day, selected chains only (e.g. Base/BNB need a paid plan), no PRO endpoints. One key across 50+ chains (API V2). Recent Ethereum transactions; the address is sent to Etherscan; wallet ≠ identity. Silent without a key."},
    "hibp": {"name": "Have I Been Pwned", "env": "HIBP_API_KEY",
             "url": "https://haveibeenpwned.com/API/Key",
             "tier": "paid",
             "pricing_url": "https://haveibeenpwned.com/Subscription",
             "limits_el": "API μόνο με συνδρομή (από ~$4.39/μήνα)· η web αναζήτηση είναι δωρεάν",
             "limits_en": "API by subscription only (from ~$4.39/month); web search is free"},
    "securitytrails": {"name": "SecurityTrails",
                       "env": "SECURITYTRAILS_API_KEY",
                       "url": "https://securitytrails.com/app/account/credentials",
                       "tier": "paid",
                       "pricing_url": "https://securitytrails.com/corp/pricing",
                       "limits_el": "API μόνο επί πληρωμή (από $500/μήνα)· δεν δημοσιεύεται δωρεάν πλάνο",
                       "limits_en": "Paid API only (from $500/month); no free plan published"},
}
# AbstractAPI sells phone lookup as two products with SEPARATE keys and
# different response shapes (official docs checked 2026-12-23). Phone
# Intelligence is the current/main product; Phone Validation is the older
# one. A key for one returns HTTP 401 on the other.
ABSTRACTAPI_PRODUCTS = {
    "intelligence": {
        "name": "Phone Intelligence",
        "endpoint": "https://phoneintelligence.abstractapi.com/v1/",
        "docs_url": "https://docs.abstractapi.com/api/phone-intelligence",
    },
    "validation": {
        "name": "Phone Validation",
        "endpoint": "https://phonevalidation.abstractapi.com/v1/",
        "docs_url": "https://docs.abstractapi.com/api/phone-validation",
    },
}
ABSTRACTAPI_DEFAULT_PRODUCT = "intelligence"

TIER_LABELS = {
    "free": ("ΔΩΡΕΑΝ", "FREE"),
    "free_limits": ("Δωρεάν πλάνο με όρια", "Free plan with limits"),
    "paid": ("ΕΠΙ ΠΛΗΡΩΜΗ προαιρετικό", "PAID optional"),
}

CATEGORIES = {
    "core": {"el": "Βασικά", "en": "Core"},
    "links": {"el": "Σύνδεσμοι & dorks", "en": "Links & dorks"},
    "network": {"el": "Δίκτυο/DNS", "en": "Network/DNS"},
    "archive": {"el": "Αρχεία & σαρώσεις", "en": "Archives & scans"},
    "active": {"el": "Ενεργητικοί έλεγχοι", "en": "Active checks"},
    "social": {"el": "Social/προφίλ", "en": "Social/profiles"},
    "crypto": {"el": "Crypto", "en": "Crypto"},
    "registry": {"el": "Μητρώα", "en": "Registries"},
    "reputation": {"el": "Φήμη (με API key)", "en": "Reputation (API key)"},
    "darkweb": {"el": "🧅 Dark Web — αναφορές μόνο", "en": "🧅 Dark Web — mentions only"},
}

ALL_TYPES = ("username", "email", "domain", "ip", "phone", "url", "wallet",
             "iban", "taxid", "company", "hash", "plate", "vin", "person",
             "onion", "darkweb")


# Builds one entry of the MODULES catalogue: every external lookup the admin
# can enable or disable.
def _m(mid, name_el, name_en, desc_el, desc_en, types, category,
       mode="passive", requires_key=None, key_optional=False,
       default=True, timeout=10, fast=False, silent_without_key=False):
    return {
        "id": mid, "name_el": name_el, "name_en": name_en,
        "description_el": desc_el, "description_en": desc_en,
        "types": list(types), "category": category, "mode": mode,
        "requires_key": requires_key, "key_optional": key_optional,
        "default_enabled": default, "timeout": timeout, "fast": fast,
        "silent_without_key": silent_without_key,
    }


MODULES = [
    _m("local_analysis", "Τοπική ανάλυση", "Local analysis",
       "Επικύρωση μορφής/checksum και ανάλυση χωρίς δίκτυο.",
       "Format/checksum validation and analysis without network.",
       ALL_TYPES, "core", timeout=1, fast=True),
    _m("search_links", "Σύνδεσμοι αναζήτησης", "Search links",
       "Έτοιμοι σύνδεσμοι Google/Bing/DuckDuckGo και ελληνικών πηγών (χειροκίνητα).",
       "Ready Google/Bing/DuckDuckGo and Greek-source links (manual).",
       ALL_TYPES, "links", timeout=1, fast=True),
    _m("dork_packs", "Dork packs", "Dork packs",
       "Έτοιμα ερωτήματα Google/Bing/Yandex ανά τύπο στόχου (χειροκίνητα).",
       "Ready Google/Bing/Yandex queries per target type (manual).",
       ALL_TYPES, "links", timeout=1),
    _m("darkweb_mentions", "🧅 Dark Web — χειροκίνητοι σύνδεσμοι αναφορών",
       "🧅 Dark Web — manual mention links",
       "Ξεχωριστή ενότητα αναφορών μόνο: χειροκίνητοι σύνδεσμοι Ahmia/Intelligence X/ransomware.live (χωρίς API/scraping, όροι πηγών). Ποτέ πρόσβαση σε .onion, ποτέ κατέβασμα. Το ερώτημα φεύγει σε τρίτο μόνο με κλικ.",
       "Separate mentions-only section: manual Ahmia/Intelligence X/ransomware.live links (no API/scraping, per source terms). Never .onion access, never downloads. The query leaves to a third party only on click.",
       ("username", "email", "domain", "ip", "person", "company", "wallet",
        "url", "phone", "onion", "darkweb"),
       "darkweb", timeout=1),
    _m("hudsonrock_infostealer", "🧅 Dark Web — Hudson Rock infostealer αναφορές",
       "🧅 Dark Web — Hudson Rock infostealer mentions",
       "Μεταδεδομένα μόνο από Hudson Rock Cavalier community endpoints (δωρεάν, χωρίς key, όριο παρόχου 50/10δευτ.· τοπικό όριο 1/δευτ. + cache 30′). Ο στόχος αποστέλλεται στην Hudson Rock. Credentials/passwords/computer/IP απορρίπτονται πάντα. Παθητικό: καμία επαφή με στόχο/.onion.",
       "Metadata only from Hudson Rock Cavalier community endpoints (free, no key, provider limit 50/10s; local cap 1/s + 30-min cache). The target is sent to Hudson Rock. Credentials/passwords/computer/IP are always discarded. Passive: no contact with target/.onion.",
       ("username", "email", "domain", "darkweb"),
       "darkweb", timeout=12),
    _m("dns", "DNS εγγραφές", "DNS records",
       "A/AAAA/MX/NS/TXT/CNAME/CAA/DS/DNSKEY και SPF/DMARC.",
       "A/AAAA/MX/NS/TXT/CNAME/CAA/DS/DNSKEY and SPF/DMARC.",
       ("domain", "email"), "network", timeout=8, fast=True),
    _m("rdap", "RDAP/WHOIS", "RDAP/WHOIS",
       "Στοιχεία καταχώρησης domain από rdap.org.",
       "Domain registration data from rdap.org.",
       ("domain",), "registry", timeout=10, fast=True),
    _m("crtsh", "Certificate transparency (crt.sh)",
       "Certificate transparency (crt.sh)",
       "Υποτομείς, εκδότες και λήξεις από δημόσια πιστοποιητικά.",
       "Subdomains, issuers and expiries from public certificates.",
       ("domain",), "registry", timeout=15),
    _m("passive_dns", "Passive DNS (σύνδεσμοι)",
       "Passive DNS (links)",
       "Ιστορικό DNS μέσω δημόσιων συνδέσμων (Robtex/HackerTarget)· χωρίς επαληθευμένο δωρεάν API, link-only.",
       "DNS history via public links (Robtex/HackerTarget); no verified free API, link-only.",
       ("domain",), "network", timeout=1),
    _m("wayback", "Wayback Machine", "Wayback Machine",
       "Ιστορικές καταγραφές archive.org.",
       "Historical archive.org captures.",
       ("domain", "url"), "archive", timeout=12),
    _m("commoncrawl", "Common Crawl", "Common Crawl",
       "Σελίδες και hosts του domain στο πιο πρόσφατο δημόσιο αρχείο ιστού. Το domain αποστέλλεται στην υπηρεσία Common Crawl.",
       "Pages and hosts of the domain in the newest public web crawl. The domain is sent to Common Crawl.",
       ("domain",), "archive", timeout=20),
    _m("urlscan", "urlscan.io", "urlscan.io",
       "Δημόσιες σαρώσεις· με API key βαθύτερα αποτελέσματα.",
       "Public scans; deeper results with an API key.",
       ("domain", "url"), "reputation", requires_key="urlscan",
       key_optional=True, timeout=12),
    _m("domain_active", "TLS/headers/robots (ενεργό)",
       "TLS/headers/robots (active)",
       "Απευθείας επαφή: πιστοποιητικό TLS, headers αρχικής σελίδας, robots/sitemap, ενδείξεις takeover.",
       "Direct contact: TLS certificate, homepage headers, robots/sitemap, takeover hints.",
       ("domain",), "active", mode="active", timeout=12),
    _m("domain_age", "Ηλικία domain", "Domain age",
       "Ημερομηνία καταχώρησης/ηλικία μέσω RDAP.",
       "Registration date/age via RDAP.",
       ("domain", "email"), "registry", timeout=10),
    _m("ip_geo", "Γεωεντοπισμός IP", "IP geolocation",
       "ipwho.is / ip-api: χώρα, ISP, ASN, ενδείξεις proxy/hosting.",
       "ipwho.is / ip-api: country, ISP, ASN, proxy/hosting hints.",
       ("ip",), "network", timeout=10, fast=True),
    _m("reverse_dns", "Reverse DNS", "Reverse DNS",
       "PTR hostname της IP.", "PTR hostname of the IP.",
       ("ip",), "network", timeout=5, fast=True),
    _m("internetdb", "Shodan InternetDB", "Shodan InternetDB",
       "Δωρεάν δημόσια δεδομένα σαρώσεων Shodan (θύρες/hostnames/CVEs), χωρίς key.",
       "Free public Shodan scan data (ports/hostnames/CVEs), no key.",
       ("ip",), "reputation", timeout=10, fast=True),
    _m("ripestat", "RIPEstat ASN/BGP", "RIPEstat ASN/BGP",
       "Πρόθεμα δικτύου, ASN, επαφή abuse, RIR.",
       "Network prefix, ASN, abuse contact, RIR.",
       ("ip",), "network", timeout=10, fast=True),
    _m("tor_flags", "Tor/VPN/hosting ενδείξεις", "Tor/VPN/hosting hints",
       "Έλεγχος Tor exit list και ενδείξεις datacenter/VPN.",
       "Tor exit-list check and datacenter/VPN hints.",
       ("ip",), "network", timeout=10),
    _m("spamhaus_drop", "Spamhaus DROP", "Spamhaus DROP",
       "Έλεγχος IP σε τοπικό αντίγραφο της λίστας δικτύων υψηλού κινδύνου (ανανέωση ανά 24 ώρες). Η IP δεν αποστέλλεται σε τρίτο.",
       "IP check against a local copy of the high-risk network list (refreshed every 24 hours). The IP is not sent to any third party.",
       ("ip",), "network", timeout=30),
    _m("cloud_ranges", "Εύρη IP των AWS / Cloudflare", "AWS / Cloudflare IP ranges",
       "Δείχνει αν η IP ανήκει σε AWS ή Cloudflare, με τοπικό αντίγραφο των δημοσιευμένων ευρών. Η IP δεν αποστέλλεται σε τρίτο.",
       "Shows whether the IP belongs to AWS or Cloudflare, using a local copy of the published ranges. The IP is not sent to any third party.",
       ("ip",), "network", timeout=30),
    _m("ransomwhere", "Ransomwhere (αναφορές ransomware)", "Ransomwhere (ransomware reports)",
       "Έλεγχος διεύθυνσης Bitcoin σε τοπικό αντίγραφο αναφερμένων διευθύνσεων (CC BY 4.0, λήψη ~6 MB). Η διεύθυνση δεν αποστέλλεται σε τρίτο.",
       "Bitcoin address check against a local copy of reported addresses (CC BY 4.0, ~6 MB download). The address is not sent to any third party.",
       ("wallet",), "network", timeout=60),
    _m("lookalikes", "Παρόμοια domains", "Lookalike domains",
       "Έως 80 παραλλαγές του domain ελέγχονται μόνο με ερωτήματα DNS· οι σελίδες τους δεν ανοίγονται.",
       "Up to 80 variants of the domain are checked with DNS queries only; their sites are never opened.",
       ("domain",), "network", timeout=30),
    _m("fbi_wanted", "FBI Wanted", "FBI Wanted",
       "Έλεγχος ονόματος σε τοπικό αντίγραφο της δημόσιας λίστας του FBI (ανανέωση ανά 24 ώρες). Το όνομα δεν αποστέλλεται σε τρίτο.",
       "Name check against a local copy of the FBI's public list (refreshed every 24 hours). The name is not sent to any third party.",
       ("person",), "registry", timeout=90),
    _m("username_probes", "Έλεγχος προφίλ πλατφορμών",
       "Platform profile probes",
       "Αυτόματος έλεγχος ύπαρξης username σε πλατφόρμες (απευθείας επαφή).",
       "Automated username existence checks on platforms (direct contact).",
       ("username",), "social", mode="active", timeout=8, fast=True),
    _m("username_extended", "Εκτεταμένος έλεγχος πλατφορμών",
       "Extended platform check",
       "Αυτόματος έλεγχος username σε εκατοντάδες επιπλέον πλατφόρμες. Το username αποστέλλεται σε κάθε μία από αυτές.",
       "Automated username check on hundreds of further platforms. The username is sent to each of them.",
       ("username",), "social", mode="active", timeout=8),
    _m("profile_apis", "Δημόσια API προφίλ", "Public profile APIs",
       "GitHub/GitLab/Keybase/HN/Mastodon/Bluesky/Telegram/Chess.com/Roblox δημόσια στοιχεία.",
       "GitHub/GitLab/Keybase/HN/Mastodon/Bluesky/Telegram/Chess.com/Roblox public data.",
       ("username",), "social", mode="active", timeout=8),
    _m("gravatar", "Gravatar", "Gravatar",
       "Avatar/προφίλ και δημοσιευμένοι συνδεδεμένοι λογαριασμοί.",
       "Avatar/profile and published linked accounts.",
       ("email", "username"), "social", timeout=10, fast=True),
    _m("email_social", "Email → συνδεδεμένα social",
       "Email → linked socials",
       "GitHub δημόσια αναζήτηση email, Keybase απόδειξη domain, παραλλαγές Gmail.",
       "GitHub public email search, Keybase domain proof, Gmail variants.",
       ("email",), "social", timeout=10),
    _m("person_search", "Αναζήτηση προσώπου", "Person search",
       "Transliteration, υποψήφια usernames, αναζητήσεις πλατφορμών, Διαύγεια.",
       "Transliteration, candidate usernames, platform searches, Diavgeia.",
       ("person",), "social", timeout=10, fast=True),
    _m("wallet_chain", "On-chain στοιχεία wallet", "Wallet on-chain data",
       "Υπόλοιπο/συναλλαγές από δημόσια explorers (mempool/Blockscout).",
       "Balance/transactions from public explorers (mempool/Blockscout).",
       ("wallet",), "crypto", timeout=10, fast=True),
    _m("wallet_txs", "Συναλλαγές/αντισυμβαλλόμενοι wallet",
       "Wallet transactions/counterparties",
       "Πρόσφατες συναλλαγές και αντισυμβαλλόμενοι ως pivots.",
       "Recent transactions and counterparties as pivots.",
       ("wallet",), "crypto", timeout=10),
    _m("url_fetch", "Ζωντανή λήψη URL (ενεργό)", "Live URL fetch (active)",
       "SSRF-guarded λήψη: κατάσταση, ανακατευθύνσεις, τίτλος, headers.",
       "SSRF-guarded fetch: status, redirects, title, headers.",
       ("url",), "active", mode="active", timeout=12),
    _m("capture", "Καταγραφή web αποδεικτικού", "Web evidence capture",
       "HTML/screenshot με SHA-256 (απευθείας επαφή με τη σελίδα).",
       "HTML/screenshot with SHA-256 (direct page contact).",
       ("url",), "active", mode="active", timeout=30),
    _m("vies", "VIES (ΑΦΜ/VAT)", "VIES (tax ID/VAT)",
       "Ζωντανός έλεγχος εγκυρότητας ΦΠΑ στην ΕΕ.",
       "Live EU VAT validity check.",
       ("taxid",), "registry", timeout=20, fast=True),
    _m("diavgeia", "Διαύγεια", "Diavgeia",
       "Ζωντανή αναζήτηση στη Διαύγεια.",
       "Live Diavgeia search.",
       ("taxid", "company", "person"), "registry", timeout=10, fast=True),
    _m("gleif", "GLEIF (μητρώο LEI)", "GLEIF (LEI register)",
       "Νομικές οντότητες με LEI (δωρεάν API, χωρίς key). Η επωνυμία αποστέλλεται στο GLEIF.",
       "Legal entities with an LEI (free API, no key). The company name is sent to GLEIF.",
       ("company",), "registry", timeout=10),
    _m("ofac", "Λίστα κυρώσεων OFAC SDN", "OFAC SDN sanctions list",
       "Έλεγχος ονόματος/διεύθυνσης wallet σε τοπικό αντίγραφο της λίστας (λήψη ~30 MB, ανανέωση ανά 24 ώρες). Ο στόχος δεν αποστέλλεται σε τρίτο.",
       "Name/wallet address check against a local copy of the list (~30 MB download, refreshed every 24 hours). The target is not sent to any third party.",
       ("company", "person", "wallet"), "registry", timeout=90),
    _m("eu_sanctions", "Λίστα κυρώσεων ΕΕ", "EU sanctions list",
       "Έλεγχος ονόματος σε τοπικό αντίγραφο της ενοποιημένης λίστας της ΕΕ (λήψη ~30 MB, ανανέωση ανά 24 ώρες). Ο στόχος δεν αποστέλλεται σε τρίτο.",
       "Name check against a local copy of the EU consolidated list (~30 MB download, refreshed every 24 hours). The target is not sent to any third party.",
       ("company", "person"), "registry", timeout=90),
    _m("un_sanctions", "Λίστα κυρώσεων ΟΗΕ", "UN sanctions list",
       "Έλεγχος ονόματος σε τοπικό αντίγραφο της ενοποιημένης λίστας του Συμβουλίου Ασφαλείας (λήψη ~2 MB, ανανέωση ανά 24 ώρες). Ο στόχος δεν αποστέλλεται σε τρίτο.",
       "Name check against a local copy of the Security Council consolidated list (~2 MB download, refreshed every 24 hours). The target is not sent to any third party.",
       ("company", "person"), "registry", timeout=90),
    _m("uk_sanctions", "Λίστα κυρώσεων Ην. Βασιλείου", "UK sanctions list",
       "Έλεγχος ονόματος σε τοπικό αντίγραφο της UK Sanctions List (λήψη ~50 MB, ανανέωση ανά 24 ώρες). Ο στόχος δεν αποστέλλεται σε τρίτο.",
       "Name check against a local copy of the UK Sanctions List (~50 MB download, refreshed every 24 hours). The target is not sent to any third party.",
       ("company", "person"), "registry", timeout=90),
    _m("ted", "TED (ευρωπαϊκές προμήθειες)", "TED (EU procurement)",
       "Ανακοινώσεις δημοσίων συμβάσεων της ΕΕ με την εταιρεία ως ανάδοχο. Η επωνυμία αποστέλλεται στην υπηρεσία TED.",
       "EU public contract notices naming the company as winner. The company name is sent to TED.",
       ("company",), "registry", timeout=15),
    _m("greek_registries", "Ελληνικά μητρώα (σύνδεσμοι)",
       "Greek registries (links)",
       "ΓΕΜΗ/ΑΑΔΕ/foritotita/OpenCar χειροκίνητοι έλεγχοι με δομημένη καταγραφή.",
       "GEMI/AADE/foritotita/OpenCar manual checks with structured recording.",
       ("taxid", "company", "phone", "plate"), "registry", timeout=1,
       fast=True),
    _m("plate_official", "Πινακίδα — επίσημες πηγές",
       "Plate — official sources",
       "RDW open data (NL) ζωντανά· λοιπές χώρες επίσημοι σύνδεσμοι.",
       "RDW open data (NL) live; other countries official links.",
       ("plate",), "registry", timeout=10, fast=True),
    _m("vin_decode", "Αποκωδικοποίηση VIN", "VIN decoding",
       "NHTSA vPIC δημόσιο API (χωρίς ιδιοκτήτη).",
       "NHTSA vPIC public API (no owner).",
       ("vin",), "registry", timeout=10, fast=True),
    _m("shodan_api", "Shodan API (key)", "Shodan API (key)",
       "Host/services/vulns/hostnames για IP και domain. Απαιτεί API key.",
       "Host/services/vulns/hostnames for IP and domain. Requires API key.",
       ("ip", "domain"), "reputation", requires_key="shodan", timeout=12),
    _m("virustotal", "VirusTotal (key)", "VirusTotal (key)",
       "Φήμη domain/IP/URL/hash. Απαιτεί API key.",
       "Domain/IP/URL/hash reputation. Requires API key.",
       ("domain", "ip", "url", "hash"), "reputation",
       requires_key="virustotal", timeout=12),
    _m("hibp", "Have I Been Pwned (key)", "Have I Been Pwned (key)",
       "Μόνο ονόματα/ημερομηνίες παραβιάσεων για email. ΕΠΙ ΠΛΗΡΩΜΗ προαιρετικό: API μόνο με συνδρομή.",
       "Breach names/dates only for email. PAID optional: API by subscription only.",
       ("email",), "reputation", requires_key="hibp", timeout=12,
       silent_without_key=True),
    _m("abuseipdb", "AbuseIPDB (key)", "AbuseIPDB (key)",
       "Confidence score και πλήθος αναφορών IP. Απαιτεί API key.",
       "IP confidence score and report count. Requires API key.",
       ("ip",), "reputation", requires_key="abuseipdb", timeout=12),
    _m("securitytrails", "SecurityTrails (key)",
       "SecurityTrails (key)",
       "Υποτομείς/passive DNS domain. ΕΠΙ ΠΛΗΡΩΜΗ προαιρετικό: δεν δημοσιεύεται δωρεάν πλάνο.",
       "Domain subdomains/passive DNS. PAID optional: no free plan published.",
       ("domain",), "network", requires_key="securitytrails", timeout=12,
       silent_without_key=True),
    _m("otx", "AlienVault OTX (δωρεάν key)",
       "AlienVault OTX (free key)",
       "Pulses/φήμη domain/IP/hash και passive DNS όπου υπάρχει. Δωρεάν πλάνο με όρια.",
       "Pulses/reputation for domain/IP/hash and passive DNS where available. Free plan with limits.",
       ("domain", "ip", "hash"), "reputation", requires_key="otx",
       timeout=15),
    _m("abstractapi_phone", "AbstractAPI τηλέφωνο (δωρεάν key)",
       "AbstractAPI phone (free key)",
       "Phone Intelligence (κύριο) ή Phone Validation (παλιό) — ξεχωριστά κλειδιά ανά προϊόν, αυτόματη αναγνώριση στη δοκιμή. Εγκυρότητα/τύπος/χώρα και πάροχος όπως αναφέρεται (όχι εγγύηση τρέχοντος/φορητότητας). Ο αριθμός αποστέλλεται στην AbstractAPI· σιωπή χωρίς key.",
       "Phone Intelligence (main) or Phone Validation (legacy) — separate keys per product, auto-detected on key test. Validity/type/country and carrier as reported (no current/ported guarantee). The number is sent to AbstractAPI; silent without a key.",
       ("phone",), "reputation", requires_key="abstractapi", timeout=12,
       silent_without_key=True),
    _m("ipqs_phone", "IPQualityScore τηλέφωνο (δωρεάν key)",
       "IPQualityScore phone (free key)",
       "Εγκυρότητα/τύπος/VoIP/prepaid/fraud score και πάροχος όπως αναφέρεται από την πηγή. Ο αριθμός αποστέλλεται στην IPQualityScore· όνομα κατόχου απορρίπτεται· σιωπή χωρίς key.",
       "Validity/type/VoIP/prepaid/fraud score and carrier as reported by the source. The number is sent to IPQualityScore; owner name discarded; silent without a key.",
       ("phone",), "reputation", requires_key="ipqualityscore", timeout=12,
       silent_without_key=True),
    _m("pulsedive", "Pulsedive (δωρεάν key)",
       "Pulsedive (free key)",
       "Risk/φήμη indicator για IP/domain/URL/hash. Δωρεάν πλάνο με όρια (50/ημέρα).",
       "Indicator risk/reputation for IP/domain/URL/hash. Free plan with limits (50/day).",
       ("domain", "ip", "url", "hash"), "reputation",
       requires_key="pulsedive", timeout=15),
    _m("zerion_wallet", "Zerion portfolio (δωρεάν key)",
       "Zerion portfolio (free key)",
       "EVM wallet portfolio/tokens/DeFi positions σε πολλές chains, τιμές USD, spam/trash σήμανση. Η διεύθυνση αποστέλλεται στη Zerion· σιωπή χωρίς key.",
       "EVM wallet portfolio/tokens/DeFi positions across chains, USD prices, spam/trash labelling. The address is sent to Zerion; silent without a key.",
       ("wallet",), "crypto", requires_key="zerion", timeout=15,
       silent_without_key=True),
    _m("alchemy_wallet", "Alchemy tokens (δωρεάν key)",
       "Alchemy tokens (free key)",
       "EVM token balances σε Ethereum/Base/Arbitrum/Optimism/Polygon με metadata/τιμές USD. Η διεύθυνση αποστέλλεται στην Alchemy· σιωπή χωρίς key.",
       "EVM token balances on Ethereum/Base/Arbitrum/Optimism/Polygon with metadata/USD prices. The address is sent to Alchemy; silent without a key.",
       ("wallet",), "crypto", requires_key="alchemy", timeout=15,
       silent_without_key=True),
    _m("etherscan_wallet", "Etherscan συναλλαγές (δωρεάν key)",
       "Etherscan transactions (free key)",
       "Πρόσφατες συναλλαγές Ethereum (API V2, επιλεγμένες chains στο free). Η διεύθυνση αποστέλλεται στην Etherscan· σιωπή χωρίς key.",
       "Recent Ethereum transactions (API V2, selected chains on free). The address is sent to Etherscan; silent without a key.",
       ("wallet",), "crypto", requires_key="etherscan", timeout=15,
       silent_without_key=True),
]

MODULE_BY_ID = {m["id"]: m for m in MODULES}

REASON_EL = {
    "disabled": "απενεργοποιημένη από διαχειριστή",
    "profile_passive": "παραλείφθηκε (παθητικό προφίλ)",
    "profile_fast": "παραλείφθηκε (γρήγορο προφίλ)",
    "requires_key": "απαιτείται API key (ρυθμίσεις)",
}
REASON_EN = {
    "disabled": "disabled by administrator",
    "profile_passive": "skipped (passive profile)",
    "profile_fast": "skipped (fast profile)",
    "requires_key": "API key required (settings)",
}


def normalize_profile(profile: str | None) -> str:
    p = (profile or "").strip().lower()
    aliases = {"γρήγορο": "fast", "πλήρες": "full", "παθητικό": "passive",
               "παθητικό μόνο": "passive", "quick": "fast"}
    p = aliases.get(p, p)
    return p if p in PROFILES else "full"


# ------------------------------------------------------------ settings DB
SETTINGS_SCHEMA = """
CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_by TEXT DEFAULT '',
    updated_at TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS api_keys (
    provider TEXT PRIMARY KEY,
    ciphertext TEXT NOT NULL,
    last4 TEXT DEFAULT '',
    updated_by TEXT DEFAULT '',
    updated_at TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS user_api_keys (
    username TEXT NOT NULL,
    provider TEXT NOT NULL,
    ciphertext TEXT NOT NULL,
    last4 TEXT DEFAULT '',
    product TEXT DEFAULT '',
    updated_at TEXT DEFAULT '',
    PRIMARY KEY (username, provider)
);
"""


def ensure_tables(conn=None) -> None:
    if conn is not None:
        conn.executescript(SETTINGS_SCHEMA)
        return
    with db.connect() as c:
        c.executescript(SETTINGS_SCHEMA)


# Admin settings are stored as JSON in the app_settings table.
def get_setting(key: str, default=None):
    ensure_tables()
    with db.connect() as conn:
        row = conn.execute("SELECT value FROM app_settings WHERE key=?",
                           (key,)).fetchone()
    if row is None:
        return default
    try:
        return json.loads(row["value"])
    except Exception:
        return default


def set_setting(key: str, value, actor: str) -> None:
    ensure_tables()
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO app_settings (key, value, updated_by, updated_at) "
            "VALUES (?,?,?,?) ON CONFLICT(key) DO UPDATE SET "
            "value=excluded.value, updated_by=excluded.updated_by, "
            "updated_at=excluded.updated_at",
            (key, json.dumps(value, ensure_ascii=False), actor, db.utcnow()))


def abstractapi_product(username: str | None = None) -> str:
    """Product matching the effective key: personal key wins, then
    central. Defaults to Phone Intelligence."""
    ctx = _ctx.get() if "_ctx" in globals() else None
    owner = username or (ctx.username if ctx is not None else "")
    if owner and personal_stored_key(owner, "abstractapi"):
        raw = personal_key_status(owner, "abstractapi").get("product")
        return raw if raw in ABSTRACTAPI_PRODUCTS else ABSTRACTAPI_DEFAULT_PRODUCT
    raw = get_setting("abstractapi_product", ABSTRACTAPI_DEFAULT_PRODUCT)
    return raw if raw in ABSTRACTAPI_PRODUCTS else ABSTRACTAPI_DEFAULT_PRODUCT


def set_abstractapi_product(product: str, actor: str) -> str:
    if product not in ABSTRACTAPI_PRODUCTS:
        raise ValueError("Άγνωστο προϊόν AbstractAPI (intelligence/validation).")
    set_setting("abstractapi_product", product, actor)
    db.audit(actor, "abstractapi_product_set", details=f"product={product}")
    return product


def module_overrides() -> dict:
    raw = get_setting("modules_enabled", {}) or {}
    return {k: bool(v) for k, v in raw.items() if k in MODULE_BY_ID}


def set_module_enabled(module_id: str, enabled: bool, actor: str) -> dict:
    if module_id not in MODULE_BY_ID:
        raise ValueError("Άγνωστο module.")
    overrides = module_overrides()
    overrides[module_id] = bool(enabled)
    set_setting("modules_enabled", overrides, actor)
    db.audit(actor, "module_enabled" if enabled else "module_disabled",
             details=f"module={module_id}")
    return overrides


# Admin override if there is one, otherwise the module's default.
def is_enabled(module_id: str, overrides: dict | None = None) -> bool:
    overrides = module_overrides() if overrides is None else overrides
    if module_id in overrides:
        return overrides[module_id]
    mod = MODULE_BY_ID.get(module_id)
    return bool(mod and mod["default_enabled"])


# --------------------------------------------------------- key encryption
def _secret_bytes() -> bytes:
    env = os.environ.get("SETTINGS_SECRET", "").strip()
    if env:
        return hashlib.sha256(env.encode("utf-8")).digest()
    path = db.data_dir() / ".settings_secret"
    try:
        raw = path.read_bytes().strip()
    except FileNotFoundError:
        raw = base64.b64encode(secrets.token_bytes(48))
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw)
                fh.flush()
                os.fsync(fh.fileno())
        except FileExistsError:
            raw = path.read_bytes().strip()
    if len(raw) < 32:
        raise RuntimeError("Invalid local settings encryption key; restore the original key.")
    return hashlib.sha256(raw).digest()


# API keys are encrypted at rest. Fernet when `cryptography` is installed,
# otherwise the standard-library fallback below.
def _fernet():
    try:
        from cryptography.fernet import Fernet
    except Exception:
        return None
    return Fernet(base64.urlsafe_b64encode(_secret_bytes()))


def encryption_backend() -> str:
    return "fernet" if _fernet() is not None else "stdlib-hmac"


# The prefix of the stored text records which method was used.
def encrypt_secret(plaintext: str) -> str:
    fernet = _fernet()
    if fernet is not None:
        return "fernet:" + fernet.encrypt(plaintext.encode()).decode()
    key = _secret_bytes()
    enc_key = hmac.new(key, b"osint-enc", hashlib.sha256).digest()
    mac_key = hmac.new(key, b"osint-mac", hashlib.sha256).digest()
    nonce = secrets.token_bytes(16)
    data = plaintext.encode("utf-8")
    stream = b""
    counter = 0
    while len(stream) < len(data):
        stream += hmac.new(enc_key, nonce + counter.to_bytes(4, "big"),
                           hashlib.sha256).digest()
        counter += 1
    cipher = bytes(a ^ b for a, b in zip(data, stream))
    tag = hmac.new(mac_key, nonce + cipher, hashlib.sha256).digest()
    return "v1:" + base64.b64encode(nonce + tag + cipher).decode()


def decrypt_secret(ciphertext: str) -> str | None:
    try:
        if ciphertext.startswith("fernet:"):
            fernet = _fernet()
            if fernet is None:
                return None
            return fernet.decrypt(ciphertext[7:].encode()).decode()
        if ciphertext.startswith("v1:"):
            raw = base64.b64decode(ciphertext[3:])
            nonce, tag, cipher = raw[:16], raw[16:48], raw[48:]
            key = _secret_bytes()
            mac_key = hmac.new(key, b"osint-mac", hashlib.sha256).digest()
            expected = hmac.new(mac_key, nonce + cipher,
                                hashlib.sha256).digest()
            if not hmac.compare_digest(tag, expected):
                return None
            enc_key = hmac.new(key, b"osint-enc", hashlib.sha256).digest()
            stream = b""
            counter = 0
            while len(stream) < len(cipher):
                stream += hmac.new(enc_key,
                                   nonce + counter.to_bytes(4, "big"),
                                   hashlib.sha256).digest()
                counter += 1
            return bytes(a ^ b for a, b in zip(cipher, stream)).decode()
    except Exception:
        return None
    return None


def normalize_api_key(value: str) -> str:
    """Clean a pasted key: dashboards/copy-paste often add whitespace,
    newlines or surrounding quotes. API keys never contain whitespace."""
    value = "".join((value or "").split())
    while len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"`":
        value = value[1:-1]
    return value


# Keys are stored encrypted; only the last 4 characters are ever shown.
def set_api_key(provider: str, value: str, actor: str,
                product: str | None = None) -> dict:
    if provider not in PROVIDERS:
        raise ValueError("Άγνωστος πάροχος API key.")
    value = normalize_api_key(value)
    if len(value) < 8 or len(value) > 512:
        raise ValueError("Το API key πρέπει να έχει 8–512 χαρακτήρες.")
    ensure_tables()
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO api_keys (provider, ciphertext, last4, updated_by,"
            " updated_at) VALUES (?,?,?,?,?) ON CONFLICT(provider) DO UPDATE"
            " SET ciphertext=excluded.ciphertext, last4=excluded.last4,"
            " updated_by=excluded.updated_by, updated_at=excluded.updated_at",
            (provider, encrypt_secret(value), value[-4:], actor,
             db.utcnow()))
    db.audit(actor, "api_key_set", details=f"provider={provider}")
    if provider == "abstractapi" and product:
        set_abstractapi_product(product, actor)
    ctx = _ctx.get()
    if ctx is not None and ctx.key_sources.get(provider) != "personal":
        ctx.keys[provider] = value
        ctx.key_sources[provider] = "central"
    return key_status(provider)


def delete_api_key(provider: str, actor: str) -> dict:
    if provider not in PROVIDERS:
        raise ValueError("Άγνωστος πάροχος API key.")
    ensure_tables()
    with db.connect() as conn:
        conn.execute("DELETE FROM api_keys WHERE provider=?", (provider,))
    db.audit(actor, "api_key_deleted", details=f"provider={provider}")
    ctx = _ctx.get()
    if ctx is not None and ctx.key_sources.get(provider) != "personal":
        ctx.keys[provider] = stored_key(provider)
        ctx.key_sources[provider] = "central" if ctx.keys[provider] else ""
    return key_status(provider)


def stored_key(provider: str) -> str:
    """Decrypted DB key, else env fallback, else ''. Server-side only."""
    try:
        ensure_tables()
        with db.connect() as conn:
            row = conn.execute(
                "SELECT ciphertext FROM api_keys WHERE provider=?",
                (provider,)).fetchone()
        if row is not None:
            value = decrypt_secret(row["ciphertext"])
            if value:
                return value
    except Exception:
        pass
    env_name = PROVIDERS.get(provider, {}).get("env", "")
    return os.environ.get(env_name, "").strip() if env_name else ""


def key_status(provider: str) -> dict:
    """Masked status safe for the frontend: never the key itself."""
    ensure_tables()
    with db.connect() as conn:
        row = conn.execute(
            "SELECT last4, updated_by, updated_at FROM api_keys "
            "WHERE provider=?", (provider,)).fetchone()
    if row is not None:
        return {"provider": provider, "configured": True, "source": "db",
                "masked": f"…{row['last4']}",
                "updated_by": row["updated_by"],
                "updated_at": row["updated_at"]}
    env_name = PROVIDERS[provider]["env"]
    env_value = normalize_api_key(os.environ.get(env_name, ""))
    if env_value:
        return {"provider": provider, "configured": True, "source": "env",
                "masked": f"…{env_value[-4:]}", "updated_by": "",
                "updated_at": ""}
    return {"provider": provider, "configured": False, "source": "",
            "masked": "", "updated_by": "", "updated_at": ""}


def personal_stored_key(username: str, provider: str) -> str:
    """Decrypted personal key. Server-side only; never returned by API."""
    if not username or provider not in PROVIDERS:
        return ""
    try:
        ensure_tables()
        with db.connect() as conn:
            row = conn.execute(
                "SELECT ciphertext FROM user_api_keys "
                "WHERE username=? AND provider=?",
                (username, provider)).fetchone()
        if row is not None:
            return decrypt_secret(row["ciphertext"]) or ""
    except Exception:
        pass
    return ""


def personal_key_status(username: str, provider: str,
                        include_masked: bool = True) -> dict:
    ensure_tables()
    with db.connect() as conn:
        row = conn.execute(
            "SELECT last4, product, updated_at FROM user_api_keys "
            "WHERE username=? AND provider=?",
            (username, provider)).fetchone()
    if row is None:
        return {"provider": provider, "configured": False,
                "source": "", "masked": "", "product": "",
                "updated_at": ""}
    return {"provider": provider, "configured": True,
            "source": "personal",
            "masked": f"…{row['last4']}" if include_masked else "",
            "product": row["product"] or "",
            "updated_at": row["updated_at"] or ""}


# Per-user keys, used for that user's searches.
def set_personal_api_key(username: str, provider: str, value: str,
                         product: str | None = None) -> dict:
    if provider not in PROVIDERS:
        raise ValueError("Άγνωστος πάροχος API key.")
    value = normalize_api_key(value)
    if len(value) < 8 or len(value) > 512:
        raise ValueError("Το API key πρέπει να έχει 8–512 χαρακτήρες.")
    if provider == "abstractapi" and product and \
            product not in ABSTRACTAPI_PRODUCTS:
        raise ValueError("Άγνωστο προϊόν AbstractAPI.")
    ensure_tables()
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO user_api_keys (username,provider,ciphertext,"
            "last4,product,updated_at) VALUES (?,?,?,?,?,?) "
            "ON CONFLICT(username,provider) DO UPDATE SET "
            "ciphertext=excluded.ciphertext,last4=excluded.last4,"
            "product=excluded.product,updated_at=excluded.updated_at",
            (username, provider, encrypt_secret(value), value[-4:],
             product or "", db.utcnow()))
    # Audit scope/provider only — never value or last4.
    db.audit(username, "personal_api_key_set",
             details=f"provider={provider} scope=personal")
    ctx = _ctx.get()
    if ctx is not None and ctx.username == username:
        ctx.keys[provider] = value
        ctx.key_sources[provider] = "personal"
    return personal_key_status(username, provider)


def delete_personal_api_key(username: str, provider: str) -> dict:
    if provider not in PROVIDERS:
        raise ValueError("Άγνωστος πάροχος API key.")
    ensure_tables()
    with db.connect() as conn:
        conn.execute("DELETE FROM user_api_keys WHERE username=? "
                     "AND provider=?", (username, provider))
    db.audit(username, "personal_api_key_deleted",
             details=f"provider={provider} scope=personal")
    ctx = _ctx.get()
    if ctx is not None and ctx.username == username:
        central = stored_key(provider)
        ctx.keys[provider] = central
        ctx.key_sources[provider] = "central" if central else ""
    return personal_key_status(username, provider)


def resolved_keys(username: str = "") -> tuple[dict, dict]:
    """Effective keys + source per provider: personal, then central/env."""
    keys, sources = {}, {}
    for provider in PROVIDERS:
        personal = personal_stored_key(username, provider) if username else ""
        if personal:
            keys[provider], sources[provider] = personal, "personal"
        else:
            central = stored_key(provider)
            keys[provider] = central
            sources[provider] = "central" if central else ""
    return keys, sources


def personal_key_users(provider: str) -> list[dict]:
    """Admin view: usernames/status only, no masked value."""
    ensure_tables()
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT username, updated_at FROM user_api_keys "
            "WHERE provider=? ORDER BY username", (provider,)).fetchall()
    return [{"username": r["username"], "configured": True,
             "source": "personal", "updated_at": r["updated_at"] or ""}
            for r in rows]


def all_key_status(username: str = "") -> list[dict]:
    out = []
    for provider, meta in PROVIDERS.items():
        status = key_status(provider)
        tier = meta.get("tier", "free_limits")
        status.update({"name": meta["name"], "url": meta["url"],
                       "env": meta["env"], "tier": tier,
                       "tier_label_el": TIER_LABELS[tier][0],
                       "tier_label_en": TIER_LABELS[tier][1],
                       "limits_el": meta.get("limits_el", ""),
                       "limits_en": meta.get("limits_en", ""),
                       "pricing_url": meta.get("pricing_url", ""),
                       "plan_checked": meta.get("checked", PLAN_CHECKED)})
        central = dict(status)
        personal = personal_key_status(username, provider) if username else {
            "configured": False, "masked": "", "product": "",
            "updated_at": ""}
        status.update({
            "central_configured": bool(central.get("configured")),
            "central_masked": central.get("masked", ""),
            "personal_configured": bool(personal.get("configured")),
            "personal_masked": personal.get("masked", ""),
            "effective_source": ("personal" if personal.get("configured")
                                 else "central" if central.get("configured")
                                 else ""),
        })
        if personal.get("configured"):
            status.update({"configured": True, "source": "personal",
                           "masked": personal.get("masked", ""),
                           "updated_at": personal.get("updated_at", "")})
        if provider == "abstractapi":
            product = abstractapi_product(username or None)
            status.update({
                "product": product,
                "product_name": ABSTRACTAPI_PRODUCTS[product]["name"],
                "products": [{"id": pid, "name": meta_p["name"],
                              "endpoint": meta_p["endpoint"],
                              "docs_url": meta_p["docs_url"]}
                             for pid, meta_p in ABSTRACTAPI_PRODUCTS.items()],
            })
        out.append(status)
    return out


def registry_view(lang: str = "el", username: str = "") -> dict:
    overrides = module_overrides()
    keys = {s["provider"]: s for s in all_key_status(username)}
    modules = []
    for mod in MODULES:
        entry = dict(mod)
        entry["enabled"] = is_enabled(mod["id"], overrides)
        entry["name"] = mod["name_en"] if lang == "en" else mod["name_el"]
        entry["description"] = (mod["description_en"] if lang == "en"
                                else mod["description_el"])
        if mod["requires_key"]:
            entry["key_configured"] = keys[mod["requires_key"]]["configured"]
        else:
            entry["key_configured"] = None
        modules.append(entry)
    return {
        "modules": modules,
        "profiles": [{"id": p,
                      "name": PROFILE_EN[p] if lang == "en" else PROFILE_EL[p]}
                     for p in PROFILES],
        "providers": list(keys.values()),
        "encryption": encryption_backend(),
    }


# ------------------------------------------------------------- scan context
@dataclass
class ScanContext:
    profile: str = "full"
    target_type: str = ""
    overrides: dict = field(default_factory=dict)
    keys: dict = field(default_factory=dict, repr=False)
    username: str = ""
    key_sources: dict = field(default_factory=dict)
    used: list = field(default_factory=list)
    skipped: dict = field(default_factory=dict)  # module_id -> reason code
    statuses: dict = field(default_factory=dict)  # module_id -> status

    # Why a module will not run in this scan (disabled, profile, missing key),
    # or None if it may run.
    def skip_reason(self, module_id: str) -> str | None:
        mod = MODULE_BY_ID.get(module_id)
        if mod is None:
            return None
        if self.target_type and self.target_type not in mod["types"]:
            return None  # not applicable: not reported as skipped
        if not is_enabled(module_id, self.overrides):
            return "disabled"
        if self.profile == "passive" and mod["mode"] == "active":
            return "profile_passive"
        if self.profile == "fast" and not mod["fast"]:
            return "profile_fast"
        if mod["requires_key"] and not mod["key_optional"] \
                and not self.keys.get(mod["requires_key"]):
            return "requires_key"
        return None

    # Every external call is gated by this; it also records what was used and
    # what was skipped, for the report.
    def allowed(self, module_id: str) -> bool:
        mod = MODULE_BY_ID.get(module_id)
        if mod is not None and self.target_type \
                and self.target_type not in mod["types"]:
            return False  # not applicable to this target type
        reason = self.skip_reason(module_id)
        if reason:
            mod = MODULE_BY_ID.get(module_id) or {}
            if not (reason == "requires_key"
                    and mod.get("silent_without_key")):
                self.skipped.setdefault(module_id, reason)
            return False
        if module_id in MODULE_BY_ID and module_id not in self.used:
            self.used.append(module_id)
        return True

    def key(self, provider: str) -> str:
        return self.keys.get(provider, "")

    def timeout(self, module_id: str, default: float | None = None) -> float:
        mod = MODULE_BY_ID.get(module_id) or {}
        base = float(default if default is not None
                     else mod.get("timeout", 10))
        if self.profile == "fast":
            return max(2.0, base * 0.5)
        return base

    def plan(self) -> None:
        """Pre-record skipped applicable modules for honest reporting."""
        for mod in MODULES:
            if self.target_type and self.target_type not in mod["types"]:
                continue
            reason = self.skip_reason(mod["id"])
            if reason and not (reason == "requires_key"
                               and mod.get("silent_without_key")):
                self.skipped.setdefault(mod["id"], reason)

    def summary(self, lang: str = "el") -> dict:
        reasons = REASON_EN if lang == "en" else REASON_EL
        names = {m["id"]: (m["name_en"] if lang == "en" else m["name_el"])
                 for m in MODULES}
        return {
            "profile": self.profile,
            "profile_name": (PROFILE_EN if lang == "en"
                             else PROFILE_EL)[self.profile],
            "modules_used": [{"id": mid, "name": names.get(mid, mid)}
                             for mid in self.used],
            "modules_skipped": [
                {"id": mid, "name": names.get(mid, mid), "reason": reason,
                 "reason_label": reasons.get(reason, reason)}
                for mid, reason in self.skipped.items()],
        }


_ctx: contextvars.ContextVar = contextvars.ContextVar(
    "osint_scan_context", default=None)


# The scan settings are kept in a context variable, so concurrent requests do
# not mix.
def current() -> ScanContext:
    ctx = _ctx.get()
    if ctx is None:
        keys, sources = resolved_keys()
        ctx = ScanContext(keys=keys, key_sources=sources)
        _ctx.set(ctx)
    return ctx


# Call at the start of each investigation.
def begin_scan(profile: str | None, target_type: str = "",
               username: str = "") -> ScanContext:
    keys, sources = resolved_keys(username)
    ctx = ScanContext(
        profile=normalize_profile(profile), target_type=target_type,
        overrides=module_overrides(), keys=keys, username=username or "",
        key_sources=sources)
    ctx.plan()
    _ctx.set(ctx)
    return ctx


def allowed(module_id: str) -> bool:
    return current().allowed(module_id)


def api_key(provider: str) -> str:
    return current().key(provider)


def timeout_for(module_id: str, default: float | None = None) -> float:
    return current().timeout(module_id, default)


# Greek query terms of the dork packs and their English counterparts; one
# table so results produced in English and stored Greek results shown in
# English use identical wording.
DORK_TERMS_EN = (
    ("αγγελία", "listing"), ("πωλείται", "for sale"), ("απάτη", "scam"),
    ("ποιος κάλεσε", "who called"), ("εταιρεία", "company"),
    ("ΑΦΜ", "VAT"), ("ΓΕΜΗ", "GEMI"), ("Διαύγεια", "Diavgeia"),
)
DORK_LABEL_PREFIXES = ("Google dork: ", "Bing dork: ", "Yandex dork: ",
                       "DuckDuckGo dork: ")


def english_dork_query(query: str) -> str:
    for greek, english in DORK_TERMS_EN:
        query = query.replace(greek, english)
    return query


def dork_links(target: str, type_: str, lang: str = "el") -> list[dict]:
    """Ready search-engine dorks per type (manual links only)."""
    from urllib.parse import quote
    q = f'"{target}"'
    packs = {
        "email": [f'{q} filetype:pdf', f'{q} (site:github.com OR '
                  'site:linkedin.com)', f'{q} (αγγελία OR πωλείται OR '
                  'for sale)'],
        "username": [f'{q} (site:github.com OR site:reddit.com OR '
                     'site:instagram.com)', f'inurl:{target}',
                     f'{q} profile'],
        "domain": [f'site:{target}', f'site:{target} filetype:pdf',
                   f'"{target}" (admin OR login OR dashboard)'],
        "ip": [q, f'"{target}" (abuse OR spam OR blacklist)'],
        "phone": [q, f'{q} (spam OR απάτη OR "ποιος κάλεσε")'],
        "person": [q, f'{q} (site:linkedin.com OR site:facebook.com)',
                   f'{q} (αγγελία OR εταιρεία OR company)'],
        "company": [q, f'{q} (ΑΦΜ OR ΓΕΜΗ OR VAT)', f'{q} filetype:pdf'],
        "url": [q, f'cache:{target}'],
        "wallet": [q, f'{q} (scam OR απάτη OR exchange)'],
        "hash": [q],
        "plate": [q],
        "taxid": [q, f'{q} (ΓΕΜΗ OR Διαύγεια)'],
    }
    if lang == "en":
        # English result chrome must not carry Greek query terms.
        packs = {k: [english_dork_query(query) for query in queries]
                 for k, queries in packs.items()}
    links = []
    for query in packs.get(type_, [q]):
        links.append({"label": f"Google dork: {query}",
                      "url": f"https://www.google.com/search?q={quote(query)}"})
        links.append({"label": f"Bing dork: {query}",
                      "url": f"https://www.bing.com/search?q={quote(query)}"})
        links.append({"label": f"DuckDuckGo dork: {query}",
                      "url": f"https://duckduckgo.com/?q={quote(query)}"})
        links.append({"label": f"Yandex dork: {query}",
                      "url": "https://yandex.com/search/?text="
                             + quote(query)})
    return links


def darkweb_links(target: str, lang: str = "el",
                  type_: str = "") -> list[dict]:
    from . import darkweb
    return darkweb.manual_links(target, type_, lang)
