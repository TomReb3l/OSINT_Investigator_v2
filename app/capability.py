"""Research-capability meter + setup wizard (v2.17.0).

Explainable, deterministic score (0-100) of how fully the installation
is configured for research. 100% is reachable WITHOUT any paid service:
the six core free-plan API keys carry the source weight. Bonus only
(never counting against the core score): the paid providers (HIBP,
SecurityTrails) and the free phone providers (AbstractAPI —
100 requests at signup, renewal not promised; IPQualityScore — business
e-mail required), so nobody is pushed to register just for the score.
Key values are never exposed — only configured / tested / missing state.
"""
from __future__ import annotations

import os
import shutil

from . import api_usage, auth, backup as backup_mod, capture, db, modules, monitoring
from . import retention, security

# Free-tier providers first, by investigative value. Weights sum to 30.
FREE_PROVIDERS = [
    ("virustotal", 7, "Φήμη domain/IP/URL/hash από δεκάδες μηχανές.",
     "Domain/IP/URL/hash reputation from dozens of engines."),
    ("abuseipdb", 5, "Αναφορές κακόβουλης δραστηριότητας IP.",
     "Malicious-activity reports for IPs."),
    ("urlscan", 5, "Ιστορικό σαρώσεων και περιεχόμενο URL.",
     "Scan history and content for URLs."),
    ("shodan", 5, "Ανοιχτές πόρτες/υπηρεσίες και banners IP.",
     "Open ports/services and banners for IPs."),
    ("otx", 5, "Pulses/φήμη domain/IP/hash και passive DNS (AlienVault OTX).",
     "Pulses/reputation for domain/IP/hash and passive DNS (AlienVault OTX)."),
    ("pulsedive", 3, "Risk/φήμη indicator IP/domain/URL/hash (Pulsedive).",
     "Indicator risk/reputation for IP/domain/URL/hash (Pulsedive)."),
]
# Bonus providers: excluded from the 100% core score (paid + free phone).
BONUS_PROVIDERS = [
    ("abstractapi", 2, "Τηλέφωνο: εγκυρότητα/τύπος/πάροχος όπως αναφέρεται (AbstractAPI Phone Intelligence κύριο· Phone Validation παλιό με ΞΕΧΩΡΙΣΤΟ κλειδί — η δοκιμή αναγνωρίζει αυτόματα ποιο έχεις, δωρεάν bonus). Ο αριθμός αποστέλλεται στον πάροχο.",
     "Phone: validity/type/carrier as reported (AbstractAPI Phone Intelligence main; legacy Phone Validation has a SEPARATE key — the key test auto-detects which you have, free bonus). The number is sent to the provider."),
    ("ipqualityscore", 3, "Τηλέφωνο: VoIP/prepaid/fraud score/πάροχος όπως αναφέρεται (IPQualityScore, δωρεάν bonus, business email). Ο αριθμός αποστέλλεται στον πάροχο· όνομα κατόχου απορρίπτεται.",
     "Phone: VoIP/prepaid/fraud score/carrier as reported (IPQualityScore, free bonus, business e-mail). The number is sent to the provider; owner name discarded."),
    ("zerion", 2, "Crypto EVM wallet: portfolio/tokens/DeFi positions σε πολλές chains, τιμές USD, spam σήμανση (Zerion, δωρεάν bonus 2.000/ημέρα). Η διεύθυνση αποστέλλεται στη Zerion· wallet ≠ ταυτότητα.",
     "Crypto EVM wallet: portfolio/tokens/DeFi positions across chains, USD prices, spam labelling (Zerion, free bonus 2,000/day). The address is sent to Zerion; wallet ≠ identity."),
    ("alchemy", 2, "Crypto EVM wallet: token balances Ethereum/Base/Arbitrum/Optimism/Polygon με τιμές USD (Alchemy, δωρεάν bonus 30M CU/μήνα). Η διεύθυνση αποστέλλεται στην Alchemy.",
     "Crypto EVM wallet: token balances on Ethereum/Base/Arbitrum/Optimism/Polygon with USD prices (Alchemy, free bonus 30M CU/month). The address is sent to Alchemy."),
    ("etherscan", 2, "Crypto EVM wallet: πρόσφατες συναλλαγές Ethereum + επίσημο υπόλοιπο ορίου (Etherscan API V2, δωρεάν bonus 100.000/ημέρα επιλεγμένες chains). Η διεύθυνση αποστέλλεται στην Etherscan.",
     "Crypto EVM wallet: recent Ethereum transactions + official quota remaining (Etherscan API V2, free bonus 100,000/day selected chains). The address is sent to Etherscan."),
    ("hibp", 3, "Μόνο ονόματα/ημερομηνίες διαρροών email (επί πληρωμή).",
     "Email breach names/dates only (paid)."),
    ("securitytrails", 2, "Ιστορικό DNS domain (επί πληρωμή).",
     "Domain DNS history (paid)."),
]
CATEGORIES = [
    ("sources", 35, "Πηγές & API keys", "Sources & API keys"),
    ("modules", 15, "Modules ενεργά", "Modules enabled"),
    ("monitoring", 10, "Monitoring & ειδοποιήσεις", "Monitoring & alerts"),
    ("security", 15, "Ασφάλεια", "Security"),
    ("users", 5, "Χρήστες & ρόλοι", "Users & roles"),
    ("evidence", 10, "Αποδεικτικά (capture)", "Evidence (capture)"),
    ("system", 10, "Σύστημα", "System"),
]


# The "capability meter" shows how well the installation is configured; each
# item has a weight and a score.
def _item(iid, category, weight, earned, title_el, title_en,
          detail_el="", detail_en="", action=None, provider=None,
          bonus=False):
    earned = max(0.0, min(float(weight), float(earned)))
    return {
        "id": iid, "category": category, "weight": weight,
        "earned": round(earned, 2),
        "done": earned >= weight - 1e-9,
        "partial": 0 < earned < weight - 1e-9,
        "title_el": title_el, "title_en": title_en,
        "detail_el": detail_el, "detail_en": detail_en,
        "action": action, "provider": provider, "bonus": bonus,
    }


# ------------------------------------------------------------- key tests
def key_tests() -> dict:
    raw = modules.get_setting("capability_key_tests", {}) or {}
    return raw if isinstance(raw, dict) else {}


def record_key_test(provider: str, ok: bool, status: str = "",
                    username: str = "") -> None:
    tests = key_tests()
    key = f"personal:{username}:{provider}" if username else provider
    tests[key] = {"ok": bool(ok), "status": status, "at": db.utcnow()}
    modules.set_setting("capability_key_tests", tests, "system")


def key_test_for(provider: str, username: str = "") -> dict:
    tests = key_tests()
    key = f"personal:{username}:{provider}" if username else provider
    return tests.get(key) or {}


def key_status_overview(username: str = "",
                        include_personal_users: bool = False) -> dict:
    """Clear admin table of every keyed provider (v2.28.0).

    Only masked …last4 state leaves the server. Categories are plain:
    free core keys count toward 100%, free bonus keys sit outside the
    score, and paid keys are optional only.
    """
    free_ids = {p for p, *_ in FREE_PROVIDERS}
    providers = []
    for st in modules.all_key_status(username):
        provider = st["provider"]
        tier = st.get("tier", "free_limits")
        category = ("paid" if tier == "paid" else
                    "free" if provider in free_ids else "bonus")
        test = key_test_for(provider, username if st.get("effective_source") == "personal" else "")
        if not st["configured"]:
            state = "missing"
        elif test.get("ok"):
            state = "tested"
        else:
            # Includes never tested and last test failed/unreachable:
            # in both cases there is no successful test on record.
            state = "untested"
        providers.append({
            **st, "id": provider, "signup_url": st["url"],
            "category": category, "state": state,
            "last_test": ({"ok": bool(test.get("ok")),
                           "status": str(test.get("status", "")),
                           "at": str(test.get("at", ""))}
                          if test else None),
            "usage": api_usage.status(
                provider, owner=username if st.get("effective_source") == "personal" else ""),
            "central_usage": api_usage.status(provider),
            "personal_usage": (api_usage.status(provider, owner=username)
                               if username else None),
            "personal_users": ([
                {**u, "usage": api_usage.status(provider, owner=u["username"]),
                 "last_test": (key_test_for(provider, u["username"]) or None)}
                for u in modules.personal_key_users(provider)]
                if include_personal_users else []),
        })
    order = {"free": 0, "bonus": 1, "paid": 2}
    providers.sort(key=lambda x: (order[x["category"]],
                                  list(modules.PROVIDERS).index(x["id"])))
    summary = {}
    for category in ("free", "bonus", "paid"):
        rows = [x for x in providers if x["category"] == category]
        summary[category] = {
            "configured": sum(x["configured"] for x in rows),
            "tested": sum(x["state"] == "tested" for x in rows),
            "untested": sum(x["state"] == "untested" for x in rows),
            "missing": sum(x["state"] == "missing" for x in rows),
            "total": len(rows),
        }
    summary["all"] = {
        key: sum(summary[c][key] for c in ("free", "bonus", "paid"))
        for key in ("configured", "tested", "untested", "missing", "total")
    }
    return {"providers": providers, "summary": summary}


def _key_item(provider, weight, gain_el, gain_en, bonus=False):
    status = modules.key_status(provider)
    meta = modules.PROVIDERS[provider]
    test = key_tests().get(provider) or {}
    if not status["configured"]:
        earned, state_el, state_en = 0, "λείπει", "missing"
    elif test.get("ok"):
        earned, state_el, state_en = weight, "ρυθμισμένο & δοκιμασμένο ✓", \
            "configured & tested ✓"
    elif test and not test.get("ok"):
        earned = weight * 0.4
        state_el, state_en = "ρυθμισμένο, δοκιμή απέτυχε", \
            "configured, test failed"
    else:
        earned = weight * 0.8
        state_el, state_en = "ρυθμισμένο, αδοκίμαστο", \
            "configured, untested"
    item = _item(
        f"key_{provider}", "sources", weight, earned,
        f"API key {meta['name']}", f"{meta['name']} API key",
        f"{state_el}. {gain_el}", f"{state_en}. {gain_en}",
        action="api_key", provider=provider, bonus=bonus)
    tier = meta.get("tier", "free_limits")
    item.update({
        "tier": tier,
        "tier_label_el": modules.TIER_LABELS[tier][0],
        "tier_label_en": modules.TIER_LABELS[tier][1],
        "limits_el": meta.get("limits_el", ""),
        "limits_en": meta.get("limits_en", ""),
        "pricing_url": meta.get("pricing_url", ""),
        "plan_checked": modules.PLAN_CHECKED,
        "paid": tier == "paid",
        "usage": api_usage.status(provider),
    })
    return item


def _capture_state() -> dict:
    playwright_ok = False
    chromium_ok = False
    try:
        import playwright  # noqa: F401
        playwright_ok = True
    except Exception:
        pass
    if playwright_ok:
        try:
            from playwright.sync_api import sync_playwright
            with sync_playwright() as pw:
                path = pw.chromium.executable_path
            chromium_ok = bool(path and os.path.exists(path))
        except Exception:
            chromium_ok = False
    system_browser = ""
    try:
        system_browser = capture.find_system_browser() or ""
    except Exception:
        system_browser = ""
    return {"playwright": playwright_ok, "chromium": chromium_ok,
            "system_browser": bool(system_browser)}


# Calculates the capability score from keys, modules and server features.
def compute(user: dict | None = None) -> dict:
    items: list[dict] = []

    # --- sources (35): free keys 30 + keyed modules enabled 5
    for provider, weight, gel, gen in FREE_PROVIDERS:
        items.append(_key_item(provider, weight, gel, gen))
    overrides = modules.module_overrides()
    keyed_mods = [m for m in modules.MODULES
                  if m.get("requires_key") in
                  {p for p, *_ in FREE_PROVIDERS}]
    keyed_on = sum(1 for m in keyed_mods
                   if modules.is_enabled(m["id"], overrides))
    items.append(_item(
        "keyed_modules_on", "sources", 5,
        5 * keyed_on / len(keyed_mods) if keyed_mods else 5,
        "Modules με API key ενεργά", "Keyed modules enabled",
        f"{keyed_on}/{len(keyed_mods)} ενεργά.",
        f"{keyed_on}/{len(keyed_mods)} enabled.",
        action="enable_modules"))
    bonus_items = [_key_item(p, w, gel, gen, bonus=True)
                   for p, w, gel, gen in BONUS_PROVIDERS]

    # --- modules (15): non-key modules enabled proportion
    plain = [m for m in modules.MODULES if not m.get("requires_key")]
    plain_on = sum(1 for m in plain
                   if modules.is_enabled(m["id"], overrides))
    items.append(_item(
        "modules_on", "modules", 15,
        15 * plain_on / len(plain) if plain else 15,
        "Modules πηγών ενεργά", "Source modules enabled",
        f"{plain_on}/{len(plain)} ενεργά. Απενεργοποιημένο module = "
        "πηγή που δεν ρωτιέται ποτέ.",
        f"{plain_on}/{len(plain)} enabled. A disabled module is a "
        "source that is never queried.",
        action="enable_modules"))

    # --- monitoring (10)
    mon = monitoring.get_settings()
    items.append(_item(
        "monitoring_on", "monitoring", 6, 6 if mon["enabled"] else 0,
        "Monitoring ενεργό", "Monitoring enabled",
        "Αυτόματος επανέλεγχος watched ερευνών με ειδοποίηση μόνο "
        "σε πραγματική αλλαγή.",
        "Automatic re-check of watched investigations, alerting only "
        "on real change.", action="enable_monitoring"))
    interval = mon["interval_hours"]
    items.append(_item(
        "monitoring_interval", "monitoring", 2,
        2 if interval <= 6 else (1 if interval <= 12 else 0),
        "Συχνός επανέλεγχος (≤6 ώρες)", "Frequent re-check (≤6h)",
        f"Τώρα κάθε {interval} ώρες.", f"Currently every {interval}h.",
        action="enable_monitoring"))
    smtp = monitoring.smtp_status()
    smtp_ok = bool(smtp.get("enabled") and smtp.get("configured"))
    items.append(_item(
        "smtp_on", "monitoring", 2, 2 if smtp_ok else 0,
        "Email ειδοποιήσεις (SMTP)", "Email alerts (SMTP)",
        "Ειδοποίηση αλλαγής και εκτός εφαρμογής (χωρίς ευρήματα).",
        "Change alerts outside the app too (no findings included).",
        action="goto_monitoring"))

    # --- security (15)
    policy = security.get_policy()
    mode = policy["totp_mode"]
    items.append(_item(
        "totp_policy", "security", 5,
        5 if mode == "all_required" else
        (3 if mode == "admin_required" else 0),
        "2FA υποχρεωτικό για όλους", "2FA required for everyone",
        {"all_required": "Υποχρεωτικό για όλους ✓",
         "admin_required": "Μόνο για admin — ανέβασέ το σε όλους.",
         "optional": "Προαιρετικό — κίνδυνος αν κλαπεί κωδικός."}[mode],
        {"all_required": "Required for everyone ✓",
         "admin_required": "Admins only — extend to everyone.",
         "optional": "Optional — risk if a password is stolen."}[mode],
        action="set_2fa_all"))
    with db.connect() as conn:
        admins = conn.execute(
            "SELECT COUNT(*) c, COALESCE(SUM(totp_enabled),0) e "
            "FROM users WHERE active=1 AND role='admin'").fetchone()
    admin_total = admins["c"] or 0
    admin_enrolled = admins["e"] or 0
    items.append(_item(
        "admin_2fa_enrolled", "security", 4,
        4 * admin_enrolled / admin_total if admin_total else 0,
        "Admin με ενεργό 2FA", "Admins with 2FA enrolled",
        f"{admin_enrolled}/{admin_total} admin έχουν ενεργοποιήσει 2FA.",
        f"{admin_enrolled}/{admin_total} admins have 2FA enrolled.",
        action="goto_security"))
    bset = backup_mod.get_settings()
    items.append(_item(
        "backup_scheduled", "security", 3,
        3 if bset["enabled"] and bset["passphrase_set"] else
        (1.5 if bset["enabled"] else 0),
        "Προγραμματισμένο κρυπτογραφημένο backup",
        "Scheduled encrypted backup",
        "Ενεργό με passphrase ✓" if bset["enabled"]
        and bset["passphrase_set"] else
        ("Ενεργό αλλά χωρίς passphrase — το .settings_secret μένει εκτός."
         if bset["enabled"] else "Ανενεργό."),
        "Enabled with passphrase ✓" if bset["enabled"]
        and bset["passphrase_set"] else
        ("Enabled without passphrase — .settings_secret stays out."
         if bset["enabled"] else "Disabled."),
        action="schedule_backup"))
    idle = policy["session_idle_minutes"]
    absolute = policy["session_absolute_hours"]
    sess = (1.5 if idle <= 480 else 0) + (1.5 if absolute <= 168 else 0)
    items.append(_item(
        "session_timeouts", "security", 3, sess,
        "Λήξη συνεδριών", "Session timeouts",
        f"Idle {idle}′ · απόλυτη {absolute}h.",
        f"Idle {idle}m · absolute {absolute}h.",
        action="goto_security"))

    # --- users (5)
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT role, COUNT(*) c FROM users WHERE active=1 "
            "GROUP BY role").fetchall()
    counts = {r["role"]: r["c"] for r in rows}
    total_users = sum(counts.values())
    items.append(_item(
        "users_multiple", "users", 2, 2 if total_users >= 2 else 0,
        "Ξεχωριστοί λογαριασμοί", "Separate accounts",
        f"{total_users} ενεργοί λογαριασμοί. Ποτέ κοινός admin.",
        f"{total_users} active accounts. Never a shared admin.",
        action="goto_users"))
    items.append(_item(
        "users_investigator", "users", 2,
        2 if counts.get("investigator") else 0,
        "Λογαριασμός ερευνητή", "Investigator account",
        "Ρόλος investigator για καθημερινή έρευνα, admin μόνο για ρυθμίσεις.",
        "Investigator role for daily work, admin only for settings.",
        action="goto_users"))
    pw = auth.password_policy()
    items.append(_item(
        "password_policy", "users", 1,
        1 if pw["min_length"] >= 12 else 0,
        "Πολιτική κωδικού ≥12", "Password policy ≥12",
        f"Ελάχιστο μήκος τώρα {pw['min_length']}.",
        f"Minimum length now {pw['min_length']}.",
        action="goto_security"))

    # --- evidence (10)
    cap = _capture_state()
    capture_mod_on = modules.is_enabled("capture", overrides)
    items.append(_item(
        "capture_module", "evidence", 3, 3 if capture_mod_on else 0,
        "Module καταγραφής web ενεργό", "Web-capture module enabled",
        "Screenshot/HTML/hash αποδεικτικό από URL.",
        "Screenshot/HTML/hash evidence from URLs.",
        action="enable_modules"))
    items.append(_item(
        "capture_engine", "evidence", 4,
        4 if cap["chromium"] else (2 if cap["playwright"] else 0),
        "Μηχανή screenshot (Chromium)", "Screenshot engine (Chromium)",
        "Chromium διαθέσιμο ✓" if cap["chromium"] else
        ("Playwright υπάρχει, Chromium λείπει — τρέξε "
         "playwright install chromium." if cap["playwright"] else
         "Playwright δεν είναι εγκατεστημένο."),
        "Chromium available ✓" if cap["chromium"] else
        ("Playwright present, Chromium missing — run "
         "playwright install chromium." if cap["playwright"] else
         "Playwright is not installed."),
        action="goto_system"))
    items.append(_item(
        "capture_browser", "evidence", 3,
        3 if cap["system_browser"] or cap["chromium"] else 0,
        "Browser για καταγραφή", "Browser for capture",
        "Browser συστήματος ή Chromium βρέθηκε ✓"
        if cap["system_browser"] or cap["chromium"] else
        "Δεν βρέθηκε browser συστήματος ούτε Chromium.",
        "System browser or Chromium found ✓"
        if cap["system_browser"] or cap["chromium"] else
        "No system browser or Chromium found.",
        action="goto_system"))

    # --- system (10)
    db_ok = False
    try:
        with db.connect() as conn:
            row = conn.execute("PRAGMA quick_check").fetchone()
        db_ok = bool(row and str(row[0]).lower() == "ok")
    except Exception:
        db_ok = False
    items.append(_item(
        "db_integrity", "system", 3, 3 if db_ok else 0,
        "Ακεραιότητα βάσης", "Database integrity",
        "quick_check OK ✓" if db_ok else "quick_check απέτυχε!",
        "quick_check OK ✓" if db_ok else "quick_check failed!",
        action="goto_system"))
    try:
        usage = shutil.disk_usage(str(db.data_dir()))
        free_pct = 100 * usage.free / usage.total if usage.total else 0
    except Exception:
        free_pct = 0
    items.append(_item(
        "disk_space", "system", 3,
        3 if free_pct >= 10 else (1.5 if free_pct >= 5 else 0),
        "Ελεύθερος χώρος δίσκου", "Free disk space",
        f"{free_pct:.0f}% ελεύθερο.", f"{free_pct:.0f}% free.",
        action="goto_system"))
    ret = retention.get_settings()
    items.append(_item(
        "retention_on", "system", 2, 2 if ret["enabled"] else 0,
        "Πολιτική διατήρησης ενεργή", "Retention policy enabled",
        "Προειδοποιήσεις πριν από διαγραφή, κάδος, legal hold.",
        "Warnings before deletion, trash, legal hold.",
        action="enable_retention"))
    try:
        backups = backup_mod.list_backups()
    except Exception:
        backups = []
    items.append(_item(
        "backup_exists", "system", 2, 2 if backups else 0,
        "Υπάρχει backup", "A backup exists",
        f"{len(backups)} backup(s) στον δίσκο.",
        f"{len(backups)} backup(s) on disk.",
        action="schedule_backup"))

    categories = []
    for cid, weight, name_el, name_en in CATEGORIES:
        cat_items = [i for i in items if i["category"] == cid]
        earned = round(sum(i["earned"] for i in cat_items), 2)
        categories.append({
            "id": cid, "weight": weight, "earned": earned,
            "percent": round(100 * earned / weight) if weight else 100,
            "name_el": name_el, "name_en": name_en,
            "items": cat_items,
        })
    score = round(sum(i["earned"] for i in items))
    bonus_earned = round(sum(i["earned"] for i in bonus_items), 2)
    next_steps = sorted(
        [i for i in items if not i["done"]],
        key=lambda i: -(i["weight"] - i["earned"]))
    return {
        "score": max(0, min(100, score)),
        "max_without_paid": 100,
        "bonus_earned": bonus_earned,
        "bonus_max": sum(w for _, w, *_ in BONUS_PROVIDERS),
        "bonus_items": bonus_items,
        "categories": categories,
        "next_steps": next_steps[:5],
        "note_el": "Το 100% επιτυγχάνεται χωρίς καμία πληρωμή και χωρίς "
                   "εγγραφή για bonus: επί πληρωμή κλειδιά (HIBP, "
                   "SecurityTrails) και δωρεάν phone validation "
                   "(AbstractAPI, IPQualityScore) και crypto bonus "
                   "(Zerion, Alchemy, Etherscan) είναι μόνο bonus και "
                   "δεν μετρούν στο βασικό σκορ.",
        "note_en": "100% is reachable without paying anything and "
                   "without registering for bonus keys: paid keys (HIBP, "
                   "SecurityTrails) and free phone validation "
                   "(AbstractAPI, IPQualityScore) and crypto bonus "
                   "(Zerion, Alchemy, Etherscan) are bonus only and do "
                   "not count toward the core score.",
    }


def summary(user: dict | None = None) -> dict:
    """Read-only summary safe for non-admins: percentages only."""
    full = compute(user)
    return {
        "score": full["score"],
        "bonus_earned": full["bonus_earned"],
        "bonus_max": full["bonus_max"],
        "categories": [
            {k: c[k] for k in ("id", "weight", "earned", "percent",
                               "name_el", "name_en")}
            for c in full["categories"]],
        "note_el": full["note_el"], "note_en": full["note_en"],
        "api_usage": api_usage.all_status(),
    }


# ------------------------------------------------------------------ wizard
def wizard_state() -> dict:
    raw = modules.get_setting("capability_wizard", {}) or {}
    if not isinstance(raw, dict):
        raw = {}
    return {"skipped": list(raw.get("skipped") or []),
            "later": list(raw.get("later") or [])}


def _save_wizard(state: dict, actor: str) -> dict:
    modules.set_setting("capability_wizard", state, actor)
    return state


def wizard_skip(step_id: str, mode: str, actor: str) -> dict:
    state = wizard_state()
    for key in ("skipped", "later"):
        if step_id in state[key]:
            state[key].remove(step_id)
    if mode in ("skip", "later"):
        state["skipped" if mode == "skip" else "later"].append(step_id)
    elif mode != "restore":
        raise ValueError("Μη έγκυρη ενέργεια wizard.")
    db.audit(actor, "capability_wizard_" + mode,
             details=f"step={step_id}")
    return _save_wizard(state, actor)


def wizard_reset(actor: str) -> dict:
    db.audit(actor, "capability_wizard_reset")
    return _save_wizard({"skipped": [], "later": []}, actor)


# Turns the missing items into ordered setup steps.
def wizard_steps(user: dict | None = None) -> dict:
    full = compute(user)
    state = wizard_state()
    steps = []
    # Free API keys first, in value order, then the rest by missing weight.
    ordered = []
    all_items = [i for c in full["categories"] for i in c["items"]]
    by_id = {i["id"]: i for i in all_items}
    for provider, *_ in FREE_PROVIDERS:
        item = by_id.get(f"key_{provider}")
        if item and not item["done"]:
            ordered.append(item)
    rest = [i for i in all_items
            if not i["done"] and i not in ordered]
    rest.sort(key=lambda i: -(i["weight"] - i["earned"]))
    ordered += rest
    # Optional FREE bonus keys last in the wizard (skippable, outside
    # score). Paid providers are never prompted (v2.16.1 principle).
    ordered += [i for i in full["bonus_items"]
                if not i["done"] and not i.get("paid")]
    for item in ordered:
        step = dict(item)
        step["step_id"] = item["id"]
        if item.get("provider"):
            meta = modules.PROVIDERS[item["provider"]]
            step["signup_url"] = meta["url"]
            step["provider_name"] = meta["name"]
            step["paid"] = meta.get("tier") == "paid"
            step["tier"] = meta.get("tier", "free_limits")
            step["tier_label_el"] = modules.TIER_LABELS[step["tier"]][0]
            step["tier_label_en"] = modules.TIER_LABELS[step["tier"]][1]
            step["limits_el"] = meta.get("limits_el", "")
            step["limits_en"] = meta.get("limits_en", "")
            step["pricing_url"] = meta.get("pricing_url", "")
            step["plan_checked"] = modules.PLAN_CHECKED
        step["skipped"] = item["id"] in state["skipped"]
        step["later"] = item["id"] in state["later"]
        steps.append(step)
    active = [s for s in steps if not s["skipped"] and not s["later"]]
    return {"score": full["score"], "steps": steps,
            "active_count": len(active),
            "skipped": state["skipped"], "later": state["later"],
            "bonus_items": full["bonus_items"],
            "api_key_overview": key_status_overview(),
            "note_el": full["note_el"], "note_en": full["note_en"]}


def wizard_action(action: str, actor: str) -> dict:
    """One-click fixes the wizard can apply safely."""
    if action == "enable_modules":
        for mod in modules.MODULES:
            if not modules.is_enabled(mod["id"]):
                modules.set_module_enabled(mod["id"], True, actor)
    elif action == "enable_monitoring":
        mon = monitoring.get_settings()
        monitoring.set_settings(True, min(mon["interval_hours"], 6),
                                mon["max_per_cycle"], actor)
    elif action == "set_2fa_all":
        policy = security.get_policy()
        security.set_policy({**policy, "totp_mode": "all_required"}, actor)
    elif action == "schedule_backup":
        backup_mod.set_settings({"enabled": True, "interval_hours": 24,
                                 "keep": 7}, actor)
    elif action == "enable_retention":
        retention.set_settings({"enabled": True}, actor)
    else:
        raise ValueError("Άγνωστη ενέργεια wizard.")
    db.audit(actor, "capability_wizard_action", details=f"action={action}")
    return {"ok": True, "action": action}
