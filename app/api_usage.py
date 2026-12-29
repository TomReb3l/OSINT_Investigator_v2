"""API-key usage meter (v2.20.0) — honest remaining-quota indication.

Local counter per provider/day (UTC) for every real keyed call made by
THIS installation (success, 429 and other statuses). No key, no target
is ever stored. When the provider returns documented rate-limit
headers / quota data (AbuseIPDB X-RateLimit-*, urlscan X-Rate-Limit-*,
Shodan api-info credits on key test, SecurityTrails account usage on
key test) that is shown as the *official* remaining; otherwise the
remaining is an *estimate* from local use against the known free-plan
limit — use of the same key in other tools/installations is invisible.
Unknown/plan-dependent limits stay unknown until the admin sets one.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from . import db

# provider -> list of (limit, period) known free-plan windows.
# period: day | month | hour | total (no reset promised)
DEFAULT_LIMITS = {
    "virustotal": [(500, "day")],
    "abuseipdb": [(1000, "day")],
    "urlscan": [],          # quotas per action; official headers only
    "shodan": [],           # credits depend on plan; official api-info
    "otx": [(10000, "hour")],
    "pulsedive": [(50, "day"), (500, "month")],
    "abstractapi": [(100, "total")],
    "ipqualityscore": [(35, "day"), (1000, "month")],
    "zerion": [(2000, "day")],
    "alchemy": [],          # CU-based (30M/month); calls cannot estimate CU
    "etherscan": [(100000, "day")],  # + official getapilimit snapshot
    "hibp": [],             # paid, plan-dependent
    "securitytrails": [],   # paid, plan-dependent
}
PERIODS = ("hour", "day", "month", "total")


def ensure_tables() -> None:
    """Usage is scoped: owner='' is central/env key, owner=username is
    that investigator's personal key. Migrates v2.20 tables in place,
    preserving existing rows as central."""
    with db.connect() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS api_usage_daily (
            provider TEXT NOT NULL, owner TEXT NOT NULL DEFAULT '',
            day TEXT NOT NULL,
            calls INTEGER NOT NULL DEFAULT 0,
            success INTEGER NOT NULL DEFAULT 0,
            rate_limited INTEGER NOT NULL DEFAULT 0,
            last_status INTEGER, last_at TEXT DEFAULT '',
            PRIMARY KEY (provider, owner, day));
        CREATE TABLE IF NOT EXISTS api_usage_official (
            provider TEXT NOT NULL, owner TEXT NOT NULL DEFAULT '',
            limit_value INTEGER, remaining INTEGER, used INTEGER,
            period TEXT DEFAULT '', reset_at TEXT DEFAULT '',
            observed_at TEXT DEFAULT '', source TEXT DEFAULT '',
            PRIMARY KEY (provider, owner));
        """)
        for table, cols in (
                ("api_usage_daily",
                 "provider,day,calls,success,rate_limited,last_status,last_at"),
                ("api_usage_official",
                 "provider,limit_value,remaining,used,period,reset_at,"
                 "observed_at,source")):
            names = [r[1] for r in conn.execute(
                f"PRAGMA table_info({table})").fetchall()]
            if "owner" not in names:
                conn.execute(f"ALTER TABLE {table} RENAME TO {table}_old")
                ensure_tables_inner(conn)
                conn.execute(
                    f"INSERT OR IGNORE INTO {table} ({cols}) "
                    f"SELECT {cols} FROM {table}_old")
                conn.execute(f"DROP TABLE {table}_old")


# Counts API calls per provider and day, so free quotas are not exceeded
# unnoticed.
def ensure_tables_inner(conn) -> None:
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS api_usage_daily (
        provider TEXT NOT NULL, owner TEXT NOT NULL DEFAULT '',
        day TEXT NOT NULL, calls INTEGER NOT NULL DEFAULT 0,
        success INTEGER NOT NULL DEFAULT 0,
        rate_limited INTEGER NOT NULL DEFAULT 0,
        last_status INTEGER, last_at TEXT DEFAULT '',
        PRIMARY KEY (provider, owner, day));
    CREATE TABLE IF NOT EXISTS api_usage_official (
        provider TEXT NOT NULL, owner TEXT NOT NULL DEFAULT '',
        limit_value INTEGER, remaining INTEGER, used INTEGER,
        period TEXT DEFAULT '', reset_at TEXT DEFAULT '',
        observed_at TEXT DEFAULT '', source TEXT DEFAULT '',
        PRIMARY KEY (provider, owner));
    """)


def current_owner(provider: str) -> str:
    """Username when the effective key is personal, else '' central."""
    try:
        from . import modules
        ctx = modules._ctx.get()
        if ctx is not None and ctx.key_sources.get(provider) == "personal":
            return ctx.username or ""
    except Exception:
        pass
    return ""


def _now(now: datetime | None = None) -> datetime:
    return now or datetime.now(timezone.utc)


def record(provider: str, status: int | None,
           headers=None, now: datetime | None = None,
           owner: str | None = None) -> None:
    """Record one real keyed call. Never stores key/target."""
    if provider not in DEFAULT_LIMITS:
        return
    ensure_tables()
    moment = _now(now)
    owner = current_owner(provider) if owner is None else owner
    day = moment.strftime("%Y-%m-%d")
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO api_usage_daily (provider,owner,day,calls,success,"
            "rate_limited,last_status,last_at) VALUES (?,?,?,1,?,?,?,?) "
            "ON CONFLICT(provider,owner,day) DO UPDATE SET "
            "calls=calls+1, success=success+excluded.success, "
            "rate_limited=rate_limited+excluded.rate_limited, "
            "last_status=excluded.last_status, last_at=excluded.last_at",
            (provider, owner, day, 1 if status and 200 <= status < 300 else 0,
             1 if status == 429 else 0, status,
             moment.strftime("%Y-%m-%dT%H:%M:%SZ")))
    official = parse_official_headers(provider, headers)
    if official:
        set_official(provider, now=moment, owner=owner, **official)


def _int(value):
    try:
        return int(float(str(value).strip()))
    except Exception:
        return None


def parse_official_headers(provider: str, headers) -> dict | None:
    """Documented rate-limit headers -> official remaining snapshot."""
    if not headers:
        return None
    h = {str(k).lower(): v for k, v in dict(headers).items()}
    if provider == "abuseipdb":
        limit, remaining = _int(h.get("x-ratelimit-limit")), \
            _int(h.get("x-ratelimit-remaining"))
        reset = _int(h.get("x-ratelimit-reset"))
        if limit is None or remaining is None:
            return None
        return {"limit_value": limit, "remaining": remaining,
                "used": max(0, limit - remaining), "period": "day",
                "reset_at": (datetime.fromtimestamp(reset, timezone.utc)
                             .strftime("%Y-%m-%dT%H:%M:%SZ")
                             if reset else ""),
                "source": "headers"}
    if provider == "urlscan":
        limit, remaining = _int(h.get("x-rate-limit-limit")), \
            _int(h.get("x-rate-limit-remaining"))
        if limit is None or remaining is None:
            return None
        window = str(h.get("x-rate-limit-window") or "day").lower()
        period = {"minute": "hour", "hour": "hour", "day": "day"}.get(
            window, "day")
        return {"limit_value": limit, "remaining": remaining,
                "used": max(0, limit - remaining), "period": period,
                "reset_at": str(h.get("x-rate-limit-reset") or ""),
                "source": "headers"}
    return None


# Stores quota figures reported by the provider itself.
def set_official(provider: str, limit_value=None, remaining=None,
                 used=None, period="", reset_at="", source="quota",
                 now: datetime | None = None,
                 owner: str | None = None) -> None:
    if provider not in DEFAULT_LIMITS:
        return
    ensure_tables()
    owner = current_owner(provider) if owner is None else owner
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO api_usage_official (provider,owner,limit_value,"
            "remaining,used,period,reset_at,observed_at,source) "
            "VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(provider,owner) DO UPDATE SET "
            "limit_value=excluded.limit_value,remaining=excluded.remaining,"
            "used=excluded.used,period=excluded.period,"
            "reset_at=excluded.reset_at,observed_at=excluded.observed_at,"
            "source=excluded.source",
            (provider, owner, limit_value, remaining, used, period, reset_at,
             _now(now).strftime("%Y-%m-%dT%H:%M:%SZ"), source))


def _overrides() -> dict:
    from . import modules
    raw = modules.get_setting("api_usage_limits", {}) or {}
    return raw if isinstance(raw, dict) else {}


def set_limit(provider: str, limit: int | None, period: str,
              actor: str) -> dict:
    """Admin override of the assumed limit (None clears -> default)."""
    from . import modules
    if provider not in DEFAULT_LIMITS:
        raise ValueError("Άγνωστος πάροχος.")
    if period not in PERIODS:
        raise ValueError("Μη έγκυρη περίοδος ορίου.")
    if limit is not None and not (0 < int(limit) <= 10_000_000):
        raise ValueError("Το όριο πρέπει να είναι θετικός αριθμός.")
    overrides = _overrides()
    if limit is None:
        overrides.pop(provider, None)
    else:
        overrides[provider] = {"limit": int(limit), "period": period}
    modules.set_setting("api_usage_limits", overrides, actor)
    db.audit(actor, "api_usage_limit_set",
             details=f"provider={provider} limit={limit} period={period}")
    return status(provider)


def reset_counter(provider: str, actor: str, owner: str = "") -> dict:
    if provider not in DEFAULT_LIMITS:
        raise ValueError("Άγνωστος πάροχος.")
    ensure_tables()
    with db.connect() as conn:
        conn.execute("DELETE FROM api_usage_daily WHERE provider=? "
                     "AND owner=?", (provider, owner))
        conn.execute("DELETE FROM api_usage_official WHERE provider=? "
                     "AND owner=?", (provider, owner))
    db.audit(actor, "api_usage_counter_reset",
             details=f"provider={provider} scope={'personal' if owner else 'central'}")
    return status(provider, owner=owner)


def _counts(provider: str, moment: datetime, owner: str = "") -> dict:
    ensure_tables()
    day = moment.strftime("%Y-%m-%d")
    month = moment.strftime("%Y-%m")
    hour_start = moment.replace(minute=0, second=0, microsecond=0)
    with db.connect() as conn:
        def total(where, arg):
            row = conn.execute(
                f"SELECT COALESCE(SUM(calls),0) c, "
                f"COALESCE(SUM(success),0) s, "
                f"COALESCE(SUM(rate_limited),0) r FROM api_usage_daily "
                f"WHERE provider=? AND owner=? AND {where}",
                (provider, owner, arg)).fetchone()
            return row["c"], row["s"], row["r"]
        today = total("day=?", day)
        this_month = total("day LIKE ?", month + "%")
        row = conn.execute(
            "SELECT COALESCE(SUM(calls),0) c FROM api_usage_daily "
            "WHERE provider=? AND owner=?", (provider, owner)).fetchone()
        last = conn.execute(
            "SELECT last_status,last_at FROM api_usage_daily "
            "WHERE provider=? AND owner=? ORDER BY day DESC LIMIT 1",
            (provider, owner)).fetchone()
    # Hour window: daily table cannot split hours; approximate with
    # today's calls only when the limit is hourly and huge (OTX) —
    # labelled estimate anyway. Keep honest: use today as upper bound.
    return {"today": today[0], "today_success": today[1],
            "today_429": today[2], "month": this_month[0],
            "total": row["c"],
            "last_status": last["last_status"] if last else None,
            "last_at": last["last_at"] if last else "",
            "_hour_start": hour_start}


def _reset_at(period: str, moment: datetime) -> str:
    if period == "day":
        nxt = (moment + timedelta(days=1)).replace(
            hour=0, minute=0, second=0, microsecond=0)
    elif period == "month":
        nxt = (moment.replace(day=28) + timedelta(days=4)).replace(
            day=1, hour=0, minute=0, second=0, microsecond=0)
    elif period == "hour":
        nxt = (moment + timedelta(hours=1)).replace(
            minute=0, second=0, microsecond=0)
    else:
        return ""
    return nxt.strftime("%Y-%m-%dT%H:%M:%SZ")


# Current usage against the limit set by the admin, the provider or the
# built-in default.
def status(provider: str, now: datetime | None = None,
           owner: str = "") -> dict:
    from . import modules
    moment = _now(now)
    counts = _counts(provider, moment, owner)
    counts.pop("_hour_start", None)
    override = _overrides().get(provider)
    if override:
        windows = [(int(override["limit"]), override["period"])]
        limit_source = "admin"
    else:
        windows = list(DEFAULT_LIMITS.get(provider, []))
        limit_source = "free_plan" if windows else "unknown"
    ensure_tables()
    with db.connect() as conn:
        off = conn.execute(
            "SELECT * FROM api_usage_official WHERE provider=? AND owner=?",
            (provider, owner)).fetchone()
    official = None
    if off and off["remaining"] is not None:
        # Stale official snapshot past its reset no longer applies.
        if not off["reset_at"] or off["reset_at"] > \
                moment.strftime("%Y-%m-%dT%H:%M:%SZ"):
            official = {"limit": off["limit_value"],
                        "remaining": off["remaining"], "used": off["used"],
                        "period": off["period"], "reset_at": off["reset_at"],
                        "observed_at": off["observed_at"],
                        "source": off["source"]}
    views = []
    for limit, period in windows:
        used = {"day": counts["today"], "month": counts["month"],
                "total": counts["total"], "hour": counts["today"]}[period]
        remaining = max(0, limit - used)
        views.append({
            "limit": limit, "period": period, "used_local": used,
            "remaining_estimate": remaining,
            "percent_remaining": round(100 * remaining / limit, 1)
            if limit else 0,
            "reset_at": _reset_at(period, moment),
            "low": remaining <= max(1, int(limit * 0.2)),
            "exhausted": remaining == 0})
    # Headline = official if present else tightest estimate window.
    headline = None
    if official and official["limit"]:
        headline = {"kind": "official", "limit": official["limit"],
                    "used": official["used"],
                    "remaining": official["remaining"],
                    "period": official["period"],
                    "reset_at": official["reset_at"],
                    "percent_remaining": round(
                        100 * official["remaining"] / official["limit"], 1)}
    elif views:
        tight = min(views, key=lambda v: v["percent_remaining"])
        headline = {"kind": "estimate", "limit": tight["limit"],
                    "used": tight["used_local"],
                    "remaining": tight["remaining_estimate"],
                    "period": tight["period"], "reset_at": tight["reset_at"],
                    "percent_remaining": tight["percent_remaining"]}
    low = bool(headline and headline["percent_remaining"] <= 20)
    return {
        "provider": provider,
        "name": modules.PROVIDERS[provider]["name"],
        "configured": bool(
            modules.personal_key_status(owner, provider)["configured"]
            if owner else modules.key_status(provider)["configured"]),
        "owner": owner, "scope": "personal" if owner else "central",
        "limit_source": limit_source,
        "windows": views, "official": official, "headline": headline,
        "low": low,
        "exhausted": bool(headline and headline["remaining"] == 0),
        "calls_today": counts["today"], "calls_month": counts["month"],
        "calls_total": counts["total"],
        "rate_limited_today": counts["today_429"],
        "last_status": counts["last_status"], "last_at": counts["last_at"],
        "timezone": "UTC",
    }


def all_status(now: datetime | None = None,
               owner: str = "") -> list[dict]:
    from . import modules
    return [status(p, now, owner=owner) for p in modules.PROVIDERS]


def warnings_for(providers: list[str], username: str = "") -> list[dict]:
    """Low/exhausted warnings for providers used in a result."""
    out = []
    for provider in providers:
        if provider not in DEFAULT_LIMITS:
            continue
        st = status(provider, owner=current_owner(provider)
                    if username else "")
        if st["low"] or st["rate_limited_today"]:
            out.append({k: st[k] for k in (
                "provider", "name", "headline", "low", "exhausted",
                "rate_limited_today")})
    return out
