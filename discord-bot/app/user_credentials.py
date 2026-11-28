"""Bring-your-own API keys: whose key a third-party tool runs under (docs/byok.md).

A person registers a provider key with `/keys set` (or the VS Code command); the control
plane seals it per principal and the bot opens it for one call at a time, caching the
plaintext briefly in memory. Resolution order for a tool's key:

1. the current person's own key, when they registered one;
2. for an unmetered provider (Tavily, FRED, api.data.gov, LDA), the operator's key from the
   environment, as before;
3. nothing: the tool says it is not configured for this person.

SerpApi and QuiverQuant are metered plans: the operator's key is never a fallback there
(`METERED`), so one person's questions cannot spend another's quota. `metered_operator_keys`
in config.yaml re-enables that fallback for evals and suites only; compose does not pass the
operator keys to the bot at all.

The YAML sources (`sources/*.yaml`) take part under the name `source:<id>`; the rules
workbench's drafts do not: `rules_api._secret_binding_problem` keeps a draft to the SOURCE_*
namespace and never resolves a person's key.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import httpx

from .config import settings
from .context import current

if TYPE_CHECKING:
    import sqlite3

    from .context import RequestContext
    from .identity import LinkClient

log = logging.getLogger("discord-bot.credentials")


@dataclass(frozen=True)
class Provider:
    name: str
    label: str
    # The Settings attribute holding the operator's key, "" when there is none.
    operator: str
    # Where to get one, shown by /keys.
    where: str
    tools: tuple[str, ...]


PROVIDERS: dict[str, Provider] = {
    p.name: p
    for p in (
        Provider(
            "serpapi",
            "SerpApi (Google Maps, Flights, YouTube)",
            "serp_api_key",
            "serpapi.com (free plan: 250 searches a month)",
            ("places_search", "place_reviews", "route_plan", "flights_search", "youtube_search"),
        ),
        Provider(
            "quiverquant",
            "QuiverQuant (congress trading, contracts, lobbying)",
            "quiverquant_api_key",
            "quiverquant.com/api",
            ("quiver_data", "quiver_top", "quiver_exposure"),
        ),
        Provider("tavily", "Tavily web search", "tavily_api_key", "tavily.com", ("web_search",)),
        Provider(
            "fred",
            "FRED (St. Louis Fed)",
            "fred_api_key",
            "fred.stlouisfed.org (free)",
            ("economy_snapshot", "fred_series", "fred_search"),
        ),
        Provider(
            "congress",
            "api.data.gov key for congress.gov",
            "congress_api_key",
            "api.data.gov/signup (free; lifts the shared DEMO_KEY limit)",
            (),
        ),
        Provider(
            "fec",
            "api.data.gov key for OpenFEC",
            "fec_api_key",
            "api.data.gov/signup (free; lifts the shared DEMO_KEY limit)",
            (),
        ),
        Provider(
            "lda",
            "Senate LDA (lobbying disclosures)",
            "lda_api_key",
            "lda.senate.gov/api (free; lifts the anonymous rate limit)",
            (),
        ),
    )
}
# Metered plans: a person's own key or nothing.
METERED = frozenset({"serpapi", "quiverquant"})
# Mirrors control-plane/src/identity_credentials.rs: the longest value a provider issues.
LIMITS = {
    "serpapi": 128,
    "quiverquant": 128,
    "tavily": 128,
    "fred": 64,
    "congress": 64,
    "fec": 64,
    "lda": 128,
}
SOURCE_LIMIT = 256
CACHE_SECONDS = 300.0

_cache: dict[tuple[str, str], tuple[str, float]] = {}
_link: LinkClient | None = None


def _client() -> LinkClient:
    global _link
    if _link is None:
        from .identity import LinkClient

        _link = LinkClient()
    return _link


def valid_name(name: str) -> bool:
    """A provider id, or `source:<id>` for a YAML source."""
    if name in PROVIDERS:
        return True
    source = name.removeprefix("source:")
    return (
        source != name
        and 2 <= len(source) <= 31
        and source[0].islower()
        and all(c.islower() or c.isdigit() or c == "_" for c in source)
    )


def valid_value(name: str, value: str) -> str | None:
    """Why a pasted key cannot be one, or None: one line of printable ASCII, no spaces."""
    limit = LIMITS.get(name, SOURCE_LIMIT)
    if len(value) < 8 or len(value) > limit:
        return f"a {name} key is between 8 and {limit} characters"
    if not all(32 < ord(c) < 127 for c in value):
        return "a key is one line of printable characters with no spaces"
    return None


def operator_fallback(name: str) -> str:
    """The operator's key for an unmetered provider; "" for a metered one or a YAML source."""
    if name in METERED and not settings.metered_operator_keys:
        return ""
    provider = PROVIDERS.get(name)
    if provider is None:
        return ""
    return str(getattr(settings, provider.operator, "") or "")


def _context() -> RequestContext | None:
    try:
        return current()
    except RuntimeError:
        return None


def names() -> frozenset[str]:
    """The current person's registered providers, as `prefetch` found them; empty outside a
    turn or before the prefetch."""
    ctx = _context()
    if ctx is None:
        return frozenset()
    return frozenset(ctx.credentials.get("names", ()))


def held() -> frozenset[str]:
    """Providers whose tools this turn can run: the person's keys plus operator fallbacks."""
    out = set(names())
    for name in PROVIDERS:
        if operator_fallback(name):
            out.add(name)
    return frozenset(out)


def forget(email: str) -> None:
    """Drop cached plaintext for one person (after a set or clear)."""
    for key in [k for k in _cache if k[0] == email]:
        _cache.pop(key, None)


async def prefetch() -> frozenset[str]:
    """Learn which providers the current person registered, once per turn. A control plane
    that cannot answer leaves the set empty: their tools then run on operator fallbacks."""
    ctx = _context()
    if ctx is None:
        return frozenset()
    if "names" in ctx.credentials:
        return frozenset(ctx.credentials["names"])
    found: set[str] = set()
    try:
        rows = await _client().credentials_list(ctx.google_email)
        found = {
            str(r.get("name", ""))
            for r in rows
            if valid_name(str(r.get("name", ""))) and r.get("status") != "invalid"
        }
    except (httpx.HTTPError, ValueError, KeyError) as exc:
        log.warning("credentials_list_failed rid=%s kind=%s", ctx.request_id, type(exc).__name__)
    ctx.credentials["names"] = frozenset(found)
    return frozenset(found)


async def get(name: str) -> str:
    """The current person's own key for `name`, "" when they have none."""
    ctx = _context()
    if ctx is None or not valid_name(name):
        return ""
    if "names" in ctx.credentials and name not in ctx.credentials["names"]:
        return ""
    key = (ctx.google_email, name)
    hit = _cache.get(key)
    now = time.monotonic()
    if hit and hit[1] > now:
        return hit[0]
    try:
        value = await _client().credential_open(ctx.google_email, name)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            return ""
        log.warning(
            "credential_open_refused rid=%s name=%s status=%s",
            ctx.request_id,
            name,
            exc.response.status_code,
        )
        return ""
    except (httpx.HTTPError, ValueError, KeyError) as exc:
        log.warning(
            "credential_open_failed rid=%s name=%s kind=%s",
            ctx.request_id,
            name,
            type(exc).__name__,
        )
        return ""
    if value:
        _cache[key] = (value, now + CACHE_SECONDS)
    return value


async def resolve(name: str) -> str:
    """The key a tool call runs under: the person's own, else the operator fallback."""
    own = await get(name)
    if own:
        return own
    return operator_fallback(name)


async def remember(email: str, name: str, value: str) -> dict[str, Any]:
    """Store a person's key (after `valid_value`); the cache forgets any older one."""
    out = await _client().credential_set(email, name, value)
    forget(email)
    return out


async def clear(email: str, name: str = "*") -> int:
    out = await _client().credential_clear(email, name)
    forget(email)
    return int(out.get("removed", 0))


async def listing(email: str) -> list[dict[str, Any]]:
    return await _client().credentials_list(email)


async def set_status(email: str, name: str, status: str) -> None:
    """`verified` or `invalid`, recorded on the control plane's row."""
    await _client().credential_status(email, name, status)
    forget(email)


async def mark_refused(name: str) -> None:
    """A provider answered 401/403 (or its bad-key error) to a call under the current
    person's own key: record `invalid`, stop using the key this turn, and keep the operator
    fallback out of it (the person replaces the key; nothing silently switches accounts)."""
    ctx = _context()
    if ctx is None or name not in names():
        return
    try:
        await set_status(ctx.google_email, name, "invalid")
    except (httpx.HTTPError, ValueError, KeyError) as exc:
        log.warning(
            "credential_invalid_unrecorded rid=%s name=%s kind=%s",
            ctx.request_id,
            name,
            type(exc).__name__,
        )
    ctx.credentials["names"] = frozenset(ctx.credentials.get("names", ())) - {name}
    ctx.credentials.setdefault("invalid", set()).add(name)
    log.warning(
        "credential refused by provider rid=%s email=%s name=%s",
        ctx.request_id,
        ctx.google_email,
        name,
    )


# ── probe budget (docs/settings-spa-plan.md, phase 3) ─────────────────────────
# The bot must not be an unlimited oracle for testing keys against providers: per person and
# provider 5 probes an hour and 20 a day, 60 an hour across everyone. A spent budget stores
# the key unverified; nothing is refused for lack of a probe.
PROBE_PER_HOUR = 5
PROBE_PER_DAY = 20
PROBE_GLOBAL_PER_HOUR = 60
probe_counters: dict[tuple[str, str], int] = {}


def _budget_db() -> sqlite3.Connection:
    import sqlite3
    from pathlib import Path

    path = Path(settings.feed_db_path).parent / "credentials.sqlite"
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS probe_log (email TEXT NOT NULL, name TEXT NOT NULL, at REAL NOT NULL)"
    )
    conn.execute("CREATE INDEX IF NOT EXISTS probe_log_at ON probe_log(at)")
    return conn


def probe_allowed(email: str, name: str, now: float | None = None) -> bool:
    """Take one probe from the person's budget; False when it is spent."""
    now = time.time() if now is None else now
    conn = _budget_db()
    try:
        conn.execute("DELETE FROM probe_log WHERE at < ?", (now - 86400,))
        hour, day = now - 3600, now - 86400
        mine_hour = conn.execute(
            "SELECT count(*) FROM probe_log WHERE email=? AND name=? AND at>=?", (email, name, hour)
        ).fetchone()[0]
        mine_day = conn.execute(
            "SELECT count(*) FROM probe_log WHERE email=? AND name=? AND at>=?", (email, name, day)
        ).fetchone()[0]
        everyone = conn.execute("SELECT count(*) FROM probe_log WHERE at>=?", (hour,)).fetchone()[0]
        if (
            mine_hour >= PROBE_PER_HOUR
            or mine_day >= PROBE_PER_DAY
            or everyone >= PROBE_GLOBAL_PER_HOUR
        ):
            return False
        conn.execute("INSERT INTO probe_log VALUES (?,?,?)", (email, name, now))
        conn.commit()
        return True
    finally:
        conn.close()


async def checked_probe(email: str, name: str, value: str) -> str:
    """Probe within the budget. Outcome: `ok`, `refused`, `unreachable`, `budget`."""
    if not probe_allowed(email, name):
        outcome = "budget"
    else:
        result = await probe(name, value)
        outcome = "ok" if result else "unreachable" if result is None else "refused"
    key = (name if name in PROVIDERS else "source", outcome)
    probe_counters[key] = probe_counters.get(key, 0) + 1
    return outcome


async def probe(name: str, value: str) -> bool | None:
    """Does the provider accept this key? One cheap request to the provider's own host (the
    same clients the tools use); True, False on 401/403, None when it could not be reached.
    Nothing is read from the body and nothing is recorded."""
    from . import tools

    try:
        if name == "fred":
            r = await tools._fred.get(
                "series", params={"series_id": "GDP", "api_key": value, "file_type": "json"}
            )
        elif name == "tavily":
            r = await tools._tavily.post(
                "/search",
                headers={"Authorization": f"Bearer {value}"},
                json={"query": "ping", "max_results": 1},
            )
        elif name == "quiverquant":
            r = await tools._quiver.get(
                "live/congresstrading", headers={"Authorization": f"Bearer {value}"}
            )
        elif name == "serpapi":
            async with httpx.AsyncClient(timeout=20.0) as client:
                r = await client.get("https://serpapi.com/account", params={"api_key": value})
        elif name == "congress":
            r = await tools._congress.get(
                "member", params={"limit": 1, "format": "json"}, headers={"X-Api-Key": value}
            )
        elif name == "fec":
            r = await tools._fec.get(
                "candidates/", params={"per_page": 1}, headers={"X-Api-Key": value}
            )
        elif name == "lda":
            r = await tools._lda.get(
                "filings/", params={"page_size": 1}, headers={"Authorization": f"Token {value}"}
            )
        else:
            return None  # YAML sources: the first fetch tells
    except httpx.HTTPError:
        return None
    if r.status_code in (401, 403):
        return False
    accepted: bool = r.status_code < 500
    return accepted
