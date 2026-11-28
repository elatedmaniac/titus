"""Exact-match cache for public upstream responses (docs/caching-plan.md).

One SQLite table keyed by (tool, canonical arguments, scope). Each policy
names a freshness TTL, how long a stale entry may be served while a refresh
runs in the background (RFC 5861 stale-while-revalidate), how long it may be
served when the upstream fails (stale-if-error), and how long a negative
answer is remembered (RFC 2308). Concurrent identical fetches share one
upstream call. Every entry reports its age so the caller can disclose it.
"""

from __future__ import annotations

import asyncio
from contextvars import ContextVar
import contextlib
import hashlib
import json
import logging
import sqlite3
import time
from collections import Counter
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import settings

log = logging.getLogger("discord-bot.upstream_cache")

HOUR = 3600.0
DAY = 24 * HOUR


@dataclass(frozen=True)
class Policy:
    """How long an upstream answer is kept (`ttl`, the grace periods) and how old its data
    may be and still stand for the present (`fresh`). The first is about cost; the second
    is about truth, and bounds the first: an entry past `fresh` is never served in place of
    a fetch except when the upstream is down, and then it is marked stale, and the facts
    it yields are judged against this window by the claims checker (docs/mangle-reasoner.md)."""

    ttl: float
    stale_while_revalidate: float
    stale_if_error: float
    negative_ttl: float
    fresh: float = 0.0  # 0: as long as the ttl

    def __post_init__(self) -> None:
        if not self.fresh:
            object.__setattr__(self, "fresh", self.ttl)
        # The cache never hands out, as current, data the rules would call stale.
        assert self.ttl <= self.fresh, "cache ttl exceeds the freshness window"


POLICIES: dict[str, Policy] = {
    "quiver_live": Policy(6 * HOUR, DAY, 3 * DAY, HOUR, fresh=DAY),
    "quiver_history": Policy(DAY, 3 * DAY, 7 * DAY, HOUR, fresh=3 * DAY),
    # Most series update monthly at most; daily ones (DFF, T10Y2Y) are a day behind anyway.
    "fred": Policy(6 * HOUR, DAY, 7 * DAY, HOUR, fresh=DAY),
    # GLEIF publishes its golden copy three times a day.
    "gleif": Policy(6 * HOUR, DAY, 7 * DAY, HOUR, fresh=DAY),
    # EDGAR filings arrive all day; a filer's list is worth an hour.
    "sec": Policy(HOUR, 6 * HOUR, 3 * DAY, HOUR, fresh=6 * HOUR),
    "usaspending": Policy(12 * HOUR, DAY, 7 * DAY, HOUR, fresh=3 * DAY),
    # Filings and receipts are amended, not rewritten; a day old is current.
    "lda": Policy(6 * HOUR, DAY, 7 * DAY, HOUR, fresh=3 * DAY),
    "openfec": Policy(6 * HOUR, DAY, 7 * DAY, HOUR, fresh=3 * DAY),
    "congress.gov": Policy(6 * HOUR, DAY, 7 * DAY, HOUR, fresh=DAY),
    # Who has served in Congress (app/roster.py): changes with a resignation or a swearing-in,
    # so a day is current and a week still stands; served up to a month if the host is down.
    "roster": Policy(DAY, 3 * DAY, 30 * DAY, HOUR, fresh=7 * DAY),
    # SerpApi searches are metered (250/month on the free plan), so cache generously:
    # places and videos a day, reviews and routes a week, fares six hours. A route's
    # distance and a review page stand for a fortnight; a fare for its ttl only.
    "serp_maps": Policy(DAY, 3 * DAY, 7 * DAY, HOUR, fresh=3 * DAY),
    "serp_reviews": Policy(7 * DAY, 14 * DAY, 30 * DAY, HOUR, fresh=14 * DAY),
    "serp_directions": Policy(7 * DAY, 14 * DAY, 30 * DAY, HOUR, fresh=14 * DAY),
    "serp_flights": Policy(6 * HOUR, 12 * HOUR, DAY, HOUR, fresh=6 * HOUR),
    "serp_video": Policy(DAY, 3 * DAY, 7 * DAY, HOUR, fresh=3 * DAY),
}


@dataclass
class Entry:
    status: int
    body: bytes
    fetched_at: float
    negative: bool
    stale: bool = False
    cached: bool = False

    @property
    def age(self) -> float:
        return max(0.0, _now() - self.fetched_at)

    def age_text(self) -> str:
        secs = int(self.age)
        if secs < 90:
            return f"{secs}s"
        if secs < 90 * 60:
            return f"{secs // 60}m"
        if secs < 36 * HOUR:
            return f"{secs // 3600}h{(secs % 3600) // 60:02d}m"
        return f"{secs // 86400}d"

    def retrieved_text(self) -> str:
        """`retrieved <stamp>` plus `age`/`stale` for the line the model cites."""
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.fetched_at))
        if not self.cached:
            return f"retrieved {stamp}"
        return f"retrieved {stamp} · age {self.age_text()}" + (" · stale" if self.stale else "")


# outcome -> count, rendered on /metrics per tool.
counters: Counter[tuple[str, str]] = Counter()

Fetcher = Callable[[], Awaitable[tuple[int, bytes]]]
Negative = Callable[[int, bytes], bool]

_inflight: dict[tuple[str, str, str], asyncio.Future[Entry]] = {}
# Callers answering one key from cache-or-upstream right now (see `_fetch`).
_reading: dict[tuple[str, str, str], asyncio.Future[Entry]] = {}
_revalidating: set[tuple[str, str, str]] = set()
# The background revalidations in flight; held so they are not collected mid-run, and
# so a test can await them instead of sleeping.
revalidations: set[asyncio.Task] = set()

# The clock; tests patch this (or `_now`) rather than the database.
now = time.time


def _now() -> float:
    return now()


def _connect() -> sqlite3.Connection:
    path = Path(settings.upstream_cache_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=15)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS upstream ("
        " tool TEXT NOT NULL, key TEXT NOT NULL, scope TEXT NOT NULL,"
        " status INTEGER NOT NULL, body BLOB NOT NULL, fetched_at REAL NOT NULL,"
        " expires_at REAL NOT NULL, negative INTEGER NOT NULL,"
        " PRIMARY KEY (tool, key, scope))"
    )
    return conn


def key_of(parts: Any) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()


def _load(tool: str, key: str, scope: str) -> tuple[Entry, float] | None:
    with contextlib.closing(_connect()) as conn:
        row = conn.execute(
            "SELECT status, body, fetched_at, expires_at, negative FROM upstream"
            " WHERE tool=? AND key=? AND scope=?",
            (tool, key, scope),
        ).fetchone()
    if row is None:
        return None
    status, body, fetched_at, expires_at, negative = row
    return Entry(status, bytes(body), fetched_at, bool(negative), cached=True), expires_at


def _horizon() -> float:
    return max(p.stale_while_revalidate + p.stale_if_error for p in POLICIES.values())


def _store(tool: str, key: str, scope: str, entry: Entry, expires_at: float) -> None:
    """Keep the entry, drop everything past its grace, and stay within the byte budget."""
    budget = settings.upstream_cache_max_mb * 1024 * 1024
    if len(entry.body) > budget // 4:
        log.warning("upstream body for %s not cached: %d bytes", tool, len(entry.body))
        return
    with contextlib.closing(_connect()) as conn, conn:
        conn.execute(
            "INSERT OR REPLACE INTO upstream"
            " (tool, key, scope, status, body, fetched_at, expires_at, negative)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (
                tool,
                key,
                scope,
                entry.status,
                entry.body,
                entry.fetched_at,
                expires_at,
                int(entry.negative),
            ),
        )
        conn.execute("DELETE FROM upstream WHERE expires_at < ?", (_now() - _horizon(),))
        used = conn.execute("SELECT COALESCE(SUM(LENGTH(body)), 0) FROM upstream").fetchone()[0]
        if used > budget:
            # Oldest to expire goes first, never the row just written.
            for rowid, size in conn.execute(
                "SELECT rowid, LENGTH(body) FROM upstream"
                " WHERE NOT (tool=? AND key=? AND scope=?) ORDER BY expires_at ASC",
                (tool, key, scope),
            ).fetchall():
                conn.execute("DELETE FROM upstream WHERE rowid=?", (rowid,))
                used -= size
                if used <= budget:
                    break
            counters[("*", "evicted")] += 1


def _storable(status: int, negative: bool) -> bool:
    """200s are kept; so are negatives. Auth, quota and server errors are never kept."""
    return status == 200 or negative


async def _fetch_once(
    tool: str, key: str, scope: str, policy: Policy, fetcher: Fetcher, negative: Negative
) -> Entry:
    """One upstream call per key at a time; concurrent callers share the result."""
    ident = (tool, key, scope)
    pending = _inflight.get(ident)
    if pending is not None:
        counters[(tool, "coalesced")] += 1
        return await pending
    counters[(tool, "miss")] += 1
    future: asyncio.Future[Entry] = asyncio.get_running_loop().create_future()
    _inflight[ident] = future
    try:
        status, body = await fetcher()
        neg = negative(status, body)
        entry = Entry(status, body, _now(), neg)
        if _storable(status, neg):
            ttl = policy.negative_ttl if neg else policy.ttl
            await asyncio.to_thread(_store, tool, key, scope, entry, entry.fetched_at + ttl)
        future.set_result(entry)
        return entry
    except BaseException as exc:
        future.set_exception(exc)
        future.exception()  # retrieved: no "never retrieved" noise when nobody shared it
        raise
    finally:
        _inflight.pop(ident, None)


async def _revalidate(
    tool: str, key: str, scope: str, policy: Policy, fetcher: Fetcher, negative: Negative
) -> None:
    ident = (tool, key, scope)
    try:
        await _fetch_once(tool, key, scope, policy, fetcher, negative)
    except Exception as exc:  # noqa: BLE001 -- the stale entry already answered
        log.info("revalidate failed tool=%s err=%s", tool, exc.__class__.__name__)
    finally:
        _revalidating.discard(ident)


# (policy, fetch time) of the entries the current tool call was answered from; the agent
# sets it per call, so the call's facts are stamped with when their data was observed and
# how old that data may be (the policy's `fresh`).
SEEN: ContextVar[list[tuple[str, float]] | None] = ContextVar("upstream_seen", default=None)


def window_hours(seen: list[tuple[str, float]]) -> float:
    """How long, from its oldest fetch, a call's data stands for the present. Each entry
    keeps its own policy's window, so the data goes stale when the first entry does: the
    window ends at the earliest fetch + fresh, measured from the oldest fetch (the call's
    observation time). Pairing the oldest fetch with the tightest window instead marked a
    week-fresh roster read stale beside a just-fetched OpenFEC answer (2026-11-06)."""
    oldest = min(t for _, t in seen)
    ends = min(t + POLICIES[p].fresh for p, t in seen)
    return max(0.0, ends - oldest) / HOUR


async def fetch(policy_name: str, *args: Any, **kwargs: Any) -> Entry:
    """The cached answer for `key_parts`, or the upstream's (`_fetch`), noting when the
    data was fetched for the call that asked."""
    entry = await _fetch(policy_name, *args, **kwargs)
    if (seen := SEEN.get()) is not None:
        seen.append((policy_name, entry.fetched_at))
    return entry


async def _fetch(
    policy_name: str,
    tool: str,
    key_parts: Any,
    fetcher: Fetcher,
    *,
    negative: Negative = lambda status, body: status == 404,
    scope: str = "shared",
    fresh: bool = False,
) -> Entry:
    """The cached answer for `key_parts`, or the upstream's.

    `fetcher` returns (status, body) and may raise `httpx.HTTPError`; a raise or
    a non-200 after expiry is answered from the stale entry while
    `stale_if_error` allows, else it propagates.
    """
    policy = POLICIES[policy_name]
    if settings.upstream_cache != "on":
        status, body = await fetcher()
        return Entry(status, body, _now(), negative(status, body))
    key = key_of(key_parts)
    ident = (tool, key, scope)
    if fresh:
        return await _answer(tool, key, scope, policy, fetcher, negative, fresh)
    # Concurrent callers for one key share the whole answer (the cache read included),
    # not only the upstream fetch: the check and the claim happen with no await between,
    # so a caller whose cache read finished before the leader stored its entry cannot
    # come back after the leader is done and fetch a second time.
    leader = _reading.get(ident)
    if leader is not None:
        counters[(tool, "coalesced")] += 1
        return await asyncio.shield(leader)
    future: asyncio.Future[Entry] = asyncio.get_running_loop().create_future()
    _reading[ident] = future
    try:
        entry = await _answer(tool, key, scope, policy, fetcher, negative, fresh)
        future.set_result(entry)
        return entry
    except BaseException as exc:
        future.set_exception(exc)
        future.exception()  # retrieved: no "never retrieved" noise when nobody shared it
        raise
    finally:
        _reading.pop(ident, None)


async def _answer(
    tool: str,
    key: str,
    scope: str,
    policy: Policy,
    fetcher: Fetcher,
    negative: Negative,
    fresh: bool,
) -> Entry:
    """The cached answer for one key, or the upstream's; `_fetch` coalesces callers."""
    ident = (tool, key, scope)
    found = None if fresh else await asyncio.to_thread(_load, tool, key, scope)
    now = _now()
    if found is not None:
        entry, expires_at = found
        if now < expires_at:
            counters[(tool, "negative" if entry.negative else "hit")] += 1
            return entry
        # Served while revalidating in the background only while its data can still stand
        # for the present; past the freshness window, the fetch happens here and now.
        if (
            now < expires_at + policy.stale_while_revalidate
            and now - entry.fetched_at <= policy.fresh
        ):
            counters[(tool, "stale")] += 1
            entry.stale = True
            if ident not in _revalidating and ident not in _inflight:
                _revalidating.add(ident)
                task = asyncio.get_running_loop().create_task(
                    _revalidate(tool, key, scope, policy, fetcher, negative)
                )
                revalidations.add(task)
                task.add_done_callback(revalidations.discard)
            return entry
    try:
        live = await _fetch_once(tool, key, scope, policy, fetcher, negative)
    except Exception:
        if found is not None and now < found[1] + policy.stale_if_error:
            counters[(tool, "error_stale")] += 1
            found[0].stale = True
            return found[0]
        raise
    if (
        live.status in (429, 500, 502, 503, 504)
        and found is not None
        and now < found[1] + policy.stale_if_error
    ):
        counters[(tool, "error_stale")] += 1
        found[0].stale = True
        return found[0]
    return live


def prune() -> int:
    """Drop entries past every grace period; returns how many."""
    with contextlib.closing(_connect()) as conn, conn:
        cur = conn.execute("DELETE FROM upstream WHERE expires_at < ?", (_now() - _horizon(),))
        return cur.rowcount
