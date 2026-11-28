"""Phase 3: time reaches the verdict rules, and the rules read it. A tool call's facts are stamped with
when their data was observed (a cache hit with its original fetch time, not the call's),
the source's own record date travels beside them, and the verdict program receives
source_of / observed / as_of / eval_time, without any verdict changing."""

from __future__ import annotations

from _check import check, summary  # noqa: E402

import asyncio
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import AsyncMock, patch

from app import agent, mangle, reasoning, tools, upstream_cache
from app.config import settings
from app.context import RequestContext, bind


def context() -> RequestContext:
    return RequestContext(
        google_email="tester@example.invalid",
        discord_id="1",
        channel_id="1",
        thread_id="1",
        is_admin=False,
        exec_preapproved=False,
        request_approval=AsyncMock(return_value=False),
        emit_file=AsyncMock(),
    )


THREE_DAYS_AGO = time.time() - 3 * 86400


async def fetcher():
    return 200, b'{"ok": true}'


async def cached_tool():
    """Reads one upstream entry through the cache, records a fact, reports an as-of."""
    await upstream_cache.fetch("fred", "time_fixture", ("k",), fetcher)
    reasoning.record("cvss", "CVE-2023-4966", 9.4)
    reasoning.as_of("2026-10-20T08:00:00")
    return "ok"


async def uncached_tool():
    reasoning.record("cvss", "CVE-2024-0001", 5.0)
    return "ok"


async def main() -> int:
    print("time plumbing\n")
    tmp = tempfile.TemporaryDirectory()
    with patch.object(settings, "upstream_cache_path", str(Path(tmp.name) / "c.db")):
        # Prime the cache as if the entry had been fetched three days ago.
        with patch.object(upstream_cache, "_now", return_value=THREE_DAYS_AGO):
            await upstream_cache.fetch("fred", "time_fixture", ("k",), fetcher)
        with patch.object(upstream_cache, "_now", return_value=THREE_DAYS_AGO + 60):
            ctx = context()
            fixtures = {"cached_fixture": cached_tool, "uncached_fixture": uncached_tool}
            with (
                bind(ctx),
                patch.dict(agent.DISPATCH, fixtures),
                patch.object(tools, "authorize", AsyncMock(return_value=None)),
                patch.object(tools, "access_denial", return_value=None),
            ):
                before = time.time()
                await agent._run_tool("cached_fixture", {})
                await agent._run_tool("uncached_fixture", {})
                after = time.time()

    sources = [src for _, _, src in ctx.loop.facts]
    check("1. two calls, two sources", len(set(sources)), 2)
    cached, uncached = sources[0], sources[1]
    check(
        "1b. a cache hit is stamped with its original fetch time, not the call's",
        ctx.loop.observed[cached],
        reasoning.instant(THREE_DAYS_AGO),
    )
    stamped = ctx.loop.observed[uncached]
    check(
        "1c. a call with no cached data is stamped with its own time",
        reasoning.instant(before) <= stamped <= reasoning.instant(after),
        True,
    )
    check(
        "1d. the source's own record date travels beside it", ctx.loop.as_of, {cached: "2026-10-20"}
    )
    check(
        "1d2. the call's window is its cache policy's freshness, in hours",
        (ctx.loop.window.get(cached), uncached in ctx.loop.window),
        (upstream_cache.POLICIES["fred"].fresh / 3600, False),
    )
    check(
        "1e. the per-call sinks do not outlive the call",
        (upstream_cache.SEEN.get(), reasoning.AS_OF.get()),
        (None, None),
    )
    check("1f. outside a call, as_of is dropped", reasoning.as_of("2026-01-01"), None)

    # The verdict run receives the time facts; with no window, no verdict moves.
    research = reasoning.research_of(ctx.loop)
    research.now = "2026-10-27T12:00:00Z"
    window = dict(research.window)
    research.window = {}
    seen: dict[str, set] = {}
    real = mangle.evaluate

    def spy(model, tags, program="research", **kw):
        if program == "verdicts":
            seen.update({p: set(fs) for p, fs in model.facts.items()})
        return real(model, tags, program, **kw)

    claims = [
        reasoning.Claim(
            sentence="CVE-2023-4966 has a CVSS score of 9.4.",
            predicate="cvss",
            args=["CVE-2023-4966", 9.4],
        ),
        reasoning.Claim(
            sentence="CVE-2023-4966 has a CVSS score of 7.5.",
            predicate="cvss",
            args=["CVE-2023-4966", 7.5],
        ),
    ]
    with patch.object(mangle, "evaluate", spy):
        verdicts = [r.verdict for r in reasoning.check(research, claims)]
    check("2. verdicts unchanged by the time facts", verdicts, ["proved", "contradicted"])
    check("2b. eval_time is the research's now", seen.get("eval_time"), {("2026-10-27T12:00:00Z",)})
    check(
        "2c. the met and the rival fact each name the call they came from",
        seen.get("source_of"),
        {("c0.h0", cached), ("c1.r0", cached)},
    )
    check(
        "2d. that call's observation time",
        seen.get("observed"),
        {(cached, reasoning.instant(THREE_DAYS_AGO))},
    )
    check("2e. and its source's own date", seen.get("as_of"), {(cached, "2026-10-20")})
    check(
        "2f. a call no claim used sends no time",
        any(uncached in f for f in seen.get("observed", ())),
        False,
    )
    research.window = window
    with patch.object(mangle, "evaluate", spy):
        reasoning.check(research, claims[:1])
    check(
        "2g. the window travels with the source",
        seen.get("window"),
        {(cached, int(upstream_cache.POLICIES["fred"].fresh / 3600))},
    )

    # 3: stale. The cached data is three days old against a one-day window: a present-tense
    # claim proved from it is stale; a dated or past-tense one is not; nothing is
    # contradicted or unsupported that was not before.
    research.window = {cached: 24.0}
    research.now = reasoning.instant(time.time())
    present = reasoning.Claim(
        sentence="CVE-2023-4966 has a CVSS score of 9.4.",
        predicate="cvss",
        args=["CVE-2023-4966", 9.4],
    )
    past = reasoning.Claim(
        sentence="CVE-2023-4966 was scored 9.4 at the time.",
        predicate="cvss",
        args=["CVE-2023-4966", 9.4],
    )
    wrong = reasoning.Claim(
        sentence="CVE-2023-4966 has a CVSS score of 7.5.",
        predicate="cvss",
        args=["CVE-2023-4966", 7.5],
    )
    results = reasoning.check(research, [present, past, wrong])
    check(
        "3. present-tense claim on aged data is stale; past tense proved; wrong value contradicted",
        [r.verdict for r in results],
        ["stale", "proved", "contradicted"],
    )
    because = results[0].because
    check(
        "3b. the stale because names the observation, its age, the window and the call",
        "held as of" in because
        and "3d before this check" in because
        and "24h window" in because
        and cached in because,
        True,
    )
    research.window = {}
    check(
        "3c. a source with no window never goes stale",
        [r.verdict for r in reasoning.check(research, [present])],
        ["proved"],
    )
    research.window = {cached: 24.0}
    research.now = reasoning.instant(THREE_DAYS_AGO + 3600)
    check(
        "3d. evaluated an hour after the fetch, the same data is fresh",
        [r.verdict for r in reasoning.check(research, [present])],
        ["proved"],
    )
    foot = reasoning.footer(results)
    check(
        "3e. the footer counts and lists the stale claim",
        "⏳ 1 stale" in foot and "-# · stale: “CVE-2023-4966 has a CVSS score of 9.4.”" in foot,
        True,
    )

    # 3f: an absence rests on the search that found nothing; an old search is stale too.
    absent_research = reasoning.Research(
        [("no_match", ("offshore_leaks", "Blue Ltd"), cached)],
        observed={cached: reasoning.instant(THREE_DAYS_AGO)},
        window={cached: 24.0},
        now=reasoning.instant(time.time()),
    )
    gone = reasoning.Claim(
        sentence="Blue Ltd has no record in the Offshore Leaks database.",
        predicate="absent",
        args=["offshore_leaks", "Blue Ltd"],
    )
    results = reasoning.check(absent_research, [gone], asked="Is Blue Ltd in the leaks?")
    check(
        "3f. an absence proved by a three-day-old search is stale, citing the search",
        (results[0].verdict, "found nothing" in results[0].because, cached in results[0].because),
        ("stale", True, True),
    )
    absent_research.window = {}
    check(
        "3g. ...and proved when its source has no window",
        [
            r.verdict
            for r in reasoning.check(absent_research, [gone], asked="Is Blue Ltd in the leaks?")
        ],
        ["proved"],
    )

    # 4: the cache itself refuses to serve, as current, data past its freshness window.
    calls = {"n": 0}

    async def counting():
        calls["n"] += 1
        return 200, b'{"ok": true}'

    policy = upstream_cache.POLICIES["fred"]
    with patch.object(settings, "upstream_cache_path", str(Path(tmp.name) / "d.db")):
        t0 = time.time() - 30 * 86400
        with patch.object(upstream_cache, "_now", return_value=t0):
            await upstream_cache.fetch("fred", "swr_fixture", ("k",), counting)
        # Past the ttl but within stale-while-revalidate AND within fresh: served stale.
        with patch.object(upstream_cache, "_now", return_value=t0 + policy.ttl + 60):
            e = await upstream_cache.fetch("fred", "swr_fixture", ("k",), counting)
        check(
            "4. within the window, a stale entry is served while revalidating",
            (e.stale, calls["n"]),
            (True, 1),
        )
        await asyncio.gather(*upstream_cache.revalidations)  # the background revalidation
        # Past fresh (still within stale-while-revalidate): fetched now, not served old.
        # A second key, untouched by the revalidation above.
        with patch.object(upstream_cache, "_now", return_value=t0):
            await upstream_cache.fetch("fred", "swr_fixture", ("k2",), counting)
        with patch.object(upstream_cache, "_now", return_value=t0 + policy.fresh + 60):
            before_n = calls["n"]
            e = await upstream_cache.fetch("fred", "swr_fixture", ("k2",), counting)
        check(
            "4b. past the window, the fetch happens now and the entry is current",
            (e.stale, calls["n"] > before_n),
            (False, True),
        )
    check(
        "4c. every policy's ttl is within its freshness window",
        all(p.ttl <= p.fresh for p in upstream_cache.POLICIES.values()),
        True,
    )

    # 5: a call answered from several policies stands until its first entry goes stale.
    now = time.time()
    roster, fec = upstream_cache.POLICIES["roster"], upstream_cache.POLICIES["openfec"]
    three = 3 * upstream_cache.DAY
    mixed = [("roster", now - three), ("openfec", now)]
    check(
        "5. a 3-day-old roster read (7-day window) beside a fresh OpenFEC answer is not stale",
        upstream_cache.window_hours(mixed) * 3600 > three,
        True,
    )
    check(
        "5b. the window ends where OpenFEC's does, measured from the roster's fetch",
        round(upstream_cache.window_hours(mixed), 3),
        round((three + fec.fresh) / 3600, 3),
    )
    old = [("roster", now - 8 * upstream_cache.DAY), ("openfec", now)]
    check(
        "5c. a roster read past its own window still is",
        upstream_cache.window_hours(old) * 3600 < 8 * upstream_cache.DAY,
        roster.fresh < 8 * upstream_cache.DAY,
    )
    check(
        "5d. one source: its own window",
        upstream_cache.window_hours([("fred", now)]),
        upstream_cache.POLICIES["fred"].fresh / 3600,
    )

    return summary()


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
