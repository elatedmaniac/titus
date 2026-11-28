"""The upstream cache: hits, stale-while-revalidate, stale-if-error, negatives, coalescing."""

from _check import check_true, expect, summary  # noqa: E402

import asyncio
import tempfile
from pathlib import Path
from unittest.mock import patch

from app import upstream_cache as uc
from app.config import settings

# A window spanning the revalidation grace: this suite tests the cache's mechanics, and
# the freshness bound (time_plumbing_test) must not cut the stale serve it exercises.
uc.POLICIES["test"] = uc.Policy(
    ttl=100, stale_while_revalidate=100, stale_if_error=1000, negative_ttl=10, fresh=200
)
clock = {"now": 1_000_000.0}
calls = {"n": 0}
answer = {"status": 200, "body": b"v1", "raise": None}


async def fetcher():
    calls["n"] += 1
    await asyncio.sleep(0)
    if answer["raise"]:
        raise answer["raise"]
    return answer["status"], answer["body"]


async def get(parts=("k",), **kw):
    return await uc.fetch("test", "t", parts, fetcher, **kw)


async def main():
    pass
    with (
        tempfile.TemporaryDirectory() as d,
        patch.object(settings, "upstream_cache_path", str(Path(d) / "c.db")),
        patch.object(settings, "upstream_cache", "on"),
        patch.object(uc, "_now", lambda: clock["now"]),
    ):
        e = await get()
        expect((e.body, e.cached, calls["n"]) == (b"v1", False, 1))
        e = await get()
        expect((e.body, e.cached, e.stale, calls["n"]) == (b"v1", True, False, 1))
        expect("age 0s" in e.retrieved_text() and "stale" not in e.retrieved_text())

        # fresh bypasses, and a different key or scope is a different entry.
        answer["body"] = b"v2"
        expect((await get(fresh=True)).body == b"v2" and calls["n"] == 2)
        expect((await get(("other",))).body == b"v2" and calls["n"] == 3)
        expect((await get(scope="alice")).body == b"v2" and calls["n"] == 4)

        # Past the TTL: the stale entry answers now, a refresh runs behind it.
        clock["now"] += 150
        answer["body"] = b"v3"
        e = await get()
        check_true(e, (e.body, e.stale, e.cached) == (b"v2", True, True))
        expect("stale" in e.retrieved_text() and "2m" in e.retrieved_text())
        await asyncio.gather(*uc.revalidations)  # the refresh behind the stale answer; no timing
        expect(calls["n"] == 5)
        e = await get()
        expect((e.body, e.stale) == (b"v3", False))

        # Past the grace too, and the upstream is down: stale-if-error answers.
        clock["now"] += 250
        answer["raise"] = ConnectionError("down")
        e = await get()
        expect((e.body, e.stale) == (b"v3", True))
        # A 503 counts as down as well; a 403 does not (it is the answer).
        answer["raise"] = None
        answer["status"] = 503
        expect((await get()).body == b"v3")
        answer["status"] = 403
        e = await get()
        expect((e.status, e.cached) == (403, False))
        expect((await get()).cached is False)  # never stored

        # Beyond stale-if-error the failure propagates.
        clock["now"] += 2000
        answer["raise"] = ConnectionError("down")
        try:
            await get()
        except ConnectionError:
            pass
        else:
            raise AssertionError("served from beyond stale-if-error")
        answer["raise"] = None

        # Negatives are remembered briefly.
        answer["status"] = 404
        before = calls["n"]
        e = await get(("missing",))
        expect(e.negative and calls["n"] == before + 1)
        e = await get(("missing",))
        expect(e.negative and e.cached and calls["n"] == before + 1)
        clock["now"] += 20
        e = await get(("missing",))
        expect(e.negative and e.stale)  # served stale, refreshed behind
        await asyncio.gather(*uc.revalidations)  # the refresh behind the stale answer; no timing
        expect(calls["n"] == before + 2)

        # Concurrent identical calls share one upstream fetch.
        answer["status"] = 200
        before = calls["n"]
        results = await asyncio.gather(*(get(("burst",)) for _ in range(5)))
        expect(calls["n"] == before + 1 and {r.body for r in results} == {b"v3"})
        expect(uc.counters[("t", "coalesced")] == 4)

        # The same, with the interleaving that made the check above flaky under boot
        # load: every cache read after the first is slow, so it would come back "not
        # cached" after the first caller had fetched, stored and finished. Callers join
        # before reading, so there is still one upstream fetch.
        real_load, reads = uc._load, {"n": 0}

        def slow_load(*args):
            reads["n"] += 1
            if reads["n"] > 1:
                import time

                time.sleep(0.05)
            return real_load(*args)

        before = calls["n"]
        with patch.object(uc, "_load", slow_load):
            results = await asyncio.gather(*(get(("slow-read",)) for _ in range(5)))
        check_true(
            ("upstream fetches", calls["n"] - before, "cache reads", reads["n"]),
            calls["n"] == before + 1 and reads["n"] == 1,
        )

        # Switched off: every call goes upstream and nothing is stored.
        with patch.object(settings, "upstream_cache", "off"):
            before = calls["n"]
            e = await get(("off",))
            await get(("off",))
            expect(calls["n"] == before + 2 and e.cached is False)

        expect(uc.prune() >= 0)

        # The byte budget holds: oldest-to-expire rows go, the newest stays, and a
        # body too large for the budget is simply not kept.
        answer["status"] = 200
        with patch.object(settings, "upstream_cache_max_mb", 1):
            answer["body"] = b"x" * 200_000
            for i in range(6):
                await get((f"big{i}",), fresh=True)
            with uc._connect() as conn:
                used, n = conn.execute(
                    "SELECT SUM(LENGTH(body)), COUNT(*) FROM upstream"
                ).fetchone()
            check_true(used, used <= 1024 * 1024)
            check_true("newest row was evicted", (await get(("big5",))).cached)
            expect(uc.counters[("*", "evicted")] >= 1)
            answer["body"] = b"y" * 400_000  # over a quarter of the budget
            await get(("huge",), fresh=True)
            expect((await get(("huge",))).cached is False)
        answer["body"] = b"v3"

        # Background refreshes finish before the loop closes.
        pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
        await asyncio.gather(*pending, return_exceptions=True)


asyncio.run(main())
raise SystemExit(summary())
