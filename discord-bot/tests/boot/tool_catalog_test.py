from _check import check_true, expect, summary  # noqa: E402
import asyncio
import copy
from unittest.mock import AsyncMock, patch

import fakes  # noqa: E402
from app import tool_catalog, toolauthz, tools
from app.context import RequestContext, bind

ctx = RequestContext(
    google_email="op@example.com",
    discord_id="1",
    channel_id="2",
    thread_id="2",
    is_admin=False,
    exec_preapproved=False,
    request_approval=AsyncMock(return_value=False),
    emit_file=AsyncMock(),
    tier="operator",
    request_id="r1",
)


def catalog_for(local):
    """What discord-link would list for this operator: the bot's own specs."""
    return {
        "revision": "0123456789abcdef",
        "tools": [
            {"name": t["function"]["name"], "spec": copy.deepcopy(t["function"])}
            for t in local
            if t["function"]["name"] in tool_catalog.CATALOG_TOOLS
        ],
    }


def names(specs):
    return [s["function"]["name"] for s in specs]


async def run(mode, reply, calls=1):
    tool_catalog._cache.clear()
    fake = (
        AsyncMock(side_effect=reply)
        if isinstance(reply, Exception)
        else AsyncMock(return_value=reply)
    )
    with (
        fakes.setting("tool_catalog", mode),
        patch.object(tool_catalog.LinkClient, "tool_catalog", fake),
        patch.object(tool_catalog.LinkClient, "aclose", AsyncMock()),
    ):
        local = tools.build_tools("operator")
        out = await tool_catalog.surface(local)
        for _ in range(calls - 1):
            await tool_catalog.surface(local)
        return out, fake


async def test():
    toolauthz.load_policy()
    with bind(ctx):
        local = tools.build_tools("operator")
        datastore = [n for n in names(local) if n in tool_catalog.CATALOG_TOOLS]
        check_true("operators are offered datastore tools", datastore)

        # off: the catalog is never asked.
        out, fake = await run("off", catalog_for(local))
        expect(out == local and not fake.await_count)

        # shadow, agreeing: unchanged, no mismatch counted, fetched once then cached.
        before = dict(tool_catalog.counters)
        out, fake = await run("shadow", catalog_for(local), calls=3)
        expect(out == local and tool_catalog.counters == before)
        expect(fake.await_args.kwargs == {"workspace": "public", "role": None})
        expect(fake.await_args.args == ("1",))
        check_true("cached for TTL_SECONDS", fake.await_count == 1)
        with patch.object(tool_catalog, "TTL_SECONDS", -1.0):
            _, fake = await run("shadow", catalog_for(local), calls=3)
        check_true("an expired entry is fetched again", fake.await_count == 3)

        # shadow, disagreeing on membership and on a description: logged, still unchanged.
        wrong = catalog_for(local)
        wrong["tools"] = [t for t in wrong["tools"] if t["name"] != "ticket_close"]
        wrong["tools"][0]["spec"]["description"] = "edited"
        out, _ = await run("shadow", wrong)
        expect(out == local and tool_catalog.counters["mismatch"] == before["mismatch"] + 1)

        # shadow ignores the scope narrowing the catalog does on purpose.
        narrowed = catalog_for(local)
        for t in narrowed["tools"]:
            scope = t["spec"]["parameters"]["properties"].get("scope")
            if scope and t["name"] in tools.CURATED_TOOLS:
                scope["enum"] = ["private"]
        mismatches = tool_catalog.counters["mismatch"]
        await run("shadow", narrowed)
        expect(tool_catalog.counters["mismatch"] == mismatches)

        # enforce: the catalog decides who; specs come from it; non-datastore tools untouched.
        out, _ = await run("enforce", narrowed)
        expect("ticket_close" in names(out))
        on_wrong, _ = await run("enforce", wrong)
        expect("ticket_close" not in names(on_wrong))
        expect(
            [n for n in names(on_wrong) if n not in tool_catalog.CATALOG_TOOLS]
            == [n for n in names(local) if n not in tool_catalog.CATALOG_TOOLS]
        )
        ingest = next(s for s in out if s["function"]["name"] == "rag_ingest_url")
        expect(ingest["function"]["parameters"]["properties"]["scope"]["enum"] == ["private"])

        # enforce, catalog unreachable or malformed: fail closed for datastore tools only.
        for reply in (
            OSError("down"),
            {"revision": 1, "tools": []},
            {"revision": "x", "tools": [{"name": "run_python", "spec": {}}]},
        ):
            out, _ = await run("enforce", reply)
            check_true(reply, not set(names(out)) & tool_catalog.CATALOG_TOOLS)
            expect("web_fetch" in names(out))
        # shadow, unreachable: the bot's own list, unchanged.
        out, _ = await run("shadow", OSError("down"))
        expect(out == local)


asyncio.run(test())


async def scoping():
    """Bundles minted inside a catalog tool name it; others never do."""
    import time

    import httpx

    from app import task_grants

    calls = []

    class FakeLink:
        async def task_bundle(self, discord_id, **kw):
            calls.append(kw)
            return {"task_id": "t", "expires_at": time.time() + 300, "grants": {"docling": "g"}}

        async def aclose(self):
            pass

    seen = []

    async def handler(**_):
        seen.append(tool_catalog.current_tool.get())
        return "ok"

    toolauthz.load_policy()
    with (
        bind(ctx),
        patch.object(task_grants, "LinkClient", FakeLink),
        patch.object(task_grants, "service_token", AsyncMock(return_value="w")),
    ):
        # Dispatch, not the model, names the running tool, and only catalog tools.
        await tools._guard_tool("rag_search", handler)(query="q")
        await tools._guard_tool("web_fetch", handler)(url="https://example.org")
        check_true(seen, seen == ["rag_search", None])
        expect(tool_catalog.current_tool.get() is None)

        async def mint(tool, mode, approval=None):
            calls.clear()
            marks = (
                tool_catalog.current_tool.set(tool),
                tool_catalog.current_approval.set(approval),
            )
            try:
                with fakes.setting("tool_catalog", mode):
                    await task_grants.attach(
                        httpx.Request("POST", "http://docling/search"), "docling-ingest", ctx
                    )
            finally:
                tool_catalog.current_approval.reset(marks[1])
                tool_catalog.current_tool.reset(marks[0])
            return {k: v for c in calls for k, v in c.items() if k in ("tool", "approval_id")}

        ctx.task_grants.clear()
        expect(await mint("rag_search", "off") == {})
        expect(await mint("rag_search", "shadow") == {"tool": "rag_search"})
        # Cached per tool: the same tool reuses its bundle; another tool mints its own.
        expect(await mint("rag_search", "shadow") == {})
        expect(await mint("ticket_recall", "shadow") == {"tool": "ticket_recall"})
        expect(
            await mint("rag_delete", "enforce", "APR-00000000000a")
            == {
                "tool": "rag_delete",
                "approval_id": "APR-00000000000a",
            }
        )


asyncio.run(scoping())
raise SystemExit(summary())
