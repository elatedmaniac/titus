"""Gated catalog tools ask through discord-link records when server approvals are on."""

from _check import check_true, expect, summary  # noqa: E402

import asyncio
from dataclasses import replace
from unittest.mock import AsyncMock, patch

import httpx

import fakes  # noqa: E402
from app import identity, tool_catalog, toolauthz, tools
from app.config import settings
from app.context import RequestContext, bind

GRAPH = "0FF0C972-BCCA-470F-A26E-607CA24D1AC9"
base = RequestContext(
    google_email="eval@example.com",
    discord_id="1",
    channel_id="2",
    thread_id="2",
    is_admin=True,
    exec_preapproved=False,
    request_approval=AsyncMock(return_value=True),
    emit_file=AsyncMock(),
    tier="admin",
    request_id="r1",
)


class Fake:
    """discord-link's approval routes, recorded."""

    def __init__(self, state="pending", fail=None):
        self.state, self.fail = state, fail
        self.opened, self.decided = [], []

    async def approval_open(self, discord_id, tool, args, bind, *, workspace, origin):
        if self.fail:
            raise self.fail
        self.opened.append(
            {"tool": tool, "args": args, "bind": bind, "workspace": workspace, "origin": origin}
        )
        return {"id": "APR-00000000000a", "state": self.state}

    async def approval_decide(self, approval_id, discord_id, approve):
        self.decided.append((approval_id, discord_id, approve))
        return {"id": approval_id, "state": "approved" if approve else "declined"}

    async def aclose(self):
        pass


async def run(fake, ctx, name, args, *, on=True):
    with (
        bind(ctx),
        patch.object(settings, "server_approvals", on),
        fakes.setting("tool_catalog", "enforce"),
        patch.object(settings, "public_corpus_owner", "eval@example.com"),
        patch.object(identity, "LinkClient", lambda: fake),
        patch.object(tools, "_ticket_for_thread", AsyncMock(return_value={"id": "TKT-0013"})),
    ):
        mark = tool_catalog.current_approval.set(None)
        try:
            result = await tools.authorize(name, args)
            return result, tool_catalog.current_approval.get()
        finally:
            tool_catalog.current_approval.reset(mark)


async def main():
    toolauthz.load_policy()

    # Discord, approved: the record is decided by the clicker and spent by this call.
    fake = Fake()
    ctx = replace(base, request_approval=AsyncMock(return_value=True))
    result, spent = await run(fake, ctx, "rag_delete", {"doc_id": "d-91", "scope": "private"})
    expect(result is None and spent == "APR-00000000000a")
    expect(fake.opened[0]["bind"] == {"doc_id": "d-91"})
    expect(fake.opened[0]["origin"] == "discord")
    expect(fake.decided == [("APR-00000000000a", "1", True)])
    expect("APR-00000000000a" in ctx.request_approval.await_args.args[0].title)

    # Declined: recorded as declined; the same call is then refused without asking.
    fake = Fake()
    ctx = replace(base, request_approval=AsyncMock(return_value=False), declined=set())
    result, spent = await run(fake, ctx, "rag_delete", {"doc_id": "d-91", "scope": "private"})
    expect(isinstance(result, tools.Failure) and spent is None)
    expect(fake.decided[-1][2] is False)
    again, _ = await run(fake, ctx, "rag_delete", {"doc_id": "d-91", "scope": "private"})
    expect(isinstance(again, tools.Failure) and ctx.request_approval.await_count == 1)

    # A card that timed out leaves the record pending (not declined), and says so.
    fake = Fake()
    ctx = replace(base, request_approval=AsyncMock(return_value=False), declined=set())
    ctx.loop.timed_out_records.add("APR-00000000000a")
    result, spent = await run(fake, ctx, "rag_delete", {"doc_id": "d-91", "scope": "private"})
    check_true(result, isinstance(result, tools.Failure) and result.outcome == "pending")
    expect("still pending" in str(result) and not fake.decided and spent is None)
    expect(ctx.request_approval.await_args.args[0].record == "APR-00000000000a")

    # A record declined on the record itself (/approvals) refuses without a card.
    fake = Fake(state="declined")
    ctx = replace(base, request_approval=AsyncMock(return_value=True), declined=set())
    result, spent = await run(fake, ctx, "rag_delete", {"doc_id": "d-91", "scope": "private"})
    expect(isinstance(result, tools.Failure) and result.outcome == "declined")
    expect(not ctx.request_approval.await_count and not fake.decided)

    # The bridge: nobody can click, so the record waits for /approvals.
    fake = Fake()
    bridge = replace(base, approvals_available=False, request_approval=AsyncMock())
    result, spent = await run(fake, bridge, "rag_delete", {"doc_id": "d-91", "scope": "private"})
    expect(isinstance(result, tools.Failure) and "APR-00000000000a" in str(result))
    expect(fake.opened[0]["origin"] == "bridge" and not bridge.request_approval.await_count)
    # ...and once approved there, the same call spends it without asking.
    fake = Fake(state="approved")
    result, spent = await run(fake, bridge, "rag_delete", {"doc_id": "d-91", "scope": "private"})
    expect(result is None and spent == "APR-00000000000a" and not fake.decided)

    # Values are pinned as the handler will send them.
    fake = Fake()
    await run(fake, base, "rag_ingest_arxiv", {"arxiv_id": "arXiv:2505.03275v2"})
    expect(fake.opened[0]["bind"]["url"].startswith("https://arxiv.org/pdf/2505.03275"))
    check_true("scope resolved", fake.opened[0]["args"]["scope"] in {"shared", "private"})
    await run(
        fake, base, "graph_write", {"graph_id": GRAPH, "cypher": "CREATE (n)", "request_id": GRAPH}
    )
    expect(
        fake.opened[1]["bind"]
        == {
            "resource_id": GRAPH.lower(),
            "cypher": "CREATE (n)",
            "parameters": {},
        }
    )
    expect(fake.opened[1]["args"]["graph_id"] == GRAPH.lower())
    await run(fake, base, "ticket_close", {"outcome": "done-when met"})
    expect(fake.opened[2]["bind"] == {"ticket": "TKT-0013"})

    # Fail closed: an unreachable approval service runs nothing; a refusal says why.
    down = Fake(fail=httpx.ConnectError("down"))
    result, spent = await run(down, base, "rag_delete", {"doc_id": "d-91", "scope": "private"})
    expect(isinstance(result, tools.Failure) and result.outcome == "unavailable" and spent is None)
    refused = Fake(fail=identity.ApprovalRefused(403))
    result, _ = await run(
        refused, base, "rag_ingest_url", {"url": "https://example.org", "scope": "shared"}
    )
    expect(str(result) == tools.CURATOR_ONLY_SHARED)

    # Mismatched discord_id: the record belongs to another Discord user. discord-link
    # refuses (403) whichever side the mismatch shows on; nothing runs and nothing is spent.
    class Owned(Fake):
        def __init__(self, state, owner="1"):
            super().__init__(state)
            self.owner, self.ids = owner, []

        async def approval_open(self, discord_id, tool, args, bind, *, workspace, origin):
            self.ids.append(discord_id)
            if self.state == "approved" and discord_id != self.owner:
                raise identity.ApprovalRefused(403)
            return await super().approval_open(
                discord_id, tool, args, bind, workspace=workspace, origin=origin
            )

        async def approval_decide(self, approval_id, discord_id, approve):
            self.ids.append(discord_id)
            if discord_id != self.owner:
                raise identity.ApprovalRefused(403)
            return await super().approval_decide(approval_id, discord_id, approve)

    intruder = replace(
        base, discord_id="77", request_approval=AsyncMock(return_value=True), declined=set()
    )
    owned = Owned("pending")
    result, spent = await run(owned, intruder, "rag_delete", {"doc_id": "d-91", "scope": "private"})
    check_true(
        "mismatched discord_id: a decision on someone else's record is refused",
        isinstance(result, tools.Failure) and result.outcome == "refused",
    )
    check_true(
        "...nothing is spent and nothing was recorded as decided",
        spent is None and not owned.decided,
    )
    check_true("...and both calls carried the caller's own discord_id", owned.ids == ["77", "77"])
    owned = Owned("approved")
    result, spent = await run(owned, intruder, "rag_delete", {"doc_id": "d-91", "scope": "private"})
    check_true(
        "mismatched discord_id: another user's approved record cannot be spent",
        isinstance(result, tools.Failure) and spent is None,
    )

    # Off: the bot's own card, no record.
    fake = Fake()
    ctx = replace(base, request_approval=AsyncMock(return_value=True))
    result, spent = await run(
        fake, ctx, "rag_delete", {"doc_id": "d-91", "scope": "private"}, on=False
    )
    expect(result is None and spent is None and not fake.opened)


async def approval_scope():
    """An approval spent by one call never reaches the next, however the call ends."""
    from app import agent
    from tests.boot import fakes

    seen = []

    async def spy(**_):
        seen.append(tool_catalog.current_approval.get())
        return "ok"

    async def boom(**_):
        seen.append(tool_catalog.current_approval.get())
        raise RuntimeError("tool failed")

    for name, fn in (("_a_spy", spy), ("_a_boom", boom)):
        agent.DISPATCH[name] = fn
        tools.TOOL_TIER[name] = "reader"
        fakes.declare_tools(**{name: "reader"})

    async def grant(name, args, resumed=False):
        tool_catalog.current_approval.set("APR-00000000000a")  # what _server_approval does
        return

    with bind(base), patch.object(tools, "authorize", grant):
        await agent._run_tool("_a_spy", {}, "u1")
        check_true("cleared after a call", tool_catalog.current_approval.get() is None)
        await agent._run_tool("_a_boom", {}, "u2")
        check_true("cleared after a failing call", tool_catalog.current_approval.get() is None)
    check_true(seen, seen == ["APR-00000000000a", "APR-00000000000a"])
    with bind(base), patch.object(tools, "authorize", AsyncMock(return_value=None)):
        tool_catalog.current_approval.set("APR-stale")
        seen.clear()
        await agent._run_tool("_a_spy", {}, "u3")
    check_true("a stale id from outside the call is never seen by the handler", seen == [None])


asyncio.run(main())


def merged_approval_record_watch():
    """Folded in from approval_record_watch_test.py: A server-gated approval card is settled by a decision on its discord-link record, and a"""
    print("\n── approval_record_watch_test ──")
    from _check import run_cases  # noqa: F401

    import os
    import unittest
    from types import SimpleNamespace as NS
    from unittest.mock import AsyncMock, patch

    os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

    from app import bot  # noqa: E402
    from app.context import Approval, RequestContext  # noqa: E402

    class Link:
        def __init__(self, states):
            self.states, self.calls = states, 0

        async def approval_list(self, discord_id):
            self.calls += 1
            state = self.states[min(self.calls, len(self.states)) - 1]
            return [{"id": "APR-1", "state": state}]

    class RecordWatch(unittest.IsolatedAsyncioTestCase):
        async def test_a_decision_on_the_record_settles_the_card(self):
            view = bot.ApprovalView(7, timeout=30)
            view.message = NS(edit=AsyncMock())
            link = Link(["pending", "approved"])
            with patch.object(bot, "RECORD_POLL_SECONDS", 0.001):
                await bot._watch_record(view, "APR-1", "7", link)
            self.assertTrue(view.result)
            self.assertTrue(view.is_finished())
            self.assertIn("Approved via /approvals", view.message.edit.call_args.kwargs["content"])
            self.assertEqual(link.calls, 2)

        async def test_a_click_first_means_the_watcher_does_nothing(self):
            view = bot.ApprovalView(7, timeout=30)
            view.message = NS(edit=AsyncMock())
            view.result = False
            view.stop()
            link = Link(["approved"])
            with patch.object(bot, "RECORD_POLL_SECONDS", 0.001):
                await bot._watch_record(view, "APR-1", "7", link)
            self.assertEqual(link.calls, 0)
            self.assertFalse(view.result)

        async def test_resolve_remembers_a_timed_out_record(self):
            ctx = RequestContext(
                "owner@example.com",
                "7",
                "11",
                "11",
                False,
                False,
                AsyncMock(return_value=True),
                AsyncMock(),
                request_id="r",
                tier="operator",
            )
            card = NS(edit=AsyncMock())
            thread = NS(send=AsyncMock(return_value=card), id=11)
            message = NS(author=NS(id=7))
            pending = NS(
                id="i1", reason=Approval("Run this Cypher? (APR-1)", "MERGE (n)", record="APR-1")
            )
            with (
                patch.object(bot.ApprovalView, "wait", AsyncMock(return_value=True)),
                patch.object(bot, "_watch_record", AsyncMock()),
                patch.object(bot, "bot", NS(link=object())),
            ):
                answers = await bot._resolve(message, thread, "r", [pending], timeout=1, ctx=ctx)
            self.assertEqual(answers, {"i1": False})
            self.assertEqual(ctx.loop.timed_out_records, {"APR-1"})
            self.assertIn("still pending", card.edit.call_args.kwargs["content"])

    run_cases(RecordWatch)


from _check import section as _section  # noqa: E402

_section(merged_approval_record_watch)
asyncio.run(approval_scope())
raise SystemExit(summary())
