"""Approval by SUSPENSION: the turn ends at the card and a later leg resumes it."""

import asyncio
import io
import json
import logging
import os
import sys

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")
# Curated corpus tools require a configured curator; this suite acts as it.
os.environ.setdefault("DISCORD_PUBLIC_CORPUS_OWNER", "max@x.io")

from _check import check, summary  # noqa: E402
from _scripted import ScriptedModel, text_turn as _text_turn, tool_turn as _tool_turn  # noqa: E402

from app import agent, tools  # noqa: E402
from app import bot as bot_mod  # noqa: E402
from app.config import settings  # noqa: E402
from app.context import Approval, RequestContext, bind  # noqa: E402
from app import toolauthz  # noqa: E402
import fakes as bot_fakes  # noqa: E402 — sibling module; drive() needs it at module scope

toolauthz.load_policy()


# ── a scripted model ─────────────────────────────────────────────────────────


def _batch_turn(calls):
    """One assistant message carrying SEVERAL tool uses: `[(name, args, tid), ...]`."""
    events = [{"messageStart": {"role": "assistant"}}]
    for name, args, tid in calls:
        events += [
            {"contentBlockStart": {"start": {"toolUse": {"toolUseId": tid, "name": name}}}},
            {"contentBlockDelta": {"delta": {"toolUse": {"input": json.dumps(args)}}}},
            {"contentBlockStop": {}},
        ]
    events.append({"messageStop": {"stopReason": "tool_use"}})
    return events


def ctx(rid="int000000000"):
    """A context whose approver is the PRODUCTION one: it raises an interrupt."""

    async def ask(item: Approval) -> bool:
        handle = agent.interruptible()
        if handle is None:
            return False
        return bool(handle.interrupt(item.kind, reason=item))

    async def no_file(_n, _b):
        return None

    return RequestContext(
        google_email="max@x.io",
        discord_id="1",
        channel_id="1",
        thread_id="1",
        is_admin=False,
        exec_preapproved=False,
        request_approval=ask,
        emit_file=no_file,
        request_id=rid,
        tier="admin",
    )


buf = io.StringIO()


def capture():
    logging.getLogger().handlers.clear()
    h = logging.StreamHandler(buf)
    h.setFormatter(logging.Formatter("%(name)s|%(message)s"))
    logging.getLogger().addHandler(h)
    logging.getLogger().setLevel(logging.INFO)


def logs():
    return buf.getvalue().splitlines()


def drive(turns, dispatch, answer=True, max_legs=6):
    """Run one message to completion, answering every card with `answer`."""

    async def go():
        real_model, real_dispatch = agent._model, agent.DISPATCH
        agent._model = lambda: ScriptedModel(turns)
        agent.DISPATCH.clear()
        agent.DISPATCH.update(dispatch)
        tools.DISPATCH.clear()
        tools.DISPATCH.update(dispatch)
        bot_fakes.declare_tools(**dict.fromkeys(dispatch, "operator"))
        c = ctx()
        cards, legs = [], 1
        try:
            with bind(c):
                result = await agent.run([], "go")
            while result.suspended and legs < max_legs:
                cards += [i.reason for i in result.interrupts]
                answers = {i.id: answer for i in result.interrupts}
                legs += 1
                with bind(c):
                    result = await agent.resume(result, answers)
        finally:
            agent._model = real_model
            agent.DISPATCH.clear()
            agent.DISPATCH.update(real_dispatch)
            tools.DISPATCH.clear()
            tools.DISPATCH.update(real_dispatch)
        return result, cards, legs, c

    return asyncio.run(go())


def main():
    capture()
    print("approval by suspension\n")
    settings.metered_calls_per_run = 1

    # ── 1: a gated call SUSPENDS the turn rather than blocking in it ─────────
    ran = []

    async def gated(**kw):
        ran.append(kw)
        return "did it"

    result, cards, legs, c = drive(
        [_tool_turn("rag_delete", {"doc_id": "abc123"}), _text_turn("deleted it")],
        {"rag_delete": gated},
    )
    check("1. a gated call suspends the turn instead of blocking inside it", legs, 2)
    check("1b. ...and the human was shown exactly one card", len(cards), 1)
    check("1c. ...phrased by the tool, not by the loop", isinstance(cards[0], Approval))
    check("1d. an approved call then RUNS", ran, [{"doc_id": "abc123"}])
    check("1e. ...and the turn finishes normally", result.stop_reason, "end_turn")

    # ── 2: the suspension is visible in the log, once ────────────────────────
    check(
        "2. the suspension is recorded for the rid",
        sum(1 for line in logs() if "turn suspended" in line and "int000000000" in line),
        1,
    )
    check(
        "2b. the `tool` line is emitted once, not once per leg",
        sum(1 for line in logs() if "|tool rid=int000000000 " in line and "rag_delete" in line),
        1,
    )
    check(
        "2c. ...and so is tool_done",
        sum(1 for line in logs() if "tool_done" in line and "rag_delete" in line),
        1,
    )

    # ── 3: DECLINING. The tool must not run, and the model must be told ──────
    ran.clear()
    result, cards, legs, c = drive(
        [_tool_turn("rag_delete", {"doc_id": "abc123"}), _text_turn("ok, I won't")],
        {"rag_delete": gated},
        answer=False,
    )
    check("3. a declined call does NOT run", ran, [])
    check("3b. ...and still finishes the turn rather than hanging", result.stop_reason, "end_turn")
    check("3c. the refusal is recorded so a retry is suppressed", len(c.declined), 1)

    # ── 4: THE THROTTLE MUST NOT COUNT A RESUME AS A REPEAT ──────────────────
    ran.clear()
    result, cards, legs, c = drive(
        [
            _tool_turn("rag_delete", {"doc_id": "same"}, tid="a"),
            _tool_turn("rag_delete", {"doc_id": "same"}, tid="b"),
            _text_turn("done"),
        ],
        {"rag_delete": gated},
    )
    check("4. one approved call counts ONCE against the repeat throttle", len(ran), 2)
    check(
        "4b. ...so a resumed call is never reported as throttled",
        any("outcome=throttled" in line for line in logs()[-40:]),
        False,
    )

    # ── 5: THE METERED BUDGET MUST NOT CHARGE TWICE ─────────────────────────
    paid = []

    async def metered(**kw):
        paid.append(kw)
        return "results"

    settings.metered_calls_per_run = 0
    result, cards, legs, c = drive(
        [_tool_turn("web_search", {"query": "one"}, tid="w1"), _text_turn("done")],
        {"web_search": metered},
    )
    settings.metered_calls_per_run = 1
    check("5. exceeding the paid budget suspends the turn", legs, 2)
    check("5b. ...and asks with the BUDGET card, not the tool's", cards[0].kind, "budget")
    check("5c. one paid call is charged ONCE across both legs", c.spend["metered"], 1)
    check("5d. ...and the approved call ran exactly once", len(paid), 1)

    # ── 6: two asks from ONE tool call must not collide ──────────────────────
    check(
        "6. the budget card and a tool card are named differently",
        Approval("t", "d").kind != Approval("t", "d", kind="budget").kind,
    )

    # ── 7: FAIL CLOSED with nothing to suspend ──────────────────────────────
    async def outside():
        c = ctx()
        with bind(c):
            check("7. no interrupt handle outside a tool call", agent.interruptible(), None)
            check(
                "7b. ...so an approval request is refused, not granted",
                await c.request_approval(Approval("🔐 do it?", "x")),
                False,
            )

    asyncio.run(outside())

    # ── 8: the browser lease is HELD across a suspension ────────────────────
    async def lease():
        check("8. abandon() hands the browser back", await agent.abandon("nobody") is None)

    asyncio.run(lease())
    released: list[str] = []

    async def fake_release(rid):
        released.append(rid)

    _real_release = agent.browser.release
    agent.browser.release = fake_release
    try:
        released.clear()
        drive(
            [_tool_turn("rag_delete", {"doc_id": "d"}), _text_turn("done")],
            {"rag_delete": gated},
        )
        check("8b. an approved turn releases the browser exactly once", len(released), 1)

        released.clear()
        res, _c, _l, _x = drive(
            [_tool_turn("rag_delete", {"doc_id": "d"}), _text_turn("done")],
            {"rag_delete": gated},
            max_legs=1,  # stop AT the card, as an abandoned turn does
        )
        check("8c. a turn left suspended has NOT released it", released, [])
        check("8d. ...and it is still resumable", res.suspended, True)
        asyncio.run(agent.abandon("int000000000"))
        check("8e. abandon() is what finally hands it back", len(released), 1)
    finally:
        agent.browser.release = _real_release

    # ── 9: THE CARD ITSELF. A timed-out view must take its buttons down ─────

    async def card():
        view = bot_mod.ApprovalView(author_id=7, timeout=0.05)
        msg = bot_fakes.FakeMessage()
        view.message = msg
        await view.on_timeout()
        check("9. a timed-out card edits its own message", msg.edits, 1)
        check("9b. ...and removes the buttons, so nothing is clickable", msg.last_view, None)
        check("9c. ...and says so rather than going silent", "Timed out" in msg.last_content)
        check("9d. ...and reports no answer", view.result, None)

        # A stale or double click must still be ACKNOWLEDGED within Discord's
        # three seconds, or the user sees the same error the timeout caused.
        answered = bot_mod.ApprovalView(author_id=7)
        answered.message = bot_fakes.FakeMessage()
        i1 = bot_fakes.FakeInteraction(user_id=7)
        approve_btn = next(c for c in answered.children if getattr(c, "label", "") == "Approve")
        await approve_btn.callback(i1)
        check("9e. a click is acknowledged by editing the card", i1.acknowledged)
        check("9f. ...and records the answer", answered.result, True)
        i2 = bot_fakes.FakeInteraction(user_id=7)
        ok = await answered.interaction_check(i2)
        check("9g. a SECOND click is refused", ok, False)
        check("9h. ...but still acknowledged, so Discord shows no error", i2.acknowledged)

        # And somebody else's click is refused AND acknowledged.
        other = bot_fakes.FakeInteraction(user_id=99)
        ok = await bot_mod.ApprovalView(author_id=7).interaction_check(other)
        check("9i. only the person who asked may answer", ok, False)
        check("9j. ...and their click is acknowledged too", other.acknowledged)

    asyncio.run(card())

    # ── 10: A REFUSAL MUST NOT READ AS "TOOLS ARE OFF" ──────────────────────
    async def wording():
        c = ctx()
        with bind(c):
            first = tools._declined("web_fetch", c, Approval("🔐 fetch?", "https://x.test/p.md"))
            c.declined.add(tools._decline_key("web_fetch", "https://x.test/p.md"))
            again = tools._already_declined("web_fetch", c, "https://x.test/p.md")
        for label, text in (("the first refusal", first), ("a suppressed retry", again)):
            low = str(text).lower()
            check(f"10. {label} says other tools still work", "still works" in low)
            check(
                f"10b. {label} scopes 'do not retry' to the action, not to tools",
                "do not retry this" in low or "do not retry that" in low,
            )
            check(
                f"10c. {label} never claims tools are blocked",
                not any(p in low for p in ("are blocked", "no access to tools", "tools are off")),
            )

    asyncio.run(wording())

    low = agent.SYSTEM.lower()
    check(
        "10d. the system prompt forbids claiming tools are unavailable",
        "never say that your tools are unavailable" in low,
    )
    check(
        "10e. ...and tells it to ignore its OWN earlier claim, which replay feeds back",
        "that was wrong" in low,
    )

    # ── 11: THE MECHANISM, as opposed to the two rules above ────────────────
    check(
        "11. the claim is detected",
        tools.claims_tools_blocked(
            "Tool calls are blocked in this context, so I can't query the RAG database"
        ),
    )
    check("11b. ...in either phrasing", tools.claims_tools_blocked("my tools are disabled here"))
    check(
        "11c. ...and an ordinary answer about tools is NOT flagged",
        tools.claims_tools_blocked("I used rag_search and the library has three papers on it"),
        False,
    )

    # A turn that says it AND called nothing is retried once, automatically.
    async def never(**kw):  # a tool the model declines to call
        return "unused"

    result, cards, legs, c = drive(
        [
            _text_turn("Tool calls are blocked in this context, so I can't query the corpus."),
            _text_turn("The library has three papers on it."),
        ],
        {"rag_search": never},
    )
    check(
        "11d. a blocked-claim answer with NO tool calls is retried",
        agent.without_ledger(result.text),
        "The library has three papers on it.",
    )
    check(
        "11e. ...and the retry is logged, so it stays countable",
        any("claimed tools were blocked" in line for line in logs()[-30:]),
    )

    result, cards, legs, c = drive(
        [
            _tool_turn("rag_search", {"query": "x"}, tid="s1"),
            _text_turn("I searched. Some tools are disabled for you, though."),
        ],
        {"rag_search": never},
    )
    check(
        "11f. a turn that CALLED a tool is never retried on a text match",
        agent.without_ledger(result.text),
        "I searched. Some tools are disabled for you, though.",
    )

    # ── 12: and the claim cannot feed itself back through history ───────────
    check(
        "12. replay drops an assistant turn claiming tools were blocked",
        [t["content"] for t in _replayed(bot_mod)],
        ["find papers", "thanks", "Two papers found.", "more"],
    )

    # ── 13: a BATCH of gated calls suspends ONCE, with every card ───────────
    ran.clear()
    result, cards, legs, c = drive(
        [
            _batch_turn(
                [("rag_delete", {"doc_id": "one"}, "b1"), ("rag_delete", {"doc_id": "two"}, "b2")]
            ),
            _text_turn("both done"),
        ],
        {"rag_delete": gated},
    )
    check("13. two gated calls in one batch suspend the turn ONCE", legs, 2)
    check("13b. ...and the human is shown BOTH cards in that suspension", len(cards), 2)
    check(
        "13c. ...and both approved calls then run, each once",
        sorted(r["doc_id"] for r in ran),
        ["one", "two"],
    )
    check("13d. ...and the turn finishes", result.stop_reason, "end_turn")

    return summary()


def _replayed(bot_mod):
    """Replay a thread whose middle bot turn claims its tools are disabled."""
    import asyncio
    from unittest.mock import patch
    from types import SimpleNamespace as NS

    import discord

    def msg(mid, text, bot=False):
        return NS(id=mid, content=text, role_mentions=[],
                  author=NS(id=9 if bot else 1, bot=bot, display_name="A"))  # fmt: skip

    class Thread:
        id = 100
        type = discord.ChannelType.private_thread
        parent = None

        async def history(self, *, limit, before, oldest_first):
            rows = [msg(101, "find papers"), msg(102, "Some tools are disabled for you.", True),
                    msg(103, "thanks"), msg(104, "Two papers found.", True), msg(105, "more")]  # fmt: skip
            for m in sorted(rows, key=lambda m: m.id, reverse=not oldest_first)[:limit]:
                yield m

    with patch.object(bot_mod.bot._connection, "user", NS(id=9)):
        return asyncio.run(bot_mod.replay(Thread(), None))


def merged_approval_cap():
    """Folded in from approval_cap_test.py: The per-turn approval cap: chat messages keep the small one, goal runs get their own,"""
    print("\n── approval_cap_test ──")
    from _check import run_cases  # noqa: E402

    import contextlib
    import os
    import unittest
    from types import SimpleNamespace as NS
    from unittest.mock import AsyncMock, patch

    os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

    from app import bot, goal_runtime  # noqa: E402
    from app.config import settings  # noqa: E402
    from app.context import RequestContext  # noqa: E402

    def context():
        return RequestContext(
            "owner@example.com",
            "7",
            "11",
            "11",
            False,
            False,
            AsyncMock(return_value=True),
            AsyncMock(),
            request_id="request",
            tier="operator",
        )

    class ApprovalCap(unittest.IsolatedAsyncioTestCase):
        async def drive(self, ctx):
            suspended = NS(suspended=True, interrupts=[object()])
            thread = NS(send=AsyncMock(), typing=lambda: contextlib.nullcontext())
            with (
                patch.object(bot.agent, "run", AsyncMock(return_value=suspended)),
                patch.object(bot.agent, "resume", AsyncMock(return_value=suspended)) as resume,
                patch.object(bot.agent, "abandon", AsyncMock()) as abandon,
                patch.object(bot, "_resolve", AsyncMock(return_value={})),
                patch.object(goal_runtime, "end", AsyncMock()) as end,
                patch.object(settings, "max_approvals_per_message", 2),
                patch.object(settings, "goal_approvals_per_run", 5),
            ):
                result = await bot.drive(NS(author=NS(id=7)), ctx, thread, [], "go", "rid", 0.0)
            return (
                result,
                resume.await_count,
                abandon.await_count,
                end.await_count,
                thread.send.call_args.args[0],
            )

        async def test_chat_turns_keep_the_small_cap(self):
            result, resumes, abandoned, ended, note = await self.drive(context())
            self.assertEqual((result, resumes, abandoned, ended), (None, 2, 1, 0))
            self.assertIn("2 approval rounds", note)
            self.assertIn("narrower", note)

        async def test_goal_runs_get_their_own_cap_and_release_the_lease(self):
            ctx = context()
            ctx.loop.goal_run = object()
            result, resumes, abandoned, ended, note = await self.drive(ctx)
            self.assertEqual((result, resumes, abandoned, ended), (None, 5, 1, 1))
            self.assertIn("5 approval rounds", note)
            self.assertIn("next unattended run continues", note)

    run_cases(ApprovalCap)


from _check import section as _section  # noqa: E402

_section(merged_approval_cap)
if __name__ == "__main__":
    sys.exit(main())
