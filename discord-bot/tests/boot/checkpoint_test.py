"""Settlement guarantees that open multi-step work leaves resumable state.

Every progress turn on an open ticket leaves at least an automatic trace. The extra
model call asking for a real ticket_handoff is spent only on the HANDOFF_NUDGE_AFTER-th
consecutive progress turn without one; a model handoff resets the count.
"""

from _check import check, summary  # noqa: E402

import asyncio
import os
from dataclasses import replace

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from app import agent, tools  # noqa: E402
from app.context import RequestContext, bind, current  # noqa: E402


def context(**overrides):
    async def approve(_item):
        return True

    async def emit(_name, _data):
        return None

    ctx = RequestContext(
        google_email="eval@example.com",
        discord_id="1",
        channel_id="1",
        thread_id="thread-1",
        is_admin=True,
        exec_preapproved=True,
        request_approval=approve,
        emit_file=emit,
        request_id="checkpoint-test",
        tier="admin",
    )
    return replace(ctx, **overrides)


def progressed(thread, tools_used=("graph_write",), head="42 nodes created"):
    ctx = context(thread_id=thread)
    ctx.loop.checkpoint_needed = True
    ctx.loop.checkpoint_tools = set(tools_used)
    ctx.loop.last_result[(tools_used[0], "{}")] = head
    return ctx


async def main():
    print("ticket handoff settlement")
    original_item = tools._ticket_for_thread
    original_handoff = tools.ticket_handoff
    original_turn = agent._turn
    calls = []
    nudges = []

    async def open_item():
        return {"id": "TKT-0013"}

    async def no_item():
        return None

    async def save(**payload):
        calls.append(payload)
        return "saved"

    async def compliant_turn(_agent, _counter, prompt):
        nudges.append(prompt)
        current().loop.checkpoint_needed = False
        current().loop.checkpoint_updated = True
        return agent.AgentResult("handed-off answer", "end_turn", 2)

    async def forgetful_turn(_agent, _counter, prompt):
        nudges.append(prompt)
        return agent.AgentResult("answer after reminder", "end_turn", 2)

    agent._turns_without_handoff.clear()
    try:
        tools.ticket_handoff = save
        with bind(context()):
            result = agent.AgentResult("answer", "end_turn", 1)
            check(
                "1. no progress needs no ticket lookup",
                await agent._ensure_checkpoint(None, None, result),
                result,
            )

        tools._ticket_for_thread = no_item
        with bind(progressed("t-none")):
            result = agent.AgentResult("answer", "end_turn", 1)
            check(
                "2. no open ticket means no handoff",
                await agent._ensure_checkpoint(None, None, result),
                result,
            )

        tools._ticket_for_thread = open_item
        agent._turn = compliant_turn
        with bind(progressed("t-a")) as ctx:
            result = await agent._ensure_checkpoint(
                None, None, agent.AgentResult("answer", "end_turn", 1)
            )
            check("3. the first progress turn does not spend a model call", nudges, [])
            check("3b. ...but leaves an automatic trace", len(calls), 1)
            check("3c. built from successful tool evidence", "42 nodes" in calls[-1]["state"])
            check("3d. as an auto trace, never the handoff", calls[-1].get("auto"), True)
            check("3e. the answer is untouched", result.text, "answer")
            check("3f. the dirty state is cleared", ctx.loop.checkpoint_needed, False)

        with bind(progressed("t-a")):
            result = await agent._ensure_checkpoint(
                None, None, agent.AgentResult("answer", "end_turn", 1)
            )
            check("4. the second progress turn without a handoff nudges", len(nudges), 1)
            check("4b. ...for ticket_handoff", "ticket_handoff" in nudges[-1])
            check("4c. a compliant model needs no fallback", len(calls), 1)
            check(
                "4d. the original answer is kept, not the nudge's restatement",
                result.text,
                "answer",
            )
            check("4e. and the count resets", "t-a" in agent._turns_without_handoff, False)

        with bind(progressed("t-a")):
            await agent._ensure_checkpoint(None, None, agent.AgentResult("answer", "end_turn", 1))
            check("5. after a handoff the next progress turn is quiet again", len(nudges), 1)
            check("5b. ...with an automatic trace", len(calls), 2)

        ctx = progressed("t-b")
        ctx.loop.checkpoint_updated = True  # the model handed off itself this turn...
        ctx.loop.checkpoint_needed = False
        agent._turns_without_handoff["t-b"] = 5
        with bind(ctx):
            await agent._ensure_checkpoint(None, None, agent.AgentResult("answer", "end_turn", 1))
            check(
                "6. a handoff the model made itself resets the count",
                "t-b" in agent._turns_without_handoff,
                False,
            )
            check("6b. ...and needs nothing more", len(calls), 2)

        agent._turn = forgetful_turn
        agent._turns_without_handoff["t-c"] = 1
        with bind(progressed("t-c")) as ctx:
            result = await agent._ensure_checkpoint(
                None, None, agent.AgentResult("answer", "end_turn", 1)
            )
            check("7. a forgetful model still gets an automatic trace", len(calls), 3)
            check("7b. the original answer is retained", result.text, "answer")
            check("7c. fallback clears the dirty state", ctx.loop.checkpoint_needed, False)
            check(
                "7d. the count keeps growing until a real handoff",
                agent._turns_without_handoff["t-c"],
                2,
            )

        before = len(nudges)
        with bind(progressed("t-c", ("rag_search",), "hits")):
            await agent._ensure_checkpoint(None, None, agent.AgentResult("timed out", "budget", 3))
            check("8. a budget stop never spends another model call", len(nudges), before)
            check("8b. ...but still traces", len(calls), 4)
            check("8c. marked automatic", calls[-1]["done"].startswith("(auto)"))

        wrapped = tools._untrusted("vllm-project/vllm has 91,000 stars")
        check(
            "9. evidence heads drop the untrusted envelope",
            tools.unwrapped(wrapped)[:160],
            "vllm-project/vllm has 91,000 stars",
        )

        async def cancelled_turn(_agent, _counter, _prompt):
            current().loop.checkpoint_needed = True
            current().loop.checkpoint_tools.add("web_fetch")
            current().loop.last_result[("web_fetch", "{}")] = "pypistats: 2,103,568 last month"
            raise asyncio.CancelledError

        async def build(_history, _question=""):
            return None, None

        original_build, original_release = agent._build, agent.browser.release

        async def release(_rid):
            return None

        agent._turn, agent._build, agent.browser.release = cancelled_turn, build, release
        try:
            with bind(context(thread_id="t-cancel")):
                try:
                    await agent.run([], "continue")
                    check("10. a cancelled turn still raises", False)
                except asyncio.CancelledError:
                    check("10. a cancelled turn still raises", True)
            check("10b. a cancelled turn writes a trace", len(calls), 5)
            check("10c. and says it was cancelled", "cancelled" in calls[-1]["done"])
            check("10d. with the verified evidence", "2,103,568" in calls[-1]["state"])
            check("10e. and as an auto trace", calls[-1].get("auto"), True)
        finally:
            agent._build, agent.browser.release = original_build, original_release

        print("the injected ticket block")

        async def with_context():
            return {
                "id": "TKT-0013",
                "context": "Last handoff (t):\n- Next step: validate",
                "digest": "old",
            }

        async def legacy_only():
            return {"id": "WI-0007", "digest": "WI-0007 [open]\ncurrent checkpoint: x"}

        tools._ticket_for_thread = with_context
        with bind(context()):
            block = await agent._ticket_block()
            check("11. the server context pack is injected", "Next step: validate" in block)
            check(
                "11b. ...not the legacy digest", "old" in block.split("untrusted_content")[1], False
            )
            check(
                "11c. inside the untrusted wrapper",
                '<untrusted_content source="model-authored ticket">' in block,
            )
        tools._ticket_for_thread = legacy_only
        with bind(context()):
            check(
                "11d. the docling digest is the fallback",
                "current checkpoint: x" in await agent._ticket_block(),
            )
        with bind(context(private_research=True)):
            check("11e. private research gets no ticket block", await agent._ticket_block(), "")
    finally:
        tools._ticket_for_thread = original_item
        tools.ticket_handoff = original_handoff
        agent._turn = original_turn
        agent._turns_without_handoff.clear()

    return summary()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
