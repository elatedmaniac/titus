"""What the agent loop does when things go WRONG."""

from _check import check, summary  # noqa: E402

import asyncio
import io
import logging
import os
import sys
from unittest.mock import patch

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from _scripted import ScriptedModel, text_turn as _text_turn, tool_turn as _tool_turn  # noqa: E402

from app import agent, tools  # noqa: E402
from app.config import settings  # noqa: E402
from app.context import RequestContext, bind  # noqa: E402
from app import toolauthz  # noqa: E402
import fakes  # noqa: E402 — sibling module, see fakes.py

toolauthz.load_policy()


# ── a scripted model ─────────────────────────────────────────────────────────


def ctx(approve=True):
    async def ask(_a):
        CARDS.append(_a)
        return approve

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
        request_id="rel00000000",
        tier="admin",
    )


CARDS: list = []
buf = io.StringIO()


def capture():
    buf.seek(0)
    buf.truncate()
    h = logging.StreamHandler(buf)
    for name in ("discord-bot.agent", "discord-bot.tools"):
        lg = logging.getLogger(name)
        lg.handlers = [h]
        lg.setLevel(logging.INFO)
        lg.propagate = False


async def drive(model, dispatch, *, approve=True, tier="admin"):
    """One real turn against a scripted model and stub tools."""
    CARDS.clear()
    capture()
    real_model, real_dispatch, real_tier = agent._model, agent.DISPATCH, dict(tools.TOOL_TIER)
    real_build = agent.build_tools
    agent._model = lambda: model
    agent.DISPATCH = dispatch
    tools.DISPATCH = dispatch
    for n in dispatch:
        tools.TOOL_TIER[n] = "reader"
        # ...and to Cedar, or authorize() refuses the fabrication before the
        # code under test runs. See fakes.declare_tools.
        fakes.declare_tools(**{n: "reader"})

    def stub_specs(_tier):
        return [
            {
                "type": "function",
                "function": {
                    "name": n,
                    "description": f"stub {n}",
                    "parameters": {"type": "object", "properties": {"q": {"type": "string"}}},
                },
            }
            for n in dispatch
        ]

    agent.build_tools = stub_specs
    try:
        c = ctx(approve=approve)
        with bind(c):
            return await agent.run([], "go"), buf.getvalue()
    finally:
        agent._model, agent.DISPATCH = real_model, real_dispatch
        agent.build_tools = real_build
        tools.DISPATCH = real_dispatch
        tools.TOOL_TIER.clear()
        tools.TOOL_TIER.update(real_tier)


async def main():
    print("agent loop under failure\n")

    # ── 1: a tool that raises does not end the turn ─────────────────────────
    async def boom(**_):
        raise ValueError("kaboom")

    result, log = await drive(ScriptedModel([_tool_turn("boom", {})]), {"boom": boom})
    check("1. a tool that raises still yields an answer", bool(result.text.strip()))
    check(
        "1b. and the failure is recorded with outcome=error",
        "outcome=error" in log and "name=boom" in log,
    )

    # ── 2: THE REGRESSION. A Failure in the message list ────────────────────
    async def refused(**_):
        return tools.Failure("nope, refused", "declined")

    result, log = await drive(ScriptedModel([_tool_turn("refused", {})]), {"refused": refused})
    check(
        "2. a Failure result does not crash the loop (deepcopy regression)",
        "backend is unavailable" not in result.text,
    )
    check("2b. the turn completes normally", result.stop_reason, "end_turn")
    check("2c. and its outcome is the one the code path set", "outcome=declined" in log)

    # ── 3: a declined approval reaches the model, once ──────────────────────
    async def ingest(**_):
        return "ingested"

    real_approval = dict(tools.APPROVAL)
    tools.APPROVAL["ingest"] = lambda a: __import__("app.context", fromlist=["Approval"]).Approval(
        "Add this?", "x"
    )
    try:
        result, log = await drive(
            ScriptedModel([_tool_turn("ingest", {})]), {"ingest": ingest}, approve=False
        )
        check("3. a declined approval shows exactly one card", len(CARDS), 1)
        check(
            "3b. the tool never ran and the refusal is logged",
            "approval declined" in log and "outcome=declined" in log,
        )
        check("3c. the turn still answers rather than dying", bool(result.text.strip()))
    finally:
        tools.APPROVAL.clear()
        tools.APPROVAL.update(real_approval)

    # ── 4: the repeat throttle, through the real loop ───────────────────────
    calls = {"n": 0}

    async def counted(**_):
        calls["n"] += 1
        return "same answer"

    script = [_tool_turn("counted", {"q": "x"}, tid=f"t{i}") for i in range(4)]
    result, log = await drive(ScriptedModel(script), {"counted": counted})
    check(
        "4. identical calls are throttled, not run again",
        calls["n"],
        settings.max_repeat_tool_calls,
    )
    check("4b. and the throttle is logged as an outcome", "outcome=throttled" in log)

    # ── 5: the model failing mid-turn is an answer, not a stack trace ───────
    result, _ = await drive(ScriptedModel([_tool_turn("boom", {})], raise_on=1), {"boom": boom})
    check(
        "5. a model failure yields a user-facing message", "backend is unavailable" in result.text
    )
    check(
        "5b. and reports stop=error rather than pretending to finish", result.stop_reason, "error"
    )

    # ── 6: the run budget ───────────────────────────────────────────────────
    saved = settings.run_budget_seconds
    settings.run_budget_seconds = 0.5
    try:
        result, _ = await drive(ScriptedModel([_text_turn("late")], delay=0.6), {})
        check("6. an over-budget turn still answers", bool(result.text.strip()))
        check("6b. and says the budget stopped it", result.stop_reason, "budget")
    finally:
        settings.run_budget_seconds = saved

    # A zero deadline disables time clipping, not the ordinary iteration limits.
    with (
        patch.object(settings, "run_budget_seconds", 0),
        patch.object(settings, "run_ceiling_seconds", 0),
    ):
        result, _ = await drive(ScriptedModel([_text_turn("unclipped")], delay=0.05), {})
        check("6c. disabled time budgets permit a delayed answer", result.stop_reason, "end_turn")

    # ── 7: the tool surface is tier-filtered before the model sees it ───────
    model = ScriptedModel([_text_turn("hi")])
    await drive(model, {"boom": boom})
    names = {s["name"] for s in (model.seen_specs or [])}
    check("7. the model is shown our tools, with our schemas", "boom" in names)
    check("7b. and nothing it was not given", names, {"boom"})

    # ── 8: two throttles in a row END the turn, and the closer still answers ─
    calls2 = {"n": 0}

    async def repeated(**_):
        calls2["n"] += 1
        return "TypeError: the same failure"

    model = ScriptedModel(
        [_tool_turn("repeated", {"q": "x"}, tid=f"r{i}") for i in range(4)]
        + [_text_turn("here is what I have")]
    )
    result, log = await drive(model, {"repeated": repeated})
    check("8. the turn ends after two consecutive throttles", result.stop_reason, "throttled")
    check("8b. ...having run the tool only max_repeat_tool_calls times", calls2["n"], 2)
    check(
        "8c. ...and the closer produced the answer",
        agent.without_ledger(result.text),
        "here is what I have",
    )
    check("8d. ...in one model call, not a fifth tool turn", model.calls, 5)
    check(
        "8e. the stop is logged with its reason",
        "loop stopped" in log and "reason=throttled" in log,
    )

    # ── 9: the budget bounds the MODEL, not time spent inside a tool ────────
    async def slow(**_):
        await asyncio.sleep(1.0)
        return "took a while"

    saved = settings.run_budget_seconds
    settings.run_budget_seconds = 0.4
    try:
        result, _ = await drive(
            ScriptedModel([_tool_turn("slow", {}), _text_turn("finished")]), {"slow": slow}
        )
        check(
            "9. a tool slower than the budget does not end the turn", result.stop_reason, "end_turn"
        )
        check("9b. ...and the answer arrives", agent.without_ledger(result.text), "finished")
    finally:
        settings.run_budget_seconds = saved

    leaked = "<tool_call><function=ticket_close></function></tool_call>"
    model = ScriptedModel(
        [_text_turn(leaked), _text_turn("Data retrieval failed; analysis is incomplete.")]
    )
    result, _ = await drive(model, {})
    check("10. leaked tool text gets one final-answer repair", model.calls, 2)
    check(
        "10b. repaired answer replaces protocol text",
        agent.without_ledger(result.text),
        "Data retrieval failed; analysis is incomplete.",
    )
    check("10c. repaired answer has normal stop status", result.stop_reason, "end_turn")
    model = ScriptedModel([_text_turn(leaked), _text_turn(leaked)])
    result, _ = await drive(model, {})
    check("11. repeated malformed final output fails closed", result.stop_reason, "invalid_output")
    check("11b. malformed markup is never returned", "<tool_call>" not in result.text)
    check("11c. repair attempts are bounded", model.calls, 2)

    return summary()


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
