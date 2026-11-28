"""The before/after registry: order, short-circuit, and what the harness registers."""

from _check import check_true, expect, summary  # noqa: E402

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from app import agent, tool_hooks, tools
from app.context import Approval, RequestContext, bind
from app.tools import Failure


def context(**overrides):
    fields = {
        "google_email": "eval@example.com",
        "discord_id": "1",
        "channel_id": "2",
        "thread_id": "2",
        "is_admin": False,
        "exec_preapproved": False,
        "request_approval": AsyncMock(return_value=True),
        "emit_file": AsyncMock(),
        "tier": "admin",
        "request_id": "r1",
    }
    fields.update(overrides)
    return RequestContext(**fields)


def names(stage, tool):
    return [n for _, _, n in tool_hooks.registered(stage, tool)]


def runs_before(seq, a, b):
    return a in seq and b in seq and seq.index(a) < seq.index(b)


async def registry_order():
    before, after = list(tool_hooks._before), list(tool_hooks._after)
    seen = []

    @tool_hooks.before("zz_probe", order=20)
    def second(call):
        seen.append("second")
        return Failure("stop", "invalid")

    @tool_hooks.before("zz_probe", order=10)
    def first(call):
        seen.append("first")

    @tool_hooks.before("zz_probe", order=30)
    def never(call):
        seen.append("never")

    @tool_hooks.after("zz_probe", order=10)
    async def annotate(call, result, outcome):
        return result + " +after"

    @tool_hooks.after("zz_probe")
    def observe(call, result, outcome):
        seen.append(("after", result, outcome))

    try:
        call = tool_hooks.Call("zz_probe", {})
        with patch.object(tools, "access_denial", return_value=None):
            found = await tool_hooks.run_before(call)
        check_true(
            "first non-None answer stops the stage",
            isinstance(found, Failure) and found.outcome == "invalid",
        )
        check_true("hooks run by order", seen == ["first", "second"])
        check_true("stopped_by names the refusing hook", call.stopped_by == "second")
        order = names("before", "zz_probe")
        check_true(
            "core guards run ahead of any module hook",
            all(
                n in tool_hooks.CORE
                for n in [f"app.tools.{x}" for x in order[: order.index("first")]]
            )
            and order[order.index("first") :] == ["first", "second", "never"],
        )
        out = await tool_hooks.run_after(call, "text", "ok")
        check_true("an after hook may replace the result", out == "text +after")
        check_true(
            "later after hooks see the replacement", seen[-1] == ("after", "text +after", "ok")
        )
        # The floor: only the core guards may register below it.
        for stage in (tool_hooks.before, tool_hooks.after):
            try:
                stage("zz_probe", order=tool_hooks.FLOOR - 1)(lambda *a: None)
                refused = False
            except ValueError:
                refused = True
            check_true(f"{stage.__name__}: a non-core hook below the floor is refused", refused)
    finally:
        tool_hooks._before[:] = before
        tool_hooks._after[:] = after


def harness_registrations():
    core = {f"{fn.rsplit('.', 1)[1]}" for fn in tool_hooks.CORE}
    for stage in ("before", "after"):
        for _tool, order, name in tool_hooks.registered(stage):
            if order < tool_hooks.FLOOR:
                check_true(f"{stage} {name}@{order} below the floor is core", name in core)
    gw = names("before", "graph_write")
    check_true(
        "authority before egress before the precheck",
        runs_before(gw, "_access", "_egress_watch")
        and runs_before(gw, "_egress_watch", "_precheck_graph_write"),
    )
    check_true(
        "metered budget after the guards",
        runs_before(names("before", "web_search"), "_egress_watch", "_metered_budget"),
    )
    for tool in ("source_fetch", "browser_navigate", "dataset_fetch"):
        check_true(f"{tool} has its precheck", f"_precheck_{tool}" in names("before", tool))
    wf = names("after", "web_fetch")
    check_true(
        "result screens run before the loop bookkeeping",
        runs_before(wf, "_screen_tool_result", "_guardrails_tool_result")
        and runs_before(wf, "_guardrails_tool_result", "_checkpoint_due")
        and "_remember_fetched" in wf,
    )
    check_true(
        "ticket_handoff writes the checkpoint after the screens",
        runs_before(
            names("after", "ticket_handoff"), "_guardrails_tool_result", "_checkpoint_written"
        ),
    )
    check_true(
        "_note_investigation on lei_lookup", "_note_investigation" in names("after", "lei_lookup")
    )
    watched = next(iter(agent.operation_watch.TOOLS))
    check_true(
        "operation watch right after the screens",
        runs_before(names("after", watched), "_guardrails_tool_result", "_watch_operation"),
    )


async def after_effects():
    ctx = context()
    with bind(ctx):
        call = tool_hooks.Call("web_fetch", {"url": "https://example.com/a"}, ctx=ctx)
        await tool_hooks.run_after(call, "page text", "ok")
        expect("https://example.com/a" in ctx.loop.fetched)
        expect(ctx.loop.checkpoint_needed and "web_fetch" in ctx.loop.checkpoint_tools)
        await tool_hooks.run_after(tool_hooks.Call("ticket_handoff", {}, ctx=ctx), "ok", "ok")
        expect(not ctx.loop.checkpoint_needed and not ctx.loop.checkpoint_tools)
        expect(ctx.loop.checkpoint_updated)
        # A failed call leaves nothing behind.
        await tool_hooks.run_after(
            tool_hooks.Call("web_fetch", {"url": "https://example.com/b"}, ctx=ctx), "x", "error"
        )
        expect("https://example.com/b" not in ctx.loop.fetched)


async def hook_approval_reaches_the_human():
    """A before hook may demand a card for a tool that asks for none of its own
    (`approval: always` on a source spec)."""
    ctx = context()
    spec = SimpleNamespace(approval="always", title="World Bank WITS")
    args = {"source": "wits", "operation": "tariffs", "params": {"year": 2024}}
    with (
        bind(ctx),
        patch.object(tools, "access_denial", return_value=None),
        patch("app.source_specs.get", return_value=spec),
    ):
        expect(await tools.authorize("source_fetch", args) is None)
        asked = ctx.request_approval.await_args.args[0]
        expect(isinstance(asked, Approval) and "World Bank WITS" in asked.title)
        expect("tariffs" in asked.detail and '"year": 2024' in asked.detail)
        ctx.request_approval.reset_mock()
        ctx.request_approval.return_value = False
        refusal = await tools.authorize("source_fetch", args)
        expect(isinstance(refusal, Failure) and refusal.outcome == "declined")
        # The authority hook refuses before any card: nobody is asked.
        ctx.request_approval.reset_mock()
        with patch.object(tools, "access_denial", return_value=Failure("no", "refused")):
            refusal = await tools.authorize("source_fetch", args)
        expect(isinstance(refusal, Failure) and refusal.outcome == "refused")
        ctx.request_approval.assert_not_called()


async def main():
    await registry_order()
    harness_registrations()
    await after_effects()
    await hook_approval_reaches_the_human()
    raise SystemExit(summary())


asyncio.run(main())
