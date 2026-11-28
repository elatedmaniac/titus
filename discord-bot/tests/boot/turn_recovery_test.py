"""Two ways a turn used to get stuck, and how it now recovers: a refused action retried
(each retry is answered without a card and counted; the loop guard ends the turn at the
limit), and an ingest whose wait ran out (the wait is a setting; the job is remembered and
the next corpus search says when it landed)."""

from _check import check, check_contains, summary  # noqa: E402

import asyncio
import os

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from types import SimpleNamespace as NS  # noqa: E402
from unittest.mock import AsyncMock, patch  # noqa: E402

from app import agent, tools  # noqa: E402
from app.config import settings  # noqa: E402
from app.context import RequestContext, bind  # noqa: E402

JOB = "c14f12cec9ec487e8857cf2257cdb565"
DOC = "42bd1a6eae9330a9"


def context():
    return RequestContext(
        google_email="op@example.com",
        discord_id="42",
        channel_id="1",
        thread_id="1",
        is_admin=False,
        exec_preapproved=False,
        request_approval=AsyncMock(return_value=False),
        emit_file=AsyncMock(),
        request_id="rid",
        tier="operator",
    )


async def main():
    print("── a refused action, retried ────────────────────────────")
    ctx = context()
    with bind(ctx), patch.object(settings, "max_declined_repeats", 2):
        guard = agent._LoopGuard()
        event = NS(cancel=None, agent=None)
        guard._before_model(event)
        check("a fresh turn is not stopped", (guard.stopped, event.cancel), (None, None))
        first = tools._already_declined("web_search", ctx, "PHOG hourly winds")
        check("the retry is refused without a card", first.outcome, "declined")
        check("  ...and counted", ctx.loop.declined_repeats, 1)
        check_contains("  ...with the consequence spelled out", str(first), "this turn ends")
        guard._before_model(event)
        check("one retry does not end the turn", guard.stopped, None)
        tools._already_declined("web_search", ctx, "Lahaina gusts 8 August")
        check("a second retry on another subject still counts", ctx.loop.declined_repeats, 2)
        guard._before_model(event)
        check("the guard ends the turn at the limit", guard.stopped, "declined")
        check_contains("  ...and says why", event.cancel, "refused action was retried")
    with bind(context()), patch.object(settings, "max_declined_repeats", 0):
        ctx0 = tools.current()
        tools._already_declined("web_search", ctx0, "x")
        tools._already_declined("web_search", ctx0, "y")
        guard = agent._LoopGuard()
        guard._before_model(NS(cancel=None, agent=None))
        check("a limit of 0 turns the stop off", guard.stopped, None)

    print("── an ingest that outlives its wait ─────────────────────")
    ctx = context()
    pending = tools.Failure(f"Still parsing after 240s (job {JOB}).", "pending")
    with bind(ctx), patch.object(tools, "_await_job", AsyncMock(return_value=pending)):
        text = await tools._tracked_wait(JOB, public=True, label="2022 report")
    check("the pending result keeps its classification", getattr(text, "outcome", None), "pending")
    check_contains(
        "  ...and tells the model where it will hear", str(text), "next rag_search will say"
    )
    check("the job is remembered for the turn", ctx.loop.pending_ingests, {JOB: "2022 report"})

    states = [
        {"state": "parsing"},
        {"state": "completed", "doc_id": DOC, "chunks_indexed": 131},
    ]
    with bind(ctx), patch.object(tools, "_job_status", AsyncMock(side_effect=states)):
        running = await tools._ingest_progress()
        check("while it runs the search reports the stage", len(running), 1)
        check_contains("  ...not yet searchable", running[0], "is not searchable yet")
        check_contains("  ...and not to ingest again", running[0], "Do not ingest it again")
        check("  ...and keeps waiting for it", JOB in ctx.loop.pending_ingests, True)
        landed = await tools._ingest_progress()
        check_contains("once indexed the search says so", landed[0], f"finished indexing as {DOC}")
        check_contains("  ...with the passage count", landed[0], "131 passages")
        check_contains("  ...and how to read it", landed[0], f"rag_read_document('{DOC}')")
        check("  ...said once", ctx.loop.pending_ingests, {})
        check("nothing pending, nothing said", await tools._ingest_progress(), [])
    check("outside a turn the helper is silent", await tools._ingest_progress(), [])

    print("── the wait is a setting ────────────────────────────────")
    check("the default is long enough for a report PDF", settings.ingest_wait_seconds >= 240, True)
    seen = []

    async def status(job_id):
        seen.append(job_id)
        return {"state": "parsing"}

    with (
        patch.object(settings, "ingest_wait_seconds", 0.05),
        patch.object(tools, "_job_status", status),
        patch("app.tools.asyncio.sleep", AsyncMock()),
    ):
        result = await tools._await_job(JOB)
    check("the wait reads the setting", (result.outcome, bool(seen)), ("pending", True))
    check_contains("  ...and names the job", str(result), JOB)

    print("── the claim check runs to completion ───────────────────")
    check("no deadline by default", settings.check_claims_seconds, 0.0)
    check("  ...nor for its revision", settings.check_claims_revise_seconds, 0.0)
    check("  ...nor for the feedback turn", settings.check_claims_feedback_seconds, 0.0)
    with bind(context()):
        check("outside a goal run, 0 means no deadline", agent._check_deadline(0), None)
        check("a configured deadline still applies", agent._check_deadline(90), 90)
        with patch.object(agent.goal_runtime, "remaining", return_value=300.0):
            check(
                "a goal run's deadline bounds an unbounded check", agent._check_deadline(0), 300.0
            )
            check("  ...and the tighter of the two wins", agent._check_deadline(90), 90)


asyncio.run(main())
raise SystemExit(summary())
