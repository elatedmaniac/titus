"""Does the agent loop run a BATCH of tool calls concurrently, and only when safe?"""

from _check import check, summary  # noqa: E402
import asyncio
import os
import sys

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from app import agent, tools  # noqa: E402
from app.config import settings  # noqa: E402
from app.context import RequestContext, bind  # noqa: E402
from app import toolauthz  # noqa: E402
import fakes  # noqa: E402 — sibling module, see fakes.py

toolauthz.load_policy()

SLEEP = 0.25  # per fake tool call


def ctx(tier="admin", metered_spent=0):
    async def approve(_a):
        return True

    async def no_file(_n, _b):
        return None

    c = RequestContext(
        google_email="eval@example.com",
        discord_id="eval",
        channel_id="eval",
        thread_id="eval",
        is_admin=True,
        exec_preapproved=False,
        request_approval=approve,
        emit_file=no_file,
        request_id="concurrency-test",
        tier=tier,
    )
    c.spend["metered"] = metered_spent
    return c


async def main():
    print("batched tool-call concurrency\n")

    # ── 1-2: the policy, as a pure function ─────────────────────────────────
    with bind(ctx()):
        check(
            "1. two read-only calls may run concurrently",
            tools.parallelizable(["rag_search", "rag_list"]),
            True,
        )
        check(
            "1b. a single call is never 'concurrent'", tools.parallelizable(["rag_search"]), False
        )
        check(
            "1c. an APPROVAL tool in the batch no longer forces it serial",
            tools.parallelizable(["rag_search", "rag_delete"]),
            True,
        )
        check(
            "1d. ...standing bypass or not",
            tools.parallelizable(["rag_search", "run_python"]),
            True,
        )
        check(
            "2. metered calls under budget may run concurrently",
            tools.parallelizable(["web_search"] * 3),
            True,
        )
    with bind(ctx(metered_spent=settings.metered_calls_per_run - 1)):
        check(
            "2b. metered calls that would CROSS the budget may not",
            tools.parallelizable(["web_search"] * 3),
            False,
        )

    # ── 2c-2g: one page, so two browser calls may not race for it ───────────
    with bind(ctx()):
        check(
            "2c. two browser calls contend for one page",
            tools.parallelizable(["browser_navigate", "browser_wait_for"]),
            False,
        )
        check(
            "2d. ...including two of the same call",
            tools.parallelizable(["browser_navigate", "browser_navigate"]),
            False,
        )
        # The rule must not overshoot: the contention is browser-vs-browser.
        check(
            "2e. ONE browser call alongside searches stays concurrent",
            tools.parallelizable(["browser_navigate", "rag_search", "rag_list"]),
            True,
        )
        check(
            "2f. two threat_export calls contend for one stash filename — even for `cves`",
            tools.parallelizable(["threat_export", "threat_export"]),
            False,
        )

    # ── 3-6: the EXECUTOR, which is what enforces the policy now ────────────
    picked: list[str] = []

    class _Recorder:
        def __init__(self, label):
            self.label = label

        async def _execute(self, *a, **kw):
            picked.append(self.label)
            return
            yield  # pragma: no cover — makes this an async generator

    async def choose(names, context):
        ex = agent.GatedToolExecutor()
        ex._concurrent = _Recorder("concurrent")
        ex._sequential = _Recorder("sequential")
        picked.clear()
        uses = [{"name": n, "toolUseId": f"t{i}", "input": {}} for i, n in enumerate(names)]
        with bind(context):
            async for _ in ex._execute(None, uses, [], None, None, {}):
                pass
        return picked[0] if picked else None

    check(
        "3. a batch of read-only calls goes to the CONCURRENT executor",
        await choose(["rag_search", "rag_list", "rag_read_document"], ctx()),
        "concurrent",
    )
    check(
        "4. a batch containing an approval-gated call goes CONCURRENT (its gates raise together)",
        await choose(["rag_search", "rag_delete"], ctx()),
        "concurrent",
    )

    # ── 4b-4c: gated BODIES still run one at a time ─────────────────────────
    from app.context import Approval

    async def slow(**_):
        await asyncio.sleep(SLEEP)
        return "ok"

    saved_dispatch, saved_approval, saved_tier = (
        dict(agent.DISPATCH),
        dict(tools.APPROVAL),
        dict(tools.TOOL_TIER),
    )
    for n in ("g1", "g2", "r1", "r2"):
        agent.DISPATCH[n] = slow
        tools.TOOL_TIER[n] = "reader"
        # ...and to Cedar, or authorize() refuses the fabrication before the
        # code under test runs. See fakes.declare_tools.
        fakes.declare_tools(**{n: "reader"})
    for n in ("g1", "g2"):
        tools.APPROVAL[n] = lambda a: Approval("🔐 g?", "x")
    try:
        with bind(ctx()):
            t0 = asyncio.get_running_loop().time()
            await asyncio.gather(agent._run_tool("g1", {}, "u1"), agent._run_tool("g2", {}, "u2"))
            gated = asyncio.get_running_loop().time() - t0
            t0 = asyncio.get_running_loop().time()
            await asyncio.gather(agent._run_tool("r1", {}, "u3"), agent._run_tool("r2", {}, "u4"))
            free = asyncio.get_running_loop().time() - t0
        check(
            "4b. two gated bodies in one batch run one AFTER the other",
            gated >= 2 * SLEEP * 0.9,
            True,
        )
        check("4c. ...while two ungated bodies overlap", free < 2 * SLEEP * 0.9, True)
    finally:
        agent.DISPATCH.clear()
        agent.DISPATCH.update(saved_dispatch)
        tools.APPROVAL.clear()
        tools.APPROVAL.update(saved_approval)
        tools.TOOL_TIER.clear()
        tools.TOOL_TIER.update(saved_tier)
    check(
        "5. metered calls under budget go concurrent",
        await choose(["web_search", "web_fetch"], ctx()),
        "concurrent",
    )
    check(
        "6. metered calls that would cross the budget fall back to sequential",
        await choose(
            ["web_search", "web_search", "web_search"],
            ctx(metered_spent=settings.metered_calls_per_run - 1),
        ),
        "sequential",
    )
    check(
        "6b. a single call is never dispatched concurrently",
        await choose(["rag_search"], ctx()),
        "sequential",
    )
    check(
        "6c. a batch with two browser calls goes to the SEQUENTIAL executor",
        await choose(["browser_navigate", "browser_wait_for"], ctx()),
        "sequential",
    )

    # ── 7: the SDK preserves result order, so we no longer reorder ──────────
    return summary()


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
