"""The feedback turn (OODA): a draft whose claims fail sends the agent back to its tools once,
with the verdicts as its observation; the new draft is checked against the enlarged research and
kept only when verified better. Approvals are denied during that turn so it cannot suspend."""

from __future__ import annotations

from _check import check, summary  # noqa: E402

import asyncio
import sys
from unittest.mock import AsyncMock, patch

from app import agent, reasoning, tools
from app.config import settings
from app.context import RequestContext, bind, current


EPSS = ("epss", ("CVE-2023-4966", 0.5), "S1 threat_lookup(query=CVE-2023-4966)")
CVSS = ("cvss", ("CVE-2023-4966", 9.4), "S2 threat_lookup(query=CVE-2023-4966)")
DRAFT = "CVE-2023-4966 has a CVSS score of 9.4. Patch it soon."
WORSE = "CVE-2023-4966 has a CVSS score of 9.4. Its EPSS is 0.9."


class Model:
    """Translates by reading the text; never revises."""

    def __init__(self):
        self.calls = 0

    async def structured_output(self, schema, prompt, system_prompt=None):
        self.calls += 1
        if schema is reasoning.Revision:
            yield {"output": None}
            return
        body = prompt[0]["content"][0]["text"].split("Answer to translate:\n\n", 1)[-1]
        claims = []
        if "CVSS" in body:
            claims.append(
                reasoning.Claim(
                    sentence="CVE-2023-4966 has a CVSS score of 9.4.",
                    predicate="cvss",
                    args=["CVE-2023-4966", 9.4],
                )
            )
        if "EPSS is 0.9" in body:
            claims.append(
                reasoning.Claim(
                    sentence="Its EPSS is 0.9.", predicate="epss", args=["CVE-2023-4966", 0.9]
                )
            )
        yield {"output": reasoning.Claims(claims=[reasoning.typed(c) for c in claims])}


def context() -> RequestContext:
    return RequestContext(
        google_email="tester@example.invalid",
        discord_id="1",
        channel_id="1",
        thread_id="1",
        is_admin=False,
        exec_preapproved=False,
        request_approval=AsyncMock(return_value=True),
        emit_file=AsyncMock(),
    )


class Turn:
    """A fake agent turn: records the observation it was given, optionally records a fact
    (as a tool would) and asks for an approval, and answers with a scripted text."""

    def __init__(self, text: str, record: bool = True):
        self.text, self.record, self.prompts, self.approvals = text, record, [], []

    async def __call__(self, agent_, counter, prompt):
        self.prompts.append(prompt)
        ctx = current()
        self.approvals.append(await ctx.request_approval(None))
        if self.record:
            ctx.loop.facts.append(CVSS)
        return agent.AgentResult(self.text, "end_turn", 1)


async def run(
    turn: Turn, draft: str = DRAFT, **overrides
) -> tuple[agent.AgentResult, RequestContext]:
    ctx = context()
    ctx.loop.facts.append(EPSS)
    result = agent.AgentResult(draft, "end_turn", 1)
    patches = [
        patch.object(agent, "_turn", turn),
        patch.object(agent, "_model", Model),
        patch.object(settings, "check_claims", True),
        patch.object(settings, "check_claims_feedback", True),
        patch.object(settings, "check_claims_revise", False),
    ] + [patch.object(settings, k, v) for k, v in overrides.items()]
    with bind(ctx):
        for p in patches:
            p.start()
        try:
            await agent._check_claims(result, object(), object())
        finally:
            for p in patches:
                p.stop()
    return result, ctx


async def main() -> int:
    print("the feedback turn\n")
    turn = Turn(DRAFT)
    result, ctx = await run(turn)
    check(
        "1. an unsupported claim sends the agent back once; the fact it records proves the "
        "claim; the new draft is kept with the 🔁 footer",
        (
            len(turn.prompts),
            result.text.startswith(DRAFT),
            "🔁 re-researched after 1 failed claim" in result.text,
            "1 proved" in result.text,
        ),
        (1, True, True, True),
    )
    obs = turn.prompts[0]
    hint = tools.DOMAIN_TOOLS[reasoning._domain("cvss")]
    check(
        "1b. the observation names the failed claim, its verdict and the domain's tools",
        ("UNSUPPORTED" in obs and "CVSS score of 9.4" in obs and all(t in obs for t in hint)),
        True,
    )
    check("1c. approvals are denied during the feedback turn", turn.approvals, [False])
    check(
        "1d. the harness record and the loop summary say the feedback was kept",
        (reasoning.last_review["feedback"], ctx.loop.review["feedback"], ctx.loop.review["failed"]),
        (True, True, []),
    )
    check("1e. one feedback turn per message", ctx.loop.feedback_turns, 1)

    turn = Turn(WORSE, record=False)
    result, ctx = await run(turn)
    check(
        "2. a second draft that is not verified better is dropped; the draft and its footer stand",
        (
            len(turn.prompts),
            result.text.startswith(DRAFT),
            "not established" in result.text,
            "🔁" in result.text,
            ctx.loop.review["feedback"],
            len(ctx.loop.review["failed"]),
        ),
        (1, True, True, False, False, 1),
    )
    check(
        "2b. the harness record is the shipped draft's, not the rejected retry's",
        (
            reasoning.last_review["feedback"],
            reasoning.last_review["after"],
            reasoning.last_review["before"],
        ),
        (False, (0, 1), (0, 1)),
    )

    turn = Turn(DRAFT)
    result, ctx = await run(turn, check_claims_feedback=False)
    check(
        "3. feedback off: no second turn",
        (len(turn.prompts), "not established" in result.text),
        (0, True),
    )

    turn = Turn(DRAFT)
    ctx = context()
    ctx.loop.facts.extend([EPSS, CVSS])
    result = agent.AgentResult(DRAFT, "end_turn", 1)
    with (
        bind(ctx),
        patch.object(agent, "_turn", turn),
        patch.object(agent, "_model", Model),
        patch.object(settings, "check_claims_revise", False),
    ):
        await agent._check_claims(result, object(), object())
    check(
        "4. nothing failed: no second turn",
        (len(turn.prompts), "1 proved" in result.text),
        (0, True),
    )

    turn = Turn(WORSE, record=False)
    ctx = context()
    ctx.loop.facts.append(EPSS)
    ctx.loop.feedback_turns = 1
    result = agent.AgentResult(DRAFT, "end_turn", 1)
    with (
        bind(ctx),
        patch.object(agent, "_turn", turn),
        patch.object(agent, "_model", Model),
        patch.object(settings, "check_claims_revise", False),
    ):
        await agent._check_claims(result, object(), object())
    check("5. a message that already took its feedback turn takes no other", len(turn.prompts), 0)

    return summary()


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
