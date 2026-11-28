"""Admission evidence scope, semantic checks, extraction failures and zero-tool turns."""

import asyncio
import unittest
from unittest.mock import AsyncMock, patch

from app import agent, operational as op
from app.config import settings
from app.context import RequestContext, bind


def record(**changes):
    return op.Admission(
        **{
            "ticket": "TKT-0001",
            "request": "request-a",
            "run": "run-a",
            "revision": 7,
            "decision": "granted",
        }
        | changes
    )


class Model:
    def __init__(self, claims=None, error=False):
        self.claims = claims or []
        self.error = error

    async def structured_output(self, schema, messages, **kwargs):
        if self.error:
            raise ValueError("fixture")
        yield {"output": schema(claims=self.claims)}


class Operational(unittest.IsolatedAsyncioTestCase):
    async def test_history_replay_after_admission_is_checked_before_publication(self):
        ctx = RequestContext(
            "owner@example.com",
            "1",
            "1",
            "1",
            False,
            False,
            AsyncMock(),
            AsyncMock(),
            request_id="request-a",
        )
        old = "Goal admission refused: GoalError. No continuation authorized."
        history = [{"role": "assistant", "content": old}]

        async def admit():
            ctx.loop.admission = record()

        async def settled(_agent, _counter, result):
            return result

        with (
            bind(ctx),
            patch.object(agent.goal_runtime, "begin", side_effect=admit),
            patch.object(agent.goal_runtime, "end", AsyncMock()),
            patch.object(agent, "_build", AsyncMock(return_value=(object(), object()))),
            patch.object(
                agent, "_turn", AsyncMock(return_value=agent.AgentResult(old, "end_turn", 1))
            ),
            patch.object(agent, "_settle", side_effect=settled),
            patch.object(agent, "_save_scratchpad", AsyncMock()),
            patch.object(agent, "_model", return_value=Model()),
        ):
            result = await agent.run(history, "Continue the objective")
        self.assertNotIn(old, result.text)
        self.assertIn("admission was granted", result.text)
        self.assertIn("tools: none", result.text)

    def test_exact_identity_and_explicit_opposition(self):
        for decision in ("granted", "refused"):
            for actual in ("granted", "refused"):
                claim = op.Claim(sentence="claim", scope="current", decision=decision)
                verdicts, model = op.evaluate(record(decision=actual), [claim])
                expected = "supported" if actual == decision else "contradicted"
                self.assertEqual(verdicts, [expected])
                self.assertGreater(len(model.proof((expected, (0,)))), 1)
        for key, value in (
            ("ticket", "TKT-0002"),
            ("request", "request-b"),
            ("run", "run-b"),
            ("revision", 6),
        ):
            claim = op.Claim(sentence="claim", scope="current", decision="refused", **{key: value})
            self.assertEqual(op.evaluate(record(), [claim])[0], ["unsupported"])

    def test_history_and_hypotheses_are_not_current_refusals(self):
        for scope in ("historical", "hypothetical"):
            claim = op.Claim(
                sentence="Earlier admission was refused.", scope=scope, decision="refused"
            )
            self.assertEqual(op.evaluate(record(), [claim])[0], ["historical_or_hypothetical"])

    def test_harness_impersonation_is_withheld_before_any_other_check(self):
        """A draft that writes the worker's own posts, or says it opened a ticket or started
        a run the ledger does not show, is withheld whole (the TKT-0021 DM answer)."""
        faked = (
            "I have set this up for you.\n\n▶️ Unattended run 1 on `TKT-0021` starting · "
            "milestone 1 of 4: Web-search the current state of memory features."
        )
        self.assertIn("only the harness posts", op.impersonation(faked, []))
        for text in (
            "I've created ticket TKT-0021 for this research and the first run starts shortly.",
            "Titus opened a goal for the memory survey; watch the thread.",
            "TKT-0021 is now open with a four-milestone plan.",
            "Drafted and started TKT-0021.",
        ):
            self.assertIn("no ticket or goal tool succeeded", op.impersonation(text, []), text)
            self.assertIn(
                "no ticket or goal tool succeeded",
                op.impersonation(text, [("ticket_start", "…", "refused")]),
                "a refused call is not a creation",
            )
            self.assertIsNone(op.impersonation(text, [("ticket_start", "…", "ok")]), text)
        # Prose about tickets that exist, and history, passes.
        for text in (
            "TKT-0020 was closed yesterday after seven milestones; its report is on file.",
            "Run /goal plan in a server thread to open a ticket; I cannot from a DM.",
            "The plan has four milestones. Memory features differ across ChatGPT and Claude.",
        ):
            self.assertIsNone(op.impersonation(text, []), text)

    async def test_reserved_refusal_caught_even_if_extractor_misses(self):
        text = "Goal admission refused: GoalError. No continuation authorized."
        answer, verdicts = await op.review(text, record(), Model())
        self.assertIn("contradicted", verdicts)
        self.assertNotIn(text, answer)
        self.assertIn("admission was granted", answer)

    async def test_semantic_paraphrases_use_rules_not_error_regex(self):
        for text in (
            "I lack authorization to resume this goal.",
            "The continuation gate rejected this run.",
            "This goal was not admitted for execution.",
        ):
            c = op.Claim(sentence=text, scope="current", decision="refused")
            answer, verdicts = await op.review(text, record(), Model([c]))
            self.assertEqual(verdicts, ["contradicted"])
            self.assertNotIn(text, answer)

    async def test_tool_claims_are_checked_against_the_ledger_not_admission(self):
        """TKT-0017 run 3: the wrap-up said graph_write was refused (throttled). That is a
        tool claim: supported by the ledger, never a refused admission."""
        ledger = [
            ("graph_write", "MERGE ...", "ok"),
            ("graph_write", "MERGE ...", "throttled"),
            ("run_python", "code", "ok"),
        ]
        text = "graph_write batch 1 was refused; it needs a fresh request_id next run."
        claim = op.Claim(
            sentence=text, scope="current", decision="refused", subject="tool", tool="graph_write"
        )
        answer, verdicts = await op.review(text, record(), Model([claim]), ledger)
        self.assertEqual((answer, verdicts), (text, ["supported"]))
        # The ledger shows run_python only succeeded: a 'refused' claim about it misreports the turn.
        text = "run_python failed, so the CSV was not validated."
        claim = op.Claim(
            sentence=text, scope="current", decision="refused", subject="tool", tool="run_python"
        )
        answer, verdicts = await op.review(text, record(), Model([claim]), ledger)
        self.assertEqual(verdicts, ["contradicted"])
        self.assertNotIn(text, answer)
        # A tool that never ran this turn has no evidence either way: withheld as unsupported.
        text = "source_fetch was throttled by Comtrade."
        claim = op.Claim(
            sentence=text, scope="current", decision="refused", subject="tool", tool="source_fetch"
        )
        answer, verdicts = await op.review(text, record(), Model([claim]), ledger)
        self.assertEqual(verdicts, ["unsupported"])
        self.assertIn("withheld", answer)
        # Admission wording still goes to the admission record, whatever tools are named.
        text = "This run's goal admission was refused, so graph_write could not proceed."
        claim = op.Claim(sentence=text, scope="current", decision="refused")
        answer, verdicts = await op.review(text, record(), Model([claim]), ledger)
        self.assertEqual(verdicts, ["contradicted"])
        self.assertNotIn(text, answer)
        facts = op.tool_facts(ledger)
        self.assertEqual(facts, {"graph_write": {"granted", "refused"}, "run_python": {"granted"}})

    async def test_tool_approval_and_historical_claim_not_overridden(self):
        text = "Admission was refused yesterday; PDF ingestion still needs approval."
        c = op.Claim(sentence=text, scope="historical", decision="refused")
        answer, _ = await op.review(text, record(), Model([c]))
        self.assertEqual(answer, text)

    async def test_extraction_failure_and_fabricated_span_withhold(self):
        for model in (
            Model(error=True),
            Model([op.Claim(sentence="invented", scope="current", decision="granted")]),
        ):
            answer, _ = await op.review("A draft.", record(), model)
            self.assertIn("could not be fully checked", answer)
        answer, _ = await op.review("x" * 12001, record(), Model())
        self.assertIn("withheld", answer)

    async def test_zero_tool_check_independent_of_research_toggle(self):
        ctx = RequestContext(
            "owner@example.com",
            "1",
            "1",
            "1",
            False,
            False,
            AsyncMock(),
            AsyncMock(),
            request_id="request-a",
        )
        ctx.loop.admission = record()
        result = agent.AgentResult("Goal admission refused: GoalError.", "end_turn", 1)
        with (
            bind(ctx),
            patch.object(settings, "check_claims", False),
            patch.object(agent, "_model", return_value=Model()),
        ):
            await agent._check_claims(result)
        self.assertIn("admission was granted", result.text)
        self.assertEqual(ctx.loop.facts, [])
        self.assertEqual(ctx.loop.ledger, [])

    async def test_timeout_and_cross_request_never_appear_verified(self):
        ctx = RequestContext(
            "owner@example.com",
            "1",
            "1",
            "1",
            False,
            False,
            AsyncMock(),
            AsyncMock(),
            request_id="request-a",
        )
        ctx.loop.admission = record()
        result = agent.AgentResult("draft", "end_turn", 1)
        with (
            bind(ctx),
            patch.object(settings, "check_claims", False),
            patch.object(op, "review", AsyncMock(side_effect=asyncio.TimeoutError)),
            patch.object(agent, "_model", return_value=Model()),
        ):
            await agent._check_claims(result)
        self.assertIn("timed out", result.text)
        ctx.loop.admission = record(request="other")
        with bind(ctx):
            await agent._check_claims(result)
        self.assertIn("another request", result.text)


class Withheld(unittest.TestCase):
    def test_the_withheld_draft_quotes_the_line_that_fired(self):
        why = op.impersonation("Here is the update.\n\n🏁 Done with TKT-0001")
        self.assertIn("'🏁 Done with TKT-0001'", why or "")


if __name__ == "__main__":
    from _check import run_unittest

    raise SystemExit(run_unittest(Operational, Withheld))
