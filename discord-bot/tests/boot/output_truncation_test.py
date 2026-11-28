"""A response that overruns the output limit is recovered: the model is steered to smaller
steps and the leg continues; only repeated overruns end it as an error."""

import os
import unittest

import httpx
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from strands.types.exceptions import EventLoopException, MaxTokensReachedException  # noqa: E402

from app import agent  # noqa: E402
from app.config import settings  # noqa: E402
from app.context import RequestContext, bind  # noqa: E402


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
        request_id="r",
        tier="operator",
    )


class FakeAgent:
    def __init__(self, failures, error=None, messages=None):
        self.failures, self.prompts, self.messages = failures, [], messages or []
        self.error = error or MaxTokensReachedException(
            "Model stopped generating due to maximum token limit."
        )
        self.system_prompt = "x" * 3000
        self.tool_registry = NS(registry={})

    async def invoke_async(self, prompt, **_):
        self.prompts.append(prompt)
        if self.failures:
            self.failures -= 1
            raise self.error
        return NS(
            stop_reason="end_turn",
            message={"content": [{"text": "done in parts"}]},
            metrics=None,
            interrupts=[],
        )


def turn(text, tool=False):
    """A user/assistant pair; `tool` makes it a tool use with its result."""
    if tool:
        return [
            {
                "role": "assistant",
                "content": [{"toolUse": {"toolUseId": "t", "name": "x", "input": {}}}],
            },
            {
                "role": "user",
                "content": [{"toolResult": {"toolUseId": "t", "content": [{"text": text}]}}],
            },
        ]
    return [
        {"role": "user", "content": [{"text": text}]},
        {"role": "assistant", "content": [{"text": "ok"}]},
    ]


class OutputTruncation(unittest.IsolatedAsyncioTestCase):
    async def test_one_overrun_is_steered_and_the_leg_continues(self):
        fake = FakeAgent(failures=1)
        with (
            bind(context()),
            patch.object(agent, "_count_usage"),
            patch.object(settings, "max_output_truncations", 2),
        ):
            result = await agent._turn(fake, agent._LoopGuard(), "load the graph")
        self.assertEqual((result.text, result.stop_reason), ("done in parts", "end_turn"))
        self.assertEqual(len(fake.prompts), 2)
        self.assertIn("cut off at the output limit", fake.prompts[1])
        self.assertIn("graph_write", fake.prompts[1])

    async def test_repeated_overruns_end_the_leg_as_an_error(self):
        fake = FakeAgent(failures=5)
        with bind(context()), patch.object(settings, "max_output_truncations", 2):
            result = await agent._turn(fake, agent._LoopGuard(), "load the graph")
        self.assertEqual(result.stop_reason, "error")
        self.assertIn("MaxTokensReachedException", result.text)
        self.assertEqual(len(fake.prompts), 3, "the first call plus two recoveries")


class StreamCut(unittest.IsolatedAsyncioTestCase):
    def cut(self):
        error = EventLoopException(
            RuntimeError("peer closed connection without sending complete message body")
        )
        error.__cause__ = httpx.RemoteProtocolError(
            "peer closed connection without sending complete message body"
        )
        return error

    async def test_a_cut_stream_is_steered_like_a_truncation_not_pruned(self):
        messages = turn("ask")
        fake = FakeAgent(failures=1, error=self.cut(), messages=messages)
        with (
            bind(context()),
            patch.object(agent, "_count_usage"),
            patch.object(settings, "max_output_truncations", 2),
        ):
            result = await agent._turn(fake, agent._LoopGuard(), "load the graph")
        self.assertEqual(result.stop_reason, "end_turn")
        self.assertEqual(len(fake.prompts), 2)
        self.assertIn("interrupted", fake.prompts[1])
        self.assertEqual(len(messages), 2, "a cut stream drops nothing from the history")

    async def test_repeated_cuts_share_the_truncation_allowance(self):
        fake = FakeAgent(failures=5, error=self.cut(), messages=turn("ask"))
        with bind(context()), patch.object(settings, "max_output_truncations", 2):
            result = await agent._turn(fake, agent._LoopGuard(), "load the graph")
        self.assertEqual(result.stop_reason, "error")
        self.assertEqual(len(fake.prompts), 3)


class ContextFit(unittest.IsolatedAsyncioTestCase):
    def test_prune_drops_whole_older_turns_and_keeps_tool_pairs(self):
        messages = (
            turn("first ask")
            + turn("r1", tool=True)
            + turn("r2", tool=True)
            + turn("second ask")
            + turn("r3", tool=True)
            + turn("r4", tool=True)
        )
        before = len(messages)
        dropped = agent.prune(messages, keep_last=5)
        self.assertGreater(dropped, 0)
        self.assertEqual(len(messages), before - dropped)
        self.assertEqual(messages[0]["role"], "user")
        self.assertIn("were dropped", messages[0]["content"][-1]["text"])
        for i, m in enumerate(messages):
            if any("toolUse" in b for b in m["content"]):
                self.assertTrue(
                    any("toolResult" in b for b in messages[i + 1]["content"]),
                    "every tool use keeps its result",
                )
        self.assertEqual(
            agent.prune(turn("a") + turn("b"), keep_last=6), 0, "short histories are untouched"
        )

    def test_fit_context_compacts_then_prunes_against_the_window(self):
        big = "x" * 5000
        messages = turn("ask") + sum((turn(big, tool=True) for _ in range(12)), [])
        fake = NS(
            system_prompt="s" * 9000,
            tool_registry=NS(
                registry={"t": NS(tool_spec={"name": "t", "description": "d" * 6000})}
            ),
        )
        with (
            patch.object(settings, "context_tokens", 12000),
            patch.object(settings, "output_reserve_tokens", 2000),
            patch.object(settings, "compact_after_tokens", 12000),
        ):
            agent.fit_context(fake, messages, 5)
        self.assertLessEqual(
            agent.overhead_tokens(fake) + agent._estimate_tokens(messages),
            10000 + 1500,
            "near the budget after compaction and pruning",
        )
        self.assertTrue(
            any(
                agent.COMPACTED
                in (b.get("toolResult") or {}).get("content", [{}])[0].get("text", "")
                for m in messages
                for b in m["content"]
                if isinstance(b, dict)
            ),
            "older results compacted",
        )

    async def test_a_backend_refusal_near_the_window_is_pruned_and_retried_once(self):
        big = "x" * 4000
        messages = turn("ask") + sum((turn(big, tool=True) for _ in range(10)), [])
        fake = FakeAgent(
            failures=1,
            error=EventLoopException(RuntimeError("Error code: 502 - inference_backend_refused")),
            messages=messages,
        )
        with (
            bind(context()),
            patch.object(agent, "_count_usage"),
            patch.object(settings, "context_tokens", 12000),
            patch.object(settings, "output_reserve_tokens", 2000),
        ):
            result = await agent._turn(fake, agent._LoopGuard(), "continue")
        self.assertEqual(result.stop_reason, "end_turn")
        self.assertEqual(len(fake.prompts), 2)
        self.assertIn("older messages were dropped", fake.prompts[1])
        self.assertLess(len(fake.messages), 22)
        # A refusal with a small prompt is a real backend problem: no retry.
        fake = FakeAgent(
            failures=1,
            error=EventLoopException(RuntimeError("Error code: 502")),
            messages=turn("ask"),
        )
        with bind(context()), patch.object(settings, "context_tokens", 12000):
            result = await agent._turn(fake, agent._LoopGuard(), "continue")
        self.assertEqual((result.stop_reason, len(fake.prompts)), ("error", 1))


def merged_usage_metrics():
    """Folded in from usage_metrics_test.py: Token usage from the SDK is accumulated for /metrics, tolerating missing metrics."""
    print("\n── usage_metrics_test ──")

    from types import SimpleNamespace

    from app import agent

    before = dict(agent.usage)

    ok = SimpleNamespace(
        metrics=SimpleNamespace(accumulated_usage={"inputTokens": 1200, "outputTokens": 40})
    )
    agent._count_usage(ok, 3)
    expect(agent.usage["input_tokens"] == before["input_tokens"] + 1200)
    expect(agent.usage["output_tokens"] == before["output_tokens"] + 40)
    expect(agent.usage["model_calls"] == before["model_calls"] + 3)
    expect(agent.usage["turns"] == before["turns"] + 1)

    # A result with no metrics (an error path) still counts the turn.
    agent._count_usage(SimpleNamespace(metrics=None), 1)
    agent._count_usage(
        SimpleNamespace(metrics=SimpleNamespace(accumulated_usage={"inputTokens": "x"})), 0
    )
    expect(agent.usage["input_tokens"] == before["input_tokens"] + 1200)
    expect(agent.usage["turns"] == before["turns"] + 3)


from _check import expect, section as _section  # noqa: E402

_section(merged_usage_metrics)
if __name__ == "__main__":
    from _check import run_unittest

    raise SystemExit(run_unittest(OutputTruncation, ContextFit))
