"""Per-request traces: built from the harness's own hooks, bounded, and rebuilt from log
lines when the index no longer holds a turn."""

from _check import run_unittest  # noqa: E402

import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from app import logs_api, reasoning, traces  # noqa: E402
from app.config import settings  # noqa: E402
from app.context import LoopState  # noqa: E402


def ctx(rid="abcdef123456", thread="12345", email="owner@example.com"):
    return SimpleNamespace(request_id=rid, thread_id=thread, google_email=email, loop=LoopState())


class Index(unittest.TestCase):
    def setUp(self):
        traces._index.clear()

    def test_a_turn_is_traced_through_the_hooks(self):
        c = ctx()
        c.loop.facts.append(("cvss", ("CVE-1", 9.4), "S1 threat_lookup(query=CVE-1)"))
        self.assertEqual(traces.ensure(c).origin, "discord")
        traces.tool_done(c, "threat_lookup", "query=CVE-1", "ok", 0.812)
        traces.tool_done(c, "research_brief", "", "ok", 0.0031)
        checked = [
            reasoning.Checked(
                reasoning.Claim(
                    predicate="cvss", args=["CVE-1", 9.4], sentence="CVE-1 scores 9.4."
                ),
                "proved",
                "S1 threat_lookup(query=CVE-1)",
                "something on file supports the claim",
                (),
                ("S1 threat_lookup(query=CVE-1)",),
            )
        ]
        c.loop.review = {
            "claims": 1,
            "proved": 1,
            "contradicted": 0,
            "unsupported": 0,
            "stale": 0,
            "mistranslated": 0,
            "failed": [],
            "timed_out": False,
            "feedback": False,
            "revised": False,
        }
        traces.review(c, c.loop.review, checked)
        traces.finished(c, SimpleNamespace(suspended=False, stop_reason="end_turn"))
        t = traces.get("abcdef123456")
        self.assertEqual(
            [(x["seq"], x["name"], x["ms"]) for x in t.tools],
            [(1, "threat_lookup", 812), (2, "research_brief", 3)],
        )
        self.assertEqual(t.state, "done")
        self.assertEqual(t.stop_reason, "end_turn")
        self.assertEqual(t.facts_count, 1)
        self.assertEqual(t.verdicts[0]["rule"], "something on file supports the claim")
        self.assertEqual(t.verdicts[0]["sources"], ["S1 threat_lookup(query=CVE-1)"])
        self.assertIn("P1. cvss(CVE-1, 9.4)", t.brief or "")
        self.assertNotIn("brief", t.to_json())
        self.assertIn("brief", t.to_json(brief=True))
        summary = traces.summaries()[0]
        self.assertEqual((summary["tool_count"], summary["rid"]), (2, "abcdef123456"))
        self.assertNotIn("tools", summary)

    def test_sessions_approvals_and_the_cap(self):
        traces.started(
            "aaaa00000001", origin="api", session="s1", email="owner@example.com", thread="local-x"
        )
        traces.approval_asked(
            "aaaa00000001",
            {
                "id": "int-1",
                "title": "Run Python",
                "detail": "print(1)",
                "kind": "tool",
                "record": None,
            },
        )
        self.assertEqual(traces.get("aaaa00000001").state, "awaiting_approval")
        traces.approval_answered("aaaa00000001", "int-1", True, "api")
        t = traces.get("aaaa00000001")
        self.assertEqual(
            (t.state, t.approvals[0]["answer"], t.approvals[0]["source"]), ("running", True, "api")
        )
        traces.finished(ctx("aaaa00000001", thread="local-x"), SimpleNamespace(suspended=True))
        self.assertEqual(traces.get("aaaa00000001").state, "awaiting_approval")
        traces.finished(ctx("aaaa00000001", thread="local-x"), None)
        self.assertEqual((t.state, t.stop_reason), ("error", "crashed"))
        traces.cancelled("aaaa00000001")  # already finished: unchanged
        self.assertEqual(t.state, "error")
        with patch.object(settings, "trace_history", 3):
            for i in range(5):
                traces.started(f"bbbb0000000{i}", origin="mcp", thread="local-y")
            self.assertEqual(list(traces._index), ["bbbb00000002", "bbbb00000003", "bbbb00000004"])

    def test_a_trace_is_rebuilt_from_log_lines(self):
        rid = "732aa0b32da8"
        raw = [
            f"2026-11-02T03:36:40+0000 INFO    discord-bot.session-api | local prompt rid={rid} email=owner@example.com session=dbg",
            f"2026-11-02T03:36:41+0000 INFO    discord-bot.agent | tool_done rid={rid} email=owner@example.com name=threat_lookup outcome=ok ms=812",
            f"2026-11-02T03:36:42+0000 INFO    discord-bot.session-api | approval granted rid={rid} email=owner@example.com title=Run Python subject=run_python sha=0123456789ab record=APR-1 source=api",
            f"2026-11-02T03:36:43+0000 INFO    discord-bot.agent | tool_done rid={rid} email=owner@example.com name=run_python outcome=ok ms=4000",
            f"2026-11-02T03:36:44+0000 INFO    discord-bot.agent | claims research rid={rid} facts=3 brief_called=True",
            f"2026-11-02T03:36:45+0000 INFO    discord-bot.reasoning | verdict rid={rid} claim=c0 verdict=proved predicate=cvss rule='something on file supports the claim' derived_by=- sources=S1 threat_lookup(…)",
            f"2026-11-02T03:36:45+0000 INFO    discord-bot.reasoning | verdict rid={rid} claim=c1 verdict=unsupported predicate=epss rule='nothing recorded meets the claim or opposes it' derived_by=- sources=-",
            f"2026-11-02T03:36:45+0000 INFO    discord-bot.reasoning | claims checked rid={rid} n=2 proved:cvss['CVE-1', 9.4] assessment=None unsupported:epss['CVE-1', 0.5] assessment=None",
            f"2026-11-02T03:36:46+0000 INFO    discord-bot.session-api | local answered rid={rid} email=owner@example.com session=dbg state=done stop=end_turn rounds=1",
            "2026-11-02T03:36:47+0000 INFO    discord-bot.agent | tool_done rid=ffffffffffff email=o name=other outcome=ok ms=1",
        ]
        lines = [logs_api.parse_line(x) for x in raw]
        t = traces.from_lines(rid, lines)
        self.assertEqual(
            (t.source, t.origin, t.session, t.email), ("logs", "api", "dbg", "owner@example.com")
        )
        self.assertEqual(
            [(x["name"], x["ms"]) for x in t.tools], [("threat_lookup", 812), ("run_python", 4000)]
        )
        self.assertEqual(
            (t.approvals[0]["title"], t.approvals[0]["answer"], t.approvals[0]["record"]),
            ("Run Python", True, "APR-1"),
        )
        self.assertEqual(t.facts_count, 3)
        self.assertEqual([v["verdict"] for v in t.verdicts], ["proved", "unsupported"])
        self.assertEqual(
            (t.review["claims"], t.review["proved"], t.review["unsupported"]), (2, 1, 1)
        )
        self.assertEqual(
            (t.state, t.stop_reason, t.finished), ("done", "end_turn", "2026-11-02T03:36:46+0000")
        )
        self.assertIsNone(traces.from_lines("000000000000", lines))


class Facts(unittest.TestCase):
    """The turn's facts are kept for the rules workbench's replay, bounded, and only served
    when asked for."""

    def setUp(self):
        traces._index.clear()

    def test_finished_keeps_at_most_trace_facts_max(self):
        from fakes import setting

        c = ctx()
        for i in range(5):
            c.loop.facts.append(("cvss", (f"CVE-{i}", 9.0), f"S{i} threat_lookup(query=CVE-{i})"))
        with setting("trace_facts_max", 3), patch.object(reasoning, "brief", return_value=""):
            traces.finished(c, SimpleNamespace(stop_reason="end_turn"))
        t = traces.get(c.request_id)
        self.assertEqual(t.facts_count, 5)
        self.assertEqual(
            t.facts,
            [["cvss", [f"CVE-{i}", 9.0], f"S{i} threat_lookup(query=CVE-{i})"] for i in range(3)],
        )
        self.assertNotIn("facts", t.to_json())
        self.assertNotIn("facts", t.to_json(brief=True))
        self.assertNotIn("facts", t.summary())
        self.assertEqual(len(t.to_json(facts=True)["facts"]), 3)
        c2 = ctx(rid="bbbbbb222222")
        c2.loop.facts.append(("cvss", ("CVE-9", 1.0), "S1 x"))
        with setting("trace_facts_max", 0), patch.object(reasoning, "brief", return_value=""):
            traces.finished(c2, SimpleNamespace(stop_reason="end_turn"))
        self.assertEqual(traces.get("bbbbbb222222").facts, [])

    def test_a_trace_rebuilt_from_logs_has_no_facts(self):
        t = traces.from_lines(
            "cccccc333333",
            [{"rid": "cccccc333333", "kind": "claims research", "fields": {"facts": "4"}}],
        )
        self.assertEqual((t.facts_count, t.facts, t.source), (4, [], "logs"))


if __name__ == "__main__":
    raise SystemExit(run_unittest(Index, Facts))
