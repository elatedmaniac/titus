"""A server thread with no goal remembers what its messages looked up; DMs and goal runs do
not use it; the capability note and the search results say what the harness really does."""

import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx

from app import goal_facts, thread_memory, tool_provider, tools
from app.config import settings
from app.context import RequestContext, bind


def context(
    thread="1340882561026621531",
    private=False,
    rid="r1",
    email="owner@example.com",
    tier="operator",
):
    return RequestContext(
        google_email=email,
        discord_id="1",
        channel_id="1",
        thread_id=thread,
        is_admin=False,
        exec_preapproved=False,
        request_approval=AsyncMock(return_value=True),
        emit_file=AsyncMock(),
        request_id=rid,
        tier=tier,
        private_research=private,
    )


FACT = ("vote", ("bioguide:C001098", "bill:hr1-119", "yea"), "S1 congress_votes(bill=H.R. 1)")


class ThreadMemory(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        for name, value in (
            ("feed_db_path", str(Path(self.directory.name) / "feeds.db")),
            ("thread_memory_days", 14),
        ):
            p = patch.object(settings, name, value)
            p.start()
            self.addCleanup(p.stop)
        # Tier decides what a reader holds; the call-time policy is another suite's concern.
        p = patch.object(tools, "access_denial", lambda name, args=None: None)
        p.start()
        self.addCleanup(p.stop)

    def message(self, ctx, facts=(), ledger=()):
        """One message: begin, record what its tools would, end."""
        with bind(ctx):
            thread_memory.begin()
            ctx.loop.facts += list(facts)
            ctx.loop.ledger += list(ledger)
            note = ctx.loop.memory_note
            brief = list(ctx.loop.facts)
            thread_memory.end()
        return note, brief

    def test_a_later_message_sees_what_an_earlier_one_recorded(self):
        note, brief = self.message(
            context(rid="r1"), [FACT], [("congress_votes", "bill=H.R. 1, congress=119", "ok")]
        )
        self.assertEqual((note, brief), ("", [FACT]), "nothing on file the first time")
        note, brief = self.message(context(rid="r2"))
        self.assertIn(
            "Already on file from earlier messages in this thread: 1 recorded facts", note
        )
        self.assertIn("congress_votes(bill=H.R. 1, congress=119) → ok", note)
        self.assertEqual([(p, a) for p, a, _s in brief], [FACT[:2]], "a premise, labelled by run")
        self.assertIn("/", brief[0][2].split(" ", 1)[0])
        # Another thread does not see it.
        note, brief = self.message(context(thread="999", rid="r3"))
        self.assertEqual((note, brief), ("", []))

    def test_memory_is_one_persons_and_only_from_tools_their_tier_holds(self):
        """A shared thread: another member never gets the owner's recorded facts or lookups,
        and a reader's recall drops anything an operator-only tool recorded."""
        self.message(
            context(rid="r1"), [FACT], [("congress_votes", "bill=H.R. 1, congress=119", "ok")]
        )
        note, brief = self.message(context(rid="r2", email="member@example.com"))
        self.assertEqual((note, brief), ("", []), "another member of the same thread")
        # The same person, later a reader: congress_votes is an operator tool, so its facts
        # and its lookup are not replayed to them.
        self.assertNotEqual(tools.TOOL_TIER.get("congress_votes"), "reader")
        note, brief = self.message(context(rid="r3", tier="reader"))
        self.assertEqual(brief, [])
        self.assertNotIn("congress_votes", note)
        self.assertEqual(
            goal_facts.tool_of("ab12cd34/S3 lobbying_filings(client=X)"), "lobbying_filings"
        )
        self.assertEqual(goal_facts.tool_of("no tool here"), "")

    def test_dms_goal_runs_old_facts_and_the_off_switch_are_left_out(self):
        self.message(context(thread="dm-abc", private=True), [FACT], [("rag_search", "q=x", "ok")])
        with goal_facts.connect() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM facts").fetchone()[0], 0)
        ctx = context()
        ctx.loop.goal_run = object()
        with bind(ctx):
            self.assertEqual(thread_memory.key(), "")
        self.message(context(rid="r1"), [FACT], [("congress_votes", "bill=H.R. 1", "ok")])
        later = time.time() + 15 * 86400
        with patch.object(goal_facts, "_now", lambda: later):
            note, brief = self.message(context(rid="r2"))
        self.assertEqual((note, brief), ("", []), "past thread_memory_days")
        with patch.object(settings, "thread_memory_days", 0), bind(context()):
            self.assertEqual(thread_memory.key(), "")


class Capabilities(unittest.IsolatedAsyncioTestCase):
    async def test_the_note_is_generated_from_the_code_and_true_of_it(self):
        with patch.object(tools, "access_denial", lambda name, args=None: None):
            text = tool_provider.capabilities("operator")
            dm = tool_provider.capabilities("operator", private=True)
        self.assertIn(
            "run at the same time, except two that need the same browser or sandbox", text
        )
        self.assertIn("never describe your own tools or limits from memory", text)
        self.assertIn("politics (", text)
        self.assertIn("Registered sources for source_describe and source_fetch: comtrade", text)
        self.assertNotIn("Registered sources", dm, "source tools are not offered in a DM")
        self.assertLess(len(text), 1400, "a note, not a manual")
        # What it claims about concurrency is what the executor does.
        self.assertTrue(tools.parallelizable(["member_lookup", "fec_contributions"]))
        self.assertTrue(tools.parallelizable(["member_lookup", "browser_navigate"]))
        self.assertFalse(tools.parallelizable(["browser_navigate", "browser_click"]))
        self.assertFalse(tools.parallelizable(["run_python", "dataset_profile"]))

    async def test_search_results_carry_score_and_more_context_and_the_key_in_a_header(self):
        body = {
            "answer": "a",
            "results": [
                {"title": "T", "url": "https://e.test/1", "content": "x " * 1000, "score": 0.83},
                {"title": "U", "url": "https://e.test/2", "content": "short"},
            ],
        }
        post = AsyncMock(
            return_value=httpx.Response(
                200, json=body, request=httpx.Request("POST", "https://api.tavily.com/search")
            )
        )
        with (
            patch.object(settings, "tavily_api_key", "tvly-secret"),
            patch.object(tools._tavily, "post", post),
        ):
            out = await tools.web_search("prediction markets lobbying")
        sent = post.await_args.kwargs
        self.assertEqual(sent["headers"], {"Authorization": "Bearer tvly-secret"})
        self.assertNotIn("api_key", sent["json"])
        self.assertNotIn("tvly-secret", str(sent["json"]))
        self.assertIn("[1] T · relevance 0.83", out)
        self.assertIn("[2] U\n", out, "no score, no label")
        self.assertIn("x " * 500, out, "longer than the old 500-character cut")
        self.assertLessEqual(out.count("x"), tools.SEARCH_EXCERPT)


if __name__ == "__main__":
    failed = 0
    run = 0
    for case in (ThreadMemory, Capabilities):
        result = unittest.TextTestRunner(verbosity=2).run(
            unittest.defaultTestLoader.loadTestsFromTestCase(case)
        )
        run += result.testsRun
        failed += len(result.failures) + len(result.errors)
    print(f"{run - failed} passed, {failed} failed")
    raise SystemExit(bool(failed))
