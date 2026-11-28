"""Facts and lookups a goal's runs record persist per ticket and come back into the next
run's research, labelled by the run that recorded them (app/goal_facts.py)."""

from _check import run_unittest  # noqa: E402

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import goal_facts, reasoning
from app.config import settings
from app.context import LoopState


def loop_with(facts, ledger, observed=None, window=None):
    loop = LoopState()
    loop.facts = list(facts)
    loop.ledger = list(ledger)
    loop.observed = dict(observed or {})
    loop.window = dict(window or {})
    return loop


class Facts(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        setting = patch.object(
            settings, "feed_db_path", str(Path(self.directory.name) / "feeds.db")
        )
        setting.start()
        self.addCleanup(setting.stop)

    def test_remember_then_preload_labels_facts_by_run_and_keeps_their_times(self):
        src = "S1 lobbying_filings(client=Kalshi)"
        run1 = loop_with(
            [
                (
                    "lobbying_spend",
                    ("KALSHI, INC", "MILLER STRATEGIES, LLC", 80000.0, "2025-04-21"),
                    src,
                )
            ],
            [("lobbying_filings", "client=Kalshi", "ok"), ("web_search", "q=x", "empty")],
            observed={src: "2026-10-31T03:00:00Z"},
            window={src: 72.0},
        )
        self.assertEqual(goal_facts.remember("TKT-0001", "c83b9bae66964ef2", run1), 1)
        # The same fact again, from another run, is one fact; the lookup counts its repeat.
        run2 = loop_with(run1.facts, [("lobbying_filings", "client=Kalshi", "ok")])
        self.assertEqual(goal_facts.remember("TKT-0001", "deadbeef00000000", run2), 0)

        fresh = LoopState()
        got = goal_facts.preload(fresh, "TKT-0001")
        self.assertEqual(
            fresh.facts,
            [
                (
                    "lobbying_spend",
                    ("KALSHI, INC", "MILLER STRATEGIES, LLC", 80000.0, "2025-04-21"),
                    f"c83b9bae/{src}",
                )
            ],
        )
        self.assertEqual(fresh.observed[f"c83b9bae/{src}"], "2026-10-31T03:00:00Z")
        self.assertEqual(fresh.window[f"c83b9bae/{src}"], 72.0)
        self.assertEqual(
            got.lookups,
            [("web_search", "q=x", "empty", 1), ("lobbying_filings", "client=Kalshi", "ok", 2)],
        )
        # Preloading twice adds nothing; remembering a preloaded fact writes nothing new.
        goal_facts.preload(fresh, "TKT-0001")
        self.assertEqual(len(fresh.facts), 1)
        self.assertEqual(goal_facts.remember("TKT-0001", "0123456789abcdef", fresh), 0)
        # Another ticket sees none of it.
        self.assertEqual(goal_facts.recall("TKT-0002").facts, [])

    def test_a_fact_written_under_another_vocabulary_is_not_replayed(self):
        """Each stored fact carries its predicate's shape (reasoning.stamp). A predicate whose
        arguments or kinds change retires the rows written under the old shape; rows written
        before stamps existed are checked by predicate and arity; an unknown predicate or a
        wrong arity is never replayed. Every refusal is counted per predicate."""
        src = "S1 congress_votes(bill=H.R. 1, congress=119)"
        fact = ("vote", ("bioguide:C001098", "bill:hr1-119", "yea"), src)
        goal_facts.remember("TKT-0001", "run-aaaaaaaa", loop_with([fact], []))
        with goal_facts.connect() as conn:
            stamp = conn.execute("SELECT stamp FROM facts").fetchone()[0]
        self.assertEqual(stamp, reasoning.stamp("vote"))
        self.assertEqual(len(stamp), 16)
        self.assertEqual(len(goal_facts.recall("TKT-0001").facts), 1)
        # The vocabulary changes the shape of `vote`: the old row is quarantined, not replayed.
        with patch.object(reasoning, "stamp", return_value="0" * 16):
            got = goal_facts.recall("TKT-0001")
        self.assertEqual(got.facts, [])
        self.assertEqual(got.quarantined, {"vote": 1})
        # Rows from before stamps: kept when predicate and arity still hold, else quarantined.
        with goal_facts.connect() as conn:
            conn.execute("UPDATE facts SET stamp=''")
            for pred, args in (
                ("vote", ["bioguide:A000055", "bill:hr1-119", "nay"]),
                ("vote", ["bioguide:A000055", "bill:hr1-119"]),
                ("retired_predicate", ["x", "y"]),
            ):
                conn.execute(
                    "INSERT INTO facts(ticket, run, pred, args, source, at) VALUES (?,?,?,?,?,?)",
                    ("TKT-0001", "run-legacy", pred, __import__("json").dumps(args), src, 1.0),
                )
        got = goal_facts.recall("TKT-0001")
        self.assertEqual(
            sorted(a[0] for p, a, _s in got.facts), ["bioguide:A000055", "bioguide:C001098"]
        )
        self.assertEqual(got.quarantined, {"retired_predicate": 1, "vote": 1})
        # The stamp depends on the shape, not on the predicate's name alone.
        self.assertNotEqual(reasoning.stamp("vote"), reasoning.stamp("lobbied_on"))
        self.assertEqual(reasoning.stamp("not_a_predicate"), "")

    def test_note_lists_lookups_with_outcomes_and_the_rule(self):
        self.assertEqual(goal_facts.note(goal_facts.Recall()), "")
        got = goal_facts.Recall(
            facts=[("x", ("a",), "r/S1 t()")] * 3,
            lookups=[
                ("quiver_data", "dataset=bill_summaries, query=tax", "ok", 2),
                ("web_search", "q=y", "empty", 1),
            ],
        )
        text = goal_facts.note(got)
        self.assertIn("3 recorded facts", text)
        self.assertIn("- quiver_data(dataset=bill_summaries, query=tax) → ok ×2", text)
        self.assertIn("- web_search(q=y) → empty", text)
        self.assertIn("Do not repeat a lookup that answered", text)
        self.assertIn("(and 1 earlier)", goal_facts.note(got, limit=1))

    def test_preload_cap_keeps_the_newest(self):
        loop = loop_with([("name", (f"id{i}", f"n{i}"), "S1 t()") for i in range(5)], [])
        goal_facts.remember("TKT-0003", "run0000000000000", loop)
        with patch.object(settings, "goal_facts_preload", 2):
            got = goal_facts.recall("TKT-0003")
        self.assertEqual(len(got.facts), 2)
        self.assertEqual(got.runs, 1)


if __name__ == "__main__":
    raise SystemExit(run_unittest(Facts))
