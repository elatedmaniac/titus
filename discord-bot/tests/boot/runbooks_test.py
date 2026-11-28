"""Runbooks: mined from the harness's ledgers, recalled by question, advised by rule."""

from _check import run_unittest  # noqa: E402

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import goal_facts, runbooks
from app.config import settings


def recall_fixture():
    """What TKT-0020's runs left, in the fact store's shape: sources name the recording call."""
    got = goal_facts.Recall()
    for i in range(30):
        got.facts.append(
            (
                "vote_tally",
                (f"bill:hr{i}-119", None, "yea", "all", 200 + i),
                "3b5feb90/S10 congress_votes(bill=H.R. 3633, congress=119)",
            )
        )
    for i in range(12):
        got.facts.append(
            (
                "fec_contribution",
                (f"DONOR {i}", "fec:C00800623", 500.0, "2025-03-09"),
                "4f9f8189/S2 fec_contributions(committee=C00800623, cycle=2026)",
            )
        )
    got.facts.append(
        ("name", ("bioguide:T000468", "Thomas Tillis"), "4f9f8189/S1 member_lookup(name=Tillis)")
    )
    got.lookups = [
        ("goal_milestone", "…", "ok", 29),
        ("ticket_recall", "query=M2 recipient list", "ok", 26),
        ("ticket_recall", "query=receipts verified", "ok", 4),
        ("congress_votes", "bill=H.R. 3633, congress=119", "ok", 4),
        ("congress_votes", "bill=S. 4469, congress=119", "ok", 5),
        ("fec_contributions", "committee=C00800623, cycle=2026", "ok", 1),
        ("member_lookup", "name=Tillis", "ok", 1),
        ("web_fetch", "url=https://clerk.house.gov/Votes/2025199", "error", 1),
        ("quiver_data", "dataset=bill_summaries, query=prediction markets", "empty", 2),
    ]
    got.runs = 5
    return got


QUESTION = (
    "investigate all the AI and prediction market lobbying, the Congress people who received "
    "money from those PACs and individuals, and recent legislation they voted on"
)


class Runbooks(unittest.TestCase):
    def test_mining_keeps_call_shapes_that_recorded_facts_and_the_dead_ends(self):
        book = runbooks.mine("TKT-0020", QUESTION, recall_fixture())
        self.assertIsNotNone(book)
        self.assertEqual(book.domain, "politics")
        shapes = [(s.tool, s.arguments, s.facts) for s in book.steps]
        self.assertEqual(
            shapes,
            [
                ("congress_votes", ("bill", "congress"), 30),
                ("fec_contributions", ("committee", "cycle"), 12),
                ("member_lookup", ("name",), 1),
            ],
        )
        self.assertEqual(book.steps[0].calls, 9, "both bills' calls fold into one shape")
        dead = {(s.tool, s.arguments): s.calls for s in book.dead_ends}
        self.assertEqual(
            dead,
            {
                ("ticket_recall", ("query",)): 30,
                ("web_fetch", ("url",)): 1,
                ("quiver_data", ("dataset", "query")): 2,
            },
        )
        self.assertEqual(book.facts, 43)
        self.assertEqual(book.runs, 5)
        self.assertEqual(book.signature, runbooks.signature())
        # No values survive: a runbook names shapes, never which bill.
        self.assertNotIn("3633", book.model_dump_json())
        self.assertIsNone(runbooks.mine("TKT-0001", "q", goal_facts.Recall()))
        self.assertEqual(runbooks.arg_names("bill=H.R. 3633, congress=119"), ("bill", "congress"))
        self.assertEqual(runbooks.arg_names("name=Cruz, Ted, state=TX"), ("name", "state"))
        self.assertEqual(runbooks.arg_names("…"), ())

    def test_recall_by_domain_then_overlap_and_advice_by_rule(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(settings, "feed_db_path", str(Path(tmp) / "feeds.sqlite")),
        ):
            self.assertIsNotNone(runbooks.remember("TKT-0020", QUESTION, recall_fixture()))
            # A runbook on another subject with no overlap and another domain is not recalled.
            other = goal_facts.Recall()
            other.facts = [
                ("rating", (f"x{i}", 4.5), "aabbccdd/S1 places_search(query=ramen)")
                for i in range(6)
            ]
            other.lookups = [("places_search", "query=ramen, near=Seattle", "ok", 1)]
            self.assertIsNotNone(runbooks.remember("TKT-0030", "best ramen near Pike Place", other))
            found = runbooks.recall(
                "Which PACs funded the senators who voted on the prediction market bill?",
                domain="politics",
            )
            self.assertEqual([b.ticket for b in found], ["TKT-0020"])
            # Word overlap alone reaches it too; a question about noodles does not.
            self.assertEqual(
                [
                    b.ticket
                    for b in runbooks.recall(
                        "lobbying by prediction market firms and the Congress votes"
                    )
                ],
                ["TKT-0020"],
            )
            self.assertEqual(
                [b.ticket for b in runbooks.recall("ramen near Pike Place", domain="travel")],
                ["TKT-0030"],
            )
            self.assertEqual(runbooks.recall("quantum chromodynamics lattice"), [])
            # The ticket's own runbook is never its advice.
            self.assertEqual(runbooks.recall(QUESTION, domain="politics", exclude="TKT-0020"), [])
            # A signature change retires it.
            with patch.object(runbooks, "signature", return_value="0" * 16):
                self.assertEqual(runbooks.recall(QUESTION, domain="politics"), [])

            held = {
                "congress_votes",
                "fec_contributions",
                "member_lookup",
                "ticket_recall",
                "web_fetch",
            }
            made = [
                ("member_lookup", "name=Cruz", "ok", 1),
                ("fec_contributions", "committee=C1, cycle=2024", "empty", 1),
            ]
            advise, avoid = runbooks.advised(found, made, held)
            self.assertEqual([(s.tool, t) for s, t, _r in advise], [("congress_votes", "TKT-0020")])
            self.assertTrue(all(rule for _s, _t, rule in advise), advise)
            self.assertEqual(sorted(s.tool for s, _t, _r in avoid), ["ticket_recall", "web_fetch"])
            text = runbooks.advice(advise, avoid)
            self.assertIn("a hypothesis, not evidence", text)
            self.assertIn(
                "congress_votes(bill, congress) — 30 facts over 9 call(s) on TKT-0020", text
            )
            self.assertIn("ticket_recall(query) — 30 call(s) on TKT-0020, nothing recorded", text)
            self.assertNotIn("3633", text)
            # The whole block, from the question, with the domain read off the question.
            block = runbooks.block(
                "Which PACs funded the senators who voted on the prediction market bill?",
                ticket="TKT-0040",
                lookups=made,
                held=held,
            )
            self.assertIn("Runbooks from earlier goals", block)
            self.assertEqual(runbooks.block("ramen", ticket="TKT-0030", lookups=[], held=held), "")
            self.assertEqual(runbooks.advice([], []), "")


if __name__ == "__main__":
    raise SystemExit(run_unittest(Runbooks))
