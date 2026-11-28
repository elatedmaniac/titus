"""Rules the agent proposes: read by the engine before they are kept, run in shadow until an
admin approves them, then part of the program with their head in the vocabulary. The core
is read-only and wins every conflict."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from app import hypotheses, reasoning  # noqa: E402
from app.config import settings  # noqa: E402

SRC = "S1 source_fetch(source=propublica_nonprofits, operation=organization)"
FACTS = [
    ("name", ("ein:530196605", "American National Red Cross"), SRC),
    ("nonprofit_revenue", ("ein:530196605", "2025-06-01", 3916983933.0), SRC),
    ("nonprofit_revenue", ("ein:111111111", "2024", 5000.0), SRC),
]
RULE = "big_nonprofit(E, P) :- nonprofit_revenue(E, P, A), :float:ge(A, 1000000000.0)."


class Hypotheses(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.patched = patch.object(settings, "feed_db_path", str(Path(self.tmp.name, "feeds.db")))
        self.patched.start()
        hypotheses._registered.clear()
        for pred, origin in list(reasoning.EXTENSIONS.items()):
            if origin.startswith("rule:"):
                reasoning.forget_extension(pred)

    def tearDown(self):
        self.patched.stop()
        self.tmp.cleanup()

    def propose(self, name="revenue over $1B", rule=RULE, **kw):
        return hypotheses.propose(
            name,
            rule,
            kw.pop(
                "meaning", "the organisation's revenue for the period was a billion dollars or more"
            ),
            kw.pop("args", ["id", "period"]),
            kw.pop("kinds", {"id": "entity", "period": "date"}),
            proposer="agent@example.com",
            **kw,
        )

    def test_the_engine_reads_a_proposal_before_it_is_kept(self):
        for rule, args, why in [
            ("exploited(C) :- ransomware_use(C, K).", ["cve"], "core predicate"),
            (
                "nonprofit_revenue(E, P, A) :- name(E, N).",
                ["id", "period", "usd"],
                "recorded by a data source",
            ),
            ("loops(C) :- !loops(C).", ["cve"], "does not lint"),  # unbound negation, unsafe head
            ("ghost(X) :- no_such_predicate(X).", ["id"], "does not lint"),  # unknown predicate
            (
                "loops(C) :- kev(C, A, D), !loops(C).",
                ["cve"],
                "not stratifiable",
            ),  # the lint, not the engine, refuses this
            (
                "big_nonprofit(E, P) :- nonprofit_revenue(E, P, A)",
                ["id", "period"],
                "Mangle syntax",
            ),
            (RULE, ["id"], "argument(s)"),
            (RULE, ["id", "when"], "has no kind"),
        ]:
            with self.assertRaises(ValueError, msg=rule) as caught:
                self.propose(rule=rule, args=args, kinds={"id": "entity", "period": "date"})
            self.assertIn(why, str(caught.exception), rule)
        self.assertEqual(hypotheses.listing(), [])

    def test_a_kept_proposal_runs_in_shadow_until_approved(self):
        p = self.propose()
        self.assertEqual(p.status, "proposed")
        self.assertEqual(p.head, "big_nonprofit")
        with self.assertRaises(ValueError):
            self.propose()  # the same clause twice
        research = reasoning.Research(list(FACTS))
        m = research.model()
        self.assertNotIn("big_nonprofit", m.facts)  # shadow: nothing a verdict reads
        self.assertNotIn("big_nonprofit", reasoning.VOCABULARY)
        found = hypotheses.shadow(m)
        self.assertEqual(
            [(f, q.id) for f, q, _ in found],
            [(("big_nonprofit", ("ein:530196605", "2025-06-01")), p.id)],
        )
        brief = reasoning.brief(research)
        self.assertIn("Hypotheses (proposed rules in shadow; NOT evidence", brief)
        self.assertIn("H1. big_nonprofit(ein:530196605, 2025-06-01) — would follow from", brief)
        self.assertIn(p.id, brief)
        self.assertEqual(hypotheses.get(p.id).hits, 2)  # shadow() ran twice

        approved = hypotheses.decide(p.id, True, "owner@example.com")
        self.assertEqual(approved.status, "approved")
        self.assertIn("big_nonprofit", reasoning.VOCABULARY)
        self.assertEqual(reasoning.EXTENSIONS["big_nonprofit"], f"rule:{p.id}")
        self.assertIn("big_nonprofit", reasoning.CLAIMABLE)
        self.assertIn("big_nonprofit", reasoning.extract_system())
        self.assertIn("revenue over $1B", hypotheses.approved_text())
        m = reasoning.Research(list(FACTS)).model()
        self.assertIn(("ein:530196605", "2025-06-01"), m.facts["big_nonprofit"])
        why = m.why[("big_nonprofit", ("ein:530196605", "2025-06-01"))]
        self.assertEqual(why.rule, "revenue over $1B")
        self.assertEqual(
            why.premises, (("nonprofit_revenue", ("ein:530196605", "2025-06-01", 3916983933.0)),)
        )
        claim = reasoning.Claim(
            predicate="big_nonprofit",
            args=["ein:530196605", "2025-06-01"],
            sentence="The Red Cross is a billion-dollar nonprofit as of its 2025-06-01 period.",
        )
        checked = reasoning.check(reasoning.Research(list(FACTS)), [claim])[0]
        self.assertEqual(checked.verdict, "proved", checked.because)
        self.assertIn("revenue over $1B", checked.because)
        self.assertEqual(checked.sources, (SRC,))
        with self.assertRaises(ValueError):
            hypotheses.decide(p.id, False, "owner@example.com")  # already decided
        self.assertEqual(hypotheses.brief_lines(m), [])  # nothing proposed remains

    def test_a_rule_over_raw_cells_derives_before_any_predicate_exists(self):
        """The prototyping path: rows a tool returned are cells; a proposed rule reads them."""
        src = "S2 source_fetch(source=propublica_nonprofits, operation=filings)"
        facts = [
            ("row", ("f:ab:0", "source_fetch:propublica_nonprofits.filings"), src),
            ("cell", ("f:ab:0", "ein", 530196605.0), src),
            ("cell", ("f:ab:0", "tax_prd_yr", 2023.0), src),
            ("cell", ("f:ab:0", "totrevenue", 3217077611.0), src),
        ]
        p = self.propose(
            name="revenue by year from the rows",
            rule='rev_row(E, P, U) :- row(R, T), cell(R, "ein", E), cell(R, "tax_prd_yr", P), cell(R, "totrevenue", U).',
            args=["id", "period", "usd"],
            kinds={"id": "entity", "period": "date", "usd": "money"},
        )
        m = reasoning.Research(facts).model()
        found = hypotheses.shadow(m)
        self.assertEqual(
            [f for f, _q, _p in found], [("rev_row", (530196605.0, 2023.0, 3217077611.0))]
        )
        self.assertIn("would follow from", reasoning.brief(reasoning.Research(facts)))
        # A brief long enough to be cut still ends with the rows count and the hypotheses.
        many = facts + [
            ("nonprofit_assets", (f"ein:{i:09d}", "2023", float(i)), src) for i in range(80)
        ]
        brief = reasoning.brief(reasoning.Research(many))
        self.assertIn("more lines omitted", brief)
        self.assertIn("Rows on file: 1 record(s) with 3 cells", brief)
        self.assertIn("H1. rev_row(530196605, 2023, 3217077611) — would follow from", brief)
        with self.assertRaises(ValueError) as caught:
            self.propose(
                name="unsafe",
                rule='loose(E, F) :- cell(R, "ein", E).',
                args=["id", "x"],
                kinds={"id": "entity", "x": "text"},
            )
        self.assertIn("does not lint", str(caught.exception))
        self.assertIn("head variable F", str(caught.exception))
        hypotheses.decide(p.id, False, "owner@example.com", "promote to a facts: block instead")

    def test_a_rejected_rule_never_runs(self):
        p = self.propose(
            name="small nonprofit",
            rule="small_nonprofit(E, P) :- nonprofit_revenue(E, P, A), :float:lt(A, 10000.0).",
        )
        hypotheses.decide(p.id, False, "owner@example.com", "not useful")
        self.assertEqual(hypotheses.get(p.id).status, "rejected")
        self.assertEqual(hypotheses.approved_text(), "")
        m = reasoning.Research(list(FACTS)).model()
        self.assertNotIn("small_nonprofit", m.facts)
        self.assertEqual(hypotheses.shadow(m), [])
        self.assertNotIn("small_nonprofit", reasoning.VOCABULARY)
        again = self.propose(
            name="small nonprofit",
            rule="small_nonprofit(E, P) :- nonprofit_revenue(E, P, A), :float:lt(A, 10000.0).",
        )
        self.assertEqual(again.status, "proposed")  # a rejected clause may be proposed again


class RefusedRule(unittest.TestCase):
    def test_a_refused_stored_rule_degrades_to_the_core(self):
        broken = "# refers to nothing the engine knows\nghost(X) :- no_such_predicate(X)."
        research = reasoning.Research(
            [("kev", ("CVE-2024-1", "2024-01-01", "2024-01-22"), "S1 threat_lookup(…)")]
        )
        with (
            patch.object(hypotheses, "approved_text", return_value=broken),
            self.assertLogs("discord-bot.reasoning", "WARNING") as logs,
        ):
            m = research.model()
        self.assertIn(("CVE-2024-1",), m.facts["exploited"])  # the core still derives
        self.assertIn("core only this turn", logs.output[0])


if __name__ == "__main__":
    from _check import run_unittest

    raise SystemExit(run_unittest(Hypotheses, RefusedRule))
