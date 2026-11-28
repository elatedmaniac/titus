"""Structured next steps: a handoff's or note's committed lookup, validated against the tool's
schema and parsed back; and the lookups the facts on file call for (reasoner/next.mg)."""

from _check import run_unittest  # noqa: E402

import unittest

from app import goal_steps


class Steps(unittest.TestCase):
    def test_check_renders_and_parses_a_real_tool_and_argument(self):
        step = goal_steps.check_lookup(
            {"tool": "congress_votes", "argument": "bill", "value": "H.R. 3633", "why": "lobbied"}
        )
        self.assertIsInstance(step, goal_steps.NextLookup)
        text = goal_steps.render_step(step)
        self.assertEqual(text, "Next: congress_votes(bill=H.R. 3633) — lobbied")
        back = goal_steps.parse_step("done: x | state: y | next: " + text)
        self.assertEqual(
            (back.tool, back.argument, back.value), ("congress_votes", "bill", "H.R. 3633")
        )
        self.assertIsNone(goal_steps.parse_step("no step here"))

    def test_check_refuses_unknown_tools_arguments_and_shapes(self):
        self.assertIn(
            "names no tool",
            goal_steps.check_lookup({"tool": "google", "argument": "q", "value": "x"}),
        )
        self.assertIn(
            "takes no argument",
            goal_steps.check_lookup({"tool": "congress_votes", "argument": "q", "value": "x"}),
        )
        self.assertIn(
            "next lookup:", goal_steps.check_lookup({"tool": "congress_votes", "argument": "bill"})
        )
        self.assertIn(
            "next lookup:",
            goal_steps.check_lookup(
                {"tool": "congress_votes", "argument": "bill", "value": "x", "extra": 1}
            ),
        )

    def test_render_note_in_a_fixed_form(self):
        note = goal_steps.MilestoneNote(
            established=["Cruz committee C00492785 (member_lookup)", "  4 receipts  2026 "],
            gap="no Senate positions",
            next=goal_steps.NextLookup(
                tool="fec_contributions", argument="committee", value="C00492785"
            ),
        )
        self.assertEqual(
            goal_steps.render_note(note, "M2 progress"),
            "M2 progress Established: Cruz committee C00492785 (member_lookup); 4 receipts 2026. "
            "Gap: no Senate positions. Next: fec_contributions(committee=C00492785)",
        )
        self.assertEqual(goal_steps.render_note(goal_steps.MilestoneNote()), "")

    def test_fit_note_keeps_the_step_within_the_stores_bytes(self):
        """The store bounds a note at 500 UTF-8 bytes; multibyte punctuation made character
        clipping overshoot. Prose gives way first, then established items, then the gap; the
        next step stays whole and last, where parse_step reads it."""
        step = goal_steps.NextLookup(
            tool="fec_contributions", argument="committee", value="C00900001", why="no receipts"
        )
        note = goal_steps.MilestoneNote(
            established=[f"item {i} — $1.5M… verified" * 3 for i in range(6)],
            gap="members behind FAIRSHAKE — unknown",
            next=step,
        )
        prose = "Run 3 progress — " * 40
        out = goal_steps.fit_note(note, prose)
        self.assertLessEqual(len(out.encode()), 500)
        self.assertTrue(out.endswith(goal_steps.render_step(step)), out[-120:])
        self.assertEqual(
            goal_steps.parse_step(out), goal_steps.NextLookup(**step.model_dump(exclude={"why"}))
        )
        self.assertIn("Gap: members behind FAIRSHAKE", out)
        # Nothing to cut: unchanged. Only a gap and it is too long: cut at a word and marked.
        short = goal_steps.MilestoneNote(gap="small", next=step)
        self.assertEqual(goal_steps.fit_note(short, "ok"), goal_steps.render_note(short, "ok"))
        wide = goal_steps.MilestoneNote(gap="é" * 200)
        cut = goal_steps.fit_note(wide, "", limit=60)
        self.assertLessEqual(len(cut.encode()), 60)
        self.assertIn("…", cut)
        self.assertEqual(goal_steps.fit("a b c", 2), "")
        self.assertEqual(goal_steps.fit("héllo wörld again", 12), "héllo…")

    def test_looked_up_facts_take_the_ids_the_facts_use(self):
        got = goal_steps.looked_up(
            [
                ("fec_contributions", "committee=C00492785, cycle=2026", "ok", 1),
                ("congress_votes", "bill=H.R. 1, congress=119, member=Wahab", "ok", 2),
                ("member_lookup", "name=C001098", "ok", 1),
                ("web_search", "query=very long thing…", "ok", 1),
            ]
        )
        self.assertIn(("fec_contributions", "committee", "fec:C00492785"), got)
        self.assertIn(("congress_votes", "bill", "bill:hr1-119"), got)
        self.assertIn(("member_lookup", "name", "bioguide:C001098"), got)
        self.assertNotIn(("web_search", "query", "very long thing…"), got)
        # A value holding ", " stays one value; the key after it is still read.
        got = goal_steps.looked_up([("member_lookup", "name=Cruz, Ted, state=TX", "ok", 1)])
        self.assertEqual(
            got, [("member_lookup", "name", "Cruz, Ted"), ("member_lookup", "state", "TX")]
        )

    def test_the_next_program_is_fed_every_predicate_it_declares(self):
        """Its inputs are read from next.mg's own declarations: a predicate declared there is
        passed to it without editing a list here (the old tuple had to be kept in step by hand)."""
        from app import mangle

        declared = set(mangle.declared("next")) - {"looked_up"}
        self.assertEqual(set(goal_steps.next_declared()), declared)
        self.assertTrue({"campaign_committee", "vote", "lobbied_on"} <= declared)
        # Every declared predicate is in the vocabulary, so a tool can record it.
        from app import reasoning

        self.assertTrue(declared <= set(reasoning.VOCABULARY), declared - set(reasoning.VOCABULARY))

    def test_derived_lookups_name_the_gap_and_skip_what_was_looked_up(self):
        facts = [
            (
                "campaign_committee",
                ("bioguide:C001098", "fec:C00492785"),
                "r1/S1 member_lookup(name=Cruz)",
            ),
            (
                "campaign_committee",
                ("bioguide:W000832", "fec:C00900001"),
                "r1/S2 member_lookup(name=Wahab)",
            ),
            (
                "fec_contribution",
                ("RICHARDS, CARLEEN", "fec:C00492785", 200.0, "2024-10-16"),
                "r1/S3 fec_contributions(committee=C00492785)",
            ),
            (
                "lobbied_on",
                ("KALSHI, INC", "bill:hr1-119"),
                "r1/S4 lobbying_filings(client=Kalshi)",
            ),
            (
                "vote",
                ("bioguide:A000055", "bill:hr1-119", "yea"),
                "r1/S5 congress_votes(bill=H.R. 1)",
            ),
        ]
        got = goal_steps.derived(facts, [])
        self.assertEqual(
            [(t, a, v) for t, a, v, _ in got],
            [
                ("fec_contributions", "committee", "fec:C00900001"),
                ("member_lookup", "name", "bioguide:A000055"),
            ],
        )
        self.assertEqual(got[0][3], "a member's campaign committee has no receipts on file")
        got = goal_steps.derived(
            facts, [("fec_contributions", "committee=C00900001, cycle=2026", "empty", 1)]
        )
        self.assertEqual(
            [(t, a, v) for t, a, v, _ in got], [("member_lookup", "name", "bioguide:A000055")]
        )
        text = goal_steps.advice(got)
        self.assertIn(
            "- member_lookup(name=A000055) — a member who voted has no campaign committee on file",
            text,
        )
        self.assertEqual(goal_steps.advice([]), "")
        self.assertEqual(
            goal_steps.shown_value("congress_votes", "bill", "bill:hr1-119"), "H.R. 1, congress=119"
        )
        self.assertEqual(goal_steps.derived([], []), [])

    def test_resume_note_points_at_the_step_or_past_it(self):
        step = goal_steps.NextLookup(tool="congress_votes", argument="bill", value="H.R. 3633")
        self.assertIn("Resume with the step", goal_steps.resume_note(step, []))
        self.assertIn(
            "already on file",
            goal_steps.resume_note(
                step, [("congress_votes", "bill=H.R. 3633, congress=119", "ok", 1)]
            ),
        )
        self.assertIn(
            "returned nothing",
            goal_steps.resume_note(step, [("congress_votes", "bill=H.R. 3633", "empty", 1)]),
        )
        self.assertIn(
            "Resume with",
            goal_steps.resume_note(step, [("congress_votes", "bill=H.R. 3633", "throttled", 1)]),
        )
        self.assertEqual(goal_steps.resume_note(None, []), "")


if __name__ == "__main__":
    raise SystemExit(run_unittest(Steps))
