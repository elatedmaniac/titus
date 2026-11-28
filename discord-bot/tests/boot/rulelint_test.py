"""The rule linter: the house rules a proposal must meet before the engine reads it, and the
core programs meet them too."""

from _check import run_unittest  # noqa: E402

import os
import unittest

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from app import mangle, rulelint  # noqa: E402

PROGRAMS = ("research", "operational", "verdicts", "loop", "next", "runbooks")


def messages(text, **kw):
    return [f.message for f in rulelint.project_lint(text, **kw)]


class Lint(unittest.TestCase):
    def test_the_core_programs_lint_clean(self):
        for program in PROGRAMS:
            text = mangle.source(program)
            self.assertIn("Decl ", text, program)
            found = rulelint.project_lint(text, program)
            self.assertEqual([str(f) for f in rulelint.errors(found)], [], program)
            self.assertEqual(len(mangle.rules(program)), len(rulelint.parse(text)[0]), program)

    def test_a_good_rule_has_no_findings(self):
        self.assertEqual(
            messages(
                "# revenue over a billion\n"
                "big_nonprofit(E, P) :- nonprofit_revenue(E, P, A), :float:ge(A, 1000000000.0).",
                extra_known={"big_nonprofit": 2},
            ),
            [],
        )
        # A rule over raw cells, the prototyping path: cells carry no kinds, so no kind findings.
        self.assertEqual(
            messages(
                "# revenue by year from the rows\n"
                'rev(E, P, U) :- row(R, T), cell(R, "ein", E), cell(R, "tax_prd_yr", P), cell(R, "totrevenue", U).',
                extra_known={"rev": 3},
            ),
            [],
        )

    def test_the_house_rules(self):
        cases = [
            ("big(E) :- kev(E, A, D).", "no `# name` comment"),
            ("# x\nbig(E) :- kev(E, A, D)", "full stop"),
            ("# x\nbig(E) :- kev(E, _, D).", "wildcard"),
            ("# x\nbig(E) :- kev(E, A).", "takes 3 argument(s)"),
            ("# x\nbig(E) :- no_such(E).", "unknown predicate no_such"),
            ("# x\nbig(E, F) :- kev(E, A, D).", "head variable F is not bound"),
            ("# x\nbig(E) :- kev(E, A, D), !cvss(F, S).", "F in !cvss(…) is not bound"),
            ("# x\nbig(E) :- kev(E, A, D), :float:ge(S, 9.0).", "S in :float:ge is not bound"),
            ("# x\nbig(E) :- cvss(E, high).", "bare word"),
            ('# x\nbig(E) :- cvss(E, "9.0").', "argument 2 is a number"),
            ("# x\nbig(E) :- cvss(E, S), :time:lt(S, S).", "compares dates; S is a number"),
            ("# x\nbig(E) :- published(E, 2024).", "argument 2 is a date"),
            ("# x\nbig(E) :- kev(E, A, D), cvss(F, A).", "join across kinds"),
            ("# x\nbig(E) :- kev(E, A, D), cvss(E, S), :lt(S, 9).", "compares int64"),
            ("# x\nbig(E) :- kev(E, A, D).\n# x\nbig(E) :- cvss(E, S).", "already used"),
            ("# x\nbig(E) :- kev(E, A, D), !big(E).", "not stratifiable"),
            (
                "# x\nbig(E) :- kev(E, A, D), !other(E).\n# y\nother(E) :- big(E).",
                "not stratifiable",
            ),
        ]
        for text, expected in cases:
            found = messages(text, extra_known={"big": text.count("E, F") and 2 or 1})
            self.assertTrue(any(expected in m for m in found), (text, found))


if __name__ == "__main__":
    raise SystemExit(run_unittest(Lint))
