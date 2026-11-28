"""Cross-domain typed interpretation and evidence-bound contradiction assessments."""

import unittest

from _check import run_unittest  # noqa: E402
from unittest.mock import AsyncMock, patch

from app import reasoning as r

CVE = "CVE-2026-11111"
OTHER = "CVE-2026-22222"


def claim(predicate, args, sentence, assessment=None):
    return r.Claim(predicate=predicate, args=args, sentence=sentence, assessment=assessment)


def check(facts, c):
    return r.check(r.Research([(p, a, "S1") for p, a in facts]), [c])[0]


class Assessments(unittest.IsolatedAsyncioTestCase):
    def test_full_table_rows_keep_date_and_score_types(self):
        for label in ("CRITICAL", "HIGH", "NONE", "urgent"):
            for predicate, value in (("published", "2026-02-03"), ("cvss", 9.4)):
                with self.subTest(label=label, predicate=predicate):
                    c = claim(predicate, [CVE, value], f"| {CVE} | 2026-02-03 | 9.4 {label} |")
                    self.assertEqual(check([(predicate, (CVE, value))], c).verdict, "proved")

    def test_rivals_must_accept_all_value_families(self):
        self.assertIsNone(r._rival("published", {"entity", "date"}, "10.0 CRITICAL"))
        self.assertIsNone(r._rival("cvss", {"entity", "number"}, "urgent"))
        self.assertEqual(
            r._rival("created", {"entity", "date"}, "Example acquired Other in 2020"), "acquired"
        )
        self.assertEqual(
            r._rival("ransomware_use", {"entity", "label"}, "rated critical"), "severity"
        )

    def test_wrong_date_still_contradicted(self):
        c = claim("published", [CVE, "2026-02-04"], f"| {CVE} | 2026-02-04 | CRITICAL |")
        self.assertEqual(check([("published", (CVE, "2026-02-03"))], c).verdict, "contradicted")

    def test_other_subject_cannot_contradict(self):
        c = claim(
            "published",
            [CVE, "2026-02-04"],
            f"The date 2026-02-04 for {CVE} is refuted.",
            "contradicted",
        )
        self.assertEqual(check([("published", (OTHER, "2026-02-03"))], c).verdict, "unsupported")

    def test_no_match_never_contradicts_attribute_values(self):
        cases = (
            ("cvss", CVE, 0, "nvd"),
            ("severity", CVE, "NONE", "nvd"),
            ("published", CVE, "2026-02-03", "nvd"),
            ("created", "lei:EXAMPLE", "2020-01-01", "gleif"),
            ("jurisdiction", "lei:EXAMPLE", "US", "gleif"),
        )
        for predicate, subject, value, provider in cases:
            with self.subTest(predicate=predicate):
                c = claim(
                    predicate,
                    [subject, value],
                    f"The {predicate} claim {subject} {value} is contradicted.",
                    "contradicted",
                )
                result = check([("no_match", (provider, subject))], c)
                self.assertEqual(result.verdict, "unsupported")
                self.assertIn("Missing evidence", result.because)

    def test_actual_opposing_values_support_assessment(self):
        for predicate, value, opposite in (
            ("cvss", 0, 8.2),
            ("severity", "NONE", "HIGH"),
            ("published", "2026-01-01", "2026-02-03"),
        ):
            for word in ("contradicted", "disproved", "refuted", "false"):
                with self.subTest(predicate=predicate, word=word):
                    c = claim(
                        predicate,
                        [CVE, value],
                        f"The {predicate} claim {CVE} {value} is {word}.",
                        "contradicted",
                    )
                    result = check([(predicate, (CVE, opposite))], c)
                    self.assertEqual(result.verdict, "proved")
                    self.assertIn("source says", result.because)

    def test_supported_target_is_not_refuted(self):
        c = claim("cvss", [CVE, 8.2], f"The CVSS claim {CVE} 8.2 is contradicted.", "contradicted")
        self.assertEqual(check([("cvss", (CVE, 8.2))], c).verdict, "contradicted")

    def test_invalid_target_is_not_a_contradiction(self):
        c = claim("cvss", [CVE, "urgent"], "The score is contradicted.", "contradicted")
        self.assertEqual(check([("cvss", (CVE, 8.2))], c).verdict, "unsupported")

    def test_shared_schema_roundtrip(self):
        for predicate, args in (("cvss", [CVE, 0]), ("jurisdiction", ["Example", "US"])):
            c = claim(predicate, args, "The claim is refuted.", "contradicted")
            self.assertIsInstance(r.typed(c), r.ClaimStatement)
            self.assertEqual(r.untyped(r.typed(c)), c)

    def test_qualifiers_are_not_assertions(self):
        for sentence in (
            "The claim is not contradicted.",
            "It may be false.",
            "Whether it is disproved is unknown.",
            "Contradiction requires evidence.",
        ):
            with self.subTest(sentence=sentence):
                self.assertEqual(r.unchecked_assessments(sentence, []), [])

    def test_omitted_assessment_is_visible(self):
        sentence = "Not supported — its specific numbers are contradicted by the record."
        results = r.unchecked_assessments(sentence, [])
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].verdict, "unsupported")
        self.assertIn("missing data", r.footer(results))

    def test_unrelated_negative_clause_does_not_hide_assessment(self):
        for sentence in (
            "No record exists, so its CVSS score is contradicted.",
            "It is not supported and its specific values are refuted.",
            "Not supported — its specific numbers are contradicted by the record.",
        ):
            with self.subTest(sentence=sentence):
                self.assertEqual(len(r.unchecked_assessments(sentence, [])), 1)

    def test_neighboring_valid_claim_cannot_cover_assessment(self):
        sentence = f"The score for {CVE} is contradicted."
        c = claim("cvss", [CVE, 8.2], sentence)
        results = [check([("cvss", (CVE, 8.2))], c)]
        self.assertEqual(len(r.unchecked_assessments(sentence, results)), 1)

    def test_outer_markdown_does_not_duplicate_checked_assessment(self):
        sentence = f"The CVSS claim {CVE} 0 is contradicted."
        c = claim("cvss", [CVE, 0], sentence, "contradicted")
        checked = check([("cvss", (CVE, 8.2))], c)
        for rendered in (sentence, "- " + sentence, "**" + sentence + "**"):
            self.assertEqual(r.unchecked_assessments(rendered, [checked]), [])
        self.assertEqual(len(r.unchecked_assessments(sentence.replace(CVE, OTHER), [checked])), 1)

    async def test_extractor_omission_or_failure_keeps_guard(self):
        answer = "The claimed figures are disproved by the record."
        research = r.Research([("no_match", ("nvd", CVE), "S1")])
        for extractor in (
            AsyncMock(return_value=[]),
            AsyncMock(side_effect=ValueError("bad output")),
        ):
            with patch.object(r, "extract", extractor):
                rendered, results = await r.review(answer, research, object())
            self.assertEqual(results[0].verdict, "unsupported")
            self.assertIn("not established by the research", rendered)

    def test_two_subjects_not_deduplicated(self):
        sentence = "The following dates are contradicted."
        results = [
            r.Checked(
                claim("published", [subject, "2026-01-01"], sentence, "contradicted"),
                "proved",
                "S1",
            )
            for subject in (CVE, OTHER)
        ]
        self.assertIn("2 proved", r.footer(results))

    async def test_no_facts_still_cannot_establish_contradiction(self):
        with patch.object(r, "extract", AsyncMock()) as extract:
            answer, results = await r.review("The figures are refuted.", r.Research([]), object())
        extract.assert_not_awaited()
        self.assertEqual(results[0].verdict, "unsupported")
        self.assertIn("unverified", answer)


if __name__ == "__main__":
    raise SystemExit(run_unittest(Assessments))
