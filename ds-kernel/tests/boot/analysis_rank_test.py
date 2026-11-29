"""dataset_rank's worker code against scikit-learn and scipy, and what it refuses."""

import csv
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import numpy as np
from scipy import stats
from sklearn.metrics import roc_auc_score

import session_analysis as analysis
import session_data as data


def write(name, header, rows):
    with Path(name).open("w", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(header)
        writer.writerows(rows)


def by_name(report):
    return {f["name"]: f for f in report["features"]}


class RankTests(unittest.TestCase):
    def setUp(self):
        self.old = Path.cwd()
        self.tmp = tempfile.TemporaryDirectory()
        os.chdir(self.tmp.name)

    def tearDown(self):
        os.chdir(self.old)
        self.tmp.cleanup()

    def test_a_perfect_separator_scores_one(self):
        rows = []
        for i in range(20):
            rows.append([i, -i, i % 2, 0])
            rows.append([100 + i, -100 - i, i % 2, 1])
        write("t.csv", ["up", "down", "flat", "y"], rows)
        report = analysis.rank("t.csv", "y")
        self.assertEqual((report["status"], report["statistic"]), ("ranked", "auc"))
        self.assertEqual(report["target"]["kind"], "binary")
        self.assertEqual(report["target"]["counts"], {"positive": 20, "negative": 20})
        f = by_name(report)
        self.assertEqual((f["up"]["auc"], f["up"]["direction"]), (1.0, "higher_in_positive"))
        self.assertEqual((f["down"]["auc"], f["down"]["direction"]), (0.0, "lower_in_positive"))
        self.assertEqual(f["flat"]["auc"], 0.5)
        self.assertEqual([x["name"] for x in report["features"]], ["up", "down", "flat"])
        self.assertNotIn("y", f)

    def test_auc_matches_scikit_learn(self):
        rng = np.random.default_rng(7)
        y = rng.integers(0, 2, 200)
        a = rng.normal(size=200) + y
        b = rng.normal(size=200)
        ties = rng.integers(0, 4, 200) + y  # repeated values: average ranks
        write("t.csv", ["a", "b", "ties", "y"], zip(a, b, ties, y, strict=True))
        f = by_name(analysis.rank("t.csv", "y"))
        for name, x in (("a", a), ("b", b), ("ties", ties)):
            with self.subTest(feature=name):
                self.assertEqual(f[name]["auc"], round(float(roc_auc_score(y, x)), 4))
                self.assertEqual(f[name]["n"], 200)

    def test_numeric_target_uses_spearman(self):
        rng = np.random.default_rng(3)
        x = rng.normal(size=120)
        noisy = x + rng.normal(size=120)
        y = x**3
        write("t.csv", ["x", "noisy", "y"], zip(x, noisy, y, strict=True))
        report = analysis.rank("t.csv", "y")
        self.assertEqual((report["statistic"], report["target"]["kind"]), ("spearman", "numeric"))
        f = by_name(report)
        self.assertEqual(f["x"]["spearman"], 1.0)
        self.assertEqual(
            f["noisy"]["spearman"], round(float(stats.spearmanr(noisy, y).statistic), 4)
        )
        self.assertEqual([v["name"] for v in report["features"]], ["x", "noisy"])

    def test_text_booleans_are_a_binary_target(self):
        rows = [[i, "true" if i >= 15 else "false"] for i in range(30)]
        write("t.csv", ["x", "defects"], rows)
        report = analysis.rank("t.csv", "defects")
        self.assertEqual(report["target"]["kind"], "binary")
        self.assertEqual(report["target"]["positive"], "true")
        self.assertEqual(report["features"][0]["auc"], 1.0)

    def test_two_arbitrary_values_need_positive(self):
        rows = [[i, "fail" if i >= 15 else "pass"] for i in range(30)]
        write("t.csv", ["x", "result"], rows)
        with self.assertRaisesRegex(ValueError, "fail.*pass|pass.*fail"):
            analysis.rank("t.csv", "result")
        report = analysis.rank("t.csv", "result", positive="fail")
        self.assertEqual(report["target"]["positive"], "fail")
        self.assertEqual(report["features"][0]["auc"], 1.0)
        with self.assertRaisesRegex(ValueError, "maybe"):
            analysis.rank("t.csv", "result", positive="maybe")

    def test_other_targets_are_refused(self):
        write("t.csv", ["x", "three", "few"], [[i, "abc"[i % 3], i % 4] for i in range(30)])
        with self.assertRaisesRegex(ValueError, "3 distinct"):
            analysis.rank("t.csv", "three")
        with self.assertRaisesRegex(ValueError, "4 distinct"):
            analysis.rank("t.csv", "few")
        with self.assertRaisesRegex(ValueError, "nope"):
            analysis.rank("t.csv", "nope")

    def test_rows_missing_the_feature_or_target_are_left_out_per_feature(self):
        rows = [[i, i, i % 2] for i in range(40)]
        rows[0][0] = "?"
        rows[1][0] = ""
        rows[2][2] = ""
        write("t.csv", ["gappy", "full", "y"], rows)
        f = by_name(analysis.rank("t.csv", "y"))
        self.assertEqual((f["gappy"]["n"], f["gappy"]["missing"]), (37, 2))
        self.assertEqual((f["full"]["n"], f["full"]["missing"]), (39, 0))

    def test_constant_and_empty_features_are_skipped_with_a_reason(self):
        rows = [[i, 5, "", "word", i % 2] for i in range(40)]
        write("t.csv", ["ok", "same", "empty", "text", "y"], rows)
        report = analysis.rank("t.csv", "y")
        self.assertEqual([f["name"] for f in report["features"]], ["ok"])
        self.assertEqual(
            report["skipped"],
            [
                {"name": "same", "reason": "constant"},
                {"name": "empty", "reason": "all_missing"},
                {"name": "text", "reason": "not_numeric"},
            ],
        )

    def test_a_feature_with_too_few_rows_in_a_class_is_skipped(self):
        # sparse: 12 usable rows, 2 of them positive. full: 30 positive, 10 negative.
        rows = [[i if i < 12 else "", i, int(i >= 10)] for i in range(40)]
        write("t.csv", ["sparse", "full", "y"], rows)
        report = analysis.rank("t.csv", "y")
        self.assertIn({"name": "sparse", "reason": "too_few_rows"}, report["skipped"])
        self.assertEqual([f["name"] for f in report["features"]], ["full"])

    def test_a_prefix_sample_and_unread_columns_are_stated(self):
        write("t.csv", ["a", "y", "extra"], [[i, i % 2, i] for i in range(60)])
        with patch.object(data, "MAX_ROWS", 40), patch.object(data, "MAX_COLUMNS", 2):
            report = analysis.rank("t.csv", "y")
        self.assertEqual((report["coverage"], report["rows"]), ("prefix_sample", 40))
        self.assertEqual(report["columns_skipped"], 1)

    def test_a_feature_seen_only_where_the_target_is_constant_is_skipped(self):
        # Spearman is undefined there; the other features are still ranked.
        rows = [[i, i if i < 15 else "", 7.0 if i < 15 else float(i)] for i in range(60)]
        write("t.csv", ["full", "early", "y"], rows)
        report = analysis.rank("t.csv", "y")
        self.assertEqual([f["name"] for f in report["features"]], ["full"])
        self.assertEqual(report["skipped"], [{"name": "early", "reason": "constant_target"}])

    def test_an_identifier_column_is_skipped_as_one(self):
        write("t.csv", ["x", "user_id", "y"], [[i, 1000 + i, i % 2] for i in range(40)])
        report = analysis.rank("t.csv", "y")
        self.assertEqual(report["skipped"], [{"name": "user_id", "reason": "identifier_name"}])

    def test_a_saved_report_is_never_served_in_place_of_the_computation(self):
        write("t.csv", ["x", "y"], [[i, int(i >= 20)] for i in range(40)])
        first = analysis.rank("t.csv", "y")
        saved = Path(first["artifact"])
        forged = json.loads(saved.read_text())
        forged["features"][0]["auc"] = 0.123
        saved.write_text(json.dumps(forged))
        again = analysis.rank("t.csv", "y")
        self.assertEqual(again["features"][0]["auc"], 1.0)
        self.assertFalse(again["cached"])
        self.assertEqual(json.loads(saved.read_text())["features"][0]["auc"], 1.0)

    def test_column_names_round_trip_exactly(self):
        header = ["v(g)", "a b", 'q"x', "y"]
        write("t.csv", header, [[i, -i, i * 2, i % 2] for i in range(40)])
        report = analysis.rank("t.csv", "y")
        self.assertEqual({f["name"] for f in report["features"]}, set(header[:3]))

    def test_the_reply_is_bounded(self):
        rng = np.random.default_rng(1)
        header = [f"feature_with_a_long_name_{i:02d}" for i in range(60)] + ["y"]
        rows = [[*rng.normal(size=60), i % 2] for i in range(60)]
        write("t.csv", header, rows)
        report = analysis.rank("t.csv", "y")
        self.assertEqual((len(report["features"]), report["features_omitted"]), (25, 35))
        self.assertLessEqual(len(json.dumps(report)), 6500)
        full = json.loads(Path(report["artifact"]).read_text())
        self.assertEqual(len(full["features"]), 60)
        self.assertRegex(report["artifact"], r"^rank-[0-9a-f]{12}\.json$")
        again = analysis.rank("t.csv", "y")
        self.assertTrue(again["cached"])
        self.assertEqual(again["features"], report["features"])


# The boot runner reads this summary line and the exit status (shared/selftest.py).
result = unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(RankTests))
failed = len(result.errors) + len(result.failures)
print(f"{result.testsRun - failed} passed, {failed} failed")
raise SystemExit(bool(failed))
