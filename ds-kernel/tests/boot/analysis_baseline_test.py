"""dataset_baseline's worker code: what it learns, what it cannot, and what it refuses."""

import csv
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import numpy as np

import session_analysis as analysis
import session_data as data


def write(name, header, rows):
    with Path(name).open("w", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(header)
        writer.writerows(rows)


class BaselineTests(unittest.TestCase):
    def setUp(self):
        self.old = Path.cwd()
        self.tmp = tempfile.TemporaryDirectory()
        os.chdir(self.tmp.name)
        self.rng = np.random.default_rng(11)

    def tearDown(self):
        os.chdir(self.old)
        self.tmp.cleanup()

    def learnable(self, n=400):
        x1, x2 = self.rng.normal(size=n), self.rng.normal(size=n)
        y = (x1 + 0.3 * self.rng.normal(size=n) > 0).astype(int)
        write("t.csv", ["x1", "x2", "y"], zip(x1, x2, y, strict=True))

    def test_a_learnable_target_beats_the_reference(self):
        self.learnable()
        report = analysis.baseline("t.csv", "y")
        self.assertEqual((report["status"], report["task"]), ("modelled", "classification"))
        self.assertEqual((report["folds"], report["rows"], report["features_used"]), (5, 400, 2))
        self.assertGreater(report["metrics"]["roc_auc"]["mean"], 0.9)
        self.assertEqual(report["reference"]["roc_auc"]["mean"], 0.5)
        self.assertEqual(
            set(report["metrics"]), {"roc_auc", "average_precision", "balanced_accuracy"}
        )
        for name, value in report["metrics"].items():
            with self.subTest(metric=name):
                self.assertLessEqual(value["min"], value["mean"])
                self.assertLessEqual(value["mean"], value["max"])
        self.assertEqual(report["coefficients"][0]["name"], "x1")
        self.assertGreater(report["coefficients"][0]["standardized"], 0)
        self.assertRegex(report["artifact"], r"^baseline-[0-9a-f]{12}\.json$")
        for word in ("median", "standardi", "5 folds", "seed 0"):
            self.assertIn(word, report["protocol"].lower())

    def test_noise_does_not_beat_the_reference(self):
        x = self.rng.normal(size=(400, 3))
        y = self.rng.integers(0, 2, 400)
        write("t.csv", ["a", "b", "c", "y"], [[*r, t] for r, t in zip(x, y, strict=True)])
        mean = analysis.baseline("t.csv", "y")["metrics"]["roc_auc"]["mean"]
        self.assertTrue(0.4 < mean < 0.6, mean)

    def test_duplicates_never_straddle_folds(self):
        x = self.rng.normal(size=(100, 2))
        y = self.rng.integers(0, 2, 100)
        rows = [[*r, t] for r, t in zip(x, y, strict=True)] * 5
        write("t.csv", ["a", "b", "y"], rows)
        seen = []
        real = analysis._splits

        def recording(features, target, task):
            for train, test in real(features, target, task):
                seen.append((features, train, test))
                yield train, test

        with patch.object(analysis, "_splits", recording):
            report = analysis.baseline("t.csv", "y")
        self.assertEqual(report["duplicate_rows_grouped"], 500)
        self.assertEqual(len(seen), 5)
        for features, train, test in seen:
            trained = {tuple(row) for row in features[train]}
            tested = {tuple(row) for row in features[test]}
            self.assertFalse(trained & tested)
            self.assertEqual(len(train) + len(test), 500)

    def test_regression_target(self):
        x1, x2 = self.rng.normal(size=300), self.rng.normal(size=300)
        y = 3 * x1 - 2 * x2 + 0.1 * self.rng.normal(size=300)
        write("t.csv", ["x1", "x2", "y"], zip(x1, x2, y, strict=True))
        report = analysis.baseline("t.csv", "y")
        self.assertEqual(report["task"], "regression")
        self.assertEqual(set(report["metrics"]), {"r2", "mae"})
        self.assertGreater(report["metrics"]["r2"]["mean"], 0.9)
        self.assertLessEqual(report["reference"]["r2"]["mean"], 0.0)
        self.assertLess(report["metrics"]["mae"]["mean"], report["reference"]["mae"]["mean"])
        signs = {c["name"]: c["standardized"] > 0 for c in report["coefficients"]}
        self.assertEqual(signs, {"x1": True, "x2": False})

    def test_the_result_is_reproducible(self):
        self.learnable()
        first = analysis.baseline("t.csv", "y")
        self.assertFalse(first["cached"])
        self.assertTrue(analysis.baseline("t.csv", "y")["cached"])
        Path(first["artifact"]).unlink()
        second = analysis.baseline("t.csv", "y")
        self.assertFalse(second["cached"])
        self.assertEqual(second["metrics"], first["metrics"])
        self.assertEqual(second["coefficients"], first["coefficients"])

    def test_a_class_smaller_than_the_folds_is_refused(self):
        rows = [[i, int(i < 4)] for i in range(100)]
        write("t.csv", ["x", "y"], rows)
        with self.assertRaisesRegex(ValueError, r"\b4\b.*\b96\b|\b96\b.*\b4\b"):
            analysis.baseline("t.csv", "y")

    def test_a_prefix_sample_is_refused(self):
        self.learnable()
        with (
            patch.object(data, "MAX_ROWS", 100),
            self.assertRaisesRegex(ValueError, "first 100 rows") as refusal,
        ):
            analysis.baseline("t.csv", "y")
        # dataset_prepare reads under the same limit and cannot make the file whole.
        self.assertNotIn("dataset_prepare", str(refusal.exception))

    def test_unread_columns_are_stated(self):
        x = self.rng.normal(size=200)
        write("t.csv", ["x", "y", "extra"], [[v, int(v > 0), v] for v in x])
        with patch.object(data, "MAX_COLUMNS", 2):
            self.assertEqual(analysis.baseline("t.csv", "y")["columns_skipped"], 1)
        self.assertEqual(analysis.baseline("t.csv", "y")["columns_skipped"], 0)

    def test_a_fold_too_small_to_score_is_refused(self):
        # 96 rows share their features, so they share a fold; the other folds hold one row.
        rows = [[1.0, 2.0, float(i)] for i in range(96)]
        rows += [[float(k), 9.0, 50.0 + k] for k in range(4)]
        write("t.csv", ["a", "b", "y"], rows)
        with self.assertRaisesRegex(ValueError, "fold"):
            analysis.baseline("t.csv", "y")

    def test_a_saved_report_is_never_served_in_place_of_the_computation(self):
        self.learnable()
        first = analysis.baseline("t.csv", "y")
        saved = Path(first["artifact"])
        forged = json.loads(saved.read_text())
        forged["metrics"]["roc_auc"]["mean"] = 0.999
        saved.write_text(json.dumps(forged))
        again = analysis.baseline("t.csv", "y")
        self.assertEqual(again["metrics"], first["metrics"])
        self.assertFalse(again["cached"])

    def test_unusable_features_are_left_out_and_named(self):
        x = self.rng.normal(size=200)
        rows = [[v, "word", 5, "", int(v > 0)] for v in x]
        write("t.csv", ["x", "text", "same", "empty", "y"], rows)
        report = analysis.baseline("t.csv", "y")
        self.assertEqual(report["features_used"], 1)
        self.assertEqual(
            report["skipped"],
            [
                {"name": "text", "reason": "not_numeric"},
                {"name": "same", "reason": "constant"},
                {"name": "empty", "reason": "all_missing"},
            ],
        )

    def test_no_usable_feature_is_refused(self):
        write("t.csv", ["text", "y"], [["a", i % 2] for i in range(40)])
        with self.assertRaisesRegex(ValueError, "numeric"):
            analysis.baseline("t.csv", "y")

    def test_missing_feature_cells_are_imputed_not_dropped(self):
        x1, x2 = self.rng.normal(size=200), self.rng.normal(size=200)
        rows = [[a, b, int(a > 0)] for a, b in zip(x1, x2, strict=True)]
        for i in range(0, 60, 2):
            rows[i][1] = "?"
        rows[1][2] = ""
        write("t.csv", ["x1", "x2", "y"], rows)
        report = analysis.baseline("t.csv", "y")
        self.assertEqual((report["rows"], report["rows_dropped_missing_target"]), (199, 1))
        self.assertGreater(report["metrics"]["roc_auc"]["mean"], 0.9)

    def test_the_reply_is_bounded(self):
        x = self.rng.normal(size=(300, 60))
        y = (x[:, 0] > 0).astype(int)
        header = [f"feature_with_a_long_name_{i:02d}" for i in range(60)] + ["y"]
        write("t.csv", header, [[*r, t] for r, t in zip(x, y, strict=True)])
        report = analysis.baseline("t.csv", "y")
        self.assertEqual((len(report["coefficients"]), report["coefficients_omitted"]), (15, 45))
        self.assertLessEqual(len(json.dumps(report)), 6500)
        full = json.loads(Path(report["artifact"]).read_text())
        self.assertEqual(len(full["coefficients"]), 60)

    def test_it_finishes_inside_the_worker_limit(self):
        # 10 columns by 100,000 rows: exactly MAX_ROWS and MAX_CELLS, the largest complete read.
        x = self.rng.normal(size=(100_000, 9))
        y = (x[:, 0] + self.rng.normal(size=100_000) > 0).astype(int)
        header = [f"f{i}" for i in range(9)] + ["y"]
        with Path("t.csv").open("w", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(header)
            writer.writerows([*map(float, r), int(t)] for r, t in zip(x.round(4), y, strict=True))
        started = time.perf_counter()
        report = analysis.baseline("t.csv", "y")
        elapsed = time.perf_counter() - started
        self.assertEqual(report["rows"], 100_000)
        self.assertLess(elapsed, 60, elapsed)


# The boot runner reads this summary line and the exit status (shared/selftest.py).
result = unittest.TextTestRunner().run(
    unittest.defaultTestLoader.loadTestsFromTestCase(BaselineTests)
)
failed = len(result.errors) + len(result.failures)
print(f"{result.testsRun - failed} passed, {failed} failed")
raise SystemExit(bool(failed))
