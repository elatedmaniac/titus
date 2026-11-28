"""Forecast validation excludes future data and preserves input meaning."""

import json
import os
from pathlib import Path
import tempfile
import unittest
import session_data as data


class ForecastTests(unittest.TestCase):
    def setUp(self):
        self.old = Path.cwd()
        self.tmp = tempfile.TemporaryDirectory()
        os.chdir(self.tmp.name)
        self.write([1, 3, 5, 7, 9, 11])
        self.args = {
            "filename": "series.csv",
            "year_column": "Year",
            "value_column": "value",
            "start_year": 2000,
            "end_year": 2005,
            "targets": [2006, 2007],
            "baseline": "not applicable",
            "units": "count",
            "target": "annual filings",
            "period": "year_ending_06",
            "complete_through": 2005,
        }

    def write(self, values):
        Path("series.csv").write_text(
            "Year,value\n" + "".join(f"{2000 + i},{v}\n" for i, v in enumerate(values))
        )

    def tearDown(self):
        os.chdir(self.old)
        self.tmp.cleanup()

    def test_known_forecast_and_metrics(self):
        r = data.forecast(**self.args)
        self.assertEqual([p["value"] for p in r["projections"]], [13, 15])
        for v in r["validation"]:
            self.assertEqual(v["metrics"]["ols"], {"mae": 0, "rmse": 0})
            self.assertEqual(
                v["metrics"]["naive"], {"mae": 2 * v["horizon"], "rmse": 2 * v["horizon"]}
            )
        self.assertEqual(r["specification"]["period"], "year_ending_06")
        artifact = json.loads(Path(r["artifact"]).read_text())
        self.assertEqual(len(artifact["fold_predictions"]), 5)
        for fold in artifact["fold_predictions"]:
            self.assertLess(fold["train_end"], fold["year"])
            self.assertEqual(fold["year"] - fold["train_end"], fold["horizon"])

    def test_future_perturbation_cannot_change_earlier_predictions(self):
        first = data.forecast(**self.args)
        original = json.loads(Path(first["artifact"]).read_text())["fold_predictions"]
        self.write([1, 3, 5, 7, 9, 9999])
        changed = data.forecast(**self.args)
        later = json.loads(Path(changed["artifact"]).read_text())["fold_predictions"]
        for a, b in zip(original, later, strict=True):
            self.assertEqual(a["ols"], b["ols"])
            self.assertEqual(a["naive"], b["naive"])
        self.assertNotEqual(first["provenance"]["sha256"], changed["provenance"]["sha256"])

    def test_constant_baseline_and_unevaluated_horizon(self):
        self.write([42] * 5)
        r = data.forecast(**{**self.args, "end_year": 2004, "targets": [2005, 2006]})
        self.assertEqual(r["status"], "partial")
        self.assertEqual(len(r["projections"]), 1)
        self.assertEqual(r["projections"][0]["method"], "naive")
        self.assertFalse(r["validation"][1]["evaluated"])

    def test_incomplete_period_excluded(self):
        self.write([1, 3, 5, 7, 9, 11, 9999])
        r = data.forecast(**self.args)
        self.assertEqual(r["n"], 6)
        self.assertEqual(r["projections"][0]["value"], 13)
        with self.assertRaises(ValueError):
            data.forecast(**{**self.args, "end_year": 2006, "targets": [2007]})

    def test_invalid_inputs_require_explicit_resolution(self):
        for values in ([1, 2, "", 4, 5, 6], [1, 2, "NaN", 4, 5, 6], [1, 2, 3, 4]):
            self.write(values)
            with self.assertRaises(ValueError):
                data.forecast(**self.args)
        self.write([1, 3, 5, 7, 9, 11])
        for changes in (
            {"units": "unknown"},
            {"period": "rolling_12_months"},
            {"targets": [2006, 2006]},
            {"targets": [2020]},
            {"filename": "../series.csv"},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                data.forecast(**{**self.args, **changes})
        Path("series.csv").write_text(Path("series.csv").read_text().replace("2003,", "2002,"))
        with self.assertRaises(ValueError):
            data.forecast(**self.args)

    def test_artifact_symlink_is_replaced(self):
        r = data.forecast(**self.args)
        Path(r["artifact"]).unlink()
        Path("untouched").write_text("keep")
        Path(r["artifact"]).symlink_to("untouched")
        data.forecast(**self.args)
        self.assertEqual(Path("untouched").read_text(), "keep")
        self.assertFalse(Path(r["artifact"]).is_symlink())


result = unittest.TextTestRunner().run(
    unittest.defaultTestLoader.loadTestsFromTestCase(ForecastTests)
)
failed = len(result.errors) + len(result.failures)
print(f"{result.testsRun - failed} passed, {failed} failed")
raise SystemExit(bool(failed))
