"""Known annual trends, malformed inputs and complete-scan boundaries."""

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import session_data as data


class TrendTests(unittest.TestCase):
    def setUp(self):
        self.old = Path.cwd()
        self.tmp = tempfile.TemporaryDirectory()
        os.chdir(self.tmp.name)
        Path("series.csv").write_text("Year,value\n2000,1\n2001,3\n2002,5\n2003,7\n")
        self.args = {
            "filename": "series.csv",
            "year_column": "Year",
            "value_column": "value",
            "start_year": 2000,
            "end_year": 2003,
            "targets": [2004, 2010],
            "baseline": "test reference",
            "units": "test units",
        }

    def tearDown(self):
        os.chdir(self.old)
        self.tmp.cleanup()

    def test_known_regression(self):
        r = data.trend(**self.args)
        self.assertEqual(r["n"], 4)
        self.assertEqual(r["slope_per_decade"], 20)
        self.assertEqual(
            r["projections"], [{"year": 2004, "value": 9}, {"year": 2010, "value": 21}]
        )
        self.assertEqual(r["residual_rmse"], 0)
        self.assertEqual(r["r_squared"], 1)
        self.assertEqual(len(r["provenance"]["sha256"]), 64)

    def test_nasa_header_missing_and_excluded_years(self):
        Path("series.csv").write_text(
            "Land-Ocean: Global Means\nYear,J-D\n1999,99\n2000,1\n2001,***\n2002,5\n2003,7\n2004,100\n"
        )
        r = data.trend(**{**self.args, "value_column": "J-D", "skip_rows": 1})
        self.assertEqual(r["n"], 3)
        self.assertEqual(r["missing_values"], 1)
        self.assertEqual(r["outside_interval"], 2)
        self.assertEqual(r["unobserved_years"], 1)
        self.assertEqual(r["slope_per_decade"], 20)

    def test_profile_missing_markers_are_missing_values(self):
        Path("series.csv").write_text("Year,value\n2000,1\n2001, ? \n2002,5\n2003,7\n2004,--\n")
        r = data.trend(**{**self.args, "end_year": 2004, "targets": [2005]})
        self.assertEqual((r["n"], r["missing_values"]), (3, 2))

    def test_duplicate_nonfinite_and_invalid_records(self):
        for text in (
            "2000,1\n2000,2\n2002,5",
            "2000,inf\n2001,3\n2002,5",
            "2000,1,2\n2001,3\n2002,5",
            "2000.5,1\n2001,3\n2002,5",
        ):
            with self.subTest(text=text):
                Path("series.csv").write_text("Year,value\n" + text + "\n")
                with self.assertRaises(ValueError):
                    data.trend(**self.args)

    def test_bounds_and_paths(self):
        for change in (
            {"targets": [2000]},
            {"targets": [2200]},
            {"targets": []},
            {"skip_rows": -1},
            {"filename": "../series.csv"},
            {"baseline": ""},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                data.trend(**{**self.args, **change})
        Path("link.csv").symlink_to("series.csv")
        with self.assertRaises(ValueError):
            data.trend(**{**self.args, "filename": "link.csv"})
        with patch.object(data, "MAX_ROWS", 2), self.assertRaises(ValueError):
            data.trend(**self.args)

    def test_constant_and_insufficient_data(self):
        Path("series.csv").write_text("Year,value\n2000,2\n2001,2\n2002,2\n")
        r = data.trend(**self.args)
        self.assertIsNone(r["r_squared"])
        self.assertEqual(r["slope_per_year"], 0)
        Path("series.csv").write_text("Year,value\n2000,2\n2001,2\n")
        with self.assertRaises(ValueError):
            data.trend(**self.args)


result = unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(TrendTests))
failed = len(result.errors) + len(result.failures)
print(f"{result.testsRun - failed} passed, {failed} failed")
raise SystemExit(bool(failed))
