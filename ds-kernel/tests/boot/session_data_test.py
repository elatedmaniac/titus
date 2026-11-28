"""Independently expected statistics, parsing limits and safe archive selection."""

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import polars as pl
import session_data as data


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.old = Path.cwd()
        self.temp = tempfile.TemporaryDirectory()
        os.chdir(self.temp.name)

    def tearDown(self):
        os.chdir(self.old)
        self.temp.cleanup()

    def test_statistics_and_cache(self):
        Path("values.csv").write_text("user_id,value,category\n1,1,a\n2,2,a\n3,3,b\n4,,\n")
        report = data.profile("values.csv")
        self.assertEqual(report["rows_total"], 4)
        self.assertEqual(report["columns"][0]["type"], "identifier")
        numeric = report["columns"][1]
        self.assertEqual(numeric["nulls"], 1)
        self.assertEqual(
            numeric["statistics"],
            {
                "min": 1.0,
                "max": 3.0,
                "mean": 2.0,
                "std_ddof_1": 1.0,
                "q25": 1.5,
                "median": 2.0,
                "q75": 2.5,
            },
        )
        self.assertTrue(data.profile("values.csv")["cached"])
        Path("values.csv").write_text("value\n9\n")
        changed = data.profile("values.csv")
        self.assertFalse(changed["cached"])
        self.assertNotEqual(changed["artifact"], report["artifact"])

    def test_disguised_archive_and_selection(self):
        with zipfile.ZipFile("table.csv", "w") as archive:
            archive.writestr("nested/a.csv", "value\n1\n2\n")
            archive.writestr("b.csv", "value\n3\n")
        self.assertEqual(data.profile("table.csv")["status"], "selection_required")
        self.assertEqual(data.profile("table.csv", member="nested/a.csv")["rows_total"], 2)
        with zipfile.ZipFile("bad.zip", "w") as archive:
            archive.writestr("../escape.csv", "x\n1\n")
        with self.assertRaisesRegex(ValueError, "Unsafe"):
            data.profile("bad.zip")

    def test_paths_malformed_and_encoding(self):
        Path("bad.csv").write_text("a,b\n1,2,3\n")
        with self.assertRaisesRegex(ValueError, "Malformed"):
            data.profile("bad.csv")
        Path("data.jsonl").write_text('{"value": 1}\n')
        with self.assertRaisesRegex(ValueError, "Unsupported"):
            data.profile("data.jsonl")
        Path("bad.csv").write_bytes(b"a\n\xff\n")
        with self.assertRaises(UnicodeError):
            data.profile("bad.csv")
        Path("link.csv").symlink_to("bad.csv")
        for name in ("../bad.csv", "link.csv", "https://example.com/data.csv"):
            with self.assertRaises(ValueError):
                data.profile(name)
        self.assertFalse(list(Path().glob("profile-*.json")))

    def test_sampling_nonfinite_and_wide(self):
        Path("values.csv").write_text("value\n1\nNaN\ninf\n4\n")
        with patch.object(data, "MAX_ROWS", 3):
            report = data.profile("values.csv")
        self.assertEqual(report["coverage"], "prefix_sample")
        self.assertIsNone(report["rows_total"])
        self.assertEqual(report["columns"][0]["nonfinite"], 2)
        pl.DataFrame({f"feature_{i}": [i] for i in range(150)}).write_parquet("wide.parquet")
        report = data.profile("wide.parquet")
        self.assertEqual(report["columns_skipped"], 22)
        self.assertLess(len(json.dumps(report)), 7000)

    def test_brotli_parquet_is_refused_before_a_page_is_decoded(self):
        frame = pl.DataFrame({"value": list(range(50))})
        frame.write_parquet("brotli.parquet", compression="brotli")
        frame.write_parquet("zstd.parquet", compression="zstd")
        with self.assertRaisesRegex(ValueError, "Brotli"):
            data.profile("brotli.parquet")
        with self.assertRaisesRegex(ValueError, "Brotli"):
            data.open_parquet("brotli.parquet")
        self.assertEqual(data.open_parquet("zstd.parquet").metadata.num_rows, 50)

    def test_xlsx_and_timestamp(self):
        import openpyxl

        book = openpyxl.Workbook()
        book.active.append(["observed_time", "value"])
        book.active.append(["2026-01-01T00:00:00Z", 2])
        book.save("book.xlsx")
        result = data.profile("book.xlsx")
        self.assertEqual(result["columns"][0]["time"]["without_timezone"], 0)
        self.assertEqual(result["columns"][1]["statistics"]["mean"], 2)


result = unittest.TextTestRunner().run(
    unittest.defaultTestLoader.loadTestsFromTestCase(ProfileTests)
)
failed = len(result.errors) + len(result.failures)
print(f"{result.testsRun - failed} passed, {failed} failed")
raise SystemExit(bool(failed))
