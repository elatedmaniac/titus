"""Independently expected statistics, parsing limits and safe archive selection."""

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import polars as pl
import session_data as data
import session_parquet as parquet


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
        # The text "NaN" is a missing-value marker; inf is a nonfinite number.
        self.assertEqual(report["columns"][0]["nonfinite"], 1)
        self.assertEqual(report["columns"][0]["missing_markers"], {"NaN": 1})
        pl.DataFrame({"value": [1.0, float("nan"), 3.0]}).write_parquet("nan.parquet")
        native = data.profile("nan.parquet")["columns"][0]
        self.assertEqual((native["nonfinite"], native["missing_markers"]), (1, {}))
        pl.DataFrame({f"feature_{i}": [i] for i in range(150)}).write_parquet("wide.parquet")
        report = data.profile("wide.parquet")
        self.assertEqual(report["columns_skipped"], 22)
        self.assertLess(len(json.dumps(report)), 7000)

    def column(self, report, name):
        return next(c for c in report["columns"] if c["name"] == name)

    def test_question_mark_markers_in_numeric_column(self):
        rows = [f"{i},{i * 2}" for i in range(20)] + ["20,?", "21, ? ", "22,"]
        Path("loc.csv").write_text("loc,uniq_Op\n" + "\n".join(rows) + "\n")
        report = data.profile("loc.csv")
        column = self.column(report, "uniq_Op")
        self.assertEqual(column["type"], "numeric")
        self.assertEqual(column["missing_markers"], {"?": 2})
        self.assertEqual((column["nulls"], column["present"], column["valid"]), (3, 20, 20))
        self.assertEqual(column["statistics"]["max"], 38.0)
        self.assertTrue(any("'uniq_Op'" in w and "'?'" in w for w in report["warnings"]))
        self.assertEqual(report["provenance"]["null_tokens"], ["", None])
        self.assertIn("?", report["provenance"]["missing_markers"])

    def test_na_is_a_value_in_a_text_column(self):
        Path("regions.csv").write_text("region,sales\nNA,1\nEU,2\nNA,3\nAPAC,4\n")
        report = data.profile("regions.csv")
        region = self.column(report, "region")
        self.assertEqual(region["type"], "string")
        self.assertEqual((region["nulls"], region["present"], region["distinct"]), (0, 4, 3))
        self.assertEqual(region["missing_markers"], {})
        self.assertEqual(region["suspected_missing_markers"], {"NA": 2})
        self.assertEqual(report["warnings"], [])
        # A column made only of markers has no numbers beside them: kept as values too.
        Path("codes.csv").write_text("country\nNA\nNA\n")
        only = data.profile("codes.csv")["columns"][0]
        self.assertEqual((only["type"], only["nulls"], only["present"]), ("string", 0, 2))

    def test_mostly_numeric_column_is_numeric_with_warning(self):
        values = [str(i) for i in range(200)] + ["n.a.", "1.2.3"]
        Path("near.csv").write_text("reading\n" + "\n".join(values) + "\n")
        report = data.profile("near.csv")
        column = report["columns"][0]
        self.assertEqual(column["type"], "numeric")
        self.assertEqual(column["invalid"], 2)
        self.assertEqual(column["invalid_examples"], ["1.2.3", "n.a."])
        self.assertEqual((column["valid"], column["statistics"]["max"]), (200, 199.0))
        self.assertTrue(any("'reading'" in w and "2 non-numeric" in w for w in report["warnings"]))

    def test_genuinely_mixed_column_stays_text(self):
        values = [str(i) for i in range(90)] + [f"code-{i}" for i in range(10)]
        Path("mixed.csv").write_text("value\n" + "\n".join(values) + "\n")
        report = data.profile("mixed.csv")
        column = report["columns"][0]
        self.assertEqual(column["type"], "string")
        self.assertNotIn("invalid", column)
        self.assertEqual(report["warnings"], [])

    def test_duplicate_rows_counted(self):
        Path("dupes.csv").write_text("a,b\n1,x\n1,x\n2,y\n1,x\n3,z\n")
        report = data.profile("dupes.csv")
        self.assertEqual(report["duplicates"]["rows"], 2)
        self.assertAlmostEqual(report["duplicates"]["fraction"], 0.4)
        self.assertEqual(report["duplicates"]["scope"], "all rows")
        self.assertIn("2 exact duplicate row(s): 40.0% of 5 scanned rows.", report["warnings"])
        Path("unique.csv").write_text("a,b\n1,x\n1,y\n2,x\n")
        report = data.profile("unique.csv")
        self.assertEqual((report["duplicates"]["rows"], report["duplicates"]["fraction"]), (0, 0))
        self.assertEqual(report["warnings"], [])

    def test_duplicates_over_truncated_scan(self):
        # Rows 4 and 5 repeat row 1 but lie beyond the row limit, so only one duplicate counts.
        Path("dupes.csv").write_text("a\n1\n1\n2\n1\n1\n")
        with patch.object(data, "MAX_ROWS", 3):
            report = data.profile("dupes.csv")
        self.assertEqual(report["coverage"], "prefix_sample")
        self.assertEqual(report["duplicates"]["rows"], 1)
        self.assertAlmostEqual(report["duplicates"]["fraction"], 1 / 3)
        self.assertEqual(report["duplicates"]["scope"], "scanned rows only")

    def test_warnings_bounded_and_survive_compaction(self):
        wide = {f"c{i}": ["?"] + [str(j) for j in range(400)] for i in range(60)}
        pl.DataFrame(wide).write_csv("wide.csv")
        report = data.profile("wide.csv")
        self.assertEqual(len(report["warnings"]), 9)
        self.assertIn("52 more column(s)", report["warnings"][-1])
        self.assertLess(len(json.dumps(report)), 12_000)

    def test_profile_from_older_logic_is_not_reused(self):
        Path("values.csv").write_text("value\n1\n?\n")
        with patch.object(data, "VERSION", "1"):
            old = data.profile("values.csv")
        fresh = data.profile("values.csv")
        self.assertFalse(fresh["cached"])
        self.assertNotEqual(old["artifact"], fresh["artifact"])
        # A file at the current key whose recorded provenance differs is recomputed, not served.
        stored = json.loads(Path(fresh["artifact"]).read_text())
        stored["provenance"]["version"] = "1"
        stored["duplicates"] = "skipped"
        Path(fresh["artifact"]).write_text(json.dumps(stored))
        again = data.profile("values.csv")
        self.assertFalse(again["cached"])
        self.assertEqual(again["duplicates"]["rows"], 0)

    def test_load_table_types_and_missing(self):
        Path("t.csv").write_text("a,b,c,d\n1,true,x,?\n2,false,y,5\n,TRUE,x,6\n")
        table = data.load_table("t.csv")
        self.assertEqual([c.name for c in table.columns], ["a", "b", "c", "d"])
        self.assertEqual([c.kind for c in table.columns], ["numeric", "boolean", "text", "numeric"])
        a, b, c, d = table.columns
        self.assertEqual(a.values, [1.0, 2.0, None])
        self.assertEqual(b.values, [True, False, True])
        self.assertEqual(c.values, ["x", "y", "x"])
        self.assertEqual(d.values, [None, 5.0, 6.0])
        self.assertEqual((a.missing, b.missing, c.missing, d.missing), (1, 0, 0, 1))
        self.assertEqual((table.coverage, table.rows, table.columns_skipped), ("complete", 3, 0))
        self.assertEqual(table.sha256, data.profile("t.csv")["provenance"]["sha256"])

    def test_only_a_whole_word_id_makes_a_column_an_identifier(self):
        # "citric acid", "bid" and "paid" end in "id" and are measurements.
        header = ["citric acid", "bid", "paid", "user_id", "userId", "ID", "id"]
        rows = [",".join(str(i + k) for k in range(7)) for i in range(20)]
        Path("t.csv").write_text(",".join(header) + "\n" + "\n".join(rows) + "\n")
        profiled = {c["name"]: c["type"] for c in data.profile("t.csv")["columns"]}
        loaded = {c.name: c.kind for c in data.load_table("t.csv").columns}
        for name in header[:3]:
            with self.subTest(column=name):
                self.assertEqual((profiled[name], loaded[name]), ("numeric", "numeric"))
        for name in header[3:]:
            with self.subTest(column=name):
                self.assertEqual((profiled[name], loaded[name]), ("identifier", "identifier"))

    def test_load_table_keeps_each_cell_as_written(self):
        Path("t.csv").write_text("zip,flag,n\n02139,Yes,1.50\n 2139 ,No,?\n,Yes,3\n")
        zip_, flag, n = data.load_table("t.csv").columns
        self.assertEqual(zip_.text, ["02139", "2139", None])
        self.assertEqual(flag.text, ["Yes", "No", "Yes"])
        self.assertEqual((n.values, n.text), ([1.5, None, 3.0], ["1.50", None, "3"]))

    def test_load_table_reports_a_prefix(self):
        Path("t.csv").write_text("a\n1\n2\n3\n")
        with patch.object(data, "MAX_ROWS", 2):
            table = data.load_table("t.csv")
        self.assertEqual((table.coverage, table.rows), ("prefix_sample", 2))
        self.assertEqual(table.columns[0].values, [1.0, 2.0])

    def test_load_table_agrees_with_profile(self):
        # One typing pass serves both: a column the profile calls numeric is numeric here,
        # and every cell the profile leaves out of its statistics is None here.
        rows = ["n,m,flag,code,inf"] + [f"{i},{i},yes,NA,{i}" for i in range(200)]
        rows += ["?,oops,no,ZA,inf", ",3,no,ZA,5"]
        Path("t.csv").write_text("\n".join(rows) + "\n")
        profiled = {c["name"]: c for c in data.profile("t.csv")["columns"]}
        for column in data.load_table("t.csv").columns:
            with self.subTest(column=column.name):
                report = profiled[column.name]
                self.assertEqual(column.kind == "numeric", report["type"] == "numeric")
                excluded = report["nulls"] + report.get("invalid", 0) + report.get("nonfinite", 0)
                self.assertEqual(column.missing, excluded)
                self.assertEqual(column.missing, sum(v is None for v in column.values))

    def test_brotli_parquet_is_refused_before_a_page_is_decoded(self):
        frame = pl.DataFrame({"value": list(range(50))})
        frame.write_parquet("brotli.parquet", compression="brotli")
        frame.write_parquet("zstd.parquet", compression="zstd")
        with self.assertRaisesRegex(ValueError, "Brotli"):
            data.profile("brotli.parquet")
        with self.assertRaisesRegex(ValueError, "Brotli"):
            parquet.facts("brotli.parquet")
        self.assertEqual(parquet.facts("zstd.parquet"), {"rows": 50, "geo": False})

    def test_a_parquet_reader_that_dies_is_a_refusal(self):
        pl.DataFrame({"value": [1, 2, 3]}).write_parquet("three.parquet")
        aborts = [sys.executable, "-c", "import os, signal; os.kill(os.getpid(), signal.SIGABRT)"]
        # One batch, then a failing exit: a stream that ends cleanly from a reader that did not.
        cut_short = [
            sys.executable,
            "-c",
            "import pyarrow as pa, sys; t = pa.table({'value': [1]}); "
            "w = pa.ipc.new_stream(sys.stdout.buffer, t.schema); w.write_table(t); w.close(); "
            "sys.stdout.flush(); sys.exit(9)",
        ]
        for argv, how in ((aborts, "SIGABRT"), (cut_short, "exit 9")):
            with self.subTest(how=how), patch.object(parquet, "CHILD", argv):
                with self.assertRaisesRegex(ValueError, how):
                    data.profile("three.parquet")
                with self.assertRaisesRegex(ValueError, how):
                    parquet.facts("three.parquet")
        self.assertEqual(data.profile("three.parquet")["rows_scanned"], 3)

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
