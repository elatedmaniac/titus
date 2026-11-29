"""dataset_prepare's worker code: duplicates, missing markers, column choice and reuse."""

import csv
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import session_analysis as analysis
import session_data as data


def rows(name):
    with Path(name).open(newline="") as stream:
        return list(csv.reader(stream))


class PrepareTests(unittest.TestCase):
    def setUp(self):
        self.old = Path.cwd()
        self.tmp = tempfile.TemporaryDirectory()
        os.chdir(self.tmp.name)

    def tearDown(self):
        os.chdir(self.old)
        self.tmp.cleanup()

    def test_exact_duplicates_are_removed_keeping_the_first(self):
        Path("t.csv").write_text("a,b\n1,x\n2,y\n1,x\n3,z\n2,y\n")
        report = analysis.prepare("t.csv")
        self.assertEqual(report["status"], "prepared")
        self.assertEqual((report["rows_in"], report["rows_out"]), (5, 3))
        self.assertEqual(report["duplicates_removed"], 2)
        self.assertEqual(report["coverage"], "complete")
        self.assertEqual(rows(report["output"]), [["a", "b"], ["1", "x"], ["2", "y"], ["3", "z"]])

    def test_values_that_type_alike_are_duplicates(self):
        # 1 and 1.0 are the same number in a numeric column.
        Path("t.csv").write_text("a\n1\n1.0\n2\n")
        self.assertEqual(analysis.prepare("t.csv")["duplicates_removed"], 1)

    def test_missing_markers_are_blanked_and_counted(self):
        Path("t.csv").write_text("x,label\n1,a\n?,b\n3,c\n?,d\n")
        report = analysis.prepare("t.csv")
        self.assertEqual(report["cells_blanked"]["by_column"], {"x": 2})
        self.assertEqual(
            rows(report["output"]), [["x", "label"], ["1", "a"], ["", "b"], ["3", "c"], ["", "d"]]
        )

    def test_a_marker_spelling_in_a_text_column_is_kept(self):
        Path("t.csv").write_text("country\nNA\nZA\n")
        report = analysis.prepare("t.csv")
        self.assertEqual(report["cells_blanked"]["by_column"], {})
        self.assertEqual(rows(report["output"]), [["country"], ["NA"], ["ZA"]])

    def test_columns_selects_and_keeps_file_order(self):
        Path("t.csv").write_text("a,b,c\n1,2,3\n")
        report = analysis.prepare("t.csv", columns=["c", "a"])
        self.assertEqual(report["columns_kept"]["names"], ["a", "c"])
        self.assertEqual(rows(report["output"]), [["a", "c"], ["1", "3"]])
        with self.assertRaisesRegex(ValueError, "nope"):
            analysis.prepare("t.csv", columns=["a", "nope"])

    def test_duplicates_are_judged_on_the_kept_columns(self):
        Path("t.csv").write_text("a,b\n1,x\n1,y\n")
        self.assertEqual(analysis.prepare("t.csv", columns=["a"])["duplicates_removed"], 1)

    def test_drop_duplicates_false_keeps_every_row(self):
        Path("t.csv").write_text("a\n1\n1\n")
        report = analysis.prepare("t.csv", drop_duplicates=False)
        self.assertEqual((report["rows_out"], report["duplicates_removed"]), (2, 0))

    def test_the_same_request_is_reused(self):
        Path("t.csv").write_text("a\n1\n1\n")
        first = analysis.prepare("t.csv")
        self.assertFalse(first["cached"])
        written = Path(first["output"]).stat().st_mtime_ns
        second = analysis.prepare("t.csv")
        self.assertTrue(second["cached"])
        self.assertEqual(second["output"], first["output"])
        self.assertEqual(Path(first["output"]).stat().st_mtime_ns, written)
        self.assertEqual({k: v for k, v in second.items() if k != "cached"},
                         {k: v for k, v in first.items() if k != "cached"})  # fmt: skip
        other = analysis.prepare("t.csv", drop_duplicates=False)
        self.assertNotEqual(other["output"], first["output"])

    def test_the_output_name_and_hashes_are_stated(self):
        Path("t.csv").write_text("a\n1\n")
        report = analysis.prepare("t.csv")
        self.assertRegex(report["output"], r"^prepared-[0-9a-f]{12}\.csv$")
        provenance = report["provenance"]
        self.assertEqual(
            provenance["source_sha256"], hashlib.sha256(Path("t.csv").read_bytes()).hexdigest()
        )
        self.assertEqual(
            provenance["output_sha256"],
            hashlib.sha256(Path(report["output"]).read_bytes()).hexdigest(),
        )
        self.assertEqual(provenance["version"], analysis.VERSION)

    def test_a_prefix_sample_is_refused(self):
        # A cleaned copy of the first rows would read back as a complete table.
        Path("t.csv").write_text("a\n1\n2\n3\n")
        with patch.object(data, "MAX_ROWS", 2), self.assertRaisesRegex(ValueError, "first 2 rows"):
            analysis.prepare("t.csv")
        self.assertEqual(list(Path().glob("prepared-*")), [])

    def test_a_table_wider_than_the_column_limit_is_refused(self):
        # Rows that differ only in an unread column would be removed as duplicates.
        Path("t.csv").write_text("a,b,c\n1,1,1\n1,1,2\n")
        with (
            patch.object(data, "MAX_COLUMNS", 2),
            self.assertRaisesRegex(ValueError, "3 columns.*first 2|first 2.*3 columns"),
        ):
            analysis.prepare("t.csv")

    def test_cells_are_written_as_the_source_spells_them(self):
        Path("t.csv").write_text(
            "card,zip,flag\n9007199254740993,02139,Yes\n9007199254740992,02139,No\n"
            "1234567890123456789,2139,Yes\n"
        )
        report = analysis.prepare("t.csv")
        self.assertEqual(report["duplicates_removed"], 0)
        self.assertEqual(
            rows(report["output"])[1:],
            [
                ["9007199254740993", "02139", "Yes"],
                ["9007199254740992", "02139", "No"],
                ["1234567890123456789", "2139", "Yes"],
            ],
        )

    def test_a_leading_zero_keeps_two_spellings_apart(self):
        Path("t.csv").write_text("zip\n02139\n2139\n02139\n")
        report = analysis.prepare("t.csv")
        self.assertEqual(report["duplicates_removed"], 1)
        self.assertEqual(rows(report["output"]), [["zip"], ["02139"], ["2139"]])

    def test_the_reply_is_bounded(self):
        names = [f"column_with_a_long_name_number_{i:03d}_padding" for i in range(128)]
        Path("t.csv").write_text(",".join(names) + "\n" + ",".join(["1"] * 128) + "\n"
                                 + ",".join(["?"] * 128) + "\n" + ",".join(["2"] * 128) + "\n")  # fmt: skip
        report = analysis.prepare("t.csv", columns=names)
        self.assertLessEqual(len(json.dumps(report)), 6500)
        self.assertEqual(report["columns_kept"]["count"], 128)
        self.assertEqual(report["cells_blanked"]["columns"], 128)
        self.assertEqual(report["cells_blanked"]["cells"], 128)
        full = json.loads(Path(report["artifact"]).read_text())
        self.assertEqual(full["columns_kept"], names)
        self.assertEqual(len(full["cells_blanked"]), 128)
        self.assertRegex(report["artifact"], r"^prepared-[0-9a-f]{12}\.json$")

    def test_source_is_never_modified(self):
        Path("t.csv").write_text("a\n?\n1\n1\n")
        before = Path("t.csv").read_bytes()
        analysis.prepare("t.csv")
        self.assertEqual(Path("t.csv").read_bytes(), before)

    def test_arguments_are_checked(self):
        Path("t.csv").write_text("a\n1\n")
        for bad in (
            {"drop_duplicates": "yes"},
            {"columns": []},
            {"columns": "a"},
            {"columns": [1]},
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                analysis.prepare("t.csv", **bad)


# The boot runner reads this summary line and the exit status (shared/selftest.py).
result = unittest.TextTestRunner().run(
    unittest.defaultTestLoader.loadTestsFromTestCase(PrepareTests)
)
failed = len(result.errors) + len(result.failures)
print(f"{result.testsRun - failed} passed, {failed} failed")
raise SystemExit(bool(failed))
