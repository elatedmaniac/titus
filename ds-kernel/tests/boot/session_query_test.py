"""dataset_query's worker code: one read-only SQL statement over the session's own files, run
by DuckDB in a child process, and what it refuses."""

import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import pyarrow as pa
import pyarrow.parquet as pq

import session_query as query


class QueryTests(unittest.TestCase):
    def setUp(self):
        self.old = Path.cwd()
        self.tmp = tempfile.TemporaryDirectory()
        os.chdir(self.tmp.name)
        Path("sales.csv").write_text("region,amount\nnorth,10\nsouth,5\nnorth,7\n")
        Path("names.csv").write_text("region,label\nnorth,North\nsouth,South\n")

    def tearDown(self):
        os.chdir(self.old)
        self.tmp.cleanup()

    def rejected(self, sql, **options):
        report = query.query(sql, **options)
        self.assertEqual(report["status"], "rejected", report)
        return report["message"]

    def test_an_aggregate_over_a_csv(self):
        report = query.query(
            "SELECT region, sum(amount) AS total FROM 'sales.csv' GROUP BY region ORDER BY region"
        )
        self.assertEqual(report["status"], "queried")
        self.assertEqual(
            report["columns"],
            [{"name": "region", "type": "VARCHAR"}, {"name": "total", "type": "HUGEINT"}],
        )
        self.assertEqual(report["rows"], [["north", 17], ["south", 5]])
        self.assertEqual((report["rows_returned"], report["more_rows"]), (2, False))

    def test_a_join_across_two_files_and_a_parquet_file(self):
        pq.write_table(pa.table({"region": ["north"], "target": [20]}), "targets.parquet")
        report = query.query(
            "SELECT n.label, sum(s.amount) AS total, any_value(t.target) AS target "
            "FROM 'sales.csv' s JOIN 'names.csv' n USING (region) "
            "LEFT JOIN 'targets.parquet' t USING (region) GROUP BY ALL ORDER BY 1"
        )
        self.assertEqual(report["rows"], [["North", 17, 20], ["South", 5, None]])

    def test_describe_and_summarize_are_queries(self):
        described = query.query("DESCRIBE SELECT * FROM 'sales.csv'")
        self.assertEqual(
            [r[:2] for r in described["rows"]], [["region", "VARCHAR"], ["amount", "BIGINT"]]
        )
        self.assertEqual(query.query("SUMMARIZE 'sales.csv'")["rows_returned"], 2)

    def test_the_reply_is_cut_to_the_limit_and_says_so(self):
        report = query.query("SELECT * FROM range(1000)", limit=3)
        self.assertEqual(report["rows"], [[0], [1], [2]])
        self.assertTrue(report["more_rows"])
        # A limit past the ceiling is the ceiling, and a wide answer is cut to the reply size.
        wide = query.query(
            "SELECT repeat('x', 150) AS a, repeat('y', 150) AS b FROM range(1000)", limit=10**6
        )
        self.assertLessEqual(wide["rows_returned"], query.ROWS_MAX)
        self.assertLess(wide["rows_returned"], query.ROWS_MAX)
        self.assertTrue(wide["more_rows"])

    def test_values_come_back_as_json(self):
        (row,) = query.query(
            "SELECT DATE '2026-12-02' AS d, 1.50::DECIMAL(5,2) AS m, [1, 2] AS l, "
            "'nan'::DOUBLE AS n, repeat('z', 500) AS long, true AS b, 0.25::DOUBLE AS f"
        )["rows"]
        self.assertEqual(row[:4], ["2026-12-02", "1.50", "[1, 2]", "nan"])
        self.assertEqual(len(row[4]), query.CELL_CHARS + 1)
        self.assertTrue(row[4].endswith("…"))
        self.assertEqual(row[5:], [True, 0.25])

    def test_only_one_statement_that_reads(self):
        for sql in (
            "CREATE TABLE t AS SELECT 1",
            "COPY (SELECT 1) TO 'out.csv'",
            "ATTACH 'x.db'",
            "SET enable_external_access = true",
            "INSTALL httpfs",
            "PRAGMA version",
            "SELECT 1; SELECT 2",
            "",
            "-- nothing",
        ):
            with self.subTest(sql=sql):
                self.assertIn("one SELECT", self.rejected(sql))
        self.assertEqual(sorted(p.name for p in Path().iterdir()), ["names.csv", "sales.csv"])

    def test_only_the_sessions_own_top_level_files_can_be_read(self):
        Path("sub").mkdir()
        Path("sub/inner.csv").write_text("a\n1\n")
        Path("link.csv").symlink_to("/etc/passwd")
        for sql in (
            "SELECT * FROM read_csv('/etc/passwd')",
            "SELECT * FROM read_text('../../etc/hostname')",
            "SELECT * FROM 'link.csv'",
            "SELECT * FROM 'sub/inner.csv'",
            "SELECT * FROM 'https://example.com/a.csv'",
        ):
            with self.subTest(sql=sql):
                self.assertIn("Permission", self.rejected(sql))

    def test_a_sql_error_is_reported_with_the_engines_hint(self):
        message = self.rejected("SELECT amuont FROM 'sales.csv'")
        self.assertIn("amuont", message)
        self.assertIn("amount", message)  # "Did you mean"
        self.assertLessEqual(len(message), query.MESSAGE_CHARS)

    def test_bad_arguments_are_rejected_before_anything_runs(self):
        with patch.object(query, "CHILD", ["/nonexistent"]):
            self.assertIn("SQL", self.rejected("x" * (query.SQL_MAX + 1)))
            self.assertIn("SQL", self.rejected(7))
            self.assertIn("limit", self.rejected("SELECT 1", limit=0))
            self.assertIn("limit", self.rejected("SELECT 1", limit=True))
            for name in ("../out.csv", "out.txt", "sub/out.csv", ".hidden.csv", "sales.csv", 7):
                with self.subTest(save_as=name):
                    self.assertIn("save_as", self.rejected("SELECT 1", save_as=name))

    def test_save_as_writes_the_whole_answer_to_a_new_session_file(self):
        report = query.query(
            "SELECT i AS n, i * 2 AS twice FROM range(5000) t(i)",
            save_as="doubled.parquet",
            limit=2,
        )
        self.assertEqual(report["saved"], {"filename": "doubled.parquet", "rows": 5000})
        self.assertEqual(report["rows"], [[0, 0], [1, 2]])
        self.assertTrue(report["more_rows"])
        table = pq.read_table("doubled.parquet")
        self.assertEqual((table.num_rows, table.column_names), (5000, ["n", "twice"]))
        # Never Brotli: this image's Parquet readers refuse it (session_parquet).
        codec = pq.ParquetFile("doubled.parquet").metadata.row_group(0).column(0).compression
        self.assertEqual(codec, "ZSTD")
        # A later query reads what an earlier one saved; CSV is the other format.
        again = query.query("SELECT max(twice) FROM 'doubled.parquet'", save_as="top.csv")
        self.assertEqual(again["saved"]["rows"], 1)
        self.assertEqual(Path("top.csv").read_text().splitlines()[1], "9998")
        # An existing file is never replaced, and a failed query leaves nothing behind.
        self.assertIn("save_as", self.rejected("SELECT 1", save_as="top.csv"))
        self.rejected("SELECT nope FROM 'sales.csv'", save_as="broken.csv")
        self.assertEqual(
            sorted(p.name for p in Path().iterdir()),
            ["doubled.parquet", "names.csv", "sales.csv", "top.csv"],
        )

    def test_a_brotli_parquet_file_is_not_readable(self):
        pq.write_table(pa.table({"a": [1]}), "b.parquet", compression="brotli")
        message = self.rejected("SELECT * FROM 'b.parquet'")
        self.assertIn("Brotli", message)
        # A query that does not name it is unaffected.
        self.assertEqual(query.query("SELECT count(*) FROM 'sales.csv'")["rows"], [[3]])

    def test_an_engine_that_dies_or_overruns_is_a_rejection(self):
        with patch.object(query, "CHILD", [sys.executable, "-I", "-c", "import os; os.abort()"]):
            self.assertIn("SIGABRT", self.rejected("SELECT 1"))
        with (
            patch.object(
                query, "CHILD", [sys.executable, "-I", "-c", "import time; time.sleep(30)"]
            ),
            patch.object(query, "SECONDS", 0.2),
        ):
            self.assertIn("longer than", self.rejected("SELECT 1"))

    def test_memory_and_threads_are_bounded(self):
        (row,) = query.query(
            "SELECT current_setting('threads'), current_setting('memory_limit'), "
            "current_setting('enable_external_access'), current_setting('lock_configuration')"
        )["rows"]
        self.assertEqual(row[0], query.THREADS)
        self.assertNotIn("GiB", row[1].replace("953.6 MiB", ""))
        self.assertEqual(row[2:], [False, True])


# The boot runner reads this summary line and the exit status (shared/selftest.py).
result = unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(QueryTests))
failed = len(result.errors) + len(result.failures)
print(f"{result.testsRun - failed} passed, {failed} failed")
raise SystemExit(bool(failed))
