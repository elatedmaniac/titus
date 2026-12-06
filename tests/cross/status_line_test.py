"""`scripts/test.sh status` prints one line per service from its /healthz answer
(scripts/status-line.py): the boot verdict where the service reports one, and a plain
statement where it reports none.
"""

import json
from pathlib import Path
import subprocess
import sys
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/status-line.py"


def line(name: str, answer: object) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT), name],
        input=answer if isinstance(answer, str) else json.dumps(answer),
        capture_output=True,
        text=True,
        check=False,
    )


class StatusLine(unittest.TestCase):
    def test_a_boot_verdict_is_printed_with_its_counts(self):
        done = line(
            "docling-ingest",
            {
                "status": "ok",
                "selftest": {"status": "ok", "mode": "require", "passed": 651, "failed": 0},
                "selftest_live": None,
            },
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(
            done.stdout,
            "  docling-ingest     ok         boot ok (651 passed, 0 failed, mode=require)\n",
        )

    def test_a_service_that_reports_no_boot_suites_says_so(self):
        # The control plane's session listener: liveness and a session count, no `selftest`.
        done = line("control-plane:8100", {"status": "ok", "version": "native", "sessions": 0})
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(
            done.stdout, "  control-plane:8100 ok         no boot suites (answers /healthz)\n"
        )
        self.assertNotIn("?", done.stdout)

    def test_flaky_suites_and_a_failed_live_suite_are_named(self):
        done = line(
            "docling-test",
            {
                "status": "unhealthy",
                "selftest": {
                    "status": "ok",
                    "mode": "require",
                    "passed": 3,
                    "failed": 0,
                    "flaky": ["a", "b"],
                },
                "selftest_live": {
                    "status": "failed",
                    "passed": 1,
                    "failed": 1,
                    "suites": {"good": {"ok": True}, "bad": {"ok": False}},
                    "error": "one suite failed",
                },
            },
        )
        first, *rest = done.stdout.splitlines()
        self.assertTrue(first.endswith("FLAKY: a,b   live failed (1 passed, 1 failed)"), first)
        self.assertEqual([r.strip() for r in rest], ["live FAIL bad", "one suite failed"])

    def test_an_answer_that_is_not_a_health_report_fails(self):
        # scripts/test.sh prints "UNHEALTHY (no /healthz answer)" when this exits non-zero.
        for answer in ("", "not json", "[]"):
            with self.subTest(answer=answer):
                done = line("file-vault", answer)
                self.assertNotEqual(done.returncode, 0)
                self.assertEqual(done.stdout, "")


if __name__ == "__main__":
    unittest.main()
