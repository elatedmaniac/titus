"""Function-recall matching must not inflate recall through ambiguous joins."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from python_recall import compare, inventory, summarize


def method(symbol, line, identity="m"):
    return {
        "file": "a.py",
        "symbol": "a.py:<module>." + symbol,
        "name": symbol.rsplit(".", 1)[-1],
        "line": line,
        "id": identity,
    }


class RecallTests(unittest.TestCase):
    def test_named_async_nested_and_class_scopes(self):
        rows = inventory(b"class A:\n def f(self):\n  async def g(): pass\n", "a.py")
        self.assertEqual([r["symbol"] for r in rows], ["A.f", "A.f.g"])
        result = compare(rows, [method("A.f", 2), method("A.f.g", 3, "g")])
        self.assertEqual(summarize(result)["recall_percent"], 100)

    def test_wrong_scope_or_line_is_not_match(self):
        rows = inventory(b"class A:\n def f(self): pass\n", "a.py")
        self.assertEqual(compare(rows, [method("B.f", 2)])[0]["status"], "not_in_export")
        self.assertEqual(compare(rows, [method("A.f", 1)])[0]["status"], "not_in_export")

    def test_same_line_lambdas_are_ambiguous(self):
        rows = inventory(b"a, b = lambda: 1, lambda: 2\n", "a.py")
        for methods in (
            [method("<lambda>0", 1)],
            [method("<lambda>0", 1), method("<lambda>1", 1, "b")],
        ):
            self.assertTrue(all(r["status"] == "ambiguous" for r in compare(rows, methods)))

    def test_default_lambda_is_in_enclosing_scope(self):
        rows = inventory(b"def f(x=lambda: 1):\n return x\n", "a.py")
        self.assertEqual(next(r for r in rows if r["kind"] == "Lambda")["scope"], "")

    def test_stub_like_separate_and_synthetic_excluded(self):
        rows = inventory(b'def f():\n "doc"\n ...\n', "a.py")
        self.assertTrue(rows[0]["stub_like"])
        result = compare(rows, [method("f", 1), method("<fakeNew>", 1, "synthetic")])
        self.assertEqual(summarize(result)["source_definitions"], 1)

    def test_duplicate_cpg_methods_are_ambiguous(self):
        rows = inventory(b"def f(): pass\n", "a.py")
        self.assertEqual(
            compare(rows, [method("f", 1), method("f", 1, "duplicate")])[0]["status"], "ambiguous"
        )

    def test_empty_denominator_is_not_perfect_recall(self):
        self.assertIsNone(summarize([])["recall_percent"])


if __name__ == "__main__":
    unittest.main()
