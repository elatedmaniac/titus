import sys
from pathlib import Path
import unittest
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import python_calls as calls


class PythonCallsTests(unittest.TestCase):
    def targets(self, source):
        return [
            [c["target"] for c in row["lexical_candidates"]]
            for row in calls.inventory(source, "pkg/main.py")
        ]

    def test_import_alias_and_assignment_alias(self):
        self.assertEqual(self.targets("import json as j\nf = j.loads\nf('x')"), [["json.loads"]])

    def test_parameter_shadowing(self):
        self.assertEqual(self.targets("import json\ndef f(json):\n return json.loads('x')"), [[]])

    def test_later_write_blocks_outer_binding(self):
        self.assertEqual(self.targets("import json\ndef f():\n json.loads('x')\n json = 1"), [[]])

    def test_relative_import(self):
        self.assertEqual(
            self.targets("from .helpers import check as c\nc()"), [["pkg.helpers.check"]]
        )

    def test_class_is_not_method_closure(self):
        self.assertEqual(
            self.targets(
                "import json\nclass C:\n json = 1\n def f(self):\n  return json.loads('x')"
            ),
            [["json.loads"]],
        )

    def test_defaults_use_outer_scope(self):
        self.assertEqual(
            self.targets("import json\ndef f(json=json.loads('x')):\n json()"), [["json.loads"], []]
        )

    def test_star_import_and_global_are_unknown(self):
        self.assertEqual(self.targets("import json\nfrom x import *\njson.loads('x')"), [[]])
        self.assertEqual(
            self.targets("import json\ndef f():\n global json\n json.loads('x')"), [[]]
        )

    def test_mutation_is_not_certified(self):
        self.assertEqual(
            self.targets("import json\ndef f():\n json.loads = other\njson.loads('x')"), [[]]
        )

    def test_lambda_comprehension_unknown(self):
        self.assertEqual(
            self.targets(
                "import json\na = lambda: json.loads('x')\nb = [json.loads(x) for x in xs]"
            ),
            [[], []],
        )

    def test_except_and_pattern_shadow(self):
        self.assertEqual(
            self.targets("import json\ntry: pass\nexcept Exception as json: json.loads('x')"), [[]]
        )
        self.assertEqual(
            self.targets("import json\nmatch x:\n case {'x': json}: json.loads('x')"), [[]]
        )

    def test_ownership_shadowing_and_missing_target(self):
        c = {"kind": "import", "target": "json.loads"}
        ctx = {"target_python": "3.12", "stdlib": {"python": "3.12", "modules": ["json"]}}
        self.assertEqual(
            calls.ownership(c, "main.py", {"json.py": False}, ctx)["kind"], "omitted_local"
        )
        self.assertEqual(calls.ownership(c, "main.py", {}, ctx)["kind"], "stdlib_candidate")
        self.assertEqual(
            calls.ownership(c, "main.py", {}, {"stdlib": ctx["stdlib"]})["kind"], "unknown"
        )

    def test_distribution_is_not_import_name(self):
        c = {"kind": "import", "target": "yaml.load"}
        ctx = {"dependencies": [{"distribution": "PyYAML", "version": "6", "imports": ["yaml"]}]}
        result = calls.ownership(c, "main.py", {}, ctx)
        self.assertEqual(result["kind"], "third_party_candidate")
        self.assertEqual(result["behavior"], "unknown")

    def test_comprehension_walrus_invalidates_outer(self):
        self.assertEqual(
            self.targets("import json\nx = [(json := v) for v in values]\njson.loads('x')"), [[]]
        )

    def test_metadata_and_version_are_explicit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "pyproject.toml").write_text(
                '[project]\nrequires-python = ">=3.11"\ndependencies = ["PyYAML>=6"]\n'
            )
            (root / ".python-version").write_text("3.12.8\n")
            result = calls.package_context(root, {}, ["pyproject.toml", ".python-version"])
            self.assertEqual(result["target_python"], "3.12.8")
            self.assertEqual(result["dependencies"], [])
            self.assertEqual(result["dependency_declarations"][0]["requirement"], "PyYAML>=6")

    def test_dist_info_maps_import_without_guessing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "METADATA").write_text("Name: PyYAML\nVersion: 6.0\n")
            (root / "top_level.txt").write_text("yaml\n")
            dep = calls.package_context(root, {}, ["METADATA"])["dependencies"][0]
            self.assertEqual(dep["imports"], ["yaml"])
            self.assertEqual(dep["artifact_verification"], "not_verified")

    def test_package_context_rejects_source_drift(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "a.py").write_text("pass\n")
            with self.assertRaises(ValueError):
                calls.package_context(root, {"a.py": "wrong"})


if __name__ == "__main__":
    unittest.main()
