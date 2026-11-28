"""Opt-in real CPG regressions for external-repository extraction fixes."""

import json
import os
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import package_analyzer as analyzer


def capture(variable):
    run = Path(os.environ[variable])
    analyzer.verify(run)
    return json.loads((run / "behavior.json").read_text())


class ExportImprovementsTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("JOERN_IMPORT_RUN"), "Set JOERN_IMPORT_RUN")
    def test_relative_imports_require_unique_exported_targets(self):
        data = capture("JOERN_IMPORT_RUN")
        added = [c for m in data["methods"] for c in m["calls"] if "relative_import_evidence" in c]
        self.assertEqual([c["name"] for c in added], ["consume"])
        targets = added[0]["callee_candidates"]
        self.assertTrue(any(t["external"] for t in targets))
        self.assertTrue(
            any(not t["external"] and t["symbol"] == "target.ts::program:sink" for t in targets)
        )
        self.assertEqual(
            data["relative_import_resolution"]["outcomes"]["target_file_missing_or_ambiguous"], 2
        )
        self.assertTrue(data["flows"][0]["paths"])
        if "node_layout" in data:
            ids = {n["id"] for m in data["methods"] for n in m["ast"]}
            for method in data["methods"]:
                for node in method["cfg"]:
                    self.assertNotIn("file", node)
                    for target in node["successors"]:
                        self.assertNotIn("code", target)
                        self.assertTrue(target["id"] in ids or target["owner_status"] == "missing")

    @unittest.skipUnless(os.environ.get("JOERN_REA_PYTHON_RUN"), "Set JOERN_REA_PYTHON_RUN")
    def test_unowned_nodes_do_not_prevent_complete_method_export(self):
        data = capture("JOERN_REA_PYTHON_RUN")
        coverage = data["coverage"]
        self.assertEqual(coverage["exported_methods"], coverage["cpg_internal_methods"])
        self.assertEqual(len(data["methods"]), coverage["exported_methods"])
        self.assertEqual(coverage["method_export_percent"], 100)
        self.assertGreater(coverage["unowned_cfg_nodes"], 0)
        self.assertTrue(
            all(n["owner_status"] == "missing" for n in coverage["unowned_cfg_node_samples"])
        )

    @unittest.skipUnless(os.environ.get("JOERN_REA_FLOW_RUN"), "Set JOERN_REA_FLOW_RUN")
    def test_rea_cross_file_serialization_flow(self):
        data = capture("JOERN_REA_FLOW_RUN")
        self.assertTrue(data["relative_import_resolution"]["enabled"])
        query = next(
            q
            for q in data["flows"]
            if q["selector"]["sink_method"] == "src/domain/jsonSerialization.ts::program:jsonParts"
        )
        self.assertEqual((query["source_count"], query["sink_count"]), (1, 1))
        self.assertTrue(query["paths"])


if __name__ == "__main__":
    unittest.main()
