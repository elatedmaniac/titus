"""Checkpoint visitation is a graph property, never an enforcement verdict."""

from pathlib import Path
import json
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from cfg_obligations import assess, path_to, query


def method(edges, entries=("entry",)):
    return {
        "id": "m",
        "symbol": "fixture:m",
        "entry_nodes": list(entries),
        "ast": [],
        "cfg": [
            {"id": n, "successors": [{"id": s} for s in successors]}
            for n, successors in edges.items()
        ],
    }


class CheckpointTests(unittest.TestCase):
    def selected_query(self, calls):
        m = method({"entry": ["check"], "check": ["sink"], "sink": []})
        m["calls"] = calls
        spec = {
            "obligations": [
                {
                    "name": "example",
                    "method": m["symbol"],
                    "checkpoints": [{"code": "guard()"}],
                    "target": {"id": "sink"},
                }
            ]
        }
        with tempfile.TemporaryDirectory() as directory:
            run = Path(directory)
            (run / "behavior.json").write_text(json.dumps({"methods": [m]}))
            with patch(
                "cfg_obligations.analyzer.verify",
                return_value={"snapshot_id": "s", "analysis_id": "a"},
            ):
                return query(run, spec)["obligations"][0]

    def test_duplicate_call_text_is_unknown(self):
        result = self.selected_query(
            [
                {"id": "check", "code": "guard()"},
                {"id": "other", "code": "guard()"},
                {"id": "sink", "code": "effect()"},
            ]
        )
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["issues"], ["call_selector_not_unique"])

    def test_truncated_call_text_is_not_matched(self):
        result = self.selected_query(
            [
                {"id": "check", "code": "guard()", "code_truncated": True},
                {"id": "sink", "code": "effect()"},
            ]
        )
        self.assertEqual(result["status"], "unknown")

    def test_must_visit_is_not_enforcement(self):
        result = assess(
            method({"entry": ["check"], "check": ["sink"], "sink": []}), ["check"], "sink"
        )
        self.assertEqual(result["status"], "all_exported_paths_visit_checkpoint_set")
        self.assertEqual(result["enforcement"], "not_assessed")

    def test_bypass_has_reproducible_witness(self):
        result = assess(
            method({"entry": ["check", "sink"], "check": ["sink"], "sink": []}), ["check"], "sink"
        )
        self.assertEqual(result["status"], "path_without_checkpoint")
        self.assertEqual([n["id"] for n in result["bypass_path"]], ["entry", "sink"])

    def test_each_branch_can_have_its_own_checkpoint(self):
        m = method({"entry": ["a", "b"], "a": ["sink"], "b": ["sink"], "sink": []})
        self.assertEqual(
            assess(m, ["a", "b"], "sink")["status"], "all_exported_paths_visit_checkpoint_set"
        )
        self.assertEqual(assess(m, ["a"], "sink")["status"], "path_without_checkpoint")

    def test_cycles_terminate(self):
        m = method({"entry": ["entry", "check"], "check": ["entry", "sink"], "sink": []})
        self.assertEqual(
            assess(m, ["check"], "sink")["status"], "all_exported_paths_visit_checkpoint_set"
        )

    def test_missing_entry_is_unknown(self):
        m = method({"check": ["sink"], "sink": []}, ())
        self.assertEqual(assess(m, ["check"], "sink")["status"], "unknown")

    def test_dangling_edge_cannot_establish_dominance(self):
        m = method({"entry": ["check", "omitted"], "check": ["sink"], "sink": []})
        result = assess(m, ["check"], "sink")
        self.assertEqual(result["status"], "unknown")
        self.assertIn("reachable_cfg_edges_leave_export", result["issues"])

    def test_unreachable_target_is_not_a_pass(self):
        m = method({"entry": [], "check": ["sink"], "sink": []})
        self.assertEqual(assess(m, ["check"], "sink")["status"], "target_unreachable_in_export")

    def test_missing_checkpoint_is_unknown(self):
        m = method({"entry": ["sink"], "sink": []})
        for checks in ([], ["missing"]):
            self.assertEqual(assess(m, checks, "sink")["status"], "unknown")

    def test_sink_cannot_check_itself(self):
        m = method({"entry": ["sink"], "sink": []})
        self.assertEqual(assess(m, ["sink"], "sink")["status"], "unknown")

    def test_multiple_entries_preserve_bypass(self):
        m = method(
            {"entry": ["check"], "second": ["sink"], "check": ["sink"], "sink": []},
            ("entry", "second"),
        )
        self.assertEqual(assess(m, ["check"], "sink")["status"], "path_without_checkpoint")

    def test_check_after_sink_does_not_count(self):
        m = method({"entry": ["sink"], "sink": ["check"], "check": []})
        self.assertEqual(assess(m, ["check"], "sink")["status"], "path_without_checkpoint")

    def test_duplicate_nodes_are_unknown(self):
        m = method({"entry": ["check"], "check": ["sink"], "sink": []})
        m["cfg"].append(m["cfg"][0])
        self.assertEqual(assess(m, ["check"], "sink")["status"], "unknown")

    def test_disconnected_bad_edge_does_not_invalidate_reachable_graph(self):
        m = method({"entry": ["check"], "check": ["sink"], "sink": [], "dead": ["missing"]})
        self.assertEqual(
            assess(m, ["check"], "sink")["status"], "all_exported_paths_visit_checkpoint_set"
        )

    def test_path_is_shortest(self):
        self.assertEqual(
            path_to({"e": ["a", "s"], "a": ["b"], "b": ["s"], "s": []}, ["e"], "s"), ["e", "s"]
        )


if __name__ == "__main__":
    unittest.main()
