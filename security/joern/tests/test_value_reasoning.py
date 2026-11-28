"""Reasoning contracts independent of parser fixtures, plus optional real CPGs."""

from copy import deepcopy
import json
import os
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from frontends import select_language
import package_analyzer as analyzer
from value_reasoning import analyze, relation, validate_spec


SPEC = {
    "checks": [{"callee": "gate", "argument_index": 1, "property": "resource", "pure": True}],
    "effects": [{"callee": "effect", "argument_index": 1, "property": "resource", "pure": True}],
}


def fixture(middle=None):
    nodes = [
        {"id": "x1", "kind": "IDENTIFIER", "references": ["p"], "code": "resource"},
        {
            "id": "gate",
            "kind": "CALL",
            "name": "gate",
            "arguments": [{"id": "x1", "position": 1, "name": ""}],
            "children": ["x1"],
        },
        *(middle or []),
        {"id": "x2", "kind": "IDENTIFIER", "references": ["p"], "code": "resource"},
        {
            "id": "effect",
            "kind": "CALL",
            "name": "effect",
            "arguments": [{"id": "x2", "position": 1, "name": ""}],
            "children": ["x2"],
        },
    ]
    calls = [
        {**n, "callee_candidates": [{"symbol": n["name"], "external": False}]}
        for n in nodes
        if n["kind"] == "CALL"
    ]
    cfg = [
        {"id": n["id"], "successors": [{"id": nodes[i + 1]["id"]}] if i + 1 < len(nodes) else []}
        for i, n in enumerate(nodes)
    ]
    return {
        "id": "method",
        "symbol": "example",
        "parameters": [{"id": "p", "name": "resource"}],
        "ast": nodes,
        "calls": calls,
        "cfg": cfg,
        "entry_nodes": ["x1"],
    }


class LanguageTests(unittest.TestCase):
    def test_frontend_selection(self):
        for files, expected in [
            (["a.py"], "python"),
            (["src/lib.rs"], "rust"),
            (["a.ts", "b.js", "c.tsx", "d.mts"], "javascript"),
        ]:
            self.assertEqual(select_language(files), expected)
        self.assertEqual(select_language(["a.ts"], "typescript"), "javascript")

    def test_mixed_unknown_and_mismatched_input(self):
        for files, requested in [
            (["a.rs", "b.py"], "auto"),
            (["x.java"], "auto"),
            (["x.py"], "rust"),
        ]:
            with self.assertRaises(ValueError):
                select_language(files, requested)


class ReasoningTests(unittest.TestCase):
    def test_truncated_literal_does_not_establish_equal_origin(self):
        method = fixture()
        for index in (0, 2):
            method["ast"][index].update(kind="LITERAL", code='"shared prefix', code_truncated=True)
        result = analyze(method, SPEC, "javascript")
        self.assertEqual(result["observations"][0]["relation"], "unknown")
        self.assertIn("truncated_literal_origin", result["issues"])

    def test_unresolved_check_operand_marks_partial(self):
        method = fixture()
        method["ast"][0]["references"] = ["uninitialized_local"]
        result = analyze(method, SPEC, "javascript")
        self.assertEqual(result["observations"][0]["relation"], "unknown")
        self.assertEqual(result["status"], "partial")
        self.assertIn("unresolved_model_operand", result["issues"])

    def test_same_origin_is_not_enforcement(self):
        result = analyze(fixture(), SPEC, "javascript")
        self.assertEqual(result["observations"][0]["relation"], "same_origin_no_modeled_write")
        self.assertEqual(result["enforcement"], "not_assessed")

    def test_impure_or_unknown_call_invalidates_versions(self):
        method = fixture([{"id": "other", "kind": "CALL", "name": "opaque", "arguments": []}])
        result = analyze(method, SPEC, "javascript")
        self.assertEqual(result["observations"][0]["relation"], "unknown")
        self.assertIn("unmodeled_or_impure_call", result["issues"])

    def test_ambiguous_callee_is_not_a_check(self):
        method = fixture()
        method["calls"][0]["callee_candidates"].append({"symbol": "other", "external": True})
        result = analyze(method, SPEC, "python")
        self.assertEqual(result["model_coverage"]["checks"][0]["matched_calls"], 0)
        self.assertEqual(result["observations"][0]["relation"], "no_check_on_modeled_path")
        self.assertEqual(result["status"], "partial")

    def test_alias_and_shadowed_identifier_use_ref_not_spelling(self):
        method = fixture()
        method["ast"][-2]["references"] = ["shadow"]
        method["parameters"].append({"id": "shadow", "name": "resource"})
        result = analyze(method, SPEC, "javascript")
        self.assertEqual(result["observations"][0]["relation"], "different_origin")

    def test_branches_preserve_unchecked_path(self):
        method = fixture()
        method["cfg"][0]["successors"].append({"id": "x2"})
        result = analyze(method, SPEC, "javascript")
        self.assertEqual(
            {r["relation"] for r in result["observations"]},
            {"same_origin_no_modeled_write", "no_check_on_modeled_path"},
        )

    def test_cycles_and_limits_are_partial(self):
        method = fixture()
        method["cfg"][-1]["successors"] = [{"id": "x1"}]
        self.assertIn("cycle_not_unrolled", analyze(method, SPEC, "python")["issues"])
        result = analyze(fixture(), SPEC, "python", max_states=1)
        self.assertIn("state_limit", result["issues"])
        self.assertIn("selected_effect_not_visited", result["issues"])

    def test_missing_ast_is_not_clean(self):
        method = fixture()
        method.pop("ast")
        self.assertEqual(analyze(method, SPEC, "python")["status"], "partial")

    def test_empty_effect_selection_is_not_a_pass(self):
        spec = deepcopy(SPEC)
        spec["effects"][0]["callee"] = "missing"
        result = analyze(fixture(), spec, "python")
        self.assertIn("no_matching_effects", result["issues"])
        self.assertEqual(result["observations"], [])

    def test_explicit_purity_and_strict_models_required(self):
        spec = deepcopy(SPEC)
        spec["checks"][0].pop("pure")
        with self.assertRaises(ValueError):
            validate_spec(spec)
        with self.assertRaises(ValueError):
            analyze(fixture(), SPEC, "python", max_states=0)

    def test_value_relations_are_provenance_not_equality(self):
        self.assertEqual(
            relation({"origin": "p1", "versions": {}}, {"origin": "p2", "versions": {}}),
            "different_origin",
        )
        self.assertEqual(
            relation({"origin": None, "versions": {}}, {"origin": None, "versions": {}}), "unknown"
        )

    def test_named_argument_model(self):
        method, spec = fixture(), deepcopy(SPEC)
        for call in method["calls"]:
            call["arguments"][0]["name"] = "resource"
        for kind in ("checks", "effects"):
            del spec[kind][0]["argument_index"]
            spec[kind][0]["argument_name"] = "resource"
        self.assertEqual(
            analyze(method, spec, "python")["observations"][0]["relation"],
            "same_origin_no_modeled_write",
        )

    def test_false_purity_invalidates_fact(self):
        spec = deepcopy(SPEC)
        spec["checks"][0]["pure"] = False
        self.assertEqual(
            analyze(fixture(), spec, "python")["observations"][0]["relation"], "unknown"
        )


@unittest.skipUnless(
    os.environ.get("JOERN_MULTILANG_RUNS"),
    "Set JOERN_MULTILANG_RUNS to run directories separated by os.pathsep",
)
class MultilangIntegrationTests(unittest.TestCase):
    def test_real_frontend_and_reasoning(self):
        seen = set()
        for path in os.environ["JOERN_MULTILANG_RUNS"].split(os.pathsep):
            run = Path(path)
            manifest = analyzer.verify(run)
            language = manifest["recipe"].get("language", "python")
            seen.add(language)
            data = json.loads((run / "behavior.json").read_text())
            self.assertTrue(data["flows"], "Use the fixture's analysis.json flow configuration")
            for flow in data["flows"]:
                self.assertEqual(flow["status"], "queried")
                self.assertEqual((flow["source_count"], flow["sink_count"]), (1, 1))
                if language != "rust":
                    self.assertTrue(flow["paths"])
                # Rust endpoint matching works, but connecting paths are not established.
            gate = next(m["symbol"] for m in data["methods"] if m["name"] == "check")
            effect = next(m["symbol"] for m in data["methods"] if m["name"] == "emit")
            spec = deepcopy(SPEC)
            spec["checks"][0]["callee"] = gate
            spec["effects"][0]["callee"] = effect
            expected = {
                "unchanged": "same_origin_no_modeled_write",
                "alias": "same_origin_no_modeled_write",
                "reassigned": "different_origin",
                "ignored": "same_origin_no_modeled_write",
                "mutated": "write_since_check",
                "uncertain": "unknown",
                # Pinned jssrc binds the outer check operand to the inner local.
                # Preserve this frontend limitation, never repair REF by spelling.
                "shadowed": "unknown",
                "conditional": "no_check_on_modeled_path",
            }
            tested = set()
            for method in data["methods"]:
                if method["name"] not in expected:
                    continue
                with self.subTest(run=path, method=method["name"]):
                    result = analyzer.reason(run, method["id"], spec)
                    self.assertTrue(method["ast"])
                    self.assertTrue(method["entry_nodes"])
                    self.assertIn(
                        expected[method["name"]], {o["relation"] for o in result["observations"]}
                    )
                    self.assertEqual(result["enforcement"], "not_assessed")
                    if method["name"] == "shadowed":
                        self.assertEqual(result["status"], "partial")
                        self.assertIn("unresolved_model_operand", result["issues"])
                    tested.add(method["name"])
            self.assertTrue({"unchanged", "alias", "reassigned", "ignored"} <= tested)
            if any(f["path"].endswith(".js") for f in manifest["files"]):
                self.assertTrue({"mutated", "uncertain", "shadowed", "conditional"} <= tested)
        self.assertTrue({"python", "rust", "javascript"} <= seen)


if __name__ == "__main__":
    unittest.main()
