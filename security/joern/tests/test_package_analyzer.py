"""Stdlib contracts for source evidence, provenance and bounded projections."""

import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import package_analyzer as analyzer
from source_evidence import extract

FIXTURE = Path(__file__).parent / "fixtures" / "behavior.py"


class SourceTests(unittest.TestCase):
    def setUp(self):
        self.data = extract(FIXTURE.read_bytes(), "behavior.py")

    def nodes(self, name):
        function = next(f for f in self.data["functions"] if f["name"] == name)
        return [n for n in self.data["nodes"] if n["id"].startswith(function["id"] + ".")]

    def test_mutation_and_expanded_arguments_retained(self):
        nodes = self.nodes("mutable_payload")
        self.assertTrue(any(n["fields"].get("attr") == ["'update'"] for n in nodes))
        self.assertTrue(
            any(n["kind"] == "keyword" and n["fields"]["arg"] == ["None"] for n in nodes)
        )

    def test_checked_and_used_values_are_distinct(self):
        nodes = self.nodes("wrong_scope")
        calls = [n["expression"] for n in nodes if n["kind"] == "Call"]
        self.assertIn("check(scope)", calls)
        self.assertIn('emit("secret")', calls)

    def test_exception_and_finally_regions_retained(self):
        node = next(n for n in self.nodes("helper_exception") if n["kind"] == "Try")
        self.assertEqual({c["field"] for c in node["children"]}, {"body", "handlers", "finalbody"})

    def test_rejected_arm_and_negation_preserved(self):
        nodes = self.nodes("rejected_branch")
        node = next(n for n in nodes if n["kind"] == "If")
        self.assertEqual({c["field"] for c in node["children"]}, {"test", "body"})
        self.assertTrue(any(n["kind"] == "Not" for n in nodes))

    def test_ignored_result_has_expression_parent(self):
        nodes = self.nodes("ignored_result")
        check = next(n for n in nodes if n.get("expression") == "check(scope)")
        parent = next(n for n in nodes if any(c["id"] == check["id"] for c in n["children"]))
        self.assertEqual(parent["kind"], "Expr")

    def test_calls_on_same_line_have_distinct_ids(self):
        calls = [n for n in self.nodes("repeated_calls") if n["kind"] == "Call"]
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0]["line"], calls[1]["line"])
        self.assertNotEqual(calls[0]["id"], calls[1]["id"])

    def test_no_auth_or_sanitized_verdicts(self):
        for n in self.data["nodes"]:
            self.assertTrue({"authed", "sanitized", "verdict"}.isdisjoint(n))

    def test_source_identity_tracks_bytes_and_filename(self):
        a = extract(b"x = 1\n", "a.py")["nodes"][0]["id"]
        self.assertNotEqual(a, extract(b"x = 2\n", "a.py")["nodes"][0]["id"])
        self.assertNotEqual(a, extract(b"x = 1\n", "b.py")["nodes"][0]["id"])

    def test_unicode_byte_columns(self):
        data = extract('é = "é"; result = emit(é)\n'.encode(), "unicode.py")
        self.assertTrue(any(n.get("expression") == "emit(é)" for n in data["nodes"]))

    def test_nested_function_scope(self):
        data = extract(b"def outer():\n def inner():\n  pass\n", "a.py")
        self.assertEqual([f["symbol"] for f in data["functions"]], ["outer", "outer.inner"])

    def test_assignment_expression_and_resource_limits_retained(self):
        source = b"async def work(limiter, data):\n async with limiter.acquire():\n  if (size := len(data)) > 10:\n   raise ValueError(size)\n  return await send(data[:10])\n"
        nodes = extract(source, "limits.py")["nodes"]
        self.assertTrue(
            {"NamedExpr", "Compare", "AsyncWith", "Await", "Slice", "Raise"}
            <= {n["kind"] for n in nodes}
        )

    def test_multiline_and_unicode_line_separator(self):
        source = 'x = "a\u2028b"\r\ny = call(\r\n x,\r\n 2\r\n)\r\n'
        nodes = extract(source.encode(), "lines.py")["nodes"]
        call = next(n for n in nodes if n["kind"] == "Call")
        self.assertEqual(call["expression"], "call(\n x,\n 2\n)")


class CaptureTests(unittest.TestCase):
    def test_memory_limits_are_validated(self):
        for memory, heap in ((1, 1), (4, 4), (4, 0), (33, 3), (True, 1)):
            with self.subTest(memory=memory, heap=heap), self.assertRaises(ValueError):
                analyzer.capture(
                    self.root,
                    self.run,
                    ["a.py"],
                    [],
                    {},
                    "image",
                    10,
                    memory_gib=memory,
                    heap_gib=heap,
                )

    def test_memory_limits_are_applied_and_change_recipe(self):
        first = self.capture()
        other = self.root / "larger"
        second = analyzer.capture(
            self.root, other, ["a.py"], [], {}, "image", 10, memory_gib=10, heap_gib=8
        )
        self.assertEqual(first["snapshot_id"], second["snapshot_id"])
        self.assertNotEqual(first["analysis_id"], second["analysis_id"])
        with patch.object(
            analyzer.subprocess,
            "run",
            return_value=SimpleNamespace(returncode=0, stdout=b"ok", stderr=b""),
        ) as execute:
            analyzer.stage(other, second, "query", ["joern"])
        command = execute.call_args.args[0]
        self.assertEqual(command[command.index("--memory") + 1], "10g")
        self.assertIn("JAVA_OPTS=-Xmx8g", command)

    def test_relative_import_option_requires_boolean(self):
        self.assertTrue(
            analyzer.config_checked({"resolve_relative_imports": True})["resolve_relative_imports"]
        )
        with self.assertRaises(ValueError):
            analyzer.config_checked({"resolve_relative_imports": "true"})

    def test_code_preview_bounds(self):
        self.assertEqual(analyzer.config_checked({"max_code_chars": 64})["max_code_chars"], 64)
        for value in (0, 63, 65537, True, "1024"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                analyzer.config_checked({"max_code_chars": value})

    def test_streaming_hash_matches_byte_hash(self):
        self.assertEqual(
            analyzer.file_digest(self.root / "a.py"),
            analyzer.digest((self.root / "a.py").read_bytes()),
        )

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "a.py").write_text("def sample(x):\n return x\n")
        self.run = self.root / "run"

    def capture(self, config=None):
        return analyzer.capture(self.root, self.run, ["a.py"], [], config or {}, "sha256:test", 10)

    def completed(self):
        manifest = self.capture()
        (self.run / "cpg.bin").write_bytes(b"test cpg")
        cpg_hash = analyzer.digest(b"test cpg")
        namespace = analyzer.identity(
            {"analysis_id": manifest["analysis_id"], "cpg_sha256": cpg_hash}
        )
        behavior = {
            "schema": "joern-behavior-v2",
            "namespace": namespace,
            "coverage": {"cpg_internal_methods": 1},
            "methods": [],
            "flows": [],
            "limitations": [],
        }
        analyzer.write_json(self.run / "behavior.json", behavior)
        analyzer.write_json(self.run / "syntax.json", analyzer.syntax_evidence(self.run, manifest))
        for name in ("cpg.bin", "behavior.json", "syntax.json", "config.json"):
            manifest["outputs"][name] = analyzer.digest((self.run / name).read_bytes())
        for stage in ("parse", "query"):
            (self.run / f"{stage}.log").write_bytes(b"ok")
            manifest["receipts"].append(
                {"stage": stage, "exit_code": 0, "log_sha256": analyzer.digest(b"ok")}
            )
        manifest.update(status="complete", evidence_namespace=namespace)
        analyzer.write_json(self.run / "manifest.json", manifest)
        return manifest

    def test_roundtrip_and_tampering(self):
        self.completed()
        analyzer.verify(self.run)
        for path in ("source/a.py", "behavior.sc", "syntax.json", "parse.log", "config.json"):
            file = self.run / path
            original = file.read_bytes()
            file.write_bytes(original + b" ")
            with self.subTest(path=path), self.assertRaises(ValueError):
                analyzer.verify(self.run)
            file.write_bytes(original)

    def test_incomplete_is_not_success(self):
        self.capture()
        with self.assertRaisesRegex(ValueError, "incomplete"):
            analyzer.verify(self.run)

    def test_missing_output_rejected(self):
        manifest = self.completed()
        del manifest["outputs"]["syntax.json"]
        analyzer.write_json(self.run / "manifest.json", manifest)
        with self.assertRaisesRegex(ValueError, "required outputs"):
            analyzer.verify(self.run)

    def test_graph_preserves_parallel_calls_and_flows(self):
        manifest = self.completed()
        path = self.run / "behavior.json"
        data = json.loads(path.read_text())
        namespace = manifest["evidence_namespace"]
        calls = [
            {
                "id": namespace + f":call{i}",
                "callee_candidates": [{"symbol": "external.emit", "external": True}],
            }
            for i in range(2)
        ]
        data["methods"] = [
            {"id": namespace + ":method", "symbol": "sample", "calls": calls, "cfg": []}
        ]
        data["flows"] = [{"paths": [[{"method": "sample"}, {"method": "external.emit"}]] * 2}]
        analyzer.write_json(path, data)
        manifest["outputs"]["behavior.json"] = analyzer.digest(path.read_bytes())
        analyzer.write_json(self.run / "manifest.json", manifest)
        graph = analyzer.graph(self.run)
        self.assertEqual(sum(n["kind"] == "CallSite" for n in graph["nodes"]), 2)
        self.assertEqual(sum(n["kind"] == "Flow" for n in graph["nodes"]), 2)
        ids = {n["id"] for n in graph["nodes"]}
        self.assertEqual(len(ids), len(graph["nodes"]))
        self.assertTrue(all(e["from"] in ids and e["to"] in ids for e in graph["edges"]))

    def test_failed_stage_receipt_rejected(self):
        manifest = self.completed()
        manifest["receipts"][0]["exit_code"] = 124
        analyzer.write_json(self.run / "manifest.json", manifest)
        with self.assertRaisesRegex(ValueError, "Stage failure"):
            analyzer.verify(self.run)

    def test_requery_reuses_cpg_without_parse(self):
        parent = self.completed()
        config = self.root / "query.json"
        analyzer.write_json(config, {"methods": ["sample"]})
        child = self.root / "requery"

        def query_stage(run, manifest, name, command):
            self.assertEqual(name, "query")
            namespace = analyzer.identity(
                {"analysis_id": manifest["analysis_id"], "cpg_sha256": parent["outputs"]["cpg.bin"]}
            )
            analyzer.write_json(
                run / "behavior.json",
                {
                    "schema": "joern-behavior-v2",
                    "namespace": namespace,
                    "methods": [],
                    "flows": [],
                    "coverage": {"cpg_internal_methods": 1},
                    "limitations": [],
                },
            )
            (run / "query.log").write_bytes(b"new query")
            manifest["receipts"].append(
                {"stage": name, "exit_code": 0, "log_sha256": analyzer.digest(b"new query")}
            )

        with patch.object(analyzer, "stage", side_effect=query_stage) as stage:
            analyzer.requery(SimpleNamespace(run=self.run, out=child, config=config, timeout=10))
            stage.assert_called_once()
        result = analyzer.verify(child)
        self.assertEqual(result["snapshot_id"], parent["snapshot_id"])
        self.assertEqual(result["outputs"]["cpg.bin"], parent["outputs"]["cpg.bin"])
        self.assertNotEqual(result["analysis_id"], parent["analysis_id"])
        self.assertEqual(result["receipts"][0]["reused_from_execution"], parent["execution_id"])
        analyzer.verify(self.run)
        (child / "parent_manifest.json").write_text("{}")
        with self.assertRaises(ValueError):
            analyzer.verify(child)

    def test_normalized_duplicate_paths_rejected(self):
        with self.assertRaisesRegex(ValueError, "nonduplicate"):
            analyzer.capture(self.root, self.run, ["a.py", "./a.py"], [], {}, "image", 10)

    def test_manifest_absolute_input_path_rejected(self):
        manifest = self.completed()
        manifest["files"][0]["path"] = "/outside.py"
        analyzer.write_json(self.run / "manifest.json", manifest)
        with self.assertRaisesRegex(ValueError, "relative file path"):
            analyzer.verify(self.run)

    def test_no_overwrite(self):
        self.capture()
        with self.assertRaises(FileExistsError):
            self.capture()

    def test_traversal_and_symlink_rejected(self):
        (self.root / "link").symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(ValueError):
            analyzer.safe_path(self.root / "link", "a.py")
        for name in ("../a.py", "/etc/passwd", "link/a.py"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                analyzer.safe_path(self.root, name)

    def test_python_parse_failure_explicit(self):
        (self.root / "a.py").write_text("def broken(:")
        manifest = self.capture()
        evidence = analyzer.syntax_evidence(self.run, manifest)
        self.assertEqual(evidence["files"][0]["status"], "unparsed")

    def test_rust_fragment_project_is_recorded(self):
        (self.root / "a.rs").write_text("pub fn sample() {}\n")
        manifest = analyzer.capture(self.root, self.run, ["a.rs"], [], {}, "image", 10)
        self.assertEqual(manifest["recipe"]["frontend"], "rust")
        self.assertEqual(
            manifest["recipe"]["rust_project"]["crates"][0]["root_module"], "/source/a.rs"
        )
        self.assertEqual(
            analyzer.syntax_evidence(self.run, manifest)["files"][0]["status"], "joern_only"
        )

    def test_empty_frontend_graph_is_failure(self):
        manifest = self.completed()
        path = self.run / "behavior.json"
        data = json.loads(path.read_text())
        data["coverage"]["cpg_internal_methods"] = 0
        analyzer.write_json(path, data)
        with (
            patch.object(analyzer, "stage"),
            self.assertRaisesRegex(RuntimeError, "no internal methods"),
        ):
            analyzer.finish_query(self.run, manifest)
        self.assertEqual(
            json.loads((self.run / "manifest.json").read_text())["status"], "coverage_failed"
        )

    def test_rust_edition_changes_recipe_not_snapshot(self):
        (self.root / "a.rs").write_text("pub fn sample() {}\n")
        first = analyzer.capture(self.root, self.run, ["a.rs"], [], {}, "image", 10)
        second = analyzer.capture(
            self.root,
            self.root / "edition2024",
            ["a.rs"],
            [],
            {},
            "image",
            10,
            rust_edition="2024",
        )
        self.assertEqual(first["snapshot_id"], second["snapshot_id"])
        self.assertNotEqual(first["analysis_id"], second["analysis_id"])
        self.assertEqual(second["recipe"]["rust_project"]["crates"][0]["edition"], "2024")

    def test_configuration_changes_analysis_not_snapshot(self):
        first = self.capture()
        self.run = self.root / "other"
        second = self.capture({"methods": ["sample"]})
        self.assertEqual(first["snapshot_id"], second["snapshot_id"])
        self.assertNotEqual(first["analysis_id"], second["analysis_id"])

    def test_source_change_changes_snapshot(self):
        first = self.capture()
        (self.root / "a.py").write_text("def changed(): pass\n")
        self.run = self.root / "other"
        self.assertNotEqual(first["snapshot_id"], self.capture()["snapshot_id"])

    def test_reject_unknown_config_and_ambiguous_argument(self):
        for value in (
            {"verdict": True},
            {"path_limit": 0},
            {"methods": "sample"},
            {
                "flows": [
                    {
                        "source_method": "a",
                        "source_parameter": "x",
                        "sink_method": "b",
                        "sink_call": "emit",
                        "sink_argument_index": 1,
                        "sink_argument_name": "x",
                    }
                ]
            },
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                analyzer.config_checked(value)


@unittest.skipUnless(
    os.environ.get("JOERN_ANALYSIS_RUN"), "Set JOERN_ANALYSIS_RUN to a fixture scan"
)
class JoernIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.run = Path(os.environ["JOERN_ANALYSIS_RUN"])
        analyzer.verify(self.run)
        self.assertEqual((self.run / "source" / "behavior.py").read_bytes(), FIXTURE.read_bytes())
        self.behavior = json.loads((self.run / "behavior.json").read_text())

    def test_real_flow_selectors_and_parallel_paths(self):
        found, missing = self.behavior["flows"]
        self.assertEqual(found["status"], "queried")
        self.assertEqual(found["source_count"], 1)
        self.assertEqual(found["sink_count"], 2)
        self.assertGreaterEqual(len(found["paths"]), 2)
        self.assertEqual(missing["status"], "selector_unmatched")
        self.assertEqual(missing["paths"], [])

    def test_packet_truncation_and_source_join(self):
        packet = analyzer.packet(self.run, "behavior.py:<module>.helper_exception", 3)
        self.assertEqual(len(packet["source_function_candidates"]), 1)
        self.assertEqual(len(packet["syntax"]), 3)
        self.assertGreater(packet["omitted_syntax_nodes"], 0)
        self.assertGreater(packet["omitted_cfg_nodes"], 0)
        self.assertTrue(packet["limitations"])

    def test_operators_cfg_and_distinct_calls(self):
        method = next(m for m in self.behavior["methods"] if m["name"] == "repeated_calls")
        calls = [c for c in method["calls"] if c["name"] == "emit"]
        self.assertEqual(len(calls), 2)
        self.assertNotEqual(calls[0]["id"], calls[1]["id"])
        self.assertTrue(any(c["operator"] for c in method["calls"]))
        self.assertTrue(any(n["successors"] for n in method["cfg"]))
        graph = analyzer.graph(self.run)
        self.assertGreaterEqual(sum(n["kind"] == "Flow" for n in graph["nodes"]), 2)


if __name__ == "__main__":
    unittest.main()
