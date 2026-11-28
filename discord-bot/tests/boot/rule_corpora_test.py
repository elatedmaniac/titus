"""The rules workbench's corpora (app/rule_corpora.py): each adapter over JSONL files, the
limit, a deterministic sample, request-level declarations the engine accepts, and an
unmounted corpus or an off congress graph as an error the route turns into a 503."""

from _check import run_unittest  # noqa: E402

import json
import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from fakes import setting  # noqa: E402

from app import reasoning, rule_corpora, rules_api  # noqa: E402


def write(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))


class Corpora(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        rg = root / "research-graph"
        write(
            rg / "mentions.jsonl",
            [
                {"doc_id": "d2", "entity_id": "cve:CVE-1", "kind": "cve", "count": 3},
                {"doc_id": "d1", "entity_id": "actor:apt28", "kind": "actor", "count": 1},
                {"doc_id": "d3", "entity_id": "cve:CVE-2", "kind": "cve", "count": 2},
            ],
        )
        write(rg / "cites.jsonl", [{"doc_id": "d1", "entity_id": "arxiv:1", "ref": "1"}])
        write(rg / "about.jsonl", [{"doc_id": "d1", "topic_id": "topic:x", "weight": 0.5}])
        write(rg / "related.jsonl", [{"from": "d1", "to": "d2", "score": 4}])
        jo = root / "joern"
        write(
            jo / "flows.jsonl",
            [
                {
                    "from": "m:a",
                    "to": "m:b",
                    "origin": "user",
                    "sink_class": "http",
                    "sanitized": "none",
                }
            ],
        )
        write(jo / "calls.jsonl", [{"from": "m:a", "to": "m:b", "line": 3}] * 5)
        write(
            jo / "methods.jsonl",
            [
                {"id": "m:a", "file": "a.py", "name": "a"},
                {"id": "m:b", "file": "b.py", "name": "b"},
            ],
        )
        self.root = setting("rule_corpora_root", str(root))
        self.root.start()

    def tearDown(self):
        self.root.stop()
        self.tmp.cleanup()

    def test_research_graph_adapter(self):
        got = rule_corpora.load("research-graph", subject="d1")
        self.assertEqual(sorted(f[0] for f in got.facts), ["about", "cites", "mentions", "related"])
        self.assertIn(
            ["mentions", ["d1", "actor:apt28", "actor", 1], "research-graph:mentions.jsonl"],
            got.facts,
        )
        self.assertEqual(got.decls, {"mentions": 4, "cites": 2, "about": 3, "related": 3})
        self.assertFalse(got.meta["truncated"])

    def test_joern_adapter_and_limit(self):
        got = rule_corpora.load("joern", subject="m:a")
        self.assertIn(
            ["flow", ["m:a", "m:b", "user", "http", "none"], "joern:flows.jsonl"], got.facts
        )
        self.assertIn(["method", ["m:a", "a.py", "a"], "joern:methods.jsonl"], got.facts)
        self.assertEqual(got.decls["calls"], 2)
        got = rule_corpora.load("joern", subject="m:a", limit=3)
        self.assertEqual(len(got.facts), 3)
        self.assertTrue(got.meta["truncated"])
        self.assertEqual(len(rule_corpora.load("joern", subject="m:a", limit=10_000).facts), 7)

    def test_sample_is_deterministic(self):
        self.assertEqual(rule_corpora.subjects("research-graph"), ["d1", "d2", "d3"])
        a = rule_corpora.load("research-graph", sample=2)
        b = rule_corpora.load("research-graph", sample=2)
        self.assertEqual(a.facts, b.facts)
        self.assertEqual(a.meta["subjects"], ["d1", "d2"])
        self.assertNotIn("d3", {f[1][0] for f in a.facts})
        with self.assertRaises(rule_corpora.CorpusError):
            rule_corpora.load("research-graph")
        with self.assertRaises(rule_corpora.CorpusError):
            rule_corpora.load("nope", subject="x")

    def test_the_engine_reads_corpus_facts_with_request_decls(self):
        got = rule_corpora.load("research-graph", subject="d1")
        before = dict(reasoning.extension_decls())
        rules = "# cited and mentioned\nzz_both(D) :- cites(D, E), mentions(D, A, K, N).\n"
        m, used, _ms = rules_api._run_model(
            "research", got.facts, {**reasoning.extension_decls(), **got.decls}, rules, None
        )
        self.assertEqual(used, 4)
        self.assertEqual(m.query("zz_both", None), [("d1",)])
        self.assertEqual(reasoning.extension_decls(), before)  # nothing registered

    def test_claims_corpus_and_split(self):
        keys = rule_corpora.subjects("claims")
        self.assertTrue(keys)
        got = rule_corpora.load("claims", subject=keys[0], limit=5)
        self.assertTrue(got.facts)
        self.assertLessEqual(len(got.facts), 5)
        self.assertIn(rule_corpora.split_of(keys[0]), ("dev", "test"))
        self.assertEqual(rule_corpora.split_of("CVE-2023-4966"), "dev")

    async def test_unmounted_and_off_are_unavailable(self):
        with setting("rule_corpora_root", "/nonexistent-corpora"):
            with self.assertRaises(rule_corpora.CorpusUnavailable) as caught:
                rule_corpora.load("joern", subject="m:a")
            self.assertEqual(str(caught.exception), "corpus not mounted")
            with self.assertRaises(rules_api.Refused) as refused:
                await rules_api.load_facts({"corpus": "joern", "subject": "m:a"}, "o@example.com")
            self.assertEqual(refused.exception.status, 503)
            self.assertEqual(refused.exception.body, {"error": "corpus not mounted"})
        with self.assertRaises(rule_corpora.CorpusUnavailable) as caught:
            await rule_corpora.load_congress("bioguide:X")
        self.assertEqual(str(caught.exception), "congress graph is off")
        loaded = await rules_api.load_facts(
            {"corpus": "research-graph", "subject": "d1"}, "o@example.com", limit=2
        )
        self.assertEqual((loaded["count"], loaded["truncated"]), (2, True))
        self.assertEqual(loaded["ref"], {"kind": "corpus", "value": "research-graph"})


if __name__ == "__main__":
    raise SystemExit(run_unittest(Corpora))
