"""Unit tests for research-graph/extract.py against a synthetic registry.

Run: python3 -m unittest discover -s research-graph/tests -t .  (scripts/test.sh cross)
"""

from __future__ import annotations

import importlib.util
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("rg_extract", ROOT / "extract.py")
extract = importlib.util.module_from_spec(spec)
sys.modules["rg_extract"] = extract
spec.loader.exec_module(extract)

DOCS = {
    "aaaa": (
        "Citrix NetScaler zero-day",
        "Citrix patched CVE-2025-5777 and cve-2025-6543 in NetScaler. Qilin ransomware exploited it. "
        "Patch now; the vulnerability is actively exploited. See https://support.citrix.com/x and "
        "https://www.bleepingcomputer.com/tracker. Ransomware extortion continues.",
        {
            "via": "feed",
            "source": "bleeping",
            "source_name": "BleepingComputer",
            "published_at": "2025-07-01",
        },
    ),
    "bbbb": (
        "Qilin hits NetScaler again",
        "Another CVE-2025-5777 exploitation by Qilin against Citrix NetScaler. Ransomware ransom demands. "
        "Patch the vulnerability.",
        {"via": "feed", "source": "bleeping", "source_name": "BleepingComputer"},
    ),
    "cccc": (
        "Memory safety in Rust",
        "## Abstract\nWe fuzz the Linux kernel with a fuzzer and find use-after-free bugs (CWE-416). "
        "Technique T1068. See arXiv:2403.04651 and https://doi.org/10.1145/1234567.890. Rust memory safety.",
        {"via": "rag-mcp", "arxiv_id": "2401.00001", "authors": ["Ada Lovelace", "Alan Turing"]},
    ),
}


def make_corpus(tmp: Path) -> tuple[Path, Path]:
    db = tmp / "registry.db"
    conn = sqlite3.connect(db)
    conn.execute(
        "CREATE TABLE documents (doc_id TEXT PRIMARY KEY, filename TEXT, title TEXT, source TEXT, content_type TEXT,"
        " num_pages INT, num_chunks INT, byte_size INT, ingest_run TEXT, embedding_model TEXT, metadata TEXT,"
        " created_at TEXT, updated_at TEXT)"
    )
    parsed = tmp / "parsed"
    parsed.mkdir()
    for doc_id, (title, body, meta) in DOCS.items():
        conn.execute(
            "INSERT INTO documents VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                doc_id,
                f"{doc_id}.md",
                title,
                f"https://example.org/{doc_id}",
                "text/html",
                2,
                4,
                len(body),
                "r",
                "m",
                json.dumps(meta),
                "2025-10-01T00:00:00Z",
                "2025-10-01T00:00:00Z",
            ),
        )
        (parsed / f"{doc_id}.md").write_text(f"# {title}\n\n{body}\n")
    conn.commit()
    conn.close()
    return db, parsed


def rows(out: Path, name: str) -> list[dict]:
    return [json.loads(l) for l in (out / f"{name}.jsonl").read_text().splitlines()]


class ExtractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        tmp = Path(cls.tmp.name)
        cls.db, cls.parsed = make_corpus(tmp)
        cls.out = tmp / "out"
        features, topics = extract.load_config(ROOT / "features.json", ROOT / "topics.json")
        cls.stats = extract.run(cls.db, cls.parsed, cls.out, features, topics)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_record_sets_written(self):
        for name in (
            "documents",
            "sources",
            "entities",
            "mentions",
            "topics",
            "about",
            "related",
            "cites",
        ):
            self.assertTrue((self.out / f"{name}.jsonl").exists(), name)
        self.assertEqual(self.stats["documents"], 3)

    def test_cves_normalised_and_counted(self):
        ids = {
            m["entity_id"]
            for m in rows(self.out, "mentions")
            if m["doc_id"] == "aaaa" and m["kind"] == "cve"
        }
        self.assertEqual(ids, {"cve:CVE-2025-5777", "cve:CVE-2025-6543"})
        self.assertEqual(self.stats["distinct_cves"], 2)
        self.assertEqual(self.stats["cves_in_2_or_more_docs"], 1)

    def test_dictionary_actor_vendor_theme(self):
        kinds = {
            (m["kind"], m["entity_id"]) for m in rows(self.out, "mentions") if m["doc_id"] == "aaaa"
        }
        self.assertIn(("actor", "actor:qilin"), kinds)
        self.assertIn(("vendor", "vendor:citrix"), kinds)
        self.assertIn(("theme", "theme:ransomware"), kinds)
        self.assertIn(("theme", "theme:zero-day"), kinds)

    def test_domain_stoplist(self):
        domains = {m["entity_id"] for m in rows(self.out, "mentions") if m["kind"] == "domain"}
        self.assertIn("domain:support.citrix.com", domains)
        self.assertNotIn("domain:www.bleepingcomputer.com", domains)

    def test_ids_from_text_and_metadata(self):
        ents = {m["entity_id"] for m in rows(self.out, "mentions") if m["doc_id"] == "cccc"}
        for eid in (
            "cwe:CWE-416",
            "attack:T1068",
            "arxiv:2403.04651",
            "arxiv:2401.00001",
            "doi:10.1145/1234567.890",
            "person:ada lovelace",
            "vendor:linux kernel",
        ):
            self.assertIn(eid, ents)
        cites = {c["entity_id"] for c in rows(self.out, "cites")}
        self.assertEqual(cites, {"arxiv:2403.04651", "doi:10.1145/1234567.890"})

    def test_related_by_shared_cve_and_entities(self):
        rel = {(r["from"], r["to"], r["basis"]): r for r in rows(self.out, "related")}
        self.assertIn(("aaaa", "bbbb", "shared_cves"), rel)
        self.assertEqual(rel[("aaaa", "bbbb", "shared_cves")]["shared"], "cve:CVE-2025-5777")
        self.assertIn(("aaaa", "bbbb", "shared_entities"), rel)
        self.assertFalse(any(k[1] == "cccc" or k[0] == "cccc" for k in rel))

    def test_topics_and_weights(self):
        about = {(a["doc_id"], a["topic_id"]): a for a in rows(self.out, "about")}
        self.assertIn(("aaaa", "topic:vulnerabilities-patches"), about)
        self.assertIn(("aaaa", "topic:ransomware"), about)
        self.assertIn(("cccc", "topic:memory-safety-systems"), about)
        for doc in ("aaaa", "bbbb", "cccc"):
            total = sum(a["weight"] for k, a in about.items() if k[0] == doc)
            self.assertAlmostEqual(total, 1.0, places=2)
        sizes = {t["id"]: t["size"] for t in rows(self.out, "topics")}
        self.assertEqual(sizes["topic:ransomware"], 2)

    def test_arxiv_is_the_host_not_a_substring(self):
        def kind(url):
            return extract.source_of({"metadata": {"via": "url"}, "source": url})[2]

        self.assertEqual(kind("https://arxiv.org/abs/2403.04651"), "arxiv")
        self.assertEqual(kind("https://export.arxiv.org/abs/2403.04651"), "arxiv")
        for url in (
            "https://arxiv.org.example.com/abs/2403.04651",
            "https://notarxiv.org/abs/2403.04651",
            "https://example.com/arxiv.org/abs/2403.04651",
        ):
            with self.subTest(url=url):
                self.assertNotEqual(kind(url), "arxiv")

    def test_sources_and_documents(self):
        docs = {d["doc_id"]: d for d in rows(self.out, "documents")}
        self.assertEqual(docs["aaaa"]["source_key"], "source:bleeping")
        self.assertEqual(docs["cccc"]["source_key"], "source:rag-mcp")
        self.assertEqual(docs["aaaa"]["published_at"], "2025-07-01")
        keys = {s["key"] for s in rows(self.out, "sources")}
        self.assertEqual(keys, {"source:bleeping", "source:rag-mcp"})

    def test_deterministic(self):
        first = {
            n: (self.out / f"{n}.jsonl").read_bytes() for n in ("mentions", "related", "about")
        }
        features, topics = extract.load_config(ROOT / "features.json", ROOT / "topics.json")
        out2 = Path(self.tmp.name) / "out2"
        extract.run(self.db, self.parsed, out2, features, topics)
        for n, data in first.items():
            self.assertEqual(data, (out2 / f"{n}.jsonl").read_bytes(), n)

    def test_config_only_extension(self):
        """A new feature is a features.json edit, never a code change."""
        features, topics = extract.load_config(ROOT / "features.json", ROOT / "topics.json")
        features["entities"].append(
            {
                "kind": "product",
                "method": "dictionary",
                "id_prefix": "product",
                "normalize": "lower",
                "terms": {"netscaler": ["netscaler"]},
            }
        )
        features["entities"][-1]["_terms"] = {
            "netscaler": extract.re.compile(r"(?<![a-z0-9])netscaler(?![a-z0-9])")
        }
        features["entities"][-1]["_stop"] = set()
        out3 = Path(self.tmp.name) / "out3"
        extract.run(self.db, self.parsed, out3, features, topics)
        self.assertIn("product:netscaler", {e["id"] for e in rows(out3, "entities")})

    def test_import_targets_cover_every_set(self):
        spec = importlib.util.spec_from_file_location("rg_targets", ROOT / "import_targets.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertEqual(set(mod.ORDER), set(mod.TARGETS))
        for name in mod.ORDER:
            self.assertTrue((self.out / f"{name}.jsonl").exists(), name)
            # every mapped property names a real column of the record set
            first = rows(self.out, name)
            if not first:
                continue
            cols = set(first[0])
            g = mod.TARGETS[name]["graph"]
            for node in g["nodes"]:
                self.assertIn(node["key"], cols, (name, node))
                for src in node.get("properties", {}).values():
                    self.assertIn(src, cols, (name, src))
            for rel in g.get("relationships", []):
                self.assertIn(rel["from"]["source"], cols)
                self.assertIn(rel["to"]["source"], cols)
                for src in rel.get("properties", {}).values():
                    self.assertIn(src, cols, (name, src))


if __name__ == "__main__":
    unittest.main()


class CurrentRevisions(unittest.TestCase):
    def test_only_feed_documents_dedupe_by_article(self):
        current_revisions = extract.current_revisions

        feed = {"via": "feed", "article_id": "src:1"}
        docs = [
            {"doc_id": "a", "created_at": "2026-09-14", "metadata": {**feed, "version": 0}},
            {"doc_id": "b", "created_at": "2026-09-16", "metadata": {**feed, "version": 1}},
            # A non-feed document claiming the same article and a higher version is kept
            # as itself and displaces nothing.
            {
                "doc_id": "c",
                "created_at": "2026-09-17",
                "metadata": {"via": "discord", "article_id": "src:1", "version": 9},
            },
            {"doc_id": "d", "created_at": "2026-09-01", "metadata": {}},
        ]
        kept, skipped = current_revisions(docs)
        self.assertEqual([d["doc_id"] for d in kept], ["b", "c", "d"])
        self.assertEqual(skipped, 1)
