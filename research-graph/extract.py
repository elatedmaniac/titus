#!/usr/bin/env python3
"""Deterministic feature extraction over the shared research corpus (phase 1 of
docs/content-graph-plan.md). No model calls; stdlib only; runs inside the
docling-ingest image or on the host against copies.

Reads the docling registry (`documents` table) and each parsed markdown artifact,
runs every extractor configured in features.json and every rule topic in
topics.json, and writes JSONL record sets shaped for control-plane import plans
(see import_targets.py):

  documents.jsonl  sources.jsonl  entities.jsonl  mentions.jsonl
  topics.jsonl     about.jsonl    related.jsonl   cites.jsonl

usage: extract.py [--registry PATH] [--parsed DIR] [--out DIR] [--features F] [--topics T] [--stats]
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from collections import Counter
from itertools import combinations
from pathlib import Path
from urllib.parse import urlparse

HERE = Path(__file__).resolve().parent
DEFAULT_REGISTRY = Path("/data/docling/registry.db")
DEFAULT_PARSED = Path("/data/docling/parsed")

_FLAGS = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL}
_WORD = re.compile(r"[a-z0-9][a-z0-9+./-]*")


def _flags(spec: str | None) -> int:
    value = 0
    for ch in spec or "":
        value |= _FLAGS[ch]
    return value


def _norm(value: str, how: str | None) -> str:
    value = value.strip()
    if how == "upper":
        return value.upper()
    if how == "lower":
        return value.lower()
    return value


def load_config(features_path: Path, topics_path: Path) -> tuple[dict, dict]:
    features = json.loads(features_path.read_text())
    topics = json.loads(topics_path.read_text())
    for spec in features["entities"]:
        if "pattern" in spec:
            spec["_re"] = re.compile(spec["pattern"], _flags(spec.get("flags")))
        if "terms" in spec:
            # One alternation per canonical term, longest alias first, word-bounded.
            spec["_terms"] = {
                canonical: re.compile(
                    r"(?<![a-z0-9])(?:"
                    + "|".join(
                        re.escape(a.strip().lower()) for a in sorted(aliases, key=len, reverse=True)
                    )
                    + r")(?![a-z0-9])"
                )
                for canonical, aliases in spec["terms"].items()
            }
        spec["_stop"] = set(spec.get("stoplist", []))
    stop = {h.lower() for h in topics.get("heading_stoplist", [])}
    for topic in topics["topics"]:
        topic["_re"] = re.compile(
            r"(?<![a-z0-9])(?:"
            + "|".join(
                re.escape(k.lower()) for k in sorted(topic["keywords"], key=len, reverse=True)
            )
            + r")(?![a-z0-9])"
        )
    topics["_stop"] = stop
    return features, topics


# ---------------------------------------------------------------- corpus access


def read_registry(path: Path) -> list[dict]:
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT doc_id, filename, title, source, content_type, num_pages, num_chunks, metadata, created_at"
        " FROM documents ORDER BY doc_id"
    ).fetchall()
    out = []
    for r in rows:
        try:
            meta = json.loads(r["metadata"] or "{}")
        except ValueError:
            meta = {}
        row = dict(r)
        row.pop("metadata", None)
        out.append({**row, "metadata": meta})
    conn.close()
    return out


def source_of(doc: dict) -> tuple[str, str, str]:
    """(key, name, kind) for the Source node: the feed when there is one, else the route in."""
    meta = doc["metadata"]
    via = str(meta.get("via") or "unknown").lower()
    if meta.get("source"):
        key = str(meta["source"]).lower()
        return f"source:{key}", str(meta.get("source_name") or meta["source"]), "feed"
    url = doc.get("source") or ""
    host = urlparse(url).hostname if url.startswith("http") else None
    # The host itself or a subdomain of it: a substring test would also credit arXiv with
    # a document from arxiv.org.example.com.
    if host and (host == "arxiv.org" or host.endswith(".arxiv.org")):
        return "source:arxiv", "arXiv", "arxiv"
    if via in ("discord", "rag-mcp"):
        return f"source:{via}", via, via
    return f"source:{host or via}", host or via, "upload"


def headings(markdown: str, stop: set[str]) -> list[str]:
    out = []
    for line in markdown.splitlines():
        if line.startswith("#"):
            text = line.lstrip("#").strip()
            if text and text.lower() not in stop:
                out.append(text)
    return out


# ------------------------------------------------------------------ extraction


def extract_entities(doc: dict, text: str, features: dict) -> dict[str, dict]:
    """entity_id -> {kind, label, count, offsets, cites}."""
    found: dict[str, dict] = {}
    lower = text.lower()

    def hit(spec, label, offset):
        eid = f"{spec['id_prefix']}:{label}"
        entry = found.setdefault(
            eid,
            {
                "kind": spec["kind"],
                "label": label,
                "count": 0,
                "offsets": [],
                "cites": bool(spec.get("cites")),
            },
        )
        entry["count"] += 1
        if len(entry["offsets"]) < features["mentions"]["max_offsets"]:
            entry["offsets"].append(offset)

    for spec in features["entities"]:
        method = spec["method"]
        if method == "regex":
            for m in spec["_re"].finditer(text):
                hit(spec, _norm(m.group(1), spec.get("normalize")), m.start())
        elif method == "url-domain":
            for m in spec["_re"].finditer(text):
                host = _norm(m.group(1), "lower")
                if host in spec["_stop"] or any(host.endswith("." + s) for s in spec["_stop"]):
                    continue
                hit(spec, host, m.start())
        elif method == "dictionary":
            for canonical, rx in spec["_terms"].items():
                for m in rx.finditer(lower):
                    hit(spec, _norm(canonical, spec.get("normalize")), m.start())
        elif method == "metadata":
            value = doc["metadata"].get(spec["field"])
            values = value if isinstance(value, list) else [value] if value else []
            for v in values:
                hit(spec, _norm(str(v), spec.get("normalize")), -1)
    minimum = features["mentions"]["min_count"]
    return {
        eid: e
        for eid, e in found.items()
        if e["count"] >= minimum or e["kind"] in ("cve", "cwe", "technique", "paper", "person")
    }


def score_topics(doc: dict, text: str, heads: list[str], topics: dict) -> dict[str, int]:
    title = (doc.get("title") or doc["metadata"].get("title") or doc["filename"] or "").lower()
    head_text = " \n ".join(heads).lower()
    body = text.lower()
    hits: dict[str, int] = {}
    for topic in topics["topics"]:
        rx = topic["_re"]
        n = (
            topics["title_weight"] * len(rx.findall(title))
            + topics["heading_weight"] * len(rx.findall(head_text))
            + len(rx.findall(body))
        )
        if n >= topics["min_hits"]:
            hits[topic["id"]] = n
    return hits


def page_of(offset: int, length: int, pages: int | None) -> int | None:
    if offset < 0 or not pages or length <= 0:
        return None
    return min(pages, 1 + offset * pages // length)


def current_revisions(docs: list[dict]) -> tuple[list[dict], int]:
    """Drop older copies of an article: the feed poller re-ingests edited posts, and
    only the highest version (then newest) per `article_id` is the document."""
    newest: dict[str, dict] = {}
    for doc in docs:
        # Only the feed poller writes article_id/version; a document added any other
        # way never displaces one, whatever its metadata claims.
        article = (
            doc["metadata"].get("article_id") if doc["metadata"].get("via") == "feed" else None
        )
        if not article:
            continue
        rank = (int(doc["metadata"].get("version") or 0), doc.get("created_at") or "")
        if article not in newest or rank > newest[article]["_rank"]:
            newest[article] = {**doc, "_rank": rank}
    keep = {d["doc_id"] for d in newest.values()}
    feed_docs = {
        d["doc_id"]
        for d in docs
        if d["metadata"].get("via") == "feed" and d["metadata"].get("article_id")
    }
    kept = [d for d in docs if d["doc_id"] not in feed_docs or d["doc_id"] in keep]
    return kept, len(docs) - len(kept)


def run(registry: Path, parsed: Path, out: Path, features: dict, topics: dict) -> dict:
    docs, superseded_skipped = current_revisions(read_registry(registry))
    documents, sources, entities, mentions, about, cites = [], {}, {}, [], [], []
    doc_entities: dict[str, set[str]] = {}
    doc_cves: dict[str, set[str]] = {}
    topic_size: Counter = Counter()
    entity_docs: Counter = Counter()
    missing_parsed = 0

    for doc in docs:
        path = parsed / f"{doc['doc_id']}.md"
        text = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
        if not text:
            missing_parsed += 1
        meta = doc["metadata"]
        skey, sname, skind = source_of(doc)
        sources[skey] = {"key": skey, "name": sname, "kind": skind}
        documents.append(
            {
                "doc_id": doc["doc_id"],
                "title": (doc.get("title") or meta.get("title") or doc["filename"] or "")[:300],
                "url": (
                    meta.get("fetch_final_url") or meta.get("source_url") or doc.get("source") or ""
                )[:500],
                "source_key": skey,
                "source_name": sname,
                "content_type": doc.get("content_type") or "",
                "published_at": str(meta.get("published_at") or meta.get("year") or ""),
                "ingested_at": doc["created_at"],
                "pages": doc.get("num_pages") or 0,
                "chunks": doc.get("num_chunks") or 0,
                "via": str(meta.get("via") or ""),
                "version": int(meta.get("version") or 0),
                "bytes": len(text),
            }
        )
        found = extract_entities(doc, text, features)
        doc_entities[doc["doc_id"]] = set()
        doc_cves[doc["doc_id"]] = set()
        for eid, e in sorted(found.items()):
            entities.setdefault(eid, {"id": eid, "kind": e["kind"], "label": e["label"]})
            entity_docs[eid] += 1
            pages = sorted(
                {
                    p
                    for p in (page_of(o, len(text), doc.get("num_pages")) for o in e["offsets"])
                    if p
                }
            )
            mentions.append(
                {
                    "doc_id": doc["doc_id"],
                    "entity_id": eid,
                    "kind": e["kind"],
                    "count": e["count"],
                    "first_offset": e["offsets"][0] if e["offsets"] else -1,
                    "pages": ",".join(str(p) for p in pages),
                }
            )
            if e["cites"]:
                cites.append({"doc_id": doc["doc_id"], "entity_id": eid, "ref": e["label"]})
            if e["kind"] == "cve":
                doc_cves[doc["doc_id"]].add(eid)
            if e["kind"] in features["related"]["entity_kinds_for_overlap"]:
                doc_entities[doc["doc_id"]].add(eid)
        heads = headings(text, topics["_stop"])
        scored = score_topics(doc, text, heads, topics)
        total = sum(scored.values())
        for tid, n in sorted(scored.items()):
            topic_size[tid] += 1
            about.append(
                {
                    "doc_id": doc["doc_id"],
                    "topic_id": tid,
                    "weight": round(n / total, 4),
                    "hits": n,
                    "method": "rule",
                }
            )

    topic_rows = [
        {"id": t["id"], "label": t["label"], "method": "rule", "size": topic_size[t["id"]]}
        for t in topics["topics"]
    ]

    # RELATED_TO: shared CVEs, and shared entities excluding the ubiquitous ones.
    cfg = features["related"]
    common = {eid for eid, n in entity_docs.items() if n > cfg["common_entity_max_docs"]}
    related = []
    ids = sorted(doc_cves)
    for a, b in combinations(ids, 2):
        shared_c = sorted(doc_cves[a] & doc_cves[b])
        if len(shared_c) >= cfg["shared_cves_min"]:
            related.append(
                {
                    "from": a,
                    "to": b,
                    "basis": "shared_cves",
                    "score": len(shared_c),
                    "shared": ",".join(shared_c),
                }
            )
        shared_e = sorted((doc_entities[a] & doc_entities[b]) - common - doc_cves[a])
        if len(shared_e) >= cfg["shared_entities_min"]:
            related.append(
                {
                    "from": a,
                    "to": b,
                    "basis": "shared_entities",
                    "score": len(shared_e),
                    "shared": ",".join(shared_e),
                }
            )

    out.mkdir(parents=True, exist_ok=True)
    sets = {
        "documents": documents,
        "sources": sorted(sources.values(), key=lambda s: s["key"]),
        "entities": sorted(entities.values(), key=lambda e: e["id"]),
        "mentions": mentions,
        "topics": topic_rows,
        "about": about,
        "related": related,
        "cites": cites,
    }
    for name, rows in sets.items():
        with (out / f"{name}.jsonl").open("w", encoding="utf-8") as fh:
            for row in rows:
                fh.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")

    cve_docs = [d for d, c in doc_cves.items() if c]
    cve_counts = Counter(eid for c in doc_cves.values() for eid in c)
    top = Counter()
    for m in mentions:
        if m["kind"] in ("vendor", "theme", "actor"):
            top[m["entity_id"]] += 1
    docs_with_topic = {a["doc_id"] for a in about}
    multi = Counter(a["doc_id"] for a in about)
    featureless = [d for d, s in doc_entities.items() if not s and not doc_cves[d]]
    stats = {
        "documents": len(docs),
        "missing_parsed": missing_parsed,
        "superseded_skipped": superseded_skipped,
        "sources": len(sources),
        "docs_with_cve": len(cve_docs),
        "distinct_cves": len(cve_counts),
        "cves_in_2_or_more_docs": sum(1 for n in cve_counts.values() if n >= 2),
        "cves_in_3_or_more_docs": sum(1 for n in cve_counts.values() if n >= 3),
        "pairs_shared_cves": sum(1 for r in related if r["basis"] == "shared_cves"),
        "pairs_shared_cves_2_or_more": sum(
            1 for r in related if r["basis"] == "shared_cves" and r["score"] >= 2
        ),
        "pairs_shared_entities": sum(1 for r in related if r["basis"] == "shared_entities"),
        "top_entities": top.most_common(16),
        "top_cves": cve_counts.most_common(6),
        "topics": {t["label"]: t["size"] for t in topic_rows},
        "docs_with_topic": len(docs_with_topic),
        "docs_without_topic": len(docs) - len(docs_with_topic),
        "docs_with_multiple_topics": sum(1 for n in multi.values() if n > 1),
        "docs_without_any_feature": len(featureless),
        "entities": len(entities),
        "mentions": len(mentions),
        "cites": len(cites),
    }
    (out / "stats.json").write_text(json.dumps(stats, indent=2, sort_keys=True))
    return stats


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY)
    ap.add_argument("--parsed", type=Path, default=DEFAULT_PARSED)
    ap.add_argument("--out", type=Path, default=HERE / "out")
    ap.add_argument("--features", type=Path, default=HERE / "features.json")
    ap.add_argument("--topics", type=Path, default=HERE / "topics.json")
    ap.add_argument("--stats", action="store_true", help="print the summary after extracting")
    a = ap.parse_args()
    features, topics = load_config(a.features, a.topics)
    stats = run(a.registry, a.parsed, a.out, features, topics)
    if a.stats:
        print(json.dumps(stats, indent=2, sort_keys=True))
    else:
        print(
            f"{stats['documents']} documents, {stats['entities']} entities, {stats['mentions']} mentions -> {a.out}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
