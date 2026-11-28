"""Retrieval quality: recall against golden labels, stratified by document length."""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path

import httpx

from app.config import settings
from app.embedder import Embedder

GOLDEN = Path(__file__).with_name("golden.json")


def norm(t):
    return " ".join((t or "").split()).lower()


class Bench:
    def __init__(self) -> None:
        self.emb = Embedder()
        # The project CA, as app/store.py verifies -- not verify=False, which an
        # earlier version of this file carried and title_bench.py called out.
        self.c = httpx.Client(
            base_url=settings.qdrant_url,
            verify=str(settings.qdrant_ca_cert),
            headers={"api-key": settings.qdrant_api_key},
            timeout=180,
        )
        self.coll = settings.collection

    def passage_rank(self, query, gold_docs, quotes):
        """Rank of the ANSWERING CHUNK within its own document."""
        v = self.emb.embed_query(query)
        scored = []
        for d in gold_docs:
            r = self.c.post(
                f"/collections/{self.coll}/points/query",
                json={
                    "query": v,
                    "limit": 4096,
                    "with_payload": ["text"],
                    "filter": {"must": [{"key": "doc_id", "match": {"value": d}}]},
                },
            )
            r.raise_for_status()
            for p in r.json()["result"]["points"]:
                scored.append((p["score"], norm((p.get("payload") or {}).get("text"))))
        scored.sort(key=lambda kv: -kv[0])
        nq = [norm(q) for q in quotes]
        for i, (_, text) in enumerate(scored, 1):
            if any(q in text for q in nq):
                return i, len(scored)
        return None, len(scored)

    def chunks(self, query, limit, want_text=False):
        """Top-N CHUNKS, highest first, exactly as Qdrant returned them."""
        v = self.emb.embed_query(query)
        fields = ["doc_id", "text"] if want_text else ["doc_id"]
        r = self.c.post(
            f"/collections/{self.coll}/points/query",
            json={"query": v, "limit": limit, "with_payload": fields},
        )
        r.raise_for_status()
        return r.json()["result"]["points"]

    def ranked(self, query, limit, pts=None):
        """Best score per DOCUMENT, highest first. Retrieval is chunk-level;
        recall is a question about documents, so chunks are collapsed by doc_id."""
        best = {}
        for p in self.chunks(query, limit) if pts is None else pts:
            d = (p.get("payload") or {}).get("doc_id")
            if d and p["score"] > best.get(d, -1):
                best[d] = p["score"]
        return sorted(best.items(), key=lambda kv: -kv[1])

    def live_docs(self) -> set[str]:
        """Which labelled documents still exist?"""
        live, off = set(), 0
        while True:
            r = self.c.post(
                f"/collections/{self.coll}/points/scroll",
                json={"limit": 4000, "offset": off, "with_payload": ["doc_id"]},
            )
            r.raise_for_status()
            res = r.json()["result"]
            for p in res["points"]:
                d = (p.get("payload") or {}).get("doc_id")
                if d:
                    live.add(d)
            off = res.get("next_page_offset")
            if not off:
                break
        return live

    def run(self, questions, off_topic, deep, dump_n) -> dict:
        live = self.live_docs()
        # A reranker cannot be measured in this container until its model is baked into the
        # image, and baking a model to find out whether it helps is the wrong order.
        out = {
            "live_docs": len(live),
            "stale": [],
            "rows": [],
            "off_topic": [],
            "dump": {"n": dump_n, "questions": [], "off_topic": []} if dump_n else None,
        }

        def cands(q):
            return [
                {
                    "doc_id": (p.get("payload") or {}).get("doc_id"),
                    "score": p["score"],
                    "text": (p.get("payload") or {}).get("text", ""),
                }
                for p in self.chunks(q, dump_n, want_text=True)
            ]

        for item in questions:
            missing = [d for d in item["docs"] if d not in live]
            if missing:
                out["stale"].append({"q": item["q"], "missing": missing})
                continue
            rk = self.ranked(item["q"], deep)
            if dump_n:
                out["dump"]["questions"].append(
                    {
                        "q": item["q"],
                        "docs": item["docs"],
                        "bucket": item["bucket"],
                        "candidates": cands(item["q"]),
                    }
                )
            order = [d for d, _ in rk]
            score = dict(rk)
            hit_rank = min((order.index(d) + 1 for d in item["docs"] if d in order), default=None)
            out["rows"].append(
                {
                    "q": item["q"],
                    "bucket": item["bucket"],
                    "docs": item["docs"],
                    "rank": hit_rank,
                    "score": max((score.get(d, 0.0) for d in item["docs"]), default=0.0),
                    "top_score": rk[0][1] if rk else 0.0,
                    "top_is_gold": bool(rk) and rk[0][0] in item["docs"],
                }
            )

        # Passage-level scoring, over the labelled subset only.
        for item in questions:
            if not item.get("passage"):
                continue
            live_gold = [d for d in item["docs"] if d in live]
            if not live_gold:
                continue
            rank, total = self.passage_rank(item["q"], live_gold, item["passage"]["quotes"])
            out.setdefault("passages", []).append({"q": item["q"], "rank": rank, "chunks": total})

        for item in off_topic:
            # Kind stratifies the noise ceiling: everyday queries share almost
            # no vocabulary with this corpus and set an unrealistically low one.
            q, kind = item["q"], item.get("kind", "everyday")
            rk = self.ranked(q, deep)
            out["off_topic"].append({"q": q, "kind": kind, "top_score": rk[0][1] if rk else 0.0})
            # Off-topic candidates are dumped too, and they are the POINT: a reranker is bought
            # for separation, so the score it gives noise matters as much as the score it gives
            # gold.
            if dump_n:
                out["dump"]["off_topic"].append({"q": q, "kind": kind, "candidates": cands(q)})
        return out


def report(d: dict, k: int) -> None:
    rows = d["rows"]
    print(f"corpus: {d['live_docs']} documents;  {len(rows)} labelled questions scored")
    if d["stale"]:
        # Loud, because a stale label is a labelling problem and would otherwise
        # read as a retrieval regression.
        print(
            f"\n  {len(d['stale'])} STALE LABEL(S) — the document no longer exists "
            f"(content changed, so doc_id changed):"
        )
        for s in d["stale"]:
            print(f"    {s['q'][:56]:<58} {', '.join(s['missing'])}")

    print(
        f"\n{'bucket':<9} {'n':>3} {'R@1':>7} {'R@3':>7} {'R@5':>7} {f'R@{k}':>7} "
        f"{'MRR':>7} {'median gold score':>19}"
    )
    print("-" * 74)
    for b in ["long", "medium", "short", "ALL"]:
        sel = rows if b == "ALL" else [r for r in rows if r["bucket"] == b]
        if not sel:
            continue

        def rec(kk, sel=sel):
            return sum(1 for r in sel if r["rank"] and r["rank"] <= kk) / len(sel)

        mrr = sum(1 / r["rank"] for r in sel if r["rank"]) / len(sel)
        med = statistics.median([r["score"] for r in sel]) if sel else 0
        mark = "" if b != "ALL" else "  <-- averages across the length bias above"
        print(
            f"{b:<9} {len(sel):>3} {rec(1):>7.2f} {rec(3):>7.2f} {rec(5):>7.2f} "
            f"{rec(k):>7.2f} {mrr:>7.3f} {med:>19.4f}{mark}"
        )

    if d.get("passages"):
        ps = d["passages"]
        stale = [p for p in ps if p["rank"] is None]
        live_ps = [p for p in ps if p["rank"] is not None]
        print(
            f"\nPASSAGE LEVEL — {len(ps)} labelled questions "
            f"(rank of the answering chunk INSIDE its own document)"
        )
        if stale:
            print(f"  {len(stale)} STALE quote(s) — text changed, re-anchor:")
            for p in stale:
                print(f"    {p['q'][:64]}")
        if live_ps:
            line = "  "
            for kk in (1, 3, 5):
                hit = sum(1 for p in live_ps if p["rank"] <= kk) / len(live_ps)
                line += f"P@{kk} {hit:>5.2f}   "
            mrr = sum(1 / p["rank"] for p in live_ps) / len(live_ps)
            med = sorted(p["chunks"] for p in live_ps)[len(live_ps) // 2]
            print(line + f"MRR {mrr:>5.3f}   median doc {med} chunks")
            print("  worst:")
            for p in sorted(live_ps, key=lambda p: -p["rank"])[:3]:
                print(f"    rank {p['rank']:>4} / {p['chunks']:<5} {p['q'][:56]}")

    kinds = sorted({o.get("kind", "everyday") for o in d["off_topic"]})
    by_kind = {kk: [o for o in d["off_topic"] if o.get("kind", "everyday") == kk] for kk in kinds}

    hdr = "  ".join(f"{kk[:9]:>9} n={len(v):<3}" for kk, v in by_kind.items())
    print(f"\n{'threshold':>10} {'recall kept':>12}   {hdr}   verdict")
    print("-" * (26 + 16 * len(kinds) + 10))
    for t in (0.50, 0.55, 0.58, 0.60, 0.62, 0.65, 0.70):
        kept = sum(1 for r in rows if r["rank"] and r["score"] >= t) / len(rows)
        cells, noise = [], 0
        for v in by_kind.values():
            n = sum(1 for o in v if o["top_score"] >= t)
            noise += n
            cells.append(f"{n:>9}/{len(v):<5}")
        lost = [r for r in rows if r["rank"] and r["score"] < t]
        verdict = (
            "clean"
            if noise == 0 and not lost
            else f"loses {len(lost)}"
            if noise == 0
            else f"{noise} off-topic through"
        )
        print(f"{t:>10.2f} {kept:>11.0%}   {'  '.join(cells)}   {verdict}")

    floor = min((r["score"] for r in rows if r["rank"]), default=0)
    print()
    # Reported PER KIND, never averaged.
    for kk, v in by_kind.items():
        c = max((o["top_score"] for o in v), default=0)
        worst = max(v, key=lambda o: o["top_score"], default=None)
        print(
            f"  {kk:<10} ceiling {c:.4f}  window {floor - c:+.4f}   <- {worst['q'][:44] if worst else ''}"
        )
    ceiling = max((o["top_score"] for o in d["off_topic"]), default=0)
    print(
        f"  {'ALL':<10} ceiling {ceiling:.4f}  window {floor - ceiling:+.4f}   on-topic floor {floor:.4f}"
    )
    print(
        "\n  A NEGATIVE window means no threshold both keeps every genuine match\n"
        "  and rejects every off-topic query. Fix retrieval or ingestion; do not\n"
        "  keep adjusting the number."
    )


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--k", type=int, default=10, help="recall@k to headline (default 10)")
    ap.add_argument(
        "--deep",
        type=int,
        default=400,
        help="chunks retrieved per query before collapsing to documents",
    )
    ap.add_argument("--json", type=argparse.FileType("w"))
    ap.add_argument(
        "--dump-topn",
        metavar="FILE",
        help="also write the top-N chunks per query (gold AND off-topic) with their "
        "text, for scoring candidate rerankers on the host without baking a model "
        "into the image",
    )
    ap.add_argument(
        "--dump-n", type=int, default=50, help="chunks per query in --dump-topn (default 50)"
    )
    a = ap.parse_args()

    golden = json.loads(GOLDEN.read_text())
    d = Bench().run(
        golden["questions"], golden["off_topic"], a.deep, a.dump_n if a.dump_topn else 0
    )
    if a.dump_topn and d.get("dump"):
        Path(a.dump_topn).write_text(json.dumps(d.pop("dump")))
        print(f"wrote {a.dump_topn}")
    report(d, a.k)
    if a.json:
        json.dump(d, a.json, indent=2)
        a.json.write("\n")
        print(f"\nwrote {a.json.name} (inside the container; docker cp it out)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
