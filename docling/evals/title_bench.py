"""Does adding the document title to a chunk's embedding help — and what does it cost?"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import httpx
import numpy as np

from app.config import settings
from app.embedder import Embedder

GOLDEN = Path(__file__).with_name("golden.json")


def unit(a):
    a = np.asarray(a, dtype=np.float32)
    n = np.linalg.norm(a, axis=-1, keepdims=True)
    return a / np.maximum(n, 1e-12)


def titled(t, body):
    t = (t or "").strip()[:200]
    if not t or body.lstrip().lower().startswith(t.lower()):
        return body
    return f"{t}\n\n{body}"


def cohesion(vecs):
    if len(vecs) < 2:
        return None
    s = vecs @ vecs.T
    n = len(vecs)
    return float((s.sum() - np.trace(s)) / (n * (n - 1)))


def measure(questions, off_topic, alphas, max_docs, collection) -> dict:
    emb = Embedder()
    c = httpx.Client(
        base_url=settings.qdrant_url,
        verify=str(settings.qdrant_ca_cert),
        headers={"api-key": settings.qdrant_api_key},
        timeout=600,
    )
    coll = collection or settings.collection

    # ---- pull the whole corpus once: vectors AND the text needed to re-embed --
    docs, off = {}, 0
    while True:
        r = c.post(
            f"/collections/{coll}/points/scroll",
            json={
                "limit": 1000,
                "offset": off,
                "with_vector": True,
                "with_payload": ["doc_id", "title", "text", "headings"],
            },
        )
        r.raise_for_status()
        res = r.json()["result"]
        for p in res["points"]:
            pl = p.get("payload") or {}
            d = pl.get("doc_id")
            if not d:
                continue
            docs.setdefault(d, {"title": pl.get("title") or "", "vec": [], "txt": []})
            docs[d]["vec"].append(p["vector"])
            heads = " / ".join(pl.get("headings") or [])
            body = pl.get("text") or ""
            docs[d]["txt"].append(f"{heads}\n{body}" if heads else body)
        off = res.get("next_page_offset")
        if not off:
            break

    if max_docs:
        # Smoke mode.
        keep = sorted(docs, key=lambda d: len(docs[d]["vec"]))[:max_docs]
        docs = {d: docs[d] for d in keep}
    for d in docs:
        docs[d]["vec"] = unit(np.array(docs[d]["vec"], dtype=np.float32))

    # ---- arm vectors ----------------------------------------------------------
    arms = {"base": {d: docs[d]["vec"] for d in docs}}
    arms["prefix"] = {
        d: unit(
            np.array(
                emb.embed_passages([titled(docs[d]["title"], x) for x in docs[d]["txt"]]),
                dtype=np.float32,
            )
        )
        for d in docs
    }
    tvec = {
        d: unit(np.array(emb.embed_passages([docs[d]["title"] or " "])[0], dtype=np.float32))
        for d in docs
    }
    for a in alphas:
        arms[f"sum{a}"] = {d: unit(a * tvec[d][None, :] + (1 - a) * docs[d]["vec"]) for d in docs}

    coh = {
        name: float(
            np.mean([v for v in (cohesion(A[d]) for d in A if len(A[d]) > 1) if v is not None])
        )
        for name, A in arms.items()
    }

    # ---- per-question scoring -------------------------------------------------
    order = list(docs.keys())
    out = {"arms": list(arms), "cohesion": coh, "rows": [], "off_topic": [], "docs": len(docs)}

    for item in questions:
        q = unit(np.array(emb.embed_query(item["q"]), dtype=np.float32))
        row = {"q": item["q"], "bucket": item["bucket"], "docs": item["docs"], "arm": {}}
        gold = [g for g in item["docs"] if g in docs]
        for name, A in arms.items():
            best = {d: float((A[d] @ q).max()) for d in order}
            rank = sorted(best, key=lambda d: -best[d])
            hit = min((rank.index(g) + 1 for g in gold), default=None)
            e = {"rank": hit, "score": max((best[g] for g in gold), default=0.0)}
            if gold:
                g0 = gold[0]
                s = np.sort(A[g0] @ q)[::-1]
                e["margin_mean"] = float(s[0] - s.mean())
                e["margin_2nd"] = float(s[0] - s[1]) if len(s) > 1 else None
                e["top_chunk"] = int(np.argmax(A[g0] @ q))
            row["arm"][name] = e
        out["rows"].append(row)

    for item in off_topic:
        qt, kind = item["q"], item.get("kind", "everyday")
        q = unit(np.array(emb.embed_query(qt), dtype=np.float32))
        rec = {"q": qt, "kind": kind, "arm": {}}
        for name, A in arms.items():
            rec["arm"][name] = float(max(float((A[d] @ q).max()) for d in order))
        out["off_topic"].append(rec)
    return out


def report(d: dict) -> None:
    rows, arms = d["rows"], d["arms"]

    def rec(arm, k):
        return sum(1 for r in rows if r["arm"][arm]["rank"] and r["arm"][arm]["rank"] <= k) / len(
            rows
        )

    def mrr(arm):
        return sum(1 / r["arm"][arm]["rank"] for r in rows if r["arm"][arm]["rank"]) / len(rows)

    def avg(arm, key):
        v = [r["arm"][arm][key] for r in rows if r["arm"][arm].get(key) is not None]
        return sum(v) / len(v) if v else float("nan")

    base_top = {r["q"]: r["arm"]["base"].get("top_chunk") for r in rows}

    print(
        f"\n{len(rows)} questions · {len(d['off_topic'])} off-topic · {d['docs']} documents · arms: {', '.join(arms)}"
    )
    print("\nDOCUMENT LEVEL — the task the title is expected to HELP")
    print(f"{'arm':<10} {'R@1':>6} {'R@3':>6} {'R@5':>6} {'MRR':>7}   {'floor':>7}")
    print("-" * 50)
    for arm in arms:
        floor = min((r["arm"][arm]["score"] for r in rows if r["arm"][arm]["rank"]), default=0)
        print(
            f"{arm:<10} {rec(arm, 1):>6.2f} {rec(arm, 3):>6.2f} {rec(arm, 5):>6.2f} {mrr(arm):>7.3f}   {floor:>7.4f}"
        )

    print("\nWITHIN DOCUMENT — the task Zhou et al. say it HURTS")
    print("  (mechanism + consequence; passage accuracy is retrieval_bench's job)")
    print(f"{'arm':<10} {'cohesion':>9} {'margin_mean':>12} {'margin_2nd':>11} {'churn':>7}")
    print("-" * 54)
    for arm in arms:
        # Only rows that HAVE a gold chunk can churn. Dividing by all rows would
        # silently deflate the number whenever a question's gold is missing.
        scored = [r for r in rows if base_top.get(r["q"]) is not None]
        churn = (
            (
                sum(1 for r in scored if r["arm"][arm].get("top_chunk") != base_top[r["q"]])
                / len(scored)
            )
            if arm != "base" and scored
            else 0.0
        )
        print(
            f"{arm:<10} {d['cohesion'][arm]:>9.4f} {avg(arm, 'margin_mean'):>12.4f} "
            f"{avg(arm, 'margin_2nd'):>11.4f} {churn:>6.0%}"
        )

    print("\nNOISE CEILING — by kind, never pooled")
    kinds = sorted({o["kind"] for o in d["off_topic"]})
    print(f"{'arm':<10} " + "  ".join(f"{k:>10}" for k in kinds) + f"   {'window(tech)':>13}")
    print("-" * (12 + 12 * len(kinds) + 15))
    for arm in arms:
        floor = min((r["arm"][arm]["score"] for r in rows if r["arm"][arm]["rank"]), default=0)
        cells, tech = [], 0.0
        for k in kinds:
            ceil = max(o["arm"][arm] for o in d["off_topic"] if o["kind"] == k)
            cells.append(f"{ceil:>10.4f}")
            if k == "technical":
                tech = ceil
        print(f"{arm:<10} " + "  ".join(cells) + f"   {floor - tech:>+13.4f}")

    print("\nShip an arm only if document-level recall improves WITHOUT raising")
    print("cohesion or reducing margin. A trade between them is a different")
    print("decision and this harness exists to make it visible.")


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "--alpha", default="0.2,0.3,0.4", help="blend weights for the sum arm (default 0.2,0.3,0.4)"
    )
    ap.add_argument(
        "--collection",
        help="Qdrant collection to read; defaults to this container's own. On docling-test "
        "(the container with the GPU reservation) that is the TEST collection, so a CUDA "
        "run names the production one explicitly",
    )
    ap.add_argument(
        "--docs",
        type=int,
        default=0,
        help="smoke mode: cap the corpus to the N smallest documents. The numbers are meaningless; it proves the pipeline runs",
    )
    ap.add_argument("--json", type=argparse.FileType("w"))
    a = ap.parse_args()

    golden = json.loads(GOLDEN.read_text())
    if a.docs:
        print(f"SMOKE MODE: {a.docs} smallest documents. Numbers are meaningless.")
    d = measure(
        golden["questions"],
        golden["off_topic"],
        [float(x) for x in a.alpha.split(",")],
        a.docs,
        a.collection,
    )
    report(d)
    if a.json:
        json.dump(d, a.json, indent=2)
        a.json.write("\n")
        print(f"\nwrote {a.json.name} (inside the container; docker cp it out)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
