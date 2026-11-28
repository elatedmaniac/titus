"""Measure chunk overlap across the searches ONE research turn actually made."""

import asyncio
import json
import os
import sys

import httpx

QUERIES = [
    "automated agent browser security controls sandboxing isolation",
    "browser security threats prompt injection agent browsing malicious content",
    "agent browser controls least privilege credential isolation network egress allowlist",
    "AI agent browsing prompt injection exfiltration defense controls human oversight",
    "human user in the loop phishing awareness browser security controls that depend on a person",
    "sandbox escape benchmark agent container network isolation findings microVM seccomp",
    "browser credential storage session cookies agent exfiltration DLP sensitive data",
]


async def main() -> int:
    base = os.environ.get("DISCORD_DOCLING_URL", "http://docling-ingest:8090")
    limit = int(os.environ.get("PROBE_LIMIT", "5"))

    seen: dict[tuple, int] = {}
    doc_searches: dict[str, int] = {}
    per_query: list[tuple[str, int, int, int]] = []
    total_chars = 0

    _t = json.loads(os.environ.get("AGENT_TOKENS", "{}") or "{}").get("docling-ingest")
    if not _t:
        print(
            "no identity: AGENT_TOKENS lacks a docling-ingest token (see scripts/test.sh)",
            file=sys.stderr,
        )
        return 2
    hdrs = {"Authorization": f"Bearer {_t}"}
    async with httpx.AsyncClient(base_url=base, timeout=60.0, headers=hdrs) as c:
        for q in QUERIES:
            r = await c.post("/search", json={"query": q, "limit": limit})
            r.raise_for_status()
            hits = r.json().get("hits", [])
            new = repeat = 0
            chars = 0
            docs_here = set()
            for h in hits:
                cit = h.get("citation") or {}
                key = (cit.get("doc_id"), cit.get("chunk_index", h.get("chunk_index")))
                docs_here.add(cit.get("doc_id"))
                chars += len(h.get("text") or "")
                if key in seen:
                    repeat += 1
                else:
                    new += 1
                seen[key] = seen.get(key, 0) + 1
            total_chars += chars
            for d in docs_here:
                doc_searches[d] = doc_searches.get(d, 0) + 1
            per_query.append((q, new, repeat, chars))

    print(f"{'new':>4} {'rpt':>4} {'chars':>7}  query")
    for q, new, repeat, chars in per_query:
        print(f"{new:>4} {repeat:>4} {chars:>7}  {q[:62]}")

    hits_total = sum(n + r for _, n, r, _ in per_query)
    uniq = len(seen)
    dupes = hits_total - uniq
    print()
    print(f"  hits returned      : {hits_total}")
    print(f"  unique chunks      : {uniq}")
    pct = f"{dupes / hits_total:.0%}" if hits_total else "n/a"
    print(f"  repeats            : {dupes}  ({pct} of hits)")
    print(f"  chars of results   : {total_chars:,}")
    print("  documents by how many SEARCHES they appeared in:")
    for d, n in sorted(doc_searches.items(), key=lambda kv: -kv[1])[:6]:
        print(f"    {n} of {len(QUERIES)} searches  {d}")
    worst = sorted(seen.items(), key=lambda kv: -kv[1])[:5]
    print("  most-repeated chunks:")
    for (doc, chunk), n in worst:
        if n > 1:
            print(f"    x{n}  {doc} chunk={chunk}")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
