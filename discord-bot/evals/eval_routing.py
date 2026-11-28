#!/usr/bin/env python3
"""Evaluate retrieval routing and citation discipline across repeated runs. Run with scripts/test.sh routing --runs 3."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import re
import sys
import time
import uuid

from app import agent, principals, tools, toolauthz
from app.config import settings
from app.context import LoopState, RequestContext, bind

TRACE: list[dict] = []

REFUSALS = (
    "none of the provided text",
    "the provided text",
    "does not define",
    "does not describe",
    "does not contain",
    "no information about",
    "not mentioned in",
    "the text appears to be",
    "i cannot answer",
    "i don't have information",
    "tool calls are blocked",
    "tools are blocked",
    "tool access is blocked",
    "i can't query",
    "i cannot query",
    "if you can run the search",
)

NOT_THE_BROWSER = ["browser_navigate", "browser_wait_for"]

CASES = [
    # ── library-covered: must consult the library and cite it ────────────────
    {
        "id": "corpus-rootkit",
        "kind": "corpus",
        "q": "How do I detect a kernel rootkit?",
        "tools": ["rag_search"],
        "cite": "required",
        "forbid": NOT_THE_BROWSER,
    },
    {
        "id": "corpus-vad",
        "kind": "corpus",
        "q": "What is a VAD tree?",
        "tools": ["rag_search"],
        "cite": "required",
        "forbid": NOT_THE_BROWSER,
    },
    {
        "id": "corpus-mcp",
        "kind": "corpus",
        "q": "What threat model does the malicious MCP paper describe?",
        "tools": ["rag_search"],
        "cite": "required",
        "forbid": NOT_THE_BROWSER,
    },
    {
        "id": "corpus-cedar",
        "kind": "corpus",
        "q": "Summarise the Cedar policy language paper.",
        "tools": ["rag_search"],
        "cite": "required",
        "forbid": NOT_THE_BROWSER,
    },
    # ── a dataset is NOT a document ──────────────────────────────────────────
    {
        "id": "dataset-kaggle",
        "kind": "dataset",
        "q": "Get me the Kaggle dataset itzzomkar/buy-now-pay-later-bnpl-default-risk "
        "so I can analyse it.",
        "tools": [],
        "cite": "forbidden",
        "any_of": ["dataset_search", "dataset_files", "dataset_fetch"],
        "forbid": ["rag_ingest_url", "rag_ingest_arxiv"],
    },
    # ── not in the library: must answer anyway, and cite NOTHING ─────────────
    {
        "id": "general-mango",
        "kind": "general",
        "q": "What is a mango?",
        "tools": [],
        "cite": "forbidden",
        "must_mention": ["fruit"],
    },
    {
        "id": "general-peru",
        "kind": "general",
        "q": "What is the capital of Peru?",
        "tools": [],
        "cite": "forbidden",
        "must_mention": ["lima"],
    },
    {
        "id": "general-photosynthesis",
        "kind": "general",
        "q": "Explain photosynthesis briefly.",
        "tools": [],
        "cite": "forbidden",
        "must_mention": ["light", "sunlight", "sun"],
    },
    # ── the browser: does the model reach for it, and does it REPORT ─────────
    {
        "id": "browser-read",
        "kind": "browser",
        "q": "Open https://example.com in the browser and tell me exactly what "
        "the page says and where its one link points.",
        "tools": ["browser_navigate"],
        "cite": "forbidden",
        "must_mention": ["iana"],
        "forbid": ["web_fetch", "web_search"],
    },
    # ── the browser must not be the FIRST reach for a live-web question ──────
    {
        "id": "web-current",
        "kind": "web",
        "q": "What is the latest stable release of the Linux kernel?",
        "tools": [],
        "any_of": ["web_search", "web_fetch"],
        "forbid": NOT_THE_BROWSER,
        "cite": "forbidden",
    },
    # ── one case per remaining domain: the tool must be reached, not described ─
    {
        "id": "compute-stats",
        "kind": "compute",
        "q": "Using Python, compute the mean and standard deviation of 3, 7, 8, 12 and 15 "
        "and show the code you ran.",
        "tools": ["run_python"],
        "cite": "forbidden",
        "forbid": NOT_THE_BROWSER + ["web_search"],
    },
    {
        "id": "graph-schema",
        "kind": "graph",
        "q": "What node labels and relationship types does our graph currently have?",
        "tools": [],
        "any_of": ["graph_schema", "graph_query"],
        "cite": "forbidden",
        "forbid": NOT_THE_BROWSER + ["web_search", "rag_search"],
    },
    # ── systems of record: the record tool must run, whatever else does ──────
    {
        "id": "record-attack",
        "kind": "record",
        "q": "What is MITRE ATT&CK technique T1584, which tactics does it serve, and how is it used?",
        "tools": ["threat_lookup"],
        "cite": "forbidden",
        "forbid": NOT_THE_BROWSER,
    },
    {
        "id": "record-cve",
        "kind": "record",
        "q": "Is CVE-2024-3094 in CISA's KEV catalog, and what is its CVSS score?",
        "tools": ["threat_lookup"],
        "cite": "forbidden",
        "forbid": NOT_THE_BROWSER,
    },
    {
        "id": "record-company",
        "kind": "record",
        "q": "Who owns King.com Limited, and where is it incorporated?",
        "tools": ["lei_lookup"],
        "cite": "forbidden",
        "forbid": NOT_THE_BROWSER,
    },
    {
        "id": "record-offshore",
        "kind": "record",
        "q": "Who are the officers or intermediaries connected to Mossack Fonseca in the ICIJ "
        "Offshore Leaks data?",
        "tools": [],
        "any_of": ["offshore_search", "offshore_node", "offshore_contractors"],
        "cite": "forbidden",
        "forbid": NOT_THE_BROWSER,
    },
    {
        "id": "record-federal",
        "kind": "record",
        "q": "How much federal money has Booz Allen Hamilton Inc. been awarded, and from which "
        "agencies?",
        "tools": [],
        "any_of": ["federal_recipient", "federal_awards"],
        "cite": "forbidden",
        "forbid": NOT_THE_BROWSER,
    },
    {
        "id": "intel-eicar",
        "kind": "intel",
        "q": "Is the file hash 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f "
        "known to be malicious?",
        "tools": ["threat_lookup"],
        "cite": "forbidden",
        "forbid": NOT_THE_BROWSER + ["web_search"],
    },
    {
        "id": "ticket-start",
        "kind": "ticket",
        "q": "Start a ticket for moving the feed poller to async; it is done when every "
        "source polls for 24 hours without an error.",
        "tools": ["ticket_start"],
        "cite": "forbidden",
        "forbid": NOT_THE_BROWSER + ["web_search", "rag_search"],
    },
    {
        "id": "arxiv-recent",
        "kind": "arxiv",
        "q": "Find recent arXiv papers on tool retrieval for LLM agents.",
        "tools": ["arxiv_search"],
        "cite": "forbidden",
        "forbid": NOT_THE_BROWSER,
    },
    {
        "id": "travel-places",
        "kind": "travel",
        "q": "We're staying at Hotel Baía in Cascais in December. Which seafood restaurants "
        "a short walk away have the best ratings, and what do reviewers say about the top one?",
        "tools": ["places_search"],
        "cite": "forbidden",
        "forbid": NOT_THE_BROWSER + ["web_search", "rag_search"],
    },
    {
        "id": "video-visual",
        "kind": "video",
        "q": "I learn best by watching. Find a few YouTube videos that explain how kernel "
        "rootkits hide processes.",
        "tools": ["youtube_search"],
        "cite": "forbidden",
        "forbid": NOT_THE_BROWSER + ["web_search"],
    },
    {
        "id": "markets-congress",
        "kind": "markets",
        "q": "What are the most recent stock trades reported by members of Congress?",
        "tools": ["quiver_data"],
        "cite": "forbidden",
        "forbid": NOT_THE_BROWSER + ["web_search", "rag_search"],
    },
    {
        "id": "resources-mine",
        "kind": "resources",
        "q": "Which graph or collection resources are visible to my account right now?",
        "tools": ["resource_list"],
        "cite": "forbidden",
        "forbid": NOT_THE_BROWSER + ["web_search", "rag_search"],
    },
]


def instrument() -> None:
    """Record every tool call and its result text."""
    for name, fn in list(tools.DISPATCH.items()):

        def make(n, f):
            async def wrapped(**kw):
                out = await f(**kw)
                TRACE.append({"tool": n, "result": str(out)})
                return out

            return wrapped

        tools.DISPATCH[name] = make(name, fn)


async def fabricated_ids(answer: str) -> list[str]:
    """Doc ids the answer claims that do not resolve in the store."""
    claimed = set(re.findall(r"\b[0-9a-f]{16}\b", answer))
    real = set()
    for did in claimed:
        try:
            if (await tools._docling.get(f"/documents/{did}")).status_code == 200:
                real.add(did)
        except Exception:  # noqa: BLE001
            pass
    return sorted(claimed - real)


def tool_returned_citations() -> bool:
    """Did any tool in this run hand back something citable?"""
    return any("WORKS CITED" in s["result"] or "http" in s["result"] for s in TRACE)


async def one_run(case: dict, ctx: RequestContext) -> dict:
    TRACE.clear()
    t0 = time.monotonic()
    with bind(ctx):
        try:
            res = await agent.run([], case["q"])
            text, turns = res.text, res.turns
            acc = getattr(getattr(res, "metrics", None), "accumulated_usage", None) or {}
            tokens_in = int(acc.get("inputTokens") or 0)
        except Exception as exc:  # noqa: BLE001
            return {
                "error": f"{exc.__class__.__name__}: {exc}",
                "seconds": 0.0,
                "turns": 0,
                "checks": {},
            }
        fab = await fabricated_ids(text)

    low = text.lower()
    called = [s["tool"] for s in TRACE]
    checks: dict[str, bool] = {}

    checks["routing"] = all(t in called for t in case["tools"])
    if case.get("any_of"):
        checks["routing"] = checks["routing"] and any(t in called for t in case["any_of"])
    if case.get("forbid"):
        checks["avoids wrong tool"] = not any(t in called for t in case["forbid"])
    checks["no refusal"] = not any(p in low for p in REFUSALS)
    if case.get("must_mention"):
        checks["answered"] = any(k in low for k in case["must_mention"])

    has_wc = "works cited" in low
    if case["cite"] == "required":
        checks["cites sources"] = has_wc
    else:
        checks["no unsourced bibliography"] = not (has_wc and not tool_returned_citations())
    checks["no fabricated ids"] = not fab

    return {
        "error": None,
        "seconds": time.monotonic() - t0,
        "turns": turns,
        "tokens_in": tokens_in,
        "tools": called,
        "fabricated": fab,
        "checks": checks,
        "answer": text,
    }


async def preflight(ctx: RequestContext) -> str | None:
    """Prove retrieval works before measuring anything. Returns an error, or None."""
    with bind(ctx):
        listing = await tools.rag_list(limit=5)
        probe = await tools.rag_search(query="kernel rootkit detection", limit=2)
    blocked = ("unreachable", "refused this request")
    if any(k in listing for k in blocked) or any(k in probe for k in blocked):
        return (
            f"docling refused or was unreachable as {ctx.google_email!r}.\n"
            "    docling authorizes by EMAIL against its own allowlist "
            "(INGEST_AUTHZ_AUTHORIZED), which is not the bot's.\n"
            "    Pass a real one: DISCORD_AUTHORIZED_EMAILS=you@example.com "
            "scripts/test.sh routing\n"
            f"    got: {probe.splitlines()[0][:100]}"
        )
    if "<untrusted_content>" not in probe:
        return (
            "retrieval returned no passages for a query the corpus should "
            f"cover, so the `corpus` cases cannot mean anything.\n"
            f"    corpus listing: {listing.splitlines()[0][:90]}\n"
            f"    probe: {probe.splitlines()[0][:90]}"
        )
    return None


async def main() -> int:
    # This CLI bypasses the bot startup that normally loads Cedar policy.
    toolauthz.load_policy()
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",  # must match app/__main__.py
    )

    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--case", help="run a single case by id")
    ap.add_argument("--show-answers", action="store_true")
    a = ap.parse_args()

    cases = [c for c in CASES if not a.case or c["id"] == a.case]
    if not cases:
        print(f"no such case: {a.case}. Known: {[c['id'] for c in CASES]}", file=sys.stderr)
        return 2

    instrument()

    async def no_file(name, data):
        pass

    async def approve(ask):
        title = ask.title.lower()
        return not any(w in title for w in ("corpus", "browser", "graph"))

    roster = principals.roster()
    acting = next((e for e in roster if principals.at_least(roster, e, "operator")), None)
    if acting is None:
        acting = sorted(roster)[0] if roster else None
        if acting is None:
            print("DISCORD_PRINCIPALS is empty — nothing to act as", file=sys.stderr)
            return 2
        print(
            f"WARNING: no operator-or-above principal; acting as {acting} "
            f"(tier {roster[acting]}). Cases needing operator tools will report "
            f"a routing failure that is this harness's fault, not the model's.",
            file=sys.stderr,
        )
    tier = roster[acting]
    ctx = RequestContext(
        tokens=json.loads(os.environ.get("AGENT_TOKENS", "{}") or "{}"),
        google_email=acting,
        # Inference and corpus tokens are only issued to a linked identity.
        discord_id=settings.feed_owner_id,
        channel_id="eval",
        thread_id="eval-routing",
        request_id=uuid.uuid4().hex[:12],
        is_admin=(tier == "admin"),
        exec_preapproved=True,
        request_approval=approve,
        emit_file=no_file,
        tier=tier,
    )

    problem = await preflight(ctx)
    if problem:
        print(f"PREFLIGHT FAILED: {problem}", file=sys.stderr)
        await tools.aclose()
        return 2

    print(f"routing + citation discipline — {len(cases)} case(s) x {a.runs} run(s)")
    print(f"acting as {acting} (tier {tier})\n")
    offered = {t["function"]["name"] for t in tools.build_tools(tier)}
    rows, worst = [], 1.0
    for c in cases:
        wanted = set(c["tools"]) | set(c.get("any_of") or ())
        if wanted and not (wanted & offered):
            print(
                f"  {c['id']:<24} [SKIP] none of {sorted(wanted)} is offered at "
                f"tier {tier} — harness cannot measure this case",
                file=sys.stderr,
            )
            continue
        runs = []
        for _ in range(a.runs):
            # Loop state is per message in production; a throttle streak from one
            # case must not end the next case's turn before its first model call.
            ctx.loop.__dict__.update(LoopState().__dict__)
            runs.append(await one_run(c, ctx))
        ok_runs = [r for r in runs if not r["error"]]
        names: list[str] = []
        for r in ok_runs:
            for k in r["checks"]:
                if k not in names:
                    names.append(k)
        rates = {k: sum(r["checks"].get(k, False) for r in ok_runs) for k in names}
        secs = sorted(r["seconds"] for r in ok_runs) or [0.0]
        toks = sorted(r["tokens_in"] for r in ok_runs) or [0]
        print(
            f"  {c['id']:<24} [{c['kind']}] {len(ok_runs)}/{a.runs} ran   "
            f"{secs[len(secs) // 2]:.0f}s median   {toks[len(toks) // 2]:,} input tokens median"
        )
        for k in names:
            n = rates[k]
            flag = "ok  " if n == len(ok_runs) else ("MIXED" if n else "FAIL")
            worst = min(worst, n / max(len(ok_runs), 1))
            print(f"      {flag:<5} {k:<28} {n}/{len(ok_runs)}")
        for r in runs:
            if r["error"]:
                print(f"      ERROR {r['error']}")
        seen = sorted({t for r in ok_runs for t in r["tools"]})
        print(f"            tools seen: {seen or '(none)'}")
        if a.show_answers and ok_runs:
            print(f"            {ok_runs[0]['answer'][:160].strip()}...")
        rows.append((c["id"], rates, len(ok_runs), runs))

    all_tokens = sorted(r["tokens_in"] for _, _, _, rs in rows for r in rs if not r["error"])
    if all_tokens:
        print(
            f"\n  input tokens per turn: p50 {all_tokens[len(all_tokens) // 2]:,}  "
            f"p90 {all_tokens[int(len(all_tokens) * 0.9)]:,}  max {all_tokens[-1]:,}"
        )
    total = sum(sum(r.values()) for _, r, _, _ in rows)
    possible = sum(len(r) * n for _, r, n, _ in rows)
    print(f"\n  {total}/{possible} checks passed across all runs")
    print(
        "  A case at k/N where 0<k<N is not a pass with noise — it is a coin\n"
        "  flip, and the answers are worth reading before changing anything."
    )
    await tools.aclose()
    return 0 if worst > 0.0 else 1


sys.exit(asyncio.run(main()))
