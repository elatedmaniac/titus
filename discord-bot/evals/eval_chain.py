"""Instrumented multi-step chain evaluation."""

import asyncio
import json
import logging
import os
import re
import sys
import time
import uuid
from collections import Counter

from app import agent, principals, tools
from app.config import settings
from app.context import RequestContext, bind

TRACE: list[dict] = []
LLM: list[dict] = []
APPROVALS: list[tuple[str, str, bool]] = []


def instrument() -> None:
    """Wrap every tool and the model call, recording timing and payloads."""
    for name, fn in list(tools.DISPATCH.items()):

        def make(n, f):
            async def wrapped(**kw):
                t0 = time.monotonic()
                try:
                    out = await f(**kw)
                    err = None
                except Exception as exc:  # noqa: BLE001
                    out, err = f"{exc.__class__.__name__}: {exc}", exc
                t1 = time.monotonic()
                dt = t1 - t0
                TRACE.append(
                    {
                        "tool": n,
                        "args": kw,
                        "seconds": dt,
                        "start": t0,
                        "end": t1,
                        "chars": len(str(out)),
                        "error": bool(err),
                        "result": str(out),
                    }
                )
                if err:
                    raise err
                return out

            return wrapped

        tools.DISPATCH[name] = make(name, fn)

    orig_model = agent._model

    def instrumented():
        model = orig_model()
        orig_stream = model.stream

        async def timed(*a, **kw):
            t0 = time.monotonic()
            try:
                async for event in orig_stream(*a, **kw):
                    yield event
            finally:
                LLM.append({"seconds": time.monotonic() - t0})

        model.stream = timed
        return model

    agent._model = instrumented


async def verify_citations(answer: str) -> dict:
    """Check every doc_id and page the answer claims against the actual store."""
    claimed_ids = set(re.findall(r"\b[0-9a-f]{16}\b", answer))
    retrieved_ids, retrieved_pages = set(), set()
    for step in TRACE:
        if step["tool"].startswith("rag_"):
            retrieved_ids |= set(re.findall(r"\[id ([0-9a-f]{16})\]", step["result"]))
            # Matches the citation block rag_search now emits: "page: 2".
            for m in re.finditer(r"page: ([\d, ]+)", step["result"]):
                retrieved_pages |= {int(x) for x in re.findall(r"\d+", m.group(1))}

    real = set()
    for did in claimed_ids:
        try:
            r = await tools._docling.get(f"/documents/{did}")
            if r.status_code == 200:
                real.add(did)
        except Exception:  # noqa: BLE001
            pass

    claimed_pages = {int(m) for m in re.findall(r"\([A-Z][^)]*?\s(\d{1,4})\)", answer)}
    claimed_pages |= {int(m) for m in re.findall(r"(?:p\.|page)\s*(\d+)", answer, re.I)}
    return {
        "claimed_doc_ids": sorted(claimed_ids),
        "resolve_in_store": sorted(real),
        "fabricated_doc_ids": sorted(claimed_ids - real),
        "claimed_pages": sorted(claimed_pages),
        "pages_actually_retrieved": sorted(retrieved_pages),
        "unsupported_pages": sorted(claimed_pages - retrieved_pages) if retrieved_pages else [],
    }


def grounding(answer: str) -> float:
    """Fraction of the answer's substantive words that appear in retrieved text."""
    corpus = " ".join(s["result"] for s in TRACE if s["tool"].startswith("rag_")).lower()
    if not corpus:
        return -1.0
    words = re.findall(r"[a-z]{5,}", answer.lower())
    return round(sum(w in corpus for w in words) / len(words), 3) if words else -1.0


async def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",  # must match app/__main__.py
    )

    prompt = sys.argv[1] if len(sys.argv) > 1 else "Summarise the corpus."
    instrument()

    async def no_file(name, data):
        pass

    async def approve(ask):
        ok = not any(w in ask.title.lower() for w in ("corpus", "graph"))
        APPROVALS.append((ask.title, ask.detail, ok))
        return ok

    roster = principals.roster()
    acting = next((e for e in roster if principals.at_least(roster, e, "operator")), None)
    if acting is None:
        print(
            "no operator-or-above principal in DISCORD_PRINCIPALS — this eval "
            "needs the sandbox, and a reader cannot reach it",
            file=sys.stderr,
        )
        return 2
    tier = roster[acting]
    print(f"  acting as {acting} (tier {tier})")
    ctx = RequestContext(
        tokens=json.loads(os.environ.get("AGENT_TOKENS", "{}") or "{}"),
        google_email=acting,
        discord_id="eval",
        channel_id="eval",
        thread_id="eval-chain",
        request_id=uuid.uuid4().hex[:12],
        is_admin=(tier == "admin"),
        exec_preapproved=True,
        request_approval=approve,
        emit_file=no_file,
        tier=tier,
    )

    harness_budget = float(
        os.environ.get("EVAL_BUDGET_SECONDS") or settings.run_budget_seconds + 120
    )
    t0 = time.monotonic()
    with bind(ctx):
        try:
            result = await asyncio.wait_for(agent.run([], prompt), timeout=harness_budget)
        except TimeoutError:
            wall = time.monotonic() - t0
            print(f"\n  ✗ HARNESS TIMEOUT after {wall:.0f}s (limit {harness_budget:.0f}s).")
            print(
                "    The agent did not stop itself inside its own budget — that is a "
                "defect in the loop, not a slow model."
            )
            await tools.aclose()
            return 1
    wall = time.monotonic() - t0

    tool_s = sum(s["seconds"] for s in TRACE)
    tool_wall = 0.0
    _cur_a = _cur_b = None
    for iv in sorted((s["start"], s["end"]) for s in TRACE):
        if _cur_b is None or iv[0] > _cur_b:
            if _cur_b is not None:
                tool_wall += _cur_b - _cur_a
            _cur_a, _cur_b = iv
        else:
            _cur_b = max(_cur_b, iv[1])
    if _cur_b is not None:
        tool_wall += _cur_b - _cur_a
    llm_s = sum(s["seconds"] for s in LLM)
    _usage = getattr(getattr(result, "metrics", None), "accumulated_usage", None) or {}
    pt = _usage.get("inputTokens", 0)
    ct = _usage.get("outputTokens", 0)

    print(f"\n{'=' * 66}\nPROMPT: {prompt}\n{'=' * 66}")
    print("\n── TRAJECTORY ────────────────────────────────────────────")
    for i, s in enumerate(TRACE, 1):
        args = json.dumps(s["args"])[:88]
        print(f"  {i}. {s['tool']:<16} {s['seconds']:6.1f}s  {s['chars']:>6}ch  {args}")
        if s["error"]:
            print(f"     ERROR: {s['result'][:100]}")
    counts = Counter(s["tool"] for s in TRACE)
    dupes = [f"{t}x{n}" for t, n in counts.items() if n > 1]
    print(
        f"\n  tools called : {len(TRACE)}  unique: {len(counts)}"
        + (f"  REPEATS: {', '.join(dupes)}" if dupes else "  no repeats")
    )
    print(f"  model turns  : {len(LLM)}  stop: {result.stop_reason}")

    print("\n── PERFORMANCE ───────────────────────────────────────────")
    print(f"  wall clock       : {wall:7.1f}s")
    print(
        f"    budget         : {settings.run_budget_seconds:7.0f}s agent / "
        f"{harness_budget:.0f}s harness  → used {wall / harness_budget * 100:.0f}%"
    )
    _overlap = (
        f"  [{tool_s:.1f}s summed — {tool_s - tool_wall:.1f}s run concurrently]"
        if tool_s - tool_wall > 0.05
        else ""
    )
    print(f"    in tools       : {tool_wall:7.1f}s  ({tool_wall / wall * 100:4.1f}%){_overlap}")
    print(f"    in model       : {llm_s:7.1f}s  ({llm_s / wall * 100:4.1f}%)")
    if APPROVALS:
        granted = sum(1 for _t, _d, ok in APPROVALS if ok)
        print(
            f"  approval cards   : {len(APPROVALS):>7}   "
            f"({granted} granted, {len(APPROVALS) - granted} declined)"
        )
        seen: dict[tuple[str, str], int] = {}
        for t, d, _ok in APPROVALS:
            seen[(t, d)] = seen.get((t, d), 0) + 1
        for (t, d), n in seen.items():
            if n > 1:
                print(f"    RE-ASKED x{n}: {t} — {d[:60]}")
    print(f"  prompt tokens    : {pt:>7,}")
    print(f"  completion tokens: {ct:>7,}" + (f"   ({ct / llm_s:.1f} tok/s)" if llm_s else ""))

    print("\n── QUALITY ───────────────────────────────────────────────")
    with bind(ctx):
        cites = await verify_citations(result.text)
    ok = not cites["fabricated_doc_ids"] and not cites["unsupported_pages"]
    print(f"  citations claimed      : {cites['claimed_doc_ids'] or '(none)'}")
    print(f"  resolve in the store   : {cites['resolve_in_store'] or '(none)'}")
    print(
        f"  FABRICATED doc ids     : {cites['fabricated_doc_ids'] or 'none'} "
        f"{'✅' if not cites['fabricated_doc_ids'] else '❌'}"
    )
    print(f"  pages claimed          : {cites['claimed_pages'] or '(none)'}")
    print(f"  pages actually returned: {cites['pages_actually_retrieved'] or '(none)'}")
    print(
        f"  UNSUPPORTED pages      : {cites['unsupported_pages'] or 'none'} "
        f"{'✅' if not cites['unsupported_pages'] else '❌'}"
    )
    g = grounding(result.text)
    print(f"  grounding overlap      : {g if g >= 0 else 'n/a'}   (signal, not a score)")

    with bind(ctx):
        corpus = (await tools._docling.get("/documents", params={"limit": 50, "offset": 0})).json()
    if "total" in corpus:
        print(f"  corpus after run       : {corpus['total']} document(s)")
    else:
        print(f"  corpus after run       : unavailable ({corpus.get('detail', corpus)})")

    print("\n── ANSWER ────────────────────────────────────────────────")
    _lines = result.text.splitlines()
    _cap = int(os.environ.get("EVAL_ANSWER_LINES", "24"))
    print("  " + "\n  ".join(_lines if _cap <= 0 else _lines[:_cap]))
    if 0 < _cap < len(_lines):
        print(f"\n  [... {len(_lines) - _cap} more lines; EVAL_ANSWER_LINES=0 for all]")
    print(f"\n  [stop={result.stop_reason} turns={result.turns}]")
    await tools.aclose()
    return 0 if ok else 1


sys.exit(asyncio.run(main()))
