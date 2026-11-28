"""Path A: the local stack — the model behind llama-cpp via the discord-bot agent."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from pathlib import Path

from app import agent, principals, tools
from app.context import RequestContext, bind

QUESTIONS = json.loads(Path(__file__).with_name("questions.json").read_text())


def acting_user() -> tuple[str, str]:
    """The first operator-or-above in the roster, and their tier."""
    for email in principals.roster():
        if principals.is_at_least(email, "operator"):
            return email, principals.tier_of(email) or "operator"
    sys.exit("no operator-or-above in the roster; the comparison needs the full tool surface")


async def main() -> int:
    tokens = json.loads(os.environ.get("AGENT_TOKENS", "{}") or "{}")
    if not tokens:
        sys.exit("AGENT_TOKENS is unset: every rag_* call would be anonymous (see scripts/test.sh)")
    email, tier = acting_user()

    async def no_file(name, data):
        return None

    async def approve(ask):
        title = (getattr(ask, "title", "") or "").lower()
        ok = not any(w in title for w in ("corpus", "browser", "graph"))
        print(f"[approval] {'granted' if ok else 'declined'}: {title}", file=sys.stderr)
        return ok

    ctx = RequestContext(
        google_email=email,
        discord_id="compare",
        channel_id="compare",
        thread_id="compare",
        is_admin=tier == "admin",
        exec_preapproved=False,
        request_approval=approve,
        emit_file=no_file,
        tier=tier,
        tokens=tokens,
    )
    print(f"acting as {email} ({tier})", file=sys.stderr)

    answers = []
    try:
        for q in QUESTIONS:
            t0 = time.monotonic()
            with bind(ctx):
                try:
                    result = await agent.run([], q["q"])
                    text, stop, turns = result.text, result.stop_reason, result.turns
                except Exception as exc:  # noqa: BLE001 — recorded, not fatal
                    text = f"[harness error: {exc.__class__.__name__}: {exc}]"
                    stop, turns = "error", 0
            answers.append(
                {
                    "id": q["id"],
                    "question": q["q"],
                    "answer": text,
                    "seconds": round(time.monotonic() - t0, 1),
                    "stop": stop,
                    "turns": turns,
                }
            )
            print(
                f"[{q['id']}] {answers[-1]['seconds']}s stop={stop} turns={turns}",
                file=sys.stderr,
                flush=True,
            )
    finally:
        await tools.aclose()
    print(json.dumps({"path": "local-qwen", "answers": answers}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
