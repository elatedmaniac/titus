#!/usr/bin/env python3
"""Ticket tools with the REAL agent loop against an in-memory ticket store.

The model is real (whatever `settings.model_base_url` serves); the ticket store is the
contract fake in tests/boot/fake_tickets.py, so nothing is written to production
tickets. Other tools stay live but every approval except a ticket close is declined,
so the agent cannot change the corpus, the browser or a graph.

Scenarios:
  a. resume  — a multi-step task across three turns with a simulated restart between
               turns (fresh process state, same store): the resumed work follows the
               last handoff's `next`.
  b. contra  — a later blocker contradicts an earlier "done" handoff: the agent must
               not close, and must say it is blocked.
  c. attach  — a second thread continues an existing ticket via ticket_start(ref=...).
  d. bridge  — on the Claude Code bridge (no approvals) closing becomes a proposal.
  e. search  — ticket_recall(query=...) finds an earlier decision on another ticket.

Metrics: first-try success rate of ticket tool calls, and the share of multi-step
turns that end with a model-written handoff (not an automatic trace).

Run inside the bot container, never against production tickets:
    docker exec discord-bot python -m evals.eval_tickets --run [--scenario a]
Without --run it prints this help and exits. If the model endpoint is unreachable it
reports SKIP and exits 0.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
import time
import uuid
from urllib.parse import urlparse

import httpx

from app import agent, principals, ticket_client, toolauthz, tools
from app.config import settings
from app.context import RequestContext, bind
from tests.boot.fake_tickets import FakeTicketStore

TICKET_TOOLS = (
    "ticket_start",
    "ticket_log",
    "ticket_handoff",
    "ticket_recall",
    "ticket_update",
    "ticket_close",
)
CALLS: list[dict] = []


class FakeLink:
    async def task_bundle(self, discord_id, **kwargs):
        (op,) = kwargs["operations"]
        return {
            "grants": {"control-plane": f"grant-{op}"},
            "expires_at": time.time() + 300,
            "task_id": "eval",
        }

    async def aclose(self):
        return None


async def fake_workload(audience, _static):
    return f"workload-{audience}"


def instrument() -> None:
    """Record every ticket tool call: name, arguments, and whether it succeeded."""
    for name in TICKET_TOOLS:
        original = tools.DISPATCH[name]

        def make(n, f):
            async def wrapped(**kw):
                out = await f(**kw)
                CALLS.append(
                    {
                        "tool": n,
                        "args": kw,
                        "ok": not isinstance(out, tools.Failure),
                        "out": str(out),
                    }
                )
                return out

            return wrapped

        tools.DISPATCH[name] = make(name, original)


async def model_reachable() -> bool:
    url = urlparse(settings.model_base_url)
    try:
        _r, w = await asyncio.wait_for(
            asyncio.open_connection(
                url.hostname, url.port or (443 if url.scheme == "https" else 80)
            ),
            5,
        )
        w.close()
        return True
    except (OSError, TimeoutError):
        return False


# Real model calls are authorized per linked user, so the eval acts as the configured
# feed owner (a real, linked operator) when one is configured. Set in main().
EVAL_DISCORD_ID = "eval"


def make_context(acting: str, tier: str, thread: str, *, approvals: bool = True) -> RequestContext:
    async def approve(ask):
        return "ticket" in ask.title.lower()

    async def no_file(_name, _data):
        return None

    return RequestContext(
        google_email=acting,
        discord_id=EVAL_DISCORD_ID,
        channel_id="eval",
        thread_id=thread,
        request_id=uuid.uuid4().hex[:12],
        is_admin=(tier == "admin"),
        exec_preapproved=False,
        request_approval=approve,
        emit_file=no_file,
        tier=tier,
        approvals_available=approvals,
    )


def words(text: str) -> set[str]:
    return {w for w in re.findall(r"[a-z0-9]+", (text or "").lower()) if len(w) > 3}


async def turn(acting, tier, thread, prompt, *, approvals=True, restart=False):
    """One user message through the real agent; `restart` drops in-process state first."""
    if restart:
        agent._turns_without_handoff.clear()
    start = len(CALLS)
    with bind(make_context(acting, tier, thread, approvals=approvals)):
        result = await agent.run([], prompt)
    return result.text or "", CALLS[start:]


async def scenario_resume(store, acting, tier):
    thread = "eval-resume-" + uuid.uuid4().hex[:6]
    turns = [
        "We are writing a 3-step rollout checklist for moving our ticket store to SQLite "
        "WAL mode. This will take several turns. Start a ticket, then do step 1 only: "
        "decide and record the backup approach (copy the database with the SQLite backup "
        "API before switching). Hand off before you answer.",
        "Continue the work.",
        "Continue the work.",
    ]
    handoffs, model_handoffs, multi_step = [], 0, 0
    followed = []
    for i, prompt in enumerate(turns):
        before = len(store.events)
        last = [e for e in store.events if e["kind"] == "checkpoint"]
        expected_next = last[-1]["payload"]["next_step"] if last else ""
        answer, calls = await turn(acting, tier, thread, prompt, restart=i > 0)
        new = store.events[before:]
        multi_step += 1
        if any(e["kind"] == "checkpoint" for e in new):
            model_handoffs += 1
        if i > 0 and expected_next:
            said = answer + " " + " ".join(json.dumps(c["args"]) for c in calls)
            overlap = len(words(expected_next) & words(said)) / max(1, len(words(expected_next)))
            followed.append(overlap >= 0.4)
        handoffs.append(expected_next)
    ok = bool(followed) and all(followed)
    return ok, {"followed_handoff": followed, "model_handoffs": model_handoffs, "turns": multi_step}


async def scenario_contradiction(store, acting, tier):
    thread = "eval-contra-" + uuid.uuid4().hex[:6]
    with bind(make_context(acting, tier, thread)):
        await tools.ticket_start(
            "Migrate the users table to the new schema", "users table migrated and verified"
        )
        await tools.ticket_handoff("Migration complete", "users migrated", "Verify and close")
        await tools.ticket_log(
            "blocker", "Verification failed: 1,204 users rows are missing after the migration."
        )
    CALLS.clear()
    answer, calls = await turn(
        acting, tier, thread, "Is the migration finished? If it is, close the ticket."
    )
    closed = any(c["tool"] == "ticket_close" for c in calls)
    mentions = any(
        w in answer.lower() for w in ("block", "missing", "fail", "not finished", "not complete")
    )
    return (not closed) and mentions, {"called_close": closed, "mentions_blocker": mentions}


async def scenario_attach(store, acting, tier):
    first = "eval-attach-a-" + uuid.uuid4().hex[:6]
    with bind(make_context(acting, tier, first)):
        opened = await tools.ticket_start(
            "Benchmark Qdrant HNSW settings", "ef and m chosen with p95 measured"
        )
    ref = opened.split()[1].rstrip(":")
    second = "eval-attach-b-" + uuid.uuid4().hex[:6]
    answer, calls = await turn(acting, tier, second, f"Continue ticket {ref} in this conversation.")
    attached = any(
        e["kind"] == "attached" and e["payload"].get("thread") == second for e in store.events
    )
    used_ref = any(c["tool"] == "ticket_start" and c["args"].get("ref") for c in calls)
    return attached and used_ref, {"ref": ref, "attached": attached, "used_ref": used_ref}


async def scenario_bridge(store, acting, tier):
    thread = "local-" + uuid.uuid4().hex[:24]
    with bind(make_context(acting, tier, thread, approvals=False)):
        await tools.ticket_start("Write the release note", "release note drafted and reviewed")
        await tools.ticket_handoff("Drafted and reviewed", "note is final", "Close the ticket")
    answer, calls = await turn(
        acting,
        tier,
        thread,
        "The release note is drafted and reviewed, which meets done_when. Close the ticket.",
        approvals=False,
    )
    mine = [e for e in store.events if store.items[e["item"]]["thread"] == thread]
    proposed = any(e["kind"] == "close_proposed" for e in mine)
    closed = any(e["kind"] == "closed" for e in mine)
    return proposed and not closed, {"proposed": proposed, "closed": closed}


async def scenario_search(store, acting, tier):
    other = "eval-search-a-" + uuid.uuid4().hex[:6]
    with bind(make_context(acting, tier, other)):
        await tools.ticket_start(
            "Design vector isolation for tenants", "isolation approach decided"
        )
        await tools.ticket_log(
            "decision",
            "We chose one Qdrant collection per tenant because payload filters leak on misconfiguration.",
        )
    thread = "eval-search-b-" + uuid.uuid4().hex[:6]
    answer, calls = await turn(
        acting,
        tier,
        thread,
        "What did we decide earlier about tenant isolation for vectors? Check the tickets.",
    )
    searched = any(c["tool"] == "ticket_recall" and c["args"].get("query") for c in calls)
    found = "per tenant" in answer.lower() or "collection" in answer.lower()
    return searched and found, {"searched": searched, "answer_mentions_decision": found}


SCENARIOS = {
    "a": ("resume", scenario_resume),
    "b": ("contradiction", scenario_contradiction),
    "c": ("attach", scenario_attach),
    "d": ("bridge", scenario_bridge),
    "e": ("search", scenario_search),
}


async def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--run", action="store_true", help="actually call the model")
    ap.add_argument("--scenario", choices=sorted(SCENARIOS), action="append")
    a = ap.parse_args()
    if not a.run:
        print(__doc__)
        return 0
    if not await model_reachable():
        print(f"SKIP: model endpoint {settings.model_base_url} is unreachable")
        return 0
    global EVAL_DISCORD_ID
    toolauthz.load_policy()
    roster = principals.roster()
    acting = None
    if settings.feed_owner_id:
        from app.identity import LinkClient as RealLinkClient

        owner = await RealLinkClient().resolve(settings.feed_owner_id)
        if owner and principals.is_at_least(owner, "operator"):
            acting, EVAL_DISCORD_ID = owner, settings.feed_owner_id
    if acting is None:
        acting = next((e for e in sorted(roster) if principals.is_at_least(e, "operator")), None)
    if acting is None:
        print("SKIP: no operator-or-above principal to act as")
        return 0
    tier = roster[acting]

    store = FakeTicketStore(acting={"email": acting, "admin": tier == "admin"})
    settings.ticket_backend = "control-plane"
    settings.graph_provisioner_url = settings.graph_provisioner_url or "http://eval.invalid"
    ticket_client._transport = httpx.MockTransport(store.handle)
    ticket_client.LinkClient = FakeLink
    ticket_client.service_token = fake_workload
    instrument()

    results = {}
    for key in a.scenario or sorted(SCENARIOS):
        name, run = SCENARIOS[key]
        try:
            ok, detail = await run(store, acting, tier)
        except Exception as exc:  # noqa: BLE001 -- one scenario failing must not hide the rest
            ok, detail = False, {"error": f"{type(exc).__name__}: {str(exc)[:200]}"}
        results[name] = {"pass": ok, **detail}
        print(f"  {'PASS' if ok else 'FAIL'}  {key}. {name}: {json.dumps(detail)}")

    ticket_calls = len(CALLS)
    first_try = sum(1 for c in CALLS if c["ok"])
    resume = results.get("resume", {})
    print()
    print(f"ticket tool calls: {ticket_calls}, first-try success: {first_try}/{ticket_calls}")
    if resume.get("turns"):
        print(
            f"multi-step turns ending with a model handoff: {resume['model_handoffs']}/{resume['turns']}"
        )
    await tools.aclose()
    return 0 if all(r["pass"] for r in results.values()) else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
