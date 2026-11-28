"""Manual goal admission and write-ahead tool receipts; never an authorization grant."""

from __future__ import annotations

import asyncio
import contextlib
from dataclasses import dataclass, field
from datetime import datetime
import json
import logging
from pathlib import Path
import sqlite3
import time
import uuid

import httpx

from . import evidence, goal_facts, ticket_client
from .goal_state import GoalState
from .config import settings
from .context import current
from .operational import Admission

log = logging.getLogger("discord-bot.goal-runtime")

LIVE: set[str] = set()  # run ids acquired by this process and not yet ended


class GoalError(RuntimeError):
    pass


class GoalBudgetExhausted(GoalError):
    pass


def journal(ticket: str, receipt: dict, committed: bool = False) -> None:
    """Retain receipt bytes locally before publication; failed commits require reconciliation."""
    path = Path(settings.feed_db_path).with_name("goal-receipts.sqlite")
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(receipt, sort_keys=True, separators=(",", ":"), allow_nan=False)
    with sqlite3.connect(path, timeout=15) as conn, conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("""CREATE TABLE IF NOT EXISTS receipts(ticket TEXT,run TEXT,call TEXT,
            body TEXT NOT NULL,committed INTEGER NOT NULL,PRIMARY KEY(ticket,run,call))""")
        conn.execute("BEGIN IMMEDIATE")
        key = (ticket, receipt["run_id"], receipt["call_id"])
        old = conn.execute(
            "SELECT body FROM receipts WHERE ticket=? AND run=? AND call=?", key
        ).fetchone()
        if old is not None and old[0] != raw:
            raise GoalError("Conflicting receipt identity; human reconciliation required.")
        if old is None and conn.execute("SELECT COUNT(*) FROM receipts").fetchone()[0] >= 50000:
            raise GoalError("Receipt journal full; operator archival required.")
        conn.execute("INSERT OR IGNORE INTO receipts VALUES(?,?,?,?,0)", (*key, raw))
        if committed:
            conn.execute("UPDATE receipts SET committed=1 WHERE ticket=? AND run=? AND call=?", key)


@dataclass
class Run:
    ticket: str
    state: dict
    deadline: float
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    halted: bool = False
    # ticket_close inside the run: performed by end() once the receipts are recorded.
    close_after: dict | None = None

    async def command(self, action: str, **fields) -> dict:
        async with self.lock:
            if self.halted:
                raise GoalError("Goal paused: receipt or admission requires reconciliation.")
            if (
                action == "prepare_call"
                and self.state.get("budgeted", True)
                and self.state["lease"]["calls_left"] <= 0
            ):
                raise GoalBudgetExhausted("Goal run call budget exhausted; no tool executed.")
            body = {"action": action, "revision": self.state["revision"], **fields}
            try:
                response = await ticket_client.request(
                    "POST", f"/work/{self.ticket}/goal", json=body
                )
                response.raise_for_status()
                self.state = response.json()
                return self.state
            except Exception as exc:
                self.halted = True
                raise GoalError("Goal state could not be committed; execution paused.") from exc

    async def apply(self, action: str, **fields):
        """A bookkeeping command (milestone, observe) sent with this run's revision so the
        receipt that follows is not stale. A refusal is returned, not a halt: nothing was
        prepared and nothing is ambiguous."""
        async with self.lock:
            if self.halted:
                raise GoalError("Goal paused: receipt or admission requires reconciliation.")
            body = {"action": action, "revision": self.state["revision"], **fields}
            response = await ticket_client.request("POST", f"/work/{self.ticket}/goal", json=body)
            if response.status_code < 300:
                self.state = response.json()
            return response

    def lease(self) -> dict:
        lease = self.state["lease"]
        return {"run_id": lease["run_id"], "fence": lease["fence"]}

    async def record(self, receipt: dict) -> None:
        receipt = shaped(receipt)
        try:
            journal(self.ticket, receipt)
            await self.command("record_receipt", receipt=receipt)
            journal(self.ticket, receipt, committed=True)
        except Exception as exc:
            self.halted = True
            raise GoalError(
                "Receipt retained if journal succeeded; reconcile before further execution."
            ) from exc


async def fresh_credentials() -> None:
    ctx = current()
    async with ctx.task_grant_lock:
        ctx.task_grants.clear()


def journaled(ticket: str) -> list[dict]:
    """This bot's retained receipts for a ticket: run, call and whether they were committed."""
    path = Path(settings.feed_db_path).with_name("goal-receipts.sqlite")
    if not path.exists():
        return []
    with sqlite3.connect(path.as_uri() + "?mode=ro", uri=True) as conn:
        rows = conn.execute(
            "SELECT run, call, committed FROM receipts WHERE ticket=?", (ticket,)
        ).fetchall()
    return [{"run": r[0], "call": r[1], "committed": bool(r[2])} for r in rows]


async def recover(ticket: str, state: dict | None = None, own: dict | None = None) -> dict:
    """Settle an unfinished run of this bot on `ticket` so the goal can run again: commit
    the receipts it journaled but never acknowledged (never replaying a tool body), then
    release a live lease it is known to own (`own`, or a run id in its journal). Anything
    it does not recognise is left for a human; the caller then fails closed as before."""
    if state is None:
        response = await ticket_client.request("GET", f"/work/{ticket}/goal")
        response.raise_for_status()
        state = response.json().get("goal") or {}
    mine = journaled(ticket)
    pending = {r["call_id"] for r in state.get("receipts", []) if r.get("outcome") == "pending"}
    ids = [j["call"] for j in mine if not j["committed"] and j["call"] in pending]
    if ids:
        settled = await reconcile_receipts(ticket, ids)
        log.warning("goal_recover ticket=%s settled=%d", ticket, len(settled))
        response = await ticket_client.request("GET", f"/work/{ticket}/goal")
        response.raise_for_status()
        state = response.json().get("goal") or {}
    lease = state.get("lease")
    runs = {j["run"] for j in mine} | ({own["run_id"]} if own else set())
    if lease and lease.get("run_id") in LIVE and not own:
        return state  # a turn in this process still owns it
    if (
        lease
        and state.get("state") == GoalState.RUNNING
        and lease.get("expires_at", 0) > time.time()
        and lease.get("run_id") in runs
        and not any(r.get("outcome") == "pending" for r in state.get("receipts", []))
    ):
        response = await ticket_client.request(
            "POST",
            f"/work/{ticket}/goal",
            json={
                "action": "release",
                "revision": state["revision"],
                "run_id": lease["run_id"],
                "fence": lease["fence"],
            },
        )
        if response.status_code < 300:
            state = response.json()
            log.warning("goal_recover ticket=%s released=%s", ticket, lease["run_id"][:8])
    return state


async def reconcile_receipts(ticket: str, call_ids: list[str]) -> list[str]:
    """Explicit operator settlement of journaled results; never replay a tool body."""
    if not call_ids or len(call_ids) > 128 or len(set(call_ids)) != len(call_ids):
        raise GoalError("Select unique journal call IDs explicitly.")
    await fresh_credentials()
    path = Path(settings.feed_db_path).with_name("goal-receipts.sqlite")
    receipts = []
    with sqlite3.connect(path.as_uri() + "?mode=ro", uri=True) as conn:
        for call_id in call_ids:
            rows = conn.execute(
                "SELECT body FROM receipts WHERE ticket=? AND call=?", (ticket, call_id)
            ).fetchall()
            if len(rows) != 1:
                raise GoalError("Expected exactly one retained receipt for each selected call.")
            receipts.append(json.loads(rows[0][0]))
    settled = []
    for stored in receipts:
        # A journal written before the cap carries the raw count: replay what the server
        # takes, but the retained bytes stay as written (journal() refuses a changed body).
        receipt = shaped(stored)
        response = await ticket_client.request("GET", f"/work/{ticket}/goal")
        response.raise_for_status()
        state = response.json()["goal"]
        prepared = next((r for r in state["receipts"] if r["call_id"] == receipt["call_id"]), None)
        if prepared != receipt:
            if (
                prepared is None
                or prepared["outcome"] != "pending"
                or any(
                    prepared[k] != receipt[k]
                    for k in ("call_id", "run_id", "fence", "tool", "input_sha256")
                )
            ):
                raise GoalError("Journal conflicts with server; manual investigation required.")
            response = await ticket_client.request(
                "POST",
                f"/work/{ticket}/goal",
                json={
                    "action": "record_receipt",
                    "revision": state["revision"],
                    "receipt": receipt,
                },
            )
            response.raise_for_status()
        # Confirm exact bytes after a successful or previously acknowledged commit.
        response = await ticket_client.request("GET", f"/work/{ticket}/goal")
        response.raise_for_status()
        if receipt not in response.json()["goal"]["receipts"]:
            raise GoalError("Receipt readback mismatch; retain local journal.")
        journal(ticket, stored, committed=True)
        settled.append(receipt["call_id"])
    return settled


async def begin() -> None:
    current().loop.admission = None
    if not settings.goals_enabled or current().private_research:
        return
    if ticket_client.backend() != "control-plane":
        raise GoalError("Goal execution requires the public control-plane ticket backend.")
    await fresh_credentials()
    response = await ticket_client.find_for_thread(current().thread_id)
    response.raise_for_status()  # Unlike prompt context lookup, admission must fail closed.
    items = response.json()
    if not items:
        return
    ticket = items[0]["id"]
    response = await ticket_client.request("GET", f"/work/{ticket}/goal")
    response.raise_for_status()
    state = response.json().get("goal")
    if state is None or state.get("state") in {GoalState.PLANNING, GoalState.CANCELLED}:
        # A plan still under discussion is ordinary conversation: no lease, no admission.
        return
    lease = state.get("lease")
    if (lease and lease.get("expires_at", 0) > time.time()) or any(
        r.get("outcome") == "pending" for r in state.get("receipts", [])
    ):
        # A run of ours that halted or died: settle it from the journal; anything else
        # still refuses at acquire, as before.
        state = await recover(ticket, state)
    if state.get("budgeted", True):
        seconds = state["max_seconds"] - state["reserved_seconds"]
        if settings.goal_run_seconds:
            seconds = min(settings.goal_run_seconds, seconds)
        # The whole remaining call budget by default: a fixed slice per run was spent
        # within a minute by three-call batches, and bookkeeping tools count too.
        calls = state["max_calls"] - state["reserved_calls"]
        if settings.goal_run_calls:
            calls = min(settings.goal_run_calls, calls)
    else:
        seconds, calls = 86400, 0  # Expiring ownership lease, not a spending reservation.
    if seconds < 10 or (state.get("budgeted", True) and calls <= 0):
        raise GoalError("Goal budget exhausted; human review is required.")
    run = Run(ticket, state, time.monotonic() + seconds)
    await run.command("acquire", run_id=uuid.uuid4().hex, calls=calls, seconds=seconds)
    LIVE.add(run.state["lease"]["run_id"])
    current().loop.goal_run = run
    if settings.goal_facts_preload:
        goal_facts.preload(current().loop, ticket)
    current().loop.admission = Admission(
        ticket=ticket,
        request=current().request_id,
        run=run.state["lease"]["run_id"],
        revision=run.state["revision"],
        decision="granted",
    )
    # Run acknowledgement does not assert that the goal or any criterion is complete.
    for wake in run.state["wakeups"]:
        if not wake["acknowledged"] and wake["not_before"] <= time.time():
            await run.command("acknowledge", id=wake["id"], **run.lease())


async def resume() -> None:
    run = current().loop.goal_run
    if run is None:
        return
    await fresh_credentials()
    response = await ticket_client.request("GET", f"/work/{run.ticket}/goal")
    response.raise_for_status()
    state = response.json()["goal"]
    if (
        run.halted
        or time.monotonic() >= run.deadline
        or state != run.state
        or response.json()["ticket_status"] != "open"
    ):
        raise GoalError("Goal changed or lease expired while awaiting approval; start a new turn.")


def active_run():
    """The live goal run of this request, or None outside one."""
    try:
        run = current().loop.goal_run
    except RuntimeError:
        return None
    return None if run is None or run.halted else run


def remaining() -> float:
    run = current().loop.goal_run
    if run is not None and run.halted:
        return 0.0
    return max(0.0, run.deadline - time.monotonic() - 5) if run else float("inf")


def stop_reason() -> str | None:
    run = current().loop.goal_run
    if run is None:
        return None
    if run.halted:
        return "goal_reconciliation"
    if remaining() <= 0:
        return "goal_time"
    if run.state.get("budgeted", True) and run.state["lease"]["calls_left"] <= 0:
        return "goal_calls"
    return None


def projections(observations) -> list[dict]:
    result = []
    for observation in observations:
        if (
            observation.status != "valid"
            or not observation.complete
            or observation.provider
            not in {
                "nvd",
                "first",
                "cisa",
                "gleif",
                "google_maps",
                "google_flights",
                "youtube",
                "fred",
                "harness",
            }
        ):
            continue
        for predicate, arguments in observation.facts:
            result.append(
                {
                    "observation_id": f"{observation.observation_id}:{predicate}",
                    "provider": observation.provider,
                    "subject": observation.subject,
                    "contract_sha256": observation.contract_sha256,
                    "input_sha256": observation.input_sha256,
                    "output_sha256": observation.output_sha256,
                    "observed_at": int(datetime.fromisoformat(observation.observed_at).timestamp()),
                    "predicate": predicate,
                    "arguments": list(arguments),
                }
            )
    return result


# The control plane refuses a receipt reporting more observations than this (goal.rs,
# "invalid call receipt"). The count is an audit summary, not the observations themselves,
# which the loop keeps in full; so a data-heavy call reports the cap, never a refusal that
# halts the run and leaves a receipt no reconcile can ever replay.
RECEIPT_OBSERVATIONS_CAP = 128


def shaped(receipt: dict) -> dict:
    """`receipt` as the control plane will accept it: the observation count capped."""
    count = receipt.get("observation_count")
    if isinstance(count, int) and count > RECEIPT_OBSERVATIONS_CAP:
        return {**receipt, "observation_count": RECEIPT_OBSERVATIONS_CAP}
    return receipt


async def execute(name, args, use_id, function, observations):
    from . import tools

    try:
        run = current().loop.goal_run
    except RuntimeError:
        run = None
    if run is None:
        return await function(**args)
    if run.halted:
        raise GoalError("Goal paused: receipt or admission requires reconciliation.")
    if remaining() <= 0:
        raise GoalBudgetExhausted("Goal lease time exhausted; no tool executed.")
    call_id = evidence.digest([run.lease()["run_id"], use_id or uuid.uuid4().hex])
    receipt = {
        "call_id": call_id,
        **run.lease(),
        "tool": name,
        "input_sha256": evidence.digest(args),
    }
    await run.command("prepare_call", **receipt)
    try:
        result = await asyncio.wait_for(function(**args), timeout=remaining())
    except BaseException as exc:
        # Preserve ambiguity, never retry the tool body after a failed receipt write.
        await run.record(
            {
                **receipt,
                "output_sha256": evidence.digest({"exception": type(exc).__name__}),
                "outcome": "unknown",
                "observation_count": len(observations),
                "evidence": [],
            },
        )
        run.halted = True
        raise
    outcome = tools.outcome_of(result)
    await run.record(
        {
            **receipt,
            "output_sha256": evidence.digest(str(result)),
            "outcome": outcome
            if outcome in {"ok", "empty", "error", "bad_args", "denied", "unavailable"}
            else "error",
            "observation_count": len(observations),
            "evidence": projections(observations) if outcome == "ok" else [],
        },
    )
    return result


async def end() -> None:
    """The run is over, however it ended (the turn's finally, a resumed turn, a wrap-up):
    keep what it recorded for the ticket's later runs, then release the lease."""
    run = current().loop.goal_run
    if run is None:
        from . import thread_memory

        thread_memory.end()  # an ordinary thread keeps what this message recorded
        return
    goal_facts.remember(run.ticket, run.lease()["run_id"], current().loop)
    LIVE.discard(run.lease()["run_id"])
    if run.halted:
        # Our own receipt was journaled before the commit failed: commit it now with the
        # current revision and release the lease, so the goal is not wedged for a day.
        try:
            await recover(run.ticket, own=run.lease())
        except (GoalError, httpx.HTTPError) as exc:
            log.warning("goal_recover failed ticket=%s kind=%s", run.ticket, type(exc).__name__)
        return
    with contextlib.suppress(GoalError):
        await run.command("release", **run.lease())
    if run.close_after:
        try:
            r = await ticket_client.close(run.ticket, **run.close_after)
            log.info("goal_close_after ticket=%s status=%s", run.ticket, r.status_code)
        except httpx.HTTPError as exc:
            log.warning("goal_close_after failed ticket=%s kind=%s", run.ticket, type(exc).__name__)
