"""Unattended milestone runs on an adopted plan.

After the owner adopts a plan, the bot starts runs in the ticket's thread on its own: one
run per poll, each told to take the next milestone. Every run goes through the same gate
as a Discord message (identity, tier, channel, revocations), the same goal admission and
lease, and the same approval cards, which wait `goal_approval_timeout_seconds`. It stops
by itself when a milestone is blocked (the owner is asked in the thread and the next
owner message resumes it), when every milestone is settled, when runs stop making
progress, when the run cap is reached, or when the owner pauses with `/goal pause`.

The runs form a loop (observe, orient, decide, act): each run's claim check leaves a summary
(`LoopState.review`), its failed claims become the next run's observation, and whether the
loop goes on is decided by the Datalog program `reasoner/loop.mg` over what the worker
observed (runs, failed claims now and before, idle streak, remaining budget, milestones).
The rule that stopped it is posted to the owner.

The registry here is bot-local bookkeeping (which Discord member adopted which ticket in
which thread); whether runs are allowed is the control plane's `unattended` flag.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
from pathlib import Path
import sqlite3
import time
from types import SimpleNamespace
from typing import Any
import uuid

import discord
import httpx

from . import (
    goal_facts,
    goal_planning,
    goal_runtime,
    goal_steps,
    mangle,
    runbooks,
    ticket_client,
    tools,
    turn_record,
)
from .goal_state import GoalState
from .config import settings
from .context import RequestContext, bind

# The clock, as module attributes tests patch instead of rewriting rows.
_now = time.time
_monotonic = time.monotonic


log = logging.getLogger("discord-bot.goal-worker")

SETTLED = goal_planning.SETTLED
PROMPT = (
    "Unattended run {n} on the adopted plan for {ticket}. Nobody is typing: continue the "
    "plan without waiting. Start from the ticket's handoff and the plan above, not from "
    "memory. Take the first milestone that is active, else the first pending one: mark it "
    "active with goal_milestone, do the work, and as you go record what you have "
    "established with goal_milestone(active, note=...). When its check passes mark it done "
    "with its evidence; if the owner must decide, mark it blocked with exactly what you "
    "need. You have about {turns} model turns; near the cap the harness will stop research "
    "and ask you to record the milestone state and a ticket_handoff, so never leave either "
    "for the end. Do only that one milestone in this run. The ticket's notes and history are "
    "summaries, not facts: the facts on file are the research brief's premises. What a "
    "milestone needs and the brief lacks (the members behind a committee, a vote) is looked "
    "up again with the tool that records it, never searched for in the ticket."
)


def connect() -> sqlite3.Connection:
    path = Path(settings.feed_db_path).with_name("goal-unattended.sqlite")
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("""CREATE TABLE IF NOT EXISTS adopted(
        ticket TEXT PRIMARY KEY, discord_id TEXT NOT NULL, thread_id TEXT NOT NULL,
        runs INTEGER NOT NULL DEFAULT 0, idle INTEGER NOT NULL DEFAULT 0,
        fingerprint TEXT NOT NULL DEFAULT '', next_at REAL NOT NULL DEFAULT 0,
        adopted_at REAL NOT NULL)""")
    have = {r[1] for r in conn.execute("PRAGMA table_info(adopted)")}
    for name, ddl in (
        ("dm_id", "TEXT NOT NULL DEFAULT ''"),
        ("last_review", "TEXT NOT NULL DEFAULT ''"),  # the previous run's claim-check summary
        (
            "last_facts",
            "INTEGER NOT NULL DEFAULT -1",
        ),  # facts the previous run recorded; -1 unknown
        ("blocked_sha", "TEXT NOT NULL DEFAULT ''"),  # the block the owner was last asked about
    ):
        if name not in have:
            # Column names and types from the literal tuple above; SQLite cannot bind an
            # identifier.
            # nosemgrep: python.lang.security.audit.formatted-sql-query.formatted-sql-query
            conn.execute(f"ALTER TABLE adopted ADD COLUMN {name} {ddl}")
    return conn


def register(ticket: str, discord_id: str, thread_id: str, dm_id: str = "") -> None:
    """Called at adoption or resumption: counters start again from zero. `thread_id` is
    where the goal was adopted (admission and the ticket binding); `dm_id` is the owner's
    DM, where runs, approvals and updates are delivered (resolved at run time if empty)."""
    with connect() as conn, conn:
        conn.execute(
            "INSERT OR REPLACE INTO adopted(ticket,discord_id,thread_id,dm_id,adopted_at) VALUES(?,?,?,?,?)",
            (ticket, discord_id, thread_id, dm_id, _now()),
        )


def forget(ticket: str) -> None:
    with connect() as conn, conn:
        conn.execute("DELETE FROM adopted WHERE ticket=?", (ticket,))


def nudge(discord_id: str, text: str) -> str | None:
    """A DM from a goal owner is guidance for a run: name the ticket it goes to and make
    the next run start now. None when this person has no unattended goal; "?" when
    several and the message names none (`TKT-0017: ...` picks one)."""
    mine = [e for e in registered() if e["discord_id"] == discord_id]
    if not mine:
        return None
    upper = text.upper()
    named = [e for e in mine if e["ticket"] in upper]
    chosen = named[0] if named else mine[0] if len(mine) == 1 else None
    if chosen is None:
        return "?"
    _update(chosen["ticket"], next_at=0)
    return chosen["ticket"]


async def wake(ticket: str, discord_id: str) -> bool:
    """The goal's owner left feedback or a comment on the ticket page: the next run starts
    now instead of after the gap, and reads it (what `nudge` does for a DM). False when this
    person has no unattended goal on the ticket, or no run can start (the plan is not
    approved, a milestone waits on an answer, a run is in progress, runs are paused or at
    their cap); what they wrote then waits for the next turn. Called under the caller's
    bound context."""
    entry = next(
        (e for e in registered() if e["ticket"] == ticket and e["discord_id"] == str(discord_id)),
        None,
    )
    if entry is None or entry["runs"] >= settings.goal_unattended_max_runs:
        return False
    goal, status = await _goal(ticket)
    if runnable(goal, status, _now()) is not None:
        return False
    _update(ticket, next_at=0)
    log.info("unattended woken ticket=%s", ticket)
    return True


def registered() -> list[dict[str, Any]]:
    with connect() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM adopted ORDER BY next_at,ticket")]


# What a run may change on its registry row; the key and the adoption fields are not here.
_UPDATABLE = frozenset(
    {"runs", "idle", "next_at", "dm_id", "last_review", "last_facts", "blocked_sha"}
)


def _update(ticket: str, **fields: Any) -> None:
    if unknown := fields.keys() - _UPDATABLE:
        raise ValueError(f"not an updatable column: {sorted(unknown)}")
    keys = ", ".join(f"{k}=?" for k in fields)
    with connect() as conn, conn:
        # Column names are checked against _UPDATABLE above; values are bound.
        sql = f"UPDATE adopted SET {keys} WHERE ticket=?"  # noqa: S608
        conn.execute(sql, (*fields.values(), ticket))


def next_milestone(goal: dict[str, Any]) -> tuple[int, int, dict[str, Any]] | None:
    """The milestone a run will take, as the run prompt says: the first active one, else the
    first pending one. (1-based index, count of milestones, the criterion), or None."""
    human = [c for c in goal.get("criteria", []) if c.get("kind", "human") == "human"]
    for want in ("active", "pending"):
        for i, c in enumerate(human, 1):
            if c.get("status", "pending") == want:
                return i, len(human), c
    return None


def start_line(n: int, ticket: str, goal: dict[str, Any]) -> str:
    """The ▶️ post: which milestone this run takes, so the owner can follow along."""
    head = f"▶️ Unattended run {n} on `{ticket}` starting"
    target = next_milestone(goal)
    if target is None:
        return f"{head} (no open milestone)."
    i, k, c = target
    how = " (continuing)" if c.get("status") == "active" else ""
    return (
        f"{head} · milestone {i} of {k}{how}: {goal_steps.fit(str(c.get('description', '')), 160)}"
    )


_STOP_PHRASE = {
    "throttled": "stopped after repeating the same search",
    "max_iterations": "hit its turn cap",
    "end_turn": "finished its work for this run",
    "abandoned": "was abandoned",
    "crashed": "crashed",
}


def run_summary(
    n: int,
    ticket: str,
    result: Any,
    before: tuple[dict[str, Any], dict[str, Any]],
    after: tuple[dict[str, Any] | None, dict[str, Any]],
    review: dict[str, Any] | None,
) -> str:
    """The ⏹️ post, built by the harness from recorded state, never from the model's prose:
    how the run ended, which milestones it moved, whether it left a handoff, and what the
    claim check found."""
    stop = getattr(result, "stop_reason", None) if result is not None else None
    turns = getattr(result, "turns", None) if result is not None else None
    ended = _STOP_PHRASE.get(stop or "", "ended without an answer" if result is None else "ended")
    if turns:
        ended += f" after {turns} turn{'s' if turns != 1 else ''}"
    goal0, ticket0 = before
    goal1, ticket1 = after
    moves = []
    was = [c for c in goal0.get("criteria", []) if c.get("kind", "human") == "human"]
    now = [c for c in (goal1 or {}).get("criteria", []) if c.get("kind", "human") == "human"]
    for i, (a, b) in enumerate(zip(was, now, strict=False), 1):
        s0, s1 = a.get("status", "pending"), b.get("status", "pending")
        note = (b.get("note") or "") != (a.get("note") or "")
        if s0 != s1:
            moves.append(f"milestone {i}: {s0} → {s1}" + (", note updated" if note else ""))
        elif note:
            moves.append(f"milestone {i}: note updated")
    changes = "; ".join(moves) if moves else "no milestone change"
    handoff = (
        "handoff recorded"
        if str(ticket1.get("checkpoint") or "") != str(ticket0.get("checkpoint") or "")
        else "no new handoff"
    )
    claims = (review or {}).get("claims") or 0
    failed = len((review or {}).get("failed") or [])
    if (review or {}).get("timed_out"):
        checked = "claim check timed out"
    elif not claims:
        checked = "no checkable claims"
    else:
        checked = f"{claims} claims checked, {failed} not established"
    return f"⏹️ Run {n} on `{ticket}` {ended} · {changes} · {handoff} · {checked}"


def fingerprint(goal: dict[str, Any], ticket: dict[str, Any]) -> str:
    """What a run must change to count as progress: a milestone status or note, or the
    handoff. A milestone that spans runs shows progress through its note."""
    marks = ",".join(
        f"{c.get('status', '')}:{(c.get('note') or '')[:120]}" for c in goal.get("criteria", [])
    )
    handoff = str(ticket.get("checkpoint") or "")[:200]
    return f"{marks}|{handoff}|{len(goal.get('evidence') or [])}"


def runnable(goal: dict[str, Any] | None, ticket_status: str, now: float) -> str | None:
    """None when a run may start; otherwise why not (a word for the log)."""
    if goal is None:
        return "no-goal"
    if ticket_status not in {"open", "blocked"}:
        return "ticket-closed"
    lease = goal.get("lease")
    if lease and lease.get("expires_at", 0) > now:
        return "leased"  # a turn is live, or a dead run left its lease: recoverable, not over
    if goal.get("state") not in {GoalState.READY, GoalState.RUNNING}:
        return f"state-{goal.get('state')}"
    if not goal.get("unattended"):
        return "paused"
    criteria = goal.get("criteria", [])
    if any(c.get("kind", "human") == "human" and c.get("status") == "blocked" for c in criteria):
        return "blocked"
    # Observation criteria settle by evidence on the goal (a published report), never by a note.
    if all(goal_planning.settled(c, goal, now) for c in criteria):
        return "settled"
    return None


async def _pause(ticket: str, goal: dict[str, Any], *, settle: bool = False) -> None:
    body = {"action": "unattended", "revision": goal["revision"], "enabled": False}
    r = await ticket_client.request("POST", f"/work/{ticket}/goal", json=body)
    if r.status_code < 400 and settle:
        state = r.json()
        await ticket_client.request(
            "POST",
            f"/work/{ticket}/goal",
            json={"action": "propose_completion", "revision": state["revision"]},
        )


async def _warn_owner(bot: Any, entry: dict[str, Any], why: str) -> None:
    """One DM line when the worker drops a goal, so it never vanishes silently."""
    try:
        user = await bot.fetch_user(int(entry["discord_id"]))
        dm = await user.create_dm()
        await dm.send(
            f"⏸️ `{entry['ticket']}`: unattended runs stopped because {why}. Re-plan it in a "
            "server channel with `/goal plan item:" + entry["ticket"] + "`.",
            allowed_mentions=discord.AllowedMentions.none(),
        )
    except Exception as exc:  # noqa: BLE001 -- a notice, never a dependency
        log.warning(
            "unattended owner notice failed ticket=%s kind=%s", entry["ticket"], type(exc).__name__
        )


async def _inbox(member: Any, entry: dict[str, Any], origin: Any) -> Any:
    """The owner's DM channel, remembered once resolved; the adoption channel when DMs
    are closed to the bot (logged, so the fallback is visible)."""
    try:
        dm = await member.create_dm()
    except (discord.HTTPException, AttributeError) as exc:
        log.warning(
            "unattended dm unavailable ticket=%s kind=%s", entry["ticket"], type(exc).__name__
        )
        return origin
    if str(dm.id) != entry.get("dm_id", ""):
        _update(entry["ticket"], dm_id=str(dm.id))
    return dm


def blocked_milestone(goal: dict[str, Any] | None) -> tuple[int, str, str] | None:
    """The first blocked milestone as (number shown in the plan, text, the agent's note)."""
    for i, c in enumerate((goal or {}).get("criteria", []), 1):
        if c.get("kind") == "human" and c.get("status") == "blocked":
            return i, str(c.get("description") or ""), str(c.get("note") or "")
    return None


async def prompt_block(channel: Any, entry: dict[str, Any], goal: dict[str, Any]) -> bool:
    """Ask the owner, once per distinct block, in their DM: the milestone, the agent's
    question and an Answer button whose answer reopens the milestone (ticket_commands.
    post_block). A block already asked about is not asked again until it changes."""
    from . import ticket_commands

    found = blocked_milestone(goal)
    if found is None:
        return False
    number, text, note = found
    sha = hashlib.sha256(f"{number}|{note}".encode()).hexdigest()[:16]
    if entry.get("blocked_sha") == sha:
        return False
    await ticket_commands.post_block(
        channel, int(entry["discord_id"]), entry["ticket"], number, text, note
    )
    # Mirrored on the ticket as a question; it names nobody, so the owner or an admin answers.
    await turn_record.goal_question(entry["ticket"], number, text, note, "")
    _update(entry["ticket"], blocked_sha=sha)
    return True


async def answer_block(ticket: str, text: str, expect: int | None = None) -> tuple[int, str] | None:
    """The owner's answer to a blocked milestone, under the caller's bound context: recorded
    as a decision on the ticket, the milestone reopened (active, the note saying what the
    owner decided), the next run started now. None when nothing is blocked, or when
    `expect` names a milestone other than the blocked one (an answer given on the ticket
    page to a question about a different milestone reopens nothing)."""
    r = await ticket_client.request("GET", f"/work/{ticket}/goal")
    r.raise_for_status()
    goal = r.json().get("goal")
    found = blocked_milestone(goal)
    if found is None:
        return None
    number, description, note = found
    if expect is not None and expect != number:
        return None
    answer = " ".join(str(text).split())[:1000]
    r = await ticket_client.log(
        ticket, "decision", f"Milestone {number} asked: {note[:600]}\nOwner decided: {answer}"
    )
    r.raise_for_status()
    r = await ticket_client.request(
        "POST",
        f"/work/{ticket}/goal",
        json={
            "action": "milestone",
            "revision": goal["revision"],
            "index": number - 1,
            "status": "active",
            "note": f"Owner decided: {answer}"[:500],
        },
    )
    r.raise_for_status()
    await turn_record.goal_answer(ticket, number, answer)
    _update(ticket, next_at=0, blocked_sha="")
    log.info("unattended unblocked ticket=%s milestone=%d", ticket, number)
    return number, description


async def _pending_note(discord_id: str) -> str:
    """Approval records still waiting on this person: the usual reason runs stall."""
    from .identity import LinkClient

    try:
        records = await LinkClient().approval_list(discord_id)
    except Exception:  # noqa: BLE001 -- a note, never a dependency
        return ""
    pending = [r["id"] for r in records if r.get("state") == "pending"][:6]
    if not pending:
        return ""
    return (
        f"\nPending approvals for you: {', '.join(f'`{p}`' for p in pending)} — decide them "
        "with `/approvals`; the next run makes those calls again."
    )


def observation(previous: dict[str, Any] | None, n: int) -> str:
    """The previous run's failed claims as the next run's observation, or nothing."""
    failed = (previous or {}).get("failed") or []
    if not failed:
        return ""
    lines = "\n".join(f'- {c["verdict"]}: "{c["sentence"]}" — {c["because"]}' for c in failed)
    return (
        f"\n\nObservation from run {n - 1}: its answer made these statements that the research "
        f"did not establish:\n{lines}\nBefore new work, establish each with a tool call and "
        "record what you find, or drop it from your account of the milestone."
    )


# What the worker tells the loop program after a run, every argument an integer.
_LOOP_TAGS: dict[str, list[str]] = {
    pred: ["n"]
    for pred in (
        "run",
        "max_runs",
        "reviewed",
        "failed",
        "failed_before",
        "unchanged_streak",
        "max_idle",
        "remaining_seconds",
        "min_seconds",
        "open_milestones",
        "blocked_milestones",
        "facts_recorded",
        "facts_before",
        "lookups",
        "repeat_share",
    )
}
assert set(_LOOP_TAGS) == set(mangle.declared("loop")), "loop.mg declarations"
# When several stopping rules hold, the one reported, in this order.
_STOP_ORDER = (
    "grounded",
    "settled_unverified",
    "settled",
    "blocked",
    "budget",
    "run_cap",
    "no_progress",
    "no_evidence",
    "repetition",
)
_OUTCOME = {
    "run_cap": "run-cap",
    "no_progress": "no-progress",
    "budget": "budget",
    "no_evidence": "no-evidence",
    "repetition": "repetition",
}


def loop_facts(
    *,
    n: int,
    goal: dict[str, Any] | None,
    idle: int,
    review: dict[str, Any] | None,
    previous: dict[str, Any] | None,
    evidence: dict[str, int] | None = None,
) -> mangle.Model:
    """What the loop program decides on, as facts. `evidence` is what the run's tools left
    (`run_evidence`); absent, the run is taken to have recorded facts, so the evidence rules
    stay quiet."""
    criteria = [c for c in (goal or {}).get("criteria", []) if c.get("kind") == "human"]
    remaining = 86400
    if goal is not None and goal.get("budgeted", True) and "max_seconds" in goal:
        remaining = int(goal["max_seconds"] - goal.get("reserved_seconds", 0))
    values = {
        "run": n,
        "max_runs": settings.goal_unattended_max_runs,
        "reviewed": int(review is not None),
        "failed": len((review or {}).get("failed") or []),
        "failed_before": len((previous or {}).get("failed") or []),
        "unchanged_streak": idle,
        "max_idle": settings.goal_unattended_max_idle,
        "remaining_seconds": remaining,
        "min_seconds": max(10, settings.goal_unattended_min_seconds),
        "open_milestones": sum(not goal_planning.settled(c, goal or {}) for c in criteria),
        "blocked_milestones": sum(c.get("status") == "blocked" for c in criteria),
        "facts_recorded": (evidence or {}).get("facts_recorded", 1),
        "facts_before": (evidence or {}).get("facts_before", 1),
        "lookups": (evidence or {}).get("lookups", 0),
        "repeat_share": (evidence or {}).get("repeat_share", 0),
    }
    m = mangle.Model()
    for pred, v in values.items():
        m.add(pred, (int(v),), "worker")
    return m


def decide(model: mangle.Model) -> tuple[str | None, str, list[str]]:
    """The loop program's decision: (why it stops, the rule that said so, the facts that rule
    rested on), or (None, "", []) when the next run may start."""
    v = mangle.evaluate(model, _LOOP_TAGS.__getitem__, "loop")
    stops = {r for (r,) in v.facts.get("stop", ())}
    if not stops:
        if not v.facts.get("go_on"):
            raise mangle.EngineError("loop.mg gave neither go_on nor stop")
        return None, "", []
    reason = next(r for r in _STOP_ORDER if r in stops)
    why = v.why[("stop", (reason,))]
    facts = [f"{p}({', '.join(str(a) for a in args)})" for p, args in why.premises]
    return reason, why.rule or "", facts


# Tools that record progress or steer the run rather than look anything up: never counted
# as lookups, so their repeats (three milestone notes in one run) are not repetition.
BOOKKEEPING = runbooks.BOOKKEEPING


def run_evidence(
    loop: Any, prior: list[tuple[str, str, str, int]], facts_before: int
) -> dict[str, int]:
    """What one run's tools left, as the loop program's integers: facts recorded by this run
    (not those preloaded from earlier runs), tool calls made, and the share of those calls
    that repeated a lookup already made, earlier in this run or on this ticket before."""
    own = sum(1 for _p, _a, source in loop.facts if "/" not in source.split(" ", 1)[0])
    seen = {(tool, args) for tool, args, outcome, _n in prior if outcome in ("ok", "empty")}
    repeats = calls = 0
    for tool, args, _outcome in loop.ledger:
        if tool in BOOKKEEPING:
            continue  # recording progress is not a lookup, and repeats by design
        calls += 1
        # A call whose arguments the ledger does not show ("…") cannot be called a repeat.
        if args and args != "…" and (tool, args) in seen:
            repeats += 1
        seen.add((tool, args))
    return {
        "facts_recorded": own,
        "facts_before": facts_before if facts_before >= 0 else 1,
        "lookups": calls,
        "repeat_share": (100 * repeats) // calls if calls else 0,
    }


async def _goal(ticket: str) -> tuple[dict[str, Any] | None, str]:
    r = await ticket_client.request("GET", f"/work/{ticket}/goal")
    r.raise_for_status()
    body = r.json()
    return body.get("goal"), body.get("ticket_status", "")


async def run_once(bot: Any, entry: dict[str, Any]) -> str:
    """One unattended run for one registered ticket. Returns what happened, for the log."""
    from . import bot as gateway

    ticket = entry["ticket"]
    now = _now()
    if entry["next_at"] > now:
        return "waiting"
    if entry["runs"] >= settings.goal_unattended_max_runs:
        return "run-cap"
    channel = bot.get_channel(int(entry["thread_id"]))
    if channel is None:
        try:
            channel = await bot.fetch_channel(int(entry["thread_id"]))
        except discord.HTTPException:
            forget(ticket)
            await _warn_owner(bot, entry, "its thread is gone")
            return "thread-gone"
    guild = getattr(channel, "guild", None)
    try:
        member = await guild.fetch_member(int(entry["discord_id"])) if guild else None
    except discord.HTTPException:
        member = None
    if member is None:
        forget(ticket)
        await _warn_owner(bot, entry, "you are not a member of the channel it was adopted in")
        return "member-gone"
    rid = uuid.uuid4().hex[:12]
    # Admission and the ticket binding come from where the goal was adopted; everything
    # the run says, asks or produces goes to the owner's DM.
    message = SimpleNamespace(author=member, channel=channel, guild=guild)
    try:
        ctx = await gateway.gate(message, rid)
    except gateway.Denied as denied:
        log.warning("unattended deny ticket=%s rid=%s reason=%s", ticket, rid, denied.message)
        forget(ticket)
        return "denied"
    inbox = await _inbox(member, entry, channel)
    if inbox is not channel:
        ctx = RequestContext(**{**ctx.__dict__, "emit_file": gateway._emitter(inbox)})
    channel = inbox
    with bind(ctx):
        goal, status = await _goal(ticket)
        reason = runnable(goal, status, now)
        if reason == "leased" and goal is not None:
            # A run of ours that halted or died with the lease: settle it from the journal.
            try:
                goal = await goal_runtime.recover(ticket, goal)
            except (goal_runtime.GoalError, httpx.HTTPError) as exc:
                log.warning(
                    "unattended recover failed ticket=%s kind=%s", ticket, type(exc).__name__
                )
            reason = runnable(goal, status, now)
        if reason is not None:
            if reason in {"no-goal", "ticket-closed", "settled"} or reason.startswith("state-"):
                forget(ticket)
            if reason == "blocked" and goal is not None:
                # Found blocked before a run (the agent blocked it in a thread turn, or the
                # earlier prompt never went out): the owner is asked now, once.
                await prompt_block(channel, entry, goal)
            return reason
        assert goal is not None  # runnable() answers "no-goal" for a missing goal
        if entry["idle"] >= settings.goal_unattended_max_idle:
            await _pause(ticket, goal)
            forget(ticket)
            await channel.send(
                f"⏸️ Paused unattended runs on `{ticket}`: the last {entry['idle']} runs made no "
                "milestone progress. Reply here with guidance, then `/goal start` to resume."
                + await _pending_note(entry["discord_id"]),
                allowed_mentions=discord.AllowedMentions.none(),
            )
            return "idle-paused"
        before = (await ticket_client.request("GET", f"/work/{ticket}")).json()
        mark = fingerprint(goal, before)
        goal_before = goal
        # What earlier runs left: the lookups made (for the prompt and the repetition
        # count), the step the last handoff or active milestone note committed to, and the
        # lookups the recorded facts call for.
        prior = goal_facts.recall(ticket)
        active = next((c for c in goal.get("criteria", []) if c.get("status") == "active"), None)
        step = goal_steps.parse_step(
            str((active or {}).get("note") or "") + "\n" + str(before.get("checkpoint") or "")
        )
        called_for = goal_steps.derived(prior.facts, prior.lookups)
        # What earlier goals did on questions like this one, as a hypothesis for this run.
        held = {s["function"]["name"] for s in tools.build_tools(ctx.tier)}
        runbook_block = runbooks.block(
            str(before.get("summary") or ""), ticket=ticket, lookups=prior.lookups, held=held
        )
    # The owner's recent words are the only history: the ticket's handoff and plan carry
    # the state, and replaying a long thread of tool talk left earlier runs with nothing
    # to say (run 2 on TKT-0017 answered in 23 tokens).
    replayed = await gateway.replay(channel, None)
    history = [m for m in replayed[-20:] if m.get("role") == "user"][-4:]
    ctx.loop.unattended = True
    n = entry["runs"] + 1
    try:
        previous = json.loads(entry.get("last_review") or "null")
    except (TypeError, ValueError):
        previous = None
    _update(ticket, runs=n, next_at=_now() + 3600)  # a crash cannot loop hot
    log.info("unattended run ticket=%s rid=%s n=%d by=%s", ticket, rid, n, ctx.google_email)
    await channel.send(start_line(n, ticket, goal), allowed_mentions=discord.AllowedMentions.none())
    result = await gateway.drive(
        message,
        ctx,
        channel,
        history,
        PROMPT.format(n=n, ticket=ticket, turns=settings.goal_unattended_max_iterations)
        + observation(previous, n)
        + goal_steps.resume_note(step, prior.lookups)
        + goal_steps.advice(called_for)
        + runbook_block
        + goal_facts.note(prior),
        rid,
        _monotonic(),
    )
    with bind(ctx):
        goal, status = await _goal(ticket)
        after = (await ticket_client.request("GET", f"/work/{ticket}")).json()
        progressed = goal is not None and fingerprint(goal, after) != mark
        idle = 0 if progressed else entry["idle"] + 1
        review = ctx.loop.review
        evidence = run_evidence(ctx.loop, prior.lookups, int(entry.get("last_facts", -1)))
        runbooks.remember(ticket, str(before.get("summary") or ""))
        log.info(
            "unattended evidence ticket=%s n=%d facts=%d lookups=%d repeat_share=%d called_for=%d",
            ticket,
            n,
            evidence["facts_recorded"],
            evidence["lookups"],
            evidence["repeat_share"],
            len(called_for),
        )
        await channel.send(
            run_summary(n, ticket, result, (goal_before, before), (goal, after), review),
            allowed_mentions=discord.AllowedMentions.none(),
        )
        _update(
            ticket,
            idle=idle,
            last_review=json.dumps(review or {}),
            last_facts=evidence["facts_recorded"],
            next_at=_now() + settings.goal_unattended_gap_seconds,
        )
        gate = runnable(goal, status, _now())
        if gate is not None and gate not in ("settled", "blocked"):
            return gate
        assert goal is not None  # runnable() answers "no-goal" for a missing goal
        reason, rule, facts = decide(
            loop_facts(
                n=n, goal=goal, idle=idle, review=review, previous=previous, evidence=evidence
            )
        )
        log.info(
            "unattended loop ticket=%s n=%d decision=%s rule=%r facts=%s",
            ticket,
            n,
            reason or "go_on",
            rule,
            "; ".join(facts),
        )
        if reason in ("grounded", "settled_unverified", "settled"):
            await _pause(ticket, goal, settle=True)
            forget(ticket)
            left = (review or {}).get("failed") or []
            unverified = (
                "\nIts last answer still has "
                f"{len(left)} statement{'s' if len(left) != 1 else ''} the research did not "
                "establish:\n" + "\n".join(f'- {c["verdict"]}: "{c["sentence"]}"' for c in left)
                if reason == "settled_unverified"
                else ""
            )
            await channel.send(
                f"🏁 Every milestone of `{ticket}` is done or skipped ({rule}). Review the work "
                f"here, then close the ticket with `/ticket close` or say what is missing."
                + unverified,
                allowed_mentions=discord.AllowedMentions.none(),
            )
            return "settled"
        if reason in ("no_progress", "budget", "no_evidence", "repetition"):
            await _pause(ticket, goal)
            forget(ticket)
            await channel.send(
                f"⏸️ Paused unattended runs on `{ticket}`: {rule} ({'; '.join(facts)}). Reply "
                "here with guidance, then `/goal start` to resume."
                + await _pending_note(entry["discord_id"]),
                allowed_mentions=discord.AllowedMentions.none(),
            )
            return _OUTCOME[reason]
        if reason == "blocked":
            await prompt_block(channel, entry, goal)
            return "blocked"
        if reason == "run_cap":
            await _pause(ticket, goal)
            forget(ticket)
            await channel.send(
                f"⏸️ `{ticket}` reached {n} unattended runs. Review progress with `/goal status`; "
                "`/goal start` continues.",
                allowed_mentions=discord.AllowedMentions.none(),
            )
            return "run-cap"
    return "ran"


async def worker(bot: Any) -> None:
    await bot.wait_until_ready()
    while True:
        for entry in registered():
            try:
                outcome = await run_once(bot, entry)
            except Exception:  # noqa: BLE001 -- one ticket's failure never stops the others
                log.exception("unattended run failed ticket=%s", entry["ticket"])
                _update(entry["ticket"], next_at=_now() + 600)
                outcome = "failed"
            if outcome not in {"waiting", "paused", "blocked", "leased", "run-cap"}:
                log.info("unattended ticket=%s outcome=%s", entry["ticket"], outcome)
        await asyncio.sleep(settings.goal_unattended_poll_seconds)
