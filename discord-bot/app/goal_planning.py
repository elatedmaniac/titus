"""Drafting a goal's milestone plan with the owner, in Discord, before any work starts.

The flow is conversational: `/goal plan` has the model propose milestones and the
questions it needs answered, the bot posts them in the ticket's thread, the owner
discusses them there (the agent revises with `goal_plan`, or the **Revise plan** button
takes written feedback and redrafts), and the **Approve plan** button adopts it. Only an
adopted plan can run. Nothing here grants a
tool approval or asserts completion.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from pydantic import BaseModel, Field

import time

from . import reports, tools
from .goal_state import GoalState


log = logging.getLogger("discord-bot.goal-planning")

STATUS_MARK = {
    "pending": "▫️",
    "active": "🔄",
    "done": "✅",
    "blocked": "⛔",
    "skipped": "⏭️",
}


class Plan(BaseModel):
    """What the model proposes; validated again by the control plane."""

    milestones: list[str] = Field(min_length=1, max_length=16)
    questions: list[str] = Field(default_factory=list, max_length=8)
    # One per question, in order: the answer the planner would give if the owner has no
    # preference ("" when it has none). Folded into the question text for the store.
    recommendations: list[str] = Field(default_factory=list, max_length=8)
    assumptions: list[str] = Field(default_factory=list, max_length=8)


RECOMMENDED = " — recommended: "


def fold(question: str, recommendation: str) -> str:
    """A question and its recommended answer as the one string the store keeps (≤300)."""
    q = " ".join(question.split())
    r = " ".join((recommendation or "").split())
    if not r:
        return q[:300]
    return (q + RECOMMENDED + r)[:300]


def split_question(folded: str) -> tuple[str, str]:
    """The question text and its recommended answer ("" if none) from a stored question."""
    text, sep, rec = str(folded).partition(RECOMMENDED)
    return (text.strip(), rec.strip()) if sep else (str(folded).strip(), "")


PLAN_PROMPT = """You are planning a long-running research task for a small private lab.
Turn the ticket below into an ordered list of milestones the owner can discuss before
the work starts. A milestone is one checkable step with a visible result (a dataset
sourced and normalised, a graph populated with counts, a map produced, a written
analysis). Order them so each builds on the last; 3 to 8 is typical, never more than 16.
Keep each milestone to one or two sentences and name the source or artifact where known.
Then list the questions the owner must answer for the plan to be right: scope, sources
that are acceptable, formats, deadlines, what to leave out. Ask only what changes the
plan; at most 8. For each question, in the same order, give in `recommendations` the answer
you would go with if the owner has no preference, one short phrase ("" if you have none): the
owner accepts or edits it. State the assumptions you made where you did not ask.
Respect the ticket's constraints. Do not invent data or sources; a milestone may say
"find a public source for X" when none is known. Write for Discord: plain sentences."""


def _ticket_text(ticket: dict[str, Any]) -> str:
    lines = [
        f"Ticket {ticket.get('id', '')}: {ticket.get('summary', '')}",
        f"Done when: {ticket.get('exit_criteria', '')}",
    ]
    if ticket.get("constraints"):
        lines.append("Constraints: " + "; ".join(str(c) for c in ticket["constraints"]))
    pack = tools._ticket_context(ticket)
    if pack:
        lines.append("\nWhat the agent knows so far:\n" + pack[:2400])
    return "\n".join(lines)


REVISE_PROMPT = """The owner has read the current plan and asks for changes. Produce the
whole revised plan. Keep every milestone the owner did not object to word for word, so
progress recorded on it is kept; change, add, remove or reorder only what the feedback
calls for. Drop questions the feedback answers (answers may arrive as "question: answer" pairs); ask new
ones only if the change needs them."""


def _current_text(goal: dict[str, Any]) -> str:
    lines = ["The current proposed plan:"]
    for i, c in enumerate(goal.get("criteria", []), 1):
        if c.get("kind") == "human":
            lines.append(f"{i}. {c.get('description', '')}")
    if goal.get("questions"):
        lines.append("Open questions: " + " | ".join(goal["questions"]))
    return "\n".join(lines)


# Drafting runs in short, separate calls so no one generation can run away (TKT-0021: one
# 16,384-token call, seven minutes, nothing usable). A brief longer than BRIEF_CHARS is
# summarised first rather than cut. The outline call names the milestones in a few words and
# asks the questions; each milestone is then written by its own call that sees only the
# ticket, the outline and its own title. What a call writes is kept and its context is
# dropped: a failed milestone falls back to its title instead of failing the plan.
BRIEF_CHARS = 1500

OUTLINE_PROMPT = (
    PLAN_PROMPT
    + """

This call is the outline: give each milestone as a short title of at most twelve words
(a later step writes each one out). Questions, recommendations and assumptions are final."""
)

MILESTONE_PROMPT = """You are writing out one milestone of a research plan for a small private
lab. You get the ticket, the whole outline, and the one milestone title to write. Write that
milestone as one or two plain sentences: the checkable step and its visible result, naming
the source or artifact where known. Stay inside that milestone; the others are written
separately. Do not invent data or sources; say "find a public source for X" when none is
known."""

BRIEF_PROMPT = """Summarise the owner's brief for a research planner in at most 1,200
characters. Keep every requirement, constraint, named source, place, date, number and
exclusion; drop pleasantries and repetition. Plain sentences, no preamble."""


REVISE_OUTLINE = """For a milestone of the current plan you keep unchanged, write only "=N"
(N is its number in the current plan) instead of a title: it is copied over word for word with
its recorded progress. Give a short title only for a milestone that is new or changed."""

KEEP = re.compile(r"^=\s*(\d{1,2})$")


class Milestone(BaseModel):
    text: str


class Brief(BaseModel):
    summary: str


async def _ask(model: Any, cls: type[BaseModel], text: str, prompt: str) -> Any:
    out = None
    messages = [{"role": "user", "content": [{"text": text}]}]
    async for event in model.structured_output(cls, messages, system_prompt=prompt):
        out = event.get("output", out)
    return out if isinstance(out, cls) else None


async def _brief(brief: str, model: Any) -> str:
    """The brief, or its summary when it is too long to hand on whole."""
    brief = brief.strip()
    if len(brief) <= BRIEF_CHARS:
        return brief
    try:
        out = await _ask(model, Brief, brief[:20_000], BRIEF_PROMPT)
    except Exception as exc:  # noqa: BLE001 -- fall back to the cut brief
        log.warning("goal_plan brief summary failed kind=%s", type(exc).__name__)
        out = None
    summary = " ".join(out.summary.split())[:BRIEF_CHARS] if out else ""
    log.info("goal_plan brief summarised chars=%d->%d", len(brief), len(summary))
    return summary or brief[:BRIEF_CHARS]


CONTENT_FAILURES = {"LengthFinishReasonError", "ValidationError", "ValueError", "JSONDecodeError"}


async def _milestone(model: Any, base: str, outline: list[str], title: str) -> str:
    text = (
        base
        + "\n\nThe outline:\n"
        + "\n".join(f"{i}. {t}" for i, t in enumerate(outline, 1))
        + f"\n\nMilestone to write: {title}"
    )
    try:
        out = await _ask(model, Milestone, text, MILESTONE_PROMPT)
    except Exception as exc:
        # A content failure (the call ran out of tokens, or its output did not parse) falls
        # back to the title; anything else (an outage, a refused credential) fails the
        # draft, so a plan of bare titles is never recorded as if it were written out.
        if type(exc).__name__ not in CONTENT_FAILURES:
            raise
        log.warning("goal_plan milestone failed kind=%s title=%s", type(exc).__name__, title)
        return title
    written = " ".join(out.text.split()) if out else ""
    return written or title


async def draft(
    ticket: dict[str, Any],
    brief: str,
    model: Any,
    *,
    current: dict[str, Any] | None = None,
    outline_model: Any = None,
) -> Plan:
    """The proposal the owner then discusses, in short structured calls, no tools. With
    `current`, the brief is the owner's feedback and the draft is a revision of that plan;
    milestones the revision keeps word for word are not rewritten."""
    base = _ticket_text(ticket)
    brief = await _brief(brief, model)
    text = base
    prompt = OUTLINE_PROMPT
    existing: list[str] = []
    if current is not None:
        text += "\n\n" + _current_text(current)
        prompt += "\n\n" + REVISE_PROMPT + "\n\n" + REVISE_OUTLINE
        existing = [
            str(c.get("description", ""))
            for c in current.get("criteria", [])
            if c.get("kind") == "human"
        ]
        if brief:
            text += f"\n\nThe owner asks to change: {brief}"
    elif brief:
        text += f"\n\nThe owner adds: {brief}"
    out = await _ask(outline_model or model, Plan, text, prompt)
    if out is None:
        raise ValueError("The model returned no plan; try again with a short brief.")
    # Each entry is a kept milestone (its current text, word for word) or a title to write.
    entries: list[tuple[bool, str]] = []
    for m in out.milestones:
        m = " ".join(m.split())
        keep = KEEP.match(m)
        if keep and 1 <= int(keep.group(1)) <= len(existing):
            entries.append((True, existing[int(keep.group(1)) - 1]))
        elif m in existing:
            entries.append((True, m))
        elif m and not keep:
            entries.append((False, m[:500]))
    entries = entries[:16]
    if not entries:
        raise ValueError("The model returned no milestones; try again with a short brief.")
    titles = [t for _, t in entries]
    # A revision's change request is not passed on: it names milestones by the current
    # plan's numbers, which the writers do not see, and the outline already carries it.
    context = base + (f"\n\nThe owner's brief: {brief}" if brief and current is None else "")
    milestones = []
    for kept, title in entries:
        if kept:
            milestones.append(title)  # unchanged: its recorded progress must survive
        else:
            milestones.append((await _milestone(model, context, titles, title))[:500])
    recs = list(out.recommendations or []) + [""] * len(out.questions)
    pairs = [(q, r) for q, r in zip(out.questions, recs, strict=False) if q.strip()][:8]
    return Plan(
        milestones=milestones,
        questions=[fold(q, r) for q, r in pairs],
        recommendations=[" ".join(r.split())[:300] for _, r in pairs],
        assumptions=[" ".join(a.split())[:300] for a in out.assumptions if a.strip()][:8],
    )


SETTLED = {"done", "skipped"}
# The control plane's ceiling for an observation's age (goal.rs validate): seven days. A
# report settles its criterion for that long after release; completion is proposed well within.
MAX_OBSERVATION_AGE = 604800


def report_criterion(ticket_id: str) -> dict[str, Any]:
    """The Observation criterion a report milestone gets beside it: settled by the evidence
    report_publish leaves on its receipt, never by a note (goal.rs matches every field)."""
    return {
        "kind": "observation",
        "provider": reports.CONTRACT.provider,
        "predicate": "report_published",
        "subject": ticket_id,
        "arguments": [ticket_id, reports.ARTIFACT],
        "contract_sha256": reports.CONTRACT_SHA256,
        "max_age_seconds": MAX_OBSERVATION_AGE,
    }


def criteria(
    plan: Plan, ticket_id: str, current: dict[str, Any] | None = None
) -> list[dict[str, Any]]:
    """The plan's milestones as the store takes them, humans first so their numbers are the
    ones the model and the run prompt use; a report milestone adds the observation criterion
    after them. A milestone whose text `current` already has keeps its status and note."""
    kept = {
        c.get("description"): c
        for c in (current or {}).get("criteria", [])
        if c.get("kind") == "human"
    }
    out: list[dict[str, Any]] = [
        dict(kept.get(m) or {"kind": "human", "description": m}) for m in plan.milestones
    ]
    if any(tools.REPORT_WORDS.search(m) for m in plan.milestones):
        out.append(report_criterion(ticket_id))
    return out


def observed_by(criterion: dict[str, Any], goal: dict[str, Any], now: float) -> list[str]:
    """The ids of the goal's evidence that settle an observation criterion right now: the
    control plane's candidates() rule, so the bot and the store agree."""
    if criterion.get("kind", "human") == "human":
        return []
    return [
        e["observation_id"]
        for e in goal.get("evidence") or []
        if e.get("provider") == criterion.get("provider")
        and e.get("predicate") == criterion.get("predicate")
        and e.get("subject") == criterion.get("subject")
        and e.get("arguments") == criterion.get("arguments")
        and e.get("contract_sha256") == criterion.get("contract_sha256")
        and isinstance(e.get("observed_at"), int)
        and e["observed_at"] <= now
        and now - e["observed_at"] <= int(criterion.get("max_age_seconds", 0))
    ]


def settled(criterion: dict[str, Any], goal: dict[str, Any], now: float | None = None) -> bool:
    """A human milestone is settled by its status; an observation one by evidence."""
    if criterion.get("kind", "human") == "human":
        return criterion.get("status", "pending") in SETTLED
    return bool(observed_by(criterion, goal, time.time() if now is None else now))


# Discord takes 2000 characters a message; the bot's replies stop at 1900 (data_commands.reply).
MESSAGE = 1900


def pages(text: str, limit: int = MESSAGE) -> list[str]:
    """The text as messages of at most `limit` characters, split between lines so a milestone
    and its note stay together; a single line longer than the limit is split at the limit.
    Joined back with newlines they are the text. /goal status on TKT-0020 (seven milestones
    with 500-character notes) ran past one message and was cut mid-word until 2026-10-31."""
    out: list[str] = []
    current = ""
    for line in text.split("\n"):
        while len(line) > limit:
            if current:
                out.append(current)
                current = ""
            out.append(line[:limit])
            line = line[limit:]
        joined = line if not current else f"{current}\n{line}"
        if len(joined) > limit:
            out.append(current)
            current = line
        else:
            current = joined
    if current or not out:
        out.append(current)
    return out


def render(ticket_id: str, goal: dict[str, Any], assumptions: list[str] | None = None) -> str:
    """The plan as text: milestones with status and their notes, then the questions. It can
    run past one message; callers send it with pages()."""
    state = goal.get("state", GoalState.PLANNING)
    heads = {
        GoalState.PLANNING: f"**Proposed plan for {ticket_id}** — approve or revise it with the buttons "
        "below, or reply in this thread to discuss it.",
        GoalState.READY: f"**Plan for {ticket_id}** (adopted; "
        + (
            "the bot runs milestones here on its own)"
            if goal.get("unattended")
            else "paused: send a message or `/goal start`)"
        ),
        GoalState.RUNNING: f"**Plan for {ticket_id}** (a run is in progress)",
        GoalState.COMPLETION_PROPOSED: f"**Plan for {ticket_id}** (completion proposed; review it)",
        GoalState.CANCELLED: f"**Plan for {ticket_id}** (cancelled)",
    }
    if set(heads) != set(GoalState):  # a new state must get its own heading
        raise RuntimeError(f"goal_planning.render has no heading for {set(GoalState) - set(heads)}")
    head = heads.get(state, f"**Plan for {ticket_id}** ({state})")
    lines = [head, ""]
    now = time.time()
    for i, c in enumerate(goal.get("criteria", []), 1):
        if c.get("kind") != "human":
            done = settled(c, goal, now)
            lines.append(
                f"{i}. {'✅' if done else '▫️'} 🧾 evidence: {c.get('provider', '')} "
                f"{c.get('predicate', '')} for {c.get('subject', '')}"
                + (" — on file" if done else " — settled only by report_publish")
            )
            continue
        mark = STATUS_MARK.get(c.get("status", "pending"), "▫️")
        line = f"{i}. {mark} {c.get('description', '')}"
        if c.get("note"):
            line += f"\n   ↳ {c['note']}"
        lines.append(line)
    questions = goal.get("questions") or []
    if questions:
        lines += ["", "**Questions for you:**"]
        for q in questions:
            text, rec = split_question(q)
            lines.append(f"- {text}" + (f" *(recommended: {rec})*" if rec else ""))
    if assumptions:
        lines += ["", "**Assumptions made:**"]
        lines += [f"- {a}" for a in assumptions]
    if state == GoalState.PLANNING:
        lines += [
            "",
            "Nothing runs until the plan is approved. `/goal status` brings the buttons back.",
        ]
    return "\n".join(lines)
