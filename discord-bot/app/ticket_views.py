"""Tickets as markdown: the same records `/api/tickets` returns as JSON, rendered for a reader
that acts on text (the agent, a terminal). One source, two renderings: every function here
takes exactly the JSON body its route returns (docs/ticket-workspace.md, step 2).

The text is data from the ticket store. Whoever feeds it to a model wraps it as untrusted
content; nothing here does.
"""

from __future__ import annotations

import json
from typing import Any

_TEXT_MAX = 600


def _line(value: Any, limit: int = _TEXT_MAX) -> str:
    """`value` on one line, bounded."""
    text = " ".join(str(value if value is not None else "").split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _size(n: Any) -> str:
    try:
        size = float(n)
    except (TypeError, ValueError):
        return ""
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1000 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1000
    return ""


def _status(ticket: dict[str, Any]) -> str:
    status = str(ticket.get("status") or "")
    if ticket.get("close_proposed_at") and status != "done":
        return f"{status}, close proposed"
    return status


def question_line(q: dict[str, Any]) -> str:
    """One open question: id, where it blocks, how to answer, who is asked."""
    parts = [f"**{q.get('id')}**"]
    if q.get("milestone"):
        parts.append(f"(milestone {q['milestone']})")
    parts.append(_line(q.get("text")))
    kind = q.get("answer_type") or "text"
    if kind == "choice":
        parts.append("Options: " + " | ".join(_line(o, 120) for o in q.get("options") or []) + ".")
    else:
        parts.append(
            {
                "yes_no": "Answer yes or no.",
                "number": "Answer with a number.",
                "file": "Answer with a file.",
            }.get(kind, "")
        )
    if q.get("to"):
        parts.append("Asked of " + ", ".join(q["to"]) + ".")
    if q.get("blocks"):
        parts.append(f"Blocks: {_line(q['blocks'], 300)}.")
    if q.get("default"):
        parts.append(f"Without an answer: {_line(q['default'], 300)}.")
    return "- " + " ".join(p for p in parts if p)


def goal_status(t: dict[str, Any]) -> str:
    """A goal's status word (draft, working, stuck, stopped, review, done, cancelled), with
    the bot's reason when it has one."""
    note = f" ({_line(t['goal_note'], 200)})" if t.get("goal_note") else ""
    return f"{t.get('goal_status')}{note}"


def _goal_wait(g: dict[str, Any]) -> str:
    if g.get("goal_state") == "planning":
        return " — the plan is a draft: approve it on the ticket page or in Discord"
    if g.get("goal_state") == "completion_proposed":
        return " — proposed as complete: review it, then close the ticket or say what is missing"
    return f" — {_line(g['goal_note'], 200)}" if g.get("goal_note") else ""


def _where(target: dict[str, Any]) -> str:
    """What a feedback item or comment is about, in words; empty for the whole ticket."""
    where = []
    if target.get("milestone"):
        where.append(f"milestone {target['milestone']}")
    if target.get("rid"):
        claim = f", claim {target['claim']}" if "claim" in target else ""
        where.append(f"turn {target['rid']}{claim}")
    if "seq" in target:
        where.append(f"event #{target['seq']}")
    return ", ".join(where)


def feedback_line(f: dict[str, Any]) -> str:
    said = _line(f.get("text")) or "(no text)"
    where = _where(f.get("target") or {})
    return f"- **{f.get('id')}** [{f.get('category')}; {where}] {said} — {f.get('by')}"


def comment_line(c: dict[str, Any]) -> str:
    where = _where(c.get("target") or {}) or "the whole ticket"
    return f"- **{c.get('id')}** [{where}] {_line(c.get('text'))} — {c.get('by')}"


def file_line(f: dict[str, Any]) -> str:
    parts = [
        f"`{str(f.get('sha256') or '')[:12]}`",
        _line(f.get("name"), 200),
        _size(f.get("size")),
    ]
    parts.append(str(f.get("state") or ""))
    if f.get("analysis"):
        parts.append(f"code {f['analysis']}")
    if f.get("declared"):
        parts.append(str(f["declared"]))
    if f.get("expires"):
        parts.append(f"kept until {str(f['expires'])[:10]}")
    return "- " + " · ".join(p for p in parts if p)


def event_line(e: dict[str, Any]) -> str:
    """One event as a line: what happened, said in the event's own terms."""
    p = e.get("payload") or {}
    kind = str(e.get("kind") or "")
    head = f"- #{e.get('seq')} {str(e.get('at') or '')[:16].replace('T', ' ')} {kind}"
    who = str(e.get("actor") or "")
    if kind == "turn":
        tools = ", ".join(
            f"{t.get('name')} ({t.get('outcome') or '?'})" for t in p.get("tools") or []
        )
        claims = p.get("claims") or {}
        checked = f"; claims {json.dumps(claims, sort_keys=True)}" if claims else ""
        said = (
            f"turn {p.get('rid')} on {p.get('surface')}, stop {p.get('stop') or '?'}, "
            f"{p.get('tokens_in', 0)} in / {p.get('tokens_out', 0)} out"
            f"{'; tools: ' + tools if tools else ''}{checked}"
        )
    elif kind == "question":
        said = question_line(p)[2:]
    elif kind == "answer":
        note = f" ({_line(p['note'])})" if p.get("note") else ""
        said = f"{p.get('question')} answered: {_line(p.get('value'))}{note}"
    elif kind == "file":
        said = file_line(p)[2:]
    elif kind == "approval":
        why = f": {_line(p['reason'], 300)}" if p.get("reason") else ""
        said = f"{p.get('tool')} {p.get('decision')} ({p.get('approval')}){why}"
    elif kind == "feedback":
        said = feedback_line({**p, "by": who})[2:]
    elif kind == "feedback_consumed":
        said = f"{', '.join(p.get('ids') or [])} read by turn {p.get('rid')}"
    elif kind == "opened":
        said = _line(p.get("summary"))
    elif kind in ("checkpoint", "auto_trace"):
        said = _line(p.get("completed") or p.get("block"))
    elif kind == "goal_state":
        said = f"goal {p.get('state')}"
    elif kind == "closed":
        said = _line(p.get("reason")) or "closed"
    elif kind == "close_proposed":
        said = _line(p.get("outcome"))
    else:
        said = _line(p.get("text") or p.get("reason") or p.get("thread") or "")
    return f"{head} · {who}: {said}" if said else f"{head} · {who}"


def ticket(body: dict[str, Any]) -> str:
    """`GET /api/tickets/{ref}`."""
    t = body["ticket"]
    record = t.get("record") or {}
    out = [f"# {t.get('id')}: {_line(t.get('summary'))}", ""]
    out.append(
        f"Status: {_status(t)} · opened {str(t.get('opened') or '')[:10]} by {t.get('requester')}"
    )
    activity = body.get("activity") or {}
    if activity.get("running"):
        shown = ", ".join(activity.get("reading") or [])
        out.append(
            f"Agent: working on this ticket now (since {activity.get('since')})"
            + (f"; reading {shown}" if shown else "")
        )
    out.append(f"Done when: {_line(t.get('exit_criteria'))}")
    for c in t.get("constraints") or []:
        out.append(f"Constraint: {_line(c)}")
    goal = body.get("goal")
    if t.get("goal_status"):
        out += ["", f"Goal: {goal_status(t)}"]
    if goal:
        out += ["", f"## Milestones (goal {goal.get('state')})"]
        for i, c in enumerate(goal.get("criteria") or [], 1):
            note = f" — {_line(c['note'], 300)}" if c.get("note") else ""
            out.append(f"{i}. [{c.get('status')}] {_line(c.get('description'))}{note}")
    elif t.get("goal_state"):
        out += ["", "Milestones are shown to the goal's owner and admins."]
    questions = record.get("questions") or []
    if questions:
        out += ["", f"## Open questions ({len(questions)})"] + [question_line(q) for q in questions]
    feedback = record.get("feedback") or []
    if feedback:
        out += ["", f"## Unread feedback ({len(feedback)})"] + [feedback_line(f) for f in feedback]
    comments = record.get("unread_comments") or []
    if comments:
        out += ["", f"## Unread comments ({len(comments)})"] + [comment_line(c) for c in comments]
    files = record.get("files") or []
    if files:
        out += ["", f"## Files ({len(files)})"] + [file_line(f) for f in files]
    for blocker in t.get("blockers") or []:
        out += ["", f"Blocked: {_line(blocker)}"]
    if t.get("context"):
        out += ["", "## Current context", "", str(t["context"]).strip()]
    last = record.get("last_turn") or {}
    if record.get("turns"):
        out += [
            "",
            f"{record['turns']} recorded turn(s); last {last.get('rid')} at {last.get('at')}.",
        ]
    return "\n".join(out) + "\n"


def listing(body: dict[str, Any]) -> str:
    """`GET /api/tickets`."""
    rows = body.get("tickets") or []
    out = [f"# Tickets ({len(rows)} of {body.get('total', len(rows))})", ""]
    for t in rows:
        counts = t.get("counts") or {}
        extra = [
            f"{counts[k]} {label}"
            for k, label in (
                ("questions", "open question(s)"),
                ("feedback", "unread feedback"),
                ("comments", "unread comment(s)"),
                ("files", "file(s)"),
            )
            if counts.get(k)
        ]
        if t.get("goal_status") or t.get("goal_state"):
            extra.append(f"goal {t.get('goal_status') or t['goal_state']}")
        if t.get("snippet"):
            extra.append(f"match: {_line(t['snippet'], 200)}")
        tail = f" ({'; '.join(extra)})" if extra else ""
        out.append(f"- **{t.get('id')}** [{_status(t)}] {_line(t.get('summary'), 200)}{tail}")
    if not rows:
        out.append("No tickets match.")
    return "\n".join(out) + "\n"


def events(body: dict[str, Any]) -> str:
    """`GET /api/tickets/{ref}/events`."""
    rows = body.get("events") or []
    out = [f"# {body.get('ticket')}: events ({len(rows)})", ""] + [event_line(e) for e in rows]
    if body.get("next") is not None:
        out += ["", f"More: continue from cursor {body['next']}."]
    return "\n".join(out) + "\n"


def inbox(body: dict[str, Any]) -> str:
    """`GET /api/inbox`."""
    out = [f"# Waiting on {body.get('email')}", ""]
    questions = body.get("questions") or []
    out.append(f"## Questions ({len(questions)})")
    out += [
        f"{question_line(q)} — {q.get('ticket')}: {_line(q.get('summary'), 120)}" for q in questions
    ]
    approvals = body.get("approvals") or []
    out += ["", f"## Approvals ({len(approvals)})"]
    out += [
        f"- **{a.get('id')}** {a.get('tool')}: {_line(a.get('title') or a.get('detail'), 300)}"
        for a in approvals
    ]
    goals = body.get("goals") or []
    waiting = sum(1 for g in goals if g.get("waiting"))
    out += ["", f"## Goals ({len(goals)}, {waiting} waiting on you)"]
    out += [
        f"- **{g.get('id')}** [{g.get('goal_status') or g.get('goal_state')}] "
        f"{_line(g.get('summary'), 200)}" + _goal_wait(g)
        for g in goals
    ]
    proposals = body.get("proposals") or []
    out += ["", f"## Close proposals ({len(proposals)})"]
    out += [
        f"- **{p.get('id')}** {_line(p.get('summary'), 200)} — proposed "
        f"{str(p.get('close_proposed_at') or '')[:10]} by {p.get('close_proposed_by')}"
        for p in proposals
    ]
    blocked = body.get("blocked") or []
    out += ["", f"## Blocked ({len(blocked)})"]
    out += [
        f"- **{b.get('id')}** {_line(b.get('summary'), 200)}: {_line('; '.join(b.get('blockers') or []), 300)}"
        for b in blocked
    ]
    return "\n".join(out) + "\n"


def turn(body: dict[str, Any]) -> str:
    """`GET /api/tickets/{ref}/turns/{rid}`: the question, what ran, and the answer. The
    system prompt and raw messages stay in the JSON form."""
    stored = body.get("body") or {}
    out = [f"# Turn {body.get('rid')} on {body.get('ticket')}", ""]
    out.append(
        f"{body.get('at')} · {stored.get('surface')} · asked by {stored.get('asked_by')} · "
        f"stop {stored.get('stop')} · {stored.get('tokens_in', 0)} in / "
        f"{stored.get('tokens_out', 0)} out"
    )
    out += ["", "## Question", "", str(stored.get("question") or "").strip()]
    trace = stored.get("trace") or {}
    tools = trace.get("tools") or []
    if tools:
        out += ["", f"## Tool calls ({len(tools)})"]
        out += [
            f"{t.get('seq')}. {t.get('name')} {_line(t.get('args'), 200)} → "
            f"{t.get('outcome')} ({t.get('ms')} ms)"
            for t in tools
        ]
    verdicts = trace.get("verdicts") or []
    if verdicts:
        out += ["", f"## Claims checked ({len(verdicts)})"]
        out += [
            f"- {v.get('claim')} [{v.get('verdict')}] {_line(v.get('sentence'), 200)}"
            for v in verdicts
        ]
    out += ["", "## Answer", "", str(stored.get("answer") or "").strip()]
    return "\n".join(out) + "\n"
