"""Runbooks: what earlier goals' runs did that worked, recalled into a new run as a hypothesis.

The raw material is the harness's own record, never the model's account of itself: the fact
store's lookups ledger (tool, shown arguments, outcome, times) and its facts, whose source
labels name the call that recorded each. From them a ticket's runbook is mined: the steps
(a tool and the argument names it took) that recorded facts, with how many, and the dead
ends (calls that returned nothing, were refused or throttled, or repeated with nothing to
show). Argument values are never kept: a runbook says `congress_votes(bill, congress)`
recorded 1,832 facts on TKT-0020, not which bill. Every runbook carries the hash of the tool
signatures it was mined under; a renamed argument retires it.

Recall is by the question: the same domain (tool_provider.DOMAINS) first, then the overlap of
content words between the questions. Deterministic and small on purpose: a semantic index
(Qdrant) is the next step only if a measured run shows this falling short. What to advise is
then a rule (reasoner/runbooks.mg) over the recalled steps, this run's own ledger and the
tools the tier holds, and the prompt renders the result as advice with the ticket each step
came from. A runbook is a hypothesis: the model verifies by calling, and never cites one.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import re
import sqlite3
from collections import Counter
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from . import goal_facts, goal_steps, mangle, tool_provider
from .config import settings

log = logging.getLogger("discord-bot.runbooks")

# Tools that record progress or steer the run rather than look anything up: never steps.
BOOKKEEPING = frozenset(
    {
        "goal_milestone",
        "goal_plan",
        "ticket_ask",
        "ticket_handoff",
        "ticket_log",
        "ticket_recall",
        "ticket_update",
        "ticket_start",
        "ticket_close",
        "load_tools",
        "run_python",
        "research_brief",
        "report_publish",
        "preference_note",
        "time_now",
    }
)
_SOURCE = re.compile(r"^(?:[0-9a-f]+/)?S\d+ ([a-z_]+)\(")
# Bookkeeping that can still be a dead end: searching the ticket over and over was one.
HUNTS = frozenset({"ticket_recall", "run_python"})
_WORD = re.compile(r"[a-z][a-z0-9'-]{3,}")
_STOP = frozenset(
    [
        "that",
        "this",
        "with",
        "from",
        "into",
        "their",
        "there",
        "what",
        "which",
        "when",
        "where",
        "have",
        "been",
        "were",
        "will",
        "would",
        "about",
        "after",
        "before",
        "between",
        "every",
        "each",
        "also",
        "than",
        "then",
        "them",
        "they",
        "those",
        "these",
        "your",
        "more",
        "most",
        "some",
        "such",
        "only",
        "over",
        "under",
        "while",
        "please",
        "want",
        "need",
        "find",
        "list",
        "record",
        "using",
        "call",
    ]
)
# A runbook with fewer recorded facts than this is noise, not a method.
MIN_FACTS = 5


class Step(BaseModel):
    """One call shape: the tool and the argument names it took, with its record."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    tool: str = Field(min_length=1, max_length=60)
    arguments: tuple[str, ...] = ()
    facts: int = 0
    calls: int = 1

    @property
    def args(self) -> str:
        return ",".join(self.arguments)

    def render(self) -> str:
        return f"{self.tool}({', '.join(self.arguments)})"


class Runbook(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ticket: str
    question: str = Field(max_length=600)
    domain: str = ""
    steps: list[Step] = Field(default_factory=list, max_length=24)
    dead_ends: list[Step] = Field(default_factory=list, max_length=24)
    runs: int = 0
    facts: int = 0
    signature: str
    updated_at: str


def signature() -> str:
    """The tool surface a runbook was mined under: every tool's parameter names, hashed."""
    params = goal_steps._parameters()
    shape = {tool: sorted(names) for tool, names in sorted(params.items())}
    return hashlib.sha256(json.dumps(shape).encode()).hexdigest()[:16]


def arg_names(shown: str) -> tuple[str, ...]:
    """The argument names of a ledger line's shown arguments: `bill=H.R. 1, congress=119`
    gives (bill, congress); `…` and empty give ()."""
    names = []
    for part in re.split(r", (?=[a-z_]+=)", shown or ""):
        key, eq, _value = part.partition("=")
        if eq and re.fullmatch(r"[a-z_]+", key):
            names.append(key)
    return tuple(names)


def tokens(text: str) -> set[str]:
    return {w for w in _WORD.findall((text or "").lower()) if w not in _STOP}


def _domain_of(tool: str) -> str:
    return next((d for d, (_, members) in tool_provider.DOMAINS.items() if tool in members), "")


def mine(ticket: str, question: str, got: goal_facts.Recall) -> Runbook | None:
    """The ticket's runbook from what its runs recorded, or None when they recorded no method."""
    by_tool: Counter[str] = Counter()
    for _pred, _args, source in got.facts:
        m = _SOURCE.match(source)
        if m:
            by_tool[m.group(1)] += 1
    steps: dict[tuple[str, tuple[str, ...]], Step] = {}
    dead: dict[tuple[str, tuple[str, ...]], Step] = {}
    for tool, shown, outcome, times in got.lookups:
        if tool in BOOKKEEPING and tool not in HUNTS:
            continue
        key = (tool, arg_names(shown))
        if tool not in BOOKKEEPING and outcome == "ok" and by_tool.get(tool, 0) > 0:
            prior = steps.get(key)
            steps[key] = Step(
                tool=tool,
                arguments=key[1],
                facts=by_tool[tool],
                calls=(prior.calls if prior else 0) + int(times),
            )
        elif outcome in ("empty", "invalid", "throttled", "error", "unavailable") or (
            outcome == "ok" and int(times) >= 3
        ):
            prior = dead.get(key)
            dead[key] = Step(
                tool=tool, arguments=key[1], calls=(prior.calls if prior else 0) + int(times)
            )
    # A shape that also recorded facts is a step, not a dead end.
    for key in list(dead):
        if key in steps:
            del dead[key]
    if not steps and not dead:
        return None
    ordered = sorted(steps.values(), key=lambda s: -s.facts)[:24]
    domain = _domain_of(ordered[0].tool) if ordered else ""
    return Runbook(
        ticket=ticket,
        question=" ".join((question or "").split())[:600],
        domain=domain,
        steps=ordered,
        dead_ends=sorted(dead.values(), key=lambda s: -s.calls)[:24],
        runs=got.runs,
        facts=sum(by_tool.values()),
        signature=signature(),
        updated_at=dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )


def connect() -> sqlite3.Connection:
    path = Path(settings.feed_db_path).with_name("runbooks.sqlite")
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=15)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("""CREATE TABLE IF NOT EXISTS runbooks(
        ticket TEXT PRIMARY KEY, domain TEXT NOT NULL DEFAULT '', question TEXT NOT NULL,
        body TEXT NOT NULL, signature TEXT NOT NULL, facts INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT NOT NULL)""")
    return conn


def remember(ticket: str, question: str, got: goal_facts.Recall | None = None) -> Runbook | None:
    """Mine and keep the ticket's runbook after a run; failures are logged, never raised."""
    try:
        got = got if got is not None else goal_facts.recall(ticket, limit=100_000)
        book = mine(ticket, question, got)
        if book is None:
            return None
        with connect() as conn:
            conn.execute(
                "INSERT INTO runbooks(ticket, domain, question, body, signature, facts, updated_at) "
                "VALUES (?,?,?,?,?,?,?) ON CONFLICT(ticket) DO UPDATE SET domain=excluded.domain, "
                "question=excluded.question, body=excluded.body, signature=excluded.signature, "
                "facts=excluded.facts, updated_at=excluded.updated_at",
                (
                    ticket,
                    book.domain,
                    book.question,
                    book.model_dump_json(),
                    book.signature,
                    book.facts,
                    book.updated_at,
                ),
            )
        log.info(
            "runbook remembered ticket=%s domain=%s steps=%d dead_ends=%d facts=%d",
            ticket,
            book.domain or "-",
            len(book.steps),
            len(book.dead_ends),
            book.facts,
        )
        return book
    except (sqlite3.Error, ValueError):
        log.exception("runbook remember failed ticket=%s", ticket)
        return None


def recall(question: str, *, domain: str = "", exclude: str = "", limit: int = 3) -> list[Runbook]:
    """The runbooks nearest this question: its domain's first, then by the overlap of content
    words; mined under the current tool signatures, with facts to show, not this ticket's."""
    want = tokens(question)
    scored: list[tuple[float, Runbook]] = []
    try:
        with connect() as conn:
            rows = conn.execute(
                "SELECT body FROM runbooks WHERE signature=? AND facts>=? AND ticket!=?",
                (signature(), MIN_FACTS, exclude or ""),
            ).fetchall()
    except sqlite3.Error:
        log.exception("runbook recall failed")
        return []
    for (body,) in rows:
        try:
            book = Runbook.model_validate_json(body)
        except ValueError:
            continue
        theirs = tokens(book.question)
        overlap = len(want & theirs) / len(want | theirs) if want and theirs else 0.0
        same = bool(domain) and book.domain == domain
        if not same and overlap < 0.1:
            continue
        scored.append(((2.0 if same else 0.0) + overlap, book))
    scored.sort(key=lambda x: (-x[0], x[1].ticket))
    return [b for _s, b in scored[:limit]]


def _tags(_pred: str) -> list[str]:
    return ["s", "s"]


def advised(
    books: list[Runbook], lookups: list[tuple[str, str, str, int]], held: set[str]
) -> tuple[list[tuple[Step, str, str]], list[tuple[Step, str, str]]]:
    """(advise, avoid): each a (step, ticket, rule) list, derived by reasoner/runbooks.mg over
    the recalled steps and dead ends, this ticket's own ledger and the tools this tier holds."""
    if not books:
        return [], []
    m = mangle.Model()
    origin: dict[tuple[str, str], tuple[Step, str]] = {}
    for book in books:
        for step in book.steps:
            m.add("step", (step.tool, step.args), book.ticket)
            origin.setdefault((step.tool, step.args), (step, book.ticket))
        for step in book.dead_ends:
            m.add("dead_end", (step.tool, step.args), book.ticket)
            origin.setdefault((step.tool, step.args), (step, book.ticket))
    for tool in sorted(held):
        m.add("held", (tool,), "tier")
    for tool, shown, outcome, _times in lookups:
        key = (tool, ",".join(arg_names(shown)))
        if outcome == "ok":
            m.add("made", key, "ledger")
        elif outcome == "empty":
            m.add("empty_here", key, "ledger")
    v = mangle.evaluate(m, lambda p: ["s"] if p == "held" else ["s", "s"], "runbooks")

    def rows(head: str) -> list[tuple[Step, str, str]]:
        out = []
        for args in sorted(v.facts.get(head, ())):
            step, ticket = origin[(str(args[0]), str(args[1]))]
            why = v.why.get((head, args))
            out.append((step, ticket, (why.rule if why else "") or ""))
        return out

    return rows("advise"), rows("avoid")


def advice(
    advise: list[tuple[Step, str, str]], avoid: list[tuple[Step, str, str]], limit: int = 8
) -> str:
    """The run prompt's runbook block; nothing when nothing is advised or avoided."""
    if not advise and not avoid:
        return ""
    lines = []
    if advise:
        lines.append("Steps that recorded facts on earlier goals with questions like this one:")
        lines += [
            f"- {step.render()} — {step.facts} facts over {step.calls} call(s) on {ticket}"
            for step, ticket, _rule in advise[:limit]
        ]
    if avoid:
        lines.append("Calls that led nowhere there:")
        lines += [
            f"- {step.render()} — {step.calls} call(s) on {ticket}, nothing recorded"
            for step, ticket, _rule in avoid[:limit]
        ]
    return (
        "\n\nRunbooks from earlier goals (a hypothesis, not evidence: on questions like this, "
        "these call shapes recorded facts; verify by calling with this question's own values, "
        "and never cite a runbook in an answer):\n" + "\n".join(lines)
    )


def block(
    question: str,
    *,
    ticket: str,
    lookups: list[tuple[str, str, str, int]],
    held: set[str],
    hint: str = "",
) -> str:
    """Everything the run prompt gets from runbooks, or "" when nothing applies."""
    domain = hint or next(iter(tool_provider.domains_for(question)), "")
    books = recall(question, domain=domain, exclude=ticket)
    if not books:
        return ""
    advise, avoid = advised(books, lookups, held)
    text = advice(advise, avoid)
    if text:
        log.info(
            "runbooks recalled ticket=%s from=%s advise=%d avoid=%d",
            ticket,
            ",".join(b.ticket for b in books),
            len(advise),
            len(avoid),
        )
    return text


def settings_ok() -> dict[str, Any]:
    """For the health and describe paths: where the store is and how many runbooks it holds."""
    try:
        with connect() as conn:
            n = conn.execute("SELECT COUNT(*) FROM runbooks").fetchone()[0]
    except sqlite3.Error:
        n = -1
    return {"runbooks": n, "signature": signature()}
