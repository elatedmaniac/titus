"""What a goal's earlier runs established, kept across runs (docs/goals.md, "Facts and
lookups persist across runs").

Each unattended run (and each message in the ticket's thread) starts with an empty
context, so without this a run re-fetched what the last one had and the checker could not
hold a claim to facts from an earlier run. Now every fact a run records, with its source's
observation time, and every lookup it made (tool, arguments, outcome) are kept per ticket
in a bot-local SQLite file beside the goal journal. The next run preloads the facts into
its research (the brief shows them as premises with their run as the source; the claim
check proves from them; the freshness rules read their real observation time) and its
prompt lists the lookups already made, so a repeat is a choice, not an accident. Nothing
here is authoritative for the ticket: the control plane's receipts and handoff are; this
is the research the harness itself recorded, replayed to the harness.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import reasoning
from .config import settings

# The clock, as module attributes tests patch instead of rewriting rows.
_now = time.time


log = logging.getLogger("discord-bot.goal-facts")


def connect() -> sqlite3.Connection:
    path = Path(settings.feed_db_path).with_name("goal-facts.sqlite")
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=15)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("""CREATE TABLE IF NOT EXISTS facts(
        ticket TEXT NOT NULL, run TEXT NOT NULL, pred TEXT NOT NULL, args TEXT NOT NULL,
        source TEXT NOT NULL, observed TEXT NOT NULL DEFAULT '', as_of TEXT NOT NULL DEFAULT '',
        window REAL, at REAL NOT NULL,
        PRIMARY KEY (ticket, pred, args))""")
    conn.execute("""CREATE TABLE IF NOT EXISTS lookups(
        ticket TEXT NOT NULL, run TEXT NOT NULL, tool TEXT NOT NULL, args TEXT NOT NULL,
        outcome TEXT NOT NULL, times INTEGER NOT NULL DEFAULT 1, at REAL NOT NULL,
        PRIMARY KEY (ticket, tool, args))""")
    # The vocabulary shape each fact was written under (reasoning.stamp); '' on rows written
    # before 2026-10-31, which are checked by predicate and arity instead.
    if "stamp" not in {r[1] for r in conn.execute("PRAGMA table_info(facts)")}:
        conn.execute("ALTER TABLE facts ADD COLUMN stamp TEXT NOT NULL DEFAULT ''")
    return conn


@dataclass
class Recall:
    """What earlier runs left on a ticket."""

    facts: list[tuple[str, tuple, str]] = field(default_factory=list)
    observed: dict[str, str] = field(default_factory=dict)
    as_of: dict[str, str] = field(default_factory=dict)
    window: dict[str, float] = field(default_factory=dict)
    lookups: list[tuple[str, str, str, int]] = field(
        default_factory=list
    )  # tool, args, outcome, times
    runs: int = 0
    # Rows not replayed because the vocabulary changed under them, by predicate.
    quarantined: dict[str, int] = field(default_factory=dict)


def _label(run_id: str, source: str) -> str:
    """A source label unique across runs: `S3 lobbying_filings(...)` of run c83b9bae becomes
    `c83b9bae/S3 lobbying_filings(...)`, so two runs' third calls never merge."""
    return f"{run_id[:8]}/{source}" if "/" not in source.split(" ", 1)[0] else source


def remember(ticket: str, run_id: str, loop: Any) -> int:
    """Keep the facts and lookups one message recorded on `ticket`. Facts preloaded from an
    earlier run (their label already carries a run) are not written again. Returns how many
    new facts were kept; failures are logged, never raised: the run's own result stands."""
    kept = 0
    now = _now()
    try:
        with connect() as conn:
            for pred, args, source in loop.facts:
                if "/" in source.split(" ", 1)[0]:
                    continue  # recalled from an earlier run, not this run's own
                label = _label(run_id, source)
                cur = conn.execute(
                    "INSERT OR IGNORE INTO facts(ticket, run, pred, args, source, observed, "
                    "as_of, window, at, stamp) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (
                        ticket,
                        run_id,
                        pred,
                        json.dumps(list(args), default=str),
                        label,
                        loop.observed.get(source, ""),
                        loop.as_of.get(source, ""),
                        loop.window.get(source),
                        now,
                        reasoning.stamp(pred),
                    ),
                )
                kept += cur.rowcount
            for tool, shown, outcome in loop.ledger:
                conn.execute(
                    "INSERT INTO lookups(ticket, run, tool, args, outcome, times, at) "
                    "VALUES (?,?,?,?,?,1,?) ON CONFLICT(ticket, tool, args) DO UPDATE SET "
                    "run=excluded.run, outcome=excluded.outcome, times=times+1, at=excluded.at",
                    (ticket, run_id, tool, shown, outcome, now),
                )
    except sqlite3.Error:
        log.exception("goal_facts remember failed ticket=%s", ticket)
        return kept
    if kept or loop.ledger:
        log.info(
            "goal_facts remembered ticket=%s run=%s facts=%d lookups=%d",
            ticket,
            run_id[:8],
            kept,
            len(loop.ledger),
        )
    return kept


def tool_of(source: str) -> str:
    """The tool a fact's source label names: `c83b9bae/S3 lobbying_filings(...)` gives
    lobbying_filings; "" when the label names none."""
    if "(" not in source:
        return ""
    head = source.split("(", 1)[0]
    return head.rsplit(" ", 1)[-1] if " " in head else ""


def recall(
    ticket: str,
    limit: int | None = None,
    max_age: float | None = None,
    held: set[str] | None = None,
) -> Recall:
    """The newest `limit` facts (default `goal_facts_preload`) and every lookup on `ticket`;
    with `max_age`, only those kept within that many seconds; with `held`, only those from
    tools in it (a reader never gets premises from a tool their tier does not hold)."""
    limit = settings.goal_facts_preload if limit is None else limit
    since = _now() - max_age if max_age else 0.0
    out = Recall()
    try:
        with connect() as conn:
            rows = conn.execute(
                "SELECT pred, args, source, observed, as_of, window, run, stamp FROM facts "
                "WHERE ticket=? AND at>=? ORDER BY at DESC, rowid DESC LIMIT ?",
                (ticket, since, limit),
            ).fetchall()
            for pred, args, source, observed, as_of, window, _run, stamp in reversed(rows):
                values = tuple(json.loads(args))
                if held is not None and tool_of(source) not in held:
                    continue
                if not current(pred, values, stamp):
                    out.quarantined[pred] = out.quarantined.get(pred, 0) + 1
                    continue
                out.facts.append((pred, values, source))
                if observed:
                    out.observed[source] = observed
                if as_of:
                    out.as_of[source] = as_of
                if window is not None:
                    out.window[source] = float(window)
            out.lookups = [
                (tool, args, outcome, int(times))
                for tool, args, outcome, times in conn.execute(
                    "SELECT tool, args, outcome, times FROM lookups WHERE ticket=? AND at>=? "
                    "ORDER BY at ASC",
                    (ticket, since),
                )
                if held is None or tool in held
            ]
            out.runs = conn.execute(
                "SELECT COUNT(DISTINCT run) FROM facts WHERE ticket=? AND at>=?", (ticket, since)
            ).fetchone()[0]
    except sqlite3.Error:
        log.exception("goal_facts recall failed ticket=%s", ticket)
    if out.quarantined:
        log.warning(
            "goal_facts quarantined ticket=%s %s: recorded under another vocabulary, not replayed",
            ticket,
            " ".join(f"{p}={n}" for p, n in sorted(out.quarantined.items())),
        )
    return out


def current(pred: str, args: tuple, stamp: str) -> bool:
    """Whether a stored fact may be replayed: its predicate is still in the vocabulary, with
    the shape it was written under (or, for a row from before stamps, the same arity)."""
    spec = reasoning.VOCABULARY.get(pred)
    if spec is None or len(args) != len(spec[0]):
        return False
    return not stamp or stamp == reasoning.stamp(pred)


def preload(
    loop: Any, ticket: str, max_age: float | None = None, held: set[str] | None = None
) -> Recall:
    """Put the ticket's recalled facts into one message's research, ahead of what it will
    record itself; a fact already present is not added twice."""
    got = recall(ticket, max_age=max_age, held=held)
    have = {(p, a) for p, a, _ in loop.facts}
    added = 0
    for pred, args, source in got.facts:
        if (pred, args) in have:
            continue
        loop.facts.append((pred, args, source))
        have.add((pred, args))
        added += 1
    loop.observed.update(got.observed)
    loop.as_of.update(got.as_of)
    loop.window.update(got.window)
    if added or got.lookups:
        log.info(
            "goal_facts preloaded ticket=%s facts=%d lookups=%d runs=%d",
            ticket,
            added,
            len(got.lookups),
            got.runs,
        )
    return got


def note(got: Recall, limit: int = 30, about: str = "earlier runs on this ticket") -> str:
    """The run prompt's account of what earlier runs already looked up: nothing when there
    is nothing, else the lookups newest last, with their outcome, and the rule."""
    if not got.lookups:
        return ""
    shown = got.lookups[-limit:]
    lines = "\n".join(
        f"- {tool}({args}) → {outcome}" + (f" ×{times}" if times > 1 else "")
        for tool, args, outcome, times in shown
    )
    more = (
        f" (and {len(got.lookups) - len(shown)} earlier)" if len(got.lookups) > len(shown) else ""
    )
    return (
        f"\n\nAlready on file from {about}: {len(got.facts)} recorded facts "
        f"(they are in the research brief as premises, with the run that recorded them as the "
        f"source) and these lookups{more}:\n{lines}\nDo not repeat a lookup that answered "
        "(ok) unless you need rows the brief does not show; an empty one stays empty."
    )
