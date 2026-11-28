"""Rules the agent proposes and the owner approves.

The research rules in reasoner/rules.mg and the vocabulary in app/reasoning.py are the CORE:
read-only, shipped in the image, judged on frozen eval seeds. This is the store beside them.
The agent may PROPOSE a rule (`rule_propose`): a named Mangle clause whose head is a new
predicate, with that predicate's meaning and argument kinds. A proposal is parsed, analysed
and stratified by the engine before it is kept, and refused when its head is a core
predicate (the core wins every conflict), when a body predicate is unknown, or when the
engine cannot stratify it. A kept proposal runs in SHADOW: its derivations appear in the
research brief as hypotheses, marked as such, and never count for a verdict. The owner
APPROVES it with /rules: from then on the rule runs with the core program, its head joins the
vocabulary (so an answer's claim in it is checked like any other), and its derived facts are
evidence with a proof. A rejected rule stops running. Decisions are persistent (sqlite beside
the feed store) and survive restarts; the core cannot be changed from here.
"""

from __future__ import annotations

import json
import logging
import re
import secrets
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import mangle, reasoning

log = logging.getLogger("discord-bot.hypotheses")


class NoStore(RuntimeError):
    """The bot's settings are not configured in this process (the offline eval scorer): no
    proposals are read or written, and the core runs alone."""


_HEAD = re.compile(r"^\s*([a-z][a-z0-9_]*)\s*\((.*?)\)\s*:-", re.S)
_NAME = re.compile(r"^[^\n]{4,120}$")
STATUSES = ("proposed", "approved", "rejected")


@dataclass(frozen=True)
class Proposal:
    id: str
    name: str
    head: str
    clause: str
    meaning: str
    args: tuple[str, ...]
    kinds: dict[str, str]
    single: str | None
    cues: str
    domain: str
    proposer: str
    ticket: str
    status: str
    created: float
    decided_by: str
    decided_at: float | None
    note: str
    hits: int

    @property
    def text(self) -> str:
        """The rule as the engine reads it: its name comment and its clause."""
        return f"# {self.name}\n{self.clause}"

    def card(self) -> str:
        when = time.strftime("%Y-%m-%d", time.gmtime(self.created))
        lines = [
            f"{self.id} · {self.status} · {self.name}",
            f"  {self.clause}",
            f"  {self.head}({', '.join(f'{a}: {self.kinds.get(a, "?")}' for a in self.args)}): {self.meaning}",
            f"  proposed {when} by {self.proposer or '?'}"
            + (f" on {self.ticket}" if self.ticket else "")
            + f"; {self.hits} shadow derivation(s) so far",
        ]
        if self.note:
            lines.append(f"  note: {self.note}")
        return "\n".join(lines)


def _path() -> Path:
    try:
        from .config import settings
    except Exception as exc:  # noqa: BLE001 -- not the bot process
        raise NoStore(str(exc)[:200]) from None
    return Path(settings.feed_db_path).with_name("hypotheses.sqlite")


def connect() -> sqlite3.Connection:
    path = _path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute(
        "CREATE TABLE IF NOT EXISTS rules (id TEXT PRIMARY KEY, name TEXT NOT NULL, "
        "head TEXT NOT NULL, clause TEXT NOT NULL, meaning TEXT NOT NULL, args TEXT NOT NULL, "
        "kinds TEXT NOT NULL, single TEXT, cues TEXT NOT NULL DEFAULT '', "
        "domain TEXT NOT NULL DEFAULT '', proposer TEXT NOT NULL DEFAULT '', "
        "ticket TEXT NOT NULL DEFAULT '', status TEXT NOT NULL, created REAL NOT NULL, "
        "decided_by TEXT NOT NULL DEFAULT '', decided_at REAL, note TEXT NOT NULL DEFAULT '', "
        "hits INTEGER NOT NULL DEFAULT 0)"
    )
    return conn


def _row(r: sqlite3.Row) -> Proposal:
    return Proposal(
        r["id"],
        r["name"],
        r["head"],
        r["clause"],
        r["meaning"],
        tuple(json.loads(r["args"])),
        dict(json.loads(r["kinds"])),
        r["single"],
        r["cues"],
        r["domain"],
        r["proposer"],
        r["ticket"],
        r["status"],
        r["created"],
        r["decided_by"],
        r["decided_at"],
        r["note"],
        r["hits"],
    )


def listing(status: str | None = None) -> list[Proposal]:
    """Every proposal, newest first; `status` narrows."""
    try:
        with connect() as db:
            if status:
                rows = db.execute(
                    "SELECT * FROM rules WHERE status=? ORDER BY created DESC", (status,)
                ).fetchall()
            else:
                rows = db.execute("SELECT * FROM rules ORDER BY created DESC").fetchall()
    except NoStore:
        return []
    except sqlite3.Error as exc:
        log.warning("hypotheses store unavailable: %s", exc)
        return []
    return [_row(r) for r in rows]


def get(rule_id: str) -> Proposal | None:
    with connect() as db:
        r = db.execute("SELECT * FROM rules WHERE id=?", (rule_id,)).fetchone()
    return _row(r) if r else None


_registered: set[str] = set()


def _register(p: Proposal) -> str | None:
    """The approved rule's head in the vocabulary (idempotent)."""
    if p.id in _registered:
        return None
    why = reasoning.register_extension(
        p.head,
        p.args,
        p.kinds,
        p.meaning,
        origin=f"rule:{p.id}",
        cues=p.cues,
        single=p.single,
        domain=p.domain or "hypotheses",
    )
    if why is None:
        _registered.add(p.id)
    return why


def approved() -> list[Proposal]:
    """The approved rules, each registered in the vocabulary."""
    out = []
    for p in listing("approved"):
        why = _register(p)
        if why is not None:
            log.warning("approved rule %s no longer registers: %s; not run", p.id, why)
            continue
        out.append(p)
    return out


def approved_text() -> str:
    """The approved rules as program text appended to the core (reasoning.Research.model)."""
    return "\n".join(p.text for p in approved())


def _arity(head_args: str) -> int:
    depth, n = 0, 1 if head_args.strip() else 0
    for ch in head_args:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif ch == "," and depth == 0:
            n += 1
    return n


def propose(
    name: str,
    clause: str,
    meaning: str,
    args: list[str],
    kinds: dict[str, str],
    *,
    single: str | None = None,
    cues: str = "",
    domain: str = "",
    proposer: str = "",
    ticket: str = "",
) -> Proposal:
    """Keep a rule the agent proposes, after the engine has read it; ValueError says why not."""
    name, clause = " ".join(name.split()), " ".join(clause.split())
    if not _NAME.match(name) or name.startswith("#"):
        raise ValueError("the rule needs a short name (4-120 characters, one line)")
    m = _HEAD.match(clause)
    if not m or not clause.endswith("."):
        raise ValueError("the rule must read `head(Args) :- body.` in Mangle syntax")
    head = m.group(1)
    if "Decl " in clause or "\n" in clause:
        raise ValueError(
            "one clause, no declarations: the head is declared by its meaning and kinds"
        )
    if head in reasoning.CORE_PREDICATES:
        raise ValueError(
            f"{head} is a core predicate; a proposed rule derives its own head (use core "
            "predicates in the body)"
        )
    if reasoning.EXTENSIONS.get(head, "").startswith("spec:"):
        raise ValueError(f"{head} is recorded by a data source; a rule derives a new predicate")
    args = [a.strip() for a in args]
    if _arity(m.group(2)) != len(args):
        raise ValueError(
            f"the head has {_arity(m.group(2))} argument(s) but {len(args)} name(s) were given"
        )
    problem = reasoning.extension_problem(head, args, kinds, meaning, single=single)
    if problem is not None:
        raise ValueError(problem)
    for other in listing():
        if other.head == head and other.status != "rejected" and tuple(args) != other.args:
            raise ValueError(f"{head} is already {other.status} as {other.id} with other arguments")
        if other.clause == clause and other.status != "rejected":
            raise ValueError(f"that rule is already {other.status} as {other.id}")
    text = f"# {name}\n{clause}"
    from . import rulelint

    found = rulelint.project_lint(
        text, extra_known={p.head: len(p.args) for p in listing("approved")} | {head: len(args)}
    )
    if bad := rulelint.errors(found):
        raise ValueError("the rule does not lint: " + "; ".join(f.message for f in bad[:4]))
    try:
        _path()
    except NoStore:
        raise ValueError("the rules store is not configured in this process") from None
    try:
        read = mangle.check(approved_text() + "\n" + text, reasoning.extension_decls())
    except mangle.EngineError as exc:
        raise ValueError(f"the engine refused the rule: {exc}") from None
    if not any(r.name == name and r.head == head for r in read):
        raise ValueError("the engine did not read the rule under that name")
    p = Proposal(
        f"RUL-{secrets.token_hex(4)}",
        name,
        head,
        clause,
        " ".join(meaning.split()),
        tuple(args),
        dict(kinds),
        single,
        cues,
        domain,
        proposer,
        ticket,
        "proposed",
        time.time(),
        "",
        None,
        "",
        0,
    )
    with connect() as db, db:
        db.execute(
            "INSERT INTO rules (id, name, head, clause, meaning, args, kinds, single, cues, "
            "domain, proposer, ticket, status, created) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                p.id,
                p.name,
                p.head,
                p.clause,
                p.meaning,
                json.dumps(list(p.args)),
                json.dumps(p.kinds),
                p.single,
                p.cues,
                p.domain,
                p.proposer,
                p.ticket,
                p.status,
                p.created,
            ),
        )
    log.info("rule_proposed id=%s head=%s by=%s ticket=%s", p.id, p.head, proposer, ticket)
    return p


def decide(rule_id: str, approve: bool, by: str, note: str = "") -> Proposal:
    """Approve (the rule joins the program and its head the vocabulary) or reject."""
    p = get(rule_id)
    if p is None:
        raise ValueError(f"no proposal {rule_id}")
    if p.status != "proposed":
        raise ValueError(f"{rule_id} is already {p.status}")
    if approve:
        why = _register(p)
        if why is not None:
            raise ValueError(f"cannot approve {rule_id}: {why}")
    with connect() as db, db:
        db.execute(
            "UPDATE rules SET status=?, decided_by=?, decided_at=?, note=? WHERE id=?",
            ("approved" if approve else "rejected", by, time.time(), note[:500], rule_id),
        )
    log.info("rule_decided id=%s approved=%s by=%s", rule_id, approve, by)
    return get(rule_id)  # type: ignore[return-value]


def shadow(model: mangle.Model) -> list[tuple[mangle.Fact, Proposal, tuple[mangle.Fact, ...]]]:
    """What the proposed rules would derive from this research: (fact, proposal, premises),
    computed on a copy of the ground facts so nothing reaches the model a verdict reads."""
    pending = listing("proposed")
    if not pending or not model.facts:
        return []
    base = mangle.Model()
    for (pred, args), why in model.why.items():
        if why.source:
            base.add(pred, args, why.source)
    text = approved_text() + "\n" + "\n".join(p.text for p in pending)
    try:
        mangle.evaluate(base, reasoning._tags, decls=reasoning.extension_decls(), rules=text)
    except mangle.EngineError as exc:
        log.warning("shadow evaluation failed: %s", exc)
        return []
    by_name = {p.name: p for p in pending}
    out = []
    counts: dict[str, int] = {}
    for fact, why in base.why.items():
        if why.rule in by_name:
            p = by_name[why.rule]
            out.append((fact, p, why.premises))
            counts[p.id] = counts.get(p.id, 0) + 1
    if counts:
        with connect() as db, db:
            for rule_id, n in counts.items():
                db.execute("UPDATE rules SET hits = hits + ? WHERE id=?", (n, rule_id))
    return sorted(out, key=lambda x: (x[1].id, repr(x[0])))


def brief_lines(model: mangle.Model) -> list[str]:
    """The hypotheses section of the research brief."""
    found = shadow(model)
    if not found:
        return []
    lines = [
        "Hypotheses (proposed rules in shadow; NOT evidence, never cited as established; "
        "the owner approves them with /rules):"
    ]
    for i, (fact, p, premises) in enumerate(found, 1):
        lines.append(
            f"H{i}. {reasoning._fmt(fact)} — would follow from "
            f"{' + '.join(reasoning._fmt(x) for x in premises)} by {p.id} ({p.name})"
        )
    return lines


def describe_for_prompt() -> str:
    """One line for the system prompt when proposals are pending or approved."""
    rows = listing()
    if not rows:
        return ""
    n_prop = sum(r.status == "proposed" for r in rows)
    n_app = sum(r.status == "approved" for r in rows)
    return f" Rules: {n_app} approved (run with the core), {n_prop} proposed (shadow only)."


def warnings_for(name: str, clause: str) -> list[str]:
    """The lint's warnings for a rule (its errors refuse it in `propose`)."""
    from . import rulelint

    found = rulelint.project_lint(f"# {name}\n{clause}")
    return [f.message for f in found if f.level == "warning"]


def payload(p: Proposal) -> dict[str, Any]:
    return {
        "id": p.id,
        "name": p.name,
        "head": p.head,
        "clause": p.clause,
        "status": p.status,
        "hits": p.hits,
    }
