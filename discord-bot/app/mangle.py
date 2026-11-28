"""The Mangle Datalog engine behind the claims checker, and the model it fills.

Facts the tools record go to the `reasoner` binary (discord-bot/reasoner, Go, embedding
Google's Mangle); it saturates them under the rules in reasoner/rules.mg and returns every
derived fact with the rule that produced it and the premises it rests on. `Model` holds
ground and derived facts alike, and `proof()` unfolds a conclusion down to the ground facts
a source supplied.

The binary runs per evaluation over stdin/stdout: no network, so the boot suites (which
forbid sockets) exercise the real engine, and the read-only container needs nothing else.
Rules live with the engine, not here; `rules()` reads them back so the vocabulary checks
can hold the two in step.
"""

from __future__ import annotations

import functools
import json
import logging
import os
import statistics
import subprocess
import time
from collections import defaultdict, deque
from collections.abc import Callable, Sequence
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

log = logging.getLogger("discord-bot.mangle")

Term = str | int | float
Fact = tuple[str, tuple[Term, ...]]

# Where the engine is: the image installs it; a checkout builds it with `make -C reasoner`.
_CANDIDATES = (
    os.environ.get("DISCORD_REASONER_BIN", ""),
    "/usr/local/bin/reasoner",
    str(Path(__file__).resolve().parent.parent / "reasoner" / "bin" / "reasoner"),
)

# How long each run took, by program: a Prometheus histogram (cumulative bucket counts, sum,
# count; /metrics renders it) and the last runs, for an in-process median without a query.
# Measured 2026-11-01 on a checkout: rules-only 2.5 ms, 20 facts 12 ms, 40 claims 6 ms, a
# 200-entity ownership chain (20k derived owned_by facts, each explained) 4.2 s.
BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0)
timings: dict[tuple[str, float], int] = defaultdict(int)  # (program, bucket) -> runs within
totals: dict[str, tuple[int, float]] = defaultdict(lambda: (0, 0.0))  # program -> (runs, sum s)
recent: dict[str, deque[float]] = defaultdict(lambda: deque(maxlen=256))


def _timed(program: str, seconds: float) -> None:
    for b in BUCKETS:
        if seconds <= b:
            timings[(program, b)] += 1
    n, s = totals[program]
    totals[program] = (n + 1, s + seconds)
    recent[program].append(seconds)


def median(program: str) -> float | None:
    """The median of the last runs of `program`, seconds; None before the first."""
    r = recent.get(program)
    return statistics.median(r) if r else None


_limit: float | None = None


def _timeout() -> float:
    """settings.reasoner_seconds in the bot; the same default anywhere the bot's settings
    are not configured (the offline eval scorer imports reasoning without them)."""
    global _limit
    if _limit is None:
        try:
            from .config import settings

            _limit = settings.reasoner_seconds
        except Exception:  # noqa: BLE001 -- no bot settings in this process
            _limit = 30.0
    return _limit


class EngineError(RuntimeError):
    """The reasoner binary is missing, refused the input, or failed."""


@dataclass(frozen=True)
class Rule:
    name: str
    head: str
    body: tuple[str, ...]
    # Where the clause is: its 1-based line in the composed text, and whether it came from
    # the embedded program ("core"), a request's program override ("override") or the
    # request's extra rules ("request"). Only rules_with_lines() fills them.
    line: int = 0
    origin: str = "core"


@dataclass
class Why:
    """How a fact is known: a source label for a ground fact, or a rule and its premises."""

    source: str | None = None
    rule: str | None = None
    premises: tuple[Fact, ...] = ()
    # Negated premises: facts that were not on file when the rule fired.
    absent: tuple[Fact, ...] = ()


@dataclass
class Model:
    """Ground facts plus everything the rules derive, with a derivation per fact."""

    facts: dict[str, set[tuple[Term, ...]]] = field(default_factory=lambda: defaultdict(set))
    why: dict[Fact, Why] = field(default_factory=dict)

    def add(self, pred: str, args: tuple[Term, ...], source: str) -> None:
        if args not in self.facts[pred]:
            self.facts[pred].add(args)
            self.why[(pred, args)] = Why(source=source)

    def query(self, pred: str, *pattern: Any) -> list[tuple[Term, ...]]:
        """Facts matching `pattern`, where None matches anything."""
        return sorted(
            (
                f
                for f in self.facts.get(pred, ())
                if len(f) == len(pattern)
                and all(p is None or p == v for p, v in zip(pattern, f, strict=True))
            ),
            key=repr,
        )

    def proof(self, fact: Fact) -> list[tuple[Fact, Why]]:
        """`fact` and every fact it rests on, premises before conclusions, no repeats."""
        seen: set[Fact] = set()
        out: list[tuple[Fact, Why]] = []

        def visit(f: Fact) -> None:
            if f in seen:
                return
            seen.add(f)
            why = self.why[f]
            for p in why.premises:
                visit(p)
            out.append((f, why))

        visit(fact)
        return out


def binary() -> str:
    for c in _CANDIDATES:
        if c and os.access(c, os.X_OK):
            return c
    raise EngineError(
        "reasoner binary not found; the image installs /usr/local/bin/reasoner, a checkout "
        "builds it with `make -C discord-bot/reasoner` (DISCORD_REASONER_BIN overrides)"
    )


# The rule sets the binary embeds: the research rules over tool facts, the operational
# rules over this request's admission record and tool ledger, and the verdict rules over
# an answer's claims and what they met.
Program = Literal["research", "operational", "verdicts", "loop", "next", "runbooks"]


def _run(program: Program, args: Sequence[str], payload: dict | None) -> dict:
    limit = _timeout()
    started = time.perf_counter()
    try:
        done = subprocess.run(  # noqa: S603 -- our own binary, fixed arguments, JSON on stdin
            [binary(), program, *args],
            input=json.dumps(payload) if payload is not None else "",
            capture_output=True,
            text=True,
            timeout=limit,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        _timed(program, limit)
        raise EngineError(f"reasoner took longer than {limit:.0f}s") from exc
    elapsed = time.perf_counter() - started
    _timed(program, elapsed)
    n = len(payload["facts"]) if payload else 0
    if elapsed > limit / 4:
        log.warning(
            "reasoner %s took %.2fs over %d facts (limit %.0fs)", program, elapsed, n, limit
        )
    else:
        log.debug("reasoner %s %.1fms over %d facts", program, elapsed * 1000, n)
    if done.returncode != 0:
        raise EngineError(done.stderr.strip() or f"reasoner exited {done.returncode}")
    try:
        return json.loads(done.stdout)
    except json.JSONDecodeError as exc:
        raise EngineError(f"reasoner returned no JSON: {done.stdout[:200]!r}") from exc


@functools.lru_cache(maxsize=8)
def rules(program: Program = "research") -> tuple[Rule, ...]:
    """The rules the engine applies, by name, head and body predicates."""
    out = _run(program, ["rules"], None)
    return tuple(Rule(r["name"], r["head"], tuple(r["body"])) for r in out["rules"])


@functools.lru_cache(maxsize=8)
def declared(program: Program = "research") -> dict[str, int]:
    """The ground predicates the rules declare, with their arities."""
    return dict(_run(program, ["rules"], None).get("edb", {}))


@functools.lru_cache(maxsize=8)
def source(program: Program = "research") -> str:
    """The program's embedded rule text, as the binary carries it."""
    done = subprocess.run(  # noqa: S603
        [binary(), program, "source"],
        capture_output=True,
        text=True,
        timeout=_timeout(),
        check=False,
    )
    if done.returncode != 0:
        raise EngineError(done.stderr.strip() or f"reasoner exited {done.returncode}")
    return done.stdout


def _with_lines(out: dict) -> tuple[Rule, ...]:
    return tuple(
        Rule(
            r["name"],
            r["head"],
            tuple(r["body"]),
            int(r.get("line") or 0),
            str(r.get("origin") or "core"),
        )
        for r in out["rules"]
    )


def rules_with_lines(
    program: Program = "research",
    program_text: str | None = None,
    *,
    rules: str = "",
    decls: dict[str, int] | None = None,
) -> tuple[Rule, ...]:
    """The rules with their line and origin, read now (never cached: the rules workbench
    asks about an override or extra rules that exist for one request). With neither, the
    embedded program as `rules` mode describes it."""
    if not program_text and not rules.strip() and not decls:
        return _with_lines(_run(program, ["rules"], None))
    payload: dict[str, Any] = {"facts": [], "rules": rules}
    if decls:
        payload["decls"] = dict(decls)
    if program_text:
        payload["program"] = program_text
    return _with_lines(_run(program, ["check"], payload))


def check(
    rules: str,
    decls: dict[str, int] | None = None,
    program: Program = "research",
    *,
    program_text: str | None = None,
) -> tuple[Rule, ...]:
    """Load the program with `rules` appended (and `decls` declared) without evaluating:
    the rules as the engine read them, or an EngineError saying why it refused (a parse
    error, a rule with no name comment, a declaration the core makes, a negation that
    cannot be stratified)."""
    payload: dict[str, Any] = {"facts": [], "rules": rules}
    if decls:
        payload["decls"] = dict(decls)
    if program_text:
        payload["program"] = program_text
    out = _run(program, ["check"], payload)
    return tuple(Rule(r["name"], r["head"], tuple(r["body"])) for r in out["rules"])


# The rules workbench (app/rules_api.py) scores a candidate program through the production
# checker (reasoning.check), which calls evaluate() itself: the candidate travels in this
# context variable, {program: {"program_text": str | None, "rules": str | None}}, set only
# inside the workbench's own worker thread. Unset (every production turn), evaluate sends
# exactly what it always has.
WORKBENCH: ContextVar[dict[str, dict[str, Any]] | None] = ContextVar(
    "mangle_workbench", default=None
)


# How each argument travels: "d" a date string the engine orders as a time, "f" a number
# (every number kind reads to a float), "n" an integer, "s" everything else.
Tags = Callable[[str], Sequence[str]]


def _encode(tag: str, v: Term) -> dict:
    if tag == "d":
        return {"d": str(v)}
    if tag == "f":
        return {"f": float(v)}
    if tag == "n":
        return {"n": int(v)}
    if tag == "a":  # as recorded: a number travels as a float, anything else as a string
        return (
            {"f": float(v)}
            if isinstance(v, int | float) and not isinstance(v, bool)
            else {"s": str(v)}
        )
    return {"s": str(v)}


def _decode(a: dict) -> Term:
    if "f" in a:
        return float(a["f"])
    if "n" in a:
        return int(a["n"])
    return a["d"] if "d" in a else a["s"]


def _fact(f: dict) -> Fact:
    return f["p"], tuple(_decode(a) for a in f["a"])


def evaluate(
    model: Model,
    tags: Tags,
    program: Program = "research",
    *,
    decls: dict[str, int] | None = None,
    rules: str = "",
    program_text: str | None = None,
) -> Model:
    """Saturate `model` under the program's rules; derived facts carry their rule and premises.
    `decls` declares ground predicates the program does not (a data-source spec's facts, with
    their arity); `rules` appends named rules in the program's syntax (approved or proposed,
    app/hypotheses.py). The embedded program is the core: a declaration it already makes, an
    unnamed rule or an unstratifiable one is an EngineError, never an override.
    `program_text` replaces the embedded program for this one run (the rules workbench;
    production turns never pass it)."""
    bench = WORKBENCH.get()
    if bench is not None and program in bench:
        over = bench[program]
        program_text = over.get("program_text") or program_text
        if over.get("rules") is not None:
            rules = over["rules"]
    facts = [
        {"p": pred, "a": [_encode(t, v) for t, v in zip(tags(pred), args, strict=True)]}
        for pred, fs in model.facts.items()
        for args in fs
    ]
    if not facts:
        return model
    payload: dict[str, Any] = {"facts": facts}
    if decls:
        payload["decls"] = dict(decls)
    if rules.strip():
        payload["rules"] = rules
    if program_text:
        payload["program"] = program_text
    out = _run(program, [], payload)
    for d in out["derived"]:
        pred, args = _fact(d)
        if args in model.facts[pred]:
            continue
        model.facts[pred].add(args)
        model.why[(pred, args)] = Why(
            rule=d["rule"],
            premises=tuple(_fact(p) for p in d["premises"]),
            absent=tuple(_fact(p) for p in d.get("absent", ())),
        )
    return model
