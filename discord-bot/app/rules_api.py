"""The rules workbench's routes (`/api/rules/*`): run Mangle rules over real facts, see the
proofs, measure a candidate program on the claims eval's dev split, and onboard a data
source spec (vscode-extension/docs/rules-api.md is the contract, docs/agent-api.md the
summary).

Owner only (logs_api._gate), behind the session API's admission. Engine work runs in a
worker thread under one module semaphore (429 when busy) and a 45 s budget, under nginx's
60 s read timeout. A program override, extra rules and a draft spec exist only inside one
request: the production programs are never changed here; `propose` (hypotheses.propose's
checks, then a human's /rules approval) and `source/register` (source_specs.register) are
the only writes, and neither writes a file.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import re
import time
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import yaml
from starlette.requests import Request
from starlette.responses import JSONResponse

from . import logs_api, mangle

if TYPE_CHECKING:
    from starlette.routing import Route

log = logging.getLogger("discord-bot.rules-api")

PROGRAMS: dict[mangle.Program, str] = {
    "research": "rules.mg",
    "operational": "operational.mg",
    "verdicts": "verdicts.mg",
    "loop": "loop.mg",
    "next": "next.mg",
    "runbooks": "runbooks.mg",
}
BUDGET = 45.0
MAX_PROGRAM = 24_000
MAX_RULES = 8_000
MAX_INLINE_FACTS = 200
MAX_DERIVED = 2_000
MAX_CORPUS_FACTS = 400
MAX_SPEC = 64_000
MAX_TEXT = 2_000_000
MAX_ROWS = 200
SCORE_MAX = 60
SECRET_NAME = re.compile(r"^[A-Z][A-Z0-9_]{2,63}$")
PRED = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
TICKET = re.compile(r"^TKT-\d{1,8}$")
THREAD = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}")
SELECTORS = ("ticket", "thread", "rid", "corpus")

_busy = asyncio.Semaphore(1)


class Refused(Exception):
    """A request refused with a status and a JSON body."""

    def __init__(self, status: int, message: str, **extra: Any) -> None:
        super().__init__(message)
        self.status, self.body = status, {"error": message, **extra}


def _error(status: int, message: str, **extra: Any) -> JSONResponse:
    return JSONResponse({"error": message, **extra}, status)


def _owner(request: Request) -> str | None:
    try:
        email, _ns, _bot = logs_api._gate(request)
    except logs_api.NotOwner:
        return None
    return str(email)


async def _body(request: Request) -> dict[str, Any]:
    try:
        body = await request.json()
    except ValueError:
        raise Refused(400, "the body must be a JSON object") from None
    if not isinstance(body, dict):
        raise Refused(400, "the body must be a JSON object")
    return body


def _program(body: dict[str, Any]) -> mangle.Program:
    program = body.get("program", "research")
    if program not in PROGRAMS:
        raise Refused(400, "unknown program")
    return program


def _text(body: dict[str, Any], key: str, cap: int) -> str:
    value = body.get(key)
    if value is None:
        return ""
    if not isinstance(value, str):
        raise Refused(400, f"{key} must be a string")
    if len(value) > cap:
        raise Refused(413, f"{key} too large")
    return value


def _decls(raw: Any) -> dict[str, int]:
    if raw in (None, {}):
        return {}
    if not isinstance(raw, dict) or len(raw) > 200:
        raise Refused(400, "decls must be an object of predicate names to arities")
    out = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not PRED.match(k):
            raise Refused(400, f"decls: {str(k)[:40]!r} is not a predicate name")
        if isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= 16:
            raise Refused(400, f"decls: {k} needs an arity 1..16")
        out[k] = v
    return out


def _jsonable(v: Any) -> Any:
    if v is None or isinstance(v, bool | int | float | str):
        return v
    return str(v)


async def _engine(fn, *args: Any, budget: float = BUDGET) -> Any:
    """`fn(*args)` in a worker thread within the budget; an engine refusal is a 400."""
    try:
        return await asyncio.wait_for(asyncio.to_thread(fn, *args), max(0.1, budget))
    except TimeoutError:
        raise Refused(504, "rules evaluation timed out") from None
    except mangle.EngineError as exc:
        raise Refused(400, f"engine: {str(exc)[:600]}") from None


def _approved_text() -> str:
    from . import hypotheses

    try:
        return hypotheses.approved_text()
    except Exception:  # noqa: BLE001 -- NoStore, or a store this process cannot read
        return ""


def _approved_names() -> set[str]:
    from . import hypotheses

    try:
        return {p.name for p in hypotheses.approved()}
    except Exception:  # noqa: BLE001
        return set()


def _rule_info(r: mangle.Rule, approved: set[str] | frozenset[str] = frozenset()) -> dict[str, Any]:
    origin = r.origin
    if origin == "request" and r.name in approved:
        origin = "approved"
    return {"name": r.name, "head": r.head, "body": list(r.body), "line": r.line, "origin": origin}


def _guarded(handler):
    """Owner gate, then the handler; a Refused becomes its response."""

    async def route(request: Request) -> JSONResponse:
        email = _owner(request)
        if email is None:
            return _error(403, "Owner only")
        try:
            return await handler(request, email)
        except Refused as exc:
            return JSONResponse(exc.body, exc.status)

    route.__name__ = handler.__name__
    route.__doc__ = handler.__doc__
    return route


def _exclusive(handler):
    """One engine job at a time: a second is 429, not queued behind the first."""

    async def run(request: Request, email: str) -> JSONResponse:
        if _busy.locked():
            return JSONResponse({"error": "busy", "retry_after": 2}, 429)
        async with _busy:
            return await handler(request, email)

    run.__name__ = handler.__name__
    run.__doc__ = handler.__doc__
    return run


# ── programs ─────────────────────────────────────────────────────────────────


def _programs_payload() -> dict[str, Any]:
    from . import reasoning

    approved = _approved_text()
    programs = []
    for name, file in PROGRAMS.items():
        programs.append(
            {
                "name": name,
                "file": file,
                "source": mangle.source(name),
                "declared": dict(mangle.declared(name)),
                "rules": [_rule_info(r) for r in mangle.rules_with_lines(name)],
            }
        )
    vocabulary = {
        p: {"args": list(spec[0]), "meaning": spec[1], "cues": spec[2], "single": spec[3]}
        for p, spec in reasoning.VOCABULARY.items()
    }
    return {
        "programs": programs,
        "vocabulary": vocabulary,
        "arg_kind": dict(reasoning.ARG_KIND),
        "approved_rules": approved,
    }


@_guarded
async def programs(request: Request, email: str) -> JSONResponse:
    """GET /api/rules/programs"""
    return JSONResponse(await _engine(_programs_payload))


# ── check ────────────────────────────────────────────────────────────────────

_ENGINE_LINE = re.compile(r"\bline (\d+)\b")
_ENGINE_POS = re.compile(r"\b(\d+):\d+\b")  # the parser's line:column
_ENGINE_QUOTED = re.compile(r'(?:rule|shadows rule) "((?:[^"\\]|\\.)*)"')


def _rules_start(base: str, decls: dict[str, int], rules: str) -> int:
    """The 1-based line of the first line of `rules` in the engine's composed text
    (main.go compose: base, "\\n", one Decl line each, "\\n", the rules stripped)."""
    leading = rules[: len(rules) - len(rules.lstrip())].count("\n")
    return base.count("\n") + len(decls) + 3 - leading


def _engine_line(message: str, target_text: str, *, shift: int = 0) -> int:
    m = _ENGINE_QUOTED.search(message)
    if m:
        needle = m.group(1).replace('\\"', '"').strip()
        for i, line in enumerate(target_text.splitlines(), 1):
            t = line.strip()
            if t and (t == needle or t == f"# {needle}" or needle in t):
                return i
    m = _ENGINE_LINE.search(message) or _ENGINE_POS.search(message)
    if m:
        n = int(m.group(1)) - shift
        if n >= 1:
            return min(n, max(1, target_text.count("\n") + 1))
    return 1


def _check(
    program: mangle.Program, program_text: str, rules: str, decls: dict[str, int], target: str
) -> dict:
    from . import rulelint

    text = program_text if target == "program" else rules
    if target == "program" and not text:
        text = mangle.source(program)
    diagnostics: list[dict[str, Any]] = []
    if text.strip():
        for f in rulelint.project_lint(text, program, decls):
            diagnostics.append(
                {
                    "severity": f.level if f.level in ("error", "warning") else "info",
                    "line": max(1, int(f.line)),
                    "col": 1,
                    "message": f.message,
                    "source": "lint",
                }
            )
    infos: list[dict[str, Any]] = []
    try:
        infos = [
            _rule_info(r)
            for r in mangle.rules_with_lines(
                program, program_text or None, rules=rules, decls=decls or None
            )
        ]
    except mangle.EngineError as exc:
        message = str(exc)
        shift = 0
        if target == "rules":
            base = program_text or mangle.source(program)
            shift = _rules_start(base, decls, rules) - 1
        diagnostics.append(
            {
                "severity": "error",
                "line": _engine_line(message, text, shift=shift),
                "col": 1,
                "message": message[:600],
                "source": "engine",
            }
        )
    ok = not any(d["severity"] == "error" for d in diagnostics)
    return {"ok": ok, "diagnostics": diagnostics, "rules": infos, "override": bool(program_text)}


@_guarded
@_exclusive
async def check(request: Request, email: str) -> JSONResponse:
    """POST /api/rules/check"""
    body = await _body(request)
    program = _program(body)
    program_text = _text(body, "program_text", MAX_PROGRAM)
    rules = _text(body, "rules", MAX_RULES)
    decls = _decls(body.get("decls"))
    target = body.get("target", "rules")
    if target not in ("rules", "program"):
        raise Refused(400, "target must be rules or program")
    out = await _engine(_check, program, program_text, rules, decls, target)
    return JSONResponse(out)


# ── facts ────────────────────────────────────────────────────────────────────


def _limit(raw: Any, default: int = 200) -> int:
    if raw in (None, ""):
        return default
    try:
        n = int(raw)
    except (TypeError, ValueError):
        raise Refused(400, "limit must be 1..400") from None
    if not 1 <= n <= MAX_CORPUS_FACTS:
        raise Refused(400, "limit must be 1..400")
    return n


def _recall(key: str, limit: int):
    from . import goal_facts

    return goal_facts.recall(key, limit=limit + 1)


async def load_facts(selector: dict[str, Any], email: str, limit: int = 200) -> dict[str, Any]:
    """Facts by one selector (ticket, thread, rid or corpus), as /api/rules/facts returns
    them. Refused with the status the contract gives."""
    from . import rule_corpora, traces

    chosen = [k for k in SELECTORS if selector.get(k) not in (None, "")]
    if len(chosen) != 1:
        raise Refused(400, "give exactly one of ticket, thread, rid, corpus")
    kind = chosen[0]
    value = str(selector[kind])
    facts: list[list[Any]] = []
    decls: dict[str, int] = {}
    quarantined: dict[str, int] = {}
    truncated = False
    if kind in ("ticket", "thread"):
        if kind == "ticket":
            if not TICKET.match(value):
                raise Refused(400, "ticket must look like TKT-0017")
            key = value
        else:
            if not THREAD.match(value):
                raise Refused(400, "thread must be a thread id")
            who = hashlib.sha256(email.lower().encode()).hexdigest()[:16]
            key = f"thread:{value}:{who}"  # as app/thread_memory.py keys it
        got = await asyncio.to_thread(_recall, key, limit)
        if kind == "ticket" and not got.runs and not got.facts and not got.quarantined:
            raise Refused(404, "no such ticket")
        facts = [[p, list(a), s] for p, a, s in got.facts]
        quarantined = dict(got.quarantined)
    elif kind == "rid":
        if not logs_api.RID.match(value):
            raise Refused(400, "rid must be 6-32 hex characters")
        trace = traces.get(value)
        if trace is None or trace.source != "memory" or (trace.facts_count and not trace.facts):
            raise Refused(404, "facts not kept for this rid")
        facts = [list(f) for f in trace.facts]
    else:
        subject = str(selector.get("subject") or "")
        sample_raw = selector.get("sample") or 0
        try:
            sample = int(sample_raw)
        except (TypeError, ValueError):
            raise Refused(400, "sample must be a number") from None
        if not 0 <= sample <= MAX_CORPUS_FACTS:
            raise Refused(400, "sample must be 1..400")
        try:
            if value == "congress":
                loaded = await rule_corpora.load_congress(subject, limit=limit)
            else:
                loaded = await asyncio.to_thread(
                    lambda: rule_corpora.load(
                        value, subject=subject or None, sample=sample, limit=limit
                    )
                )
        except rule_corpora.CorpusUnavailable as exc:
            raise Refused(503, str(exc)) from None
        except rule_corpora.CorpusError as exc:
            raise Refused(400, str(exc)) from None
        facts, decls = loaded.facts, dict(loaded.decls)
        truncated = bool(loaded.meta.get("truncated"))
    if len(facts) > limit:
        facts, truncated = facts[:limit], True
    facts = [[p, [_jsonable(x) for x in a], s] for p, a, s in facts]
    return {
        "facts": facts,
        "decls": decls,
        "count": len(facts),
        "truncated": truncated,
        "quarantined": quarantined,
        "ref": {"kind": kind, "value": value},
    }


@_guarded
async def facts(request: Request, email: str) -> JSONResponse:
    """GET /api/rules/facts"""
    q = dict(request.query_params.items())
    limit = _limit(q.pop("limit", None))
    return JSONResponse(await load_facts(q, email, limit))


# ── eval ─────────────────────────────────────────────────────────────────────


def _known_tags(program: str) -> Mapping[str, Sequence[str]]:
    """The argument tags each program's own callers send, where a table exists."""
    with contextlib.suppress(Exception):
        if program == "verdicts":
            from . import reasoning

            return dict(reasoning._VERDICT_TAGS)
        if program == "operational":
            from . import operational

            return dict(operational._TAGS)
        if program == "loop":
            from . import goal_worker

            return dict(goal_worker._LOOP_TAGS)
    return {}


def _infer(v: Any) -> str:
    if isinstance(v, bool):
        return "s"
    if isinstance(v, int | float):
        return "f"
    return "d" if isinstance(v, str) and DATE.match(v) else "s"


def _model(program: str, triples: list[list[Any]]) -> tuple[mangle.Model, Any, int]:
    """The facts as the engine reads them for `program`, and the tag function."""
    from . import reasoning

    known = _known_tags(program)
    seen: dict[str, list[str]] = {}
    m = mangle.Model()
    used = 0
    for row in triples:
        pred, args, src = row[0], tuple(row[1]), str(row[2] if len(row) > 2 else "")
        if program == "research" and pred in reasoning.VOCABULARY:
            values = reasoning.canonical(pred, args)
            if values is None:
                continue
            args = values
        m.add(pred, tuple(args), src)
        used += 1
        if pred not in seen:
            seen[pred] = [_infer(a) for a in args]

    def tags(pred: str) -> Sequence[str]:
        if program == "research" and pred in reasoning.VOCABULARY:
            return reasoning._tags(pred)
        if program == "runbooks":
            return ["s"] if pred == "held" else ["s", "s"]
        if pred in known:
            return known[pred]
        if program == "next":
            with contextlib.suppress(Exception):
                from . import goal_steps

                return goal_steps._tags(pred)
        return seen.get(pred, [])

    return m, tags, used


def _run_model(
    program: mangle.Program,
    triples: list[list[Any]],
    decls: dict[str, int],
    rules: str,
    program_text: str | None,
) -> tuple[mangle.Model, int, int]:
    """(the saturated model, facts used, milliseconds)."""
    m, tags, used = _model(program, triples)
    started = time.perf_counter()
    try:
        m = mangle.evaluate(
            m, tags, program, decls=decls or None, rules=rules, program_text=program_text
        )
    except (TypeError, ValueError) as exc:
        raise Refused(400, f"a fact does not fit its predicate: {str(exc)[:200]}") from None
    return m, used, int((time.perf_counter() - started) * 1000)


def _derived(m: mangle.Model) -> list[tuple[mangle.Fact, mangle.Why]]:
    out = [(f, w) for f, w in m.why.items() if w.rule is not None]
    out.sort(key=lambda x: (x[0][0], repr(x[0][1])))
    return out


def _pair(f: mangle.Fact) -> list[Any]:
    return [f[0], [_jsonable(a) for a in f[1]]]


@_guarded
@_exclusive
async def evaluate(request: Request, email: str) -> JSONResponse:
    """POST /api/rules/eval"""
    from . import reasoning

    started = time.monotonic()
    body = await _body(request)
    program = _program(body)
    program_text = _text(body, "program_text", MAX_PROGRAM)
    rules_given = body.get("rules") is not None
    rules = _text(body, "rules", MAX_RULES)
    decls = _decls(body.get("decls"))
    inline, source = body.get("facts"), body.get("source")
    if inline is not None and source is not None:
        raise Refused(400, "give facts or source, not both")
    if source is not None:
        if not isinstance(source, dict):
            raise Refused(400, "source must be an object")
        sel = dict(source)
        limit = _limit(sel.pop("limit", None))
        loaded = await load_facts(sel, email, limit)
        triples, decls = loaded["facts"], {**loaded["decls"], **decls}
    else:
        triples = inline or []
        if not isinstance(triples, list):
            raise Refused(400, "facts must be a list of [pred, [args], src]")
        if len(triples) > MAX_INLINE_FACTS:
            raise Refused(413, "facts too large")
        for t in triples:
            if (
                not isinstance(t, list)
                or len(t) not in (2, 3)
                or not isinstance(t[0], str)
                or not PRED.match(t[0])
                or not isinstance(t[1], list)
                or not all(isinstance(a, str | int | float | bool) for a in t[1])
            ):
                raise Refused(400, "facts must be a list of [pred, [args], src]")
    all_decls = {**(reasoning.extension_decls() if program == "research" else {}), **decls}
    # Approved rules extend the research program alone (reasoning.Research.model).
    approved = _approved_text() if program == "research" else ""
    candidate_rules = rules if rules_given else approved
    approved_names = _approved_names() if program == "research" and not rules_given else set()

    def candidate():
        m, used, ms = _run_model(program, triples, all_decls, candidate_rules, program_text or None)
        infos = mangle.rules_with_lines(
            program, program_text or None, rules=candidate_rules, decls=all_decls or None
        )
        return m, used, ms, infos

    m, used, cand_ms, infos = await _engine(candidate)
    origin: dict[str, str] = {}
    for r in infos:
        origin.setdefault(r.name, _rule_info(r, approved_names)["origin"])
    derived = _derived(m)
    fired = Counter(w.rule for _f, w in derived)
    rows = []
    for f, w in derived[:MAX_DERIVED]:
        rows.append(
            {
                "p": f[0],
                "a": [_jsonable(a) for a in f[1]],
                "rule": w.rule,
                "origin": origin.get(w.rule or "", "core"),
                "premises": [
                    [*_pair(p), (m.why[p].source or "") if p in m.why else ""] for p in w.premises
                ],
                "absent": [_pair(a) for a in w.absent],
            }
        )
    out: dict[str, Any] = {
        "derived": rows,
        "truncated": len(derived) > MAX_DERIVED,
        "diff": None,
        "baseline": None,
        "timing": {"candidate_ms": cand_ms, "baseline_ms": None, "baseline_skipped": True},
        "rules_fired": dict(fired),
        "facts_used": used,
        "override": bool(program_text),
    }
    remaining = BUDGET - (time.monotonic() - started)
    if body.get("baseline", True) is not False and remaining > 0.5:
        try:
            base, _u, base_ms = await asyncio.wait_for(
                asyncio.to_thread(_run_model, program, triples, all_decls, approved, None),
                remaining,
            )
        except (TimeoutError, mangle.EngineError) as exc:
            log.info("rules eval baseline skipped why=%s", type(exc).__name__)
        else:
            b = dict(_derived(base))
            c = dict(derived)
            added = sorted((f for f in c if f not in b), key=lambda f: (f[0], repr(f[1])))
            removed = sorted((f for f in b if f not in c), key=lambda f: (f[0], repr(f[1])))
            by_rule: dict[str, dict[str, int]] = defaultdict(lambda: {"added": 0, "removed": 0})
            for f in added:
                by_rule[c[f].rule or ""]["added"] += 1
            for f in removed:
                by_rule[b[f].rule or ""]["removed"] += 1
            out["diff"] = {
                "added": [_pair(f) for f in added],
                "removed": [_pair(f) for f in removed],
                "by_rule": dict(by_rule),
            }
            out["baseline"] = {"count": len(b)}
            out["timing"].update(baseline_ms=base_ms, baseline_skipped=False)
    log.info(
        "rules eval email=%s program=%s override=%s facts=%d derived=%d",
        email,
        program,
        bool(program_text),
        used,
        len(derived),
    )
    return JSONResponse(out)


# ── score ────────────────────────────────────────────────────────────────────


def _claims_cases(limit: int) -> list[tuple[str, list[list[Any]], list[dict[str, Any]]]]:
    """(subject, its facts, its answers) for the first `limit` dev-split subjects, sorted."""
    from . import rule_corpora

    root = rule_corpora.CLAIMS_DIR
    by_subject: dict[str, tuple[list, list]] = {}
    for path in sorted(root.glob("cases-*.json")):
        sub_path = root / path.name.replace("cases-", "subjects-", 1)
        try:
            cases = json.loads(path.read_text())
            subjects = {s["key"]: s for s in json.loads(sub_path.read_text())["subjects"]}
        except (OSError, ValueError, KeyError):
            continue
        for answer in cases.get("answers", ()):
            key = answer.get("subject")
            if key not in subjects or rule_corpora.split_of(key) != "dev":
                continue
            entry = by_subject.setdefault(key, (subjects[key]["facts"], []))
            entry[1].append(answer)
    return [(k, *by_subject[k]) for k in sorted(by_subject)[:limit]]


def _verdicts(facts: list, answer: dict[str, Any]) -> list[tuple[dict, str]]:
    from . import reasoning

    research = reasoning.Research([(p, tuple(a), s) for p, a, s in facts])
    sentences = [s for s in answer.get("sentences", ()) if s.get("claim")]
    claims: list[reasoning.Claim | None] = []
    for s in sentences:
        try:
            claims.append(reasoning.Claim(sentence=s["text"], **s["claim"]))
        except Exception:  # noqa: BLE001 -- a malformed case claim is skipped, not fatal
            claims.append(None)
    kept = [(s, c) for s, c in zip(sentences, claims, strict=True) if c is not None]
    if not kept:
        return []
    results = reasoning.check(research, [c for _s, c in kept], None, text=answer.get("text"))
    return [(s, r.verdict) for (s, _c), r in zip(kept, results, strict=False)]


def _score(program: str, program_text: str, rules: str | None, limit: int) -> dict[str, Any]:
    cases = _claims_cases(limit)
    confusion: dict[str, dict[str, Counter]] = {
        "baseline": defaultdict(Counter),
        "candidate": defaultdict(Counter),
    }
    changed = []
    bench = {program: {"program_text": program_text or None, "rules": rules}}
    for key, facts, answers in cases:
        for answer in answers:
            before = _verdicts(facts, answer)
            token = mangle.WORKBENCH.set(bench)
            try:
                after = _verdicts(facts, answer)
            finally:
                mangle.WORKBENCH.reset(token)
            for (s, b), (_s, a) in zip(before, after, strict=False):
                truth = "proved" if s.get("truth") else "contradicted"
                confusion["baseline"][truth][b] += 1
                confusion["candidate"][truth][a] += 1
                if a != b:
                    changed.append(
                        {
                            "subject": key,
                            "text": s["text"],
                            "claim": {
                                "predicate": s["claim"]["predicate"],
                                "args": [_jsonable(x) for x in s["claim"].get("args", [])],
                            },
                            "truth": truth,
                            "before": b,
                            "after": a,
                        }
                    )
    return {
        "n": len(cases),
        "confusion": {k: {t: dict(c) for t, c in v.items()} for k, v in confusion.items()},
        "changed": changed,
    }


@_guarded
@_exclusive
async def score(request: Request, email: str) -> JSONResponse:
    """POST /api/rules/score"""
    body = await _body(request)
    program = _program(body)
    program_text = _text(body, "program_text", MAX_PROGRAM)
    rules = _text(body, "rules", MAX_RULES) if body.get("rules") is not None else None
    if body.get("corpus", "claims") != "claims":
        raise Refused(400, "only the claims corpus is scored")
    if body.get("split", "dev") != "dev":
        raise Refused(400, "test split is sealed")
    limit = body.get("limit", SCORE_MAX)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= SCORE_MAX:
        raise Refused(400, f"limit must be 1..{SCORE_MAX}")
    out = await _engine(_score, program, program_text, rules, limit)
    log.info(
        "rules score email=%s program=%s n=%d changed=%d",
        email,
        program,
        out["n"],
        len(out["changed"]),
    )
    return JSONResponse(out)


# ── propose ──────────────────────────────────────────────────────────────────


@_guarded
@_exclusive
async def propose(request: Request, email: str) -> JSONResponse:
    """POST /api/rules/propose -- the module's only write to the rules store."""
    from . import hypotheses

    body = await _body(request)
    name = _text(body, "name", 120)
    rule = _text(body, "rule", MAX_RULES)
    meaning = _text(body, "meaning", 400)
    args = body.get("args") or []
    kinds = body.get("kinds") or {}
    single = body.get("single")
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise Refused(400, "args must be a list of names")
    if not isinstance(kinds, dict) or not all(isinstance(v, str) for v in kinds.values()):
        raise Refused(400, "kinds must map argument names to kinds")
    if single is not None and not isinstance(single, str):
        raise Refused(400, "single must be an argument name or null")

    def run():
        return hypotheses.propose(
            name,
            rule,
            meaning,
            args,
            kinds,
            single=single,
            cues=str(body.get("cues") or ""),
            domain=str(body.get("domain") or ""),
            proposer=email,
        )

    try:
        p = await _engine(run)
    except Refused:
        raise
    except ValueError as exc:
        raise Refused(400, str(exc)) from None
    return JSONResponse(hypotheses.payload(p))


# ── source workbench ─────────────────────────────────────────────────────────


def _yaml_line(text: str, path: str) -> int:
    """The 1-based line of a dotted key path in YAML text, walking keys by indentation;
    the deepest key found when the rest is not there, 1 when none is."""
    lines = text.splitlines()
    start, indent, found = 0, -1, 0
    for part in path.split("."):
        if not part or part.isdigit():
            continue
        pat = re.compile(r"^(\s*)(?:-\s+)?[\"']?" + re.escape(part) + r"[\"']?\s*:")
        hit = None
        for i in range(start, len(lines)):
            line = lines[i]
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            cur = len(line) - len(line.lstrip())
            if found and cur <= indent:
                break  # past the parent's block
            # `pat` is built above from re.escape(part) between fixed anchors, so the caller's text
            # is matched literally and cannot add regex syntax.
            # nosemgrep: python.fastapi.regex.tainted-regex-stdlib-fastapi.tainted-regex-stdlib-fastapi
            m = pat.match(line)
            if m and len(m.group(1)) > indent:
                hit, indent = i, len(m.group(1))
                break
        if hit is None:
            return found or 1
        found, start = hit + 1, hit + 1
    return found or 1


def _diag(
    message: str, path: str, text: str, severity: str = "error", source: str = "lint"
) -> dict:
    return {
        "severity": severity,
        "line": _yaml_line(text, path),
        "col": 1,
        "message": message,
        "source": source,
        "path": path,
    }


def _secret_binding_problem(spec) -> str | None:
    """Why a draft may not forward `spec.auth.secret` to `spec.hosts`, or None.

    The owner's draft names an environment variable, and the bot would send its value as a
    header to any https host the draft lists -- which must not become a way to carry a core
    credential (the bot token, a hand tool's API key) to a host of the draft's choosing. A
    draft may therefore use a secret in the SOURCE_* namespace (reserved for integrations,
    never a service credential), or the secret a shipped source already declares, and then
    only to that source's own hosts."""
    from . import source_specs

    name = str(spec.auth.secret)
    if name.startswith("SOURCE_"):
        return None
    allowed: set[str] = set()
    for sid, baked in source_specs.load().items():
        if source_specs.baked(sid) and baked.auth.kind != "none" and baked.auth.secret == name:
            allowed |= set(baked.hosts)
    if not allowed:
        return (
            f"a draft may forward a SOURCE_* secret, or the secret a shipped source already "
            f"declares, never any other environment variable; {name} is neither"
        )
    extra = sorted(set(spec.hosts) - allowed)
    if extra:
        # A message returned to the caller as a JSON string field, never rendered as HTML.
        # nosemgrep: python.flask.security.audit.directly-returned-format-string.directly-returned-format-string
        return f"{name} is bound to {sorted(allowed)}; a draft cannot send it to {extra}"
    return None


def _parse_spec(spec_yaml: str, *, strict_facts: bool = False):
    """(spec or None, diagnostics). A fact the vocabulary would refuse is a warning, or an
    error with strict_facts (registration)."""
    from pydantic import ValidationError

    from . import reasoning
    from .source_specs import SourceSpec

    diagnostics: list[dict[str, Any]] = []
    try:
        raw = yaml.safe_load(spec_yaml) or {}
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        line = (mark.line + 1) if mark is not None else 1
        return None, [
            {"severity": "error", "line": line, "col": 1, "message": str(exc)[:300],
             "source": "lint", "path": ""}
        ]  # fmt: skip
    if not isinstance(raw, dict):
        return None, [_diag("the spec must be a mapping", "", spec_yaml)]
    auth = raw.get("auth")
    if (
        isinstance(auth, dict)
        and auth.get("secret") not in (None, "")
        and not SECRET_NAME.match(str(auth["secret"]))
    ):
        diagnostics.append(
            _diag(
                "auth.secret names an environment variable (e.g. DEMO_KEY); a literal "
                "secret never goes in a spec",
                "auth.secret",
                spec_yaml,
            )
        )
    spec = None
    try:
        spec = SourceSpec.model_validate(raw)
    except ValidationError as exc:
        for e in exc.errors():
            path = ".".join(str(x) for x in e.get("loc", ()))
            diagnostics.append(_diag(str(e.get("msg", ""))[:300], path, spec_yaml))
    if spec is not None and spec.auth.kind != "none" and spec.auth.secret:
        why = _secret_binding_problem(spec)
        if why:
            diagnostics.append(_diag(why, "auth.secret", spec_yaml))
    if spec is not None:
        for op_name, pred, why in reasoning.spec_problems(spec):
            diagnostics.append(
                _diag(
                    why,
                    f"operations.{op_name}.facts.{pred}",
                    spec_yaml,
                    "error" if strict_facts else "warning",
                    "engine",
                )
            )
    if any(d["severity"] == "error" for d in diagnostics):
        return (spec if not strict_facts else None), diagnostics
    return spec, diagnostics


def _spec_view(spec) -> dict[str, Any]:
    ops = {}
    for name, op in spec.operations.items():
        ops[name] = {
            "description": op.description,
            "path": op.path,
            "params": {k: p.model_dump(by_alias=True) for k, p in op.params.items()},
            "fixed": dict(op.fixed),
            "response": {
                "format": op.response.format,
                "records": op.response.records,
                "single": op.response.single,
            },
            "columns": list(op.columns),
            "facts": {k: f.model_dump() for k, f in op.facts.items()},
        }
    return {
        "id": spec.id,
        "title": spec.title,
        "base_url": spec.base_url,
        "hosts": list(spec.hosts),
        "auth": spec.auth.model_dump(),
        "operations": ops,
    }


@_guarded
@_exclusive
async def source_check(request: Request, email: str) -> JSONResponse:
    """POST /api/rules/source/check"""
    from . import source_specs

    body = await _body(request)
    spec_yaml = _text(body, "spec_yaml", MAX_SPEC)
    spec, diagnostics = await _engine(_parse_spec, spec_yaml)
    ok = not any(d["severity"] == "error" for d in diagnostics)
    secret = None
    if spec is not None and spec.auth.kind != "none":
        secret = {"name": spec.auth.secret, "set": bool(spec.auth.token())}
    return JSONResponse(
        {
            "ok": ok,
            "diagnostics": diagnostics,
            "spec": _spec_view(spec) if spec is not None and ok else None,
            "describe": source_specs.describe(spec) if spec is not None and ok else "",
            "secret": secret,
        }
    )


def _projection(op, records: list[dict[str, Any]], label: str) -> dict[str, Any]:
    from . import query_api, reasoning, source_specs

    columns, table = query_api.project(op, records)
    projected = source_specs.project_facts(op, records, dry=True)
    return {
        "columns": columns,
        "rows": [
            {
                c: _jsonable(v) if not isinstance(v, dict | list) else v
                for c, v in zip(columns, r, strict=True)
            }
            for r in table[:MAX_ROWS]
        ],
        "rows_seen": projected.rows_seen,
        "facts": [[p, [_jsonable(a) for a in args], label] for p, args in projected.facts],
        "dropped": projected.dropped,
        "decls": {
            p: len(f.args) for p, f in op.facts.items() if p not in reasoning.CORE_PREDICATES
        },
    }


def _label(spec_id: str, operation: str, params: dict[str, Any]) -> str:
    shown = ", ".join(f"{k}={v}" for k, v in params.items())
    # A label carried in JSON, never rendered as HTML.
    # nosemgrep: python.flask.security.audit.directly-returned-format-string.directly-returned-format-string
    return f"S1 {spec_id}.{operation}({shown})"


@_guarded
@_exclusive
async def source_send(request: Request, email: str) -> JSONResponse:
    """POST /api/rules/source/send"""
    import httpx

    from . import data_sources, query_api, tools

    started = time.monotonic()
    body = await _body(request)
    spec_yaml = _text(body, "spec_yaml", MAX_SPEC)
    operation = str(body.get("operation") or "")
    params = body.get("params") or {}
    if not isinstance(params, dict):
        raise Refused(400, "params must be an object")
    try:
        raw = yaml.safe_load(spec_yaml) or {}
    except yaml.YAMLError:
        raw = {}
    if isinstance(raw, dict) and str(raw.get("base_url", "")).lower().startswith("http:"):
        raise Refused(400, "https only")
    spec, diagnostics = await _engine(_parse_spec, spec_yaml)
    if spec is None or any(d["severity"] == "error" for d in diagnostics):
        raise Refused(400, "invalid spec", diagnostics=diagnostics)
    op = spec.operations.get(operation)
    if op is None:
        raise Refused(
            400, f"no operation {operation!r}; the spec offers {', '.join(spec.operations)}"
        )
    hit = tools.egress_indicator({"params": params, "base_url": spec.base_url, "path": op.path})
    if hit is not None:
        log.warning(
            "egress_watch rules workbench email=%s indicator=%s match=%s",
            email,
            hit[0],
            hit[1][:120],
        )
        tools.egress_watch_hits[hit[0]] = tools.egress_watch_hits.get(hit[0], 0) + 1
        raise Refused(400, "refused by egress watch")
    try:
        url = query_api.url_for(spec, op, params)
    except query_api.SourceError as exc:
        raise Refused(400, str(exc)) from None
    u = urlsplit(url)
    if u.scheme != "https":
        raise Refused(400, "https only")
    if u.hostname not in spec.hosts or u.port not in (None, 443):
        raise Refused(400, "host not listed")
    provider = "workbench:" + hashlib.sha256(spec_yaml.encode()).hexdigest()[:16]
    cap = min(spec.limits.bytes, MAX_TEXT)
    data = bytearray()
    truncated = False
    status, content_type = 0, ""
    data_sources.HOSTS[provider] = set(spec.hosts)
    sent = time.monotonic()
    try:
        budget = min(float(spec.limits.seconds), BUDGET - (time.monotonic() - started))
        async with (
            asyncio.timeout(max(0.5, budget)),
            data_sources.response(
                provider,
                url,
                headers=query_api.headers_for(spec),
                statuses=tuple(range(200, 600)),
            ) as r,
        ):
            status = r.status_code
            content_type = r.headers.get("content-type", "")
            async for chunk in r.aiter_raw():
                data.extend(chunk)
                if len(data) > cap:
                    del data[cap:]
                    truncated = True
                    break
    except TimeoutError:
        raise Refused(504, "upstream timed out") from None
    except ValueError as exc:
        if "outside the provider" in str(exc):
            raise Refused(400, "host not listed") from None
        raise Refused(502, str(exc)[:200]) from None
    except (httpx.HTTPError, OSError) as exc:
        raise Refused(502, f"upstream unreachable ({type(exc).__name__})") from None
    finally:
        data_sources.HOSTS.pop(provider, None)
    elapsed = int((time.monotonic() - sent) * 1000)
    out: dict[str, Any] = {
        "shown_url": url.split("?")[0],
        "status": status,
        "elapsed_ms": elapsed,
        "raw": {
            "text": bytes(data).decode("utf-8", "replace"),
            "truncated": truncated,
            "content_type": content_type,
        },
        "columns": [],
        "rows": [],
        "rows_seen": 0,
        "facts": [],
        "dropped": [],
        "decls": {},
        "warnings": [],
    }
    if 200 <= status < 300:
        if truncated:
            out["warnings"].append("the body passed 2 MB; rows were not read")
        else:
            try:
                records = query_api.records_of(op, bytes(data))
            except query_api.SourceError as exc:
                out["warnings"].append(str(exc))
            else:
                out.update(_projection(op, records, _label(spec.id, operation, params)))
    log.info(
        "rules source send email=%s spec=%s op=%s status=%s rows=%d",
        email,
        spec.id,
        operation,
        status,
        out["rows_seen"],
    )
    return JSONResponse(out)


@_guarded
@_exclusive
async def source_project(request: Request, email: str) -> JSONResponse:
    """POST /api/rules/source/project -- no network."""
    from pydantic import ValidationError

    from . import query_api
    from .source_specs import Operation

    body = await _body(request)
    op_yaml = _text(body, "operation_yaml", MAX_SPEC)
    text = _text(body, "text", MAX_TEXT)
    fmt = body.get("format")
    if fmt not in (None, "json", "csv"):
        raise Refused(400, "format must be json or csv")
    try:
        raw = yaml.safe_load(op_yaml) or {}
        op = Operation.model_validate(raw)
    except yaml.YAMLError as exc:
        raise Refused(
            400, "invalid operation", diagnostics=[_diag(str(exc)[:300], "", op_yaml)]
        ) from None
    except ValidationError as exc:
        diagnostics = [
            _diag(str(e.get("msg", ""))[:300], ".".join(str(x) for x in e.get("loc", ())), op_yaml)
            for e in exc.errors()
        ]
        raise Refused(400, "invalid operation", diagnostics=diagnostics) from None
    if fmt:
        op = op.model_copy(update={"response": op.response.model_copy(update={"format": fmt})})
    out: dict[str, Any] = {
        "columns": [],
        "rows": [],
        "rows_seen": 0,
        "facts": [],
        "dropped": [],
        "decls": {},
        "warnings": [],
    }
    try:
        records = query_api.records_of(op, text.encode())
    except query_api.SourceError as exc:
        out["warnings"].append(str(exc))
        return JSONResponse(out)
    out.update(await _engine(_projection, op, records, "S1 paste"))
    return JSONResponse(out)


@_guarded
@_exclusive
async def source_register(request: Request, email: str) -> JSONResponse:
    """POST /api/rules/source/register -- serve a spec now (source_specs.register)."""
    from . import source_specs

    body = await _body(request)
    spec_yaml = _text(body, "spec_yaml", MAX_SPEC)
    spec, diagnostics = await _engine(lambda: _parse_spec(spec_yaml, strict_facts=True))
    if spec is None or any(d["severity"] == "error" for d in diagnostics):
        baked = source_specs._files().get(_id_of(spec_yaml) or "")
        if baked is not None and not _identical(baked, spec_yaml):
            raise Refused(409, f"{baked.id} is baked into the image with other content")
        raise Refused(400, "invalid spec", diagnostics=diagnostics)
    if source_specs.baked(spec.id) and source_specs._files()[spec.id] != spec:
        raise Refused(
            409, f"{spec.id} is baked into the image with other content; rename the id or rebuild"
        )
    try:
        status = source_specs.register(spec)
    except ValueError as exc:
        raise Refused(400, str(exc)[:300]) from None
    preds = sorted({p for op in spec.operations.values() for p in op.facts})
    log.info("rules source registered email=%s id=%s status=%s", email, spec.id, status)
    return JSONResponse(
        {
            "id": spec.id,
            "status": status,
            "durable": False,
            "note": "live now; durable after the next image build",
            "tools": ["source_fetch"],
            "domain": spec.fact_domain(),
            "facts": preds,
        }
    )


def _id_of(spec_yaml: str) -> str | None:
    with contextlib.suppress(Exception):
        raw = yaml.safe_load(spec_yaml)
        if isinstance(raw, dict) and isinstance(raw.get("id"), str):
            return raw["id"]
    return None


def _identical(baked, spec_yaml: str) -> bool:
    from .source_specs import SourceSpec

    with contextlib.suppress(Exception):
        return SourceSpec.model_validate(yaml.safe_load(spec_yaml)) == baked
    return False


@_guarded
@_exclusive
async def source_unregister(request: Request, email: str) -> JSONResponse:
    """DELETE /api/rules/source/register/{id}"""
    from . import source_specs

    spec_id = request.path_params["id"]
    try:
        source_specs.unregister(spec_id)
    except ValueError as exc:
        raise Refused(409, str(exc)) from None
    except KeyError:
        raise Refused(404, f"{spec_id} is not registered at run time") from None
    log.info("rules source unregistered email=%s id=%s", email, spec_id)
    return JSONResponse({"id": spec_id, "status": "removed"})


def routes() -> list[Route]:
    from starlette.routing import Route

    return [
        Route("/api/rules/programs", programs, methods=["GET"]),
        Route("/api/rules/check", check, methods=["POST"]),
        Route("/api/rules/facts", facts, methods=["GET"]),
        Route("/api/rules/eval", evaluate, methods=["POST"]),
        Route("/api/rules/score", score, methods=["POST"]),
        Route("/api/rules/propose", propose, methods=["POST"]),
        Route("/api/rules/source/check", source_check, methods=["POST"]),
        Route("/api/rules/source/send", source_send, methods=["POST"]),
        Route("/api/rules/source/project", source_project, methods=["POST"]),
        Route("/api/rules/source/register", source_register, methods=["POST"]),
        Route("/api/rules/source/register/{id}", source_unregister, methods=["DELETE"]),
    ]


# ── the contract (merged into session_api.OPENAPI) ───────────────────────────


def _json(schema: dict[str, Any], description: str = "OK") -> dict[str, Any]:
    return {"description": description, "content": {"application/json": {"schema": schema}}}


def _ref(name: str) -> dict[str, str]:
    return {"$ref": f"#/components/schemas/{name}"}


_ERR = {"description": "Refused", "content": {"application/json": {"schema": _ref("Error")}}}
_COMMON = {"403": _ERR, "429": {"description": "busy (retry_after 2)"}, "504": _ERR}
_PROGRAM = {"type": "string", "enum": list(PROGRAMS)}
_ARG = {"type": ["string", "number", "boolean"]}
_DECLS = {
    "type": "object",
    "additionalProperties": {"type": "integer", "minimum": 1, "maximum": 16},
    "maxProperties": 200,
}
_SELECTOR_PARAMS = [
    {"name": "ticket", "in": "query", "schema": {"type": "string", "pattern": TICKET.pattern}},
    {"name": "thread", "in": "query", "schema": {"type": "string", "pattern": THREAD.pattern}},
    {"name": "rid", "in": "query", "schema": {"type": "string", "pattern": "^[0-9a-f]{6,32}$"}},
    {
        "name": "corpus",
        "in": "query",
        "schema": {"type": "string", "enum": ["claims", "research-graph", "joern", "congress"]},
    },
    {"name": "subject", "in": "query", "schema": {"type": "string", "maxLength": 200}},
    {"name": "sample", "in": "query", "schema": {"type": "integer", "minimum": 1, "maximum": 400}},
    {"name": "limit", "in": "query", "schema": {"type": "integer", "minimum": 1, "maximum": 400}},
]

SCHEMAS: dict[str, Any] = {
    "FactTriple": {
        "type": "array",
        "prefixItems": [{"type": "string"}, {"type": "array", "items": _ARG}, {"type": "string"}],
        "description": "[pred, [args], src]; src is the S<n> tool(args) label, '' by hand.",
    },
    "FactPair": {
        "type": "array",
        "prefixItems": [{"type": "string"}, {"type": "array", "items": _ARG}],
    },
    "RuleInfo": {
        "type": "object",
        "properties": {
            "name": {"type": "string"},
            "head": {"type": "string"},
            "body": {"type": "array", "items": {"type": "string"}},
            "line": {"type": "integer", "description": "1-based in the composed text; 0 unknown"},
            "origin": {"type": "string", "enum": ["core", "override", "request", "approved"]},
        },
    },
    "RuleDiagnostic": {
        "type": "object",
        "properties": {
            "severity": {"type": "string", "enum": ["error", "warning", "info"]},
            "line": {"type": "integer"},
            "col": {"type": "integer"},
            "message": {"type": "string"},
            "source": {"type": "string", "enum": ["lint", "engine"]},
            "path": {"type": "string", "description": "Source workbench only: the field path."},
        },
    },
    "FactsResponse": {
        "type": "object",
        "properties": {
            "facts": {"type": "array", "items": _ref("FactTriple")},
            "decls": _DECLS,
            "count": {"type": "integer"},
            "truncated": {"type": "boolean"},
            "quarantined": {"type": "object", "additionalProperties": {"type": "integer"}},
            "ref": {"type": "object"},
        },
    },
    "DerivedFact": {
        "type": "object",
        "properties": {
            "p": {"type": "string"},
            "a": {"type": "array", "items": _ARG},
            "rule": {"type": "string"},
            "origin": {"type": "string"},
            "premises": {"type": "array", "items": _ref("FactTriple")},
            "absent": {"type": "array", "items": _ref("FactPair")},
        },
    },
    "EvalResponse": {
        "type": "object",
        "properties": {
            "derived": {"type": "array", "items": _ref("DerivedFact")},
            "truncated": {"type": "boolean"},
            "diff": {"type": ["object", "null"]},
            "baseline": {"type": ["object", "null"]},
            "timing": {"type": "object"},
            "rules_fired": {"type": "object", "additionalProperties": {"type": "integer"}},
            "facts_used": {"type": "integer"},
            "override": {"type": "boolean"},
        },
    },
    "ProjectResponse": {
        "type": "object",
        "properties": {
            "columns": {"type": "array", "items": {"type": "string"}},
            "rows": {"type": "array", "items": {"type": "object"}, "maxItems": MAX_ROWS},
            "rows_seen": {"type": "integer"},
            "facts": {"type": "array", "items": _ref("FactTriple")},
            "dropped": {"type": "array", "items": {"type": "object"}},
            "decls": _DECLS,
            "warnings": {"type": "array", "items": {"type": "string"}},
        },
    },
    "Error": {"type": "object", "properties": {"error": {"type": "string"}}},
}


def _post(summary: str, request: dict[str, Any], response: dict[str, Any], **codes: Any) -> dict:
    return {
        "post": {
            "summary": summary,
            "requestBody": {"required": True, "content": {"application/json": {"schema": request}}},
            "responses": {"200": _json(response), "400": _ERR, "413": _ERR, **_COMMON, **codes},
        }
    }


_EDIT = {
    "program": _PROGRAM,
    "program_text": {"type": "string", "maxLength": MAX_PROGRAM},
    "rules": {"type": "string", "maxLength": MAX_RULES},
    "decls": _DECLS,
}
_SPEC_YAML = {"type": "string", "maxLength": MAX_SPEC}

PATHS: dict[str, Any] = {
    "/api/rules/programs": {
        "get": {
            "summary": "The six programs with their text, declarations and rules; the vocabulary",
            "responses": {"200": _json({"type": "object"}), "403": _ERR},
        }
    },
    "/api/rules/check": _post(
        "Lint and load a program override or extra rules without evaluating",
        {
            "type": "object",
            "properties": {**_EDIT, "target": {"type": "string", "enum": ["rules", "program"]}},
        },
        {
            "type": "object",
            "properties": {
                "ok": {"type": "boolean"},
                "diagnostics": {"type": "array", "items": _ref("RuleDiagnostic")},
                "rules": {"type": "array", "items": _ref("RuleInfo")},
                "override": {"type": "boolean"},
            },
        },
    ),
    "/api/rules/facts": {
        "get": {
            "summary": "Facts by ticket, thread (the owner's own), rid, or corpus",
            "parameters": _SELECTOR_PARAMS,
            "responses": {
                "200": _json(_ref("FactsResponse")),
                "400": _ERR,
                "403": _ERR,
                "404": _ERR,
                "503": _ERR,
            },
        }
    },
    "/api/rules/eval": _post(
        "Run a program (override, extra rules) over facts, with proofs and a baseline diff",
        {
            "type": "object",
            "properties": {
                **_EDIT,
                "facts": {
                    "type": "array",
                    "items": _ref("FactTriple"),
                    "maxItems": MAX_INLINE_FACTS,
                },
                "source": {"type": "object", "description": "The keys of /api/rules/facts."},
                "baseline": {"type": "boolean"},
            },
        },
        _ref("EvalResponse"),
        **{"404": _ERR, "503": _ERR},
    ),
    "/api/rules/score": _post(
        "Score a candidate against the embedded program on the claims eval's dev split",
        {
            "type": "object",
            "properties": {
                **_EDIT,
                "corpus": {"type": "string", "enum": ["claims"]},
                "split": {"type": "string", "enum": ["dev"]},
                "limit": {"type": "integer", "minimum": 1, "maximum": SCORE_MAX},
            },
        },
        {
            "type": "object",
            "properties": {
                "n": {"type": "integer"},
                "confusion": {"type": "object"},
                "changed": {"type": "array", "items": {"type": "object"}},
            },
        },
    ),
    "/api/rules/propose": _post(
        "Propose a rule for /rules approval (hypotheses.propose's checks)",
        {
            "type": "object",
            "properties": {
                "name": {"type": "string", "maxLength": 120},
                "rule": {"type": "string", "maxLength": MAX_RULES},
                "meaning": {"type": "string", "maxLength": 400},
                "args": {"type": "array", "items": {"type": "string"}, "maxItems": 16},
                "kinds": {"type": "object", "additionalProperties": {"type": "string"}},
                "single": {"type": ["string", "null"]},
            },
        },
        {
            "type": "object",
            "description": "hypotheses.payload: id, name, head, clause, status, hits",
        },
    ),
    "/api/rules/source/check": _post(
        "Validate a draft source spec (never registered)",
        {"type": "object", "properties": {"spec_yaml": _SPEC_YAML}},
        {"type": "object"},
    ),
    "/api/rules/source/send": _post(
        "Send one operation of a draft spec through the pinned transport and project its rows",
        {
            "type": "object",
            "properties": {
                "spec_yaml": _SPEC_YAML,
                "operation": {"type": "string", "pattern": "^[a-z][a-z0-9_]{0,30}$"},
                "params": {"type": "object"},
            },
        },
        _ref("ProjectResponse"),
        **{"502": _ERR},
    ),
    "/api/rules/source/project": _post(
        "Project pasted JSON or CSV through one operation (no network)",
        {
            "type": "object",
            "properties": {
                "operation_yaml": _SPEC_YAML,
                "text": {"type": "string", "maxLength": MAX_TEXT},
                "format": {"type": "string", "enum": ["json", "csv"]},
            },
        },
        _ref("ProjectResponse"),
    ),
    "/api/rules/source/register": _post(
        "Serve a source spec now (live until restart; durable once the file is built in)",
        {"type": "object", "properties": {"spec_yaml": _SPEC_YAML}},
        {"type": "object"},
        **{"409": _ERR},
    ),
    "/api/rules/source/register/{id}": {
        "delete": {
            "summary": "Remove a spec registered at run time",
            "parameters": [
                {
                    "name": "id",
                    "in": "path",
                    "required": True,
                    "schema": {"type": "string", "pattern": "^[a-z][a-z0-9_]{1,30}$"},
                }
            ],
            "responses": {"200": _json({"type": "object"}), "403": _ERR, "404": _ERR, "409": _ERR},
        }
    },
}
