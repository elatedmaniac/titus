"""Per-request traces: what one turn did, as the harness saw it.

The structured log lines already tell the story of a turn, joined by `rid=`; this keeps a
bounded, in-process copy for the last turns (the tool calls with their latency, the
approvals asked and answered, the claim-check review and its per-claim verdicts, the facts
count and, once, the research brief) so the HTTP session API can hand a debugger the whole
turn in one object (`GET /api/traces/{rid}`, docs/agent-api.md). A turn the index no longer
holds (older, or before a restart) is rebuilt from the log lines by `from_lines`.

Nothing here is read by the agent or by a verdict: it is observation for the owner, behind
the same gate as every other route of the session API.
"""

from __future__ import annotations

import contextlib
import logging
import re
from collections import OrderedDict
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

log = logging.getLogger("discord-bot.traces")

BRIEF_MAX = 8000
TEXT_MAX = 200


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


@dataclass
class Trace:
    rid: str
    origin: str = "discord"  # api | mcp | discord
    session: str | None = None
    email: str = ""
    thread: str = ""
    started: str = field(default_factory=_now)
    finished: str | None = None
    state: str = "running"  # running | awaiting_approval | done | error | cancelled
    stop_reason: str | None = None
    tools: list[dict[str, Any]] = field(default_factory=list)
    approvals: list[dict[str, Any]] = field(default_factory=list)
    review: dict[str, Any] | None = None
    verdicts: list[dict[str, Any]] = field(default_factory=list)
    facts_count: int = 0
    brief: str | None = None
    source: str = "memory"  # memory | logs
    # The turn's own facts, [pred, [args], source label], for the rules workbench's replay
    # (`/api/rules/facts?rid=`): at most settings.trace_facts_max, none on a trace rebuilt
    # from the log lines (which never carry them).
    facts: list[list[Any]] = field(default_factory=list)

    def to_json(self, *, brief: bool = False, facts: bool = False) -> dict[str, Any]:
        out = asdict(self)
        if not brief:
            out.pop("brief")
        if not facts:
            out.pop("facts")
        return out

    def summary(self) -> dict[str, Any]:
        out = self.to_json()
        out.pop("tools")
        out.pop("verdicts")
        out.pop("approvals")
        out["tool_count"] = len(self.tools)
        out["approval_count"] = len(self.approvals)
        return out


_index: OrderedDict[str, Trace] = OrderedDict()


def _cap() -> int:
    try:
        from .config import settings

        return int(settings.trace_history)
    except Exception:  # noqa: BLE001 -- no settings in this process
        return 64


def _facts_cap() -> int:
    try:
        from .config import settings

        return int(settings.trace_facts_max)
    except Exception:  # noqa: BLE001 -- no settings in this process
        return 400


def _put(trace: Trace) -> Trace:
    _index[trace.rid] = trace
    _index.move_to_end(trace.rid)
    while len(_index) > _cap():
        _index.popitem(last=False)
    return trace


def get(rid: str) -> Trace | None:
    return _index.get(rid)


def summaries(limit: int = 50) -> list[dict[str, Any]]:
    """The newest traces first, without their tool, approval and verdict lists."""
    return [t.summary() for t in list(reversed(_index.values()))[: max(1, limit)]]


def started(
    rid: str, *, origin: str, session: str | None = None, email: str = "", thread: str = ""
) -> Trace:
    """A turn begins (the session API calls this before the agent runs; `ensure` covers the
    rest). Idempotent: a trace already begun keeps its start."""
    found = _index.get(rid)
    if found is None:
        found = _put(Trace(rid, origin=origin, session=session, email=email, thread=thread))
    else:
        found.origin, found.session = origin, session or found.session
        found.email, found.thread = email or found.email, thread or found.thread
    return found


def ensure(ctx: Any) -> Trace | None:
    """The trace of the current request, begun now if the session API did not."""
    rid = getattr(ctx, "request_id", "") or ""
    if not rid:
        return None
    found = _index.get(rid)
    if found is not None:
        return found
    thread = str(getattr(ctx, "thread_id", "") or "")
    origin = "mcp" if thread.startswith("local-") else "discord"
    return started(
        rid, origin=origin, email=str(getattr(ctx, "google_email", "") or ""), thread=thread
    )


def tool_done(ctx: Any, name: str, shown: str, outcome: str, elapsed: float) -> None:
    """One tool call finished: the ledger's row with the latency only this hook knows."""
    trace = ensure(ctx)
    if trace is None:
        return
    trace.tools.append(
        {
            "seq": len(trace.tools) + 1,
            "name": name,
            "args": shown[:TEXT_MAX],
            "outcome": outcome,
            "ms": int(elapsed * 1000),
            "finished": _now(),
        }
    )


def review(ctx: Any, summary: dict[str, Any] | None, checked: list[Any]) -> None:
    """The claim check's summary and the verdict of every claim it read."""
    trace = ensure(ctx)
    if trace is None:
        return
    trace.review = dict(summary) if summary else None
    trace.verdicts = [
        {
            "claim": f"c{i}",
            "sentence": " ".join(str(r.claim.sentence).split())[:TEXT_MAX],
            "predicate": r.claim.predicate,
            "verdict": r.verdict,
            "rule": getattr(r, "rule", "") or "",
            "derived_by": list(getattr(r, "derived_by", ()) or ()),
            "sources": list(getattr(r, "sources", ()) or ()),
            "because": " ".join(str(r.because).split())[:TEXT_MAX],
        }
        for i, r in enumerate(checked)
    ]


def approval_asked(rid: str, approval: dict[str, Any]) -> None:
    trace = _index.get(rid)
    if trace is None:
        return
    trace.state = "awaiting_approval"
    trace.approvals.append(
        {
            "id": approval.get("id"),
            "title": str(approval.get("title", ""))[:TEXT_MAX],
            "detail": str(approval.get("detail", ""))[:TEXT_MAX],
            "kind": approval.get("kind"),
            "record": approval.get("record"),
            "asked": _now(),
            "answer": None,
            "answered": None,
            "source": None,
        }
    )


def approval_answered(rid: str, approval_id: str, approve: bool | None, source: str) -> None:
    trace = _index.get(rid)
    if trace is None:
        return
    for item in trace.approvals:
        if item["id"] == approval_id and item["answered"] is None:
            item["answer"], item["answered"], item["source"] = approve, _now(), source
    if all(a["answered"] is not None for a in trace.approvals):
        trace.state = "running"


def finished(ctx: Any, result: Any) -> None:
    """The turn ended (any origin): its state, stop reason, facts count and, once, the brief.
    A suspended result leaves the trace awaiting approval."""
    trace = ensure(ctx)
    if trace is None:
        return
    if result is not None and getattr(result, "suspended", False):
        trace.state = "awaiting_approval"
        return
    trace.finished = _now()
    if result is None:
        trace.state, trace.stop_reason = "error", "crashed"
    else:
        stop = getattr(result, "stop_reason", None)
        trace.stop_reason = stop
        trace.state = "error" if stop in ("error", "crashed", "refused", "deadline") else "done"
    loop = getattr(ctx, "loop", None)
    if loop is None:
        return
    facts = getattr(loop, "facts", ()) or ()
    trace.facts_count = len(facts)
    cap = _facts_cap()
    if cap > 0:
        trace.facts = [[p, list(a), s] for p, a, s in list(facts)[:cap]]
    if trace.review is None and getattr(loop, "review", None):
        trace.review = dict(loop.review)
    if facts and trace.brief is None:
        with contextlib.suppress(Exception):  # the brief is a convenience, never a failure
            from . import reasoning

            trace.brief = reasoning.brief(reasoning.research_of(loop))[:BRIEF_MAX]


def cancelled(rid: str, reason: str = "cancelled") -> None:
    trace = _index.get(rid)
    if trace is None or trace.finished is not None:
        return
    trace.state, trace.stop_reason, trace.finished = "cancelled", reason, _now()


# ── rebuilding a trace from the log lines ────────────────────────────────────

_ANSWERS = {"granted": True, "grant": True, "declined": False, "timeout": None}


def from_lines(rid: str, lines: list[dict[str, Any]]) -> Trace | None:
    """A trace from parsed log lines (logs_api.parse_line, oldest first) that carry `rid`.
    Approvals keep what the lines say (title, subject, record); tool args are not logged,
    so `args` is empty. None when no line of the turn is among them."""
    mine = [line for line in lines if line.get("rid") == rid]
    if not mine:
        return None
    trace = Trace(rid, started=mine[0].get("at") or mine[0].get("ts") or _now(), source="logs")
    counts: dict[str, int] = {}
    for line in mine:
        f = line.get("fields") or {}
        kind = line.get("kind") or ""
        at = line.get("at") or line.get("ts")
        if kind == "gate allow" or (kind == "local prompt" and f.get("email")):
            trace.email = f.get("email", trace.email)
        if kind == "local prompt":
            trace.origin, trace.session = "api", f.get("session")
        elif kind == "tool_done" and "streak" not in f:
            trace.tools.append(
                {
                    "seq": len(trace.tools) + 1,
                    "name": f.get("name", ""),
                    "args": "",
                    "outcome": f.get("outcome", ""),
                    "ms": _int(f.get("ms")),
                    "finished": at,
                }
            )
        elif kind.startswith("approval ") and kind.split()[1] in _ANSWERS:
            answer = _ANSWERS[kind.split()[1]]
            trace.approvals.append(
                {
                    "id": f.get("record") or f.get("sha") or f"a{len(trace.approvals) + 1}",
                    "title": f.get("title", ""),
                    "detail": f.get("subject", ""),
                    "kind": None,
                    "record": f.get("record"),
                    "asked": at,
                    "answer": answer,
                    "answered": at,
                    "source": f.get("source") or ("timeout" if answer is None else "discord"),
                }
            )
        elif kind == "claims research":
            trace.facts_count = _int(f.get("facts"))
        elif kind == "claims feedback":
            trace.review = {**(trace.review or {}), "feedback": f.get("kept") == "True"}
        elif kind == "verdict":
            trace.verdicts.append(
                {
                    "claim": f.get("claim", ""),
                    "sentence": "",
                    "predicate": f.get("predicate", ""),
                    "verdict": f.get("verdict", ""),
                    "rule": f.get("rule", ""),
                    "derived_by": [x for x in f.get("derived_by", "").split(";") if x and x != "-"],
                    "sources": [x for x in f.get("sources", "").split(";") if x and x != "-"],
                    "because": "",
                }
            )
            counts[f.get("verdict", "")] = counts.get(f.get("verdict", ""), 0) + 1
        elif kind == "claims checked":
            # `n=2 proved:cvss[...] …`: the count is the first field; the rest is free text.
            n = re.search(r"\bn=(\d+)", line.get("message") or "")
            trace.review = {
                **(trace.review or {}),
                "claims": _int(n.group(1) if n else 0),
                **{
                    k: counts.get(k, 0)
                    for k in (
                        "proved",
                        "contradicted",
                        "unsupported",
                        "consistent_with_bound",
                        "not_comparable",
                        "stale",
                        "mistranslated",
                    )
                },
            }
        elif kind in ("answered", "local answered"):
            trace.finished = at
            trace.stop_reason = f.get("stop")
            trace.state = f.get("state") or (
                "error" if f.get("stop") in ("error", "crashed") else "done"
            )
            if kind == "local answered" and f.get("session"):
                trace.origin, trace.session = "api", f.get("session")
    if (
        trace.state == "running"
        and trace.approvals
        and any(a["answer"] is None for a in trace.approvals)
    ):
        trace.state = "awaiting_approval"
    return trace


def _int(v: Any) -> int:
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return 0
