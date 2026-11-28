"""Structured next steps for a goal: what a handoff or milestone note names as the lookup to
resume with, and what the facts on file call for (reasoner/next.mg).

A small model follows a committed, checkable step better than prose. A handoff's `next_lookup`
and a milestone note's `next` are one tool, one argument and its value, validated against the
tool's own schema and rendered into the note as `Next: tool(argument=value)`, a form the next
run's prompt parses back. Independently, the next-lookup program derives from the recorded
facts and the lookups already made which lookups would fill a gap the facts expose; the run
prompt lists them with the fact that asked for each. Both are advice to the model, never a
call the harness makes for it (docs/goals.md).
"""

from __future__ import annotations

import functools
import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from . import mangle, reasoning

_STEP = re.compile(r"Next: ([a-z_]+)\(([a-z_]+)=([^)\n]{1,200})\)")
_BIOGUIDE = re.compile(r"^[A-Z]\d{6}$")
_FEC_ID = re.compile(r"^[CHSP]\d{8}$")


class NextLookup(BaseModel):
    """One lookup to resume with: a real tool, one of its parameters, the value to pass."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    tool: str = Field(min_length=1, max_length=60)
    argument: str = Field(min_length=1, max_length=40)
    value: str = Field(min_length=1, max_length=200)
    why: str = Field("", max_length=160)


class MilestoneNote(BaseModel):
    """What a milestone's note states: what was established, what is missing, what next."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    established: list[str] = Field(default_factory=list, max_length=6)
    gap: str = Field("", max_length=200)
    next: NextLookup | None = None


@functools.lru_cache(maxsize=1)
def _parameters() -> dict[str, set[str]]:
    """Every tool's parameter names, from the spec lists themselves: the shape of a tool,
    not who may call it (build_tools applies tier, role and the Cedar policy)."""
    from . import tools

    out: dict[str, set[str]] = {}
    for value in vars(tools).values():
        if not isinstance(value, list):
            continue
        for spec in value:
            if isinstance(spec, dict) and spec.get("type") == "function" and "function" in spec:
                fn = spec["function"]
                props = (fn.get("parameters") or {}).get("properties") or {}
                out.setdefault(fn["name"], set()).update(props)
    return out


def check_lookup(raw: Any) -> NextLookup | str:
    """A NextLookup from the model's object, or the reason it is refused: a tool the bot does
    not have, or an argument that tool does not take."""
    try:
        step = NextLookup.model_validate(raw)
    except ValidationError as exc:
        return "next lookup: " + "; ".join(
            f"{'.'.join(str(x) for x in e['loc'])}: {e['msg']}" for e in exc.errors()
        )
    params = _parameters()
    if step.tool not in params:
        return f"next lookup names no tool of this bot: {step.tool!r}."
    if step.argument not in params[step.tool]:
        return (
            f"{step.tool} takes no argument {step.argument!r}; it takes "
            f"{', '.join(sorted(params[step.tool]))}."
        )
    return step


def render_step(step: NextLookup) -> str:
    return f"Next: {step.tool}({step.argument}={step.value})" + (
        f" — {step.why}" if step.why else ""
    )


def render_note(note: MilestoneNote, prose: str = "") -> str:
    """The milestone note as the ticket stores it (one string): the prose first, then the
    established items, the gap and the next step in a fixed form."""
    parts = [" ".join(prose.split())] if prose.strip() else []
    if note.established:
        parts.append(
            "Established: " + "; ".join(" ".join(e.split()) for e in note.established) + "."
        )
    if note.gap:
        parts.append("Gap: " + " ".join(note.gap.split()) + ".")
    if note.next is not None:
        parts.append(render_step(note.next))
    return " ".join(parts)


# The store bounds a milestone note at 500 UTF-8 bytes (control-plane goal.rs); the bot had
# clipped by characters, so a note with "…", "→" or "—" in it passed here and was refused
# there, and TKT-0020's runs 1 to 3 (2026-10-31) each lost two milestone updates to a 422.
NOTE_BYTES = 500


def size(text: str) -> int:
    return len(text.encode("utf-8"))


def fit(text: str, limit: int) -> str:
    """`text` within `limit` UTF-8 bytes: whole when it fits, else cut at a word and marked."""
    text = " ".join(str(text).split())
    if size(text) <= limit:
        return text
    if limit <= 3:
        return ""
    cut = text.encode("utf-8")[: limit - 3].decode("utf-8", errors="ignore").rstrip()
    if " " in cut:
        cut = cut.rsplit(" ", 1)[0]
    return cut + "…"


def fit_note(note: MilestoneNote, prose: str = "", limit: int = NOTE_BYTES) -> str:
    """render_note within the store's bound. What gives way, in order: the prose, the
    established items from the last, the gap. The next step is kept whole, since the next
    run parses it, and it is the last thing in the note, where parse_step looks."""
    text = render_note(note, prose)
    if size(text) <= limit:
        return text
    step = render_step(note.next) if note.next is not None else ""
    if size(step) + 1 > limit:
        step = ""
    room = limit - (size(step) + 1 if step else 0)
    prose = " ".join(prose.split())
    established = list(note.established)
    gap = " ".join(note.gap.split())

    def body() -> str:
        return render_note(MilestoneNote(established=established, gap=gap), prose)

    while prose and size(body()) > room:
        prose = fit(prose, size(prose) // 2) if size(prose) > 60 else ""
    while established and size(body()) > room:
        established.pop()
    if gap and size(body()) > room:
        gap = fit(gap, max(0, size(gap) - (size(body()) - room)))
        if size(body()) > room:
            gap = ""
    kept = body() if size(body()) <= room else fit(body(), room)
    return " ".join(part for part in (kept, step) if part)


def parse_step(text: str) -> NextLookup | None:
    """The last `Next: tool(argument=value)` a note or handoff carries, if any."""
    found = _STEP.findall(text or "")
    if not found:
        return None
    tool, argument, value = found[-1]
    return NextLookup(tool=tool, argument=argument, value=value.strip())


# ── what the facts call for ────────────────────────────────────────────────────


# The id form the facts use for a tool argument's value, so a lookup already made meets the
# rule's negation: fec_contributions(committee=C00492785) looked up fec:C00492785.
def _canonical(tool: str, arg: str, value: str) -> list[str]:
    v = value.strip()
    out = [v]
    if (
        tool == "fec_contributions"
        and arg in ("committee", "candidate")
        and _FEC_ID.match(v.upper())
    ):
        out.append(f"fec:{v.upper()}")
    if tool == "member_lookup" and arg == "name" and _BIOGUIDE.match(v.upper()):
        out.append(f"bioguide:{v.upper()}")
    return out


def _bill_ids(shown: dict[str, str]) -> list[str]:
    from . import tools

    parsed = tools._parse_bill(shown.get("bill", ""))
    if not parsed:
        return []
    congress = shown.get("congress")
    if congress and congress.isdigit():
        return [f"bill:{parsed[0]}{parsed[1]}-{congress}"]
    return [f"bill:{parsed[0]}{parsed[1]}-{c}" for c in (118, 119)]


def looked_up(lookups: list[tuple[str, str, str, int]]) -> list[tuple[str, str, str]]:
    """(tool, argument, value) facts from the ticket's lookup ledger, values in the id forms
    the research facts use; a shown argument list is `key=value, key=value`."""
    out: list[tuple[str, str, str]] = []
    for tool, args, _outcome, _times in lookups:
        shown = {}
        # Split only before the next `key=`: a value may itself hold ", " ("Cruz, Ted").
        for part in re.split(r", (?=[a-z_]+=)", args):
            key, eq, value = part.partition("=")
            if eq and value and value != "…" and not value.endswith("…"):
                shown[key] = value
        for key, value in shown.items():
            for v in _canonical(tool, key, value):
                out.append((tool, key, v))
        if tool == "congress_votes" and "bill" in shown:
            out += [("congress_votes", "bill", b) for b in _bill_ids(shown)]
    return sorted(set(out))


@functools.lru_cache(maxsize=1)
def next_declared() -> frozenset[str]:
    """The research predicates the next-lookup program declares: read from next.mg itself, so
    a predicate added there is fed to it by the act of declaring it (was a hard-coded tuple)."""
    return frozenset(mangle.declared("next")) - {"looked_up"}


def _tags(pred: str) -> list[str]:
    return ["s", "s", "s"] if pred == "looked_up" else reasoning._tags(pred)


def derived(
    facts: list[tuple[str, tuple, str]], lookups: list[tuple[str, str, str, int]]
) -> list[tuple[str, str, str, str]]:
    """(tool, argument, value, rule) for each lookup the facts call for and nobody has made."""
    m = mangle.Model()
    for pred, args, source in facts:
        if pred in next_declared():
            m.add(pred, tuple(args), source)
    for name, key, made in looked_up(lookups):
        m.add("looked_up", (name, key, made), "ledger")
    if not m.facts:
        return []
    v = mangle.evaluate(m, _tags, "next")
    out = []
    for tool, arg, value in sorted(v.facts.get("lookup", ())):
        why = v.why.get(("lookup", (tool, arg, value)))
        out.append((str(tool), str(arg), str(value), (why.rule if why else "") or ""))
    return out


def shown_value(tool: str, arg: str, value: str) -> str:
    """A derived value as the tool takes it: `fec:C00492785` is committee C00492785, a
    `bill:hr1-119` is bill H.R. 1 with congress 119."""
    if value.startswith("fec:") or value.startswith("bioguide:"):
        return value.split(":", 1)[1]
    if value.startswith("bill:"):
        from . import quiver_evidence

        number = quiver_evidence.bill_number(value)
        congress = value.rsplit("-", 1)[-1]
        return f"{number}, congress={congress}" if congress.isdigit() else number
    return value


def advice(items: list[tuple[str, str, str, str]], limit: int = 8) -> str:
    """The run prompt's list of lookups the facts call for; nothing when there are none."""
    if not items:
        return ""
    lines = "\n".join(
        f"- {tool}({arg}={shown_value(tool, arg, value)}) — {rule}"
        for tool, arg, value, rule in items[:limit]
    )
    more = f"\n(and {len(items) - limit} more)" if len(items) > limit else ""
    return (
        f"\n\nLookups the facts on file call for ({len(items)}; each derived by a rule from a "
        f"recorded fact, none made yet):\n{lines}{more}\nTake these before any search of your "
        "own devising; one call each, then record the facts."
    )


def resume_note(step: NextLookup | None, lookups: list[tuple[str, str, str, int]]) -> str:
    """The run prompt's account of the step the last handoff or note committed to."""
    if step is None:
        return ""
    for tool, args, outcome, _times in lookups:
        if (
            tool == step.tool
            and f"{step.argument}={step.value}" in args
            and outcome in ("ok", "empty")
        ):
            found = (
                "is already on file (see the brief)"
                if outcome == "ok"
                else "was made and returned nothing; an empty answer is an answer"
            )
            return (
                f"\n\nThe last handoff said to resume with {step.tool}({step.argument}="
                f"{step.value}); that lookup {found}, so take the next gap instead."
            )
    return (
        f"\n\nResume with the step the last handoff committed to: {step.tool}({step.argument}="
        f"{step.value}). Call it first, then record what it establishes."
    )
