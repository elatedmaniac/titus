"""Request-scoped identity, held where the model cannot reach it."""

from __future__ import annotations

import asyncio
import hashlib
import time
from contextlib import contextmanager
from contextvars import ContextVar
from collections import Counter
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from collections.abc import Awaitable, Callable, Hashable, Iterator
from .evidence import Observation
from .operational import Admission

if TYPE_CHECKING:
    from .goal_runtime import Run


@dataclass(frozen=True, slots=True)
class Approval:
    """One human decision, phrased in the terms the human cares about."""

    title: str  # the question: "Delete this from the corpus?"
    detail: str  # what it acts on: the code, the URL, the doc id
    lang: str = ""  # fence language; "" renders as a plain block
    kind: str = "tool"
    # discord-link's record for this decision (APR-…), when the tool is server gated: a
    # decision made on the record (/approvals) settles the card, and the reverse.
    record: str = ""

    @property
    def subject(self) -> str:
        """`detail` made safe for ONE log line: whitespace collapsed, control characters stripped, bounded."""
        flat = "".join(c for c in " ".join(self.detail.split()) if c.isprintable())
        return flat[:120]

    @property
    def sha(self) -> str:
        """sha256(detail)[:12], so a truncated subject is still joinable."""
        return hashlib.sha256(self.detail.encode("utf-8", "replace")).hexdigest()[:12]


@dataclass
class LoopState:
    """Per-MESSAGE bookkeeping the loop itself reads."""

    throttled_in_a_row: int = 0
    # Retries of an action the user already refused this message (tools._already_declined):
    # answered without a card; agent._LoopGuard ends the turn at settings.max_declined_repeats.
    declined_repeats: int = 0
    # Ingest jobs this message submitted whose wait ended before docling did: job id ->
    # label. rag_search reports each one's fate once, so the model learns a document landed.
    pending_ingests: dict[str, str] = field(default_factory=dict)
    # Feedback turns taken after the claim check (agent._check_claims): at most one per
    # message, so a draft that keeps failing cannot loop.
    feedback_turns: int = 0
    # The claim check's compact summary for this message (agent._review_summary): counts,
    # the failed claims, whether a feedback turn or revision was kept. None until checked.
    review: dict[str, Any] | None = None
    # A run the goal worker started: larger turn cap and a forced wrap-up at the end.
    unattended: bool = False
    # Server approval records whose card timed out this turn: left pending, not declined,
    # so a later /approvals decision lets the next turn complete the call.
    timed_out_records: set[str] = field(default_factory=set)
    # For the ticket record (turn_record): the SDK agent whose prompt and messages this
    # message ran on, and each approval asked this message as {approval, tool, decision}.
    agent: Any = None
    approvals: list[dict[str, str]] = field(default_factory=list)
    # Ids of the answers and feedback this message's prompt showed the model
    # (turn_record.reading); the finished turn marks them read. And how many questions the
    # model has asked people this message (tools.ticket_ask caps it).
    read_ids: list[str] = field(default_factory=list)
    questions_asked: int = 0
    last_result: dict[tuple[str, str], str] = field(default_factory=dict)
    tool_seconds: float = 0.0
    in_flight: dict[str, float] = field(default_factory=dict)
    # run_python calls that reached the sandbox this message. Non-zero at the end
    # of a turn means the session notebook is autosaved.
    cells_run: int = 0
    notebook_saved: bool = False
    dataset_plans: dict[tuple[str, str, str], Any] = field(default_factory=dict)
    methodology_docs: set[str] = field(default_factory=set)
    checkpoint_needed: bool = False
    checkpoint_updated: bool = False
    checkpoint_tools: set[str] = field(default_factory=set)
    # Services that timed out or failed to connect this message (tools._json_get): later
    # calls to them fail at once instead of each waiting out the client timeout.
    down: dict[str, str] = field(default_factory=dict)
    # Why the loop ended early ("max_iterations", ...), shown on the tool ledger line.
    stopped: str = ""
    # URL -> ISO time, for every URL a source tool actually read this message.
    # Recorded by the harness, never by the model: it is what a cited source
    # in a work note is checked against.
    fetched: dict[str, str] = field(default_factory=dict)
    # (tool, shown args, outcome) for every call that ran, in order. The answer's
    # closing ledger line is built from this, never from the model's own account.
    ledger: list[tuple[str, str, str]] = field(default_factory=list)
    # Key lines of each investigation tool result, recorded by the harness. They
    # replace old results when the context fills, and are logged to the ticket.
    scratchpad: list[str] = field(default_factory=list)
    # Ground facts the tools recorded from their structured data: (predicate, args,
    # source call). Recorded by the harness; the research brief and the answer check
    # reason over these, never over the model's prose.
    facts: list[tuple[str, tuple[Any, ...], str]] = field(default_factory=list)
    # Row/cell facts (reasoning.observe_rows): ground a proposed rule may derive from. Kept
    # apart from `facts` so they never gate a claim check, fill the goal-facts store or
    # count as evidence; only the research model (brief, rules) reads them.
    rows: list[tuple[str, tuple[Any, ...], str]] = field(default_factory=list)
    observations: list[Observation] = field(default_factory=list)
    # Source label -> when that call's data was observed (ISO, UTC), and the source's own
    # date for its record where it gives one. Recorded by the harness (phase 3).
    observed: dict[str, str] = field(default_factory=dict)
    as_of: dict[str, str] = field(default_factory=dict)
    # Source label -> hours its data may be old and still stand for the present: the
    # tightest `fresh` among the cache policies the call used. Absent: never stale.
    window: dict[str, float] = field(default_factory=dict)
    goal_run: Run | None = None
    # Files a tool produced this message that a report may carry: run_python's charts,
    # name -> bytes, in order. Read by report_publish; never by the model.
    staged_files: dict[str, bytes] = field(default_factory=dict)
    # A server thread with no goal remembers its facts and lookups across messages
    # (thread_memory): the store key and the prompt's "already on file" note.
    memory_key: str = ""
    memory_note: str = ""
    admission: Admission | None = None
    # What the user asked in this thread, for scoping absence claims to the names asked about.
    asked: str = ""
    # This message's own text, which routes it to the systems of record it names.
    question: str = ""

    def credit(self, now: float) -> float:
        """Seconds spent in tools so far, finished and in flight, as of `now`."""
        return self.tool_seconds + sum(now - t0 for t0 in self.in_flight.values())


@dataclass(frozen=True)
class RequestContext:
    """Who is asking, and what they are allowed to do."""

    google_email: str  # verified via the link ceremony, never self-asserted
    discord_id: str
    channel_id: str
    thread_id: str
    is_admin: bool
    # True only in a channel named by DISCORD_EXEC_CHANNELS.
    exec_preapproved: bool
    request_approval: Callable[[Approval], Awaitable[bool]]
    emit_file: Callable[[str, bytes], Awaitable[None]]
    admitted_ns: int = field(default_factory=time.time_ns)
    request_id: str = ""
    # Set only by the Discord DM gate; never a model-chosen owner/collection.
    private_research: bool = False
    # The current message's attachments, referenced by index; their signed URLs never
    # reach the model.
    attachments: tuple[Any, ...] = ()
    tier: str = "reader"
    role: str = ""
    # False where no person can answer an approval card (the Claude Code bridge):
    # ticket_close then records a proposal instead of being declined.
    approvals_available: bool = True
    # Ingest jobs this turn started: (job_id, public, label). The reply carries a Track
    # button for each. Shared by every replace() of this context within the turn.
    ingest_jobs: list[tuple[str, bool, str]] = field(default_factory=list)
    spend: Counter[str] = field(default_factory=Counter)

    seen_chunks: set[tuple[str, int]] = field(default_factory=set)
    doc_searches: Counter[str] = field(default_factory=Counter)

    declined: set[tuple[str, str]] = field(default_factory=set)

    tokens: dict[str, str] = field(default_factory=dict)
    # The person's registered API-key providers (user_credentials.prefetch): "names" ->
    # frozenset once fetched this turn. Values never live here, only which ones exist.
    credentials: dict[str, Any] = field(default_factory=dict, repr=False)
    task_grants: dict[Hashable, dict[str, Any]] = field(default_factory=dict, repr=False)
    task_grant_lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False)

    seen_calls: Counter[tuple[str, str]] = field(default_factory=Counter)

    started_calls: set[str] = field(default_factory=set)

    # The loop's own counters -- see LoopState.
    loop: LoopState = field(default_factory=LoopState)

    gated_lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    def first_pass(self, use_id: str) -> bool:
        """True the first time this tool call is seen, False on a resume."""
        if not use_id:
            return True
        if use_id in self.started_calls:
            return False
        self.started_calls.add(use_id)
        return True


_current: ContextVar[RequestContext | None] = ContextVar("request_context", default=None)


def current() -> RequestContext:
    """The identity behind the message currently being handled."""
    ctx = _current.get()
    if ctx is None:
        raise RuntimeError("no request context bound — tool called outside a handled message")
    return ctx


@contextmanager
def bind(ctx: RequestContext) -> Iterator[RequestContext]:
    token = _current.set(ctx)
    try:
        yield ctx
    finally:
        _current.reset(token)
