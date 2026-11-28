"""What earlier messages in a server thread looked up and recorded, for a thread with no goal.

Goal runs already carry their facts and lookups from run to run (goal_facts, keyed by the
ticket). An ordinary thread started every message empty: a multi-message question re-ran
its lookups, and the repeat throttle only counts calls within one message. This keys the same
store by the thread and the person (`thread:<id>:<who>`), preloads the thread's recorded facts into the message's
research as premises, and puts the "already on file" note in the system prompt, so the
model sees what it already fetched without re-reading its own transcript.

Scoped to the person as well as the thread: a server thread is shared, and one member's
recorded facts must not become another's premises (a reader would otherwise get facts from
tools only an operator holds). Recall also drops facts and lookups from tools the reader's
tier does not hold now, so a later demotion is honoured.

Bounded on purpose: facts older than `thread_memory_days` are not recalled (0 turns this
off), and DMs are left out. A DM is private research, and the bot's local fact store is not in
the privacy-erasure inventory the control plane runs; persisting DM research would create
personal data an erasure request could miss. Recalled facts are premises like any other: the
checker holds an answer to them and the time rules see their age.
"""

from __future__ import annotations

import hashlib
import logging

from . import goal_facts
from .config import settings
from .context import current

log = logging.getLogger("discord-bot.thread-memory")


def key() -> str:
    """The store key for this message's thread, or "" when the thread is not remembered."""
    ctx = current()
    if settings.thread_memory_days <= 0 or ctx.private_research or not ctx.thread_id:
        return ""
    if ctx.loop.goal_run is not None or not ctx.google_email:
        return ""  # a goal run has its ticket's memory already; nobody to scope it to
    who = hashlib.sha256(ctx.google_email.lower().encode()).hexdigest()[:16]
    return f"thread:{ctx.thread_id}:{who}"


def begin() -> None:
    """Preload the thread's facts and note what it looked up; nothing for a goal run or a DM."""
    ctx = current()
    k = key()
    if not k:
        return
    from . import tools

    held = {s["function"]["name"] for s in tools.build_tools(ctx.tier)}
    got = goal_facts.preload(ctx.loop, k, max_age=settings.thread_memory_days * 86400, held=held)
    ctx.loop.memory_key = k
    ctx.loop.memory_note = goal_facts.note(got, about="earlier messages in this thread")


def end() -> None:
    """Keep what this message recorded for the thread's later messages."""
    ctx = current()
    if ctx.loop.memory_key:
        goal_facts.remember(ctx.loop.memory_key, ctx.request_id or "message", ctx.loop)
