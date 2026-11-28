"""Cancel authenticated Discord handlers when their admission is revoked."""

from __future__ import annotations

import asyncio
import contextlib
from typing import TYPE_CHECKING, Any

from . import revocations

if TYPE_CHECKING:
    from .context import RequestContext

_active: dict[asyncio.Task[Any], RequestContext] = {}


def register(ctx: RequestContext) -> None:
    task = asyncio.current_task()
    if task is None or task in _active:
        return
    revocations.require_current(ctx.google_email, ctx.admitted_ns)
    _active[task] = ctx
    watcher = asyncio.create_task(_watch(task, ctx))

    def finished(_: asyncio.Task[Any]) -> None:
        _active.pop(task, None)
        watcher.cancel()

    task.add_done_callback(finished)


async def _watch(task: asyncio.Task[Any], ctx: RequestContext) -> None:
    while not task.done():
        await asyncio.sleep(0.5)
        try:
            revocations.require_current(ctx.google_email, ctx.admitted_ns)
        except ValueError:
            revoke(task)
            return


def revoke(task: asyncio.Task[Any]) -> None:
    """Stop a running turn whose admission was revoked: drop it from the active list,
    clear the downstream tokens it carries (each is also refused on use once revoked),
    and cancel it. Revocation, not the Access token's expiry, ends a running turn."""
    ctx = _active.pop(task, None)
    tokens = getattr(ctx, "tokens", None)
    if isinstance(tokens, dict):
        tokens.clear()
    task.cancel()


def active() -> list[tuple[str, str]]:
    """(email, request id) of every running turn, for status and tests."""
    return [(c.google_email, c.request_id) for c in _active.values()]


def on_threads(threads: set[str]) -> list[RequestContext]:
    """The running turns in any of `threads` (a ticket's threads), longest-running first."""
    return sorted(
        (c for c in _active.values() if c.thread_id and c.thread_id in threads),
        key=lambda c: c.admitted_ns,
    )


async def cancel_user(discord_id: str) -> None:
    from . import agent, bot

    tasks = [
        task
        for task, ctx in list(_active.items())
        if ctx.discord_id == discord_id and task is not asyncio.current_task()
    ]
    for task in tasks:
        revoke(task)
    # Retire approval cards too; they must not remain clickable after logout.
    for view in list(bot._pending_cards):
        if str(view.author_id) == discord_id:
            bot._pending_cards.discard(view)
            view.abandoned = True
            view.stop()
            await agent.abandon(view.rid)
            with contextlib.suppress(Exception):
                if view.message:
                    await view.message.edit(
                        content="🔐 Deauthorized — this action was cancelled.", view=None
                    )
    if tasks:
        await asyncio.wait(tasks, timeout=10)
