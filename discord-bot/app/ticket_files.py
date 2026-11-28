"""Following a ticket file's work in the sandbox (triage, code analysis) to its end, and
recording the outcome on the ticket as a `file` event.

A file on its ticket has two fields, so neither job's outcome overwrites the other's:

    state     registered -> triaged | failed                      triage
    analysis  (absent) -> analyzing -> analyzed | failed | replaced   code analysis

Code analysis may start before triage ends. `replaced`: another file was analysed since, so
this one's code is not readable until it is analysed again. Events written before the split
put analysis in `state` (`analyzing`, `analyzed`); `analysis_of` reads both.

The record is written under the context of the person whose action started the work, so the
control plane's own rules decide. If the bot restarts while something runs, the next read of
the file settles it (`settle` is safe to call at any time and writes at most once).
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import httpx

from . import binary_analysis, ticket_client
from .context import RequestContext, bind

log = logging.getLogger("discord-bot.ticket_files")


class StoreRefused(Exception):
    """The ticket store answered and said no; `detail` is its reason, safe to show."""

    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status, self.detail = status, detail


def _stored(response: httpx.Response) -> dict[str, Any]:
    """The ticket store's reply, or its refusal."""
    if response.status_code == 200:
        return response.json()
    try:
        detail = str(response.json().get("detail") or "")
    except (ValueError, AttributeError):
        detail = ""
    raise StoreRefused(response.status_code, detail or f"HTTP {response.status_code}")


POLL_SECONDS = 5.0
WAIT_SECONDS = {"triage": 45 * 60, "analysis": 75 * 60}
_watching: set[tuple[str, str, str]] = set()  # (kind, ref, sha256) a background task is following
_tasks: set[asyncio.Task] = set()


def analysis_of(entry: dict[str, Any] | None) -> str | None:
    """A file entry's code-analysis state, including the old form kept in `state`."""
    entry = entry or {}
    if entry.get("analysis"):
        return str(entry["analysis"])
    return {"analyzing": "analyzing", "analyzed": "analyzed"}.get(str(entry.get("state")))


def entry_of(item: dict[str, Any] | None, sha256: str) -> dict[str, Any] | None:
    """The ticket's record of a file, or None when the file is not on it."""
    files = ((item or {}).get("record") or {}).get("files") or []
    return next((f for f in files if f.get("sha256") == sha256), None)


async def _state(kind: str, sha256: str) -> str:
    found = (
        await binary_analysis.triage(sha256, start=False)
        if kind == "triage"
        else await binary_analysis.analysis(sha256)
    )
    return str(found.get("state"))


async def settle(
    ref: str, sha256: str, kind: str = "triage", state: str | None = None
) -> str | None:
    """Record on the ticket how the work ended, once. Returns the state recorded, or None
    while it is still running or when there is nothing left to record. `state` is the
    sandbox's state when the caller has just read it."""
    if state is None:
        state = await _state(kind, sha256)
    if kind == "triage":
        outcome = {"done": "triaged", "failed": "failed"}.get(state)
    else:
        # `absent`: the sandbox restarted and forgot it; like `replaced`, not readable now.
        outcome = {
            "ready": "analyzed",
            "failed": "failed",
            "replaced": "replaced",
            "absent": "replaced",
        }.get(state)
    if outcome is None:
        return None
    item = _stored(await ticket_client.get(ref))
    entry = entry_of(item, sha256)
    if entry is None:
        return None
    if kind == "triage":
        if entry.get("state") != "registered":
            return None
        event = {"sha256": sha256, "state": outcome}
    else:
        if analysis_of(entry) != "analyzing":
            return None
        event = {"sha256": sha256, "analysis": outcome}
        if entry.get("state") == "analyzing":
            # An old-form entry: its triage had ended (analysis followed it); say so again.
            event["state"] = "triaged"
    _stored(await ticket_client.record(item["id"], "file", event))
    log.info(
        "file settled ticket=%s sha256=%s kind=%s state=%s", item["id"], sha256[:12], kind, outcome
    )
    return outcome


async def _follow(ctx: RequestContext, ref: str, sha256: str, kind: str) -> None:
    try:
        with bind(ctx):
            waited = 0.0
            while waited < WAIT_SECONDS[kind]:
                await asyncio.sleep(POLL_SECONDS)
                waited += POLL_SECONDS
                state = await _state(kind, sha256)
                if state not in ("queued", "running"):
                    await settle(ref, sha256, kind, state)
                    return
    except Exception as exc:  # noqa: BLE001 -- a later read of the file settles it instead
        log.warning(
            "file watch ended sha256=%s kind=%s err=%s", sha256[:12], kind, type(exc).__name__
        )
    finally:
        _watching.discard((kind, ref, sha256))


def follow(ctx: RequestContext, ref: str, sha256: str, kind: str = "triage") -> None:
    """Follow one piece of sandbox work in the background, as `ctx`'s person."""
    if (kind, ref, sha256) in _watching:
        return
    _watching.add((kind, ref, sha256))
    task = asyncio.create_task(_follow(ctx, ref, sha256, kind))
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)


async def start_triage(ctx: RequestContext, ref: str, sha256: str) -> str:
    """Start (or find) triage of a ticket file and see it recorded. Returns its state, or
    `unavailable` when the sandbox cannot be reached: the next read of the file retries."""
    if not binary_analysis.configured():
        return "unavailable"
    try:
        state = str((await binary_analysis.triage(sha256)).get("state") or "unavailable")
        if state in ("done", "failed"):
            await settle(ref, sha256, "triage", state)
        elif state in ("queued", "running"):
            follow(ctx, ref, sha256, "triage")
        return state
    except (binary_analysis.Refused, httpx.HTTPError) as exc:
        log.warning("triage not started sha256=%s kind=%s", sha256[:12], type(exc).__name__)
        return "unavailable"
    except StoreRefused as exc:
        # Triage ran; only recording its end was refused. The next read of the file retries.
        log.warning("triage not recorded sha256=%s status=%s", sha256[:12], exc.status)
        return state


async def start_analysis(ctx: RequestContext, item: dict[str, Any], sha256: str) -> dict[str, Any]:
    """Start code analysis of a ticket file: the sandbox's answer ({"state": ...}). The
    ticket shows `analyzing` until it ends. Raises binary_analysis.Refused when the sandbox
    will not (too large, or another file is being analysed)."""
    started = await binary_analysis.analyze(sha256)
    entry = entry_of(item, sha256) or {}
    if started.get("state") == "running":
        if analysis_of(entry) != "analyzing":
            _stored(
                await ticket_client.record(
                    item["id"], "file", {"sha256": sha256, "analysis": "analyzing"}
                )
            )
        follow(ctx, item["id"], sha256, "analysis")
    elif started.get("state") == "ready" and analysis_of(entry) != "analyzed":
        _stored(
            await ticket_client.record(
                item["id"], "file", {"sha256": sha256, "analysis": "analyzed"}
            )
        )
    return started


async def add_member(
    ctx: RequestContext, item: dict[str, Any], made: dict[str, Any]
) -> dict[str, Any]:
    """An extracted member becomes a file on the ticket, linked to its parent, and is
    triaged. `made` is the sandbox's {sha256, size, name, parent, type}. Returns the control
    plane's reply plus the triage state."""
    event = {
        "sha256": made["sha256"],
        "name": str(made.get("name") or "member")[-200:],
        "size": int(made["size"]),
        "state": "registered",
        "parent": made["parent"],
    }
    done = _stored(await ticket_client.record(item["id"], "file", event))
    done["triage"] = await start_triage(ctx, item["id"], made["sha256"])
    log.info(
        "member added ticket=%s parent=%s sha256=%s",
        item["id"],
        made["parent"][:12],
        made["sha256"][:12],
    )
    return done
