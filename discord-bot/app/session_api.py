"""Drive the agent over plain HTTP: sessions, polled events and approvals (docs/agent-api.md).

Mounted under /api by mcp_api.Admission, behind the same gate as /mcp: the verified
proxy's Cloudflare Access headers, the owner only. A prompt runs in the background and
the client polls; nothing is pushed. A poll on events blocks at most WAIT_MAX seconds,
inside the proxy's idle window. `GET /api/openapi.json` is the contract.

A turn that stops to ask a human is held, suspended, until every pending approval is
answered here (or expires, which declines it and lets the turn finish). The person
answering is re-proven at the moment of consent, as a Discord click is.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
import time
import uuid
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from aiohttp import web
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route, Router

from . import (
    account_api,
    active_sessions,
    agent,
    keys_api,
    local_api,
    logs_api,
    prefs_api,
    principals,
    rules_api,
    tickets_api,
    tools,
    traces,
)
from .config import settings
from .context import Approval, RequestContext, bind

log = logging.getLogger("discord-bot.session-api")

WAIT_MAX = 25.0  # the longest a poll blocks, under the proxy's 100 s idle cut
SESSIONS_MAX = 16  # finished sessions beyond this are forgotten, oldest first
PROMPT_MAX = 20_000
NAME_MAX = 80
STATES = ("idle", "running", "awaiting_approval", "done", "error", "cancelled")


def thread_of(email: str, name: str) -> str:
    """The same thread (so the same ticket) the MCP route gives this session name."""
    return "local-" + hashlib.sha256(f"{email}:{name}".encode()).hexdigest()[:24]


@dataclass
class Session:
    name: str
    email: str
    thread: str
    state: str = "idle"
    request_id: str = ""
    text: str = ""
    stop_reason: str | None = None
    rounds: int = 0  # approval rounds this turn; capped like a Discord turn
    expires_at: float = 0.0  # epoch: the Access session that admitted the prompt
    result: Any = None  # the suspended AgentResult while awaiting_approval
    ctx: RequestContext | None = None
    task: asyncio.Task[None] | None = None
    expiry: asyncio.TimerHandle | None = None
    pending: dict[str, Approval] = field(default_factory=dict)
    answers: dict[str, bool] = field(default_factory=dict)
    events: list[dict[str, Any]] = field(default_factory=list)
    ledger_seen: int = 0
    # The session's recent request ids, newest last: what /trace lists as its history.
    history: deque[str] = field(default_factory=lambda: deque(maxlen=8))
    changed: asyncio.Event = field(default_factory=asyncio.Event)
    updated: float = field(default_factory=time.monotonic)

    def emit(self, kind: str, **data: Any) -> None:
        self.events.append(
            {
                "seq": len(self.events) + 1,
                "at": datetime.now(UTC).isoformat(timespec="seconds"),
                "kind": kind,
                **data,
            }
        )
        self.updated = time.monotonic()
        waiting, self.changed = self.changed, asyncio.Event()
        waiting.set()

    def sync_ledger(self) -> None:
        """Tool calls the harness has recorded since the last poll become events."""
        if self.ctx is None:
            return
        ledger = self.ctx.loop.ledger
        for name, shown, outcome in ledger[self.ledger_seen :]:
            self.emit("tool.done", tool=name, args=shown, outcome=outcome)
        self.ledger_seen = len(ledger)

    @property
    def busy(self) -> bool:
        return self.state in ("running", "awaiting_approval")

    def snapshot(self) -> dict[str, Any]:
        self.sync_ledger()
        return {
            "name": self.name,
            "thread": self.thread,
            "state": self.state,
            "request_id": self.request_id,
            "stop_reason": self.stop_reason,
            "text": self.text if self.state in ("done", "error", "cancelled") else "",
            "approvals": [
                _approval_json(i, a) for i, a in self.pending.items() if i not in self.answers
            ],
            "seq": len(self.events),
        }


def _approval_json(approval_id: str, item: Approval) -> dict[str, Any]:
    return {
        "id": approval_id,
        "title": item.title,
        "detail": item.detail,
        "lang": item.lang,
        "kind": item.kind,
        "record": item.record,
    }


# Admission marks every response Cache-Control: no-store; the routes add nothing.
def _error(status: int, message: str, **extra: Any) -> JSONResponse:
    return JSONResponse({"error": message, **extra}, status)


def _ok(body: Any, status: int = 200) -> JSONResponse:
    return JSONResponse(body, status)


def _gate(request: Request) -> tuple[str, int, float]:
    """The identity mcp_api.Admission verified: email, admission time, seconds left."""
    headers, admitted_ns = request.state.identity
    remaining = int(headers["X-Access-Expires"]) - time.time()
    return headers["X-Auth-Email"], admitted_ns, remaining


def _approver(rid: str) -> Callable[[Approval], Awaitable[bool]]:
    """Suspend the turn and ask; the answer arrives on the session's approvals route."""

    async def ask(item: Approval) -> bool:
        handle = agent.interruptible()
        if handle is None:
            log.warning("approval deny rid=%s reason=not-suspendable title=%.60s", rid, item.title)
            return False
        return bool(handle.interrupt(item.kind, reason=item))

    return ask


def _sessions(request: Request) -> dict[tuple[str, str], Session]:
    sessions: dict[tuple[str, str], Session] = request.state.shared.setdefault("sessions", {})
    return sessions


def _find(request: Request, email: str) -> Session | None:
    return _sessions(request).get((email, request.path_params["name"]))


def _session(request: Request, email: str) -> Session:
    name = request.path_params["name"]
    sessions = _sessions(request)
    found = sessions.get((email, name))
    if found is None:
        finished = sorted((s for s in sessions.values() if not s.busy), key=lambda s: s.updated)
        for old in finished[: max(0, len(sessions) + 1 - SESSIONS_MAX)]:
            sessions.pop((old.email, old.name), None)
        found = sessions[(email, name)] = Session(name, email, thread_of(email, name))
    return found


def _valid_name(name: str) -> bool:
    return 0 < len(name.strip()) <= NAME_MAX and name.isprintable()


async def _finish(session: Session, state: str, text: str, stop_reason: str | None) -> None:
    """The turn is over, one way or another; nothing stays pending."""
    if session.expiry is not None:
        session.expiry.cancel()
        session.expiry = None
    if state == "cancelled":
        traces.cancelled(session.request_id)
    session.state, session.text, session.stop_reason = state, text, stop_reason
    session.pending.clear()
    session.answers.clear()
    session.result = None
    with contextlib.suppress(Exception):
        await agent.abandon(session.request_id)
    session.emit("turn.finished", state=state, stop_reason=stop_reason)
    log.info(
        "local answered rid=%s email=%s session=%s state=%s stop=%s rounds=%d",
        session.request_id,
        session.email,
        session.name,
        state,
        stop_reason,
        session.rounds,
    )


async def _leg(
    shared: dict[str, Any],
    session: Session,
    start: Callable[[], Awaitable[agent.AgentResult]],
) -> None:
    """One leg of a turn: the run, or a resume after answers. It ends settled or waiting.

    The bridge serves one model turn at a time (`shared["busy"]`, shared with the MCP
    route); a leg waits its turn briefly rather than losing the answers it carries.
    """
    ctx = session.ctx
    assert ctx is not None  # both callers start a leg only after the session has its context
    waited = 0.0
    acquired = False
    try:
        while shared["busy"]:
            if waited >= 60:
                raise web.HTTPTooManyRequests(text="Agent bridge busy")
            await asyncio.sleep(0.5)
            waited += 0.5
        # No await between the check and the set, so this is atomic under asyncio.
        shared["busy"] = acquired = True
        with bind(ctx):
            active_sessions.register(ctx)
            async with asyncio.timeout(local_api.deadline_seconds()):
                result = await start()
            await local_api._identity(shared["bot"], session.email, ctx.admitted_ns)
        await _settle(shared, session, result)
    except asyncio.CancelledError:
        await _finish(session, "cancelled", "The turn was cancelled.", "cancelled")
    except TimeoutError:
        await _finish(session, "error", "Agent request deadline exceeded", "deadline")
    except web.HTTPException as exc:
        await _finish(session, "error", exc.text or exc.reason, "refused")
    except Exception as exc:  # noqa: BLE001 -- the session reports it; the task must not die silently
        log.exception("local turn failed rid=%s", session.request_id)
        await _finish(session, "error", f"{exc.__class__.__name__}: {exc}", "crashed")
    finally:
        # Only the leg that took the flag may clear it: a waiter that gave up must
        # not release the turn another leg (or the MCP route) is still running.
        if acquired:
            shared["busy"] = False


async def _settle(shared: dict[str, Any], session: Session, result: Any) -> None:
    session.sync_ledger()
    if not result.suspended:
        text = result.text
        state = "done"
        if agent.invalid_answer(text):
            text, state = "Invalid final output.", "error"
        await _finish(session, state, text, result.stop_reason)
        return
    session.rounds += 1
    cap = settings.max_approvals_per_message
    if session.rounds > cap:
        log.warning(
            "approval loop capped rid=%s email=%s n=%d", session.request_id, session.email, cap
        )
        await _finish(
            session,
            "error",
            f"{cap} approval rounds in one turn — stopping here. Ask again with a narrower request.",
            "approvals_capped",
        )
        return
    session.result = result
    session.pending.clear()
    session.answers.clear()
    for pending in result.interrupts:
        item = pending.reason
        if not isinstance(item, Approval):
            log.warning(
                "approval deny rid=%s reason=unknown-interrupt id=%.40s",
                session.request_id,
                pending.id,
            )
            session.answers[pending.id] = False
            continue
        session.pending[pending.id] = item
        session.emit("approval.asked", approval=_approval_json(pending.id, item))
        traces.approval_asked(session.request_id, _approval_json(pending.id, item))
    if not session.pending:
        await _continue(shared, session)
        return
    session.state = "awaiting_approval"
    rid = session.request_id
    session.expiry = asyncio.get_running_loop().call_later(
        settings.approval_timeout_seconds,
        lambda: asyncio.create_task(_expire(shared, session, rid)),
    )


async def _expire(shared: dict[str, Any], session: Session, rid: str) -> None:
    """Nobody answered in time: declined here, like a card that timed out. A server
    record stays pending for a later decision, and the next call spends it."""
    if session.request_id != rid or session.state != "awaiting_approval":
        return
    late = [i for i in session.pending if i not in session.answers]
    for approval_id in late:
        item = session.pending[approval_id]
        session.answers[approval_id] = False
        traces.approval_answered(rid, approval_id, None, "timeout")
        if item.record and session.ctx is not None:
            session.ctx.loop.timed_out_records.add(item.record)
        log.info(
            "approval timeout rid=%s email=%s title=%.60s subject=%s sha=%s record=%s",
            rid,
            session.email,
            item.title,
            item.subject,
            item.sha,
            item.record,
        )
    session.emit("approval.expired", ids=late)
    await _continue(shared, session)


async def _continue(shared: dict[str, Any], session: Session) -> None:
    """Every pending decision is in; resume the suspended turn with all of them at once."""
    if session.expiry is not None:
        session.expiry.cancel()
        session.expiry = None
    answers, suspended = dict(session.answers), session.result
    session.pending.clear()
    session.answers.clear()
    session.result = None
    session.state = "running"
    session.emit("turn.resumed", answers=answers)
    session.task = asyncio.create_task(
        _leg(shared, session, lambda: agent.resume(suspended, answers))
    )


# ── routes ───────────────────────────────────────────────────────────────────


async def identity(request: Request) -> JSONResponse:
    email, _, _ = _gate(request)
    return _ok({"email": email, "execution_enabled": settings.agent_execution_enabled})


async def openapi(request: Request) -> JSONResponse:
    return _ok(OPENAPI)


async def list_sessions(request: Request) -> JSONResponse:
    email, _, _ = _gate(request)
    return _ok([s.snapshot() for s in _sessions(request).values() if s.email == email])


async def get_session(request: Request) -> JSONResponse:
    email, _, _ = _gate(request)
    session = _find(request, email)
    if session is None:
        return _error(404, "No such session")
    return _ok(session.snapshot())


async def prompt(request: Request) -> JSONResponse:
    if not settings.agent_execution_enabled:
        return _error(503, "Agent execution is disabled during authentication validation")
    email, admitted_ns, remaining = _gate(request)
    if not _valid_name(request.path_params["name"]):
        return _error(400, "Invalid session name")
    try:
        payload = await request.json()
    except (ValueError, UnicodeError):
        return _error(400, "JSON body required")
    if not isinstance(payload, dict) or set(payload) != {"prompt"}:
        return _error(400, "Invalid request fields")
    text = payload["prompt"]
    if not isinstance(text, str) or not 0 < len(text.strip()) <= PROMPT_MAX:
        return _error(400, "Invalid prompt")
    shared = request.state.shared
    session = _session(request, email)
    if session.busy:
        return _error(409, "Session busy", state=session.state)
    if shared["busy"]:
        return JSONResponse({"error": "Agent bridge busy"}, 429, headers={"Retry-After": "5"})
    bot = shared["bot"]
    try:
        discord_id = await local_api._identity(bot, email, admitted_ns)
    except web.HTTPException as exc:
        return _error(exc.status, exc.text or exc.reason)
    except ValueError:
        return _error(403, "Authorization unavailable")
    rid = uuid.uuid4().hex
    try:
        tokens = await bot.link.tokens(discord_id, tools.AUDIENCES, rid=rid)
    except Exception as exc:  # noqa: BLE001 -- the identity service is down or refused
        log.warning("local tokens rid=%s err=%s", rid, exc.__class__.__name__)
        return _error(503, "Task credentials unavailable")
    session.ctx = RequestContext(
        google_email=email,
        discord_id=discord_id,
        channel_id="local-api",
        thread_id=session.thread,
        is_admin=False,  # Local requests cannot use standing approval bypasses.
        exec_preapproved=False,
        request_approval=_approver(rid),
        # Decisions are made on this session's approvals route, by the re-proven owner.
        approvals_available=True,
        emit_file=local_api._reject_file,
        admitted_ns=admitted_ns,
        request_id=rid,
        private_research=False,
        tier=principals.tier_of(email) or "reader",
        tokens=tokens,
    )
    session.request_id, session.rounds, session.ledger_seen = rid, 0, 0
    session.text, session.stop_reason = "", None
    session.expires_at = time.time() + remaining
    session.state = "running"
    session.history.append(rid)
    traces.started(rid, origin="api", session=session.name, email=email, thread=session.thread)
    session.emit("prompt.accepted", request_id=rid)
    question = text.strip()
    session.task = asyncio.create_task(_leg(shared, session, lambda: agent.run([], question)))
    log.info("local prompt rid=%s email=%s session=%s", rid, email, session.name)
    return _ok({"request_id": rid, "state": "running", "seq": len(session.events)}, 202)


async def events(request: Request) -> JSONResponse:
    email, _, _ = _gate(request)
    session = _find(request, email)
    if session is None:
        return _error(404, "No such session")
    try:
        after = int(request.query_params.get("after", "0"))
        wait = min(float(request.query_params.get("wait", "0")), WAIT_MAX)
    except ValueError:
        return _error(400, "after and wait must be numbers")
    if after < 0 or wait < 0:
        return _error(400, "after and wait must not be negative")
    until = time.monotonic() + wait
    while True:
        session.sync_ledger()
        found = [e for e in session.events if e["seq"] > after]
        left = until - time.monotonic()
        if found or left <= 0:
            return _ok({"events": found, "seq": len(session.events), "state": session.state})
        # The ledger is appended by the harness without a signal, so wake up each second
        # to look, and sooner when the session itself emits.
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(session.changed.wait(), min(left, 1.0))


async def decide(request: Request) -> JSONResponse:
    email, admitted_ns, _ = _gate(request)
    session = _find(request, email)
    if session is None:
        return _error(404, "No such session")
    approval_id = request.path_params["approval_id"]
    try:
        payload = await request.json()
    except (ValueError, UnicodeError):
        return _error(400, "JSON body required")
    if not isinstance(payload, dict) or set(payload) != {"approve"}:
        return _error(400, "Invalid request fields")
    approve = payload["approve"]
    if not isinstance(approve, bool):
        return _error(400, "approve must be true or false")
    if session.state != "awaiting_approval":
        return _error(409, "Nothing is awaiting approval", state=session.state)
    if approval_id not in session.pending:
        return _error(404, "No such pending approval")
    if approval_id in session.answers:
        return _error(409, "That was already answered")
    # Re-prove the person at the moment of consent, as a Discord click is.
    try:
        await local_api._identity(request.state.shared["bot"], email, admitted_ns)
    except web.HTTPException as exc:
        return _error(exc.status, exc.text or exc.reason)
    except ValueError:
        return _error(403, "Authorization unavailable")
    item = session.pending[approval_id]
    session.answers[approval_id] = approve
    log.info(
        "approval %s rid=%s email=%s title=%.60s subject=%s sha=%s record=%s source=api",
        "granted" if approve else "declined",
        session.request_id,
        email,
        item.title,
        item.subject,
        item.sha,
        item.record,
    )
    session.emit("approval.answered", id=approval_id, approve=approve)
    traces.approval_answered(session.request_id, approval_id, approve, "api")
    if set(session.pending) <= set(session.answers):
        await _continue(request.state.shared, session)
    return _ok(session.snapshot(), 202)


async def cancel(request: Request) -> JSONResponse:
    email, _, _ = _gate(request)
    session = _find(request, email)
    if session is None:
        return _error(404, "No such session")
    if session.state == "running" and session.task is not None and not session.task.done():
        session.task.cancel()
        with contextlib.suppress(BaseException):
            await asyncio.wait_for(session.task, 10)
    elif session.state == "awaiting_approval":
        await _finish(session, "cancelled", "The turn was cancelled.", "cancelled")
    return _ok(session.snapshot())


def create_app() -> Router:
    """The /api router. Admission puts the verified identity and the bridge state (bot,
    busy: shared with the MCP route) in the request scope."""
    return Router(
        [
            Route("/api/identity", identity, methods=["GET"]),
            Route("/api/openapi.json", openapi, methods=["GET"]),
            Route("/api/sessions", list_sessions, methods=["GET"]),
            Route("/api/sessions/{name}", get_session, methods=["GET"]),
            Route("/api/sessions/{name}", cancel, methods=["DELETE"]),
            Route("/api/sessions/{name}/prompts", prompt, methods=["POST"]),
            Route("/api/sessions/{name}/events", events, methods=["GET"]),
            Route("/api/sessions/{name}/approvals/{approval_id}", decide, methods=["POST"]),
            # The debugger routes (app/logs_api.py): the bot's own log lines back from Loki,
            # and per-request traces (app/traces.py). Same gate, same limits.
            Route("/api/logs", logs_api.logs, methods=["GET"]),
            Route("/api/traces", logs_api.traces_list, methods=["GET"]),
            Route("/api/traces/{rid}", logs_api.trace_get, methods=["GET"]),
            Route("/api/sessions/{name}/trace", logs_api.session_trace, methods=["GET"]),
            # The rules workbench (app/rules_api.py, vscode-extension/docs/rules-api.md).
            *rules_api.routes(),
            # A person's own API keys (app/keys_api.py, docs/byok.md).
            *keys_api.routes(),
            # The settings page's own routes (docs/settings-spa-plan.md).
            *prefs_api.routes(),
            *account_api.routes(),
            # Tickets for the signed-in person, read-only (docs/ticket-workspace.md).
            *tickets_api.routes(),
        ]
    )


# ── the contract ─────────────────────────────────────────────────────────────

_SESSION_SCHEMA = {
    "type": "object",
    "properties": {
        "name": {"type": "string"},
        "thread": {"type": "string", "description": "The thread, so the ticket, this session is."},
        "state": {"type": "string", "enum": list(STATES)},
        "request_id": {"type": "string"},
        "stop_reason": {"type": ["string", "null"]},
        "text": {"type": "string", "description": "The answer, once the turn finished."},
        "approvals": {"type": "array", "items": {"$ref": "#/components/schemas/Approval"}},
        "seq": {"type": "integer", "description": "The last event's sequence number."},
    },
}

OPENAPI: dict[str, Any] = {
    "openapi": "3.1.0",
    "info": {
        "title": "vulkan-discord agent API",
        "version": "1",
        "description": (
            "Drive the research agent over HTTP. Every request carries the verified "
            "proxy's Cloudflare Access identity; the owner only. A prompt runs in the "
            "background: poll the session, or long-poll its events (at most 25 s per "
            "call). A turn that needs consent waits in `awaiting_approval` until each "
            "approval is answered or expires."
        ),
    },
    "servers": [{"url": settings.site_origin}],
    "paths": {
        "/api/identity": {
            "get": {
                "summary": "The authenticated identity and whether execution is enabled",
                "responses": {"200": {"$ref": "#/components/responses/Identity"}},
            }
        },
        "/api/openapi.json": {
            "get": {"summary": "This document", "responses": {"200": {"description": "OpenAPI"}}}
        },
        "/api/sessions": {
            "get": {
                "summary": "The caller's sessions",
                "responses": {"200": {"$ref": "#/components/responses/Sessions"}},
            }
        },
        "/api/sessions/{name}": {
            "parameters": [{"$ref": "#/components/parameters/Name"}],
            "get": {
                "summary": "One session: state, pending approvals, the answer when done",
                "responses": {
                    "200": {"$ref": "#/components/responses/Session"},
                    "404": {"$ref": "#/components/responses/Error"},
                },
            },
            "delete": {
                "summary": "Cancel the running or waiting turn",
                "responses": {
                    "200": {"$ref": "#/components/responses/Session"},
                    "404": {"$ref": "#/components/responses/Error"},
                },
            },
        },
        "/api/sessions/{name}/prompts": {
            "parameters": [{"$ref": "#/components/parameters/Name"}],
            "post": {
                "summary": "Start a turn; the session name keys the ticket it resumes",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["prompt"],
                                "properties": {
                                    "prompt": {"type": "string", "maxLength": PROMPT_MAX}
                                },
                            }
                        }
                    },
                },
                "responses": {
                    "202": {
                        "description": "Accepted; poll the session or its events",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "request_id": {"type": "string"},
                                        "state": {"type": "string"},
                                        "seq": {"type": "integer"},
                                    },
                                }
                            }
                        },
                    },
                    "400": {"$ref": "#/components/responses/Error"},
                    "409": {"description": "This session is already running or waiting"},
                    "429": {"description": "Another turn is running; retry after 5 s"},
                    "503": {"description": "Execution disabled, or credentials unavailable"},
                },
            },
        },
        "/api/sessions/{name}/events": {
            "parameters": [{"$ref": "#/components/parameters/Name"}],
            "get": {
                "summary": "Events after a sequence number; blocks up to `wait` seconds",
                "parameters": [
                    {
                        "name": "after",
                        "in": "query",
                        "schema": {"type": "integer", "minimum": 0, "default": 0},
                    },
                    {
                        "name": "wait",
                        "in": "query",
                        "schema": {"type": "number", "minimum": 0, "maximum": WAIT_MAX},
                    },
                ],
                "responses": {
                    "200": {
                        "description": "Events in order",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "events": {
                                            "type": "array",
                                            "items": {"$ref": "#/components/schemas/Event"},
                                        },
                                        "seq": {"type": "integer"},
                                        "state": {"type": "string"},
                                    },
                                }
                            }
                        },
                    },
                    "404": {"$ref": "#/components/responses/Error"},
                },
            },
        },
        "/api/sessions/{name}/approvals/{approval_id}": {
            "parameters": [
                {"$ref": "#/components/parameters/Name"},
                {
                    "name": "approval_id",
                    "in": "path",
                    "required": True,
                    "schema": {"type": "string"},
                },
            ],
            "post": {
                "summary": "Answer one pending approval; the turn resumes once all are answered",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["approve"],
                                "properties": {"approve": {"type": "boolean"}},
                            }
                        }
                    },
                },
                "responses": {
                    "202": {"$ref": "#/components/responses/Session"},
                    "404": {"$ref": "#/components/responses/Error"},
                    "409": {"description": "Nothing awaiting approval, or already answered"},
                },
            },
        },
    },
    "components": {
        "parameters": {
            "Name": {
                "name": "name",
                "in": "path",
                "required": True,
                "schema": {"type": "string", "maxLength": NAME_MAX},
                "description": "The session: the same name resumes the same ticket, here or over MCP.",
            }
        },
        "schemas": {
            "Session": _SESSION_SCHEMA,
            "Approval": {
                "type": "object",
                "properties": {
                    "id": {"type": "string"},
                    "title": {"type": "string", "description": "The question"},
                    "detail": {"type": "string", "description": "What it acts on, in full"},
                    "lang": {"type": "string"},
                    "kind": {"type": "string"},
                    "record": {
                        "type": "string",
                        "description": "The control plane's approval record (APR-…), if server gated",
                    },
                },
            },
            "Event": {
                "type": "object",
                "required": ["seq", "at", "kind"],
                "properties": {
                    "seq": {"type": "integer"},
                    "at": {"type": "string", "format": "date-time"},
                    "kind": {
                        "type": "string",
                        "enum": [
                            "prompt.accepted",
                            "tool.done",
                            "approval.asked",
                            "approval.answered",
                            "approval.expired",
                            "turn.resumed",
                            "turn.finished",
                        ],
                    },
                },
                "additionalProperties": True,
            },
        },
        "responses": {
            "Identity": {
                "description": "Identity",
                "content": {
                    "application/json": {
                        "schema": {
                            "type": "object",
                            "properties": {
                                "email": {"type": "string"},
                                "execution_enabled": {"type": "boolean"},
                            },
                        }
                    }
                },
            },
            "Session": {
                "description": "Session",
                "content": {
                    "application/json": {"schema": {"$ref": "#/components/schemas/Session"}}
                },
            },
            "Sessions": {
                "description": "Sessions",
                "content": {
                    "application/json": {
                        "schema": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/Session"},
                        }
                    }
                },
            },
            "Error": {
                "description": "Error",
                "content": {
                    "application/json": {
                        "schema": {
                            "type": "object",
                            "properties": {"error": {"type": "string"}},
                        }
                    }
                },
            },
        },
    },
}


# ── the debugger routes' contract (app/logs_api.py, app/traces.py) ───────────

_RID_PARAM = {
    "name": "rid",
    "in": "path",
    "required": True,
    "schema": {"type": "string", "pattern": "^[0-9a-f]{6,32}$"},
    "description": "A request id, as the `rid=` of the bot's log lines.",
}
_TRACE_SCHEMA = {
    "type": "object",
    "description": "What one turn did, as the harness saw it: tool calls with latency, "
    "approvals, the claim-check review and verdicts. `source` says whether it came from the "
    "in-process index or was rebuilt from the log lines.",
    "properties": {
        "rid": {"type": "string"},
        "origin": {"type": "string", "enum": ["api", "mcp", "discord"]},
        "session": {"type": ["string", "null"]},
        "email": {"type": "string"},
        "thread": {"type": "string"},
        "started": {"type": "string"},
        "finished": {"type": ["string", "null"]},
        "state": {"type": "string", "enum": list(STATES)},
        "stop_reason": {"type": ["string", "null"]},
        "tools": {"type": "array", "items": {"$ref": "#/components/schemas/ToolCall"}},
        "approvals": {"type": "array", "items": {"$ref": "#/components/schemas/TraceApproval"}},
        "review": {"oneOf": [{"$ref": "#/components/schemas/Review"}, {"type": "null"}]},
        "verdicts": {"type": "array", "items": {"$ref": "#/components/schemas/Verdict"}},
        "facts_count": {"type": "integer"},
        "brief": {"type": ["string", "null"], "description": "Only with ?brief=1."},
        "source": {"type": "string", "enum": ["memory", "logs"]},
        "history": {
            "type": "array",
            "items": {"type": "string"},
            "description": "On a session's trace: the session's recent request ids.",
        },
    },
}
OPENAPI.setdefault("components", {}).setdefault("schemas", {}).update(
    {
        "LogLine": {
            "type": "object",
            "properties": {
                "ts": {"type": ["string", "null"], "description": "Loki's timestamp of the line."},
                "at": {"type": "string", "description": "The bot's own time on the line."},
                "level": {"type": "string"},
                "logger": {"type": "string"},
                "kind": {"type": "string", "description": "The words before the first key=value."},
                "message": {"type": "string"},
                "rid": {"type": ["string", "null"]},
                "fields": {"type": "object", "additionalProperties": {"type": "string"}},
            },
        },
        "LogsResponse": {
            "type": "object",
            "properties": {
                "query": {"type": "object", "description": "The parameters as read."},
                "lines": {"type": "array", "items": {"$ref": "#/components/schemas/LogLine"}},
                "truncated": {"type": "boolean"},
            },
        },
        "ToolCall": {
            "type": "object",
            "properties": {
                "seq": {"type": "integer"},
                "name": {"type": "string"},
                "args": {"type": "string", "description": "As the ledger shows them."},
                "outcome": {"type": "string"},
                "ms": {"type": "integer"},
                "finished": {"type": ["string", "null"]},
            },
        },
        "TraceApproval": {
            "type": "object",
            "properties": {
                "id": {"type": ["string", "null"]},
                "title": {"type": "string"},
                "detail": {"type": "string"},
                "kind": {"type": ["string", "null"]},
                "record": {"type": ["string", "null"]},
                "asked": {"type": ["string", "null"]},
                "answer": {"type": ["boolean", "null"]},
                "answered": {"type": ["string", "null"]},
                "source": {"type": ["string", "null"]},
            },
        },
        "Review": {
            "type": "object",
            "description": "The claim check's summary (agent._review_summary).",
            "additionalProperties": True,
        },
        "Verdict": {
            "type": "object",
            "properties": {
                "claim": {"type": "string"},
                "sentence": {"type": "string"},
                "predicate": {"type": "string"},
                "verdict": {"type": "string"},
                "rule": {"type": "string"},
                "derived_by": {"type": "array", "items": {"type": "string"}},
                "sources": {"type": "array", "items": {"type": "string"}},
                "because": {"type": "string"},
            },
        },
        "Trace": _TRACE_SCHEMA,
    }
)
OPENAPI["paths"].update(
    {
        "/api/logs": {
            "get": {
                "summary": "The bot's own log lines, read back from the log store",
                "description": "A fixed selector on this bot's container; every parameter is "
                "allow-listed and escaped here. Window and count are capped.",
                "parameters": [
                    {
                        "name": "since",
                        "in": "query",
                        "schema": {"type": "string"},
                        "description": "ISO-8601, or 15m/2h/3d back; default 15m.",
                    },
                    {"name": "until", "in": "query", "schema": {"type": "string"}},
                    {
                        "name": "rid",
                        "in": "query",
                        "schema": {"type": "string", "pattern": "^[0-9a-f]{6,32}$"},
                    },
                    {
                        "name": "logger",
                        "in": "query",
                        "schema": {"type": "string"},
                        "description": "A logger name prefix.",
                    },
                    {
                        "name": "level",
                        "in": "query",
                        "schema": {
                            "type": "string",
                            "enum": ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
                        },
                    },
                    {"name": "text", "in": "query", "schema": {"type": "string", "maxLength": 200}},
                    {"name": "limit", "in": "query", "schema": {"type": "integer", "minimum": 1}},
                    {
                        "name": "direction",
                        "in": "query",
                        "schema": {"type": "string", "enum": ["forward", "backward"]},
                    },
                ],
                "responses": {
                    "200": {
                        "description": "Lines",
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/LogsResponse"}
                            }
                        },
                    },
                    "400": {"description": "A parameter was refused"},
                    "429": {"description": "The log store is busy"},
                    "503": {"description": "The log store is unavailable"},
                },
            }
        },
        "/api/traces": {
            "get": {
                "summary": "Recent turns, newest first, without their lists",
                "parameters": [
                    {
                        "name": "limit",
                        "in": "query",
                        "schema": {"type": "integer", "minimum": 1, "maximum": 200},
                    }
                ],
                "responses": {
                    "200": {
                        "description": "Summaries",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "traces": {
                                            "type": "array",
                                            "items": {"$ref": "#/components/schemas/Trace"},
                                        }
                                    },
                                }
                            }
                        },
                    }
                },
            }
        },
        "/api/traces/{rid}": {
            "get": {
                "summary": "One turn, from the index or rebuilt from its log lines",
                "parameters": [
                    _RID_PARAM,
                    {
                        "name": "brief",
                        "in": "query",
                        "schema": {"type": "string", "enum": ["0", "1"]},
                    },
                    {
                        "name": "source",
                        "in": "query",
                        "schema": {"type": "string", "enum": ["auto", "memory", "logs"]},
                    },
                ],
                "responses": {
                    "200": {
                        "description": "The trace",
                        "content": {
                            "application/json": {"schema": {"$ref": "#/components/schemas/Trace"}}
                        },
                    },
                    "404": {"description": "No such request"},
                    "503": {"description": "The log store is unavailable"},
                },
            }
        },
        "/api/sessions/{name}/trace": {
            "get": {
                "summary": "The session's current turn as a trace, with its recent request ids",
                "parameters": [
                    {
                        "name": "brief",
                        "in": "query",
                        "schema": {"type": "string", "enum": ["0", "1"]},
                    }
                ],
                "responses": {
                    "200": {
                        "description": "The trace",
                        "content": {
                            "application/json": {"schema": {"$ref": "#/components/schemas/Trace"}}
                        },
                    },
                    "404": {"description": "No such session"},
                    "409": {"description": "No turn yet"},
                },
            }
        },
    }
)
# The rules workbench's routes and shapes (app/rules_api.py).
OPENAPI["paths"].update(rules_api.PATHS)
OPENAPI["paths"].update(keys_api.PATHS)
OPENAPI["paths"].update(prefs_api.PATHS)
OPENAPI["paths"].update(account_api.PATHS)
OPENAPI["paths"].update(tickets_api.PATHS)
OPENAPI["components"]["schemas"].update(rules_api.SCHEMAS)
