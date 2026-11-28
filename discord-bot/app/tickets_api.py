"""`/api/tickets` and `/api/inbox`: tickets for the signed-in person
(docs/ticket-workspace.md, steps 2 and 3): reads, and the writes a person makes on the
page: an answer, feedback, a comment, and closing or reopening the ticket.

The control plane's ticket API takes a workload token and a task grant, which a browser cannot
hold. These routes act for the person Cloudflare Access signed in: the admission layer
(`mcp_api.Admission`) admits them as it does for every `/api` route, a grant is minted in
their name, and the control plane applies its own tier and ownership rules. Nothing here
widens what a person can read or write.

Every route answers JSON, or markdown (`app/ticket_views.py`) when the request says
`Accept: text/markdown` or `?format=md`. Both come from the same body.
"""

from __future__ import annotations

import logging
import re
import time
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

import httpx
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, Response
from starlette.routing import Route

from . import (
    active_sessions,
    binary_analysis,
    file_vault,
    principals,
    revocations,
    ticket_client,
    ticket_files,
    ticket_views,
)
from .config import settings
from .context import Approval, RequestContext, bind

log = logging.getLogger("discord-bot.tickets-api")

# How long one person's context is reused, so a polling page does not mint a new grant and
# look up the Discord link on every request. Admission itself still runs on each request.
CONTEXT_TTL = 120.0
LIST_MAX = 100
INBOX_SCAN = 200  # open tickets the inbox reads
_contexts: dict[str, tuple[float, RequestContext]] = {}

_APPROVAL_FIELDS = ("id", "tool", "state", "origin", "title", "detail", "created", "expires")
_LIST_FIELDS = (
    "id",
    "status",
    "summary",
    "category",
    "opened",
    "requester",
    "close_proposed_at",
    "close_proposed_by",
    "goal_state",
    "goal_status",
    "last_event_seq",
)
_GOAL_FIELDS = ("description", "kind", "status", "note")


class Refused(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status, self.message = status, message


async def _deny(_item: Approval) -> bool:
    return False  # a read never asks for anything


async def _no_file(_name: str, _data: bytes) -> None:
    return None


async def context(request: Request) -> RequestContext:
    """The signed-in person as a request context, built now or within CONTEXT_TTL."""
    from . import session_api

    email, admitted_ns, _remaining = session_api._gate(request)
    email = str(email).strip().lower()
    try:
        revocations.require_current(email, admitted_ns)
    except ValueError:
        _contexts.pop(email, None)
        raise Refused(403, "Session revoked; sign in again") from None
    found = _contexts.get(email)
    if found is not None and found[0] > time.monotonic():
        return found[1]
    # The admission layer has already admitted this request (roster, link, guild roles); what
    # is missing is the Discord id the grant is minted for.
    bot = request.state.shared.get("bot")
    if bot is None:
        raise Refused(503, "The agent is not ready")
    try:
        person = await bot.link.person(email)
    except Exception as exc:  # noqa: BLE001 -- the identity service is down; fail closed
        log.warning("tickets api identity kind=%s", type(exc).__name__)
        raise Refused(503, "Identity service unavailable") from None
    discord_id = str((person or {}).get("discord_id") or "")
    if not discord_id.isdigit():
        raise Refused(401, "Discord link required")
    ctx = RequestContext(
        google_email=email,
        discord_id=discord_id,
        channel_id="web",
        thread_id="web",
        is_admin=False,
        exec_preapproved=False,
        request_approval=_deny,
        approvals_available=False,
        emit_file=_no_file,
        admitted_ns=admitted_ns,
        request_id="web-" + uuid.uuid4().hex,
        tier=principals.tier_of(email) or "reader",
    )
    for stale in [k for k, v in _contexts.items() if v[0] <= time.monotonic()]:
        _contexts.pop(stale, None)
    _contexts[email] = (time.monotonic() + CONTEXT_TTL, ctx)
    return ctx


def _json(response: httpx.Response) -> Any:
    """The control plane's answer, or the refusal a person should see."""
    if response.status_code == 200:
        return response.json()
    try:
        detail = str(response.json().get("detail") or "")
    except (ValueError, AttributeError):
        detail = ""
    if response.status_code == 404:
        raise Refused(404, detail or "No such ticket")
    if response.status_code == 403:
        raise Refused(403, detail or "Not permitted")
    if response.status_code == 422:
        raise Refused(400, detail or "Invalid request")
    if response.status_code == 409:
        raise Refused(409, detail or "The ticket changed; reload and try again")
    raise Refused(502, "The ticket store refused the request")


def _wants_markdown(request: Request) -> bool:
    if request.query_params.get("format") == "md":
        return True
    accept = request.headers.get("accept", "")
    return "text/markdown" in accept and "application/json" not in accept


def _number(request: Request, name: str, default: int, low: int, high: int) -> int:
    raw = request.query_params.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        raise Refused(400, f"{name}: a whole number") from None
    if not low <= value <= high:
        raise Refused(400, f"{name}: {low} to {high}")
    return value


async def _serve(
    request: Request,
    work: Callable[[RequestContext], Awaitable[dict[str, Any]]],
    render: Callable[[dict[str, Any]], str],
) -> Response:
    try:
        ctx = await context(request)
        with bind(ctx):
            body = await work(ctx)
    except Refused as refusal:
        return JSONResponse({"error": refusal.message}, refusal.status)
    except ticket_files.StoreRefused as refusal:
        status = {404: 404, 403: 403, 409: 409, 422: 400}.get(refusal.status, 502)
        return JSONResponse({"error": refusal.detail}, status)
    except (httpx.HTTPError, ValueError) as exc:
        log.warning("tickets api upstream kind=%s", type(exc).__name__)
        return JSONResponse({"error": "The ticket store is unavailable"}, 503)
    if _wants_markdown(request):
        return PlainTextResponse(render(body), media_type="text/markdown; charset=utf-8")
    return JSONResponse(body)


class _Schedule:
    """The bot's unattended-run registry, read at most once for a reply and only when a
    goal's status depends on it."""

    def __init__(self) -> None:
        self._rows: dict[str, dict[str, Any]] | None = None

    def entry(self, ticket: str) -> dict[str, Any] | None:
        if self._rows is None:
            from . import goal_worker

            self._rows = {e["ticket"]: e for e in goal_worker.registered()}
        return self._rows.get(ticket)


def _goal_status(item: dict[str, Any], schedule: _Schedule) -> dict[str, Any]:
    """`goal_status` and `goal_note` for a ticket. The control plane derives the status from
    the goal (see `Goal::status`); its `working` between runs means only that the owner
    allowed unattended runs. Whether one will start is the bot's to say: a goal it no
    longer has scheduled, or one at its run cap, is `stopped`, with the reason as the note."""
    status = item.get("goal_status")
    note = ""
    if status == "working" and item.get("goal_state") != "running":
        entry = schedule.entry(str(item.get("id")))
        cap = settings.goal_unattended_max_runs
        if entry is None:
            status, note = "stopped", "The bot has no unattended run scheduled for it."
        elif entry["runs"] >= cap:
            status, note = "stopped", f"It reached its cap of {cap} unattended runs."
    return {"goal_status": status, "goal_note": note}


def _row(item: dict[str, Any], schedule: _Schedule | None = None) -> dict[str, Any]:
    """A ticket as one line of a list: its header and counts, not its text."""
    record = item.get("record") or {}
    return {
        **{k: item.get(k) for k in _LIST_FIELDS},
        **_goal_status(item, schedule or _Schedule()),
        "blockers": len(item.get("blockers") or []),
        "counts": {
            "questions": len(record.get("questions") or []),
            "feedback": len(record.get("feedback") or []),
            "comments": len(record.get("unread_comments") or []),
            "files": len(record.get("files") or []),
            "turns": int(record.get("turns") or 0),
        },
        "last_turn": (record.get("last_turn") or {}).get("at"),
    }


# ── routes ───────────────────────────────────────────────────────────────────


async def tickets(request: Request) -> Response:
    """GET /api/tickets?status=open|proposed|all&q=&limit=&offset= -> {tickets, total}."""

    async def work(_ctx: RequestContext) -> dict[str, Any]:
        status = request.query_params.get("status") or "open"
        if status not in ("open", "proposed", "all"):
            raise Refused(400, "status: open, proposed or all")
        limit = _number(request, "limit", 50, 1, LIST_MAX)
        offset = _number(request, "offset", 0, 0, 100_000)
        query = (request.query_params.get("q") or "").strip()
        if query:
            if len(query) > 300:
                raise Refused(400, "q: at most 300 characters")
            scope = "open" if status == "open" else "all"
            hits = _json(await ticket_client.search(query, scope, min(limit, 50))).get("hits") or []
            rows = [
                {
                    "id": h.get("ref"),
                    "status": h.get("status"),
                    "summary": h.get("summary"),
                    "snippet": h.get("snippet"),
                    "matched": h.get("kind"),
                }
                for h in hits
            ]
            return {"tickets": rows, "total": len(rows), "query": query}
        response = await ticket_client.list_items(status, limit, offset)
        items = _json(response)
        total = int(response.headers.get("x-total-count") or len(items))
        schedule = _Schedule()
        return {"tickets": [_row(i, schedule) for i in items], "total": total}

    return await _serve(request, work, ticket_views.listing)


def _activity(item: dict[str, Any]) -> dict[str, Any]:
    """Whether the agent is working on this ticket right now: a turn this process is running
    in one of the ticket's threads (Discord, the Claude Code bridge, the session API, a goal
    run). `reading` is the answers and feedback that turn's prompt showed the model; the turn
    marks them read when it finishes."""
    threads = {str(t) for t in item.get("threads") or []}
    if item.get("thread"):
        threads.add(str(item["thread"]))
    running = active_sessions.on_threads(threads)
    if not running:
        return {"running": False, "since": None, "reading": []}
    since = datetime.fromtimestamp(running[0].admitted_ns / 1e9, tz=UTC)
    reading: set[str] = set()
    for ctx in running:
        reading.update(getattr(getattr(ctx, "loop", None), "read_ids", None) or [])
    return {
        "running": True,
        "since": since.isoformat(timespec="seconds"),
        "reading": sorted(reading),
    }


async def ticket(request: Request) -> Response:
    """GET /api/tickets/{ref} -> {ticket, goal, activity}. `goal` is null unless the caller
    owns the goal or is an admin: the control plane shows milestones to them only."""

    async def work(_ctx: RequestContext) -> dict[str, Any]:
        ref = request.path_params["ref"]
        item = _json(await ticket_client.get(ref))
        goal = None
        if item.get("goal_state"):
            r = await ticket_client.request("GET", f"/work/{item['id']}/goal")
            if r.status_code == 200:
                found = r.json().get("goal") or {}
                goal = {
                    "state": found.get("state"),
                    "unattended": bool(found.get("unattended")),
                    "criteria": [
                        {k: c.get(k) for k in _GOAL_FIELDS} for c in found.get("criteria") or []
                    ],
                }
        item = {**item, **_goal_status(item, _Schedule())}
        return {"ticket": item, "goal": goal, "activity": _activity(item)}

    return await _serve(request, work, ticket_views.ticket)


async def events(request: Request) -> Response:
    """GET /api/tickets/{ref}/events?after=&before=&limit= -> {ticket, events, next}.
    `after` pages forward from a cursor, oldest first; `before` pages back, newest first."""

    async def work(_ctx: RequestContext) -> dict[str, Any]:
        ref = request.path_params["ref"]
        limit = _number(request, "limit", 50, 1, 200)
        before = request.query_params.get("before")
        after = _number(request, "after", 0, 0, 2**62)
        page = _json(
            await ticket_client.events(
                ref,
                after=None if before else after,
                before=_number(request, "before", 0, 1, 2**62) if before else None,
                limit=limit,
            )
        )
        return {"ticket": ref.upper(), "events": page.get("events") or [], "next": page.get("next")}

    return await _serve(request, work, ticket_views.events)


async def turns(request: Request) -> Response:
    """GET /api/tickets/{ref}/turns -> {ticket, turns: [{rid, at, digest, size}]}."""

    async def work(_ctx: RequestContext) -> dict[str, Any]:
        ref = request.path_params["ref"]
        found = _json(await ticket_client.request("GET", f"/work/{ref}/turns"))
        return {"ticket": ref.upper(), "turns": found.get("turns") or []}

    def render(body: dict[str, Any]) -> str:
        lines = [f"- {t.get('rid')} · {t.get('at')} · {t.get('size')} bytes" for t in body["turns"]]
        return f"# {body['ticket']}: stored turns ({len(lines)})\n\n" + "\n".join(lines) + "\n"

    return await _serve(request, work, render)


async def turn(request: Request) -> Response:
    """GET /api/tickets/{ref}/turns/{rid} -> the stored turn. 403 unless the caller asked,
    owns the ticket or is an admin."""

    async def work(_ctx: RequestContext) -> dict[str, Any]:
        ref, rid = request.path_params["ref"], request.path_params["rid"]
        stored: dict[str, Any] = _json(await ticket_client.turn(ref, rid))
        return stored

    return await _serve(request, work, ticket_views.turn)


# Goal states that wait on the ticket's owner: a drafted plan, and a goal proposed as complete.
_GOAL_WAITS = ("planning", "completion_proposed")


async def inbox(request: Request) -> Response:
    """GET /api/inbox -> what waits on the signed-in person: questions addressed to them (or,
    when a question names nobody, on tickets they own), their pending approval records, and
    on their open tickets: every goal with its status (`waiting` marks a plan to approve or
    a goal proposed as complete), close proposals and blockers."""

    async def work(ctx: RequestContext) -> dict[str, Any]:
        me = ctx.google_email
        items = _json(await ticket_client.list_items("open", INBOX_SCAN, 0))
        questions, goals, proposals, blocked = [], [], [], []
        schedule = _Schedule()
        for item in items:
            mine = str(item.get("requester") or "").strip().lower() == me
            head = {"ticket": item.get("id"), "summary": item.get("summary")}
            for q in (item.get("record") or {}).get("questions") or []:
                to = q.get("to") or []
                if me in to or (not to and mine):
                    questions.append({**head, **q})
            if mine and item.get("goal_state"):
                goals.append(
                    {
                        **{k: item.get(k) for k in ("id", "summary", "goal_state")},
                        **_goal_status(item, schedule),
                        "waiting": item.get("goal_state") in _GOAL_WAITS,
                    }
                )
            if mine and item.get("close_proposed_at"):
                proposals.append(
                    {
                        k: item.get(k)
                        for k in ("id", "summary", "close_proposed_at", "close_proposed_by")
                    }
                )
            if mine and item.get("status") == "blocked":
                blocked.append({k: item.get(k) for k in ("id", "summary", "blockers")})
        approvals: list[dict[str, Any]] = []
        bot = request.state.shared.get("bot")
        try:
            records = await bot.link.approval_list(ctx.discord_id)
        except Exception as exc:  # noqa: BLE001 -- the inbox still shows the rest
            log.warning("inbox approvals unavailable kind=%s", type(exc).__name__)
            records = []
        for record in records:
            if record.get("state") == "pending":
                approvals.append({k: record[k] for k in _APPROVAL_FIELDS if k in record})
        questions.sort(key=lambda q: str(q.get("at") or ""))
        goals.sort(key=lambda g: not g["waiting"])  # what waits on the owner comes first
        return {
            "email": me,
            "questions": questions,
            "approvals": approvals,
            "goals": goals,
            "proposals": proposals,
            "blocked": blocked,
        }

    return await _serve(request, work, ticket_views.inbox)


# ── writes (step 3): an answer, and feedback ─────────────────────────────────

_MILESTONE = re.compile(r"^m(\d{1,2})$")


async def _body(request: Request, allowed: set[str], required: set[str]) -> dict[str, Any]:
    """The JSON object a write carries: exactly the named fields."""
    try:
        payload = await request.json()
    except (ValueError, UnicodeError):
        raise Refused(400, "JSON body required") from None
    if not isinstance(payload, dict) or not set(payload) <= allowed or not required <= set(payload):
        raise Refused(400, "Invalid request fields")
    return payload


def _said(body: dict[str, Any]) -> str:
    """An answer as one line of text, for the goal's decision note."""
    value = body.get("other") if body.get("other") else body.get("value")
    text = "yes" if value is True else "no" if value is False else str(value)
    note = str(body.get("note") or "").strip()
    return f"{text} ({note})" if note else text


def _read_when(resumed: bool) -> str:
    return (
        "the goal's next run is starting and reads it."
        if resumed
        else "the agent reads it on its next turn; nothing starts one now."
    )


async def answer(request: Request) -> Response:
    """POST /api/tickets/{ref}/answers {question, value | other, note?} -> {answer, record,
    resumed}. The control plane decides who may answer (someone the question names, the
    ticket's owner, an admin; operators and admins only). When the question blocks a goal
    milestone and the caller owns the goal, the milestone reopens and the next run starts,
    exactly as an answer given in Discord does; `resumed` says whether that happened."""

    async def work(ctx: RequestContext) -> dict[str, Any]:
        from . import goal_worker

        ref = request.path_params["ref"]
        body = await _body(request, {"question", "value", "other", "note"}, {"question"})
        item = _json(await ticket_client.get(ref))
        open_questions = (item.get("record") or {}).get("questions") or []
        asked = next((q for q in open_questions if q.get("id") == body["question"]), None)
        done = _json(await ticket_client.record(item["id"], "answer", body))
        resumed = False
        found = _MILESTONE.match(str((asked or {}).get("milestone") or ""))
        if found and item.get("goal_state"):
            try:
                reopened = await goal_worker.answer_block(item["id"], _said(body), int(found[1]))
                resumed = reopened is not None
            except Exception as exc:  # noqa: BLE001 -- the answer is already recorded
                # Not the goal's owner, or the goal moved on: the answer stands and the run
                # waits for its owner. The agent still reads the answer in its next turn.
                log.info("answer did not resume ticket=%s kind=%s", item["id"], type(exc).__name__)
        log.info(
            "ticket answer ticket=%s question=%s by=%s resumed=%s",
            item["id"],
            body["question"],
            ctx.google_email,
            resumed,
        )
        return {"answer": done.get("event"), "record": done.get("record"), "resumed": resumed}

    def render(body: dict[str, Any]) -> str:
        said = body["answer"] or {}
        tail = " The goal's next run has started." if body["resumed"] else ""
        return f"Answered {said.get('question')}: {said.get('value')}.{tail}\n"

    return await _serve(request, work, render)


async def _wake(ctx: RequestContext, done: dict[str, Any], ref: str) -> bool:
    """Feedback or a comment was recorded: when its author owns an unattended goal on the
    ticket that can run, the next run starts now and reads it. Otherwise it waits for the
    next turn on the ticket."""
    from . import goal_worker

    try:
        return await goal_worker.wake(str(done.get("id") or ref.upper()), ctx.discord_id)
    except Exception as exc:  # noqa: BLE001 -- already recorded; it is read on the next turn
        log.info("ticket wake skipped ticket=%s kind=%s", ref.upper(), type(exc).__name__)
        return False


async def feedback(request: Request) -> Response:
    """POST /api/tickets/{ref}/feedback {target, category, text?} -> {feedback, record,
    resumed}. Operators and admins. The agent reads it at the start of its next turn on the
    ticket; `resumed` says whether that turn was started now (the author owns an unattended
    goal on the ticket that can run)."""

    async def work(ctx: RequestContext) -> dict[str, Any]:
        ref = request.path_params["ref"]
        body = await _body(request, {"target", "category", "text"}, {"target", "category"})
        done = _json(await ticket_client.record(ref, "feedback", body))
        resumed = await _wake(ctx, done, ref)
        log.info(
            "ticket feedback ticket=%s id=%s by=%s resumed=%s",
            ref.upper(),
            (done.get("event") or {}).get("id"),
            ctx.google_email,
            resumed,
        )
        return {"feedback": done.get("event"), "record": done.get("record"), "resumed": resumed}

    def render(body: dict[str, Any]) -> str:
        made = (body["feedback"] or {}).get("id")
        return f"Recorded {made}; {_read_when(body['resumed'])}\n"

    return await _serve(request, work, render)


async def comment(request: Request) -> Response:
    """POST /api/tickets/{ref}/comments {target?, text} -> {comment, record, resumed}.
    Operators and admins. Free text about the ticket, a milestone, a turn or one event
    (target {milestone}, {rid}, {rid, claim} or {seq}; none for the whole ticket). The agent
    reads it at the start of its next turn on the ticket, as it does feedback; `resumed` is
    as for feedback."""

    async def work(ctx: RequestContext) -> dict[str, Any]:
        ref = request.path_params["ref"]
        body = await _body(request, {"target", "text"}, {"text"})
        done = _json(await ticket_client.record(ref, "comment", body))
        resumed = await _wake(ctx, done, ref)
        log.info(
            "ticket comment ticket=%s id=%s by=%s resumed=%s",
            ref.upper(),
            (done.get("event") or {}).get("id"),
            ctx.google_email,
            resumed,
        )
        return {"comment": done.get("event"), "record": done.get("record"), "resumed": resumed}

    def render(body: dict[str, Any]) -> str:
        made = (body["comment"] or {}).get("id")
        return f"Recorded comment {made}; {_read_when(body['resumed'])}\n"

    return await _serve(request, work, render)


async def goal_approve(request: Request) -> Response:
    """POST /api/tickets/{ref}/goal/approve {} -> {goal, unattended, thread}. The ticket's
    owner approves its drafted plan, as the Approve button under the plan in Discord does:
    the goal becomes ready. With a Discord thread attached to the ticket the bot then runs
    the milestones unattended, as the owner (`thread` is the Discord thread the ticket was
    opened in; a thread someone attached later is never used, since anyone can attach
    one). A ticket not opened in a Discord thread (one opened from the Claude Code bridge
    or the session API) has nowhere to admit an unattended run: its plan is approved without them, and a milestone is worked when a
    turn is asked on the ticket. The control plane decides who may adopt the goal."""

    async def work(ctx: RequestContext) -> dict[str, Any]:
        from . import goal_worker

        await _body(request, set(), set())
        item = _json(await ticket_client.get(request.path_params["ref"]))
        if str(item.get("requester") or "").strip().lower() != ctx.google_email:
            raise Refused(403, "Only the ticket's owner approves its plan.")
        current = _json(await ticket_client.request("GET", f"/work/{item['id']}/goal")).get("goal")
        if current is None or current.get("state") != "planning":
            raise Refused(409, "This ticket has no drafted plan waiting for approval.")
        # Only the thread the owner opened the ticket in admits unattended runs. Anyone can
        # attach another thread to the ticket, so an attached thread is not the owner's choice.
        opened_in = str(item.get("thread") or "")
        home = opened_in if opened_in.isdigit() else ""
        goal = _json(
            await ticket_client.request(
                "POST",
                f"/work/{item['id']}/goal",
                json={"action": "adopt", "revision": current["revision"], "unattended": bool(home)},
            )
        )
        if home:
            goal_worker.register(item["id"], ctx.discord_id, home)
        log.info(
            "goal_adopt item=%s by=%s unattended=%s home=%s origin=page",
            item["id"],
            ctx.google_email,
            bool(home),
            home,
        )
        return {
            "goal": {"state": goal.get("state"), "unattended": bool(goal.get("unattended"))},
            "unattended": bool(home),
            "thread": home or None,
        }

    def render(body: dict[str, Any]) -> str:
        how = (
            "The bot starts on milestone 1 shortly and reports in your Discord DMs."
            if body["unattended"]
            else "The ticket was not opened in a Discord thread, so no unattended runs: a milestone is "
            "worked when a turn is asked on the ticket."
        )
        return f"Approved the plan. {how}\n"

    return await _serve(request, work, render)


def _reason(body: dict[str, Any], low: int) -> str:
    reason = body.get("reason", "")
    if not isinstance(reason, str) or not low <= len(reason.strip()) <= 500:
        raise Refused(400, f"reason: {low}-500 characters")
    return reason.strip()


async def close(request: Request) -> Response:
    """POST /api/tickets/{ref}/close {reason?} -> {ticket}. The ticket's owner or an admin,
    as `/ticket close` in Discord: the store enforces who, and the page asks first. A close
    proposal the agent left is accepted by closing."""

    async def work(ctx: RequestContext) -> dict[str, Any]:
        ref = request.path_params["ref"]
        body = await _body(request, {"reason"}, set())
        reason = _reason(body, 0) if "reason" in body else ""
        item = _json(await ticket_client.close(ref, [], reason))
        log.info("ticket_close id=%s by=%s surface=api", item.get("id"), ctx.google_email)
        return {"ticket": _row(item)}

    def render(body: dict[str, Any]) -> str:
        return f"Closed {body['ticket'].get('id')}.\n"

    return await _serve(request, work, render)


async def reopen(request: Request) -> Response:
    """POST /api/tickets/{ref}/reopen {reason} -> {ticket}. The ticket's owner or an admin,
    for a closed or blocked ticket, with a reason (3-500 characters), as `/ticket reopen`."""

    async def work(ctx: RequestContext) -> dict[str, Any]:
        ref = request.path_params["ref"]
        body = await _body(request, {"reason"}, {"reason"})
        item = _json(await ticket_client.reopen(ref, _reason(body, 3)))
        log.info("ticket_reopen id=%s by=%s surface=api", item.get("id"), ctx.google_email)
        return {"ticket": _row(item)}

    def render(body: dict[str, Any]) -> str:
        return f"Reopened {body['ticket'].get('id')}.\n"

    return await _serve(request, work, render)


# ── files (step 4): upload to the vault, register on the ticket, triage ──────

DECLARED = (
    "",
    "executable",
    "firmware",
    "disk_image",
    "memory_dump",
    "archive",
    "capture",
    "other",
)


def _vault(exc: file_vault.Refused) -> Refused:
    """The vault's refusal as this API's: its status and its words."""
    status = exc.status if exc.status in (400, 403, 404, 409, 413, 429, 507) else 502
    return Refused(status, str(exc))


def _require_uploads(ctx: RequestContext) -> None:
    if not file_vault.configured():
        raise Refused(503, "File uploads are not configured")
    if ctx.tier not in ("operator", "admin"):
        raise Refused(403, "Uploading needs operator access")


async def upload_create(request: Request) -> Response:
    """POST /api/tickets/{ref}/uploads {name, size, declared?} -> {upload, url, chunk, size}.
    Opens a resumable upload for the caller on this ticket. The browser then sends the file
    to `url` in chunks of at most `chunk` bytes (PATCH with Upload-Offset), and finishes
    with POST /api/tickets/{ref}/files."""

    async def work(ctx: RequestContext) -> dict[str, Any]:
        _require_uploads(ctx)
        body = await _body(request, {"name", "size", "declared"}, {"name", "size"})
        if type(body["size"]) is not int or not isinstance(body["name"], str):
            raise Refused(400, "name is text and size is the file's size in bytes")
        declared = str(body.get("declared") or "")
        if declared not in DECLARED:
            raise Refused(400, "declared: one of " + ", ".join(d for d in DECLARED if d))
        item = _json(await ticket_client.get(request.path_params["ref"]))
        if item.get("status") == "done":
            raise Refused(409, f"{item['id']} is closed; reopen it before adding a file")
        try:
            made = await file_vault.create(
                ctx.google_email, item["id"], body["name"], body["size"], declared
            )
        except file_vault.Refused as exc:
            raise _vault(exc) from None
        log.info(
            "upload opened ticket=%s id=%s bytes=%d by=%s",
            item["id"],
            made["id"],
            made["size"],
            ctx.google_email,
        )
        return {
            "upload": made["id"],
            "url": f"/uploads/{made['id']}",
            "chunk": made["chunk"],
            "size": made["size"],
            "name": made["name"],
        }

    return await _serve(request, work, lambda b: f"Upload {b['upload']} opened.\n")


async def file_register(request: Request) -> Response:
    """POST /api/tickets/{ref}/files {upload} -> {file, triage}. The finished upload goes on
    the ticket as a `file` event (kept one year), and triage starts in the sandbox."""

    async def work(ctx: RequestContext) -> dict[str, Any]:
        _require_uploads(ctx)
        body = await _body(request, {"upload"}, {"upload"})
        item = _json(await ticket_client.get(request.path_params["ref"]))
        try:
            up = await file_vault.upload(str(body["upload"]))
            if up["owner"] != ctx.google_email or up["ticket"] != item["id"]:
                raise Refused(403, "That upload is not yours on this ticket")
            if up["state"] == "uploading":
                raise Refused(
                    409, f"The upload is incomplete: {up['offset']} of {up['size']} bytes"
                )
            held = await file_vault.register(up["id"])
        except file_vault.Refused as exc:
            raise _vault(exc) from None
        event = {
            "sha256": held["sha256"],
            "name": held["name"] or up["name"],
            "size": held["size"],
            "state": "registered",
            "expires": held["expires"],
        }
        if up.get("declared"):
            event["declared"] = up["declared"]
        done = _json(await ticket_client.record(item["id"], "file", event))
        triage = await ticket_files.start_triage(ctx, item["id"], held["sha256"])
        log.info(
            "file registered ticket=%s sha256=%s bytes=%d by=%s",
            item["id"],
            held["sha256"][:12],
            held["size"],
            ctx.google_email,
        )
        return {"file": done.get("event"), "record": done.get("record"), "triage": triage}

    return await _serve(request, work, lambda b: f"Registered {(b['file'] or {}).get('sha256')}.\n")


async def file_read(request: Request) -> Response:
    """GET /api/tickets/{ref}/files/{sha256} -> {file, triage: {state, result?}, analysis:
    {state}}. The file must be on this ticket. Read-only: a GET can be made cross-site by a
    link with the Access cookie, so starting triage and recording finished work are the
    POST's (`file_triage`)."""
    return await _file(request, write=False)


async def file_triage(request: Request) -> Response:
    """POST /api/tickets/{ref}/files/{sha256}/triage {} -> as the GET. Operators and admins:
    starts triage when it has not run, and records on the ticket triage or code analysis
    that finished while nobody was watching."""
    return await _file(request, write=True)


async def _file(request: Request, *, write: bool) -> Response:
    async def work(ctx: RequestContext) -> dict[str, Any]:
        if write:
            await _body(request, set(), set())
        ref, sha256 = request.path_params["ref"], request.path_params["sha256"]
        item = _json(await ticket_client.get(ref))
        entry = ticket_files.entry_of(item, sha256)
        if entry is None:
            raise Refused(404, "No such file on this ticket")
        if not binary_analysis.configured():
            return {
                "file": entry,
                "triage": {"state": "unavailable"},
                "analysis": {"state": "unavailable"},
            }
        if write and ctx.tier not in ("operator", "admin"):
            raise Refused(403, "Starting triage needs operator access")
        can_write = write
        try:
            found = await binary_analysis.triage(sha256, start=can_write)
            if can_write and found.get("state") in ("done", "failed"):
                recorded = await ticket_files.settle(item["id"], sha256, "triage", found["state"])
                if recorded:
                    entry = {**entry, "state": recorded}
        except binary_analysis.Refused as exc:
            # 404: the bytes are gone (expired, or a member that was evicted).
            found = {"state": "unavailable", "why": str(exc)}
        try:
            deep = await binary_analysis.analysis(sha256)
            if can_write and ticket_files.analysis_of(entry) == "analyzing":
                recorded = await ticket_files.settle(
                    item["id"], sha256, "analysis", str(deep.get("state"))
                )
                if recorded:
                    entry = {**entry, "analysis": recorded}
        except binary_analysis.Refused as exc:
            deep = {"state": "unavailable", "why": str(exc)}
        return {"file": entry, "triage": found, "analysis": deep}

    def render(body: dict[str, Any]) -> str:
        f = body["file"]
        head = f"# {f.get('name')} ({f.get('sha256')})\n\n{ticket_views.file_line(f)}\n\n"
        head += f"Code analysis: {body['analysis'].get('state')}.\n\n"
        state = body["triage"].get("state")
        if state != "done":
            return head + f"Triage: {state}.\n"
        view = binary_analysis.triage_view(body["triage"].get("result") or {})
        return head + "Triage:\n\n" + binary_analysis.render({"result": view}) + "\n"

    return await _serve(request, work, render)


def _sandbox(exc: binary_analysis.Refused) -> Refused:
    """The sandbox's refusal as this API's: its status and its words."""
    status = exc.status if exc.status in (400, 404, 409, 413, 422, 429, 504) else 502
    return Refused(400 if status == 422 else status, str(exc))


async def file_extract(request: Request) -> Response:
    """POST /api/tickets/{ref}/files/{sha256}/members {member} -> {file, record, triage}.
    Takes one member out of a container on this ticket; it becomes a file on the ticket,
    linked to its parent, and is triaged. Operators and admins."""

    async def work(ctx: RequestContext) -> dict[str, Any]:
        _require_uploads(ctx)
        body = await _body(request, {"member"}, {"member"})
        if not isinstance(body["member"], str) or not 0 < len(body["member"]) <= 1000:
            raise Refused(400, "member: the path of one member, as the listing shows it")
        item = _json(await ticket_client.get(request.path_params["ref"]))
        parent = request.path_params["sha256"]
        if ticket_files.entry_of(item, parent) is None:
            raise Refused(404, "No such file on this ticket")
        try:
            made = await binary_analysis.extract(parent, body["member"])
        except binary_analysis.Refused as exc:
            raise _sandbox(exc) from None
        done = await ticket_files.add_member(ctx, item, made)
        return {
            "file": done.get("event"),
            "record": done.get("record"),
            "triage": done.get("triage"),
        }

    return await _serve(request, work, lambda b: f"Extracted {(b['file'] or {}).get('sha256')}.\n")


async def file_analyze(request: Request) -> Response:
    """POST /api/tickets/{ref}/files/{sha256}/analysis -> {analysis: {state}}. Starts code
    analysis (Ghidra) of a file on this ticket, as a background job in the sandbox. One file
    is analysed at a time and files over 1 GiB are refused. Operators and admins."""

    async def work(ctx: RequestContext) -> dict[str, Any]:
        _require_uploads(ctx)
        item = _json(await ticket_client.get(request.path_params["ref"]))
        sha256 = request.path_params["sha256"]
        if ticket_files.entry_of(item, sha256) is None:
            raise Refused(404, "No such file on this ticket")
        try:
            return {"analysis": await ticket_files.start_analysis(ctx, item, sha256)}
        except binary_analysis.Refused as exc:
            raise _sandbox(exc) from None

    return await _serve(request, work, lambda b: f"Code analysis: {b['analysis'].get('state')}.\n")


async def uploads_usage(request: Request) -> Response:
    """GET /api/uploads/usage -> what the caller's files take against the limits."""

    async def work(ctx: RequestContext) -> dict[str, Any]:
        if not file_vault.configured():
            raise Refused(503, "File uploads are not configured")
        try:
            return await file_vault.usage(ctx.google_email)
        except file_vault.Refused as exc:
            raise _vault(exc) from None

    return await _serve(
        request, work, lambda b: f"{b['owner_bytes']} of {b['owner_limit']} bytes.\n"
    )


def routes() -> list[Route]:
    return [
        Route("/api/tickets", tickets, methods=["GET"]),
        Route("/api/tickets/{ref}", ticket, methods=["GET"]),
        Route("/api/tickets/{ref}/events", events, methods=["GET"]),
        Route("/api/tickets/{ref}/turns", turns, methods=["GET"]),
        Route("/api/tickets/{ref}/turns/{rid}", turn, methods=["GET"]),
        Route("/api/inbox", inbox, methods=["GET"]),
        Route("/api/tickets/{ref}/answers", answer, methods=["POST"]),
        Route("/api/tickets/{ref}/feedback", feedback, methods=["POST"]),
        Route("/api/tickets/{ref}/comments", comment, methods=["POST"]),
        Route("/api/tickets/{ref}/goal/approve", goal_approve, methods=["POST"]),
        Route("/api/tickets/{ref}/close", close, methods=["POST"]),
        Route("/api/tickets/{ref}/reopen", reopen, methods=["POST"]),
        Route("/api/tickets/{ref}/uploads", upload_create, methods=["POST"]),
        Route("/api/tickets/{ref}/files", file_register, methods=["POST"]),
        Route("/api/tickets/{ref}/files/{sha256}", file_read, methods=["GET"]),
        Route("/api/tickets/{ref}/files/{sha256}/triage", file_triage, methods=["POST"]),
        Route("/api/tickets/{ref}/files/{sha256}/members", file_extract, methods=["POST"]),
        Route("/api/tickets/{ref}/files/{sha256}/analysis", file_analyze, methods=["POST"]),
        Route("/api/uploads/usage", uploads_usage, methods=["GET"]),
    ]


def _get(summary: str, *params: str) -> dict[str, Any]:
    spec: dict[str, Any] = {
        "summary": summary,
        "responses": {
            "200": {
                "description": "OK (JSON, or markdown with Accept: text/markdown or ?format=md)",
                "content": {
                    "application/json": {"schema": {"type": "object"}},
                    "text/markdown": {"schema": {"type": "string"}},
                },
            }
        },
    }
    if params:
        spec["parameters"] = [
            {"name": p, "in": "query", "required": False, "schema": {"type": "string"}}
            for p in params
        ]
    return {"get": spec}


def _post(summary: str, properties: dict[str, Any], required: list[str]) -> dict[str, Any]:
    schema = {
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": False,
    }
    ok = {"description": "OK", "content": {"application/json": {"schema": {"type": "object"}}}}
    return {
        "post": {
            "summary": summary,
            "requestBody": {"required": True, "content": {"application/json": {"schema": schema}}},
            "responses": {"200": ok},
        }
    }


PATHS: dict[str, Any] = {
    "/api/tickets": _get(
        "Tickets, newest first, or a search", "status", "q", "limit", "offset", "format"
    ),
    "/api/tickets/{ref}": _get(
        "One ticket with its record and, for its owner, its milestones", "format"
    ),
    "/api/tickets/{ref}/events": _get(
        "A ticket's event log, paged", "after", "before", "limit", "format"
    ),
    "/api/tickets/{ref}/turns": _get("A ticket's stored turns, without bodies", "format"),
    "/api/tickets/{ref}/turns/{rid}": _get(
        "One stored turn: for whoever asked, the owner or an admin", "format"
    ),
    "/api/inbox": _get(
        "Questions, approvals, goal plans, close proposals and blockers waiting on the caller",
        "format",
    ),
    "/api/tickets/{ref}/answers": _post(
        "Answer an open question; reopens the goal milestone it blocks for the goal's owner",
        {
            "question": {"type": "string"},
            "value": {},
            "other": {"type": "string"},
            "note": {"type": "string"},
        },
        ["question"],
    ),
    "/api/tickets/{ref}/feedback": _post(
        "Feedback on a turn, claim, milestone or event; the agent reads it on its next turn",
        {"target": {"type": "object"}, "category": {"type": "string"}, "text": {"type": "string"}},
        ["target", "category"],
    ),
    "/api/tickets/{ref}/comments": _post(
        "Comment on the ticket, a milestone, a turn or one event; the agent reads it on its next turn",
        {"target": {"type": "object"}, "text": {"type": "string"}},
        ["text"],
    ),
    "/api/tickets/{ref}/goal/approve": _post(
        "Approve the ticket's drafted goal plan (its owner); unattended runs start when the "
        "ticket has a Discord thread",
        {},
        [],
    ),
    "/api/tickets/{ref}/close": _post(
        "Close the ticket (its owner or an admin)", {"reason": {"type": "string"}}, []
    ),
    "/api/tickets/{ref}/reopen": _post(
        "Reopen a closed or blocked ticket (its owner or an admin), with a reason",
        {"reason": {"type": "string"}},
        ["reason"],
    ),
    "/api/tickets/{ref}/uploads": _post(
        "Open a resumable upload of up to 15 GB for this ticket; chunks then go to its url",
        {"name": {"type": "string"}, "size": {"type": "integer"}, "declared": {"type": "string"}},
        ["name", "size"],
    ),
    "/api/tickets/{ref}/files": _post(
        "Put a finished upload on the ticket and start its triage",
        {"upload": {"type": "string"}},
        ["upload"],
    ),
    "/api/tickets/{ref}/files/{sha256}": _get(
        "A ticket's file, its triage and analysis (read-only)", "format"
    ),
    "/api/tickets/{ref}/files/{sha256}/triage": _post(
        "Start a file's triage if it has not run, and record finished work on the ticket",
        {},
        [],
    ),
    "/api/tickets/{ref}/files/{sha256}/members": _post(
        "Extract one member of a container on the ticket as its own file",
        {"member": {"type": "string"}},
        ["member"],
    ),
    "/api/tickets/{ref}/files/{sha256}/analysis": _post(
        "Start code analysis of a file on the ticket (a background job)", {}, []
    ),
    "/api/uploads/usage": _get("The caller's stored bytes against the limits"),
}
