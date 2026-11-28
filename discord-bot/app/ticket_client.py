"""Work items (tickets) through one client, whichever store holds them.

Two backends behind the same calls, chosen by `settings.ticket_backend`:

- ``docling``: the markdown vault behind docling's `/work` routes, reached with the
  docling client and its request hook (task grant for the `docling-ingest` audience).
- ``control-plane``: the event-sourced store at `{graph_provisioner_url}/v1/tickets`,
  reached like the resource catalog: a workload token for `control-plane` plus a task
  grant with one of `ticket.read` / `ticket.write` / `ticket.close` on `ticket:public`, minted
  under the capability `ticket.use`.

Every call returns the `httpx.Response` unchanged in shape (status, JSON body, headers
such as `X-Total-Count`), so callers branch on the same status codes for both stores:
404 unknown item, 403 not the owner or an admin, 409 a state conflict (a duplicate open
names the `existing` item), 422 one readable string. Transport failures raise
`httpx.HTTPError`, as before.

Writes to the control plane carry an `Idempotency-Key` derived from the turn's request
id and the exact request, so a retry inside one turn never appends a second event,
while the same text in a later turn is a new entry.
"""

from __future__ import annotations

from enum import StrEnum
import hashlib
import json
import time
import uuid
from typing import Any

import httpx
from beepboop_security import project_tls

from . import tool_catalog
from .config import settings
from .context import current
from .identity import LinkClient
from .task_grants import renewal_task
from .workload_identity import service_token

CAPABILITY = "ticket.use"
GRANT_RESOURCE = "ticket:public"
# Stable namespace for idempotency keys (uuid5); changing it would break retries in flight.
_KEY_NAMESPACE = uuid.UUID("6f6b2b3e-3c1e-5b6a-9f0e-6c0a3d2a9e41")
_TIMEOUT = httpx.Timeout(20.0, connect=5.0)
# Tests substitute an httpx.MockTransport; production uses the default network transport.
_transport: httpx.AsyncBaseTransport | None = None


def backend() -> str:
    return settings.ticket_backend


def operation(method: str, path: str) -> str:
    """The grant operation a control-plane work call needs."""
    if method == "GET":
        return "ticket.read"
    if path.endswith(("/close", "/reopen")):
        return "ticket.close"
    return "ticket.write"


def control_path(path: str) -> str:
    """docling-style `/work...` → control-plane `/v1/tickets...`."""
    if not path.startswith("/work"):
        raise ValueError(f"Not a ticket path: {path}")
    return "/v1/tickets" + path[len("/work") :]


def idempotency_key(method: str, path: str, body: Any) -> str:
    """Same turn + same request → same key; anything else → a new one."""
    try:
        ctx = current()
        scope = f"{ctx.request_id}|{ctx.thread_id}"
    except RuntimeError:
        scope = ""
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    digest = hashlib.sha256(canonical.encode()).hexdigest()
    return str(uuid.uuid5(_KEY_NAMESPACE, f"{scope}|{method}|{path}|{digest}"))


async def _grant(op: str) -> str:
    """A cached task grant for exactly one work operation, for the admitted user."""
    ctx = current()
    cache_key = ("control-plane", GRANT_RESOURCE, op, *tool_catalog.scope_key())
    async with ctx.task_grant_lock:
        bundle = ctx.task_grants.get(cache_key)
        if bundle is None or bundle["expires_at"] <= time.time() + 15:
            identity = LinkClient()
            try:
                bundle = await identity.task_bundle(
                    ctx.discord_id,
                    capabilities=[CAPABILITY],
                    operations=[op],
                    task_id=renewal_task(bundle),
                    **tool_catalog.bundle_scope(),
                )
            finally:
                await identity.aclose()
            ctx.task_grants[cache_key] = bundle
    grant: str = bundle["grants"]["control-plane"]
    return grant


async def _control_plane(
    method: str, path: str, *, json_body: Any = None, params: dict[str, Any] | None = None
) -> httpx.Response:
    if not settings.graph_provisioner_url:
        raise httpx.ConnectError("The control plane URL is not configured.")
    op = operation(method, path)
    try:
        grant = await _grant(op)
        secret = await service_token("control-plane", settings.graph_actor_token())
    except ValueError as exc:
        raise httpx.ConnectError(f"Work-item credentials unavailable: {exc}") from None
    target = control_path(path)
    headers = {"Authorization": "Bearer " + grant, "X-Service-Token": secret}
    if method in {"POST", "PUT", "PATCH"}:
        headers["Idempotency-Key"] = idempotency_key(method, target, json_body)
    async with httpx.AsyncClient(
        base_url=settings.graph_provisioner_url.rstrip("/"),
        timeout=_TIMEOUT,
        trust_env=False,
        follow_redirects=False,
        transport=_transport,
        verify=project_tls.verify(settings.graph_provisioner_url),
    ) as client:
        # control_path above accepts only /work... and returns /v1/tickets...; the base_url is the
        # control plane from settings.
        # nosemgrep: project.python.httpx-url-not-fixed
        response = await client.request(
            method, target, json=json_body, params=params, headers=headers
        )
        await response.aread()
        return response


async def _docling(
    method: str, path: str, *, json_body: Any = None, params: dict[str, Any] | None = None
) -> httpx.Response:
    from . import tools

    # The docling backend of the same wrapper: callers pass /work... paths on the docling client.
    # nosemgrep: project.python.httpx-url-not-fixed
    return await tools._docling.request(method, path, json=json_body, params=params)


async def request(
    method: str, path: str, *, json: Any = None, params: dict[str, Any] | None = None
) -> httpx.Response:
    """One work-item call against the configured store. `path` is docling-style `/work...`."""
    method = method.upper()
    if backend() == "control-plane":
        return await _control_plane(method, path, json_body=json, params=params)
    return await _docling(method, path, json_body=json, params=params)


# ── named operations ──────────────────────────────────────────────────────────


async def find_for_thread(thread: str) -> httpx.Response:
    return await request("GET", "/work", params={"thread": thread})


async def open(payload: dict[str, Any]) -> httpx.Response:  # noqa: A001 -- the verb
    return await request("POST", "/work", json=payload)


async def get(ref: str) -> httpx.Response:
    return await request("GET", f"/work/{ref}")


async def list_items(status: str = "open", limit: int = 20, offset: int = 0) -> httpx.Response:
    return await request(
        "GET", "/work", params={"status": status, "limit": limit, "offset": offset}
    )


async def note(ref: str, text: str) -> httpx.Response:
    return await request("POST", f"/work/{ref}/notes", json={"text": text})


async def checkpoint(ref: str, payload: dict[str, Any]) -> httpx.Response:
    return await request("PUT", f"/work/{ref}/checkpoint", json=payload)


async def propose_close(ref: str, outcome: str, evidence: list[str]) -> httpx.Response:
    return await request(
        "POST", f"/work/{ref}/close-proposal", json={"outcome": outcome, "evidence": evidence}
    )


async def close(ref: str, commits: list[str] | None = None, reason: str = "") -> httpx.Response:
    body: dict[str, Any] = {"commits": list(commits or [])}
    if reason:
        body["reason"] = reason
    return await request("POST", f"/work/{ref}/close", json=body)


async def reopen(ref: str, reason: str) -> httpx.Response:
    return await request("POST", f"/work/{ref}/reopen", json={"reason": reason})


async def events(
    ref: str, after: int | None = None, limit: int = 100, before: int | None = None
) -> httpx.Response:
    """The item's audit trail. Only the control-plane store keeps one.

    `before` pages backwards (newest first); `after` pages forwards.
    """
    _require_control_plane("The ticket event log")
    params: dict[str, Any] = {"limit": limit}
    if after is not None:
        params["after"] = after
    if before is not None:
        params["before"] = before
    return await request("GET", f"/work/{ref}/events", params=params)


# ── phase 3: control-plane store only ────────────────────────────────────────


class LogKind(StrEnum):
    """The typed entries a ticket's log accepts (the control plane's /log kinds)."""

    NOTE = "note"
    DECISION = "decision"
    FINDING = "finding"
    BLOCKER = "blocker"


LOG_KINDS = tuple(LogKind)


def _require_control_plane(what: str) -> None:
    if backend() != "control-plane":
        raise ValueError(f"{what} needs the control-plane ticket store.")


async def log(ref: str, kind: str, text: str, evidence: list[str] | None = None) -> httpx.Response:
    """A typed log entry. A `blocker` sets the ticket's status to blocked."""
    if kind not in LOG_KINDS:
        raise ValueError(f"kind must be one of {', '.join(LOG_KINDS)}")
    _require_control_plane("Typed ticket log entries")
    return await request(
        "POST",
        f"/work/{ref}/log",
        json={"kind": kind, "text": text, "evidence": list(evidence or [])},
    )


async def patch(ref: str, body: dict[str, Any]) -> httpx.Response:
    """A status change and/or amendments (`amend`), with a required `reason`."""
    _require_control_plane("Updating a ticket")
    return await request("PATCH", f"/work/{ref}", json=body)


async def attach(ref: str, thread: str) -> httpx.Response:
    """Make `thread` (a Discord thread or a bridge session) resolve to this ticket."""
    _require_control_plane("Attaching a thread to a ticket")
    return await request("POST", f"/work/{ref}/attach", json={"thread": thread})


async def search(query: str, status: str = "all", limit: int = 10) -> httpx.Response:
    """Full-text search over ticket summaries, log text and handoffs."""
    _require_control_plane("Ticket search")
    return await request(
        "GET", "/work/search", params={"q": query, "status": status, "limit": limit}
    )


# ── the ticket record (docs/ticket-workspace.md): control-plane store only ───

RECORD_KINDS = (
    "turn",
    "question",
    "answer",
    "file",
    "approval",
    "feedback",
    "feedback_consumed",
    "comment",
)


async def record(ref: str, kind: str, body: dict[str, Any]) -> httpx.Response:
    """One record event on the ticket: a turn, question, answer, file, approval, feedback,
    feedback_consumed or comment. `body` holds that kind's fields."""
    if kind not in RECORD_KINDS:
        raise ValueError(f"kind must be one of {', '.join(RECORD_KINDS)}")
    _require_control_plane("The ticket record")
    return await request("POST", f"/work/{ref}/record", json={"kind": kind, **body})


async def store_turn(ref: str, rid: str, body: dict[str, Any]) -> httpx.Response:
    """Keep what one turn was given and did. The reply's digest goes on the turn event."""
    _require_control_plane("The turn store")
    return await request("PUT", f"/work/{ref}/turns/{rid}", json=body)


async def turn(ref: str, rid: str) -> httpx.Response:
    """A stored turn, for whoever asked, the ticket's owner or an admin."""
    _require_control_plane("The turn store")
    return await request("GET", f"/work/{ref}/turns/{rid}")
