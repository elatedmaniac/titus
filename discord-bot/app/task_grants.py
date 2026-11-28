"""Task credentials stay in trusted request context, outside model arguments."""

import json
import time
from typing import TYPE_CHECKING, Any

from beepboop_security.task_http import operation

from . import tool_catalog
from .config import settings
from .identity import LinkClient
from .workload_identity import service_token

if TYPE_CHECKING:
    import httpx

    from .context import RequestContext

# A grant is renewed under its task until this close to the task's deadline; after that a
# new task is started, because the control plane refuses to extend a finished task.
TASK_MARGIN = 20.0


def renewal_task(bundle: dict[str, Any] | None) -> str | None:
    """The task_id to renew a cached grant under, or None to start a new task.

    A task lives 900 s (control-plane identity_tasks ACTING_DEADLINE); grants inside it last
    300 s. Renewing under a task past its deadline is refused, and before this every corpus
    and ticket call in the sixteenth minute of a turn failed with 403. A new task carries the
    same manifest and the same checks; only the deadline is new."""
    if not bundle:
        return None
    deadline = bundle.get("task_deadline")
    if isinstance(deadline, (int, float)) and deadline <= time.time() + TASK_MARGIN:
        return None
    task_id: str | None = bundle.get("task_id")
    return task_id


async def attach(request: "httpx.Request", audience: str, ctx: "RequestContext") -> None:
    if audience == "ds-kernel" and request.method == "GET" and request.url.path == "/healthz":
        return
    action = operation(audience, request.method, request.url.path)
    workspace = "private" if request.headers.get("x-rag-scope") == "private" else "public"
    session = None
    graph_id = None
    if audience == "ds-kernel":
        if request.url.path == "/exec":
            session = json.loads(request.content)["session"]
        elif request.url.path != "/sessions":
            session = request.url.path.split("/")[2]
        if session is not None and session != ctx.thread_id:
            raise ValueError("Request session differs from admitted context")
        capability = "session." + action if action in {"execute", "store"} else action
        name = "session"
        actor_secret = settings.ds_task_actor_token
    elif audience == "rag-provisioner":
        capability = "graph.manage"
        name = "graph-provisioner"
        actor_secret = settings.graph_actor_token()
    elif audience == "managed-graph":
        graph_id = request.url.path.split("/")[2]
        capability = "graph.use"
        name = "managed-graph"
        actor_secret = settings.graph_actor_token()
    elif audience == "neo4j-graph":
        capability = action  # graph.read or graph.write; the route decides which
        name = "graph"
        actor_secret = settings.graph_actor_token()
    else:
        capability = (
            "research.read"
            if action == "read"
            else "research.admin"
            if action == "admin"
            else "research.quarantine"
            if action.startswith("quarantine.")
            else "research.write"
        )
        name = "docling"
        actor_secret = settings.docling_task_actor_token
    # Feed polling already resolves the configured curator binding before
    # constructing its context; it receives bounded grants for that identity.
    discord_id = settings.feed_owner_id if ctx.discord_id == "feed-poller" else ctx.discord_id
    key = (audience, workspace, session, action, graph_id, *tool_catalog.scope_key())
    async with ctx.task_grant_lock:
        bundle = ctx.task_grants.get(key)
        if bundle is None or bundle["expires_at"] <= time.time() + 15:
            client = LinkClient()
            try:
                bundle = await client.task_bundle(
                    discord_id,
                    capabilities=[capability],
                    operations=[action],
                    workspace=workspace,
                    session=session,
                    task_id=renewal_task(bundle),
                    **({"graph_id": graph_id} if graph_id else {}),
                    **tool_catalog.bundle_scope(),
                )
            finally:
                await client.aclose()
            ctx.task_grants[key] = bundle
        request.headers["Authorization"] = "Bearer " + bundle["grants"][name]
        # neo4j-graph has no workload audience; its gate only knows the static secret.
        if audience == "neo4j-graph":
            if len(actor_secret) < 32:
                raise ValueError("Destination service credential unavailable")
            request.headers["X-Service-Token"] = actor_secret
        else:
            request.headers["X-Service-Token"] = await service_token(audience, actor_secret)
