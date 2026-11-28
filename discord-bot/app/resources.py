"""Scoped catalog requests; acting identity is taken only from the admitted context."""

import asyncio
import time
import uuid

import httpx
from beepboop_security import project_tls

from . import tool_catalog
from .config import settings
from .context import current
from .identity import LinkClient
from .task_grants import renewal_task
from .workload_identity import service_token


async def request(method, path, operation, *, resource_id=None, body=None, key=None, revision=None):
    ctx = current()
    resource_id = str(uuid.UUID(resource_id)) if resource_id else None
    cache_key = ("control-plane", resource_id, operation, *tool_catalog.scope_key())
    async with ctx.task_grant_lock:
        bundle = ctx.task_grants.get(cache_key)
        if bundle is None or bundle["expires_at"] <= time.time() + 15:
            identity = LinkClient()
            try:
                bundle = await identity.task_bundle(
                    ctx.discord_id,
                    capabilities=["resource.catalog"],
                    operations=[operation],
                    resource_id=resource_id,
                    task_id=renewal_task(bundle),
                    **tool_catalog.bundle_scope(),
                )
            finally:
                await identity.aclose()
            ctx.task_grants[cache_key] = bundle
    if not settings.graph_provisioner_url:
        raise ValueError("Resource service is unavailable.")
    try:
        secret = await service_token("control-plane", settings.graph_actor_token())
    except ValueError:
        raise ValueError("Resource service is unavailable.") from None
    headers = {
        "Authorization": "Bearer " + bundle["grants"]["control-plane"],
        "X-Service-Token": secret,
    }
    if key:
        headers["Idempotency-Key"] = str(uuid.UUID(key))
    if revision is not None:
        # Permission changes are fenced to the exact revision the caller inspected.
        if type(revision) is not int or revision < 1:
            raise ValueError("Permission changes require the current resource revision.")
        headers["If-Match"] = f'"{revision}"'
    async with (
        asyncio.timeout(20),
        httpx.AsyncClient(
            timeout=20,
            trust_env=False,
            follow_redirects=False,
            verify=project_tls.verify(settings.graph_provisioner_url),
        ) as client,
    ):
        for attempt in range(8):
            async with client.stream(
                method,
                settings.graph_provisioner_url.rstrip("/") + path,
                json=body,
                headers=headers,
            ) as response:
                if (
                    response.status_code == 429
                    and method == "POST"
                    and path.endswith("/read")
                    and attempt < 7
                ):
                    await response.aclose()
                    await asyncio.sleep(min(0.01 * 2**attempt, 0.1))
                    continue
                response.raise_for_status()
                data = bytearray()
                async for chunk in response.aiter_bytes():
                    if len(data) + len(chunk) > 1024 * 1024:
                        raise ValueError("Resource response exceeds the output limit.")
                    data.extend(chunk)
                import json

                return json.loads(data)
    raise ValueError("Resource read retry limit exceeded.")


async def execute(resource_id, command, operation, *, key=None):
    resource_id = str(uuid.UUID(resource_id))
    work = await request(
        "POST",
        f"/v1/resources/{resource_id}/operations",
        operation,
        resource_id=resource_id,
        body=command,
        key=key or str(uuid.uuid4()),
    )
    deadline = time.monotonic() + 60
    while work["state"] in {"requested", "running", "cancel_requested"}:
        if time.monotonic() >= deadline:
            return work
        await asyncio.sleep(0.5)
        work = await request(
            "GET",
            "/v1/operations/" + str(uuid.UUID(work["id"])),
            "operations.inspect",
            resource_id=resource_id,
        )
    return work
