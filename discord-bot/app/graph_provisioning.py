"""Provision graph instances with task identity taken from the trusted request context."""

import json
import uuid

import httpx
from beepboop_security import project_tls
from .config import settings
from . import resources
from .context import current
from .task_grants import attach


async def call(method, path, body=None):
    if settings.resource_api_enabled:
        try:
            if path == "/graphs" and method == "POST":
                result = await resources.request(
                    "POST",
                    "/v1/resources",
                    "resources.create",
                    body={"kind": "graph", "name": body["name"]},
                    key=body["request_id"],
                )
                return json.dumps(result["resource"])
            if path == "/graphs":
                result = await resources.request("GET", "/v1/resources", "resources.list")
                return json.dumps(
                    {
                        "graphs": [
                            r
                            for r in result["resources"]
                            if r["kind"] == "graph" and r["state"] not in {"deleted", "cancelled"}
                        ]
                    }
                )
            graph_id = str(uuid.UUID(path.split("/")[2]))
            if method == "GET":
                return json.dumps(
                    await resources.request(
                        "GET",
                        "/v1/resources/" + graph_id,
                        "resources.inspect",
                        resource_id=graph_id,
                    )
                )
            result = await resources.execute(
                graph_id, {"operation": "recover"}, "resources.recover"
            )
            return json.dumps(result.get("result") or result)
        except (httpx.HTTPError, ValueError, KeyError, OSError):
            return "Resource operation failed; inspect graph status before retrying."

    async def grant(request):
        await attach(request, "rag-provisioner", current())

    if not settings.graph_provisioner_url:
        return "Graph provisioning is not configured."
    try:
        async with (
            httpx.AsyncClient(
                timeout=60,
                trust_env=False,
                follow_redirects=False,
                event_hooks={"request": [grant]},
                verify=project_tls.verify(settings.graph_provisioner_url),
            ) as client,
            client.stream(
                method, settings.graph_provisioner_url.rstrip("/") + path, json=body
            ) as response,
        ):
            if response.status_code != 200:
                return {
                    401: "Graph authentication failed.",
                    403: "Graph provisioning access denied.",
                    404: "Graph not found.",
                    409: "Graph quota or retry conflict.",
                    410: "Graph requires explicit storage recovery.",
                }.get(response.status_code, "Graph provisioning unavailable.")
            data = bytearray()
            async for chunk in response.aiter_bytes():
                data.extend(chunk)
                if len(data) > 32768:
                    raise ValueError("Response limit")
            return json.dumps(json.loads(data))
    except (httpx.HTTPError, ValueError, OSError):
        return "Graph provisioning unavailable."


async def create(name, request_id):
    try:
        request_id = str(uuid.UUID(request_id))
    except (ValueError, TypeError, AttributeError):
        return "Use a UUID request_id and reuse it when retrying this creation."
    return await call("POST", "/graphs", {"name": name, "request_id": request_id})


async def listing():
    return await call("GET", "/graphs")


async def status(graph_id, operation_id=None):
    try:
        graph_id = str(uuid.UUID(graph_id))
    except (ValueError, TypeError, AttributeError):
        return "Use a graph ID returned by graph_create or graph_list."
    if operation_id is not None:
        if not settings.resource_api_enabled:
            return "Durable resource operations are not enabled."
        try:
            operation_id = str(uuid.UUID(operation_id))
            return json.dumps(
                await resources.request(
                    "GET",
                    "/v1/operations/" + operation_id,
                    "operations.inspect",
                    resource_id=graph_id,
                )
            )
        except (httpx.HTTPError, ValueError, KeyError, OSError):
            return "Operation unavailable or not authorized for this graph."
    return await call("GET", "/graphs/" + graph_id)


async def recover(graph_id):
    try:
        graph_id = str(uuid.UUID(graph_id))
    except (ValueError, TypeError, AttributeError):
        return "Use a graph ID returned by graph_create or graph_list."
    return await call("POST", "/graphs/" + graph_id + "/recover")
