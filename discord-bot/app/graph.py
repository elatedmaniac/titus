"""Owned graph operations through the Rust broker and durable registry."""

from __future__ import annotations
import json
import uuid
from typing import Any
import httpx
from beepboop_security import project_tls
from .config import settings

MAX_ROWS = 100
MAX_CHARS = 12_000
MAX_CYPHER = 32_000
AUDIENCE = "managed-graph"


def configured() -> bool:
    return bool(settings.graph_broker_url)


def _rows_to_text(raw: str) -> str:
    try:
        rows = json.loads(raw) if raw else []
    except ValueError:
        return raw[:MAX_CHARS]
    if not isinstance(rows, list):
        return raw[:MAX_CHARS]
    if not rows:
        return "The query returned no rows."
    out, total = [], 0
    for i, row in enumerate(rows[:MAX_ROWS], 1):
        items = row.items() if isinstance(row, dict) else [("value", row)]
        line = f"{i}. " + "  ".join(f"{k}={v!r}" for k, v in items)
        if total + len(line) > MAX_CHARS:
            out.append(f"... output truncated at {MAX_CHARS} characters ({len(rows)} rows matched)")
            break
        out.append(line)
        total += len(line)
    else:
        if len(rows) > MAX_ROWS:
            out.append(f"... {len(rows)} rows matched; only the first {MAX_ROWS} are shown")
    return "\n".join(out)


async def schema(graph_id: str | None = None) -> str:
    return await _managed(graph_id, "schema", {})


async def query(
    cypher: str, params: dict[str, Any] | None = None, graph_id: str | None = None
) -> str:
    if len(cypher) > MAX_CYPHER:
        return f"Graph query exceeds {MAX_CYPHER} characters."
    return await _managed(graph_id, "query", {"cypher": cypher, "params": params or {}})


async def write(
    cypher: str,
    params: dict[str, Any] | None = None,
    graph_id: str | None = None,
    request_id: str | None = None,
) -> str:
    if len(cypher) > MAX_CYPHER:
        return f"Graph query exceeds {MAX_CYPHER} characters."
    return await _managed(
        graph_id, "mutate", {"cypher": cypher, "params": params or {}}, request_id=request_id
    )


async def _managed(graph_id: str | None, operation: str, body: dict, *, request_id=None) -> str:
    from .context import current
    from .task_grants import attach

    try:
        graph_id = str(uuid.UUID(graph_id))
    except (ValueError, TypeError, AttributeError):
        return "Use a graph ID returned by graph_create or graph_list."
    if not settings.graph_broker_url:
        return "Owned graph queries are not configured."

    if settings.resource_api_enabled:
        from . import resources

        if operation == "mutate":
            try:
                request_id = str(uuid.UUID(request_id))
            except (ValueError, TypeError, AttributeError):
                return "Use a UUID request_id for this write and reuse it with the same graph, Cypher, and parameters on retries."
        try:
            command: dict[str, Any] = {"operation": "graph_" + operation}
            if operation != "schema":
                command["arguments"] = {"cypher": body["cypher"], "parameters": body["params"]}
            if operation != "mutate":
                result = await resources.request(
                    "POST",
                    f"/v1/resources/{graph_id}/read",
                    "graph." + operation,
                    resource_id=graph_id,
                    body=command,
                )
                return _rows_to_text(json.dumps(result["rows"]))
            work = await resources.execute(graph_id, command, "graph." + operation, key=request_id)
            if work["state"] == "failed" and work.get("result", {}).get("effects") == "none":
                return "Query was refused before execution; check syntax, current access, and graph state."
            if work["state"] != "succeeded":
                return json.dumps(
                    {
                        "operation_id": work["id"],
                        "request_id": request_id,
                        "state": work["state"],
                        "message": "Inspect this operation before retrying; a write may already have committed.",
                    }
                )
            rows = work["result"]["rows"]
            return (
                _rows_to_text(json.dumps(rows))
                if rows
                else (
                    "The statement ran." if operation == "mutate" else "The query returned no rows."
                )
            )
        except (httpx.HTTPError, ValueError, KeyError, OSError):
            if operation != "mutate":
                return "Read query unavailable or refused; check syntax, current access, and graph readiness."
            return (
                "Resource query response unavailable. For writes, reuse request_id "
                + str(request_id)
                + " with the identical request to retrieve its recorded outcome; do not use a new ID."
            )

    async def grant(request):
        await attach(request, "managed-graph", current())

    try:
        async with (
            httpx.AsyncClient(
                timeout=20,
                trust_env=False,
                follow_redirects=False,
                event_hooks={"request": [grant]},
                verify=project_tls.verify(settings.graph_broker_url),
            ) as client,
            client.stream(
                "POST",
                settings.graph_broker_url.rstrip("/") + f"/graphs/{graph_id}/{operation}",
                json=body,
            ) as response,
        ):
            data = bytearray()
            async for chunk in response.aiter_bytes():
                data.extend(chunk)
                if len(data) > 65536:
                    return "Graph result exceeds the output limit."
            if response.status_code != 200:
                return {
                    403: "Graph access or Cypher operation refused.",
                    404: "Graph not found or not owned by your account.",
                    410: "Graph storage requires recovery.",
                    429: "Graph busy; retry later.",
                }.get(
                    response.status_code,
                    "Graph query failed; check readiness and query limits. For writes, check the data before retrying because the commit outcome may be unknown.",
                )
            rows = json.loads(data)["rows"]
            return (
                _rows_to_text(json.dumps(rows))
                if rows
                else (
                    "The statement ran." if operation == "mutate" else "The query returned no rows."
                )
            )
    except (httpx.HTTPError, ValueError, KeyError, OSError):
        return "Graph service unavailable. For writes, check the data before retrying."
