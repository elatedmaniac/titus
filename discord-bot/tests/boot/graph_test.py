"""Owned graph routes, tiers, approval, per-user grants, and bounded output."""

from __future__ import annotations

from _check import check, expect, summary  # noqa: E402

import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path
from unittest.mock import AsyncMock, patch

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

import httpx  # noqa: E402

from app import graph, resource_tools, resources, task_grants, toolauthz, tools  # noqa: E402
from app.config import settings  # noqa: E402
from app.context import RequestContext, bind  # noqa: E402

toolauthz.load_policy()


def ctx(tier="admin", email="eval@example.com"):
    async def ask(_item):
        return True

    async def no_file(_n, _b):
        return None

    return RequestContext(
        google_email=email,
        discord_id="42",
        channel_id="1",
        thread_id="1",
        is_admin=False,
        exec_preapproved=False,
        request_approval=ask,
        emit_file=no_file,
        request_id="graph-test",
        tier=tier,
    )


async def routing() -> None:
    calls = []
    gid = "11111111-1111-4111-8111-111111111111"

    async def fake(graph_id, operation, arguments, *, request_id=None):
        calls.append((graph_id, operation, arguments, request_id))
        return "alpha beta"

    # Rendering and the query/schema/mutate routes are asserted through the real transport
    # in merged_graph_provisioning below; this keeps only what that does not reach.
    with patch.object(graph, "_managed", side_effect=fake):
        await graph.write("CREATE ()", graph_id=gid, request_id=gid)
        check("durable write preserves retry key", calls[-1][3], gid)
    check("missing ID refuses locally", "graph ID" in await graph.query("RETURN 1"))
    check(
        "oversized Cypher never leaves bot",
        "exceeds" in await graph.query("x" * 32001, graph_id=gid),
    )
    check(
        "graph_id required in every query tool schema",
        all("graph_id" in t["function"]["parameters"]["required"] for t in tools._GRAPH),
    )


def bounds() -> None:
    rows = json.dumps([{"i": i} for i in range(150)])
    out = graph._rows_to_text(rows)
    check("at most 100 rows are rendered", "101." in out, False)
    check("...and the cut is disclosed", "150 rows matched" in out)
    check("no rows says so", graph._rows_to_text("[]"), "The query returned no rows.")
    wide = graph._rows_to_text(json.dumps([{"blob": "x" * 5000} for _ in range(10)]))
    check("output is capped in characters", len(wide) <= graph.MAX_CHARS + 200)


async def policy() -> None:
    for name in ("graph_schema", "graph_query", "graph_write"):
        check(f"{name} is admin tier", tools.TOOL_TIER[name], "admin")
        with bind(ctx(tier="operator", email="op@example.com")):
            refused = await tools.authorize(name, {"cypher": "RETURN 1"})
        check(f"an operator is refused {name}", getattr(refused, "outcome", None), "refused")
    check("graph_write asks a human first", "graph_write" in tools.APPROVAL)
    check("graph_query does not", "graph_query" in tools.APPROVAL, False)
    check("graph_schema does not", "graph_schema" in tools.APPROVAL, False)


async def grants() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        secret = Path(tmp) / "graph-actor-token"
        secret.write_text("s" * 64)
        bundle = {"task_id": "t", "expires_at": 9e12, "grants": {"managed-graph": "GRAPH-GRANT"}}
        requested = AsyncMock(return_value=bundle)
        with (
            patch.object(settings, "graph_actor_token_file", secret),
            patch.object(task_grants.LinkClient, "task_bundle", requested),
            patch.object(task_grants.LinkClient, "aclose", AsyncMock()),
        ):
            request = httpx.Request(
                "POST",
                "https://data-broker:8113/graphs/11111111-1111-4111-8111-111111111111/mutate",
            )
            await task_grants.attach(request, graph.AUDIENCE, ctx())
            kwargs = requested.call_args.kwargs
            check(
                "the write route asks for exactly graph.write",
                (kwargs["capabilities"], kwargs["operations"]),
                (["graph.use"], ["graph.mutate"]),
            )
            check("...for this user", requested.call_args.args[0], "42")
            check(
                "the grant rides in Authorization",
                request.headers["Authorization"],
                "Bearer GRAPH-GRANT",
            )
            check(
                "the actor proof comes from the secret file",
                request.headers["X-Service-Token"],
                "s" * 64,
            )
            stray = httpx.Request("POST", "https://data-broker:8113/graph/admin/mcp")
            try:
                await task_grants.attach(stray, graph.AUDIENCE, ctx())
                check("an unknown graph path has no scope", False)
            except ValueError:
                check("an unknown graph path has no scope", True)
            secret.write_text("short")
            try:
                await task_grants.attach(
                    httpx.Request(
                        "POST", "http://x/graphs/11111111-1111-4111-8111-111111111111/query"
                    ),
                    graph.AUDIENCE,
                    ctx(),
                )
                check("a missing service secret refuses to send", False)
            except ValueError:
                check("a missing service secret refuses to send", True)


async def catalog_contracts() -> None:
    gid = "11111111-1111-4111-8111-111111111111"
    request = AsyncMock(return_value={"state": "requested"})
    with patch.object(resources, "request", request):
        for vector in ([True], [float("nan")], [10**400], [], [0.0] * 4097):
            await resource_tools.collection_query(gid, vector)
        check("invalid vectors never reach the broker", request.await_count, 0)
        await resource_tools.purge(gid, True, gid)
        check("boolean revision is refused", request.await_count, 0)
        await resource_tools.purge(gid, 7, gid)
        check(
            "purge preserves exact approved revision",
            request.call_args.kwargs["body"]["arguments"],
            {"revision": 7},
        )
        check("purge preserves retry key", request.call_args.kwargs["key"], gid)
        before = request.await_count
        for points in (
            [],
            [{"id": "nope", "vector": [0.1]}],
            [{"id": gid, "vector": [float("nan")]}],
            [{"id": gid, "vector": [0.1], "payload": "text"}],
            [{"id": gid, "vector": [0.1], "extra": 1}],
            [{"id": gid, "vector": [0.1]}, {"id": gid, "vector": [0.2]}],
            [{"id": gid, "vector": [0.1]}] * (resource_tools.UPSERT_BATCH + 1),
        ):
            await resource_tools.collection_upsert(gid, points, gid)
        await resource_tools.collection_delete_points(gid, [], gid)
        await resource_tools.collection_delete_points(gid, ["nope"], gid)
        await resource_tools.resource_share(gid, gid, "owner", 3)
        await resource_tools.resource_share(gid, gid, "writer", True)
        check(
            "invalid points, ids, roles and revisions never reach the broker",
            request.await_count,
            before,
        )
        await resource_tools.collection_upsert(gid, [{"id": gid.upper(), "vector": [0.5]}], gid)
        check(
            "upsert normalizes ids and defaults payloads",
            request.call_args.kwargs["body"]["arguments"]["points"],
            [{"id": gid, "vector": [0.5], "payload": {}}],
        )
        check("upsert is a durable write", request.call_args.kwargs["key"], gid)
        await resource_tools.collection_delete_points(gid, [gid], gid)
        check(
            "delete-points is a durable write",
            request.call_args.args[2],
            "collection.delete_points",
        )
        await resource_tools.operation_cancel(gid, gid)
        check(
            "cancel targets the operation route with its resource scope",
            (request.call_args.args[1], request.call_args.kwargs["resource_id"]),
            (f"/v1/operations/{gid}/cancel", gid),
        )
        await resource_tools.resource_share(gid, gid, "writer", 3)
        check(
            "share sends role and exact revision",
            (request.call_args.kwargs["body"], request.call_args.kwargs["revision"]),
            ({"role": "writer"}, 3),
        )
        await resource_tools.resource_unshare(gid, gid, 4)
        check(
            "unshare is a fenced delete",
            (request.call_args.args[0], request.call_args.kwargs["revision"]),
            ("DELETE", 4),
        )
        before = request.await_count
        with patch.object(settings, "resource_postgres_enabled", False):
            await resource_tools.create("database", "x", gid)
        for sql, parameters in (
            ("", []),
            ("x" * (resource_tools.SQL_LIMIT + 1), []),
            ("SELECT 1", [float("nan")]),
            ("SELECT 1", [{"a": 1}]),
            ("SELECT 1", [1] * (resource_tools.PARAMETER_LIMIT + 1)),
        ):
            await resource_tools.database_query(gid, sql, parameters)
            await resource_tools.database_mutate(gid, sql, parameters, gid)
        for plan in ({}, {"steps": []}, {"steps": [{"drop_schema": {}}]}, {"extra": 1}):
            await resource_tools.database_plan(gid, plan, gid)
        await resource_tools.database_restore(gid, "nope", gid)
        check(
            "disabled databases and malformed SQL, plans or backup ids never reach the broker",
            request.await_count,
            before,
        )
        await resource_tools.database_query(gid, "SELECT $1::int", [7])
        check(
            "database reads use the bounded read route as the reader role",
            (
                request.call_args.args[1],
                request.call_args.args[2],
                request.call_args.kwargs["body"],
            ),
            (
                f"/v1/resources/{gid}/read",
                "database.query",
                {
                    "operation": "database_query",
                    "arguments": {"sql": "SELECT $1::int", "parameters": [7]},
                },
            ),
        )
        await resource_tools.database_mutate(gid, "DELETE FROM t WHERE id=$1", [1], gid)
        check(
            "database mutations are durable writer operations",
            (request.call_args.args[2], request.call_args.kwargs["key"]),
            ("database.mutate", gid),
        )
        await resource_tools.database_plan(gid, {"steps": [{"drop_table": {"name": "t"}}]}, gid)
        check("schema plans are operate-level", request.call_args.args[2], "database.plan")
        await resource_tools.database_restore(gid, gid.upper(), gid)
        check(
            "restore normalizes the backup id",
            request.call_args.kwargs["body"]["arguments"],
            {"backup_id": gid},
        )
    for name in tools._RESOURCE_HANDLERS:
        with patch.object(settings, "resource_api_enabled", False):
            check(f"{name} disabled before rollout", tools.tool_enabled(name), False)
        check(f"{name} declared in Cedar", name in toolauthz.declared_tools())
    for name in ("resource_create", "resource_recover", "resource_purge"):
        check(f"{name} requires approval", name in tools.APPROVAL)
    detail = tools.APPROVAL["resource_purge"](
        {"resource_id": gid, "revision": 7, "request_id": gid}
    ).detail
    check(
        "purge approval includes resource and revision",
        json.loads(detail)["revision"] == 7 and gid in detail,
    )

    original_client = httpx.AsyncClient
    attempts = []

    def overload(request):
        attempts.append(request.url.path)
        return httpx.Response(429 if len(attempts) < 3 else 200, json={"rows": []})

    context = ctx()
    for action in ("graph.query", "graph.mutate"):
        context.task_grants[("control-plane", gid, action)] = {
            "expires_at": 9e12,
            "task_id": "fixture",
            "grants": {"control-plane": "unusable-test-grant"},
        }
    with tempfile.TemporaryDirectory() as tmp:
        secret = Path(tmp) / "actor"
        secret.write_text("s" * 64)
        with (
            bind(context),
            patch.object(settings, "graph_actor_token_file", secret),
            patch.object(settings, "graph_provisioner_url", "http://resource.invalid"),
            patch.object(
                resources.httpx,
                "AsyncClient",
                side_effect=lambda **kwargs: original_client(
                    **kwargs, transport=httpx.MockTransport(overload)
                ),
            ),
            patch.object(resources.asyncio, "sleep", AsyncMock()),
        ):
            await resources.request(
                "POST", f"/v1/resources/{gid}/read", "graph.query", resource_id=gid, body={}
            )
            check("read overload is retried", len(attempts), 3)
            attempts.clear()
            try:
                await resources.request(
                    "POST",
                    f"/v1/resources/{gid}/operations",
                    "graph.mutate",
                    resource_id=gid,
                    body={},
                    key=gid,
                )
                check("mutations are never automatically retried", False)
            except httpx.HTTPStatusError:
                check("mutations are never automatically retried", len(attempts), 1)


async def main() -> int:
    print("graph over MCP\n")
    check("graph tools are offered when the route is configured", graph.configured())
    with patch.object(settings, "graph_broker_url", ""):
        check("with no route they are absent, not broken", graph.configured(), False)
        names = {t["function"]["name"] for t in tools.build_tools("admin")}
        check(
            "...and not offered to the model",
            names & {"graph_schema", "graph_query", "graph_write"},
            set(),
        )
    await routing()
    bounds()
    await policy()
    await grants()
    await catalog_contracts()
    return summary()


def merged_graph_provisioning():
    """Folded in from graph_provisioning_test.py: Provisioning uses exact routes and grants from trusted Discord context."""
    print("\n── graph_provisioning_test ──")

    import asyncio
    import json
    import time
    import uuid
    from unittest.mock import AsyncMock, patch

    import httpx
    from app import graph_provisioning as graph, task_grants
    from app.config import settings
    from app.context import RequestContext, bind

    async def run():
        ctx = RequestContext(
            google_email="eval@example.com",
            discord_id="42",
            channel_id="1",
            thread_id="1",
            is_admin=True,
            exec_preapproved=False,
            request_approval=AsyncMock(),
            emit_file=AsyncMock(),
        )
        identity = AsyncMock()
        identity.task_bundle.return_value = {
            "task_id": "synthetic",
            "expires_at": time.time() + 120,
            "grants": {"graph-provisioner": "synthetic-task"},
        }
        requests = []

        def handle(request):
            expect(request.headers["authorization"] == "Bearer synthetic-task")
            expect(request.headers["x-service-token"] == "x" * 40)
            requests.append(request)
            return httpx.Response(200, json={"state": "starting"})

        original = httpx.AsyncClient

        def client(**kwargs):
            expect(kwargs["trust_env"] is False and kwargs["follow_redirects"] is False)
            return original(**kwargs, transport=httpx.MockTransport(handle))

        with (
            bind(ctx),
            patch.object(task_grants, "LinkClient", return_value=identity),
            patch.object(type(settings), "graph_actor_token", return_value="x" * 40),
            patch.object(settings, "graph_provisioner_url", "http://127.0.0.1:8120"),
            patch.object(httpx, "AsyncClient", side_effect=client),
        ):
            identifier = str(uuid.uuid4())
            expect(json.loads(await graph.create("Research", identifier)) == {"state": "starting"})
            expect(
                json.loads(requests[-1].content) == {"name": "Research", "request_id": identifier}
            )
            expect(identity.task_bundle.call_args.args == ("42",))
            expect(identity.task_bundle.call_args.kwargs["capabilities"] == ["graph.manage"])
            expect(identity.task_bundle.call_args.kwargs["operations"] == ["graph.create"])
            for method, action in [
                (graph.listing, "graph.list"),
                (lambda: graph.status(identifier), "graph.status"),
                (lambda: graph.recover(identifier), "graph.recover"),
            ]:
                await method()
                expect(identity.task_bundle.call_args.kwargs["operations"] == [action])
            count = len(requests)
            await graph.status("../../other")
            await graph.recover("http://evil.invalid")
            await graph.create("Research", "../bad")
            expect(len(requests) == count)
        from app import graph as query_graph, tools

        requests.clear()
        identity.task_bundle.return_value["grants"]["managed-graph"] = "synthetic-task"

        def query_handle(request):
            expect(request.headers["authorization"] == "Bearer synthetic-task")
            requests.append(request)
            return httpx.Response(200, json={"rows": [{"nodes": 3}]})

        def query_client(**kwargs):
            return original(**kwargs, transport=httpx.MockTransport(query_handle))

        with (
            bind(ctx),
            patch.object(task_grants, "LinkClient", return_value=identity),
            patch.object(type(settings), "graph_actor_token", return_value="x" * 40),
            patch.object(settings, "graph_broker_url", "http://127.0.0.1:8113"),
            patch.object(httpx, "AsyncClient", side_effect=query_client),
        ):
            for action, method in [
                (
                    "query",
                    lambda gid: query_graph.query(
                        "RETURN $n AS nodes", params={"n": 3}, graph_id=gid
                    ),
                ),
                ("schema", lambda gid: query_graph.schema(graph_id=gid)),
                (
                    "mutate",
                    lambda gid: query_graph.write("CREATE (n) RETURN count(n)", graph_id=gid),
                ),
            ]:
                expect("nodes=3" in await method(identifier))
                expect(requests[-1].url.path == f"/graphs/{identifier}/{action}")
                expect(identity.task_bundle.call_args.kwargs["graph_id"] == identifier)
                expect(identity.task_bundle.call_args.kwargs["operations"] == ["graph." + action])
            second = str(uuid.uuid4())
            await query_graph.query("RETURN 1", graph_id=second)
            expect(identity.task_bundle.call_args.kwargs["graph_id"] == second)
            count = len(requests)
            await query_graph.query("RETURN 1", graph_id="../../other")
            expect(len(requests) == count)
            approval = tools._ask_graph_write(
                {"graph_id": identifier, "cypher": "RETURN $n", "params": {"n": 3}}
            )
            expect(identifier in approval.title and '"n": 3' in approval.detail)
        return

    asyncio.run(run())


from _check import section as _section  # noqa: E402

_section(merged_graph_provisioning)
if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
