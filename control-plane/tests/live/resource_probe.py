"""Actual grants, loopback refusals and paired query latency on one owned test graph."""

import asyncio
import json
import math
import sys
import time
import uuid

import httpx
from beepboop_security import project_tls
from app import workload_identity
from app.config import settings
from app.identity import LinkClient

inputs = json.load(sys.stdin)
settings.link_url = inputs["identity_url"]
base = inputs["target"]
graph = inputs["graph_id"]
assert base == "https://data-broker:8113"


async def main():
    issuer = LinkClient()
    # The bot's own catalog credential, as production presents it (never static).
    service = await workload_identity.client().token("control-plane")
    try:
        grants = {}
        for action in [
            "resources.list",
            "resources.inspect",
            "graph.query",
            "operations.inspect",
            "graph.mutate",
            "resources.delete",
            "resources.recover",
        ]:
            bundle = await issuer.task_bundle(
                inputs["identity"]["discord_id"],
                capabilities=["resource.catalog"],
                operations=[action],
                resource_id=None if action == "resources.list" else graph,
            )
            grants[action] = {
                "authorization": "Bearer " + bundle["grants"]["control-plane"],
                "x-service-token": service,
            }
    finally:
        await issuer.aclose()
    report = {"refusals": [], "latency": []}
    query = {
        "operation": "graph_query",
        "arguments": {
            "cypher": "MATCH (n:ControlPlaneProbe) RETURN count(n) AS count",
            "parameters": {},
        },
    }
    path = f"/v1/resources/{graph}/operations"
    async with httpx.AsyncClient(
        base_url=base, timeout=30, trust_env=False, verify=project_tls.verify(base)
    ) as client:

        async def call(method, path, headers, body=None):
            return await client.request(method, path, headers=headers, json=body)

        async def refusal(name, method, path, headers, body, expected):
            response = await call(method, path, headers, body)
            report["refusals"].append({"case": name, "status": response.status_code})
            assert response.status_code in expected, (name, response.status_code)

        headers = grants["graph.query"] | {"idempotency-key": str(uuid.uuid4())}
        for method, route, body in [
            ("GET", "/v1/resources", None),
            ("GET", f"/v1/resources/{graph}", None),
            ("POST", "/v1/resources", {"kind": "graph", "name": "refused"}),
            ("POST", path, query),
            ("GET", f"/v1/resources/{graph}/permissions", None),
            ("GET", f"/v1/operations/{uuid.UUID(int=0)}", None),
            ("POST", f"/v1/operations/{uuid.UUID(int=0)}/cancel", None),
        ]:
            await refusal("missing_credentials", method, route, {}, body, {403})
        await refusal(
            "missing_workload",
            "POST",
            path,
            {"authorization": headers["authorization"]},
            query,
            {403},
        )
        await refusal(
            "wrong_workload", "POST", path, headers | {"x-service-token": "invalid"}, query, {403}
        )
        await refusal(
            "wrong_scope",
            "POST",
            f"/v1/resources/{uuid.UUID(int=0)}/operations",
            headers,
            query,
            {403},
        )
        await refusal(
            "wrong_action",
            "POST",
            path,
            headers,
            {"operation": "graph_mutate", "arguments": query["arguments"]},
            {403},
        )
        await refusal(
            "collection_scope_cannot_query",
            "POST",
            path,
            grants["resources.list"] | {"idempotency-key": str(uuid.uuid4())},
            query,
            {403},
        )
        duplicate = list(headers.items()) + [("authorization", headers["authorization"])]
        await refusal("duplicate_authorization", "POST", path, duplicate, query, {403})
        parts = headers["authorization"].split(".")
        parts[2] = ("A" if parts[2][0] != "A" else "B") + parts[2][1:]
        await refusal(
            "invalid_signature",
            "POST",
            path,
            headers | {"authorization": ".".join(parts)},
            query,
            {403},
        )
        await refusal(
            "unexpected_backend_url",
            "POST",
            path,
            headers,
            query | {"url": "file:///etc/passwd"},
            {422},
        )
        await refusal(
            "encoded_traversal",
            "GET",
            "/v1/resources/%2e%2e%2fsecrets",
            grants["resources.inspect"],
            None,
            {400, 404},
        )
        await refusal(
            "oversized_body",
            "POST",
            path,
            headers,
            query | {"padding": "x" * (1024 * 1024 + 8192)},
            {413},
        )
        for name, cypher in [
            ("read_cannot_delete", "MATCH (n) DETACH DELETE n"),
            ("read_cannot_create", "CREATE (:Unexpected)"),
            ("file_import_denied", "LOAD CSV FROM 'file:///etc/passwd' AS row RETURN row"),
            ("invalid_cypher", "MATCH (n RETURN n"),
        ]:
            response = await call(
                "POST",
                path,
                headers | {"idempotency-key": str(uuid.uuid4())},
                {"operation": "graph_query", "arguments": {"cypher": cypher, "parameters": {}}},
            )
            assert response.status_code == 202, (name, response.status_code)
            work = response.json()
            for _ in range(100):
                if work["state"] not in {"requested", "running"}:
                    break
                await asyncio.sleep(0.05)
                response = await call(
                    "GET", "/v1/operations/" + work["id"], grants["operations.inspect"]
                )
                assert response.status_code == 200
                work = response.json()
            assert work["state"] == "failed" and work["result"]["effects"] == "none", (
                name,
                work["state"],
            )
            report["refusals"].append({"case": name, "state": work["state"], "effects": "none"})

        read_path = f"/v1/resources/{graph}/read"
        await refusal("read_missing_credentials", "POST", read_path, {}, query, {403})
        await refusal(
            "read_wrong_scope",
            "POST",
            f"/v1/resources/{uuid.UUID(int=0)}/read",
            headers,
            query,
            {403},
        )
        for action, command in [
            ("graph.mutate", {"operation": "graph_mutate", "arguments": query["arguments"]}),
            ("resources.recover", {"operation": "recover"}),
            ("resources.delete", {"operation": "delete", "arguments": {"revision": 1}}),
        ]:
            await refusal(
                "read_route_refuses_" + action, "POST", read_path, grants[action], command, {403}
            )
        for cypher in [
            "MATCH (n) DETACH DELETE n",
            "CREATE (:Unexpected)",
            "LOAD CSV FROM 'file:///etc/passwd' AS row RETURN row",
            "MATCH (n RETURN n",
        ]:
            await refusal(
                "direct_query_refused",
                "POST",
                read_path,
                headers,
                {"operation": "graph_query", "arguments": {"cypher": cypher, "parameters": {}}},
                {400},
            )

        async def measured(kind):
            started = time.perf_counter()
            rejected = 0
            while True:
                if kind == "legacy":
                    response = await call(
                        "POST",
                        f"/graphs/{graph}/query",
                        inputs["legacy_grants"]["query"],
                        {"cypher": query["arguments"]["cypher"], "params": {}},
                    )
                else:
                    response = await call("POST", f"/v1/resources/{graph}/read", headers, query)
                if response.status_code != 429:
                    break
                rejected += 1
                assert time.perf_counter() - started < 30, "read overload deadline"
                await asyncio.sleep(0.01)
            assert response.status_code == 200, (kind, response.status_code)
            rows = response.json()["rows"]
            assert rows == [{"count": 1}], rows
            return 1000 * (time.perf_counter() - started), rejected

        before_response = await call("GET", "/v1/diagnostics/timings", grants["resources.list"])
        assert before_response.status_code == 200
        before = before_response.json()
        for concurrency in [1, 4, 8]:
            by_kind = {kind: [] for kind in ["legacy", "catalog"]}
            overloads = dict.fromkeys(by_kind, 0)
            for _ in range(20):
                for kind in by_kind:
                    await measured(kind)
            for batch_id in range(1024 // concurrency):
                order = ["legacy", "catalog"] if batch_id % 2 == 0 else ["catalog", "legacy"]
                for kind in order:
                    batch = await asyncio.gather(*(measured(kind) for _ in range(concurrency)))
                    by_kind[kind].extend(item[0] for item in batch)
                    overloads[kind] += sum(item[1] for item in batch)
            results = {}
            for kind, samples in by_kind.items():
                samples.sort()
                percentiles = {
                    "p" + str(p): round(samples[math.ceil(len(samples) * p / 100) - 1], 3)
                    for p in [50, 95, 99]
                }
                results[kind] = percentiles
                report["latency"].append(
                    {
                        "path": kind,
                        "concurrency": concurrency,
                        "samples": len(samples),
                        "overload_retries": overloads[kind],
                        **percentiles,
                    }
                )
            limit = max(1.2 * results["legacy"]["p95"], results["legacy"]["p95"] + 5)
            report["latency"][-1]["p95_budget_ms"] = round(limit, 3)
            report["latency"][-1]["within_budget"] = results["catalog"]["p95"] <= limit
        after_response = await call("GET", "/v1/diagnostics/timings", grants["resources.list"])
        assert after_response.status_code == 200
        report["internal_timing_delta"] = {
            name: {
                "count": row["count"] - before[name]["count"],
                "total_us": row["total_us"] - before[name]["total_us"],
                "buckets": [
                    a - b for a, b in zip(row["buckets"], before[name]["buckets"], strict=True)
                ],
            }
            for name, row in after_response.json().items()
            if isinstance(row, dict) and "buckets" in row and name in before
        }
    report["performance_passed"] = all(row.get("within_budget", True) for row in report["latency"])
    print(json.dumps(report), flush=True)
    if not report["performance_passed"]:
        raise SystemExit("Performance budget exceeded; inspect retained results")


asyncio.run(main())
