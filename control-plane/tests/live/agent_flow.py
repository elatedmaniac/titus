"""Executed inside the real agent image; receives an existing linked identity on stdin."""

import asyncio
import json
import sys
import uuid

import httpx
from app import agent, graph_provisioning, task_grants, toolauthz
from app.config import settings
from app.context import RequestContext, bind

inputs = json.load(sys.stdin)
if inputs.get("verify_config"):
    assert settings.graph_provisioner_url == settings.graph_broker_url == inputs["target"]
settings.graph_provisioner_url = inputs["target"]
settings.graph_broker_url = inputs["target"]


async def approve(prompt):
    # The operator authorized this bounded test, not arbitrary agent writes.
    if inputs.get("graph_id"):
        try:
            if json.loads(prompt.detail) == {
                "resource_id": inputs["graph_id"],
                "request_id": str(uuid.uuid5(uuid.UUID(inputs["run_id"]), "recover")),
            }:
                return True
        except json.JSONDecodeError:
            pass
    return inputs["run_id"] in prompt.detail


async def emit(*args):
    raise AssertionError("No artifact publication is part of this test")


async def main():
    ctx = RequestContext(
        google_email=inputs["identity"]["google_email"],
        discord_id=inputs["identity"]["discord_id"],
        channel_id="local-control-validation",
        thread_id="local-control-validation",
        is_admin=True,
        tier="admin",
        role="datasci",
        exec_preapproved=False,
        request_approval=approve,
        emit_file=emit,
    )
    toolauthz.load_policy()
    with bind(ctx):
        if inputs["phase"] == "create":
            args = {"name": "Control flow test " + inputs["run_id"], "request_id": inputs["run_id"]}
            first = json.loads(await agent._run_tool("graph_create", args))
            second = json.loads(await agent._run_tool("graph_create", args))
            assert first["id"] == second["id"]
            listed = json.loads(await agent._run_tool("graph_list", {}))
            assert first["id"] in [g["id"] for g in listed["graphs"]]
            print(
                json.dumps({"graph_id": first["id"], "idempotent_create": True, "agent_list": True})
            )
            return
        graph_id = inputs["graph_id"]
        for _ in range(75):
            status = json.loads(await graph_provisioning.status(graph_id))
            if status["state"] == "ready":
                break
            await asyncio.sleep(2)
        else:
            raise AssertionError("Real Neo4j instance did not become ready")
        if inputs["phase"] == "exercise":
            write_args = {
                "graph_id": graph_id,
                "cypher": "CREATE (n:ControlPlaneProbe {marker: $marker}) RETURN n.marker AS marker",
                "params": {"marker": inputs["run_id"]},
                "request_id": str(uuid.uuid5(uuid.UUID(inputs["run_id"]), "write")),
            }
            written = await agent._run_tool("graph_write", write_args)
            if settings.resource_api_enabled:
                repeated = await agent._run_tool("graph_write", write_args)
                assert repeated == written, "Same-key write must return its recorded outcome"
            assert inputs["run_id"] in written, written
            if settings.resource_api_enabled:
                recovered = json.loads(
                    await agent._run_tool(
                        "resource_recover",
                        {
                            "resource_id": graph_id,
                            "request_id": str(uuid.uuid5(uuid.UUID(inputs["run_id"]), "recover")),
                        },
                    )
                )
                for _ in range(100):
                    if recovered["state"] not in {"requested", "running"}:
                        break
                    await asyncio.sleep(0.1)
                    recovered = json.loads(
                        await agent._run_tool(
                            "resource_status",
                            {
                                "resource_id": graph_id,
                                "operation_id": recovered["id"],
                            },
                        )
                    )
                assert recovered["state"] == "succeeded", recovered["state"]
        queried = await agent._run_tool(
            "graph_query",
            {
                "graph_id": graph_id,
                "cypher": "MATCH (n:ControlPlaneProbe) RETURN count(n) AS count",
                "params": {},
            },
        )
        assert "count=1" in queried, queried
        schema = await agent._run_tool("graph_schema", {"graph_id": graph_id})
        assert "ControlPlaneProbe" in schema, schema
        grants = {}
        for name, method, path, audience in [
            ("create", "POST", "/graphs", "rag-provisioner"),
            ("list", "GET", "/graphs", "rag-provisioner"),
            ("status", "GET", f"/graphs/{graph_id}", "rag-provisioner"),
            ("recover", "POST", f"/graphs/{graph_id}/recover", "rag-provisioner"),
            ("query", "POST", f"/graphs/{graph_id}/query", "managed-graph"),
            ("mutate", "POST", f"/graphs/{graph_id}/mutate", "managed-graph"),
            ("schema", "POST", f"/graphs/{graph_id}/schema", "managed-graph"),
            ("unknown", "POST", f"/graphs/{uuid.UUID(int=0)}/query", "managed-graph"),
        ]:
            request = httpx.Request(method, inputs["target"] + path)
            await task_grants.attach(request, audience, ctx)
            grants[name] = {k: request.headers[k] for k in ("authorization", "x-service-token")}
        # Captured privately by the parent and piped to the local probe. Never logged.
        print(
            json.dumps(
                {"graph_id": graph_id, "agent_query": True, "agent_schema": True, "grants": grants}
            )
        )


asyncio.run(main())
