"""Create, inspect, query and purge one marked collection using actual task grants."""

import asyncio
import json
import sys
import time
import uuid

from app import agent, resources, toolauthz
from app.config import settings
from app.context import RequestContext, bind

inputs = json.load(sys.stdin)
# Runs inside the bot container: production addresses and the bot's own workload key.
settings.link_url = inputs["identity_url"]
settings.graph_provisioner_url = inputs["target"]
settings.resource_api_enabled = True
settings.resource_collections_enabled = True
toolauthz.load_policy()
approved_purge = None


async def approve(prompt):
    detail = json.loads(prompt.detail)
    return (
        detail.get("kind") == "collection"
        and detail.get("name") == "Collection flow test " + inputs["run_id"]
        and detail.get("request_id") == inputs["run_id"]
    ) or detail == approved_purge


async def emit(*_):
    raise AssertionError("No publication in this bounded test")


async def main():
    global approved_purge
    ctx = RequestContext(
        google_email=inputs["identity"]["google_email"],
        discord_id=inputs["identity"]["discord_id"],
        channel_id="local-control-validation",
        thread_id="local-control-validation",
        tier="admin",
        role="datasci",
        is_admin=True,
        exec_preapproved=False,
        request_approval=approve,
        emit_file=emit,
    )
    name = "Collection flow test " + inputs["run_id"]
    with bind(ctx):
        args = {"kind": "collection", "name": name, "request_id": inputs["run_id"]}
        created = json.loads(await agent._run_tool("resource_create", args))
        resource = created["resource"]["id"]
        print(json.dumps({"resource_id": resource}), flush=True)
        try:
            repeated = json.loads(await agent._run_tool("resource_create", args))
            assert repeated["resource"]["id"] == resource
            deadline = time.monotonic() + 60
            operation = created["operation"]
            while operation["state"] in {"requested", "running"} and time.monotonic() < deadline:
                await asyncio.sleep(0.1)
                operation = await resources.request(
                    "GET",
                    "/v1/operations/" + operation["id"],
                    "operations.inspect",
                    resource_id=resource,
                )
            assert operation["state"] == "succeeded", operation["state"]
            info = json.loads(await agent._run_tool("collection_info", {"resource_id": resource}))
            assert info["points_count"] == 0 and info["limits"]["enabled"] is True
            result = json.loads(
                await agent._run_tool(
                    "collection_query",
                    {"resource_id": resource, "vector": [0.1] * info["dimension"], "limit": 3},
                )
            )
            assert result["points"] == []
            import httpx

            try:
                await resources.request(
                    "POST",
                    f"/v1/resources/{resource}/read",
                    "collection.query",
                    resource_id=resource,
                    body={
                        "operation": "collection_query",
                        "arguments": {"vector": [0.1], "limit": 3},
                    },
                )
                raise AssertionError("Wrong vector dimension accepted")
            except httpx.HTTPStatusError as error:
                assert error.response.status_code == 400
            print(
                json.dumps(
                    {
                        "idempotent_create": True,
                        "bounded_profile": True,
                        "empty_query_exact": True,
                        "dimension_refusal": True,
                    }
                ),
                flush=True,
            )
        finally:
            row = await resources.request(
                "GET", "/v1/resources/" + resource, "resources.inspect", resource_id=resource
            )
            assert row["name"] == name and row["owner"] == inputs["identity"]["principal_id"]
            approved_purge = {
                "resource_id": resource,
                "revision": row["revision"],
                "request_id": str(uuid.uuid5(uuid.UUID(inputs["run_id"]), "purge")),
            }
            result = json.loads(await agent._run_tool("resource_purge", approved_purge))
            deadline = time.monotonic() + 60
            while result["state"] in {"requested", "running"} and time.monotonic() < deadline:
                await asyncio.sleep(0.1)
                result = json.loads(
                    await agent._run_tool(
                        "resource_status", {"resource_id": resource, "operation_id": result["id"]}
                    )
                )
            assert result["state"] == "succeeded", result["state"]
            row = await resources.request(
                "GET", "/v1/resources/" + resource, "resources.inspect", resource_id=resource
            )
            assert row["state"] == "deleted"
            print(json.dumps({"purge": True, "tombstone": True}), flush=True)


asyncio.run(main())
