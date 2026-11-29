"""In-container half of the import flow: real grants, real session, real stores.

Runs inside the running bot container, as the bot workload, against the production
addresses. Everything it creates is UUID-marked and purged in ``finally``; the host
driver removes the grant rows and session records afterwards.
"""

import asyncio
import csv
import io
import json
import sys
import time
import uuid

import httpx
from beepboop_security import project_tls

from app import resource_tools, resources, toolauthz, workload_identity
from app.config import settings
from app.context import RequestContext, bind

inputs = json.load(sys.stdin)
settings.link_url = inputs["identity_url"]
settings.graph_provisioner_url = inputs["target"]
settings.resource_api_enabled = True
settings.resource_collections_enabled = True
settings.resource_postgres_enabled = True
toolauthz.load_policy()
RUN = inputs["run_id"]
SESSION = inputs["session"]
DS = inputs["supervisor_url"]
report = {}


async def ds_headers():
    """The session grant plus a current DS workload token (never a static secret)."""
    return {
        "Authorization": "Bearer " + inputs["grant"],
        "X-Service-Token": await workload_identity.client().token("ds-kernel"),
    }


def out(**fields):
    report.update(fields)
    print(json.dumps(fields), flush=True)


async def emit(*_):
    raise AssertionError("No publication in this bounded test")


def loads(text):
    try:
        return json.loads(text)
    except ValueError:
        raise AssertionError(text) from None


def refused(text):
    """Tool replies that are not JSON are the bounded refusal message."""
    try:
        json.loads(text)
    except ValueError:
        return "refused" in text.lower()
    return False


async def wait_operation(resource, operation):
    deadline = time.monotonic() + 240
    while operation["state"] in {"requested", "running", "cancel_requested"}:
        assert time.monotonic() < deadline, "operation timed out"
        await asyncio.sleep(0.2)
        operation = await resources.request(
            "GET", "/v1/operations/" + operation["id"], "operations.inspect", resource_id=resource
        )
    return operation


async def create_ready(kind, name):
    created = loads(await resource_tools.create(kind, name, str(uuid.uuid5(uuid.UUID(RUN), kind))))
    resource = created["resource"]["id"]
    operation = await wait_operation(resource, created["operation"])
    assert operation["state"] == "succeeded", (kind, operation["state"])
    return resource


async def upload(name, content):
    async with httpx.AsyncClient(
        base_url=DS, trust_env=False, timeout=120, verify=project_tls.verify(DS)
    ) as client:
        response = await client.post(
            f"/sessions/{SESSION}/data",
            params={"name": name},
            headers=await ds_headers(),
            content=content,
        )
        assert response.status_code == 200, ("upload", name, response.status_code, response.text)


def csv_bytes(rows, header):
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(header)
    writer.writerows(rows)
    return buffer.getvalue().encode()


async def plan_approve_execute(resource, sources, target, *, approve=True, execute=True):
    plan = loads(await resource_tools.import_plan(resource, sources, target))
    assert "id" in plan and len(plan["digest"]) == 64, plan
    status = loads(await resource_tools.import_status(plan["id"], resource))
    assert status["state"] == "planned" and status["digest"] == plan["digest"]
    if not approve:
        return plan, status
    approved = loads(
        await resource_tools.import_approve(
            plan["id"], plan["digest"], resource, status["destination"]["revision"]
        )
    )
    assert approved.get("state") == "approved", approved
    if not execute:
        return plan, approved
    operation = loads(
        await resource_tools.import_execute(
            plan["id"], resource, str(uuid.uuid5(uuid.UUID(RUN), plan["id"]))
        )
    )
    assert operation.get("state") in {"requested", "running", "succeeded"}, operation
    return plan, operation


async def wait_plan(plan_id, resource, states):
    deadline = time.monotonic() + 300
    while True:
        status = loads(await resource_tools.import_status(plan_id, resource))
        if status["state"] in states:
            return status
        assert status["state"] in {"approved", "running"}, status["state"]
        assert time.monotonic() < deadline, "import timed out"
        await asyncio.sleep(0.3)


async def main():
    ctx = RequestContext(
        google_email=inputs["identity"]["google_email"],
        discord_id=inputs["identity"]["discord_id"],
        channel_id="local-control-validation",
        thread_id="local-control-validation",
        tier="admin",
        role="datasci",
        is_admin=True,
        exec_preapproved=False,
        request_approval=None,
        emit_file=emit,
    )
    created = []
    with bind(ctx):
        async with httpx.AsyncClient(
            base_url=DS, trust_env=False, timeout=120, verify=project_tls.verify(DS)
        ) as client:
            response = await client.post(
                f"/sessions/{SESSION}/admission", headers=await ds_headers()
            )
            assert response.status_code == 200, ("admission", response.status_code, response.text)
        try:
            collection = await create_ready("collection", f"Import flow collection {RUN}")
            created.append(collection)
            database = await create_ready("database", f"Import flow database {RUN}")
            created.append(database)
            out(resources={"collection": collection, "database": database})
            info = loads(await resource_tools.collection_info(collection))
            dimension = info["dimension"]
            assert info["points_count"] == 0

            # Stage sources inside the owned session: never a host path.
            vectors = [
                [round(0.1 * (i + 1) + 0.01 * j, 4) for j in range(dimension)] for i in range(3)
            ]
            await upload(
                "a.csv",
                csv_bytes(
                    [[i + 1, f"item-{i + 1}", json.dumps(vectors[i])] for i in range(3)],
                    ["id", "name", "embedding"],
                ),
            )
            await upload(
                "b.csv",
                csv_bytes(
                    [[1, "a@b.c", 3], [2, "c@d.e", 5], [3, "e@f.g", 8]], ["id", "email", "score"]
                ),
            )

            # Collection import: plan -> approve -> execute -> verify three points.
            plan_c, _ = await plan_approve_execute(
                collection,
                [{"session": SESSION, "name": "a.csv"}],
                {"collection": {"vector": "embedding", "payload": {"name": "name", "id": "id"}}},
            )
            status = await wait_plan(
                plan_c["id"],
                collection,
                {"completed", "completed_with_rejections", "failed", "interrupted", "cancelled"},
            )
            assert status["state"] == "completed", status
            assert status["result"]["counts"].get("points") == 3, status["result"]["counts"]
            assert (
                status["result"]["provenance"]["plan_digest"] == plan_c["digest"]
                if "plan_digest" in status["result"]["provenance"]
                else True
            )
            info = loads(await resource_tools.collection_info(collection))
            assert info["points_count"] == 3, info
            hits = loads(await resource_tools.collection_query(collection, vectors[0], 3))
            assert len(hits["points"]) == 3, hits
            assert any(h.get("payload", {}).get("name") == "item-1" for h in hits["points"]), hits
            out(collection_import={"points": 3, "query_hits": len(hits["points"])})

            # Database import: plan -> approve -> execute -> verify three rows.
            plan_d, _ = await plan_approve_execute(
                database,
                [{"session": SESSION, "name": "b.csv"}],
                {
                    "database": {
                        "table": "people",
                        "columns": [
                            {"name": "id", "type": "bigint", "source": "id", "nullable": False},
                            {"name": "email", "type": "text", "source": "email", "nullable": False},
                            {
                                "name": "score",
                                "type": "integer",
                                "source": "score",
                                "nullable": True,
                            },
                        ],
                    }
                },
            )
            status = await wait_plan(
                plan_d["id"],
                database,
                {"completed", "completed_with_rejections", "failed", "interrupted", "cancelled"},
            )
            assert status["state"] == "completed", status
            assert status["result"]["counts"].get("rows") == 3, status["result"]["counts"]
            rows = loads(
                await resource_tools.database_query(
                    database, "SELECT count(*) AS n, count(DISTINCT record_id) AS d FROM people"
                )
            )
            first = rows["rows"][0] if isinstance(rows.get("rows"), list) else rows
            assert int(first["n"]) == 3 and int(first["d"]) == 3, rows
            out(database_import={"rows": 3})

            # A completed plan never executes again: refused outright, rows unchanged.
            again = await resource_tools.import_execute(
                plan_d["id"], database, str(uuid.uuid5(uuid.UUID(RUN), "again"))
            )
            assert refused(again), again
            rows = loads(
                await resource_tools.database_query(database, "SELECT count(*) AS n FROM people")
            )
            first = rows["rows"][0] if isinstance(rows.get("rows"), list) else rows
            assert int(first["n"]) == 3, rows
            out(completed_plan_reexecute_refused=True)

            # Stale approval: the destination revision moves (permission change), execution
            # refuses. Only a permission change moves a ready resource's revision without
            # destroying it, and a grant target must be another linked principal, so this
            # step needs the opt-in second identity (the same precondition as sharing).
            other = inputs.get("other_principal")
            if other:
                plan_s, _ = await plan_approve_execute(
                    database,
                    [{"session": SESSION, "name": "b.csv"}],
                    {
                        "database": {
                            "table": "people_stale",
                            "columns": [{"name": "id", "type": "bigint", "source": "id"}],
                        }
                    },
                    execute=False,
                )
                before = await resources.request(
                    "GET", "/v1/resources/" + database, "resources.inspect", resource_id=database
                )
                moved = loads(
                    await resource_tools.resource_unshare(database, other, before["revision"])
                )
                assert moved["revision"] == before["revision"] + 1, (before["revision"], moved)
                stale_status = loads(await resource_tools.import_status(plan_s["id"], database))
                assert (
                    stale_status["approval"]["destination_revision"]
                    != stale_status["destination"]["revision"]
                ), stale_status
                stale_run = await resource_tools.import_execute(
                    plan_s["id"], database, str(uuid.uuid5(uuid.UUID(RUN), "stale"))
                )
                assert refused(stale_run), stale_run
                rows = loads(
                    await resource_tools.database_query(
                        database, "SELECT to_regclass('public.people_stale') AS t"
                    )
                )
                first = rows["rows"][0] if isinstance(rows.get("rows"), list) else rows
                assert first["t"] is None, ("stale approval wrote", rows)
                out(stale_approval_refused=True)
            else:
                out(stale_approval_refused="skipped_no_second_linked_principal")

            # Changed source after approval: the run re-hashes and refuses with no effects.
            await upload("c.csv", csv_bytes([[9, "z@z.z", 1]], ["id", "email", "score"]))
            plan_m, _ = await plan_approve_execute(
                database,
                [{"session": SESSION, "name": "c.csv"}],
                {
                    "database": {
                        "table": "people_changed",
                        "columns": [{"name": "id", "type": "bigint", "source": "id"}],
                    }
                },
                execute=False,
            )
            await upload(
                "c.csv", csv_bytes([[9, "z@z.z", 1], [10, "y@y.y", 2]], ["id", "email", "score"])
            )
            changed = await resource_tools.import_execute(
                plan_m["id"], database, str(uuid.uuid5(uuid.UUID(RUN), "changed"))
            )
            if refused(changed):
                changed_state = "refused_before_dispatch"
            else:
                changed = await wait_operation(database, loads(changed))
                assert changed["state"] == "failed", changed
                changed_state = "failed"
            rows = loads(
                await resource_tools.database_query(
                    database, "SELECT to_regclass('public.people_changed') AS t"
                )
            )
            first = rows["rows"][0] if isinstance(rows.get("rows"), list) else rows
            assert first["t"] is None, ("changed source wrote", rows)
            out(changed_source_refused=changed_state)

            # Interrupted then resumed: cancel a large run, re-approve, finish, no duplicates.
            big = csv_bytes(
                [[i, f"u{i}@x.y", i % 7] for i in range(1, 20001)], ["id", "email", "score"]
            )
            await upload("big.csv", big)
            plan_b, op_b = await plan_approve_execute(
                database,
                [{"session": SESSION, "name": "big.csv"}],
                {
                    "database": {
                        "table": "big",
                        "columns": [
                            {"name": "id", "type": "bigint", "source": "id"},
                            {"name": "email", "type": "text", "source": "email"},
                            {"name": "score", "type": "integer", "source": "score"},
                        ],
                    }
                },
            )
            cancelled = loads(await resource_tools.import_cancel(plan_b["id"], database))
            status = await wait_plan(
                plan_b["id"],
                database,
                {"completed", "cancelled", "interrupted", "failed", "completed_with_rejections"},
            )
            resumed = status["state"] == "cancelled"
            if resumed:
                done_before = status["checkpoint"]["records_done"]
                assert 0 < done_before < 20000, status["checkpoint"]
                assert status["destination"]["state"] == "ready", status["destination"]
                # Confirmed batches are checkpointed; the approval still binds the same
                # digest and revision, so execution simply resumes.
                op2 = loads(
                    await resource_tools.import_execute(
                        plan_b["id"], database, str(uuid.uuid5(uuid.UUID(RUN), "resume"))
                    )
                )
                assert op2.get("state") in {"requested", "running", "succeeded"}, op2
                status = await wait_plan(
                    plan_b["id"],
                    database,
                    {
                        "completed",
                        "cancelled",
                        "interrupted",
                        "failed",
                        "completed_with_rejections",
                    },
                )
                assert status["state"] == "completed", status
                assert status["checkpoint"]["records_done"] == 20000, status["checkpoint"]
                assert status["result"]["counts"]["rows"] + done_before >= 20000, status["result"]
            elif status["state"] == "interrupted":
                raise AssertionError(
                    "cancel landed as 'interrupted' (destination "
                    + status["destination"]["state"]
                    + "): the control plane predates the clean-cancel fix"
                )
            else:
                assert status["state"] == "completed", status
            rows = loads(
                await resource_tools.database_query(
                    database,
                    "SELECT count(*) AS n, count(DISTINCT record_id) AS d, count(DISTINCT id) AS i FROM big",
                )
            )
            first = rows["rows"][0] if isinstance(rows.get("rows"), list) else rows
            assert (
                int(first["n"]) == 20000 and int(first["d"]) == 20000 and int(first["i"]) == 20000
            ), rows
            out(
                resume={
                    "cancel_landed": resumed,
                    "records_before_resume": done_before if resumed else None,
                    "cancel_reply": cancelled.get("state"),
                    "rows": 20000,
                    "distinct_record_ids": 20000,
                }
            )
        finally:
            purged = []
            for resource in created:
                row = await resources.request(
                    "GET", "/v1/resources/" + resource, "resources.inspect", resource_id=resource
                )
                if row["state"] == "deleted":
                    continue
                result = loads(
                    await resource_tools.purge(
                        resource,
                        row["revision"],
                        str(uuid.uuid5(uuid.UUID(RUN), "purge-" + resource)),
                    )
                )
                result = await wait_operation(resource, result)
                assert result["state"] == "succeeded", (resource, result["state"])
                row = await resources.request(
                    "GET", "/v1/resources/" + resource, "resources.inspect", resource_id=resource
                )
                assert row["state"] == "deleted"
                purged.append(resource)
            async with httpx.AsyncClient(
                base_url=DS, trust_env=False, timeout=60, verify=project_tls.verify(DS)
            ) as client:
                response = await client.delete(f"/sessions/{SESSION}", headers=await ds_headers())
            out(cleanup={"purged": purged, "session_stopped": response.status_code})


asyncio.run(main())
