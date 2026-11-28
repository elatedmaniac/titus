"""Typed agent operations over the catalog; authority comes from resources.request."""

import json
import math
import uuid

import httpx

from . import resources
from .config import settings


def identifier(value):
    return str(uuid.UUID(value))


async def call(method, path, action, *, resource_id=None, body=None, key=None):
    try:
        result = await resources.request(
            method, path, action, resource_id=resource_id, body=body, key=key
        )
        return json.dumps(result)
    except (httpx.HTTPError, ValueError, KeyError, OSError):
        return "Resource request refused or unavailable. For a mutation, retry only with the same request_id and identical arguments."


async def listing():
    return await call("GET", "/v1/resources", "resources.list")


async def create(kind, name, request_id):
    if kind not in {"graph", "collection", "database"}:
        return "Unsupported resource kind."
    if kind == "collection" and not settings.resource_collections_enabled:
        return "Owned collections are not enabled."
    if kind == "database" and not settings.resource_postgres_enabled:
        return "Owned databases are not enabled."
    return await call(
        "POST",
        "/v1/resources",
        "resources.create",
        body={"kind": kind, "name": name},
        key=identifier(request_id),
    )


async def operations(resource_id):
    """The resource's operations you may see, newest first."""
    resource_id = identifier(resource_id)
    return await call(
        "GET",
        f"/v1/resources/{resource_id}/operations",
        "operations.inspect",
        resource_id=resource_id,
    )


async def status(resource_id, operation_id=None):
    resource_id = identifier(resource_id)
    return await call(
        "GET",
        "/v1/operations/" + identifier(operation_id)
        if operation_id
        else "/v1/resources/" + resource_id,
        "operations.inspect" if operation_id else "resources.inspect",
        resource_id=resource_id,
    )


async def mutate(resource_id, request_id, command, action):
    resource_id = identifier(resource_id)
    return await call(
        "POST",
        f"/v1/resources/{resource_id}/operations",
        action,
        resource_id=resource_id,
        body=command,
        key=identifier(request_id),
    )


async def recover(resource_id, request_id):
    return await mutate(resource_id, request_id, {"operation": "recover"}, "resources.recover")


async def purge(resource_id, revision, request_id):
    if type(revision) is not int or revision < 1:
        return "Use the current resource revision from resource_status."
    return await mutate(
        resource_id,
        request_id,
        {"operation": "delete", "arguments": {"revision": revision}},
        "resources.delete",
    )


async def collection_info(resource_id):
    resource_id = identifier(resource_id)
    return await call(
        "POST",
        f"/v1/resources/{resource_id}/read",
        "collection.inspect",
        resource_id=resource_id,
        body={"operation": "collection_inspect"},
    )


async def collection_query(resource_id, vector, limit=10):
    if (
        not isinstance(vector, list)
        or not 1 <= len(vector) <= 4096
        or any(
            type(v) not in {int, float} or not -3.4e38 <= v <= 3.4e38 or not math.isfinite(v)
            for v in vector
        )
        or type(limit) is not int
        or not 1 <= limit <= 100
    ):
        return "Use a finite vector matching the collection dimension and a limit from 1 to 100."
    resource_id = identifier(resource_id)
    return await call(
        "POST",
        f"/v1/resources/{resource_id}/read",
        "collection.query",
        resource_id=resource_id,
        body={"operation": "collection_query", "arguments": {"vector": vector, "limit": limit}},
    )


def _finite_vector(vector, dimension_limit=4096):
    return (
        isinstance(vector, list)
        and 1 <= len(vector) <= dimension_limit
        and all(
            type(v) in {int, float} and -3.4e38 <= v <= 3.4e38 and math.isfinite(v) for v in vector
        )
    )


UPSERT_BATCH = 128
DELETE_BATCH = 1024


async def collection_upsert(resource_id, points, request_id):
    """Durable point upsert; ids are UUID strings, payloads are objects."""
    if (
        not isinstance(points, list)
        or not 1 <= len(points) <= UPSERT_BATCH
        or any(
            not isinstance(p, dict)
            or set(p) - {"id", "vector", "payload"}
            or "id" not in p
            or not _finite_vector(p.get("vector"))
            or not isinstance(p.get("payload") or {}, dict)
            for p in points
        )
    ):
        return (
            f"Use 1 to {UPSERT_BATCH} points, each with a UUID id, a finite vector "
            "and an object payload."
        )
    try:
        normalized = [
            {"id": identifier(p["id"]), "vector": p["vector"], "payload": p.get("payload") or {}}
            for p in points
        ]
    except (ValueError, TypeError, AttributeError):
        return "Point ids must be UUID strings."
    if len({p["id"] for p in normalized}) != len(normalized):
        return "Point ids must be unique within one upsert."
    return await mutate(
        resource_id,
        request_id,
        {"operation": "collection_upsert", "arguments": {"points": normalized}},
        "collection.upsert",
    )


async def collection_delete_points(resource_id, ids, request_id):
    """Durable point deletion by UUID ids."""
    if not isinstance(ids, list) or not 1 <= len(ids) <= DELETE_BATCH:
        return f"Use 1 to {DELETE_BATCH} UUID point ids."
    try:
        ids = [identifier(i) for i in ids]
    except (ValueError, TypeError, AttributeError):
        return "Point ids must be UUID strings."
    return await mutate(
        resource_id,
        request_id,
        {"operation": "collection_delete_points", "arguments": {"ids": ids}},
        "collection.delete_points",
    )


async def operation_cancel(operation_id, resource_id):
    """Request cancellation; the recorded outcome comes from the executor, never assumed."""
    resource_id = identifier(resource_id)
    return await call(
        "POST",
        "/v1/operations/" + identifier(operation_id) + "/cancel",
        "operations.cancel",
        resource_id=resource_id,
    )


async def resource_permissions(resource_id):
    resource_id = identifier(resource_id)
    return await call(
        "GET",
        f"/v1/resources/{resource_id}/permissions",
        "permissions.list",
        resource_id=resource_id,
    )


async def _permission(method, resource_id, principal_id, revision, body=None):
    if type(revision) is not int or revision < 1:
        return "Use the current resource revision from resource_status."
    resource_id = identifier(resource_id)
    try:
        return json.dumps(
            await resources.request(
                method,
                f"/v1/resources/{resource_id}/permissions/{identifier(principal_id)}",
                "permissions.update",
                resource_id=resource_id,
                body=body,
                revision=revision,
            )
        )
    except (httpx.HTTPError, ValueError, KeyError, OSError):
        return (
            "Permission change refused or unavailable. Check the resource revision, "
            "the target's linked tier, and whether sharing is enabled."
        )


async def resource_share(resource_id, principal_id, role, revision):
    """Grant reader or writer; the target's global tier bounds the role."""
    if role not in {"reader", "writer"}:
        return "Role must be reader or writer."
    return await _permission("PUT", resource_id, principal_id, revision, {"role": role})


async def resource_unshare(resource_id, principal_id, revision):
    return await _permission("DELETE", resource_id, principal_id, revision)


# ── Approved dataset imports ───────────────────────────────────────────────────

IMPORT_UNAVAILABLE = (
    "Import request refused or unavailable. Plans need a ready destination you may write, "
    "sources staged in a session you belong to, and approval of the exact plan digest."
)


async def _import_call(method, path, action, resource_id, *, body=None, key=None):
    resource_id = identifier(resource_id)
    try:
        return json.dumps(
            await resources.request(
                method, path, action, resource_id=resource_id, body=body, key=key
            )
        )
    except (httpx.HTTPError, ValueError, KeyError, OSError):
        return IMPORT_UNAVAILABLE


async def import_plan(resource_id, sources, target, validation=None):
    """Build an immutable import plan; nothing is written until it is approved and executed."""
    if (
        not isinstance(sources, list)
        or not 1 <= len(sources) <= 16
        or any(
            not isinstance(s, dict) or set(s) - {"session", "name", "format"} or "name" not in s
            for s in sources
        )
        or not isinstance(target, dict)
        or len(target) != 1
        or not set(target) <= {"database", "graph", "collection"}
    ):
        return (
            "Provide 1 to 16 staged sources ({session, name[, format]}) and exactly one "
            "target of database, graph or collection."
        )
    body = {"destination": identifier(resource_id), "sources": sources, "target": target}
    if validation is not None:
        if not isinstance(validation, dict):
            return "Validation must be an object."
        body["validation"] = validation
    return await _import_call("POST", "/v1/imports/plans", "import.plan", resource_id, body=body)


async def import_list(resource_id):
    """Every import plan on a destination you may inspect, newest first."""
    return await _import_call(
        "GET", f"/v1/resources/{identifier(resource_id)}/imports", "import.inspect", resource_id
    )


async def import_status(plan_id, resource_id):
    return await _import_call(
        "GET", "/v1/imports/plans/" + identifier(plan_id), "import.inspect", resource_id
    )


async def import_approve(plan_id, digest, resource_id=None, destination_revision=None):
    """Bind approval to the plan digest and the destination's current revision."""
    if resource_id is None:
        return "Approval needs the destination resource_id from the plan."
    if not isinstance(digest, str) or len(digest) != 64:
        return "Quote the plan's 64-character digest exactly."
    plan_id = identifier(plan_id)
    if destination_revision is None:
        try:
            status = await resources.request(
                "GET",
                f"/v1/imports/plans/{plan_id}",
                "import.inspect",
                resource_id=identifier(resource_id),
            )
            destination_revision = status["destination"]["revision"]
        except (httpx.HTTPError, ValueError, KeyError, OSError, TypeError):
            return IMPORT_UNAVAILABLE
    if type(destination_revision) is not int or destination_revision < 1:
        return "Use the destination's current revision."
    return await _import_call(
        "POST",
        f"/v1/imports/plans/{plan_id}/approve",
        "import.approve",
        resource_id,
        body={"digest": digest, "destination_revision": destination_revision},
    )


async def import_execute(plan_id, resource_id, request_id):
    """Submit the approved plan as a durable operation; reuse request_id on retries."""
    return await _import_call(
        "POST",
        f"/v1/imports/plans/{identifier(plan_id)}/execute",
        "import.execute",
        resource_id,
        key=identifier(request_id),
    )


async def import_cancel(plan_id, resource_id):
    return await _import_call(
        "POST",
        f"/v1/imports/plans/{identifier(plan_id)}/cancel",
        "operations.cancel",
        resource_id,
    )


SQL_LIMIT = 32000
PARAMETER_LIMIT = 64


def _statement(sql, parameters):
    """Shape check only; the control plane's SQL gate and role privileges decide."""
    if not isinstance(sql, str) or not 1 <= len(sql) <= SQL_LIMIT:
        return None
    parameters = [] if parameters is None else parameters
    if (
        not isinstance(parameters, list)
        or len(parameters) > PARAMETER_LIMIT
        or any(
            not (isinstance(v, (str, int, float, bool)) or v is None)
            or (isinstance(v, float) and not math.isfinite(v))
            for v in parameters
        )
    ):
        return None
    return {"sql": sql, "parameters": parameters}


async def database_schema(resource_id):
    resource_id = identifier(resource_id)
    return await call(
        "POST",
        f"/v1/resources/{resource_id}/read",
        "database.schema",
        resource_id=resource_id,
        body={"operation": "database_schema"},
    )


async def database_query(resource_id, sql, parameters=None):
    """Parameterized read as the restricted reader role; bounded rows and bytes."""
    arguments = _statement(sql, parameters)
    if arguments is None:
        return (
            f"Use one SQL statement of at most {SQL_LIMIT} characters with up to "
            f"{PARAMETER_LIMIT} scalar parameters referenced as $1, $2, ..."
        )
    resource_id = identifier(resource_id)
    return await call(
        "POST",
        f"/v1/resources/{resource_id}/read",
        "database.query",
        resource_id=resource_id,
        body={"operation": "database_query", "arguments": arguments},
    )


async def database_mutate(resource_id, sql, parameters, request_id):
    """One durable INSERT/UPDATE/DELETE as the writer role; never retried automatically."""
    arguments = _statement(sql, parameters)
    if arguments is None:
        return (
            f"Use one SQL statement of at most {SQL_LIMIT} characters with up to "
            f"{PARAMETER_LIMIT} scalar parameters referenced as $1, $2, ..."
        )
    return await mutate(
        resource_id,
        request_id,
        {"operation": "database_mutate", "arguments": arguments},
        "database.mutate",
    )


PLAN_STEPS = {"create_table", "add_column", "create_index", "drop_table"}


async def database_plan(resource_id, plan, request_id):
    """Structured schema plan compiled to DDL by the control plane; approved as a whole."""
    steps = plan.get("steps") if isinstance(plan, dict) else None
    if (
        not isinstance(steps, list)
        or not 1 <= len(steps) <= 32
        or set(plan) != {"steps"}
        or any(
            not isinstance(step, dict) or len(step) != 1 or set(step) - PLAN_STEPS for step in steps
        )
    ):
        return (
            "Use a plan of 1 to 32 steps, each one of create_table, add_column, "
            "create_index or drop_table."
        )
    return await mutate(
        resource_id,
        request_id,
        {"operation": "database_schema_plan", "arguments": {"plan": plan}},
        "database.plan",
    )


async def database_backup(resource_id, request_id):
    return await mutate(
        resource_id, request_id, {"operation": "database_backup"}, "database.backup"
    )


async def database_restore(resource_id, backup_id, request_id):
    """Restores land in a separate empty database for validation, never in place."""
    try:
        backup_id = identifier(backup_id)
    except (ValueError, TypeError, AttributeError):
        return "Backup ids are UUID strings from database_backup."
    return await mutate(
        resource_id,
        request_id,
        {"operation": "database_restore", "arguments": {"backup_id": backup_id}},
        "database.restore",
    )
