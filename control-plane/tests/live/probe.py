"""Loopback-only negative probes using actual short-lived grants, never fake identities."""

import http.client
import json
import sys
import time
import uuid

inputs = json.load(sys.stdin)
graph_id = inputs["graph_id"]
grant = inputs["grants"]
results = []


def call(name, method, path, body, headers, expected):
    # run.py prepends _control.PROJECT_CA, which defines project_ca().
    client = http.client.HTTPSConnection("127.0.0.1", 8113, timeout=55, context=project_ca())  # noqa: F821
    raw = json.dumps(body) if not isinstance(body, str) else body
    started = time.monotonic()
    client.request(method, path, raw, {"content-type": "application/json", **headers})
    response = client.getresponse()
    output = response.read(65537).decode()
    client.close()
    results.append(
        {
            "case": name,
            "method": method,
            "path": path,
            "status": response.status,
            "response": output,
            "elapsed_ms": round(1000 * (time.monotonic() - started)),
        }
    )
    if response.status not in expected:
        print(json.dumps({"results": results, "failed": name}))
        raise SystemExit(1)
    try:
        return json.loads(output) if output else None
    except json.JSONDecodeError:
        return output


call(
    "duplicate_authorization",
    "GET",
    "/graphs",
    None,
    {**grant["list"], "Authorization": grant["list"]["authorization"]},
    {403},
)
call(
    "retry_payload_conflict",
    "POST",
    "/graphs",
    {"name": "different", "request_id": inputs["run_id"]},
    grant["create"],
    {409},
)
initial = call("baseline_registry", "GET", "/graphs", None, grant["list"], {200})
query = {"cypher": "MATCH (n) RETURN count(n) AS count", "params": {}}
for method, path, body in [
    ("GET", "/graphs", None),
    ("POST", "/graphs", {"name": "refused", "request_id": str(uuid.uuid4())}),
    ("GET", f"/graphs/{graph_id}", None),
    ("POST", f"/graphs/{graph_id}/recover", None),
    ("POST", f"/graphs/{graph_id}/schema", {}),
    ("POST", f"/graphs/{graph_id}/query", query),
    ("POST", f"/graphs/{graph_id}/mutate", query),
]:
    call("missing_credentials", method, path, body, {}, {403})
call("wrong_actor", "GET", "/graphs", None, {**grant["list"], "x-service-token": "invalid"}, {403})
bad = dict(grant["list"])
parts = bad["authorization"].split(".")
parts[2] = ("A" if parts[2][0] != "A" else "B") + parts[2][1:]
bad["authorization"] = ".".join(parts)
call("invalid_signature", "GET", "/graphs", None, bad, {403})
call("wrong_audience", "POST", f"/graphs/{graph_id}/query", query, grant["list"], {403})
call("wrong_action", "POST", f"/graphs/{graph_id}/mutate", query, grant["query"], {403})
call("wrong_resource", "POST", f"/graphs/{uuid.UUID(int=0)}/query", query, grant["query"], {403})
call(
    "unknown_owned_resource",
    "POST",
    f"/graphs/{uuid.UUID(int=0)}/query",
    query,
    grant["unknown"],
    {404},
)
call(
    "create_with_list_grant",
    "POST",
    "/graphs",
    {"name": "refused", "request_id": str(uuid.uuid4())},
    grant["list"],
    {403},
)
call(
    "forged_owner",
    "POST",
    "/graphs",
    {"name": "refused", "request_id": str(uuid.uuid4()), "owner": str(uuid.uuid4())},
    grant["create"],
    {422},
)
call(
    "path_in_name",
    "POST",
    "/graphs",
    {"name": "../../refused", "request_id": str(uuid.uuid4())},
    grant["create"],
    {422},
)
call(
    "duplicate_field",
    "POST",
    "/graphs",
    '{"name":"first","name":"second","request_id":"' + str(uuid.uuid4()) + '"}',
    grant["create"],
    {422},
)
call(
    "unexpected_url",
    "POST",
    f"/graphs/{graph_id}/query",
    {**query, "url": "http://127.0.0.1"},
    grant["query"],
    {422},
)
call("query_parameters", "GET", "/graphs?owner=other", None, grant["list"], {422})
call("encoded_traversal", "GET", "/graphs/%2e%2e%2fsecrets", None, grant["status"], {400, 404, 422})
call("oversized_create", "POST", "/graphs", " " * 4097, grant["create"], {413})
call(
    "read_cannot_delete",
    "POST",
    f"/graphs/{graph_id}/query",
    {"cypher": "MATCH (n) DETACH DELETE n", "params": {}},
    grant["query"],
    {403},
)
call(
    "read_cannot_create",
    "POST",
    f"/graphs/{graph_id}/query",
    {"cypher": "CREATE (:Unexpected)", "params": {}},
    grant["query"],
    {403},
)
call(
    "file_import_denied",
    "POST",
    f"/graphs/{graph_id}/query",
    {"cypher": "LOAD CSV FROM 'file:///etc/passwd' AS row RETURN row", "params": {}},
    grant["query"],
    {403},
)
value = call("data_unchanged", "POST", f"/graphs/{graph_id}/query", query, grant["query"], {200})
assert value["rows"] == [{"count": 1}], value
listed = call("registry_unchanged", "GET", "/graphs", None, grant["list"], {200})
assert listed == initial, listed
print(json.dumps({"results": results, "passed": len(results)}))
