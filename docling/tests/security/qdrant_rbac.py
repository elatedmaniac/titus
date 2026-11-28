"""Run only against a disposable Qdrant, with QDRANT_TEST_URL explicitly set."""

import os
import time
import httpx
import jwt

url = os.environ["QDRANT_TEST_URL"]
key = os.environ["QDRANT_TEST_KEY"]
client = httpx.Client(base_url=url, headers={"api-key": key})
for name in ("alice", "bob", "public"):
    response = client.put(
        "/collections/" + name, json={"vectors": {"size": 2, "distance": "Cosine"}}
    )
    assert response.status_code in (200, 409), response.text
    response = client.put(
        f"/collections/{name}/points?wait=true",
        json={"points": [{"id": 1, "vector": [1.0, 0.0], "payload": {"text": name}}]},
    )
    response.raise_for_status()
token = jwt.encode(
    {
        "exp": int(time.time()) + 120,
        "access": [
            {"collection": "alice", "access": "rw"},
            {"collection": "public", "access": "r"},
        ],
    },
    key,
    algorithm="HS256",
)
a = httpx.Client(base_url=url, headers={"api-key": token})
checks = [
    ("GET", "/collections/alice", None, 200),
    ("GET", "/collections/bob", None, 403),
    ("POST", "/collections/bob/points/scroll", {"limit": 1}, 403),
    ("POST", "/collections/bob/points", {"ids": [1]}, 403),
    ("POST", "/collections/bob/points/query", {"query": [1.0, 0.0]}, 403),
    ("GET", "/collections/bob/snapshots", None, 403),
    ("PUT", "/collections/public/points", {"points": [{"id": 2, "vector": [0.0, 1.0]}]}, 403),
    (
        "PUT",
        "/collections/alice/points?wait=true",
        {"points": [{"id": 2, "vector": [0.0, 1.0]}]},
        200,
    ),
    (
        "POST",
        "/collections/aliases",
        {"actions": [{"create_alias": {"collection_name": "bob", "alias_name": "alice_alias"}}]},
        403,
    ),
    ("DELETE", "/collections/alice", None, 403),
    ("POST", "/collections/public/points/scroll", {"limit": 1}, 200),
]
for method, path, body, expected in checks:
    r = a.request(method, path, json=body)
    assert r.status_code == expected, (method, path, r.status_code, r.text)
names = {x["name"] for x in a.get("/collections").json()["result"]["collections"]}
assert names == {"alice", "public"}, names
expired = jwt.encode(
    {"exp": int(time.time()) - 60, "access": [{"collection": "alice", "access": "rw"}]},
    key,
    algorithm="HS256",
)
assert client.get("/collections/alice", headers={"api-key": expired}).status_code in (401, 403)
assert client.get("/collections/alice", headers={"api-key": "invalid-token"}).status_code in (
    401,
    403,
)
print(f"{len(checks) + 3} Qdrant isolation checks passed")
