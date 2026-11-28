"""End-to-end test against a disposable Docling with the synthetic test roster."""

import os
import time
import uuid
import httpx

client = httpx.Client(base_url=os.environ["DOCLING_TEST_URL"], timeout=60)
a = {"x-auth-email": "alice@example.com", "x-rag-scope": "private"}
b = {"x-auth-email": "bob@example.com", "x-rag-scope": "private"}
r = {"x-auth-email": "reader@example.com", "x-rag-scope": "private"}
public = {"x-auth-email": "alice@example.com"}


def ingest(headers, text):
    response = client.post(
        "/documents", headers=headers, files={"file": ("paper.md", text, "text/markdown")}
    )
    response.raise_for_status()
    body = response.json()
    if body["job_id"]:
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            job = client.get("/jobs/" + body["job_id"], headers=headers).json()
            if job["state"] == "completed":
                break
            assert job["state"] != "failed", job
            time.sleep(0.2)
        else:
            raise AssertionError("ingest timed out")
    return body


text = "# Private test\n\nCollection isolation protects secret research documents. Distinct namespaces keep original files, parsed markdown, metadata, job status, and embedded text separate for each verified identity.\n"
text += str(uuid.uuid4())
x = ingest(a, text)
assert client.get("/documents/" + x["doc_id"], headers=b).status_code == 404
assert client.get("/documents/" + x["doc_id"] + "/markdown", headers=b).status_code == 404
assert client.get("/documents/" + x["doc_id"] + "/chunks", headers=b).status_code == 404
assert client.get("/jobs/" + x["job_id"], headers=b).status_code == 404
assert (
    client.post(
        "/search",
        headers=b,
        json={"query": "secret research", "score_threshold": 0, "doc_ids": [x["doc_id"]]},
    ).json()["hits"]
    == []
)
y = ingest(b, text)
assert y["doc_id"] == x["doc_id"] and y["job_id"] and not y["deduplicated"]
z = ingest(public, text)
assert z["doc_id"] == x["doc_id"] and z["job_id"] and not z["deduplicated"]
assert (
    client.get("/documents/" + x["doc_id"], headers=a).json()["metadata"]["ingested_by"]
    == "alice@example.com"
)
assert (
    client.get("/documents/" + x["doc_id"], headers=b).json()["metadata"]["ingested_by"]
    == "bob@example.com"
)
assert (
    client.delete(
        "/documents/" + x["doc_id"], headers={"x-auth-email": "bob@example.com"}
    ).status_code
    == 403
)
assert (
    client.post(
        "/documents", headers=r, files={"file": ("paper.md", text, "text/markdown")}
    ).status_code
    == 403
)
hits = client.post(
    "/search",
    headers=b,
    json={"query": "secret research", "score_threshold": 0, "doc_ids": [x["doc_id"]]},
).json()["hits"]
assert hits and all(h["citation"]["doc_id"] == x["doc_id"] for h in hits)
assert client.delete("/documents/" + x["doc_id"], headers=b).status_code == 200
assert client.get("/documents/" + x["doc_id"], headers=b).status_code == 404
assert client.get("/documents/" + x["doc_id"], headers=a).status_code == 200
assert (
    client.get(
        "/documents/" + x["doc_id"], headers={"x-auth-email": "reader@example.com"}
    ).status_code
    == 200
)
print("16 end-to-end private RAG checks passed")
