"""End-to-end CRUD test for docling-ingest."""

import json
import os
import sys
import time

import httpx

BASE = "http://localhost:8090"
# The fixture: the Cedar paper (arXiv 2403.04651, 1.19 MB, 15 authors).
PAPER_URL = "https://arxiv.org/pdf/2403.04651"

passed, failed = 0, 0


def check(label: str, condition: bool, detail: str = "") -> None:
    global passed, failed
    if condition:
        passed += 1
        print(f"  [PASS] {label}" + (f" — {detail}" if detail else ""))
    else:
        failed += 1
        print(f"  [FAIL] {label}" + (f" — {detail}" if detail else ""))


def wait_for_job(client: httpx.Client, job_id: str, timeout: float = 600) -> dict:
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        job = client.get(f"{BASE}/jobs/{job_id}").json()
        if job["state"] != last:
            print(f"       … {job['state']}" + (f" ({job['detail']})" if job.get("detail") else ""))
            last = job["state"]
        if job["state"] in ("completed", "failed"):
            return job
        time.sleep(3)
    raise TimeoutError(f"job {job_id} did not finish in {timeout}s")


def main() -> int:
    # Every request now needs a principal (app/authz.py). The suite acts as the
    # first allowlisted user; the checks below prove the rules hold.
    ME = os.environ["INGEST_AUTHZ_AUTHORIZED"].split(",")[0].strip().lower()

    # HOW THIS SUITE IDENTIFIES ITSELF.
    _TOKENS = json.loads(os.environ.get("INGEST_TEST_TOKENS", "{}") or "{}")

    def hdr(email: str) -> dict:
        # Prefer the host-minted token; otherwise use the test email header.
        tok = _TOKENS.get(email)
        return {"Authorization": f"Bearer {tok}"} if tok else {"X-Auth-Email": email}

    ADMIN = (os.environ.get("INGEST_AUTHZ_ADMINS") or "").split(",")[0].strip().lower()
    client = httpx.Client(timeout=120, headers=hdr(ME))

    print("\n── 0. authorization is enforced by the service ──────────────")
    check("no principal → 401", httpx.get(f"{BASE}/documents", timeout=30).status_code == 401)
    check(
        "unknown principal → 403",
        httpx.get(f"{BASE}/documents", headers=hdr("nobody@nowhere.test"), timeout=30).status_code
        == 403,
    )
    _hz = httpx.get(f"{BASE}/healthz", timeout=30)
    _live = (_hz.json().get("selftest_live") or {}).get("status")
    # 503 WHILE THIS SUITE RUNS, by design: the live verdict is pending until
    # the suite reports, and "healthy" means "proved itself".
    check(
        "healthz needs no principal (200, or 503 only because this suite is pending)",
        _hz.status_code == 200 or (_hz.status_code == 503 and _live == "pending"),
    )

    print("\n── 1. health ────────────────────────────────────────────────")
    health = client.get(f"{BASE}/healthz").json()
    check(
        "service healthy apart from this pending verdict",
        health["status"] == "ok" or _live == "pending",
    )
    check("qdrant reachable", health["qdrant"] == "up", health["qdrant"])
    check("readyz", client.get(f"{BASE}/readyz").status_code == 200)
    print(f"       model={health['embedding_model']} dim={health['embedding_dim']}")

    print("\n── 2. ingest a research PDF from URL ────────────────────────")
    response = client.post(
        f"{BASE}/documents/url",
        json={"url": PAPER_URL},
        params={"force": "true"},
    )
    check(
        "accepted (202)",
        response.status_code == 202,
        f"got {response.status_code}: {response.text[:200]}",
    )
    accepted = response.json()
    doc_id = accepted["doc_id"]
    print(f"       doc_id={doc_id}")

    job = wait_for_job(client, accepted["job_id"])
    check("ingest completed", job["state"] == "completed", job.get("error") or "")
    if job["state"] != "completed":
        return 1
    full_chunks = job["chunks_indexed"]
    check("produced chunks", full_chunks > 10, f"{full_chunks} chunks")

    print("\n── 3. read ──────────────────────────────────────────────────")
    document = client.get(f"{BASE}/documents/{doc_id}").json()
    check("document listed", document["doc_id"] == doc_id)
    check(
        "chunk count matches job",
        document["num_chunks"] == full_chunks,
        f"{document['num_chunks']} vs {full_chunks}",
    )
    check(
        "page count captured", (document.get("num_pages") or 0) > 1, str(document.get("num_pages"))
    )

    listing = client.get(f"{BASE}/documents").json()
    check("appears in listing", any(d["doc_id"] == doc_id for d in listing["documents"]))

    markdown = client.get(f"{BASE}/documents/{doc_id}/markdown").text
    check("markdown artifact stored", len(markdown) > 5000, f"{len(markdown)} chars")
    check("tables survived parsing", "|" in markdown, "markdown table pipes present")

    print("\n── 4. search + citations ────────────────────────────────────")
    results = client.post(
        f"{BASE}/search",
        json={"query": "how are authorization policies validated and analyzed", "limit": 3},
    ).json()
    hits = results["hits"]
    check("search returned hits", len(hits) > 0, f"{len(hits)} hits")
    if hits:
        top = hits[0]
        check("hit has a score", top["score"] > 0, f"score={top['score']:.4f}")
        check(
            "hit carries page numbers",
            len(top["citation"]["pages"]) > 0,
            f"pages={top['citation']['pages']}",
        )
        check(
            "hit carries heading path",
            len(top["citation"]["headings"]) > 0,
            f"headings={top['citation']['headings'][:2]}",
        )
        print(f"       “{top['text'][:110].strip()}…”")

    print("\n── 5. content-addressed dedupe ──────────────────────────────")
    duplicate = client.post(f"{BASE}/documents/url", json={"url": PAPER_URL}).json()
    check("same bytes → same doc_id", duplicate["doc_id"] == doc_id)
    check("re-upload deduplicated", duplicate["deduplicated"] is True)

    print("\n── 6. update: re-parse into FEWER chunks (the reap) ─────────")
    # Re-parse only pages 1-3.
    response = client.put(f"{BASE}/documents/{doc_id}", json={"page_range": [1, 3]})
    check("re-ingest accepted", response.status_code == 202, f"got {response.status_code}")
    job = wait_for_job(client, response.json()["job_id"])
    check("re-ingest completed", job["state"] == "completed", job.get("error") or "")
    if job["state"] != "completed":
        return 1

    reduced = job["chunks_indexed"]
    check("re-parse produced fewer chunks", reduced < full_chunks, f"{reduced} < {full_chunks}")

    live = client.get(f"{BASE}/documents/{doc_id}").json()["num_chunks"]
    check(
        "NO STALE CHUNKS — qdrant count equals new parse",
        live == reduced,
        f"qdrant has {live}, new parse made {reduced}"
        + ("" if live == reduced else f" → {live - reduced} stale points survived the update!"),
    )

    chunks = client.get(f"{BASE}/documents/{doc_id}/chunks").json()["chunks"]
    runs = {c.get("ingest_run") for c in chunks}
    check("all chunks share one ingest_run", len(runs) == 1, f"{len(runs)} distinct runs")

    print("\n── 7. reconcile ─────────────────────────────────────────────")
    # Admin-only, and on the public corpus the curator rule (app/authz.py) applies
    # on top: only the configured public corpus owner may run a non-read action.
    # So the real reconcile is sent as ME, who the test env makes both curator and
    # admin; a contributor and a non-curator admin must each get 403.
    OTHER = next(
        (
            e.strip().lower()
            for e in os.environ["INGEST_AUTHZ_AUTHORIZED"].split(",")[1:]
            if e.strip()
        ),
        "",
    )
    if OTHER:
        check(
            "reconcile as non-admin → 403",
            client.post(f"{BASE}/admin/reconcile", headers=hdr(OTHER)).status_code == 403,
        )
    if ADMIN and ADMIN != ME:
        check(
            "reconcile as admin who is not the curator → 403",
            client.post(f"{BASE}/admin/reconcile", headers=hdr(ADMIN)).status_code == 403,
        )
    reconcile = client.post(f"{BASE}/admin/reconcile").json()
    check("registry agrees with qdrant", doc_id not in reconcile["orphaned_registry_rows"])
    print(
        f"       registry={reconcile['registry_documents']} qdrant={reconcile['qdrant_documents']}"
    )

    print("\n── 8. delete ────────────────────────────────────────────────")
    deleted = client.delete(f"{BASE}/documents/{doc_id}").json()
    check(
        "delete removed chunks",
        deleted["deleted_chunks"] == reduced,
        f"{deleted['deleted_chunks']} chunks",
    )
    check("delete removed artifacts", deleted["deleted_artifacts"] is True)
    check("document is gone", client.get(f"{BASE}/documents/{doc_id}").status_code == 404)

    residual = client.post(
        f"{BASE}/search",
        json={"query": "authorization policy language", "limit": 5, "doc_ids": [doc_id]},
    ).json()
    check("no residual vectors", len(residual["hits"]) == 0, f"{len(residual['hits'])} left behind")

    print("\n── 9. a failed parse leaves nothing behind ──────────────────")
    # submit() writes the original to disk and upserts the document row BEFORE parsing, so a
    # parse that fails used to leave a document with no chunks: invisible to search, listed by
    # GET /documents, holding its bytes forever.
    junk = client.post(
        f"{BASE}/documents",
        files={"file": ("not-a-document.zip", b"PK\x03\x04rubbish", "application/zip")},
    )
    check("a non-document is accepted for parsing", junk.status_code == 202, str(junk.status_code))
    if junk.status_code == 202:
        junk_id = junk.json()["doc_id"]
        junk_job = wait_for_job(client, junk.json()["job_id"])
        check("  ...and the job fails", junk_job["state"] == "failed", junk_job.get("state"))
        # The reap runs after the job row is written, so poll rather than
        # assuming the two land in the same instant.
        for _ in range(10):
            if client.get(f"{BASE}/documents/{junk_id}").status_code == 404:
                break
            time.sleep(0.5)
        check(
            "  ...and no document row survives it",
            client.get(f"{BASE}/documents/{junk_id}").status_code == 404,
        )
        listed = {d["doc_id"] for d in client.get(f"{BASE}/documents").json()["documents"]}
        check("  ...and it is not in the listing", junk_id not in listed)

    print(f"\n{'=' * 62}")
    print(f"  {passed} passed, {failed} failed")
    print(f"{'=' * 62}\n")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
