"""Quarantine review routes: curator-admin only, reasoned, audited; dedupe and job status."""

from _check import check_true, summary  # noqa: E402

import asyncio
import hashlib
import tempfile
import time
from pathlib import Path
from unittest.mock import Mock, patch

import httpx
from fastapi.testclient import TestClient

from app import authz, main, principals, scanner
from app.config import settings
from app.job_authority import admission
from app.jobs import IngestPipeline
from app.registry import Registry
from app.schemas import IngestOptions


def ok(condition, label):
    return check_true(label, condition)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


DIRTY = {"malicious": 5, "suspicious": 0, "harmless": 5, "undetected": 40}
CURATOR = "max@x.io"

root = Path(tempfile.mkdtemp())
keyfile = root / "vt-key"
keyfile.write_text("k" * 64)
verdicts = {}


def handler(request):
    digest = request.url.path.rsplit("/", 1)[-1]
    stats = verdicts.get(digest)
    if stats is None:
        return httpx.Response(404, json={"error": {"code": "NotFoundError"}})
    return httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": stats}}})


store = scanner.ScanStore(root / "scan.db")
service = scanner.ScanService(store, scanner.VTClient(httpx.MockTransport(handler)))
registry = Registry(root / "public")
vectors = Mock(collection="research-docs")
vectors.count_chunks.return_value = 0
pipeline = IngestPipeline(Mock(), Mock(), vectors, registry)

held_pdf = b"%PDF-1.7 unknown file for review"
dirty_pdf = b"%PDF-1.7 flagged by several engines"
verdicts[sha(dirty_pdf)] = DIRTY


async def prepare():
    await pipeline.start()
    jobs = {}
    for name, data in (("held.pdf", held_pdf), ("dirty.pdf", dirty_pdf)):
        mark = admission.set({"actor": CURATOR, "public": True, "authorized_ns": time.time_ns()})
        try:
            jobs[name] = await pipeline.submit(
                doc_id=sha(data)[:16], data=data, filename=name, options=IngestOptions()
            )
        finally:
            admission.reset(mark)
    await service.tick()
    return jobs


previous = scanner.SERVICE
scanner.SERVICE = service
try:
    with (
        patch.object(settings, "vt_scanning", "enforce"),
        patch.object(settings, "vt_api_key_file", keyfile),
        patch.object(settings, "workers", 0),
        patch.object(settings, "data_dir", root / "public"),
        patch.object(settings, "public_corpus_owner", CURATOR),
        patch.object(settings, "authz_enabled", True),
    ):
        authz.load_policy()
        jobs = asyncio.run(prepare())
        ok(registry.get_job(jobs["held.pdf"])["state"] == "held", "unknown binary held")
        ok(registry.get_job(jobs["dirty.pdf"])["state"] == "quarantined", "malicious parked")

        main.app.state.pipeline = pipeline
        main.app.state.registry = registry
        main.app.state.store = vectors
        main.app.dependency_overrides.update(
            {
                main.get_registry: lambda: registry,
                main.get_store: lambda: vectors,
                main.get_pipeline: lambda: pipeline,
            }
        )
        client = TestClient(main.app)

        def as_user(email, tier="admin"):
            return (
                patch.object(authz, "principal_of", return_value=email),
                patch.object(principals, "tier_of", return_value=tier),
            )

        def call(email, method, path, tier="admin", **kwargs):
            first, second = as_user(email, tier)
            with first, second:
                return client.request(method, path, **kwargs)

        held_sha, dirty_sha = sha(held_pdf), sha(dirty_pdf)

        # Job status carries the scan view.
        status_body = call(CURATOR, "GET", f"/jobs/{jobs['dirty.pdf']}").json()
        ok(status_body["state"] == "quarantined", "job state exposed")
        ok(status_body["scan"]["status"] == "quarantined", "scan status exposed")
        ok(status_body["scan"]["malicious"] == 5, "engine counts exposed")
        ok(status_body["scan"]["sha256"] == dirty_sha, "hash exposed")

        # Authorization: only the admin who is the curator may review.
        for email, tier in (("other-admin@x.io", "admin"), (CURATOR, "operator")):
            for method, path in (
                ("GET", "/quarantine"),
                ("GET", f"/quarantine/{held_sha}"),
                ("POST", f"/quarantine/{held_sha}/release"),
                ("POST", f"/quarantine/{held_sha}/deny"),
            ):
                response = call(
                    email, method, path, tier, json={"reason": "looked at it carefully"}
                )
                ok(response.status_code == 403, f"{email}/{tier} refused {method} {path}")
        ok(registry.get_job(jobs["held.pdf"])["state"] == "held", "refusals changed nothing")
        ok(
            call(CURATOR, "GET", "/quarantine", headers={"x-rag-scope": "private"}).status_code
            == 400,
            "review routes refuse the private scope",
        )

        listing = call(CURATOR, "GET", "/quarantine").json()
        ok(listing["total"] == 2, "both parked hashes listed")
        by_sha = {item["sha256"]: item for item in listing["items"]}
        ok(by_sha[dirty_sha]["status"] == "quarantined", "quarantined item")
        ok(by_sha[held_sha]["status"] == "held", "held item")
        ok(by_sha[held_sha]["submitted_by"] == CURATOR, "submitter shown")
        ok(
            call(CURATOR, "GET", "/quarantine?status=held").json()["total"] == 1,
            "status filter",
        )
        ok(call(CURATOR, "GET", "/quarantine/" + "z" * 64).status_code == 422, "bad hash 422")

        # Release rules.
        short = call(CURATOR, "POST", f"/quarantine/{held_sha}/release", json={"reason": "ok"})
        ok(short.status_code == 422, "reason under 10 characters refused")
        refused = call(
            CURATOR,
            "POST",
            f"/quarantine/{dirty_sha}/release",
            json={"reason": "I have reviewed this file"},
        )
        ok(refused.status_code == 409, "malicious release needs an override")
        brief = call(
            CURATOR,
            "POST",
            f"/quarantine/{dirty_sha}/release",
            json={"reason": "fine, trust me", "override_malicious": True},
        )
        ok(brief.status_code == 422, "override needs a 20+ character reason")
        ok(registry.get_job(jobs["dirty.pdf"])["state"] == "quarantined", "still parked")

        released = call(
            CURATOR,
            "POST",
            f"/quarantine/{held_sha}/release",
            json={"reason": "vendor datasheet, checked by hand"},
        )
        ok(released.status_code == 200, released.text)
        body = released.json()
        ok(body["released_jobs"] == [jobs["held.pdf"]] and body["decision_id"] >= 1, "released")
        ok(registry.get_job(jobs["held.pdf"])["state"] == "queued", "released job requeued")
        ok(pipeline.queue_depth == 1, "released job reaches the parse queue")
        detail = store.decisions(held_sha)[-1]
        ok(detail["actor"] == CURATOR and detail["decision"] == "released", "audit row")
        ok(call(CURATOR, "GET", f"/quarantine/{held_sha}").status_code == 404, "no longer parked")

        # A released hash offered again is admitted without a new review.
        ok(service.dedupe_admits(held_sha, "pdf", None) == (True, None), "release remembered")

        # Cached malicious bytes offered again: 409 with the verdict, before any job.
        registry.upsert_document(sha(dirty_pdf)[:16], filename="dirty.pdf")
        vectors.count_chunks.return_value = 3
        upload = call(
            CURATOR,
            "POST",
            "/documents",
            files={"file": ("dirty.pdf", dirty_pdf, "application/pdf")},
        )
        ok(upload.status_code == 409, upload.text)
        ok(upload.json()["detail"] == "quarantined", "409 detail")
        ok(upload.json()["scan"]["malicious"] == 5, "409 carries the verdict")
        vectors.count_chunks.return_value = 0

        # Deny purges and records.
        denied = call(
            CURATOR,
            "POST",
            f"/quarantine/{dirty_sha}/deny",
            json={"reason": "known malware sample, not research"},
        )
        ok(denied.status_code == 200, denied.text)
        ok(denied.json()["cancelled_jobs"] == [jobs["dirty.pdf"]], "deny cancels the job")
        ok(registry.get_job(jobs["dirty.pdf"])["state"] == "cancelled", "job cancelled")
        ok(not (root / "public" / "quarantine" / dirty_sha).exists(), "bytes purged")
        ok(store.decisions(dirty_sha)[-1]["decision"] == "denied", "deny audited")
        ok(call(CURATOR, "GET", "/quarantine").json()["total"] == 0, "queue empty")

        # Status and metrics.
        scan_state = call(CURATOR, "GET", "/scan/status").json()
        ok(scan_state["mode"] == "enforce" and scan_state["credential_ready"], "scan status")
        ok(scan_state["limits"]["minute"] == settings.vt_per_minute, "limits reported")
        metrics = client.get("/metrics").text
        for series in (
            'docling_vt_mode{mode="enforce"} 1',
            "docling_vt_credential_ready 1",
            'docling_vt_lookups_total{result="malicious"}',
            'docling_vt_quota_used{window="day"}',
            'docling_scan_parked_jobs{state="held"} 0',
            'docling_scan_decisions_total{decision="released",override="false"} 1',
            'docling_jobs{state="scanning"}',
        ):
            ok(series in metrics, f"metric {series}")
    asyncio.run(pipeline.stop())
finally:
    main.app.dependency_overrides.clear()
    scanner.SERVICE = previous
    store.close()
    registry._conn.close()

raise SystemExit(summary())
