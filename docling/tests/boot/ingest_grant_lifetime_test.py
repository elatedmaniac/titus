"""Accepted jobs survive login expiry; revocation/cancellation still gate writes."""

from _check import check_true, expect, summary  # noqa: E402

import asyncio
import hashlib
import json
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from app.config import settings
from app.jobs import IngestPipeline
from app.job_authority import admission
from app.registry import Registry
from app.schemas import IngestOptions
from beepboop_security.delegation import PrincipalContext
from beepboop_security.task_http import BoundTask, current_grant


async def scenario(mode):
    start = time.time()
    clock = [start]
    alias = "owner@example.com"
    digest = hashlib.sha256(alias.encode()).hexdigest()
    context = PrincipalContext(
        "stable-user",
        "discord-bot",
        "task",
        "docling-ingest",
        frozenset({"ingest"}),
        "workspace:public",
        int(start) + 300,
        "grant",
    )
    grant = BoundTask(context, alias, int(start * 1_000_000_000))
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        projection = root / "revocations.json"
        state = {"version": 1, "cutoffs": {}, "job_cutoffs": {}}
        projection.write_text(json.dumps(state))
        registry = Registry(root / "registry")
        parser, embedder = Mock(), Mock()
        store = SimpleNamespace(
            collection="research-docs",
            client=SimpleNamespace(
                collection_exists=Mock(return_value=mode != "destination_deleted")
            ),
            replace_document=Mock(return_value=1),
            count_chunks=Mock(return_value=0),
        )
        embedder.embed_passages.return_value = [[0.0]]
        tier = ["admin"]
        pipeline = IngestPipeline(parser, embedder, store, registry)
        job_id = None

        def parse(*args, **kwargs):
            clock[0] += 901
            if mode == "cancel":
                registry.cancel_job(job_id, alias)
            elif mode == "demote":
                tier[0] = "reader"
            elif mode == "security_revoke":
                state["job_cutoffs"][digest] = int((start + 1) * 1_000_000_000)
                projection.write_text(json.dumps(state))
            elif mode == "missing_projection":
                projection.unlink()
            return SimpleNamespace(
                title="Synthetic",
                markdown="Synthetic",
                num_pages=1,
                chunks=[SimpleNamespace(embed_text="Synthetic")],
            )

        parser.parse.side_effect = parse
        with (
            patch("beepboop_security.task_http.time.time", side_effect=lambda: clock[0]),
            patch("app.principals.tier_of", side_effect=lambda alias: tier[0]),
            patch.object(settings, "public_corpus_owner", alias),
            patch.object(settings, "task_grants_required", True),
            patch("app.jobs.sanitize.sanitize"),
            patch.dict("os.environ", {"AUTH_REVOCATIONS_FILE": str(projection)}),
        ):
            token = admission.set(
                {"actor": alias, "public": mode != "private", "authorized_ns": grant.issued_ns}
            )
            bearer = current_grant.set(None if mode == "private" else grant)
            try:
                if mode == "expired_admission":
                    clock[0] += 901
                    try:
                        await pipeline.submit(
                            doc_id="test",
                            data=b"Synthetic",
                            filename="test.txt",
                            options=IngestOptions(),
                        )
                    except ValueError:
                        expect(registry.list_jobs() == [])
                        return
                    raise AssertionError("Expired admission accepted")
                job_id = await pipeline.submit(
                    doc_id="test", data=b"Synthetic", filename="test.txt", options=IngestOptions()
                )
            finally:
                current_grant.reset(bearer)
                admission.reset(token)
            manifest = registry.job_authorization(job_id)["manifest"]
            expect("token" not in manifest and "grant" not in manifest)
            # Ordinary /deauth revokes BOTH identity forms, but not accepted work.
            state["cutoffs"] = {
                digest: int((start + 1) * 1_000_000_000),
                hashlib.sha256(b"stable-user").hexdigest(): int((start + 1) * 1_000_000_000),
            }
            projection.write_text(json.dumps(state))
            if mode in {"queued", "restart", "budget"}:
                clock[0] += 901
            if mode == "input_changed":
                registry.original_path("test", "test.txt").write_text("changed")
            if mode == "destination_changed":
                store.collection = "another-collection"
            if mode == "budget":
                for _ in range(settings.job_max_attempts):
                    registry.job_attempt(job_id)
            if mode in {"restart", "budget"}:
                registry._conn.close()
                registry = Registry(root / "registry")
                pipeline = IngestPipeline(parser, embedder, store, registry)
                await pipeline.start()
            else:
                pipeline._workers = [asyncio.create_task(pipeline._worker(0))]
            try:
                await asyncio.wait_for(pipeline._queue.join(), timeout=10)
            finally:
                await pipeline.stop()
            job = registry.get_job(job_id)
            if mode in {
                "cancel",
                "demote",
                "security_revoke",
                "missing_projection",
                "input_changed",
                "destination_changed",
                "destination_deleted",
            }:
                check_true(job, job["state"] == "cancelled")
                store.replace_document.assert_not_called()
            elif mode == "budget":
                check_true(job, job["state"] == "failed")
                parser.parse.assert_not_called()
            else:
                check_true(job, job["state"] == "completed")
                store.replace_document.assert_called_once()
            registry._conn.close()


async def main():
    modes = [
        "long",
        "queued",
        "restart",
        "private",
        "cancel",
        "demote",
        "security_revoke",
        "missing_projection",
        "input_changed",
        "destination_changed",
        "destination_deleted",
        "expired_admission",
        "budget",
    ]
    for mode in modes:
        await scenario(mode)
    raise SystemExit(summary())


asyncio.run(main())
