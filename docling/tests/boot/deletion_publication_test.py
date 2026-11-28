"""Exercise both deletion orderings with actual competing publication locks."""

from _check import check_true, expect, summary  # noqa: E402

import asyncio
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
from unittest.mock import Mock, patch

from app.config import settings
from app.job_authority import admission
from app.jobs import IngestPipeline
from app.main import delete_document
from app.registry import Registry
from app.schemas import IngestOptions


async def scenario(delete_first):
    with tempfile.TemporaryDirectory() as directory:
        registry = Registry(Path(directory))
        store = SimpleNamespace(
            collection="synthetic",
            replace_document=Mock(return_value=1),
            delete_document=Mock(return_value=1),
            client=SimpleNamespace(collection_exists=Mock(return_value=True)),
        )
        parser, embedder = Mock(), Mock()
        parser.parse.return_value = SimpleNamespace(
            title="Synthetic",
            markdown="synthetic",
            num_pages=1,
            chunks=[SimpleNamespace(embed_text="synthetic")],
        )
        pipeline = IngestPipeline(parser, embedder, store, registry)
        entered, release = threading.Event(), threading.Event()
        real_save = registry.save_parsed

        def save(*args):
            if not delete_first:
                entered.set()
                if not release.wait(5):
                    raise TimeoutError("test did not release publication")
            return real_save(*args)

        def embed(*args):
            if delete_first:
                delete_document("test", registry, store)
            return [[0.0]]

        def competitor():
            # A different thread must be excluded throughout file publication.
            acquired = registry._lock.acquire(blocking=False)
            if acquired:
                registry._lock.release()
            return acquired

        embedder.embed_passages.side_effect = embed
        with (
            patch.object(settings, "public_corpus_owner", "owner@example.com"),
            patch("app.principals.tier_of", return_value="admin"),
            patch("app.jobs.sanitize.sanitize"),
            patch.object(registry, "save_parsed", side_effect=save),
        ):
            token = admission.set(
                {"actor": "owner@example.com", "public": True, "authorized_ns": 1}
            )
            try:
                job = await pipeline.submit(
                    doc_id="test", data=b"synthetic", filename="file.txt", options=IngestOptions()
                )
            finally:
                admission.reset(token)
            pipeline._workers = [asyncio.create_task(pipeline._worker(0))]
            try:
                if not delete_first:
                    expect(await asyncio.to_thread(entered.wait, 5))
                    check_true(
                        "Markdown publication escaped the deletion lock",
                        not await asyncio.to_thread(competitor),
                    )
                    deletion = asyncio.create_task(
                        asyncio.to_thread(delete_document, "test", registry, store)
                    )
                    release.set()
                    await asyncio.wait_for(deletion, 5)
                await asyncio.wait_for(pipeline._queue.join(), 5)
            finally:
                release.set()
                await pipeline.stop()
            expect(not registry.parsed_path("test").exists())
            expect(not registry.original_path("test", "file.txt").exists())
            expect(registry.get_document("test") is None)
            if delete_first:
                expect(registry.get_job(job)["state"] == "cancelled")
                store.replace_document.assert_not_called()
            else:
                store.replace_document.assert_called_once()
        registry._conn.close()


asyncio.run(scenario(True))
asyncio.run(scenario(False))
raise SystemExit(summary())
