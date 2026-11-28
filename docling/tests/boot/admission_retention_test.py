"""Denied and cancelled staging never publishes bytes or overwrites originals."""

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
from app.registry import Registry
from app.schemas import IngestOptions
from app.tenancy import Workspaces
from beepboop_security.task_http import current_grant


async def scenario(mode):
    with tempfile.TemporaryDirectory() as directory:
        registry = Registry(Path(directory))
        original = registry.original_path("test", "file.txt")
        if mode == "existing":
            original.write_bytes(b"accepted original")
        pipeline = IngestPipeline(Mock(), Mock(), SimpleNamespace(collection="synthetic"), registry)
        grant = SimpleNamespace(
            check=Mock(side_effect=[None, ValueError("expired")]),
            context=SimpleNamespace(principal_id="synthetic-principal"),
            issued_ns=1,
        )
        if mode == "initial":
            grant.check.side_effect = ValueError("expired")
        if mode in {"accepted", "full"}:
            grant.check.side_effect = None
        if mode == "full":
            pipeline._queue = asyncio.Queue(maxsize=1)
            pipeline._queue.put_nowait(None)
        token = admission.set({"actor": "owner@example.com", "public": True, "authorized_ns": 1})
        bound = current_grant.set(grant)
        entered, release = threading.Event(), threading.Event()
        stage = registry.stage_ingestion

        def staging(*args):
            stage(*args)
            if mode in {"cancel", "cancel_twice"}:
                entered.set()
                if not release.wait(5):
                    raise TimeoutError("test did not release staging")
            if mode == "io_error":
                raise OSError("synthetic staging failure")

        try:
            with (
                patch.object(settings, "task_grants_required", True),
                patch.object(registry, "stage_ingestion", side_effect=staging),
            ):
                task = asyncio.create_task(
                    pipeline.submit(
                        doc_id="test",
                        data=b"denied bytes",
                        filename="file.txt",
                        options=IngestOptions(),
                        evidence=("source.html", b"denied evidence", {}),
                    )
                )
                if mode in {"cancel", "cancel_twice"}:
                    expect(await asyncio.to_thread(entered.wait, 5))
                    task.cancel()
                    if mode == "cancel_twice":
                        await asyncio.sleep(0)
                        task.cancel()
                    release.set()
                try:
                    await task
                except (ValueError, OSError, RuntimeError, asyncio.CancelledError):
                    expect(mode != "accepted")
                else:
                    check_true("Denied staging was accepted", mode == "accepted")
            if mode == "accepted":
                expect(len(registry.list_jobs()) == 1)
                expect(original.read_bytes() == b"denied bytes")
                expect(len(list((registry.evidence / "test").iterdir())) == 2)
                expect(not list(registry.root.glob(".ingest-*")))
                return
            expect(registry.list_jobs() == [])
            expect(registry.get_document("test") is None)
            expect(not list(registry.evidence.iterdir()))
            expect(not list(registry.root.glob(".ingest-*")))
            if mode == "existing":
                expect(original.read_bytes() == b"accepted original")
            else:
                expect(not original.exists())
        finally:
            release.set()
            current_grant.reset(bound)
            admission.reset(token)
            registry._conn.close()


async def main():
    for mode in (
        "initial",
        "late",
        "existing",
        "cancel",
        "cancel_twice",
        "io_error",
        "full",
        "accepted",
    ):
        await scenario(mode)
    with tempfile.TemporaryDirectory() as directory:
        registry = Registry(Path(directory))
        registry.save_original("accepted", "file.txt", b"keep")
        stale = registry.root / ".ingest-interrupted"
        stale.mkdir()
        (stale / "original").write_bytes(b"unaccepted")
        pipeline = IngestPipeline(Mock(), Mock(), Mock(), registry)
        await pipeline.start()
        await pipeline.stop()
        expect(not stale.exists())
        expect(registry.original_path("accepted", "file.txt").read_bytes() == b"keep")
        registry._conn.close()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        registry = Registry(root / "private" / ("a" * 32))
        stale = registry.root / ".ingest-interrupted"
        stale.mkdir()
        (stale / "original").write_bytes(b"unaccepted private upload")
        registry._conn.close()
        spaces = Workspaces(
            SimpleNamespace(pipeline=SimpleNamespace(capacity=asyncio.Semaphore(1))), Mock(), Mock()
        )
        with patch.object(settings, "data_dir", root):
            await spaces.recover()
        expect(not stale.exists())
        expect(spaces.private == {})


asyncio.run(main())
raise SystemExit(summary())
