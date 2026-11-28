"""The async ingest pipeline."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import hashlib
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, UTC
from pathlib import Path

from .config import settings
from .embedder import Embedder
from . import sanitize, scanner
from .job_authority import JobCancelled
from .parser import Parser
from .registry import Registry
from .schemas import IngestOptions, JobState
from .store import VectorStore

logger = logging.getLogger(__name__)


@dataclass
class IngestTask:
    job_id: str
    doc_id: str
    path: Path
    filename: str
    options: IngestOptions
    source: str | None = None
    content_type: str | None = None
    byte_size: int = 0
    started: float = field(default=0.0)
    manifest: dict | None = None


class IngestPipeline:
    def __init__(
        self,
        parser: Parser,
        embedder: Embedder,
        store: VectorStore,
        registry: Registry,
        capacity=None,
    ) -> None:
        self.parser = parser
        self.embedder = embedder
        self.store = store
        self.registry = registry
        self.capacity = capacity or asyncio.Semaphore(settings.workers)
        self._queue: asyncio.Queue[IngestTask] = asyncio.Queue(maxsize=settings.queue_size)
        self._workers: list[asyncio.Task[None]] = []
        self._stopping = threading.Event()
        # The malware gate (app/scanner.py) identifies this pipeline's jobs by workspace.
        self.scan_key = scanner.workspace_key(registry)
        # Manifest-less (scratch/test) tasks cannot be rebuilt from the registry.
        self._unmanaged: dict[str, IngestTask] = {}
        # Admitted jobs whose parse enqueue found the queue full; retried by drain_admitted().
        self._admit_backlog: set[str] = set()

    @property
    def _scan(self) -> scanner.ScanService | None:
        service = scanner.service()
        return service if service is not None and service.mode != "off" else None

    # ── lifecycle ────────────────────────────────────────────────────────────

    async def start(self) -> None:
        self.registry.discard_interrupted_staging()
        orphaned = self.registry.fail_interrupted_jobs()
        if orphaned:
            logger.warning("marked %d in-flight job(s) failed after restart", orphaned)
        self._stopping.clear()
        scan = scanner.service()
        if scan is not None:
            scan.register(self.scan_key, self)
        self._workers = [
            asyncio.create_task(self._worker(i), name=f"ingest-worker-{i}")
            for i in range(settings.workers)
        ]
        enforce = self._scan is not None and self._scan.mode == "enforce"
        for job in self.registry.recoverable_jobs():
            record = self.registry.job_authorization(job["job_id"])
            manifest = record["manifest"]
            if record["cancelled_by"]:
                self.registry.update_job(
                    job["job_id"], state="cancelled", error="cancelled before restart"
                )
                continue
            if record["attempts"] >= settings.job_max_attempts:
                self.registry.update_job(
                    job["job_id"], state="failed", error="restart retry budget exhausted"
                )
                continue
            if enforce and not self._recover_scan(job, manifest):
                continue  # waits for, or was parked by, the malware gate
            if job["state"] == JobState.SCANNING.value:
                # Gate switched off since: parse as before.
                self.registry.update_job(job["job_id"], state=JobState.QUEUED.value)
            await self._queue.put(self._task_from_manifest(job["job_id"], manifest))
        logger.info("started %d ingest worker(s)", settings.workers)

    def _task_from_manifest(self, job_id: str, manifest: dict) -> IngestTask:
        return IngestTask(
            job_id,
            manifest["doc_id"],
            self.registry.original_path(manifest["doc_id"], manifest["filename"]),
            manifest["filename"],
            IngestOptions.model_validate(manifest["options"]),
            source=manifest["source"],
            content_type=manifest["content_type"],
            byte_size=manifest["byte_size"],
            manifest=manifest,
        )

    def _recover_scan(self, job: dict, manifest: dict) -> bool:
        """Enforce mode at restart: True when the job may go straight to the parse queue."""
        scan = self._scan
        assert scan is not None
        job_id = job["job_id"]
        row = scan.store.row(self.scan_key, job_id)
        if row is not None and not row["monitor"] and row["status"] in scanner.ADMITTED:
            if job["state"] == JobState.SCANNING.value:
                self.registry.update_job(job_id, state=JobState.QUEUED.value)
            return True
        if row is not None and not row["monitor"] and row["status"] in scanner.PARKED:
            # Verdict landed while this (private) workspace was not loaded.
            self._park(job_id, row["status"], row["reason"] or row["status"], row["sha256"])
            return False
        if row is None or row["monitor"] or row["status"] != "pending":
            path = self.registry.original_path(manifest["doc_id"], manifest["filename"])
            try:
                kind = sanitize.sniff(path.read_bytes()[:8192], manifest["filename"])
            except OSError:
                kind = "unknown"
            scan.store.enqueue(
                self.scan_key,
                job_id,
                manifest["sha256"],
                doc_id=manifest["doc_id"],
                filename=manifest["filename"],
                kind=kind,
                actor=manifest.get("actor"),
                source_kind="recovered",
                priority=scanner.INTERACTIVE,
                monitor=False,
            )
            scan.wake()
        if job["state"] != JobState.SCANNING.value:
            self.registry.update_job(
                job_id, state=JobState.SCANNING.value, detail="malware hash check"
            )
        return False

    # ── malware gate callbacks (app/scanner.py) ──────────────────────────────

    def _parse_task(self, job_id: str) -> IngestTask | None:
        if job_id in self._unmanaged:
            return self._unmanaged.pop(job_id)
        record = self.registry.job_authorization(job_id)
        return self._task_from_manifest(job_id, record["manifest"]) if record else None

    def _enqueue_parse(self, job_id: str) -> None:
        task = self._parse_task(job_id)
        if task is None:
            return
        try:
            self._queue.put_nowait(task)
        except asyncio.QueueFull:
            # Stays `queued` with an admitted scan: drained on a later tick or restart.
            if task.manifest is None:
                self._unmanaged[job_id] = task
            self._admit_backlog.add(job_id)

    def drain_admitted(self) -> None:
        for job_id in list(self._admit_backlog):
            if self._queue.full():
                return
            self._admit_backlog.discard(job_id)
            job = self.registry.get_job(job_id)
            if job and job["state"] == JobState.QUEUED.value:
                self._enqueue_parse(job_id)

    def scan_admit(self, job_id: str) -> None:
        job = self.registry.get_job(job_id)
        if not job or job["state"] != JobState.SCANNING.value:
            return  # cancelled or already decided
        self.registry.update_job(job_id, state=JobState.QUEUED.value, detail="scan admitted")
        self._enqueue_parse(job_id)

    def scan_park(self, job_id: str, state: str, reason: str, sha256: str) -> None:
        job = self.registry.get_job(job_id)
        if not job or job["state"] != JobState.SCANNING.value:
            return
        self._park(job_id, state, reason, sha256)

    def _park(self, job_id: str, state: str, reason: str, sha256: str) -> None:
        job = self.registry.get_job(job_id)
        self.registry.update_job(job_id, state=state, detail=reason, error=reason)
        task = self._unmanaged.get(job_id)
        filename = task.filename if task else (job or {}).get("filename") or ""
        if job:
            self.registry.isolate_original(job["doc_id"], filename, sha256)

    def scan_release(self, job_id: str, sha256: str, *, check_only: bool = False) -> None:
        """Curator release. Raises JobCancelled when the submitter's authority lapsed."""
        job = self.registry.get_job(job_id)
        if not job or job["state"] not in scanner.PARKED:
            raise JobCancelled("job is no longer parked")
        record = self.registry.job_authorization(job_id)
        if record is not None:
            from .job_authority import check

            # Release never upgrades authority: the original submitter must still hold it.
            check(record["manifest"], self.registry, job_id, self.store.collection)
        if check_only:
            return
        filename = record["manifest"]["filename"] if record else job.get("filename") or ""
        self.registry.restore_original(job["doc_id"], filename, sha256)
        self.registry.update_job(
            job_id, state=JobState.QUEUED.value, detail="released by curator", error=None
        )
        self._enqueue_parse(job_id)

    def scan_deny(self, job_id: str, sha256: str, actor: str) -> bool:
        job = self.registry.get_job(job_id)
        if not job or job["state"] not in scanner.PARKED:
            return False
        self.registry.cancel_job(job_id, actor)
        self.registry.update_job(
            job_id,
            state=JobState.CANCELLED.value,
            error="denied by curator",
            finished_at=datetime.now(UTC).isoformat(),
        )
        self._unmanaged.pop(job_id, None)
        self.registry.purge_quarantined(sha256)
        try:
            indexed = self.store.count_chunks(job["doc_id"])
        except Exception:  # noqa: BLE001 - store unreachable: keep the row, stay safe
            return True
        if not indexed:
            self.registry.delete_artifacts(job["doc_id"], preserve_evidence=True)
            self.registry.delete_document(job["doc_id"])
        return True

    async def stop(self) -> None:
        self._stopping.set()
        for worker in self._workers:
            worker.cancel()
        await asyncio.gather(*self._workers, return_exceptions=True)
        self._workers.clear()

    @property
    def queue_depth(self) -> int:
        return self._queue.qsize()

    # ── submission ───────────────────────────────────────────────────────────

    async def submit(
        self,
        *,
        doc_id: str,
        data: bytes,
        filename: str,
        options: IngestOptions,
        source: str | None = None,
        content_type: str | None = None,
        evidence: tuple[str, bytes, dict] | None = None,
    ) -> str:
        """Persist the original, register the job, enqueue the work."""
        job_id = uuid.uuid4().hex
        from beepboop_security.task_http import current_grant
        from .job_authority import admission

        origin = admission.get()
        grant = current_grant.get()
        if grant is not None:
            grant.check()  # queue admission still requires a CURRENT request grant
        if settings.task_grants_required and origin is None:
            raise ValueError("Verified queue admission required")
        # A private staging directory keeps denied submissions from overwriting a previously
        # accepted original.
        with tempfile.TemporaryDirectory(prefix=".ingest-", dir=self.registry.root) as staged:
            directory = Path(staged)
            staging = asyncio.create_task(
                asyncio.to_thread(self.registry.stage_ingestion, directory, data, evidence)
            )
            try:
                await asyncio.shield(staging)
            except asyncio.CancelledError:
                # Repeated request cancellation must not cancel the staging task:
                # its thread can still be writing into this temporary directory.
                while not staging.done():
                    try:
                        await asyncio.shield(staging)
                    except asyncio.CancelledError:
                        continue
                    except Exception:  # noqa: BLE001 -- staging ended; the cancellation re-raises below
                        break
                with contextlib.suppress(Exception):
                    staging.result()
                raise
            scan = self._scan
            gate = scan is not None and scan.mode == "enforce"
            sha256 = hashlib.sha256(data).hexdigest()
            with self.registry._lock:
                if grant is not None:
                    grant.check()
                if not gate and self._queue.full():
                    raise RuntimeError("ingest queue is full; retry shortly")
                if scan is not None and scan.store.pending_count() >= settings.vt_max_pending:
                    raise RuntimeError("malware scan backlog is full; retry later")
                path = self.registry.publish_ingestion(directory, doc_id, filename)
                manifest = None
                if origin is not None:
                    manifest = {
                        "actor": origin["actor"],
                        "public": origin["public"],
                        "principal_id": grant.context.principal_id if grant else None,
                        "accepted_ns": time.time_ns(),
                        "collection": self.store.collection,
                        "authorized_ns": grant.issued_ns if grant else origin["authorized_ns"],
                        "doc_id": doc_id,
                        "filename": filename,
                        "sha256": sha256,
                        "options": options.model_dump(mode="json"),
                        "source": source,
                        "content_type": content_type,
                        "byte_size": len(data),
                    }
                    self.registry.accept_job(job_id, doc_id, filename, manifest)
                else:
                    self.registry.create_job(job_id, doc_id, JobState.QUEUED.value, filename)
                self.registry.upsert_document(
                    doc_id,
                    filename=filename,
                    title=options.title,
                    source=source,
                    content_type=content_type,
                    byte_size=len(data),
                    metadata=options.metadata,
                )
                if scan is not None:
                    where = scanner.origin.get()
                    scan.enqueue(
                        self.scan_key,
                        job_id,
                        sha256,
                        doc_id=doc_id,
                        filename=filename,
                        kind=sanitize.sniff(data, filename),
                        actor=origin["actor"] if origin else None,
                        source_kind=where["kind"],
                        priority=where["priority"],
                    )
                    if gate:
                        # Nothing is parsed until the gate admits it (scan_admit).
                        self.registry.update_job(
                            job_id, state=JobState.SCANNING.value, detail="malware hash check"
                        )
        task = IngestTask(
            job_id=job_id,
            doc_id=doc_id,
            path=path,
            filename=filename,
            options=options,
            source=source,
            content_type=content_type,
            byte_size=len(data),
            manifest=manifest,
        )
        if gate:
            if manifest is None:
                self._unmanaged[job_id] = task
            return job_id
        try:
            self._queue.put_nowait(task)
        except asyncio.QueueFull as exc:
            self.registry.update_job(
                job_id, state=JobState.FAILED.value, error="ingest queue is full"
            )
            raise RuntimeError("ingest queue is full; retry shortly") from exc

        return job_id

    async def resubmit(self, doc_id: str, options: IngestOptions) -> str:
        """Re-ingest from the stored original -- the update half of CRUD."""
        path = await asyncio.to_thread(self.registry.find_original, doc_id)
        if path is None:
            raise FileNotFoundError(f"no stored original for {doc_id}; re-upload the file")

        data = await asyncio.to_thread(path.read_bytes)
        existing = self.registry.get_document(doc_id) or {}
        return await self.submit(
            doc_id=doc_id,
            data=data,
            filename=existing.get("filename") or path.name,
            options=options,
            source=existing.get("source"),
            content_type=existing.get("content_type"),
        )

    # ── workers ──────────────────────────────────────────────────────────────

    async def _worker(self, index: int) -> None:
        while True:
            task = await self._queue.get()
            try:
                # to_thread keeps the event loop responsive: every stage below is blocking and
                # CPU-bound, and /healthz plus job polling must keep answering while a 300-page
                # PDF grinds through layout.
                async with self.capacity:
                    self._authorize(task)
                    self.registry.job_attempt(task.job_id)
                    credential = getattr(self.store, "credential", None)
                    if credential is not None:
                        await asyncio.to_thread(credential)
                    await asyncio.to_thread(self._process, task)
            except asyncio.CancelledError:
                raise
            except InterruptedError:
                pass  # persisted manifest is replayed after restart
            except JobCancelled as exc:
                self.registry.update_job(
                    task.job_id,
                    state="cancelled",
                    error=str(exc),
                    finished_at=datetime.now(UTC).isoformat(),
                )
            except Exception as exc:  # noqa: BLE001 - a bad document must not kill the worker
                logger.exception("job %s failed", task.job_id)
                self.registry.update_job(
                    task.job_id,
                    state=JobState.FAILED.value,
                    error=f"{type(exc).__name__}: {exc}",
                    finished_at=datetime.now(UTC).isoformat(),
                )
                self._reap_failed(task)
            finally:
                self._queue.task_done()

    def _reap_failed(self, task: IngestTask) -> None:
        """Undo what submit() created, when the parse produced nothing."""
        try:
            surviving = self.store.count_chunks(task.doc_id)
        except Exception:  # noqa: BLE001 - store unreachable: keep the row, stay safe
            logger.warning("could not check chunks for %s; leaving it in place", task.doc_id)
            return
        if surviving:
            logger.info(
                "keeping %s after a failed re-parse: %d chunk(s) still indexed",
                task.doc_id,
                surviving,
            )
            return
        try:
            # Failed derivatives are reaped; downloaded evidence is not. The
            # latter is what makes a parser failure reproducible.
            self.registry.delete_artifacts(task.doc_id, preserve_evidence=True)
            self.registry.delete_document(task.doc_id)
            logger.info("reaped %s: parse failed and nothing was indexed", task.doc_id)
        except Exception:  # noqa: BLE001
            logger.exception("could not reap %s after a failed parse", task.doc_id)

    def _authorize(self, task):
        if self._stopping.is_set():
            raise InterruptedError("Service stopping; job remains recoverable")
        if task.manifest is not None:
            from .job_authority import check

            check(task.manifest, self.registry, task.job_id, self.store.collection)

    def _process(self, task: IngestTask) -> None:
        """The blocking pipeline. Runs in a worker thread."""
        self._authorize(task)
        scan = self._scan
        if scan is not None:
            # Defence in depth: whatever enqueued it, an unadmitted job is never parsed.
            scan.require_admitted(self.scan_key, task.job_id)
        started = datetime.now(UTC)

        # 1. Parse ------------------------------------------------------------
        self.registry.update_job(
            task.job_id, state=JobState.PARSING.value, detail="docling conversion"
        )
        data = task.path.read_bytes()
        if task.manifest is not None and (
            hashlib.sha256(data).hexdigest() != task.manifest["sha256"]
            or task.options.model_dump(mode="json") != task.manifest["options"]
            or task.doc_id != task.manifest["doc_id"]
        ):
            raise JobCancelled("Accepted job input or options changed")

        # PRE-PARSE ADMISSION.
        sanitize.sanitize(data, task.filename)

        parsed = self.parser.parse(
            data,
            task.filename,
            ocr=task.options.ocr,
            table_mode=task.options.table_mode,
            max_pages=task.options.max_pages,
            page_range=task.options.page_range,
            # The parser resolves the EFFECTIVE title and sizes chunks against it, so the title
            # cannot push a chunk past the encoder's cap.
            title=task.options.title,
        )

        if not parsed.chunks:
            raise RuntimeError(
                "document produced no text chunks -- if this is a scanned PDF, retry with ocr=true"
            )

        self._authorize(task)
        self.registry.update_job(
            task.job_id,
            state=JobState.CHUNKING.value,
            detail=f"{len(parsed.chunks)} chunks",
        )

        # 2.
        title = parsed.title
        self.registry.update_job(task.job_id, state=JobState.EMBEDDING.value)
        vectors = self.embedder.embed_passages([c.embed_text for c in parsed.chunks])

        with self.registry._lock:
            # 3. Index ------------------------------------------------------------
            self.registry.update_job(task.job_id, state=JobState.INDEXING.value)
            ingest_run = uuid.uuid4().hex
            self._authorize(task)
            if task.manifest is not None and not self.store.client.collection_exists(
                self.store.collection
            ):
                raise JobCancelled("Destination collection was deleted")
            # Parsed files are publication too. Deletion/cancellation either wins
            # this lock first and denies the write, or removes it after commit.
            self.registry.save_parsed(task.doc_id, parsed.markdown)
            indexed = self.store.replace_document(
                doc_id=task.doc_id,
                chunks=parsed.chunks,
                vectors=vectors,
                ingest_run=ingest_run,
                base_payload={
                    "filename": task.filename,
                    "title": title,
                    "source": task.source,
                    "metadata": task.options.metadata,
                },
            )

            # 4. Record -----------------------------------------------------------
            self.registry.upsert_document(
                task.doc_id,
                filename=task.filename,
                title=title,
                source=task.source,
                content_type=task.content_type,
                num_pages=parsed.num_pages,
                num_chunks=indexed,
                byte_size=task.byte_size,
                ingest_run=ingest_run,
                embedding_model=settings.embedding_model,
                metadata=task.options.metadata,
            )
            # A feed item is stable across revisions, while doc_id is the clean content hash.
            article_id = task.options.metadata.get("article_id")
            if article_id:
                predecessors = self.registry.active_article_revisions(article_id, task.doc_id)
                for predecessor in predecessors:
                    self._authorize(task)
                    self.store.delete_document(predecessor)
                    self.registry.mark_superseded(predecessor, task.doc_id)
                if predecessors:
                    task.options.metadata["supersedes"] = predecessors
                    self.registry.upsert_document(task.doc_id, metadata=task.options.metadata)
            finished = datetime.now(UTC)
            self.registry.update_job(
                task.job_id,
                state=JobState.COMPLETED.value,
                detail=f"indexed {indexed} chunks in {(finished - started).total_seconds():.1f}s",
                chunks_indexed=indexed,
                error=None,
                finished_at=finished.isoformat(),
            )
        logger.info(
            "indexed %s (%s): %d chunks in %.1fs",
            task.doc_id,
            task.filename,
            indexed,
            (finished - started).total_seconds(),
        )
