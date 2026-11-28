"""docling-ingest — document parsing and vector-store CRUD."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import time
from contextlib import asynccontextmanager
from typing import Annotated, Any, Literal

import httpx
from fastapi import (
    Body,
    Depends,
    FastAPI,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
    status,
)
from fastapi import Path as Path_
from fastapi.responses import JSONResponse, PlainTextResponse

from . import authz, extract, sanitize, selfcheck, selftest, tickets, principals
from . import cite, scanner, tenancy, ticket_index
from .job_authority import JobCancelled
from .config import settings
from .embedder import Embedder
from .fetch import FetchResult, UnsafeURLError, fetch_document, fetch_url
from .jobs import IngestPipeline
from .parser import Parser
from .registry import Registry
from .schemas import (
    Citation,
    DeleteResult,
    DenyRequest,
    DenyResult,
    DocumentList,
    DocumentSummary,
    ExtractRequest,
    ExtractResponse,
    FeedPreviewRequest,
    FeedPreviewResponse,
    HealthResponse,
    IngestOptions,
    IngestUrlRequest,
    JobAccepted,
    JobState,
    JobStatus,
    QuarantineDecision,
    QuarantineDetail,
    QuarantineItem,
    QuarantineList,
    ReconcileResult,
    ReleaseRequest,
    ReleaseResult,
    SearchHit,
    SearchRequest,
    SearchResponse,
    TicketSearchRequest,
    TicketSearchResponse,
    WorkCheckpointRequest,
    WorkCloseProposalRequest,
    WorkCloseRequest,
    WorkItem,
    WorkNoteRequest,
    WorkOpenRequest,
    WorkReopenRequest,
)
from .store import VectorStore, compute_doc_id
from .registry import DOC_ID

# Route-level twin of registry.segment: one path segment, refused before any handler.
DOC_ID_PATTERN = f"^{DOC_ID.pattern}$"

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("docling-ingest")

VERSION = "1.0.0"


@asynccontextmanager
async def lifespan(app: FastAPI):
    if not settings.task_grants_required and not selfcheck.scratch(settings.data_dir):
        raise RuntimeError("Legacy grant bypass is restricted to scratch tests")
    # Workload tokens verify against the signer key; a static actor secret is optional.
    if settings.task_grants_required and not settings.agent_token_public_key:
        raise RuntimeError("Task grant and workload token verifier key required")
    authz.load_policy()
    # Invariants this service must satisfy to be worth serving.
    selfcheck.run()
    # The independent restatements -- the suites under tests/boot -- in the same posture: a
    # container that fails its own tests does not come up. /healthz reports their result, not
    # merely that this process answers.
    app.state.selftest = selfcheck.suites()
    authz.startup_warning()
    # Models load here, not on first request: a cold container should fail at startup if
    # something is wrong, and the Docker healthcheck's 60s start_period exists to cover this.
    logger.info("initialising docling-ingest")
    # One malware hash gate for every workspace; pipelines register on start().
    scanner.SERVICE = scanner.ScanService(scanner.ScanStore(settings.data_dir / "scan.db"))
    registry = Registry()
    embedder = Embedder()
    parser = Parser()
    store = VectorStore(token_provider=tenancy.Credential() if settings.provisioner_url else None)
    store.ensure_collection()
    ingest_store = (
        VectorStore(token_provider=tenancy.Credential(settings.public_corpus_owner, "public", True))
        if settings.provisioner_url
        else store
    )

    pipeline = IngestPipeline(
        parser=parser, embedder=embedder, store=ingest_store, registry=registry
    )
    await pipeline.start()

    app.state.registry = registry
    app.state.embedder = embedder
    app.state.store = store
    app.state.pipeline = pipeline
    app.state.workspaces = tenancy.Workspaces(
        tenancy.Workspace(registry, store, pipeline), parser, embedder
    )
    if settings.provisioner_url:
        await app.state.workspaces.recover()
    scanner.SERVICE.backfill_handler = _backfill_outcome
    scanner.SERVICE.start()
    # Semantic ticket index: its own low-priority task, never part of the ingest queue.
    app.state.ticket_store = None
    app.state.ticket_index = None
    ticket_stop = asyncio.Event()
    ticket_task = None
    if settings.ticket_index_enabled:
        ticket_store = VectorStore(
            collection=settings.work_collection,
            token_provider=tenancy.Credential() if settings.provisioner_url else None,
        )
        app.state.ticket_store = ticket_store
        app.state.ticket_index = ticket_index.TicketIndexer(
            store=ticket_store,
            embedder=embedder,
            checkpoint=ticket_index.Checkpoint(
                settings.data_dir / "ticket-index" / "checkpoint.json"
            ),
        )
        ticket_task = asyncio.create_task(app.state.ticket_index.run(ticket_stop))
    logger.info("ready — collection=%s model=%s", settings.collection, settings.embedding_model)

    # docling-test only (INGEST_SELFTEST_LIVE): the live suite against this listener once it
    # binds. /healthz answers 503 until it has passed, so `depends_on: service_healthy` and
    # `compose up --wait` wait for the proof rather than for the port.
    app.state.selftest_live = await selftest.live_later(
        selfcheck.TESTS / "live",
        prefix="INGEST_",
        port=8090,
        publish=lambda p: setattr(app.state, "selftest_live", p),
    )

    try:
        yield
    finally:
        ticket_stop.set()
        if ticket_task is not None:
            await asyncio.wait({ticket_task}, timeout=60)
        await scanner.SERVICE.stop()
        await app.state.workspaces.stop()
        await pipeline.stop()


app = FastAPI(
    title="docling-ingest",
    version=VERSION,
    description="Document parsing and Qdrant CRUD for PDFs and research articles.",
    lifespan=lifespan,
    dependencies=[Depends(authz.reject_unbound_approval)],
)


@app.middleware("http")
async def private_workspace(request: Request, call_next):
    # Browser requests retain independent Access JWT + Cedar admission. Any
    # service proof selects the mandatory task path; failure cannot fall back.
    if settings.task_grants_required and (
        request.headers.get("authorization") or request.headers.get("x-service-token")
    ):
        from beepboop_security.task_http import verify_request

        try:
            verify_request(
                request,
                key=settings.agent_token_public_key,
                audience="docling-ingest",
                actor_secret=settings.task_actor_token,
                # The scope each route declares (authz.grant), not a hand table.
                action=authz.operation(request.app, request.method, request.url.path),
                resource="workspace:{principal}"
                if request.headers.get("x-rag-scope") == "private"
                else "workspace:public",
            )
        except Exception as exc:  # noqa: BLE001 -- any verifier failure denies
            logger.warning(
                "task authorization denied %s %s err=%s",
                request.method,
                request.url.path,
                exc.__class__.__name__,
            )
            return JSONResponse({"detail": "Task authorization failed"}, status_code=401)
    scope = request.headers.get("x-rag-scope", "public")
    if scope not in {"public", "private"}:
        return JSONResponse({"detail": "unknown RAG scope"}, status_code=400)
    if scope == "private":
        # Never route internal tickets, extraction, health or metrics into a
        # user's workspace. No client-supplied owner or collection is accepted.
        path = request.url.path
        if not (
            path in {"/documents", "/search", "/jobs", "/admin/reconcile"}
            or path.startswith(("/documents/", "/jobs/"))
        ):
            return JSONResponse({"detail": "scope unsupported on this route"}, status_code=400)
        if not settings.provisioner_url:
            return JSONResponse({"detail": "private stores unavailable"}, status_code=503)
        try:
            email = authz.principal_of(request)
            if email == "anonymous":
                raise HTTPException(401, "verified identity required")
            request.state.workspace = await app.state.workspaces.get(email)
        except HTTPException as exc:
            return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
        except Exception:
            logger.exception("private workspace unavailable")
            return JSONResponse({"detail": "private workspace unavailable"}, status_code=503)
    from beepboop_security.task_http import current_approval, current_grant

    mark = current_grant.set(getattr(request.state, "task_grant", None))
    approval_mark = current_approval.set(getattr(request.state, "task_approval", None))
    from .job_authority import admission

    origin = None
    if request.method in {"POST", "PUT"} and request.url.path.startswith("/documents"):
        try:
            actor = authz.principal_of(request)
            if actor != "anonymous":
                origin = {
                    "actor": actor,
                    "public": scope != "private",
                    "authorized_ns": time.time_ns(),
                }
        except HTTPException as exc:
            current_grant.reset(mark)
            current_approval.reset(approval_mark)
            return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
    admitted = admission.set(origin)
    try:
        return await call_next(request)
    finally:
        admission.reset(admitted)
        current_grant.reset(mark)
        current_approval.reset(approval_mark)


# ── dependencies ─────────────────────────────────────────────────────────────


def get_registry(request: Request) -> Registry:
    return (
        request.state.workspace.registry
        if hasattr(request.state, "workspace")
        else app.state.registry
    )


def get_store(request: Request) -> VectorStore:
    if hasattr(request.state, "workspace"):
        return request.state.workspace.store
    if request.url.path.startswith("/work"):
        return app.state.store
    if (
        settings.provisioner_url
        and request.method not in {"GET", "HEAD"}
        and request.url.path != "/search"
    ):
        return app.state.pipeline.store
    return app.state.store


def get_pipeline(request: Request) -> IngestPipeline:
    return (
        request.state.workspace.pipeline
        if hasattr(request.state, "workspace")
        else app.state.pipeline
    )


def get_embedder() -> Embedder:
    return app.state.embedder


# ── metrics ──────────────────────────────────────────────────────────────────

# NO authz dependency, exactly as /healthz has none, and for the same reason: Prometheus cannot
# present an identity.
_LIVE_STATES = (
    "scanning",
    "queued",
    "parsing",
    "chunking",
    "embedding",
    "indexing",
    "cancel_requested",
    "held",
    "quarantined",
)
_TERMINAL_STATES = ("completed", "failed", "cancelled")


@app.get(
    "/metrics", response_class=PlainTextResponse, dependencies=[Depends(authz.grant(authz.PUBLIC))]
)
def metrics(registry: Annotated[Registry, Depends(get_registry)]) -> str:
    pipeline: IngestPipeline = app.state.pipeline
    snap = registry.metrics_snapshot()
    out = [
        "# HELP docling_up 1 when the service is serving.",
        "# TYPE docling_up gauge",
        "docling_up 1",
        "# HELP docling_queue_depth Ingest tasks waiting for a worker.",
        "# TYPE docling_queue_depth gauge",
        f"docling_queue_depth {pipeline.queue_depth}",
        "# HELP docling_queue_capacity Bounded queue size; depth at capacity means refusals.",
        "# TYPE docling_queue_capacity gauge",
        f"docling_queue_capacity {settings.queue_size}",
        "# HELP docling_workers Configured ingest workers.",
        "# TYPE docling_workers gauge",
        f"docling_workers {settings.workers}",
        "# HELP docling_documents Documents in the registry.",
        "# TYPE docling_documents gauge",
        f"docling_documents {snap['documents']}",
        "# HELP docling_pages Pages across all documents.",
        "# TYPE docling_pages gauge",
        f"docling_pages {snap['pages']}",
        "# HELP docling_empty_documents Documents that indexed zero passages.",
        "# TYPE docling_empty_documents gauge",
        f"docling_empty_documents {snap['empty_documents']}",
        "# HELP docling_jobs Jobs currently in flight, by state.",
        "# TYPE docling_jobs gauge",
    ]
    # Every state emitted, including the zeroes. A series that springs into
    # existence the moment something goes wrong is the one you cannot alert on.
    for state in _LIVE_STATES:
        out.append(f'docling_jobs{{state="{state}"}} {snap["jobs"].get(state, 0)}')
    out += [
        "# HELP docling_jobs_total Jobs that reached a terminal state, cumulative.",
        "# TYPE docling_jobs_total counter",
    ]
    for state in _TERMINAL_STATES:
        out.append(f'docling_jobs_total{{state="{state}"}} {snap["jobs"].get(state, 0)}')
    scan = scanner.service()
    if scan is not None:
        out += scan.metrics_lines()
    out += ticket_index.metrics_lines(getattr(app.state, "ticket_index", None))
    return "\n".join(out) + "\n"


# ── health ───────────────────────────────────────────────────────────────────


@app.get(
    "/healthz", response_model=HealthResponse, dependencies=[Depends(authz.grant(authz.PUBLIC))]
)
def healthz() -> HealthResponse:
    """Liveness AND the self-test verdict."""
    store: VectorStore = app.state.store
    body = HealthResponse(
        status="ok",
        qdrant="up" if store.healthy() else "down",
        collection=settings.collection,
        embedding_model=settings.embedding_model,
        embedding_dim=settings.embedding_dim,
        queue_depth=app.state.pipeline.queue_depth,
        version=VERSION,
        selftest=app.state.selftest,
        selftest_live=app.state.selftest_live,
    )
    if not selftest.healthy(app.state.selftest, app.state.selftest_live):
        body.status = "unhealthy"
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content=body.model_dump()
        )
    return body


@app.get("/readyz", dependencies=[Depends(authz.grant(authz.PUBLIC))])
def readyz(store: Annotated[VectorStore, Depends(get_store)]) -> dict[str, str]:
    """Readiness. Fails when Qdrant is unreachable, because ingest and search
    both hard-depend on it."""
    if not store.healthy():
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "qdrant unreachable")
    return {"status": "ready"}


# ── create ───────────────────────────────────────────────────────────────────


async def _read_upload(upload: UploadFile) -> bytes:
    """Stream the upload, aborting once it exceeds the limit rather than
    buffering an arbitrarily large body first."""
    chunks: list[bytes] = []
    total = 0
    while piece := await upload.read(1024 * 1024):
        total += len(piece)
        if total > settings.max_upload_bytes:
            raise HTTPException(
                status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                f"upload exceeds {settings.max_upload_bytes} bytes",
            )
        chunks.append(piece)
    return b"".join(chunks)


def _stamp_owner(options: IngestOptions, acting: str) -> IngestOptions:
    """Ownership is decided by the SERVICE from the authenticated principal."""
    options.metadata["ingested_by"] = acting
    return options


def _parse_options(raw: str | None) -> IngestOptions:
    if not raw:
        return IngestOptions()
    try:
        return IngestOptions.model_validate(json.loads(raw))
    except (json.JSONDecodeError, ValueError) as exc:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, f"invalid options: {exc}"
        ) from exc


async def _ingest(
    *,
    data: bytes,
    filename: str,
    options: IngestOptions,
    pipeline: IngestPipeline,
    registry: Registry,
    store: VectorStore,
    source: str | None,
    content_type: str | None,
    force: bool,
    evidence: tuple[str, bytes, dict[str, Any]] | None = None,
    idempotency_key: str | None = None,
    doc_id_override: str | None = None,
) -> JobAccepted:
    doc_id = doc_id_override or compute_doc_id(data)

    # Content-addressed dedupe.
    if not force:
        existing = registry.get_document(doc_id)
        reuse = bool(existing) and store.count_chunks(doc_id) > 0
        scan = scanner.service()
        if reuse and scan is not None and scan.mode == "enforce":
            # Indexed bytes skip the queue only with an admitting verdict, a curator
            # release, or because they predate the gate; otherwise they are rescanned.
            sha256 = hashlib.sha256(data).hexdigest()
            reuse, blocking = scan.dedupe_admits(
                sha256, sanitize.sniff(data, filename), existing.get("created_at")
            )
            if blocking is not None:
                raise ScanRefused(sha256, blocking)
        if reuse:
            if evidence is not None:
                await asyncio.to_thread(
                    registry.save_evidence, doc_id, evidence[0], evidence[1], evidence[2]
                )
            if idempotency_key:
                registry.remember_request(idempotency_key, "", doc_id)
            return JobAccepted(
                job_id="",
                doc_id=doc_id,
                state=JobState.COMPLETED,
                deduplicated=True,
            )

    try:
        job_id = await pipeline.submit(
            doc_id=doc_id,
            data=data,
            filename=filename,
            options=options,
            source=source,
            content_type=content_type,
            evidence=evidence,
        )
    except RuntimeError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc

    if idempotency_key:
        registry.remember_request(idempotency_key, job_id, doc_id)

    job = registry.get_job(job_id)
    return JobAccepted(
        job_id=job_id, doc_id=doc_id, state=JobState(job["state"]) if job else JobState.QUEUED
    )


class ScanRefused(Exception):
    """Cached malicious verdict for bytes offered again: 409 with the verdict."""

    def __init__(self, sha256: str, verdict: scanner.Verdict) -> None:
        super().__init__("quarantined")
        self.sha256, self.verdict = sha256, verdict


@app.exception_handler(ScanRefused)
async def scan_refused(request: Request, exc: ScanRefused):
    snapshot = exc.verdict.snapshot()
    return JSONResponse(
        status_code=status.HTTP_409_CONFLICT,
        content={
            "detail": "quarantined",
            "scan": {
                "status": "quarantined",
                "sha256": exc.sha256,
                **{k: v for k, v in snapshot.items() if k != "verdict"},
                "checked_at": scanner._iso(exc.verdict.checked_at),
                "queue_position": None,
                "eta_seconds": None,
                "reason": f"virustotal: {exc.verdict.malicious}/{exc.verdict.engines} "
                "engines flag malicious",
                "flags": [],
            },
        },
    )


def _scan_origin(kind: str, metadata: dict[str, Any] | None = None):
    """Mark where the bytes came from; feed items yield lookups to interactive work."""
    meta = metadata or {}
    if kind == "url" and (meta.get("channel_id") == "feeds" or meta.get("article_id")):
        return scanner.origin.set({"kind": "feed", "priority": scanner.FEED})
    return scanner.origin.set({"kind": kind, "priority": scanner.INTERACTIVE})


@app.post(
    "/documents",
    response_model=JobAccepted,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(authz.grant("ingest"))],
)
async def ingest_upload(
    acting: Annotated[str, Depends(authz.require("ingest"))],
    pipeline: Annotated[IngestPipeline, Depends(get_pipeline)],
    registry: Annotated[Registry, Depends(get_registry)],
    store: Annotated[VectorStore, Depends(get_store)],
    file: Annotated[UploadFile, File(description="PDF, DOCX, HTML, MD, JATS XML or LaTeX")],
    options: Annotated[str | None, Form(description="IngestOptions as a JSON string")] = None,
    force: Annotated[bool, Query(description="Re-ingest even if already indexed")] = False,
) -> JobAccepted:
    data = await _read_upload(file)
    if not data:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "empty upload")

    mark = _scan_origin("upload")
    try:
        return await _ingest(
            data=data,
            filename=file.filename or "document",
            options=_stamp_owner(_parse_options(options), acting),
            pipeline=pipeline,
            registry=registry,
            store=store,
            source=None,
            content_type=file.content_type,
            force=force,
        )
    finally:
        scanner.origin.reset(mark)


async def _fetch_for_route(url: str, max_bytes: int | None = None) -> tuple[bytes, str, str]:
    """`fetch_document`, with every failure mapped to a status the CALLER can act on."""
    try:
        return await fetch_document(url, max_bytes=max_bytes)
    except UnsafeURLError as exc:
        # 400, not 500: the caller gave us a URL we refuse to fetch.
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f"refusing to fetch: {exc}") from exc
    except httpx.HTTPStatusError as exc:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            f"the site answered HTTP {exc.response.status_code} for {url[:160]}",
        ) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            f"could not fetch {url[:160]}: {exc.__class__.__name__}",
        ) from exc
    except ValueError as exc:
        # fetch_document raises a bare ValueError for one thing only: the body
        # exceeded max_upload_bytes. The caller can pick a smaller document.
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, str(exc)) from exc


async def _fetch_detailed_for_route(
    url: str,
    max_bytes: int | None = None,
    *,
    etag: str | None = None,
    last_modified: str | None = None,
) -> FetchResult:
    try:
        return await fetch_url(url, max_bytes=max_bytes, etag=etag, last_modified=last_modified)
    except UnsafeURLError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f"refusing to fetch: {exc}") from exc
    except httpx.HTTPStatusError as exc:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            f"the site answered HTTP {exc.response.status_code} for {url[:160]}",
        ) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            f"could not fetch {url[:160]}: {exc.__class__.__name__}",
        ) from exc
    except ValueError as exc:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, str(exc)) from exc


@app.post(
    "/documents/url",
    response_model=JobAccepted,
    status_code=status.HTTP_202_ACCEPTED,
    # The approval pins the URL as the caller sent it, before HttpUrl normalizes it.
    dependencies=[Depends(authz.grant("ingest")), Depends(authz.bound_json("url"))],
)
async def ingest_url(
    acting: Annotated[str, Depends(authz.require("ingest"))],
    pipeline: Annotated[IngestPipeline, Depends(get_pipeline)],
    registry: Annotated[Registry, Depends(get_registry)],
    store: Annotated[VectorStore, Depends(get_store)],
    request: Annotated[IngestUrlRequest, Body()],
    force: Annotated[bool, Query()] = False,
) -> JobAccepted:
    if not settings.allow_url_ingest:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "URL ingestion is disabled")

    if request.idempotency_key:
        remembered = registry.request_result(request.idempotency_key)
        if remembered:
            job = registry.get_job(remembered["job_id"]) if remembered["job_id"] else None
            state = JobState(job["state"]) if job else JobState.COMPLETED
            return JobAccepted(
                job_id=remembered["job_id"],
                doc_id=remembered["doc_id"],
                state=state,
                deduplicated=not remembered["job_id"],
            )

    fetched = await _fetch_detailed_for_route(str(request.url))
    data, filename, content_type = fetched.body, fetched.filename, fetched.content_type
    evidence = None
    doc_id_override = None

    # ── the admission gate ──────────────────────────────────────────────── HTML ONLY.
    if _looks_like_html(data, content_type) and not request.skip_article_gate:
        try:
            art = extract.article(data, url=fetched.final_url)
        except extract.ExtractorUnavailable as exc:
            registry.quarantine(
                source=str(request.url),
                reason="article_extractor_unavailable",
                filename=filename,
                data=data,
                metadata={"fetched_at": fetched.fetched_at, "final_url": fetched.final_url},
            )
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                "quarantined: article_extractor_unavailable; retry after the extractor recovers",
            ) from exc
        if art is None:
            reason = extract.rejection_reason(data)
            registry.quarantine(
                source=str(request.url),
                reason=reason,
                filename=filename,
                data=data,
                metadata={"fetched_at": fetched.fetched_at, "final_url": fetched.final_url},
            )
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                f"quarantined: {reason}; no article found at this URL — it parses as navigation or boilerplate "
                "rather than a document, so it would enter the corpus as chunks that "
                "match searches and cite as a source. Pass skip_article_gate=true to "
                "ingest it anyway.",
            )
        # The real title and publication date, which docling cannot know: it names a document
        # after the file it was handed, which for a URL is a slug.
        if art.title and not (request.metadata or {}).get("title"):
            request.metadata = {**(request.metadata or {}), "title": art.title}
        if art.date:
            request.metadata = {**(request.metadata or {}), "published_at": art.date}
        raw_sha = hashlib.sha256(data).hexdigest()
        cleaned = art.markdown.encode("utf-8")
        clean_sha = hashlib.sha256(cleaned).hexdigest()
        # Equal syndicated text from two publishers must remain independently
        # citable, while the same publisher's chrome-only changes deduplicate.
        doc_id_override = hashlib.sha256(
            fetched.final_url.encode("utf-8") + b"\0" + cleaned
        ).hexdigest()
        request.metadata = {
            **(request.metadata or {}),
            "record_state": "accepted",
            "raw_sha256": raw_sha,
            "cleaned_sha256": clean_sha,
            "transformation_version": extract.ARTICLE_TRANSFORM_VERSION,
            "fetched_at": fetched.fetched_at,
            "fetch_final_url": fetched.final_url,
            "fetch_etag": fetched.etag,
            "fetch_last_modified": fetched.last_modified,
        }
        evidence = (
            filename,
            data,
            {
                "source_url": str(request.url),
                "final_url": fetched.final_url,
                "fetched_at": fetched.fetched_at,
                "content_type": content_type,
                "etag": fetched.etag,
                "last_modified": fetched.last_modified,
                "cleaned_sha256": clean_sha,
                "transformation_version": extract.ARTICLE_TRANSFORM_VERSION,
            },
        )
        data = cleaned
        filename = f"{filename.rsplit('.', 1)[0]}.md"
        content_type = "text/markdown"

    options = _stamp_owner(
        IngestOptions.model_validate(
            request.model_dump(exclude={"url", "skip_article_gate", "idempotency_key"})
        ),
        acting,
    )
    mark = _scan_origin("url", options.metadata)
    try:
        return await _ingest(
            data=data,
            filename=filename,
            options=options,
            pipeline=pipeline,
            registry=registry,
            store=store,
            source=str(request.url),
            content_type=content_type,
            force=force,
            evidence=evidence,
            idempotency_key=request.idempotency_key,
            doc_id_override=doc_id_override,
        )
    finally:
        scanner.origin.reset(mark)


# Pages of a PDF read by /extract before it stops: enough for a report's tables, bounded so a
# thousand-page scan costs seconds, not the minutes the ingest pipeline is allowed.
EXTRACT_PDF_PAGES = 60


def document_text(
    data: bytes, filename: str, content_type: str, max_chars: int, pages: str | None = None
) -> tuple[str | None, str]:
    """(kind, text) for a non-HTML body /extract can read as text: 'pdf', 'json', 'csv' or
    'text'; (None, '') for anything else (archives, images, binaries)."""
    ctype = (content_type or "").lower()
    name = (filename or "").lower()
    if sanitize.sniff(data) == "pdf" or "pdf" in ctype:
        return "pdf", _pdf_text(data, max_chars, pages)
    if sanitize.sniff(data) in {"zip", "gzip"}:
        return None, ""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("latin-1", errors="replace")
    if "\x00" in text[:4096]:
        return None, ""
    if "json" in ctype or name.endswith(".json") or text.lstrip()[:1] in {"{", "["}:
        try:
            parsed = json.loads(text)
        except ValueError:
            pass
        else:
            return "json", json.dumps(parsed, indent=1, ensure_ascii=False)[:max_chars]
    kind = (
        "csv"
        if "csv" in ctype or "tab-separated" in ctype or name.endswith((".csv", ".tsv"))
        else "text"
    )
    if kind == "text" and not (
        ctype.startswith("text/") or ctype.endswith(("/xml", "+xml")) or not ctype
    ):
        return None, ""
    return kind, text[:max_chars]


def _page_range(pages: str | None, total: int) -> tuple[int, int]:
    """1-based inclusive (first, last) from "42" or "40-45", clipped to the document and to
    EXTRACT_PDF_PAGES; the first pages when nothing is asked."""
    if not pages:
        return 1, min(total, EXTRACT_PDF_PAGES)
    first, _, last = pages.partition("-")
    lo = max(1, min(int(first), total))
    hi = max(lo, min(int(last or first), total, lo + EXTRACT_PDF_PAGES - 1))
    return lo, hi


def _pdf_text(data: bytes, max_chars: int, pages: str | None = None) -> str:
    """The text layer of a PDF's requested pages, or its first pages (no OCR, no table
    reconstruction: that is the parser's job), with a header saying how much of the
    document this is."""
    import pypdfium2 as pdfium

    try:
        pdf = pdfium.PdfDocument(data)
    except Exception as exc:  # noqa: BLE001 -- pdfium's error types are not a stable API
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, f"could not read the PDF: {exc}"
        ) from exc
    total = len(pdf)
    lo, hi = _page_range(pages, total)
    parts: list[str] = []
    size = 0
    shown = lo
    for i in range(lo - 1, hi):
        try:
            page_text = pdf[i].get_textpage().get_text_range()
        except Exception:  # noqa: BLE001 -- one unreadable page is not the document
            page_text = ""
        parts.append(f"--- page {i + 1} ---\n{page_text.strip()}")
        shown = i + 1
        size += len(parts[-1])
        if size >= max_chars:
            break
    span = f"{lo}-{shown}" if shown != lo else str(lo)
    head = (
        f"PDF, {total} page{'s' if total != 1 else ''}; text layer of page{'s' if shown != lo else ''} "
        f"{span} below (no OCR; tables read row by row). Other pages: call again with "
        'pages="N" or "N-M". For the whole document, searchable, ingest it with rag_ingest_url.'
    )
    return (head + "\n\n" + "\n\n".join(parts))[:max_chars]


def _looks_like_html(data: bytes, content_type: str) -> bool:
    """Content type first, bytes as the fallback -- a server that says nothing
    is common and is not a reason to skip the gate."""
    if content_type:
        return "html" in content_type.lower()
    return sanitize.sniff(data) == "html"


# ── work items ─────────────────────────────────────────────────────────────── Markdown in the
# `ticket-vault` volume, append-only from this side.


def _as_work_item(item: tickets.Item) -> WorkItem:
    return WorkItem(
        **item.frontmatter(),
        checkpoint=item.checkpoint,
        digest=item.digest(),
        close_proposal=item.close_proposal(),
        recent_notes=list(reversed(item.notes()))[:5],
    )


def _vault_http(exc: tickets.VaultError) -> HTTPException:
    """One mapping for every work route: 404 unknown id, 403 not owner or admin,
    409 state conflict, 422 invalid request."""
    if isinstance(exc, tickets.NotFound):
        return HTTPException(status.HTTP_404_NOT_FOUND, str(exc))
    if isinstance(exc, tickets.Forbidden):
        return HTTPException(status.HTTP_403_FORBIDDEN, str(exc))
    if isinstance(exc, tickets.Conflict):
        return HTTPException(status.HTTP_409_CONFLICT, str(exc))
    return HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc))


def _is_admin(acting: str) -> bool:
    return principals.tier_of(acting) == "admin"


WORK_MOVED = "Tickets moved to the control plane (/v1/tickets)."


def _work_writable() -> None:
    """After the control-plane cutover the vault is a read-only archive."""
    if settings.ticket_routes_retired:
        raise HTTPException(status.HTTP_410_GONE, WORK_MOVED)


_WRITE = [Depends(_work_writable)]


@app.post(
    "/work",
    response_model=WorkItem,
    status_code=status.HTTP_201_CREATED,
    dependencies=[*_WRITE, Depends(authz.grant("ingest"))],
)
def work_open(
    acting: Annotated[str, Depends(authz.require("ingest"))],
    request: Annotated[WorkOpenRequest, Body()],
) -> WorkItem:
    """Open a work item; one open item per thread, enforced under the vault lock."""
    try:
        item = tickets.open_item(
            requester=acting,
            summary=request.summary,
            exit_criteria=request.exit_criteria,
            success_definition=request.success_definition,
            category=request.category,
            constraints=request.constraints,
            hints=request.hints,
            thread=request.thread,
        )
    except tickets.VaultError as exc:
        # A duplicate is 409 with the existing id in the detail: the bot answers the
        # model with the item it already has rather than with an error.
        raise _vault_http(exc) from exc
    return _as_work_item(item)


@app.post(
    "/work/{item_id}/notes",
    response_model=WorkItem,
    dependencies=[*_WRITE, Depends(authz.grant("ingest"))],
)
def work_note(
    item_id: str,
    acting: Annotated[str, Depends(authz.require("ingest"))],
    request: Annotated[WorkNoteRequest, Body()],
) -> WorkItem:
    """Append one note under `## Agent log`. Never rewrites the body above it."""
    try:
        item = tickets.add_note(item_id, request.text, by=acting)
    except tickets.VaultError as exc:
        raise _vault_http(exc) from exc
    return _as_work_item(item)


@app.put(
    "/work/{item_id}/checkpoint",
    response_model=WorkItem,
    dependencies=[*_WRITE, Depends(authz.grant("ingest"))],
)
def work_checkpoint(
    item_id: str,
    acting: Annotated[str, Depends(authz.require("ingest"))],
    request: Annotated[WorkCheckpointRequest, Body()],
) -> WorkItem:
    """Append a checkpoint (current state) or, with `auto`, an automatic trace."""
    try:
        item = tickets.set_checkpoint(
            item_id,
            completed=request.completed,
            current_state=request.current_state,
            next_step=request.next_step,
            evidence=request.evidence,
            by=acting,
            auto=request.auto,
        )
    except tickets.VaultError as exc:
        raise _vault_http(exc) from exc
    return _as_work_item(item)


@app.post(
    "/work/{item_id}/close-proposal",
    response_model=WorkItem,
    dependencies=[*_WRITE, Depends(authz.grant("ingest"))],
)
def work_close_proposal(
    item_id: str,
    acting: Annotated[str, Depends(authz.require("ingest"))],
    request: Annotated[WorkCloseProposalRequest, Body()],
) -> WorkItem:
    """Record that the exit criteria look met; the owner or an admin confirms."""
    try:
        item = tickets.propose_close(
            item_id, by=acting, outcome=request.outcome, evidence=request.evidence
        )
    except tickets.VaultError as exc:
        raise _vault_http(exc) from exc
    return _as_work_item(item)


@app.post(
    "/work/{item_id}/close",
    response_model=WorkItem,
    dependencies=[*_WRITE, Depends(authz.grant("ingest"))],
)
def work_close(
    item_id: str,
    acting: Annotated[str, Depends(authz.require("ingest"))],
    request: Annotated[WorkCloseRequest, Body()],
) -> WorkItem:
    """Mark done and record commits. Only the item's owner or an admin."""
    try:
        item = tickets.close_item(
            item_id,
            by=acting,
            commits=request.commits,
            reason=request.reason,
            admin=_is_admin(acting),
        )
    except tickets.VaultError as exc:
        raise _vault_http(exc) from exc
    return _as_work_item(item)


@app.post(
    "/work/{item_id}/reopen",
    response_model=WorkItem,
    dependencies=[*_WRITE, Depends(authz.grant("ingest"))],
)
def work_reopen(
    item_id: str,
    acting: Annotated[str, Depends(authz.require("ingest"))],
    request: Annotated[WorkReopenRequest, Body()],
) -> WorkItem:
    """Reopen a closed item. Only the item's owner or an admin."""
    try:
        item = tickets.reopen_item(
            item_id, by=acting, reason=request.reason, admin=_is_admin(acting)
        )
    except tickets.VaultError as exc:
        raise _vault_http(exc) from exc
    return _as_work_item(item)


@app.get("/work/{item_id}", response_model=WorkItem, dependencies=[Depends(authz.grant("read"))])
def work_read(
    item_id: str,
    acting: Annotated[str, Depends(authz.require("read"))],
) -> WorkItem:
    item = tickets.read_item(item_id)
    if item is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"no such item {item_id!r}")
    return _as_work_item(item)


@app.get("/work", response_model=list[WorkItem], dependencies=[Depends(authz.grant("read"))])
def work_list(
    response: Response,
    acting: Annotated[str, Depends(authz.require("read"))],
    thread: Annotated[str, Query(max_length=200)] = "",
    open_only: Annotated[bool, Query()] = True,
    status_filter: Annotated[
        Literal["open", "proposed", "all"] | None, Query(alias="status")
    ] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
) -> list[WorkItem]:
    """The open item for a Discord thread, or a newest-first page of items.

    `status` (open, proposed, all) wins over the older `open_only` flag; the total
    before paging is in the X-Total-Count header.
    """
    if thread:
        item = tickets.for_thread(thread)
        return [_as_work_item(item)] if item else []
    chosen = status_filter or ("open" if open_only else "all")
    total, items = tickets.list_items(chosen, limit=limit, offset=offset)
    response.headers["X-Total-Count"] = str(total)
    return [_as_work_item(i) for i in items]


# ── extract: read a page WITHOUT ingesting it ────────────────────────────────


@app.post(
    "/feeds/preview",
    response_model=FeedPreviewResponse,
    dependencies=[Depends(authz.grant("read"))],
)
async def preview_feed(
    acting: Annotated[str, Depends(authz.require("read"))],
    request: Annotated[FeedPreviewRequest, Body()],
) -> FeedPreviewResponse:
    """Safely fetch a bounded feed, including conditional-request evidence."""
    fetched = await _fetch_detailed_for_route(
        str(request.url),
        max_bytes=4 * 1024 * 1024,
        etag=request.etag,
        last_modified=request.last_modified,
    )
    return FeedPreviewResponse(
        content_base64=base64.b64encode(fetched.body).decode("ascii"),
        content_type=fetched.content_type,
        status_code=fetched.status_code,
        final_url=fetched.final_url,
        fetched_at=fetched.fetched_at,
        etag=fetched.etag,
        last_modified=fetched.last_modified,
        body_sha256=fetched.sha256,
        not_modified=fetched.status_code == 304,
    )


@app.post("/extract", response_model=ExtractResponse, dependencies=[Depends(authz.grant("read"))])
async def extract_url(
    acting: Annotated[str, Depends(authz.require("read"))],
    request: Annotated[ExtractRequest, Body()],
) -> ExtractResponse:
    """Fetch a URL and return its article text."""
    data, filename, content_type = await _fetch_for_route(str(request.url))

    if not _looks_like_html(data, content_type):
        # A PDF, CSV or JSON body is read as text here, bounded by max_chars: the agent
        # gets a figure from a report or a dataset without a three-minute ingest. The
        # whole document, searchable, is still the ingest path.
        kind, text = await asyncio.to_thread(
            document_text, data, filename, content_type, request.max_chars, request.pages
        )
        if kind is None:
            raise HTTPException(
                status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                f"{content_type or 'this'} is not a web page, PDF, CSV or JSON document — "
                "to read a document, ingest it",
            )
        return ExtractResponse(
            url=str(request.url),
            text=text,
            title=filename or None,
            sitename=kind,
            found=bool(text.strip()),
        )
    art = extract.article(data, url=str(request.url))
    if art is None:
        return ExtractResponse(
            url=str(request.url),
            text="",
            title=None,
            date=None,
            author=None,
            sitename=None,
            found=False,
        )
    return ExtractResponse(
        url=str(request.url),
        text=art.text[: request.max_chars],
        title=art.title,
        date=art.date,
        author=art.author,
        sitename=art.sitename,
        found=True,
    )


# ── update ───────────────────────────────────────────────────────────────────


@app.put(
    "/documents/{doc_id}",
    response_model=JobAccepted,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(authz.grant("reingest")), Depends(authz.require("reingest"))],
)
async def reingest(
    doc_id: Annotated[str, Path_(pattern=DOC_ID_PATTERN)],
    pipeline: Annotated[IngestPipeline, Depends(get_pipeline)],
    registry: Annotated[Registry, Depends(get_registry)],
    options: Annotated[IngestOptions | None, Body()] = None,
) -> JobAccepted:
    """Re-parse the stored original with new options and atomically replace the     indexed chunks."""
    existing = registry.get_document(doc_id)
    if existing is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"unknown document {doc_id}")

    # Carry the document's identity forward.
    options = options or IngestOptions()
    prior = existing.get("metadata") or {}
    options.metadata = {**prior, **options.metadata}
    options.metadata["ingested_by"] = prior.get("ingested_by") or options.metadata.get(
        "ingested_by"
    )
    # The TITLE is carried forward for the same reason, and it was missed when the metadata bug
    # above was fixed.
    options.title = options.title or existing.get("title")

    mark = _scan_origin("reingest")
    try:
        job_id = await pipeline.resubmit(doc_id, options)
    except FileNotFoundError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    finally:
        scanner.origin.reset(mark)

    job = registry.get_job(job_id)
    return JobAccepted(
        job_id=job_id, doc_id=doc_id, state=JobState(job["state"]) if job else JobState.QUEUED
    )


# ── read ─────────────────────────────────────────────────────────────────────


def _with_citation(document: dict[str, Any]) -> dict[str, Any]:
    """Stamp the rendered citation onto a registry row."""
    meta = document.get("metadata") or {}
    return document | {
        "mla": cite.mla(
            meta,
            document.get("filename", ""),
            document.get("source"),
            document.get("title"),
        ),
        "short": cite.short(meta, document.get("filename", ""), document.get("title")),
    }


@app.get(
    "/documents",
    response_model=DocumentList,
    dependencies=[Depends(authz.grant("read")), Depends(authz.require("read"))],
)
def list_documents(
    registry: Annotated[Registry, Depends(get_registry)],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> DocumentList:
    total, documents = registry.list_documents(limit, offset)
    return DocumentList(
        total=total,
        limit=limit,
        offset=offset,
        documents=[DocumentSummary.model_validate(_with_citation(d)) for d in documents],
    )


@app.get(
    "/documents/{doc_id}",
    response_model=DocumentSummary,
    dependencies=[Depends(authz.grant("read")), Depends(authz.require("read"))],
)
def get_document(
    doc_id: Annotated[str, Path_(pattern=DOC_ID_PATTERN)],
    registry: Annotated[Registry, Depends(get_registry)],
    store: Annotated[VectorStore, Depends(get_store)],
) -> DocumentSummary:
    document = registry.get_document(doc_id)
    if document is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"unknown document {doc_id}")
    # Chunk count is read live from Qdrant -- it is the authority, and a stale
    # registry row should not misreport what is actually searchable.
    document["num_chunks"] = store.count_chunks(doc_id)
    return DocumentSummary.model_validate(_with_citation(document))


@app.get(
    "/documents/{doc_id}/chunks",
    dependencies=[Depends(authz.grant("read")), Depends(authz.require("read"))],
)
def get_document_chunks(
    doc_id: Annotated[str, Path_(pattern=DOC_ID_PATTERN)],
    store: Annotated[VectorStore, Depends(get_store)],
    limit: Annotated[int, Query(ge=1, le=5000)] = 1000,
) -> dict[str, Any]:
    chunks = store.get_chunks(doc_id, limit=limit)
    if not chunks:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"no indexed chunks for {doc_id}")
    return {"doc_id": doc_id, "count": len(chunks), "chunks": chunks}


@app.get(
    "/documents/{doc_id}/markdown",
    response_class=PlainTextResponse,
    dependencies=[Depends(authz.grant("read")), Depends(authz.require("read"))],
)
def get_document_markdown(
    doc_id: Annotated[str, Path_(pattern=DOC_ID_PATTERN)],
    registry: Annotated[Registry, Depends(get_registry)],
) -> str:
    """Docling's parse output. Useful for eyeballing whether a bad retrieval is
    a parsing problem or a retrieval problem -- usually it is parsing."""
    path = registry.parsed_path(doc_id)
    if not path.exists():
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"no parsed artifact for {doc_id}")
    return path.read_text(encoding="utf-8")


# ── delete ───────────────────────────────────────────────────────────────────


@app.delete(
    "/documents/{doc_id}",
    response_model=DeleteResult,
    dependencies=[
        Depends(authz.grant("delete")),
        Depends(authz.bound_path("doc_id")),
        Depends(authz.require("delete")),
    ],
)
def delete_document(
    doc_id: Annotated[str, Path_(pattern=DOC_ID_PATTERN)],
    registry: Annotated[Registry, Depends(get_registry)],
    store: Annotated[VectorStore, Depends(get_store)],
) -> DeleteResult:
    with registry._lock:
        pending = registry._conn.execute(
            "SELECT job_id FROM jobs WHERE doc_id=? AND state NOT IN ('completed','failed','cancelled')",
            (doc_id,),
        ).fetchall()
        for job in pending:
            registry.cancel_job(job["job_id"], "document-deleted")
        deleted = store.delete_document(doc_id)
        artifacts = registry.delete_artifacts(doc_id)
        registry.delete_document(doc_id)

    if deleted == 0 and not artifacts:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"unknown document {doc_id}")
    return DeleteResult(doc_id=doc_id, deleted_chunks=deleted, deleted_artifacts=artifacts)


# ── search ───────────────────────────────────────────────────────────────────


from beepboop_security.admission import Admission, Limited

_search_admission = Admission(total=4, per_user=2, starts=60)


@app.post(
    "/search",
    response_model=SearchResponse,
    dependencies=[Depends(authz.grant("read")), Depends(authz.require("read"))],
)
def search(
    request: SearchRequest,
    store: Annotated[VectorStore, Depends(get_store)],
    embedder: Annotated[Embedder, Depends(get_embedder)],
    actor: Annotated[str, Depends(authz.require("read"))],
) -> SearchResponse:
    try:
        with _search_admission.admit(actor):
            return _search(request, store, embedder)
    except Limited as exc:
        raise HTTPException(429, str(exc), headers={"Retry-After": str(exc.retry_after)}) from exc


def _search(request, store, embedder):
    vector = embedder.embed_query(request.query)
    threshold = (
        request.score_threshold
        if request.score_threshold is not None
        else settings.search_score_threshold
    )
    points = store.search(
        vector,
        limit=request.limit,
        # The request may override, but nothing has to: the default lives here now, not in each
        # client.
        score_threshold=threshold,
        doc_ids=request.doc_ids,
        tags=request.tags,
        source=request.source,
    )

    hits = []
    for point in points:
        payload = point.payload or {}
        hits.append(
            SearchHit(
                score=point.score,
                text=payload.get("text", ""),
                chunk_index=payload.get("chunk_index", 0),
                citation=Citation(
                    doc_id=payload.get("doc_id", ""),
                    filename=payload.get("filename", ""),
                    title=payload.get("title"),
                    pages=payload.get("pages") or [],
                    headings=payload.get("headings") or [],
                    source=payload.get("source"),
                    mla=cite.mla(
                        payload.get("metadata") or {},
                        payload.get("filename", ""),
                        payload.get("source"),
                        payload.get("title"),
                    ),
                    short=cite.short(
                        payload.get("metadata") or {},
                        payload.get("filename", ""),
                        payload.get("title"),
                    ),
                ),
                metadata=payload.get("metadata") or {},
            )
        )
    return SearchResponse(query=request.query, hits=hits, score_threshold=threshold)


@app.post(
    "/tickets/search",
    response_model=TicketSearchResponse,
    dependencies=[Depends(authz.grant("read")), Depends(authz.require("read"))],
)
def ticket_search(
    request: TicketSearchRequest,
    actor: Annotated[str, Depends(authz.require("read"))],
) -> TicketSearchResponse:
    """Semantic search over ticket events: the best hit per ticket, public tickets only."""
    store = getattr(app.state, "ticket_store", None)
    if store is None:
        raise HTTPException(503, "Ticket search is not enabled on this deployment.")
    try:
        with _search_admission.admit(actor):
            hits = ticket_index.search(
                store,
                app.state.embedder,
                request.query,
                limit=request.limit,
                status=request.status,
            )
    except Limited as exc:
        raise HTTPException(429, str(exc), headers={"Retry-After": str(exc.retry_after)}) from exc
    except HTTPException:
        raise
    except Exception:  # noqa: BLE001 -- the index is optional; never a 500 with internals
        logger.warning("ticket search unavailable", exc_info=True)
        raise HTTPException(503, "Ticket search is unavailable right now.") from None
    return TicketSearchResponse(hits=hits)


# ── jobs ─────────────────────────────────────────────────────────────────────


@app.delete("/jobs/{job_id}", dependencies=[Depends(authz.grant("delete"))])
def cancel_job(
    job_id: str,
    actor: Annotated[str, Depends(authz.require("read"))],
    registry: Annotated[Registry, Depends(get_registry)],
):
    record = registry.job_authorization(job_id)
    if not record:
        raise HTTPException(404, "No accepted job authority found")
    if record["manifest"]["actor"] != actor and not principals.is_at_least(actor, "admin"):
        raise HTTPException(403, "Only the job submitter or an administrator may cancel")
    changed = registry.cancel_job(job_id, actor)
    return {"cancel_requested": changed, "job": registry.get_job(job_id)}


def _job_status(registry: Registry, job: dict[str, Any]) -> JobStatus:
    scan = scanner.service()
    info = scan.info(scanner.workspace_key(registry), job["job_id"]) if scan else None
    return JobStatus.model_validate({**job, "scan": info})


@app.get(
    "/jobs/{job_id}",
    response_model=JobStatus,
    dependencies=[Depends(authz.grant("read")), Depends(authz.require("read"))],
)
def get_job(job_id: str, registry: Annotated[Registry, Depends(get_registry)]) -> JobStatus:
    job = registry.get_job(job_id)
    if job is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"unknown job {job_id}")
    return _job_status(registry, job)


@app.get(
    "/jobs",
    response_model=list[JobStatus],
    dependencies=[Depends(authz.grant("read")), Depends(authz.require("read"))],
)
def list_jobs(
    registry: Annotated[Registry, Depends(get_registry)],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[JobStatus]:
    return [_job_status(registry, j) for j in registry.list_jobs(limit)]


# ── malware hash gate: status and curator review ─────────────────────────────
# Review routes are public-scope only (the private-scope middleware refuses them) and
# require Cedar `admin` from the public corpus curator -- the same rule as reconcile.
# The task grant carries its own `quarantine.*` operations (shared task_http map).

_SHA_PATTERN = r"^[0-9a-f]{64}$"


def _scan_service() -> scanner.ScanService:
    scan = scanner.service()
    if scan is None:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "malware scan state unavailable")
    return scan


def _quarantine_item(scan: scanner.ScanService, sha256: str, rows: list[dict]) -> dict:
    first = rows[0]
    verdict = scan.store.verdict(sha256, fresh_only=False)
    return {
        "sha256": sha256,
        "job_ids": [r["job_id"] for r in rows],
        "doc_id": first["doc_id"],
        "filename": first["filename"],
        "status": "quarantined" if any(r["status"] == "quarantined" for r in rows) else "held",
        "reason": next((r["reason"] for r in rows if r["status"] == "quarantined"), None)
        or first["reason"],
        "source_kind": first["source_kind"],
        "submitted_by": first["actor"],
        "malicious": verdict.malicious if verdict else None,
        "suspicious": verdict.suspicious if verdict else None,
        "harmless": verdict.harmless if verdict else None,
        "undetected": verdict.undetected if verdict else None,
        "vt_last_analysis_date": verdict.last_analysis_date if verdict else None,
        "held_at": scanner._iso(min(r["updated_at"] for r in rows)),
    }


def _parked_rows(scan: scanner.ScanService, sha256: str) -> list[dict]:
    return [
        r
        for r in scan.store.rows_for(sha256, set(scanner.PARKED))
        if not r["monitor"] and not r["job_id"].startswith("backfill:")
    ]


async def _pipeline_for(row: dict) -> IngestPipeline:
    """The pipeline owning a parked job: public, a loaded private one, or load it."""
    if row["workspace"] == "public":
        return app.state.pipeline
    loaded = _scan_service().pipelines.get(row["workspace"])
    if loaded is not None:
        return loaded
    if not row["actor"]:
        raise HTTPException(status.HTTP_409_CONFLICT, "owning workspace unavailable")
    workspace = await app.state.workspaces.get(row["actor"])
    if workspace.pipeline.scan_key != row["workspace"]:
        raise HTTPException(status.HTTP_409_CONFLICT, "owning workspace mapping changed")
    return workspace.pipeline


@app.get("/scan/status", dependencies=[Depends(authz.grant("read"))])
def scan_status(acting: Annotated[str, Depends(authz.require("read"))]) -> dict[str, Any]:
    return _scan_service().status()


@app.get(
    "/quarantine",
    response_model=QuarantineList,
    dependencies=[Depends(authz.grant("quarantine.read"))],
)
def list_quarantine(
    acting: Annotated[str, Depends(authz.require("admin"))],
    status_filter: Annotated[
        str | None, Query(alias="status", pattern="^(held|quarantined)$")
    ] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> QuarantineList:
    scan = _scan_service()
    groups: dict[str, list[dict]] = {}
    for row in scan.store.parked():
        if row["job_id"].startswith("backfill:"):
            continue
        groups.setdefault(row["sha256"], []).append(row)
    items = [_quarantine_item(scan, sha, rows) for sha, rows in groups.items()]
    if status_filter:
        items = [i for i in items if i["status"] == status_filter]
    return QuarantineList(
        total=len(items),
        items=[QuarantineItem.model_validate(i) for i in items[offset : offset + limit]],
    )


@app.get(
    "/quarantine/{sha256}",
    response_model=QuarantineDetail,
    dependencies=[Depends(authz.grant("quarantine.read"))],
)
def show_quarantine(
    sha256: Annotated[str, Path_(pattern=_SHA_PATTERN)],
    acting: Annotated[str, Depends(authz.require("admin"))],
) -> QuarantineDetail:
    scan = _scan_service()
    rows = _parked_rows(scan, sha256)
    if not rows:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "nothing parked for this hash")
    decisions = [
        QuarantineDecision(
            decision=d["decision"],
            actor=d["actor"],
            reason=d["reason"],
            override_malicious=bool(d["override_malicious"]),
            created_at=scanner._iso(d["created_at"]),
        )
        for d in scan.store.decisions(sha256)
    ]
    return QuarantineDetail.model_validate(
        {**_quarantine_item(scan, sha256, rows), "decisions": decisions}
    )


@app.post(
    "/quarantine/{sha256}/release",
    response_model=ReleaseResult,
    dependencies=[Depends(authz.grant("quarantine.release"))],
)
async def release_quarantine(
    sha256: Annotated[str, Path_(pattern=_SHA_PATTERN)],
    body: Annotated[ReleaseRequest, Body()],
    acting: Annotated[str, Depends(authz.require("admin"))],
) -> ReleaseResult:
    scan = _scan_service()
    rows = _parked_rows(scan, sha256)
    if not rows:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "nothing parked for this hash")
    reason = body.reason.strip()
    malicious = any(r["status"] == "quarantined" for r in rows)
    if malicious and not body.override_malicious:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "VirusTotal flags this file malicious; release requires override_malicious=true",
        )
    if body.override_malicious and len(reason) < 20:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "overriding a malicious verdict requires a reason of at least 20 characters",
        )
    owners = [(row, await _pipeline_for(row)) for row in rows]
    lapsed = []
    for row, pipeline in owners:
        try:
            pipeline.scan_release(row["job_id"], sha256, check_only=True)
        except JobCancelled:
            lapsed.append(row["job_id"])
    if lapsed:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"submitter authority lapsed for {len(lapsed)} job(s); deny and re-upload instead",
        )
    verdict = scan.store.verdict(sha256, fresh_only=False)
    job_ids = [row["job_id"] for row, _ in owners]
    decision_id = scan.store.record_decision(
        sha256,
        "released",
        acting,
        reason,
        body.override_malicious,
        verdict.snapshot() if verdict else {"verdict": None},
        job_ids,
    )
    flags = ["override_malicious"] if body.override_malicious else []
    for row, pipeline in owners:
        scan.store.set_status(
            row["workspace"], row["job_id"], "released", reason="released by curator", flags=flags
        )
        pipeline.scan_release(row["job_id"], sha256)
    logger.warning(
        "event=scan_release actor=%s sha256=%s override=%s jobs=%d decision=%d",
        acting,
        sha256,
        body.override_malicious,
        len(job_ids),
        decision_id,
    )
    return ReleaseResult(sha256=sha256, released_jobs=job_ids, decision_id=decision_id)


@app.post(
    "/quarantine/{sha256}/deny",
    response_model=DenyResult,
    dependencies=[Depends(authz.grant("quarantine.release"))],
)
async def deny_quarantine(
    sha256: Annotated[str, Path_(pattern=_SHA_PATTERN)],
    body: Annotated[DenyRequest, Body()],
    acting: Annotated[str, Depends(authz.require("admin"))],
) -> DenyResult:
    scan = _scan_service()
    rows = _parked_rows(scan, sha256)
    if not rows:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "nothing parked for this hash")
    owners = [(row, await _pipeline_for(row)) for row in rows]
    verdict = scan.store.verdict(sha256, fresh_only=False)
    job_ids = [row["job_id"] for row, _ in owners]
    decision_id = scan.store.record_decision(
        sha256,
        "denied",
        acting,
        body.reason.strip(),
        False,
        verdict.snapshot() if verdict else {"verdict": None},
        job_ids,
    )
    cancelled = []
    for row, pipeline in owners:
        scan.store.set_status(row["workspace"], row["job_id"], "denied", reason="denied by curator")
        if pipeline.scan_deny(row["job_id"], sha256, acting):
            cancelled.append(row["job_id"])
    logger.warning(
        "event=scan_deny actor=%s sha256=%s jobs=%d decision=%d",
        acting,
        sha256,
        len(cancelled),
        decision_id,
    )
    return DenyResult(sha256=sha256, cancelled_jobs=cancelled, purged=True)


@app.post("/admin/scan-backfill", dependencies=[Depends(authz.grant("admin"))])
def scan_backfill(acting: Annotated[str, Depends(authz.require("admin"))]) -> dict[str, int]:
    """Queue lookup-only scans for public documents indexed before the gate."""
    scan = _scan_service()
    if scan.mode == "off":
        raise HTTPException(status.HTTP_409_CONFLICT, "malware scanning is off")
    pipeline: IngestPipeline = app.state.pipeline
    registry = pipeline.registry
    _, documents = registry.list_documents(limit=100_000, offset=0)
    queued = skipped = 0
    for document in documents:
        doc_id = document["doc_id"]
        job_id = f"backfill:{doc_id}"
        path = registry.find_original(doc_id)
        existing = scan.store.row(pipeline.scan_key, job_id)
        if path is None or (existing is not None and existing["status"] != "error"):
            skipped += 1
            continue
        data = path.read_bytes()
        scan.store.enqueue(
            pipeline.scan_key,
            job_id,
            hashlib.sha256(data).hexdigest(),
            doc_id=doc_id,
            filename=document.get("filename"),
            kind=sanitize.sniff(data, document.get("filename") or ""),
            actor=(document.get("metadata") or {}).get("ingested_by"),
            source_kind="backfill",
            priority=scanner.BACKFILL,
            monitor=scan.mode == "monitor",
        )
        queued += 1
    scan.wake()
    logger.info("event=scan_backfill actor=%s queued=%d skipped=%d", acting, queued, skipped)
    return {"queued": queued, "skipped": skipped}


def _backfill_outcome(row: dict, status_: str, verdict: scanner.Verdict) -> None:
    """Tag a legacy document; a malicious one becomes unsearchable in enforce mode."""
    pipeline: IngestPipeline = app.state.pipeline
    doc_id = row["job_id"].split(":", 1)[1]
    document = pipeline.registry.get_document(doc_id)
    if document is None:
        return
    label = {"quarantined": "malicious", "held": "unknown-legacy"}.get(status_, status_)
    metadata = {**(document.get("metadata") or {}), "scan": label}
    if status_ == "quarantined" and not row["monitor"]:
        try:
            pipeline.store.delete_document(doc_id)
        except Exception:  # noqa: BLE001 -- still isolate and alert below
            logger.exception("backfill: could not remove chunks for %s", doc_id)
        pipeline.registry.isolate_original(doc_id, document.get("filename") or "", row["sha256"])
        logger.warning(
            "event=scan_park state=quarantined source=backfill sha256_prefix=%s doc=%s",
            row["sha256"][:12],
            doc_id,
        )
    pipeline.registry.upsert_document(doc_id, metadata=metadata)


# ── admin ────────────────────────────────────────────────────────────────────


@app.post(
    "/admin/reconcile",
    response_model=ReconcileResult,
    dependencies=[Depends(authz.grant("admin")), Depends(authz.require("admin"))],
)
def reconcile(
    registry: Annotated[Registry, Depends(get_registry)],
    store: Annotated[VectorStore, Depends(get_store)],
) -> ReconcileResult:
    """Realign the registry with Qdrant."""
    qdrant_counts = store.distinct_doc_ids()
    _, documents = registry.list_documents(limit=100_000, offset=0)

    repaired: list[str] = []
    orphaned: list[str] = []

    for document in documents:
        doc_id = document["doc_id"]
        actual = qdrant_counts.get(doc_id, 0)
        if actual == 0:
            orphaned.append(doc_id)
        elif actual != document.get("num_chunks"):
            registry.upsert_document(doc_id, num_chunks=actual)
            repaired.append(doc_id)

    known = {d["doc_id"] for d in documents}
    for doc_id, count in qdrant_counts.items():
        if doc_id not in known:
            # Chunks with no registry row: searchable but unlisted. Recreate a
            # minimal row so the document shows up in GET /documents again.
            registry.upsert_document(doc_id, filename=f"{doc_id}(recovered)", num_chunks=count)
            repaired.append(doc_id)

    return ReconcileResult(
        registry_documents=len(documents),
        qdrant_documents=len(qdrant_counts),
        repaired=repaired,
        orphaned_registry_rows=orphaned,
    )


# Registered last so byte limits run before task middleware parses JSON.
from beepboop_security.body_limit import BodyLimit
from fastapi.exceptions import RequestValidationError

app.add_middleware(BodyLimit, limits={("POST", "/search"): 65536})


@app.exception_handler(RequestValidationError)
async def bounded_validation_error(request, exc):
    # Pydantic's default response echoes submitted values (code, queries, text), so
    # name only the field and the rule it broke, as one readable string.
    problems = []
    for error in exc.errors()[:5]:
        where = ".".join(str(p) for p in error.get("loc", ()) if p not in ("body", "query"))
        message = str(error.get("msg", "invalid"))[:160]
        problems.append(f"{where or 'request'}: {message}")
    detail = "; ".join(problems) or "Invalid request"
    return JSONResponse(status_code=422, content={"detail": detail})
