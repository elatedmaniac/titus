"""Request/response models. These are the service's public contract."""

from datetime import datetime
from enum import Enum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field, HttpUrl


# ruff: UP042 suggests enum.StrEnum here. Declined deliberately.
# Every use site is JobState.X.value and nothing interpolates a member, so the
# swap would be behaviourally identical TODAY -- but this type is simultaneously
# an API contract and a SQLite column value in a service holding live data, and
# StrEnum changes what str(member) returns. (str, Enum) is not a bug; UP042
# fires only because 3.11 added a nicer spelling. Zero gain, non-zero risk.
class JobState(str, Enum):  # noqa: UP042
    QUEUED = "queued"
    PARSING = "parsing"
    CHUNKING = "chunking"
    EMBEDDING = "embedding"
    INDEXING = "indexing"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCEL_REQUESTED = "cancel_requested"
    CANCELLED = "cancelled"
    # Malware hash gate (app/scanner.py). SCANNING waits for a lookup; HELD and
    # QUARANTINED are parked until the curator releases or denies them.
    SCANNING = "scanning"
    HELD = "held"
    QUARANTINED = "quarantined"


class IngestOptions(BaseModel):
    """Per-document parsing knobs."""

    # OCR is OFF by default: arXiv and publisher PDFs carry a real text layer, and running OCR
    # over a page that already has one is pure latency (often 5-10x the parse time) for a
    # strictly worse result.
    ocr: bool = False
    # TableFormer ACCURATE vs FAST. Research papers live and die by their
    # tables, so accurate is the default here.
    table_mode: Literal["accurate", "fast"] = "accurate"
    # A rejection guard, NOT a truncation. Docling's max_num_pages refuses a
    # document that is longer than the limit rather than parsing a prefix of it.
    max_pages: int | None = None
    # Inclusive, 1-based window to actually parse, e.g. [1, 10]. This is the
    # parameter you want for "just the first few pages".
    page_range: tuple[int, int] | None = None
    title: str | None = None
    # Free-form payload merged into every chunk — e.g. {"arxiv_id": "2401.1234"}.
    metadata: dict[str, Any] = Field(default_factory=dict)


class IngestUrlRequest(IngestOptions):
    url: HttpUrl
    idempotency_key: str | None = Field(default=None, min_length=8, max_length=200)
    # Bypass the article gate (app/extract.py).
    skip_article_gate: bool = False


class WorkOpenRequest(BaseModel):
    """Open a work item. See app/tickets.py for why the fields are shaped so."""

    summary: str = Field(..., min_length=3, max_length=300)
    # REQUIRED, and the only judgement that is. An item with no exit criteria can
    # only be closed by opinion, which is the failure the record exists to avoid.
    exit_criteria: str = Field(..., min_length=3, max_length=1000)
    success_definition: str = Field(default="", max_length=1000)
    category: Literal["bug", "feature", "operational-excellence"] = "feature"
    constraints: list[str] = Field(default_factory=list)
    thread: str = ""
    # Keep model-supplied opinions separate from verified fields.
    hints: dict[str, Any] = Field(default_factory=dict)


class WorkNoteRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=2000)


class WorkCheckpointRequest(BaseModel):
    completed: str = Field(..., min_length=1, max_length=500)
    current_state: str = Field(..., min_length=1, max_length=500)
    next_step: str = Field(..., min_length=1, max_length=500)
    evidence: list[Annotated[str, Field(max_length=500)]] = Field(
        default_factory=list, max_length=8
    )
    # An automatic trace from the bot's ledger: recorded, never the current state.
    auto: bool = False


class WorkCloseRequest(BaseModel):
    # The only machine-verifiable field on an item.
    commits: list[Annotated[str, Field(max_length=80)]] = Field(default_factory=list, max_length=20)
    reason: str = Field(default="", max_length=500)


class WorkReopenRequest(BaseModel):
    reason: str = Field(..., min_length=3, max_length=500)


class WorkCloseProposalRequest(BaseModel):
    """The agent's claim that the exit criteria are met; a person confirms it."""

    outcome: str = Field(..., min_length=3, max_length=1000)
    evidence: list[Annotated[str, Field(max_length=300)]] = Field(
        default_factory=list, max_length=8
    )


class WorkItem(BaseModel):
    id: str
    status: str
    opened: str
    requester: str
    category: str
    summary: str
    exit_criteria: str
    success_definition: str = ""
    checkpoint: str = ""
    constraints: list[str] = Field(default_factory=list)
    commits: list[str] = Field(default_factory=list)
    hints: dict[str, Any] = Field(default_factory=dict)
    thread: str = ""
    digest: str = ""
    close_proposed_at: str = ""
    close_proposed_by: str = ""
    close_proposal: str = ""
    # Newest first, at most five; the full log stays in the ticket file.
    recent_notes: list[str] = Field(default_factory=list)


class ExtractRequest(BaseModel):
    """Read a page without ingesting it. See POST /extract in main.py."""

    url: HttpUrl
    # The bot truncates for the model's context; doing it here means the bytes
    # never cross the wire in the first place.
    max_chars: int = Field(default=12_000, ge=500, le=200_000)
    # For a PDF: 1-based pages to read, "42" or "40-45"; the first pages otherwise.
    pages: str | None = Field(default=None, pattern=r"^\d{1,4}(-\d{1,4})?$")


class ExtractResponse(BaseModel):
    url: str
    # Empty when found is False.
    text: str
    title: str | None = None
    date: str | None = None
    author: str | None = None
    sitename: str | None = None
    found: bool = True


class FeedPreviewRequest(BaseModel):
    """Fetch untrusted feed XML through the shared SSRF guard without ingesting it."""

    url: HttpUrl
    etag: str | None = Field(default=None, max_length=1000)
    last_modified: str | None = Field(default=None, max_length=1000)


class FeedPreviewResponse(BaseModel):
    content_base64: str
    content_type: str
    status_code: int = 200
    final_url: str
    fetched_at: datetime
    etag: str | None = None
    last_modified: str | None = None
    body_sha256: str
    not_modified: bool = False


class JobAccepted(BaseModel):
    job_id: str
    doc_id: str
    state: JobState
    # True when the identical bytes were already indexed and no work was queued.
    deduplicated: bool = False


class ScanInfo(BaseModel):
    """The malware hash gate's view of one job. Null on JobStatus when scanning is off."""

    # pending | clean | suspicious | unknown | held | quarantined | released | denied
    # | cancelled | error
    status: str
    sha256: str
    malicious: int | None = None
    suspicious: int | None = None
    harmless: int | None = None
    undetected: int | None = None
    vt_last_analysis_date: str | None = None
    checked_at: str | None = None
    queue_position: int | None = None
    eta_seconds: int | None = None
    reason: str | None = None
    # e.g. "suspicious", "unknown", "monitor", "would_block", "would_hold", "override_malicious"
    flags: list[str] = Field(default_factory=list)


class JobStatus(BaseModel):
    job_id: str
    doc_id: str
    state: JobState
    filename: str | None = None
    detail: str | None = None
    error: str | None = None
    chunks_indexed: int | None = None
    created_at: datetime
    updated_at: datetime
    duration_seconds: float | None = None
    scan: ScanInfo | None = None


class QuarantineItem(BaseModel):
    sha256: str
    job_ids: list[str]
    doc_id: str | None = None
    filename: str | None = None
    status: Literal["held", "quarantined"]
    reason: str | None = None
    source_kind: str | None = None
    submitted_by: str | None = None
    malicious: int | None = None
    suspicious: int | None = None
    harmless: int | None = None
    undetected: int | None = None
    vt_last_analysis_date: str | None = None
    held_at: str | None = None


class QuarantineDecision(BaseModel):
    decision: Literal["released", "denied"]
    actor: str
    reason: str
    override_malicious: bool
    created_at: str


class QuarantineDetail(QuarantineItem):
    decisions: list[QuarantineDecision] = Field(default_factory=list)


class QuarantineList(BaseModel):
    total: int
    items: list[QuarantineItem]


class ReleaseRequest(BaseModel):
    reason: str = Field(..., min_length=10, max_length=500)
    override_malicious: bool = False


class DenyRequest(BaseModel):
    reason: str = Field(..., min_length=10, max_length=500)


class ReleaseResult(BaseModel):
    sha256: str
    released_jobs: list[str]
    decision_id: int


class DenyResult(BaseModel):
    sha256: str
    cancelled_jobs: list[str]
    purged: bool


class DocumentSummary(BaseModel):
    doc_id: str
    filename: str
    title: str | None = None
    source: str | None = None
    content_type: str | None = None
    num_pages: int | None = None
    num_chunks: int = 0
    byte_size: int = 0
    ingest_run: str | None = None
    embedding_model: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    updated_at: datetime
    # Rendered here for the same reason SearchHit.citation is: the citation is a property of the
    # CORPUS, not of who is asking.
    mla: str = ""
    short: str = ""


class DocumentList(BaseModel):
    total: int
    limit: int
    offset: int
    documents: list[DocumentSummary]


class Citation(BaseModel):
    """Everything needed to point a reader at the source passage."""

    doc_id: str
    filename: str
    title: str | None = None
    # Pages the chunk's layout items were drawn from. A chunk can straddle a
    # page break, hence a list.
    pages: list[int] = Field(default_factory=list)
    # Section path, e.g. ["3 Methods", "3.2 Cohort selection"].
    headings: list[str] = Field(default_factory=list)
    # Where the document came from.
    source: str | None = None
    # RENDERED SERVER-SIDE.
    mla: str = ""
    short: str = ""


class SearchHit(BaseModel):
    score: float
    text: str
    chunk_index: int
    citation: Citation
    metadata: dict[str, Any] = Field(default_factory=dict)


class TicketSearchRequest(BaseModel):
    """Semantic search over ticket events (docs/work-items-api.md, phase 4)."""

    query: str = Field(..., min_length=1, max_length=500)
    limit: int = Field(default=10, ge=1, le=25)
    # open = live tickets (open or blocked); all = every ticket.
    status: Literal["open", "all"] = "all"


class TicketSearchHit(BaseModel):
    ref: str
    seq: int
    kind: str
    at: str
    summary: str
    status: str
    score: float
    snippet: str


class TicketSearchResponse(BaseModel):
    hits: list[TicketSearchHit]


class SearchRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=8192)
    limit: int = Field(default=5, ge=1, le=100)
    # Cosine floor. Qdrant applies it server-side, so low-quality matches never
    # cross the wire.
    score_threshold: float | None = Field(default=None, ge=-1, le=1, allow_inf_nan=False)
    doc_ids: list[Annotated[str, Field(max_length=256)]] | None = Field(
        default=None, max_length=100
    )
    # Subject tags, matched against metadata.tags.
    tags: list[Annotated[str, Field(max_length=256)]] | None = Field(default=None, max_length=100)
    # Provenance: the feed key the poller stamped (metadata.source), e.g. "portswigger".
    source: str | None = Field(default=None, max_length=256)


class SearchResponse(BaseModel):
    query: str
    hits: list[SearchHit]
    # The floor actually applied, so a caller can say "nothing matched above 0.63" without
    # holding its own copy of the number.
    score_threshold: float


class DeleteResult(BaseModel):
    doc_id: str
    deleted_chunks: int
    deleted_artifacts: bool


class ReconcileResult(BaseModel):
    """Outcome of rebuilding the registry from Qdrant (the source of truth)."""

    registry_documents: int
    qdrant_documents: int
    repaired: list[str] = Field(default_factory=list)
    orphaned_registry_rows: list[str] = Field(default_factory=list)


class HealthResponse(BaseModel):
    status: str
    qdrant: str
    collection: str
    embedding_model: str
    embedding_dim: int
    queue_depth: int
    version: str
    # The self-test verdicts (app/selftest.py): the boot suites, and the live
    # suite on a `-test` container (None where none is configured).
    selftest: dict[str, Any] = {}
    selftest_live: dict[str, Any] | None = None
