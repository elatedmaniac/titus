"""Runtime configuration."""

import logging
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="INGEST_", extra="ignore")

    # ── Qdrant ───────────────────────────────────────────────────────────────
    qdrant_url: str = "https://qdrant:6333"
    query_timeout_seconds: int = Field(default=300, ge=1, le=300)
    qdrant_api_key: str = ""  # the vector store's admin key when no provisioner is configured
    provisioner_url: str = ""
    provisioner_token: str = ""  # static fallback only; workload tokens are primary
    # This workload's own Ed25519 keyring (private; never leaves the data volume).
    workload_key_dir: Path = Path("/data/docling/workload-identity")
    dashboard_owner: str = ""  # owner-only console grant exchange; empty denies
    private_store_limit: int = 32
    # Qdrant serves a self-signed cert; we verify against the project CA rather
    # than disabling verification. Same posture as cedar_rag_test.py.
    qdrant_ca_cert: Path = Path("/certs/ca.crt")
    collection: str = "research-docs"

    # ── Accelerator ────────────────────────────────────────────────────────── "cpu" | "cuda" |
    # "auto".
    device: str = "auto"

    # ── Embeddings ─────────────────────────────────────────────────────────── embedding_dim is
    # asserted against the live model at startup — it exists so a model swap fails loudly instead
    # of writing mis-shaped vectors.
    embedding_model: str = "BAAI/bge-base-en-v1.5"
    embedding_dim: int = 768
    # bge-base-en-v1.5 truncates at 512 tokens. Chunks larger than that would be
    # silently clipped by the encoder, so the chunker is capped to match.
    max_tokens: int = 512
    embed_batch_size: int = 32
    # THE score floor, and the only copy of it.
    search_score_threshold: float = 0.63
    # Prefix the document's TITLE onto each chunk before embedding (the stored `text` the model
    # reads is untouched).
    embed_title_prefix: bool = True

    # ── Storage ──────────────────────────────────────────────────────────────
    data_dir: Path = Path("/data/docling")
    # The work-item vault: markdown with YAML frontmatter, written append-only by app/tickets.py.
    ticket_dir: Path = Path("/data/tickets")
    # After cutover to the control plane (/v1/tickets), work writes answer 410 and the vault
    # stays a read-only archive.
    ticket_routes_retired: bool = True
    # The collection internal work items are ingested into.
    work_collection: str = "work-items"
    # Semantic ticket index: tails the control plane's ticket event feed with this
    # service's own workload token and embeds text-bearing events into work_collection.
    ticket_index_enabled: bool = False
    ticket_feed_url: str = "https://data-broker:8113"
    # Events fetched per page; one page is embedded and upserted as one batch.
    ticket_index_batch: int = Field(default=32, ge=1, le=500)
    # Idle poll interval; errors back off from here up to ticket_index_max_backoff.
    ticket_index_interval_seconds: float = Field(default=30.0, gt=0, le=3600)
    ticket_index_max_backoff_seconds: float = Field(default=300.0, gt=0, le=3600)

    # ── Limits ───────────────────────────────────────────────────────────────
    max_upload_bytes: int = 100 * 1024 * 1024  # 100 MB
    # No page limit.
    max_pages: int | None = None
    # Hard ceiling per document. Docling aborts the conversion itself rather
    # than letting one pathological PDF wedge a worker forever.
    document_timeout: float = Field(default=14400.0, ge=60, le=86400)
    job_max_attempts: int = Field(default=3, ge=1, le=10)

    # ── Concurrency ────────────────────────────────────────────────────────── Conversion is
    # CPU-bound and already multi-threaded internally (see OMP_NUM_THREADS in the Dockerfile).
    workers: int = 1
    queue_size: int = 256

    # ── URL ingestion ────────────────────────────────────────────────────────
    allow_url_ingest: bool = True
    fetch_timeout: float = 60.0
    max_redirects: int = 5

    # ── Malware hash lookups (VirusTotal) — see app/scanner.py ──────────────── off: no
    # lookups; monitor: look up and record, never gate; enforce: nothing is parsed until
    # admitted. Only GET /api/v3/files/{sha256}; file bytes are never sent anywhere.
    vt_scanning: Literal["off", "monitor", "enforce"] = "off"
    # A directory mount, so an absent key reads as "not ready" instead of breaking the bind.
    vt_api_key_file: Path = Path("/run/secrets/virustotal/api-key")
    # Free public tier: 4/min, 500/day, ~15.5K/month. A premium key only raises these.
    vt_per_minute: int = Field(default=4, ge=1, le=10_000)
    vt_per_day: int = Field(default=500, ge=1, le=10_000_000)
    vt_per_month: int = Field(default=15_500, ge=1, le=100_000_000)
    # Lookups per day kept for interactive uploads; feeds and backfill share the rest.
    vt_interactive_reserve: int = Field(default=150, ge=0)
    vt_backfill_daily_budget: int = Field(default=50, ge=0)
    vt_malicious_threshold: int = Field(default=1, ge=1, le=100)
    # Fewer engines than this (e.g. every engine "type-unsupported") is no verdict at all.
    vt_min_engines: int = Field(default=5, ge=1, le=200)
    # Unknown hashes of these sniffed kinds are admitted and flagged; others are held.
    vt_unknown_allow_kinds: str = "text,html,xml"
    vt_ttl_malicious_days: float = Field(default=90, gt=0)
    vt_ttl_suspicious_days: float = Field(default=7, gt=0)
    vt_ttl_clean_days: float = Field(default=14, gt=0)
    vt_ttl_unknown_hours: float = Field(default=24, gt=0)
    vt_max_retries: int = Field(default=6, ge=1, le=50)
    vt_max_wait_hours: float = Field(default=72, gt=0)
    vt_timeout_seconds: float = Field(default=15, gt=0, le=120)
    vt_max_pending: int = Field(default=2000, ge=1)

    @property
    def vt_allowed_unknown(self) -> frozenset[str]:
        return frozenset(k.strip().lower() for k in self.vt_unknown_allow_kinds.split(",") if k)

    # ── Authorization (Cedar) — see app/authz.py ─────────────────────────────
    authz_enabled: bool = True
    # Shared research corpus: only this verified principal may curate it.
    public_corpus_owner: str = ""
    # Required, no default: an EMPTY allowlist must mean "nobody", and the only reliable way to
    # guarantee that is to make the absent case a startup failure.
    authz_authorized: str = Field(..., min_length=3)
    authz_admins: str = ""
    authz_policy_path: Path = Path("/app/policies/authz.cedar")
    # Loaded with the policy and passed as `schema=` on every evaluation, and to
    # validate_policies() at boot.
    authz_schema_path: Path = Path("/app/policies/authz.cedarschema")
    # The roster.
    principals: str = Field(..., min_length=3)
    # Where discord-link renders the live roster (a shared volume, mounted :ro).
    # None disables the file source; the env seed is then the only source.
    principals_file: Path | None = Path("/roster/principals")

    # ── Cloudflare Access JWT — see app/cf_access.py ───────────────────────── Both empty by
    # default so this ships inert: verification only engages once the operator supplies the AUD
    # tag from the Zero Trust dashboard.
    cf_access_team_domain: str = ""  # e.g. "yourteam.cloudflareaccess.com"
    cf_access_aud: str = ""  # Access application AUD tag

    # ── Identity token — see app/agent_token.py ────────────────────────────── The Ed25519
    # PUBLIC key (base64url, 43 chars) that discord-link signs with, and the audience this
    # service answers to.
    agent_token_public_key: str = ""
    agent_token_audience: str = "docling-ingest"
    task_actor_token: str = ""  # static fallback only; the bot presents workload tokens
    task_grants_required: bool = True

    @field_validator("cf_access_team_domain")
    @classmethod
    def _team_domain_must_be_cloudflare(cls, v: str) -> str:
        """This one value does two jobs, and the second is why it is constrained."""
        v = v.strip().lower()
        if v and not v.endswith(".cloudflareaccess.com"):
            raise ValueError(
                "cf_access_team_domain must be a *.cloudflareaccess.com host "
                f"(got {v!r}) -- it receives the CF_Authorization session cookie"
            )
        return v

    @property
    def authorized(self) -> frozenset[str]:
        # Admins are implicitly authorized: a principal who may delete anything
        # but may not list the corpus is a policy that reads as a bug.
        return (
            frozenset(e.strip().lower() for e in self.authz_authorized.split(",") if e.strip())
            | self.admins
        )

    @property
    def admins(self) -> frozenset[str]:
        return frozenset(e.strip().lower() for e in self.authz_admins.split(",") if e.strip())


logger = logging.getLogger(__name__)

logger = logging.getLogger(__name__)

settings = Settings()  # type: ignore[call-arg]


@lru_cache(maxsize=1)
def resolve_device() -> str:
    """ "cpu" or "cuda", resolved once per process."""
    want = settings.device.lower()
    if want == "cpu":
        logger.info("accelerator: cpu (INGEST_DEVICE=cpu)")
        return "cpu"
    cuda = False
    try:
        import torch

        cuda = torch.cuda.is_available()
    except Exception:  # noqa: BLE001
        logger.warning("torch import failed while resolving device", exc_info=True)
    if want == "cuda" and not cuda:
        logger.warning(
            "INGEST_DEVICE=cuda but no usable CUDA device — running on CPU. "
            "Is this the GPU image (build arg INGEST_DEVICE=cuda) and is the "
            "device reserved in compose?"
        )
    logger.info("accelerator: %s (INGEST_DEVICE=%s)", "cuda" if cuda else "cpu", want)
    return "cuda" if cuda else "cpu"
