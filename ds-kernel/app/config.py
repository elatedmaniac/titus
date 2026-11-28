"""Runtime configuration."""

from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="DS_", extra="ignore")

    # ── Filesystem ─────────────────────────────────────────────────────────── Published
    # artifacts are shared read-only with nginx.
    workspace_dir: Path = Path("/workspace")
    state_dir: Path = Path("/state")
    # Kernel IPC sockets. On tmpfs, so they never touch the image layer.
    runtime_dir: Path = Path("/tmp/kernels")  # noqa: S108  -- the container's own tmpfs
    broker_url: str = "http://sandbox-broker:8112"
    broker_socket: Path | None = None
    max_workspace_bytes: int = 2 * 1024**3

    # ── Session lifecycle ──────────────────────────────────────────────────── A session is a
    # Discord thread.
    authorized_emails: str = Field("", description="comma-separated Google identities")
    # The roster -- see app/principals.py.
    principals: str = Field("", description="<email> [tier] per line")
    # Where discord-link renders the live roster (a shared volume, mounted :ro).
    # None disables the file source; the env seed is then the only source.
    principals_file: Path | None = Path("/roster/principals")

    idle_seconds: int = 3600
    # Beyond this, the least-recently-used session is evicted. Each kernel is a
    # real process; unbounded sessions is unbounded memory.
    max_sessions: int = Field(default=8, ge=1, le=8)
    max_sessions_per_owner: int = Field(default=2, ge=1, le=8)
    exec_per_user: int = Field(default=2, ge=1, le=8)
    exec_starts_per_minute: int = Field(default=30, ge=1, le=600)
    queue_wait_seconds: float = Field(default=5, gt=0, le=30)

    # ── Execution ────────────────────────────────────────────────────────────
    exec_timeout: float = 120.0
    startup_timeout: float = 60.0
    # A `while True: print(x)` produces output faster than anything downstream can consume it.
    max_output_chars: int = 20_000
    max_images: int = 6

    # ── Uploads (POST /sessions/{id}/data) ─────────────────────────────────── THE HARD CEILING
    # for one file, streamed to disk and enforced mid-stream.
    max_upload_bytes: int = 1024 * 1024 * 1024  # 1 GiB
    # Refuse a store that would leave the workspace volume with less than this. nginx serves the
    # same volume read-only as /artifacts; a full volume is a denial of service on every session,
    # not just the one that filled it.
    min_free_bytes: int = 512 * 1024 * 1024

    # ── Identity token — see app/agent_token.py ────────────────────────────── The Ed25519
    # PUBLIC key (base64url, 43 chars) that discord-link signs with, and the audience this
    # service answers to.
    agent_token_public_key: str = ""
    agent_token_audience: str = "ds-kernel"
    task_actor_token: str = ""
    task_grants_required: bool = True

    @property
    def authorized(self) -> frozenset[str]:
        return frozenset(e.strip().lower() for e in self.authorized_emails.split(",") if e.strip())


settings = Settings()
