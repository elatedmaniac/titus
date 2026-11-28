"""Runtime configuration."""

import os
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import (
    BaseSettings,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
    YamlConfigSettingsSource,
)

# Non-secret configuration: /app/config.yaml in the image (discord-bot/config.yaml in the
# repo). Environment variables (DISCORD_<KEY>) override it; it overrides the defaults below.
DEFAULT_CONFIG_FILE = Path(__file__).resolve().parent.parent / "config.yaml"


def config_file() -> Path:
    """Read at construction, so a suite or a one-off can point elsewhere (or at nothing)."""
    return Path(os.environ.get("DISCORD_CONFIG_FILE") or DEFAULT_CONFIG_FILE)


def _ids(raw: str) -> frozenset[str]:
    return frozenset(p.strip() for p in raw.split(",") if p.strip())


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="DISCORD_", extra="ignore")

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        return (
            init_settings,
            env_settings,
            YamlConfigSettingsSource(settings_cls, yaml_file=config_file()),
            file_secret_settings,
        )

    # ── Discord ──────────────────────────────────────────────────────────────
    bot_token: str = Field(..., min_length=32)
    # Pin production to its intended application before command registration.
    application_id: str = Field(..., pattern=r"^[0-9]{1,32}$")
    # A leaked bot token can be invited to an attacker's own guild. This check
    # is what makes that invitation useless.
    guild_id: str = Field(..., min_length=1)
    # Seeds for the channel registry (app/channels.py); the rendered file wins once present.
    allowed_channels: str = Field(..., min_length=1)
    required_role: str = Field(..., min_length=1)
    exec_channels: str = ""
    # Where the control plane renders the registry (the roster volume, mounted :ro).
    channels_file: Path | None = Path("/roster/channels")
    admin_role: str = ""
    # Dedicated roles with no Discord administrative permissions. Picker
    # overrides are applied separately with a user-authorized Discord token.
    command_reader_role: str = Field("", pattern=r"^([0-9]{15,21})?$")
    command_operator_role: str = Field("", pattern=r"^([0-9]{15,21})?$")
    command_admin_role: str = Field("", pattern=r"^([0-9]{15,21})?$")
    command_owner_role: str = Field("", pattern=r"^([0-9]{15,21})?$")

    # ── Identity ─────────────────────────────────────────────────────────────
    link_url: str = "https://discord-link:8110"
    ds_task_actor_token: str = ""
    docling_task_actor_token: str = ""
    task_grants_required: bool = True
    # Datastore tool listing from discord-link's catalog (app/tool_catalog.py).
    tool_catalog: Literal["off", "shadow", "enforce"] = "off"
    # Tool calls decided under policies/calls.cedar (app/callauthz.py). "shadow" logs the
    # verdict beside the live one (cedar_shadow) and never changes a call; "enforce" makes the
    # policy's deny final, before the live hooks, which keep the approval cards.
    call_policy: Literal["off", "shadow", "enforce"] = "off"
    # Hidden-character screening of user messages and tool results (app/text_guard.py):
    # "shadow" logs text_guard and counts on /metrics; "enforce" hands the model clean text.
    text_guard: Literal["off", "shadow", "enforce"] = "shadow"
    # Local toxicity and prompt-injection classifiers in the guardrails sidecar
    # (app/guardrails.py). Inert while guardrails_url is empty.
    guardrails: Literal["off", "shadow", "enforce"] = "shadow"
    guardrails_url: str = ""
    guardrails_timeout: float = 20.0
    # Static reverse engineering of an attached file in the binary-analysis sidecar
    # (app/binary_analysis.py). Its tools are offered only while this is set.
    binary_analysis_url: str = ""
    # The local OpenSanctions index (yente, docs/sanctions-cache.md); sanctions_screen is
    # offered only while this is set.
    sanctions_url: str = ""
    # Gated catalog tools ask through discord-link's approval records (app/tools.py).
    server_approvals: bool = False
    # "flat" offers every tool each turn; "tiered" offers the core set plus
    # load_tools(domain), and the model loads a domain when it needs one
    # (app/tool_provider.py). Comma-separated domains to load up front.
    tool_surface: Literal["flat", "tiered"] = "tiered"
    tool_surface_preload: str = ""
    # Static fallbacks only: workload credentials (app/workload_identity.py) are primary.
    link_internal_token: str = ""
    authorized_emails: str = Field(..., min_length=3)
    principals: str = Field(..., min_length=3)
    # Where discord-link renders the live roster (a shared volume, mounted :ro).
    # None disables the file source; the env seed is then the only source.
    principals_file: Path | None = Path("/roster/principals")

    # ── Backends ─────────────────────────────────────────────────────────────
    docling_url: str = "http://docling-ingest:8090"
    # Third-party API keys (docs/byok.md). A person's own key, registered with /keys, always
    # comes first; these are the operator's fallbacks for the unmetered providers. SerpApi and
    # QuiverQuant are metered: their operator keys are ignored unless metered_operator_keys
    # is true (evals and suites), and compose does not pass them.
    metered_operator_keys: bool = False
    tavily_api_key: str = ""
    quiverquant_api_key: str = ""
    fred_api_key: str = ""
    # api.data.gov keys for congress.gov and OpenFEC; empty runs on the shared DEMO_KEY
    # (30 requests an hour). lda.gov needs no key; one lifts its 15/minute anonymous limit.
    congress_api_key: str = ""
    fec_api_key: str = ""
    lda_api_key: str = ""
    # SerpApi: Google Maps places, reviews and directions, Google Flights, YouTube.
    serp_api_key: str = ""
    offshore_graph_url: str = ""
    offshore_graph_password: str = ""
    # The project CA the certificates of offshore-graph and congress-graph chain to
    # (app/bolt.py): the only CA their drivers trust.
    bolt_ca: str = "/certs/ca.crt"
    # The congress store (congress/README.md): members since 1987, terms, parties, committees,
    # caucuses and votes, loaded by congress-sync. Empty url, or congress_store false: the
    # politics tools use congress.gov as before.
    congress_store: bool = True
    congress_db_host: str = ""
    congress_db_ca: str = "/certs/ca.crt"  # the project CA the store's certificate chains to
    congress_db_password: str = ""  # the read-only congress_reader role
    congress_graph_url: str = ""
    congress_graph_password: str = ""  # Neo4j Community has one user: READ sessions, templates only
    # SEC asks automated clients to name themselves and a contact in the User-Agent.
    sec_user_agent: str = "TitusResearchAgent/1.0 (automated research bot)"
    kaggle_username: str = ""
    kaggle_key: str = ""
    # Same story for HF: public datasets need no token. Shared with the vLLM
    # build, which uses it as a BuildKit secret to pull weights.
    hf_token: str = ""
    dataset_soft_limit_bytes: int = 100 * 1024 * 1024
    ds_kernel_url: str = ""
    browser_mcp_url: str = ""
    # ── the relationship graph (app/graph.py) ────────────────────────────
    # nginx's internal MCP gate; the bot never holds the database password.
    resource_api_enabled: bool = False
    resource_collections_enabled: bool = False
    resource_postgres_enabled: bool = False
    graph_provisioner_url: str = ""
    # Where work items (tickets) live: the docling markdown vault, or the control plane's
    # event-sourced store at {graph_provisioner_url}/v1/tickets. Flipped at cutover.
    ticket_backend: Literal["docling", "control-plane"] = "control-plane"
    goals_enabled: bool = False
    graph_broker_url: str = ""
    data_broker_url: str = ""
    data_broker_key_file: Path = Path("/run/data-broker-agent/signing.pem")
    data_broker_queries_file: Path = Path("/run/data-broker-agent/queries.json")
    data_broker_ca_file: Path | None = None
    # Proves graph requests come from this bot; a file shared with discord-link only.
    graph_actor_token_file: Path = Path("/run/secrets/graph-actor-token")

    def graph_actor_token(self) -> str:
        try:
            return self.graph_actor_token_file.read_text().strip()
        except OSError:
            return ""

    rag_score_threshold: float = 0.63
    # A channel search whose best shared hit scores below this mentions the user's private
    # matches (count and score only). Sampled bge-base scores: real topics 0.70+, nonsense 0.64.
    rag_weak_score: float = 0.68

    # ── Metrics ──────────────────────────────────────────────────────────────
    metrics_port: int = 9102
    metrics_host: str = "0.0.0.0"  # noqa: S104
    # Bearer the control plane presents when it reports a finished operation
    # (app/operation_watch.py); unset disables the listener route.
    operation_notify_token: str = ""
    agent_api_enabled: bool = False
    agent_execution_enabled: bool = False
    agent_api_port: int = 8111
    agent_api_host: str = "172.20.0.21"
    agent_api_proxy: str = "172.20.0.15"
    # The debugger routes of the session API (app/logs_api.py, docs/agent-api.md): the bot
    # reads its own log lines back from Loki, with the window and the count capped; the
    # per-request trace index (app/traces.py) keeps this many recent turns.
    loki_url: str = "http://loki:3100"
    loki_timeout_seconds: float = Field(8.0, gt=0, le=60)
    logs_limit_max: int = Field(500, ge=1, le=5000)
    logs_window_max_hours: int = Field(720, ge=1, le=24 * 365)
    trace_history: int = Field(64, ge=1, le=1000)
    # Record each turn on its thread's ticket: a `turn` event on the chain and the model's
    # inputs in the control plane's turn store (docs/ticket-workspace.md). Off records nothing.
    turn_records: bool = True
    # Seconds one turn may spend writing its record; past it the record is dropped.
    turn_record_timeout_seconds: float = Field(8.0, gt=0, le=60)
    # Facts kept per trace for the rules workbench's replay by rid (0 keeps none).
    trace_facts_max: int = Field(400, ge=0, le=5000)
    # Where the rules workbench's graph corpora are mounted read-only (docker-compose.yml).
    rule_corpora_root: str = "/corpora"

    # ── Security feeds ───────────────────────────────────────────────────────
    feed_owner_id: str = ""
    public_corpus_owner: str = ""
    feed_alert_channel: str = ""
    # Where a newly onboarded person enrolls a passkey/security key and signs in.
    access_launcher_url: str = "https://yourteam.cloudflareaccess.com/AddMfaDevice"
    # How often to check for redeemed /onboard invitations and DM the inviter; 0 disables.
    onboard_notice_seconds: int = 30
    feed_alert_keywords: str = ""
    # 0 disables polling. The default checks the approved source registry every
    # 30 minutes; startup logs the live source count from SQLite.
    feed_poll_seconds: int = 1800
    feed_db_path: str = "/data/feeds/feeds.db"
    # Exact-match cache for public upstream responses (app/upstream_cache.py).
    upstream_cache: Literal["on", "off"] = "on"
    upstream_cache_path: str = "/data/feeds/upstream-cache.db"
    upstream_cache_max_mb: int = 512

    # ── Model ────────────────────────────────────────────────────────────────
    model_base_url: str = "https://llama-cpp:8000/v1"
    model_api_key: str = Field("unused", min_length=1)
    inference_oauth: bool = False
    inference_key_dir: Path = Path("/data/inference-identity")
    # Must match llama-server's --alias, or the request 404s on an unknown
    # model name. Set from LLAMA_MODEL_NAME in llama-cpp/Dockerfile.
    model: str = "Qwen/Qwen3.8-27B"
    effort: str = "medium"
    max_tokens: int = -1
    history_limit: int = 40
    max_iterations: int = 12
    # Once a message uses an investigation tool (the integrity domain), it may
    # run this many model turns and this long instead.
    investigation_max_iterations: int = 30
    investigation_budget_seconds: float = Field(0.0, ge=0, allow_inf_nan=False)
    # Estimated tokens of conversation (system prompt and tools excluded) above
    # which older tool results are replaced by their key lines. The model's
    # context is 40,960 tokens, about 10k of it system prompt and tools (config.yaml
    # sets the live value; this default matches the older 28,672 window).
    compact_after_tokens: int = 12000
    # The model's context window (llama-server's LLAMA_CTX) and the room kept for the
    # answer: the prompt (system, tools, history) must fit in the difference. Older tool
    # results are compacted first; whole older turns are dropped when that is not enough.
    context_tokens: int = Field(28672, ge=4096)
    output_reserve_tokens: int = Field(4096, ge=256)
    # After an answer that used fact-recording tools, a second narrow model call turns its
    # sentences into claims and the Mangle rules mark each proved, contradicted or unverified.
    check_claims: bool = True
    # Deadlines below: 0 = none (2026-11-06); a goal run's deadline still bounds them.
    check_claims_seconds: float = Field(0.0, ge=0, allow_inf_nan=False)
    # Claims first: a draft with contradicted or unsupported claims is rendered again from
    # its verdicts and checked again before the reader sees it (reasoning.review).
    check_claims_revise: bool = True
    check_claims_revise_seconds: float = Field(0.0, ge=0, allow_inf_nan=False)  # 0: none
    # The feedback turn: a draft with failed claims sends the agent back to its tools once,
    # with the verdicts as its observation; the new draft is kept only when verified better.
    check_claims_feedback: bool = True
    check_claims_feedback_seconds: float = Field(0.0, ge=0, allow_inf_nan=False)
    # One run of the Mangle reasoner binary (app/mangle.py). Measured medians are milliseconds
    # (/metrics discord_bot_reasoner_seconds); the cap only catches a runaway derivation.
    reasoner_seconds: float = Field(30.0, gt=0)
    # Zero disables optional response deadlines; credential and goal expiry remain enforced.
    request_timeout: float = Field(0.0, ge=0, allow_inf_nan=False)
    # One retry, not two: a retry of a slow call is a multiplier on the budget.
    model_max_retries: int = 1
    run_budget_seconds: float = Field(0.0, ge=0, allow_inf_nan=False)
    run_ceiling_seconds: float = Field(0.0, ge=0, allow_inf_nan=False)
    agent_api_timeout_seconds: float = Field(0.0, ge=0, allow_inf_nan=False)
    goal_run_seconds: int = Field(0, ge=0)
    # Tool calls one goal run may reserve from the cumulative budget; 0 = all remaining.
    goal_run_calls: int = Field(0, ge=0)
    # How long an approval card waits for a click. A goal run is unattended work, so its
    # cards wait longer before a timeout counts as a decline.
    approval_timeout_seconds: int = Field(300, ge=30)
    goal_approval_timeout_seconds: int = Field(1800, ge=30)
    # Unattended milestone runs on an adopted plan: how often the worker looks, the pause
    # between runs on one ticket, and how many runs one adoption may start before it stops
    # and asks the owner to confirm continuing.
    goal_unattended_poll_seconds: int = Field(60, ge=5)
    goal_unattended_gap_seconds: int = Field(30, ge=0)
    goal_unattended_max_runs: int = Field(24, ge=1)
    goal_unattended_max_idle: int = Field(2, ge=1)
    # Facts from a ticket's earlier runs preloaded into each new run's research (newest
    # first); 0 turns the store's replay off while it still records.
    goal_facts_preload: int = Field(400, ge=0)
    # The planner's one structured call may use the model's thinking mode (slower; the
    # agent loop never does). Judged 2026-10-31, docs/goals.md.
    goal_plan_thinking: bool = False
    # The planner's output budgets, reasoning included (thinking counts against max_tokens).
    # Measured 2026-11-01 with thinking on, through the bot's own structured-output path:
    # the outline call wrote 8,233-14,160 tokens (202-352 s); milestone and brief calls
    # 321-2,275 (8-55 s). Without thinking a whole plan was 334-742. The outline cap stays
    # under the gateway's 900 s stream window at ~39 tokens/s (20,000 tokens ~ 513 s).
    # The gateway refuses a request above LINK_INFERENCE_MAX_TOKENS (16,384).
    goal_plan_outline_max_tokens: int = Field(16_000, gt=0, le=16_384)
    goal_plan_max_tokens: int = Field(3000, gt=0, le=30_000)
    goal_plan_timeout: float = Field(600.0, gt=0, le=840, allow_inf_nan=False)
    # Where report_publish writes bundles (the agent-workspace volume nginx serves at
    # /artifacts) and the public base those paths are reached under.
    # Days a server thread's recorded facts and lookups are recalled into its later messages
    # (thread_memory); 0 turns it off. DMs are never remembered this way.
    thread_memory_days: float = Field(14, ge=0)
    reports_dir: str = "/artifacts/reports"
    artifacts_url: str = "https://dashboards.example.com/artifacts"
    # The file vault (file-vault/): where uploads for analysis are stored. Empty turns
    # uploads off.
    file_vault_url: str = ""
    # The origin the agent API, the settings page and the ticket page are served from
    # (nginx's agent server_name). mcp_api admits a request only for this host and, when a
    # browser sends one, this Origin. The deployment sets it (DISCORD_SITE_ORIGIN in
    # docker-compose.yml, from AGENT_HOST in .env); the default is a placeholder.
    site_origin: str = Field("https://agent.example.com", pattern=r"^https://[A-Za-z0-9.-]+$")
    # The ticket page (nginx /tickets/): pings link a person to a ticket there.
    tickets_url: str = "https://agent.example.com/tickets/"
    # The loop stops (reasoner/loop.mg) before a run the goal's remaining time could not admit.
    goal_unattended_min_seconds: int = Field(60, ge=10)
    # Model turns an unattended run may use for research before the harness makes it
    # record milestone state and a handoff (research milestones take dozens of calls).
    goal_unattended_max_iterations: int = Field(40, ge=4)
    max_repeat_tool_calls: int = 2
    # Times one leg may recover from a response that overran max_tokens (the partial
    # message is kept and the model is told to take smaller steps) before it is an error.
    max_output_truncations: int = Field(2, ge=0)
    max_consecutive_throttles: int = 2
    # Retries of a refused action (a paid search past a declined budget, say) before the
    # turn ends: each is refused without a card, so only this stops a model that insists.
    max_declined_repeats: int = Field(2, ge=0)
    # How long rag_ingest_url waits for docling before answering "still indexing". A report
    # PDF takes three to four minutes to parse, so a shorter wait reports pending for
    # documents that do land during the turn.
    ingest_wait_seconds: float = Field(240.0, ge=10)

    max_approvals_per_message: int = 6
    # Approval rounds a goal run may go through: the owner is at the keyboard, cards wait
    # 30 minutes, and a milestone legitimately needs many writes and paid searches.
    goal_approvals_per_run: int = Field(40, ge=1)

    metered_calls_per_run: int = 8

    @property
    def allowed(self) -> frozenset[str]:
        return _ids(self.allowed_channels)

    @property
    def exec_allowed(self) -> frozenset[str]:
        return _ids(self.exec_channels)

    @property
    def authorized(self) -> frozenset[str]:
        return frozenset(e.strip().lower() for e in self.authorized_emails.split(",") if e.strip())


settings = Settings()
