# Titus

A self-hosted, containerized agent platform with a Discord interface, local
inference, document retrieval, and isolated Python/data tools. This is an
operator-configured research system, not a turnkey hosted service.

[![Semgrep](https://github.com/elatedmaniac/titus/actions/workflows/semgrep.yml/badge.svg?branch=main)](https://github.com/elatedmaniac/titus/actions/workflows/semgrep.yml)
[![SAST: Semgrep](https://img.shields.io/badge/SAST-Semgrep-0a8f6b)](docs/linting.md)
[![lint: ruff, mypy, clippy](https://img.shields.io/badge/lint-ruff%20%7C%20mypy%20%7C%20clippy-4b6cb7)](docs/linting.md)
[![sandbox: gVisor](https://img.shields.io/badge/sandbox-gVisor-5a5a5a)](docs/SYSTEM.md)
[![license: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

## Local setup

You need Linux, Docker with Compose/BuildKit named-context support, a compatible
GPU/runtime for the selected inference profile, and gVisor for execution workers.
Deployment also requires your own Discord application, Google/Cloudflare identity
configuration, hostnames, and credentials. Review deployment-specific values in
Compose, nginx and helper scripts before using another environment.

The nginx build pulls a pinned Docker Hardened Image from `dhi.io`; use
`docker login dhi.io` if registry authentication is required.

1. Review `.env.example` and create an ignored local `.env` for your settings.
2. Review `.envrc`; it loads local settings and credentials from `pass strands/`.
   If using direnv, authorize the reviewed loader with `direnv allow`. Do not
   shell-source `.env`; it is configuration data.
3. Configure required credentials, file-mounted secrets, identity audiences and
   container runtimes before starting services. Do not commit live settings.
4. Install pre-commit and run `pre-commit install` in each clone.

```sh
docker compose --profile discord up --build -d
python scripts/stack.py status
docker compose logs -f discord-bot
```

The `discord` profile is required for both the bot and identity service.
`python scripts/stack.py groups` lists grouped operations. Compose resource names
and the `pass strands/` namespace retain their existing names independently of
this repository's name.

The optional remote MCP listener and agent execution are independently disabled
by default. Configure a dedicated Access audience and validate OAuth before
enabling `DISCORD_AGENT_API_ENABLED` or `DISCORD_AGENT_EXECUTION_ENABLED`.

Corpus files can be checked against VirusTotal by SHA-256 before they are parsed
(off by default; hash lookups only, file bytes are never sent). Install the key
with `python3 scripts/virustotal-api-key.py`, set `INGEST_VT_SCANNING=monitor` to
observe, then `enforce` to gate: malicious files are quarantined, unknown binaries
are held for the corpus curator, and every release or denial is audited. Modes,
free-tier quota behaviour and the curator runbook are in
`docs/virustotal-scanning.md`.

## Authentication and onboarding

Titus access uses tiers **Reader < Operator < Admin**, plus an **owner** check for
the public corpus curator. The exact command surface (8 groups), the tier each
command needs, and the bot's tool domains are generated from the code in
[`docs/SYSTEM.md`](docs/SYSTEM.md). Decisions (approve, run, release, close) are
buttons on list cards, never ids pasted to the agent. Slash commands are
server-only; DM setup buttons and plain-text research remain available.

Onboarding (`/admin onboard user tier email`) sends one private **Get started**
link by DM and a private receipt to the inviting admin; it posts no channel
announcement. Give the invitee's Google address: the link then completes on
sign-in for that address alone and any other address is refused. Without it the
browser asks the invitee to confirm the accounts before binding them. If DMs are blocked,
the admin asks the invited user to run `/login` for their own private link.
The private receipt and `/admin onboard-status` show a non-secret invitation ID,
recipient, Discord origin, UTC creation/expiry, delivery result and lifecycle
state. Reissued invitations keep their earlier records as superseded.
Users complete Google sign-in, a Cloudflare second factor (biometrics, a
security key or an authenticator app) in the browser; an invited address links on sign-in, and other first links and every re-link ask for confirmation. If Cloudflare enrollment ends in its launcher, reopen the same
private link. Links last 24 hours and are single-use; `/login` remains the server recovery command.
Admins use `/admin onboard-status` to see delivery and linking history; the inviting
admin receives the existing completion DM. Google/MFA screens are outside the
application timeline, so an issued link is not evidence of a browser visit.

`/admin ban` records a persistent application ban, revokes credentials and job
authority, removes membership, and queues Cloudflare logout. Role cleanup retries
automatically. `/admin unban` removes the block without restoring access: issue
a fresh `/admin onboard` invitation. `/logout` remains sign-out, while
`/admin offboard` removes eligibility without a persistent ban. Bans are distinct
from Discord server bans and from personal data-erasure requests.

The owner can request full offboarding with `/admin offboard` and
`remove_identity:true`. This revokes local credentials/jobs, blocks Access
re-registration, revokes Cloudflare sessions, deletes the specified MFA
registrations, and deletes the Access user. The command requires confirmation;
`/admin onboard-status` shows each step and safe retry errors. Cloudflare does not expose
a documented MFA-list API: supply `mfa_devices` as comma-separated device IDs
from Zero Trust → Users → MFA devices, or `none` only after checking the inventory.
Without this inventory the worker pauses before deleting an existing identity.
It never deletes passkeys or TOTP entries stored on the user's own devices.

Configure `CF_OFFBOARD_GROUP_ID` and `CF_OFFBOARD_APP_IDS`; every allow policy on
those applications must exclude the dedicated **Titus offboarded identities**
group. `CF_INVITED_GROUP_ID` and `CF_INVITED_APP_IDS` name the roster-synced
**Titus invited** group the agent application's allow policy includes; the
control plane keeps it equal to the roster (docs/settings-spa-plan.md). The worker checks that coverage before modifying the group. Use a reserved
`example.invalid` placeholder to keep the otherwise-empty group valid. Group
updates have one service-owned writer; don't edit membership concurrently.
`LINK_CF_CLEANUP_TOKEN_FILE` may override the mounted logout credential for a
separately scoped credential with Access group/user/MFA management permissions.
Owner/admin identities are protected; demote other admins before cleanup.

Cleanup retries survive restarts with bounded backoff. The block persists after
completion. Owner-only `/admin restore` releases it for a new `/admin onboard`
invitation; it restores no membership or credentials and refuses active bans or
unfinished cleanup. Ordinary offboarding and `/logout` do not erase MFA.

For command visibility, create four dedicated Discord roles with **no server
permissions**, below the bot's role, and configure `DISCORD_COMMAND_*_ROLE` in
`.env.example`. The bot reconciles those roles from the authoritative roster.
After command sync, configure each top-level command in **Server Settings →
Integrations → Titus**: allow the appropriate tier roles (including higher
tiers), deny everyone else, and leave setup/help/personal privacy available.
Restricted commands default to Discord administrators until overrides are set;
runtime Titus checks apply even to Discord administrators.

The container command `python -m app.command_permissions` prints the exact live
permission plan. Its `--apply --bearer-file PATH --backup PATH` mode requires a
private file containing a user-authorized Discord Bearer token with
`applications.commands.permissions.update`; the user needs Manage Server and
Manage Roles. It snapshots current overrides and verifies each write. A bot token
cannot perform these permission updates. Review existing overrides before
deploying renamed commands, since Discord removes overrides for deleted commands.

Rebuild the affected images together before rollout; back up the identity SQLite
database before the tier migration. Verify the command picker with a non-admin
Reader and Operator on both desktop and mobile after applying the overrides.

## Owned graphs and the Rust broker

The main `docker-compose.yml` contains the complete production graph path.
The native control-plane provisioner stores graph IDs, stable owners and lifecycle state
in `rag-tenants:/data/docling/graphs/registry.sqlite3`; each owned Neo4j Community
instance has its own managed volume. The Rust control-plane service (`data-broker`)
has no published port. It owns the Docker socket for fixed graph and sandbox
lifecycle operations; database credentials never reach the agent.

Use `graph_create`/`graph_list` and `graph_status`, then pass the returned
`graph_id` to `graph_schema`, `graph_query` or `graph_write`. IDs are required;
there is no shared-graph fallback. Writes show graph ID, Cypher and parameters
for human approval. Every registered agent tool enforces current Cedar authority,
revocation, role and conversation scope, with rechecks after approval waits.
The Rust broker authenticates the workload and resolves each graph/action grant
against current ownership at the provisioner. Neo4j compilation and a closed
operator allowlist constrain statements before execution.

Services authenticate to each other with short-lived workload tokens issued by the
control plane (`docs/workload-credentials.md`); enroll a workload with
`python3 scripts/workload-enroll.py <client>`. The former static actor and broker
secrets are no longer mounted. Keep `.secrets` private and never commit it. Preserve
registry, per-graph credentials and database volumes together for recovery.
The Docker socket group in Compose is host-specific; its read-only mount does
not restrict Docker API mutations, so provisioner lifecycle validation matters.

`BROKER_MODE=managed-graphs` checks its credentials and provisioner readiness.
With `DISCORD_RESOURCE_API_ENABLED=true` the graph tools route writes through
durable catalog operations and reads through the audited read route; the
`/graphs` compatibility routes remain for older callers.
The legacy FinCEN fixtures, Compose overlay and pre-consolidation broker harnesses
have been removed; `control-plane/tests/live/` exercises managed graphs end to end.

Access-linked identity and the existing Google account connection remain available.
The shared Neo4j database/MCP sidecars and nginx graph/Bolt gateway are retired;
the old Browser hostname returns 410. Old data volumes are preserved for rollback.
The Cloudflare MCP portal remains a proposal, not a deployed replacement gateway.

## Unified Rust control plane

The `data-broker` Compose service builds `control-plane/` and runs one Rust
process for identity, Cedar authorization, the resource catalog, graph, Qdrant
collection and PostgreSQL provisioning, approved dataset imports, inference
authorization, the sandbox broker and the DS session supervisor. The runtime
image contains no interpreter: only `control-plane`, `catalog-migrate` and the
system SQLite library. Ingestion workers, model inference and untrusted Python
stay in their own containers. Every route, datastore and environment name it
reads is listed in [`docs/SYSTEM.md`](docs/SYSTEM.md), generated from
`control-plane/src/describe.rs` (which `cargo test` keeps equal to the routers).

```mermaid
flowchart LR
    bot[discord-bot] -->|8113 catalog and graph routes| cp[control-plane]
    bot -->|8110 identity| cp
    bot -->|8100 DS sessions| cp
    nginx -->|identity 8110| cp
    cp -->|operation completions 9102| bot
    cp -->|Docker API| neo4j[(managed-graph-*)]
    cp -->|Docker API| pg[(managed-db-*)]
    cp -->|Docker API, gVisor| workers[sandbox workers]
    cp -->|HTTPS| qdrant[(qdrant)]
    cp -->|llm-net| llama[llama-cpp]
```

### Identity

Every identity route is native Rust behind `CONTROL_IDENTITY=true`. The old
`CONTROL_NATIVE_IDENTITY_READS`, `_WRITES` and `_API` flags are gone; there is no
Python fallback, and a route without a Rust handler answers 501
`route_not_migrated` (currently none). Startup creates or migrates the identity
schema, seeds the roster once from `LINK_PRINCIPALS`, and publishes the roster and
revocation files. `/graph-auth/*` returns 410 as a retired route. `/jwks`
publishes the task-signer keys; `/healthz` carries the native self-test verdict.
Access JWTs are still verified by issuer, audience and signature, browser POSTs
require the HMAC CSRF token, and existing Discord bindings, invitations, tiers,
moderation, offboarding, Google consent and inference OAuth keep their table
layouts and stable IDs.

The task signer rotates: `LINK_TOKEN_SIGNING_KEYS` lists seeds, the first signs
and all are published; `LINK_TOKEN_SIGNING_KEY` remains valid as a single-key
configuration. Every verifier (control plane, bot, docling, rag-mcp) accepts
any published `kid`. The procedure is in `docs/identity-key-rotation.md`.

Operator tooling that used to run Python inside the image is now a subcommand of
the binary, and the wrapper scripts call it:

| Task | Command |
| --- | --- |
| Mint a scoped service token | `scripts/mint-service-token.sh <email> <aud> [ttl]` → `control-plane mint-token` |
| Generate a signer seed | `scripts/gen-token-key.sh` → `control-plane gen-token-key` |
| Inference workload keys | `scripts/inference-enroll.py [--reenroll]` → `control-plane identity-keys enroll|reenroll|disable|status|revoke-key --kid ID|recover-issuer` |
| Privacy erasure maintenance | `scripts/privacy.py` → `control-plane privacy-maintenance` (JSON on stdin) |
| Identity migration plan/apply/rollback/associate | `scripts/identity-migration.py` → `control-plane identity-migration` |
| Volume ownership preparation | `scripts/control-plane-storage.py` → `control-plane storage-prepare` |

### Resource catalog

`CONTROL_RESOURCE_API=true` installs `/v1/resources`, `/v1/operations` and
`/v1/imports`. The catalog (`graphs/registry.sqlite3`, WAL, `synchronous=FULL`,
schema version 3) is the single authority for graphs, owned collections and
databases; the legacy `graphs` and tenant tables are compatibility views. Every
request carries a workload token and an acting-user task grant; Cedar
(`control-plane/policies/resources.cedar`) and the live binding, tier and
revocation state are rechecked before dispatch, at every backend side effect
and before results are released. Idempotency keys and request digests make
retries safe; the same key with different arguments is a 409.

What changed in this milestone:

- Grants are tier-bound at grant time: a reader-tier principal cannot receive
  `writer`, and only linked principals can be targets. `CONTROL_RESOURCE_SHARING`
  still gates grant creation pending the two-identity live test.
- Cancellation is observed by adapters: a running operation aborts at its next
  boundary, the operation ends `cancelled`, and a resource whose backend effect is
  ambiguous enters `reconciliation_required`.
- Deletion leaves a tombstone (`deleted_at`, `deleted_by`), purges grant and
  backend rows, cancels queued work, and a failed purge is `delete_failed` and
  retryable with the current revision.
- Existing RAG collections are adopted as `protected` resources via
  `catalog-migrate --plan-collections` / `--offline-apply-collections`; they can
  be inspected and queried, never mutated or deleted here.
- Owned Qdrant collections gain `collection_upsert` (128 points) and
  `collection_delete_points` (1024 ids); creation writes the backend first and
  adopts interrupted creations on restart.
- `GET /v1/readyz` reports each installed capability and backend reachability;
  `GET /control-plane/metrics` on the private 8120 listener exposes Prometheus
  counters for authorization failures, queue time, provisioning latency, quota
  refusals, reconciliation failures and orphaned resources.
- Concurrency is operator-controlled: `CONTROL_READ_SLOTS` and
  `CONTROL_DISPATCH_WORKERS` (default 8). Saturation refuses with 429; nothing
  queues without bound.

Owned PostgreSQL databases (`CONTROL_RESOURCE_POSTGRES=true`) run one
digest-pinned `postgres:18` container and volume per resource on the internal
managed network, read-only root filesystem, no published port. Bootstrap creates
`db_owner`, `db_writer` and `db_reader` groups with login members, revokes
PUBLIC, sets default privileges and per-role timeouts. Reads run as the reader in
read-only transactions; mutations are single parameterized statements as the
writer; schema changes are structured plans compiled to DDL; backups are
`pg_dump` archives and restores create a separate resource. The SQL gate is a
filter, not the authorization boundary; the role privileges are. `INGEST_DB_*`
variables set the network, exchange volume and count limits. See
`docs/postgres-resources.md`.

Approved dataset imports take only staged session artifacts (CSV, JSONL; Parquet
behind the `parquet-imports` cargo feature) referenced through session
membership. `POST /v1/imports/plans` records an immutable plan with source
hashes, destination revision, schema/ontology/vector profile and mappings;
approval is bound to the plan digest and the destination's current revision;
execution is a checkpointed operation with deterministic record ids, resumable
after restart and cancellable between batches. Counts, rejected records and
provenance are recorded. See `docs/dataset-imports.md`.

The bot exposes the same API as agent tools (`resource_*`, `collection_*`,
`database_*`, `import_*`, `operation_cancel`) and as the `/resources` Discord
command group: `list`, `create`, `inspect`, `share`, `unshare`, `permissions`,
`status`, `cancel`, `delete` (re-enter the exact revision) and `import` (approve
by destination, plan id and digest). `DISCORD_RESOURCE_API_ENABLED`,
`DISCORD_RESOURCE_COLLECTIONS_ENABLED` and `DISCORD_RESOURCE_POSTGRES_ENABLED`
gate the tool surface per kind.

### DS supervisor

`CONTROL_NATIVE_DS=true` is the production configuration. The Rust supervisor on
`data-broker:8100` owns admission, membership, execution authorization, per-user
queue wait (`DS_QUEUE_WAIT_SECONDS`), cancellation, idle reaping, uploads,
notebook saving and artifact publication, using the existing `sessions` table and
Cedar policy. Session runtime and cell history are persisted in
`sessions.sqlite3`; after a restart, workers are reconciled with the broker, saves
still work, and the next admission reports `kernel_reset: true` rather than
pretending Python memory survived. The sandbox broker runs in the control plane's
process; there is no other transport to it. Workers are unchanged: gVisor
`runsc-bounded`, no network, read-only root, dropped capabilities, verified cgroup
limits, no credentials. A worker has one CPU of quota and sees two: the runtime
wrapper (`scripts/runsc-bounded.py`) narrows the sandbox's CPU affinity to its quota,
never below two, so libraries that size a thread pool from the CPU count do not start
one thread per host CPU; polars is also capped to one thread by the worker's
environment. `ds-kernel/` is the worker image only: its Compose entry is
under the `build` profile, which builds the image and never starts a container.

Cutover procedure (already applied): stop `ds-kernel` and every writer of
`agent-workspace`/`session-state`, run
`python scripts/prepare-native-ds.py --backup-directory /absolute/private/backup`,
set `CONTROL_NATIVE_DS=true` and `DISCORD_DS_KERNEL_URL=https://data-broker:8100`,
recreate `data-broker` and `discord-bot`.

### Rollback

The pre-migration image is tagged `vulkan-rollback:data-broker-before-native-all`,
and volume snapshots and DS preparation receipts live under
`~/vulkan-backups/<timestamp>-*`. The legacy Python session supervisor and the
socket it used were removed from the repository, so there is no supported way back
to it from current images; rollback of a change is `git revert` and a rebuild.
The Python identity service has no rollback path other than the rollback image
and the `before-native-all` volume snapshots. Catalog schema migrations are
additive; the compatibility views keep older readers working.
`docs/control-plane-migration.md` records the full procedure.

### Validation

Build from the repository root:
`docker build -f control-plane/Dockerfile -t titus-control-plane:native-all .`
and `--target check -t titus-control-plane:native-all-check` for the stage that
holds the compiled test binaries. Rust checks: `cargo fmt --check`,
`cargo clippy --all-targets --all-features --locked -- -D warnings`,
`cargo test --all-features --locked` in `control-plane/` and `sandbox-broker/`.
The container policy is `python scripts/container-policy.py`.

The operator-only harnesses in `control-plane/tests/live/` run against the
deployed stack. They share
`control-plane/tests/live/_control.py`, which reads container configuration with
`docker inspect`, snapshots SQLite tables in a disposable helper container, mints
grants through the native identity API and never needs an interpreter inside the
control plane. Each creates UUID-marked test resources and cleans up exactly:
`resource_agent.py --agent-image strands-agents-discord-bot` (real agent tools,
30 refusal probes, latency gate), `resource_collection.py`, `resource_authority.py
--image titus-control-plane:native-all-check`, `identity_reads.py --native`,
`identity_write_states.py` / `identity_binding_states.py` (actual-table copies
checked by the Rust test binary), `session_supervisor.py` (real gVisor worker,
`--restart` opt-in because it restarts production), and the PostgreSQL and import
`#[ignore]` tests run from the check image inside the managed network with a
scratch `INGEST_DATA_DIR`, never the live catalog.

Latency gate (p95 must stay within the greater of 20% or 5 ms of the legacy
path, 1024 samples each): concurrency 8 passes with no overload retries;
concurrency 1 misses by about 0.4 ms and concurrency 4 by about 5 ms. The
catalog read path commits a durable, fsync'd audit record before releasing
results, which the legacy path never did, so this gap is the cost of the
auditing design rather than a regression to chase; record fresh numbers after
any change to `reads.rs`.

## Binary analysis sidecar

`binary-analysis/` gives the agent static reverse engineering of an attached file: what it
is, its notable strings, imports, functions and decompiled code. It wraps
[REA](https://github.com/morluto/rea) and Ghidra headless behind a front that offers only
static views, runs under gVisor on an internal network with no route out, and never runs
what it is given. The bot tools are `binary_open` (asks first) and `binary_inspect`, in the
`reversing` domain at operator tier. Design, controls and limits:
[docs/binary-analysis.md](docs/binary-analysis.md).


## File vault

`file-vault/` takes uploads of up to 15 GB from a ticket's page, in resumable chunks, into a
content-addressed store kept for one year. The analysis sandbox mounts the store read-only
and triages each file: type, entropy map, notable strings and the members of a container.
Nothing uploaded is run, and no route returns a file's bytes. See `docs/file-vault.md`.

## Inference identity and automatic rotation

The agent calls the Rust broker's OpenAI-compatible `/v1` routes using short-lived
inference access tokens. The identity service authenticates signed workload
assertions and checks current user bindings, roster membership and revocations.
The broker authorizes the exact model/operation before contacting llama.cpp and
rechecks active streams every 30 seconds. It limits concurrency, input/output size,
generation tokens and request duration. Disconnecting cancels the upstream request.

The agent's private workload keys live on `inference-identity`; the inference
issuer keys and registered public workload keys live under `link-data/inference`.
These are separate from the task-grant signer. Workload keys rotate every
seven days, issuer keys every 30 days, with ten-minute prepublication and bounded
old-key overlap. Acknowledged registration gates workload key activation; the
key-set proof is the SHA-256 of the sorted-key compact JSON of the submitted
keys. If every issuer key is revoked or retired, the native issuer bootstraps a
fresh key on its next reconcile instead of refusing service. The agent renews in
the background even when idle; failures deny inference without falling back to
its former shared API key.

Initial enrollment is an operator action after the new images and volumes start:

```sh
python scripts/inference-enroll.py
docker compose exec -T data-broker control-plane identity-keys status
```

The broker alone mounts `.secrets/inference/backend-key`, matching llama.cpp's
backend key. The agent does not join `llm-net` or receive that key. Prometheus
still uses `VLLM_API_KEY` for metrics, so that pass entry must remain. Internal
transport relies on this single host's private Docker networks. Qdrant, the two
PostgreSQL stores, the two Neo4j graphs of the compose file, llama.cpp and every
listener of the control plane serve TLS from the project CA; the other hops are not yet
encrypted ([docs/encryption.md](docs/encryption.md) lists them) and must not be
extended across untrusted hosts without TLS. No OAuth endpoints are exposed by the public nginx routes.

For emergency workload revocation, run
`docker compose exec -T data-broker control-plane identity-keys disable`. Existing
access tokens are denied on the next authorization check. Trusted recovery uses
`python scripts/inference-enroll.py --reenroll`; this disables the old identity,
generates fresh workload keys in place, and registers their public halves. Issuer
key revocation uses `identity-keys revoke-key --kid ID`, and
`identity-keys recover-issuer` explicitly invalidates all old issuer keys and
generates a new one. Keep backups private; never restore revoked key state into
active service.


## Contributing and validation

Keep changes focused and update this README when contributor-facing behavior
changes. Service dependencies and Python tests live in their container images;
there is no root Python environment to install, and the control-plane image has
no interpreter at all (its checks are Rust tests in the `check` build stage). Host cross-service tests use
Python's standard library. Rust services use locked dependencies and pinned
Docker build toolchains.

```sh
pre-commit run --all-files
python -m unittest discover -s tests/cross -p '*_test.py'
bash scripts/test.sh status
bash scripts/test.sh
```

Read a test's requirements before running it: some integration checks need
running containers, credentials, a GPU, or disposable gVisor workers. After Rust
changes, run `bash scripts/lint-rust.sh <changed-files...>` and the affected
crate's pinned Docker build checks. Compose supplies shared build contexts;
standalone builds need equivalent `--build-context` arguments.

The secrets hook scans **staged additions**, even with `--all-files`, using a
pinned Docker image with redacted output. Docker must be available; the first run
may download the scanner. Use `bash scripts/check-secrets.sh history` to scan
locally available history. Keep real emails, tokens and passwords out of source;
use reserved example addresses in fixtures. Hooks supplement manual review.
Gitleaks exceptions belong in `.gitleaks.toml`, scoped to exact fixture values
and paths; `pyproject.toml` exclusions configure Ruff only.

Only this root README is published as contributor documentation. Extended
operator notes, deployment receipts, agent instructions and research notes are
kept under `.agents/development/` with a local index and development skill, and
ignored by Git. Keep source comments and docstrings to one or two sentences about behavior.
Store detailed rationale, research, and historical explanations in ignored
`.agents/development/source-notes/` Markdown; preserve tooling directives and
text required by runtime interfaces.

## Local benchmark results

Recorded baselines, comparison answers and research evidence belong in the
Git-ignored `.agents/benchmarks/` directory. Keep reusable evaluation code and
question fixtures in the service `evals/` directories. Never stage run outputs.
Local agents can start at `.agents/benchmarks/README.md`; this private context
is not included in clones or container images and needs a separate backup.

Dataset tools stage approved inputs in session workers; NASA GISTEMP is available as `source=nasa`, `ref=gistemp-global`. The fixed `dataset_trend` tool fits annual CSV observations and reports conditional projections with input hashes and coverage. Three more tools run fixed code in the worker (`ds-kernel/session_analysis.py`) instead of code the model writes: `dataset_prepare` writes a copy of a table without exact duplicate rows and with missing-value markers blanked; `dataset_rank` ranks numeric columns against a target with rank-based statistics; `dataset_baseline` cross-validates a plain model for a target under one fixed protocol, beside a reference model, keeping rows with identical features in one fold.

People's own third-party API keys (SerpApi, QuiverQuant, Tavily, FRED, api.data.gov, LDA and
keyed YAML sources) are registered with `/keys set` or the VS Code command and sealed in the
control plane; see [docs/byok.md](docs/byok.md). `.envrc` exports the `pass` entries and four
host-side values only; Compose reads `.env` itself.

`config/pass-entries.txt` names credentials loaded by `.envrc`; unused entries
are not automatically exported. Run `python scripts/audit-configuration.py` for
a values-free inventory of `.env`/`pass` names and repository references.
References alone do not prove runtime use; optional scripts and local skills can
also consume credentials. Do not delete keys merely because they have no Compose
reference.

## Tech stack

**Languages**

![Python](https://img.shields.io/badge/python-%233670A0.svg?style=for-the-badge&logo=python&logoColor=ffdd54)
![Rust](https://img.shields.io/badge/rust-%23000000.svg?style=for-the-badge&logo=rust&logoColor=white)
![Go](https://img.shields.io/badge/go-%2300ADD8.svg?style=for-the-badge&logo=go&logoColor=white)
![TypeScript](https://img.shields.io/badge/typescript-%23007ACC.svg?style=for-the-badge&logo=typescript&logoColor=white)
![Bash](https://img.shields.io/badge/bash_script-%23121011.svg?style=for-the-badge&logo=gnu-bash&logoColor=white)

**Platform**

![Linux](https://img.shields.io/badge/Linux-%23FCC624.svg?style=for-the-badge&logo=linux&logoColor=black)
![Docker](https://img.shields.io/badge/docker-%230db7ed.svg?style=for-the-badge&logo=docker&logoColor=white)
![gVisor](https://img.shields.io/badge/gVisor-%235a5a5a.svg?style=for-the-badge)
![Nginx](https://img.shields.io/badge/nginx-%23009639.svg?style=for-the-badge&logo=nginx&logoColor=white)
![Cloudflare](https://img.shields.io/badge/Cloudflare-%23F38020.svg?style=for-the-badge&logo=Cloudflare&logoColor=white)
![Discord](https://img.shields.io/badge/Discord-%235865F2.svg?style=for-the-badge&logo=discord&logoColor=white)
![NVIDIA](https://img.shields.io/badge/nVIDIA-%2376B900.svg?style=for-the-badge&logo=nVIDIA&logoColor=white)
![GitHub Actions](https://img.shields.io/badge/github%20actions-%232671E5.svg?style=for-the-badge&logo=githubactions&logoColor=white)

**Services and data**

![FastAPI](https://img.shields.io/badge/fastapi-%23009688.svg?style=for-the-badge&logo=fastapi&logoColor=white)
![Pydantic](https://img.shields.io/badge/pydantic-%23E92063.svg?style=for-the-badge&logo=pydantic&logoColor=white)
![Postgres](https://img.shields.io/badge/postgres-%23316192.svg?style=for-the-badge&logo=postgresql&logoColor=white)
![Neo4j](https://img.shields.io/badge/Neo4j-%23008CC1.svg?style=for-the-badge&logo=neo4j&logoColor=white)
![SQLite](https://img.shields.io/badge/sqlite-%2307405e.svg?style=for-the-badge&logo=sqlite&logoColor=white)
![Qdrant](https://img.shields.io/badge/Qdrant-%23DC244C.svg?style=for-the-badge)
![Hugging Face](https://img.shields.io/badge/huggingface-%23FFD21E.svg?style=for-the-badge&logo=huggingface&logoColor=black)
![PyTorch](https://img.shields.io/badge/PyTorch-%23EE4C2C.svg?style=for-the-badge&logo=pytorch&logoColor=white)
![Node.js](https://img.shields.io/badge/node.js-%236DA55F.svg?style=for-the-badge&logo=node.js&logoColor=white)

**Models and agents**

![Qwen](https://img.shields.io/badge/Qwen-%236950EF.svg?style=for-the-badge&logo=qwen&logoColor=white)
![llama.cpp](https://img.shields.io/badge/llama.cpp-%231f2937.svg?style=for-the-badge)
![Strands Agents](https://img.shields.io/badge/Strands%20Agents-%230f766e.svg?style=for-the-badge)
![Model Context Protocol](https://img.shields.io/badge/MCP-%23111827.svg?style=for-the-badge&logo=modelcontextprotocol&logoColor=white)
![Docling](https://img.shields.io/badge/Docling-%23334155.svg?style=for-the-badge)
![ONNX](https://img.shields.io/badge/onnx-%23ffffff.svg?style=for-the-badge&logo=onnx&logoColor=black)
![Claude Code](https://img.shields.io/badge/Claude%20Code-%23D97757.svg?style=for-the-badge&logo=claudecode&logoColor=white)

**Policy, identity and reverse engineering**

![Cedar](https://img.shields.io/badge/Cedar%20policy-%237c3aed.svg?style=for-the-badge)
![Mangle](https://img.shields.io/badge/Mangle-%230369a1.svg?style=for-the-badge)
![Ghidra](https://img.shields.io/badge/Ghidra-%23b91c1c.svg?style=for-the-badge)
![JWT](https://img.shields.io/badge/json%20web%20tokens-%23000000.svg?style=for-the-badge&logo=jsonwebtokens&logoColor=white)
![Google](https://img.shields.io/badge/google-%234285F4.svg?style=for-the-badge&logo=google&logoColor=white)

**Analysis sandbox**

![Jupyter](https://img.shields.io/badge/jupyter-%23FA0F00.svg?style=for-the-badge&logo=jupyter&logoColor=white)
![pandas](https://img.shields.io/badge/pandas-%23150458.svg?style=for-the-badge&logo=pandas&logoColor=white)
![Polars](https://img.shields.io/badge/polars-%230075ff.svg?style=for-the-badge&logo=polars&logoColor=white)
![NumPy](https://img.shields.io/badge/numpy-%23013243.svg?style=for-the-badge&logo=numpy&logoColor=white)
![SciPy](https://img.shields.io/badge/SciPy-%230C55A5.svg?style=for-the-badge&logo=scipy&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-%23F7931E.svg?style=for-the-badge&logo=scikit-learn&logoColor=white)
![DuckDB](https://img.shields.io/badge/duckdb-%23FFF000.svg?style=for-the-badge&logo=duckdb&logoColor=black)
![Plotly](https://img.shields.io/badge/Plotly-%233F4F75.svg?style=for-the-badge&logo=plotly&logoColor=white)

**Observability and checks**

![Prometheus](https://img.shields.io/badge/Prometheus-%23E6522C.svg?style=for-the-badge&logo=Prometheus&logoColor=white)
![Grafana](https://img.shields.io/badge/grafana-%23F46800.svg?style=for-the-badge&logo=grafana&logoColor=white)
![Semgrep](https://img.shields.io/badge/Semgrep-%230a8f6b.svg?style=for-the-badge&logo=semgrep&logoColor=white)
![Vitest](https://img.shields.io/badge/Vitest-%23252529.svg?style=for-the-badge&logo=vitest&logoColor=FCC72B)
![esbuild](https://img.shields.io/badge/esbuild-%23FFCF00.svg?style=for-the-badge&logo=esbuild&logoColor=black)
![uv](https://img.shields.io/badge/uv-%23DE5FE9.svg?style=for-the-badge&logo=uv&logoColor=white)
![npm](https://img.shields.io/badge/NPM-%23CB3837.svg?style=for-the-badge&logo=npm&logoColor=white)
![Visual Studio Code](https://img.shields.io/badge/VS%20Code%20extension-%230078d7.svg?style=for-the-badge)

## License

Apache License 2.0; see [LICENSE](LICENSE). Two things in this repository are not covered by
it and keep their own terms: the Semgrep community rules that `scripts/semgrep-rules.py fetch` downloads into
`security/semgrep/community/` (Semgrep Rules License v1.0; not redistributed here), and the third-party data
sources the tools query.
