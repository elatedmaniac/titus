# The control plane

<!-- kind: rationale -->

One Rust process (the Compose service `data-broker`) owns identity, authorization, the resource
catalog, provisioning, the inference gateway and the sandbox supervisor. This page says what
each part decides and how it is validated; its routes and settings are listed in
[SYSTEM.md](SYSTEM.md), and the record of the consolidation is
[control-plane-migration.md](control-plane-migration.md).

## One process, several listeners

The `data-broker` Compose service builds `control-plane/` and runs one Rust
process for identity, Cedar authorization, the resource catalog, graph, Qdrant
collection and PostgreSQL provisioning, approved dataset imports, inference
authorization, the sandbox broker and the DS session supervisor. The runtime
image contains no interpreter: only `control-plane`, `catalog-migrate` and the
system SQLite library. Ingestion workers, model inference and untrusted Python
stay in their own containers. Every route, datastore and environment name it
reads is listed in [`docs/SYSTEM.md`](SYSTEM.md), generated from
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

## Owned graphs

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

## Identity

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

## Resource catalog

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

## DS supervisor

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

### Fixed dataset tools

Dataset tools stage approved inputs in session workers; NASA GISTEMP is available as `source=nasa`, `ref=gistemp-global`. The fixed `dataset_trend` tool fits annual CSV observations and reports conditional projections with input hashes and coverage. Three more tools run fixed code in the worker (`ds-kernel/session_analysis.py`) instead of code the model writes: `dataset_prepare` writes a copy of a table without exact duplicate rows and with missing-value markers blanked; `dataset_rank` ranks numeric columns against a target with rank-based statistics; `dataset_baseline` cross-validates a plain model for a target under one fixed protocol, beside a reference model, keeping rows with identical features in one fold.

`dataset_query` runs one SQL statement the model writes, in DuckDB, over the session's files
(`ds-kernel/session_query.py`). It needs no approval where `run_python` does, because of what
the engine is allowed rather than what the statement says:

- The statement must parse as a single `SELECT` (`DESCRIBE` and `SUMMARIZE` are that type);
  anything that creates, copies, attaches, sets or installs is rejected before it runs.
- The engine may open only the regular top-level session files the statement names
  (`allowed_paths`), with all other file and network access off and the configuration locked.
  A wildcard, a directory, a symlink or a URL is a permission error.
- A Parquet file is listed only if `session_parquet` accepts its footer (no Brotli; see
  [linting.md](linting.md), "Dependencies").
- The engine runs in a child process with a time limit, a memory limit and no spill directory,
  so a statement or file that ends or stalls it is a rejected call, not a lost session.

`save_as` writes the whole answer to a new session file (zstd Parquet or CSV); an existing
file is never replaced. The limits are constants at the top of the module.

DuckDB is the analysis engine for session files only. The services' own stores stay on SQLite
and PostgreSQL: they are written a row at a time by several processes or connections, which
DuckDB's one-writer, column-oriented design is not built for.

## Rollback

The pre-migration image is tagged `vulkan-rollback:data-broker-before-native-all`,
and volume snapshots and DS preparation receipts live under
`~/vulkan-backups/<timestamp>-*`. The legacy Python session supervisor and the
socket it used were removed from the repository, so there is no supported way back
to it from current images; rollback of a change is `git revert` and a rebuild.
The Python identity service has no rollback path other than the rollback image
and the `before-native-all` volume snapshots. Catalog schema migrations are
additive; the compatibility views keep older readers working.
`docs/control-plane-migration.md` records the full procedure.

## Validation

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
