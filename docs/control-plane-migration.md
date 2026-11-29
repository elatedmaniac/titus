# Control-plane consolidation record

<!-- kind: history -->

Operator record of the broker-to-Rust consolidation completed on 2026-10-04.
Contributor-facing behavior is in `/README.md`; this file holds the deployment
history, remaining items and rollback steps.

## What was done

| Milestone | Outcome |
| --- | --- |
| 1. Resource foundation | Catalog schema v2/v3: tombstones, `protected` adopted collections, tier-bound grants, adapter-observed cancellation, `GET /v1/readyz`, Prometheus metrics on the 8120 listener, `CONTROL_READ_SLOTS` / `CONTROL_DISPATCH_WORKERS`. Qdrant adapter gained upsert, delete-points, backend-first creation and a real recover. |
| 2. Native identity | Every identity route is Rust; PyO3, the embedded interpreter, `identity_bridge.py` and the `CONTROL_NATIVE_IDENTITY_*` flags are gone. `CONTROL_IDENTITY=true` serves 8110. `/jwks` and `LINK_TOKEN_SIGNING_KEYS` give rotation-aware task-signer verification. Operator Python scripts call `control-plane` subcommands. Live identity state checks passed on actual-table copies before cutover. |
| 3. Native DS supervisor | `CONTROL_NATIVE_DS=true`, in-process sandbox broker, persisted session runtime and cell history with restart reconciliation (`kernel_reset`), per-user queue wait, `/healthz` session count. `ds-kernel` moved to the `legacy-ds` profile; the control plane no longer mounts `control-sockets`. |
| 4. Datastore adapters | Owned PostgreSQL 18 databases (`CONTROL_RESOURCE_POSTGRES=true`): pinned image, per-resource container/volume/secret, owner/writer/reader roles, gated parameterized reads and single-statement mutations, structured schema plans, backup and restore-to-new-resource. Live provisioning test passed on a scratch volume. |
| 5. Approved ingestion | `/v1/imports/plans`: staged session artifacts only, immutable plans, digest- and revision-bound approval, checkpointed resumable execution with deterministic record ids. Discord `/resources` group and `import_*` agent tools. |
| 6. Hardening | Interpreter-free runtime image; retired identity flags, socket volume and the Python identity self-test from `scripts/test.sh`; harnesses reworked to run without an interpreter in the container. |

Deployment sequence actually followed: identity image (with volume snapshots and
rollback tag), then DS cutover after `prepare-native-ds.py`, then PostgreSQL,
then imports, each as a separate `docker compose up` of `data-broker` and
`discord-bot` with health checks and live harnesses between steps.

Live gates were set in `.env` until 2026-11-04 and are literal in `docker-compose.yml` since
(the bot's in `discord-bot/config.yaml`). At that time:
`CONTROL_RESOURCE_API`, `CONTROL_RESOURCE_COLLECTIONS`, `CONTROL_RESOURCE_POSTGRES`,
`CONTROL_NATIVE_DS`, `DISCORD_RESOURCE_API_ENABLED`,
`DISCORD_RESOURCE_COLLECTIONS_ENABLED`, `DISCORD_RESOURCE_POSTGRES_ENABLED` are
true; `CONTROL_RESOURCE_SHARING` is false; `DISCORD_DS_KERNEL_URL` is
`https://data-broker:8100`. Confirm with
`docker inspect strands-agents-data-broker-1` rather than trusting the file.

## Remaining items

- Static internal service secrets are retired (2026-10-04). `discord-bot`,
  `docling-ingest` and `rag-mcp` hold their own Ed25519 keys and present 300 s,
  audience-bound workload tokens; rag-mcp acts through a short task grant. The
  contract and transition counters are in `docs/workload-credentials.md`. Remaining
  static credentials, each deliberate: Grafana's read-only `LINK_READONLY_TOKEN` and
  `DOCLING_AGENT_TOKEN` (its datasource proxy cannot sign assertions; the docling
  datasource has been refused by docling's task-grant path since the initial commit
  and needs its own fix), the human editor bearer `RAG_MCP_TOKEN`, and product
  backend keys (`QDRANT_API_KEY`, `VLLM_API_KEY`). The legacy-ds rollback service
  still reads `DS_TASK_ACTOR_TOKEN`; supply it only if that rollback is used.
- Resource sharing (`CONTROL_RESOURCE_SHARING`) stays off until a second
  legitimately linked identity exists to run the owner/reader/writer live test.
- Latency gate: the catalog read path commits an fsync'd audit record before
  releasing results. At 1024 samples it passes at concurrency 8, misses the
  max(20%, 5 ms) budget by about 0.4 ms at concurrency 1 and about 5 ms at
  concurrency 4. Measure with no concurrent builds on the host.
- Parquet import sources are compiled only with the `parquet-imports` cargo
  feature and have not been exercised with a real file.
- The legacy Python identity app (`discord-link/`) and the pre-consolidation broker
  (`data-broker/`) are deleted. Dashboard admission policies now live in
  `control-plane/policies/`. `ds-kernel/` remains only as the worker image; its legacy
  supervisor (`ds-kernel/app`'s FastAPI service, profile `legacy-ds`) was removed later.
- The control plane still mounts the rootless Docker socket; the read-only flag
  does not limit API calls, so the fixed container templates and the container
  policy remain the control.

## Rollback

Assets: image `vulkan-rollback:data-broker-before-native-all` (the last
Python-bearing control plane), volume snapshots under
`~/vulkan-backups/<timestamp>-before-native-all` (`link-data`, `roster`,
`rag-tenants`, `session-state`, `agent-workspace`, `inference-identity`) and the
DS preparation receipt and tars under `~/vulkan-backups/<timestamp>-ds-native-2`.

1. **Imports / PostgreSQL**: set `CONTROL_RESOURCE_POSTGRES=false` and
   `DISCORD_RESOURCE_POSTGRES_ENABLED=false`, recreate `data-broker` and
   `discord-bot`. Existing `managed-db-*` containers and volumes stay for
   recovery; import tables are additive and ignored when the routes are absent.
   > **Superseded:** step 2 can no longer be followed. The legacy Python supervisor
   > (`ds-kernel/app`), its `legacy-ds` Compose profile, the control plane's socket transport
   > (`CONTROL_SANDBOX_SOCKET`) and the `control-sockets` volume were removed. The text is
   > kept as the record of what the rollback was. Step 3's `CONTROL_EMBEDDED_IDENTITY` alias
   > is gone from current images too; it only ever applied to the old rollback image.
2. **DS supervisor**: stop `data-broker`, rerun
   `python scripts/prepare-native-ds.py --backup-directory <new private dir>`
   (grants the legacy UID access to files written by Rust), set
   `CONTROL_NATIVE_DS=false`, `DISCORD_DS_KERNEL_URL=http://ds-kernel:8100`,
   re-add `CONTROL_SANDBOX_SOCKET=/run/control-sockets/sandbox.sock` and the
   `control-sockets` mount to `data-broker` in Compose, then
   `docker compose --profile discord --profile legacy-ds up -d data-broker ds-kernel discord-bot`.
   Never run both supervisors on the same volumes.
3. **Identity**: tag `vulkan-rollback:data-broker-before-native-all` as
   `strands-data-broker:latest`, set `CONTROL_EMBEDDED_IDENTITY=true` with
   `CONTROL_NATIVE_IDENTITY_READS/WRITES=true` (the old image's flags), restore
   `link-data` from the snapshot only if the schema was changed by a later image
   (the native image adds no identity tables), and recreate `data-broker`.
4. **Catalog**: schema versions 2 and 3 are additive; older images that require
   version 1 refuse to start, so pair a catalog rollback with the matching
   `rag-tenants` snapshot.
