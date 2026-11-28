# Owned PostgreSQL databases

The control plane provisions one PostgreSQL 18 container and one volume per
`database` resource. The adapter lives in `control-plane/src/postgres_provisioner.rs`
and is installed when `CONTROL_RESOURCE_POSTGRES=true`.

## Runtime template

| Setting | Value |
| --- | --- |
| Image | `postgres:18-bookworm@sha256:3725f4e2499eef5134592b3b4ab79a543ed7f8e533b05b5b637af926630f6650` (index digest resolved 2026-10-03) |
| User | `999:999` (the image's `postgres` user) |
| Network | `INGEST_DB_NETWORK` (defaults to `INGEST_GRAPH_NETWORK`); must be a Docker `internal` network; no published ports |
| Root filesystem | read-only; tmpfs at `/var/run/postgresql` (16 MiB) and `/tmp` (512 MiB) |
| Data | volume `managed-db-<id>` at `/var/lib/postgresql`, `PGDATA=/var/lib/postgresql/18/docker` |
| Exchange | volume `INGEST_DB_EXCHANGE_VOLUME`, subpath `<INGEST_DB_EXCHANGE_PREFIX>databases/exchange/<id>`, mounted read-write at `/exchange` |
| Limits | 512 MiB memory, no swap, 1 CPU, 128 pids, `cap_drop ALL`, `no-new-privileges`, restart `unless-stopped` |
| initdb | `--data-checksums --auth-host=scram-sha-256 --auth-local=scram-sha-256` |
| Health | `pg_isready -U postgres` |

The template was booted locally on Docker 29.7 with the read-only root
filesystem and both tmpfs mounts: initdb completes, checksums are enabled, the
container reports healthy, and it restarts cleanly on the existing volume.

The superuser password is passed as `POSTGRES_PASSWORD` in the container
environment, the same way the Neo4j template passes `NEO4J_AUTH`. It is
visible only to holders of the Docker socket. The lifecycle secret file
`<INGEST_DATA_DIR>/databases/<id>.secret` (mode 0600) holds the superuser,
owner, writer and reader passwords as JSON.

The Docker archive API cannot read tmpfs mounts and refuses writes into
read-only containers, so dumps move through the exchange directory instead:
the control plane creates `<INGEST_DATA_DIR>/databases/exchange/<id>` with
mode 0733 so the container's `postgres` user can write dump files there, and
the same directory is the volume subpath mounted at `/exchange`.

Compose requirements for `data-broker`:

```yaml
CONTROL_RESOURCE_POSTGRES: ${CONTROL_RESOURCE_POSTGRES:-false}
INGEST_DB_NETWORK: ${COMPOSE_PROJECT_NAME:-strands-agents}_managed-graph-net
INGEST_DB_EXCHANGE_VOLUME: ${COMPOSE_PROJECT_NAME:-strands-agents}_rag-tenants
# INGEST_DB_EXCHANGE_PREFIX is empty because INGEST_DATA_DIR is the volume root.
INGEST_DB_STORE_LIMIT: "4"
INGEST_DB_OWNER_LIMIT: "2"
```

No extra compose network is needed when `managed-graph-net` is reused; it is
already internal and already joined by `data-broker`.

## Roles

Bootstrap runs once per database with the superuser, over the private network,
and is idempotent (it checks for `db_owner`). Group roles are `NOLOGIN` and
carry the privileges; login roles are members:

| Login | Group | Membership | Settings in `app` |
| --- | --- | --- | --- |
| `owner_login` | `db_owner` | `INHERIT TRUE, SET TRUE` | `statement_timeout 120s`, `lock_timeout 10s`, `idle_in_transaction_session_timeout 30s`, connection limit 2 |
| `writer_login` | `db_writer` | `INHERIT TRUE, SET FALSE` | `30s` / `5s` / `15s`, connection limit 2 |
| `reader_login` | `db_reader` | `INHERIT TRUE, SET FALSE` | `default_transaction_read_only on`, `15s` / `2s` / `10s`, connection limit 4 |

All roles are created with explicit `NOSUPERUSER NOCREATEDB NOCREATEROLE
NOREPLICATION NOBYPASSRLS`. `PUBLIC` loses `CONNECT`/`TEMP` on the database
and all privileges on schema `public`; `db_owner` owns the schema; default
privileges for objects created by `db_owner` grant `SELECT` to `db_reader` and
DML plus sequence usage to `db_writer`, and revoke `EXECUTE` on functions from
`PUBLIC`. The database connection limit is 8. None of `pg_read_server_files`,
`pg_write_server_files`, `pg_execute_server_program`, `pg_read_all_data` or
`pg_write_all_data` are granted.

Verified on the template with `psql`: the reader cannot insert, cannot `SET
ROLE db_writer`, and reports `statement_timeout=15s`; the writer cannot create
tables or call `pg_read_file`; schema plans run as `SET LOCAL ROLE db_owner` so
restored and created tables are owned by `db_owner` and the default privileges
apply.

## Commands

Submit through `POST /v1/resources/{id}/operations` with the usual envelope.
The `operation` strings for task grants are `database.schema`, `database.query`,
`database.mutate`, `database.plan`, `database.backup`, `database.restore`.

| Operation | Access | Arguments | Result |
| --- | --- | --- | --- |
| `database_schema` | read | none | `{tables:[{table_name,columns:[{name,type,nullable}],indexes:[{name,definition}]}]}` |
| `database_query` | read | `{sql, parameters:[...]}` | `{rows:[{...}], truncated}`; at most 1000 rows / 4 MiB |
| `database_mutate` | write | `{sql, parameters:[...]}` | `{rows_affected}`; one `INSERT`/`UPDATE`/`DELETE` in one transaction |
| `database_schema_plan` | operate | `{plan:{steps:[...]}}` | `{statements}` |
| `database_backup` | operate | none | `{backup_id, bytes, sha256}` |
| `database_restore` | operate | `{backup_id}` | `{restored_from, backup_id}` |
| `inspect` / `recover` / `delete {revision}` | as other kinds | | |

Parameters are JSON scalars sent as untyped text (`$1`, `$2`, ...); PostgreSQL
infers the types from the statement. Reads are wrapped as
`SELECT to_jsonb(q) FROM (<sql>) AS q LIMIT 1001` inside `BEGIN READ ONLY` on
the reader login. Mutations run on the writer login; `RETURNING` rows are not
returned.

The SQL gate rejects, before execution: more than one statement, dollar
quoting, `E''` strings, backslashes, comments are stripped, transaction control,
role or privilege statements, `CREATE`/`ALTER`/`DROP`, `COPY`, `DO`, `SET`,
`EXPLAIN`, `pg_*` and `lo_*` names, `set_config`/`current_setting`, and for
reads `INTO` and `FOR`. It is a shape filter only; the role privileges above
are the authorization boundary.

Schema plans accept `create_table` (columns with types from `text`, `integer`,
`bigint`, `boolean`, `double`, `numeric`, `timestamptz`, `date`, `jsonb`,
`uuid`, `bytea`; at most one primary key), `add_column`, `create_index` and
`drop_table`. Identifiers must match `[a-z_][a-z0-9_]{0,62}` and may not start
with `pg_`. At most 64 steps and 128 columns per table.

## Backups and restores

`database_backup` runs `pg_dump -Fc` as `owner_login` into `/exchange`, then the
control plane hashes the file, moves it to
`<INGEST_DATA_DIR>/databases/backups/<backup_id>.dump` and records
`database_backups(id, resource, created, bytes, digest)` in the catalog. Dumps
are capped at 256 MiB.

`database_restore` never restores in place. Provision a new, empty `database`
resource owned by the same principal, then submit `database_restore` on that
resource. The adapter verifies the stored digest, stages a copy in the target's
exchange directory, runs `pg_restore --no-owner --no-privileges --role=db_owner
--exit-on-error --single-transaction`, and removes the staged copy. A target
that already has tables, or that is the backup's own source, is refused.

## Recovery and deletion

`recover` re-verifies the volume, recreates a missing container from the fixed
template, waits for health (150 s), bootstraps if needed and confirms a reader
connection. `delete {revision}` removes the container, the volume, the secret
file, all backup files and the exchange directory, then marks the resource
deleted. Failures after the container is removed leave the resource for
reconciliation rather than replaying.

## Limits enforced in Rust

Two concurrent reads and one concurrent write/operate per resource; one
lifecycle operation at a time across all databases; 20 s read, 35 s write and
130 s plan timeouts on top of the role timeouts; connection timeouts 5 s.
`INGEST_DB_STORE_LIMIT` (default 4) and `INGEST_DB_OWNER_LIMIT` (default 2)
bound the number of live databases in addition to the catalog's per-kind limit.

## Not yet verified

The `tokio-postgres` client path (SCRAM over TCP on the internal network) and
the Docker exec plumbing were not run against a live container from this host:
rootless Docker keeps internal-network addresses out of the host namespace.
`control-plane/tests/postgres.rs` holds an `#[ignore]` end-to-end test to run
from inside the compose network once the flag is enabled.
