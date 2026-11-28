<!-- kind: plan -->
# Ticket and feedback storage roadmap

Postgres as the record store, hybrid search, feedback lookup, and a derived graph. Status:
phases 0 to 4 are built. Phase 0 is the baseline (`control-plane/tests/ticket_search_quality.rs`
prints the live search figures), phase 1 the `tickets-db` service with its roles and backup,
phase 2 the storage traits, phase 3 the PostgreSQL backend and the importer, and phase 4 the
shadow follower. SQLite is still the ticket store and still answers every request. With
`CONTROL_TICKET_STORE=shadow` the control plane also copies each new event into `tickets-db`
(see "The shadow follower"); nothing is served from there yet.

## Context

Tickets and feedback live in the control plane's SQLite file
(`/data/docling/work/work.sqlite3`, 163 MB on 2026-11-15; `control-plane/src/ticket/sqlite.rs`):
an append-only, hash-chained `work_events` log with projections, an FTS5 table, and a separate
erasable turn store. Semantic search is a second path: docling embeds each event into the Qdrant
`work-items` collection (`docling/app/ticket_index.py`).

What is wrong with it for search and lookup:

- **Search ranks events, not tickets.** FTS5 fetches `limit*8` rows and keeps one per ticket in
  Rust (`search` in `ticket/sqlite.rs`), so a ticket with many matching events crowds others out. Keyword
  and semantic results are fused only in the bot (`discord-bot/app/tools.py:7917`, RRF over
  just `limit` candidates each); the ticket web page gets keyword only.
- **Consumed feedback is not queryable.** Only unread feedback is kept in `work_items.state`;
  once read it exists only inside `work_events.payload`, and `kind` has no index
  (`record.rs:543-617`). "All `wrong_fact` feedback this month" or "feedback on this claim" is a
  scan of the whole log. The learning step (`docs/ticket-workspace.md:206-227`) needs exactly
  these lookups.
- **One connection, one mutex.** Every read queues behind every write (`api.rs:106-110`). List
  and stats scan every ticket and decode its JSON (`list` and `stats` in `ticket/sqlite.rs`).
- **No read latency metric exists**, so none of this is measured today.

Decisions (user, 2026-11-15): the system of record moves to **PostgreSQL**; **Neo4j is a derived
graph** for relationships, never a source of truth; priorities are **search quality** first and
**feedback lookup by category or target** second.

Method, as for the tool catalog and Cedar policy: measure, shadow, compare, then switch, behind
a gate, with rollback at every step. Each phase is one PR.

## Target architecture

- **Service `tickets-db`**: the `postgres:18-bookworm` digest `congress-db` already pins,
  `user: "999:999"`, `cap_drop: ALL`, `no-new-privileges`, `mem_limit: 1g`, volume
  `tickets-db-data`, `shared_buffers=256MB`. New network `tickets-net` (`internal: true`), joined
  only by `data-broker` and `tickets-backup`. Not `congress-db`: the control plane cannot reach
  `congress-net`, and the two stores have different owners and retention. The server answers
  TCP only over TLS and each client verifies it against the project CA
  ([encryption.md](encryption.md)).
- **Backup `tickets-backup`**: the `congress/backup.sh` pattern (nightly `pg_dump -Fc`, keep 7).
  Turn bodies are erasable, so the dump excludes `turns` data (`--exclude-table-data`), or an
  erased turn survives seven nights in backups.
- **Roles** (`tickets/initdb/10-roles.sh`, after `congress/initdb/10-roles.sh`):
  `tickets_owner` (DDL, migrations only), `tickets_app` (INSERT and SELECT on events,
  idempotency keys and goal deliveries; DML on projections), `tickets_backup` (read-only).
  The table grants are at the end of `pg_schema.sql`.
- **Driver**: the sync `postgres` crate (same family as the `tokio-postgres` already in
  `control-plane/Cargo.toml:29`), inside the existing `spawn_blocking` model. `WorkStore` is
  ~2,400 lines of sync closures; going async rewrites all of it for no user benefit. One writer
  connection behind the existing mutex, plus four reader connections so search no longer queues
  behind writes. No pool crate. As built in phase 3, `ticket/pg.rs` holds one connection; the
  reader connections come with the phase that serves reads from Postgres.
- **Hash chain**: unchanged in meaning. The writer takes `pg_advisory_xact_lock`, reads the
  head, and computes the hash in Rust with the existing `event_hash` (`ticket/store.rs`). A
  `BEFORE INSERT` trigger rejects a row unless `seq = head + 1` and `prev_hash = head.hash`;
  UPDATE, DELETE and TRUNCATE triggers raise, and `tickets_app` lacks those privileges anyway.
  `verify_chain` at startup and the anchors stay as they are.
- **Payload is stored as the exact TEXT that was hashed**, with a generated JSONB column for
  queries. Hashing from JSONB would change number formatting and break the chain. Ticket state
  and idempotency results are stored the same way, for the same reason: the control plane's
  JSON keeps key order, JSONB does not, and a replayed request must answer byte for byte.

## Schema (`control-plane/src/ticket/pg_schema.sql`)

The file is the schema; this section says what each table is for and does not repeat it.

| Table | Holds | Written |
|---|---|---|
| `work_events` | the log: one row per event, chained by hash | append only; a trigger refuses any row that is not the next link, and UPDATE, DELETE and TRUNCATE raise |
| `work_items` | one row per ticket: its state as text, a JSONB copy, and columns for filtering | with each event |
| `ticket_threads` | every thread a ticket was opened in or attached to | with each `opened` or `attached` event |
| `ticket_search` | each event's searchable text, weighted A (summary, done-when), B (handoff), C (log) | with each event that has text |
| `feedback` | every feedback record, read or not, with its target and when it was read | with each `feedback` and `feedback_consumed` event |
| `work_idempotency` | idempotency keys and the response each produced | with the write that used the key |
| `goal_deliveries` | goal wakeups already handed to the bot | on delivery |
| `ticket_meta` | the projection version | on rebuild |
| `ticket_operations` | what was run against the store outside the log: each migration (with the digest of `pg_schema.sql`) and each import (with its report) | append only, by the command that ran |

`work_events` and `ticket_operations` each carry `recorded_at` and `recorded_by`: when the row
reached the database and which role sent it. A trigger sets both on every insert, whatever the
statement supplied, and neither is part of the hash (`at` is the control plane's clock and is).
An event that was in the table before the columns were added carries the time they were added.

When a statement fails, the control plane logs one `tickets-db:` line naming the operation it
stopped (`write principal=… > append TKT-0001 note`), then the server's code and message with
the constraint, table and routine it named, or, for a failure that never reached the server,
every cause down to the socket error. The line carries no request id: the ticket API
(`ticket/api.rs`) does not read one from the request.

What differs from the first sketch of this schema, and why:

- `work_items.state` is `state_text` plus a generated JSONB copy, and `work_idempotency.result`
  is text, not JSONB (see the payload rule above).
- `work_items.opened_at` can be null: an imported ticket's `opened` is whatever the vault held,
  and a ticket must not be refused because that text is not a timestamp.
- There is no `turns` table yet. Turn bodies are erasable and live in their own SQLite file
  (`ticket/turns.rs`), outside the `Backend` trait. Copying them before the turn store itself
  moves would leave a copy that an erase does not reach, so they move with the cutover.

`feedback` and `ticket_search` are projections: written in the same transaction as the event,
rebuilt from the log when `DERIVED_VERSION` in `ticket/pg.rs` changes (`Pg::open` compares it
with `ticket_meta` and calls `rebuild_projection`), as SQLite's derived tables are
(`ensure_derived` in `ticket/sqlite.rs`).

Search ranks tickets in one statement: best event per ticket by `ts_rank_cd`, a small bonus
for the number of matching events (`max(r) + 0.1 * ln(1 + count(*))`), `ts_headline` for the
snippet, `DISTINCT ON (item)` instead of the Rust dedupe.

## Hybrid search: keep Qdrant, fuse in the control plane

`GET /v1/tickets/search?mode=hybrid` runs the SQL above for 50 candidates and, in parallel,
calls docling `/tickets/search` (limit 50) with the caller's bearer forwarded, so docling's
per-actor read rule (`docling/app/main.py:1408-1418`) still applies. It fuses with reciprocal
rank fusion (k=60), and returns which side each hit matched and whether it degraded. A 1.5 s
timeout on docling falls back to keyword only.

- The bot's `rrf_merge` (`discord-bot/app/tools.py:7917-8006`) is deleted; the bot and the
  ticket page both call the one endpoint.
- The Qdrant `work-items` collection stays, fed by `/v1/tickets/feed`, unchanged.
- Not pgvector: it is not in the stock image (it would fork the shared digest pin), and the
  query still has to be embedded by docling, so it removes no dependency.

## Migration and gates

Two gates, both registered in `control-plane/src/describe.rs`:
`CONTROL_TICKET_STORE = sqlite | shadow | postgres` (who is authoritative) and
`CONTROL_TICKET_READS = sqlite | postgres` (who answers search and feedback).

| Step | Mechanics | Rollback |
|---|---|---|
| Abstraction | `Backend` and `Tx` traits in `ticket/backend.rs`; `ticket/sqlite.rs` is the SQLite implementation; `ticket/store.rs` keeps the model, `apply`, `event_hash` and every operation's rules, written once against the traits | revert the PR |
| Import | `control-plane ticket-pg-import` (`ticket/pg_import.rs`): appends events after the target's head in batches of 1,000 through the Postgres backend, which recomputes each ticket and each hash and keeps an event only if the hash is the one it carried; then requires equal heads, a verified chain, every anchor present (one recorded past the end of the log fails the run, and so does a catalog that is not found unless `--no-anchors` is given), and tickets equal to a replay of the log; copies idempotency rows and goal deliveries. Run again, it copies only what is new | drop the database |
| Shadow | SQLite authoritative. A follower (`ticket/shadow.rs`) appends every event after `tickets-db`'s head through the Postgres backend, which recomputes state and hash. A divergence increments `control_plane_ticket_shadow_mismatch_total` and halts the follower | gate to `sqlite` |
| Reads first | `CONTROL_TICKET_READS=postgres`: search and feedback served from the follower | flip the read gate |
| Cutover | stop, final catch-up, heads equal, gate to `postgres`; a reverse follower keeps SQLite current | flip the gate (idempotency keys are not mirrored back: accepted) |
| Soak | 14 days, zero mismatches, one restore drill | as above |
| Retire | remove the reverse follower; archive the SQLite file read-only | `pg_restore` only |

## Phases (one PR each, in priority order)

0. **Baseline.** Latency histograms for search, list and feedback reads
   (`control-plane/src/metrics.rs`, `ticket/api.rs`); a golden query set under
   `control-plane/tests/fixtures/` that includes identifiers and paths. *Verify:* recall@10 of
   today's search is recorded by a script, not quoted in a doc.
1. **`tickets-db` and backup.** `docker-compose.yml`, `tickets/initdb/`, `tickets/backup.sh`,
   `security/container-policy/inventory.json`, `.github/dependabot.yml`. *Verify:*
   `scripts/container-policy.py` passes; a dump restores into a scratch database.
2. **Trait extraction**, no behaviour change. *Verify:* `control-plane/tests/tickets*.rs` pass
   unchanged.
3. **Postgres backend and importer** (`ticket/pg.rs`, `pg_schema.sql`, `ticket/pg_import.rs`).
   *Verify:* `bash scripts/ticket-contract.sh` runs `control-plane/tests/ticket_contract.rs`
   against a scratch server: one script of operations must get the same answer at every step
   from both backends and end on the same head. The import's own report states the head, the
   anchors checked and whether the tickets match (see "Running the import").
4. **Shadow follower.** `ticket/shadow.rs`, the `CONTROL_TICKET_STORE` gate, the control plane
   on `tickets-net`, two alerts. *Verify:* mismatch counter 0 and lag under 1 s for 7 days,
   read from the metrics named under "The shadow follower".
5. **Search (priority a).** Postgres ranking and the hybrid endpoint; bot and
   `settings-ui/src/tickets*.ts` switch to it. *Verify:* golden recall@10 at or above baseline;
   p95 from the histogram; a live check that the web page returns a semantic-only hit.
6. **Feedback lookup (priority b).**
   `GET /v1/tickets/feedback?category=&rid=&claim=&milestone=&ticket=&since=&consumed=`, plus a
   bot tool and a filter on the ticket page. *Verify:* counts equal a log-scan oracle on the
   production copy. Cross-ticket read authorisation is decided before this ships (see Open).
7. **Cutover and soak.**
8. **List, stats and feed on real columns**: keyset paging, SQL aggregates, no per-event stats
   recompute.
9. **Retire SQLite.** Update `scripts/control-plane-storage.py`, `docs/work-items-api.md:98-106`,
   `docs/agent-native-work-items-plan.md` (keep the SQLite reasoning under a `Superseded` banner),
   regenerate `docs/SYSTEM.md`.
10. **Derived graph**, only on its trigger (below).

Phases 5 and 6 deliver the two priorities while SQLite is still authoritative, through the read
gate; cutover is not on their critical path.

## Derived Neo4j graph (deferred)

- **Nodes:** `Ticket`, `Turn{rid}`, `Claim{rid,n}`, `Source`, `File`, `Feedback{category}`,
  `Person{principal}`, `Milestone`. **Edges:** `HAS_TURN`, `MADE`, `CITES`, `TOUCHES`, `ABOUT`
  (feedback to turn, claim or milestone), `GAVE`, `OWNS`, `REQUESTED`, `LINKS_TO`.
- **Feed:** a `ticket-graph-sync` job tails `/v1/tickets/feed` and rebuilds whole generations
  with a swap, reusing `congress/sync/congress_sync/graph.py`'s generation pattern.
- **Trigger:** two real questions that need variable-length or 3+ hop traversal, for which the
  recursive-SQL version was written and rejected. Candidates: "which sources back claims that
  drew `wrong_fact` feedback across tickets", "tickets sharing files with this one whose approach
  was marked wrong". Until then the `feedback` table and SQL joins answer the learning step.
- Unverified: which record kinds carry sources and files; check before modelling `CITES`.

## The shadow follower

`CONTROL_TICKET_STORE` (in `docker-compose.yml`) is `sqlite` or `shadow`. SQLite is the store
in both. A value the build does not know, including `postgres` before the cutover exists,
stops the ticket API from starting: a mistyped gate must not look like a set one.

In `shadow`, a thread in the control plane copies with the importer's own step
(`pg_import::copy_new`): events after `tickets-db`'s head, then idempotency keys and goal
deliveries. A ticket write wakes it; it also looks every five seconds, for events something
else wrote. It runs beside the store, not inside a request, so it cannot slow or fail one.
`tickets-db` being down, or not migrated, is reported and retried (every five seconds at
first, then less often, up to a minute); the control plane starts and serves without it.

What to read:

- `control_plane_ticket_shadow{state=...}`: `following`, `unavailable` (a store cannot be
  reached; it keeps trying), `halted` (the stores differ; it stopped) or `off`.
- `control_plane_ticket_shadow_events_behind`: events SQLite has that `tickets-db` does not.
- `control_plane_ticket_shadow_lag_seconds` (histogram): from a ticket write's reply to that
  write being committed in `tickets-db`. Only writes made through the ticket API are timed.
- `control_plane_ticket_shadow_mismatch_total`: times the stores were found to differ.
- Alerts `TicketShadowMismatch` and `TicketShadowBehind` (`monitoring/prometheus/rules/alerts.yml`).

What it proves and what it does not: every event that arrives was applied and hashed again
by the Postgres backend and matched, so the two backends build the same chain from the same
events. It does not compare the tickets each store serves, and it copies idempotency keys
without checking the stored responses; the contract suite covers both, and the import's
`tickets_identical` and `source_rows_behind_log` compare the served tickets on demand.

SQLite's ticket rows are rebuilt from the log when a store written by an older build is
opened (`DERIVED_VERSION` in `ticket/sqlite.rs`, as `Pg::open` does). Before that, rows
written before a field existed were served without what their own events say, and the two
stores answered differently for those tickets.

### When the follower stops

`halted` means `tickets-db` holds an event SQLite does not, or PostgreSQL refused or hashed
an event differently. The log line `ticket shadow: stopped, ...` names the event. Nothing is
repaired automatically, and it stays stopped until the control plane restarts (a restart
finds the same difference and stops again). SQLite is unaffected. To start again from a
clean copy: `DROP SCHEMA tickets CASCADE` as `tickets_owner`, migrate, import, then restart
`data-broker`. To turn the follower off, set the gate to `sqlite` and restart.

## Running the import

```bash
direnv exec . bash scripts/tickets-pg.sh migrate   # as tickets_owner: create or update the schema
direnv exec . bash scripts/tickets-pg.sh import    # as tickets_app: copy what tickets-db lacks
```

Both run the control plane's image once on `tickets-net`, with the control plane's data volume
mounted read-only; neither touches the running control plane. Each adds a row to
`ticket_operations`, so what ran and when is read from the database
(`SELECT * FROM ticket_operations ORDER BY id`), not from the output of a container that is
removed when it exits. The import prints a JSON report and exits non-zero unless `ok` is true:

- `events_copied`, `head`: how many events this run appended, and the head both stores now share.
- `caught_up`: false when SQLite kept growing faster than the copy for five rounds.
- `chain_verified`, `anchors`: the chain recomputed in Postgres, and each head the catalog
  recorded checked against it.
- `tickets_identical`: the tickets in Postgres equal a replay of SQLite's log.
- `source_rows_behind_log`: SQLite rows that differ from that replay; empty unless a row was
  changed outside the store. Not a failure.
- `error`: what stopped the run. "the stores diverged" means Postgres holds an event SQLite
  does not; nothing is appended, and the way back is to drop the schema and import again.

To start over: `DROP SCHEMA tickets CASCADE` as `tickets_owner`, then migrate and import.

## Risks

- **Tests without a network.** `control-plane/Dockerfile:18` runs tests with `--network=none`.
  The contract script runs there against SQLite; the Postgres half is ignored in the build and
  run by `scripts/ticket-contract.sh`, which nothing runs automatically yet. Before phase 9, Postgres is installed in the image's
  `check` stage and the contract suite runs over a unix socket, or retiring SQLite leaves the
  store untested in the build.
- **Hash drift.** Never hash from JSONB. `payload_text::jsonb` rejects `\u0000`, so the
  Postgres backend refuses text containing it as an invalid request before the server can
  refuse it as a storage failure; an import stops at such an event and names it.
- **Stemming.** `english` stemming matches differently from FTS5 `unicode61`; identifiers and
  paths may regress. The golden set decides, with the `simple` configuration as the fallback.
- **Startup coupling.** The control plane will depend on `tickets-db`: `depends_on:
  service_healthy` and bounded retries; `service()` fails hard today (`ticket/api.rs:1002`).
- **Shadow proves the chain, not everything.** Idempotency and goal-delivery paths are covered
  by the contract suite, not by the follower.
- **Memory.** The importer streams. Five connections are negligible in the 1g control plane.

## Open (decide during the phase named)

- Phase 6: who may read feedback across tickets (admin only, or anyone who can read each
  ticket). Default if undecided: per-ticket read rule, admins see all.
- Phase 5: confirm docling accepts the forwarded caller token from the control plane and that
  `data-broker` reaches docling on `rag-net`, before building the fusion.

## Verification (end to end)

- Each phase: `bash scripts/lint.sh`, `cargo test` in the image build, the contract suite
  against both backends, `bash scripts/test.sh`, then build → boot → `up -d` → status.
- Search: the golden-set script prints recall@10 and p95 for keyword, semantic and hybrid;
  hybrid must not be worse than the better of the two.
- Feedback: the endpoint's counts by category equal a scan of `work_events` on the same data.
- Chain: `verify_chain` passes on Postgres after import, after shadow, and after cutover; the
  heads of both stores are equal at each gate change.
- Restore drill: `pg_restore` of last night's dump into a scratch database, then `verify_chain`.
