# Plan: agent-native work items with durable, auditable memory

<!-- kind: history -->

> Built: work items live in the control plane; the current contract is [work-items-api.md](work-items-api.md) and the ticket record is described in [ticket-workspace.md](ticket-workspace.md). The problems listed below are the record of why.

## Why

The agent's ticket system (`work_open`, `work_note`, `work_checkpoint`, `work_close`) works,
but the live vault (WI-0001 to WI-0011) shows the agent fighting it:

- **Notes are write-only.** The agent never sees its notes again. Only the latest checkpoint
  is injected, so in WI-0008 it resumed from a checkpoint that its own later notes contradicted.
- **The automatic fallback checkpoint overwrites good state.** It becomes "current" with
  tool-output noise and a generic next step (WI-0008, WI-0010, WI-0011).
- **Bridge tickets can never close.** Closing needs Discord approval, which the Claude Code
  bridge denies, and its `local-*` threads aren't reachable from Discord.
- **Limits disagree.** Checkpoint fields can exceed the block limit, which surfaces as a raw
  Python 422. The digest truncates the resume state first.
- **Storage is fragile.** Whole markdown files are rewritten with no lock and no atomic
  rename. That produced duplicate items per thread (WI-0003 and WI-0004) and a corrupted body
  fragment (WI-0008).
- **Missing operations:** no read, list, search, amend, block, reopen or attach-to-another-thread.
- **Weak audit.** The log is append-only by convention only. Anyone with `ingest` can close any
  item. Commits aren't checked. Humans can see tickets only with `docker exec`.
- **No evaluation.** Both evals that touch tickets stub them out.

Goal: a small set of tools the model uses reliably, memory that survives restarts and new
threads, and a tamper-evident audit trail that humans can read without shell access.

## Build or adopt

**Recommendation: build it natively in the control plane, borrowing Beads' data model.**

| Option | Verdict |
|---|---|
| **Native, in the control plane** | **Chosen.** Reuses the existing Cedar policies, task grants, workload identity, audit conventions and SQLite durability. No second authorization system, and the event log is ours to make tamper-evident. |
| Beads (MIT; Dolt; built for agents) | Borrow its ideas: short IDs, a dependency graph, a "ready work" query, atomic claim, and prime/remember context. Not adopted: it has no tenant authorization, is CLI-first, and isolates per repository, so Cedar would have to wrap a MySQL-protocol database. |
| Forgejo/Gitea issues (light, REST, MCP) | Good human UI, but a second user and token model to keep in sync, and its history is a UI timeline, not a log we control. Could be added later as a read-only human mirror. |
| Plane, OpenProject, Huly, Redmine, RT | Heavier, Python/Ruby/Node stacks, own authorization models. Their MCP servers expose 70–190 tools, the opposite of what helps an agent. |
| Letta, mem0, Zep/Graphiti | Agent memory rather than tickets. Fact extraction by an LLM is lossy and non-deterministic, so it can't serve as the audit source. Graphiti's time-aware graph is the best later add-on if fact-level "what was true when" queries are needed. |

## Design

### Event log is the source of truth

Add a new control-plane module, `work`. It gets its own SQLite file next to the catalog, using
`synchronous=FULL` and `BEGIN IMMEDIATE` like the catalog.

- **`work_events` table:** `seq`, `item`, `kind`, `at`, `actor_principal`, `actor_workload`,
  `task_id`, `payload` (JSON), `prev_hash`, `hash`.
  - Append-only: database triggers reject `UPDATE` and `DELETE`.
  - Each hash covers the previous hash and the canonical event, in one global chain.
  - The chain head is written to the existing resource `audit` table every hour, so tampering
    is detectable.
- **`work_items` table:** a projection rebuilt from the events. Holds `ref` (`WI-0012`),
  title, goal, done-when, constraints, status, owner, participants, linked threads and
  sessions, dependencies, the latest handoff and a revision number. It can be rebuilt from
  the log at any time.
- **Event kinds:** `opened`, `amended`, `note`, `decision`, `finding`, `blocker`,
  `unblocked`, `handoff`, `auto_trace`, `attached`, `close_proposed`, `closed`, `reopened`,
  `linked`, `claimed`, `released`.
- **Idempotency:** every write carries an idempotency key, so a retry after a timeout cannot
  duplicate an item or an entry. Each thread or session has at most one active item,
  enforced inside the same transaction.

### Authorization

- **Task-grant operations:** `ticket.read`, `ticket.write` and `ticket.close`, minted by the
  identity service the same way as the catalog operations.
- **Cedar rules:** items are **public**. Any linked operator or admin can read, search and
  log on any item. Readers can read only.
- **Closing and reopening** are limited to the item's **owner** (the principal who opened it)
  or an **admin**. The agent proposes closure; one of those people confirms.
- **Every event records both identities:** the human principal and the calling workload
  (`discord-bot`, the bridge), so the audit shows who asked and what acted.

### The agent's tools

Six intent-level tools replace the four current ones. None of them requires the model to
remember an ID, though all accept a ref.

| Tool | Purpose |
|---|---|
| `work_start(goal, done_when, constraints?)` | Opens an item for this thread, or **returns the existing one** instead of an error. Idempotent. |
| `work_log(kind, text, evidence?)` | Kind is one of `note`, `decision`, `finding` or `blocker`. A blocker sets the status to blocked. Text is bounded and trimmed by the server, and the provenance tag is added after trimming. |
| `work_handoff(done, state, next, open_questions?)` | The model's resumable state. The bot shortens fields to fit before sending, so it never fails with a 422. |
| `work_recall(ref?, query?, since?)` | Reads back. With no arguments it returns this item's timeline as a token-budgeted page. With `query` it runs hybrid search over the logs of every item. With `ref` it reads another item. |
| `work_update(status?, amend?, depends_on?)` | Block or unblock, amend the goal or done-when (recorded as an `amended` event, never edited in place), and add dependencies. |
| `work_close(outcome, evidence)` | **Proposes** closure with evidence (commits, artifacts, measurements). A human confirms in Discord. Bridge sessions queue the proposal for `/ticket pending`, so bridge items can close. |

**Error messages** become one-line instructions, for example "Handoff state is 812 chars;
keep it under 500 or move detail into work_log."

**Attach:** `work_start(ref="WI-0011")` attaches the current thread or session to an
existing item, so continuity no longer depends on reusing an exact session string.

### Context pack injected each turn

The current 1,800-character digest is replaced by a pack whose sections are budgeted in
priority order. Sections are cut from the bottom, never the top:

1. The latest model-written **handoff**: done, state, next, open questions.
2. **Open blockers** and unresolved decisions.
3. The **last 5 log entries** since that handoff, with timestamps.
4. A **header**: ref, goal, done-when, constraints.
5. A pointer: "Older history: call work_recall."

The pack stays inside the existing untrusted-content wrapper.

**Fallback checkpoints become `auto_trace` events.** When the model skips its handoff, the
system still records what ran, but as an `auto_trace` event that **never replaces** the
model's last handoff. The pack shows it under "since the last handoff, these tools ran".

The extra model turn spent forcing a checkpoint is kept only when progress tools succeeded
and the handoff is older than N turns. That saves latency.

### Retrieval

The `work-items` Qdrant collection is already provisioned but nothing writes to it.

- Embed `note`, `decision`, `finding`, `blocker` and `handoff` events into it, with the item
  ref as payload. Items are public, so search covers every item for anyone who can read.
- Indexing runs asynchronously from the log. The log is authoritative; the index can be
  rebuilt from it.

### People

- **Discord `/ticket` commands:**
  - `list`, `show`, `pending` for operators.
  - `close` and `reopen` for the item's owner or any admin.
  - `attach` to link the current thread to an existing item.
- **Read-only markdown export:** a projection of the log replaces `tickets-sync.sh`, so the
  Obsidian vault always matches the log.
- **Grafana:** open, blocked and stale items, time to close, missing handoffs, and a
  failed-chain-verification alert.

### Ready work and claims (later)

Borrowed from Beads:
- `depends_on` links and a `work_recall(ready=true)` query that lists unblocked items.
- An atomic `claimed` event with a lease, so two agents or a scheduled agent can't take the
  same work. The lease expires after a crash.

Only worth doing once more than one agent works the queue.

## Phases

1. **Stop the bleeding.** These fixes go into the current docling vault and take about a day.
   - Fallback checkpoints never replace a model checkpoint.
   - Digest order puts the checkpoint first.
   - The bot pre-trims checkpoint fields, and 422 errors read cleanly.
   - The provenance tag is added after truncation.
   - A file lock plus atomic rename for vault writes.
   - Bridge close proposals can be confirmed from Discord.
   - Close the stale WI-0003; WI-0010 and WI-0011 stay open as their own constraint asks.
2. **Event store.** The control-plane `work` module: tables, hash chain, projection, routes
   under `/v1/tickets`, Cedar policies, task-grant operations, and chain verification.
   - Import WI-0001 to WI-0011 as `imported` events that keep their original timestamps and
     actors. The markdown vault is then kept as a read-only archive.
   - The docling `/work` routes become a thin compatibility layer during cutover, then are
     removed.
3. **New tools and context pack** in the bot: the six tools, the context pack, `auto_trace`,
   attach, and close proposals. Update the system prompt's rule 8 and the bridge tool
   description so it explains session-to-item continuity.
4. **Retrieval and human surfaces:** Qdrant indexing and hybrid recall, the `/work` commands,
   the markdown export and the Grafana row.
5. **Optional:** dependencies, the ready query and claims with leases.

## Phase 1 status (done, 2026-10-04)

Deployed: fallback runs are stored as auto traces and never replace the model's checkpoint,
including the two legacy fallback formats in WI-0008, WI-0010 and WI-0011. The digest puts
the checkpoint first, then recent notes. Checkpoints are trimmed to fit, errors are readable,
and the provenance tag survives truncation. Vault writes are locked and atomic. Close and
reopen are limited to the owner or an admin. Bridge closes become proposals, and Discord has
`/ticket list|show|close|reopen`. WI-0003 was closed as a duplicate of WI-0004. The vault backup
from before phase 1 is under `~/vulkan-backups/*-ticket-vault-before-phase1`.

**Carried into phase 2:** ticket writes are still limited to the corpus curator, because they
map to the corpus `ingest` permission. Public writes for every operator need dedicated
`ticket.read`, `ticket.write` and `ticket.close` permissions in the control plane.

## Phase 2 status (done, 2026-10-05)

Tickets now live in the control plane's append-only, hash-chained event store
(`/v1/tickets`, contract in `docs/work-items-api.md`). WI-0001 to WI-0011 were imported with
their original timestamps and authors. All 11 matched the old vault field for field,
including the agent's context digest. The bot reads and writes the new store
(`DISCORD_TICKET_BACKEND=control-plane`). The docling vault is a read-only archive: writes
return 410. Ticket writes now come from a dedicated `ticket.use` grant, so any operator can
write and readers can only read; closing stays with the owner or an admin. WI-0012 is a
closed smoke-test ticket from the cutover. Not done yet: the hourly anchoring of the chain
head into the audit table.

## Phase 3 status (done, 2026-10-05)

New tickets are `TKT-NNNN` (TKT-0013 onward); WI- tickets keep their IDs and both are
accepted everywhere. Six agent tools replaced the four old ones: `ticket_start` (open, reuse
or attach), `ticket_log` (note, decision, finding, blocker), `ticket_handoff`,
`ticket_recall` (timeline or full-text search), `ticket_update` (block, unblock, amend),
and `ticket_close` (approval or proposal). The context pack is built server-side, handoff
first. The extra handoff nudge fires only after two progress turns without one. A
real-model evaluation (`docker exec discord-bot python -m evals.eval_tickets --run`)
passes all five scenarios: resume across a restart, contradiction, attach, bridge
proposal and search. Ticket tool calls succeeded 9/9 on the first try, and 3/3 multi-step
turns ended with a model handoff. TKT-0013 is a closed smoke-test ticket.

## Phase 4 status (done, 2026-10-05)

- **Semantic index.** docling indexes text-bearing ticket events into `work-items` from a
  workload-only control-plane feed (`INGEST_TICKET_INDEX_ENABLED=true`). It backfilled 36
  points with lag 0.
- **Hybrid recall.** `ticket_recall(query=...)` and `/ticket search` fuse full-text and
  semantic results. "Corporate insolvency trends" finds the bankruptcy ticket.
- **New commands:** `/ticket history` and `/ticket attach`.
- **Chain anchoring.** The chain head is anchored hourly and at shutdown into the catalog
  audit table, and `audit/verify` checks the anchor.
- **Monitoring.** Ticket metrics are live in Prometheus. A control-plane scrape job was
  added; it had never been scraped. The Grafana "Tickets" row and three alerts are loaded.
  `TicketsStale` will fire after 24 h for the six old open tickets.
- **Markdown export.** `scripts/tickets-sync.sh` exports read-only markdown into
  `.agents/development/docs/tickets/`.

## How we'll know it works

- **Real-agent evaluations,** with no stubbed tickets:
  - A three-session task resumed across a bot restart and a new thread. Check that the
    resumed next step matches the last handoff.
  - Contradiction recovery: a later blocker must outrank an earlier "done" claim.
  - Bridge open → log → close proposal → Discord confirm.
  - Tool-call success rate and the share of turns ending with a model-written handoff.
- **Store tests:**
  - Appends survive kill -9.
  - The triggers reject mutation.
  - Chain verification detects a tampered row.
  - Idempotent retries don't duplicate.
  - Concurrent `work_start` calls on one thread produce one item.
  - The import reproduces all 11 tickets.
- **Live harness** following `control-plane/tests/live/` conventions, run as the bot workload.
- **Success targets:**
  - At least 95% of `work_*` calls succeed on the first try.
  - Zero `auto_trace` events reach the context pack ahead of a newer model handoff.
  - Every closed item has a human confirmation and evidence.

## Decisions

1. **Visibility:** items are public to every linked user, decided 2026-10-04.
2. **Closing:** the item's owner or any admin may close or reopen, decided 2026-10-04.
3. **Still open:** whether dependencies, the ready queue and claims (phase 5) are wanted now.
   Until decided, they stay optional and come last.
