# Work items: control-plane API contract (phase 2)

This is the contract between the control-plane work store (Rust) and its callers (the
Discord bot tools and `/ticket` commands). It replaces docling's `/work` routes and the
markdown ticket vault. The response shapes deliberately match docling's current
`WorkItem` (`docling/app/schemas.py`), so callers change only their client.

## Decisions it encodes

- **A ticket is its owner's.** A person reads and writes the tickets they opened; an admin
  reads and writes every ticket. To anyone else a ticket answers exactly as one that does
  not exist (404) on every route that names it, and their list, search and thread lookup
  leave it out. The rule is `Scope` in `control-plane/src/ticket/store.rs`, applied by
  `caller_of` in `ticket/api.rs` and in each backend's `list` and `search`. Opening a ticket
  takes an operator or an admin, so a reader owns none.

  In Discord the agent reads tickets as whoever is speaking. Someone who posts in another
  person's ticket thread therefore has no ticket there: the agent answers as ordinary
  conversation and records nothing on that ticket. A question addressed to another person
  (`to`) cannot be answered by them either.

  > **Superseded:** Public items. Any linked reader, operator or admin may read every
  > item. Operators and admins may write (open, note, checkpoint, propose close).
- **Closing and reopening** are allowed for the item's owner (`requester`, the principal
  who opened it) or any admin, enforced by the server on every call.
- **Audit.** An append-only, hash-chained event log is the source of truth. Current
  state is a projection of it, and the projection can be rebuilt from the log.

## Authentication and authorization

- **Same pattern as the resource catalog.**
  - `X-Service-Token`: a workload token, audience `control-plane`, presented by `discord-bot`.
  - `Authorization: Bearer`: a task grant, audience `control-plane`, actor `discord-bot`,
    resource `ticket:public`.
- **Grant operations:** `ticket.read`, `ticket.write` and `ticket.close`.
- **Minting** (`identity_tasks.rs`), for the bot capability `ticket.use`:
  - reader tier gets `ticket.read`;
  - operator and admin get `ticket.read`, `ticket.write` and `ticket.close`.
- **Owner-or-admin check.** `ticket.close` only makes the call eligible. The route still
  checks owner-or-admin against the live identity tier.
- **The acting principal** is the grant's subject (email alias plus stable principal
  id). Every event records it, together with the workload (`sub` of the workload token)
  and the task id.
- **Private research.** Work items stay unavailable in private research (DMs), as today.

## Routes (on the catalog listener, `data-broker:8113`)

| Method | Path | Op | Request | Response |
|---|---|---|---|---|
| POST | `/v1/tickets` | write | `WorkOpenRequest` and header `Idempotency-Key` | 201 `WorkItem`. 409 `{"detail": "...", "existing": "WI-xxxx"}` if the thread already has an open item. |
| GET | `/v1/tickets?thread=&status=open\|proposed\|all&limit=1-200&offset=` | read | none | 200 `WorkItem[]` with `X-Total-Count`. With `thread`, the response holds that thread's current open item, or is empty. |
| GET | `/v1/tickets/{ref}` | read | none | 200 `WorkItem`, or 404 |
| GET | `/v1/tickets/{ref}/events?after=<seq>&limit=1-500` | read | none | 200 `{"events":[Event], "next": seq\|null}` |
| POST | `/v1/tickets/{ref}/notes` | write | `{"text": 1-2000}` | 200 `WorkItem` |
| PUT | `/v1/tickets/{ref}/checkpoint` | write | `{"completed","current_state","next_step": 1-500 each, "evidence": ≤8 × ≤300, "auto": bool}` | 200 `WorkItem`. A rendered block over 1400 characters gets 422 with a readable string. |
| POST | `/v1/tickets/{ref}/close-proposal` | write | `{"outcome": 3-1000, "evidence": ≤8}` | 200 `WorkItem` |
| POST | `/v1/tickets/{ref}/close` | close | `{"commits": ≤20, "reason": ≤500?}` | 200 `WorkItem`. 403 if neither owner nor admin. 409 if already closed. |
| POST | `/v1/tickets/{ref}/reopen` | close | `{"reason": 3-500}` | 200 `WorkItem`. 403 or 409 as for close. |
| GET | `/v1/tickets/audit/verify` | read, admin only | none | `{"ok": bool, "events": n, "head": hash, "first_bad_seq": n\|null}` |

- **`ref`** is `WI-NNNN`, four or more digits, case-insensitive on input. Numbering
  continues after the highest imported id.
- **Errors** follow the catalog API style. 404 means only an unknown ref, 403 is
  authority, 409 is state, and 422 carries `{"detail": "<one readable string>"}`.
- **Writes are idempotent.** POST and PUT writes accept `Idempotency-Key`. A replay with
  the same key and body returns the original result without appending a second event.

### `WorkOpenRequest`

Same fields and limits as docling's:
- `summary` 3–300; `exit_criteria` 3–1000; `success_definition` ≤1000
- `category`: `bug | feature | operational-excellence`
- `constraints` ≤20 × ≤300; `severity` 1–5; `languages` ≤10
- `thread` (required, 1–128)

### `WorkItem` (response)

Exactly docling's fields:
- `id`, `status` (`open | blocked | done`), `opened` (ISO-8601 UTC), `requester` (email alias)
- `category`, `summary`, `exit_criteria`, `success_definition`
- `checkpoint` (the latest model-written checkpoint, rendered)
- `constraints`, `commits`, `hints`, `thread`, `digest`
- `close_proposed_at`, `close_proposed_by`, `close_proposal`
- `recent_notes` (newest first, at most five)

Additive fields: `revision` (int), `owner_principal` (stable id), `last_event_seq`.

### `digest`

Port `tickets.WorkItem.digest()` from `docling/app/tickets.py` exactly: the model
checkpoint first and never cut, then a line for a newer auto trace, the three newest
notes since that checkpoint, the header, and an "older notes" pointer, within 1800
characters. Auto traces never become the checkpoint. The docling boot tests that defined
the behaviour (`docling/tests/boot/work_test.py` sections 11–12) were retired in `9af92fe`;
`control-plane/tests/tickets.rs` now pins it.
<!-- gone: docling/tests/boot/work_test.py -->

### `Event`

```
{"seq", "item", "kind", "at", "actor", "actor_principal", "workload", "task_id",
 "payload", "prev_hash", "hash", "imported": bool}
```

`kind` is one of: `opened`, `note`, `checkpoint`, `auto_trace`, `close_proposed`,
`closed`, `reopened`, `amended`, `imported_legacy`.

## Storage

- **Location:** SQLite `work.sqlite3` in the control plane's data volume.
  `synchronous=FULL`; writes in `BEGIN IMMEDIATE`.
- **`work_events`** is append-only, and triggers abort `UPDATE` and `DELETE`.
  - `hash = sha256(prev_hash || canonical_json(event without hash))` in one global chain.
  - The genesis `prev_hash` is 64 zeros.
- **`work_items`** is the projection, updated in the same transaction as each event.
  `rebuild_projection()` regenerates it from the events.
- **`work_idempotency`** holds the key, request digest and result.
- **ID allocation** and the one-open-item-per-thread check happen inside the same
  transaction as the `opened` event.

## Migration

The markdown vault was imported once, in October 2026, and the importer has since been
removed. The vault's 11 files (`WI-0001` to `WI-0011`) are in the log as 46 events flagged
`imported: true`; docling's vault volume is a read-only archive that nothing writes.
- **What stays in the code:** the replay of those events in `apply`
  (`control-plane/src/ticket/store.rs`), including the `imported_legacy` kind. A rebuild of
  the projection replays them like any other event.
- **What tests it:** `imported_events_replay_to_their_golden_items` in
  `control-plane/tests/tickets.rs` replays the importer's frozen output
  (`control-plane/tests/fixtures/work/imported_events.json`) against the items docling served.

> **Superseded:** how the import worked, kept for the record. The command and its source
> (<!-- gone: control-plane/src/ticket/import.rs -->`control-plane/src/ticket/import.rs`) no
> longer exist.
>
> The command `control-plane work-import <vault-dir>` ran offline in a one-off
> container. That container mounted the ticket vault read-only and the control-plane data
> volume read-write.
> - Each `WI-NNNN-*.md` file became events: `opened` (from the frontmatter), then each
>   section in file order. `### Note` and bare legacy note lines became `note`.
>   `### Checkpoint` became `checkpoint`, unless it was a legacy automatic one, which
>   became `auto_trace`. `### Auto trace` became `auto_trace`. `### Close proposed`
>   became `close_proposed`. `### Closed`, or a legacy close line, became `closed`.
> - Original timestamps and actors were kept, with `imported: true`.
> - **It was idempotent:** an existing ref was skipped, and the report said so. It refused
>   to run if the store already held non-imported events for that ref.
> - **The output was a JSON report:** items imported, events per item, and anything
>   unparsed, quoted verbatim. Text that fit no section was never dropped silently; it
>   became an `imported_legacy` event.

## Cutover

> **Superseded:** the cutover is complete. The bot's `ticket_backend` setting defaults to
> `control-plane` (`discord-bot/config.yaml`) and docling's work writes answer 410. The steps
> below are the plan as it was carried out.

1. **Bot setting:** `DISCORD_TICKET_BACKEND=docling|control-plane`, default `docling` until
   cutover. Both the work tools and `/ticket` commands honour it.
2. **Order:** deploy the control plane, back up the vault, run the import, compare every
   item's digest with docling's for the same ref, then flip the bot.
3. **Retire the old routes:** after verification, docling's `/work` writes return 410
   with "moved to the control plane". Reads stay as a read-only archive for one release.

## Phase 3 additions

### Ticket IDs
- **New tickets are numbered `TKT-NNNN`,** continuing from the highest existing number
  under either prefix, so the next is `TKT-0013`.
- **Existing `WI-NNNN` tickets keep their IDs,** because history is immutable.
- **Every route and tool accepts both prefixes,** case-insensitive, with 4 or more digits.
  A ref resolves only to its own prefix: `TKT-0005` does not resolve to `WI-0005`.

### New event kinds
- `decision`, `finding`, `blocker`, `unblocked`, `amended` and `attached`.
- A `blocker` event sets `status: blocked`. An `unblocked` event, or a later
  `ticket_update` that sets the status to open, sets it back to `open`.

### New routes (operation in brackets)

| Method | Path | Op | Request | Response |
|---|---|---|---|---|
| POST | `/v1/tickets/{ref}/log` | write | `{"kind": "note\|decision\|finding\|blocker", "text": 1-2000, "evidence": ≤8 × ≤500}` | 200 `Ticket` |
| PATCH | `/v1/tickets/{ref}` | write | `{"status": "open\|blocked"?, "amend": {"summary"?, "exit_criteria"?, "constraints"?}?, "reason": 3-500}` | 200 `Ticket`. Amendments are `amended` events with before and after values. A status change records `blocker` or `unblocked` with the reason. 409 if the ticket is done. |
| POST | `/v1/tickets/{ref}/attach` | write | `{"thread": 1-128}` | 200 `Ticket`. The thread or bridge session now resolves to this ticket. 409 if that thread already has a *different* open ticket. Attaching a done ticket is allowed; it stays done. |
| GET | `/v1/tickets/search?q=&status=open\|all&limit=1-25` | read | none | 200 `{"hits":[{"ref","summary","status","kind","seq","at","snippet"}]}`. SQLite FTS5 over the summary, exit criteria, log text and handoff text, ranked by bm25. Snippets are 300 characters or less. |

- **Checkpoint is extended.** `PUT /v1/tickets/{ref}/checkpoint` accepts an optional
  `open_questions` field (≤8 × ≤300), rendered as an `Open questions:` line.
  This route is the "handoff".
- **Thread lookup includes attachments.** `GET /v1/tickets?thread=` resolves a thread that
  owns a ticket or was attached to one. The most recent attachment wins, and only open or
  blocked tickets are returned.
- **Events can be paged backwards.** `GET /v1/tickets/{ref}/events` also accepts
  `before=<seq>`, returning newest first.

### `Ticket` response additions
- `ref_prefix` (`WI` or `TKT`) and `threads` (every attached thread).
- `blockers`: open blocker texts, newest first.
- **`context`, the context pack,** built server-side so the bot and the bridge get the same
  text. Budget 2400 characters. Sections in priority order, cut from the bottom and never
  from the top:
  1. `Last handoff (<at>, by <actor>)`: done, state, next, open questions. If none exists:
     `No handoff yet.`
  2. `Open blockers:` each with its time.
  3. `Since the handoff:` the newest 5 log entries after it, as `<kind> <at>: <text>`.
     Auto traces are collapsed to one `tools ran: …` line.
  4. `Ticket <ref> [<status>]: <summary>`, then the done-when and constraints lines.
  5. `Older history: call ticket_recall.`

  Auto traces never become the handoff.
- **`digest` keeps its phase 2 meaning** for the legacy client. The bot switches to
  `context`.

### Agent tools (bot), replacing `work_open`, `work_note`, `work_checkpoint` and `work_close`

| Tool | Behaviour |
|---|---|
| `ticket_start(goal, done_when, constraints?, ref?)` | With `ref`, attaches this thread to that ticket. Without it, opens a ticket, or returns the thread's existing open one as plain text, never as an error. |
| `ticket_log(kind, text, evidence?)` | Logs to this thread's ticket. The bot trims text to fit. |
| `ticket_handoff(done, state, next, open_questions?)` | The bot trims to fit the 1400-character block, so it never returns 422. |
| `ticket_recall(ref?, query?, before?)` | With no arguments, shows this ticket's context and up to the last 20 events, newest first, within 3500 characters, plus a `before=` cursor. With `ref`, shows another ticket. With `query`, runs the search route. |
| `ticket_update(reason, status?, goal?, done_when?, constraints?)` | Maps to PATCH. |
| `ticket_close(outcome, evidence)` | In Discord, shows an approval card; on approval the ticket closes if the caller is its owner or an admin, otherwise it becomes a close proposal. On the bridge, always a proposal. |

- **Tiers:** read-only tools (`ticket_recall`) are reader tier; the rest are operator tier.
- **Private research:** all ticket tools stay unavailable there (DMs), as today.

## Phase 4 additions: retrieval and human views

### Event feed for indexing (control plane)
- **`GET /v1/tickets/feed?after=<seq>&limit=1-500`** returns
  `{"events":[Event & {"ref","summary","status"}], "next": seq|null, "head": seq}` in
  ascending order.
- **Workload-only and read-only.** It accepts a workload token with audience
  `control-plane` from `sub=docling-ingest` and no task grant. Any other caller is refused.
  The feed carries every ticket's events, so the index built from it holds every ticket's
  text: the bot keeps a semantic hit only when the ticket store lets the person asking read
  that ticket (`_semantic_ticket_search` in `discord-bot/app/tools.py`).

### Semantic index (docling)
- **A background indexer tails the feed** with docling's own workload token. It embeds the
  text-bearing events with the existing embedder: `opened` (summary and done-when),
  `note`, `decision`, `finding`, `blocker`, `checkpoint` (done, state, next and open
  questions), `amended` and `close_proposed`.
- **It upserts one point per event** into the `work-items` collection
  (`INGEST_WORK_COLLECTION`), with deterministic id = uuid5(namespace, `ticket-event:<seq>`).
  Payload: `ref`, `seq`, `kind`, `at`, `actor`, `status`, `summary`, `text`. The text is
  capped at 2000 characters.
- **The checkpoint is the last upserted seq,** stored in docling's data volume after Qdrant
  confirms with `wait=true`. A restart resumes from it, and upserts are idempotent.
- **Status changes** (closed, reopened, blocked or unblocked) update the `status` payload on
  every point for that ref, so search can filter on it.
- **`POST /tickets/search`** takes `{"query": 1-500, "limit": 1-25, "status": "open|all"}` and
  returns `{"hits":[{"ref","seq","kind","at","summary","status","score","snippet"}]}`. It
  embeds the query with `embed_query`, searches `work-items` with the status filter, and
  returns one best hit per ref. Snippets are 300 characters or less.
- **Authorization** is the shared task-grant route map: `POST /tickets/search` maps to `read`
  on `workspace:public`.
- **Metrics:** `docling_ticket_index_lag_events` (head minus checkpoint),
  `docling_ticket_index_points_total` and `docling_ticket_index_errors_total`.

### Hybrid recall (bot)
- **`ticket_recall(query=...)` merges two searches with reciprocal rank fusion (k=60):** the
  control-plane full-text search and docling's semantic search, keyed by ref.
- **The result shows each ticket once,** with its best snippet and which searches matched
  (`text`, `semantic` or both).
- **If one search fails, results come from the other,** with a note.

### Chain anchoring (control plane)
- **Hourly,** and also when the server shuts down, the current chain head is written to the
  catalog `audit` table: `{"head", "events", "at"}`.
- **`GET /v1/tickets/audit/verify`** also reports `last_anchor` and whether the chain still
  contains that anchored head at that position. A mismatch fails verification.

### Metrics for dashboards (control plane)
- `control_plane_tickets{status}`: open, blocked and done counts.
- `control_plane_tickets_stale`: open or blocked tickets with no event in 7 days.
- `control_plane_tickets_without_handoff`: open tickets with no model-written handoff.
- `control_plane_ticket_close_seconds`: a histogram of open-to-closed time.
- `control_plane_ticket_close_proposals_pending`.
- The existing `control_plane_work_chain_verified` gauge.

### Human views
- **New Discord commands:**
  - `/ticket search <query>` (operator): runs the same hybrid search.
  - `/ticket history <ref> [before]` (operator): pages the event timeline.
  - `/ticket attach <ref>` (operator): links the current thread to a ticket.
  - The existing commands are unchanged.
- **Markdown export.** `control-plane ticket-export <dir>` writes one read-only markdown file
  per ticket, generated from the events, plus an `index.md`. It is deterministic, so a rerun
  rewrites identical bytes. `scripts/tickets-sync.sh` runs it into
  `.agents/development/docs/tickets/`, replacing the old vault copy.
- **Grafana:** a "Tickets" row in the overview dashboard covering counts by status, stale,
  without handoff, pending proposals, time to close, chain verification, and index lag.
- **Alerts:**
  - `TicketChainVerificationFailed` (critical)
  - `TicketIndexLagging`: lag above 50 events for 15 minutes
  - `TicketsStale`: any stale ticket for 24 hours (info)

## The ticket record: turns, questions, files, approvals, feedback

Added 2026-11-10 as step 1 of `docs/ticket-workspace.md`. A ticket now records what happened
on it, not only what was written about it.

### Record events

`POST /v1/tickets/{ref}/record` [`ticket.write`] with `{"kind": ..., ...fields}`. Unknown
fields are refused. None of these kinds changes the ticket's markdown body, digest or context
pack.

| kind | fields | rules |
|---|---|---|
| `turn` | `rid`, `surface` (discord, api, mcp, goal), `stop`, `tokens_in`, `tokens_out`, `tools[{name, outcome, ms}]`, `claims{name: count}`, `variants{name: label}`, `digest`, `milestone` | Holds no text a person typed. `digest` is the stored turn's sha256 |
| `question` | `text`, `answer_type` (choice, yes_no, number, text, file), `options`, `to[]`, `milestone`, `blocks`, `default`, `rid` | Gets the next id `q1`, `q2`, …. A choice has 2 to 8 options. At most 16 open. Not on a closed ticket |
| `answer` | `question`, `value`, `note` | The value must fit the question's type. Answered by the ticket's owner or an admin (someone in `to` who is neither cannot see the ticket). Closes the question |
| `file` | `sha256`, `name`, `size`, `declared`, `state` (registered, triaged, failed, expired; analyzing and analyzed only in events written before `analysis` existed), `analysis` (analyzing, analyzed, failed, replaced), `expires`, `parent` | One entry per sha256; later events update it, and an event without `state` leaves the file's state as it was. `name` and `size` are required the first time. At most 16 GiB and 200 files |
| `approval` | `approval`, `tool`, `decision` (approved, declined, expired), `by`, `reason`, `rid` | History only |
| `feedback` | `target{rid, claim, milestone, seq}`, `category` (wrong_fact, missing, wrong_approach, unclear, good), `text` | Gets the next id `f1`, …. A target is required; `claim` needs `rid`. Text is required except for `good`. At most 100 unread |
| `feedback_consumed` | `ids[]`, `rid` | Marks feedback, comments and answers as read by a turn; an id that is not unread is refused |
| `comment` | `target{rid, claim, milestone, seq}` (optional), `text` | Gets the next id `c1`, …. No target means the whole ticket; a target given must name something. Text 1-2000 characters. Allowed on a closed ticket. Counted as `record.comments` and kept in `record.unread_comments` until a turn reads it; at most 50 unread, past which the oldest leaves the list (it stays in the event log) |

The reply is `{id, seq, revision, kind, event, record}`.

### `record` on the ticket

`GET /v1/tickets/{ref}` gains `record`:

```json
{"questions": [], "feedback": [], "files": [], "turns": 0, "last_turn": null,
 "answered": 0, "consumed": 0}
```

`questions` holds the unanswered ones and `feedback` the unread ones; the rest is in the event
log. Question text, answers, feedback text and file names are in the search index.

### The turn store

A turn's inputs and answer hold people's words, so they live outside the hash chain in
`<INGEST_DATA_DIR>/work/turns.sqlite3`, where rows can be deleted.

| route | operation | does |
|---|---|---|
| `PUT /v1/tickets/{ref}/turns/{rid}` | `ticket.write` | Store one turn as a JSON object of at most 2 MiB. Replies `{rid, digest, size, created}`. The same body again is a no-op; a different body under a stored rid is 409 |
| `GET /v1/tickets/{ref}/turns/{rid}` | `ticket.read` | The stored turn, for the ticket's owner or an admin |
| `GET /v1/tickets/{ref}/turns` | `ticket.read` | The ticket's stored turns, newest first, without bodies |

`control-plane ticket-turns count | erase <principal> | prune <iso-timestamp>` maintains it.
Nothing prunes it automatically yet: how long turns are kept is undecided.

### What the bot records (`app/turn_record.py`)

When a turn ends in a thread with an open ticket, the bot stores the turn (system prompt,
messages with every tool call and result, question, answer, trace) and chains a `turn` event
with its digest, then one `approval` event per approval asked. Variant labels are a digest of
the static system prompt and the tool surface. The goal worker mirrors a blocked milestone as
a `question` and the owner's reply as its `answer`; the Discord flow still drives the run.

Not recorded: DMs, threads with no ticket, a reader's turns (readers hold no write grant), and
a turn still waiting on an approval. A failed or slow write is logged and dropped after
`turn_record_timeout_seconds`; it never changes the answer. `turn_records: false` in
`discord-bot/config.yaml` turns it off.

### Step 3 additions (2026-11-11): answers the agent has not read, and own-words answers

- **`record.answers`.** An answer stays in the projection, with what was asked, until a turn
  reads it: `{question, text, value, note, other, milestone, by, at}`, at most 16 (the oldest
  is dropped). `GET /v1/tickets/{ref}` returns it beside `questions` and `feedback`.
- **`feedback_consumed` ids** may now be feedback ids (`f3`) or answered question ids (`q2`).
  One event marks everything a turn was shown as read.
- **`answer.other`.** An answer may give `other` (a string of up to 2000 characters) in place
  of `value`: the person's own words, for when none of the offered forms fits. It closes the
  question and the event is marked `"other": true`. Giving both is refused.
