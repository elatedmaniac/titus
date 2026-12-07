# Ticket workspace: a web UI for tickets, files up to 15 GB, and a feedback record

<!-- kind: plan -->

Plan, written 2026-11-10. Steps 1 to 5 are built (see "Order of work"); step 6 is not. It
records what exists, what was decided, and the order of work.

## Why

Three requests turned out to need the same missing piece.

- **Files larger than Discord allows.** Security research files (disk images, firmware,
  memory dumps, archives, large executables) can reach 15 GB. Discord cannot carry them.
- **Tickets are hard to follow in Discord.** Finding a past ticket, seeing what progress a
  goal has made, and answering the agent's questions all happen in crowded threads.
- **Feedback should improve the agent.** Today no human feedback is tied to the turn it is
  about, so nothing can be learned from it.

The missing piece is a complete ticket record. The UI shows it, files attach to it, and the
learning loop reads it.

## Decisions (2026-11-10)

| question | decision |
|---|---|
| Largest file | 15 GB |
| What the files are | Any of disk images, firmware, memory dumps, archives, executables; it depends on the research |
| Retention of original files | One year from upload, then discarded |
| Role of Discord | Notifications, approval selection and similar interactions. The ticket page is the record |
| Who the UI is for | People. The agent needs only the backend and a markdown rendering of the same record |

Still open: how long turn records are kept, and whether one person's turns may be reused as
eval cases for everyone. Until decided, turn records follow the ticket (kept while the ticket
is kept) and promotion to an eval case is a deliberate act by an operator or admin.

## What exists today

Verified against the code on 2026-11-10.

- **Tickets** are an append-only, hash-chained event log in the control plane
  (`control-plane/src/ticket/sqlite.rs`, `work_events` with a `work_items` projection, FTS5
  search, a markdown export in `ticket/export.rs`). Event kinds: opened, note, decision,
  finding, blocker, unblocked, amended, attached (a thread link), checkpoint, auto_trace,
  close_proposed, closed, reopened, goal_state.
- **Goals** live inside the ticket (`ticket/goal.rs`): milestones with states pending,
  active, done, blocked, skipped; up to 8 questions of 300 characters. An answer is "the
  owner's next Discord message" (`goal_worker.py`, `answer_block`).
- **Not on the ticket:** chat messages, tool calls, approvals, files. Turn traces are an
  in-memory LRU of 64 (`traces.py`), then rebuilt from Loki logs kept 30 days. No stored link
  joins a turn id (`rid`) to a ticket. Approvals (`tool_approval`) are deleted after 7 days
  and carry no `rid`.
- **Feedback:** none tied to a turn. The text typed into Revise is used once as a prompt and
  not stored. Production turns never become eval cases. Runbooks (`runbooks.py`) are the one
  existing loop that learns from past runs.
- **Web:** `settings-ui/` (TypeScript, esbuild, no framework) is served by nginx at
  `/settings/` behind Cloudflare Access. `/api` caps bodies at 32 KB; nginx buffers request
  bodies into a 256 MB tmpfs. There is no resumable upload, no object store and no server
  push (long-poll only). The ticket API needs a workload token plus a task grant, which a
  browser cannot hold.
- **Binary analysis** keeps files in a 2 GB tmpfs, capped at 64 MiB per file, and opens them
  inside one blocking tool call (`docs/binary-analysis.md`).
- **Host disk:** 792 GB free of 1.9 TB.

## Shape

```mermaid
flowchart LR
  P[Person, browser] -- Access --> N[nginx]
  D[Discord: pings, approvals] --- B
  N -- "/tickets/ static app" --> P
  N -- "/api/tickets/*" --> B[discord-bot]
  N -- "/api/uploads/* streamed, tus" --> UP[upload service]
  B -- "workload token + grant for the signed-in person" --> CP[control plane]
  CP --> EV[(ticket events, hash chain)]
  CP --> TS[(turn store)]
  UP -- "authorize, register file" --> CP
  UP --> V[(file vault, disk, by sha256)]
  V -- "read-only, noexec" --> BA[binary-analysis, gVisor, no egress]
  BA -- "job progress, results" --> B
  A[Agent] -- "same record as markdown" --> B
  EV --> L[reward table, eval cases, lessons]
  TS --> L
```

## 1. Complete the ticket record

New event kinds on the existing chain. Each carries the `rid` of the turn that produced it
where there is one.

| kind | payload |
|---|---|
| `turn` | rid, who asked, surface (discord, api, goal run), answer text, stop reason, tokens, tool names with outcomes, claim-check counts, the variant labels in force |
| `question` | id, milestone, addressed principals, answer type (choice, yes_no, number, text, file), options, what is blocked, default action and when it applies |
| `answer` | question id, typed value, optional note, who answered |
| `file` | sha256, name, size, declared kind, analysis state, expiry date |
| `approval` | approval id, tool, decision, who decided, reason when declined |
| `feedback` | target (rid, claim index, milestone, or event seq), category, correction text, who gave it |
| `feedback_consumed` | feedback ids, the rid that read them |
| `comment` | optional target (as feedback), text, who wrote it: free text from a person, kept unread in the projection until a turn reads it, as feedback is (2026-11-14; handed to the agent since 2026-11-18, because an answer to a question the agent asked in prose had no other way to reach it) |

A **turn store** sits beside the chain: one row per `rid` holding the full trace and the
model's inputs (system prompt composition, offered tools, messages, tool results). It is not
hash-chained, because it must be erasable. The `turn` event holds a digest of it. Replay
evals need these inputs; without them a corrected turn cannot become a test.

Goal questions move from `Goal.questions` strings to `question` events. `goal_worker`
resumes on an `answer` event instead of on the owner's next message.

## 2. One API, two renderings

`/api/tickets/*` on the bot, behind the existing admission gate. The bot mints a task grant
for the signed-in person and calls the control plane, so tier rules stay in one place.

| route | does |
|---|---|
| `GET /api/tickets` | list, search (FTS), filter by status, owner, "needs me" |
| `GET /api/tickets/{ref}` | header, exit criteria, milestones, open questions, files |
| `GET /api/tickets/{ref}/events?after=&wait=` | timeline, long-poll like sessions |
| `GET /api/inbox` | questions addressed to me, pending approvals, close proposals |
| `POST /api/tickets/{ref}/answers` | answer a question |
| `POST /api/tickets/{ref}/feedback` | anchored feedback |
| `POST /api/tickets/{ref}/comments` | a comment on the ticket, a milestone, a turn or a timeline step |
| `POST /api/tickets/{ref}/close`, `/reopen` | close, or reopen with a reason (owner or admin) |
| `POST /api/tickets/{ref}/notes` | a note |
| `POST /api/approvals/{id}` | decide an approval (already exists for sessions) |

Every `GET` answers `Accept: text/markdown` from the same record, extending
`ticket/export.rs`. The agent's tools read the markdown form. One source means the two views
cannot drift apart.

## 3. The UI

`settings-ui/` grows a second entry point served at `/tickets/`, with the same toolchain,
sign-in and CSRF rules.

- **Inbox.** What needs the signed-in person, oldest first.
- **List.** The signed-in person's tickets (every ticket for an admin), past ones included,
  with search and filters.
- **Ticket page.** Exit criteria and status; a milestone rail; the timeline; files with
  analysis state; open questions as forms matching their answer type; feedback controls on
  turns, claims and milestones.

Discord keeps two jobs. The bot pings the addressed person with one line and a link to the
ticket page, and approval cards stay answerable there. Long answers and feedback happen on
the page. An approval decided in one place is settled in both.

## 4. Questions and feedback shaped for the agent

The agent acts on what people enter, so the forms collect structure rather than prose.

- A question states its answer type, the milestone it blocks and what the agent will do
  without an answer. The agent is steered to ask questions tied to a milestone.
- Feedback is anchored to one thing and has a category: wrong fact, missing, wrong approach,
  unclear, good. A correction is optional text.
- Delivery to the agent is one block at the start of the next run:

  ```markdown
  ## Open feedback (3)
  ### Milestone 2: identify the persistence mechanism
  - [f12, wrong fact, on claim 4 of turn 7c1e] The service is installed by the dropper, not
    the loader. Correction from an operator.
  - [f13, missing] No mention of the scheduled task.
  ### Answers
  - Q3 (milestone 2, choice): B, "analyze the unpacked sample"
  ```

- The turn that reads the block records `feedback_consumed`. Whether a later turn fixed the
  item is then measurable.

## 5. Files up to 15 GB

**Transport.** Cloudflare caps a request body at 100 MB, so uploads are chunked and
resumable: the tus protocol, 50 MB chunks, 300 chunks for 15 GB. A new nginx location
`/api/uploads/` has request buffering off and its own body limit. Bytes go to a small upload
service, not through the bot, which allows only 8 concurrent API requests. Before the first
chunk the service asks the control plane whether this person may upload this size to this
ticket; after the last it verifies the sha256 and registers a `file` event.

**Vault.** A disk volume, content-addressed by sha256, files mode 0400, mounted read-only and
`noexec` into the sandbox and into nothing else.

- Retention: one year from upload, then the bytes are deleted. The `file` event and the
  analysis results stay on the ticket, marked expired.
- Quotas: per person and in total, checked before the upload starts. With 792 GB free, a
  starting total of 400 GB leaves room for scratch space and the rest of the stack.
- Downloads: none by default. The vault is a one-way store for analysis.
- A hash lookup against VirusTotal on registration, reusing the document scanner. File bytes
  are never sent out.

**Analysis in two tiers.** Ghidra cannot analyze a 15 GB file, and files that size are
containers.

| tier | size | what it does | how |
|---|---|---|---|
| Triage | any | hashes, type, entropy map, strings with offsets, partition and filesystem layout, archive and firmware member listing | streaming, seconds to minutes, runs on registration |
| Extract | any | carve one member (a file in an image, a section of firmware, a process in a memory dump) into the vault as its own file, linked to the parent | on request |
| Deep | up to about 1 GB | Ghidra analysis, the existing views | background job, progress on the ticket, Ghidra project cached by sha256 |

Tooling per kind, to be chosen and pinned when that step is built: disk images (The Sleuth
Kit), firmware (unblob or binwalk), memory dumps (Volatility 3), archives (7-Zip). All are
static readers. The sandbox rules in `docs/binary-analysis.md` do not change: gVisor, no
capabilities, no egress, nothing executed.

The sidecar changes to fit: scratch on disk instead of tmpfs, one deep job at a time, more
memory for deep jobs, and opens become jobs the agent starts and checks (`binary_job`)
instead of one blocking call.

## 6. The learning loop

Updating model weights is out of reach for now. The model is a quantized 27B served by
llama.cpp with no fine-tuning path, and a small group of users will not produce enough
signal. The record supports four things, in order of payoff.

1. **Reward table.** One row per turn and per ticket, derived from events.
   - Explicit: feedback categories, corrections, declined approvals with reasons.
   - Implicit: ticket reopened, plan revised, question re-asked, milestones blocked, human
     messages needed per milestone, budget used.
   - Checks the agent cannot talk its way past: claim-check verdicts.
2. **Corrections become eval cases.** "Promote to eval" on a corrected turn writes a case
   from the turn store: the inputs, and the property the answer must satisfy. This is the
   first use of production data in `discord-bot/evals/`.
3. **Lessons recalled.** Feedback-derived lessons join the runbook recall for similar
   tickets. Behaviour changes with no training.
4. **Variants.** A prompt or setting variant is assigned per ticket and recorded on every
   `turn`. Replayed evals are the gate; live reward is confirmation, because at this volume
   only large effects will show.

Later, if wanted: export accepted trajectories and original-versus-corrected pairs in a form
a LoRA run could use. The export shape is cheap to keep; the training is not planned.

### Lifecycle of turn records (decided 2026-11-13)

No external source gives a retention number for records like these: the regulators' guidance
(GDPR Art. 5(1)(e), ICO, CNIL) gives principles, NIST AU-11 leaves the period
"organization-defined", and no study measures how fast old interaction logs lose value. The
structure below follows those principles and what providers do; the numbers are a starting
choice to review, not a finding.

| Tier | What | Kept |
|---|---|---|
| Raw | The turn store: question, answer, tool calls and results | Until the offline pass has read the turn and checked the lessons drawn from it against it, and never longer than 90 days |
| Derived | Lessons and eval cases, with names and identifying details removed | Reviewed yearly; a lesson that no longer holds is deleted |

- **What triggers deletion of a raw turn:** the offline pass marking it consumed and its
  lessons verified, or the 90-day cap, whichever is first. A lesson is checked against its
  transcript before the transcript goes (a wrong note is trusted by every later session).
- **Erasure:** a member's request deletes their raw turns and any derived record that still
  identifies them, within 30 days.
- **Notice:** the periods are stated where members can see them.
- **Not decided:** whether another member's turns may be mined at all. Until it is, the pass
  reads only the owner's turns.

Cautions.

- Rewarding "closed" or "good" alone trains agreeableness. Claim-check verdicts and held-out
  evals stay in every comparison.
- A correction can be wrong. Promotion to an eval case is a reviewed act.
- The turn store, vault and reward table join the privacy erasure inventory
  (`scripts/privacy.py`) when they are created. The bot's local stores are not in it today.

## Order of work

| step | delivers | depends on |
|---|---|---|
| 1 | Event kinds, turn store, `rid` links, goal questions as events | none |
| 2 | `/api/tickets` with markdown, read-only UI, inbox | 1 |
| 3 | Answers, feedback, Discord pings with links, approvals in both places | 2 |
| 4 | Upload service, vault, retention job, triage tier | 1 |
| 5 | Extract and deep jobs, sidecar on disk | 4 |
| 6 | Reward table, promote to eval, lesson recall, variants | 1, 3 |

Steps 2 to 3 and 4 to 5 are independent of each other after step 1.

### Step 1 as built (2026-11-10)

Reference: `docs/work-items-api.md`, "The ticket record". Differences from the plan above:

- The `turn` event holds no answer text. The answer is in the turn store with the rest of the
  turn, so it can be erased; the chain keeps the digest.
- Goal questions are mirrored as `question` and `answer` events. The goal worker still asks in
  Discord and resumes on the owner's reply there. Resuming on an `answer` event waits for
  step 3, when there is a page to answer on.
- `feedback` and `feedback_consumed` are accepted by the API. Nothing writes them until the
  UI and the agent's feedback block exist (steps 3 and 6).
- Approval events say which tool asked and the decision. They do not yet say who decided or
  why; the approval cards do not pass that back.
- Erasure of stored turns is a manual step listed in `scripts/privacy.py`'s residuals, not
  part of its automated plan.

### Step 2 as built (2026-11-11)

Reference: `docs/agent-api.md`, "Tickets and the inbox". Differences from the plan above:

- Markdown is rendered in the bot from the JSON body (`app/ticket_views.py`), not by
  extending the control plane's export. One body, two renderings, in one place.
- Milestones are shown only to the goal's owner and admins, because the control plane
  restricts goal reads to them. Everyone else sees the goal's state.
- The page polls a ticket's events every 20 seconds while its tab is visible. There is
  still no server push.
- The agent has no tool that reads these markdown views yet; it still gets the ticket through
  its context pack. Giving it the open-feedback and answers block is step 3.
- A browser that opens the host still lands on `/settings/`, which links to `/tickets/`.

### Step 3 as built (2026-11-11)

Reference: `docs/agent-api.md`, "Writes from the ticket page". Differences from the plan:

- **Approvals stay in Discord.** The decision of 2026-11-10 made Discord the place for
  approval selection, so the page lists pending approvals and does not decide them.
- **A goal resumes from either place.** An answer on the page reopens the blocked milestone
  when the caller owns the goal; the Discord button and a reply in the DM still work. A typed
  question answered in Discord's free text is recorded as its typed value when the text is
  one, otherwise as the person's own words.
- **Readers cannot answer or give feedback.** The control plane lets only operators and
  admins write to a ticket. The page hides the forms from readers.
- **"Read" is not "acted on".** A turn marks what it was shown as read. Whether it fixed the
  thing is for step 6 to measure.
- **Goals show a status, not just a state.** Each goal on the list, the ticket and the
  Goals tab carries a status chip (draft, working, stuck, stopped, review, done,
  cancelled); the Goals tab lists every goal on the owner's open tickets, those waiting on
  them first, and its count is only those. What decides the status is in
  `docs/agent-api.md`, "Goal status".
- **Pings are for questions only.** Feedback and answers do not ping anyone; the agent reads
  them on its next turn.

### Step 4 as built (2026-11-11)

Reference: `docs/file-vault.md`. Differences from the plan:

- **The upload service is our own**, about 400 lines following tus 1.0, not tusd. It needs
  exact control of quotas, ownership and hashing, and the page's client is 70 lines.
- **Listing is by 7-Zip alone.** It reads archives and many disk, firmware and filesystem
  images. The Sleuth Kit, a firmware unpacker and Volatility wait for step 5, with
  extraction.
- **Strings are scanned for the first 4 GiB or 10 minutes**, not the whole of a 15 GB file.
  The result says how far it got. Measured on this host: about 55 MB a second.
- **Entropy is sampled**, 256 windows of 64 KiB, so a small region can be missed.
- **No event at expiry.** The page shows a file as expired from its date; the bytes go in
  the vault's hourly sweep.
- **No VirusTotal lookup yet.** The scanner lives in docling and has no route the bot can
  call.

### Step 5 as built (2026-11-11)

Reference: `docs/file-vault.md`, "Extracting a member" and "Code analysis". Differences from
the plan:

- **One analysis at a time, and it is not kept.** The plan had Ghidra projects cached by
  sha256. The engine discards a file's analysis when another file is opened, so a file
  analysed earlier must be analysed again. Changing that means driving Ghidra without REA.
- **Members are a cache on the sandbox's volume**, not vault files: the vault is read-only
  to the sandbox. They have no one-year retention and no per-person quota.
- **Extraction is by 7-Zip only**, like listing. Carving a process from a memory dump, or a
  file from an image 7-Zip cannot read, is not built.
- **The page starts analysis and shows its state; it does not show code.** Reading the code
  is the agent's job, in the ticket's thread.
- **A 1 GiB analysis is untested.** The limit and the one-hour timeout are settings, not
  measurements. The largest file analysed so far is a few megabytes.
