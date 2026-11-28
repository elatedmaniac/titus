# Goals: long-running work planned in Discord

A goal is a ticket with a milestone plan the agent works through across many messages.
The plan is drafted *with* the owner in the ticket's thread before anything runs, and the
agent reports progress milestone by milestone. Completion is always a human decision.

### Where a goal talks to you

A goal lives in a server thread. `/goal plan` in a thread plans that thread's ticket (opening
one if there is none); in a text channel it creates a public thread named after the ticket
(`TKT-0020 · summary`), attaches the ticket to it and plans there; in a DM it is refused, since a
DM has no guild member for the worker to admit. The plan with its questions is posted in the
thread, and that is where the questions are answered: reply there and the agent revises the
plan with its `goal_plan` tool. The plan with its buttons, every approval card, each run's
▶️/⏸️/🏁 line, the agent's answers and any files go to the owner's DM. The thread the plan was
drafted in provides admission and the ticket binding: the buttons carry it, adoption checks it
is still attached to the ticket and refuses otherwise (never the button's own channel, never a
thread attached since, because the admission channel decides exec pre-approval). The worker
gates each run as if it were a message there, whichever channel the Approve button was pressed
in; before 2026-10-29 the button's DM
was registered instead, and the worker dropped the goal as `member-gone` without a word). When
the worker drops a goal (thread gone, owner no longer a member) it says so in the DM. If the bot cannot DM you, everything falls back to the
adoption channel and the log says so. A message you send in that DM while a goal is
running is guidance: the bot acknowledges it, the next run starts within a minute and
replays your last few DM messages; with several goals running, start the message with
the ticket (`TKT-0017: ...`). `/goal pause` frees the DM for private research again.

## The flow

```mermaid
sequenceDiagram
    participant O as Owner (Discord)
    participant B as Bot
    participant C as Control plane
    O->>B: /goal plan [item] [brief]
    B->>B: one structured model call: milestones, questions, assumptions
    B->>C: POST /goal {action: plan}  (state: planning, unmetered)
    B-->>O: plan + questions posted in the thread, [Approve plan] [Revise plan]
    loop discuss
        O->>B: [Revise plan] with feedback, or a reply in the thread
        B->>C: POST /goal {action: replan}  (redraft, or the goal_plan tool)
        B-->>O: revised plan, same buttons
    end
    O->>B: [Approve plan]
    B->>C: POST /goal {action: adopt}  (state: ready)
    loop each message
        B->>C: acquire run lease
        B->>C: goal_milestone active / done / blocked (+ note)
        B-->>O: answer, questions when blocked
    end
```

1. `/goal plan item:TKT-0018 brief:"focus on 2019-2024"` in a thread attached to the ticket,
   or in a text channel, which gets a thread created and the ticket attached to it. Without
   `item`, the thread's own ticket is planned; a thread that has none gets a ticket opened for
   it first (summary = the brief, else the thread's name; exit criterion "the approved plan has
   every milestone settled"), the same record the agent's `ticket_open` tool writes, and the
   reply says "Opened TKT-…". The bot posts a numbered plan, the questions it needs answered and the assumptions it
   made. The goal exists in state `planning`: no lease, no metering, ordinary conversation.
2. Answer the plan's questions with the **Answer questions** button under the plan in your
   DM: one field per question (five per form), each prefilled with the planner's recommended
   answer, which you accept, edit or clear. Every answer is recorded on the ticket as a
   `decision`; a draft plan is then revised from the answers (answered questions drop out),
   while an adopted plan keeps running and its next run reads the decisions, starting within
   a minute. Or reply in the thread. The agent answers and asks questions, and revises the plan with the
   `goal_plan` tool when asked (it sends the whole milestone list each time; progress recorded
   on milestones whose text is unchanged is kept). **Revise plan** under the posted plan opens
   a box for what should change; the model redrafts from the current plan and your feedback,
   keeping milestones you did not object to word for word, and reposts it with the buttons.
   Running `/goal plan` again without a brief redrafts from scratch; with a brief it revises.
   The buttons last a day; `/goal status` in the thread reposts them, and so does `/goal status`
   in your DM with the bot (since 2026-10-30; see "Slash commands in DMs" below) when you can
   see the ticket's thread.
   **A blocked milestone asks you.** When a run marks a milestone blocked (or the worker finds
   one blocked before a run), your DM gets the milestone, the agent's question and two buttons
   (since 2026-10-31): **Answer** opens a one-field modal, **Skip milestone** drops it. Your
   answer is recorded as a `decision` on the ticket, the milestone goes back to `active` with
   "Owner decided: ..." as its note, and the next run starts within a minute. A plain reply in
   the DM while a milestone is blocked does the same. Each distinct block is asked about once.
   Before this, the DM said "answer here" but a reply only nudged a run the blocked milestone
   then refused to start.
   Each unattended run posts to your DM `▶️ Unattended run N on \`TKT\` starting · milestone i
   of k: <milestone>` when it begins and, when it ends, a line the harness builds from the
   recorded state rather than from the model's prose: `⏹️ Run N on \`TKT\` stopped after
   repeating the same search after 15 turns · milestone 2: note updated; milestone 3: pending →
   active · handoff recorded · 6 claims checked, 1 not established`.
3. **Approve plan** moves the plan to `ready` with unattended
   runs on. Each run, whether you sent a message or the bot started it, reserves the whole
   remaining call budget (`DISCORD_GOAL_RUN_CALLS` caps it), approval cards wait
   `DISCORD_GOAL_APPROVAL_TIMEOUT_SECONDS` (default 30 minutes), and every tool call is
   receipted on the control plane.
4. The agent marks milestones with `goal_milestone`: `active` when it starts one, `done` with
   its evidence, `blocked` with what it needs from the owner, `skipped` when the owner drops
   it. `/goal status` shows the plan with these marks; so does the ticket's context pack.

## Unattended runs

Once adopted, the bot's goal worker (`goal_worker.py`) polls every minute and starts a run
in the ticket's thread when all of these hold: the goal is `ready` and `unattended`, no run
lease is live, no milestone is `blocked`, and at least one is still `pending` or `active`.
Each run is driven exactly like a Discord message from the adopter: the same gate
(identity, tier, channel allowlist, revocations), the same goal admission and lease, the
same approval cards, posted in the thread and waiting 30 minutes. The prompt tells the agent
to take one milestone: mark it active, do it, record what it establishes in the milestone's
note as it goes, mark it done or blocked, hand off.

A run starts from recorded state, not from the thread: the ticket's context pack (plan,
handoff, log) is in the system prompt and only the owner's last few messages are replayed.
It may use `DISCORD_GOAL_UNATTENDED_MAX_ITERATIONS` (40) model turns, against 12 for a chat
message, and when it hits that cap the harness runs a short wrap-up with only
`goal_milestone`, `ticket_handoff` and `ticket_log` offered, so every run ends with the
milestone state and a handoff written. (The first runs on TKT-0017 hit the 12-turn cap
mid-search, wrote nothing, and the next run, replaying the whole thread, answered in one
line; two of those counted as idle and paused the goal.)

It stops on its own when:

- a milestone is `blocked`: the owner is pinged in the thread; runs resume once a later
  turn (usually the owner's reply) un-blocks it;
- every milestone is `done` or `skipped`: unattended mode ends and completion is proposed
  for the owner to review and close;
- `DISCORD_GOAL_UNATTENDED_MAX_IDLE` (2) consecutive runs change no milestone status or
  note and no handoff, or `DISCORD_GOAL_UNATTENDED_MAX_RUNS` (24) runs were started: paused, with a
  note in the thread; `/goal start` resumes with fresh counters;
- `/goal pause` is run, the ticket is closed, or the adopter loses access.

Runs on one ticket are `DISCORD_GOAL_UNATTENDED_GAP_SECONDS` (30) apart; a run that
crashes defers the ticket for an hour.

### Output limits

A model response is capped at `max_tokens` (16k of a 28k context), so one tool call with
a huge input, a graph batch of hundreds of statements for instance, cannot be emitted in
one response. When that happens the SDK keeps the partial message with the tool use
replaced by an error, and the harness tells the model its response was cut off and to
continue in smaller steps (batches of at most 25 statements, or a file loaded in parts).
A leg may recover this way `max_output_truncations` (2) times before it ends as an
error. Raising `max_tokens` cannot help: the context window is the real ceiling.

The inference gateway also bounds one streamed completion in time: an inference token
lives 900 s and the gateway re-authorizes a live stream every 30 s and ends it when the
token expires. At about 40 tokens/s a 16k-token answer after a cold 28k-token prefill
needs most of that; the earlier 300 s window cut such streams mid-body, which reached
the bot as `EventLoopException` ("peer closed connection without sending complete
message body"). The harness recognises a cut stream (an `httpx.RemoteProtocolError`
in the cause chain) and steers the model to smaller steps exactly like an output
truncation, sharing the same allowance; it is not treated as a context overflow, so
nothing is pruned for it. Run 5 of milestone 2 on TKT-0017 lost two five-minute
generations this way before the window was raised.

### Facts and lookups persist across runs

Every run (and every message in a goal ticket's thread) starts with an empty context. Since
2026-10-31 the harness keeps, per ticket, what its runs recorded (`app/goal_facts.py`, a
bot-local SQLite file beside the goal journal): every typed fact with its source's
observation time, own date and freshness window, and every lookup (tool, arguments,
outcome, how often). On the way out of a turn `agent.run` remembers them; on the way in,
`goal_runtime.begin` preloads the newest `goal_facts_preload` facts (400) into the message's
research, labelled by the run that recorded them (`c83b9bae/S3 lobbying_filings(...)`), so the
brief opens with them as premises, the claim check proves from them, and the freshness rules
read their real age. The run prompt adds the lookups already made with their outcomes and the
rule: do not repeat one that answered unless you need rows the brief does not show; an
empty one stays empty. The control plane's receipts and handoff remain the ticket's record;
this is the harness's own research replayed to the harness.

```mermaid
flowchart LR
    R1[run n: tools record facts<br/>ledger lists lookups] -->|agent.run finally| S[(goal-facts.sqlite<br/>per ticket)]
    S -->|goal_runtime.begin: preload| R2[run n+1 research:<br/>facts as premises, their ages]
    S -->|goal_worker: note| P[run n+1 prompt:<br/>lookups already made]
```

### Notes are not facts (TKT-0020 runs 1 to 3, 2026-10-31)

Milestones 1 to 3 were marked done before the fact store existed, so their thousands of
receipts survive only as summaries in their notes. Milestone 4 needed the members behind
those receipts; the model searched the ticket for them (`ticket_recall(query=…)`, 27 times in
run 2 and 6 in run 3, with other words each time, so the identical-call throttle never fired)
and the `no_evidence` rule paused the goal after two runs recorded nothing. In the same runs
every second `goal_milestone` update was refused (422): the bot clipped the note to 500
characters, the store bounded it at 500 bytes, and notes with "…" or "—" fell between. Since
`b508de7`: `ticket_recall` answers three times per unattended run and then says the notes are
summaries and the facts are looked up again with the tool that records them (upstream answers
are cached), the run prompt says the same, `goal_steps.fit_note` sizes a note in UTF-8 bytes
and keeps its `Next:` step whole and last, and the control plane counts characters like every
other field. The lesson for plans: a milestone whose facts predate the store has no facts on
file, and the next run must redo its lookups, not read about them. The resumed run 3 then
recorded 1,832 facts and finished milestones 4 and 5 with 55% of its lookups repeats, and the
repetition rule paused it: since `loop.mg` requires `unchanged_streak` above zero as well,
repetition that still moves a milestone is work, and only repetition that moves nothing stops.

### Reports: staged in the run, released as a bundle (2026-10-31)

TKT-0020's last milestone asked for "a final report with visualizations built in run_python";
the run that marked it done made no `run_python` call and wrote "check passed" in the note. A
human-kind milestone had no evidence requirement, and the bot had no way to release a report
at all: `run_python` posted charts to the channel and that was the end of them. Three things
changed, in `b508de7`'s successor commit:

- **`report_publish(title, body, data_csv="")`** releases a report for the thread's ticket.
  The body is the model's markdown; the charts are whatever `run_python` drew in the same
  message, which the harness stages on the request (`LoopState.staged_files`, twelve at most).
  `app/reports.py` renders them to PDF with fpdf2 and writes
  `/artifacts/reports/<ticket>/<stamp>-<slug>/` holding `report.md`, `report.pdf`, the chart
  PNGs, `data.csv` when given, and `manifest.json` with a sha256 over every file. The PDF goes
  to the owner's DM, a `finding` with the URL and hash goes on the ticket, and nginx serves the
  folder under `https://<DASHBOARD_HOST>/artifacts/reports/…` behind the dashboard gate.
  The bot mounts the `agent-workspace` volume at `/artifacts` for this, in group 1000 so it
  may write there; the volume is otherwise the sandbox's.
- **The gate.** `goal_milestone(status="done")` on a milestone whose description mentions a
  report, visualizations, charts, plots or a PDF is refused while `reports.published(ticket)`
  is empty. The refusal says what to do. A note cannot stand in for the deliverable.
- **Closing through the run.** `ticket_close` inside a goal run no longer closes at once: the
  close changed the goal under the run and the receipt for that call came back 409, which
  halted the run and the model echoed the halt text as its answer, which the operational
  check then withheld. The run records the request (`Run.close_after`); `goal_runtime.end()`
  closes the ticket after the receipts are committed and the lease released.

Why fpdf2: pure Python, no system libraries beyond the DejaVu font the image now carries for
Unicode, and since 2.8.8 a `ResourceAccessPolicy` that is set to `NONE` here, so the renderer
fetches no URL and opens no file on the model's say-so. The body is HTML-escaped before the
markdown pass, so a raw `<img>` or `<script>` the model writes is text. WeasyPrint has the
better CSS but needs Pango and had three fetcher advisories in two years (CVE-2024-28184,
CVE-2025-68616, CVE-2026-55073); the wrong profile for rendering model-authored text. The gate above
is the bot-side half; the store-side half followed the same day:

**The report milestone is an observation criterion.** `goal_planning.criteria` appends, after
the human milestones (so their numbers do not move), an `Observation` criterion for any plan
with a report milestone: provider `harness`, predicate `report_published`, subject the ticket,
arguments `[ticket, "pdf"]`, the sha256 of the report contract, and the store's seven-day age
ceiling. `report_publish` leaves an observation under that contract (`reports.CONTRACT`,
`observe_report`), which `goal_runtime.projections` carries on the call's receipt as evidence;
the control plane validates it against its own allowlist (`goal.rs predicate()`, which now
knows `("harness", "report_published")`) and `candidates()` settles the criterion when every
field matches. The bot mirrors that rule in `goal_planning.settled`, so `/goal status`, the
worker's settled check and the loop's `open_milestones` count treat the criterion as open
until the evidence is on the goal, whatever the human milestone's note says. The predicate is
in the vocabulary as tool-only (`reasoning.TOOL_ONLY`): a sentence cannot claim it, only
the harness records it; `rules.mg` declares it so the engine accepts the fact.

### Runbooks and preferences: two more memory stores (2026-10-31)

Three memories, kept apart on purpose because each is trusted for a different reason:

| Store | Unit | Written by | Read into |
|---|---|---|---|
| `goal_facts` (per ticket) | a typed fact with provenance | tools, through their contracts | the research brief as premises; the checker |
| `runbooks` (across tickets) | a call shape that recorded facts, or a dead end | the harness, mined from the lookups ledger and the facts' source labels | the run prompt as advice, derived by `reasoner/runbooks.mg` |
| `preferences` (per person) | a key from a fixed set with a value of its kind | the person, through `preference_note` confirmed on a card, or `/prefs` | the system prompt as "preferences on file" |

**Runbooks** (`app/runbooks.py`). After every unattended run the ticket's runbook is mined
again: for each tool, the argument names it took (`congress_votes(bill, congress)`, never the
values) with how many facts its calls recorded, and the dead ends (calls that returned
nothing, were refused or throttled, or repeated three times with nothing to show; `ticket_recall`
hunts count, other bookkeeping never does). Each carries the hash of the tool signatures it
was mined under; a renamed argument retires it. A new run recalls runbooks by the question:
the same domain first (`tool_provider.records_for`), then the overlap of content words, never
its own ticket's, never one with fewer than five facts. `runbooks.mg` then derives, over the
recalled steps, this ticket's own ledger and the tools the tier holds, what to `advise` (a step
not made here, not empty here) and what to `avoid` (a dead end), and the prompt lists them with
the ticket each came from, headed "a hypothesis, not evidence". A semantic index over the
questions (Qdrant) is the next step only if a measured run shows the keyed recall falling short.

**Preferences** (`app/preferences.py`). Nine keys with kinds (language, tone, report format,
default FEC cycle, preferred and avoided sources, timezone, currency, units); a value that is
not of its key's kind is refused. The model calls `preference_note` when the person states one
in their own message and the approval card asks the person to confirm it; it works in a DM.
`/prefs show` lists them, `/prefs clear` offers a menu. They render into the system prompt and
nowhere else: not facts, never checked, never restated.

### When the vocabulary changes under stored facts (2026-10-31)

The fact store is schema-free, so a new tool predicate is stored and recalled the moment it
is in the vocabulary. Two things did not follow on their own and now do. Each stored fact
carries `reasoning.stamp(pred)`, a hash of its argument names, their kinds and which may be
absent; at recall a row whose stamp no longer matches, or whose predicate left the
vocabulary, or (rows written before stamps) whose arity changed, is quarantined: not
replayed, counted per predicate in `Recall.quarantined` and logged as `goal_facts
quarantined`. And the next-lookup program's inputs are read from `next.mg`'s own `Decl`s
(`goal_steps.next_declared`) instead of a hand-kept tuple. On deploy the live store held
1,141 facts, all replayed and none quarantined: the changes are preventive.

### Thread memory, search previews and the capability note (2026-10-31)

The agent asked for state across messages, parallel calls, a "did I already do this" check,
better search previews and more structured data, answering from memory with no tool call.
Checked against the code and a week of logs: parallel calls already run (575 concurrent
batches in 97 messages, 2026-10-26..31), dry-run cards and dedicated data tools exist. What it
lacked was knowledge of that, and memory outside goals.

- **Thread memory** (`app/thread_memory.py`). A server thread with no goal keys the fact
  store by `thread:<id>`: each message preloads what earlier messages recorded, as premises,
  and the system prompt lists what they looked up. Recalled for `thread_memory_days` (14);
  DMs are never remembered this way, because the bot's local stores are not in the
  control plane's privacy-erasure inventory.
- **Search previews.** `web_search` shows the provider's relevance score and 1,200 characters
  of each result (was 500). The API key moved from the request body to an `Authorization`
  header. The measure is fetches per search (`scripts/agent-usage.py`); the baseline is 0.6.
- **Capability note** (`tool_provider.capabilities`), generated per tier into the system
  prompt: what serialises a batch (`tools.parallelizable`: a shared browser or sandbox, or the
  metered budget; an approval card does not, though the executor's docstring had said so),
  the domains the tier can load, and the registered sources, and an instruction to check
  rather than describe its own tools from memory.

### Committed next steps, and the lookups the facts call for

Two things steer a run besides the plan, both since 2026-10-31 (`app/goal_steps.py`):

- **A committed step.** `ticket_handoff` takes `next_lookup` and `goal_milestone` takes
  `established`, `gap` and `next`: one tool, one argument, its value, validated against the
  tool's own schema (a tool the bot lacks or an argument the tool lacks is refused with the
  reason) and rendered into the note or handoff as `Next: tool(argument=value)`. The next run's
  prompt parses that back and says to resume with it, or that it is already on file.
- **Rule-derived lookups.** The fifth Mangle program, `reasoner/next.mg`, runs over the
  ticket's recorded facts and the lookups already made (`looked_up(tool, argument, value)` in
  the facts' id forms) and derives `lookup(tool, argument, value)` for each gap the facts expose:
  a campaign committee with no receipts on file, a bill a client lobbied on with no vote on
  file, a voting member or an FEC candidate with no campaign committee on file. A lookup
  already made, whatever it returned, is never derived again. The run prompt lists them with
  the rule that asked for each. Advisory: the harness never makes the call for the model.

**Evidence and repetition stop the loop.** `loop.mg` now also reads `facts_recorded`,
`facts_before`, `lookups` and `repeat_share` (percent of the run's calls that repeated a lookup
already made, earlier in the run or on the ticket before; bookkeeping calls such as
`goal_milestone` and `ticket_handoff` are neither lookups nor repeats, and a call whose
arguments the ledger does not show is never a repeat): two runs in a row that called tools
and recorded no fact stop as `no_evidence` (a note is not evidence); a run of four or more calls
of which half repeated stops as `repetition` (finding work by repetition, not by gap). Both pause
the goal with the rule and its facts, like `no_progress`. The worker logs each run's evidence
line (`unattended evidence ... facts= lookups= repeat_share= called_for=`), which is how runs 11
onward on TKT-0020 are judged.

```mermaid
flowchart LR
    F[(facts + lookups<br/>on the ticket)] --> N{next.mg}
    N -->|lookup rows| P[run prompt:<br/>what the facts call for]
    H[last handoff / note<br/>Next: tool（arg=value）] --> P
    P --> R[run n]
    R --> E[evidence: facts recorded,<br/>calls, repeat share]
    E --> L{loop.mg}
    L -->|no_evidence · repetition| S[pause with the rule]
    L -->|go_on| P
```

### Thinking mode for the planner (measured 2026-10-31)

`goal_plan_thinking` (config.yaml; code default false, on in config.yaml since 2026-11-01, see below) lets the planner's one structured call use
the model's reasoning block; the agent loop never does. Measured on TKT-0020's brief against the
live model with nothing else running: thinking off drafted 6 milestones and 8 questions in
16.5 s; thinking on took 340.7 s (20x) for 7 milestones and 8 questions. The thinking plan was
better grounded (it kept the eight verified entities, named H.R. 3633's two roll calls and the
tools by name, and its questions were about the actual work rather than the deliverable
format); the fast plan still cited OpenSecrets. Left off by default: five and a half minutes
holds the single inference slot and the owner's interaction, and the grounding came from the
ticket's handoff, which the fact store now supplies to runs directly. Turn it on for a goal
whose plan matters more than the wait.

### Drafting in short calls, thinking on (2026-11-01)

TKT-0021's draft, one call, ran 16,384 tokens for seven minutes and produced nothing. A
draft is now several short calls (`goal_planning.draft`): a brief over 1,500 characters is
summarised (not cut); an outline call names the milestones in a few words and writes the
questions; then each milestone is written by its own call that sees only the ticket, the
outline and its own title, and that call's context is dropped. A milestone whose call runs
out of tokens or does not parse keeps its title; an outage or refused credential fails the
whole draft, so a plan of bare titles is never recorded. On a revision the outline marks a
kept milestone `=N`, which copies the current milestone word for word with its status and
note; the owner's change request goes to the outline only (it names milestones by numbers the
writers never see).

Thinking is on for planning (`goal_plan_thinking: true`) since 2026-11-01, on every call of a
draft. The planner has no tools: thinking is private reasoning, and research happens only in
the adopted plan's runs. Reasoning counts against `max_tokens`, so the budgets come from
measured drafts through the bot's own structured-output path (two Guatemala trips):

| Call | Tokens | Time | Cap |
|---|---|---|---|
| Outline | 8,233 to 14,160 | 202 to 352 s | `goal_plan_outline_max_tokens` 16,000 (the gateway refuses a request above `LINK_INFERENCE_MAX_TOKENS`, 16,384) |
| Milestone, brief summary | 321 to 2,275 | 8 to 55 s | `goal_plan_max_tokens` 3,000 |
| Whole draft | | 349 to 454 s | `goal_plan_timeout` 780 s |

The outline cap stays under the gateway's 900 s stream window (about 513 s at 39 tokens/s).
The whole-draft budget stays under Discord's 15-minute interaction window. The command's reply
says at once that a draft is under way, and a draft that fails or runs out of time is reported
in the owner's DM as well, so it never fails silently after the interaction has expired.

### Slash commands in DMs

`/help`, `/account`, `/ticket`, `/goal` and `/approvals` are registered globally with the DM
context (`command_policy.DM_COMMANDS`), so a server member can use them in a DM with the bot;
every other command is guild-scoped. A global command takes up to an hour to appear after a
deploy; guild commands appear at once. In a DM there is no Discord role layer: the command
tree admits the interaction only when the user is a member of the configured server and
their linked identity's tier allows the command, the same tier table the server uses. The
owner's role overrides are written for the global commands too (`app/command_permissions.py`
reads the guild and the global inventories). What the DM versions do differently:

- `/goal status` and `/ticket show` run past one message when the plan does: the reply is the
  first page and the rest follow as private messages, split between lines so a milestone and
  its note stay together (`goal_planning.pages`); nothing is cut mid-word any more. A plan
  posted in a thread paginates the same way, with the buttons under the last page.
- `/goal status` reposts a proposed plan's buttons when you can view the ticket's thread; the
  plan's home stays that thread, so approval registers the thread, never the DM.
- The model cannot open a ticket or start a run from a DM either: the ticket and goal tools
  refuse there, the system prompt says so, and a draft that writes a run status line itself
  ("▶️ Unattended run 1 on `TKT-0021` starting…", 2026-10-31, no such ticket) or says it
  created a ticket, goal or run while no ticket tool succeeded is withheld whole
  (`operational.impersonation`, before any other check, for every answer, not only goal runs).
- `/goal plan`, `/goal start` and `/ticket attach` refuse in a DM: a goal's runs are admitted
  in its server thread, and a DM is nobody's thread to attach.
- `/account login` runs the link ceremony from a DM, as the Finish setup button does.

### Revising an adopted plan

Changing the milestones of a plan the owner already approved, whether by `/goal plan` or by
the agent's `goal_plan` tool, returns the goal to `planning` with unattended runs off. The
owner approves the new plan with the buttons before anything runs again. The control plane
enforces this in the replan command itself, so no caller can change an approved plan in place.

### Graph loads

The data a milestone produces never goes through the model's output into the graph.
`graph_write` takes `rows_from`, a CSV, JSON or JSONL file in the session sandbox (what
run_python and source_fetch write), and the precheck reads it with fixed worker code,
attaches the records as the Cypher parameter `$rows`, and the statement is written as
`UNWIND $rows AS row MERGE ...`: one approval, one transaction, and the approval record
pins exactly the parameters the write sends. The card shows the statement, the file,
the row count and a two-row sample. Files are bounded (2,000 rows, 150k characters as
JSON). An inline statement with more than 25 MERGE/CREATE clauses is refused before any
card, with the file route as the hint. Before this, milestone 2 of TKT-0017 spent runs
emitting 11k-token MERGE batches that hit the output limit or the stream window.

### Context window

The prompt the model sees is the system prompt, the tool specs currently offered (a
loaded domain adds thousands of tokens) and the turn's history. Before every model call
the harness estimates that total against `context_tokens` minus `output_reserve_tokens`
(28k minus 4k): older tool results are compacted to key lines first, and when that is
not enough whole older steps are dropped, with a note telling the model that the
ticket's recorded state is the record. If the backend still refuses a request while
the estimate is near the window (the proxy reports it as a 502), the harness drops
older steps once more and retries once. Before this, a 23-turn unattended run on
TKT-0017 grew to 29k tokens and ended as "model backend unavailable".

### Approvals during a run

A gated tool in a run posts a card in the thread (30 minutes for a goal run) and, for the
server-gated tools (`graph_write`, ingests, `ticket_close`), also opens a discord-link
approval record (`APR-…`, listed by `/approvals`). The two are one decision: a click on
the card decides the record, and a decision on the record (`/approvals`) settles the
card within a few seconds. If nobody answers in time, the card says so and the record
stays **pending** rather than declined: decide it with `/approvals` whenever you are
back, and the next run makes the same call and spends the approval. A run that stalls
this way counts as idle; the pause message lists the pending approval ids.

To see where a goal stands: `/goal status` (plan, milestone marks, lease); given no `item:`,
it, `/goal start` and `/goal pause` show a menu of the open tickets you opened (an admin sees
every open ticket, 25 at most, newest first) and run for the one you click, with the same
identity check a typed id gets. `done_when` still needs the ticket named. Also:
`/approvals` (what is waiting on you), and the thread's last ▶️/⏸️/🏁 line. `/goal start`
resumes a paused goal; a blocked milestone resumes by itself once your reply unblocks it.

### Receipts and recovery

Every tool call in a run is written ahead on the control plane (`prepare_call`) and
acknowledged after (`record_receipt`), each with the goal's current revision. Bookkeeping
tools that change the goal themselves (`goal_milestone`) send their command through the run
so the revision stays in step; the first unattended run on TKT-0017 wedged because the
milestone command advanced the revision and the receipt that followed was refused (409),
which halted the run and left a `pending` receipt plus a day-long lease that the control
plane refuses to run past. The bot now settles its own leftovers without replaying anything:
a halted run commits its journaled receipt with the current revision and releases its lease
at the end of the turn, and both `begin()` and the goal worker do the same for a lease or
pending receipt that this bot's journal (`goal-receipts.sqlite`) proves is its own. A lease
of a turn still live in the process, or one the journal does not know, is left alone and
the run refuses as before. A receipt whose tool body raised is recorded `unknown` and still
needs a human; there is no command for that yet. A message from you in the thread is still an
ordinary turn and takes priority: the worker sees its lease and waits.

A receipt reports how many observations the call recorded, and the control plane refuses a
count above 128 (`invalid call receipt`, 422). On 2026-10-29 one `quiver_data` page recorded
400 observations on TKT-0020: the receipt was refused, the run halted, and the journaled
receipt could never be replayed, so every recovery failed the same way and the goal sat
leased. The bot now reports at most 128 (`goal_runtime.RECEIPT_OBSERVATIONS_CAP`) when it
records and when it replays an older journal; the observations themselves are untouched, the
count is an audit summary. The 128 cap is the control plane's, not the bot's.

## What changed after TKT-0017

TKT-0017 (beef supply chains, 2026-10-17) was the first attempt and stalled for reasons
that were all in the harness, not the research:

- A `ticket_log` blocker set the ticket to `blocked`, and the control plane then refused
  goal bookkeeping on a blocked ticket with 409. The run halted, every later tool call was
  refused, and later messages in the thread died at admission. Goal commands now run on
  open **and** blocked tickets; only a closed ticket refuses them. The agent is also told to
  prefer `goal_milestone(blocked)` over a ticket blocker while a plan is adopted.
- Each run reserved 16 calls (the first ones 300 s). Three-call batches spent that in about
  a minute, bookkeeping tools included. A run now reserves all remaining calls unless capped.
- Approval cards expired after 5 minutes and counted as declines, which is how the PDF
  ingest was lost at 02:45. Goal runs wait 30 minutes by default.
- The harness's own refusal lines were replayed as assistant turns, the model repeated
  them, and the admission-claim check then withheld real answers. Those lines now carry the
  scaffold prefix that replay drops.

Plans created by `/goal plan` are unmetered. `/goal start` does not adopt plans; it resumes
a paused one, and its budgeted path (`done_when:`) still exists for a goal without a plan.

## Sources before searches

A plan's sourcing milestone should name a registered source (see docs/data-sources.md):
the agent is told to query `source_describe` / `source_fetch` for numbers before any paid
web search, and a fetched series lands as a receipted asset the claim checker can read.

## Limits still in force

- Paid web search: `DISCORD_METERED_CALLS_PER_RUN` (default 8) per message, then an
  approval card.
- Graph creation needs an approval and counts against `INGEST_GRAPH_OWNER_LIMIT`.
- A plan has 1 to 16 milestones and at most 8 open questions; a milestone note is 500
  characters.
- Revising the plan is refused while a run is in progress; changing the ticket's done-when
  or constraints still requires cancelling the goal and planning again.
