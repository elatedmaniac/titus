# Driving the agent over HTTP

The bot's bridge has two routes behind one gate, both on port 8111 behind the verified
Nginx/Cloudflare Access proxy, for invited people: anyone on the roster at `reader` or
above whose Access email is linked to a live Discord member with the required role (the
invite model in [settings-spa-plan.md](settings-spa-plan.md)). Logs, traces and rules stay
owner-only.

- `/mcp`: the MCP tool `ask_discord_agent(prompt, session)`, one call per turn, which
  cannot answer an approval (an action that needs one fails with a pointer to Discord).
- `/api`: plain HTTP. A prompt starts a turn in the background; the client polls the
  session, or long-polls its events, and **answers approvals itself**. The contract is
  `GET /api/openapi.json` (OpenAPI 3.1, from `discord-bot/app/session_api.py`).

Both share session names: `session` over MCP and `{name}` here hash to the same thread,
so the same ticket. Start a piece of work over one and continue it over the other.

## The flow

```mermaid
sequenceDiagram
  participant C as Client
  participant A as /api (discord-bot)
  participant G as Agent
  participant I as identity service
  C->>A: POST /api/sessions/s1/prompts {prompt}
  A-->>C: 202 {request_id}
  A->>G: run (background)
  loop poll
    C->>A: GET /api/sessions/s1/events?after=N&wait=25
    A-->>C: {events: [tool.done …]}
  end
  G-->>A: suspended: approval int-1 (APR-… record)
  A-->>C: event approval.asked {id, title, detail, record}
  C->>A: POST /api/sessions/s1/approvals/int-1 {approve: true}
  A->>I: re-prove the owner
  A->>G: resume with every answer
  G->>I: decide + consume the record, run the call
  G-->>A: finished
  A-->>C: event turn.finished; GET /api/sessions/s1 → {state: done, text}
```

There is no server push. A poll on `events` blocks at most 25 s (`wait`), under the
proxy's 100 s idle cut, and returns as soon as something new exists. `after` is the last
`seq` the client saw.

## Routes

| Method | Path | What |
|---|---|---|
| GET | `/api/identity` | The verified email and whether execution is enabled |
| GET | `/api/openapi.json` | The contract |
| GET | `/api/sessions` | The caller's sessions |
| GET | `/api/sessions/{name}` | State, pending approvals, the answer once done |
| POST | `/api/sessions/{name}/prompts` | Start a turn: `{"prompt": "…"}` → 202 |
| GET | `/api/sessions/{name}/events?after=&wait=` | Events after a sequence number |
| POST | `/api/sessions/{name}/approvals/{id}` | `{"approve": true\|false}` |
| DELETE | `/api/sessions/{name}` | Cancel the running or waiting turn |

Session states: `idle`, `running`, `awaiting_approval`, `done`, `error`, `cancelled`.
Event kinds: `prompt.accepted`, `tool.done` (tool, shown args, outcome: from the harness's
ledger, never the model's account), `approval.asked`, `approval.answered`,
`approval.expired`, `turn.resumed`, `turn.finished`.

Status codes worth handling: 409 (the session is already running or waiting; or nothing
is pending), 429 (another turn is running: the bridge serves one model turn at a time,
shared with `/mcp`; retry after 5 s), 503 (execution disabled or credentials unavailable).

## Approvals here

An approval answered here is the same decision a Discord click makes:

- The person is **re-proven at the moment of consent** (`local_api._identity`: current
  owner, linked, with the roles, not revoked). A stale identity leaves the approval
  pending and returns the error.
- A **server-gated tool** (`docs/tool-catalog.md`) still opens its record in the identity
  service; the record id is in the approval's `record` field, and the resumed call
  decides and consumes it. `/approvals` in Discord sees the same record.
- The turn resumes only when **every** pending approval has an answer, all at once, as a
  Discord turn does. An approval nobody answers within `approval_timeout_seconds` (300)
  is declined; its server record stays pending for a later `/approvals` decision, and
  the next call spends it.
- The approval-round cap per turn is `max_approvals_per_message` (6), as in Discord.
- Standing bypasses do not apply (`is_admin=False`): `run_python` always asks.
- `ticket_close` asks here rather than recording a proposal, because someone can answer.

## Limits

- The owner only, as `/mcp`: `agent_api_enabled`, `agent_execution_enabled` and the
  identity checks in `local_api` apply unchanged.
- One model turn at a time across both routes. A resume waits up to 60 s for a running
  turn to end, then fails the session with `Agent bridge busy`.
- A prompt is admitted only while its Access session is current (`X-Access-Expires`), but
  a running turn is not cut when that session expires: revocation ends it.
  `active_sessions` keeps the list of running turns, re-checks each one's admission
  against the revocation projection every half second, and on revocation drops the turn
  from the list, clears its downstream tokens (each is also refused on use) and cancels
  it. `agent_api_timeout_seconds`, when set, is the only time limit.

  > **Superseded (2026-11-14):** a turn used to be bounded by the admitting Access
  > session's expiry. A turn admitted late in a token's life then died mid-answer with
  > nothing returned (JPMorgan Chase and Lockheed Martin runs, about 300 s in).
- Sessions live in memory: a restart forgets them, and a suspended turn with it. The
  ticket is the durable memory, as over MCP. At most 16 sessions are kept; finished ones
  are forgotten oldest first.
- Files the agent would deliver are refused, as over MCP.

## Hooks around a tool call

What runs before and after a tool call is one registry, `discord-bot/app/tool_hooks.py`,
rather than membership checks scattered through the harness:

- **before** (`tool_hooks.registered("before", name)`): `_access` for every tool first
  (revocation, role, deployment, corpus scope, tier through Cedar), then the paid-call
  budget for metered tools, then the tool's own precheck (`graph_write` attaches a
  file's rows and refuses oversized statements, `dataset_fetch` sizes the download,
  `browser_navigate` checks the URL, `source_fetch` honours a spec's `approval: always`).
  The first hook that returns a `Failure` answers the call; an `Approval` one returns is
  the card the person sees, whether or not the tool asks for one of its own.
- **after** (`tool_hooks.registered("after", name)`): the operation watch for tools that
  return receipts (it may append a note to the result), the investigation scratchpad
  line, checkpoint bookkeeping, and the fetched-URL record. The ledger, observations and
  facts are the harness's own and are not hooks.

A new check registers with `@tool_hooks.before("tool", order=…)` next to the tool; the
boot test `tool_hooks_test.py` pins what the harness registers.

## Debugging: logs and traces (2026-11-02)

Three read routes, behind the same gate as the rest, for a debugger such as the VS Code
extension (`vscode-extension/`). Nothing here reaches the agent or a verdict.

| Route | What it returns |
|---|---|
| `GET /api/logs?since=15m&until=&rid=&logger=&level=&text=&limit=200&direction=backward` | The bot's own log lines, read back from the log store: `{query, lines:[{ts, at, level, logger, kind, message, rid, fields}], truncated}`. `kind` is the words before the first `key=value`; `fields` the pairs. |
| `GET /api/traces?limit=50` | Recent turns, newest first, without their lists (`tool_count`, `approval_count`). |
| `GET /api/traces/{rid}?brief=0|1&source=auto|memory|logs` | One turn: `{rid, origin, session, email, thread, started, finished, state, stop_reason, tools:[{seq,name,args,outcome,ms}], approvals:[…], review, verdicts:[{claim,predicate,verdict,rule,sources,…}], facts_count, brief?, source}`. |
| `GET /api/sessions/{name}/trace` | The session's current turn as a trace, plus `history`: its recent request ids. 409 before any prompt. |

How it is bounded. The bot queries Loki itself (`loki_url`, only reachable on the compose
network) with a **fixed selector** on its own container; every parameter is allow-listed,
validated and escaped in `app/logs_api.py` — no LogQL from a client reaches the store. The
window is at most `logs_window_max_hours` (the store's retention), the count at most
`logs_limit_max`, two queries in flight, `loki_timeout_seconds` each; a store that is down is
a `503 {"error": "Log store unavailable"}`, never a failed turn. Lines carry what the logs
already carry (emails, request ids, tool arguments as the ledger shows them); keys are
redacted before they reach stdout (`tools._RedactKeys`).

Traces come from the harness's own hooks (`app/traces.py`: the ledger with each call's
latency, the approvals asked and answered, the claim check's review and per-claim verdicts,
the facts count and, once per turn, the research brief), kept for the last `trace_history`
turns in memory. A turn the index no longer holds is rebuilt from its log lines by `rid`
(`source: "logs"`): tool arguments are not logged, so `args` is empty there. The verdict
lines carry `rid=` since this change; a turn before it rebuilds without verdicts.

nginx now routes `/api/` to the bot as it routes `/mcp` (same `auth_request`, same header
allow-list, 32 k body, 60 s read timeout for the 25 s event long-poll).

`GET /api/traces/{rid}?facts=1` also returns the turn's facts (`facts: [[pred, [args], src]]`,
at most `trace_facts_max`, default 400; 0 keeps none) for the rules workbench's replay. A
trace rebuilt from the log lines has none.

## The rules workbench: `/api/rules/*` (2026-11-03)

Owner only (the debugger's gate, 403 `{"error":"Owner only"}`), for the VS Code Rules panel.
The exact shapes are in `vscode-extension/docs/rules-api.md`; `app/rules_api.py` implements
them and `GET /api/openapi.json` lists them.

| Route | What it does |
|---|---|
| `GET /api/rules/programs` | The six programs (`research`, `operational`, `verdicts`, `loop`, `next`, `runbooks`): embedded text, declarations, rules with line and origin; the vocabulary, `arg_kind`, the approved rules' text. |
| `POST /api/rules/check` | Lint (`rulelint.project_lint`) and load (`mangle.check`, with a `program_text` override) without evaluating; diagnostics by line of the target text. |
| `GET /api/rules/facts` | Facts by one of `ticket=`, `thread=` (the owner's own thread memory), `rid=` (a trace's facts; 404 when not kept), `corpus=claims\|research-graph\|joern\|congress` with `subject=` or `sample=`; `limit` ≤ 400. |
| `POST /api/rules/eval` | Run a program (override, extra rules, request `decls`) over inline facts (≤ 200) or a `source` selector; derived facts with their rule, origin and direct premises, and a diff against the embedded program plus approved rules. |
| `POST /api/rules/score` | A candidate against the embedded program through `reasoning.check` on the claims eval's **dev** split (test is sealed: 400), ≤ 60 subjects; confusion by truth and verdict, and the sentences whose verdict changed. |
| `POST /api/rules/propose` | `hypotheses.propose` (its checks), proposer = the owner; approval stays in `/rules`. |
| `POST /api/rules/source/check` | Validate a draft `sources/*.yaml` (pydantic errors by field path and line; fact problems as warnings); never registered. |
| `POST /api/rules/source/send` | One operation of a draft spec through `data_sources.response` (https, listed hosts, pinned, its hosts under `workbench:<sha16>` for the one request), egress-watched; raw body ≤ 2 MB, rows ≤ 200, the facts its `facts:` block makes (dry: nothing recorded) and every dropped row with why. A draft's `auth.secret` must be a `SOURCE_*` variable or a shipped source's own secret bound to that source's hosts (`rules_api._secret_binding_problem`): the bot never forwards any other credential to a host a draft names. |
| `POST /api/rules/source/project` | The same projection over pasted JSON/CSV, no network. |
| `POST /api/rules/source/register`, `DELETE …/register/{id}` | Serve a spec now (`source_specs.register`: hosts, provider, vocabulary, `source_fetch` domain) until restart; a baked id with other content is 409. Registration is not approval: `data_catalog.policy` and the spec's `approval:` still apply. |
| `GET /api/keys` | Your own third-party API keys, names and verification state only, plus the providers that take one ([byok.md](byok.md)). Any admitted person, for themselves. |
| `POST /api/keys` | `{name, value}`: shape-checked, probed once against the provider (422 when refused), sealed per principal in the control plane; `{name, verified}`. |
| `DELETE /api/keys/{name}` | Remove one key, or every key with `*`; `{removed}`. |
| `GET /api/account` | The signed-in person: email, tier, owner flag, Access seconds left, Discord link state ([settings-spa-plan.md](settings-spa-plan.md)). |
| `GET /api/prefs`, `POST /api/prefs`, `DELETE /api/prefs/{key}` | Stated preferences (`app/preferences`): `{key, value}` is validated against the key's kind, hidden characters screened, never free text; responses carry the rendered line. `*` clears all. |
| `GET /api/approvals` | Approvals waiting on this person across their API sessions; decide through the session route. |

**Browser callers.** A request that carries `Origin` or `Sec-Fetch-Site` is a browser's,
authenticated by the Access cookie alone. For `POST` and `DELETE` it must then carry
`Origin: https://<AGENT_HOST>`, `Sec-Fetch-Site: same-origin` (when the browser sends
it), `X-Requested-With: titus-settings` and a JSON content type, or the admission layer answers
403 (`mcp_api._csrf_problem`). A client that sends neither header (the extension, the Claude
Code bridge) is unaffected.

Bounds: one engine job at a time (429 `{"error":"busy","retry_after":2}`), 45 s per request
(504), `program_text` ≤ 24 000 characters, `rules` ≤ 8 000, `spec_yaml` ≤ 64 000 (413). An
override, extra rules or a draft spec exist only inside the request; the bot writes no files.
The graph corpora are read-only bind mounts under `rule_corpora_root` (`/corpora`); unmounted
is 503 `corpus not mounted`. Note nginx's 32 k `/api/` body cap is below the 2 MB paste
limit `source/project` accepts.

## Tickets and the inbox: `/api/tickets`, `/api/inbox` (2026-11-11)

Read-only views of the ticket store for the signed-in person (`app/tickets_api.py`, step 2 of
`docs/ticket-workspace.md`). The bot mints a `ticket.read` grant in the caller's name and
calls the control plane, so the control plane's own rules decide what is visible.

**Goal status.** A ticket with a goal carries `goal_status`, one word for a list or a badge:
`draft` (the plan waits for approval), `working`, `stuck` (a milestone or the ticket is
blocked), `stopped`, `review` (proposed as complete), `done` (the ticket is closed) or
`cancelled`. Two places decide it. The control plane derives it from the goal
(`Goal::status` in `control-plane/src/ticket/goal.rs`), where `working` between runs means
only that the owner allowed unattended runs. The bot then checks its own run schedule
(`_goal_status` in `discord-bot/app/tickets_api.py`): a goal it has no run scheduled for, or
one at its run cap, is reported as `stopped`, with the reason in `goal_note`.

| route | returns |
|---|---|
| `GET /api/tickets?status=open\|proposed\|all&q=&limit=&offset=` | `{tickets, total}`: one row per ticket with its header and counts of open questions, unread feedback, files and turns. With `q` it is a full-text search and each row carries the matching `snippet` |
| `GET /api/tickets/{ref}` | `{ticket, goal, activity}`: the ticket with its `record`; `goal` holds the milestones for the goal's owner and admins, and is null for everyone else; `activity` is `{running, since, reading}`: whether a turn is running in one of the ticket's threads right now, when it began, and the answer and feedback ids its prompt showed the model |
| `GET /api/tickets/{ref}/events?after=&before=&limit=` | `{ticket, events, next}`: `after` pages forward oldest first, `before` pages back newest first |
| `GET /api/tickets/{ref}/turns` | `{ticket, turns}`: stored turns without bodies |
| `GET /api/tickets/{ref}/turns/{rid}` | One stored turn. 403 unless the caller asked it, owns the ticket or is an admin |
| `GET /api/inbox` | `{email, questions, approvals, goals, proposals, blocked}`: questions addressed to the caller (or naming nobody, on a ticket the caller owns), the caller's pending approval records, and on the caller's open tickets: every goal with its status (`goals`: `{id, summary, goal_state, goal_status, goal_note, waiting}`; `waiting` marks a plan to approve or a goal proposed as complete, listed first), close proposals and blockers |

**Markdown.** Every route above answers `text/markdown` when the request says
`Accept: text/markdown` (without `application/json`) or `?format=md`. The markdown is rendered
from the same body as the JSON (`app/ticket_views.py`), so the two cannot disagree. It is the
form for a reader that acts on text: the agent, a terminal. The stored turn's markdown shows
the question, tool calls, checked claims and answer; the system prompt and raw messages are
in the JSON only.

**Refusals.** The control plane's 404 and 403 reach the caller as 404 and 403 with its
reason; an invalid query is 400; an unreachable store is 503. Errors are `{"error": ...}`.

**Cost of a poll.** Admission runs on every request, as for all of `/api`. The link lookup
and the grant are reused for 120 seconds per person, and dropped at once on a revocation.

**The page.** `/tickets/` (source `settings-ui/src/tickets.ts`, built into `nginx/tickets/`)
shows these routes as an inbox, a searchable list and a ticket page with milestones, open
questions, files and a timeline. A `turn` event opens to show what the agent was asked and
answered. It is read-only: answering and feedback arrive in step 3. To run it locally on
sample tickets, see `settings-ui/dev/serve.py`.

### Writes from the ticket page (2026-11-11)

| route | body | does |
|---|---|---|
| `POST /api/tickets/{ref}/answers` | `{question, value \| other, note?}` | Answers an open question. Replies `{answer, record, resumed}` |
| `POST /api/tickets/{ref}/feedback` | `{target, category, text?}` | Records feedback on a turn (`rid`), a claim (`rid` and `claim`), a milestone or an event (`seq`). The agent reads it at the start of its next turn on the ticket. Replies `{feedback, record, resumed}`; `resumed` is true when its author owns an unattended goal on the ticket that can run, and the next run was started to read it (2026-11-18) |
| `POST /api/tickets/{ref}/comments` | `{target?, text}` | A comment on the ticket (no target) or one part of it (targets as for feedback). The agent reads it at the start of its next turn, after answers and feedback (`record.unread_comments` until then). Replies `{comment, record, resumed}`, `resumed` as for feedback (2026-11-14; read by the agent since 2026-11-18) |
| `POST /api/tickets/{ref}/goal/approve` | `{}` | The ticket's owner approves its drafted goal plan, as the Approve button in Discord does. When the ticket was opened in a Discord thread the bot runs the milestones unattended, admitted in that thread; otherwise the plan is approved without unattended runs. A thread attached later is never used, because anyone can attach one. Replies `{goal, unattended, thread}`; 409 when no plan is waiting (2026-11-18) |
| `POST /api/tickets/{ref}/close` | `{reason?}` | Closes the ticket, as `/ticket close` does; accepts a close proposal. Replies `{ticket}` (2026-11-14) |
| `POST /api/tickets/{ref}/reopen` | `{reason}` | Reopens a closed or blocked ticket; the reason is 3-500 characters. Replies `{ticket}` (2026-11-14) |

All are checked by the control plane: operators and admins write (closing and reopening need
the `ticket.close` grant, which they hold); an answer comes from someone the question names,
the ticket's owner or an admin; only the ticket's owner or an admin closes or reopens it. Its refusals arrive as 403, 409
(the question is no longer open) or 400 with its reason. Browser writes carry the same
`X-Requested-With` header as the settings page.

**Resuming a goal.** When the answered question names a milestone (`m3`) that is the goal's
blocked milestone and the caller owns the goal, the answer is recorded as the owner's
decision, the milestone reopens and the next run starts, exactly as the Answer button in
Discord does; `resumed` is true. For anyone else the answer stands and `resumed` is false.

**What the agent does with them** (`app/turn_record.py`). The next turn on the ticket gets
one block listing the answers and feedback no turn has read: answers first, each restating
what was asked, then feedback grouped by milestone. It is wrapped as untrusted content. A
turn that reaches an answer marks them read with one `feedback_consumed` event; a turn that
crashes or is cut off leaves them for the next one. At most 12 items are shown per turn.

**`ticket_ask`** (operator tier, always loaded). The agent asks a typed question (text,
choice, yes_no, number), optionally naming people and the milestone it blocks, at most three
per message. `app/ticket_notify.py` pings the named people, or the ticket's owner, in the
ticket's Discord thread with a link to the ticket page; with no thread it sends a DM. Only
rostered people with a linked Discord account are pinged, and the message can mention only
them. The blocked-milestone prompt in Discord now carries the same link.

### Files on a ticket (2026-11-11)

| route | does |
|---|---|
| `POST /api/tickets/{ref}/uploads` `{name, size, declared?}` | Opens a resumable upload of up to 15 GB. Replies `{upload, url, chunk, size, name}`; the file then goes to `url` in chunks (`docs/file-vault.md`) |
| `POST /api/tickets/{ref}/files` `{upload}` | Puts the finished upload on the ticket as a `file` event and starts triage. Replies `{file, record, triage}` |
| `GET /api/tickets/{ref}/files/{sha256}` | `{file, triage: {state, result?}}` for a file on this ticket. Markdown is available |
| `GET /api/uploads/usage` | The caller's stored bytes against the limits |

Opening and registering need operator or admin tier. The vault's refusals arrive with its
status and reason: 413 (too large or over quota), 429 (too many uploads in progress), 507
(the store or the disk is full). The bot follows a started triage and records `triaged` or
`failed` on the ticket; if the bot restarts meanwhile, the next read of the file records it.

### Extraction and code analysis of ticket files (2026-11-11)

| route | does |
|---|---|
| `POST /api/tickets/{ref}/files/{sha256}/members` `{member}` | Takes one member out of a container on the ticket. It becomes a file on the ticket with `parent` set, and is triaged. Replies `{file, record, triage}` |
| `POST /api/tickets/{ref}/files/{sha256}/analysis` | Starts code analysis of a file on the ticket as a background job. Replies `{analysis: {state}}` |

`GET /api/tickets/{ref}/files/{sha256}` now also returns `analysis: {state, error?}`. Both
writes need operator or admin tier and a file that is on the ticket. The sandbox's refusals
arrive with its status and reason: 404 (no such member, or the bytes are gone), 413 (over
the 2 GiB member or 1 GiB analysis limit), 429 (another file is being analysed).

The agent's tools are `binary_extract(sha256, member)` and the existing `binary_inspect`,
whose code views now read ticket files (`docs/file-vault.md`).
