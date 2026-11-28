# Datastore tool catalog and approvals

The control plane's identity service (port 8110, formerly discord-link) owns two things for the
agent's datastore tools, the 19 RAG, graph and ticket tools:

1. **The catalog.** It decides which of those tools a person is offered.
2. **Approvals.** It keeps the records for the gated ones and refuses to mint their
   grants without one.

Web, browser, sandbox and resource-catalog tools still use the bot's own tables.

## Who decides what

| Decision | Owner |
| --- | --- |
| Which datastore tools a person sees (live tier, private research, curator scope) | the identity service: `tools/datastore.json` + `policies/tools.cedar` |
| Which tools this deployment can reach (a graph URL is configured, …) | the bot (`tools.tool_enabled`); the offered list is the intersection |
| Which task operations a catalog tool's bundle may hold | the identity service, from the manifest's `ops` |
| Whether a gated call may run | a person, recorded by the identity service, consumed when the grant is minted |
| Whether a request matches what was approved | the service that performs it |

## Catalog

`POST /tools/catalog {discord_id, workspace?, role?, categories?}` uses the same trust model
as `/task-bundles`. The bot authenticates with its workload token and names the Discord account.
Tier, curator and revocation come from the live tables, never from the request.

- **Response:** `{revision, tools: [{name, category, approval, annotations, spec}]}`.
- **Curator rule:** for curated corpus tools, a non-curator's `scope` enum has `shared` removed.
- **Bot switch:** `DISCORD_TOOL_CATALOG` controls how the bot uses the catalog.
  - `off`: the bot's own tables decide.
  - `shadow`: the bot's tables still decide, but every mismatch in names or schema
    (`drift=`) is logged and counted in `discord_bot_tool_catalog_mismatch_total`.
  - `on`: the catalog decides who sees which tools, and an unreachable catalog offers no
    datastore tools.
- **Regenerating the manifest:** do this when a tool spec changes in `discord-bot/app/tools.py`,
  after building the bot image and before deploying it:

  ```sh
  direnv exec . python3 scripts/tool-catalog-manifest.py > control-plane/tools/datastore.json
  ```

  The script renders the service's environment with `docker compose config` (rollout gates
  change `required`), runs itself inside a throwaway `--network none` container of the freshly
  built image, and prints the manifest only when it parses. Nothing runs inside the live
  container.
- **Schema bounds:** every integer argument declares `minimum`/`maximum` and every `*_id`
  string a `pattern` (selfcheck `_tool_schemas_are_bounded`; `_SCHEMA_DEBT` is empty since
  2026-11-04). The bound matches the handler's clamp (`bounded_int`) or refusal, so the
  schema and the handler agree; UUID ids use the canonical hyphenated form.

## Approvals

```mermaid
sequenceDiagram
  participant M as Model
  participant B as discord-bot
  participant I as identity service :8110
  participant S as Service (docling / tickets / catalog)
  participant U as Person
  M->>B: rag_delete(doc_id=d-91)
  B->>I: POST /approvals {tool, args, bind:{doc_id:d-91}}
  I-->>B: APR-… pending (or the same record again)
  B->>U: card (in-turn), or "/approvals approve APR-…" (bridge)
  U->>B: Approve
  B->>I: POST /approvals/APR-…/decision {approve:true}
  B->>I: POST /task-bundles {tool, approval_id, operations:[delete]}
  I->>I: approved, unexpired, unconsumed, same person and tool → consume
  I-->>B: grant with approval {id, tool, bind}
  B->>S: DELETE /documents/d-91 + grant
  S->>S: path doc_id == bind.doc_id
```

**Records** live in the identity database table `tool_approval`.
- A pending record expires after 15 minutes. An approved record must be used within 10 minutes.
- The requester or a live admin decides each record, once.
- The same call asked again reuses its record, which is how the Claude Code bridge works: it
  asks, the person approves with `/approvals approve`, and the bridge asks again.
- Every transition is written to the audit log and counted in
  `control_plane_tool_approvals_total{event}`.

**What each gated tool pins**, and who checks it:

| Tool | Gated operation | Pinned | Checked by |
| --- | --- | --- | --- |
| rag_delete | `delete` | doc_id | docling (path) |
| rag_ingest_url / rag_ingest_arxiv | `ingest` | url (as sent, before normalization) | docling (body) |
| ticket_close | `ticket.close` | ticket | control plane (path, WI-/TKT- agnostic) |
| graph_write | `graph.mutate` | resource_id, cypher, parameters | catalog (command) |
| graph_create | `resources.create` | name | catalog (kind = graph, name) |
| graph_recover | `resources.recover` | resource_id | catalog |

**Minting** (`CONTROL_APPROVALS`). Bundles minted while a catalog tool runs carry `tool`, which
the dispatch code sets, never the model.
- `off`: the tool name is recorded but nothing is checked.
- `monitor`: operations outside the tool's `ops`, and gated operations without an approval, are
  logged and counted as `violation`, but the bundle is still minted.
- `enforce`: the same cases are refused.
- An `approval_id` that is presented is always checked in full.
- Bundles that name no tool (slash commands, the feed poller, bot-local tools) are unchanged.

**Bot switch:** `DISCORD_SERVER_APPROVALS=true` makes the seven gated tools ask through records.
The card in the turn is the bot's own, with the record id in its title.

## The trust limit

The bot is both the place where people click and the process that hosts the agent, and
Discord clicks can't be verified independently. So the identity service records the decision the bot
reports. These approvals stop the **model**, or a bot code path that skips asking, from
reaching a gated effect without a person. They also make every decision durable, single-use
and auditable, and let a non-Discord client wait for one. They do **not** stop a compromised
bot process, which holds the bot's workload key and could report a click that never happened.
Containing that case needs a separate approval front end with its own credential.

## Rollback

Set `DISCORD_SERVER_APPROVALS=false`, `CONTROL_APPROVALS=off`, `DISCORD_TOOL_CATALOG=off` and
`CONTROL_TOOL_CATALOG=false`, in that order. Images are tagged
`vulkan-rollback:*-before-tool-catalog` and `*-before-approvals`.

## Live checks

- `python3 control-plane/tests/live/tool_catalog.py`
- `python3 control-plane/tests/live/tool_approvals.py`: the whole approval lifecycle on a
  nonexistent document id. Nothing reaches docling, and it removes its own rows.
