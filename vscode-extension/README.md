# Titus Agent — VS Code extension

Debug the research agent from VS Code: its logs, what each request did (tool calls with
latency, approvals, the claim check's verdicts), and sessions you can drive and approve.

Everything goes through the agent's own gated HTTP API (`docs/agent-api.md`): the extension
signs in with the host's OAuth 2.1 (Cloudflare Access, PKCE, in your browser — the same
sign-in the MCP client uses) and sends a bearer token to `titusAgent.baseUrl` and nowhere
else. That setting has no default: the extension contacts no host until you set it. It holds no other credential, never reads Loki or Docker, and sends no telemetry.
Admission is the API's: owner only, admin tier, server roles, revocation — per request.

## Use

1. `npm ci && npm run package` → `titus-agent-<version>.vsix`; install it with
   *Extensions: Install from VSIX…* (or press F5 here to run it from source).
2. Set `titusAgent.baseUrl` to your agent's https URL (for example
   `https://agent.example.com`): in Settings, with *Titus Agent: Set the base URL…*, or by
   answering the question the first sign-in asks. It must be set before anything works.
3. Open the **Titus Agent** view (activity bar) and **Sign in**.
4. **Sessions**: ask the agent, follow the turn in the *Titus Agent* output channel, approve
   or decline what it asks, open the trace. **Requests**: recent turns from any origin
   (Discord, MCP, API). **Log filters** + *Fetch logs* / *Tail logs*: the bot's own log lines
   in the *Titus Agent Logs* channel; set `rid` to isolate one turn.
5. **Rule files** (`.mg`): saving a reasoner program checks it on the bot and marks the
   editor. While typing, predicates complete with their arguments as tab stops, variables
   complete inside an atom (the position's own name first, then the rule's), and signature
   help and hover show a predicate's arguments, kinds and meaning. The predicates are the
   bot's (`GET /api/rules/programs`) plus the open file's; no model is involved.

Sign-in redirects to `http://127.0.0.1:8766/callback`. The Access application's dynamic-client
registration allow-lists exact redirect URIs (this one, and the MCP client's on 8765); a new port
needs the allow-list changed first (Zero Trust → Access controls → Applications → the agent app →
Managed OAuth → Dynamic client registration), not just the extension.

## Migrating from vulkan-agent

Up to 0.3.0 this extension was `elatedmaniac.vulkan-agent` and its settings and commands were
named `vulkanAgent.*`. From 0.4.0 it is `elatedmaniac.titus-agent` with `titusAgent.*`. VS Code
treats that as a different extension, so:

- **Carried over, once:** the settings (`baseUrl`, `pollSeconds`, `logWindow`,
  `logTailSeconds`, `tracePollSeconds`, `theme`). At activation each `vulkanAgent.<key>` you
  had set is copied to `titusAgent.<key>` in the same place (user settings or workspace
  settings), unless `titusAgent.<key>` already has a value there. Values in a folder's own
  settings inside a multi-root workspace are not copied: VS Code does not apply these
  (window-scoped) settings there. The old keys are
  left as they are; delete them when the old extension is gone. The old default for `baseUrl`
  is not carried: if you never set it, set it now.
- **Not carried over:** the sign-in (tokens and the registered OAuth client live in storage
  only the old extension can read), so sign in once again; chat transcripts kept by the old
  extension; the rules workbench's saved requests; keybindings and tasks of yours that name
  `vulkanAgent.*` commands (rename them to `titusAgent.*`); where you had moved the views.
- **Uninstall the old extension** (`elatedmaniac.vulkan-agent`). While both are installed
  each shows its own views; this one says so once and uninstalls nothing itself.

The copy is `src/migrate.ts`; it reads the setting names from this extension's manifest.

## Develop

`npm run watch` + F5. `npm test` (vitest), `npm run lint` (tsc), `npm run smoke` (the
recorded contract in `test/fixtures/openapi.json` still has every route the extension uses;
`node scripts/smoke.mjs --refresh <url>` records it again with `TITUS_AGENT_TOKEN` set).
