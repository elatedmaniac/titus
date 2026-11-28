# Settings page outside Discord: plan

Status: phases 0 to 3 deployed 2026-11-05 (`settings-ui/`, `app/prefs_api.py`,
`app/account_api.py`, `mcp_api._csrf_problem`, the probe budget in `user_credentials`) at
`https://<AGENT_HOST>/settings/`, after a local click-through with
`settings-ui/dev/serve.py` (its docstring has the command; `--real-probes` sends the validity
check to the real provider). Not yet done from phase 3: the hourly deferred verification task
and the 30-day recheck.
Builds on [byok.md](byok.md) and [agent-api.md](agent-api.md).

## Who gets in: the invite model (2026-11-05)

Two lists decide, and the control plane keeps them equal.

1. **Cloudflare Access is the door.** The agent application's only allow policy includes the
   Access group **Vulkan invited**, requires the Google login method and excludes the
   **Vulkan offboarded identities** group. Nobody signs up: a Google account that is not in
   the group never sees the page or the API. `identity_access_sync.rs` derives the group from
   the roster (`auth_principals`) minus anyone mid-offboarding or with a pending Cloudflare
   logout, compares it to Cloudflare every 15 s (one API round trip only when the roster
   changed or ten minutes passed), verifies that every allow policy on `CF_INVITED_APP_IDS`
   still has that exact shape, then writes and re-reads the group. Outcomes are counted in
   `control_plane_access_sync_total{outcome}`, a change writes an `access_invited_sync`
   audit row, and `/admin onboard-status` carries `access_group` (`in_sync`, `error`).
   Configuration: `CF_INVITED_GROUP_ID`, `CF_INVITED_APP_IDS`; the agent app is also in
   `CF_OFFBOARD_APP_IDS` so offboarding checks its exclusion.
2. **The bot decides who may act.** `local_api._identity` admits an email that is on the
   roster at `reader` or above, that the control plane maps to a live Discord binding
   (`POST /internal/person`: unlinked, revoked, banned, privacy-blocked and offboarding
   people are refused) whose roster tier agrees, and whose guild member holds the required
   role (the owner also the admin role, bound to the configured owner account). Sessions,
   keys, preferences and approvals then run as that person's own Discord id and tier, never
   the owner's. Logs, traces and rules stay owner-only through `logs_api._gate`.

Inviting someone is therefore `/admin` tier assignment (roster) plus the Discord link
ceremony; the Access group follows within 15 s. Offboarding removes them from the roster
and the group in the same pass.

## Why now

Per-person state has outgrown slash commands: preferences, API keys, link and tier status,
privacy requests, pending approvals, owned resources and goals. The command surface sits at
its budget (60 leaves after `/keys`), secret entry through a Discord modal is awkward, and
approvals can be answered only where Discord or VS Code is open. A small **account and
settings page** behind the existing Cloudflare Access application covers these without a
second chat surface. Chat, traces and rules stay in Discord and the VS Code extension.

## What exists and is reused

| Need | Already there |
|---|---|
| Login and per-person sessions | Cloudflare Access on `<AGENT_HOST>`; nginx validates the Access JWT and sets `X-Auth-Email` / `X-Access-Expires`; `mcp_api.Admission` re-checks host, origin, proxy, expiry and the person's live binding (`local_api._identity`) on every request. The bot's API sessions are already keyed `(email, name)`. |
| Per-person routes | `/api/keys` (GET, POST, DELETE), `/api/sessions/*` with approvals, `/api/identity`. |
| Owner-only routes | `/api/logs`, `/api/traces`, `/api/rules/*` through `logs_api._gate`. |
| Server-side validation | `user_credentials.valid_name` / `valid_value`, `preferences.Preference` (kind-typed, no colon, no free text because values reach the prompt), strict JSON bodies that refuse unknown keys (`keys_api`, `rules_api`). |
| CSRF precedent | The control plane's Google broker: single `Origin` header equal to the site origin, a 300 s nonce and an HMAC `csrf` value (`identity_google.browser_check`). |
| Response hardening | `secured()` adds `no-store`, `DENY`, `nosniff`, `no-referrer` and a `default-src 'none'` CSP; nginx caps `/api/` bodies at 32 KB and rate-limits by `$cf_email` (`link_ceremony` zone). |
| Typed contract | `session_api.OPENAPI`; the extension's `src/types.ts` mirrors it. |

## Shape

```mermaid
sequenceDiagram
    participant B as Browser (Access cookie)
    participant CF as Cloudflare Access
    participant N as nginx
    participant A as bot Admission (/api)
    participant R as route (keys_api, prefs_api, account_api)
    participant CP as control plane

    B->>CF: GET /settings/
    CF-->>B: login if needed, then static page
    B->>N: POST /api/keys (fetch, same origin, X-Requested-With)
    N->>N: verify Access JWT, set X-Auth-Email, limit_req by email
    N->>A: proxied request
    A->>A: host, origin, Sec-Fetch-Site, custom header, expiry, live binding
    A->>R: scope.state.identity
    R->>R: strict body, allowlist, value shape, probe budget
    R->>CP: PUT /internal/credentials (workload token)
    CP-->>R: {name, created_ns}
    R-->>B: {name, verified}
```

The page is static files (`settings-ui/`, vanilla TypeScript bundled with esbuild like the
extension; no framework, no CDN) served by nginx at `/settings/` on the same host and behind
the same Access application. It calls the existing `/api` with the Access cookie. There is no
separate session store: Access is the session, and `X-Access-Expires` gates every request's admission as
it does for VS Code (a running turn is ended by revocation, not expiry: docs/agent-api.md).

Identity-scoped settings that need no bot state (keys, privacy requests, offboarding) stay
routed through the bot's API to the control plane as today; nothing in the control plane
becomes browser-facing beyond what `identity_google.rs` already is.

## Phase 0: harden the admission layer for cookie-authenticated callers

`discord-bot/app/mcp_api.py` `Admission.__call__`, `nginx/nginx.conf`.

1. **Cross-site request forgery** (done: `mcp_api._csrf_problem`). A request carrying
   `Origin` or `Sec-Fetch-Site` is a browser's; for `POST` and `DELETE` on `/api/` it must
   carry the exact site `Origin`, `Sec-Fetch-Site: same-origin` when present, the custom
   header `X-Requested-With: titus-settings` and a JSON content type. A browser cannot attach
   a custom header cross-origin without a CORS preflight, and the API never answers one. A
   request with neither header is an API client (nginx forwards no cookie or `Authorization`
   to the bot, so a bearer exemption was not an option) and keeps its contract. nginx now
   forwards `Sec-Fetch-Site` and `X-Requested-With`. `GET` stays as it is.
2. **Rate limits by person.** Add a second nginx zone keyed by `$cf_email` for `/api/` writes
   (`limit_req zone=api_writes rate=30r/m burst=10`), separate from the read polling budget
   the admission layer already enforces (`polling >= 8`). 429 with `Retry-After`.
3. **Static page headers.** nginx `location /settings/`: `add_header Content-Security-Policy
   "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src
   'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"`, plus the `secured()`
   set. No inline scripts or styles, so the page cannot run injected markup even if a value
   slipped through.

Tests: `mcp_api_test.py` cases for a `POST` without `Origin` (403), with a foreign
`Sec-Fetch-Site` (403), with the header (200), bearer path unchanged; a cross test that the
nginx config contains the zone and the CSP line.

## Phase 1: read routes the page needs

New `discord-bot/app/account_api.py` and `prefs_api.py`, registered in
`session_api.create_app` and `OPENAPI` like `keys_api`.

| Route | Returns | Source |
|---|---|---|
| `GET /api/account` | email, tier, Discord link state, offboarding or privacy state, Access expiry | `local_api._identity`, `principals`, `LinkClient.resolve_profile` |
| `GET /api/prefs` | the person's `preferences.listing` rows rendered by template | `preferences` |
| `POST /api/prefs` | `{key, value}` through `preferences.Preference` (kind check), then `remember` | `preferences` |
| `DELETE /api/prefs/{key}` | `{removed}` | `preferences.forget` |
| `GET /api/approvals` | pending approvals across the person's sessions and their Discord-side cards (`LinkClient.approval_list`), with the existing decide route reused | `session_api`, `approval_commands` |

Every body refuses unknown keys, every path parameter is matched against the fixed regex
of its kind, and nothing a person submits is echoed back unrendered: preferences come back
through `Preference.render()`, keys as names only.

## Phase 2: the page

`settings-ui/` (new): `index.html`, `src/main.ts`, `src/api.ts` (copied shapes from
`vscode-extension/src/types.ts`, or that file moved to a shared package both import),
`esbuild.mjs`, `test/` with vitest. Output copied into the nginx image under `/settings/`.

Sections: Account (read-only, link to the Discord link ceremony), API keys (list, add with a
password field, remove), Preferences (typed inputs per `preferences.KEYS` kind: select for
`choice:`, number for `int:`, short text for `text:`), Approvals (approve or decline), Privacy
(request export or deletion, status). The page renders every server value with `textContent`
and builds DOM with `createElement`; `innerHTML` is forbidden by an eslint rule.

## Phase 3: throttled validity checks for API keys

Today `user_credentials.probe` runs on every `set`, from Discord and from `/api/keys`. That
makes the bot an unlimited oracle for testing keys against seven providers, and a burst of
sets could exhaust a provider's goodwill. The plan:

1. **Budget per person and provider.** A token bucket in `user_credentials`: 5 probes per
   hour per `(email, provider)` and 20 per day, persisted in a small SQLite table beside
   `preferences.sqlite` (`probe_budget(email, name, window_start, count)`) so a restart does
   not reset it. A global ceiling of 60 probes per hour across all people protects the
   provider relationship. When a budget is spent the key is **stored unverified** and the
   reply says so; nothing is refused for lack of a probe.
2. **Deferred verification.** A background task (`bot.py`, next to the feed poller) re-probes
   unverified keys once an hour within the same budgets, and marks them through the existing
   `PATCH /internal/credentials`.
3. **Revalidation on use.** When a tool call under a person's key returns 401 or 403, mark
   the key `invalid` and stop sending it until the person replaces it. This needs one new
   column in `principal_credential` (`status TEXT NOT NULL DEFAULT 'stored'` with values
   `stored | verified | invalid`, migrated through `LATER_COLUMNS`) and a `status` field in
   the `PATCH` body; the list route and `/keys list` show it. The tool returns the same "not
   configured for you" message plus "your stored key was refused".
4. **Periodic recheck.** Verified keys older than 30 days are re-probed by the hourly task,
   one per run, so a revoked key is noticed before a person's question fails.
5. **Metrics.** `discord_bot_credential_probes_total{provider,outcome}` (`ok`, `refused`,
   `unreachable`, `budget`) in `metrics.py`, and an alert when `refused` dominates for one
   provider (a mis-pasted key is normal; many refusals in a row is an oracle attempt).

The probe itself stays as it is: one bounded request to the provider's own host, body
unread, nothing recorded but the outcome.

## Phase 4: injection defences for every input the page can send

Inputs reach three sinks: the control plane store, the model's prompt (preferences), and
logs. Each gets a defence at the server, never only in the page.

| Input | Sink | Defence (server side) |
|---|---|---|
| API key value | control plane, provider header or query | `valid_value`: 8 to N printable ASCII, no whitespace, so it cannot carry a header newline or a second query parameter; sent as a header value or `urlencode`d query, never interpolated into a URL path; never logged or echoed |
| Provider name | path segment of `/api/keys/{name}`, control plane row | `valid_name` allowlist or `source:<id>` regex; `encodeURIComponent` in the page is convenience only |
| Preference value | the system prompt | existing `Preference` rules: fixed `Key` set, kind-typed value, short, no colon, no run of free text, list items from a fixed vocabulary; `text_guard.guard` hidden-character screen before storage; the prompt renders values inside a fixed template line |
| Approval decision | the agent loop | body is exactly `{approve: bool}`; the approval id must match the pending card's id regex |
| Privacy request | identity service | fixed verbs only; no free-text field |
| Any body | parsing | `application/json` only, object at top level, unknown keys refused, 32 KB nginx cap |
| Any value in logs | Loki | the `key=value` logger already quotes; strip control characters from anything logged and never log a secret value |
| Any value shown | browser | `textContent` only; CSP forbids inline script; `X-Content-Type-Options: nosniff` |

SQL stays parameterised (`rusqlite` `params!`, `sqlite3` placeholders); no query is built
from text. The control plane's `strict::parse` keeps refusing duplicate keys and non-object
bodies.

## Phase 5: tests, docs, deploy

- Boot suites: `account_api_test.py`, `prefs_api_test.py`, `credential_probe_budget_test.py`
  (budget exhaustion stores unverified, hourly task verifies within budget, 401 on use marks
  invalid), admission CSRF cases in `mcp_api_test.py`.
- Rust: migration adds `status`, `PATCH` accepts it, list returns it.
- Cross: nginx config carries the CSP and zone; `settings-ui` vitest for the renderer
  (`innerHTML` never used; a value with `<script>` renders as text).
- Docs: this file becomes `docs/settings-page.md` on delivery; `agent-api.md` rows for the
  new routes; `byok.md` gains the status column and budgets; `SYSTEM.md` regenerates.
- Deploy per the usual order: build, boot tier on the built image, `compose up` of
  `data-broker`, `discord-bot` and `nginx`, then a live check: set a key from the page,
  exhaust the probe budget deliberately, confirm the unverified state and the hourly verify.

## Out of scope

A browser chat, trace or rules view (the extension has them), approvals for code execution
from the page beyond what Discord already allows, and any public sign-up: Access and the
link ceremony remain the only way in.

## Estimate

Phase 0 and 1 a day; the page two to three days; the probe budget and revalidation a day;
tests and deploy a day.
