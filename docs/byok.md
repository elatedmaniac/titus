# Bring-your-own API keys

People register their own third-party API keys; the agent runs their questions under
those keys. The operator no longer holds a key for every provider on everyone's behalf.

## What a person does

- Discord: `/keys set` picks a provider and opens a modal with one secret field; `/keys list`
  shows names and whether each key verified; `/keys clear [provider]` removes one or all.
  Every reply is ephemeral and the value is never echoed. The commands work in a DM.
- VS Code: *Titus Agent: Set an API key…* and *Remove an API key…* (`POST /api/keys`,
  `DELETE /api/keys/{name}`; `GET /api/keys` lists). The extension keeps nothing locally.

On `set`, the bot checks the shape (8 to N printable characters, no spaces), tries the key
once against the provider's own host (`user_credentials.probe`: a one-row request, body
unread), refuses a 401/403, and otherwise stores it and marks it verified when the probe
answered.

## Providers and fallback

| Name | Tools | Metered | Without a key of your own |
|---|---|---|---|
| `serpapi` | places, reviews, routes, flights, YouTube | yes | tools are not offered; the operator's key is never used |
| `quiverquant` | `quiver_data`, `quiver_top` | yes | same |
| `tavily` | `web_search`, the paid `web_fetch` fallback | no | the operator's `TAVILY_API_KEY` |
| `fred` | `economy_snapshot`, `fred_series`, `fred_search` | no | the operator's `FRED_API_KEY` |
| `congress`, `fec` | congress.gov and OpenFEC calls | no | the operator's key, else the shared `DEMO_KEY` |
| `lda` | lobbying filings | no | the operator's key, else anonymous |
| `source:<id>` | `source_fetch` for a YAML source with `auth` | no | the environment variable the spec names |

Resolution is `user_credentials.resolve(name)`: the person's own key, else the operator
fallback, else "". Metered providers skip the fallback (`METERED`); `metered_operator_keys:
true` in `config.yaml` re-enables it for evals and the boot suites only, and compose passes
no `SERP_API_KEY` or `QUIVERQUANT_API_KEY` to the bot.

The tool list is per turn (`build_tools` reads `user_credentials.held()`): a person without
a SerpApi key is not offered the travel and video tools, and the tool's own refusal says to
register one. Unattended goal runs use the goal owner's keys (`goal_worker` rebuilds the
owner's `RequestContext`), so a metered tool is unavailable in a goal whose owner holds none.

The rules workbench is unchanged: a draft spec may forward a `SOURCE_*` variable or a shipped
source's own secret to that source's hosts, and never a person's key
(`rules_api._secret_binding_problem`).

## Where keys live

The control plane's identity store, table `principal_credential(principal REFERENCES
stable_principal ON DELETE CASCADE, name, payload, created_ns, verified_ns)`. `payload` is
AES-256-GCM (`ring`) over the value with AAD `credential:<principal>:<name>` and a random
nonce; the key is 32 bytes at `LINK_CREDENTIAL_KEY_FILE` (`/run/credentials/key`, bind
mounted from `.secrets/credentials/`). Offboarding deletes the principal and its rows with
it; nothing is exported or copied elsewhere.

Create the key once on the host (never commit it):

```sh
mkdir -p .secrets/credentials && head -c 32 /dev/urandom > .secrets/credentials/key && chmod 0400 .secrets/credentials/key
```

Routes, all behind a `discord-bot` workload token for audience `identity`
(`identity_api::internal_caller`), body `{"email", ...}` where the email is the verified
identity the bot established (link ceremony or Cloudflare Access) and resolves through the
live binding (unlinked, banned, privacy-blocked or offboarding people are refused):

| Route | Body | Returns |
|---|---|---|
| `PUT /internal/credentials` | `{email, name, value}` | `{name, created_ns}`; audit `credential.set` (name only) |
| `PATCH /internal/credentials` | `{email, name, status}` | `status` `verified` (sets `verified_ns`) or `invalid`; `{name, status, verified_ns}` |
| `DELETE /internal/credentials` | `{email, name \| "*"}` | `{removed}`; audit `credential.clear` |
| `POST /internal/credentials` | `{email}` | `{credentials: [{name, created_ns, verified_ns}]}` |
| `POST /internal/credentials/open` | `{email, name}` | `{name, value}` for one call; 404 when none |

Each row carries `status`: `stored`, `verified` (a probe passed) or `invalid` (the provider
refused it on use: `user_credentials.mark_refused`, called where a tool sees the provider's
bad-key answer). An invalid key leaves the person's set for the turn and is not sent again;
the operator fallback does not step in for a metered provider, so the person replaces it.

**Probe budget.** `user_credentials.checked_probe` takes one probe from a persisted budget
(`credentials.sqlite` beside the feeds database): 5 an hour and 20 a day per person and
provider, 60 an hour across everyone. A spent budget stores the key `stored` (unverified)
and says so; nothing is refused for lack of a probe. Outcomes are counted in
`discord_bot_credential_probes_total{provider,outcome}` (`ok`, `refused`, `unreachable`,
`budget`).

Opens are counted in `control_plane_credential_opens_total{name}`; there is no audit row per
open. The bot caches an opened value in memory for 300 s per `(email, name)` and forgets it
on set or clear (`user_credentials._cache`).

## What is shared regardless of key

The upstream response cache (`upstream_cache`) is keyed on the request, not the credential:
two people asking the same SerpApi query within its TTL share one upstream call. The data is
public and the cache saves quota, so this is deliberate.

## Tests

`discord-bot/tests/boot/user_credentials_test.py` (resolution order, cache, per-person tool
list, YAML source host binding, the workbench never resolving a person's key),
`key_commands_test.py`, `keys_api_test.py`; `control-plane/src/identity_credentials.rs`
unit tests (seal round trip and AAD binding, allowlist, cascade).
