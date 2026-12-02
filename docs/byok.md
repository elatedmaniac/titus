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

Resolution is `user_credentials.resolve(name)`: a placeholder for the person's own key
(below), else the operator fallback, else "". Metered providers skip the fallback (`METERED`); `metered_operator_keys:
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
| `PUT /internal/credentials` | `{email, name, value}`, and `hosts` for a `source:<id>` | `{name, created_ns}`; audit `credential.set` (name only) |
| `PATCH /internal/credentials` | `{email, name, status}` | `status` `verified` (sets `verified_ns`) or `invalid`; `{name, status, verified_ns}` |
| `DELETE /internal/credentials` | `{email, name \| "*"}` | `{removed}`; audit `credential.clear` |
| `POST /internal/credentials` | `{email}` | `{credentials: [{name, created_ns, verified_ns, status, hosts}]}` |
| `POST /internal/credentials/send` | a request to send under the key (below) | the provider's answer |

No route returns a stored key.

## Key substitution

The bot never holds a stored key. A key is in the bot's memory once, while the person is
registering it (the modal's value, the probe, the `PUT`); after that only the control plane
can read it, and it uses it only to send requests.

```mermaid
sequenceDiagram
    participant T as Tool (bot)
    participant E as credential_egress (bot)
    participant C as Control plane
    participant P as Provider
    T->>E: GET api.stlouisfed.org/...?api_key=tkp_3f9c...
    Note over E: a placeholder: this person's, this turn's?
    E->>C: POST /internal/credentials/send {email, name, placeholder, method, url, headers}
    Note over C: person live? host bound to this key?<br/>placeholder a whole value? address public?
    C->>P: GET ...?api_key=(the key)
    P-->>C: 200 + body
    Note over C: any echo of the key replaced
    C-->>E: 200, x-upstream-status: 200, body
    E-->>T: the provider's response
```

- **Placeholder.** `user_credentials.get` returns `tkp_` and 40 hex digits: an HMAC, under a
  secret made at process start, of the person, the provider name and when the key was
  stored. It is stable while the key is, so caches keyed on "which key" (QuiverQuant's plan
  probe, the SerpApi client per key) keep working, and it means nothing outside the process.
- **Bot side** (`discord-bot/app/credential_egress.py`). The provider clients in `tools.py`
  and the keyed source fetch in `query_api.py` use `credential_egress.Transport`: a request
  carrying a placeholder is described to the control plane instead of being sent; any other
  request (an operator fallback key, or none) goes out directly as before. A placeholder
  routes only in a turn of the person it was issued to. The SerpApi client is synchronous
  (`requests`), so its session gets `RequestsAdapter`, which takes the same path.
- **Control plane** (`control-plane/src/credential_egress.rs`, the pure rules;
  `identity_credentials.rs::send`, the network half). The request is refused unless:
  - the person is live (the same rule as every credential route);
  - the URL is `https` on the default port, with no user part or fragment, on a host the
    key is bound to. A listed provider's hosts are fixed in `PROVIDERS`; a `source:<id>` key
    is bound to the hosts the bot sends with the `PUT` (the spec's own `hosts`,
    `user_credentials.bound_hosts`), stored beside it;
  - the placeholder is a whole query value, or a whole header value optionally after one
    scheme word (`Bearer <key>`), and appears nowhere else: not in the path, a longer value
    or the body;
  - the name resolves to a public address. The control plane sits on internal networks the
    bot is not on, so this is what keeps the route from being a way into them; the
    connection is pinned to the address that was checked.
  Redirects are not followed. The answer is the provider's status in `x-upstream-status`,
  its `content-type` and `retry-after`, and its body with any copy of the key replaced by
  `[credential]`. The body is asked for unencoded so the replacement sees it; an encoded
  one is refused. Limits: 32 KiB request body, 25 MiB response (`RESPONSE_MAX`; a longer
  one is refused, never truncated), 120 s, 8 requests in flight.

What this does and does not change:

| | Before | Now |
|---|---|---|
| A stored key in the bot's memory | for 300 s after each use | never |
| A key in a bot log line, traceback or trace | possible (`api_key=` in a URL) | the placeholder at most |
| A compromised bot process | reads every active person's keys | can spend a key at its provider's hosts, for a person it can name; cannot read or move it |
| Operator fallback keys | in the bot's environment | unchanged: still in the bot's environment |

A `source:<id>` key stored before this shipped has no hosts: it is not counted as held
(`user_credentials.prefetch` logs `credential_unbound`) until the person stores it again.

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

Each request sent under a key is counted in `control_plane_credential_opens_total{name}`;
there is no audit row per request.

## What is shared regardless of key

The upstream response cache (`upstream_cache`) is keyed on the request, not the credential:
two people asking the same SerpApi query within its TTL share one upstream call. The data is
public and the cache saves quota, so this is deliberate.

## Tests

`discord-bot/tests/boot/user_credentials_test.py` (resolution order, placeholders per person
and per stored key, no stored value reachable from the bot, per-person tool list, a source
key stored with its hosts, the workbench never resolving a person's key),
`credential_egress_test.py` (which requests leave through the control plane, a placeholder
routing only for its person, refusals as httpx errors, the SerpApi session),
`key_commands_test.py`, `keys_api_test.py`; `control-plane/src/credential_egress.rs` unit
tests (where the key may be placed, host binding, public addresses, the echo replacement)
and `identity_credentials.rs` (seal round trip and AAD binding, allowlist, cascade, source
hosts, no route returning a key).
