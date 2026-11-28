# Workload credentials

Static shared secrets between internal services are replaced by short-lived,
audience-bound workload tokens issued by the control plane. This document is the
wire contract that both the Rust issuer/verifiers and the Python clients follow.

## What is replaced

| Static secret | Presented by | Verified by | Replacement audience |
|---|---|---|---|
| `LINK_INTERNAL_TOKEN` (`Authorization: Bearer`) | discord-bot, operator scripts | identity (8110) | `identity` |
| `DS_TASK_ACTOR_TOKEN` (`X-Service-Token`) | discord-bot | DS supervisor (8100) | `ds-kernel` |
| `DOCLING_TASK_ACTOR_TOKEN` (`X-Service-Token`) | discord-bot | docling-ingest | `docling-ingest` |
| `.secrets/graph-actor-token` (`X-Service-Token`) | discord-bot, docling | catalog (8113 `/v1/*`) and `rag-provisioner` lease routes | `control-plane`, `rag-provisioner` |
| `.secrets/graph-broker/token` (`X-Service-Token`) | docling | managed-graph broker | `managed-graph` |
| `RAG_PROVISIONER_TOKEN` (`Authorization: Bearer`) | docling | collection provisioner (8120) | `rag-provisioner` |
| `RAG_MCP_AGENT_TOKEN` (pre-minted identity token) | rag-mcp | docling-ingest | acting task grant plus `docling-ingest`, see below |

Out of scope, kept deliberately:

- `RAG_MCP_TOKEN`: a human editor's bearer to rag-mcp. It is an external client, not
  a workload; moving it behind Cloudflare Access is a separate change.
- `LINK_READONLY_TOKEN` and `DOCLING_AGENT_TOKEN` held by Grafana: Grafana's datasource
  proxy cannot sign client assertions. Both are read-only scopes and stay as the only
  static internal credentials, listed in the residual-risk section of the migration doc.
- `QDRANT_API_KEY`, `VLLM_API_KEY`: product-defined backend keys. Third-party API keys are
  the person's own where possible: [byok.md](byok.md).
- `OPERATION_NOTIFY_TOKEN`: the control plane's bearer to the bot's
  `POST :9102/operations/completed` (operation finished → post to the waiting thread).
  The payload carries identifiers and a verdict only; the bot is not an enrolled
  verifier, so a shared secret from `pass` (`strands/OPERATION_NOTIFY_TOKEN`) is used.

## Clients and enrollment

Enrolled clients are `discord-bot`, `docling-ingest` and `rag-mcp`. Each holds its own
Ed25519 keyring (`beepboop_security.keyring.KeyRing`) in a private volume; private keys
never leave the workload. The control plane stores only public JWKs in the existing
client registry (`inference/clients.sqlite3`: `clients`, `client_keys`,
`assertion_replay`), now keyed by client name.

- First enrollment is an operator action:
  `control-plane identity-keys enroll --client <name> [--public-file F]` (JWKS on stdin otherwise).
  `reenroll`, `disable`, `status` take `--client` as well; omitted means `discord-bot`.
- Key rotation by the workload: `POST /oauth/workload/keys` with
  `{"client_assertion": <JWT>, "keys": [1..2 public JWKs]}`. The assertion's `aud` is
  `http://discord-link:8110/oauth/workload/keys` and it carries `keys_sha256` =
  sha256 of the key list as sorted-key compact JSON. Semantics match the existing
  inference key update (previous keys capped to 120 s, new keys valid 8 days).
  `/oauth/inference/keys` remains as the `discord-bot` alias.

## Client assertion

Header `{"alg":"EdDSA","typ":"JWT","kid":<registered kid>}`, exactly those three fields.
Claims: `iss` = `sub` = client name, `aud` = the endpoint URL, `iat`, `exp` (at most 60 s
after `iat`), `jti` (16 to 64 chars, single use).

## Token endpoint

`POST http://discord-link:8110/oauth/workload/token`, form encoded:

```
grant_type=client_credentials
client_id=<client>
client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
client_assertion=<JWT, aud http://discord-link:8110/oauth/workload/token>
audience=<one audience>
```

Response `200 {"access_token": ..., "token_type": "Bearer", "expires_in": 300, "audience": ...}`.
Refusals are `401` (bad assertion, unknown or disabled client, replay) and `403`
(audience not allowed for this client). Clients cache a token per audience and refresh
when fewer than 60 s remain.

Allowed audiences per client:

| Client | Audiences |
|---|---|
| `discord-bot` | `identity`, `ds-kernel`, `docling-ingest`, `control-plane`, `rag-provisioner`, `managed-graph` |
| `docling-ingest` | `rag-provisioner`, `managed-graph`, `control-plane` |
| `rag-mcp` | `identity`, `docling-ingest` |

## Workload token

Signed by the task signer (`LINK_TOKEN_SIGNING_KEY(S)`, published at `/jwks` and in
`AGENT_TOKEN_PUBLIC_KEY`):

```
header: {"alg":"EdDSA","typ":"workload+jwt","kid":<signer kid>}
claims: {"iss":"urn:vulkan:workload-issuer","sub":<client>,"aud":<audience>,
         "iat":..., "nbf":..., "exp": iat+300, "jti":<uuid hex>, "gen":<client generation>}
```

The distinct `typ` and `iss` keep it from being confused with task grants
(`beepboop-task+jwt`), identity tokens (`strands+jwt`) or inference tokens.

## Verification

A verifier accepts a workload token where it previously accepted the static secret,
in the same header. It checks: `typ` and `alg` exactly, signature against the current
signer key set (multi-key, by `kid`), `iss`, `aud` equal to its own audience, `exp`/`nbf`
with no leeway beyond 5 s, lifetime at most 300 s, and `sub` in the route's allowed
client set. Allowed clients per verifier:

| Verifier (audience) | Allowed `sub` |
|---|---|
| identity internal routes | `discord-bot` (and `rag-mcp` only for the acting-identity route) |
| `ds-kernel` | `discord-bot` |
| `docling-ingest` actor check (Python) | `discord-bot`, `rag-mcp` (each only for its own grants) |
| `control-plane` catalog | `discord-bot`, `docling-ingest` |
| `rag-provisioner` | `docling-ingest`, `discord-bot` |
| `managed-graph` | `docling-ingest`, `discord-bot` |

Where the task grant check also binds `actor` (for example `actor == "discord-bot"`),
the workload token's `sub` must equal that actor.

Task grants minted for a datastore catalog tool may carry two more claims. These are also
pinned in the persisted task manifest, which control-plane routes re-read.

- `tool`: the catalog tool whose handler requested the bundle.
- `approval`: `{"id", "tool", "bind"}` when a person approved this call.

A route that performs a gated effect compares its own request with `approval.bind` and
refuses a mismatch. See [tool-catalog.md](tool-catalog.md).

## Transition

Each verifier still accepts the static secret only while its environment variable or
file is configured and non-empty, and increments a counter labelled with the verifier
(Rust: `static_service_credentials` in `/control-plane/metrics`; Python: a log line
`static service credential accepted verifier=<name>`). Rollout:

1. Deploy verifiers that accept both forms.
2. Enroll clients and deploy callers that present workload tokens.
3. Confirm the static counters stay at zero under real traffic.
4. Remove the static variables and files from compose and `.env`; verifiers then refuse them.

Step 4 was taken on 2026-11-04: every `control_plane_static_service_credentials_total`
verifier read zero over the preceding seven days and no client logged the fallback, so
`LINK_INTERNAL_TOKEN`, `DS_TASK_ACTOR_TOKEN`, `DOCLING_TASK_ACTOR_TOKEN`, `RAG_PROVISIONER_TOKEN`
and `RAG_MCP_AGENT_TOKEN` left `config/pass-entries.txt`, `.env` and compose.

## Acting identity for rag-mcp

rag-mcp acts for one configured operator principal, inside the same task-grant model
as the agent. docling sends every request that carries a bearer or service header
down its mandatory task path, so an identity token alone is refused there; the old
pre-minted `RAG_MCP_AGENT_TOKEN` never worked for that reason.

1. rag-mcp obtains a workload token for `identity` and calls
   `POST /workload/acting-token` with `{"audience":"docling-ingest"}`.
2. The identity service resolves `RAG_MCP_ACTING_USER` (configured on the control
   plane, never supplied by the caller) to its live binding, refusing it when
   unlinked, banned, privacy-blocked, mid-offboarding, expired or revoked. It returns
   `{"grant", "audience": "docling-ingest", "task_id", "expires_at", "task_deadline"}`:
   a `beepboop-task+jwt` grant with `actor: "rag-mcp"`, resource `workspace:public`,
   a 300 s lifetime inside a 900 s task deadline. The task is persisted in
   `task_authorization` with `client_id = rag-mcp`, so revocation clears it, and an
   `acting-token` audit row names the task.
3. Operations: `read` always; `ingest`, `delete` and `reingest` only when the acting
   principal is the public corpus curator (`LINK_PUBLIC_CORPUS_OWNER`) at operator tier
   or above, the same rule `/task-bundles` applies to `research.write` on `public`.
4. rag-mcp sends `Authorization: Bearer <grant>` and `X-Service-Token: <its own
   workload token for docling-ingest>`. docling's verifier accepts the actor set
   `{discord-bot, rag-mcp}` on `docling-ingest` only (fixed in
   `beepboop_security.task_http.ACTORS`) and requires the workload `sub` to equal the
   grant's actor. A static actor secret identifies only `discord-bot`.
5. rag-mcp refreshes the grant when fewer than 2 minutes remain.

Grafana's docling datasource (`DOCLING_AGENT_TOKEN`) is refused by the same task path
and has been since the initial commit; it is not addressed here.
