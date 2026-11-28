> Historical record only. The FinCEN Compose overlay was deleted after production consolidation. Commands below referencing it no longer run; use `data-broker/tests/managed_graph/run.py` for current integration testing.

# Data broker deployment

<!-- kind: history -->

Scope clarification: FinCEN is an integration-test fixture only. The approved-query registry belongs to the integration broker, not the normal
agent graph interface. General graph creation, ingestion,
ontology management and relationship editing are described in the
[graph authoring draft](graph-authoring-proposal.md) and are not implemented by
this deployment. Do not treat successful FinCEN checks as completion of that work.

The production entry point is `data-broker`, built from the same Rust crate tested
by `security/capability-broker-poc`. It enables only `graph.fincen` (the approved
FinCEN query registry) and the existing parameterized `graph.search` operation.
It does not accept caller-supplied Cypher, write operations, artifacts, POC
authority files, or inline database credentials. The approved query registry is
privileged deployment code: review its statements as read-only before installation;
the service does not classify arbitrary Cypher placed there by an operator. The existing three MCP services are not replaced by
this rollout: their tool contracts differ and agent migration is a separate cutover.

## Identity and permissions

The Google mode uses existing Access sign-in to identify a stable linked account.
At `/broker-google`, that user explicitly connects a Google account using an
OAuth authorization code, PKCE, state and nonce. The registered callback is
`<LINK_PUBLIC_URL>/broker-google/callback`. Linking uses verified subjects, not
email matching. Refresh credentials are encrypted in SQLite with a separately
mounted AES-GCM key and never delivered to the agent.

The agent calls the private `/internal/broker-session` endpoint using its trusted
Discord request context. It receives a short-lived task grant and a Google ID
token. The request to `http://data-broker:8113/invoke` carries:

- `Authorization: Bearer <Google ID token>`
- `X-Task-Grant: <identity-service task grant>`
- `X-Agent-Proof: <Ed25519 signed request proof>`
- `Content-Type: application/json`

```json
{"operation":"graph.fincen","resource":"graph:fincen","arguments":{"case":"largest_filings"}}
```

The Google token profile pins `https://accounts.google.com`, RS256, the OAuth
client audience, optional matching `azp`, and a maximum 3900-second lifetime.
Google's ID token establishes identity; our task grant supplies authorization.
The broker also checks the current Google subject binding. The separate agent
proof binds the exact request body, identity token and grant, with a 30-second
expiry and an in-memory replay cache. This mode requires a single broker replica;
replay state does not survive restart. Only reads are enabled.

The normal agent graph tools use `DISCORD_GRAPH_MCP_URL`: `graph_schema`,
`graph_query(cypher)` and human-approved `graph_write(cypher)`. Every registered
agent tool dispatch checks current Cedar authority, revocation, role, conversation
scope and deployment configuration. Execution rechecks authority after approval
and after waiting for an execution lock. Graph requests additionally carry user
and action-scoped task grants checked by the existing graph gateway.

`DISCORD_DATA_BROKER_URL` configures the standalone integration client only.
It does not replace the model's tools or redirect research graph operations to
FinCEN. Leave it unset in the normal agent deployment. The test broker is not yet
a general graph authoring backend; consolidation into Rust remains future work.

The previous Keycloak service-token profile remains available for the POC and
explicit service deployments. Google tokens and Access tokens are not accepted
interchangeably. The Google agent integration uses the Google profile only.

For each invocation, the broker calls the existing identity service's private
`GET /internal/broker-authority` with a dedicated file-mounted credential. The
response contains current linked principals/tiers, credential and task cutoffs,
the configured graph owner, and current public signing keys. It is not cached;
a missing/unavailable/malformed/expired response denies the request. Each
response has a maximum five-second validity window. Changes after the check can
race an already admitted read; this is not transactionally instantaneous revocation.
The route is not exposed in nginx. Its shared credential authorizes only this
read endpoint, not task issuance or datastore access.

Cedar requires graph ownership and the current admin tier. Set
`LINK_BROKER_GRAPH_OWNER` to the existing stable UUID, never an email/Google
subject. Grant issuance also checks that configured owner. Existing account,
ban, unlink, binding-expiry and role-management flows remain authoritative.

## Prepare and activate

1. Store the Google OAuth client in a private JSON file containing exactly
   `client_id` and `client_secret`. Register the HTTPS callback above in Google.
   The preparation helper generates a Google profile with a 30-day configuration
   review deadline (`valid_until`), independent of token expiry. Renew that JSON
   atomically before the deadline; an expired configuration stops service.
2. The overlay provisions a dedicated persistent Neo4j Community `neo4j-fincen`
   on an internal network, with no published ports. It does not reuse the research
   graph. Acquire the pinned CSV files with the POC's `fincen.acquire`, then run
   `fincen_setup.py --initialize-empty` in the evaluation image on that network,
   mounting the fixture, dataset, registry and database password read-only.
   Use `--help` for paths. Initialization refuses a nonempty database. Subsequent
   verification omits `--initialize-empty`; all seven results must match CSV
   oracles. Keep the named `fincen-data` volume across updates and back it up.
3. Save the database password in a private file, then prepare configuration:

   ```sh
   python data-broker/prepare.py --google-client-file /private/google-client.json \
     --database-password-file /private/neo4j-password --owner STABLE_PRINCIPAL_UUID
   ```

   This refuses existing deployment directories. `.secrets` must be mode 0700;
   its broker subdirectories/files are readable inside their respective read-only
   container mounts, including when Docker uses user namespace remapping.
   Never commit the generated files. File rotation must use temporary files and
   atomic replacement within the mounted directory, preserving mode 0444.
4. Build and review the merged configuration. `config --quiet` avoids printing
   expanded credentials. Include `--profile discord` for the identity dependency.

   ```sh
   docker compose --env-file .env --env-file .secrets/data-broker/activation.env \
     -f docker-compose.yml -f docker-compose.fincen-test.yml \
     --profile discord --profile fincen-test config --quiet
   docker compose -f docker-compose.yml -f docker-compose.fincen-test.yml \
     --profile discord --profile fincen-test build data-broker discord-link discord-bot
   ```

5. Start `neo4j-fincen`, initialize and verify the dataset, then roll out the reviewed identity image and broker with those same two env files,
   Compose files and profiles (`up -d --no-deps discord-link data-broker discord-bot`). Do not
   deploy unrelated working-tree changes incidentally. Record the previous
   identity image digest before replacement. No port is published on the host;
   the agent reaches the broker on the private application network. Rebuild/reload
   nginx's reviewed grant-path change separately if not already deployed.
6. Check `docker compose ... ps`, run the container's `data-broker healthcheck`,
   then complete `/broker-google` through Access and Google, and run the standalone integration client with an approved query ID. Local fixture success does not replace this live check.

`/healthz` reports process liveness. `/readyz` checks identity authority, a Neo4j
EXPLAIN and unexpired/valid OAuth configuration; it does not obtain a service
token or prove JWKS availability. Docker checks `/readyz`. Request logs contain
status and elapsed milliseconds, never tokens or query results. Monitor 401/403
for denials, 429 for capacity rejection, and 503/readiness failures for dependency
or configuration problems. The service has 32 admitted HTTP requests, 8 graph
operations and 4 operations per principal, bounded bodies/output and two-second
upstream timeouts. These bounds are configured limits, not a measured capacity SLA.

For a private TLS CA, add optional `ca_file` to `config.json`, mount its PEM in the
broker configuration directory, and restart; verification stays enabled. OAuth
JWKS refresh is bounded/coalesced with no stale-key fallback after expiry. Grant
key rotation follows the live identity authority without restarting the broker;
old grants stop working immediately when their key is removed.

Rollback: stop `data-broker`, clear `LINK_BROKER_GRAPH_RESOURCE` and
`LINK_BROKER_GRAPH_OWNER`, clear `DISCORD_DATA_BROKER_URL`, and restore the recorded identity image/configuration.
The identity service creates the Google flow/session tables; it does not alter graph data. Keep the existing MCP
routes until agent migration and live authorization checks are complete.

## Verification

```sh
python security/capability-broker-poc/run_oauth.py --access-integration
```

This includes the actual production binary, real identity routes over local TLS,
controlled OAuth signing keys with verified HTTPS JWKS, and disposable FinCEN
Neo4j. It tests startup rejection, owner/tier/cutoff enforcement, grant-key
rotation, dependency failure, operation restrictions and readiness, alongside the
existing real Keycloak issuance and broker regression corpus. Fixture credentials
and test identities are unrelated to production. No prompt-injection claim is made.

Google signing keys refresh through the bounded HTTPS JWKS cache. Rotating the
Google client secret requires atomic replacement of `google-oauth/client.json`
and the existing Access provider configuration; keep the client ID unchanged.
The identity service reads the file for each exchange. Existing consent remains
subject to Google's refresh-token validity. Changing the client ID requires
reconnection. Preserve the token-vault key across restarts; changing it makes
stored connections unreadable and requires reconnection.

Agent signing-key rotation: publish both public keys in `agent-jwks.json`,
replace the agent PEM atomically, wait at least 30 seconds, then remove the old
public key. Both sides read their files on each request; directory mounts allow
atomic replacement. No private key goes into the broker mount.

An Access MCP portal can front external MCP clients and centralize discovery and
login. It does not replace stable user/task grants or graph ownership checks.
Service-token portal sessions identify a workload and use shared upstream
credentials; they cannot stand in for a Discord user's delegation. The current
broker transport is HTTP `/invoke`, not MCP: a portal would need an MCP adapter.
Portal integration has not been deployed or tested in this implementation.

The [MCP portal proposal](mcp-portal-proposal.md) describes a future Access-based
identity profile and MCP transport. It is a draft, not deployed configuration.
