# Draft: MCP portal and gateway identity

<!-- kind: plan -->

Status: proposal for a limited pilot, not a deployed Cloudflare configuration.
Prepared 2026-10-02. The existing Google broker integration remains the baseline.

## Decision proposed

Use Cloudflare Access MCP Portals for external MCP discovery and admission, with
Managed OAuth on a dedicated application for our owned MCP gateway. Reuse the
existing Google identity provider in Access. Extend the Rust broker with an MCP
transport and an Access identity profile; keep one authorization core and the
existing identity authority. Do not build another independent OAuth server.

Managed OAuth supplies opaque client tokens and forwards a signed
`Cf-Access-Jwt-Assertion` to the origin. The origin must validate that assertion;
it cannot decode the client token as a JWT. Clients must support resource
indicators (RFC 8707). These are integration requirements, not observations about
our deployed account. [Cloudflare Managed OAuth](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/managed-oauth/)

The portal supplies a common endpoint and tool catalog. It does not replace
Cedar decisions, graph ownership, current account status, or datastore execution
limits. “MCP gateway” here means our application gateway, not Cloudflare Gateway's
network filtering product.

## What we consolidate

| Responsibility | Owner |
| --- | --- |
| Browser login, external OAuth, client admission | Cloudflare Access |
| External MCP catalog and server visibility | MCP portal |
| Verified identity aliases and stable account, current roles, revocation | Existing identity service |
| MCP/HTTP request validation, task authorization, limits and audit decisions | Rust broker core |
| Query registry, database parameters, result limits, database credentials | Datastore adapters |
| Qdrant and Neo4j provisioning, persistent resource registry and quotas | Existing RAG provisioner |
| Sandbox execution and network containment | Existing sandbox services |

The current Rust endpoint is `/invoke`, not an MCP endpoint. Add a Streamable
HTTP MCP adapter; registering `/invoke` directly in a portal will not work.
The existing `discord-bot/app/mcp_api.py` exposes a research-agent facade and
provides useful MCP transport conventions, but is not the FinCEN adapter.

Keep the current private Discord-to-broker route during the pilot. Consolidate
identity verification and authorization code, without merging every execution
service into one process or giving every adapter access to every credential.
Neo4j Community remains sufficient for the approved-operation contract. Arbitrary
Cypher and tenant-filter rewriting remain outside this pilot.

## Human connection and trust boundary

1. A user adds the portal URL to a supported MCP client and completes Access
   sign-in using the existing Google provider.
2. The portal exposes approved tools. Configure per-user upstream authorization
   for the owned gateway, and verify which identity actually arrives at origin.
3. Our gateway verifies the Access assertion against an exact configured issuer,
   dedicated application audience, allowed algorithm, signature and expiry.
   Restrict origin reachability to the controlled ingress path. Never trust an
   email header or a principal supplied in tool arguments.
4. The identity authority resolves the verified `(issuer, subject)` alias to an
   existing stable principal. Unknown aliases require an explicit authenticated
   account-linking ceremony. Never merge accounts by matching email addresses.
5. Trusted gateway code derives a bounded operation request. The identity
   authority issues a gateway-audience task grant after checking current account,
   dataset permissions and restrictions. This requires extending the current
   Discord-specific issuance endpoint; it is not implemented today.
6. The broker checks the task grant, authenticated caller, current authority,
   resource and operation before invoking an adapter. Tool inputs contain query
   IDs and bounded parameters, never asserted roles, credentials or owners.

**Pilot gate:** inspect verified identity metadata for two different users at
our origin. If both arrive as the portal administrator, stop the rollout. A
successful login or tool call alone does not establish user delegation.
Do not assume Access subjects are identical across different application types;
prove the mapping and register aliases explicitly.

## Credentials and identities

| Credential | Meaning | Accepted by |
| --- | --- | --- |
| Managed OAuth opaque token | External client session | Cloudflare edge |
| Access origin JWT | Verified Access caller for one application | New Access gateway profile |
| Google ID token | Current explicitly linked Google identity | Existing Google broker profile |
| Task grant | Principal, actor, resource, operation and expiry | Broker authorization core |
| Workload proof | Agent identity and binding to the exact request | Existing private broker route |

The Google issuer stays `https://accounts.google.com` for the current profile.
The proposed Access profile has its own issuer, audience and JWKS configuration;
never broaden one verifier to accept either token opportunistically.

For Discord, the authenticated bot supplies the Discord account from trusted
request context. Its workload credential alone does not identify the requesting
human. Retain that distinction and the existing user/task grant even if the bot
later uses a portal. Portal service-token sessions cannot perform per-user
upstream OAuth; they must not masquerade as user delegation. Portal server
configuration also distinguishes per-user authorization from shared administrator
credentials. [MCP portal authentication](https://developers.cloudflare.com/cloudflare-one/access-controls/ai-controls/mcp-portals/)

If the Access pilot proves sufficient for internal data access, migrate those
users away from the second Google consent and retire the associated stored
refresh tokens after a rollback period. Google API access, if introduced later,
would be a separate delegated permission. Do not remove the current tested flow
before the replacement is verified.

## Minimal implementation

Use composition around the Rust policy core, rather than transport subclasses:

- `IdentityVerifier`: provider-specific verification into a typed identity;
  implementations for the existing Google mode and the proposed Access mode.
- `PrincipalResolver`: authority-owned alias mapping and current account status.
- `GrantIssuer` / `GrantVerifier`: audience-bound task authority, separate from
  identity-provider tokens. Extend issuance to an authenticated gateway actor.
- `AuthorizedOperation`: constructible only after policy approval, carrying
  principal, resource, operation, bounds and audit correlation.
- `DatastoreAdapter`: accepts that operation and typed validated arguments;
  owns connection configuration, parameter binding and result bounds.
- `HttpTransport` and `McpTransport`: parse transport inputs and call the same
  core. Tool discovery is permission-aware; execution always rechecks authority.

These names describe proposed contracts, not existing Rust types. Use the seven reviewed FinCEN query IDs to integration-test the MCP adapter.
The product tool surface must support general graph workflows; the FinCEN
registry is not its permanent API. RDBMS and Qdrant adapters
can later share authorization and limits but must implement their own safe
query/filter semantics. Caller-controlled connection URLs, paths, query text and
plugin loading are excluded.

## Keys, revocation and operation

Use distinct bounded JWKS caches for Google and Access, with configured HTTPS
endpoints, coalesced refresh, unknown-key cooldown and explicit expiry. No
caller-controlled issuer discovery or stale-key acceptance after expiry. Test
rotation overlap and withdrawal. Keep live task-key and account checks in the
identity authority; a still-valid Access login does not preserve revoked data
permissions.

Proposed pilot settings are five-minute OAuth access tokens and a 24-hour grant,
subject to account/client support and review. These are targets, not current
settings. Configure explicit client redirect patterns. Managed OAuth provides
refresh-time policy evaluation; application-side revocation still governs tool
execution. [Managed OAuth lifecycle](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/managed-oauth/)

Run one broker replica initially. The current request-proof replay cache is
process-local; restart-resistant or multi-replica protection requires a shared,
bounded nonce store before expanding the deployment. Keep database credentials
adapter-local and refresh credentials out of model context and tool results.
Audit operation, stable principal, decision, policy version, request correlation,
latency and bounded result metadata; do not log tokens or raw query results.

Access Linked App Tokens may help when one Access-protected application calls
another. They require explicit destination policy and are not automatically
applicable to our private Compose broker. Do not introduce that extra dependency
for the first pilot. [Linked applications](https://developers.cloudflare.com/cloudflare-one/access-controls/ai-controls/linked-apps/)

## User and owner experience

A human gets one portal URL and the familiar Access login. The client lists only
eligible tools; a refused operation explains whether reconnection or owner access
is needed, without revealing protected resources. The current FinCEN pilot is
owner/admin only. Broader graph sharing is a separate permission change.

A later owner screen can list datasets, members, read-only operation bundles,
expiry and recent access decisions. Owners grant or revoke a named bundle through
the identity authority; they do not edit Cedar, raw Cypher or OAuth audiences.
Revocation must affect execution even when a client's cached tool list remains.
Account disconnection stays available after permission loss.

## Delivery and acceptance

1. Inventory existing Access applications, policies, tunnel routes and identity
   mapping. Record a rollback snapshot and confirm account feature availability.
2. Implement the Rust MCP and Access adapters with local signed-token fixtures.
   Preserve the current route and defaults while testing the new profile.
3. Create a narrowly scoped pilot application and portal for the owner plus one
   test user. Enable per-user authorization and verify origin identity semantics.
4. Verify the following before migration:

   | Area | Required evidence |
   | --- | --- |
   | Correctness | All seven FinCEN results match pinned CSV oracles through MCP |
   | Identity | Two users remain distinct; wrong issuer/audience, forged assertions and unknown aliases denied |
   | Authorization | Cross-user grants, wrong resources, unlisted operations and revoked/demoted accounts denied |
   | Lifecycle | Login, renewal, disconnect, key rotation and withdrawn keys behave as specified |
   | Containment | No direct anonymous origin bypass; body, parameter, concurrency and result limits hold |
   | Failures | Authority/JWKS/database outages fail closed without legacy fallback |
   | Exposure | Logs and tool output contain no credentials; model cannot supply trusted identity |
   | Performance | Compare direct and portal p50/p95/p99 and error rate at concurrency 1, 4 and 8, with warm and cold authentication measured separately |

   Run adversarial cases in the isolated test environment. Use authorized
   functional checks for the live pilot. Prompt injection is outside this work.
   A proposed initial budget is at most 100 ms additional warm p95 latency;
   establish a baseline before treating this as a release threshold. Report sample
   counts and failures, rather than claiming capacity from a health check.
5. Migrate one client, observe renewal and revocation, then broaden access.
   Rollback disables pilot admission and restores the recorded application
   configuration. Keep the current broker path available to its already
   authorized clients; never fall back automatically after an authorization denial.

Open decisions: pilot hostname and client list; confirmed per-user identity
propagation through the portal; subject-alias linking UX; account feature/cost
availability; and acceptable measured latency. None requires weakening the
current broker's authorization contract.

## Graph authoring scope extension

The target includes creating graphs and building ontologies and relationships
from ingested datasets. The [graph authoring draft](graph-authoring-proposal.md)
defines that workflow and its outstanding storage decision. The seven FinCEN
queries are the current validation fixture, not the intended permanent tool scope.

Graph provisioning is assigned to the existing `rag-provisioner` container,
with backend modules inside that service; no separate graph provisioner is
proposed. See the graph authoring draft for its grant and lifecycle boundary.
