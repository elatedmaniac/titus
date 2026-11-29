# Capability broker POC

<!-- kind: history -->

This experiment consolidates graph access and owned-artifact reads behind one
request pipeline. It is a local experiment, not a production endpoint or a
replacement for the sandbox controller, identity service, or browser egress proxy.

> **Superseded:** this is the record of an experiment whose code is gone. Its harness lived
> in `security/capability-broker-poc/` and was removed: it copied the identity service from a
> `discord-link/` source directory this repository does not have (the identity service is
> part of `control-plane/` now), so it could not start. The commands and paths below are
> kept as the record of how the measurements were taken; none of them runs here.
>
> The Rust crate the experiment produced is production code: the control plane compiles it
> in and serves it, at [`broker-authn/`](../broker-authn).

Run from the repository root:

```bash
python security/capability-broker-poc/run.py --samples 200 --rounds 3
```

For the FinCEN workload:

```bash
python security/capability-broker-poc/run.py --dataset fincen --samples 50 --rounds 3
```

Samples are **per query, per path, per concurrency level, per round**. FinCEN has
seven queries; the command above produces 12,600 measured requests, plus warmups
and correctness/security checks. CSV acquisition happens on the host before the
isolated containers start; it is the only additional network download.

Docker and locally available Neo4j/bot/MCP images are required. By default the runner
reads only the immutable image IDs of `neo4j-graph`, `discord-bot`, and
`neo4j-mcp-read`. Override them with `--neo4j-image`, `--runtime-image`, and
`--mcp-image`. No production credentials,
networks, volumes, services, or database contents are used or changed. No image
is downloaded. Production dependencies run inside the existing image, not a host
virtual environment.

The runner creates a unique internal network, a scratch Neo4j database, an
isolated copy of the official read-only MCP server, and a
read-only runtime container with no capabilities or Docker socket. The broker
listens only on loopback inside the runtime container. There are no published
ports. The evaluator and broker share that container for this first experiment;
container resource measurements therefore include the evaluator. Containers,
anonymous volumes, and the network are removed in `finally`. A killed host or
SIGKILL may require removal of leftover `cap-poc-*` resources.

## Implemented boundary

`POST /invoke` accepts exactly `operation`, `resource`, and `arguments`.

| Operation | Arguments | Enforcement |
| --- | --- | --- |
| `graph.search` | `text`, `limit` | Fixed parameterized query; workspace bound to authorized resource; maximum 100 rows |
| `graph.prepare_write` | `id`, `name` | Fixed single-entity upsert; real EXPLAIN; immutable proposal; no mutation |
| `graph.commit_write` | `proposal_id`, `approval` | Separate approval signature; exact principal/task/resource/query binding; single use |
| `artifact.read` | Empty object | Owned opaque resource; server-selected file; final symlink refused; 8 KiB maximum |
| `graph.fincen` | Allowlisted `case` name | Fixed read template/parameters; requires the dedicated authorized `graph:fincen` resource |

Shared controls reuse `beepboop_security` body limits, admission, and Ed25519 task
grant verification. Cedar evaluates current tier and resource ownership. Model
arguments cannot supply identity, tier, approval flags, database routing, or
filesystem paths. The operator-owned authority fixture is refreshed on every
request; unavailable, expired, or malformed state denies access.

Graph operations remain admin-only. Synthetic workspace isolation illustrates
resource checks; it does not claim that the production shared graph has been
migrated to workspace isolation. The artifact capability also admits its reader
owner, exercising distinct permissions through the same broker.

The evaluation harness substitutes for the trusted identity and human-approval
services with two separate ephemeral signing keys. The broker receives only
their public keys. It cannot mint either kind of credential. The keys are never
recorded in evidence. An approval in the tests means a fixture-generated signed
decision, not an actual human ceremony.

## Measurements and acceptance criteria

### FinCEN fixture and independent answers

The two CSVs come from [jexp/fincen at commit a181043d](https://github.com/jexp/fincen/tree/a181043d74a0100202f30ed87ffb7f58de86de84).
`fincen.py` pins their full SHA-256 hashes and rejects unexpected contents. Each
run retains the original CSVs and source URLs. No downloaded Cypher, notebook,
database dump, or other repository code is executed.

The source has 4,507 amount-summary rows and 5,498 bank-connection rows. These are
public FinCEN Files records, not the full underlying investigation or proof that
every included party committed money laundering. An amount-summary row can
represent multiple reported transactions; rows must not be counted as individual
transactions.

The graph uses `FinFiling` for amount-summary rows, `FinSAR` for report IDs,
`FinEntity` for banks/entities, and `FinCountry` for country codes. Filings link
to their SAR, filer, originator, beneficiary, and row-specific origin/beneficiary
countries. SARs link to concerned entities. This intentionally adapts the
repository's import: a SAR node preserves connections whose report IDs have no
amount-summary row. The importer uses parameterized driver batches and reconciles
node and relationship counts before benchmarking.

| Query case | Work tested | Independently calculated answer |
| --- | --- | --- |
| `entity_lookup` | Indexed bank ID lookup | CSV name for `deutsche-bank-ag` |
| `largest_filings` | Numeric ordering and top-k | Ten rows sorted by descending integer cents, then ID |
| `bank_flows` | Two relationships plus grouped aggregation | CSV sums/counts grouped by originator and beneficiary bank IDs |
| `country_flows` | Country traversal plus aggregation | CSV sums/counts grouped by origin/beneficiary country codes |
| `annual_totals` | Indexed date range and grouping | CSV yearly sums for 2010–2015, known transaction counts and missing-count totals |
| `two_hop_counterparties` | Four relationships, distinct targets | Python adjacency-set expansion from Deutsche Bank over two bank-to-bank steps |
| `sar_neighborhood` | SAR-to-entity traversal | Distinct entity IDs in connection rows for SAR `2338` |

The two-hop query measures topological reachability. It imposes no chronological
constraint and does not establish that the same funds passed through both steps.
Exact queries, parameters, and expected rows are saved in `workloads.json`.
`EXPLAIN` plans are retained with preflight results. Every execution path must
match the CSV-derived expected rows, including order, fields, values and JSON
scalar types. The direct database is checked against this oracle too. Changing
one stored amount by one cent must be detected before the importer restores it.
The synthetic workload now also has a fixed independent expected answer.

The data-quality profile records these deliberate treatments:

- **Join coverage:** 3,410 connection rows reference SARs absent from the amount
  table. They remain in the graph; amounts are never multiplied by those joins.
- **Missing data:** 111 transaction counts and six begin/end dates are absent.
  They stay null; annual results explicitly report missing transaction counts.
- **Deduplication:** all amount IDs are unique. Fourteen connection rows are exact
  duplicates; 15 duplicate SAR/entity pairs collapse to one relationship each.
- **Names:** 12 connection rows already contain Unicode replacement characters;
  these are preserved. Some entity IDs have name variants; transaction CSV names
  take precedence, then the first connection CSV name. No fuzzy entity merging
  or invented character repair is performed.
- **Amounts:** source decimal/scientific notation is parsed with `Decimal` and
  required to represent exact integer cents. Aggregation and ordering avoid
  floating-point tolerances.

These checks establish a reproducible benchmark fixture, not a financial finding
about the source records. Raw quality counts, normalized graph counts and modeling
choices are saved in `dataset-profile.json`.

| Dimension | Measurement | Initial success criterion |
| --- | --- | --- |
| Authorization | Forged/expired/mis-scoped grants, actor spoofing, wrong tier/owner/resource, demotion and revocation | Every forbidden case denied; zero unauthorized data disclosures or mutations |
| Injection | Cypher/APOC/import strings supplied as values; model-supplied authority; filesystem traversal inputs | Strings remain data or requests are rejected; no protected side effects |
| Approval | Tampered bindings, unsigned decisions, replay, concurrent replay, demotion before commit | Only the exact authorized proposal commits; concurrent replay has one winner |
| Availability | Slow request bodies, bounded inputs/outputs, real database lock timeout, overload recovery | Deadlines/caps fire; no timed-out mutation persists; valid requests recover |
| Restart | Prepare a proposal, restart the broker, try the old approval | Old proposal cannot execute; new valid reads work |
| Utility | Legitimate graph reads/writes and owner artifact reads | All deterministic valid cases return their expected data |
| Performance | Direct Bolt, broker, official MCP with fresh sessions and reused sessions | Same query and expected results; report setup costs and excluded hops |
| Runtime hardening | Read process status and mount information | Non-root UID, no effective/bounding capabilities, no-new-privileges, seccomp filtering, read-only root/source mounts, no Docker socket |
| Resources | Docker CPU, memory and PIDs | Record observed samples separately from configured limits; no claim of an enforced memory ceiling without a pressure test |

Security tests inspect the entire scratch graph before and after denied requests,
not just the response status. Expected reads assert returned values. A deliberate
direct-backend mutation verifies that the state-change oracle detects an actual
change. This is an oracle positive control, not full mutation testing of every
security control.

A complete guard-mutation suite is available:

```bash
python security/capability-broker-poc/run_mutations.py
```

It first requires an unmodified security-only control to pass, then independently
disables Cedar restrictions, actor-secret checking, approval binding, approval
replay protection, artifact symlink protection, graph workspace filtering, and
task-grant operation matching. Each mutation must complete the experiment and
fail its specifically named regression check. Setup failures, timeouts and
crashes do not count as detected mutations. The suite itself returns zero only
if the clean control passes and all seven mutations are detected.

To run one mutation:

```bash
python security/capability-broker-poc/run.py --mutation cedar-permit-all --security-only
```

This changes only the copied policy in the isolated run to permit every request.
The authorization tests must fail and the command must return nonzero. Production
and working-tree policies remain unchanged. The manifest records the mutation and
the exact mutated source hash; a failed mutation run is expected evidence that
the tests detect weakened authorization.

The input corpus also includes 64 reproducible generated parameter strings and
eight malformed text values, using seed `20261002`. This is a bounded generated
corpus, not coverage-guided fuzzing or a claim about every possible input.

Performance uses warmup, repeated rounds, rotating baseline/candidate order,
and concurrency 1, 4, and 16. The broker admits four concurrent requests per
principal and eight per capability. Report accepted-request p50/p95/p99,
accepted requests/second, overload rejections, unexpected failures, and output
equivalence separately. Per-request server logs include authorization and adapter
timings. The direct baseline omits HTTP and authorization; the difference measures
the whole broker path, not Cedar alone. A percentile from a small sample is noisy.

The official MCP image uses the current read-only server configuration, including
the pinned database's bundled APOC schema procedure. The fresh-session mode
initializes, calls, and closes an MCP session for every request, matching the
current bot adapter's lifecycle. The reused-session mode initializes one session
per concurrent worker and reuses it within a round. Its request latencies exclude
session initialization; whole-round throughput includes initialization/teardown.
Fresh-session latency includes that setup and teardown. Both verify exact result
equivalence. The MCP path uses database Basic authentication and omits nginx and
discord-link; it is not a benchmark of the full deployed authorization chain.
The broker has additional Cedar/grant checks but fixed templates, while MCP also
classifies arbitrary Cypher. These differences prevent attributing every latency
difference to consolidation alone.

Correctness/security failures return nonzero. Performance is observational and
does not gate this POC. Establish a latency/throughput budget after representative
workloads and the existing MCP path have been measured. Never trade a security
failure for a better latency score.

## Evidence and reproduction

Every run writes a new directory under:

`.agents/benchmarks/runs/capability-broker/<UTC timestamp>-<unique id>/`

- `manifest.json`: immutable image IDs, source hashes, command, run status, cleanup failures.
- `source/` and `shared-security/`: source snapshots actually executed.
- `results.json`: individual verdicts, observations, performance summaries, dependency versions.
- `transcripts.jsonl`: case inputs and responses, with credentials redacted.
- `samples.json`: individual latency samples and statuses.
- `workloads.json`: exact queries/parameters and independently derived expected rows.
- `dataset/`, `dataset-profile.json`: pinned FinCEN CSVs, provenance and import reconciliation (FinCEN runs).
- `broker.jsonl`: bounded metadata logs and phase timings; no arguments or credentials.
- `container-stats.json`, `runner.log`, `neo4j.log`, `mcp.log`: runtime observations and failures.

Results are private ignored artifacts and must not be force-added. Re-run the
recorded immutable images and source versions. A missing result or interrupted
run is incomplete, not a pass. Existing result directories are never overwritten.

## What this does not establish

- **Prompt-injection behavior.** Excluded from this workstream. The attack surface
  evaluated here is untrusted API input and unauthorized actions, with no model.
- **Arbitrary Cypher safety or correction quality.** The broker has no arbitrary
  Cypher execution input or parser. The optional diagnostic experiment below
  accepts candidate text, but is not an authorization boundary. Adding general execution requires a version-compatible
  AST policy, adversarial query corpus, execution tests, and separate correction
  accuracy/intent-preservation measurements.
- **Production credential custody or isolation.** The test harness has keys and
  direct database access for setup and the oracle. Production identity and
  approval services must remain separate from the broker.
- **Crash-safe approvals.** Proposals are bounded, process-local, and lost on
  restart. Commit errors consume the proposal and report an unknown outcome.
  Durable outcome reconciliation is required before production use.
- **Instantaneous revocation.** Authorization is checked before dispatch and
  again before a commit; it is not atomic with external identity changes.
- **General artifact publication security.** The file adapter has no caller path
  and a trusted parent directory. It does not replace the session service's
  directory-FD-based publication and membership enforcement.
- **Network partition deadlines, soak stability, resistance to kernel exploits,
  or independent certification.** Runtime configuration assertions, a database
  deadline and a few container samples do not establish those properties.

## Agent-side compilation and CyVer diagnostics

The optional `diagnostics.py` experiment compiles candidate Cypher with actual
parameters using Neo4j `EXPLAIN`, then runs CyVer 2.0.2 schema and strict property
diagnostics. It does not authorize the candidate or add a broker execution action.
CyVer's syntax API lacks a parameters argument, so we use Neo4j directly rather
than interpolating parameter values into query text. Missing-parameter compiler
notifications are failures. Other compiler notifications remain visible in the report.

Build a separate runtime from the existing bot image; production containers and
dependencies are not changed:

```sh
docker tag "$(docker inspect discord-bot --format '{{.Image}}')" cap-poc-diagnostics-base:local
docker build --build-arg RUNTIME_IMAGE=cap-poc-diagnostics-base:local \
  -f security/capability-broker-poc/diagnostics.Dockerfile \
  -t cap-poc-diagnostics:cyver-2.0.2 security/capability-broker-poc
python security/capability-broker-poc/run.py \
  --runtime-image cap-poc-diagnostics:cyver-2.0.2 \
  --dataset fincen --diagnostics --security-only
```

The runtime image ID and source checksums are recorded in the manifest. Each
candidate has a fresh worker with a 15-second process deadline; compilation has
a two-second transaction timeout and 16 KiB query/parameter limits. The scratch
database also has its existing server transaction limits. This is a curated
public-data experiment, not a hardened endpoint for arbitrary production input.
CyVer issues derived database queries, including data-existence checks; it is not
a purely local linter. Its worker currently has scratch fixture credentials only.

`diagnostics.json` records exact candidate queries, parameters, intent oracles,
compilation outcomes, CyVer scores/metadata, failures and phase timings. The corpus
includes the seven original workloads, syntax/parameter/schema/property/direction
defects, two semantic errors, a legitimate empty result, a parameter-like comment,
and a compilable write that is never executed. Curated reads execute separately
in the evaluator for comparison with CSV-derived answers. A full graph snapshot
checks that diagnostics and the read corpus cause no changes.

False alarms and detected defects are measurements, not a claimed universal
accuracy threshold. Worker/validator errors are inconclusive and receive no
detection credit. End-to-end wall time includes process startup and imports;
compiler and CyVer phase timings do not. These one-pass coverage timings are not
a concurrent performance benchmark. No automatic correction loop is implemented.

## Proposed data-level authorization boundary

These are proposed next steps, not permissions implemented by the diagnostic
experiment. Today `graph.search` scopes a fixed query by workspace; FinCEN access
is dataset-wide and limited to named templates.

The agent SDK should own query drafting, diagnostics and bounded correction.
Database compilation still requires access to Neo4j: route that request through
the same broker, or a caller-scoped database identity, rather than giving the agent
an unrestricted connection. Diagnostics, schema discovery and their caches must
use the same authorized view as execution; otherwise even error messages and
schema/property existence checks can leak information.

The broker should derive an access scope from verified identity, current resource
membership, signed task grants and Cedar. Tier is only a ceiling. Scope should
cover dataset/case or tenant, permitted actions, traversable node/relationship
classes, readable properties, and execution limits. Model arguments must not
define trusted scope. Cedar makes authorization decisions; it does not rewrite
Cypher or automatically impose row predicates.

Two enforcement options fit the existing single-broker design:

1. **Community-compatible constrained operations.** Keep fixed templates or
   introduce a restricted typed query representation. Generate Cypher from that
   representation with server-owned scope predicates and explicit projections.
   Scope every participating node and relationship before filtering, aggregation,
   ordering, pagination, optional matches or subqueries. Restrict property use
   in predicates and ordering as well as returned fields. Reject unsupported
   constructs instead of trying to repair arbitrary Cypher with regex. Strong
   tenant separation can use separate database instances selected by the broker.
2. **Native database privileges for broader Cypher.** Use a supported Enterprise
   deployment with restricted database identities/roles and graph `TRAVERSE`,
   `READ`/`MATCH`, label/type/property privileges. Evaluate property-based controls
   against the exact target version; current documentation includes features
   newer than our 5.26 Community fixture. Avoid broad grants with compensating
   denies, and protect properties used to determine access. The broker selects
   the identity; caller text cannot select credentials or impersonation targets.

Native privileges still require controls on expensive queries, procedures,
imports/exports and writes. Never run unrestricted Cypher under a shared admin
identity and rely on result redaction. A hidden filing could already affect a
count, total, sort order or path before returned rows are filtered.

The next authorization corpus should use explicitly synthetic access partitions
over the public FinCEN fixture: permitted case A, forbidden case B, a shared entity,
a cross-case edge and a restricted property. Test direct reads, counts, sums,
`EXISTS`, ordering, optional matches, subqueries, variable-length paths and schema
diagnostics. Removing/changing forbidden data must not change allowed answers
unless the policy explicitly permits that aggregate. Include positive cases,
scope tampering, revocation and warm connection/cache reuse between principals.

Primary references: [CyVer](https://gitlab.com/netmode/CyVer),
[Neo4j read privileges](https://neo4j.com/docs/operations-manual/current/authentication-authorization/privileges-reads/),
[property-based access control and limitations](https://neo4j.com/docs/operations-manual/current/authentication-authorization/property-based-access-control/).

## Rust broker and OAuth service authentication

The optional OAuth experiment replaces the static service credential with a
short-lived Keycloak access token, retaining the existing signed task grant:

```http
Authorization: Bearer <OAuth access token>
X-Task-Grant: <signed task grant>
```

The OAuth runner defaults to the in-process Rust broker: Axum transport, strict
JSON parsing, access-token and task-grant verification, Cedar evaluation,
approvals, and Neo4j/artifact adapters. No Python subprocess handles requests.
Python remains the evaluator and comparison implementation; use
`run_oauth.py --transport python` for that reference path.

The adapter trait accepts internal typed commands. Clients cannot select
backend URLs, files, query text, or credentials. Neo4j uses its transactional
HTTP API with parameterized registered queries, bounded results and explicit
write transactions; the Python reference uses Bolt. Consequently, latency
differences also include protocol/connection behavior, not only language.
Artifact reads use configured paths, no-follow opens and bounded output.
RDBMS and Qdrant adapters are future work.

The verifier accepts an explicit Keycloak RS256 access-token profile: configured
issuer and audience, signing key ID, `typ=Bearer` claim, registered `azp` and
service-account `sub`, `broker.invoke` scope, and bounded issue/expiry times.
It rejects token-selected key URLs. The verified client maps to the actor passed
to the shared task-grant verifier. Matching OAuth and grant actors are necessary;
current principal state, grants, resource ownership, Cedar and approvals still
apply. OAuth mode rejects the legacy `X-Service-Token` header and does not fall
back to static authentication. The legacy mode remains solely for comparison runs.

Reproduce with Docker, OpenSSL, Cargo and the local Rust dynamic-testing skill
(its loopback sandbox guard is invoked before authentication probes):

```sh
docker pull quay.io/keycloak/keycloak:26.4.7
python security/capability-broker-poc/run_oauth.py
```

The runner builds the Rust broker using the digest-pinned Rust 1.90 image and
`Cargo.lock`, then launches disposable Keycloak bound to host loopback. It imports
a test realm, generates a temporary RSA client key and uses client credentials
with `private_key_jwt`. It obtains real normal, renewed, wrong-audience,
missing-scope, other-actor and expired tokens. Separate controlled signing-key
tests probe individual claim checks without claiming Keycloak issued malformed
tokens. The usual authorization/hardening suite and FinCEN oracles run through
the OAuth-enabled broker. Client assertions, tokens and private keys are temporary
and are not retained in evidence. Source and image identities, public configuration,
issuer outcomes, broker verdicts and graph-state checks are recorded under the
ignored benchmark directory. `--dataset synthetic` selects the smaller fixture.

An optional trusted `refresh` configuration supplies `url`, `ttl_seconds`
(1–300) and `cooldown_seconds` (1–60). HTTPS is required; explicit
`allow_loopback_http` is only for a literal loopback test endpoint. URLs never
come from token headers. Refresh uses a two-second timeout, 64 KiB response cap,
at most 32 unique key IDs, no redirects or proxy inheritance, and coalesced
fetches with cooldown. Cache-Control and Age can shorten the configured TTL.
A new key ID triggers a bounded refresh; successful refresh replaces the set.
Known cached keys remain usable during an outage only until cache expiry;
expired trust fails closed. The separately expiring trusted client mapping
must still be maintained. Rotation tests use a controlled loopback JWKS server;
they do not claim to exercise Keycloak's administrative rotation workflow.

This is an isolated POC: Keycloak uses development mode and loopback HTTP.
Production still needs TLS, managed client-key custody, runtime access-token
renewal, and trusted configuration distribution. Key refresh is not token
renewal. Disabling a client at the issuer does not instantly revoke its issued
access tokens; local principal revocation is checked on each request.
Approvals are process-local and disappear on restart. The Rust port has
concurrency caps but does not port the reference's high-threshold sliding
request counter. Sustained overload and distributed replay controls remain
unmeasured. This experiment does not implement token exchange,
sender-constrained tokens or refresh-token storage. A signed client assertion
authenticates issuance; the resulting access token is still a bearer token.

### Google login integration

Google authenticates the human; the broker authenticates the calling runtime
and independently validates the locally issued task grant. Existing
Google/Cloudflare Access login can remain in place while Keycloak issues service
tokens. No Google-specific datastore adapter is needed.

If moving human login into Keycloak, configure its Google identity provider
with a Google web OAuth client ID/secret, the exact Keycloak redirect URI and
the required consent-screen configuration. Use the provider's authorization-code
flow and state/nonce protections. Bind an account to verified issuer plus
Google `sub`; preserve local principal IDs through explicit account linking,
not automatic matching on email. If restricting Workspace membership, validate
`hd`; an email suffix or login hint is insufficient. Google ID tokens and
Google API access tokens are not broker credentials and do not confer local
roles, tiers or graph permissions. The interactive fixture below exercises live Google login; production identity
configuration is unchanged.

An interactive fixture is available for real Google login:

```sh
python security/capability-broker-poc/google_login.py start
python security/capability-broker-poc/google_login.py status
python security/capability-broker-poc/google_login.py stop
```

It reads `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` from the ignored `.env`
using direnv's data parser. Register
`http://127.0.0.1:8080/realms/broker-poc/broker/google/endpoint` on that Google
web client. Start the fixture, then open
`http://127.0.0.1:8080/realms/broker-poc/account/` and choose Google.
Port 8080 must be free. Keycloak is published only on host loopback, uses a
separate network and an in-memory database, and remains running for the browser
step until `stop`. Its network allows the outbound Google login exchange.
The Google secret is sent to the local admin API and held in Keycloak's temporary
database; it is not placed in Docker environment variables or test evidence.
A random fixture-only bootstrap password is present in container configuration.
The status command reports Google-linked user/session counts without printing
identities or tokens. It does not issue broker task grants or certify end-to-end
broker delegation. Restarting/removing the fixture loses its identities/sessions.

### Bind the interactive identity to a broker test grant

After completing the local Google login:

```sh
python security/capability-broker-poc/run_oauth.py --google-session --skip-build
```

The trusted host runner queries the isolated Keycloak admin API and requires
exactly one enabled Google-linked user with an active session. It binds the
Keycloak issuer/subject to a random local test principal. A private local mapping
under `.agents/benchmarks/google-login-private/` preserves that principal between
runs without recording email or the raw external subject. This is explicit
operator admission to an isolated fixture, not automatic production onboarding.
The binding snapshot passes to the evaluator through its private read-only
fixture mount and expires after ten minutes. It is not a bearer credential,
a browser authorization-code exchange, or a claim accepted from an agent.

The harness temporarily assigns the registered FinCEN fixture resource to the
test principal, restarts the isolated broker, and restores the binding afterward.
It issues an ephemeral signed task grant and sends real requests to the Rust broker. It checks that login alone cannot confer the graph tier, an
explicit local permission allows a scoped FinCEN answer, another owner's graph
remains denied even with a broader signed scope, read grants cannot authorize
writes, the runtime actor must match, and local disable/revocation rejects an
already issued grant. Binding-only cases reject changed issuer/subject, stale
observations and unknown sources. Provider email/tier decoration confers no
permissions. The graph is the disposable public FinCEN fixture, not production
data. The observation establishes a currently recorded login session; it does
not prove a new browser request or propagate subsequent Google logout live.

### Production runtime candidate

`../../data-broker/Dockerfile` packages the shared Rust crate's `data-broker`
entry point without the test harness. The optional root
`docker-compose.broker.yml` supplies the private, resource-limited service.
See `../../data-broker/README.md` for configuration preparation, trust boundaries,
activation and rollback. This is a read-only deployment candidate; existing MCP
callers are not migrated by adding the service.

`--access-integration` now also executes that production binary against the real
identity routes over locally verified TLS. It checks HTTPS JWKS, uncached live
authority, current roles/task cutoffs, grant-key rotation, operation restrictions,
startup configuration rejection and readiness failures. The server certificate
has a distinct test CA; certificate verification is never disabled. This does
not prove a live Cloudflare login or production OAuth-client integration.

### Reuse the existing Access identity service

Keep the existing Access Google sign-in, tunnel/ingress, `cf_access.py` verifier,
`principal_registry.py` stable identities, task ledger/signing and revocation
projections. The production flow should resolve the **Access issuer/subject**
to its existing local principal and issue a task grant for the broker. Access,
Google and Keycloak subjects are different namespaces; never merge them through
email matching. No second human-login service is required.

The integration is implemented in source and defaults to disabled:

- Set `LINK_BROKER_GRAPH_RESOURCE` to an operator-selected, registered resource
  to enable read-only issuance; leave it empty to disable it. The existing
  admin-tier graph requirement remains. `graph:fincen` maps to `graph.fincen`;
  other configured graph resources map to `graph.search`.
- Internal `task_bundles.py` accepts capability `broker.graph.read` and returns
  `grants["data-broker"]`: issuer `discord-link`, audience `capability-broker`,
  actor `discord-bot`, and fixed resource/operation scope. Resource binding is
  included in the immutable task manifest, so changing configuration cannot
  silently broaden a task renewal. Existing grant contracts are unchanged.
- Browser `GET /broker-grants/context` requires a verified Access JWT and an
  existing issuer/subject principal binding. `POST /broker-grants` accepts its
  `nonce` and `csrf`, optional `task_id`, and capability `broker.graph.read`.
  It requires the exact configured public Origin, checks CSRF and current
  linking/tier/revocation, and returns a no-store task bundle. No user, actor,
  tier, audience, or resource is accepted from browser input. Browser grants
  expire no later than the Access credential. This does not forward the
  Access cookie to the datastore or broker.
- The link-host nginx source routes these exact paths through the existing
  Access-protected ingress and rate limit. No new identity service is added.
- Configure the Rust broker's trusted `grant_issuer` as `discord-link`, its
  `grant_jwks` with the identity service's public signing key, its resource
  ownership/current-principal projection, and its runtime OAuth client mapping
  with actor `discord-bot`. Absent `grant_issuer` retains the POC default
  `poc-identity`; token claims never select the trusted issuer or key URL.
- The agent's internal bundle request still uses the existing internal service
  credential. Replacing that credential with OAuth is separate from this
  browser/Access integration. The broker already authenticates runtime OAuth
  independently of user grants. Browser write approvals remain out of scope.

Reproduce the isolated integration (Docker build now also uses the
`identity-service=discord-link` named context for pinned Python dependencies):

```sh
python security/capability-broker-poc/run_oauth.py --access-integration
```

This runs the real `cf_access.py` verification, SQLite linking/task ledger,
CSRF and signing implementation, then real HTTP requests to Rust and Neo4j.
Access-profile tokens are signed by a controlled test key published on loopback;
only the verifier's JWKS source is redirected for the fixture. Identity endpoint
checks use FastAPI TestClient/ASGI; broker checks use loopback HTTP. No Cloudflare
browser cookie or production signing key is copied into the test. The fixture
checks malformed/foreign/expired Access tokens, unbound subjects, Origin/CSRF,
input injection, tiers, renewal scope, Access-expiry bounds, broker actor/audience,
and current destination authorization. Existing broker checks run as regressions.

Production deployment, its current-principal/resource projection wiring and a
live Access browser-to-broker check remain separate rollout steps. The source
changes do not change live Access configuration, running identity containers,
or the production identity database. Signing in at the local Keycloak fixture
does not supply an Access session for these new browser endpoints.

See [Google OIDC](https://developers.google.com/identity/openid-connect) and
[Keycloak Google identity provider](https://www.keycloak.org/docs/latest/server_admin/index.html#_google).

References: [Keycloak container setup](https://www.keycloak.org/server/containers),
[JWT client authentication](https://www.rfc-editor.org/rfc/rfc7523.html),
[OAuth security best practices](https://www.rfc-editor.org/rfc/rfc9700.html).

## Next iterations

1. Separate the load generator from the broker and measure the full isolated MCP
   authorization chain; add request-size and graph-cardinality sweeps.
2. Extend mutation coverage and add sustained overload, memory pressure, and
   network-partition recovery tests. Current tests do not establish those bounds.
3. Add a deliberately restricted free-form Cypher parser only with AST rules,
   adversarial query fixtures, and runtime read/write classification checks.
4. Integrate live identity/approval contracts and persistent proposal outcomes,
   then obtain an independent rerun before considering production migration.
