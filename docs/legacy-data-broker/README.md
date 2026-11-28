# Production graph and inference broker

<!-- kind: history -->

The main `docker-compose.yml` now contains the complete production graph path:
agent → Rust `data-broker` → owned Neo4j instances. The existing RAG provisioner
owns the durable SQLite graph registry and instance lifecycle. No production
Compose overlays or fixed FinCEN database are required.

`BROKER_MODE=managed-graphs` serves graph-ID schema/query/write operations. Its
readiness check verifies broker credentials and provisioner availability, not the
FinCEN fixture or a separate Google token session. Credentials remain file-mounted;
the agent receives neither database passwords nor caller-selectable endpoints.
Every query resolves current ownership using a signed graph/action task grant.
See the [graph runbook](../SYSTEM.md).

Use the normal environment loader and stack management entry point:

```sh
direnv allow
python scripts/stack.py status
python scripts/stack.py up research
```

Graph IDs are required. Use `graph_list`, or create an owned graph with
`graph_create` and wait for `graph_status`, then pass the ID to `graph_schema`,
`graph_query` or `graph_write`. The shared research graph, its MCP sidecars,
nginx graph listener and Bolt WebSocket guard are retired. The former shared
Neo4j Browser hostname returns 410. Preserved old volumes are rollback data;
no implicit migration, takeover or volume deletion occurs.

Access-linked identity, Google account connection and encrypted identity storage
remain available. The normal graph path uses the existing task-grant identity
flow; the Google ID-token `/invoke` experiment is available only with explicit
`BROKER_MODE=oauth-fixture`. The [historical fixture notes](legacy-google-fixture.md)
record that separate protocol; their retired deployment commands are not current instructions. Normal production does not mount its broker
configuration, authority credential or agent proof key.

FinCEN remains an integration fixture. The disposable managed-graph harness
provisions a fresh database, loads pinned CSVs, verifies seven independent CSV
oracles and authorization/rollback cases, then removes its own resources:

```sh
docker build --target build -f data-broker/Dockerfile -t graph-routing-build security/capability-broker-poc
python data-broker/tests/managed_graph/run.py --output /tmp/managed-graph-check
```

It requires the candidate service images documented in the graph runbook. The
legacy FinCEN Compose overlay has been removed; this harness needs no overlay. Do not run broad orphan/volume
pruning to clean test resources.

## Inference identity

The same production process also serves `/v1/models` and `/v1/chat/completions`.
Inference has its own concurrency budget and rotating workload/issuer keys,
with live identity authorization before generation and during streaming. The
agent uses short-lived access tokens instead of the backend API key and has no
membership in llm-net. See root README for enrollment and emergency recovery.
The broker readiness check also requires the private issuer JWKS endpoint,
backend key file and llama.cpp health when INFERENCE_MODEL is configured.

Tests: `python data-broker/tests/inference/run.py --output /tmp/inference-check`
uses the candidate images and loopback-only synthetic backend; `--quick` omits
slow timing cases. The old Google/FinCEN fixture remains separate. Neither
inference private key is derived from or substituted for the legacy task signer.
