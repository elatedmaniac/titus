# Draft: dataset-backed graph authoring

<!-- kind: plan -->

Status: requirements and proposed next increment. FinCEN is solely an integration
test dataset, not a product graph or a restriction on the intended agent capability.
General research-graph schema, Cypher read and human-approved write tools are
restored on the existing authorized MCP gateway. The existing RAG provisioner now implements instance creation, ownership, quotas,
status and recovery. Query routing to these new graph IDs and the structured
dataset-to-ontology import workflow below remain unimplemented.

## Intended workflow

A user asks the agent to create a research graph from ingested datasets. The agent
profiles authorized assets, proposes an ontology and import mapping, shows a
preview, and applies the reviewed plan. Later datasets enrich that graph using
explicit entity-resolution and relationship rules. Users can inspect the schema,
query the result, revise mappings, and trace facts to their sources.

Here, ontology initially means a versioned property-graph schema: entity types,
properties, keys, relationship types, permitted endpoints and validation rules.
Formal RDF/OWL inference is not part of this initial contract.

## Storage model

The first implementation uses an independently owned graph instance per project,
with room for many datasets and ontologies inside that graph. Sharing permissions
and dataset import workflows will extend this model. Neo4j Community supports
one standard database per instance; separately isolated projects therefore need
separate instances. Logical labels alone do not enforce access isolation.
[Neo4j database administration](https://neo4j.com/docs/operations-manual/current/database-administration/)

## Provisioning ownership: existing RAG provisioner

Graph provisioning belongs in the existing `rag-provisioner` container, alongside
Qdrant provisioning. Do not introduce a graph-provisioner service. Its current
entry point is `docling/app/provisioner.py`; separate backend modules inside that
service should implement Qdrant collection and Neo4j instance lifecycle logic.

| Component | Responsibility |
| --- | --- |
| Agent | Request graph creation using a name and bounded options; no infrastructure parameters |
| Identity authority | Authenticate the principal and issue a short-lived, action/resource-bound provisioning grant after current permission checks |
| Existing RAG provisioner | Verify caller and grant, enforce ownership/quota, allocate graph ID, create storage/runtime, persist status and reconcile retries |
| Graph gateway/broker | Resolve an authorized graph ID to its registered backend and enforce every query/write operation |

The provisioner owns the graph registry in its persistent store: graph ID, stable
owner principal, display name, backend reference, lifecycle state, schema version,
idempotency key and timestamps. Credentials remain in protected provisioner/backend
storage and are delivered only to authorized runtime components, never tool output.
A display name is not a container name, filesystem path or database endpoint.

Proposed provisioning operations are create, list/status and explicit recovery;
destructive deletion is a separate reviewed operation. Creation records a pending
allocation before touching infrastructure. Retries reuse the graph ID and storage;
readiness determines the transition to ready. A missing known volume or instance
requires explicit recovery instead of silently recreating an empty graph. Quotas
bound total instances, instances per owner, memory and disk consumption.

Authorization must occur before provisioning and again before returning access.
A shared service credential identifies the calling workload; it does not establish
user authority. A graph request must carry a verified principal-bound grant with
current revocation and permission checks. Do not copy the current Qdrant `/lease`
contract's caller-supplied `principal` field as sufficient graph authorization.

The base provisioner deployment manages Qdrant without Docker access. The graph
overlay explicitly adds Docker access for the constrained Neo4j lifecycle module
in this same service. It uses a pinned image and fixed
runtime template: server-generated names, dedicated managed volumes, internal
networks, no published ports, non-root execution and resource limits. Reject
caller-supplied images, mounts, commands, ports, URLs and paths. Restrict lifecycle
operations to resources recorded in the registry and carrying matching management
labels. Socket access grants substantial host authority even when mounted read-only;
that privilege expansion needs explicit deployment-policy coverage and isolated
runtime tests. Neither the agent nor the graph request broker receives it.

Keep the existing Qdrant API and deployment behavior unchanged while implementing
the graph backend. The shared provisioner centralizes lifecycle ownership; it does
not become the query proxy. Neo4j instance provisioning is implemented; see
[the lifecycle runbook](../SYSTEM.md) for its API, deployment
and validation.

## Proposed agent operations

| Operation | Contract |
| --- | --- |
| `graph_list` / `graph_create` | Discover authorized projects; request a graph with a server-generated ID and owner |
| `graph_schema` | Inspect the current ontology and version |
| `graph_plan_import` | Reference ingested asset IDs; propose types, keys, mappings and relationship rules |
| `graph_preview_import` | Validate source access and mappings; report prospective changes, ambiguity and rejected records |
| `graph_apply_import` | Apply a specific immutable plan after any required approval |
| `graph_query` | Query a selected authorized graph, beyond the fixed FinCEN query registry |
| `graph_plan_change` / `graph_apply_change` | Review and apply schema or relationship edits with version checks |

The create/list/status/recovery tools are implemented. The import and ontology
plan/apply contracts remain proposed. The existing
FinCEN operations remain useful regression fixtures, rather than the permanent
limit of the graph product.

## Authorization and input boundary

Keep the Rust broker as the enforcement point. Resolve graph IDs to private
operator-managed endpoints; callers never provide connection strings or secrets.
Owners, collaborators and readers receive distinct create/import/edit/read/share
permissions through the existing identity authority. The acting principal comes
from verified request context, not model arguments. Check both source-asset read
permission and destination-graph write permission, including again at job start.

Reuse dataset catalog asset IDs and receipts, but add an authorized resolver for
import jobs: a catalog row alone does not authorize access to bytes. Verify the
content hash, source revision and allowed session/project. Process dataset bytes
in the existing isolated execution environment. The broker accepts a bounded,
validated import plan, not arbitrary file paths, URLs, Python or Cypher writes.

Agent-side Neo4j compilation and CyVer diagnostics can improve proposed queries.
They do not establish authorization. The broker must independently enforce the
chosen read-query contract, selected graph, permitted procedures, transaction
limits and output bounds. General read Cypher needs a reviewed enforcement design;
it must not be enabled by removing the current registry check or by regex alone.
Writes initially use typed, parameterized operations compiled from validated plans.

## Import integrity

Bind each plan to the graph, ontology version, dataset hashes, mapping version,
author and expiry. Bind approval to that exact plan digest; changed inputs require
revalidation. Use deterministic entity keys and job idempotency keys. Never merge
entities on display names alone. Ambiguous matches remain unresolved for review.

Record source dataset/revision, row or document reference, import job, mapping
version and extraction method on imported facts. Keep source assertions distinct
from model-inferred relationships; inferred relationships carry their evidence and
review state. Conflicting source claims are preserved rather than overwritten.

Large imports are bounded asynchronous jobs. Use staging or explicit unpublished
job state so partially imported data is not presented as a completed graph.
Define retry, cancellation and publication behavior before exposing apply. Undo
must remove only changes owned by that import and respect later edits; do not
promise general rollback by deleting every entity touched by a job.

## First acceptance milestone

Use a small deterministic CSV fixture with two entity types and one relationship,
then enrich the same graph with a second dataset. Establish:

- Exact expected nodes, edges, properties and source references.
- Repeated import creates no duplicates.
- Invalid keys, types and missing endpoints produce an explicit rejection report.
- Another project's identity or source asset cannot be used.
- Stale or modified plans cannot be applied under an earlier approval.
- A failed or cancelled batch cannot appear as a completed import.
- Schema inspection and authorized queries work through the actual agent tools.

Run authorization and misuse tests in an isolated fixture environment. This work
excludes prompt-injection testing. Do not describe the authoring workflow as
available until those tool and service paths are implemented and exercised.
