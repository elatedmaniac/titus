# Approved dataset imports

Imports move staged session artifacts into an owned database, graph or collection through
an immutable plan, a digest-bound approval and a checkpointed durable operation. Nothing is
written to a destination before the approved plan executes.

## Sources

A source is a staged artifact inside a DS session workspace: `{"session": "<id>", "name":
"<file>"}`. The control plane resolves it through the DS session registry (the acting
principal must be a member of that session) and opens it descriptor-relative with symlinks
refused. Host paths are never accepted. Formats are inferred from the name or given
explicitly: `csv` (header row required), `jsonl`/`ndjson` (one object per line), and
`parquet` only when the control plane is built with the `parquet-imports` cargo feature
(primitive, UTF-8 and list columns; refused at plan time otherwise).

Bounds: 16 sources per plan, 2 GiB per source, 1,000,000 records per plan, 256 columns,
64 KiB per CSV field, 1 MiB per JSON line.

## Plan

`POST /v1/imports/plans` (task operation `import.plan`, Cedar `write` on the destination):

```json
{
  "destination": "<resource uuid>",
  "sources": [{"session": "s-abc", "name": "asset-0123456789abcdef.csv"}],
  "target": {
    "database":   {"table": "events", "columns": [{"name": "amount", "type": "numeric", "source": "Amount", "nullable": false}]},
    "graph":      {"nodes": [{"label": "Person", "key": "name", "properties": {"age": "age"}}],
                   "relationships": [{"type": "LIVES_IN", "from": {"label": "Person", "source": "name"}, "to": {"label": "City", "source": "city"}}]},
    "collection": {"vector": "embedding", "payload": {"title": "title"}}
  },
  "validation": {"required": ["title"], "max_rows": 100000, "max_rejected": 10}
}
```

Exactly one target key applies and must match the destination kind. The stored plan adds
each source's SHA-256 and byte size, the pre-scanned record count, the destination's
kind and revision, the parser version and the expected batch count. It is canonical JSON
(sorted keys, no whitespace) and `digest = sha256(canonical plan)`. Plans are immutable rows;
a changed mapping or source is a new plan.

Database targets create the table on first execution when it does not exist, with fixed
`record_id uuid PRIMARY KEY` and `provenance_plan uuid` columns plus the mapped columns
(types from the schema-plan allowlist). Graph targets `MERGE` nodes on `{key}` and set
`_provenance_plan`/`_record`; relationships `MATCH` both endpoints by key. Collection targets
need a pre-computed vector column (embedding runs outside this process) and set
`_provenance_plan` and `_record` in the payload.

## Approval

`POST /v1/imports/plans/{id}/approve` with `{"digest": "<64 hex>", "destination_revision":
N}` (operation `import.approve`, Cedar `write`). The digest must equal the stored digest
and the revision must equal the destination's current revision, otherwise 409. The approval
records the approver and time. A destination whose revision changed afterwards (sharing
changes, reconciliation) needs the same plan approved again; the plan and its record
identifiers do not change.

## Execution

`POST /v1/imports/plans/{id}/execute` with an `Idempotency-Key` submits a durable `write`
operation (`import_execute`) on the destination. The executor:

1. re-hashes every source and refuses the run (no effects) if any differ from the plan;
2. re-checks approval digest and destination revision;
3. streams records in batches (128 points, 200 graph rows, or up to 2000 SQL parameters);
4. compiles each batch to adapter commands (`collection_upsert`, `graph_mutate`,
   `database_mutate`) and runs them through the destination's adapter with the live
   dispatch recheck, so revoked authority or cancellation stops the next batch;
5. commits a checkpoint (`batch`, `records_done`, counts, rejected samples) only after the
   sink confirmed the batch.

Record identity is `UUIDv5(namespace = UUIDv5(OID, plan digest), name = row ordinal)`, so a
resumed run upserts the same records (`ON CONFLICT DO NOTHING`, Qdrant upsert, Cypher
`MERGE`) instead of duplicating them. An interrupted run leaves the destination in
`reconciliation_required` with the checkpoint intact; after reconciliation, re-approve and
execute again to resume from `records_done`. Cancellation is observed between batches:
confirmed batches stay, the result records `cancelled` with partial counts, and the
operation's result says `"effects": "checkpointed"`.

Validation failures (missing required columns, type coercion, invalid vectors or keys) skip
the record and are counted; up to 50 samples are kept. More than `max_rejected` rejections
fail the run. Counts record what each sink confirmed (rows, nodes, edges, points), never
what the source held. Atomicity is per batch where the backend supports transactions;
cross-datastore transactions are not promised.

## Status and cancellation

`GET /v1/imports/plans/{id}` (`import.inspect`) returns the plan, approval, latest
operation, checkpoint and result with a derived state: `planned`, `approved`, `running`,
`completed`, `completed_with_rejections`, `interrupted`, `cancelled`, `failed`.
`POST /v1/imports/plans/{id}/cancel` (`operations.cancel`) cancels the latest run.

## Agent tools and Discord

Agent tools: `import_plan`, `import_status`, `import_approve` (approval card shows plan id,
digest and destination), `import_execute` (approval-gated), `import_cancel`. All take the
destination `resource_id` because task grants are resource-scoped. The `/resources import`
Discord command passes only the plan id and digest; it must also supply the destination
resource id for the approval to be minted.

## Storage

Catalog tables `import_plans`, `import_approvals`, `import_runs`, `import_checkpoints` and
`import_results` live in the resource registry (`graphs/registry.sqlite3`), created on open.
