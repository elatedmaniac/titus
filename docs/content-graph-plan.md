# Research content graph: plan

Status: Phase 1 loaded, 2026-10-09. A second managed graph, `research-graph`, that links
the shared corpus by subject, CVE and extracted entities, and links what we ask
to what we hold. Separate from `security-cpg` (the harness's own code map).
Numbers below are from a read-only survey of the live registry, Qdrant and the
parsed markdown on 2026-10-10 (`scripts` in the scratchpad; rerun before
Phase 1 lands).

## Corpus profile

| Measure | Value |
|---|---|
| Documents (shared corpus `research-docs`) | 487; 12,380 chunks (median chunk ~0.9k chars); 4,144 pages; 134 MB originals, 15 MB parsed markdown; all 487 parsed |
| Private workspaces | 1 (own collection, 1 document); excluded from the graph |
| Second collection | `work-items` (41 points): ticket index, not corpus |
| By route in | feed poller 419 (86%), Discord 66, rag-mcp 1 |
| By source | BleepingComputer 312 · PortSwigger 45 · SEI 27 · Trail of Bits 26 · watchTowr 23 · Volexity 11 · arXiv 9 · Project Zero 7 · GitHub raw 7 · other 20 |
| By content type | markdown 297 · html 165 · pdf 18 · text 7 |
| Ingested | Aug 36 · Sep 356 · Oct 95 (2026); published dates cluster the same way, plus 11 older papers/books |
| Feeds admitted but not yet ingested | oss-security 529 items, rapid7 44, mssecurity 37, talos 36, crowdstrike 32, unit42 30, msrc 12 (0 ingested each) |

### Features present in the text (deterministic extraction over all 487)

| Feature | Coverage | Notes |
|---|---|---|
| CVE ids | 126 docs (26%); 1,578 distinct; **96 CVEs appear in ≥2 docs, 38 in ≥3** | Top: CVE-2026-88771/88772 (9 docs each, Citrix NetScaler), CVE-2026-3055 (8, watchTowr appliance series), CVE-2026-50751, -85102/85103 |
| Doc pairs sharing CVEs | 150 pairs share ≥1 CVE; 77 share ≥2 | the strongest hard-fact edge in the corpus |
| Vendor / theme dictionary (36 terms) | microsoft 167 · windows 152 · github 125 · malware 123 · zero-day 120 · phishing 85 · LLM/agent 74 · ransomware 71 · apple 59 · chrome 58 · breach 52 · supply chain 34 · citrix 27 · cisco 20 · docker 16 · mcp 16 | |
| Threat actors (name list) | ShinyHunters 18 · Clop 10 · Qilin 8 · APT29 5 · Medusa 5 · APT28 4 · Lazarus 4 | |
| Doc pairs sharing ≥3 entities | 263 (29 share ≥5), excluding entities in >80 docs | |
| CWE / ATT&CK | CWE in 4 docs (5 ids); ATT&CK in 2 docs (4 ids) | too sparse to be an edge; keep as optional properties |
| arXiv / DOI | 15 docs cite arXiv ids (185 distinct); 33 cite DOIs | `CITES` edges, mostly from the 9 arXiv papers and SEI/ToB posts |
| Authors | 12 docs carry author metadata (arXiv) | `Person` nodes only where metadata exists |
| Outbound domains | github.com 95 · x.com 46 · learn.microsoft.com 23 · doi.org 28 | trackers (specopssoft, activestate, hubs.li, tokencore) must be stop-listed |
| No feature at all | 58 docs (12%) | books/papers/long-form; embedding topics cover these |

Headings are weak subject signals in this corpus: the most frequent are feed
boilerplate ("Related articles", "You may also like", "Cite this post").
Titles plus the first body paragraphs are the usable text.

### Subject pre-clusters (keyword rules over title + headings + themes)

| Cluster | Docs | Example |
|---|---|---|
| Vulnerabilities & patches (CVE) | 221 | Citrix NetScaler zero-days; Android ITW DNG exploit |
| Malware & threat intelligence | 134 | Russian actor spoofs European invitations |
| LLM / agent security | 127 | Frontier LLM container sandbox escape; MCP posts |
| Browser & web security research | 116 | PortSwigger desync / cache research |
| Phishing, credential & identity | 102 | MFA account-recovery attacks |
| Cloud, containers & infrastructure | 79 | |
| Policy, law & governance | 77 | disclosure policy, CISA orders |
| Data breaches & disclosures | 77 | |
| Ransomware & extortion | 76 | ShinyHunters, Clop, Qilin |
| Memory safety, Rust & systems | 59 | Cedar, fuzzing |
| Supply chain & package ecosystems | 37 | npm, GitHub Actions |
| Software engineering & SEI practice | 26 | |
| Data science & statistics | 10 | ISLR, ESLII, forecasting texts |

68 docs (14%) match no rule; 303 match more than one. Rules are a bootstrap
only: Phase 2 replaces them with embedding clusters named by the local model,
which also covers the 58 feature-less long-form documents.

### What we ask, and whether the corpus can answer

The 60 ticket texts (summaries, exit criteria, notes) contain **no CVE ids**.
Linkability by keyword:

| Question (ticket) | Linkable docs |
|---|---|
| Linux CVE population trends (WI-0003/4/5) | 42 (kernel, Linux, CVE) |
| Adoption thresholds: stars/downloads (WI-0011) | 127 (GitHub/npm/PyPI heavy, mostly incidental) |
| Topic graph (WI-0007) | 6 |
| Iran–Israel waves (WI-0008) | 1 |
| GISTEMP climate, bankruptcy filings, housing prices, async poller | 0 each |

So roughly half of the questions asked so far are about data the corpus does
not hold; the graph's `Question` side is valuable mainly for showing that gap
and for trends in what is asked, not for answering those questions.

## Graph schema

```mermaid
graph LR
    S[Source<br/>key, name, kind] -->|FROM_SOURCE| D[Document<br/>doc_id, title, url, content_type,<br/>published_at, ingested_at, pages, chunks]
    D -->|MENTIONS {count, pages}| E[Entity<br/>id, kind: cve, cwe, technique,<br/>vendor, actor, paper, domain, person]
    D -->|ABOUT {weight, method}| T[Topic<br/>id, label, method: rule or cluster]
    D -->|RELATED_TO {basis, score}| D
    D -->|CITES {ref}| E
    Q[Question<br/>id, text, ticket, asked_at] -->|ASKED {at}| T
    Q -->|ASKED {at}| E
```

Nodes:

| Label | Key | Properties |
|---|---|---|
| `Document` | `doc_id` (registry) | title, url, source_name, content_type, published_at, ingested_at, pages, chunks |
| `Source` | `key` | name, kind (feed, discord, arxiv, upload) |
| `Entity` | `id` (e.g. `cve:CVE-2026-88771`, `vendor:citrix`, `actor:qilin`, `paper:2403.04651`, `domain:learn.microsoft.com`) | kind, label |
| `Topic` | `id` | label, method (`rule` now, `cluster` in Phase 2), size |
| `Question` | `id` (ticket id + event seq) | text (≤300 chars), ticket, asked_at |

No `Chunk` nodes: chunk-level retrieval stays in Qdrant; `MENTIONS.pages`
carries where in the document an entity appears so the agent can go from an
edge back to `rag_read_document`.

Relationships:

| Type | From → To | Properties |
|---|---|---|
| `FROM_SOURCE` | Document → Source | |
| `MENTIONS` | Document → Entity | count, pages (list) |
| `ABOUT` | Document → Topic | weight (0–1), method |
| `RELATED_TO` | Document → Document | basis (`shared_cves`, `shared_entities`, `embedding`), score, shared (list of entity ids) |
| `CITES` | Document → Entity{kind: paper} | ref (arXiv id or DOI) |
| `ASKED` | Question → Topic / Entity | at |

`RELATED_TO` is written only above thresholds (≥2 shared CVEs, ≥3 shared
entities excluding entities present in >80 docs, or embedding cosine ≥0.85),
so the graph stays sparse: ~77 CVE edges and ~263 entity edges today.

## Extraction pipeline

1. **Deterministic pass (no model).** Over parsed markdown: CVE/CWE/ATT&CK
   regexes, the vendor/theme and actor dictionaries (kept in one YAML with a
   stop-list for tracker domains), arXiv ids/DOIs, outbound domains, title and
   first-paragraph text. Emits `documents.jsonl`, `sources.jsonl`,
   `entities.jsonl`, `mentions.jsonl`, `related.jsonl`, `cites.jsonl`. Runs in
   seconds for 487 docs; idempotent by `doc_id` and incremental on new ingests
   (feed poller already knows which items are new).
2. **Topics by embedding clusters.** Use the existing `BAAI/bge-base-en-v1.5`
   vectors already in Qdrant (mean of a document's chunk vectors, or title +
   first chunk), cluster (HDBSCAN or agglomerative, ~12–20 clusters), and have
   the local model name each cluster from its 10 nearest titles: one call per
   cluster, ~20 calls, negligible. Emits `topics.jsonl` and `about.jsonl` with
   the cluster membership weight. Rule clusters remain as a second `method` for
   comparison.
3. **Optional per-chunk LLM tagging** (entities the dictionaries miss:
   products, techniques in prose). 12,380 chunks × ~150 output tokens at
   ~38 tok/s ≈ 13.5 hours of inference, plus input at ~1k tokens per call; only
   worth running on the 58 feature-less documents (≈1,500 chunks, ~1.6 h) if
   Phase 2 topics prove too coarse.
4. **Questions.** From `work_events` (summary, exit_criteria, note, log text)
   and the routing-eval prompts: same deterministic pass, plus assignment to
   the nearest topic by embedding. Writes `questions.jsonl`, `asked.jsonl`.

## Loading

Same path as the code-property graph: records are staged into a DS session
and loaded through approved import plans (`/resources import`), one plan per
record set, into a new managed graph `research-graph` created with
`/resources create`. Record shapes mirror `security/joern/results/graph`:
node files carry a `key` column plus properties; edge files carry `from`/`to`
keys plus properties, with node maps on both endpoints so a late-arriving
edge never fails for a missing node. Order: documents+sources → entities →
mentions/cites → topics/about → related → questions/asked. Re-runs upsert
(import ids are `UUIDv5(plan digest, row)`), so a nightly incremental load is
seven small plans; approval stays human (the digest flow) until the import
path grows an "approve re-runs of this exact plan shape" rule.

## Agent integration

The graph tools are already in the `graph` domain of the tiered surface; the
agent loads them with `load_tools("graph")`. A short system-prompt line points
it at `research-graph` for "related", "what else", "trend" and "since"
questions, with `rag_search` staying the entry point for content. Starter
queries (all read-only, `graph_query`):

```cypher
// 1. Documents related to this one by shared CVEs, strongest first
MATCH (d:Document {doc_id:$id})-[r:RELATED_TO {basis:'shared_cves'}]-(o:Document)
RETURN o.title, o.source_name, r.shared, r.score ORDER BY r.score DESC LIMIT 10;

// 2. Everything we hold on a CVE, with pages, for rag_read_document
MATCH (d:Document)-[m:MENTIONS]->(e:Entity {id:$cve})
RETURN d.doc_id, d.title, m.pages, d.published_at ORDER BY d.published_at DESC;

// 3. Bridge documents between two topics
MATCH (a:Topic {label:$t1})<-[:ABOUT]-(d:Document)-[:ABOUT]->(b:Topic {label:$t2})
RETURN d.title, d.doc_id ORDER BY d.published_at DESC LIMIT 10;

// 4. What is new in a topic since a date
MATCH (d:Document)-[:ABOUT]->(t:Topic {label:$t}) WHERE d.ingested_at > $since
RETURN d.title, d.source_name, d.ingested_at ORDER BY d.ingested_at DESC;

// 5. Topic trend by ingestion month
MATCH (d:Document)-[:ABOUT]->(t:Topic)
RETURN t.label, substring(d.ingested_at,0,7) AS month, count(*) AS docs
ORDER BY t.label, month;

// 6. Actors and the CVEs they are tied to in the same documents
MATCH (a:Entity {kind:'actor'})<-[:MENTIONS]-(d:Document)-[:MENTIONS]->(c:Entity {kind:'cve'})
RETURN a.label, c.id, count(d) AS docs ORDER BY docs DESC LIMIT 20;

// 7. Questions asked about topics we hold nothing on
MATCH (q:Question)-[:ASKED]->(t:Topic) WHERE NOT (t)<-[:ABOUT]-(:Document)
RETURN t.label, count(q) AS asks ORDER BY asks DESC;

// 8. Sources that carry a topic, to decide which feeds to enable
MATCH (s:Source)<-[:FROM_SOURCE]-(d:Document)-[:ABOUT]->(t:Topic {label:$t})
RETURN s.name, count(d) ORDER BY count(d) DESC;
```

## Evaluation

- **Retrieval:** 10 held-out questions with known relevant documents (drawn
  from the CVE and actor clusters, e.g. "what do we hold on the Citrix
  NetScaler zero-days", "which Qilin incidents overlap with Clop"). Compare
  `rag_search` alone against `rag_search` + graph expansion (queries 1–2) on
  recall@10 of relevant `doc_id`s and on tokens per turn (the bot counters
  already report both).
- **Trends:** query 5 per topic against feed `published_at` and `items`
  counts in `feeds.db`; the monthly shapes must agree (Sep 249 / Oct 91
  published; Sep 356 / Oct 95 ingested).
- **Topic quality:** a 50-document sample hand-labelled against the Phase 2
  clusters before any model tagging is funded.
- **Gap report:** query 7 should reproduce the survey finding that climate,
  bankruptcy and housing questions have no corpus support.

## Privacy

Only the shared corpus (`research-docs`) and the public ticket store are
read. Private workspaces (1 today) are never extracted. `Question.text` is
capped at 300 characters and holds ticket text, not Discord messages;
requester emails and Discord ids are not loaded. Entity `person` nodes come
only from published author metadata.

## Phase 1 tooling (`research-graph/`)

Everything the survey did by hand is now a config-driven script, so a new
topic or data source is a JSON edit, not code:

| File | Role |
|---|---|
| `features.json` | entity extractors: `regex` (CVE, CWE, ATT&CK, arXiv, DOI), `dictionary` (vendor, theme, actor; canonical → aliases), `url-domain` (with tracker stoplist), `metadata` (arXiv id, authors); RELATED_TO thresholds |
| `topics.json` | 13 rule topics as keyword sets; title/heading weights, `min_hits`, heading stoplist |
| `extract.py` | reads the docling registry + parsed markdown, writes 8 JSONL record sets + `stats.json`; stdlib only, deterministic, `--stats` |
| `import_targets.py` | the control-plane import `target` per record set and the load order → `targets.json` |
| `tests/test_extract.py` | synthetic corpus: normalisation, stoplists, related edges, topic weights, determinism, config-only extension, target/column agreement (`scripts/test.sh cross`) |

```
bash scripts/test.sh content-graph stats          # extract inside docling-ingest -> research-graph/out/
bash scripts/test.sh content-graph stage --session <thread>
bash scripts/test.sh content-graph plan  --session <thread> --graph <research-graph id>
# approve the 8 plans in Discord: /resources import
bash scripts/test.sh content-graph execute --session <thread> --graph <id> --plan <id> ...
bash scripts/test.sh content-graph clean --session <thread>
```

First real run (487 docs) against the survey: docs with CVE 130 (survey 126),
distinct CVEs 1,589 (1,578), CVEs in ≥2 docs 94 (96), in ≥3 docs 39 (38),
pairs sharing a CVE 157 (150), ≥2 CVEs 80 (77). Pairs sharing ≥3 entities:
1,544 against the survey's 263 — the dictionaries are broader than the survey's
and the 80-doc "common" cutoff admits themes that sit in 60–80 docs; raise
`shared_entities_min` or lower `common_entity_max_docs` in `features.json` if
the `RELATED_TO` fan-out is too wide once the graph is queried. Topics: 453/487
docs match a rule topic (34 none, down from 68), 358 match more than one, so
`ABOUT.weight` matters; 18 docs have no feature at all (survey 58). Record sets:
documents 487, sources 9, entities 3,019, mentions 6,676, topics 13, about
1,539, related 1,701, cites 238.

## Rollout

| Phase | Scope | Effort |
|---|---|---|
| 1 | **Done (loaded 2026-10-09; see Result below).** Deterministic extraction (`research-graph/extract.py`, config in `features.json` / `topics.json`), rule topics, generic loader `discord-bot/evals/load_graph_records.py`, `scripts/test.sh content-graph …`; `research-graph` created in Discord and loaded via import plans, queries 1–2 and 6 verified against the survey numbers | 1 day |
| 2 | Embedding clusters from Qdrant vectors, model-named topics, `ABOUT`/trend queries, 50-doc topic check | 1 day |
| 3 | Question side from tickets + evals, gap and trend reports, agent prompt line, retrieval evaluation | ½ day |
| 4 | Incremental nightly load from the feed poller; enable the dormant high-volume feeds (oss-security 529 items) once trends are readable; optional per-chunk tagging for feature-less docs | ½ day + inference time |

Phase 1 alone gives the agent the two hardest-to-get-from-vectors answers:
"what else do we hold on this CVE" and "which documents share these
vulnerabilities", over 126 CVE-bearing documents and 1,578 CVEs.

## Result (Phase 1, loaded 2026-10-09)

`research-graph` (`500e55ea-895b-427a-bce1-9ff6263ec312`, revision 4) after
eight import plans, each completed with `rejected: 0`:

| Nodes | | Relationships | |
|---|---|---|---|
| Document | 487 | MENTIONS | 6,676 |
| Entity | 3,019 | RELATED_TO | 1,679 (`shared_entities` 1,544, `shared_cves` 135) |
| Topic | 13 | ABOUT | 1,539 |
| Source | 9 | FROM_SOURCE | 487 |
| | | CITES | 238 |

Property names as loaded: `Entity {kind, label, key}`, `Topic {label, key, size,
method}`, `Document {title, url, published_at, ingested_at, source_name, chunks,
pages, via}`, `RELATED_TO {basis, shared, score}`.

Starter queries that worked:

```cypher
// what else do we hold on a CVE family: most-shared CVEs
MATCH (d:Document)-[:MENTIONS]->(e:Entity {kind:"cve"})
WITH e, count(DISTINCT d) AS docs WHERE docs > 1
RETURN e.label AS cve, docs ORDER BY docs DESC;
// -> CVE-2026-88771/88772 in 9 docs (Citrix NetScaler), CVE-2026-3055 in 8

// documents that share vulnerabilities
MATCH (a:Document)-[r:RELATED_TO {basis:"shared_cves"}]->(b:Document)
RETURN a.title, b.title, r.shared ORDER BY r.score DESC;

// topic volume by month
MATCH (d:Document)-[:ABOUT]->(t:Topic)
WITH t.label AS topic, substring(toString(d.published_at),0,7) AS month, count(*) AS n
RETURN month, topic, n ORDER BY month DESC, n DESC;
// -> 2026-10: Vulnerabilities & patches 42, Data breaches 33, Policy 27, Malware 24 ...
```

Known rough edges, for Phase 2: `RELATED_TO` is emitted in both directions
(a->b and b->a), so pair counts read double; 22 of 1,701 related records merged
into existing edges; the same story ingested from two feeds appears as two
`Document`s with identical titles and a `RELATED_TO` between them (a
near-duplicate detector belongs in extraction, not the graph). `published_at`
is a string, so month bucketing is `substring`, not `date()`.
