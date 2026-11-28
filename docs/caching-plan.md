# Caching for external data sources: options and decision

<!-- kind: history -->

> Built: the upstream cache is `discord-bot/app/upstream_cache.py`; its gates and the cached tools are in [SYSTEM.md](SYSTEM.md). The options and measurements below are the record of how it was chosen.

Status: draft, 2026-10-08. Sources: `scratchpad/caching-manifest.md` (10 claims,
verifier not run). Scope: the bot's upstream tool calls and the inference
prefix; not the RAG vector store.

## What we have today

| Source | Cadence of change | Response size | Scope | Cache today |
|---|---|---|---|---|
| QuiverQuant live sets | daily disclosures | 5k-20k rows per call, 25 shown | public, our key | none |
| QuiverQuant per-ticker history | daily | 60-1.2k rows | public | none |
| Tavily search / extract | minutes-hours | small | public, metered per call | none |
| `data_api_get` registries (PyPI, npm, GitHub, Docker Hub) | hourly-daily | small | public | none |
| NVD per-CVE, EPSS | NVD continuous, EPSS daily | small | public, rate-limited | none |
| KEV, ATT&CK bulk | daily / per release | MB | public | in-memory, 6 h |
| arXiv API, HF/Kaggle metadata | immutable by id; listings daily | small | public | none |
| Control-plane catalog | on revision | small | per principal | in-memory, 60 s |
| ds-kernel limits | rare | tiny | service | in-memory, 10 min |
| docling RAG, graph, tickets, DS sessions | per write | varies | **principal-scoped, task-granted** | must not be shared |
| llama.cpp prefix (system + tools) | per deploy / per domain load | ~13.5k tokens | one slot (`LLAMA_PARALLEL=1`) | KV cache, evicted by the next conversation |

## Strategies considered

```mermaid
flowchart LR
    Q[tool call] --> K{key}
    K -->|exact args + source| E[exact-match<br/>per-source TTL]
    K -->|embedding similarity| S[semantic]
    E --> A[Age in result]
    E --> SWR[stale-while-revalidate<br/>stale-if-error]
    E --> N[negative cache]
    E --> C[coalesce in-flight]
    S -.->|wrong-context hits,<br/>collision attacks| X[rejected]
```

**Semantic caching (GPTCache-style)** — rejected. The literature is consistent
that similarity keys return answers "from a different operational context"
when queries differ only in a parameter (ticker, date window, CVE), capping
hit-decision F1 near 0.64 even with context-aware variants (arXiv:2605.20630,
2403.02694, 2506.22791), and that crafted collisions hijack tool invocations at
~90% (arXiv:2601.23088). Our calls are structured: the model already
canonicalises to `(dataset, ticker, limit)`, `(url, fields)`, `(cve)`. There is
nothing for similarity to add and a lot for it to get wrong.

**Exact-match, per-source TTL (RFC 9111 model)** — adopted. Key =
`(tool, canonical args, principal-scope)`; disclose `Age`; serve stale while
revalidating and on upstream error (RFC 5861) so a flaky NVD or a 429 from
QuiverQuant does not turn into a refusal mid-turn; cache negatives ("no rows
for X", HTTP 404) with a short TTL (RFC 2308); coalesce concurrent identical
calls (singleflight) because the SDK's concurrent tool executor fires parallel
batches.

**State-aware keys** — adopted only where it applies. Tool outputs that depend
on prior calls in the same session (ds-kernel `run_python`, `dataset_profile`
on staged files, graph queries after writes) are never cached by arguments
alone (arXiv:2602.10986); those stay uncached. Everything in the table marked
public is pure in its arguments.

**Provider / KV prefix caching** — already the largest lever and the one most
easily broken. Prefix order is tools → system → messages, so any change to the
tool list or system text invalidates everything after it (Anthropic docs;
arXiv:2601.06007 measures 41-80% savings on long agentic tasks when the prefix
is stable). Two consequences for us: the ticket block appended to the system
prompt per message is a prefix change on every ticketed conversation and
should move to the first user message; and under `tiered`, a domain load is an
intentional prefix change mid-turn, which is fine once per message but argues
for pre-loading when the domain is known.

**Tiered memory → SQLite → shared store** — defer. No primary source measured
it for agents, there is one bot process, and SQLite is already the durable
store for feeds. Start with one SQLite table; the egress gateway is where a
shared tier would live if a second consumer appears.

## Decision

One cache, `app/upstream_cache.py`, SQLite in the feed volume:

```
key (tool, args_hash, scope)   value bytes   fetched_at   expires_at   etag   negative
```

| Source | TTL | stale-while-revalidate | stale-if-error | negative TTL | scope |
|---|---|---|---|---|---|
| QuiverQuant live | 6 h | 24 h | 72 h | 1 h | shared |
| QuiverQuant history | 24 h | 72 h | 7 d | 1 h | shared |
| Tavily search | 1 h (model may pass `fresh`) | 6 h | 24 h | 10 min | shared |
| Tavily extract (by URL) | 24 h | 7 d | 7 d | 1 h | shared |
| `data_api_get` | 1 h | 6 h | 24 h | 10 min | shared |
| NVD per-CVE | 24 h | 7 d | 7 d | 1 h | shared |
| EPSS | 24 h | 48 h | 7 d | 1 h | shared |
| KEV, ATT&CK (replace the ad-hoc dicts) | 6 h | 24 h | 7 d | - | shared |
| arXiv by id, HF/Kaggle by ref | 7 d | 30 d | 30 d | 1 h | shared |
| listings/searches (arXiv, HF, Kaggle) | 1 h | 6 h | 24 h | 10 min | shared |
| catalog, ds-kernel limits | as today | - | - | - | principal / service |
| docling, graph, tickets, DS sessions, browser | **no cache** | | | | |

Rules:
1. Every cached result is rendered with `retrieved <fetched_at> · age <N>` in
   the line the model cites, and `stale` when served past `expires_at`, so the
   provenance check and the answer both carry the real timestamp. Stale tool
   values are a named failure mode (arXiv:2607.11098); the fix is disclosure,
   not hiding.
2. Shared scope only for sources whose key is ours and whose data is not about
   the caller. Anything task-granted or `Authorization`-bearing per principal is
   `no-store` (RFC 9111 §3.5), and the key includes every input that changes
   the response (no unkeyed inputs: host, path, query, selected fields).
3. The model can force a refetch (`fresh=true`) on search-type tools only;
   disclosure data does not need it.
4. Coalescing: one in-flight fetch per key; duplicates await it.
5. Size: store the upstream body once (QuiverQuant live sets are MB), not the
   rendered text; `limit`/`fields` are applied on read so one fetch serves many
   shapes.

## Expected effect

- QuiverQuant: a research turn that calls `quiver_data` three times with
  different tickers makes one live fetch per dataset per 6 h instead of three
  multi-MB downloads; per-ticker history is served from the live set when the
  ticker filter matches.
- Tavily: repeated `web_search` on the same query (retries, follow-ups in the
  same thread, eval runs) stops being billed.
- NVD: the 45 s timeouts and 429s stop surfacing as tool failures; `threat_*`
  turns become deterministic within a day.
- Inference: moving the ticket block out of the system prompt keeps the
  ~13.5k prefix cached across messages of one conversation; the single slot
  still evicts it across conversations, which only `LLAMA_PARALLEL>1` (with a
  smaller per-slot context) fixes.

## Evaluation

- Counters: `discord_bot_upstream_cache_total{tool,outcome=hit|stale|miss|negative|coalesced}`
  and `discord_bot_upstream_seconds_saved_total`.
- Replay the routing eval twice back to back; second run's wall time and
  Tavily call count are the headline numbers.
- Probe staleness disclosure: a cached `quiver_data` answer must cite the
  original `retrieved` stamp and an `age`.
- Rollback: `DISCORD_UPSTREAM_CACHE=off`.

## Done

- 2026-10-08: `app/upstream_cache.py` (SQLite in the feed volume, policies
  `quiver_live`/`quiver_history`, stale-while-revalidate, stale-if-error,
  negatives, coalescing, `DISCORD_UPSTREAM_CACHE=off` rollback) and
  `quiver_data` on it with `fresh`. Live probe: concurrent identical calls made
  one upstream fetch; a later call answered `retrieved … · age 16s`.
  `/metrics`: `discord_bot_upstream_cache_total{tool,outcome}`.

## Prompt cache reuse on llama.cpp (2026-10-31)

llama.cpp keeps the KV prefix of the last request in each slot, and we run one slot, so a
thread's consecutive turns reuse the static prefix (system prompt and tool specs) for free
and every switch between conversations (an unattended run and the owner's thread) reprocesses
the prefix: a 9,005-token prompt at about 1,500 tokens a second, six seconds. The launcher can
pass `--cache-reuse N` (`LLAMA_CACHE_REUSE`), which reuses matching KV chunks by shifting even
when an earlier part of the prompt changed, so compacting or pruning old tool results would no
longer re-process everything after them. **Tried and found unavailable for this model:** the
server logs `cache_reuse is not supported by this context, it will be disabled` at load, because
Qwen3.8's hybrid-attention memory cannot shift. The default is 0; the plumbing stays for a model
with a plain KV cache. What remains: the prefix cache itself (already on), keeping the static
prefix static (tiered tools), and keeping compaction at the tail of the prompt. Considered and
not taken: a second slot (`LLAMA_PARALLEL=2`) halves each slot's context to 20,480, which the
investigation runs exceed; `--slot-save-path` with save and restore per thread needs gateway
code and disk per snapshot, and would be the way to stop the switch cost if it matters enough.

The other half of "repeat lookups" is the fact store (goals.md, "Facts and lookups persist
across runs"): the response cache already makes a repeat lookup free upstream, the store makes
it unnecessary in the first place.

## Order of work

1. `upstream_cache.py` + `quiver_data` (largest payloads, simplest keys).
2. `web_search`/`web_fetch` (money), with `fresh`.
3. NVD/EPSS/KEV/ATT&CK onto the same table, deleting the ad-hoc dicts.
4. Ticket block out of the system prompt (prefix stability), measured with the
   token counters.
5. Registries, arXiv, HF/Kaggle.
