# Tiered tool surface: plan and evaluation

<!-- kind: history -->

> Built: the tiered surface is `discord-bot/app/tool_provider.py` (the `flat|tiered` gate in [SYSTEM.md](SYSTEM.md)). The baseline and evaluation below are the record of how it was chosen.

Status: draft, 2026-10-07. Scope is the Discord bot only; the control plane
(catalog, approvals, Cedar) is unchanged.

## Baseline (measured 2026-10-07)

Source: `docker logs llama-cpp` (since restart 00:11 UTC, 1,140 model calls) and
Prometheus `llamacpp:*` over 7 days. Bot-side token metrics do not exist yet.

| Measure | Value |
|---|---|
| Clean probe: one "reply OK" turn via the MCP bridge, no history, no tool call | **13,980 tokens** context on its single model call; 520 uncached |
| Fixed prefix (system prompt + ticket block + tool schemas) | **~13.5k tokens**, every model call, every turn |
| Context at end of call, all calls | p50 8.5k, p90 13.3k, max 28.4k |
| Uncached prompt tokens per call | p50 648, p90 4.2k, mean 1.7k |
| 7-day totals | 276k uncached prompt tokens, 12.7k generated |
| Tool surface (static count) | 63 tools when every backend is configured (`build_tools`, admin tier); ~9k+ tokens of schema |
| System prompt | ~2.3k tokens (`agent.SYSTEM`) |

Two things the numbers say. The KV cache absorbs most of the *cost* of the
prefix (the probe paid for 520 of 13,980), so the win from a smaller surface is
mainly attention quality and headroom, not prompt-processing time -- until the
cache misses (slot eviction, prefix change from the ticket block, concurrent
users), when the full 13.5k is repaid. And strands re-sends the whole registry
on every model call inside a turn (`event_loop.py:157`), so a 6-call research
turn carries the surface six times.

## Design

```mermaid
flowchart LR
    M[message] --> B[_build: core surface]
    B --> C{model}
    C -->|calls load_tools domain| R[tool_registry.process_tools]
    R --> C
    C -->|calls domain tool| G[GatedToolExecutor + catalog/approval checks]
    P[pre-load heuristics<br/>channel, ticket domain, attachment] --> B
```

Core surface (always loaded, ~10 tools, target <= 2.5k tokens): `rag_search`,
`rag_read_document`, `web_fetch`, `web_search`, `ticket_start/log/handoff/recall`,
`load_tools`. Everything else is a domain, loaded on demand:

| Domain | Today's list | Notes |
|---|---|---|
| `corpus` | rest of `_RAG` (ingest, list, delete, arxiv) | ingest tools stay gated by catalog/approvals |
| `datasets` | `dataset_*`, `data_api_get` | collapse `dataset_fetch/forecast/trend` into one tool with `action` enum |
| `compute` | `_DS` | `run_python` schema is the largest single tool; trim its description |
| `graph` | `_GRAPH`, `_GRAPH_PROVISIONING`, `_RESOURCE_TOOLS` | approvals bind at call time, unaffected by load time |
| `markets` | `_MARKETS` (`quiver_data`, QuiverQuant) | first tool added through the provider; key via pass `strands/QUIVERQUANT_API_KEY` |
| `intel` | `_INTEL` | collapse `threat_lookup/export` |
| `browser` | `_BROWSER` | |

`load_tools(domain)` is an ordinary tool whose description is the one-line-per-
domain index; that index is the router. For a llama.cpp-hosted model a 6-way
enum is a more reliable decision than retrieval over 50 descriptions (see the
small-model result in `tool-routing-manifest.md`, claim 7).

### Mechanism: a catalog `ToolProvider`

Decision (2026-10-07): the catalog is loaded through strands' public
`ToolProvider` interface (`load_tools(**kwargs) -> Sequence[AgentTool]`,
`cleanup()`), the same one `MCPClient` implements. Considered and rejected for
now: plugins (register at construction, so no lazy loading on their own, and
they pull tool definitions back into Python classes); `InvokeModelStage`
middleware (cleanest per-call filter, but `strands._middleware` is private with
no `Agent(middleware=)` parameter); a router Graph of specialist agents (best at
large scale, but two model calls per routed turn on a 38 tok/s local model and
every single-agent guard -- approvals, `GatedToolExecutor`, `_LoopGuard`, run
budgets, the ticket block -- would need re-plumbing per node). The provider is
designed so a Graph later changes who calls it, not what it is.

```mermaid
flowchart TB
    DS[(control-plane<br/>tools/datastore.json<br/>+ domain field)] --> CP[control-plane /tools catalog]
    CP -->|fetch, revision| CTP[CatalogToolProvider<br/>load_tools domain=...]
    MCP[MCPClient per external server<br/>prefix + tool_filters] --> CTP
    CTP -->|_as_tool adapters| REG[agent.tool_registry]
    LT[load_tools tool] --> CTP
    PRE[pre-load heuristics] --> CTP
```

- `CatalogToolProvider.load_tools(domain=..., tier=..., role=...)` returns the
  `AgentTool`s for one domain: catalog specs for catalog tools (pinned
  descriptions; the shadow/drift comparison moves inside), bot-local specs for
  the rest, after `tier_allows`/`role_allows`/`access_denial`/`tool_enabled`.
  `domain=None` returns the flat surface (everything), `domain="core"` the core set.
- External MCP servers are registered as domains: one `MCPClient(prefix=,
  tool_filters=)` each, wrapped by the provider so they load through the same
  path and never enter the core surface.
- `load_tools` (the model-facing tool) and the pre-load list both call the
  provider and hand the result to `agent.tool_registry.process_tools()`.
  Domains are per-message state. Discord history reaches the agent as plain
  text (`_messages`), so there are no prior `toolUse`s to replay; pre-loading
  is the `tool_surface_preload` setting (comma-separated domains), with
  channel/ticket heuristics deferred until the eval says the model needs them.
- `tools.build_tools(tier)` survives only as `provider.load_tools(domain=None)`
  + every domain, for `flat` mode and `/metrics`.

## Changes

1. `discord-bot/app/tool_provider.py` (new): `CatalogToolProvider` as above;
   `DOMAINS` index (name -> one-line summary) read from the catalog's `domain`
   field with the bot-local groups as fallback; the `load_tools` spec.
2. `discord-bot/app/tools.py`
   - Tag each existing group with its domain; `build_tools` delegates to the
     provider. Consolidate `dataset_fetch/forecast/trend` -> `dataset(action=)`
     and `threat_lookup/export` -> `threat(action=)`.
3. `discord-bot/app/agent.py`
   - `_build`: `tiered` offers `provider.load_tools(domain=None)` plus any
     pre-loaded domains; `flat` offers everything (byte-identical to today).
   - `load_tools` handler (via `ToolContext.agent`) loads one domain; at most
     two per message (`MAX_LOADS`), tracked in `invocation_state`.
4. `discord-bot/app/tool_catalog.py` / `control-plane/tools/datastore.json`
   - `domain` per catalog tool; `surface()`'s compare logic moves into the
     provider; shadow mode compares domain membership too.
5. `discord-bot/app/config.py`: `tool_surface: Literal["flat", "tiered"]`
   (default `flat`), `tool_surface_preload: bool`.
6. System prompt: two sentences on when to call `load_tools`; per-tool
   guidance that only applies inside a domain moves to that domain's
   descriptions.
7. Tests: `tests/boot/tool_provider_test.py` (core set fixed and under budget;
   each domain loads exactly its tools; catalog gating still applies after a
   load; MCP domain goes through the same path; history replay loads domains;
   `flat` equals today's list). Existing `tool_catalog_test.py` moves its
   shadow assertions to the provider.

Not changing: control plane, approvals, Cedar, `GatedToolExecutor`, the
`_as_tool` adapter.

Done so far (all deployed 2026-10-07, default still `flat`):
- `4b1632a` bot-side token counters; routing eval reports input tokens.
- `521c260` / `281feea` `CatalogToolProvider`, flat parity verified live
  (13,979-token probe, 63 tools), fails closed without a tier.
- `tool_surface: tiered` flag: core + `load_tools` router, `tool_surface_preload`,
  `TIERED_GUIDANCE` in the system prompt, `tests/boot/tool_surface_test.py`.
- `quiver_data` (QuiverQuant) as the `markets` domain: congress/senate/house
  trading, lobbying, government contracts, off-exchange volume, flights; the
  plan does not include insiders, wallstreetbets, twitter, patents or per-ticker
  flights. Operator tier, research role, `tests/boot/quiver_test.py`.

## Evaluation plan

### Metrics

| Metric | Source | Baseline | Target |
|---|---|---|---|
| Prefix tokens on first model call (no history) | llama-cpp log `n_tokens` on the probe turn | 13,980 | <= 6,000 |
| Context per model call, p50 / p90 | llama-cpp log | 8.5k / 13.3k | -40% / -30% |
| Uncached prompt tokens per turn | llama-cpp log, Prometheus `prompt_tokens_total` | mean 1.7k per call | not worse (cache-miss cost falls with prefix) |
| Input tokens per turn (bot-side) | new counter `discord_bot_model_input_tokens_total` from `accumulated_usage` | none today | reported |
| Routing: correct domain loaded on first `load_tools` | prompt set below | n/a (flat) | >= 90% |
| Extra round-trips: turns with >1 `load_tools` call | bot log | 0 | <= 10% of tool-using turns |
| Task success on the existing live suites | `discord-bot/tests/live`, `control-plane/tests/live` | all pass | all pass |
| Wall time per turn, p50 | bot `run` timing | record first | not worse |

### Prompt set

`discord-bot/evals/eval_routing.py` `CASES` (already the routing harness; now also reports input tokens): grow to ~40 prompts, each labelled with the
expected domain(s) and the expected first tool, 5-7 per domain plus 6 that need
no domain (core only) and 4 that need two domains. Drawn from real tickets where
possible. Scored by replaying through the agent in `tiered` mode and checking
the sequence of `load_tools` and tool calls, not the final text.

### Procedure

1. Land the bot-side token counter first (flat mode) and run one week to turn
   the one-shot baseline into a distribution.
2. Ship `tiered` behind the flag. In `docling-test`/staging, replay the prompt
   set in both modes; compare prefix tokens, routing accuracy, round-trips.
3. Re-run the live suites in `tiered` mode.
4. Flip the default for the bridge (`ask_discord_agent`) first: short, single-
   purpose sessions with the clearest domain signal. Then Discord channels.
5. Keep `flat` as the rollback for one release; remove it after.

### Failure modes to watch

- Model never calls `load_tools` and answers without the tool: shows up as a
  drop in tool-using turns per domain; fix with the pre-load heuristics and
  prompt wording before touching the router design.
- Loop: `load_tools` -> wrong domain -> `load_tools` again. `_LoopGuard`
  already counts model calls; add a cap of two loads per turn.
- Cache churn: loading a domain changes the prefix mid-turn, so the KV cache is
  rebuilt from that point. Expected; measure uncached tokens per turn, not per
  call.

## Result (2026-10-09, one run per case, 17 routing cases)

| | flat | tiered |
|---|---|---|
| probe prefix (no history, no tools) | 14,321 | **4,879** (-66%) |
| input tokens per turn p50 / p90 / max | 32,126 / 74,265 / 87,321 | **18,681 / 33,986 / 37,206** |
| checks passed | 81/86 | **83/86** |
| routing failures | corpus-vad (no tool), browser-read | browser-read; intel-eicar also called web_search |

Tiered beats every target in the eval plan on tokens and does not lose routing
accuracy; one run per case, so the routing deltas are within noise. browser-read
fails in both modes (the browser domain is not configured to answer). Default
remains flat until the switch below.

## Model experiment: Qwen3-Next-80B-A3B-Instruct (2026-10-10)

Prompted by Slotstream (SSD-streamed 125B MoE on a Mac). Slotstream itself is
Apple-Silicon/MLX only and reimplements known ideas (Apple "LLM in a flash",
FlexGen, PowerInfer); llama.cpp already pages experts from disk via mmap and
runs MoE experts on CPU, so the experiment was simply the bigger MoE on the
existing stack: `unsloth/Qwen3-Next-80B-A3B-Instruct-GGUF` UD-Q3_K_XL (35.6 GB,
Gated DeltaNet + MoE, 3B active) with `--cpu-moe` (`LLAMA_EXTRA_ARGS`), attention,
GDN and KV on the 16 GB GPU, experts in RAM. Qwen3.8-Flash-Next (125B-A6B,
72-111 GB GGUF) was not tried: it exceeds the 62 GB of RAM and its llama.cpp
support (`qwen4exp`, b10660) is weeks old.

| | Qwen3.8-27B dense, GPU (prod) | Qwen3-Next-80B-A3B, `--cpu-moe` |
|---|---|---|
| decode | 40.5 tok/s | **47.3 tok/s** |
| prefill, cold 4.7k prefix | 1,555 tok/s (~3 s) | **279 tok/s (16.8 s)** |
| prefill, warm turn | ~0.1 s | ~0.1 s |
| VRAM | 14.7 GB | 4.1 GB |
| routing eval, tiered, 3 runs | 83/86 (1 run) | **223/258 (86%)**; 5 cases 0/3 |
| input tokens per turn p50 / p90 | 18,681 / 33,986 | 10,042 / 25,715 |

Failures were deterministic: `web-current` and `compute-stats` answered from
memory with no tool call at all; `intel-eicar` used `web_search` instead of
loading the intel domain; `corpus-vad` no tool; `browser-read` fails in every
configuration. Faster decode and coherent prose, but markedly less willing to
call tools, which is the property the harness depends on. Reverted to the dense
27B. If retried: the Thinking variant, `--load-mode none` (experts in RAM
instead of mmap, which llama.cpp recommends for `--cpu-moe`), and a stronger
`TIERED_GUIDANCE` sentence about calling tools for current facts and arithmetic.

Harness fix found on the way: `evals/eval_routing.py` reused one
`RequestContext` across cases, so a throttle streak in one case ended the next
case's turn before its first model call (`loop stopped reason=throttled
turns=0`). Loop state is now reset per run; `ROUTING_ENTRY` in `scripts/test.sh`
runs a staged copy of the eval against the read-only bot image.

## Model experiment retry: partial expert offload (2026-10-22)

Prompted by the `--n-cpu-moe N` write-up (xda-developers). Same 80B-A3B GGUF as
above, but experts of only the first N layers in RAM and the rest on the GPU,
with `--load-mode none` (experts read into RAM, not mmapped). Sizing from the
GGUF header: 48 expert layers at 0.69-0.76 GB each (34.1 GB), 1.6 GB of
non-expert weights, so N=34 puts 10.1 GB of experts on the GPU next to the
28k q8_0 KV cache. `evals/model_bench.py --runs 3`, same day, same script:

| | Qwen3.8-27B dense, GPU | 80B-A3B, `--n-cpu-moe 34 --load-mode none` |
|---|---|---|
| decode, long prompt | 41.3 tok/s | **51.7 tok/s** |
| TTFT, 2.9k prompt | 4.80 s | **3.14 s** |
| TTFT, 0.5k prompt | 2.58 s | **1.02 s** |
| VRAM | 14.7 GB | 13.8 GB |
| RAM | 25 GB | 40 GB |
| routing eval, 22 cases x 3 runs | **312/333 checks; routing 56/66** | 286/333 checks; routing 37/66 |

Partial offload removes the prefill penalty entirely (last time cold prefill
was 5x slower; now it is faster than the dense model on every prompt length).
The tool-calling regression is unchanged: `corpus-rootkit`, `corpus-vad`,
`web-current`, `compute-stats` answered in one turn with no tool call at all,
although `rag_search` and `web_search` are core tools and were offered;
`graph-schema` reached for `goal_plan`/`ticket_start`; `markets-congress`
loaded the `graph` domain instead of `markets`; `intel-eicar` used `web_search`
again. Reverted to the dense 27B. Two distinct failure kinds: (a) wrong domain
picked by the router, fixable with a pre-load classifier (see
`preload_domains()` + `records_for()` in `tool_provider.py`, which already
compose into the first surface); (b) a preference for answering from memory
over calling an offered tool, which no routing change fixes and which the
dense 27B does not show.

## Context window: 28,672 → 40,960 (2026-10-24)

Measured on the idle dense 27B with the same bench (2.9k-token prompt, 0 CUDA errors):

| ctx | V cache | VRAM | decode | TTFT @2.9k |
|---|---|---|---|---|
| 28,672 | q8_0 | 14.65 GB | 41.4 tok/s | 4.8 s |
| 40,960 | q8_0 | 15.12 GB | 41.5 tok/s | 4.8 s |
| 49,152 | q8_0 | 15.43 GB | 41.5 tok/s | 4.8 s |
| 49,152 | q4_0 | 14.85 GB | 23.6 tok/s | 14.7 s |
| 65,536 | q4_0 | 15.27 GB | 23.9 tok/s | 14.4 s |

Raising the window with K/V in q8_0 costs no speed, only VRAM. `--no-kv-offload`
(KV in system RAM) saved ~1 GB but cut decode to 13 tok/s and tripled TTFT. V in q4_0
is a trap on this build and model (256-wide heads): half the decode speed and 3x TTFT,
so the quality question never arises. Adopted 40,960 (1.25 GB headroom; 49,152 fits
but leaves 0.9 GB with the desktop holding 0.5 GB). Bot `context_tokens` and
`compact_after_tokens` (22,000) moved with it. Gate: routing eval at 40,960 scored
311/333 (baseline 312/333), the one difference inside a known coin-flip case; adopted.
