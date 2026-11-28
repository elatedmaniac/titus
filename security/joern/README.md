# Joern analysis of the harness

<!-- kind: runbook -->

## Descriptive package analyzer (v2)

Use `scripts/package_analyzer.py` for new analysis. It accepts an arbitrary
package root and explicit Python, Rust, or JavaScript/TypeScript source files; it never imports the
package or contacts the managed graph. The older passes below remain available
for importer compatibility, but their `authed`/`sanitized` fields are heuristic
hints, **not established enforcement or security verdicts**.

```sh
python3 security/joern/scripts/package_analyzer.py scan \
  --root security/joern/tests/fixtures --source behavior.py \
  --config security/joern/tests/fixtures/analysis.json \
  --out /tmp/joern-package-example
python3 security/joern/scripts/package_analyzer.py list /tmp/joern-package-example
python3 security/joern/scripts/package_analyzer.py packet /tmp/joern-package-example \
  --method 'behavior.py:<module>.helper_exception' --limit 16
python3 security/joern/scripts/package_analyzer.py graph /tmp/joern-package-example
python3 security/joern/scripts/package_analyzer.py requery /tmp/joern-package-example \
  --config security/joern/tests/fixtures/analysis.json --out /tmp/joern-package-requery
```

The output directory must not exist. The default image is the pinned `run.sh`
image and must already be installed; `--image` accepts an installed replacement
and records its immutable Docker image ID. On the development host the compatible
image is `vulkan-auth-review-joern:20261010`. Joern runs without network access,
with two CPUs, 4 GiB memory, a 3 GiB JVM heap and a per-stage timeout (default
120 seconds). `scan` and `requery` accept `--memory-gib` and `--heap-gib`;
the heap must be smaller than the container limit (2–32 GiB). Requery inherits
the parent's limits unless overridden. Limits are recorded in the recipe; they
are not measurements of peak consumption. Source AST extraction uses host Python, without importing source;
the Python version is recorded. Inputs are limited to 32 MiB per file / 128 MiB
total. Do not run arbitrary build scripts to collect evidence.

Repeat `--source` for each file and `--context` for lockfiles, policy files, or
other relevant inputs. Paths are package-relative; symlinks and traversal are
rejected. Only listed files are in scope. Context is captured but **not evaluated**.
`--language auto` (default) detects one language family from extensions. Use
`python`, `rust`, `javascript`, or `typescript` explicitly to reject a mismatch.
JavaScript and TypeScript use `jssrc` and can share a capture. Split other mixed-
language packages into separate captures; the CLI never silently picks one.
`examples/discord-ds.json` supplies the previously explored nine method names
and two document-URL flow queries. That example requires the six source files
`discord-bot/app/{tools,toolauthz}.py` and
`ds-kernel/app/{identity,kernels,authz,principals}.py`, with the repository as root.
It covers the Python reference DS implementation, not the native Rust DS path.

Configuration supports `methods` (exact names/full names; empty exports
all internal methods), `flows` (explicit source/sink selectors), and `path_limit`
(1–256). Parsing always includes every supplied source file. A flow selector
requires `source_method`, `source_parameter`, `sink_method`, `sink_call`, and
exactly one of `sink_argument_index` or `sink_argument_name`; optional `sink_code`
narrows a call by its exact Joern expression. Argument conventions are frontend-
specific. Inspect the exported arguments instead of assuming receiver positions.
`max_code_chars` (64–65536, default 1024) bounds each CPG code-text preview, with
explicit `code_truncated` and `code_characters` fields. Full text remains in the
source capture and CPG. Truncated literals produce unknown origins in value reasoning.
`resolve_relative_imports` (Boolean, default false) enables the narrow import
resolution described below.
No flows configured means **not queried**, not no dataflow. Unmatched selectors,
path truncation, and unresolved callees are explicit.

`requery` verifies and copies a saved CPG into a new run and executes only the
query stage. It can select different methods or flow queries without Joern
reparsing. The snapshot identity stays unchanged; a new analysis identity binds
the new query recipe and cached CPG. The parent manifest and reused parse receipt
are retained. Source AST evidence is regenerated with the recorded host Python
and current extractor. The original run is never overwritten.

Each run keeps:

- `manifest.json`: input byte hashes, commit provenance, recipe/image/config
  identity, execution ID, stage receipts, and artifact hashes. Commit alone does
  not identify dirty or scoped inputs. Numeric CPG IDs are namespaced by analysis
  and CPG hash; they are not stable across reparses.
- `behavior.json` / `cpg.bin`: calls including operators, named/positional
  arguments, candidate callees (including external stubs), CFG successors,
  control dependencies, parameters, and bounded candidate dataflow paths. Each
  method also contains Joern AST child/argument edges, identifier `REF` targets,
  control structure kinds, and CFG entry nodes. Candidate method IDs preserve
  distinctions when Rust fragment symbols have the same unresolved namespace.
- `syntax.json`: independent Python source AST fields/children/spans, preserving assignments,
  mutations, comparisons, `body`/`orelse`, handlers, `finally`, and async constructs.
  AST arms describe syntax, not proven CFG reachability or successful checks.
  Expressions are capped at 240 characters with a truncation flag; captured
  source and spans retain the full evidence. Source-to-CPG matching is a candidate
  match by filename, name and span, not a claimed semantic equivalence.
  Rust/JS/TS files explicitly report `joern_only`; use `behavior.json` AST evidence
  rather than implying an independent parser agreed with Joern.

`verify`, `list`, `packet`, and `graph` verify the capture before returning data.
Packets report omitted calls/CFG/AST nodes and flow paths. `--limit` bounds item
counts, not bytes/tokens; complex evidence can still be large. Missing source
matches and source parse failures remain visible. Integrity checks do not provide
authenticity against an attacker who rewrites both artifacts and hashes.

The graph projection uses separate `CallSite`, `FlowQuery` and `Flow` nodes so
parallel calls/flows survive edge-merge importers. `MAY_CALL` denotes candidate
resolution. Its nested evidence properties need an adapter before managed import;
it is **not** the legacy three-JSONL import format. No automatic graph migration
or live write is performed. AST/CFG remain available in the captured artifacts.

The extraction layer does not implement middleware scoping, verified helper summaries,
symbolic execution, or auth/validation verdicts. Complete
exceptional CFG behavior is not established. External-call propagation still uses
Joern defaults. A completed run means extraction completed, not that
coverage is complete or the package is secure.

### Export memory, ownership, and coverage

Measure Python source-definition recall independently of the CPG method count:

```sh
python3 security/joern/scripts/python_recall.py /tmp/python-capture --out /tmp/python-recall.json
```

This verifies the saved capture and reparses only its source bytes with Python's
AST, without importing the package. Named definitions match unique file,
qualified-name and definition-line keys. Lambdas use unique enclosing scope and
line matches; same-line ambiguity is not counted as a success. Named stubs,
non-stub definitions, lambdas, parse errors and unmatched CPG machinery are
reported separately. The output is create-only and records capture IDs, the
measurement script hash and Python version. A filtered export measures only
export-relative recall; neither full correspondence nor 100% recall proves
correct method bodies or control/data flow. No dependencies are installed.

Scala serializes one method at a time instead of retaining the entire JSON tree.
AST/CFG records inherit file and method context from their containing method;
successors and control dependencies use node-ID references instead of repeating
entire node records. `node_layout` describes this representation. Join these
references to AST/CFG nodes for code text; missing owners remain explicit.
Code previews avoid repeatedly embedding complete module/function bodies in AST,
CFG and successor records. The runner streams JSON writes and file hashes. Joern
still loads the CPG; the largest method/flow query still consumes heap. Host-side
verification and packet/graph queries still load JSON in memory, so this is not
a constant-memory pipeline. Large packages may require a larger recorded heap.

Missing method owners no longer crash export. Such references have
`owner_status: missing`; coverage reports graph-wide unowned CFG-capable nodes,
their kinds, and up to 32 samples. These nodes are not silently assigned to the
current method. They may include synthetic blocks; this count is not a count of
missing source functions or a security-defect count.

`method_export_percent` is exported methods divided by Joern's internal methods
in the captured source. It includes synthetic methods and does not measure
whole-repository or semantic completeness. Inspect selected files, unknown AST
nodes, unowned nodes, `exported_call_resolution`, and queried flows independently.
A candidate internal target is not proof of correct dispatch resolution; zero
`UNKNOWN` nodes does not establish complete dataflow or exception semantics.

### Relative TypeScript import candidates (opt-in)

With `resolve_relative_imports: true`, the query joins Joern import records and
the call's frontend symbol to a unique captured relative module. It considers
`.js` → `.ts`/`.tsx`, `.mjs` → `.mts`, and `.cjs` → `.cts`, rejecting ambiguous
files rather than choosing one. A unique direct `exports.name = local` AST
binding must lead to a unique top-level implementation. Named import aliases
are supported. Missing exports/files, conflicting targets, bare package imports,
re-exports and dynamic resolution remain unbridged.

Added CALL edges exist only in the query working graph. Original frontend
candidates are retained; each added call records `relative_import_evidence`,
and the result records resolution outcomes. The captured CPG remains unchanged;
enable the option again on later requeries. These are static candidates under
an explicit no-runtime-rebinding assumption, not verified whole-program dispatch
or helper summaries. Resolution can recover cross-file Joern paths but does not
establish their feasibility or authorization enforcement.

### Rust fragments and language coverage

Rust runs generate a hashed, recorded `source/rust-project.json` with each selected
file as an independent crate root. `--rust-edition` selects 2015/2018/2021/2024
(default 2021; Titus control-plane uses 2024). This is **fragment analysis**, not
a Cargo build: dependency graphs, build scripts, procedural macros and sysroot
loading are not configured. `--no-resolve-cfg` preserves conditional items, so
tests and inactive feature paths may appear. Captured Cargo files remain context,
not evidence that dependencies were loaded. Missing imports, macro expansions,
trait and dynamic dispatch can produce unresolved or `UNKNOWN` nodes.

The frontend can return success with an empty graph. The runner now rejects zero
internal methods as `coverage_failed`. Coverage includes files without method
evidence and exported `UNKNOWN` AST counts; a file without functions is not
necessarily a parse failure. Method filters affect these exported counts.

In the Rust development fixture, the pinned compatible frontend matches the
source and sink but returns zero connecting Joern dataflow paths. CFG-based
operand reasoning works separately; it does not fill this interprocedural
coverage gap. Zero returned paths must not be interpreted as absence of a flow.
The JavaScript nested-shadowing fixture also exposes a declaration-resolution
limitation: the earlier check references the inner local rather than the outer
parameter. Its operand is unresolved, and reasoning reports `partial`/`unknown`.
The analyzer does not repair frontend references by matching variable names.

```sh
python3 security/joern/scripts/package_analyzer.py scan \
  --root security/joern/tests/fixtures/rust --source src/lib.rs --language rust \
  --config security/joern/tests/fixtures/rust/analysis.json --out /tmp/joern-rust
python3 security/joern/scripts/package_analyzer.py scan \
  --root security/joern/tests/fixtures/javascript --source behavior.js --language javascript \
  --config security/joern/tests/fixtures/javascript/analysis.json --out /tmp/joern-js
python3 security/joern/scripts/package_analyzer.py scan \
  --root security/joern/tests/fixtures/typescript --source behavior.ts --language typescript \
  --config security/joern/tests/fixtures/typescript/analysis.json --out /tmp/joern-ts
python3 security/joern/scripts/package_analyzer.py scan \
  --root security/joern/tests/fixtures --source values.py \
  --config security/joern/tests/fixtures/values-analysis.json --out /tmp/joern-values
```

### Value-sensitive reasoning (opt-in)

```sh
python3 security/joern/scripts/package_analyzer.py reason /tmp/joern-js \
  --method 'behavior.js::program:reassigned' \
  --spec security/joern/examples/value-js.json --max-states 2048
```

This is a bounded intraprocedural abstract interpreter over exported CFG paths,
not regex tagging, SMT, or a proof of path feasibility. It tracks identifier
definition IDs, direct aliases, reassignment and object-root write versions.
It compares operands at explicitly modeled check/effect callsites. Different
argument positions/names are selectable for each call model.

Models require `checks` and `effects` lists. Each entry selects either an exact
`callee` (only accepted with one candidate) or a snapshot-qualified `call_id`,
one `argument_index` or `argument_name`, a `property` label, and explicit `pure`
boolean. These are **assumptions**, not verified helper summaries. No function
name has built-in auth meaning. The example models are for the fixtures only.

| Relation | Meaning under the supplied models |
|---|---|
| `same_origin_no_modeled_write` | Direct provenance agrees; no modeled intervening root write |
| `different_origin` | Provenance differs; this does **not** prove unequal runtime values |
| `write_since_check` | A write targeting the observed root occurred on the modeled path |
| `unknown` | Operand provenance or an intervening effect is unresolved |
| `no_check_on_modeled_path` | No matching check observation preceded this effect on that CFG path |

Results always say `enforcement: not_assessed`. An ignored check can have identical
operands. AST consumers are included to inspect result use, but neither successful
branch polarity nor rejection semantics is proven. Primitive Boolean negation and
Rust reborrow-origin preservation are explicit assumptions. Heap reads/getters,
dynamic setters, unmodeled calls and operators introduce uncertainty; unknown
calls invalidate observed root versions. Cycles are not unrolled. State and
observation caps yield partial results with reasons; missing effects are not a pass.
This pass does not replace interprocedural Joern flows or establish complete
exceptional/async behavior. Model hash, engine hash, capture identity and bounds
identify each reasoning result. Old captures need `requery` to add AST/entry/REF
evidence before reasoning; missing evidence produces a partial result.

Tests (stdlib; no service imports):

```sh
python3 -m unittest discover -s security/joern/tests -p 'test_*.py'
JOERN_ANALYSIS_RUN=/tmp/joern-package-example \
  python3 -m unittest discover -s security/joern/tests -p 'test_*.py'
```

The second command also verifies real Joern fixture flows, operators, CFG edges,
source joins, and packet truncation. Structural regressions preserve mutation,
wrong-resource, exception, ignored-result, and rejection-branch evidence; they
do not claim automatic detection of those defects.

Set `JOERN_MULTILANG_RUNS` to the Rust, JS, TS and Python-values capture directories
separated by the platform path separator (`:` on Linux) to enable cross-frontend
origin/alias/reassignment reasoning checks in the same unittest command. Optional
runtime fixture witnesses (never application source) run with
`node security/joern/tests/runtime_values.mjs` on a Node version with TypeScript
type stripping, and `cargo test --locked --manifest-path security/joern/tests/fixtures/rust/Cargo.toml`.
The Node witness is not a TypeScript
type check. Rust fixtures also pass the repository Clippy runner and a pinned-image
build/test. These fixtures are development regressions, not a held-out accuracy
benchmark or evidence that production authorization is correct.

Additional real-CPG regressions can be enabled with `JOERN_IMPORT_RUN` pointing
to a scan of `tests/fixtures/imports` using its `analysis.json`,
`JOERN_REA_PYTHON_RUN` pointing to a full Python-bridge export of the pinned REA
experiment, and `JOERN_REA_FLOW_RUN` pointing to its opt-in cross-file flow query.
The import fixture includes aliases, unexported functions, missing modules and
ambiguous `.js`/`.ts` targets. These runs never execute the target package.

## Legacy analysis and managed import

Code-property-graph (AST + CFG + call graph + data dependence) queries over the
bot, docling and control-plane sources, asking two questions: which operations
are reachable from a network boundary and are they authenticated, and where
does entry data flow. Tool choice and the first two passes are summarised at
the end; `results/review.md` is the current review list.

## Running

```sh
# Python CPGs straight from the repo (read-only mount):
security/joern/scripts/run.sh entries.sc cpg=/out/docling.cpg.bin   # after joern-parse, see run.sh
```

`run.sh` pins the image by digest (`version.txt`). Build a CPG with
`joern-parse --language pythonsrc /repo/docling/app -o /out/docling.cpg.bin`
inside the same image, then run the scripts in order:

| script | purpose |
|---|---|
| `explore.sc` | CPG stats, parse warnings |
| `entries.sc` | entry points (FastAPI routes, `tools.DISPATCH`, Discord/MCP handlers) and their auth mechanism |
| `bridge.sc` | prune name-only call resolution (`x.get(...)` → every free `get`), count bridge edges |
| `taint2.sc` | sources = entry parameters; sanitizer models; narrowed sinks; writes `flows2.jsonl` |
| `quiver.sc` | worked example: `quiver_data` args → `_quiver.stream(path)`; dumps the CFG |
| `rust.sc`, `rust2.sc` | control-plane: auth call precedes `with_store` per handler |
| `export.sc` | call graph + flows as JSON/GraphML |
| `summarize.py` | `flows2.jsonl` → `review.md` |

### The dispatch bridge (the agent-specific problem)

Joern cannot see `agent._run_tool(name, args)` → `tools.DISPATCH[name](**args)`,
the strands tool loop, or the MCP bridge → `agent.run`; the harness's most
important edges are data, not code. `scripts/bridge_gen.py` reads the bot's source
(`tool_specs.SPECS`, the handlers in `tools.py` and `resource_tools.py`; nothing is
imported) and writes `bridge_spec.json` and `_bridge.py`: an if-chain calling every
handler with `param=args["param"]`, plus `model(prompt)` calling each tool with the
prompt in every argument. `bridge_gen.py --check` fails when either file no longer
matches the bot or a handler cannot be found; pre-commit and
`.github/workflows/sast.yml` run it, so a new tool cannot be left out of the bridge.

`scripts/bot_pass.sh` runs the tool-origin pass over the bot as it is now: it builds
the scratch copy with the bridge, parses it, runs `bridge.sc` and `taint2.sc`, and
writes `out/bot.flows2.jsonl` and `out/bot.summary2.txt`. It passes no user entries;
for user-origin flows the agent still has to be pointed at the bridge by hand: copy `discord-bot/app` to a
scratch directory, add `_bridge.py`, point `_run_tool`/`_turn`/`ask_discord_agent`
at it **in the copy only**, and build the CPG from the copy. Never commit the
bridge into the bot.

### Rust

`rust2cpg` ships but the nightly image's `rust_ast_gen` needs glibc ≥ 2.39 (image
has 2.34). Copy `/opt/joern` into `eclipse-temurin:21` with `cargo` installed and
run it there. Structure and ordering queries work; dataflow stops at closure
boundaries (`with_store(move |s| ...)`), so taint through handlers is not
available for the control plane.

## Loading the graph into the managed graph

`scripts/graph_records.py --callgraph bot.callgraph.json --callgraph docling.callgraph.json`
(call graphs from `export.sc`, kept out of git for size) writes `results/graph/`:
`methods.jsonl` (Method nodes tagged `service`, `entry` = route/tool/discord/mcp,
`authed`, `auth_how`, `tier`), `calls.jsonl` (CALLS) and `flows.jsonl` (FLOWS with
`param`, `sink_class`, `sanitized`, `path`). They go in through the control
plane's approved-import path, so the harness's map of itself is admitted like
any other dataset:

```sh
# in Discord: create a graph (approval), note its id; make sure the acting
# principal is a member of the DS session (thread) you will stage into
scripts/test.sh cpg-graph stage   --session <thread-id>
scripts/test.sh cpg-graph plan    --session <thread-id> --graph <graph-id>
# in Discord: /resources import -> pick the graph -> Approve each waiting plan
# (never approve by pasting a digest; the menu binds plan, digest and revision)
scripts/test.sh cpg-graph execute --session <thread-id> --graph <graph-id> --plan <id> [--plan <id> ...]
```

Starter queries once loaded (via `graph_query`):

```cypher
// network-reachable operations and whether they authenticate
MATCH (m:Method) WHERE m.entry <> '-' RETURN m.service, m.entry, m.route, m.authed, m.auth_how ORDER BY m.authed, m.service;
// entry data reaching a dangerous sink with no sanitizer on the path
MATCH (e:Method)-[f:FLOWS]->(s:Method) WHERE f.sanitized = 'none' RETURN e.name, f.param, f.sink_class, s.file, f.sink_line, f.path;
// everything a tool handler can reach, three calls deep
MATCH (t:Method {entry:'tool'})-[:CALLS*1..3]->(x:Method) RETURN t.name, collect(DISTINCT x.name)[..20];
// does any path from an entry to a sink avoid every authenticated node?
MATCH p=(e:Method)-[:CALLS*..6]->(s:Method)<-[f:FLOWS]-() WHERE e.entry IN ['route','tool'] AND e.authed = 'no' RETURN e.route, s.name, f.sink_class LIMIT 50;
```

## For agents

Two consumers, two levels of access:

- **Titus (Discord)** reads the loaded graph only: `load_tools("graph")` ->
  `graph_list` (find `security-cpg`) -> `graph_schema` -> read-only `graph_query`
  with the starter queries above. Answers cite `file`/`line` from Method nodes. It
  cannot re-parse code, so the graph is as old as the last load below; say so when
  the question is about recently changed code.
- **A development agent** re-runs the analysis: `joern-parse` per service, the
  scripts in the table above in order, `summarize.py` for `results/review.md`, then
  `export.sc` -> `graph_records.py` -> `scripts/test.sh cpg-graph stage|plan|execute`
  to refresh `security-cpg`. Re-run after changes to entry points (routes,
  `tools.DISPATCH`, Discord/MCP handlers), auth dependencies, or sinks, and update
  the "Loaded" section with the new counts. The dispatch bridge is built in a
  scratch copy only. For single-file structural checks (missing `Depends`, effect
  before auth) use Semgrep (`semgrep_scan_with_custom_rule`, `get_abstract_syntax_tree`)
  instead of a CPG rebuild.

## Loaded (2026-10-09)

Graph `security-cpg` (`adbe91d7-2d96-42d7-8954-4f21d4ef0999`) holds 1,772 Method
nodes (157 tagged entries, 5 unauthenticated telemetry routes), 1,974 CALLS and
55 FLOWS. The 137 flow records collapse to 55 relationships because the import
merges a relationship on (from, to, type): parallel flows between the same two
methods that differ only by parameter keep the last record's properties. Model
flows as nodes if per-parameter detail matters for a query.

## What the passes found (2026-10-08)

- docling: 37 routes, 34 authenticated (decorator `dependencies=`, signature
  `Depends`, `_WRITE`); the rest are `/metrics`, `/healthz`, `/readyz`.
- control-plane: 31 store-touching handlers all authenticate first.
- bot: 41 `DISPATCH` tools, all in `TOOL_TIER`.
- Taint after sanitizer models and narrowed sinks: bot 78 flows (17 unsanitized),
  docling 61 (36). The dataset tools build their ds-kernel program as
  `json.dumps(args)` rendered with `!r` (or `repr(dict)` for the map command) and
  parsed back in the sandbox: one string literal, never code. Modelled as
  `literal:*` sanitizers and pinned by `tests/boot/dscode_structure_test.py`
  with hostile payloads in every parameter. Standing items: `run_python.code`
  (model-authored by design, approval-gated) and Cypher reaching `graph.query`
  (read/write separation lives in the control plane).
- **Fixed**: `DELETE /documents/{doc_id}` built artifact paths from an
  unvalidated id, so `..` escaped the evidence directory (`registry.segment`,
  route `Path(pattern=)`, bot `_DOC_ID`).

Known gaps: name-only call resolution (pruned in `bridge.sc`), docling route
names colliding with `Registry` method names, guards living in a different
method than the flow (`_dataset_url_reason`), framework internals (strands,
Discord, FastAPI `Depends`) remain external.

Why Joern: Apache-2.0 and it exposes the graph itself. CodeQL's CLI is not free
for a private repo; Semgrep's interfile taint is the paid engine. Semgrep OSS
is still the right tool for structural rules (unauthed route, effect before
auth) and should sit in pre-commit.

## Python call classification and local CodeQL comparison

### Explicit CFG checkpoint obligations

`scripts/cfg_obligations.py` answers a limited structural question: can a path in
one exported method reach a selected call without visiting any call in an explicit
checkpoint set? It uses reachability with those checkpoints removed, retaining a
shortest witness when a bypass exists. Loops terminate through visited-node tracking.
This is not branch-feasibility analysis or a check-result/enforcement proof.

```sh
python3 security/joern/scripts/cfg_obligations.py /path/to/run \
  --spec /path/to/checkpoints.json --out /path/to/new-results.json
```

The JSON spec has an `obligations` list. Each item supplies `name`, an exact
`method` symbol, `checkpoints` (a list of call selectors), and `target` (one call
selector). Each selector has exactly one `id` or exact `code`. Prefer captured
IDs for repeated expressions. Missing/ambiguous selectors, truncated code matches,
missing entries/checkpoints, duplicate CFG IDs and reachable dangling edges yield
`unknown`. Unreachable targets get a distinct result, never a pass. The checkpoint
set means **at least one member** must be visited; use separate obligations when
each of several checks is required.

Results bind the snapshot, extraction, query implementation and spec. Every result
keeps `enforcement: not_assessed`. A visited authorization call may return a denial
that is ignored. An exported CFG may omit exception or async behavior. Do not
translate `all_exported_paths_visit_checkpoint_set` into an `authed` tag.

`examples/bot-reasoning.json` selects the bot dispatch, authorization, fact ingestion,
claim review and Datalog evaluator methods for a focused capture. Supply the nine
source files `discord-bot/app/{agent,tools,reasoning,mangle,kinds,context,tool_catalog,
toolauthz,tool_provider}.py` explicitly. This exports selected methods, not whole-bot
coverage, and configures no interprocedural flow queries. Grounding from tool facts
and authorization are separate properties; no production policy or graph is changed.

### Lexical classification

`scripts/python_calls.py` is a read-only, standard-library query over a verified
Python capture. It produces source-call records, not a relabeling of every lowered
Joern call. Ownership candidates, lexical binding, Joern callee/REF evidence,
runtime uncertainty and behavior coverage are separate fields. No auth verdicts,
sanitizer claims, runtime resolution guarantees or live graph writes are added.

```sh
python3 security/joern/scripts/python_calls.py /path/to/python-run \
  --package-root /path/to/same-checkout --out /path/to/new-classification.json
```

The optional package root adds a hashed Python file inventory, distinguishes
captured from omitted local files, and rejects changed captured source. It does
not expand the CPG or execute/import dependency code. The scope resolver handles
imports, aliases, local declarations, parameters, class closure rules and relative
imports. Competing writes, wildcard imports, global/nonlocal mutation and
lambda/comprehension scopes conservatively lose resolution. Conditional imports
remain *candidates*, not proof of import success. Source/Joern joins require unique
file/line/normalized-expression correspondence on both sides; ambiguous joins
remain visible. Joern REF IDs are retained as independent evidence, not used to
override source shadowing.

An optional `--context context.json` supplies explicit analysis assumptions:

```json
{
  "import_roots": ["", "src"],
  "target_python": "3.12",
  "stdlib": {
    "python": "3.12",
    "modules": ["json", "hmac"],
    "provenance": "Example partial catalog; replace with version-qualified evidence"
  },
  "dependencies": [],
  "host_apis": []
}
```

There is no host-Python fallback for target stdlib ownership. Catalog and target
versions must match; local module candidates take precedence. Dependency entries
use `distribution`, `version`, `imports` and `evidence`; host API entries use
`imports` and `evidence`. These are candidate ownership assertions, not verified
installed artifacts. The full context participates in measurement identity.

Repeat `--metadata relative/path` with `--package-root` to read selected
`pyproject.toml`, `.python-version`, or distribution `METADATA` files. Project
requirements are retained without guessing import names; distribution metadata
uses adjacent `top_level.txt` when available. Version constraints are not exact
runtime versions. Requirements/lockfile ecosystems beyond these formats,
distribution RECORD verification, package re-exports, object type inference and
interprocedural behavior summaries are not yet implemented.

`codeql/` contains exploratory REA-scoped queries, pinned to `python-all` 7.2.7.
Use the official CodeQL 2.27.2 bundle (which includes that pack) for reproduction.
Check CodeQL licensing before applying it to other repositories. The experiment
uses the public REA source snapshot; it is not a license assertion for Titus.

```sh
codeql database create /path/to/new-db --language=python \
  --source-root=/path/to/python-run/source --threads=2 --ram=4096
codeql database analyze /path/to/new-db \
  codeql/python-queries:codeql-suites/python-security-extended.qls \
  --format=sarif-latest --output=/path/to/new-results.sarif --threads=2 --ram=4096
codeql query run security/joern/codeql/functions.ql --database=/path/to/new-db \
  --output=/path/to/functions.bqrs --threads=2 --ram=4096
codeql bqrs decode /path/to/functions.bqrs --format=json
```

`tool-arg-flows.ql` asks CodeQL what `taint2.sc` asks Joern with `origin=tool`: which
parameters of the bot's tool handlers reach one of CodeQL's own file, exec, SQL or HTTP
sinks. Its handler list is `ToolHandlers.qll`, written by `scripts/bridge_gen.py` and
checked by `bridge_gen.py --check`. CodeQL has no model for the Cypher and ds-kernel code
sinks, so it reports nothing for those two classes. Build the database from the bot's
source and pass the bundle's packs with `--search-path <bundle>/qlpacks`.

Run `api-calls.ql` and `rea-dispatch-flow.ql` in the same way, **sequentially**:
the database evaluator cache is exclusively locked. The API query enumerates a
selected module list, not all external-call coverage. The flow query tests JSON
decode output reaching the dispatch argument and callee parameter; it does not
model token-check enforcement or establish a vulnerability. Stock zero-alert
results likewise do not certify security. Keep source hashes, bundle digest,
pack versions, query hashes, logs and outputs with every comparison.
