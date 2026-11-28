# Rules workbench API (`/api/rules/*`)

The contract between the VS Code Rules panel (`src/api.ts`, `src/types.ts`) and the bot's
`app/rules_api.py`. The extension was written against exactly these shapes (2026-11-03); the
bot side implements them verbatim. All six routes are **owner only** (`logs_api._gate`, 403
`{"error":"Owner only"}`), JSON in and out, and errors are `{"error": "<message>"}` with the
status listed. Engine work runs under one module semaphore (429 `{"error":"busy","retry_after":2}`)
and a 45 s budget (504 `{"error":"rules evaluation timed out"}`).

## Shared shapes

| Name | JSON |
|---|---|
| `Arg` | a JSON string, number or boolean. Dates are ISO strings (`"2023-10-18"`); the bridge tags them by `reasoning.ARG_KIND` as today. |
| `FactTriple` | `[pred, [Arg…], src]` — `src` is the `"S<n> tool(args)"` label (`""` for hand-written facts). |
| `FactPair` | `[pred, [Arg…]]` — a fact without a source (derived facts, absence leaves, fixtures). |
| `RuleInfo` | `{"name": str, "head": str, "body": [str], "line": int, "origin": "core"\|"override"\|"request"\|"approved"}` — `line` is 1-based in the composed text; `0` when unknown. `approved` marks rules from `hypotheses.approved_text()` (the bot labels these; the Go engine reports them as `request`). |
| `Diagnostic` | `{"severity": "error"\|"warning"\|"info", "line": int, "col": int, "message": str, "source": "lint"\|"engine"}` — `line`/`col` 1-based; `col` 1 when unknown. `line` refers to the text being checked (see `target` below). |
| `Program` | one of `research`, `operational`, `verdicts`, `loop`, `next`, `runbooks`; anything else 400 `unknown program`. |

Size caps (413 `{"error":"<field> too large"}`): `program_text` 24 000 chars, `rules`
8 000, inline `facts` 200 triples; responses cap `derived` at 2 000 (`truncated: true`), corpus
loads at 400 facts.

## `GET /api/rules/programs`

```json
{
  "programs": [
    {"name": "research", "file": "rules.mg", "source": "<embedded text>",
     "declared": {"kev": 3, "direct_parent": 2},
     "rules": [{"name": "transitive ownership", "head": "owned_by", "body": ["direct_parent", "owned_by"], "line": 60, "origin": "core"}]}
  ],
  "vocabulary": {"cvss": {"args": ["cve", "score"], "meaning": "…", "cues": "…", "single": 1}},
  "arg_kind": {"cvss": "id,number"},
  "approved_rules": "<hypotheses.approved_text() or \"\">"
}
```

`vocabulary` is `reasoning.VOCABULARY` with the tuple named (`args, meaning, cues, single`).
`arg_kind` is `reasoning.ARG_KIND` as is. `NoStore` from hypotheses → `approved_rules: ""`.

## `POST /api/rules/check`

Request:
```json
{"program": "research", "program_text": "<optional override>", "rules": "<optional extra rules>",
 "decls": {"pred": 2}, "target": "rules"}
```
`target` (`"rules"` default, or `"program"`) says which text diagnostic lines refer to: the
extra-rules box, or the override/workspace `.mg` file. The bot runs
`rulelint.project_lint(<target text>, program, extra_known)` then
`mangle.check(rules, decls, program, program_text=)`. Engine errors are mapped to a line by
searching the target text for the quoted clause/name in `rule "…"` / `override shadows rule "…"`,
or `line N`; otherwise line 1. When `target` is `rules` and an engine line falls in the
composed tail, the bot subtracts the base length so the line is relative to `rules`.

Response 200 (also when the program is wrong — `ok:false` carries the reason):
```json
{"ok": true, "diagnostics": [], "rules": [RuleInfo], "override": false}
```

## `GET /api/rules/facts`

Exactly one of: `ticket=TKT-0017` · `thread=<discord thread id>` (owner's own key, built as
`thread_memory` does) · `rid=<hex>` · `corpus=<claims|research-graph|joern|congress>` with
`subject=<id>` or `sample=<n>`. Plus `limit` (≤ 400, default 200). Errors: 400 no/multiple
selectors, 404 `facts not kept for this rid` / `no such ticket`, 503 `corpus not mounted` /
`congress graph is off`.

```json
{"facts": [FactTriple], "decls": {"mentions": 4}, "count": 37, "truncated": false,
 "quarantined": {"cvss": 2}, "ref": {"kind": "rid", "value": "a1b2c3"}}
```
`decls` are the request-level declarations a corpus needs (never registered globally);
`quarantined` counts facts withheld by the goal-facts stamp quarantine.

## `POST /api/rules/eval`

Request (facts inline **or** a `source` selector with the same keys as `/facts`):
```json
{"program": "research",
 "program_text": "<optional>", "rules": "<optional; omitted → approved rules>",
 "decls": {},
 "facts": [FactTriple],
 "source": {"rid": "a1b2c3"},
 "baseline": true}
```
`facts` and `source` are mutually exclusive (400). `baseline:false` skips the baseline run.
The baseline is the same facts under the embedded program plus approved rules, no override
and no request rules.

Response:
```json
{"derived": [{"p": "owned_by", "a": ["sub", "top"], "rule": "transitive ownership", "origin": "core",
              "premises": [["direct_parent", ["sub", "mid"], "S1 gleif_parent(sub)"], ["owned_by", ["mid", "top"], ""]],
              "absent": [["sanctioned", ["sub"]]]}],
 "truncated": false,
 "diff": {"added": [FactPair], "removed": [FactPair], "by_rule": {"transitive ownership": {"added": 1, "removed": 0}}},
 "baseline": {"count": 12},
 "timing": {"candidate_ms": 41, "baseline_ms": 38, "baseline_skipped": false},
 "rules_fired": {"transitive ownership": 3},
 "facts_used": 37,
 "override": false}
```
`premises` are the **direct** premises only (`Why.premises`); a premise that is itself derived
appears in `derived` and has `src ""`; the extension unfolds the tree. `origin` is the firing
rule's `RuleInfo.origin`. `diff` and `baseline` are `null` when the baseline was skipped or
spent the budget (`timing.baseline_skipped: true`). `removed` facts are baseline-only and are
listed as pairs, without proofs. `by_rule` attributes `added` to the candidate's rule and
`removed` to the baseline's rule.

## `POST /api/rules/score`

```json
{"program": "verdicts", "program_text": "<optional>", "rules": "<optional>",
 "corpus": "claims", "split": "dev", "limit": 60}
```
`split` other than `dev` → 400 `test split is sealed`; `corpus` other than `claims` → 400.
```json
{"n": 60,
 "confusion": {"baseline": {"proved": {"proved": 20, "unsupported": 2}}, "candidate": {"proved": {"proved": 21, "unsupported": 1}}},
 "changed": [{"subject": "lei:…", "text": "…", "claim": {"predicate": "owned_by", "args": ["…", "…"]},
              "truth": "proved", "before": "unsupported", "after": "proved"}]}
```
`confusion[x][truth][verdict] = count`.

## `POST /api/rules/propose`

```json
{"name": "transitive ownership 2", "rule": "owned_by(C, P) :- …", "meaning": "…",
 "args": ["child", "parent"], "kinds": {"child": "id", "parent": "id"}, "single": null}
```
Response is `hypotheses.payload(p)`: `{"id","name","head","clause","status","hits"}`.
A refused proposal → 400 `{"error": "<the check that failed>"}`.

## Source workbench (Phase J): `/api/rules/source/*`

Same gate, semaphore and caps. The bot parses and validates the YAML; the extension never
interprets a spec beyond locating an operation's `facts:` block by indentation
(`src/model/source.ts`). `spec_yaml` ≤ 64 000 chars; pasted `text` ≤ 2 MB.

`SourceDiagnostic` = `Diagnostic` + `"path": "operations.search.params.q.type"` (the pydantic
`loc` joined with `.`, `""` when not a field). The bot maps `path` to a 1-based line in
`spec_yaml` by walking the keys by indentation; unknown → line 1.

### `POST /api/rules/source/check` `{"spec_yaml": "…"}`
```json
{"ok": true,
 "diagnostics": [{"severity": "error", "line": 12, "col": 1, "message": "…", "source": "lint", "path": "operations.search.facts.p_x"}],
 "spec": {"id": "propublica_nonprofits", "title": "…", "base_url": "https://…", "hosts": ["…"],
          "auth": {"kind": "none", "name": "", "secret": "", "optional": false},
          "operations": {"search": {"description": "…", "path": "/search.json",
             "params": {"q": {"type": "string", "description": "…", "required": true, "default": null, "enum": null, "pattern": null, "in": "query"}},
             "fixed": {}, "response": {"format": "json", "records": "organizations", "single": false},
             "columns": ["ein"], "facts": {"name": {"args": {"id": "ein"}, "kinds": {}, "prefix": {}, "optional": [], "single": null, "meaning": "", "cues": "", "as_of": ""}}}}},
 "describe": "<source_specs describe(spec) text>",
 "secret": {"name": "SOURCE_DEMO_KEY", "set": false}}
```
`spec` is `SourceSpec.model_dump(by_alias=True)` reduced to the keys above (`null` when
validation failed). Per-fact `reasoning.extension_problem(...)` results are `warning`
diagnostics (`source: "engine"`); never `register_extension`. `secret` is `null` when
`auth.kind` is `none`. A literal-looking secret (anything not `^[A-Z][A-Z0-9_]{2,63}$`) is an
`error` diagnostic. **Secret binding** (also an `error` at `auth.secret`, applied by `check`,
`send` and `register` alike): a draft may forward a secret only from the `SOURCE_*` namespace
(reserved for integrations; never a service credential such as the bot token or a hand tool's
key), or the secret a shipped `sources/*.yaml` already declares — and then only to hosts ⊆ that
source's `hosts`. Any other environment variable is refused, so a draft cannot carry a core
credential to a host of its choosing.

### `POST /api/rules/source/send`
Request `{"spec_yaml": "…", "operation": "search", "params": {"q": "red cross", "page": 0}}`
(params JSON-typed; the bot coerces through `query_api.arguments`). Errors: 400 invalid spec
(`{"error", "diagnostics"}`), 400 `host not listed` / `https only`, 400 `refused by egress
watch`, 504 timeout, 502 upstream unreachable.
```json
{"shown_url": "https://projects.propublica.org/nonprofits/api/v2/search.json",
 "status": 200, "elapsed_ms": 412,
 "raw": {"text": "<body, ≤ 2 MB>", "truncated": false, "content_type": "application/json"},
 "columns": ["ein", "name"], "rows": [{"ein": 123, "name": "…"}], "rows_seen": 25,
 "facts": [["name", ["ein:123", "…"], "S1 propublica_nonprofits.search(q=red cross)"]],
 "dropped": [{"row": 3, "pred": "nonprofit_state", "reason": "missing column state", "column": "state"}],
 "decls": {"nonprofit_state": 2}, "warnings": []}
```
`rows` ≤ 200 (`rows_seen` is the full count); `row` in `dropped` is the 0-based index into the
records; `column` is the offending column or `null` (arity, prefix). `decls` lists only
predicates the core vocabulary does not declare. A non-2xx upstream still returns 200 with its
`status` and body (so the error body can be inspected); `facts` is then `[]`.

### `POST /api/rules/source/project`
Request `{"operation_yaml": "<one operation's body, dedented>", "text": "<json or csv>", "format": "json"}`
(`format` defaults to the operation's `response.format`). Response: the `send` shape without
`shown_url`, `status`, `elapsed_ms`, `raw`. No network. The extension calls it (debounced)
on every facts-block edit, over the last response body or the paste box.

### `POST /api/rules/source/register` `{"spec_yaml": "…"}`
"Save as source spec" writes `discord-bot/sources/<id>.yaml` in the workspace, then calls this
so the running bot serves the spec at once.
```json
{"id": "demo_src", "status": "live", "durable": false,
 "note": "live now; durable after the next image build",
 "tools": ["source_fetch"], "domain": "demo_src", "facts": ["demo_fact"]}
```
`status` is `replaced` when a runtime-registered spec of that id existed. 400 on validation
(`{"error", "diagnostics"}`, as `/source/check`); 409 `{"error"}` when the id is a spec baked
into the image with different content (same content → 200 `live`). The extension then offers
"Rename id" (rewrites `id:`, saves as `<new id>.yaml`, registers again) or explains the rebuild.
After a success it re-fetches `/api/rules/programs` so the new predicates reach the kind picker
and `decls`.

### `DELETE /api/rules/source/register/{id}`
`{"id": "demo_src", "status": "removed"}`; 404 when not runtime-registered; 409 for baked ids.
The workspace file is left alone.

### Extension-local state
Runtime-registered ids (for Unregister): `workspaceState["titusAgent.rules.registered"]`.
Saved requests: `workspaceState["titusAgent.rules.collection"]`, newest first, ≤ 100 —
`{"name", "spec_yaml", "operation", "params", "saved": ISO}`. "Use as facts" sends the
projected triples to `/eval` with `decls` = the response's `decls` (draft predicates only).

## Fixture files (`discord-bot/reasoner/testdata/<name>.json`)

Written by the extension, read by Go `TestFixtures` (and, for `claims`, the boot test):
```json
{"program": "research", "facts": [FactTriple], "rules": "…", "program_text": "…",
 "expect": [FactPair], "forbid": [FactPair],
 "claims": [{"text": "…", "claim": {"predicate": "owned_by", "args": ["…"]}, "verdict": "proved"}]}
```
Go reads facts args as: string → `s`, except strings matching `^\d{4}-\d{2}-\d{2}` → `d`;
number → `f`. `rules`, `program_text`, `claims` are optional.

## The panel as a test editor (2026-11-07)

The Rules tab is laid out like a rule-testing editor: rules on the left (program, then the
extra rules a run adds), facts on the right, one Run (Ctrl+Enter), the other actions behind
"more". After a run every fact that served as a premise is tinted in the facts pane with the
rule it fed (`premiseRules` over `derived[].premises`: a premise nobody derived is ground).
Comment lines of the form `# expect pred(args)` / `# expect not pred(args)` are expectations
checked against `derived` (`checkExpectations`); they tint green or red and the status bar
tallies them, and "Export fixture" / "Copy as Go test" use them as `expect` / `forbid` when
any are written. "Inspect rules" lists each rule of the program with how often it fired
(`rules_fired`) and, per body predicate, how many facts (given or derived) carried it
(`inspectRules`); a zero is the clause that kept the rule silent. All of this is computed in
the extension from the existing `/api/rules/eval` response; no route changed.

## Completion in `.mg` files (2026-11-14)

Completion, signature help and hover need no route of their own: the extension builds its
index from `GET /api/rules/programs` (`vocabulary` and `arg_kind` for names, meanings and
kinds; each program's `source` for its `Decl`s and clause heads) and from the open file,
whose own predicates are offered before it is saved. The index is fetched on first use,
again on sign-in and when a `.mg` file is saved, and at most every five minutes; signed out,
only the open file's predicates complete. Logic: `src/model/mangleComplete.ts` (no `vscode`
import, tested in `test/mangleComplete.test.ts`); editor glue: `src/mangleLanguage.ts`.
Nothing is sent to the model, so a suggestion is always a predicate that exists or a
variable the rule already uses. The Rules panel's own text boxes are a webview and do not
get these providers.
