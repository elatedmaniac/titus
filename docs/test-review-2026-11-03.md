# Test suite review — 2026-11-03

<!-- kind: history -->

A rigorous review of every test indexed in `TESTS.md` (plus the ones that were not) for
applicability (does the subject still exist / run), efficacy (would it fail on a regression),
consolidation, and what belongs in the harness instead of in a test. Seven reviewers read the
tests against the code they exercise; every headline claim below was independently re-verified
against the tree and the running containers.

Status key in the per-file tables: **keep**, **keep+fix**, **merge→X**, **split**, **rewrite**,
**move→shared**, **drop**.

---

## 1. What actually runs vs. what TESTS.md says

| Claim | Reality |
|---|---|
| 295 files indexed | Two on-disk files are not: `docling/tests/integration/graph_runtime_test.py` (by-hand, no runner) and `monitoring/docker-exporter/tests/cloudflare_audit_test.py` (copied into the image at `monitoring/docker-exporter/Dockerfile:16`, never executed). |
| ds-kernel: 19 boot suites "at container start" | `ds-kernel` is `profiles: [legacy-ds]` (`docker-compose.yml:839`); `.env` sets `CONTROL_NATIVE_DS=true`; the control plane launches the image with `Cmd: uvicorn worker.server:app` (`sandbox-broker/src/lib.rs:64`), bypassing `app/main.py`, `selfcheck`, `selftest`. No ds-kernel container runs. **None of the 19 suites or its live smoke run anywhere.** |
| nginx ws-guard: 12 tests "in the nginx image build" | No Dockerfile or compose entry references `ws-guard` (only its own `Cargo.toml` and `.gitleaks.toml`). Last commit 2026-09-20. Never built, never tested. |
| control-plane `cargo test` counts | 7 tests are `#[ignore]`; `control-plane/Dockerfile:18` has no `--include-ignored`. `identity_reads.rs` and `identity_writes.rs` (nonce/binding boundary) have **zero** running tests; `authority_live.rs` 0/1; `postgres.rs` 1/2; `identity_api.rs` 1/2; `tickets.rs` 13/14; `imports.rs` 6/7. |
| congress-sync "unit + DB integration" | `congress/sync/Dockerfile:10` sets no `CONGRESS_TEST_DB_URL`; `test_store` and the loader halves of `test_bills`/`test_votes` `skipUnless` at every build. The bot's `congress_store_test`/`congress_graph_test` mock `query`/`seats`/`committees`. **The bot↔sync SQL seam is tested nowhere.** |
| `scripts/test.sh cross` | Runs only `contracts_test` and research-graph. `alerting_test`, `env_loading_test`, `container_policy_test` (KeyErrors on retired `discord-link-test` at `:21`), `image_hardening_*`, all of `security/tests/`, `scripts/ablation/test_*` run only by hand. |
| 20 control-plane live scripts | None invoked by any script; 18 untouched since 2026-10-03/04 while `control-plane/src` changed five times since. `tests/live/identity_reads.py:18` hard-codes one user's `~/.agents/skills/...` path. |

**Pattern:** *skipped ≠ passed* has no guard anywhere. `#[ignore]`, `skipUnless`, a missing env var, a
compose profile, or a file that is copied but never `RUN` all look identical to green.

Measured boot gate (discord-bot, live `status.json`): **3070 checks, 0 failed, 138.9 s**;
docling 659; rag-mcp 50.

---

## 2. Defects in product code that tests hide or pin

1. **Tool catalog fails open under `enforce`.** `discord-bot/app/config.py:75` allows
   `off|shadow|enforce`; `discord-bot/app/tool_catalog.py:157` tests `mode == "on"` for the
   fail-closed branch. Under `enforce` an unreachable catalog `return local` — every datastore
   tool offered. `tool_catalog_test.py:110-127` and `server_approval_test.py:61` stay green via
   `patch.object(settings, "tool_catalog", "on")`, which bypasses pydantic. Live is `shadow`
   (`config.yaml:9`); dormant until the planned enforce flip.
2. **`ticket_backend` default is the retired store.** `config.py:143` defaults `"docling"`;
   docling writes raise 410 (`docling/app/main.py:804`). Only `config.yaml:7` saves a deployment.
3. **Bot tells users to run a retired command.** `discord-bot/app/bot.py:153` "Run `/access
   offboard`"; `access` is in `command_surface_test.RETIRED`; `onboard_test` pins the stale text.
4. **`GROUNDING=facts` promises nothing.** `selfcheck._grounding_covers_dispatch` requires a class
   to exist; the five politics tools classed `facts` (`tools.py:9641-9645`) record via bare
   `reasoning.record()` (`tools.py:3078,3367,3475,3646,3693`) with no `evidence.Contract` — no
   receipts — and a sixth tool could do the same unnoticed.
5. **Zip gate trusts the central directory.** `docling/app/sanitize.py:50-52` reads declared
   `file_size`; a lying header is untested. `sanitize_test` builds one 64 MB member labelled
   "400 MB" and no nested archive.
6. **Pinned grammar error**: `quiver_top_test.py:145` asserts `"1 without a Amount"`.
7. **Stale program comment**: `discord-bot/reasoner/verdicts.mg:21-24` says the time decls are
   unread; `aged`/`stale` at `:101-110` read them.

---

## 3. Applicability — tests of retired subjects

| Subject | Status | Tests that exist only for it |
|---|---|---|
| docling ticket vault as a write store | retired 2026-10-05 (`CONTROL_TICKET_API`, `INGEST_TICKET_ROUTES_RETIRED`, 410) | `ticket_client_test:254-291`; `ticket_tools_test:459-530, 563-578`; docling `work_test` (471 lines) and most of `work_routes_test` (keep `:123-145`, the 410 case); control-plane `tickets.rs:104,220,308` "matches docling's output", `tests/work_golden.py` (regeneration needs docling's `app/tickets.py`; last run 2026-10-04), the `WI` prefix pin at `tickets.rs:111-113` |
| docling Python provisioner | superseded by `control-plane/src/collection_provisioner.rs`, `identity_dashboard.rs`; `rag-provisioner` is an alias of `data-broker` (`docker-compose.yml:519`) | `docling/tests/boot/{dashboard_lease,collection_lifecycle,provisioner}_test.py`, all of `docling/tests/provisioner_boot/`, `startup_checks_test.py:74-94`, `docling/app/provisioner.py` itself |
| ds-kernel FastAPI/supervisor | `legacy-ds` profile; reimplemented in `control-plane/src/session_supervisor.rs`, `session_auth.rs` | `admission`, `data_admission`, `membership`, `revocation`, `gate`, `startup_checks`, `task_enforcement`, `principals`, `token_verify`, `shared_security`, `live/smoke_test`; `audit_hook_test.py:117-120` (`supervisor_log` imports `app.main`); `paths_test.py:77-92` (`disk_owner`) |
| X-Acting-User header trust | not a code path (`docling/app/authz.py:102-106` only warns; `ds-kernel/app/identity.py:38`) | premise of `agent_token_test`; ds-kernel `gate_test` |
| Static service secrets accepted | not deployed (workload tokens; no `INGEST_TASK_ACTOR_TOKEN` on docling-ingest) | `docling task_enforcement_test:85,106`; `rag-mcp workload_identity_test:118-136` |
| Python reference boundary impls | `.dockerignore`d, no image, no test reads them | `sandbox-broker/tests/reference/`, `security/browser-egress/tests/reference/`, `security/docker-read-api/tests/reference/`; `tests/cross/docker_read_api_test.py:424 --python-image` (parsed, never read); `boundary_benchmark.py:49-54` rollback tags; `security/compose.test.yml` stack |
| Migration-era consolidation | migration finished | `control-plane/tests/consolidation/*` (3) |
| `review_fixes_test` | dated changelog, not an owner | `:20`→reasoning, `:31`→hypotheses, `:44,65`→reasoning extensions, `:79`→source_specs, `:87`→operational; `:91-93` is a pydantic tautology (`config.py:276 le=16_384`) — delete |

**Still live despite the names** (do not remove): `claims_revise` and `claims_feedback` are chained
phases (`agent.py:1294-1344`); "Phase 3" `time_plumbing` is read by `verdicts.mg:101-110`;
`"iss": "discord-link"` survived as the issuer name (`beepboop_security/tokens.py:13`);
`_fec_best_candidate` is still called (`tools.py:2873,2898`); the two `sources/*.yaml` specs have
**not** superseded the hand-written fred/serp/quiver/integrity/politics tools.

---

## 4. Efficacy — recurring weaknesses

- **Summary lines that cannot report failure.** 71 of 175 Python boot suites print
  `"… passed, 0 failed"` as a literal or f-string (33 are hard-coded integers that drift, e.g.
  `history_test.py:429` "5 passed", `usage_metrics_test.py:249`, `data_sources_test.py:267` "32
  passed", `feeds_boundary_test.py:301` "35 passed"). The gate still closes (uncaught
  `AssertionError` → rc≠0 → `selftest.run_suite` marks failure), but `/healthz` counts are
  fiction and one failure hides every later check. Seven suites use an assert-abort `ok()` with
  the same effect (`politics:226`, `quiver`, `quiver_top:125`, `fred:78`, `serp:196`,
  `integrity:202`, `offshore:36`). `shared_security_test.py:110` prints a summary with an em-dash
  suffix that the runner regex does not match.
- **Hand lists where the code could be the oracle.** `telemetry_test` `EXPECTED`/`FAMILIES`
  (`:91,248-256`; misses 13 alternations in the dashboard regex and the five other emitting
  modules); `tool_provider_test.py:17-37` private group lists; `control-plane/tests/api.rs:92-110`
  nine `(method,path)` tuples instead of `describe::ROUTES`; `tool_policy_test.py:131-167`;
  `call_shadow_test.py:94 len(_IDS)==12`; `command_surface_test.py:346 ≤57` and docstring "ten"
  (there are eleven); `reasoner/main_test.go:40` rule floor `<15` against 29 rules;
  `feed_commands_test.py:143 COUNT(*)==15`; `feeds_boundary_test.py:28-49` vendor URLs.
- **Stubbing above the parser.** `offshore_test` replaces `_offshore_read` (Cypher never runs);
  `congress_store_test`/`congress_graph_test` mock every store call; `dataset_*_test` mock
  `_ds.post`. The good pattern is `corpus_scope_test.py:51-94` (MockTransport *behind* the real
  request hook) and `politics_test` (genuine upstream envelopes).
- **Secret-hygiene tests asserting on strings the test built**: `fred_test.py:141-157`,
  `serp_test.py:95-99`. `politics_test.py:265-271` and `source_specs_test.py:307-316` do it right.
- **Fake-model echo**: `goal_planning_test` `FakeModel` (`:45-62`) writes exactly the titles given,
  then the titles are asserted (`:124,149-151,195`).
- **Source-text greps as behaviour**: `interrupt_test.py:419-422`, `live/smoke_test.py:295-328`,
  `sanitize_test.py:80-85`.
- **Tautologies against the fake**: `ticket_client_test.py:160,184-188,233,264,275,282,284-289`;
  `ticket_tools_test.py:238,250-251,358` — all store semantics owned by the Rust suites.
- **Missing negatives at auth boundaries**: `/approvals` by non-requester / non-operator; expired
  approval record (`approval_commands_test.py:19`); `_server_approval` with mismatched
  `discord_id`; dispatch of an out-of-tier tool under `tiered` (only the registry is checked,
  `tool_surface_test.py:97-101`); session settlement by a different identity
  (`session_api_test.py:164-168` tests only stale); tampered `body_sha256` in
  `data_broker_test`; `startup_checks_test` covers 1 of 10 `selfcheck.CHECKS`;
  `control-plane/src/resource_auth.rs` and `identity_tasks.rs` have no `Denied` cases; gVisor is
  exercised by no automatic test (template string only, `sandbox-broker/src/tests.rs:14`).
- **Integer clamps**: ~20 inline `max(1, min(int(x), CAP))` in `tools.py` (810, 979, 991, 1229,
  1283, 1559, 1666, 1922-1923, 2054, 2351, 2424, 2565, 3212, 3433, 3581, 3743, 4087, 4134,
  4226); one test passes an oversize limit, none pass `0`, `-1`, or non-numeric.
- **Wall-clock**: `concurrency_test.py:175-180` (0.9 fudge); `reliability_test.py:244` sleeps 5 s
  for one assertion; `time_plumbing_test.py:272` `asyncio.sleep(0.05)` race;
  `goals.rs:474 SystemTime::now()`; `wakeup_delivery_test.py:41,53` fakes time by SQL `UPDATE`
  because `wakeup_delivery.py:71,88,104` call `time.time()` directly.
- **ssrf_test gaps**: decimal/octal literals, `max_redirects` exhaustion (`fetch.py:119`),
  `Location` to another scheme, userinfo. **cf_access_test** `expect_reject` swallows any
  `Exception` (`:76-80`).

**Anchors** (strong; consolidate onto these): `tool_execution_authz_test` (every handler × four
hostile contexts + revoke-mid-wait), `approval_test:649-655` (classification closure),
`interrupt_test`, `command_policy_test`, `goal_runtime_test`, `wakeup_delivery_test`,
`reasoner/main_test.go` (hand-built oracles for all six programs), docling `ssrf_test` (IP pinning
proven at `:104`), `token_verify_test`, `identity_workload.rs`, `docker_read_api_test`, rag-mcp
`guard_test.py:65-91`, `source_specs_test`, `telemetry_test`'s mechanism, `corpus_scope_test`.

---

## 5. Consolidation plan

### Delete / dissolve

Everything in §3; `review_fixes_test` (re-home 6 cases); `doc_id_guard_test` once the validator
type exists; `tests/consolidation/*`; `tests/reference/*` dirs; `security/compose.test.yml` and
`security/tests/{egress,integration,log_sink,playwright,runtime_limits}.py` (move
`unit_security.py`'s traversal cases to ds-kernel's keepers); `tests/cross/{broker_worker_test,
boundary_benchmark,image_hardening_test,image_hardening_unit_test}.py`; `egress_smoke.py` →
into `rust_boundaries_test`; the empty untracked `discord-bot/discord-bot/`.

### Merge groups

| Keep | Fold in |
|---|---|
| `tool_execution_authz_test` | `tool_policy_test` §2-6, `roles_test` §3-7, `approval_test:350-383` tier block, `private_research_test` PRIVATE_TOOLS surface |
| `interrupt_test` | `approval_cap_test`; drop `:419-422` source grep |
| `server_approval_test` | `approval_record_watch_test` |
| `command_policy_test` | DM gate from `private_research_test:50-75`, `deauth_test:18-20` tree asserts, `/approvals` help line |
| `session_api_test` + `mcp_api_test` | `local_api_test` admission matrix (`:78-110`); keep its revoked-mid-run (`:143-156`) and `is_admin` body rejection |
| `command_surface_test` | `describe_test` |
| `output_truncation_test` | `usage_metrics_test` |
| `identity_header_test` | `private_research_test:30-37` |
| new `contracts_test` (table: adapter, request, expected facts, receipt) | `evidence_test` core, `provider_evidence_test`, `integrity_contracts_test`, `quiver_facts_test` §1-2, `grounding_test` §4, `reasoning_test` `cve_tool_records`/`tools_record_by_kind`; shared helper replaces the four copies at `evidence_test:43-53`, `integrity_contracts_test:24-33`, `quiver_facts_test:33-41`, `grounding_test:170-179` |
| `tool_ledger_test` | `claims_footer_test` |
| `reasoning_test` → split `reasoning_engine_test` (§1c/1d/1g bridge + §14b-e) and `claims_semantics_test` (§3-13) | drop §1a-k rule semantics (duplicate `main_test.go`), §1h and §14a (duplicate import asserts at `reasoning.py:856-861,2523-2538`); move `end_to_end`/`empty_search_facts` to an agent suite |
| `ticket_tools_test` | `ticket_client_test` tools half (`:143-252`); keep ~90 lines of op/path/header/key/grant-cache contract |
| new `ticket_commands_test` | `ticket_history_test`, `ticket_lookup_test`, `ticket_reopen_test`, `ticket_search_test` §9/9b/11-11e/14 |
| `goal_steps_test` | `goal_planning_test:556-569`; move `goal_planning_test:586`→ticket_tools, `:606`→goal_runtime, `:671`→agent suite; `goal_runtime_test:59`→local_api |
| `goal_facts_test` | owns "Already on file" wording; `goal_worker_test`/`thread_memory_test` assert only that `goal_facts.note()` is included |
| `dscode_structure_test` | `dataset_forecast_test`, `dataset_profile_test`, `dataset_trend_test` (copy-paste; keep one authz/error loop) |
| `quiver_test` | `quiver_top_test` |
| new `member_lookup_test` | `congress_store_test`, `fec_member_match_test`, `politics_test:251-283` |
| `graph_test` | `graph_provisioning_test` |
| `feeds_boundary_test` (split its one 300-line function into cases) | `feed_health_test` |
| `corpus_scope_test` / `ingest_tracking_test` | dedupe the attachment block (`corpus_scope:245-266` vs `ingest_tracking:258-272`) |
| `thread_memory_test` | move `Capabilities` class (`:135-178`) to tool_provider/web_search suites |
| `hypotheses_test` | `review_fixes_test:31` |
| docling `policy_test` | `curator_test`, adding the *allow* branch |
| docling `job_admission_test` | `job_cancel_test` |
| docling `ingest_grant_lifetime_test` | `job_ban_test` as modes `signout_only`, `ban_then_fresh` |
| docling `agent_token_test` → `principal_of_test` | keep cases 2,3,5b,6/6b,7/7b; drop verifier duplicates of `token_verify_test` |
| docling `live/smoke_test` | `security/private_api.py`; wire `security/qdrant_rbac.py` into `test.sh live` |
| `control-plane/tests/tickets/{store,routes,chain,export}.rs` + `tests/common/mod.rs` (`Dir`, `clock()`, `actor()`) | `tickets.rs`, `tickets_phase3.rs`, `tickets_phase4.rs` |
| `shared/security/tests/` | `token_verify_test` → `test_tokens.py`, `principals_test` → `test_principals.py`, common head of `startup_checks_test` → `test_revocations.py`; then drop `contracts_test:137-144` |
| `discord-bot/tests/live/smoke_test` | strip to the live sections (`:147-197` RAG CRUD, `:334-351` web_search degradation); the rest duplicates boot suites with a magic `2000` |
| rag-mcp | add the `shared_security_test` shim (it imports `beepboop_security.workload`) |

### Bot ↔ Rust contract

The Rust integration tests own store semantics (ID numbering `tickets_phase3.rs:138`,
one-open-per-thread `tickets.rs:441`, idempotent replay `:833`, `before=` paging
`tickets_phase3.rs:578`, double-lease `goals.rs:536`, wakeup dedup `goals.rs:250`). The bot
tests own: path, method, grant op, headers, key derivation, and how 404/409/422 render. Every bot
assertion on what `FakeTicketStore` returns goes.

---

## 6. Bake into the harness (ranked by tests retired per line of code)

1. **One `ToolSpec` registration** in `discord-bot/app/tools.py` replacing the parallel tables
   `DISPATCH` (`:10588`), `TOOL_TIER` (`:10367`), `APPROVAL` (`:9392`), `_METERED` (`:9579`),
   `SERVER_GATED` (`:10133`), `GROUNDING` (`:9630`), `DOMAIN_TOOLS` (`:9590`), `PRIVATE_TOOLS`,
   `CURATED_TOOLS`:
   `name, handler, tier, effect: read|unattended_write|gated|metered, ask, server_gated,
   grounding: facts|prose|internal, contract | hand_coded, requires (settings gate), groups`.
   `__post_init__`/a registry validator enforces `gated ⇔ ask`, `server_gated ⇒ gated ∧ in
   CATALOG_TOOLS`, `grounding=facts ⇒ contract or hand_coded`, every integer property has
   `minimum/maximum`, every `*_id` property has a `pattern`. Derive the existing dicts from the
   registry so callers need not change at once. Generate Cedar `Tool` entities from it in
   `toolauthz.load_policy()` so `fakes.declare_tools` → `_TOOL_ENTITIES` and
   `selfcheck._cedar_agrees_with_tool_tier` disappear. Retires most of `approval_test`,
   `tool_provider_test`'s private lists, the four "registered everywhere" checks
   (`congress_graph_test:157-163`, `source_specs_test:67-76`, `serp_test:206-216`,
   `graph_test:276-279`), `ticket_tools_test:140-157`, and makes the politics-receipt gap
   impossible. Precedents already in the tree: `rag-mcp/tests/boot/guard_test.py:65-91`,
   `selfcheck._grounding_covers_dispatch`, `goal_worker.py:403` (`_LOOP_TAGS` vs
   `mangle.declared("loop")`).
2. **Validated newtypes.** Python: `DocId = Annotated[str, Path_(pattern=DOC_ID_PATTERN)]` on
   every `{doc_id}`/`{item_id}`/`{sha256}` route (five docling routes already do, `main.py:1037,
   1112,1127,1143,1163`) with one boot check over `app.routes`; `tools.segment(value, kind)` and
   `tools.bounded_int(value, lo, hi, name)` replacing the 20 clamps; `_RedactKeys` built from
   declared query-param secret names. Rust: `TicketRef`, `Iso` newtypes with validated
   constructors (`tickets_phase3.rs:119`, `tickets_phase4.rs:106`). Retires `doc_id_guard_test`,
   `doc_id_segment_test:66-76`, four per-file segment checks.
3. **Route scope as a type.** Python: mandatory `authz.require(scope)` metadata on every docling
   route (exists on `main.py:1091,1125,1191,1312,1320`); generate `task_http.operation()`'s table
   from it; `shared test_task_http.py:16-111` becomes "every route has exactly one scope". Rust:
   `control-plane/src/describe.rs:15 auth: &'static str` → enum; `tests/api.rs:89` iterates
   `ROUTES.filter(non-public)` instead of nine tuples.
4. **Enums for state vocabularies.** `GoalState(StrEnum)` in `goal_planning.py` (literals today
   in `goal_planning.py:360-371`, `goal_worker.py:235,166`, `goal_runtime.py:255`,
   `ticket_commands.py:36,79,336`, `agent._goal_guidance`, `goal.rs`) with
   `assert set(HEADS) == set(GoalState)` at import; `EventKind(StrEnum)` in `ticket_client.py`
   (duplicated at `ticket_client.py:211`, `fake_tickets.py:22`, the tool enum, and
   `tools._event_text` if-chain `tools.py:6766-6785` → `dict[EventKind, Callable]` with
   completeness assert); worker `_STOP_ORDER`/`_OUTCOME` (`goal_worker.py:405-424`) asserted
   against `loop.mg` heads like `_LOOP_TAGS` already is.
5. **Move into `selfcheck.CHECKS`**: core-program `rulelint` (today only in `rulelint_test`),
   `_facts_tools_leave_receipts`, catalog-mode legality (`tool_catalog.py:157` fix), reasoner
   binary matches `.mg` source. Cross contracts: no literal `N passed, 0 failed` in any suite;
   committed count of `#[ignore]` tests and env-gated Python tests (skipped ≠ passed).
6. **Hook order floor** in `tool_hooks.before()`: reserve `order < 10` for `_access`/
   `_egress_watch`; `tool_hooks_test` and `egress_watch_test:87-89` shrink to one assertion each;
   replace exact hook-name lists with relative-order checks.
7. **Injected clock** (`now = time.time` module attribute, patched in tests) in
   `wakeup_delivery`, `goal_worker`, `goal_facts`, `thread_memory`, `upstream_cache`.
8. **Command tier as decorator metadata**: `command_policy.MINIMUM` side table →
   `@tiered("operator")`; `configure(tree)` raises for an undecorated command.
9. **Settings-literal guard**: tests set modes through `Settings(...)` or a validating helper, never
   `patch.object(settings, …)` with a raw string (this is how §2.1 stayed green).

---

## 7. The harness itself

- **139 s gate is ~90 % import overhead.** `app.config+tools+agent+bot` ≈ 1.3 s per subprocess;
  median suite 1.07 s; 118 suites run sequentially (`selftest.py:186`) on a 32-CPU container.
  Blockers to parallelism: two shared sqlite paths in `_env.py:46,53`
  (`DISCORD_UPSTREAM_CACHE_PATH`, `DISCORD_FEED_DB_PATH`). Template `{suite}` into overlay paths
  in `suite_env`, then `ThreadPoolExecutor(min(8, cpu))` over `run_suite`. Expected gate ≈ 20 s.
  Also cut `reliability_test.py:244` 5 s sleep to 0.6 s; replace `concurrency_test` 4b/4c
  wall-clock with event ordering.
- **Flakiness is invisible.** Retry-once sets `flaky` (`selftest.py:154-158`) which reaches only a
  log line and `/healthz`; nothing in `test.sh`, `metrics.py`, or `alerts.yml` reads it. Emit
  `selftest_flaky_total`; print `FLAKY` in `test.sh status`; consider dropping the retry.
- **Four byte-identical `selftest.py`** (md5 `c7f62055…`) and `__main__.py` copies policed only by
  the non-gating `contracts_test:128-131`. Move to `shared/` and `COPY --from=shared-…` like
  `beepboop_security`/`public_http.py` already are (`discord-bot/Dockerfile:13,16,38`).
- **Shared `tests/boot/_check.py`** — `check(label, got, want=True)`, `check_true`,
  `check_raises`, `check_contains`, `run_unittest(*cases)`, `summary()`. Today: 5 distinct
  `check()` bodies across 43 files, 29 copies of the unittest-summary tail, 30 bare-assert files,
  17 literal-count files. `selftest._LAUNCH` already puts the suite dir on `sys.path[0]`
  (`selftest.py:57`), so `from _check import check` needs no runner change. Must be identical
  across services (or live in `shared/`) because `principals_test` is byte-identical ×3.
- **Shared `tests/boot/_scripted.py`** — one `ScriptedModel` with declarative `Tool()/Text()/
  Raise()/Sleep()` turns and a `loop(dispatch, tier, approve, settings)` context manager that
  patches `agent._model/DISPATCH/build_tools`, `tools.DISPATCH/TOOL_TIER/APPROVAL`, declares
  tools, binds a `RequestContext`, captures logs, and yields `.run(prompt) -> (result, log,
  cards, ledger)`. Replaces four `ScriptedModel` copies (`reliability_test:58`,
  `investigation_test:52`, `interrupt_test:73`, `tool_ledger_test:51`) and four `drive()`s.
- **Fixtures as files**: `tests/boot/fixtures/<tool>/*.json` for the inline envelopes in
  `politics_test:16-154`, `serp_test:19-191`, `integrity_test:20-192`, `offshore_test`,
  `quiver_top_test:15-103`, `quiver_facts_test:44-166`, `source_specs_test:152-181`; shared log-line
  fixtures for `traces_test`/`logs_api_test`/`telemetry_test`.
- **Paths**: `congress_graph_test:32,158` use `/app/...`, `source_specs_test:73` uses relative —
  pick one (derive from `Path(__file__)`).
- **TESTS.md is hand-maintained** (no generator). Generate it from docstrings and `#[test]`/
  `func Test`/`it(` counts, and make "indexed == on disk" and "ignored/skipped counts" a cross
  contract.

---

## 8. Per-file verdicts

### discord-bot — authorization / approval / identity

| file | verdict | reason |
|---|---|---|
| approval_test | keep+trim | closure `:649-655` is the value; drop tier block `:350-383`, selfcheck dupes `:638-647`; card wording → approval_card_test; collapses to one line after ToolSpec |
| approval_cap_test | merge→interrupt_test | three fakes, one counting loop |
| approval_card_test | keep | real rendering invariants |
| approval_commands_test | rewrite | add non-operator / non-requester / expired-record negatives |
| approval_record_watch_test | merge→server_approval_test | same fixture, same record |
| server_approval_test | keep+fix | `"on"` → `"shadow"`/`"enforce"` (`:61`); add cross-user decide negative |
| interrupt_test | keep | only end-to-end suspension; drop `:419-422` |
| tool_policy_test | merge→tool_execution_authz_test | §1 duplicates selfcheck; §7 hardcoded list |
| tool_catalog_test | rewrite | `"on"` illegal; test `"enforce"` → exposes fail-open |
| tool_provider_test | keep+fix | derive from `DISPATCH`/registry |
| tool_surface_test | keep+extend | add dispatch-under-tiered negative |
| call_shadow_test | keep | only `call_policy=enforce` suite; drop `_IDS==12` |
| command_policy_test | keep | absorb DM gate |
| roles_test | merge→tool_execution_authz_test | §1-2 duplicate selfcheck |
| tool_execution_authz_test | keep (anchor) | |
| tool_hooks_test | shrink | relative-order checks only |
| egress_watch_test | keep | stop pinning indicator set |
| text_guard_test, guardrails_test | keep | |
| local_api_test | shrink | keep revoked-mid-run + body rejection |
| session_api_test | keep+extend | settlement by different identity |
| mcp_api_test, task_grants_test, workload_identity_test, inference_auth_test, application_identity_test, deauth_test | keep | |
| data_broker_test | keep+extend | tampered proof |
| identity_header_test | keep | absorb private_research headers |
| private_research_test | split | → command_policy / identity_header / tool_execution_authz |
| startup_checks_test | extend | one injected fault per `selfcheck.CHECKS` entry |

### discord-bot — goals / tickets / durable work

| file | verdict | reason |
|---|---|---|
| goal_commands_test | keep | trim wording pins |
| goal_facts_test | keep | owns "Already on file" |
| goal_planning_test | split | move 586/606/671; drop note-bytes dup |
| goal_runtime_test | keep | move test 59 out |
| goal_steps_test | keep | reads `next.mg` declarations |
| goal_worker_test | keep | inject clock; delegate observation settlement |
| ticket_client_test | rewrite | ~90 lines of contract; drop tautologies, tools dup, docling section |
| ticket_history_test, ticket_lookup_test, ticket_reopen_test | merge→ticket_commands_test | |
| ticket_search_test | keep | drop 9/9b, 11-11e, 14 |
| ticket_tools_test | keep | delete `:459-530`, 15g/h; 1d/1e/1m → `load_policy` |
| checkpoint_test | keep | use `patch` not assignment |
| wakeup_delivery_test | keep | inject clock |
| operation_watch_test | keep | real counter |
| review_fixes_test | drop (dissolve) | |
| hypotheses_test | keep | absorb review_fixes:31; stop purging `reasoning.EXTENSIONS` |
| runbooks_test, preferences_test | keep | |
| thread_memory_test | split | `Capabilities` out |
| investigation_test | keep | shared fake; guard `main()` |

### discord-bot — claims / grounding / reasoning

| file | verdict | reason |
|---|---|---|
| reasoning_test | split | engine bridge + claims semantics; drop Go duplicates |
| grounding_test | keep; §4→contracts_test | §3 is not a completeness check — make it one via ToolSpec |
| evidence_test | keep as contracts_test core | |
| provider_evidence_test, integrity_contracts_test, quiver_facts_test (§1-2) | merge→contracts_test | |
| claim_assessment_test, claims_eval_test, claims_feedback_test, claims_revise_test, derived_claims_test, numeric_test, operational_test | keep | |
| claims_footer_test | merge→tool_ledger_test | |
| time_plumbing_test | keep | fix docstring; remove sleep race |
| rulelint_test | keep | core-lint → selfcheck |
| provenance_test, research_methods_test, tool_ledger_test | keep | re-home in TESTS.md grouping |
| reasoner/main_test.go | keep | raise rule-count floor |
| reasoner/temporal_canary_test.go | keep | |

### discord-bot — external-data tools

| file | verdict | reason |
|---|---|---|
| politics_test | keep+split | member_lookup block out; real counter |
| congress_graph_test | keep | fix absolute paths; registration → ToolSpec |
| congress_store_test, fec_member_match_test | merge→member_lookup_test | |
| roster_test, quiver_test, quiver_facts_test, integrity_test, source_specs_test, graph_test, graph_load_test, corpus_scope_test, corpus_upload_test, ingest_tracking_test, feed_commands_test, retrieval_dedup_test, reports_test | keep | fixtures → files where inline |
| quiver_top_test | merge→quiver_test | fix `:145` grammar pin |
| fred_test | keep+fix | capture the real httpx log line |
| serp_test | keep+fix | fixtures to files; real error shape |
| offshore_test | rewrite | Cypher-text invariant like `congress_graph_test:38-56` |
| data_sources_test, resource_commands_test | keep+fix | real counter |
| dataset_forecast/profile/trend_test | merge→dscode_structure_test | |
| graph_provisioning_test | merge→graph_test | |
| feed_health_test | merge→feeds_boundary_test | |
| feeds_boundary_test | rewrite | split cases; drop vendor pins |
| upstream_cache_test, browser_test | keep+fix | no import-time/global mutation |
| doc_id_guard_test | drop after newtype | |
| congress/sync tests | fix CI | `test.sh congress` with throwaway Postgres |

### discord-bot — agent loop / observability / misc

| file | verdict | reason |
|---|---|---|
| reliability_test, investigation_test | keep | onto `_scripted`; cut 5 s sleep |
| concurrency_test | keep | event ordering not wall-clock |
| output_truncation_test | keep | absorb usage_metrics |
| render_test | keep | add embed limits |
| history_test | keep | real counter |
| telemetry_test | rewrite lists | derive FAMILIES from panel regex; sweep `app/*.py` |
| traces_test, logs_api_test | keep | shared log fixtures |
| usage_metrics_test | merge→output_truncation_test | |
| describe_test | merge→command_surface_test | |
| command_surface_test | keep | "ten"→eleven; derive 57 |
| config_file_test | keep | only typo defence (`extra="ignore"`) |
| onboard_test | keep | retired-command sweep over all user-facing text |
| principals_test | move→shared | |
| shared_security_test | keep | drop em-dash suffix |
| live/smoke_test | rewrite | live sections only |

### docling

| file | verdict | reason |
|---|---|---|
| cf_access_test | keep+fix | narrow `except` |
| agent_token_test | rewrite→principal_of_test | |
| token_verify_test, principals_test | move→shared | |
| identity_config_test | keep | pin `:30-35` to one outcome |
| dashboard_lease_test, collection_lifecycle_test, provisioner_test, provisioner_boot/* | drop | provisioner retired; port the lease 401 matrix to control-plane if not already covered |
| job_admission_test | keep | absorb job_cancel |
| job_cancel_test, job_ban_test | merge | |
| ingest_grant_lifetime_test, admission_retention_test, deletion_publication_test, approval_binding_test | keep | |
| task_enforcement_test | keep | drop static-secret-accepted cases |
| ssrf_test | keep+extend | four cases |
| sanitize_test | keep+extend | forged `file_size`, nested zip, fix label |
| tenancy_test, registry_sql_test, policy_test, doc_id_segment_test, scan_test, scan_routes_test, search_limits_test, query_budget_test, citation_test, news_etl_test, feed_fetch_test | keep | |
| curator_test | merge→policy_test | add allow branch |
| startup_checks_test | rewrite | shared head → shared; drop `:74-94` |
| work_test | drop | vault write path retired |
| work_routes_test | shrink | keep 410 case |
| ticket_index_test | keep if indexer enabled | |
| live/smoke_test | keep | absorb security/private_api.py |
| security/qdrant_rbac.py | keep, wire into `test.sh live` | |

### ds-kernel

| file | verdict | reason |
|---|---|---|
| audit_hook_test, forecast_test, trend_test, session_data_test, map_assets_test, session_maps_test, paths_test, worker_transport_test | keep + **add a runner** | live in worker/kernels; nothing executes them |
| admission, data_admission, membership, revocation, gate, startup_checks, task_enforcement, principals, token_verify, shared_security, live/smoke | drop | retired FastAPI path; invariants in `control-plane/tests/kernel.rs` |

### rag-mcp, shared, cross, security, misc

| file | verdict | reason |
|---|---|---|
| rag-mcp guard_test, scan_states_test | keep | |
| rag-mcp workload_identity_test | keep | drop static-fallback `:118-136` |
| rag-mcp (missing) shared_security_test | add | |
| shared/security/tests/* | keep + grow | tokens, principals, revocation path |
| shared test_task_http `:16-111` | rewrite | generated completeness check |
| tests/cross/contracts_test | rewrite | drop ds-kernel peer, vacuous prefix check `:100-109`, copy-identity assertions |
| tests/cross/docker_read_api_test | keep | rust-only defaults |
| tests/cross/rust_boundaries_test | rewrite | keep egress half |
| tests/cross/alerting_test, env_loading_test; research-graph/tests; scripts/ablation/test_*; monitoring/docker-exporter/tests | keep, wire into `test.sh` | |
| tests/cross/container_policy_test | fix `:21-22` | |
| tests/cross/broker_worker_test, boundary_benchmark, egress_smoke, image_hardening_* | drop | |
| security/compose.test.yml + security/tests/* (except unit_security.py) | drop | |

### control-plane / other Rust / TS / promtool / joern

| file | verdict | reason |
|---|---|---|
| tests/authority_live.rs | drop | only test ignored |
| tests/postgres.rs | keep pure half; live half → `test.sh control-plane` | |
| src/identity_reads.rs, identity_writes.rs, identity_api.rs ignored tests | rewrite | seeded in-test SQLite with negatives (wrong principal, reused nonce, inactive binding) |
| tests/api.rs | rewrite route list | iterate `describe::ROUTES`; `auth` enum |
| src/describe.rs tests | keep | |
| tests/tickets.rs, tickets_phase3.rs, tickets_phase4.rs | merge→tests/tickets/* + tests/common | |
| tests/ticket_metrics.rs, kernel.rs, foundation.rs, readiness.rs, imports.rs, goals.rs | keep | share fixtures; inject clock `goals.rs:474` |
| tests/work_golden.py + fixtures/work | keep fixtures as native golden; drop generator and "docling parity" naming; drop `WI` pin | |
| src/ticket/{text,frontmatter,import}.rs | keep | rename "python" test names |
| tests/consolidation/*.py | drop | |
| tests/live/identity_*.py | merge with the Rust rewrites — one harness | |
| tests/live/probe, resource_probe, tool_catalog, tool_approvals | fold into `test.sh control-plane` | |
| remaining tests/live/*.py | keep by-hand; remove `~/.agents` path | |
| sandbox-broker, nginx/runtime, docker-read-api, browser-egress tests | keep | |
| nginx/ws-guard | built + tested in the nginx image (2026-11-04); runs under nginx-runtime on Grafana Live's WebSocket path | done |
| */tests/reference | drop | |
| vscode-extension tests | keep; add auth.ts/api.ts tests | |
| prometheus delivery_test.yml + alert-tests.py | keep; cover the 15 untested rules; wire alerting_test | |
| security/joern/tests | keep by-hand; fix TESTS.md wording | |

---

## 9. Order of work

1. §2 code fixes 1–3, 7; make `tool_catalog_test`/`server_approval_test` use legal values.
2. Harness: `_check.py`, `_scripted.py`, per-suite temp paths + parallel `run()`, FLAKY surfaced,
   `selftest.py` → `shared/`; forbid literal summaries as a cross contract.
3. Delete §3 retired-subject tests and dead code (flip `ticket_backend` default and
   `INGEST_TICKET_ROUTES_RETIRED` first); `rmdir discord-bot/discord-bot`.
4. §6 items 1–5 (ToolSpec, newtypes, route scope, enums, selfcheck moves) — most §5 merges then
   fall out as deletions.
5. Remaining §5 merges; wire orphans (`test.sh congress|control-plane`, cross additions); runner
   for ds-kernel keepers; decide ws-guard.
6. Regenerate TESTS.md from a generator; add "indexed == on disk" and skipped-count contracts.
