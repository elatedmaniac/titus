# Grounding the bot's claims in Mangle

<!-- gone: app/datalog.py -->

Decision of 2026-10-27: the claims checker's engine is Google's Mangle (a Datalog with
stratified negation, aggregation, structured data and provenance), embedded in a Go binary
that ships inside the bot image. This page records why, what phase 1 changed, and the phases
that follow. How the checker works today: [claim-checking.md](claim-checking.md).

## The goal, and why not a solver

The bot must state only what the tools it ran have established, and say when that evidence
is stale. Three verdicts carry that: a claim is **proved** by a recorded or derived fact,
**contradicted** by a fact that gives a different value where only one can be true, or
**unsupported** because nothing recorded settles it. The last two are closed-world questions
("no fact says otherwise", "nothing says this"), which is a database-with-rules problem.

Amazon's Bedrock Automated Reasoning checks are the closest industrial precedent: a
*translate* step turns prose into typed variable assignments and a *validate* step checks
SMT-LIB implications over them, and the documented weak point is translation ambiguity, not
solving. The checker already has that split (`mistranslated` is its `TRANSLATION_AMBIGUOUS`).
The recent literature agrees that a verified proof says nothing about whether the
formalization was faithful to the sentence. So:

- **Datalog with stratified negation** for the verdicts and for freshness: `unsupported` and
  `stale` are rules, with a proof tree for the footer.
- **An SMT solver (Z3)** only for the numeric slice later: ranges, unit conversions, date
  ordering, sums. Not the core.
- **Lean**, if ever, to verify the checker's rules (exhaustive, mutually exclusive verdicts),
  as AWS did for Cedar. Never at runtime.

Mangle over Soufflé because its provenance is a programmatic API (`provenance` package, a
derivation recorder in the engine) rather than an interactive debugger, it embeds in one
process, and it is active (v0.7.0, October 2026). Its risk is maturity: the project says it is
not a supported Google product. The rules are therefore kept to the fragment every Datalog
engine shares (positive atoms, comparisons, later stratified negation), so they port to
Soufflé or Nemo in an afternoon if Mangle stalls. The module is pinned
(`codeberg.org/TauCeti/mangle-go v0.7.0`).

## Phase 1 (done 2026-10-27): the engine swap

The 280-line hand-written engine (`app/datalog.py`: positive Datalog, semi-naive, first
derivation kept) is gone. In its place:

- `discord-bot/reasoner/`: a Go program embedding Mangle. `rules.mg` holds the research
  rules, `operational.mg` the admission and tool-ledger rules. Each rule is named by the
  comment above it; every ground predicate is declared. The binary reads facts as JSON on
  stdin and returns every derived fact with its rule and premises, choosing the smallest of
  several derivations. `go test` runs in the image's build stage.
- `discord-bot/app/mangle.py`: the `Model` (facts, `why`, `proof()`) and a client that runs
  the binary. No socket: the boot suites, which forbid network, exercise the real engine.
- `reasoning.py` keeps the vocabulary, kinds, translation and verdict logic unchanged; it
  reads the rule list back from the binary and asserts every declared predicate and arity
  against `VOCABULARY` at import.

Representation: numbers are Mangle floats (every number kind reads to a float), dates are
time constants so rules can order them (`:time:lt`; Mangle orders numbers and times but not
strings), everything else is a string. A date comes back in the form it arrived in.

Verified: the reasoning, grounding, evidence, operational, claims and provenance boot suites
pass; the frozen seed-20261018 extractions score identically under both engines (offline
`claims score`, dev and test splits); the full boot suite passes on the built image.

## Phase 2 (done 2026-10-27): verdicts as rules

`proved`, `contradicted` and `unsupported` are decided by `reasoner/verdicts.mg` with
stratified negation, no longer by `_check_one`:

```
unsupported(C) :- claim(C), !proved(C), !contradicted(C).
```

```mermaid
flowchart LR
    S[answer sentence] --> R["reasoning.py: read it<br/>kinds, resolution, polarity, id repair"]
    R -->|mistranslated / absent / unrecorded| V[verdict]
    R -->|Pending: meets, rival, names| E["verdicts.mg<br/>one engine run per answer"]
    K[kev / not_in_kev facts] --> E
    E -->|proved / contradicted / unsupported + proof| T["_settle: the because"] --> V
```

Python hands over what reading the sentence found: `claim`, `claim_of`, `meets(C, F)` (a
fact fits the claim argument by argument), `rival(C, F)` (another value for the claim's
single-valued attribute) and `names(C, S)` (the entity a KEV claim is about). The KEV
special cases are two rules that read the KEV facts themselves, so that contradiction's
proof rests on the tool's record. The binary now returns each derivation's **absence
leaves** (`Derived.absent`, `mangle.Why.absent`): `unsupported(c4)` carries
`proved(c4)` and `contradicted(c4)` as facts that were not on file.

Still in Python, as planned: kinds and tolerances, entity resolution, polarity, rival
readings, id repair, and the `absent` / `unrecorded` claims (their logic is about which
search ran, which is phase 3 territory once facts carry time).

Regression: the frozen seed-20261018 extractions score byte-identical to the pre-Mangle
checker on dev and test (test: catch 94.1%, false alarms 0.0%, coverage 99.3%); no verdict
moved, so this is a refactor of where the decision lives, not a new design.

Engine choice re-checked for this phase: the Rust port (`mangle-*` 0.9.2, 2026-10-03) has
stratified negation and `:time:` builtins, but its `ProvenanceEntry` holds only derived
fact and scanned premises (no rule, no absence leaves), so it cannot explain an
`unsupported` verdict. Go stays.

Next in this phase's line: the footer's "because" for unsupported reads the absence leaves
instead of the fixed text, and `absent` / `unrecorded` move into rules with phase 3.

## Phase 3: time

Every recorded fact gets `observed(Src, At)` (the tool call's time: the upstream cache's
`fetched_at`, so a cache hit carries its real age) and, where the source has one,
`as_of(Src, Date)` (a KEV `dateAdded`, NVD `lastModified`, GLEIF last update, FRED
observation date). The evaluation time arrives as a fact, `eval_time(Now)`, never the wall
clock, so an eval seed scores the same next week. `stale(C)` and "current as of" become
derived predicates; a claim about the present needs a fresh fact, and the footer cites the
observation date. This is the only mechanism that addresses "training cutoff versus the
current state of the world".

Freshness windows are data (`window(Pred, Hours)`), not rule text, so tuning one is a fact
change. The cache and the windows meet in one boot check: a policy's `ttl` must not exceed
the shortest window among the predicates its tool records, so the cache never serves
evidence the rules would call stale. Correctness needs no runtime sync, since each fact
carries its own observation time.

### Step 1 (done 2026-10-27): time reaches the rules

- `upstream_cache.fetch` notes each entry's `fetched_at` on a per-call context variable;
  the agent stamps the call's source with the **oldest** data it used, else the call's own
  time (`LoopState.observed`). A cache hit is as old as its fetch, not as the turn.
- Tools report the source's own record date with `reasoning.as_of(...)` (NVD
  `lastModified`, GLEIF `lastUpdateDate` so far) into `LoopState.as_of`.
- `verdicts.mg` declares `source_of(F, Src)`, `observed(Src, At)`, `as_of(Src, Date)` and
  `eval_time(Now)`; Python sends them for every fact a claim met or was opposed by (a
  derived fact names its ground premises' calls). `Research.now` fixes the evaluation time
  (evals), else the wall clock. The binary reports every declared ground predicate, read by
  a rule or not, and dates accept RFC 3339 instants.
- No rule reads them: the frozen seed scores byte-identical to the previous commit (with
  that commit's own binary) on dev and test.

### Step 2 (done 2026-10-27): the rules read time; the last verdicts leave Python

**The cache is bounded by truth, not only cost.** Each `upstream_cache.Policy` gains
`fresh`: how old its data may be and still stand for the present. The ttl must not exceed
it (asserted at import), and the stale-while-revalidate serve is cut at it, so the cache
never hands out as current what the rules would call stale; past the window the fetch
happens now, and only a down upstream (`stale_if_error`) still serves older data, marked
stale. Windows are data: a call's source carries the tightest `fresh` of the policies it
used (`window(Src, Hours)`), beside `observed`.

**Stale is a verdict.** In `verdicts.mg`:

```
aged(Src)      :- observed(Src, At), window(Src, H), eval_time(Now), Age = fn:time:sub(Now, At),
                  W = fn:duration:from_hours(H), :duration:gt(Age, W).
aged_fact(F)   :- source_of(F, Src), aged(Src).
freshly_met(C) :- supports(C, F), !aged_fact(F).
stale(C)       :- about_now(C), proved(C), !freshly_met(C).
```

`about_now` is read in Python (measured on a markets seed, 2026-10-28: 0 of 830 dated claims read
stale, and undated trade counts split by tense as intended; see claims-eval.md): a claim with no date argument of its own and no past tense
speaks of the present. A dated claim ("added to KEV on 2023-10-18") is never stale; a
present-tense one proved only from data past its window is, and the footer says when the
data was observed, its age and the window. The agent is not told the claim is false. A
source with no window never ages out.

**Why refresh is not a check-time step.** With the cache bounded, the only way aged data
reaches a claim is `stale_if_error`, where a refresh would fail too; refreshing after the
draft would also cost a redraft. Prevention lives in the cache; `stale` is the disclosure
when prevention could not happen. (Argued with the literature in the session of
2026-10-27: Cho & Garcia-Molina 2000 on refresh policy, Fan/Geerts/Wijsen 2011 on
currency, FreshQA/evolveQA on models answering with outdated facts.)

**The last verdicts leave Python.** `absent`, `unrecorded` and the assessment flip
("the sources disagree") are rules too. Python still does the matching and hands over
what it found: `held`, `no_match_for`, `off_question`, `not_listed_for`, `record_of`,
`record_gives`, `attr_of`, with `records_attr` (RECORDED_BY) and
`needs_explicit_negative` (NVD, GLEIF) as table facts, and `assesses(C)`. A new
`supports(C, F)` names what proves a claim, so an absence rests on the search that found
nothing and ages with it. `assessment(C, V)` gives an assessing claim its verdict from
its target's. Verdict decisions now in Python: none. Reading (kinds, resolution,
polarity, id repair, tense) and the because texts stay there by design.

**Scoring with time.** `eval_claims score --observed-age-days N --window-hours H` stamps
every frozen source N days old against a fixed evaluation time (`EVAL_NOW`,
2026-10-27T12:00Z), and reports proved claims read stale, dated claims read stale (false
staleness, must be 0) and true sentences read stale. Without a shift the frozen seed
scores byte-identical before and after each of these changes.

### Time: plain columns, not Mangle's temporal operators (measured 2026-10-27)

Mangle v0.7.0 has DatalogMTL (`@[start, end]` facts, `<-[0d, 7d]` past operators,
`WithEvaluationTime`, Allen relations). A probe of its provenance on the same freshness
rule written both ways:

| Form | Derives correctly | Proof |
|---|---|---|
| plain columns: `kev_seen(C, At), eval_time(Now), window("kev", H), :duration:le(Age, W)` | yes | rule + all 3 ground premises (observation, evaluation time, window) |
| temporal: `<-[0d, 1d] kev_seen(C)` | yes | `partial`, **0 premises**; the rule even prints as `<-[?, ?]` |
| interval binding: `listed(C)@[S, E]` | yes | `partial`, 0 premises |
| `stale(C) :- claim(C), !fresh(C)` over either | yes | rule + claim + absence leaf `fresh(C)` |

The explainer skips any temporal premise (`provenance.go`, `solveBodyRec`, `default:`
branch), so the observation a freshness verdict rests on could not be cited. `partial` is
also set on proofs using comparison builtins (`:time:ge`, `:float:ge`), with every data
premise still present, so the flag alone means nothing to this checker. Phase 3 uses plain
columns; `reasoner/temporal_canary_test.go` fails when a Mangle upgrade makes temporal proofs
carry their premises, which is the cue to revisit.

## Phase 4: claims first, and the numeric slice (2026-10-28)

**Claims first, as verify-then-render.** The strongest form would have the model emit typed
claims before any prose and render only verified ones. On a 40k-context local model that
doubles the final-answer cost on every message. The form built instead treats the draft as
the claim generator: its claims are translated and checked as before, and when any is
contradicted or unsupported the draft is rendered again from the verdicts (`reasoning.revise`,
one structured call with the draft and, per failed sentence, the verdict and the note naming
the recorded value and source) and checked again. The revision is kept only when it fails
fewer claims and contradicts nothing new; otherwise the draft stands with its footer. A kept
revision's footer says so (✍️). A draft with nothing failed costs nothing extra.
`check_claims_revise` (config) turns it off.

```mermaid
flowchart LR
    D[draft] --> X[translate] --> V[verdicts]
    V -->|all proved or stale| F[footer]
    V -->|contradicted or unsupported| R[render again from verdicts] --> X2[translate] --> V2[verdicts]
    V2 -->|fewer failed, nothing newly contradicted| F2[revised answer + footer ✍️]
    V2 -->|not better| F
```

**The numeric slice (Z3).** The translation step hands the checker a bare number; the
sentence wrote it with a precision ("$1.2B" is to a tenth of a billion) and sometimes a
modifier ("about", "over", "under"). `app/numeric.py` reads the literal nearest the claimed
number back out of the sentence, turns precision and modifier into constraints on the
recorded value, and asks Z3 whether the value satisfies them. Exact rational arithmetic, and
one constraint language for what comes next (sums over awards, unit conversions, ranges)
instead of another tolerance rule. The number kinds consult it whenever a sentence is in
hand (`kinds.SENTENCE`, set per claim by `check`); the 0.5% whole-number rule remains the
fallback when the sentence has no literal near the claim.

What moved, on the frozen extractions: markets seed dev, false alarms 1.6% → 0.0% (the
twelve `contract_quarter` sentences rounded in prose), catch unchanged at 98.9%; seed
20261018 byte-identical on dev and test. Judged on a new seed in claims-eval.md.

## Phase 5: sums and relations, and a silenced assessment (2026-10-28)

**Derived claims.** Four predicates are computed at check time rather than recorded by a
tool: `trades_count` (how many of a member's trades meet a ticker, a side or a period),
`contract_sum` (federal contract dollars over a period, from the actions in it or, when
there are none, the whole quarters), `lobbying_sum` (a client's filings over a period) and
`price_change` (the move between two closes, a signed fraction). `reasoning._derive` selects
the base facts the claim's group and period name, and adds the result to the model as a
fact whose `Why` carries a rule ("sum over 3 contract_action fact(s)") and the base facts as
premises. Nothing downstream is new: the match, the rival, the because, the source list and
the staleness verdict all walk the proof as they do for a Mangle-derived fact. A claim meets
only the fact derived for it, never another claim's derivation that a loose date happens to
match. No base fact in the period means no derived fact (unsupported), never a zero: the
sources are not complete. A trade count with nothing to meet is re-read as the provider's
`member_trade_count`.

```mermaid
flowchart LR
    C[claim: trades_count Pelosi, NVDA, 2024, 3] --> S[select base facts<br/>member · ticker · side · period]
    S --> D[derived fact<br/>Why: rule + premises]
    D --> Z{Z3: v == Σ parts ∧ literal}
    Z -->|sat| P[proved · sources via rule]
    Z -->|unsat| R[rival → contradicted<br/>'3 derived' and its sources]
    S -->|no base fact| U[unsupported]
```

**The solver's part.** `numeric.Derived` is the value: a sum, a count or a change over its
parts. `numeric.fits` adds `v == Σ parts` (or `(new − old) / old`) to the same solver as the
sentence's precision and modifier, so "about $3.4M across its awards" against three
obligations, one of them a negative de-obligation, is one question. Exact rationals mean
$1,500,000 + $2,011,347.95 − $100,000 written to the dollar is proved and the same written
$5.1M is contradicted, with no tolerance rule in between. Two readings came out of the
eval's oracle run: "adds up to $144,000" is a total, not the ceiling "up to" is elsewhere;
and a change is signed by its verb ("fell 5.6%" is −0.056), mirrored when the translator
signed the fraction from the verb and the literal reader saw no fall word. The `change`
kind (−1 to ∞) joins the number kinds; its percent literals read as fractions.

**A silenced assessment.** The one miss left from phase 4 was not a null value. On
"Previously, X was credited with 13 stock trades" the translator attached
`assessment='contradicted'` (it read the sentence as the answer correcting itself), and the
checker, finding no contradiction wording in the sentence, dropped the claim as
mistranslated: a wrong count went silent. The sentence asserts the claim, so it is now
judged as the assertion, with the because saying the assessment was ignored. A real
assessment ("the claim that X has 13 trades is contradicted by the data") still judges its
target as before.

What moved, on the frozen extractions: seed 20261018 byte-identical, plain and shifted;
markets-20261028 dev catch 98.9% → 100.0% and coverage 98.7% → 99.1%, exactly the eleven
assessed sentences. Judged on a new seed in claims-eval.md.

**Ranges (2026-10-29).** A sentence that gives a number as a range ("between 9 and 12
trades", "$1.1M to $1.3M", "5–6%") used to translate to one endpoint or null. Every number
kind's schema now also admits the string `lo-hi`, which the kind reads into `numeric.Range`
(a unit or percent sign on the second endpoint alone belongs to both: "1.1-1.3M", "5-6%").
The numeric slice finds both endpoints as literals in the sentence and asks Z3 for
`lo − half(lo) ≤ v ≤ hi + half(hi)` with the value or its derivation; with no sentence it
compares against the endpoints directly. A fact never carries a range (`canonical` drops one).
Date ranges are not a kind of their own: a period is two slots (`since`, `until`) and a
date argument is already a prefix ("2024-05" covers May), which is where a range on a
multi-valued predicate belongs; on a single-valued one it has no fact to be about.

```mermaid
flowchart LR
    S["'between 9 and 12 NVDA trades in 2024'"] --> T["translate: count = '9-12'"]
    T --> K["kind reads Range(9, 12)"]
    K --> L["literals in the sentence: 9, 12"]
    L --> Z{"Z3: 9 ≤ v ≤ 12 ∧ v == count(parts)"}
    Z -->|sat| P[proved]
    Z -->|unsat| C[contradicted]
```

## Phase 6: the loop (2026-10-29)

Every OODA phase existed; feedback never steered another observation. Two changes close the
loop, chosen over a `next_lookup` rule program (deferred) and a Go SDK (rejected, below).

**The feedback turn** (`agent._check_claims`). A draft whose claims fail is not only re-rendered
(phase 4) but re-researched: the verdicts become an observation for the agent (each failed
claim, its verdict and because, and the fact-recording tools of its domain,
`tools.DOMAIN_TOOLS`), the agent gets one more tool-using turn on the same conversation, and the
new draft is checked against the research that turn enlarged. It is kept only when
`reasoning.verified_better` holds, the same acceptance test the revise pass uses (fewer
failures, nothing newly contradicted, no proved claim lost, every removed contradiction now
proved). Approvals are denied for the turn's duration so it cannot suspend the message on a
card; Cedar, the hooks, the repeat throttle and the metered budget stay in force. One turn per
message, under `check_claims_feedback_seconds`; a kept turn's footer says 🔁.

```mermaid
flowchart LR
    D[draft] --> C1[check + revise]
    C1 -->|nothing failed| F[footer]
    C1 -->|failed claims| O[observation:<br/>verdicts + domain tools]
    O --> T[one more turn, tools on,<br/>approvals denied]
    T --> C2[check against the<br/>enlarged research]
    C2 -->|verified better| F2[new draft · 🔁]
    C2 -->|not better| F
```

**The unattended loop** (`app/goal_worker.py`, `reasoner/loop.mg`). The goal worker already
ran one milestone per poll. Now each run's claim check leaves a summary on the loop state
(`LoopState.review`: counts and up to eight failed claims), the worker persists it in its
registry, and the failed claims become the next run's observation ("establish each with a tool
call and record what you find, or drop it"). Whether the loop goes on is decided by the fourth
Mangle program, over integer facts the worker posts after each run: `run`, `max_runs`,
`reviewed`, `failed`, `failed_before`, `unchanged_streak`, `max_idle`, `remaining_seconds`,
`min_seconds`, `open_milestones`, `blocked_milestones`. Its rules: grounded (settled and the
last answer held), settled_unverified (settled with failed claims, listed to the owner),
settled (no check ran), blocked, no_progress (the idle cap, or as many claims failed as last
run with nothing on the ticket moved), budget (less goal time left than
`goal_unattended_min_seconds`, so a run `goal_runtime.begin` would refuse is never started),
run_cap; `go_on(N) :- run(N), !stopping(N)` otherwise. The rule that fired and the facts it
rested on are what the owner reads. The per-run budget is the existing `goal_run_seconds`.

```mermaid
flowchart LR
    R[run n: one milestone] --> K[claim check → LoopState.review]
    K --> F[loop facts]
    F --> M{loop.mg}
    M -->|go_on| O[failed claims → observation of run n+1] --> R
    M -->|stop R| P[pause or settle · the rule and its facts]
```

Judged: the feedback turn by the eval's natural run (12 answers, 2026-10-29: 6 turns taken, 2
kept, 5 of 12 remaining failed claims removed; the 4 rejections all re-researched with
`web_search`, which records no facts); the loop by a supervised goal in the admin channel, still
to be run. Frozen seeds byte-identical:
neither change touches how a rendered answer is checked. See claims-eval.md.

## Phase 7: money and votes (2026-10-30)

The money-in-politics tools (politics-tools.md) record facts keyed by the ids the sources
share: `bioguide:` members, `fec:` committees, `bill:<type><n>-<congress>`. Four rules join
them, so a sentence that ties a donor or a lobbying client to a member's vote is checked
against the three records that establish it, and its proof names the three tool calls:
`member_receipt` (a committee's receipt is its member's, through `campaign_committee`),
`funded_by`, `funded_vote` (`funded_by` beside `vote`) and `lobbied_vote` (`lobbied_on`, a bill
named in an LD-2 filing's issues text, beside `vote`). Two conflicts: a member recorded voting
two ways on one bill, and one member under two FEC candidate ids. `contribution_sum` is the
Python-derived sum (phase 5's `lobbying_sum` pattern) over `fec_contribution`, falling back to
`member_receipt` when the recipient named is the member. No new program; the research program
gained five declarations. Frozen seeds byte-identical (no stored extraction uses the new
predicates); judged live by the politics boot suite's end-to-end chain and the next natural run.

## Phase 8: what the facts call for, and evidence as a stopping rule (2026-10-31)

Runs 4 to 10 on TKT-0020 all ended on the repeat throttle while `loop.mg` said go on: the model
found work by repetition, and a note edit counted as progress. Two additions. `loop.mg` reads
four more integers the worker computes from the run's own research (`facts_recorded`,
`facts_before`, `lookups`, `repeat_share`) and stops as `no_evidence` (two runs with calls and no
fact) or `repetition` (half of four or more calls repeated). The fifth program, `next.mg`,
derives from the recorded facts and the lookups made which lookups would fill a gap the facts
expose (`lookup(Tool, Arg, Value)`, with the committee, bill or member in the facts' own id
forms, which `goal_steps.looked_up` also produces from the ledger so the negation meets). Its
output is advice in the run prompt, each line with its rule; the model's committed step
(`Next: tool(argument=value)` in a handoff or note, validated against the tool schema) sits
beside it. Judged on TKT-0020's evidence lines from run 11: lookups per run, repeat share,
facts recorded, and how runs end. See goals.md.

## Alternatives considered: manglekit (2026-10-29)

[manglekit](https://github.com/duynguyendang/manglekit) (Apache-2.0, Go, one author, v0.x) wraps
Go functions as "supervised actions": a Datalog policy is evaluated on the action's payload
before it runs (fail-closed; tiers T0/T1 block, T2/T3 advise), the output is reflected on after,
with explain output and OpenTelemetry spans linked to the rules that fired. Around that it
bundles an OODA loop runtime, Genkit/OpenAI/Gemini adapters, an MCP client, a BadgerDB quad and
vector store, and offline rule induction with signed learned rules. Evaluated for the bot
harness and rejected.

```mermaid
flowchart LR
    A["tools.authorize<br/>Cedar calls.cedar · before hooks · approval cards"] --> R[run the tool<br/>evidence contracts record facts]
    R --> C["reasoning.review<br/>Mangle verdicts · Z3 · revise pass · footer"]
    A -. "manglekit interceptor<br/>would sit here (Go only)" .-> A
    C -. "manglekit reflect<br/>would sit here (generic)" .-> C
```

| manglekit layer | What the bot has | Fit |
|---|---|---|
| pre-check on payload facts | Cedar (12 policies, enforcing, schema-validated) + hooks + cards | overlap |
| post-execution reflect | typed claims, kinds, stale, derived sums, Z3 | ours is the specific one |
| OODA loop, Genkit flows | the Strands loop in Python | would replace, not plug in |
| Silo (quads + vectors) | data broker stores, research graph | duplicate |
| rule induction | none, by design: rules are judged on fresh seeds | contrary stance |
| explain + spans → rules | `because` text, Loki, `/metrics` | the one real gap; plumbing |

**Deciding facts.** (1) It is a Go SDK for Go handlers; our tools are Python coroutines, so the
only ways in are an HTTP sidecar (`mkit serve`, API undocumented) in an authorization path that
is in-process and runs under the boot suite's no-network rule, or a rewrite of the loop in Go.
(2) It pins `mangle-go v0.5.0` and `replace`s google/mangle; the reasoner pins v0.7.0 and
depends on its provenance behaviour (absence leaves, rule names in proofs, the temporal canary),
so the two cannot share a module. (3) Both of its checks duplicate layers that are enforcing,
tested and judged (catch 99.6–100%, false alarms 0–0.9% on the last three seeds), and its
learned rules run against the project's rule that verdict-moving changes are judged on a new
seed with the frozen seed byte-identical. The dependency weight (Genkit, two LLM SDKs, BadgerDB,
Cayley, OTel) for a policy check adds supply-chain surface the project otherwise pins and audits.

**Taken without the dependency (2026-10-29).** Rule-linked observability: every `Checked`
carries the verdicts.mg rule that decided it (`rule`), the rules its meeting or rival fact was
derived by (`derived_by`) and the calls it rests on (`sources`), and `review` logs one
`verdict claim=… rule=… derived_by=… sources=…` line per claim, so Loki answers "which rule
fired" without reading footers. And, if two policy languages ever bite, a `calls.mg`
program run by the existing binary would put permission in Datalog too; today Cedar's schema
validation and policy ids are the feature.

## Housekeeping: evidence roles, and the engine's clock (2026-11-01)

**One boundary for absent and unrecorded claims.** `_verdicts` used to hand verdicts.mg the
absence bookkeeping from two ad hoc dicts (`held0`, `q1`, `rec0` ids minted per predicate, with
the because reading the same dicts by other keys). It now reads a typed list: `Pending.evidence`
holds `Evidence(role, about, call, source, label, off_question, gives)`, one per thing the
matching found, and `_verdict_model` states each as `c<i>.e<j>` in its role through one table
(`_EVIDENCE_ROLES`: `held`, `no_match_for`, `not_listed_for`, `record_of`, the last with its
source as a third argument; `off_question` and `record_gives` are flags on the same id). The
because and `_support_sources` read the same list. Two guards: at import,
`_VERDICT_FIXED | roles | flags == declared(verdicts)` (a predicate declared in verdicts.mg with
no emitter fails there), and boot test 14 builds a fixture that exercises every role and flag and
asserts every declared predicate is stated, each piece under one id, with its call. Frozen seeds
20261018 and markets-20261102 byte-identical, dev and test.

**The 30 s timeout was a guess** (set with the engine swap, never measured). Measured on a
checkout, 2026-11-01: rules-only 2.5 ms, 20 facts 12 ms, 40 claims (verdicts) 6 ms; a 200-entity
ownership chain 4.2 s, all of it in explaining the 20k `owned_by` facts the chain derives
(`MaxProofs: 16` per fact), so the cost is provenance over transitive closure, not evaluation.
Every run is now timed: `/metrics` exposes `discord_bot_reasoner_seconds` (a histogram by
program; `histogram_quantile(0.5, …)` is the median, the fullest bucket the mode) and
`discord_bot_reasoner_recent_median_seconds` (the last 256 runs); a run over a quarter of the
limit logs a warning with its fact count. The limit is `reasoner_seconds` (config, default 30),
to be reset from the measured distribution once a few days of real traffic are in Prometheus.
Beside it, `discord_bot_claim_checks_total{brief}` counts checked answers by whether the turn
called `research_brief` first, now that the prompt asks for it.

## Phase 9: a core and its extensions (2026-11-01)

Adding a fact family took three descriptions of the same thing (the `VOCABULARY` tables, inline
`reasoning.record` calls, evidence-contract projections) plus a `Decl` and a Go rebuild, and the
one declarative path for a new source (`sources/*.yaml`) recorded no facts at all. Three changes,
one stance: the vocabulary in `reasoning.py` and the rules in `reasoner/*.mg` are the **core**,
read-only and shipped in the image; everything else is an **extension** that the core wins against.

```mermaid
flowchart LR
    subgraph core [core: read-only, in the image]
        V[VOCABULARY · ARG_KIND · kinds] --- R[rules.mg · verdicts.mg]
    end
    S["sources/*.yaml<br/>facts: per operation"] -->|register_extension<br/>at import| V
    S -->|decls per request| E[reasoner binary]
    R --> E
    P["rule_propose<br/>(agent)"] -->|engine check:<br/>named · stratified · known| H[(hypotheses.sqlite<br/>proposed)]
    H -->|shadow run| B[research_brief: H lines, not evidence]
    H -->|/rules Approve<br/>(admin)| A[(approved)]
    A -->|rules per request| E
    A -->|register_extension<br/>head → vocabulary| V
```

**Facts declared beside the data.** A spec's operation carries a `facts:` block (`FactSpec`:
predicate, meaning, cues, `args` argument→column, `kinds`, `single`, `optional`, `prefix`,
`as_of`). `reasoning._load_spec_extensions` registers each predicate at import through
`register_extension` (vocabulary, argument kinds, optional set, domain, typed claim schema,
prompt); `source_fetch` records the facts from every row; `source_describe` says what an
operation records; the feedback turn's hints name `source_fetch` for the domain; the checkable
block of the system prompt lists the domain. The binary takes the new predicates' arities in
the request (`decls`), so a new source needs no Go rebuild; its declarations are composed
behind the embedded program, and a declaration the core already makes is an engine error. A
spec fact that names a core predicate (`name`) records into it under the core's definition.
First source: `sources/propublica_nonprofits.yaml` (ProPublica Nonprofit Explorer: search,
organisation by EIN, Form 990 filings; `nonprofit_revenue/assets/expenses/liabilities/ruling/state`
plus `name`). Chosen because it is keyless and its records have single-valued attributes per
period, so a wrong revenue reads as contradicted, not unsupported.

**One description, incrementally.** New sources go the declarative way. Tools with their own
code keep the Python path; `python -m app.reasoning scaffold 'pred(a: kind, …)'` prints the
`facts:` block or the table entries for a signature, with the problems the tables would raise
first. Migrating the existing `record()` call sites to contracts is left for when each tool is
touched.

**Rules the agent proposes, the owner approves** (`app/hypotheses.py`, `rule_propose`,
`/rules`). A proposal is one named Mangle clause plus its head's meaning, argument names and
kinds. Before it is kept the engine reads it (`reasoner <program> check`: parsed, analysed,
stratified, every body predicate known) and the store refuses a head that is a core or
source-recorded predicate: a rule derives its own predicate and may use the core only in its
body, so the core cannot be redefined from here. A kept proposal runs in **shadow**: on each
`research_brief` its derivations are listed as `H` lines marked not evidence, computed on a copy
of the ground facts, never in the model a verdict reads; its hit count accrues. An admin
approves or rejects it with `/rules` (buttons, identity re-checked per click). Approved rules are
appended to the research program per request and their heads join the vocabulary live (claim
schema and prompt included), so an answer's claim in a derived predicate is checked like any
other and its proof names the rule and the tool calls. Rejected rules stop running; decisions
persist in `hypotheses.sqlite` beside the feed store. Not built: a rule that moves verdicts on
the frozen seeds (none can: the seeds' extractions name no extension predicate), and automatic
promotion — approval is a human click by design.

Verified: Go tests (request decls and rules; unnamed, core-conflicting and unstratifiable
refused); `source_specs_test` (the spec registers everywhere, `source_fetch` records facts from
a one-record body and a list, a claim proves and a wrong one contradicts);
`hypotheses_test` (engine refusals, shadow then approval, rejection); frozen seeds byte-identical.

## Phase 10: ground facts for free, and a linter (2026-11-02)

The before-hook gives every tool call its authorization; this gives every structured result
its facts, whether or not anyone has declared a predicate for them yet.

**A projection is the whole declaration.** `evidence.Projection` carries `meaning`, `kinds`,
`single`, `prefix` and `rows` (an output field holding a list of records). `observed()`
registers a declaring projection as an extension when the contract is wrapped (the core wins,
as for a spec) and reads one fact per row; a row's missing argument falls back to the output's
own field, so the subject travels into every row of its list. A predicate for a coded tool is
one line in its contract.

**Rows and cells.** Every structured result also leaves `row(RowId, Tool)` and
`cell(RowId, Column, Value)` facts (`reasoning.observe_rows`: numbers as floats, booleans as
yes/no, text to 200 characters, one level of nesting flattened to `outer.inner`, lists skipped;
200 rows and 40 columns per call). They are recorded as they come (`RAW`, no kind reading),
tool-only (never a claim), absent from the brief's premises (one count line instead) and from
absence matching. Declared in `rules.mg` with `Value` bound `/any`. No core rule reads them;
their point is prototyping: a proposed rule may derive from a source's columns before any
predicate exists for them —

```
# revenue by year from the rows
rev(E, P, U) :- row(R, T), cell(R, "ein", E), cell(R, "tax_prd_yr", P), cell(R, "totrevenue", U).
```

— seen in the brief within one message as hypotheses, then promoted to a `facts:` block or a
`Projection`, which add what a rule over cells cannot: kind reading on both sides and the
single-valued argument that makes a wrong value *contradicted*.

**The linter** (`app/rulelint.py`; `python -m app.rulelint FILE [program]`). The checks a
reviewer makes, in words, before the engine's: a `# name` above every rule, unique; the
clause's shape; every body predicate known with its arity (declarations, vocabulary, heads
in the same text, `:builtins`); safety (head variables, negated atoms, comparisons and
inequalities bound by a positive premise, or by `=` from bound variables); no `_` wildcard
(a wildcard premise drops out of the proof); no bare words; kinds (`:float:` on numbers,
`:time:` on dates, `:lt` warns on floats; constants of the argument's kind; a variable joined
across two kind families warns); and stratification within the text. Errors refuse a proposal
with the list; warnings ride on the tool's reply. The same lint runs over the six core programs
in a boot test and found one drift on its first run (a rule name used twice in verdicts.mg,
renamed). Finding worth recording: Mangle's analysis accepts a negative self-dependency and
only evaluation refuses it, so `reasoner <program> check` now runs the stratifier over no facts
before it answers.

Each phase is judged on the claims eval against a **new** seed, per
[claims-eval.md](claims-eval.md).
