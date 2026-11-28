# Claim checking over tool facts

The Discord bot checks its own answers against the structured data its tools returned in the
same message. Tools record **ground facts**; a Datalog engine (Google's Mangle, embedded in a
small Go program) derives what follows from them by fixed rules; after the answer is written, a narrow model call translates each factual
sentence into **claims**, and the engine gives each claim a verdict. The reader sees the
result as a footer under the answer.

The model only translates. It never judges whether a claim is true: that is decided by
matching against recorded facts and rules, so a verdict can always be traced to the tool call
that produced its evidence.

Code: `discord-bot/reasoner/` (the engine: Mangle in Go, with `rules.mg`), `discord-bot/app/mangle.py`
(the model and the client that runs the engine), `discord-bot/app/reasoning.py` (vocabulary, brief,
check, footer), `discord-bot/app/kinds.py` (how values are read). Why Mangle, and what comes next:
[mangle-reasoner.md](mangle-reasoner.md). Measurements and the
history of each design choice: [claims-eval.md](claims-eval.md).

## How a message is checked

```mermaid
flowchart TD
    Q[User question] --> A[Agent loop]
    A -->|calls| T[Recording tools<br/>lei_lookup, threat_lookup, ...]
    T -->|reasoning.record| S[Per-call sink]
    S -->|outcome ok or empty| F[loop.facts<br/>predicate, args, source call]
    F -->|on request| B[research_brief tool<br/>premises, derived, conflicts]
    B --> A
    A --> R[Final answer text]
    R --> X[Translation step<br/>one structured model call, no tools]
    X --> C[Typed claims]
    F --> E[Mangle model<br/>facts + rules.mg]
    C --> V[check: verdict per claim]
    E --> V
    V -->|contradicted or unsupported| Rv[Render again from the verdicts<br/>one structured call] --> X
    V --> Ft[Footer appended to the answer]
```

1. **Recording.** `agent._run_tool` opens a sink (`reasoning.SINK`) around each tool call. The
   tool's code calls `reasoning.record(predicate, *args)` from the structured data it fetched,
   never from its own prose. When the call ends with outcome `ok` or `empty`, its facts are
   filed in `loop.facts`, each tagged with the call that produced it (`S3 lei_lookup(lei=…)`).
   An empty search keeps its `no_match` fact: that is what proves an absence.
2. **Reasoning.** `Research(facts).model()` runs the rules to a fixed point. Every derived fact
   keeps its first derivation, so `proof()` unfolds any conclusion to the source calls behind it.
3. **Brief (optional, model-facing).** The `research_brief` tool lists the premises (P1…),
   derived conclusions (D1…, each with its rule and premises), conflicts between sources, and a
   warning that anything not listed is not established. The tool description tells the model
   to call it before concluding an investigation and to cite P/D numbers.
4. **Check (after the answer).** `agent._check_claims` runs `reasoning.review` when the
   message recorded any facts and `check_claims` is on. It extracts claims, checks each, and
   appends the footer. A check that times out or fails leaves the answer unchanged.
5. **Render again (claims first).** When a claim is contradicted or unsupported, the draft is
   rewritten from its verdicts (`reasoning.revise`: the recorded value replaces a contradicted
   one, an unsupported assertion is removed or said to be unestablished) and checked again.
   The revision is kept only if it fails fewer claims and contradicts nothing new; its footer
   says ✍️ revised. `check_claims_revise` turns this off.
6. **Numbers.** A number is compared with the precision and modifier the sentence wrote
   ("about $1.2B", "over 9"), decided by Z3 (`app/numeric.py`); see
   [mangle-reasoner.md](mangle-reasoner.md), phase 4.
7. **Derived claims.** A count or total over a qualifier or period (`trades_count`,
   `contract_sum`, `lobbying_sum`) or the move between two closes (`price_change`) is
   computed from the recorded facts the claim names (`reasoning._derive`), added to the model
   as a fact with its premises, and decided by the solver together with the sentence's
   literal (`v == Σ parts`). No facts in the period is unsupported, never zero; a trade count
   with nothing to meet is the provider's `member_trade_count`. See phase 5.
8. **Ranges.** A number given as a range ("between 9 and 12", "$1.1M to $1.3M") translates to
   the string `lo-hi`; the kind reads it into a `Range`, and the solver bounds the value by
   the endpoints as the sentence wrote them. A fact never carries a range.
9. **The feedback turn.** When the check leaves a claim contradicted or unsupported, the agent
   gets the verdicts as an observation (each failed claim, its verdict, and the fact-recording
   tools of its domain, `tools.DOMAIN_TOOLS`) and one more tool-using turn, with approvals
   denied so it cannot suspend the message. The new draft is checked against the enlarged
   research and kept only when `reasoning.verified_better` says so; its footer says
   🔁 re-researched. `check_claims_feedback`, `check_claims_feedback_seconds`; once per message.
10. **The unattended loop.** In goal runs (`goal_worker`), each run's check leaves a summary on
   the loop state; the failed claims become the next run's observation, and
   `reasoner/loop.mg` decides whether the loop goes on (grounded, settled, blocked, no
   progress on claims or milestones, budget, run cap). The owner is told which rule stopped it.

## Facts and what records them

Ids carry their source in their form: `lei:<LEI>`, `uei:<UEI>`, `icij:<node>`, `award:<id>`, a
CVE id, an ATT&CK id (T/TA/G/S/M). Every value is read by its **kind** (`kinds.py`) into one
canonical form before it is stored, and claims go through the same readers, so GLEIF's `MT`,
the Offshore Leaks' `Malta` and an answer's `Republic of Malta` compare equal. A value that
is not of its kind (a jurisdiction of "Undetermined") is not recorded.

| Tool | Facts it records |
|---|---|
| `lei_lookup` (GLEIF) | `name`, `alias`, `jurisdiction`, `created`, `lei_issued`, `entity_status`, `lei_status`, `direct_parent`, `ultimate_parent`, `parent_unreported`, `no_match` |
| `federal_recipient`, `federal_awards` (USAspending) | `name`, `alias`, `recipient_parent`, `award`, `no_match` |
| `offshore_search`, `offshore_node`, `offshore_contractors` (ICIJ Offshore Leaks) | `name`, `offshore_record`, `jurisdiction`, `created`, `inactivated`, `offshore_link`, `leak_match`, `no_match` |
| `threat_lookup`, CVE (NVD, EPSS, CISA KEV) | `published`, `cvss`, `severity`, `epss`, `affects`, `kev`, `not_in_kev`, `ransomware_use`, `no_match` |
| `threat_lookup`, ATT&CK | `name`, `alias`, `attack_object`, `tactic`, `no_match` |
| `sec_company`, `sec_search` (EDGAR) | `no_match` only |
| `member_lookup` (congress.gov + OpenFEC) | `name`, `alias`, `fec_candidate`, `campaign_committee`, `no_match` |
| `lobbying_filings` (lda.gov) | `lobbying_spend`, `revolving_lobbyist`, `lobbied_on`, `no_match` |
| `fec_contributions` (OpenFEC) | `name`, `fec_contribution`, `no_match` |
| `congress_votes` (congress.gov) | `name`, `alias`, `vote`, `vote_tally`, `no_match` |
| rules over the four (`reasoner/rules.mg`) | `member_receipt`, `funded_by`, `funded_vote`, `lobbied_vote`; `contribution_sum` summed in Python; see politics-tools.md |

The full predicate list, with argument names and meanings, is `VOCABULARY` in
`reasoning.py`; argument kinds are `ARG_KIND`, and arguments a sentence may leave unstated
are `OPTIONAL`. The translation step's schema and prompt are generated from these.

## Rules

`discord-bot/reasoner/rules.mg` is plain Datalog in Mangle syntax, without negation or
aggregation, so every program has one least model and evaluation terminates. Each rule is
preceded by a `# comment` that becomes its name in proofs and in the brief; the engine refuses an
unnamed rule. Every tool predicate a rule reads is declared there (`Decl`), and `reasoning.py`
checks each declaration against `VOCABULARY` at import, so a predicate renamed on one side fails
at start-up, not at the first message.

The engine is the `reasoner` binary, built in the image's Go stage and run per evaluation over
stdin/stdout (no socket, so the offline boot suites exercise the real engine). Numbers travel as
floats (every number kind reads to one), dates as time constants Mangle can order
(`:time:lt`), everything else as strings; derived facts come back with the rule that fired and
the premises it used, and the smallest of several derivations is kept. A checkout builds the
binary with `make -C discord-bot/reasoner`; `DISCORD_REASONER_BIN` points the bot at another.
The operational check (`operational.py`) runs its own small program, `operational.mg`, through the
same binary.

- **Derived facts:** `owned_by` (direct parent, ultimate parent, recipient parent, and
  transitively through direct parents); `contractor_in_leaks` (a strong- or family-tier
  name match); `exploited` (listed in KEV); `urgent` (exploited and CVSS 9.0 or higher).
- **Conflicts between sources:** two ultimate parents, an ownership cycle, inactivated
  before created, KEV both listing and not listing a CVE, two CVSS scores, added to KEV before
  NVD published, a CRITICAL label on a score below 9.0.

## Checking a claim

Each claim is `predicate(args…)` plus the sentence it came from. `check()` tries these in order;
the first that applies gives the verdict.

```mermaid
flowchart TD
    C[Claim] --> V1{Predicate in vocabulary,<br/>claimable, right arity?}
    V1 -- no --> M[mistranslated]
    V1 -- yes --> V2{Negative predicate<br/>without a negation word?}
    V2 -- yes --> M
    V2 -- no --> V3{Positive claim in a<br/>clause that denies?}
    V3 -- yes --> D[Re-read as its denial<br/>and check that]
    V3 -- no --> V4{Every value of its kind,<br/>required values stated?}
    V4 -- "no, but a valueless attribute<br/>in a denying clause" --> D
    V4 -- no --> M
    V4 -- yes --> V5{Id the answer never gives?}
    V5 -- "one recorded entity<br/>the sentence names" --> RP[Use that id]
    V5 -- otherwise --> M
    V5 -- no --> V6{Sentence reads as<br/>another predicate?}
    RP --> V6
    V6 -- yes --> M
    V6 -- no --> V7{Matching fact or<br/>derived fact?}
    V7 -- yes --> P[proved, or resolved<br/>for a reference predicate]
    V7 -- no --> V8{A different value where<br/>only one can be true?}
    V8 -- yes --> X[contradicted]
    V8 -- no --> U[unsupported]
```

- **Five verdicts.** `proved` (a recorded or derived fact matches), `contradicted` (a source
  gives a different value where only one can be true, or the record lists what the claim
  denies), `unsupported` (nothing recorded settles it), `mistranslated` (the claim cannot be
  read: a wrong-kind value, a missing value, an invented id, a rival reading), and `resolved`
  (below). A missing fact is never "false": the sources are not complete.
- **Roles.** `name`, `alias` and `attack_object` are *reference* predicates: they say how a
  source refers to something. A matching one is `resolved`, which the footer neither counts nor
  shows; it can flag a sentence that misnames something but never prove one. `name` and
  `alias` are one set of names. `no_match` is *tool-only*: what a search did. Its claim form is
  `absent`.
- **Polarity.** A sentence that denies something is checked as the predicate that states the
  denial (`DENIES`, `DENIAL_OF`, `DENIAL_ARGS`): "no evidence that CVE-X is exploited" is
  `not_in_kev(CVE-X)`, whatever predicate the translation chose. The denial test reads only the
  clause carrying the claim's values ("…, though that does not imply wrongdoing" does not deny
  the main clause).
- **Absence.** `absent(source, subject)` is proved only by a successful search of that source
  for that subject, and only if the search used a name the user asked about. It is
  contradicted when the source returned a record of the subject.
- **A record without an attribute.** `unrecorded(id, attribute)` ("the record does not state
  an incorporation date") is contradicted when the record has the attribute, and proved when
  the record was fetched and lacks it. Only attributes the tool always records when the source
  has them can be proved missing (`RECORDED_BY`).
- **Rival readings.** Each predicate has cue words (`VOCABULARY`); a claim whose sentence uses
  another predicate's cues and none of its own is mistranslated ("LEI issued 2019-10-18" is
  `lei_issued`, never `created`).

## Reading the footer

The footer is the last lines of the answer, in Discord's small text:

```
-# 🔎 checked: 5 proved from tool facts · ⚠️ 1 contradicted · 2 not established by the research · 1 could not be read
-# · contradicted: “CVE-2024-0001 has a CVSS score of 9.8.” (source says cvss(CVE-2024-0001, 5.3) — S7 threat_lookup(query=CVE-2024-0001))
-# · unverified: “Microsoft acquired King in 2016.” (an acquisition with a date or amount; no tool records acquisitions)
```

| Footer term | Meaning | What to do |
|---|---|---|
| proved from tool facts | A tool in this message returned exactly this | Nothing; the source call is in the logs and the brief |
| ⚠️ contradicted | A tool returned a different value | Treat the sentence as wrong; the line names the source call |
| not established by the research | Shown as "unverified"; no recorded fact settles it | Verify elsewhere; it may be true, it is just not checked |
| could not be read | The claim did not translate cleanly | Nothing is implied about the sentence |

Each sentence is counted once per claim kind. At most seven detail lines are shown, and only
for contradicted or unverified sentences.

An answer whose tools recorded no fact (web search, page fetches and corpus passages are
prose; see `tools.GROUNDING`) is still read for two things, in `reasoning.prose_checks`.
Contradiction wording is marked unsupported as before. Sentences carrying a figure (a
thousands-grouped or decimal number, a percentage, money, a count with a unit; not a bare
year) are marked `unverified`, and the footer says `N figures from prose sources, unverified`
with no line per figure; a figure quoted from a fetched page is a quotation and stays as
written. A sentence that presents those figures as confirmed ("confirmed", "verified",
"primary data", "official figures", "exact") is `unsupported` under the predicate
`verification`: the draft goes through the same revision pass, which rewrites that sentence
to say where the figures were read rather than that they were verified, and the agent's
feedback turn may send it back to its tools. This came from an evaluation in which a
search-only turn presented five invented state totals as "confirmed from primary data" and
the check never ran. An answer with no recorded facts and no figures has no footer.

## Settings and operation

| Setting | Default | Effect |
|---|---|---|
| `check_claims` (`DISCORD_CHECK_CLAIMS`) | `true` | Off skips the check and the footer |
| `check_claims_seconds` (`DISCORD_CHECK_CLAIMS_SECONDS`) | `120` (config.yaml sets `420`) | Time limit for extraction, check and revision; on timeout the answer is sent with a footer saying the check did not finish |
| `check_claims_revise`, `check_claims_revise_seconds` | `true`, `60` | The render-again pass and its own budget inside the check |
| `check_claims_feedback`, `check_claims_feedback_seconds` | `true`, `240` | One tool-using feedback turn after a draft fails, and its budget |
| `reasoner_seconds` (`DISCORD_REASONER_SECONDS`) | `30` | One run of the Mangle binary. Measured medians are milliseconds; `/metrics` `discord_bot_reasoner_seconds` (histogram by program) and `discord_bot_reasoner_recent_median_seconds` say what real traffic takes before the limit is tightened |

`/metrics` also counts `discord_bot_claim_checks_total{brief="yes"|"no"}`: checked answers by
whether the turn called `research_brief` before drafting, which the system prompt asks for.

All are fields of `discord-bot/app/config.py`, set in `discord-bot/config.yaml`. The
translation step uses the bot's own model: about 30 s for a four-sentence answer, several
minutes for a row-heavy markets answer (a "who traded what this week" table is one claim per
row), which is why the budget is 420 s. A check that does not finish appends
`🔎 checked: ⏱ the claim check did not finish within 420s; nothing above was verified`, so the
reader never mistakes an unchecked answer for a clean one.

Logs (`docker logs discord-bot`, or Loki `{container="discord-bot"}`):

- `verdict claim=c<i> verdict=… predicate=… rule='…' derived_by=… sources=…`: one line per
  claim, key=value: the verdicts.mg rule that decided (by its comment name), the rules the
  meeting or rival fact was derived by (`count over 3 stock_trade fact(s)`, a rules.mg rule),
  and the tool calls it rests on. A Loki query over `rule=` answers "which rule fired".
- `claims checked n=<N> proved:… contradicted:…`: one line per checked answer, with each
  verdict and claim.
- `claim check timed out rid=…` and `claim extraction failed`: the answer went out unchecked,
  with the ⏱ footer line saying so.

## What it cannot check

- **Only the recording tools above.** Answers built from web search or fetch, the research
  corpus (`rag_search`), FRED, QuiverQuant or the browser record nothing, so their sentences
  are at most "not established by the research".
- **Acquisitions, motives, wrongdoing.** No tool records them. A deal sentence with a year or
  an amount that the translation step skips is still marked unverified (`unclaimed`).
- **Within one message.** Facts are per message; an earlier message's research is not
  reused.
- **What a source does not record.** A source's silence proves an absence only for
  attributes in `RECORDED_BY` and searches that ran; everything else stays unsupported.

## Adding a fact family

The design rule: fix a **class** of inconsistency, never a per-source or per-spelling patch.
A value from a shared standard gets a kind; a value from one source's own catalogue becomes an
entity with `name`/`alias` facts.

### The declarative way: a data source that records facts (since 2026-11-01)

A query-API source (`sources/<id>.yaml`, [data-source-specs](../discord-bot/sources)) declares
the facts each operation records in a `facts:` block, and nothing else is written:

```yaml
domain: nonprofits            # the claim domain (an existing one, or the source's own)
operations:
  organization:
    facts:
      name:                   # a CORE predicate: records into it, the core's definition wins
        args: {id: ein, name: name}
        prefix: {id: "ein:"}  # ids in the source's form
      nonprofit_revenue:      # a NEW predicate, declared here
        meaning: the organisation's total revenue in USD for the tax period
        cues: revenue|income|took in
        args: {id: ein, period: tax_period, usd: revenue_amount}   # argument -> column
        kinds: {id: entity, period: date, usd: money}              # kinds.py names
        single: usd           # one value per (id, period): another value contradicts
        as_of: updated_at     # the source's own date for the row
```

At import `reasoning._load_spec_extensions` registers every such predicate (`VOCABULARY`,
`ARG_KIND`, `OPTIONAL`, the domain, the translation schema and prompt) and the engine is told
its arity per request (`decls`), so no Go rebuild. `source_fetch` records the facts from every
row; `source_describe` lists them; the feedback turn's hints name `source_fetch` for the domain.
The core vocabulary and `reasoner/*.mg` are read-only: a spec that tries to redefine a core
predicate, or give a core argument name another kind, fails at boot with the reason
(`extension_problem`). `sources/propublica_nonprofits.yaml` is the worked example, and
`python -m app.reasoning scaffold 'pred(id: entity, period: date, usd: money)'` prints the
block (and the Python entries, for a tool with its own code) for a signature.

### A tool with an evidence contract

A contract's `Projection` can declare its predicate and read rows (since 2026-11-02):

```python
Projection("nonprofit_revenue", ("subject", "year", "revenue"), rows="filings",
           meaning="the organisation's revenue for a tax year", kinds={"year": "date", "revenue": "money"},
           single="revenue", prefix={"subject": "ein:"})
```

`observed()` registers it beside the core at wrap time and records one fact per row with a
receipt. Every structured result also leaves `row`/`cell` facts, so a rule can be prototyped
over raw columns with `rule_propose` before the predicate is declared at all
([mangle-reasoner.md](mangle-reasoner.md), phase 10). `python -m app.rulelint FILE` lints a rule
file the way a proposal is linted.

### A tool with its own code

1. **Record in the tool** with `reasoning.record(pred, *args)`, from structured fields only,
   with ids in their source's form. Facts recorded outside a tool call are dropped.
2. **Declare the predicate** in `VOCABULARY`: argument names, a one-line meaning (it goes into
   the translation prompt), cue words, and the index of its single-valued argument (or `None`).
   Map each new argument name in `ARG_KIND`, and list unstated-able arguments in `OPTIONAL`.
3. **New value type?** Add a `Kind` to `kinds.py` with its reader and comparison, or use a label
   kind (`_label_kind`, with aliases for a source's own codes).
4. **Negative or attribute?** A denial predicate goes in `NEGATIVE`, with `DENIES` and
   `DENIAL_ARGS` entries; an attribute a tool always records goes in `RECORDED_BY` and in the
   `attribute` kind. Import-time assertions in `reasoning.py` reject an inconsistent table.
5. **Rules** go in `reasoner/rules.mg` (a verdict rule in `verdicts.mg`), each with a `#`
   comment line above it naming it: the binary refuses an unnamed rule. A new ground predicate
   is declared there and given a tag in `reasoning._VERDICT_TAGS`; one that carries a piece of
   absent/unrecorded evidence is an `Evidence` role in `_EVIDENCE_ROLES`. The import-time
   assertions reject a declaration with no emitter, and boot test 14 asserts every declared
   predicate is stated from a fixture that exercises each role.
6. **Test and measure.** Add boot tests to `discord-bot/tests/boot/claims_semantics_test.py` (claims, verdicts, the footer) and `reasoning_engine_test.py` (the reasoner bridge and predicate roles). Get sentence
   templates from an independent agent that sees only the predicate's meaning, tune on dev
   splits, and judge the change once on a newly sampled test seed ([claims-eval.md](claims-eval.md)).

## How well it works

Latest test split (seed 20261018, v1.4.1, scored once): 94.1% of seeded false sentences
flagged, 0.0% of true sentences flagged, no false sentence proved, 99.3% of true sentences
proved. On real bot answers labelled blind, the checker still misses errors outside its
vocabulary, and a registry timestamp read as a UTC date endorsed one false incorporation date.
Method and latest figures: [claims-eval.md](claims-eval.md); every earlier version: [claims-eval-log.md](claims-eval-log.md). Open issues: the section below.

## Open problem: false contradictions from derived totals

Merged from `docs/claim-contradictions.md` on 2026-11-12.
<!-- gone: docs/claim-contradictions.md -->

Status: open research question, 2026-11-06. This doc covers what goes wrong and how the
checker states the conflicting facts. It does not propose a final fix. The partial fixes
already deployed are described in "What is deployed".

### The issue

The claim checker (`discord-bot/app/reasoning.py` plus `reasoner/verdicts.mg`) turns each
sentence of an answer into a typed claim. It then compares the claim with facts that tools
recorded during the turn. A sentence that states a total, such as a sum of lobbying spend,
is checked against a value the checker computes itself from the recorded facts. That value
is a "derived fact".

A total is only comparable with a derived total over the same population. The population is
the set of records, the period, the filters and how complete the data is. The answer and the
checker often disagree on the population while agreeing on every individual record. The
checker then reports a contradiction that is not one. A contradiction makes the claim fail,
which starts a rewrite and a research retry. The rewrite can make a correct answer worse.

```mermaid
flowchart LR
  T[tool rows] -->|record| F[base facts<br/>lobbying_spend]
  A[answer sentence] -->|translate| C[claim<br/>lobbying_sum]
  F -->|_derive: sum over client + period| D[derived fact]
  C --> M{amount matches?}
  D --> M
  M -->|yes| P[proved]
  M -->|no| R[rival -> contradicted]
```

### Data points (TKT-0024, PhRMA and the Inflation Reduction Act, 2026-11-06)

All data is from `lobbying_filings` (lda.gov) for client PhRMA, filing year 2022, and
`congress_votes` for H.R. 5376 (117th Congress).

#### 1. Scope mismatch: a bill-scoped total against the client's whole spend

The answer said: "The $860,000 is the sum of the 12 filings whose issue text names H.R. 5376
by number."

The footer said it was contradicted, because "source says lobbying_sum(PhRMA, 2022, 2022,
1.605e+06 derived)". That derivation summed across four searches the turn had run, for
"H.R. 5376", "Inflation Reduction Act", "Build Back Better" and "drug pricing".

| Population | Filings | Sum |
|---|---|---|
| Filings naming H.R. 5376 by number, distinct | 12 | $860,000 |
| Every PhRMA filing the turn saw, any issue | about 29 | $1,605,000 |

Both numbers are right for their own population. The claim vocabulary had no way to say
"only filings naming this bill".

#### 2. Duplicate rows inflate the population

lda.gov returns a filing once per lobbying activity that matches the issue filter. Here is
one query (PhRMA, "H.R. 5376", 2022, 25 rows):

| Filing id | Registrant | Quarter | Income | Times returned |
|---|---|---|---|---|
| `707a2b69` | Forbes-Tate | Q4 | $80,000 | 5 |
| `cd215273` | Forbes-Tate | Q3 | $80,000 | 5 |
| `c3cfece2` | Williams & Jensen | Q2 | $50,000 | 3 |
| `a91912a4` | Williams & Jensen | Q1 | $50,000 | 2 |

The API also lists an amendment beside the report it replaces. Tarplin's Q4 report
`059daa25` ($80,000) was superseded by amendment `3c2e263c` ($80,000).

The fact store is a set, so identical rows collapse. But "rows on file" (29) counted each
duplicate. The model read that number as the number of filings. In the first run it could
not total by quarter at all.

#### 3. Wrong date dimension

`lobbying_spend` used to be dated by the posting date (`dt_posted`). A Q3 report is posted
in October. A per-quarter claim ("Q3 2022 was $X") was therefore summed over the wrong
reports. Forbes-Tate's Q3 report `cd215273`, posted 2022-10-20, counted toward Q4.

#### 4. Partial data: a page is not a total

The tool shows at most 25 rows. When 29 are on file, any sum over what was shown is a floor.
Before the fix, a derived floor below a correct claimed total read as a contradiction.

#### 5. Unrecorded fact, then a rewrite that contradicts itself

`congress_votes` printed "latest action 2022-08-16: Became Public Law No: 117-169" but
recorded no fact for it. The claim "H.R. 5376 became law" was therefore unsupported. The
rewrite replaced it with "The research did not establish this." The model's own opening
line still said the tool "did record the latest action". So the shipped answer contradicted
itself.

#### 6. Answer arithmetic and scope choices the checker cannot see

These come from the later runs:

- One answer listed four Q3 filings summing to $300,000 but stated "$280k". This went
  unchecked because the claim check timed out on that turn.
- The live re-check counted Tiber Creek Group's Q3 filing (`33c340f1`, $80,000), which names
  "Build Back Better" and not H.R. 5376. That gave $920,000 against the earlier $860,000.
  The issue-text filter on lda.gov matched it, so whether it belongs is a judgement call.
- The same answer called its total a lower bound because duplicate rows were dropped. In
  fact nothing was missing.

#### Related: freshness mixed across sources (fixed)

`member_lookup` read the member roster (fetched three days earlier, 7-day window) and
OpenFEC (fetched that turn, 3-day window). The checker took the oldest fetch time and paired
it with the tightest window, so freshly fetched facts were marked "stale".
`upstream_cache.window_hours` now ends the window when the first source actually goes stale.

### How the checker states the conflict

#### Base facts (recorded by tools)

| Predicate | Arguments | Recorded by |
|---|---|---|
| `lobbying_spend` | client, registrant, amount, date | `lobbying_filings`, QuiverQuant lobbying |
| `lobbied_on` | client, bill | `lobbying_filings` (any bill in the issue text) |
| `lobbied_in` | client, registrant, date, bill | `lobbying_filings`, tool-only, added 2026-11-06 |
| `coverage` | source, query, shown, on_file | `lobbying_filings`, tool-only, added 2026-11-06 |
| `bill_status` | bill, stage, date | `congress_votes`, added 2026-11-06 |
| `no_match` | source, query | any search that found nothing |

"Tool-only" means the predicate is in `TOOL_ONLY`. A claim can never be translated into it.
It exists only to qualify other facts.

#### Derived facts (computed per claim, `reasoning._derive`)

`DERIVED` maps a claim predicate to an operation over a base predicate:

```python
"lobbying_sum":    ("sum", "lobbying_spend", {"client": "client"}, "date", "amount"),
"lobbying_sum_on": ("sum", "lobbying_spend", {"client": "client"}, "date", "amount"),  # + lobbied_in join
"contribution_sum": ("sum", "fec_contribution", {"contributor": ..., "recipient": ...}, "date", "amount"),
"trades_count":    ("count", "stock_trade", {...}, "date", None),
```

For a claim `lobbying_sum(client, since, until, amount)`, `_derive` does the following:

1. It selects every `lobbying_spend` fact whose client matches the claim (entity matching
   through names and aliases) and whose date falls in `[since, until]`.
2. It adds the fact `lobbying_sum(client, since, until, Derived("sum", parts))` with a `Why`
   naming every premise.
3. It compares the claimed amount with the derived value. Numbers are compared under the
   claim's rounding interval, and Z3 handles exact rational sums (`numeric.fits`).

The grouping key is only `client` plus the date window. Nothing in the derivation knows
which query produced a fact, which bill a filing named, whether a row was a duplicate or an
amendment, or whether the search saw everything.

#### The verdict rule (`reasoner/verdicts.mg`)

```prolog
rival(C, F)   % a fact gives another value for the claim's single-valued attribute
contradicted(C) :- rival(C, F), !proved(C).
unsupported(C)  :- claim(C), !proved(C), !contradicted(C).
```

Python decides whether the derived fact is a `rival` (in `_check_one`, the `DERIVED` branch). Any
derived value that does not fit the claimed amount becomes a rival. So "not equal" is read as
"contradicted". That is sound only under three assumptions, none of which the data
guarantees:

- **Same population.** The claim and the derivation select the same records.
- **Closed world.** The recorded facts are all the records that exist for that population.
- **Identity.** Each base fact is one real-world record, with no duplicates and nothing
  superseded.

#### The conflict, written as facts

Data point 1, as the checker saw it:

```text
claim:    lobbying_sum("PhRMA", "2022", "2022", 860000)        # sentence scoped to H.R. 5376
facts:    lobbying_spend("PHRMA", "TARPLIN ...", 80000, ...)    # ~29 rows, 4 searches, any issue
derived:  lobbying_sum("PhRMA", "2022", "2022", Derived(sum, [80000, 80000, 50000, ...]) = 1605000)
verdict:  rival -> contradicted
```

The sentence's scope ("filings naming H.R. 5376") was lost in translation, because the
predicate had no argument to hold it.

### What is deployed (2026-11-06)

| Assumption violated | Change | Where |
|---|---|---|
| Identity | One row per `filing_uuid`; the latest amendment stands for its registrant, client and quarter | `tools._distinct_filings` |
| Date dimension | `lobbying_spend` dated by the first day of the quarter covered | `tools._period_start` |
| Same population | `lobbying_sum_on(client, bill, since, until, amount)` sums only filings with a matching `lobbied_in` | `reasoning._derive` |
| Closed world | `coverage` with shown < on_file makes the derived sum a floor. A claim at or above the floor is unsupported. A claim below it is still contradicted | `reasoning._lower_bound` |
| Unrecorded fact | `bill_status(bill, stage, date)`, with a `bill_stage` label kind | `tools._bill_stage`, `kinds.py` |

These changes are specific to lobbying. `contribution_sum`, `contract_sum` and
`trades_count` have the same structure and the same exposure. The frozen markets seeds score
identically before and after. No politics seed has been sampled to measure a gain.

### What is deployed (2026-11-07): the tool reports the total

Phase 1 of `derived-totals-plan.md` made the checker refute a derived total only on positive
evidence (a complete derivation, or a deduplicated floor). On the frozen markets seeds that
cut the wrong totals it flags from about 91% to about 60%, because the seeds carry no
evidence of completeness at all: the facts say which rows were seen, not which query
produced them or how far back it reached. No verdict rule can recover information the tool
threw away, so the fix is upstream of the checker.

**The tool computes the total and says so.** `quiver_data`, `lobbying_filings` and
`fec_contributions` end their output with a totals block the model is told to quote rather
than add rows itself ("Totals over the 18 rows shown (2024-01-15 → 2026-11-05; 1,038 older
rows on file are not shown, so for anything before 2024-01-15 these are floors: say 'at
least'; quote these totals; do not add rows yourself)"), grouped as the dataset is read
(member and side, client, ticker; the price change for `daily_prices`). The model's job
becomes selecting and quoting a figure, with its hedge attached, instead of arithmetic.

**The same block is a fact.** Completeness is recorded per query, in the form each source
can honestly state:

| Source | Order of rows | Fact | Complete when |
|---|---|---|---|
| QuiverQuant | newest first | `reach(quiver, rows, query, since, until, shown, on_file)` | `shown >= on_file`, or the claim's window starts after `since` (every record newer than the oldest shown was seen; the oldest day itself may be partial) |
| LDA | by posting date | `coverage(lda, query, shown, on_file)` | every coverage fact for the entity is whole (exact counts) |
| OpenFEC | by amount | `coverage(fec, query, shown, on_file)` | the page held fewer rows than asked: the only proof, since OpenFEC's counts are approximate |

`reasoning._complete` reads them uniformly: a fact applies to a claim when its query is
`all` or names one of the claim's filter entities (member, ticker, client, contributor,
recipient). The provider-total heuristics of phase 1 (`member_trade_count` against the rows
on file, which never matched because the count is lifetime) are gone; the contracts rule
that trusts the provider's own quarterly totals stays.

The frozen seeds predate these facts, so they still score at the phase 1 level. Measuring
the gain needs a markets seed sampled with the tools as they now are.

### What is deployed (2026-11-07, later): identity is a fact too (phase 2)

Phase 2 of the plan asked for duplicates and amendments to resolve in rules over per-row
`record` facts. With the tool already reporting totals, the lighter form is the same shape as
completeness: the tool collapses its rows to one per real-world record before recording or
totalling them, and records `identity(source, rows, query)` to say so. `reasoning._identity`
reads it the way `_complete` reads `reach` and `coverage` (query `all` or one of the claim's
entities); the static set of "deduplicated predicates" is gone.

| Source | Key | What is dropped | Fact |
|---|---|---|---|
| QuiverQuant trades | member, ticker, side, date, range/amount | a trade disclosed twice (report and amendment) | `identity(quiver, stock_trade, ticker\|all)` |
| QuiverQuant awards | ticker, date, amount, agency, description | a repeated action row | `identity(quiver, contract_action, …)` |
| LDA | `filing_uuid`, then latest amendment per registrant/client/quarter (`_distinct_filings`) | activity repeats, superseded reports | `identity(lda, lobbying_spend, query)` |
| OpenFEC | `sub_id`; memo entries (`memo_code` X) | repeated transactions; conduit/earmark restatements | `identity(fec, fec_contribution, key)` |
| QuiverQuant lobbying | none (no filing id) | nothing | no fact: below its floor is only bounded |

Two verdict changes follow. A claim below a floor whose rows have identity is contradicted
("below the 5 already on file across 5 records"); trades gain this, Quiver lobbying rows lose
it (6 refutations on the frozen ticker seed, which were unsound). And a window the tool saw
whole with no row in it now derives a total of zero (`_derive_empty`, premises the covering
`reach`/`coverage` facts), so "2 trades in 2027" against a feed reaching back to 2026 is
contradicted ("no record in this period, which the tool saw whole") rather than left
unsupported; a claim of zero there is proved.

FEC's amendment indicator is not read: OpenFEC's processed Schedule A/B already serves the
current version of each transaction, and a dropped memo entry is reported under the totals
block ("2 memo or repeated entries not counted"). `coverage` for FEC keeps the page's full row
count, so dropping memo rows never makes a page look whole.

### Open questions to research

1. **Population as a first-class object.** Should a derived total carry its population
   (the filters, the source queries and a completeness flag) as data, and should rivalry
   require equal populations? Relevant prior work: aggregate queries under the open-world
   assumption, and certain and possible answers for aggregates over incomplete databases.
2. **Closed-world declarations.** Which tool results may be treated as complete? Candidates
   are a provider's own total (QuiverQuant `quiver_total`, OpenFEC `by_employer`), a fully
   paged result, or local closed-world assumptions per source and query.
3. **Bounds instead of values.** A partial sum gives an interval, `[floor, unknown]`. With
   upper bounds as well (for example, the count on file times the maximum amount), a claim
   could be judged against an interval rather than a point. Z3 already handles the
   arithmetic.
4. **Scope extraction.** The translator must carry qualifiers such as "naming H.R. 5376",
   "in Q3" or "from pharma PACs" into arguments. Two choices are open: a new predicate per
   scope (as `lobbying_sum_on` does), or one generic `filter` argument over a small filter
   language.
5. **Record identity and versioning.** Should base facts carry a record id and a
   `supersedes` relation, so duplicates and amendments resolve in the rules rather than in
   each tool?
6. **Answer self-consistency.** The answer's own claims could be checked against each other
   (Mangle conflict rules over claims, not facts) to catch a rewrite that contradicts the
   surrounding text.
7. **Verdict vocabulary.** Should "different scope" and "floor only" be verdicts of their
   own, so the footer can say why a total was not judged without counting it as a failed
   claim?
