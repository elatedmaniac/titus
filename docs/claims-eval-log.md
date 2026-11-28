# Claim-checker evaluation: run log

<!-- kind: history -->

Every version, ablation and seed measured with the method in [claims-eval.md](claims-eval.md),
oldest first. Each section is kept as written at the time; later sections supersede earlier
figures. Split out of claims-eval.md on 2026-11-12 without changes to the text.

## Baseline v0: claim checker at `claims-baseline-v0` (209e6c9)

Measured 2026-10-13 with Qwen3.8-27B (llama-cpp) as the translation model.
Data: `subjects-20261013.json` (78 subjects, 939 facts), `cases-20261013.json`
(156 rendered answers, 566 sentences), `natural-20261013.json` (12 bot answers),
`labels-20261013.json` (blind labels from an independent agent).

### Rendered answers

Correct sentences, plus errors seeded by class. Model translation, 3 runs per answer.
Brackets are Wilson 95% intervals.

| | Dev (112 answers) | Test (38 answers, sealed) |
|---|---|---|
| Catch rate: false sentences flagged | 75.2% [70.1–79.6] | 65.7% [56.1–74.2] |
| False alarms: true sentences flagged | 9.0% [7.3–11.1] | 6.1% [3.9–9.4] |
| Endorsed errors: false sentences proved | 0.3% [0.1–1.8] | 0.0% [0.0–3.6] |
| Coverage: true sentences proved | 63.6% [60.4–66.7] | 67.0% [61.5–72.1] |
| Engine alone (oracle translation): catch | 81.1% | 73.5% [56.9–85.4] |
| Engine alone: false alarms / endorsed | 0.0% / 0.0% | 0.0% / 0.0% |

Run-to-run spread was small: catch 75–75%, false alarms 8–10% on dev.
11 of 468 extraction runs timed out.

### Ablations (dev, model translation)

| Heuristic switched off | Catch | False alarms | Endorsed | Coverage | Verdict |
|---|---|---|---|---|---|
| (none) | 75.2% | 9.0% | 0.3% | 63.6% | |
| Trigger-word guard | **90.3%** | 9.2% | 1.3% | **76.1%** | Costs 15 pts of catch to block ~1 pt of endorsements; replace it |
| Acquisition backstop | 75.2% | 9.0% | 0.3% | 63.6% | **No measured effect**: fitted to one sentence; remove or redesign |
| Country table | 75.2% | 14.0% | 0.3% | 58.6% | Earns its place |
| Argument variants | 75.2% | 18.6% | 0.3% | 54.0% | Earns its place |

### Root causes found (dev only)

1. **Untyped arguments.** Every `cvss` and `epss` claim (63/63 and 56/56) had a JSON
   fragment as its value: about half were pure punctuation such as `']} , {'`, the rest a
   number with a stray bracket such as `']7.8'`. The schema is `args: list[str]`, so the
   constrained decoder forces a number into a string. This causes nearly all false
   alarms: true EPSS sentences were flagged 63% of the time, CVSS 24%. A typed schema
   would rule it out.
2. **Garbage reads as a contradiction.** A malformed value is compared against the real
   one and comes out "contradicted". It should be "mistranslated".
3. **The trigger guard drops correct translations.** "sits directly beneath", "has been
   public since", "should not wait for the next maintenance window" are all rejected,
   which is why `urgent`, `published` and `not_in_kev` are mostly silent.
4. **Invented events are 43% silent.** The model maps "spun off", "carved out" or "took
   private" to an ownership predicate, the guard rejects it, and the sentence counts as
   covered, so the backstop never fires.

### Natural answers (12 bot runs, 80 factual sentences)

| Sentence (by blind label) | n | Flagged | Proved | Silent |
|---|---|---|---|---|
| False in the world | 7 | **0** | 0 | 7 |
| True and given by tool facts | 14 | 3 (all in test) | 5 | 6 |
| True, not in tool facts | 52 | 8 | 8 | 36 |
| Unknown truth | 7 | 1 | 1 | 5 |

- **4 of 12 answers had no facts.** The bot answered company questions with web search
  instead of GLEIF, so nothing was checked.
- **1 answer had facts but no check ran**, and 1 extracted 0 claims from 20 facts.
- **Most real errors are absence claims**: "GLEIF has no record", "no evidence it
  existed". There is no predicate for these, and the seeded error classes do not include
  them. Add both.

n is small. Read these as failure modes to fix, not as rates.

### What a next version has to show

Beat this baseline on a test set it was not tuned on: a NEW seed, since this test split
has been scored once. Hold false alarms and endorsed errors at or below these levels.
Report the natural set separately.

## v1: typed claims and value reading (dev only, 2026-10-13)

What changed in the checker:
- **Typed translation format.** `reasoning.Claims` is generated from `VOCABULARY` and
  `ARG_KIND`: one object type per predicate, each argument a named field of its kind (a
  CVSS score is a number 0-10, EPSS 0-1, dates `YYYY[-MM[-DD]]`, severity an enum). Every
  argument also admits null, meaning "the sentence does not state this".
- **Values are read by kind before matching** (`_read`, `_typed`). A value that is not of
  its kind, or a null where the claim needs a value, is *mistranslated* and counted in the
  footer ("n could not be read"). It is never *contradicted*. Some arguments are optional
  (`OPTIONAL`: KEV dates, award ids, offshore leak, ...); a null there matches anything.
- **Numbers match to the precision stated**: "1.9%" covers 0.0194.
- `_norm` no longer leaves a suffix's dot behind ("Dot Matrix Inc." vs "Dot Matrix").

Same cases, same scorer (current code), dev split, 3 runs per answer:

| | v0 translations, v0 reading | v0 translations, typed reading | v1 typed translations |
|---|---|---|---|
| Errors caught | 75.2% [70.1–79.6] | 71.4% [66.2–76.1] | 76.4% [71.5–80.7] |
| True sentences flagged | 6.1% [4.7–7.8] | 2.1% [1.3–3.2] | 1.7% [1.0–2.7] |
| False sentences proved | 0.3% [0.1–1.8] | 0.3% [0.1–1.8] | **2.8% [1.5–5.3]** |
| True sentences proved | 66.6% | 66.6% | **82.6%** |
| Claims not read | 16.1% | 20.5% | 15.7% (all trigger guard; 0 malformed) |
| Number errors caught | 76% (mostly luck) | 29% | **100%** |
| Extraction errors | 9 runs | 9 runs | 0 runs |

(The first column is v0's reading through `no_type_check`. It shows 6.1% rather than the
baseline's 9.0% because the rounding and `_norm` fixes apply to every column.)

- **v0's number catches were luck.** Junk values read as "contradicted" happened to land
  on seeded number errors. Read by kind, the v0 translations catch 29% of them; typed
  translations catch all of them.
- **Endorsed errors rose, from 3 distinct sentences, each in all 3 runs:**
  - two `label_swap` cases where the mutation rewrote a leak to "Offshore Leaks". That is
    also the database's name, so the sentence stays true of any node. This is a harness
    defect: `build` no longer swaps to that label.
  - one `relation_reverse` case: the translator turned "A reports B as its immediate
    parent" back into `direct_parent(B, A)`, the true direction. That is translation
    unfaithfulness; no reading of values can catch it.
- **The trigger guard is now the main loss.** All unread claims come from it. Without it,
  catch is 95.3% and coverage 95.8%, but endorsed errors rise to 3.8%.

Not yet judged on a test split: a NEW seed is needed (the 20261013 test split is spent).

## v1.1: the reading guard replaces the trigger guard (dev only, 2026-10-14)

The trigger guard required each claim's sentence to use its predicate's cue words. On the
v1 dev translations it rejected about 190 claims; 177 had the predicate the sentence was
written for, and 123 would have proved a true sentence. Paraphrase is open-ended ("sits
directly beneath", "exposed to", "the publication date"), so missing cue words are weak
evidence. The harmful translations had a different signature: the sentence carries
ANOTHER predicate's cue ("acquired" under `created`; "exploitation" under
`ransomware_use`).

The reading guard (`_rival`, `NEGATIVE`) rejects a claim only on evidence of another
reading:
- **Rival reading:** the sentence uses another predicate's cue and none of the claim's own.
  A rival must be in the same domain, must not be connected to the claim's predicate by a
  rule (`kev` -> `exploited` is weaker, not wrong), and must be able to hold the claim's
  values (a claim stating only a place is no misread creation date). Source names ("the
  leak data", "KEV", "USAspending") are blanked first: they say where a fact came from, not
  which fact it is.
- **Negation:** `absent`, `not_in_kev`, `no_match` and `parent_unreported` claims need a
  negation in the sentence. Negation is a closed class of words, so here a missing word IS
  evidence. Negative predicates are rivals only in a negated sentence.
- Cue words were not extended from the dev failures. Generic tokens that name no concept
  (`in`, `to`, `$`, a digit pattern, `appear`, `record`, `link`, `also`) were removed.

Same v1 dev translations, rescored:

| | trigger guard | reading guard | no guard |
|---|---|---|---|
| Errors caught | 76.4% | **92.5% [89.0–94.9]** | 95.3% |
| True sentences flagged | 1.7% | 1.8% [1.1–2.8] | 2.1% |
| False sentences proved | 2.8% | **2.8% [1.5–5.3]** | 3.8% |
| True sentences proved | 82.6% | **95.5% [93.9–96.7]** | 95.8% |
| Claims not read | 15.7% | 1.5% | 0% |

The endorsed errors are the same three sentences as before (two from the retired "Offshore
Leaks" label swap, one role reversal). Of the 18 claims still rejected, 6 are the
`ransomware_use` misreadings (correct rejections). 12 come from sentences stating two facts
("The federal award recipient X rolls up to Y"), where the second fact's cue counts as a
rival.

### Reading the report as a confusion matrix

`score` prints sentences by truth × footer outcome, as two detectors:
- **flag** (contradicted or unverified) asserts "wrong": TP = false and flagged (catch
  rate is its recall), FP = true and flagged (false-alarm rate is FP / true sentences).
- **proved** asserts "right": FP = false and proved (endorsed errors).

Silent sentences assert nothing; they are negatives for both detectors. Precision depends
on the share of false sentences, which `build` sets, so it is not a rate to expect in real
answers. Error classes (`date_shift`, `false_absence`, ...) are strata of the false
sentences, not outcomes.

## Absence claims (built 2026-10-13; measured on seed 20261014 below)

- Tools record `no_match(source, query)` when a search **succeeded** and found nothing:
  GLEIF by name or LEI, EDGAR, USAspending recipients, an unfiltered Offshore Leaks
  search, NVD, ATT&CK. A failed or filtered search records nothing.
- Answers' absence statements translate to `absent(source, subject)`, with these verdicts:
  - **contradicted:** the source gave a record of the subject;
  - **proved:** a no_match for the subject;
  - **unverified, saying what was searched:** that source was searched, but only for
    other names, or the name searched is not one the question used (the Dotmatics pattern);
  - **unverified:** that source was never searched.
- New error classes:
  - `false_absence`: "no record of" a subject the source returned;
  - `true_absence`: a decoy name whose real search came back empty, run during `sample`;
  - `scope_shift`: a `scoped` answer whose research lacks the subject's records and holds
    only a decoy search.

## Seed 20261014: v1.1 on a new test split (2026-10-14)

Sampled 2026-10-14 with decoys: 176 rendered answers (127 dev, 49 test), 517 sentences,
including the absence classes. Model translation, 3 runs per answer, 0 extraction errors
(mean 5.5 s). The checker was the deployed v1.1 working tree (uncommitted on b326333 at
scoring time). The test split was scored once; `test-scorings.txt` shows a second,
identical run made to read the ablation block.

| | Baseline v0 test (seed 20261013) | v1.1 dev (seed 20261014) | **v1.1 test (seed 20261014)** |
|---|---|---|---|
| Errors caught | 66% [56–74] | 92.3% [89.1–94.6] | **100% [97.5–100]** n=147 |
| True sentences flagged | 6% [4–9] | 2.9% [1.9–4.5] | **4.6% [2.7–7.7]** n=282 |
| False sentences proved | 0% | 1.7% [0.8–3.6] | **0% [0–2.5]** |
| True sentences proved | n/a | 94.3% | **94.3% [91.0–96.5]** |
| Claims not read | | 0.8% | 0.0% |

The case mix differs from seed 20261013: about a third of the false sentences are the new
absence classes (`scope_shift`, `false_absence`). Each class on its own is in the report.

- **The reading guard rejected nothing on test**, so test cannot separate it from no guard.
  The evidence for it is dev seed 20261013 (endorsed 2.8% vs 3.8%) and the unit cases.
- **Absence:** every `false_absence` and `scope_shift` sentence was flagged, on dev and test.
  Every true absence sentence was proved.
- **False alarms come mostly from three gaps, all visible on dev:**
  - *jurisdiction* (28.6% of true sentences contradicted on test, 18.2% on dev): formal
    country names ("Virgin Islands (British)", "Italian Republic") are missing from
    `COUNTRIES`;
  - *tactic*: "Attackers" contains `exploited`'s cue "attack", so true tactic sentences
    are rejected as a rival reading. Technique names also sometimes fail to resolve to
    their ids;
  - *affects*: about 9% flagged.
- **Harness defect, fixed after the run:** the `affects` entity swap could pick another
  product the same CVE affects, which makes the "false" sentence true. 2 dev sentences in
  `cases-20261014.json` are mislabelled this way; they are all of dev's endorsed errors.
  The test split has none (labels were audited against the facts, not against verdicts).
  `build` now drops any mutation that lands on a fact the subject holds. The frozen cases
  file was kept because the extractions are tied to it.

### Natural answers, seed 20261014 (12 bot runs, 81 factual sentences)

Labelled blind by an independent agent (`labels-20261014.json`) against primary sources;
scored once.

| Sentence (by blind label) | n | Flagged | Proved | Silent |
|---|---|---|---|---|
| False in the world | 9 | 1 | 0 | 8 |
| True and given by tool facts | 10 | 0 | 10 | 0 |
| True, not in tool facts | 57 | 3 | 6 | 48 |
| Unknown truth | 5 | 0 | 0 | 5 |

The 9 false sentences, by why they were not caught:
- **3 in answers with no facts.** Two ATT&CK questions and one company question were
  answered with `rag_search` / `web_search` / `web_fetch` instead of `threat_lookup` /
  `lei_lookup`. One false sentence is an absence claim ("Companies House did not return a
  record"), but GLEIF has the company. As in seed 20261013, 4 of 12 answers had no facts.
- **5 outside the vocabulary:** the GLEIF LEI registration status read as the company's
  Bermuda registration lapsing (3 sentences), what GLEIF "created" means, a company's age
  ("only a few months"), and how ATT&CK characterises a group or a breach.
- **1 flagged, for the wrong reason.** The error was "TA042" (the id is TA0042). The flag
  came from "Resource Development" not matching ATT&CK's `resource-development`; the
  hyphen is not normalised. That gap also explains true tactic sentences flagged as
  "unverified" on the synthetic sets.

Also seen: the translator emitted `no_match` (a tool-only predicate) for "no match" lines
instead of `absent`.


## v1.2: kinds, one canonical form per value on both sides (dev; 2026-10-14)

The seed-20261014 false alarms had one cause with three faces: facts were stored as each
source wrote them, and every allowance for how an answer might write the same value
("Republic of Malta" for `MT`, "Resource Development" for `resource-development`) lived in
the matcher as a guess about the claim's side only. Each new source or spelling meant one
more guess, and each guess widened what counts as a match.

`app/kinds.py` replaces the guesses with a registry. Every argument has a **kind**, and a
kind is one object: a `read` (raw value to canonical form, or why it is not of that kind),
a `same` (claimed against fact, both canonical), a `schema` fragment for the translation
grammar, a `note` for the prompt, and a `family` the reading guard uses to decide whether
two predicates could compete for the same slot. `record()` reads every fact through it;
`Research.model()` reads stored facts through it again (frozen eval data predates it);
`check()` reads every claim through it. A fact whose value is not of its kind is not
recorded ("Undetermined" is no jurisdiction); a claim whose value is not of its kind is
mistranslated, never a verdict.

```mermaid
flowchart LR
  subgraph sources
    G[GLEIF: MT, US-DE] --> R
    I[Offshore Leaks: Malta, Nevada] --> R
    A[ATT&CK: initial-access] --> R
  end
  R[record: read by kind] --> F[(facts, canonical)]
  S[answer sentence] --> T[translate: schema by kind] --> C[check: read by kind]
  F --> M{same, in canonical space}
  C --> M
  M --> V[proved / contradicted / unsupported]
```

Two patterns, chosen by where a value's vocabulary lives:

- **A standard shared by sources becomes a kind.** `place` reads ISO 3166 codes, country
  names, official names ("Swiss Confederation"), styles ("Bailiwick of Jersey", "State of
  Delaware", "USA (Delaware)") and subdivisions ("Nevada" is `US-NV`) to one code, through
  `pycountry` plus a short alias table (UK, BVI, Cayman, Nevis, Labuan, Dubai). A country
  holds for its subdivision; two subdivisions differ. Every distinct
  `jurisdiction_description` in the loaded Offshore Leaks reads correctly or is rejected
  (`Undetermined`, `Recorded in leaked files as "fund"`, `COOKISLANDS`).
- **One source's own catalogue stays data.** ATT&CK renamed two tactics in v20 ("Stealth",
  "Defense Impairment"), so a tactic table in code would already be stale. `threat_lookup`
  now records each tactic as an entity: `attack_object(TA0042, x-mitre-tactic)`,
  `name(TA0042, Resource Development)`, `alias(TA0042, resource-development)`,
  `tactic(T1588, TA0042)`. "Resource Development", "resource-development" and "TA0042" all
  resolve through the name index like any company name; "TA042" resolves to nothing. The
  tool's text shows "Resource Development (TA0042)". Older shortname facts still match,
  because `_norm` now reads hyphens and underscores as spaces.

Also in this version:
- **GLEIF's two statuses** are recorded: `entity_status(id, ACTIVE|INACTIVE)` and
  `lei_status(id, ISSUED|LAPSED|...)`. The seed-20261014 natural run had three false
  sentences that read a LAPSED LEI as the company's Bermuda registration lapsing. The tool
  text now says "LEI record LAPSED (annual LEI renewal overdue; says nothing about the
  company)", `lei_status`'s cue words are `lei|renew` only, and `entity_status` cues
  `lapsed`, so "its Bermuda registration lapsed" translated as `lei_status` is rejected as
  a rival reading and as `entity_status(INACTIVE)` is contradicted.
- `ARG_KIND` is checked against the registry at import. A new fact family adds predicates
  and argument names; it adds a kind only for a value type not yet there.
- Ablation `no_country_table` now swaps the `place` kind for `text`.

Rescored on the frozen dev translations (no new extraction; facts read by kind on load):

| dev split | version | catch | false alarms | endorsed | coverage | unread |
|---|---|---|---|---|---|---|
| 20261013 | v1.1 | 92.5% | 1.8% | 2.8% | 95.5% | 1.5% |
| 20261013 | v1.2 | 92.5% [89.0–94.9] | **1.4%** [0.8–2.4] | 2.8% | **95.8%** | 1.5% |
| 20261014 | v1.1 | 92.3% | 2.9% | 1.7% | 94.3% | 0.8% |
| 20261014 | v1.2 | 92.3% [89.1–94.6] | **1.2%** [0.6–2.3] | 1.7% | **95.2%** | 1.4% |

On dev 20261014 no true `jurisdiction` or `tactic` sentence is flagged any more (18.2% and
some tactic sentences were); every `country_swap` is caught (9 of 9; 12 of 12 on 20261013,
where v1.2 first missed 3 "Bailiwick of Jersey" sentences until the style prefix became a
rule). The endorsed errors are unchanged: the 2 mislabelled `affects` sentences on 20261014
and the role reversal on 20261013. The `no_country_table` ablation on 20261014 gives 10.8%
false alarms and 86.5% coverage, which is what the `place` kind is worth.

Still true sentences are silent: 33% of `tactic` and 9% of `jurisdiction` on 20261014 dev.
Those are claims the translator never produced on the frozen extractions, not checker
outcomes; a new seed with fresh extractions measures the prompt the kinds now generate.

## Seed 20261015: v1.2 on a new test split (2026-10-14)

Sampled, built, extracted and scored once, with the deployed v1.2 image (scoring logged in
`test-scorings.txt`; the git hash there is the last commit, b326333, with the v1.x work
still uncommitted). 170 answers (104 dev, 66 test), 496 sentences; 3 extraction runs.

| test split | n | v1.1 on seed 20261014 | **v1.2 on seed 20261015** |
|---|---|---|---|
| Errors caught | 198 false sentences | 100% [97.5–100] | **97.5% [94.2–98.9]** |
| False alarms | 378 true sentences | 4.6% [2.7–7.7] | **2.4% [1.3–4.5]** |
| Endorsed errors | 198 | 0% | **0%** [0–1.9] |
| Coverage | 378 | 94.3% | **96.0% [93.6–97.6]** |
| Claims not read | 568 claims | 0% | 0.5% |
| Flag precision | | 91.9% | **95.5% [91.8–97.6]** |
| Proved precision | | 100% | **100% [99.0–100]** |

The two test splits are different samples, so the comparison is across intervals: the
catch rates overlap; false alarms are about half, with the intervals barely touching;
coverage is up. Ablations on test: `no_country_table` gives 11.9% false alarms and 86.5%
coverage, so the `place` kind accounts for nearly all of the false-alarm improvement;
`no_type_check` catches 99.0% at the same 2.4% false alarms (its extra catches are
"malformed" values flagged as unverified instead of being set aside). Dev on the same seed:
catch 96.9%, false alarms 1.8%, endorsed 0.7% (a `kev_flip` and a `relation_reverse`
sentence; see below), coverage 94.3%; no true `jurisdiction` sentence flagged, every
`country_swap` caught.

What dev still shows (not tuned on test):
- **`tactic` sentences are silent** 28.6% of the time with fresh extractions: the
  translator skips or misreads them, so the catalogue entities cannot help those.
- 2 endorsed errors on dev: "There is currently no evidence that CVE-2017-0143 is being
  actively exploited" (a `kev_flip`) and a reversed ownership chain ("sits at the top of the
  corporate structure"), both translation choices, under investigation.

The seed-20261015 test split is now spent.

### Natural answers, seed 20261015 (12 bot runs, 147 sentences, 105 factual)

Labelled blind by an independent agent (`labels-20261015.json`) against GLEIF, NVD, KEV,
ATT&CK, USAspending and ICIJ; scored once.

| Sentence (by blind label) | n | Flagged | Proved | Silent |
|---|---|---|---|---|
| False in the world | 1 | 1 | 0 | 0 |
| True and given by tool facts | 16 | 2 | 12 | 2 |
| True, not in tool facts | 83 | 6 | 4 | 73 |
| Unknown truth | 5 | 0 | 0 | 5 |

The bot made only one false factual statement in this sample (T1074 called "File Staging";
ATT&CK names it "Data Staged"), and it was flagged, though incidentally: the flag came from
an unsupported `name` claim, not from a predicate about technique names.

The two flagged true tool-backed sentences are both checker-side gaps visible on dev:
- "USAspending has no recipient matching PURNEA PTE. LTD." was translated as `no_match`
  (the tool-only predicate) instead of `absent`, so the recorded `no_match` fact was not
  reached through the absence rule. `no_match`, `name`, `alias` and `attack_object` are
  tool-side predicates and should leave the translation vocabulary (see the seed-20261015
  dev `relation_reverse` case, which a true `name` claim endorsed).
- "Ultimate parent: not reported (NO_LEI)" was unsupported because the fact packs two values
  into one text argument (`parent_unreported(id, "ultimate: NO_LEI")`); the claim stated
  `NO_LEI`. Level and reason should be separate arguments.

The six flagged true non-tool sentences: four `alias` claims from GLEIF "also known as"
names, which `lei_lookup` shows but does not record; a sub-technique's parent read as its
`tactic`; and a free-text `affects` product. "Paris" and "London" as a `jurisdiction` were
set aside as mistranslations, correctly (a city is not a jurisdiction).

Routing, again: 4 of the 12 answers recorded no facts at all (two ATT&CK questions, one
Offshore Leaks question that hit the iteration limit, one USAspending question), so nothing
in them could be checked.

## v1.3: roles, polarity, split arguments, and the record before the web (2026-10-15)

Four classes of error from the seed-20261015 dev and natural sets, each fixed as a class,
plus one production bug found on the way.

**Roles.** Not every predicate is something an answer asserts. `name`, `alias` and
`attack_object` say how a source refers to a thing; `no_match` says what a search did.
`REFERENCE` claims are still translated and checked, but a match is now **resolved**, a
fifth verdict the footer neither counts nor shows: resolving "King.com Limited (LEI …)" says
the answer refers to the right entity, not that what the sentence says about it is true, so
a reference claim can flag a sentence (the answer calls T1074 "File Staging") but never
prove it (the reversed-ownership sentence a `name` claim endorsed on seed-20261015 dev).
`TOOL_ONLY` (`no_match`) leaves the translation schema and prompt altogether: the claim
form of "the search found nothing" is `absent`, and a `no_match` claim is set aside.
`lei_lookup` and `federal_recipient` now record their other names as `alias` facts, so
"also known as" sentences resolve instead of being flagged.

**Polarity.** The reading guard rejected a claim only when the sentence cued a rival
predicate; "no evidence that CVE-2017-0143 is exploited" uses `exploited`'s own words and
passed as a positive `exploited` claim, which KEV then proved. `DENIES` lists, for each
negative predicate, the positive ones it denies (`not_in_kev` denies `kev`, `exploited`,
`urgent`, `ransomware_use`; `parent_unreported` denies the parent predicates; `absent`
denies the offshore-record ones). A positive claim whose sentence carries a denial word and
has a denying predicate is mistranslated ("the sentence denies this; it reads as
not_in_kev"). Polarity is checked apart from topic, so the own-cue test cannot pass it.
"zero-day" and "no longer" are not denials. The translation prompt says the same thing from
its side.

**Split arguments.** `parent_unreported(id, "ultimate: NO_LEI")` packed two values into one
text argument, so the claim "not reported (NO_LEI)" could never meet it. It is now
`parent_unreported(id, relation, reason)` with two new label kinds: `relation`
(direct|ultimate) and `exception_reason` (GLEIF's fixed list of ten reporting-exception
reasons, a shared standard, hence a kind). Both arguments are optional in a claim. The
harness now renders and mutates these sentences too (templates from an independent agent;
`label_swap` on the reason).

**The `attack` cue** left `exploited` ("Attackers typically leverage T1074…" is a tactic
sentence, not an exploitation claim).

**The bug.** The agent filed a tool's recorded facts only when the call's outcome was `ok`.
A search that comes back `empty` records exactly one fact, its `no_match`, and that fact was
dropped, so in production an absence claim could never be proved (the harness collected
facts directly from the tools and did not see this). Facts are now kept for `ok` and
`empty`.

### Routing: systems of record

A third of natural answers recorded no facts: ATT&CK questions went to the library and then
the web (4 of 8), Offshore Leaks questions never loaded the integrity tools (2 of 2), and in
tiered mode the record tools are not even offered until the model calls `load_tools`.

`tool_provider.RECORDS` names, per domain, the evidence in a question that it is about a
subject that domain's tools are the record for: an identifier (`CVE-…`, `T1584`, an LEI),
a source's name (GLEIF, ICIJ, KEV), or the vocabulary of that subject (corporate suffixes,
"ultimate parent", "struck off"). Three things follow from the one table:

```mermaid
flowchart LR
  Q[question] --> E{RECORDS evidence?}
  E -- intel --> O1[threat_lookup offered from step 1]
  E -- integrity --> O2[lei_lookup, offshore_*, federal_* offered from step 1]
  E -- none --> O3[core tools + load_tools]
  O1 & O2 --> W{web_search / web_fetch / browser first?}
  W -- record not consulted yet --> R[refused: call the record first]
  W -- record consulted --> OK[allowed]
```

- the domain's tools are offered from the first step, no `load_tools` round trip (and
  `load_tools` on an already-offered domain now says so instead of "none available");
- the open web (`web_search`, `web_fetch`, `browser_navigate`) is refused until one of the
  record's tools has run in this message, with a result that names them;
- a "Systems of record" paragraph in the system prompt is generated from the same table.

The routing eval (`evals/eval_routing.py`) gains five `record-*` cases: an ATT&CK technique,
a CVE, a company's owners, Offshore Leaks officers, and federal awards.

### Dev after v1.3 (frozen translations)

Seed 20261013 dev is unchanged except that six denial-as-positive claims are now set aside
(catch 92.5%, false alarms 1.4%, endorsed 2.8%, coverage 95.8%). Seeds 20261014 and
20261015 dev are not comparable on their frozen translations: the earlier translator wrote
`no_match` for absence sentences (142 and 130 claims), which the new schema cannot emit, so
those sentences fall silent until re-translated (catch 68.3% / 70.4%). The `no_polarity_guard`
ablation on seed 20261015 dev shows the one endorsed error that the polarity guard removes
(0.3% → 0.0%). Both dev splits are re-translated with the v1.3 schema below.

## Seed 20261016: v1.3 on a new test split (2026-10-15)

Sampled, built, extracted and scored once with the deployed v1.3 image. 176 answers (139 dev,
37 test: a smaller test split than before, so wider intervals), 516 sentences; 3 extraction
runs.

| test split | n | v1.2 on seed 20261015 | **v1.3 on seed 20261016** |
|---|---|---|---|
| Errors caught | 111 false sentences | 97.5% [94.2–98.9] | **96.4% [91.1–98.6]** |
| False alarms | 210 true sentences | 2.4% [1.3–4.5] | **4.8% [2.6–8.5]** |
| Endorsed errors | 111 | 0% | **0%** [0–3.3] |
| Coverage | 210 | 96.0% | **93.8% [89.7–96.3]** |
| Claims not read | 319 claims | 0.5% | 0.0% |
| Flag precision | | 95.5% | 91.5% [85.0–95.3] |
| Proved precision | | 100% | 100% [98.1–100] |

Within intervals of the previous seed on every line, and the absence machinery now works end
to end: every true `absent` sentence proved (33 of 33), every `scope_shift` caught (33 of 33),
`false_absence` 88.9%. The false alarms are concentrated: 7 of the 10 are `tactic`
sentences, 3 are `affects`. Both are visible on the dev split, where they were diagnosed
(below); the test split was not inspected.

Dev (139 answers, 399 false / 756 true sentences): catch 94.7%, false alarms 1.6%, endorsed
1.5%, coverage 96.2%, `parent_unreported` 3 of 3 proved. The endorsed errors: an EPSS nudged
to a value that renders as "about 0%" (a harness rendering fault, fixed below), and a
`relation_reverse` the translator un-reversed. The `no_polarity_guard` ablation is identical
here, which only says this split had no denial written as a positive claim.

### Natural answers, seed 20261016 (12 bot runs, 105 sentences, 66 factual)

Labelled blind by an independent agent (`labels-20261016.json`) against NVD, KEV, EPSS,
ATT&CK, GLEIF, USAspending and ICIJ; scored once.

| Sentence (by blind label) | n | Flagged | Proved | Silent |
|---|---|---|---|---|
| False in the world | 2 | 1 | 0 | 1 |
| True and given by tool facts | 25 | 0 | 15 | 10 |
| True, not in tool facts | 39 | 9 | 7 | 23 |

The caught false sentence called T1598 "Spearphishing for Information" (ATT&CK: "Phishing for
Information"); it was flagged by an unsupported `name` claim, which is what the reference role
is for. The missed one, "That record does not state an incorporation date", denies a fact the
record has (`created` is recorded); no predicate states "the record gives no X", so it is a
class for later (a denial of a single-valued fact that IS recorded should be contradicted).
No true tool-backed sentence was flagged (2 of 16 on the previous seed). Of the nine flagged
true non-tool sentences, four are honest "the research never looked" flags (an Offshore Leaks
absence asserted without any ICIJ search; details of a company found on the web, not in
GLEIF), two are `affects` products written with a version or a model list ("GPAC 1.0.1",
"Zyxel firewalls (ATP, USG FLEX, …)"), one is a parent technique's name the lookup did not
return (T1598 for a T1598.003 question), one a technique id written in a `tactic` slot
(T1047), one a true-but-unrecorded alias.

**Routing.** The record was consulted first in 11 of 12 answers (8 of 12 on seed 20261015):
every CVE and ATT&CK question went to `threat_lookup` before anything else, every company
question to `lei_lookup` or `federal_recipient`. 10 of 12 answers recorded facts (8 of 12
before); the two without were an NVD outage (`threat_lookup` unreachable, then the web, which
the gate allows once the record has been tried) and the Offshore Leaks question, which looped
without a tool call: the offshore tools were not offered at all.

**The deploy bug behind the Offshore Leaks failures.** `docker-compose.yml` takes the
offshore graph password, the FRED key, the Kaggle key and the Tavily key from the shell
environment, which `.envrc` loads from `pass`. The claims deploy scripts ran `docker compose
up` from a non-interactive shell with no direnv hook, so since the v1.2 deploy on 2026-10-14
the container had empty values for all of them: it started healthy, `_offshore_configured()`
was false, and `offshore_*`, `fred_*` and the Kaggle tools were silently dropped from every
tier's surface. That is why no seed after 20261013 sampled an offshore subject, why the model
typed `offshore_search` into a web search, and why the "integrity" domain loaded five tools
instead of nine. Fixed by running compose under `direnv exec`; the deploy script now prints
the configured-flags afterwards. The seed-20261016 routing numbers above were measured with
the offshore tools missing.

## v1.3.1: compound values and invented ids (dev; 2026-10-15)

Two classes from the seed-20261016 dev false alarms, and two harness faults.

- **Compound values.** NVD records `affects(cve, vendor, product)`; prose writes "Apache
  HugeGraph" or "tukaani xz" as one phrase and the translator puts it in `product` with
  `vendor` null. `COMPOUND = {"affects": ("vendor", "product")}`: a claim that leaves the first
  of an adjacent pair unstated and gives the two values joined as the second meets the fact.
  Dev `affects` false alarms: 3.4% to 0%.
- **Invented ids.** "Email Accounts is categorized under Resource Development" was translated
  as `tactic(T1566.002, TA0042)`: the translator supplied an id from memory, and the wrong one.
  The prompt already says to use an id only where the answer gives one, so `check()` now
  enforces it: an id-shaped value (CVE, ATT&CK, `lei:`/`uei:`/`icij:`) that the answer's text
  does not contain, and that is not a recorded name of the answer's text either (resolving
  "King.com Limited" to its LEI is reading, not guessing), is mistranslated. Dev `tactic`
  false alarms: 11.1% to 0%; dev false alarms overall 1.6% to 0.4%, coverage 96.2% to 96.6%.
- Harness: a probability below 1% is rendered only as its decimal, since "about 0%" reads the
  same before and after a nudge (the one endorsed `number_nudge`); and the oracle now writes
  the name where the sentence shows no id, as a faithful translator would.

Older dev splits with v1.3.1: seed 20261013 false alarms 0.3% (was 1.4%), coverage 96.9%;
seeds 20261014/15 false alarms 0.0% / 0.7% (their catch rates stay depressed by the frozen
`no_match` translations until re-translated). Measured next on seed 20261017.

## Seed 20261017: v1.3.1 on a new test split, with the offshore tools back (2026-10-15)

Sampled, built, extracted and scored once with the deployed v1.3.1 image, after the direnv
fix: 221 answers (159 dev, 62 test), 647 sentences, 3 extraction runs. This is the first seed
since 20261013 with offshore subjects (20 `offshore_record`, 16 `contractor_in_leaks` true
sentences).

| test split | n | v1.3 on seed 20261016 | **v1.3.1 on seed 20261017** |
|---|---|---|---|
| Errors caught | 186 false sentences | 96.4% [91.1–98.6] | **91.4% [86.5–94.6]** |
| False alarms | 348 true sentences | 4.8% [2.6–8.5] | **1.7% [0.8–3.7]** |
| Endorsed errors | 186 | 0% | **0%** [0–2.0] |
| Coverage | 348 | 93.8% | **87.6% [83.8–90.7]** |
| Claims not read | 519 claims | 0.0% | 6.2% (19 invented ids, 9 rival readings, 3 denials) |
| Flag precision | | 91.5% | **96.6% [92.8–98.4]** |
| Proved precision | | 100% | **100% [98.8–100]** |

False alarms are back down and nothing was endorsed, but catch and coverage are lower than
the previous two seeds, and the dev split says why: **the translator now skips what it used
to mistranslate.** Told that a denial is a claim only in a denial predicate, it emits no claim
at all for "There is currently no evidence that CVE-2019-11581 is being actively exploited"
(a `kev_flip`: silent, where v1.2 endorsed it) and for the ATT&CK absence sentences
("Nothing in the MITRE ATT&CK knowledge base corresponds to Password Policy Discovery":
`false_absence` 61% caught on test, 77% on dev, the rest silent with no claim). On test,
19 claims carried an id the answer never gave (0 on dev; one subject's sentences, by the
count): the invented-id guard turns what would have been false alarms into silence, so
`tactic` coverage on this test split is 43%. Dev: catch 92.2%, false alarms **0.0%** (0 of 876),
endorsed 0.7% (3 `label_swap` "Officer" sentences on a node that is both an officer and an
entity), coverage 95.5%.

The two silences have the same shape and the same fix for the next batch: when the checker
can see what the translator should have written, it should read the claim that way instead
of discarding it. A positive claim under a denial can be read as the denial (`exploited(c)`
under "no evidence" is `not_in_kev(c)`); an invented id can be replaced by the one entity
in the record whose name the sentence uses; and the prompt should say that a denial IS
translated, as the denial predicate, rather than skipped.

### Routing, seed 20261017 (12 natural answers)

With the offshore tools offered again and the record-first gate in place, the record was the
first tool called in **12 of 12** answers (8 of 12 on seed 20261015, 11 of 12 on 20261016
with the offshore tools missing), every answer recorded facts (5 to 102), and none hit the
iteration limit or was throttled. The two Offshore Leaks questions went to
`offshore_contractors` and `offshore_search` directly. One company question went to the web
after `lei_lookup`, as the gate allows.

### Natural answers, seed 20261017 (12 bot runs, 114 sentences, 77 factual)

Labelled blind by an independent agent (`labels-20261017.json`) against NVD, KEV, EPSS,
ATT&CK v20, GLEIF, USAspending, ICIJ node pages and the Danish CVR; scored once.

| Sentence (by blind label) | n | Flagged | Proved | Silent |
|---|---|---|---|---|
| False in the world | 3 | 0 | 1 | 2 |
| True and given by tool facts | 31 | 1 | 16 | 14 |
| True, not in tool facts | 42 | 7 | 6 | 29 |
| Unknown truth | 1 | 0 | 0 | 1 |

The bot's answers were better grounded this time (73 of 77 factual sentences true, facts in
every answer), and the one **endorsed** error is a new class of the kind v1.2 already fixed
once: "XS-GLOBAL, LLC … LEI issued 2019-10-18" was translated as `created(…, 2019-10-18)`,
which GLEIF's entity creation date proves, while the sentence asserts the LEI's issue date
(first registered 2024-12-03). GLEIF's record-level dates (`initialRegistrationDate`,
`lastUpdateDate`, `nextRenewalDate`) are distinct from the entity's dates exactly as
`lei_status` is from `entity_status`; a `lei_issued(id, date)` predicate with its own cue
would make "LEI issued" a rival reading of `created`, as "registration lapsed" is of
`entity_status` today. The other two false sentences are descriptive (what a federal award
was for; what GLEIF's "created" field means) and outside the vocabulary.

The one flagged tool-backed true sentence: "SAIC's LEI record is now also known as Leidos,
Inc." The record's legal name IS "LEIDOS, INC." and its other name is "Science Applications
International Corporation"; the translator wrote `alias`, the fact is `name`. The record's
names form one set, so a reference claim in either predicate should be met by a fact in
either (next batch). The seven flagged true non-tool sentences are the honest kind: a related
technique's name the lookup did not return (T1601), details from the web or CVR that no
tool recorded.

### The older dev splits, re-translated with the v1.3.1 schema

The frozen v1.1/v1.2 translations of seeds 20261014 and 20261015 wrote `no_match` for
absence sentences, which the new schema cannot emit, so their dev numbers under v1.3 were
not comparable. Re-translated (3 runs each) and scored with v1.3.1:

| dev split | earlier version on the same split | **v1.3.1, re-translated** |
|---|---|---|
| 20261014 catch / false alarms / endorsed / coverage | 92.3 / 1.2 / 1.7 / 95.2 (v1.2) | **90.1 / 1.0 / 1.7 / 93.7** |
| 20261015 catch / false alarms / endorsed / coverage | 96.9 / 1.8 / 0.7 / 94.3 (v1.2) | **93.5 / 1.6 / 0.0 / 95.8** |

On both, every true `absent` sentence is proved and every `scope_shift` caught (the absence
rule end to end), the seed-20261015 endorsed errors are gone, and the catch rate is two to
three points lower for the reason above: the translator skips denial and ATT&CK-absence
sentences it used to mistranslate. The two "endorsed" `entity_swap` sentences on 20261014
dev are facts NVD records (CVE-2019-1408 does affect `windows_server_2012`); that case file
predates the build-time filter that now skips swaps landing on true values. The 6 flagged
true `created` sentences on 20261014 are the phrasing "…and remains on file today"
translated as `entity_status(…, ACTIVE)` for Offshore Leaks nodes, which record no status:
unsupported is the truthful verdict, and the sentence counts as flagged.

### Routing eval, record cases (2026-10-15)

`scripts/test.sh routing --case record-<x> --runs 2`, live, after the direnv redeploy: all
five record cases (ATT&CK technique, CVE, company owners, Offshore Leaks officers, federal
awards) passed every check on both runs: the record tool was called, no browser, no refusal,
no unsourced bibliography, no fabricated ids. Tools seen: `threat_lookup` (plus one
`web_search` after it, which the gate allows), `lei_lookup`, `offshore_search` +
`offshore_node`, `federal_recipient` + `federal_awards`.

## v1.4: the denial as a claim, two dates, one set of names, a record without an attribute (2026-10-16)

Four classes from the seed-20261016/17 natural answers and dev splits. Each is a case where
the checker held the evidence but had no predicate or rule to land it in, so the nearest
thing absorbed it.

- **Two dates that read alike.** "LEI issued 2019-10-18" was translated as `created` and
  proved by GLEIF's creation date (the one endorsed natural sentence on seed 20261017). GLEIF
  has two dates: `entity.creationDate` and `registration.initialRegistrationDate`. The tool
  now records the second as `lei_issued(id, date)` (cue `\blei\b`), so "LEI issued" has its own
  predicate, a `created` claim from a sentence that cues only the LEI is a rival reading, and
  the reverse likewise. The GLEIF line shows both ("LEI record ISSUED, issued 2019-10-18 ·
  company created 2019-09-30"). An id given in passing ("(LEI 5493…)") is stripped before the
  cue search: it names a thing, it is no evidence of a reading.
- **A denial is a claim.** v1.3 set a denied positive claim aside; the translator, told to
  skip denials, then wrote nothing for them, and 6% of the seed-20261017 catch was lost to
  silence. Now the positive claim is **checked as its denial**: `DENIAL_OF` names the denial
  each positive reads as and `DENIAL_ARGS` carries the arguments over by name or constant
  (`exploited(c)` under a denial is `not_in_kev(c)`; `direct_parent(x, _)` is
  `parent_unreported(x, direct, _)`; `offshore_record(x, …)` is `absent(offshore_leaks, x)`).
  The prompt says a denial IS a claim and names the predicate for each. A `not_in_kev` claim
  is now **contradicted** by a KEV listing (it was merely unsupported).
  *Scope.* A denial governs its own clause: "X surfaces in the Paradise Papers as an Officer,
  though appearing there does not imply wrongdoing" asserts the record. The polarity test runs
  on the clause(s) that carry the claim's values, cut at contrastive words (though, although,
  but, whereas, however, yet, despite, except); a comma alone is no cut. Without this the
  re-reading turned three true dev sentences into false alarms.
- **A record without one attribute.** "That record does not state an incorporation date",
  said of a GLEIF record that has one, was silent (the labeller marked it false). New negative
  predicate `unrecorded(id, attribute)`, `attribute` a label kind of the single-valued
  attributes each tool records whenever the source has them (`RECORDED_BY`: GLEIF
  jurisdiction/created/entity_status/lei_status/lei_issued; Offshore Leaks
  jurisdiction/created/inactivated; NVD published/cvss/severity/epss). Contradicted when the
  record has the attribute; **proved** when the record was fetched (another of its attributes
  is on file) and carries none; unsupported when no record is on file or the tool never
  records that attribute. A valued attribute is not in `DENIES` ("CVSS 9.8 and not in KEV" is
  not a denial of the score): the claim reads as `unrecorded` only when it states **no value**
  and its clause denies or says the field is blank, empty, missing.
- **One set of names.** "SAIC's LEI record is now also known as Leidos, Inc." was written as
  `alias`; the record's `name` is LEIDOS, INC. Which name the source files as primary is its
  bookkeeping, not a fact the answer asserts: a claim in `name` or `alias` is met by a fact in
  either (`SAME_ROLE`).
- **The wrong id for the right name.** v1.3.1 set an id the answer never gives aside (19 of
  the seed-20261017 unread claims). Now, when exactly one recorded entity of the same id form
  (a technique for a technique id, never a tactic) has a name the sentence uses, and no other
  argument of the claim already names it, the claim is checked with that id ("T1566.002 read
  as T1586.002"). None or two candidates leave it a guess, set aside as before.

Harness: `templates.lei_issued`, `templates.unrecorded` and `attribute_names` from an
independent agent; mutations `date_shift` on `lei_issued` and `field_swap` (the LEI issue date
written as the creation date, and the reverse, when they differ); per subject one true
`unrecorded` sentence (an attribute the fetched record lacks) and one false (`false_unrecorded`:
an attribute it has); ablations `no_denial_reading` and `no_id_repair`.

### Dev after v1.4 (frozen v4 translations)

| dev split | v1.3.1 | **v1.4** |
|---|---|---|
| 20261016 catch / false alarms / endorsed / coverage | 94.7 / 0.4 / 1.5 / 96.6 | **94.7 / 0.4 / 1.5 / 97.4** |
| 20261017 catch / false alarms / endorsed / coverage | 92.2 / 0.0 / 0.7 / 95.5 | **92.2 / 0.0 / 0.7 / 95.9** |

The gain is the id repair alone (ablation `no_id_repair` gives back 96.6 and 95.5): these
translations were made under the v1.3 prompt, which skipped denials, so the denial reading has
nothing to read until seed 20261018 is translated under the new prompt. Nothing else moved.

### v1.4.1 from the seed-20261018 dev split (2026-10-17)

The two classes behind the 7 flagged true dev sentences:

- **ATT&CK object types.** "Domains is an ATT&CK technique" was translated `attack_object(Domains,
  technique)`; the tool records the STIX type `attack-pattern`. The argument is now
  `object_type` of the label kind `attack_type`: technique, tactic, group, software,
  mitigation, each read from its STIX code too (attack-pattern, x-mitre-tactic, intrusion-set,
  malware/tool, course-of-action). Label kinds can now carry aliases.
- **A rounded number at its edge.** EPSS 0.025 written "about 2%" (a half-to-even rounding)
  was contradicted: the stated value's interval [0.015, 0.025] is closed, but float error put
  the edge outside it. The comparison now carries a 1e-9 relative slack.

Dev 20261018: false alarms 0.9% to **0.0%**, coverage 97.4% to 97.8%, catch 97.2% unchanged.
Dev 20261016 and 20261017 unchanged (94.7/0.4/1.5/97.4 and 92.2/0.0/0.7/95.9).

## Seed 20261018: v1.4.1 on a new test split (2026-10-17)

Translations made under the v1.4 prompt (a denial IS a claim). Scored once, with the deployed
image; the `test-scorings.txt` line names 96f0798 because v1.4 was not yet committed.

| test split | 20261017 (v1.3.1) | **20261018 (v1.4.1)** |
|---|---|---|
| errors caught | 91.4% [86.5–94.6] | **94.1% [90.1–96.5]** n=219 |
| false alarms | 1.7% [0.8–3.7] | **0.0% [0.0–0.9]** n=408 |
| errors endorsed | 0% [0–2.0] | **0% [0–1.7]** |
| coverage | 87.6% [83.8–90.7] | **99.3% [97.9–99.7]** |
| claims not read | 6.2% | **0.0%** |

Flag precision 100% (206/206), proved precision 100% (405/405). Every new class was caught:
`false_unrecorded` 18/18, `field_swap` (LEI issue date as creation date) 6/6; `lei_issued`
true 18/18 proved. The misses are 13 silent sentences: `scope_shift` 6 and `false_absence` 5
(absence sentences the translator skipped in some runs), `label_swap` 2.

**Not measured.** The sample had no subject whose fetched record lacks an attribute the tools
record, so the split has no TRUE `unrecorded` sentence: the proof side of `unrecorded`, and its
false-alarm rate, are unmeasured. The denial re-reading (`no_denial_reading`) and the id repair
(`no_id_repair`) change nothing on this split's dev: under the new prompt the translator writes
denials in the denial predicates and gives ids where the answer does, so both are backstops.

### Natural answers, seed 20261018 (12 bot runs, 100 sentences, 79 factual)

Labelled blind by an independent agent (`labels-20261018.json`) against NVD, KEV, EPSS, ATT&CK,
GLEIF, USAspending, the Offshore Leaks and national registers. Record tool first in 12 of 12;
facts recorded in 12 of 12; routing eval record cases 5/5.

| sentences | n | flagged | proved | silent |
|---|---|---|---|---|
| false in the world | 2 | 1 | **1** | 0 |
| true, given by the tool facts | 28 | 2 (7.1%) | 13 | 13 |
| true, not in the tool facts | 49 | 9 (18.4%) | 4 | 36 |

- **Flagged false:** "HEWLETT PACKARD ENTERPRISE COMPANY (UEI EFAJMASTF3J7) holds $652,831,307"
  sums two HPE recipients; unsupported, which is right.
- **Endorsed false:** "DG Strategic Investment was incorporated on 2016-08-31." GLEIF's creation
  date is `2016-08-31T15:00Z`, which is midnight 2016-09-01 in Japan, the registered date.
  `created` takes the UTC calendar date of the timestamp. The class: a registry instant that is
  local midnight converted to UTC names the next local day; reading it needs the
  jurisdiction's offset, or both dates as the fact's range (next batch).
- **Flagged true, tool-given:** "I found no evidence that aventron solar AG was dissolved",
  translated `inactivated(X, null)`: `inactivated` has an optional date, so the null-value
  denial path did not apply and the claim was checked as a positive. Optional-valued
  attributes need the same rule (next batch). And "the match is a family link (strong tier)"
  against tier `family`: the tiers are text, not an ordered label (next batch). Two
  `offshore_record` claims with leak "Paradise Papers" missed facts filed as "Paradise Papers -
  Appleby": a leak is a family of sub-leaks (next batch).

## Engine swap to Mangle (2026-10-27; no checker change)

The hand-written Datalog engine was replaced by Google's Mangle in a Go binary
([mangle-reasoner.md](mangle-reasoner.md)); vocabulary, kinds, translation and verdict logic are
unchanged. Regression check, offline: the frozen seed-20261018 extractions
(`extract-typed-v4-20261018.json`) scored under both engines give byte-identical reports on the
dev and test splits (test: catch 94.1%, false alarms 0.0%, endorsed 0.0%, coverage 99.3%). No new
seed was spent, since nothing that decides a verdict changed. The next checker change (verdicts as
rules, phase 2) is judged on a new seed.

## Phase 2: verdicts as rules (2026-10-27; no verdict change)

`proved`, `contradicted` and `unsupported` now come from `reasoner/verdicts.mg`
([mangle-reasoner.md](mangle-reasoner.md)); reading, resolution and the absent/unrecorded
claims are unchanged. Frozen seed-20261018 extractions, scored with HEAD's code and with the
working tree in the same image: byte-identical on dev and test (test: catch 94.1%, false
alarms 0.0%, endorsed 0.0%, coverage 99.3%). Since no verdict moved, no new seed was spent;
the first change that alters a verdict (absence-leaf because text, or absent/unrecorded as
rules) is judged on a new seed.

## Phase 3: time, and the stale verdict (2026-10-27)

Every fact now carries when its data was observed (the upstream cache's fetch time, so a
cache hit is as old as its fetch), the source's own record date where it gives one, and the
freshness window of the cache policy it came under ([mangle-reasoner.md](mangle-reasoner.md)).
A present-tense claim proved only from data past its window reads **stale**, a sixth
verdict the footer counts (⏳) and explains with the observation's age; a claim with its own
date never does. `absent`, `unrecorded` and the assessment flip are rules now as well, so an
absence rests on the search that found nothing and ages with it.

Scoring gained a time dimension: `score --observed-age-days N --window-hours H` stamps
every frozen source N days old against a fixed evaluation time (2026-10-27T12:00Z) and
reports three more numbers. Seed 20261018, test split, 3 days against a 24h window:

| | before phase 3 | step 2 (stale) | + absences in rules |
|---|---|---|---|
| catch rate | 94.1% | 94.1% | 94.1% |
| false-alarm rate | 0.0% | 0.0% | 0.0% |
| proved claims read stale | — | 63.0% | 80.0% |
| dated claims read stale (false staleness, n=72) | — | 0.0% | 0.0% |

Without a shift the seed scores byte-identical to the commit before, at each step, with
that commit's own reasoner binary. Per predicate (dev): `created`, `published`,
`lei_issued`, `inactivated` stay proved at 100% however old the data; `kev` at 75% (the
dated ones); present-state predicates (`cvss`, `severity`, `ultimate_parent`,
`offshore_record`, `tactic`) read stale; `absent` fell from 100% proved to 11.9% once it
rested on its search. The three new numbers have no catch/false-alarm analogue to beat;
the invariant is false staleness at 0%, and the frozen scores must not move.

## Seed markets-20261028: QuiverQuant, tense, and the alias gap (2026-10-28)

A new domain for the checker: market subjects drawn live from QuiverQuant (45 tickers members
of Congress traded lately, each with its trades, closes, quarterly federal contract totals and
lobbying lines; 35 members with their trades and the provider's trade count). Independent
phrasings for `stock_trade`, `close_price`, `contract_quarter`, `lobbying_spend` and
`member_trade_count`; mutations: side flip, member or registrant swap, date shift, number nudge.
The seed asks two questions the earlier ones could not.

**The alias gap.** Rows name a member as the disclosure does ("Nancy Pelosi"); answers write
"Pelosi", "Rep. Pelosi", "$NVDA", or a company name. Each QuiverQuant row now leaves `alias`
facts for the names it carries (surname, chamber title in short and long form, `$SYM`, and the
client company a lobbying line gives its ticker), under their own contract, so the existing
name resolution meets them. The renderer used a shortened member name in 60% of true member
sentences (test: 10 surname-only, 14 titled, 32 in full) and a `$SYM` or company form in a
third of ticker mentions (test: 21 `$SYM`, 7 company names, 39 symbols).

**Tense.** `member_trade_count` is undated: four templates in plain present tense, three
anchored ("as of the latest filings"), four in past tense. Every other market predicate carries
a date.

Test split, 42 answers, 137 sentences, 3 translation runs (411 claims):

| | plain | 3 days old, 24h window |
|---|---|---|
| catch rate (n=108) | 97.2% [92.1–99.1] | 97.2% |
| false-alarm rate (n=303) | 1.0% [0.3–2.9] | 1.0% |
| endorsed errors | 0.0% | 0.0% |
| coverage (true proved) | 98.3% | 92.4% (the rest stale) |
| dated claims read stale (n=258) | — | 0.0% [0.0–1.5] |
| proved claims read stale (n=298) | — | 6.0% |

Dev (115 answers, 744 true sentences): `stock_trade` proved 99.6% with the alias forms in the
mix, so the gap is closed on this data; `close_price` 100%; `lobbying_spend` 95% (the rest silent:
a client name the translator left null). Under the shift `member_trade_count` reads 43.1% stale and
54.9% proved, which is the present-tense share of its templates: the anchored and past-tense
sentences stay proved, the plain present ones go stale. Nothing dated went stale (0 of 572 dev,
0 of 258 test). The oracle (perfect translation) scores catch 100%, false alarms 0% on dev, so the
misses below are translation, not matching.

**Found, not fixed.** The 1.0–1.6% false alarms are all `contract_quarter` sentences the renderer
rounded in prose ("about $1.2B", "roughly $4M") where the translator wrote the round figure as a
plain integer (1200000000): the checker's whole-number tolerance (0.5%) then reads 1.176B as a
contradiction. The sentence's own precision is lost between prose and number. A fix belongs in
the money kind (carry the written precision) and is a verdict-moving change for a later seed.
The three silent false sentences are past-tense trade counts the translator left without a value.

Frozen seed 20261018 scores byte-identical to the commit before, plain and shifted: the alias
facts touch only QuiverQuant rows.

## Phase 4: claims first, and the numeric slice (2026-10-28)

Two changes ([mangle-reasoner.md](mangle-reasoner.md), phase 4). **Numbers** are now compared
with the precision and modifier the sentence wrote ("about $1.2B", "over 9"), decided by Z3
(`app/numeric.py`); the 0.5% whole-number rule is the fallback when the sentence has no
literal equal to the claimed number. **Claims first**, as verify-then-render: a draft with a
contradicted or unsupported claim is rendered again from its verdicts and checked again, and
the revision is kept only when it is verified to be better (translation ran, fewer failures,
nothing newly contradicted, no proved claim lost, every removed contradiction now proved).

The numeric change moves verdicts, so it is judged on a new seed, **markets-20261029**: 45
tickers and 35 members drawn live on 2026-10-28, test split 36 answers, 117 sentences, 3
translation runs (324 claims):

| | plain | 3 days old, 24h window |
|---|---|---|
| catch rate (n=87) | 98.9% [93.8–99.8] | 98.9% |
| false-alarm rate (n=237) | **0.0%** [0.0–1.6] | 0.0% |
| endorsed errors | 0.0% | 0.0% |
| coverage (true proved) | 100.0% | 92.4% (the rest stale) |
| dated claims read stale (n=189) | — | 0.0% [0.0–2.0] |

Against seed markets-20261028 (before the slice: false alarms 1.0% test, 1.6% dev), the
`contract_quarter` sentences rounded in prose are all proved now (test n=24, dev n=39); on
the frozen markets-20261028 dev extractions the change is exactly those twelve sentences,
catch unchanged at 98.9%. Seed 20261018 is byte-identical on dev and test, plain and shifted.
`member_trade_count` under the shift reads 37.5% stale, again the present-tense share of its
templates. One miss remains: a nudged trade count in a past-tense sentence the translator
left without a value (silent).

A guard the review of this change added: a sentence literal that is *not* the claimed number
("$1,255" written, 1355 claimed) is a translator miscopy, and the kind's strict rule judges it;
the slice speaks only when the literal is the number itself.

### Natural answers with the revise pass (12 bot runs, seed 13 on subjects-20261018)

The revise pass is measured on live answers by what the reader would have seen without it:
the failed claims of the draft against the failed claims of the answer that went out
(`natural-20261028.json`, field `review`). Twelve questions, ten answered in full, two stopped
by the agent's own repeat-call limit.

| | drafts | failed claims |
|---|---|---|
| drafts with a contradicted or unsupported claim | 7 of 12 | 26 (all unsupported) |
| revision kept (verified better) | 3 | 11 → 0 |
| revision rejected | 4 | 15 unchanged |

Every kept revision removed all of its draft's failed claims (3, 1 and 7) and kept every
proved one; the footer on those answers reads "✍️ revised from a draft with N failed claims".
The four rejections are the guard working: in three the model returned the draft's
unsupported sentences unchanged (7→7, 1→1, 6→6; ATT&CK and GLEIF descriptions no tool
records), and in one the rewrite introduced three new unsupported claims (1→4) and was
dropped. Net, failed claims reaching the reader fell from 26 to 15 (42%), with no revision
accepted unverified. No draft had a contradicted claim in this sample, so the correction path
is covered by the boot test only (`tests/boot/claims_revise_test.py`).

The first attempt at this run is itself a finding: it ran before the call policy loaded on
first use, every tool call was refused under enforcement, and all twelve answers came back
with no facts ([cedar-call-policy.md](cedar-call-policy.md)).

## Phase 5: sums and relations, and the silenced assessment (2026-10-28)

Four derived predicates ([mangle-reasoner.md](mangle-reasoner.md), phase 5): `trades_count`,
`contract_sum`, `lobbying_sum`, `price_change`, computed at check time from the recorded facts
and decided by the solver together with the sentence's literal. And the one miss left from phase
4, diagnosed: the translator attaches `assessment='contradicted'` to "Previously, X was credited
with N trades", and the checker dropped the claim as mistranslated. It is judged as the
assertion now.

**The generator.** Each subject gets a third answer, variant `derived`: up to three true totals
computed from its facts (a member's trades meeting a ticker, a side or a year; a company's
contract dollars over a year, from the actions or else the whole quarters; a client's filings
over a year; the move between the first and last close) and up to two wrong ones of different
classes. New error classes: `window_shift` (the same count stated for a neighbouring year in
which it does not hold) and `sign_flip` (a rise written as a fall). Templates for the four
predicates were written by an independent agent from the predicates' meanings alone. Three
generator defects came out of the oracle runs, all of the same shape — the generator's idea of a
group differed from the checker's — and the generator now groups members and clients the way the
checker resolves names (`kinds.same`), and renders only the aliases the subject's own research
carries. The arithmetic and the literal are what the derived sentences test; name resolution is
measured by the other predicates. Sampler: ticker subjects now also fetch `gov_contract_awards`.

**Found in the checker by the oracle, fixed before judgement:** "adds up to $144,000" read as the
ceiling "up to" (any smaller sum satisfied it); a sum idiom before "up to" is no bound now.
**Found on seed 20261030's dev split:** one filing line ("… disclosed $50,000 in lobbying through
Crossroads Strategies") translated as a period total and contradicted by the year's sum; a
lobbying total that names a registrant firm on file is re-read as that filing — and, after seed
20261031 showed in-house lobbying (the client is its own registrant) tripping that re-read on
half the true totals, not when the firm is the client itself.

Seeds 20261030 and 20261031 were drawn, extracted and scored once each on the way (recorded in
`test-scorings.txt`); their test splits judged intermediate code. The judgement for this phase is
seed **markets-20261101**, drawn after the last change:

Test split, 62 answers (18 of them `derived`), 3 translation runs (648 claims):

| | plain | 3 days old, 24h window |
|---|---|---|
| catch rate (n=204) | **100.0%** [98.2–100.0] | 100.0% |
| false-alarm rate (n=444) | **0.0%** [0.0–0.9] | 0.0% |
| endorsed errors | 0.0% | 0.0% |
| coverage (true proved) | 99.5% | 94.1% (the rest stale) |
| dated claims read stale (n=373) | — | 0.0% [0.0–1.0] |

By group: `trades_count` (n=60), `contract_sum` (15), `lobbying_sum` (27) and `price_change`
(24) all 100% proved; every `sign_flip` (12) contradicted; every `window_shift` (33) flagged,
18% of them contradicted (the rest fall in a year with no trades on file: unsupported, by
design); `number_nudge` (84) 100% flagged, 89% contradicted. Under the shift, undated
present-tense counts go stale (`trades_count` 20%, `member_trade_count` 21%) and nothing dated
does (0 of 373). The oracle (perfect translation) scores 100% / 0% / 100% coverage on dev
(n=153 false, 335 true), so the two silent true sentences are translation (a lobbying line's
amount left null).

Frozen seeds: 20261018 byte-identical, plain and shifted (HEAD code mounted as the baseline);
markets-20261028 dev moves exactly on the eleven assessed sentences (catch 98.9% → 100.0%,
coverage 98.7% → 99.1%).

**Found, not fixed.** The `alias(ticker, client)` facts take every client on a ticker's lobbying
lines as a name for the ticker, and QuiverQuant's ticker match is loose ("FORS MARSH GROUP",
"SMARSH INC." and "THURGOOD MARSHALL COLLEGE FUND" all alias MRSH). A loose date in a true
sentence ("sold $YETI around 2020") lets a flipped side be proved when the member traded both
ways that year: the renderer's loose date form, not the checker. A `window_shift` to a year with
no trades is unsupported, never contradicted: missing facts are missing, by design.

### Follow-up: the check's budget, tighter aliases, full dates (2026-10-29)

A live question ("what Congress people made trades this week and what companies did they
trade") produced a 920-token answer whose claim check hit the 120 s budget: the answer went out
with no footer, and nothing told the reader. The budget is now 420 s (`config.yaml`), and a check
that still does not finish appends a ⏱ footer line saying so. Measured on the eval's extractions,
a four-sentence answer translates in about 30 s; a table of trades is one claim per row.

**Aliases tightened.** A lobbying client names its ticker only when it opens with the same word
as the company that lobbies in house (client and registrant the same), or, with no such line,
the commonest client (`quiver_evidence.lobbying_companies`). "FORS MARSH GROUP", "SMARSH INC."
and "THURGOOD MARSHALL COLLEGE FUND" no longer alias MRSH; "MARSH MCLENNAN" still does.
Fewer alias facts means a shortened company name in an answer resolves less often; the
`$SYM`, surname and title forms are untouched.

**Full dates for seeded errors.** The generator renders a mutated sentence with the full date
("sold $YETI on May 4, 2020", never "around 2020"): a loose date made a flipped side a true
sentence whenever the member traded both ways that year. True sentences keep their loose forms,
so the checker's prefix matching is still exercised.

Judged on seed **markets-20261102**:

Test split, 49 answers, 3 translation runs (525 claims):

| | plain | 3 days old, 24h window |
|---|---|---|
| catch rate (n=162) | 98.1% [94.7–99.4] | 98.1% |
| false-alarm rate (n=357) | 2.0% [1.0–4.0] | 2.0% |
| endorsed errors | 1.9% (one sentence, three runs) | 1.9% |
| coverage (true proved) | 98.0% | 83.8% (the rest stale) |
| dated claims read stale (n=296) | — | 0.0% [0.0–1.3] |

Derived predicates again 100% proved (`trades_count` n=72 bar one run, `contract_sum` 6,
`lobbying_sum` 9, `price_change` 18); every `sign_flip` contradicted; every `window_shift`
flagged. The flagged true sentences are `stock_trade` (6 of 99, two sentences over three
runs) and the endorsed error one `entity_swap` sentence. The oracle scores 100% / 0% / 100%
coverage on dev (n=168 false, 371 true), so the matching is clean and the gap to seed
20261101 is translation: on the dev split (one run) the misses are a member copied from a
neighbouring sentence, an extra claim on a true sentence, and one eval artefact (a nudged
$1,275,000 rendered "roughly $1M", which a $510,000 fact satisfies at that written precision;
the renderer now writes a tenth of a million below ten million). This seed's test split
measures the alias and date changes with intermediate rendering; the eval data is kept.

### Ranges (2026-10-29)

Number kinds admit the form `lo-hi` ([mangle-reasoner.md](mangle-reasoner.md), phase 5,
ranges). The generator renders half of the `member_trade_count` facts and half of the derived
`trades_count`, `contract_sum` and `lobbying_sum` totals a second time as a range that holds
the value ("between 9 and 12", "9 to 12", "9–12"; money widened by a tenth of a million, or a
thousand dollars below a million), with templates from an independent agent
(`range_templates`), and a `range_miss` error whose range lies wholly above it. Also fixed on
the way: the trade-count cues matched "trading" and "Salesforce" (`\bsale`), so a
`close_price` sentence "wrapped up trading at $241.78" read as a rival `trades_count`; the cues
are whole words now.

Judged on seed **markets-20261103**:

Test split, 71 answers, 3 translation runs (780 claims):

| | plain | 3 days old, 24h window |
|---|---|---|
| catch rate (n=243) | 99.6% [97.7–99.9] | 99.6% |
| false-alarm rate (n=537) | 0.9% [0.4–2.2] | 0.9% |
| endorsed errors | 0.4% (one `window_shift` sentence) | 0.4% |
| coverage (true proved) | 99.1% | 83.4% (the rest stale) |
| dated claims read stale (n=403) | — | 0.0% [0.0–0.9] |

Every `range_miss` (n=27) contradicted and every ranged true sentence proved (they score inside
`member_trade_count`, `trades_count`, `contract_sum` and `lobbying_sum`, all 96.7–100% proved);
every `sign_flip` (15) contradicted; `number_nudge` (93) 100% flagged. The oracle scores
100% / 0% / 100% coverage on dev (n=153 false, 330 true). The five flagged true sentences (three
`member_trade_count`, two `trades_count`, each one sentence over its runs) and the one endorsed
`window_shift` are translation, as on the previous seeds.

## Phase 6: the feedback turn on natural answers (2026-10-29)

Measured as the revise pass was: what the reader would have seen without it. Twelve bot runs
(seed 14 on subjects-20261018, `natural-20261029.json`; the `claims feedback` log line of each
run is the record, see the note below). Failed claims are counted after the revise pass, since
the feedback turn only runs on what the revise pass could not remove.

| stage | drafts | failed claims |
|---|---|---|
| drafts with a failed claim | 9 of 12 | 27 (26 unsupported, 1 contradicted) |
| removed by the revise pass alone | 3 | 15 → 0 |
| reached the feedback turn | 6 | 12 |
| feedback turn kept (verified better) | 2 | 5 → 0 |
| feedback turn rejected | 4 | 7 unchanged |
| reached the reader | 4 | 7 |

The two kept turns were both CVE answers: the model called `threat_lookup` again for the
record the draft had described from memory, the new facts proved the four and one claims, and
the footer reads "🔁 re-researched after N failed claims". The four rejections were all
corruption answers, and in each the retry reached for `web_search`, which records no facts, so
nothing it wrote back could be proved and the guard kept the draft (4→4, 1→1, 1→1, 1→1). That is
the case for part 2 of the loop plan (`next_lookup` rules naming the facts tool that could
settle a claim): the observation already names the domain's facts tools, and the model chose
the prose tool anyway. No turn timed out; the slowest answer with a turn took 154 s against a
240 s turn budget.

Note on the record: this run also exposed that `reasoning.last_review` was rebound by the
retry's review even when the retry was rejected, so the natural file's `review` field shows the
retry's numbers for the six answers that took a turn. `agent._check_claims` now restores the
shipped draft's record on rejection (boot check 2b in `claims_feedback_test.py`); the log line
`claims feedback rid=… kept=… failed (c,u)->(c,u)` was correct throughout and is what the table
is built from.

## Seed markets-20261107: tool-reported totals and `reach` facts (2026-11-07)

Drawn after the tools began reporting totals and recording completeness per query
(`docs/claim-checking.md`, "Open problem: false contradictions", "What is deployed (2026-11-07)"). 45 ticker subjects; the 35
member subjects were lost to a QuiverQuant `429 Too Many Requests` on the politicians call
after 225 calls in 50 s, which the sampler did not retry (to fix before the next seed).
81 answers, 335 sentences, 3 translation runs, 3 extraction errors.

Dev split, 45 answers, scored with the deployed image and with the pre-phase-1 image
(7bd0242) on the same extractions:

| | 7bd0242 | deployed |
|---|---|---|
| catch rate (n=171) | 92.4% [87.4–95.5] | 92.4% |
| false-alarm rate (n=384) | 6.0% [4.0–8.8] | 6.0% |
| endorsed errors | 4.1% | 4.1% |
| false sentences contradicted / unverified | 80 / 78 | 57 / 101 |
| true sentences contradicted | 9 | 6 |
| `number_nudge` contradicted (n=69) | 84.1% | 65.2% |
| `range_miss` contradicted (n=15) | 66.7% | 0.0% |
| true `contract_sum` contradicted (n=12) | 25.0% | 0.0% |

The headline rates are identical: every aggregate the new checker no longer contradicts is
still flagged as unverified. What moved, and why, sentence by sentence:

- **Contradictions the `reach` facts restored** are those whose query covered the claim: a
  ticker's whole contract or lobbying history on file ("records show 37,000 across 1 record,
  every record on file"), and lobbying claims below the floor.
- **Contradictions that stayed bounded are member-wide claims judged from ticker-scoped
  rows.** "Rep. Hern sold stocks 2 times in 2026" was rendered from a subject holding only
  Hern's DVN trades; the baseline contradicted it by summing those four rows, which is not
  evidence about his other stocks. The reach fact names DVN, the claim names no ticker, so
  the total is a bound. These are the baseline's unsound contradictions, and member subjects
  (whose rows span a member's tickers) are the half of the seed that was lost to the 429.
- **Three true `contract_sum` false alarms are gone** for the same reason: a total over six
  award actions no longer contradicts a sentence about a company's whole year.
- **The 7 endorsed errors are all `window_shift` to 2027**, proved because the translator
  dropped the year ("Kevin Hern logged 2 trades in Ptc Inc. during 2027" → args with no
  window) and the count then matched. A translation defect, identical in both images.
- The remaining true-sentence contradictions are translation scope errors, identical in both
  images: a single filing's amount typed as `lobbying_sum` over the month, a ranged count
  whose "during 2020" was dropped.

A caution the seed surfaced: `lobbying_sum` refutes a claim below the floor on the premise
that rows are deduplicated per filing. That holds for LDA (`_distinct_filings`) but
QuiverQuant lobbying rows carry no filing id, and the floor rule applies to them too.

### Members, resampled with a paced sampler (seed markets-20261107m)

The sampler now spaces QuiverQuant calls 0.6 s apart and, on a 429, waits 30/60/120 s and
asks again bypassing the cache (`_facts_paced`). 35 member subjects drawn in 2 s, no 429;
79 answers, 208 sentences, 3 runs, 4 extraction errors. Dev split, 54 answers, deployed image
against 7bd0242 on the same extractions:

| | 7bd0242 | deployed |
|---|---|---|
| catch rate (n=129) | 89.9% [83.5–94.0] | 89.9% |
| false-alarm rate (n=273) | 1.8% [0.8–4.2] | 1.8% |
| endorsed errors | 1.6% | 1.6% |
| false sentences contradicted / unverified | 94 / 22 | 85 / 31 |
| `number_nudge` contradicted (n=66) | 89.4% | 80.3% |
| `range_miss` contradicted (n=39) | 89.7% | 82.1% |

Again identical headline rates. The 29 `member_trade_count` refutations are direct fact
comparisons and unchanged. The 9 totals that moved from contradicted to unverified are
`trades_count` claims over a year ("Gottheimer bought stocks 1 times in 2026") judged from
the live feed's most recent 200 rows: its `reach` fact runs back a few weeks, not to
January, so the year's total is a floor. The baseline contradicted them from the rows it
happened to hold. A per-member query (QuiverQuant's historical endpoint per politician) would
make those windows complete; the tool does not expose one yet.

Unchanged defects, identical in both images: the one true `member_trade_count` contradicted
("The filings list 2 trades by Rep Meuser during 2026" typed as the lifetime count rather than
a windowed `trades_count`), the `window_shift` proved because the translator dropped the
year, and 7 silent nudges from the 4 extraction errors.

## The repair pass after translation (2026-11-07)

Every miss on the two 20261107 seeds was upstream of the checker. Across all three runs
of both dev splits, the 26 false sentences not flagged were: 9 whose translation dropped the
year (`trades_count` with since/until null, so "2 trades in 2027" was PROVED against the
lifetime count), 14 whose extraction run failed outright (one Pydantic schema miss, the
rest timeouts; a lost run scores every sentence silent), and 3 where the extractor tagged a
claim with the text of a duplicated neighbouring sentence. The 45 true sentences not proved
were the same year drop (18), the same run failures (17), a filing date written as
`2026-07-01` where the sentence said "the July 2026 filing" (4), a single filing typed as a
month-window `lobbying_sum` (3), and the duplicated sentence (3).

`reasoning.repair` now runs on every extraction, live and in the eval's scoring of stored
runs. It changes only what the sentence itself settles:

- a date written more precisely than the sentence states is cut back (`_as_stated`):
  "the July 2026 filing" is `2026-07`, which `_same_date` already matches by prefix;
- an aggregate (`trades_count`, `lobbying_sum`, `contract_sum`, `contribution_sum`) whose
  since/until are both null takes the sentence's year (`_year_window`: "in 2026" is a year,
  "since 2023" leaves until open, "from 2023 to 2025" spans; two years without a span word,
  or a full date, give nothing);
- a `member_trade_count` whose sentence names a year is `trades_count` over that year.

Alongside: the prompt says a single filing's figure is `lobbying_spend` with the month as
its date, not `lobbying_sum`; the eval's `extract` asks once more after a failed call before
recording an error; the builder keeps each true sentence text once.

Same stored extractions, dev splits, deployed checker before and after the repair:

| | 20261107 before | after | 20261107m before | after |
|---|---|---|---|---|
| catch rate | 92.4% | 96.5% [92.6–98.4] | 89.9% | 91.5% [85.4–95.2] |
| false-alarm rate | 6.0% | 0.8% [0.3–2.3] | 1.8% | 1.1% [0.4–3.2] |
| endorsed errors | 4.1% | 0.0% | 1.6% | 0.0% |
| true sentences proved | 91.7% | 96.9% | 95.2% | 96.0% |

What is left is exactly the two items the repair cannot touch from stored runs: the six
MRSH and eleven Randall/Moore silent sentences are the failed extraction runs (the retry
applies to the next extraction), the three OLN false alarms are the `lobbying_sum` predicate
choice (the prompt line applies to the next extraction), and the Cisneros three are the
duplicated sentence (the builder fix applies to the next seed). A 2027 window with no rows
derives no total, so a wrong-year count is flagged unsupported rather than contradicted;
refuting an empty complete window is phase 2.

### Phase 2: identity facts and the empty whole window (2026-11-07)

`identity(source, rows, query)` is recorded by the tools after they collapse rows to one per
real-world record (Quiver trades and awards by key, LDA by filing and amendment, FEC by
`sub_id` with memo entries dropped); `reasoning._identity` replaces the static set that let
every `lobbying_sum` floor refute. A window the tool saw whole with no row in it derives zero
(`_derive_empty`). On the frozen seeds, whose subject facts predate the identity fact:

| group (ticker seed, dev) | before | after |
|---|---|---|
| `window_shift` contradicted (n=15) | 0.0% | 20.0% |
| `number_nudge` contradicted (n=69) | 65.2% | 56.5% |
| headline rates (catch / FA / endorsed) | 96.5 / 0.8 / 0.0 | 96.5 / 0.8 / 0.0 |

The three `window_shift` gains are the 2027 claims, now refuted by the empty whole window.
The six `number_nudge` losses are below-floor refutations from QuiverQuant lobbying rows,
which carry no filing id: they move to "not confirmed", as the design requires, and
lda.gov-backed totals keep the refutation through the `identity` fact the live tool now
records. The member seed is unchanged. Measuring the trades floor needs a seed sampled with
these tools; the 20261107 test splits are still unspent and a fresh extraction would also
measure the translator prompt line and the extraction retry.

## Seed markets-20261108: sampled with identity facts, phase 2 measured (2026-11-08)

A fresh ticker seed, sampled after the tools recorded `identity`, extracted three times with
the retry in place, scored on dev (n=555 false, 1221 true, 158 answers).

| measure (dev) | 20261107 after repair | 20261108 |
|---|---|---|
| catch rate | 96.5% [92.6–98.4] | **98.6%** [97.2–99.3] |
| false-alarm rate | 0.8% [0.3–2.3] | 0.7% [0.4–1.4] |
| endorsed errors | 0.0% | 0.0% |
| coverage (true proved) | — | 98.4% |
| `number_nudge` contradicted | 56.5% | 66.7% |
| `range_miss` contradicted | — | 61.5% |
| `window_shift` contradicted | 20.0% | 22.7% |

The lobbying floor refutations lost on the frozen seeds come back once the seed carries the
`identity` fact: `number_nudge` contradicted recovers to two thirds. All eight remaining
silent false sentences and all eleven silent true ones belong to three extraction runs that
timed out twice (180 s each); the checker misses nothing on dev. Flagged true sentences are
the familiar three `lobbying_spend` and six `trades_count` (one sentence each over its runs).

**An extraction failure found and fixed by this seed.** The first pass had 13 failed dev runs:
on a `trades_count` claim with no ticker the model left the `ticker` key out instead of
emitting null, the typed field had no default, and the single missing key failed the whole
answer's schema on all three runs of four answers. Typed arguments now default to None (an
omitted argument is one the sentence does not state, the same reading as null), and the
eval records the validation lines of the variant the model named instead of the first 200
characters of a 1,900-line error. The eight failed answers were re-extracted with the fixed
image and spliced into the stored extraction; the figures above are from that file. The
20261108 test split and both 20261107 test splits are unspent.
