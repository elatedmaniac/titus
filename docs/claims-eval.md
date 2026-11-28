# Claim-checker evaluation

Data in `discord-bot/evals/claims/` for `discord-bot/evals/eval_claims.py`, which measures `app/reasoning.py` on cases it was not fitted to.
Run every step through `scripts/test.sh claims <step>`.
How the checker itself works, its settings and how to extend it: [claim-checking.md](claim-checking.md).

## Files

| File | What it is | Where it came from |
|---|---|---|
| `phrasings.json` | Sentence templates per predicate, wordings for invented corporate events, country names, user questions | Written 2026-10-13 by a separate agent that saw only the predicate names and meanings. It did not see the checker's code, trigger words or test cases, so the wording is not shaped by the heuristics under test. |
| `subjects-<seed>.json` | Sampled subjects and the facts the real tools recorded for them | `claims sample --seed <seed>`, drawn at random from live sources on the date in the file. Frozen; re-sample only to grow the set. |
| `cases-<seed>.json` | Rendered answers: correct sentences plus seeded errors, each with its truth and intended claim | `claims build`, deterministic from the subjects and phrasings |
| `extract-<label>.json` | The model's translations, N runs per answer | `claims extract`, live model |
| `oracle.json` | Translations a perfect translator would write | `claims oracle`; scoring these isolates the engine from the model |
| `natural-<seed>.json` | Full bot answers to generated questions, with their facts and extracted claims | `claims natural`, live model |
| `labels-<seed>.json` | Sentence labels for natural answers | Written blind: labellers see `claims sheet` output, never the checker's verdicts |
| `test-scorings.txt` | Every scoring of the test split, with its commit | Appended by `scripts/test.sh` |

`phrasings.json` gained `templates.absent` and `source_names` on 2026-10-13 from a second
independent agent, given only the meaning of "the source has no record of the subject" and
the slot names; it used no tools and saw no code.
On 2026-10-16 it gained `templates.lei_issued`, `templates.unrecorded` and `attribute_names`
from a third independent agent, given the two meanings (the date an LEI code was first
issued; a record that exists but lacks one attribute) and the attribute codes with a
one-line gloss each. It saw no code and no verdicts.

## Rules

- **Split by hash.** Subjects go to dev or test by a hash of their key, about 30% test.
  Subjects the checker was built on (Citrix Bleed, xz, King.com, Microsoft, T1190) are
  dev-only regression cases and never counted in test scores.
- **Tune on dev only.** The test split prints totals only. If a test score drives a design
  change, that test set has been spent: sample a new one with a new seed, and keep the old
  one as dev data.
- **Truth by construction.** Seeded errors come from error classes, not from cases we've
  seen: date shift, entity swap, parent/child reversal, number nudge, label swap, country
  swap, KEV flip, invented corporate event.
- **Rendered answers are easier than real ones.** Rates on rendered answers are reported
  separately from natural answers and never pooled.
- **Report rates with intervals**, from several runs per answer. A difference smaller than
  the Wilson intervals is not a difference.

## Outcomes

What a reader sees for each sentence:
- **flagged:** contradicted, or unverified in the footer;
- **proved:** endorsed by the checker;
- **silent:** no claim reached the footer, either not translated or rejected as a mistranslation.

A false sentence counts as caught only when it is flagged. A false sentence that is
**proved** means the checker endorsed an error, which is the worst outcome.

## Latest results

The most recent measured seed, copied from the end of the run log. Every earlier version,
ablation and seed, in order: [claims-eval-log.md](claims-eval-log.md).

### Seed markets-20261108: sampled with identity facts, phase 2 measured (2026-11-08)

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
