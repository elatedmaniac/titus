# Verdicts on an answer's claims (phase 2, docs/mangle-reasoner.md).
#
# Reading a sentence stays in Python (app/reasoning.py): kinds and tolerances, entity
# resolution, polarity, rival readings and id repair. What it hands over is, per claim:
#   claim(C)            a claim that reached the check
#   claim_of(C, Pred)   its predicate
#   meets(C, F)         a fact on file meets it, argument by argument (F names the fact)
#   rival(C, F)         a fact gives another value for its single-valued attribute
#   names(C, S)         the entity the claim is about resolves to S
# plus the KEV facts themselves, so a KEV contradiction rests on the tool's own record.
# The rules decide; a verdict's proof says what was found, or, through its absence
# leaves, what was not.

Decl claim(C).
Decl claim_of(C, Pred).
Decl meets(C, F).
Decl rival(C, F).
Decl names(C, S).
Decl kev(Cve, Added, Due).

# Time (phase 3): which call recorded each fact a claim met or was opposed by, when that
# call's data was observed (the upstream cache's fetch time, so a cache hit carries its
# real age), the source's own date for the record where it gives one, and the time the
# verdicts are for. The freshness rules below (aged, aged_fact, stale) read source_of,
# observed and eval_time; as_of is declared and sent but no rule reads it yet.
Decl source_of(F, Src).
Decl observed(Src, At).
Decl as_of(Src, Date).
Decl eval_time(Now).
# How many hours a source's data may be old and still stand for the present (the cache
# policy's `fresh`, app/upstream_cache.py); a source with no window never ages out.
Decl window(Src, Hours).
# The claim speaks of the present: no date of its own, no past tense (read in Python).
Decl about_now(C).

# Absence and unrecorded claims (what the matching in Python found, per claim C; F names
# the fact or record, and source_of(F, Src) says which call it came from):
#   about_source(C, Src)    the source an absent claim is about ("kev", "gleif", ...)
#   held(C, F)              that source holds a record of the subject
#   no_match_for(C, F)      a search of that source for the subject found nothing
#   off_question(C, F)      ...under a name the question never used
#   not_listed_for(C, F)    the KEV lookup returned not listed for the subject
#   record_of(C, F, Src)    a record of the subject is on file, from Src
#   record_gives(C, F, G)   record F carries the attribute, as fact G
#   attr_of(C, Attr)        the attribute an unrecorded claim denies
#   records_attr(Src, Attr) Src records Attr whenever it has it (RECORDED_BY)
#   needs_explicit_negative(Src)  a missing value there may be a failed enrichment
#   assesses(C)             the claim asserts that its target is contradicted
Decl about_source(C, Src).
Decl held(C, F).
Decl no_match_for(C, F).
Decl off_question(C, F).
Decl not_listed_for(C, F).
Decl record_of(C, F, Src).
Decl record_gives(C, F, G).
Decl attr_of(C, Attr).
Decl records_attr(Src, Attr).
Decl needs_explicit_negative(Src).
Decl assesses(C).
Decl not_in_kev(Cve).

# Derived totals (docs/derived-totals-design.md §4). A total computed from recorded rows is
# a possible answer, not a certain one: it may refute a claim only on positive evidence.
#   derived_for(C, D)            the derivation computed for aggregate claim C
#   derived_total(D, P, Lo, Hi)  over population P, at least Lo, at most Hi ("unbounded")
#   claim_pop(C, P)              the population the claim's sentence describes
#   complete_pop(D)              every record of D's population was seen
#   identity_resolved(D)         every summed row is one current real-world record
#   cmp(C, D, R)                 Python's exact comparison: inside, disjoint, below_floor, overlap
Decl derived_for(C, D).
Decl derived_total(D, P, Lo, Hi).
Decl claim_pop(C, P).
Decl complete_pop(D).
Decl identity_resolved(D).
Decl cmp(C, D, R).

# a recorded fact meets the claim
supports(C, F) :- meets(C, F).

# the source holds a record of the subject said to be absent
has_record(C) :- held(C, F).

# a search of the source for the subject, under the question's name, found nothing
supports(C, F) :- claim_of(C, "absent"), no_match_for(C, F), !off_question(C, F), !has_record(C).

# the KEV lookup returned not listed
supports(C, F) :- claim_of(C, "absent"), not_listed_for(C, F), !has_record(C).

# the record on file carries the attribute said to be unrecorded
gives_attr(C) :- record_gives(C, F, G).

# a fetched record, from a source that records the attribute whenever it has it, carries no value for it
supports(C, F) :- claim_of(C, "unrecorded"), record_of(C, F, Src), attr_of(C, Attr), records_attr(Src, Attr), !needs_explicit_negative(Src), !gives_attr(C).

# something on file supports the claim
proved(C) :- supports(C, F).

# a source gives a different value for the claim's single-valued attribute
contradicted(C) :- rival(C, F), !proved(C).

# the source holds a record of the subject said to be absent, against the absence claimed
contradicted(C) :- claim_of(C, "absent"), has_record(C).

# the record gives the attribute said to be unrecorded
contradicted(C) :- claim_of(C, "unrecorded"), gives_attr(C).

# the KEV lookup returned not listed, against a claim that it is listed
contradicted(C) :- claim_of(C, "kev"), names(C, S), not_in_kev(S), !proved(C).

# KEV lists it, against a claim that it is not listed
contradicted(C) :- claim_of(C, "not_in_kev"), names(C, S), kev(S, Added, Due), !proved(C).

# the derivation selects the same records the claim describes
comparable(C, D) :- derived_for(C, D), claim_pop(C, P), derived_total(D, P, Lo, Hi).

# a complete derivation over the claim's population lies wholly outside the claimed value
contradicted(C) :- comparable(C, D), complete_pop(D), cmp(C, D, "disjoint"), !proved(C).

# the claim is below the floor of a deduplicated derivation (missing rows only raise a sum)
contradicted(C) :- comparable(C, D), identity_resolved(D), cmp(C, D, "below_floor"), !proved(C).

# a derivation judged the claim, but neither proves nor refutes it: the total seen is a bound
consistent_with_bound(C) :- comparable(C, D), !proved(C), !contradicted(C).

# some derivation selects the claim's records
comparable_any(C) :- comparable(C, D).

# a derivation exists, but over a different population than the claim describes
not_comparable(C) :- derived_for(C, D), !comparable_any(C), !proved(C), !contradicted(C).

# nothing recorded meets the claim or opposes it
unsupported(C) :- claim(C), !proved(C), !contradicted(C), !consistent_with_bound(C), !not_comparable(C).

# a source whose data is older, at the evaluation time, than its window allows
aged(Src) :- observed(Src, At), window(Src, H), eval_time(Now), Age = fn:time:sub(Now, At), W = fn:duration:from_hours(H), :duration:gt(Age, W).

# a fact resting on a source whose data has aged out
aged_fact(F) :- source_of(F, Src), aged(Src).

# the claim is supported by something none of whose sources has aged out
freshly_met(C) :- supports(C, F), !aged_fact(F).

# a claim about the present, proved only from data that has aged out
stale(C) :- about_now(C), proved(C), !freshly_met(C).

# an assessment that its target is contradicted holds when the target is
assessment(C, "proved") :- assesses(C), contradicted(C).

# an assessment of contradiction fails when the target is supported
assessment(C, "contradicted") :- assesses(C), proved(C).

# an assessment of contradiction is not established when nothing opposes the target
assessment(C, "unsupported") :- assesses(C), unsupported(C).
