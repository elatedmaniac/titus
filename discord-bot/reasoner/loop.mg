# Stopping rules for the unattended goal loop (app/goal_worker.py). After each run the worker
# posts what it observed, all integers, and the rules say whether the loop goes on and, if not,
# why. The proof of stop(R) is the explanation posted to the owner.

Decl run(N).
Decl max_runs(M).
Decl reviewed(B).
Decl failed(C).
Decl failed_before(C).
Decl unchanged_streak(K).
Decl max_idle(M).
Decl remaining_seconds(S).
Decl min_seconds(X).
Decl open_milestones(K).
Decl blocked_milestones(K).
# What the run's tools left behind: facts recorded this run and last run, tool calls made,
# and the share (percent) of those calls that repeated a lookup already made, this run or on
# this ticket before.
Decl facts_recorded(F).
Decl facts_before(F).
Decl lookups(L).
Decl repeat_share(P).

# every milestone is settled and the last answer's claims all held
stop("grounded") :- open_milestones(0), reviewed(1), failed(0).

# every milestone is settled but the last answer still has failed claims
stop("settled_unverified") :- open_milestones(0), failed(C), :gt(C, 0).

# every milestone is settled and the last run's answer was not checked
stop("settled") :- open_milestones(0), reviewed(0).

# a milestone waits on the owner
stop("blocked") :- blocked_milestones(K), :gt(K, 0).

# as many runs in a row without milestone progress as the idle cap allows
stop("no_progress") :- unchanged_streak(K), max_idle(M), :ge(K, M).

# as many claims failed as last run and nothing on the ticket moved
stop("no_progress") :- failed(C), failed_before(C), :gt(C, 0), unchanged_streak(K), :gt(K, 0).

# two runs in a row called tools and recorded no fact: a note is not evidence
stop("no_evidence") :- facts_recorded(0), facts_before(0), lookups(L), :gt(L, 0).

# at least half of a run's lookups repeated ones already made and no milestone moved: finding work by repetition
stop("repetition") :- repeat_share(P), :ge(P, 50), lookups(L), :ge(L, 4), unchanged_streak(K), :gt(K, 0).

# too little goal time is left for another admitted run
stop("budget") :- remaining_seconds(S), min_seconds(X), :lt(S, X).

# the adoption's run cap is reached
stop("run_cap") :- run(N), max_runs(M), :ge(N, M).

# some rule says stop
stopping(N) :- run(N), stop(R).

# no rule says stop: the next run may start
go_on(N) :- run(N), !stopping(N).
