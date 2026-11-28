# Runbooks (app/runbooks.py): what earlier goals' runs did on questions like this one, as a
# hypothesis for this run. A step is a tool and the argument names it took that recorded
# facts on another ticket; a dead end is a call there that returned nothing or repeated to no
# effect. Over this run's own ledger (made, empty_here) and the tools this tier holds, each
# rule derives one piece of advice: a step worth taking here, or a call to avoid. Advisory,
# like next.mg: the run prompt lists them with the ticket each came from; the model calls or
# not, and every call still has its own gates. A runbook is never evidence for a claim.
Decl step(Tool, Args).
Decl dead_end(Tool, Args).
Decl held(Tool).
Decl made(Tool, Args).
Decl empty_here(Tool, Args).
# a step that recorded facts elsewhere, held by this tier, not made here and not empty here
advise(T, A) :- step(T, A), held(T), !made(T, A), !empty_here(T, A), !dead_end(T, A).
# a call that led nowhere on an earlier goal
avoid(T, A) :- dead_end(T, A), held(T).
# a step this run already took: nothing to advise, the brief holds what it returned
taken(T, A) :- step(T, A), made(T, A).
