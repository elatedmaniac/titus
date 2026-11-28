# Rules for the operational check (discord-bot/app/operational.py): an answer's claims
# about this request's admission and this turn's tool outcomes, against the runtime's
# own records. Indices and revisions are integers, everything else a string.

Decl admission(Ticket, Request, Run, Revision, Decision).
Decl claim(Index, Ticket, Request, Run, Revision, Decision).
Decl tclaim(Index, Tool, Decision).
Decl tool_outcome(Tool, Class).
Decl tool_only(Tool, Class).

# matching current admission
supported(I) :- admission(T, Q, R, V, S), claim(I, T, Q, R, V, S).
# explicit opposing admission for exactly the same execution
contradicted(I) :- admission(T, Q, R, V, S), claim(I, T, Q, R, V, C), S != C.
# a tool claim matches an outcome class the ledger recorded for that tool this turn
supported(I) :- tclaim(I, N, S), tool_outcome(N, S).
# the ledger has that tool only with the opposite class
contradicted(I) :- tclaim(I, N, S), tool_outcome(N, C), S != C, tool_only(N, C).
