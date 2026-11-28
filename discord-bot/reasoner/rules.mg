# Rules over the facts the bot's tools record (discord-bot/app/reasoning.py VOCABULARY).
#
# Plain Datalog in Mangle syntax, kept to the fragment every Datalog engine shares:
# positive atoms, equality and inequality, built-in comparisons, no aggregation and no
# negation (yet), so evaluation is one least model and always terminates. Body variables
# are named, never `_`: a wildcard premise is not recorded in the proof of what it derives. Numbers are
# float64 (every number kind reads to a float), dates are time constants, everything
# else is a string. The comment line before each rule is its name; proofs and the
# research brief cite it.

# What the tools record (extensional predicates). Mangle needs each declared; the Python
# side checks every arity against its VOCABULARY, so a predicate renamed or widened there
# fails at import, not at the first message. Argument names are documentation.
Decl direct_parent(Child, Parent).
Decl ultimate_parent(Child, Parent).
Decl recipient_parent(Child, Parent).
Decl leak_match(Contractor, OffshoreEntity, Tier).
Decl kev(Cve, Added, Due).
Decl not_in_kev(Cve).
Decl cvss(Cve, Score).
Decl severity(Cve, Label).
Decl published(Cve, Date).
Decl created(Entity, Date).
Decl inactivated(Entity, Date).
Decl flight_stops(Origin, Destination, Carrier, Departure, Stops).
Decl fare(Origin, Destination, Departure, Carrier, Price, Cabin).
Decl lowest_fare(Origin, Destination, Departure, Price, Carrier).
Decl rating(Place, Stars).
Decl review_count(Place, Count).
# Money in politics (member_lookup, fec_contributions, congress_votes, lobbying_filings):
# members are bioguide ids, committees and candidates FEC ids, bills `bill:<type><n>-<congress>`.
Decl fec_candidate(Member, Candidate).
Decl campaign_committee(Member, Committee).
Decl fec_contribution(Contributor, Recipient, Amount, Date).
Decl vote(Member, Bill, Position).
Decl lobbied_on(Client, Bill).
Decl vote_tally(Bill, Roll, Position, Party, Count).
# The congress store and graph (congress_graph): committees `committee:<thomas id>`, caucuses
# `caucus:<id>`, Congresses by number.
Decl committee_member(Member, Committee, Congress).
Decl caucus_member(Member, Group, Congress).
Decl referred_to(Bill, Committee, Congress).
# The harness released a report for a ticket (report_publish): the evidence an Observation
# criterion on the goal is settled by.
Decl report_published(Ticket, Artifact).
# A conflict's two values are whatever the clashing facts hold: strings, scores or dates.
Decl conflict(Kind, Subject, A, B) bound [/string, /string, /any, /any].
# Every scalar of a structured tool result (reasoning.observe_rows): a row id per record and
# one cell per column, numbers as floats and everything else as strings. No core rule reads
# them; a proposed rule may (app/hypotheses.py), to derive a predicate from raw rows before
# it has a projection or a spec `facts:` block of its own.
Decl row(RowId, Tool).
Decl cell(RowId, Column, Value) bound [/string, /string, /any].

# a direct parent is an owner
owned_by(C, P) :- direct_parent(C, P).
# an ultimate parent is an owner
owned_by(C, P) :- ultimate_parent(C, P).
# ownership is transitive through direct parents
owned_by(C, P) :- direct_parent(C, M), owned_by(M, P).
# USAspending's recipient parent is an owner
owned_by(C, P) :- recipient_parent(C, P).
# only a strong-tier name match is a lead
contractor_in_leaks(C, O) :- leak_match(C, O, "strong").
# a family match is strong by construction
contractor_in_leaks(C, O) :- leak_match(C, O, "family").
# KEV listing is confirmed exploitation in the wild
exploited(C) :- kev(C, Added, Due).
# exploited and CVSS 9.0 or higher is urgent
urgent(C) :- exploited(C), cvss(C, S), :float:ge(S, 9.0).
# a source says two different ultimate parents
conflict("two ultimate parents", C, P, Q) :- ultimate_parent(C, P), ultimate_parent(C, Q), P != Q.
# an ownership chain loops back on itself
conflict("ownership cycle", C, C, "") :- owned_by(C, C).
# inactivated before it was created
conflict("inactivated before created", C, D, E) :- created(C, D), inactivated(C, E), :time:lt(E, D).
# KEV both lists and does not list the CVE
conflict("KEV listed and not listed", C, "", "") :- kev(C, Added, Due), not_in_kev(C).
# two sources give different CVSS scores
conflict("two CVSS scores", C, S, T) :- cvss(C, S), cvss(C, T), :float:lt(S, T).
# added to KEV before NVD published it
conflict("in KEV before publication", C, A, P) :- kev(C, A, Due), published(C, P), :time:lt(A, P).
# the severity label does not fit the score
conflict("severity does not fit score", C, L, S) :- severity(C, L), cvss(C, S), L = "CRITICAL", :float:lt(S, 9.0).
# an itinerary with no stops is nonstop
nonstop(O, D, T, A) :- flight_stops(O, D, T, A, 0.0).
# two sources give different ratings for one place
conflict("two ratings", P, A, B) :- rating(P, A), rating(P, B), :float:lt(A, B).
# two sources give different review counts for one place
conflict("two review counts", P, A, B) :- review_count(P, A), review_count(P, B), :float:lt(A, B).
# an itinerary priced below the route's lowest fare
conflict("fare below the lowest fare", O, F, L) :- fare(O, D, T, Carrier, F, Cabin), lowest_fare(O, D, T, L, Cheapest), :float:lt(F, L).
# a receipt of a member's campaign committee is a receipt of the member
member_receipt(M, Donor, A, D) :- campaign_committee(M, K), fec_contribution(Donor, K, A, D).
# whoever gave to a member's campaign committee funded the member
funded_by(M, Donor) :- member_receipt(M, Donor, A, D).
# a funder of a member, and the member's vote on a bill, side by side
funded_vote(Donor, M, B, P) :- funded_by(M, Donor), vote(M, B, P).
# a client that lobbied on a bill, and a member's vote on it, side by side
lobbied_vote(Client, M, B, P) :- lobbied_on(Client, B), vote(M, B, P).
# a member of the committee a bill was referred to, seated in the bill's Congress, and the
# member's vote on it (a seat in another Congress is not this committee's vote)
committee_vote(M, C, B, P) :- referred_to(B, C, N), committee_member(M, C, N), vote(M, B, P).
# one member recorded under two FEC candidate ids
conflict("two FEC candidate ids", M, A, B) :- fec_candidate(M, A), fec_candidate(M, B), A != B.
# two counts for one position of one party on one roll call
conflict("two tallies for one roll call", B, N, M) :- vote_tally(B, R, P, Y, N), vote_tally(B, R, P, Y, M), :float:lt(N, M).
# one member recorded voting two ways on one bill (two roll calls, or two sources)
conflict("two positions on one bill", M, P, Q) :- vote(M, B, P), vote(M, B, Q), P != Q.
