# Lookups the facts on file call for (app/goal_steps.py). Over the research facts a ticket's
# runs recorded and the lookups already made (looked_up: tool, argument, value in the facts'
# own id forms), each rule derives one lookup(Tool, Arg, Value) that would fill a gap the
# facts expose: a committee with no receipts, a lobbied bill with no vote, a voting member
# with no crosswalk. A lookup already made, whatever it returned, is never derived again:
# an empty answer is an answer. Advisory: the run prompt lists them; the proof of each names
# the fact that asked for it.

Decl campaign_committee(Member, Committee).
Decl fec_candidate(Member, Candidate).
Decl fec_contribution(Contributor, Recipient, Amount, Date).
Decl vote(Member, Bill, Position).
Decl lobbied_on(Client, Bill).
Decl looked_up(Tool, Arg, Value).

# a committee whose receipts are on file
has_receipts(K) :- fec_contribution(C, K, A, D).
# a bill some member's position is on file for
voted_on(B) :- vote(M, B, P).
# a member whose campaign committee is on file
has_committee(M) :- campaign_committee(M, K).

# a member's campaign committee has no receipts on file
lookup("fec_contributions", "committee", K) :- campaign_committee(M, K), !has_receipts(K), !looked_up("fec_contributions", "committee", K).
# a bill a client lobbied on has no vote on file
lookup("congress_votes", "bill", B) :- lobbied_on(C, B), !voted_on(B), !looked_up("congress_votes", "bill", B).
# a member who voted has no campaign committee on file
lookup("member_lookup", "name", M) :- vote(M, B, P), !has_committee(M), !looked_up("member_lookup", "name", M).
# a member with an FEC candidate id has no campaign committee on file
lookup("member_lookup", "name", M) :- fec_candidate(M, C), !has_committee(M), !looked_up("member_lookup", "name", M).
