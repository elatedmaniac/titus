# Money-in-politics tools

Four tools over the three primary records behind "who lobbied, who paid whom, who voted how".
They were added on 2026-10-29 after goal TKT-0020 spent two unattended runs concluding the
lobbying API was "dead": `web_fetch` refuses JSON by design, `data_api_get` allowlists only
package registries, and the Senate host had moved to a permanent redirect that the API client
does not follow. All four are read-only GETs over HTTPS to fixed hosts, operator tier, no
approval; each records typed facts the claim checker holds answers to (`docs/claim-checking.md`).

```mermaid
flowchart LR
    M[member_lookup<br/>congress.gov + OpenFEC] -->|bioguide id| V[congress_votes<br/>congress.gov]
    M -->|campaign committee id| F[fec_contributions<br/>OpenFEC]
    L[lobbying_filings<br/>lda.gov] -->|bill numbers in the issues text| V
    L -->|client, registrant names| F
```

| Tool | Source | Keyed by | Facts recorded |
|---|---|---|---|
| `member_lookup` | congress.gov members, OpenFEC candidate search | name or bioguide id, optional state and chamber | `name`, `alias`, `fec_candidate`, `campaign_committee`, `no_match` |
| `lobbying_filings` | lda.gov LD-2 filings | client, registrant, issue words, year | `lobbying_spend`, `revolving_lobbyist`, `lobbied_on`, `lobbied_in`, `coverage`, `no_match` |
| `fec_contributions` | OpenFEC schedules A and B, by-employer aggregates | committee id or name, candidate, contributor, employer, cycle | `name`, `fec_contribution`, `no_match` |
| `congress_votes` | congress.gov bill, actions, House roll-call members | bill number and Congress, optional roll, member and position | `name`, `alias`, `vote`, `vote_tally`, `no_match` |
| `congress_graph` | the local congress store and graph (`congress/README.md`) | a query template plus member, committee, caucus, bill or subject | `name`, `committee_member`, `caucus_member`, `referred_to`, `vote` |

Since 2026-11-03, `member_lookup` reads party, seat and committees from the congress store
first. It calls congress.gov only for a member the store lacks, or when the store is off or
down, and its heading names the source that answered. `congress_graph` covers everyone who
served since 1987. It answers committee seats by Congress, caucuses, voting partners, shared
committees, the chain linking two members, and votes on bills from Voteview. Every answer
quotes the store's coverage for the Congresses asked about, including gaps and the
non-commercial terms of the Victor caucus data.

## Lobbying totals (2026-11-06)

lda.gov returns a filing once per lobbying activity that matches the issue filter, and lists an
amendment beside the report it replaces. `lobbying_filings` keeps one line per filing (by
`filing_uuid`), lets the latest amendment stand for its registrant, client and quarter, and says
in its header what it left out.

Three facts make totals checkable without false contradictions:

- `lobbying_spend` is dated by the **first day of the quarter the report covers**, not the day
  it was posted, so a Q3 report posted in October sums into Q3.
- `lobbied_in(client, registrant, quarter, bill)` (tool-only) ties each filing to the bills its
  issue text names. `lobbying_sum_on(client, bill, since, until, amount)` sums only those
  filings, so "$860k across filings naming H.R. 5376" is never compared with the client's whole
  spend (`lobbying_sum`).
- `coverage(source, query, shown, on_file)` (tool-only) records how many rows the search showed
  of those on file. When a search showed fewer, a derived lobbying total is a floor
  (`reasoning._lower_bound`): a claimed total at or above it is unsupported, not contradicted;
  one below it is still contradicted.

`congress_votes` also records `bill_status(bill, stage, date)` from the latest action
(`introduced`, `passed_house`, `passed_senate`, `became_law`, `vetoed`).

## The crosswalk

Neither record keys on a member's name. `member_lookup` returns the keys the others take:
the bioguide id (congress.gov, used by `congress_votes`), the FEC candidate id, and the
principal campaign committee id (used by `fec_contributions`). The FEC match is by surname,
office and state, and is reported as missing rather than guessed when no candidate shares all
three. Surname and title aliases (`Sen. Cruz`, `Senator Cruz`) are recorded so an answer can
name the member either way.

## What each tool cannot do

- **Senate member positions.** The congress.gov API lists Senate roll calls with their counts
  in the action text but carries member positions only for House roll calls. senate.gov's own
  roll-call XML is behind a web application firewall that refuses non-browser clients.
- **The full member list is in the tool, not the clerk's XML.** `position=nay` lists every House
  member who voted that way on the roll call (each a `vote` fact), and every roll call's counts
  are `vote_tally(bill, roll, position, party, count)` facts: by party and in all for a House roll
  from its member list, yea and nay in all for any roll from its action text ("294 - 134"). Run 11
  on TKT-0020 fetched clerk.house.gov's roll199.xml for this; web_fetch and rag_ingest_url refuse
  XML (docling-ingest's format allowlist), by design: the only XML the bot parses is arXiv's and
  PubMed's, through defusedxml (no entity expansion, DTDs or external references), and the JATS
  parser inside docling-ingest, whose XXE flags a boot test asserts.
- **Bill keyword search.** The API has no text search over bills. Find the number first: LDA
  filings cite the bills a client lobbied on in their specific-issues text.
- **FEC contributor-only searches** across every committee are slow and sometimes time out
  upstream; give a committee or candidate when you can, and always a cycle.
- **Aggregates record no facts.** `by_employer=true` totals are shown but not recorded; the
  employer field is written by the donor and one company appears under several spellings.

## Keys and limits

congress.gov and OpenFEC are api.data.gov services. Without `CONGRESS_API_KEY` and
`FEC_API_KEY` in `.env` they run on the shared `DEMO_KEY`, 30 requests an hour per IP. Keys are
free at api.data.gov and lift that to 1,000 an hour; they travel in the `X-Api-Key` header,
never in a URL, so they never reach the response cache or a log line. lda.gov needs no key
(15 requests a minute anonymous); `LDA_API_KEY` lifts that to 120.

Responses are cached under the `lda`, `openfec` and `congress.gov` policies
(`app/upstream_cache.py`): six hours, served stale for a day, fresh for three days (one day
for congress.gov). Filings and receipts are amended, not rewritten, so a day-old page is current.

## QuiverQuant's legislation, bill summaries and Trump trades

Three QuiverQuant datasets joined `quiver_data` on 2026-10-30, all Tier 1 (the hobbyist
plan), listed in `sources/quiverquant.endpoints.json` by hand because the schema marks two
internal and files the third under the paginated `bulk/` prefix the generator skips:

| Dataset | Endpoint | What it adds | Facts recorded |
|---|---|---|---|
| `legislation` | `live/legislation` (about 10,000 rows, 9 MB, cached six hours) | each bill's latest action, with the lobbyists and the trading members QuiverQuant links to it | `name(bill:…, title)`, aliases `S. 3577` |
| `bill_summaries` | `live/bill_summaries?query=…` (one page of 200, summaries cut at 600 characters) | **the one keyword search over bills**: the congress.gov API has none, so this is how a question finds the bill number `congress_votes` needs | `name(bill:…, title)`, aliases |
| `trump_trades` | `bulk/trumpstocktrades` (one page of 200, newest first) | Donald Trump's disclosed stock transactions, filtered by ticker here | `stock_trade("Donald Trump", ticker, side, date, band)`, aliases `Trump`, `President Trump` |

`query` is accepted only for `bill_summaries`; the words must match the bill's issue or
summary (QuiverQuant's own filter, not ours: `tax` finds rows, `prediction markets` found none
on 2026-10-30). An empty result says so and asks for one word, two tries at most: run 7 on
TKT-0020 spent 13 of 36 calls rephrasing. The bill ids are the ones `congress_votes` and `lobbied_on` use
(`bill:hres1156-119`), so a title found here, a vote on it and a filing that names it are one
entity to the checker. A Trump trade is a `stock_trade`, so `trades_count` sums them and the
member resolves through the aliases. There is no "political exposure" endpoint in
QuiverQuant's API schema and the path answers 404; a tool of that name in QuiverQuant's own
MCP server is computed from the sets above, and so is ours (next section).

## `quiver_exposure`: a company's ties in one call

`quiver_exposure(ticker)` fetches the three per-ticker histories a "how politically exposed is
X" question needs (`congress_trading`, `lobbying`, `gov_contracts`), one after another, and
renders each as `quiver_data` would, under a line of totals over **every row on file**: trades
(counted once per disclosure, with purchases, sales and members; the amount a floor, since a
disclosure gives a range), lobbying lines and spend, contract quarters and dollars. It exists
because the local model, asked that question, had to make three `quiver_data` calls and often
stopped after one.

- **What the checker gets:** the facts of every row on file (up to 2,000 per section, newest
  first), not only the rows shown, with a reach fact saying the tool saw them all. So the
  sums and counts the claim translator writes for "in all" or "on file" sentences
  (`lobbying_sum`, `trades_count`, `contract_sum`) are derived over the whole history and
  proved, instead of read as floors over ten rows. `trades_count` takes no member for a
  ticker-wide count ("members of Congress made 40 trades in LMT"). Each section's totals are
  also `quiver_total` facts. A wrong `quiver_total` is `unsupported`, not `contradicted`
  (it has no single-valued argument, since a total over one window must not refute a
  sentence about another); both send the answer back for a retry. Added after the first
  live run on LMT (2026-11-14), where the translator wrote row-derived totals, they failed
  over the ten rows shown, and the rewrite dropped true figures.
- **A trade fact carries its disclosed band** (`stock_trade(member, ticker, side, date,
  band)`; "unstated" when a row has none, optional in a claim). The tool counts a trade once
  per member, ticker, side, date and band (`tools._QUIVER_KEYS`); a fact without the band
  merged two same-day trades in different bands, so the checker counted fewer trades than
  the tool reported and the rewrite replaced the true count with the lower one (LMT,
  2026-11-14: 167 against 171). Stored facts without a band read it as unstated
  (`reasoning._stored`).
- **Three more from the first JPM run (2026-11-14)**, each a true figure flagged:
  - *Company in the member slot.* "421 trades in JPMorgan Chase (JPM)" was translated with
    the company as the member, so the count ran over no trades. `reasoning.repair` clears a
    `trades_count` member that carries the claim's ticker as a word.
  - *Quarterly spans.* A contract span was stated by its last quarter's first day
    ("→ 2026-10-01"), and the checker's whole-quarter window then left that quarter out.
    Spans over quarterly rows now end on the quarter's last day (`tools._span_end`).
  - *Repeated lobbying lines.* QuiverQuant returned two lines twice each, once with the
    issues in another order, and the tool's sum counted them twice. Exact repeats (issues
    compared as a set) are collapsed, but lobbying still records no `identity` fact: with
    no filing id, its sums stay bounds (`tools._UNIDENTIFIED`).
- **When a section fails:** it says why (rate limited, not in the plan, no rows) and the
  others still answer; all three empty is the `empty` outcome.
- **Tests:** `discord-bot/tests/boot/quiver_exposure_test.py`.

## Rate limits and the endpoint list

QuiverQuant limits each endpoint to one of four allowances per account (100/minute,
10/minute, 200/hour, 5/hour), shared by every endpoint in the group. `scripts/quiver-endpoints.py`
reads them from the rate-limit page into `sources/quiverquant.endpoints.json` (`limit` per
endpoint) along with each endpoint's plan, from the OpenAPI spec's plan note. On a 429 the bot
reads `Retry-After` and holds that key's whole group until it passes: a call in the meantime
gets a cached copy if there is one, else an `unavailable` result saying how many seconds are
left, without a request upstream. The three per-ticker histories `quiver_exposure` reads are
all in the 10/minute group.

`python3 scripts/quiver-endpoints.py --check` reports drift endpoint by endpoint (added,
removed, a changed plan, limit or summary) and exits 1. It is not in pre-commit (it needs the
network); run it when QuiverQuant announces a change, or when a dataset starts answering 403.
The spec moved from `api.quiverquant.com/docs/schema.json` to `api.quiverquant.com/docs/openapi.json` (YAML) in November 2026, which
is when the check was found broken.

## The predicates

Every tool records the same id for the same thing, so the rules can join them: a member is
`bioguide:<id>`, a committee or candidate `fec:<id>`, a bill `bill:<type><number>-<congress>`
(`bill:hr1-119`). Names and the number as prose writes it (`H.R. 1`, `HR 1`) are `name` and
`alias` facts the checker resolves through; the committee's name on a receipt is a `name`
fact, never the receipt's recipient.

`fec_contribution(contributor, recipient, amount, date)` is one itemized transaction, in either
direction: a receipt names the donor and the committee that took it; a PAC's disbursement to a
committee names the PAC and the campaign. `vote(member, bill, position)` holds a position of
`yea`, `nay`, `present` or `not_voting`; the kind reads the House clerk's `Aye`/`No` and prose's
"voted for" / "against" / "did not vote" into those. `lobbied_on(client, bill)` is a bill named
in a filing's specific-issues text, in the Congress of the filing year. `lobbying_spend` and
`revolving_lobbyist` are the predicates the QuiverQuant lobbying dataset already records, so a
filing from lda.gov and the same filing summarised by QuiverQuant are compared on equal terms.

The Mangle rules (`reasoner/rules.mg`, since 2026-10-30) derive what the sentence "who paid
whom, who voted how" asserts, and the brief and the proofs name each rule:

```mermaid
flowchart LR
    CC[campaign_committee<br/>member → committee] --> MR[member_receipt<br/>member, donor, amount, date]
    FC[fec_contribution<br/>donor → committee] --> MR
    MR --> FB[funded_by<br/>member, donor]
    FB --> FV[funded_vote<br/>donor, member, bill, position]
    V[vote<br/>member, bill, position] --> FV
    LO[lobbied_on<br/>client, bill] --> LV[lobbied_vote<br/>client, member, bill, position]
    V --> LV
    MR -. summed in Python .-> CS[contribution_sum<br/>donor, recipient, since, until, amount]
    FC -. summed in Python .-> CS
```

| Predicate | Rule | What a claim of it is checked against |
|---|---|---|
| `member_receipt(member, contributor, amount, date)` | a receipt of a member's campaign committee is a receipt of the member | the crosswalk and the committee's receipts; the committee's own giving never reaches the member |
| `funded_by(member, contributor)` | whoever gave to a member's campaign committee funded the member | any `member_receipt` |
| `funded_vote(contributor, member, bill, position)` | a funder of a member, and the member's vote on a bill, side by side | `funded_by` and `vote`; the position is single-valued, so a wrong one is contradicted |
| `lobbied_vote(client, member, bill, position)` | a client that lobbied on a bill, and a member's vote on it, side by side | `lobbied_on` and `vote` |
| `contribution_sum(contributor, recipient, since, until, amount)` | derived in Python like `lobbying_sum`: a sum over `fec_contribution` in the period; when the recipient is the member rather than the committee, over `member_receipt` | the itemized transactions on file (a page, not the FEC's total: use `by_employer` for totals) |
| `committee_vote(member, committee, bill, position)` | a member of the committee a bill was referred to, and the member's vote on it | `referred_to`, `committee_member` and `vote`; never a position the member has no vote for |
| `conflict("two positions on one bill", member, p, q)` | one member recorded voting two ways on one bill | two roll calls on one bill, or two sources |
| `conflict("two FEC candidate ids", member, a, b)` | one member recorded under two FEC candidate ids | two crosswalk sources disagree |

A derived fact's proof unfolds to the tool calls it rests on, so "Wahab's campaign took $5,000
from Cruz's committee" is proved by the `member_lookup` call that gave Wahab's committee and
the `fec_contributions` call that listed the disbursement, named in the footer's evidence. The
politics predicates live in their own claim domain, `politics`, so a lobbying sentence is
never read as a rival of a markets or corruption predicate.
