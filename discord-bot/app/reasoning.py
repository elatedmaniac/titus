"""Research facts, the rules over them, and a check of an answer's claims.

Tools record GROUND FACTS from the structured data they fetched (never from their
own prose), each tagged with the call that produced it. Datalog rules (Mangle, in
reasoner/rules.mg) derive what follows from them. Two things are built from the result:

- a BRIEF for the orchestrating model: numbered premises with their sources,
  conclusions with the premises and rule behind each, conflicts between sources,
  and what the facts cannot say (`research_brief`);
- a CHECK of a finished answer: a second, narrow model call turns each factual
  sentence into claims in the same vocabulary, and the engine marks each one
  proved, contradicted or unsupported. The model only translates; it never judges.

A missing fact is "unsupported", never "false": the sources are not complete.
"Contradicted" needs a source that gives a different value where only one can be
true (a company has one ultimate parent, a CVE one publication date), AND a claimed
value that is really of its kind. Claims are typed: the translation step decodes into
one schema per predicate, generated from VOCABULARY and ARG_KIND, where every argument
also admits null ("not stated"). A value that is not of its kind, or a null where the
claim needs a value, is "mistranslated": the footer counts it, and it never becomes a
verdict about the world.

Values are read by KIND on both sides (`kinds`): a tool's fact and an answer's claim go
through the same reader into one canonical form, so GLEIF's "MT", the Offshore Leaks'
"Malta" and an answer's "Republic of Malta" compare equal. A fact whose value is not of
its kind is not recorded. Values from one source's own catalogue (ATT&CK tactics) are
entities with `name`/`alias` facts, resolved like any other name.

Predicates have a ROLE. An ASSERTION is something an answer can claim about the world
(a jurisdiction, a parent, a CVSS score). A REFERENCE is how a source refers to a thing
(`name`, `alias`, `attack_object`): the checker resolves names through them, and a claim
in one can FLAG a sentence (the answer misnames a technique) but never PROVE it, since
"X (LEI 1234) owns Y" is about ownership, and resolving X says nothing about that
("resolved", not "proved"). `no_match` is tool-only: what a search did, never a claim; the
claim form is `absent`. Claims also have a POLARITY: a sentence that denies something ("no
evidence that X is exploited") is the predicate that states the denial (`DENIES`), and a
positive claim read from such a sentence is checked AS that denial (`DENIAL_ARGS`), never as
the positive. A record can lack one attribute (`unrecorded`): proved from a fetched record
that carries no value for it, contradicted when the record has one (`RECORDED_BY`).
"""

from __future__ import annotations

import hashlib
import json
import asyncio
import contextlib
import contextvars
import keyword
import logging
import re
import secrets
import time
import dataclasses
from dataclasses import dataclass, field
from fractions import Fraction
from datetime import UTC, datetime
from .evidence import Observation
from collections.abc import Iterable, Sequence
from typing import Annotated, Any, Literal, Union, cast

from pydantic import BaseModel, ConfigDict, Field, WithJsonSchema, create_model, model_validator

from . import kinds, mangle, numeric
from .kinds import KINDS, _norm

log = logging.getLogger("discord-bot.reasoning")

# Words that say a record lacks a value ("the field is blank"): absence words for a record's
# attribute, too weak to turn a positive claim about the world into its denial.
_LACKING = r"\bblank\b|\bempty\b|\bmissing\b|silent on|\bunrecorded\b|\bunstated\b|\bomit"
_ABSENCE_WORDS = (
    r"\bno\b|\bnot\b|n't|\bnone\b|\bnever\b|\bnothing\b|absent|without|lacks?\b|"
    r"\bunable\b|could not|did not|does not|no longer|zero|\bneither\b|\bnor\b|" + _LACKING
)

# predicate -> (arguments, what it means, words that cue it in a sentence, index of the
# argument that is the single-valued "answer" for one subject, or None). A cue is evidence
# FOR a reading, never required: wording varies without end ("sits directly beneath"), so a
# claim is rejected only when its sentence cues a rival predicate and not its own (`_rival`).
# Subjects are ids: lei:<LEI>, uei:<UEI>, icij:<node id>, award:<id>, or a CVE/ATT&CK id.
VOCABULARY: dict[str, tuple[tuple[str, ...], str, str, int | None]] = {
    # corruption: companies, ownership, federal money, offshore records
    "name": (
        ("id", "name"),
        "the sentence states what the source calls the entity ('T1074 is Data Staged'); a "
        "name used in passing to refer to something is not a claim",
        r"",
        None,
    ),
    "jurisdiction": (
        ("id", "place"),
        "where the entity is legally registered",
        r"jurisdiction|registered|incorporated|domiciled|based",
        1,
    ),
    "created": (
        ("id", "date"),
        "the date the entity was created or incorporated",
        r"incorporat|creat|formed|founded|registered|establish|set up",
        1,
    ),
    "inactivated": (
        ("id", "date"),
        "the date the entity was struck off, dissolved or inactivated",
        r"struck|dissolv|inactiv|closed|defunct|wound",
        1,
    ),
    "direct_parent": (
        ("child", "parent"),
        "a GLEIF-reported direct parent",
        r"parent|subsidiar|owned|owns|controll|unit of|part of",
        None,
    ),
    "ultimate_parent": (
        ("child", "parent"),
        "a GLEIF-reported ultimate parent",
        r"parent|subsidiar|owned|owns|controll|unit of|part of",
        1,
    ),
    "owned_by": (
        ("child", "owner"),
        "derived: owned by, directly or through a chain of parents",
        r"parent|subsidiar|owned|owns|controll|unit of|part of|family",
        None,
    ),
    "parent_unreported": (
        ("id", "relation", "reason"),
        "GLEIF records no direct or ultimate parent for the entity, with the reporting-"
        "exception reason the entity gave",
        r"parent|report|exception",
        None,
    ),
    "lei_status": (
        ("id", "registration"),
        "the status of the entity's LEI record at GLEIF: ISSUED is current, LAPSED means the "
        "annual LEI renewal is overdue. About the LEI code only, never the company itself",
        r"\blei\b|renew",
        1,
    ),
    "lei_issued": (
        ("id", "date"),
        "the date GLEIF first issued the entity's LEI code ('LEI issued 2019-10-18', 'LEI "
        "registered since'); about the code, never the company's creation",
        r"\blei\b",
        1,
    ),
    "entity_status": (
        ("id", "status"),
        "GLEIF's status of the legal entity itself: ACTIVE, or INACTIVE (dissolved, struck "
        "off, lapsed as a company)",
        r"active|inactive|operat|defunct|dissolv|ceased|lapsed|struck|wound",
        1,
    ),
    "acquired": (
        ("buyer", "target", "date"),
        "an acquisition; NO tool records this, so it is never proved",
        r"acqui|bought|purchas|took over|takeover|merg",
        None,
    ),
    "recipient_parent": (
        ("recipient", "parent"),
        "USAspending's parent for a federal recipient",
        r"parent|subsidiar|owned|unit of|part of",
        1,
    ),
    "award": (
        ("award", "recipient", "amount", "agency", "start"),
        "a federal award: amount in dollars, awarding agency, start date",
        r"award|contract|grant|paid|received|obligat",
        None,
    ),
    "offshore_record": (
        ("id", "kind", "leak"),
        "an Offshore Leaks node and the leak it came from",
        r"leak|papers|offshore|icij",
        None,
    ),
    "offshore_link": (
        ("from", "type", "to"),
        "a recorded Offshore Leaks relationship (OFFICER_OF, INTERMEDIARY_OF, ...)",
        r"officer|director|shareholder|intermediar|address|agent",
        None,
    ),
    "leak_match": (
        ("contractor", "offshore", "tier"),
        "an offline name match of a federal contractor to an offshore node, with its tier",
        r"match|leak|offshore|papers|icij",
        None,
    ),
    "contractor_in_leaks": (
        ("contractor", "offshore"),
        "derived: a strong-tier match, i.e. a lead worth checking",
        r"match|leak|offshore|papers|icij",
        None,
    ),
    # Every scalar of a structured tool result, as rows and cells (observe_rows): ground a
    # rule can derive a predicate from before that predicate has a projection or a `facts:`
    # block of its own. Tool-only, never a claim, never a premise in the brief.
    "row": (("row_id", "tool"), "a record a tool returned, by its row id", r"", None),
    "cell": (
        ("row_id", "column", "cell_value"),
        "one scalar of a tool's record: numbers as numbers, everything else as text",
        r"",
        None,
    ),
    # absence: what a search did not find. A tool records no_match only when the search
    # itself succeeded; `absent` is the claim an answer makes from it, checked in `_absence`.
    "report_published": (
        ("ticket", "artifact"),
        "the harness released a report for the ticket as this artifact (pdf); recorded by "
        "report_publish, never by prose",
        r"\breport\b.*\b(published|released)\b",
        None,
    ),
    "no_match": (
        ("source", "query"),
        "a search of the source for exactly this query succeeded and found nothing",
        r"",
        None,
    ),
    "alias": (
        ("id", "alias"),
        "the sentence states another name the source records for the entity ('also known "
        "as', GLEIF other names, ATT&CK aliases)",
        r"",
        None,
    ),
    "absent": (
        ("source", "subject"),
        "the answer says the source has no record of the subject "
        "('GLEIF has no entity X', 'X does not appear in the Offshore Leaks')",
        r"",
        None,
    ),
    "unrecorded": (
        ("id", "attribute"),
        "the answer says the source's record of the entity gives no value for one attribute "
        "('the record does not state an incorporation date' is unrecorded(X, created); 'no "
        "CVSS score has been assigned' is unrecorded(CVE, cvss))",
        r"",
        None,
    ),
    # cyber security: vulnerabilities, exploitation, ATT&CK
    "published": (("cve", "date"), "the CVE's NVD publication date", r"publish|disclos|assign", 1),
    "cvss": (("cve", "score"), "the CVE's CVSS base score", r"cvss|score|rated", 1),
    "severity": (("cve", "level"), "the CVE's CVSS severity", r"critical|high|medium|low|sever", 1),
    "epss": (
        ("cve", "probability"),
        "the CVE's EPSS probability of exploitation in 30 days",
        r"epss|probab|likel",
        1,
    ),
    "kev": (
        ("cve", "added", "due"),
        "CISA KEV lists the CVE: date added, federal remediation due date",
        r"kev|known exploited|cisa|catalog",
        None,
    ),
    "not_in_kev": (("cve",), "CISA KEV does not list the CVE", r"kev|known exploited|cisa", None),
    "ransomware_use": (
        ("cve", "known"),
        "KEV's 'known ransomware campaign use': Known or Unknown",
        r"ransomware",
        1,
    ),
    "affects": (
        ("cve", "vendor", "product"),
        "NVD lists the vendor's product as vulnerable",
        r"affect|vulnerab|impact",
        None,
    ),
    "exploited": (
        ("cve",),
        "derived: listed in KEV, i.e. confirmed exploitation in the wild",
        r"exploit|in the wild",
        None,
    ),
    "urgent": (
        ("cve",),
        "derived: exploited AND CVSS 9.0 or higher",
        r"urgent|priorit|critical|patch|immediate",
        None,
    ),
    "attack_object": (
        ("id", "object_type"),
        "an ATT&CK object and what it is: technique, tactic, group, software or mitigation",
        r"",
        None,
    ),
    "tactic": (
        ("id", "tactic"),
        "an ATT&CK technique serves this tactic (its TA id or name)",
        r"tactic|used for",
        None,
    ),
    # travel: Google Maps places (place:<place_id>), reviews, routes between stops, and
    # Google Flights itineraries (airports as IATA codes)
    "rating": (
        ("id", "stars"),
        "the place's Google rating out of 5 ('4.6★', '4.6/5', 'rated 4.6')",
        r"rated|rating|stars?|★",
        1,
    ),
    "review_count": (
        ("id", "count"),
        "how many Google reviews the place has ('1,558 reviews')",
        r"review",
        1,
    ),
    "price_level": (
        ("id", "price_band"),
        "Google's price level for the place ('$$', '€€', 'moderately priced')",
        r"price|\$|€|£|cheap|expensive|afford|budget|upscale",
        1,
    ),
    "place_type": (
        ("id", "category"),
        "what kind of place Google lists it as ('Seafood restaurant', 'Museum')",
        r"",
        1,
    ),
    "distance_from": (
        ("id", "anchor", "km"),
        "the straight-line distance from the place to the anchor the search was made around "
        "(the hotel, the stay), in km or as written ('0.4 km from Hotel Baía')",
        r"km|mile|metre|meter|\bm\b|away|from|distance|walk|close|near",
        2,
    ),
    "leg_distance": (
        ("from", "to", "mode", "km"),
        "the Google Maps route distance of one leg between two stops ('Cascais to Sintra is "
        "26.1 km'), in km or as written; the mode (driving, walking, cycling, transit) if stated",
        r"km|mile|metre|meter|\bm\b|away|drive|route|leg|distance|far|walk",
        3,
    ),
    "leg_time": (
        ("from", "to", "mode", "minutes"),
        "the Google Maps travel time of one leg between two stops ('26 min', '1h02'), as written",
        r"min|hour|\bh\b|drive|take|time|long",
        3,
    ),
    "fare": (
        ("origin", "destination", "depart", "airline", "price", "currency"),
        "a Google Flights itinerary's price per person for the whole trip: airports as IATA "
        "codes, the departure date, the airline(s) as the answer names them, the amount without "
        "its currency sign, the currency code or sign in its own argument",
        r"fare|price|cost|\$|€|£|usd|eur|gbp",
        None,
    ),
    "lowest_fare": (
        ("origin", "destination", "depart", "price", "currency"),
        "the lowest Google Flights price for the route and departure date ('from $980', "
        "'fares start at', 'cheapest is')",
        r"lowest|cheapest|from|start|minimum|as low as|least|floor",
        3,
    ),
    "flight_time": (
        ("origin", "destination", "depart", "airline", "minutes"),
        "an itinerary's total travel time ('7h00', '10 hours'), as written",
        r"min|hour|\bh\b|long|duration|take",
        None,
    ),
    "flight_stops": (
        ("origin", "destination", "depart", "airline", "count"),
        "how many stops an itinerary makes; 'nonstop' or 'direct' is 0",
        r"stop|direct|layover|connect",
        None,
    ),
    "nonstop": (
        ("origin", "destination", "depart", "airline"),
        "derived: an itinerary that makes no stops",
        r"nonstop|non-stop|direct",
        None,
    ),
    "review_topic": (
        ("id", "topic", "mentions"),
        "a topic Google extracted from the place's reviews and how many reviews mention it "
        "('9 reviews mention the sautéed shrimp'); what reviewers think of it is opinion, "
        "not a claim",
        r"mention|topic|reviewers|praise|complain|say|about",
        None,
    ),
    # video: YouTube videos, by their link
    "video_channel": (
        ("id", "channel"),
        "the YouTube channel that published the video (the video by its link)",
        r"channel|by|from|publish|upload|creator",
        1,
    ),
    "video_views": (
        ("id", "count"),
        "the video's view count ('200 views', '1.2M views')",
        r"view",
        1,
    ),
    "video_length": (
        ("id", "length"),
        "the video's running time ('18:59', '19 min'), as written",
        r"long|length|min|hour|runs|duration",
        1,
    ),
    # economy: FRED series (fred:<SERIES_ID>) and their observations
    "series_units": (
        ("id", "units"),
        "the units FRED states for the series ('Percent', 'Billions of Dollars')",
        r"unit|percent|dollar|index|measured|expressed",
        1,
    ),
    "series_value": (
        ("id", "date", "value"),
        "one observation of a FRED series: the value for the period (its date as FRED gives "
        "it, a quarter by its first day); 'unemployment was 4.1% in 2026-09' is "
        "series_value(UNRATE, 2026-09, 4.1)",
        r"",
        2,
    ),
    # markets: QuiverQuant's disclosures and market data (quiver_data, quiver_top)
    "stock_trade": (
        ("member", "ticker", "side", "date", "range", "record"),
        "a member of Congress's disclosed stock trade: the member as the disclosure names "
        "them, the ticker, buy or sell, the transaction date, and the disclosed amount band "
        "('$1,001 - $15,000') when the sentence gives one; record is the tool's own key, "
        "always null in a claim",
        r"bought|sold|\bbuy|\bsell|purchas|\bsales?\b|trade|disclos",
        None,
    ),
    "lobbying_spend": (
        ("client", "registrant", "amount", "date"),
        "one lobbying filing line: the client, the registrant firm, the reported amount in "
        "dollars, the date (for an LD-2 report, the first day of the quarter it covers)",
        r"lobby",
        None,
    ),
    "contract_quarter": (
        ("ticker", "date", "amount"),
        "a company's federal contract total for ONE quarter (the quarter by its first day); a "
        "total over a longer period or across awards is contract_sum",
        r"contract|federal|government",
        2,
    ),
    "contract_action": (
        ("ticker", "agency", "obligation", "date"),
        "one federal contract action for a company: the agency, the amount (negative for a "
        "de-obligation), the action date",
        r"contract|award|agency|obligat",
        None,
    ),
    "dark_pool": (
        ("ticker", "date", "dpi"),
        "a stock's dark-pool index for a session: off-exchange short volume over total "
        "off-exchange volume, 0-1",
        r"dark|off-exchange|otc|short",
        2,
    ),
    "close_price": (
        ("ticker", "date", "price"),
        "a stock's closing price on a trading day",
        r"clos|price|traded at|shares",
        2,
    ),
    "pac_donation": (
        ("ticker", "candidate", "amount", "date"),
        "a corporate PAC's contribution to a candidate: the company by ticker, the "
        "candidate, the amount, the date",
        r"\bpac\b|donat|contribut|campaign",
        None,
    ),
    "fec_candidate": (
        ("member", "candidate"),
        "a member of Congress's FEC candidate id (the key the FEC files a campaign under)",
        r"fec|candidate id|files? as|registered",
        None,
    ),
    "campaign_committee": (
        ("member", "committee"),
        "a member of Congress's principal campaign committee at the FEC",
        r"committee|campaign",
        None,
    ),
    "fec_contribution": (
        ("contributor", "recipient", "amount", "date"),
        "one FEC itemized transaction: who gave (a person or a PAC), the committee that "
        "received it, the amount in dollars, the date",
        r"\bpac\b|donat|contribut|gave|received|campaign|\bfec\b|funded",
        None,
    ),
    "vote": (
        ("member", "bill", "position"),
        "how a member of Congress voted on a bill's recorded roll call: yea, nay, present or "
        "not_voting",
        r"\bvot|yea|nay|\baye\b|against|in favou?r|supported|opposed",
        2,
    ),
    "vote_tally": (
        ("bill", "roll", "position", "party", "count"),
        "how many members voted a position on one roll call of a bill, by party or in all: "
        "'passed 294-134' is yea all 294 and nay all 134; 'Nay: 134 D' is nay democratic 134; "
        "the roll as 'House 199' or 'Senate 234' when the sentence gives it",
        r"\bvot|yea|nay|\baye\b|passed|failed|cloture|tally|\d+\s*[-–]\s*\d+",
        4,
    ),
    "committee_member": (
        ("member", "committee", "congress"),
        "a member of Congress sat on a congressional committee or subcommittee in a Congress "
        "(the committee as committee:<thomas id>, the Congress by number)",
        r"committee|subcommittee|sat on|served on|seat|chair|ranking member",
        None,
    ),
    "caucus_member": (
        ("member", "group", "congress"),
        "a member of Congress belonged to a caucus in a Congress (caucus:<id>)",
        r"caucus|coalition|squad|study committee|tuesday group|member organi[sz]ation",
        None,
    ),
    "referred_to": (
        ("bill", "committee", "congress"),
        "a bill was referred to a congressional committee or subcommittee (the bill's Congress "
        "by number)",
        r"referr|committee|jurisdiction",
        None,
    ),
    "committee_vote": (
        ("member", "committee", "bill", "position"),
        "derived: a member of the committee a bill was referred to, and how the member voted "
        "on the bill; one sentence that ties the committee seat to the vote",
        r"\bvot|yea|nay|against|in favou?r|supported|opposed",
        3,
    ),
    "bill_status": (
        ("bill", "stage", "date"),
        "how far a bill got as of its latest action on congress.gov ('became Public Law "
        "117-169 on 2022-08-16' is became_law on that date)",
        r"law|enact|signed|passed|veto",
        None,
    ),
    "lobbied_in": (
        ("client", "registrant", "date", "bill"),
        "tool-only: one LD-2 filing (client, registrant, quarter's first day) names the bill "
        "among its specific lobbying issues; what a lobbying total about a bill sums over",
        r"",
        None,
    ),
    "coverage": (
        ("source", "query", "shown", "on_file"),
        "tool-only: a search of the source showed `shown` of the `on_file` records matching "
        "the query; a total over what was shown is a lower bound when shown < on_file",
        r"",
        None,
    ),
    "identity": (
        ("source", "rows", "query"),
        "tool-only: the `rows` facts recorded from `source` for `query` are one per real-world "
        "record (repeated disclosures and superseded amendments dropped before recording), "
        "so a total below their sum is refuted",
        r"",
        None,
    ),
    "reach": (
        ("source", "rows", "query", "since", "until", "shown", "on_file"),
        "tool-only: the `rows` facts a tool recorded from `source` for `query` are every "
        "record dated `since`..`until` (the newest on file first; `shown` of `on_file`), or every "
        "record at all when the query is `all`; a total over a window starting after `since` is "
        "complete, one reaching back to it or before a floor",
        r"",
        None,
    ),
    "lobbied_on": (
        ("client", "bill"),
        "a lobbying client's LD-2 filing names the bill among its specific lobbying issues",
        r"lobb",
        None,
    ),
    "member_receipt": (
        ("member", "contributor", "amount", "date"),
        "derived: one itemized receipt of a member's campaign committee (who gave, how much, "
        "when), from campaign_committee and fec_contribution",
        r"\bpac\b|donat|contribut|gave|received|took|campaign|funded|raised",
        None,
    ),
    "funded_by": (
        ("member", "contributor"),
        "derived: the contributor gave to the member's campaign committee (any amount, any date)",
        r"\bpac\b|donat|contribut|gave|received|took|campaign|funded|donor|backed",
        None,
    ),
    "funded_vote": (
        ("contributor", "member", "bill", "position"),
        "derived: a contributor to the member's campaign, and how the member voted on the "
        "bill; one sentence that ties the money to the vote",
        r"\bvot|yea|nay|against|in favou?r|supported|opposed",
        3,
    ),
    "lobbied_vote": (
        ("client", "member", "bill", "position"),
        "derived: a client that lobbied on the bill, and how the member voted on it; one "
        "sentence that ties the lobbying to the vote",
        r"\bvot|yea|nay|against|in favou?r|supported|opposed",
        3,
    ),
    "contribution_sum": (
        ("contributor", "recipient", "since", "until", "amount"),
        "a contributor's itemized giving to one recipient summed over a period (the recipient "
        "a committee or the member it belongs to); one transaction is fec_contribution",
        r"\bpac\b|donat|contribut|gave|received|took|raised|funded|total",
        4,
    ),
    "revolving_lobbyist": (
        ("lobbyist", "employer", "client"),
        "a lobbyist who served in government before (the former government employer), "
        "lobbying for the client",
        r"revolving|former|previously|served|lobby",
        None,
    ),
    "member_holding": (
        ("member", "ticker", "amount"),
        "QuiverQuant's estimate of a member of Congress's current holding of a stock, in dollars",
        r"hold|owns|stake|position",
        2,
    ),
    "member_trade_count": (
        ("member", "count"),
        "the provider's overall count of a member of Congress's stock trades, with no ticker, "
        "side or period; a count that meets one is trades_count",
        r"\btrades?\b|\btraded\b",
        1,
    ),
    # Derived: computed at check time from the facts above (DERIVED), decided by the solver.
    "trades_count": (
        ("member", "ticker", "side", "since", "until", "count"),
        "how many of a member's disclosed trades meet what the sentence states: a ticker, a "
        "side (buy or sell), a period (since and until; 'in 2024' is since 2024, until 2024)",
        r"\btrades?\b|\btraded\b|bought|sold|purchas|\bsales?\b|\btimes\b|occasions",
        5,
    ),
    "contract_sum": (
        ("ticker", "since", "until", "amount"),
        "a company's federal contract dollars summed over a period longer than one quarter or "
        "across its awards ('in 2024' is since 2024, until 2024)",
        r"contract|award|federal|government|obligat",
        3,
    ),
    "lobbying_sum_on": (
        ("client", "bill", "since", "until", "amount"),
        "a client's lobbying spending summed over only its filings that name the bill, over "
        "a period ('$860,000 across filings naming H.R. 5376'); a total over all its filings "
        "is lobbying_sum",
        r"lobby",
        4,
    ),
    "lobbying_sum": (
        ("client", "since", "until", "amount"),
        "a client's lobbying spending summed across its filings over a period; one filing "
        "(a registrant firm, an amount, a date) is lobbying_spend",
        r"lobby",
        3,
    ),
    "price_change": (
        ("ticker", "since", "until", "change"),
        "a stock's move between its close on `since` and its close on `until`, as a signed "
        "fraction (rose 5.6% is 0.056, fell 5.6% is -0.056)",
        r"rose|rise|fell|fall|gain|lost|loss|\bup\b|\bdown\b|chang|climb|drop|declin|slid|"
        r"%|percent|clos",
        3,
    ),
    "quiver_total": (
        ("dataset", "group", "metric", "value", "since", "until"),
        "a total quiver_top or quiver_exposure computed: the dataset, the group (a company, a member, a client), "
        "the field summed and its total, over the window it ranked (since and until)",
        r"total|most|\btop\b|largest|biggest|highest|combined|in all",
        None,
    ),
}

# The REFERENCE predicates identify things rather than assert something about them: `name`
# and `alias` resolve the names an answer uses to ids, `attack_object` types an id. A claim
# in one that matches is "resolved", never "proved" (the sentence's assertion is elsewhere);
# one that does not match is unsupported, as any claim. TOOL_ONLY predicates are what a tool
# did, never a claim: a search that found nothing is claimed as `absent`.
REFERENCE = frozenset({"name", "alias", "attack_object"})
# The domains a sentence is read within: a rival reading is looked for in the claim's own.
_CORRUPTION = frozenset(
    {
        "jurisdiction",
        "created",
        "inactivated",
        "direct_parent",
        "ultimate_parent",
        "owned_by",
        "parent_unreported",
        "lei_status",
        "lei_issued",
        "entity_status",
        "acquired",
        "recipient_parent",
        "award",
        "offshore_record",
        "offshore_link",
        "leak_match",
        "contractor_in_leaks",
    }
)
_TRAVEL = frozenset(
    {
        "rating",
        "review_count",
        "price_level",
        "place_type",
        "distance_from",
        "leg_distance",
        "leg_time",
        "fare",
        "lowest_fare",
        "flight_time",
        "flight_stops",
        "nonstop",
        "review_topic",
    }
)
_VIDEO = frozenset({"video_channel", "video_views", "video_length"})
_ECONOMY = frozenset({"series_units", "series_value"})
_MARKETS = frozenset(
    {
        "stock_trade",
        "lobbying_spend",
        "contract_quarter",
        "contract_action",
        "dark_pool",
        "close_price",
        "pac_donation",
        "revolving_lobbyist",
        "member_holding",
        "member_trade_count",
        "quiver_total",
        "trades_count",
        "contract_sum",
        "lobbying_sum",
        "lobbying_sum_on",
        "lobbied_in",
        "coverage",
        "reach",
        "identity",
        "price_change",
    }
)
TOOL_ONLY = frozenset(
    {"no_match", "report_published", "row", "cell", "lobbied_in", "coverage", "reach", "identity"}
)
# Recorded as they come, not read by kind: a cell holds whatever scalar the tool returned.
RAW = frozenset({"row", "cell"})
CLAIMABLE = tuple(p for p in VOCABULARY if p not in TOOL_ONLY)
# `name` and `alias` are one set of names: which the source files as primary is its own
# bookkeeping, not a fact an answer asserts, so a claim in either is met by a fact in either.
SAME_ROLE: dict[str, tuple[str, ...]] = {"name": ("name", "alias"), "alias": ("name", "alias")}

# The attributes of a record that `unrecorded` can deny, by the source whose tool records them
# whenever the source has them. A record that was fetched (some attribute of it is on file) and
# carries none of these facts for an attribute is a record without it; a source that never
# records an attribute cannot prove its absence.
RECORDED_BY: dict[str, frozenset[str]] = {
    "gleif": frozenset({"jurisdiction", "created", "entity_status", "lei_status", "lei_issued"}),
    "offshore_leaks": frozenset({"jurisdiction", "created", "inactivated"}),
    "nvd": frozenset({"published", "cvss", "severity", "epss"}),
    # A Google Maps listing always carries these when Google has them: a place with no
    # rating on file is a place Google has not rated.
    "google_maps": frozenset({"rating", "review_count", "price_level"}),
    "fred": frozenset({"series_units"}),
}
# Sources whose records may carry nothing but a name (a Google Maps listing with no rating).
NAME_ONLY_RECORDS = frozenset({"google_maps"})
ATTRIBUTES = tuple(sorted(set().union(*RECORDED_BY.values())))

# What each argument holds, by argument name. The kind gives the translation step's
# schema (a CVSS score is a number from 0 to 10, not text) and how the check reads a
# claimed value before comparing it. Every kind also admits null: "the sentence does not
# state this", the model's way out when it cannot fill an argument.
ARG_KIND: dict[str, str] = {
    **dict.fromkeys(
        (
            "id",
            "child",
            "parent",
            "owner",
            "buyer",
            "target",
            "recipient",
            "award",
            "contractor",
            "offshore",
            "cve",
            "from",
            "to",
            "tactic",
            "anchor",
            "origin",
            "destination",
            "member",
            "ticker",
            "client",
            "registrant",
            "lobbyist",
            "employer",
            "candidate",
            "group",
            "contributor",
            "committee",
            "bill",
        ),
        "entity",
    ),
    "position": "vote_position",
    "congress": "count",
    "party": "party",
    "roll": "text",
    "range": "text",
    "record": "text",
    "ticket": "text",
    "artifact": "text",
    "side": "trade_side",
    "dpi": "probability",
    "change": "change",
    "since": "date",
    "until": "date",
    "place": "place",
    "stars": "stars",
    "count": "count",
    "mentions": "count",
    "price_band": "price_band",
    "km": "distance",
    "minutes": "minutes",
    "mode": "travel_mode",
    "depart": "date",
    "price": "money",
    "currency": "currency",
    "length": "clock",
    "value": "quantity",
    "registration": "lei_status",
    "status": "entity_status",
    "relation": "relation",
    "reason": "exception_reason",
    "object_type": "attack_type",
    "attribute": "attribute",
    **dict.fromkeys(("date", "start", "added", "due"), "date"),
    "score": "score",
    "probability": "probability",
    "amount": "money",
    "obligation": "signed_money",
    "level": "severity",
    "known": "known",
    "source": "source",
    "rows": "text",
    "subject": "entity",
    "query": "text",
    "stage": "bill_stage",
    "shown": "count",
    "on_file": "count",
    "row_id": "text",
    "tool": "text",
    "column": "text",
    "cell_value": "text",  # nominal: a cell is RAW, never read by kind
    **dict.fromkeys(
        (
            "name",
            "kind",
            "leak",
            "type",
            "agency",
            "vendor",
            "product",
            "alias",
            "tier",
            "category",
            "airline",
            "topic",
            "channel",
            "units",
            "dataset",
            "metric",
        ),
        "text",
    ),
}

# Arguments a sentence may leave unstated ("CVE-X is in KEV" gives no dates). A null one
# matches any value. Every other argument must be stated: a claim that leaves out the
# value it is about ("has a CVSS score") could be proved while the sentence's own value
# is wrong.
OPTIONAL: dict[str, set[str]] = {
    "quiver_total": {"since", "until"},
    # Sentences rarely quote the band; it is in the fact so same-day trades stay apart.
    "stock_trade": {"range", "record"},
    # No member: every member's trades ("members of Congress made 40 trades in LMT").
    "trades_count": {"member", "ticker", "side", "since", "until"},
    "contract_sum": {"since", "until"},
    "lobbying_sum": {"since", "until"},
    "lobbying_sum_on": {"since", "until"},
    "parent_unreported": {"relation", "reason"},
    "acquired": {"date"},
    "award": {"award", "amount", "agency", "start"},
    "offshore_record": {"kind", "leak"},
    "fec_contribution": {"date"},
    "contribution_sum": {"since", "until"},
    "vote_tally": {"roll"},
    "offshore_link": {"type"},
    "leak_match": {"offshore", "tier"},
    "contractor_in_leaks": {"offshore"},
    "inactivated": {"date"},
    "kev": {"added", "due"},
    "affects": {"vendor"},
    "attack_object": {"object_type"},
    "leg_distance": {"mode"},
    "leg_time": {"mode"},
    "fare": {"airline", "currency"},
    "lowest_fare": {"currency"},
    "flight_time": {"airline"},
    "flight_stops": {"airline"},
    "nonstop": {"airline"},
    "review_topic": {"mentions"},
}

# The rules live with the engine (reasoner/rules.mg); each is named by the comment above it.
RULES = mangle.rules()
# Every tool predicate the rules declare is in the vocabulary, with the same arity, so a
# rule can never wait for a fact no tool records.
for _p, _n in mangle.declared().items():
    assert _p in VOCABULARY and len(VOCABULARY[_p][0]) == _n, (_p, _n)
for _r in RULES:
    assert _r.head in VOCABULARY or _r.head == "conflict", _r.head
for _p, (_args, *_) in VOCABULARY.items():
    assert all(a in ARG_KIND for a in _args), _p
    assert all(ARG_KIND[a] in KINDS for a in _args), _p
    assert OPTIONAL.get(_p, set()) <= set(_args), _p
# An attribute is a single-valued fact of one entity, so "the record has no X" has one meaning.
for _p in ATTRIBUTES:
    assert VOCABULARY[_p][3] == 1 and len(VOCABULARY[_p][0]) == 2, _p
assert set(ATTRIBUTES) == set(KINDS["attribute"].schema["enum"])
assert all(set(v) <= set(SAME_ROLE) <= REFERENCE for v in SAME_ROLE.values())

# Claims that something is NOT so. Translating a positive sentence into one inverts it, and
# negation is a closed class of words, so here the sentence must carry one.
NEGATIVE = {
    "no_match": _ABSENCE_WORDS,
    "absent": _ABSENCE_WORDS,
    "unrecorded": _ABSENCE_WORDS,
    "not_in_kev": _ABSENCE_WORDS,
    "parent_unreported": _ABSENCE_WORDS + r"|unreported|exception",
}
# The other direction: the positive predicates each negative one denies. A sentence that
# carries a negation and could have been one of these denials is never a positive claim
# ("no evidence that X is exploited" is `not_in_kev`, whatever words it shares with
# `exploited`). Polarity is checked apart from topic, so the own-cue test cannot pass it.
# These are predicates a sentence either asserts or denies whole; a VALUED attribute
# ("CVSS 9.8, not yet in KEV") is denied only when the sentence gives it no value, below.
DENIES: dict[str, frozenset[str]] = {
    "not_in_kev": frozenset({"kev", "exploited", "urgent", "ransomware_use"}),
    "parent_unreported": frozenset(
        {"direct_parent", "ultimate_parent", "owned_by", "recipient_parent"}
    ),
    "absent": frozenset({"offshore_record", "offshore_link", "leak_match", "contractor_in_leaks"}),
}
# The denial each positive predicate reads as, and how its arguments carry over: the denial's
# argument <- the positive claim's argument of that name, or a constant written "=value".
# A denied attribute ("the record gives no creation date", translated as `created` with a null
# date) reads as `unrecorded`. A positive predicate with no entry here is set aside instead.
DENIAL_OF: dict[str, str] = {p: n for n, ps in DENIES.items() for p in ps} | dict.fromkeys(
    ATTRIBUTES, "unrecorded"
)
DENIAL_ARGS: dict[str, dict[str, str]] = {
    **dict.fromkeys(("kev", "exploited", "urgent", "ransomware_use"), {"cve": "cve"}),
    "direct_parent": {"id": "child", "relation": "=direct"},
    "ultimate_parent": {"id": "child", "relation": "=ultimate"},
    "owned_by": {"id": "child"},
    "recipient_parent": {"id": "recipient"},
    "offshore_record": {"source": "=offshore_leaks", "subject": "id"},
    "offshore_link": {"source": "=offshore_leaks", "subject": "from"},
    "leak_match": {"source": "=offshore_leaks", "subject": "contractor"},
    "contractor_in_leaks": {"source": "=offshore_leaks", "subject": "contractor"},
    **{a: {"id": VOCABULARY[a][0][0], "attribute": f"={a}"} for a in ATTRIBUTES},
}
# Words that deny, a narrower set than `_ABSENCE_WORDS`: "zero-day" is not a denial, and
# "no longer" states a change rather than denying the claim it sits in.
_DENIAL = (
    r"\bno\b(?!\s+longer)|\bnot\b|n't\b|\bnever\b|\bnone\b|\bnothing\b|\bwithout\b|"
    r"\bneither\b|\bnor\b"
)
# Rival readings are looked for within a sentence's own domain.
_CYBER = frozenset(
    {
        "published",
        "cvss",
        "severity",
        "epss",
        "kev",
        "not_in_kev",
        "ransomware_use",
        "affects",
        "exploited",
        "urgent",
        "attack_object",
        "tactic",
    }
)
_POLITICS = frozenset(
    {
        "fec_candidate",
        "campaign_committee",
        "fec_contribution",
        "vote",
        "vote_tally",
        "lobbied_on",
        "bill_status",
        "member_receipt",
        "funded_by",
        "funded_vote",
        "lobbied_vote",
        "contribution_sum",
        "committee_member",
        "caucus_member",
        "referred_to",
        "committee_vote",
    }
)
_DOMAINS: dict[str, set[str]] = {
    "corruption": set(_CORRUPTION),
    "politics": set(_POLITICS),
    "cyber": set(_CYBER),
    "travel": set(_TRAVEL),
    "video": set(_VIDEO),
    "economy": set(_ECONOMY),
    "markets": set(_MARKETS),
}


def _domain(pred: str) -> str:
    """The domain a predicate belongs to; the reference and absence predicates belong to all."""
    return next((d for d, ps in _DOMAINS.items() if pred in ps), "")


# Predicates a rule connects (kev -> exploited, direct_parent -> owned_by) are not rivals:
# translating to the one a rule derives is weaker, never wrong.
_RELATED: dict[str, set[str]] = {p: {p} for p in VOCABULARY}
for _r in RULES:
    if _r.head != "conflict":
        for _b in _r.body:
            _RELATED[_r.head].add(_b)
            _RELATED[_b].add(_r.head)
# A fare and the lowest fare are read from the same sentences ("fares from $980, TAP's
# nonstop is $1,255"); one is never a misreading of the other.
_RELATED["fare"].add("lowest_fare")
_RELATED["lowest_fare"].add("fare")
# A derived total and the facts it is computed from are read from the same sentences
# ("14 trades", "$1.2B in awards"); the provider's own totals (quiver_total) likewise.
for _d, _bases in {
    "trades_count": ("stock_trade", "member_trade_count", "quiver_total"),
    "contract_sum": ("contract_quarter", "contract_action", "quiver_total"),
    "lobbying_sum": ("lobbying_spend", "quiver_total"),
    "lobbying_sum_on": ("lobbying_spend", "lobbying_sum"),
    "contribution_sum": ("fec_contribution", "member_receipt"),
    "price_change": ("close_price",),
}.items():
    for _b in _bases:
        _RELATED[_d].add(_b)
        _RELATED[_b].add(_d)
assert set(NEGATIVE) <= set(VOCABULARY) and set(VOCABULARY) >= set().union(*_DOMAINS.values())
assert set(VOCABULARY) - set().union(*_DOMAINS.values()) <= REFERENCE | TOOL_ONLY | set(NEGATIVE)
assert set(DENIES) <= set(NEGATIVE) and set(VOCABULARY) >= (REFERENCE | TOOL_ONLY)
assert all(d <= set(CLAIMABLE) - set(NEGATIVE) for d in DENIES.values())
assert set(DENIAL_ARGS) == set(DENIAL_OF) and set(DENIAL_OF.values()) <= set(NEGATIVE)
for _p, _spec in DENIAL_ARGS.items():
    _target = VOCABULARY[DENIAL_OF[_p]][0]
    assert set(_spec) <= set(_target), _p
    assert all(s[0] == "=" or s in VOCABULARY[_p][0] for s in _spec.values()), _p
    assert set(_target) - OPTIONAL.get(DENIAL_OF[_p], set()) <= set(_spec), _p


# Names of the sources themselves. "according to the leak data" says where a fact came from,
# not which fact it is, so these words are no evidence of a rival reading.
_SOURCE_NAMES = re.compile(
    r"offshore leaks|(?:panama|paradise|pandora) papers|\bleak(?:ed|s)?\b(?: data)?|\bicij\b|"
    r"\bkev\b|\bcisa\b|\bnvd\b|\bgleif\b|usaspending|\bedgar\b|att&ck|\bmitre\b|"
    r"google (?:maps|flights|reviews)|\byoutube\b|\bfred\b|\bserpapi\b|\bfec\b|openfec|"
    r"congress\.gov|\blda\b|lda\.gov|house clerk|senate\.gov",
    re.I,
)
# An id given in passing ("King.com (LEI 5493...)") names a thing; it is no cue for a reading.
_ID_MENTION = re.compile(r"\b(?:lei|uei)\b\s*:?\s*[A-Z0-9]{12,20}\b", re.I)


def _rival(pred: str, stated: set[str], sentence: str) -> str | None:
    """A predicate the sentence reads as instead of `pred`: one whose cue words it uses while
    it uses none of `pred`'s ("Microsoft acquired King.com in 2007" as `created`). A rival must
    be able to hold what the claim states (`stated`: the kind families of its non-null
    values): a claim stating only a place cannot be a misread creation date."""
    own = VOCABULARY[pred][2]
    if pred in NEGATIVE or (own and re.search(own, sentence, re.I)):
        return None
    bare = _SOURCE_NAMES.sub(" ", _ID_MENTION.sub(" ", sentence))
    for q in CLAIMABLE:
        args, _meaning, cue, _single = VOCABULARY[q]
        needs = {KINDS[ARG_KIND[a]].family for a in args if a not in OPTIONAL.get(q, ())}
        needs -= {"entity"}
        accepts = {KINDS[ARG_KIND[a]].family for a in args}
        if (
            cue
            and q not in _RELATED[pred]
            and _domain(q) == _domain(pred)
            and needs <= stated
            and stated - {"entity"} <= accepts
            and (q not in NEGATIVE or re.search(NEGATIVE[q], sentence, re.I))
            and re.search(cue, bare, re.I)
        ):
            return q
    return None


# A denial governs its own clause. "X appears in the Paradise Papers, though that does not
# imply wrongdoing" asserts the record; the denial is about something else. Clauses are cut at
# the contrastive words that open a new one; a comma alone is not a cut ("According to
# GLEIF, X has no parent" is one claim).
_CONTRAST = re.compile(
    r"\b(?:though|although|but|whereas|however|yet|despite|notwithstanding|except)\b", re.I
)


def _polarity_scope(sentence: str, args: list[Any]) -> str:
    """The clause(s) of the sentence that carry the claim's stated values, or the whole
    sentence when no clause does. The denial test runs on this, not on the sentence."""
    clauses = [x for x in _CONTRAST.split(sentence) if x.strip()]
    if len(clauses) < 2:
        return sentence
    values = [_norm(a) for a in args if a is not None and _norm(str(a))]
    hits = [x for x in clauses if any(v in _norm(x) for v in values)]
    return " ".join(hits) if hits else sentence


def _denied(pred: str, sentence: str, args: Sequence[Any] = ()) -> str | None:
    """The negative predicate a sentence reads as instead of the positive `pred`: the
    sentence denies, within the clause that carries the claim, and a predicate exists that
    states exactly that denial."""
    if pred in NEGATIVE or not re.search(_DENIAL, _polarity_scope(sentence, list(args)), re.I):
        return None
    return next((n for n, denied in DENIES.items() if pred in denied), None)


def _as_denial(c: Claim) -> Claim | None:
    """The claim re-read as the denial its sentence states: same sentence, the denial
    predicate, arguments carried over by `DENIAL_ARGS`. None where no reading is defined."""
    target, spec = DENIAL_OF.get(c.predicate), DENIAL_ARGS.get(c.predicate)
    if target is None or spec is None:
        return None
    given = dict(zip(VOCABULARY[c.predicate][0], c.args, strict=True))
    args = [
        None if (s := spec.get(a)) is None else s[1:] if s.startswith("=") else given.get(s)
        for a in VOCABULARY[target][0]
    ]
    return Claim(sentence=c.sentence, predicate=target, args=args)


# Facts recorded by the tool call running in this task. `_run_tool` opens a sink,
# the tool's code records into it, and the call's facts are filed under its label.
SINK: contextvars.ContextVar[list[tuple[str, tuple]] | None] = contextvars.ContextVar(
    "reasoning_sink", default=None
)


def record(pred: str, *args: Any) -> None:
    """A ground fact from a tool's structured data, each value read as its kind into its
    canonical form. Outside a tool call it is dropped; so is a fact with a missing value,
    or one whose value is not of its kind (a jurisdiction of "Undetermined"): the mapping
    from the source is wrong, or the source gave nothing a claim could be held to."""
    sink = SINK.get()
    if sink is None or pred not in VOCABULARY:
        return
    if any(a is None or a == "" for a in args) or len(args) != len(VOCABULARY[pred][0]):
        return
    values = canonical(pred, [_canon(a) for a in args])
    if values is None:
        log.debug("fact not recorded, a value is not of its kind: %s%r", pred, args)
        return
    sink.append((pred, values))


# The source's own dates for the records the current tool call returned (a CVE's last
# modification, a GLEIF record's last update); the agent sets it per call.
AS_OF: contextvars.ContextVar[list[str] | None] = contextvars.ContextVar("as_of_sink", default=None)


def as_of(raw: Any) -> None:
    """Report the source's own date for the record this call returned. Outside a tool
    call, or for a value that is not a date, it is dropped."""
    sink = AS_OF.get()
    if sink is None or raw in (None, ""):
        return
    day, _problem = kinds.read("date", str(raw)[:10])
    if day is not None:
        sink.append(str(day))


def instant(seconds: float) -> str:
    """An observation time as the engine reads it: RFC 3339, UTC, to the second."""
    return datetime.fromtimestamp(seconds, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# Row/cell facts per tool call: enough rows to prototype a rule on, never a whole table; a
# row's columns are never cut (a Form 990 extract has sixty, and the one a rule wants may be
# the last), so the cap is on rows and on cells in all. They go to their own sink (the agent
# files them with the call's facts), so `collecting()` keeps meaning the facts a tool's
# projections and record() calls produce.
ROWS_CAP, COLUMNS_CAP, CELLS_CAP, CELL_TEXT_CAP = 200, 120, 12000, 200
ROWS: contextvars.ContextVar[list[tuple[str, tuple]] | None] = contextvars.ContextVar(
    "reasoning_rows", default=None
)


@contextlib.contextmanager
def collecting_rows():
    """Collect the row/cell facts one tool call leaves (observe_rows)."""
    sink: list[tuple[str, tuple]] = []
    token = ROWS.set(sink)
    try:
        yield sink
    finally:
        ROWS.reset(token)


def observe_rows(tool: str, rows: list[dict[str, Any]]) -> int:
    """Every scalar of the records a tool returned, as `row(RowId, Tool)` and
    `cell(RowId, Column, Value)` facts in the current call's sink: numbers as numbers,
    booleans as yes/no, everything else as text; one level of nested record flattened to
    `outer.inner`; lists skipped. Returns the number of cells recorded. Ground facts for
    free: a rule can derive a predicate from them (app/hypotheses.py) before the predicate
    has a projection or a spec `facts:` block, which then give it kinds and a single-valued
    argument. Outside a tool call nothing is recorded."""
    sink = ROWS.get()
    if sink is None:
        return 0
    batch = secrets.token_hex(3)
    n = 0
    for i, record in enumerate(rows[:ROWS_CAP]):
        if not isinstance(record, dict):
            continue
        if n >= CELLS_CAP:
            break
        row_id = f"{tool}:{batch}:{i}"
        sink.append(("row", (row_id, tool)))
        scalars: list[tuple[str, Any]] = []
        for k, v in record.items():
            if isinstance(v, dict):
                scalars += [
                    (f"{k}.{k2}", v2) for k2, v2 in v.items() if not isinstance(v2, dict | list)
                ]
            elif not isinstance(v, list):
                scalars.append((str(k), v))
        for column, v in scalars[:COLUMNS_CAP]:
            if v is None:
                continue
            if isinstance(v, bool):
                value: Any = "yes" if v else "no"
            elif isinstance(v, int | float):
                value = float(v)
            else:
                value = " ".join(str(v).split())[:CELL_TEXT_CAP]
                if not value:
                    continue
            sink.append(("cell", (row_id, column, value)))
            n += 1
    return n


@contextlib.contextmanager
def collecting():
    """Collect the facts one tool call records."""
    sink: list[tuple[str, tuple]] = []
    token = SINK.set(sink)
    try:
        yield sink
    finally:
        SINK.reset(token)


def _canon(v: Any) -> Any:
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, int | float):
        return round(float(v), 4) if isinstance(v, float) else v
    s = " ".join(str(v).split())
    m = re.match(r"^(\d{4}-\d{2}-\d{2})(?:T.*)?$", s)
    return m.group(1) if m else s


# ── the brief ────────────────────────────────────────────────────────────────


@dataclass
class Research:
    """Every fact the tools of one message recorded, with the call each came from."""

    facts: list[tuple[str, tuple, str]]  # (pred, args, source label)
    observations: list[Observation] = field(default_factory=list)
    # Source label -> when its data was observed (RFC 3339), and the source's own date for
    # the record; `now` is the time the verdicts are for (None: the wall clock).
    observed: dict[str, str] = field(default_factory=dict)
    as_of: dict[str, str] = field(default_factory=dict)
    window: dict[str, float] = field(default_factory=dict)  # source label -> hours
    now: str | None = None

    def model(self) -> mangle.Model:
        """The facts read by kind (stored facts may predate a kind's canonical form), with
        everything the rules derive."""
        from . import hypotheses

        m = mangle.Model()
        for pred, args, src in self.facts:
            values = canonical(pred, _stored(pred, args))
            if values is not None:
                m.add(pred, values, src)
        # The core program, plus the spec facts' declarations and the approved rules. A
        # stored rule the engine now refuses (or that runs too long) must not cost the turn:
        # the core alone is retried, and the failure is logged for the owner to act on.
        rules = hypotheses.approved_text()
        decls = extension_decls()
        try:
            return mangle.evaluate(m, _tags, decls=decls, rules=rules)
        except mangle.EngineError as exc:
            if not rules:
                raise
            log.warning(
                "approved rules refused by the engine, core only this turn: %s", str(exc)[:300]
            )
            return mangle.evaluate(m, _tags, decls=decls)


def research_of(loop: Any) -> Research:
    """The research one message's tool calls left (a context.LoopState)."""
    return Research(
        list(loop.facts) + list(getattr(loop, "rows", ())),
        list(loop.observations),
        dict(loop.observed),
        dict(loop.as_of),
        dict(loop.window),
    )


def _tags(pred: str) -> list[str]:
    """How each argument of `pred` travels to the engine: dates as times it can order,
    numbers as floats, everything else as strings."""
    if pred == "cell":
        return ["s", "s", "a"]  # the value as recorded: a number as a float, else a string
    fam = {"date": "d", "number": "f"}
    return [fam.get(KINDS[ARG_KIND[a]].family, "s") for a in VOCABULARY[pred][0]]


def stamp(pred: str) -> str:
    """The shape a stored fact of `pred` was written under: its argument names, each one's
    kind, and which may be absent. A fact store row whose stamp differs was recorded under
    another vocabulary and is not replayed (goal_facts.recall)."""
    spec = VOCABULARY.get(pred)
    if spec is None:
        return ""
    shape = [[a, ARG_KIND[a]] for a in spec[0]], sorted(OPTIONAL.get(pred, set()))
    return hashlib.sha256(json.dumps(shape).encode()).hexdigest()[:16]


def _stored(pred: str, args: tuple | list) -> tuple | list:
    """A stored fact recorded before its predicate gained trailing optional text arguments
    (stock_trade's band and record, 2026-11-14) reads them as "unstated", as a row without one does."""
    names = VOCABULARY.get(pred, ((),))[0]
    missing = names[len(args) :]
    if (
        missing
        and set(missing) <= OPTIONAL.get(pred, set())
        and all(ARG_KIND[n] == "text" for n in missing)
    ):
        return (*args, *["unstated"] * len(missing))
    return args


def canonical(pred: str, args: tuple | list) -> tuple | None:
    """A fact's values in their kinds' canonical forms, or None if one is not of its kind."""
    spec = VOCABULARY.get(pred)
    if spec is None or len(args) != len(spec[0]):
        return None
    if pred in RAW:
        return tuple(args)
    out = []
    for name, raw in zip(spec[0], args, strict=True):
        v, _problem = kinds.read(ARG_KIND[name], raw)
        if v is None or isinstance(v, numeric.Range):  # a fact is a value, never a range
            return None
        out.append(v)
    return tuple(out)


def _fmt(fact: mangle.Fact) -> str:
    pred, args = fact
    shown = ", ".join(
        f"{a:.12g}"  # every digit of a dollar amount or an id; 9.4 stays 9.4
        if isinstance(a, float)
        else f"{a} derived"
        if isinstance(a, numeric.Derived)
        else str(a)
        for a in args
    )
    return f"{pred}({shown})"


def brief(research: Research, limit: int = 60) -> str:
    """Premises, conclusions with their proofs, conflicts, and the limits of the facts."""
    m = research.model()
    if not research.facts:
        return (
            "No facts recorded yet. The tools that record facts: lei_lookup, "
            "federal_recipient, federal_awards, offshore_node, offshore_contractors, "
            "threat_lookup, places_search, place_reviews, route_plan, flights_search, "
            "youtube_search, fred_series, economy_snapshot, member_lookup, "
            "lobbying_filings, fec_contributions, congress_votes, and source_fetch on a "
            "source whose operations record facts (source_describe says). Call them first."
        )
    names = {a[0]: a[1] for a in m.facts.get("name", ())}
    numbered: dict[mangle.Fact, str] = {}
    premises, derived, conflicts = [], [], []
    ground = [f for f, w in m.why.items() if w.source and f[0] != "name" and f[0] not in RAW]
    derived_facts = [f for f, w in m.why.items() if w.rule and f[0] != "conflict"]
    for i, f in enumerate(sorted(ground, key=lambda f: (m.why[f].source, _fmt(f))), 1):
        numbered[f] = f"P{i}"
        premises.append(f"P{i}. {_fmt(f)} — {m.why[f].source}")

    def ref(f: mangle.Fact) -> str:
        return numbered.get(f, _fmt(f))

    for j, f in enumerate(sorted(derived_facts, key=_fmt), 1):
        numbered[f] = f"D{j}"
        why = m.why[f]
        derived.append(
            f"D{j}. {_fmt(f)} — from {' + '.join(ref(p) for p in why.premises)} (rule: {why.rule})"
        )
    for row in sorted(m.facts.get("conflict", ()), key=repr):
        fact = ("conflict", row)
        conflicts.append(
            f"C. {row[0]}: {', '.join(str(x) for x in row[1:] if x != '')} — "
            f"from {' + '.join(ref(p) for p in m.why[fact].premises)}"
        )
    shown_names = sorted({a for f in ground + derived_facts for a in f[1] if a in names})
    lines = [
        "Research brief: facts the tools returned this message, and what follows from them by "
        "fixed rules. Conclusions should rest on these; cite P/D numbers. Anything not here "
        "(e.g. acquisitions, motives, wrongdoing) is NOT established by this research.",
        "Contradicted requires an opposing recorded value for the same subject and attribute "
        "or an explicit opposite fact. Missing data and no_match do NOT contradict an "
        "attribute value: they leave it unsupported. No detected conflict is not proof of truth.",
        "Premises:",
        *premises,
    ]
    if derived:
        lines += ["Derived:", *derived]
    lines += ["Conflicts between sources:", *(conflicts or ["none found"])]
    if m.facts.get("no_match"):
        lines.append(
            "A no_match(source, query) premise means only that THAT search came back empty. "
            "It is not evidence the entity is absent under another name or spelling: before "
            "saying a source has no record of something, search it by the name as asked."
        )
    if shown_names:
        lines += ["Names: " + "; ".join(f"{k} = {names[k]}" for k in shown_names)]
    # The limit cuts premises and derivations, never the tail: the rows count and the
    # hypotheses come after whatever the cut left.
    if len(lines) > limit:
        cut = len(lines) - limit
        lines = lines[:limit] + [f"({cut} more lines omitted; ask about one entity for detail)"]
    if rows := m.facts.get("row"):
        tools_seen = sorted({t for _r, t in _str_facts(m, "row")})
        lines.append(
            f"Rows on file: {len(rows)} record(s) with {len(m.facts.get('cell', ()))} cells from "
            f"{', '.join(tools_seen)} (raw tool output as row/cell facts; a proposed rule may "
            "derive from them, an answer may not cite them)"
        )
    from . import hypotheses

    lines += hypotheses.brief_lines(m)
    return "\n".join(lines)


# ── checking an answer ───────────────────────────────────────────────────────

# "resolved": a reference claim met the record; it says the answer refers to the right thing,
# not that the sentence is true, so the footer neither counts nor shows it.
Verdict = Literal[
    "proved",
    "contradicted",
    "unsupported",
    "unverified",
    "mistranslated",
    "resolved",
    "stale",
    "consistent_with_bound",
    "not_comparable",
]
# Verdicts that send the agent back to its tools and the draft to a rewrite. A total that
# was judged but neither proved nor refuted (consistent_with_bound, not_comparable) is
# reported, never treated as a failure (docs/derived-totals-design.md §4.3).
RETRY_VERDICTS = ("contradicted", "unsupported")
# Every verdict the footer, traces and review summary count, in display order.
COUNTED_VERDICTS = (
    "proved",
    "contradicted",
    "unsupported",
    "consistent_with_bound",
    "not_comparable",
    "unverified",
    "stale",
    "mistranslated",
)


class ClaimStatement(BaseModel):
    """Shared extraction contract: distinguish an assertion from an assessment of it."""

    model_config = ConfigDict(populate_by_name=True)
    sentence: str = Field(description="the answer's sentence or table row, copied exactly")
    assessment: Literal["contradicted"] | None = Field(
        default=None,
        description="contradicted only when the answer says these exact argument values are refuted; otherwise null",
    )


class Claim(ClaimStatement):
    """One claim in the checker's form: arguments in the predicate's order, None where the
    sentence does not state one."""

    predicate: str
    args: list[Any]

    @model_validator(mode="after")
    def _pad_optional(self) -> Claim:
        """Trailing optional arguments left off read as unstated, so a claim written before
        a predicate gained one (stock_trade's band) keeps its meaning."""
        names = VOCABULARY.get(self.predicate, ((),))[0]
        if len(self.args) < len(names) and set(names[len(self.args) :]) <= OPTIONAL.get(
            self.predicate, set()
        ):
            self.args = [*self.args, *[None] * (len(names) - len(self.args))]
        return self


# The translation step's schema, generated from VOCABULARY: one object type per predicate,
# each argument a named field of its kind, or null. The schema steers decoding; it does not
# validate (fields are Any), so one bad value costs one claim, never the whole answer.
# `check` reads every value by its kind.
def _field(arg: str) -> str:
    return f"{arg}_" if keyword.iskeyword(arg) else arg


def _typed_model(pred: str) -> type[BaseModel]:
    args = VOCABULARY[pred][0]
    fields: dict[str, Any] = {
        "predicate": (Literal[pred], ...),
    }
    for a in args:
        schema = kinds.schema(ARG_KIND[a])
        # An argument the model leaves out is one the sentence does not state: None, the
        # same reading as an explicit null (a missing key once failed the whole answer).
        fields[_field(a)] = (Annotated[Any, WithJsonSchema(schema)], Field(None, alias=a))
    return create_model(f"Claim_{pred}", __base__=ClaimStatement, **fields)


TYPED = {p: _typed_model(p) for p in CLAIMABLE}


def _claims_model() -> type[BaseModel]:
    return create_model(
        "Claims",
        claims=(list[Union[tuple(TYPED.values())]], Field(default_factory=list)),  # type: ignore[misc]  # noqa: UP007 -- a union built at run time
    )


Claims = _claims_model()


# ── extensions: predicates declared outside this file ────────────────────────
#
# The tables above are the CORE vocabulary: read-only, shipped in the image, and what the
# rules in reasoner/*.mg are written against. Two things extend it at runtime, through
# `register_extension`: the facts a data-source spec declares (sources/*.yaml `facts:`,
# recorded by source_fetch) and the heads of rules the agent proposed and the owner
# approved (app/hypotheses.py). The core wins every conflict: an extension may not redefine
# a core predicate or give a core argument name another kind, and a spec fact that names a
# core predicate records into it under the core's own definition.
CORE_PREDICATES: frozenset[str] = frozenset(VOCABULARY)
EXTENSIONS: dict[str, str] = {}  # predicate -> where it came from ("spec:<id>", "rule:<id>")


def extension_problem(
    pred: str,
    args: Sequence[str],
    kinds_by_arg: dict[str, str],
    meaning: str,
    *,
    single: str | None = None,
    optional: Sequence[str] = (),
    cues: str = "",
) -> str | None:
    """Why `pred` cannot be added with these arguments, or None. Pure: nothing changes."""
    args = tuple(args)
    if cues:
        try:
            re.compile(cues)
        except re.error as exc:
            return f"{pred}: cues is not a valid regular expression ({exc})"
    if pred in CORE_PREDICATES:
        core = VOCABULARY[pred][0]
        if args != core:
            return f"{pred} is a core predicate with arguments ({', '.join(core)}); the core wins"
        for a, kd in kinds_by_arg.items():
            if ARG_KIND[a] != kd:
                return (
                    f"{pred}.{a} is {ARG_KIND[a]} in the core vocabulary, not {kd}; the core wins"
                )
        return None
    if not re.fullmatch(r"[a-z][a-z0-9_]{2,40}", pred):
        return f"{pred!r} is not a predicate name"
    # The research program's own declarations and derived heads (conflict, owned_by, …)
    # are core too, even where the vocabulary has no entry for them.
    if pred in mangle.declared() or pred in {r.head for r in RULES}:
        return f"{pred} is declared by the core research program; the core wins"
    if pred in EXTENSIONS and VOCABULARY[pred][0] != args:
        return f"{pred} is already declared by {EXTENSIONS[pred]} with other arguments"
    if not args:
        return f"{pred} has no arguments"
    for a in args:
        k = kinds_by_arg.get(a)
        if k is None and a not in ARG_KIND:
            return f"argument {a} has no kind"
        if k is not None and k not in KINDS:
            return f"{a}: unknown kind {k!r} (known: {', '.join(sorted(KINDS))})"
        if k is not None and a in ARG_KIND and ARG_KIND[a] != k:
            return f"argument {a} is {ARG_KIND[a]} in the core vocabulary, not {k}; the core wins"
    if len(meaning.strip()) < 10:
        return f"{pred} needs a meaning (one line: what the fact says)"
    if single is not None and single not in args:
        return f"single-valued argument {single} is not an argument of {pred}"
    if not set(optional) <= set(args):
        return f"optional arguments of {pred} are not all its arguments"
    return None


def register_extension(
    pred: str,
    args: Sequence[str],
    kinds_by_arg: dict[str, str],
    meaning: str,
    *,
    origin: str,
    cues: str = "",
    single: str | None = None,
    optional: Sequence[str] = (),
    domain: str = "",
) -> str | None:
    """Add `pred` to the vocabulary, or say why not. None means it is in (or, for a core
    predicate whose arguments the extension matches, that the core's definition serves)."""
    global CLAIMABLE, Claims
    args = tuple(args)
    problem = extension_problem(
        pred, args, kinds_by_arg, meaning, single=single, optional=optional, cues=cues
    )
    if problem is not None:
        return problem
    if pred in CORE_PREDICATES or (pred in EXTENSIONS and EXTENSIONS[pred] != origin):
        return None  # the core's, or another extension's identical, definition serves
    VOCABULARY[pred] = (args, meaning.strip(), cues, args.index(single) if single else None)
    for a, k in kinds_by_arg.items():
        ARG_KIND.setdefault(a, k)
    if optional:
        OPTIONAL[pred] = set(optional)
    elif pred in OPTIONAL:
        del OPTIONAL[pred]
    _DOMAINS.setdefault(domain or origin.split(":", 1)[-1], set()).add(pred)
    _RELATED.setdefault(pred, {pred})
    TYPED[pred] = _typed_model(pred)
    CLAIMABLE = tuple(p for p in VOCABULARY if p not in TOOL_ONLY)
    Claims = _claims_model()
    EXTENSIONS[pred] = origin
    return None


def forget_extension(pred: str) -> None:
    """Remove an extension predicate (a rule whose approval was withdrawn; tests). The core
    cannot be forgotten."""
    global CLAIMABLE, Claims
    if pred in CORE_PREDICATES or pred not in EXTENSIONS:
        return
    del EXTENSIONS[pred]
    del VOCABULARY[pred]
    OPTIONAL.pop(pred, None)
    TYPED.pop(pred, None)
    _RELATED.pop(pred, None)
    for ps in _DOMAINS.values():
        ps.discard(pred)
    CLAIMABLE = tuple(p for p in VOCABULARY if p not in TOOL_ONLY)
    Claims = _claims_model()


def extension_decls() -> dict[str, int]:
    """The ground predicates the engine must be told about: spec facts, by arity. Rule
    heads are derived, so they need no declaration."""
    return {p: len(VOCABULARY[p][0]) for p, o in EXTENSIONS.items() if o.startswith("spec:")}


def spec_problems(spec: Any) -> list[tuple[str, str, str]]:
    """(operation, predicate, why) for each fact of a source spec the vocabulary would
    refuse, as register_spec would find them. Pure: nothing changes (the rules workbench
    checks a draft spec with it)."""
    out = []
    for op_name, op in spec.operations.items():
        for pred, fs in op.facts.items():
            why = extension_problem(
                pred,
                tuple(fs.args),
                fs.kinds,
                fs.meaning,
                single=fs.single,
                optional=fs.optional,
                cues=fs.cues,
            )
            if why is not None:
                out.append((op_name, pred, why))
    return out


def register_spec(spec: Any) -> None:
    """Every fact a source spec's operations record, into the vocabulary (boot, for each
    sources/*.yaml; source_specs.register for a spec registered at run time)."""
    for op_name, op in spec.operations.items():
        for pred, fs in op.facts.items():
            why = register_extension(
                pred,
                tuple(fs.args),
                fs.kinds,
                fs.meaning,
                origin=f"spec:{spec.id}",
                cues=fs.cues,
                single=fs.single,
                optional=fs.optional,
                domain=spec.fact_domain(),
            )
            if why is not None:
                raise ValueError(f"sources/{spec.id}.yaml {op_name}.facts.{pred}: {why}")


def _load_spec_extensions() -> None:
    from . import source_specs

    for spec in source_specs.load().values():
        register_spec(spec)


_load_spec_extensions()


def untyped(t: BaseModel) -> Claim:
    """A typed claim from the translation step, in the checker's form."""
    pred = t.predicate
    return Claim(
        sentence=t.sentence,
        predicate=pred,
        args=[getattr(t, _field(a)) for a in VOCABULARY[pred][0]],
        assessment=t.assessment,
    )


def typed(c: Claim) -> BaseModel:
    """The inverse of `untyped`, for tests and stand-in extractors. A reference predicate
    has no typed form (the translation step cannot emit one), so it is built on the fly."""
    return (TYPED.get(c.predicate) or _typed_model(c.predicate))(
        sentence=c.sentence,
        predicate=c.predicate,
        assessment=c.assessment,
        **{_field(a): v for a, v in zip(VOCABULARY[c.predicate][0], c.args, strict=True)},
    )


@dataclass
class Checked:
    claim: Claim
    verdict: Verdict
    because: str
    # Rule-linked observability: the verdicts.mg rule that decided, the rules the meeting (or
    # rival) fact was derived by, and the calls it rests on. Logged per claim by `review`.
    rule: str = ""
    derived_by: tuple[str, ...] = ()
    sources: tuple[str, ...] = ()
    # Set only when the one thing unconfirmed is a name (`_identity_gap`): the names as the
    # reader should see them, and the call the figures came from. The footnote then says
    # that the name is unconfirmed and the figures are the tool's, not that the sentence is.
    unconfirmed_names: str = ""
    figures_from: str = ""


def _read(kind: str, raw: Any) -> tuple[Any, str | None]:
    return kinds.read(kind, raw)


def _matches(kind: str, claimed: Any, value: Any, ids_for: dict[str, set[str]]) -> bool:
    return kinds.same(kind, claimed, value, ids_for)


def _typed(c: Claim) -> tuple[list[Any], str | None]:
    """The claim's arguments read by kind, or why the claim cannot be checked: a value
    that is not of its kind, or a required argument the claim leaves out."""
    values = []
    optional = OPTIONAL.get(c.predicate, set())
    for name, raw in zip(VOCABULARY[c.predicate][0], c.args, strict=True):
        v, problem = _read(ARG_KIND[name], raw)
        if problem:
            return [], f"{name} {problem}"
        if v is None and name not in optional:
            return [], f"the claim states no {name}"
        values.append(v)
    return values, None


def _str_facts(m: mangle.Model, pred: str) -> Iterable[tuple[str, ...]]:
    """`pred`'s facts, for a reader of their id, name and query arguments: strings by their
    kinds, where mangle.Term types every argument as any recorded value."""
    return cast("Iterable[tuple[str, ...]]", m.facts.get(pred, ()))


def _ids(m: mangle.Model) -> dict[str, set[str]]:
    """Normalized name -> ids carrying it, for resolving names in claims."""
    out: dict[str, set[str]] = {}
    for i, n in _str_facts(m, "name"):
        out.setdefault(_norm(n), set()).add(i)
    for i, a in _str_facts(m, "alias"):
        out.setdefault(_norm(a), set()).add(i)
    return out


def _source_of(i: str) -> str | None:
    """The source an id belongs to, by its form."""
    if i.startswith("lei:"):
        return "gleif"
    if i.startswith("uei:"):
        return "usaspending"
    if i.startswith("icij:"):
        return "offshore_leaks"
    if re.fullmatch(r"CVE-\d{4}-\d{4,}", i):
        return "nvd"
    if re.fullmatch(r"(?:[TGSM]\d{4}(?:\.\d{3})?|TA\d{4})", i):
        return "attack"
    if i.startswith("place:"):
        return "google_maps"
    if i.startswith("fred:"):
        return "fred"
    if i.startswith("fec:"):
        return "fec"
    if i.startswith(("bioguide:", "bill:", "committee:", "caucus:", "rollcall:")):
        return "congress"
    if re.match(r"https?://(?:www\.|m\.)?(?:youtube\.com|youtu\.be)/", i):
        return "youtube"
    return None


_FILLER = re.compile(
    r"^(inc|corp|corporation|co|ltd|limited|llc|plc|lp|sa|ag|gmbh|holdings?|the|company|"
    r"of|and|for|in|is|has|was|did|does|what|who|how|much|many)$"
)


def _words(s: str) -> set[str]:
    """Distinctive words in any script ("ドットマティクス株式会社" is one word)."""
    return {w for w in re.findall(r"\w{2,}", s.lower()) if not _FILLER.match(w)}


def _records(m: mangle.Model, source: str) -> set[str]:
    """Ids the source gave a record of: KEV by its listings, the others by id form."""
    if source == "kev":
        return {f[0] for f in _str_facts(m, "kev")}
    return {
        a
        for pred, facts in m.facts.items()
        if pred not in ("no_match", "conflict") and pred not in RAW
        for f in facts
        for a in f
        if isinstance(a, str) and _source_of(a) == source
    }


def _absence_pending(
    c: Claim, args: list[Any], m: mangle.Model, ids_for: dict[str, set[str]], asked: str | None
) -> Pending:
    """`absent(source, subject)`, read for the rules. Absence is only ever as wide as a
    search that was run: what the source holds of the subject (`held`), the searches of
    it for the subject that found nothing (`no_match_for`, `off_question` when under a
    name the question never used), and KEV's own not-listed answer (`not_listed_for`).
    `extra` keeps what the because needs."""
    source, subject = args
    ev: list[Evidence] = []
    for i in sorted(i for i in _records(m, source) if _matches("entity", subject, i, ids_for)):
        call = next((w.source for f, w in m.why.items() if w.source and i in f[1]), "")
        name = next((n for x, n in _str_facts(m, "name") if x == i), "")
        ev.append(Evidence("held", i, call, source, label=name))
    for q in sorted(q for s_, q in _str_facts(m, "no_match") if s_ == source):
        if _matches("entity", subject, q, ids_for):
            call = m.why[("no_match", (source, q))].source or ""
            off = asked is not None and not (_words(q) & _words(asked))
            ev.append(Evidence("no_match_for", q, call, source, off_question=off))
        else:
            ev.append(Evidence("searched", q, "", source))
    if source == "kev":
        for f in sorted(
            f for f in _str_facts(m, "not_in_kev") if _matches("entity", subject, f[0], ids_for)
        ):
            ev.append(
                Evidence("not_listed_for", f[0], m.why[("not_in_kev", f)].source or "", source)
            )
    kind = [ARG_KIND[a] for a in VOCABULARY[c.predicate][0]]
    return Pending(c, "", kind, args, [], [], [], evidence=ev)


# Identifiers the translation step could supply from memory. It is told to use an id only
# where the answer gives one; an id the answer never mentions is a guess about which entity
# the sentence means, and a guess checked against the record is a verdict about nothing.
_GIVEN_ID = re.compile(
    r"^(?:CVE-\d{4}-\d{4,}|TA\d{4}|[TGSM]\d{4}(?:\.\d{3})?|(?:lei|uei|icij|award|place|fred):\S+)$",
    re.I,
)


def _invented(args: list[Any], text: str, names_of: dict[str, set[str]]) -> str | None:
    """An id among the claim's values that the answer gives neither as itself nor as a name
    the record has for it (resolving "King.com Limited" to its LEI is reading, not guessing)."""
    low, normed = text.lower(), _norm(text)
    for a in args:
        if isinstance(a, str) and _GIVEN_ID.match(a):
            bare = a.split(":", 1)[-1].lower()
            if bare in low or any(_norm(n) in normed for n in names_of.get(a, ()) if _norm(n)):
                continue
            return a
    return None


def _names_of(m: mangle.Model) -> dict[str, set[str]]:
    """Id -> the names and aliases the record gives it."""
    out: dict[str, set[str]] = {}
    for pred in ("name", "alias"):
        for i, n in _str_facts(m, pred):
            out.setdefault(i, set()).add(n)
    return out


def _tokens(s: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", _norm(s))


def _id_form(i: str) -> str | None:
    """The kind of thing an id's form says it is: a technique (T), tactic (TA), group (G),
    software (S), mitigation (M), CVE, or a source's prefix (lei, uei, icij, award)."""
    m = re.match(r"^(lei|uei|icij|award|place|fred):|^(CVE)-\d|^(TA|[TGSM])\d{4}", i, re.I)
    return next((g.lower() for g in m.groups() if g), None) if m else None


def _repaired(
    guess: str, c: Claim, args: list[Any], names_of: dict[str, set[str]], ids_for: dict
) -> str | None:
    """The one recorded entity of the guessed id's form (a technique for a technique id) whose
    name the sentence uses, and that no other argument of the claim already names: the
    translation step named the right thing and supplied the wrong id for it from memory. None
    when no such entity, or more than one, is on record."""
    words = _tokens(c.sentence)
    spans = {tuple(words[i : i + n]) for n in range(1, 7) for i in range(len(words) - n + 1)}
    others = [a for a in args if a is not None and a != guess]
    form = _id_form(guess)
    found = {
        i
        for i, names in names_of.items()
        if i != guess
        and form is not None
        and _id_form(i) == form
        and any(len(t := tuple(_tokens(n))) in range(1, 7) and t in spans for n in names)
        and not any(_matches("entity", a, i, ids_for) for a in others)
    }
    return next(iter(found)) if len(found) == 1 else None


def _unrecorded_pending(c: Claim, args: list[Any], m: mangle.Model, ids_for: dict) -> Pending:
    """`unrecorded(id, attribute)`, read for the rules: the records of the entity on file
    (`record_of`, with the source each came from) and any value they carry for the
    attribute (`record_gives`). Proved when a fetched record, from a source whose tool
    records the attribute whenever the source has it, carries none; a source whose
    missing value may be a failed enrichment (`needs_explicit_negative`) proves nothing."""
    subject, attr = args
    held: dict[str, str] = {}
    for src, attrs in RECORDED_BY.items():
        for p in attrs:
            for f in _str_facts(m, p):
                if _source_of(f[0]) == src:
                    held.setdefault(f[0], src)
    # A listing fetched by name alone (a place Google lists with no rating, no price) is a
    # record too: its id says which source filed it. GLEIF and NVD records always carry
    # attributes, so a bare name there is a reference, not a fetched record.
    for i, _n in _str_facts(m, "name"):
        named = _source_of(i)
        if named is not None and named in NAME_ONLY_RECORDS:
            held.setdefault(i, named)
    ev: list[Evidence] = []
    for i in sorted(i for i in held if _matches("entity", subject, i, ids_for)):
        gives = sorted((f for f in m.facts.get(attr, ()) if f[0] == i), key=repr)
        call = next(
            (
                w.source
                for f, w in m.why.items()
                if (f[0] in RECORDED_BY[held[i]] or f[0] == "name") and f[1][0] == i and w.source
            ),
            "",
        )
        ev.append(Evidence("record_of", i, call, held[i], gives=gives[0] if gives else None))
    kind = [ARG_KIND[a] for a in VOCABULARY[c.predicate][0]]
    return Pending(c, "", kind, args, [], [], [], evidence=ev)


# A missing projected fact from these sources can mean invalid data or a failed
# enrichment, not a record without the value: proving an absence there needs an
# explicit negative-evidence contract.
NEEDS_EXPLICIT_NEGATIVE = frozenset({"nvd", "gleif"})


def _unrecorded(c: Claim, args: list[Any], m: mangle.Model, ids_for: dict) -> Checked:
    """One unrecorded claim, read and decided (the rules' verdict); for tests and tools."""
    p = _unrecorded_pending(c, args, m, ids_for)
    return _settle(p, _verdicts([p], m)[0][0], m, ids_for)


def _absence(
    c: Claim, args: list[Any], m: mangle.Model, ids_for: dict, asked: str | None = None
) -> Checked:
    """One absent claim, read and decided (the rules' verdict); for tests and tools."""
    p = _absence_pending(c, args, m, ids_for, asked)
    return _settle(p, _verdicts([p], m)[0][0], m, ids_for)


# Two adjacent arguments an answer often writes as one phrase: NVD's (vendor, product) is
# "Apache HugeGraph" in prose. A claim that leaves the first unstated and gives the two
# values joined as the second still meets the fact.
COMPOUND: dict[str, tuple[str, str]] = {"affects": ("vendor", "product")}
assert all(set(v) <= set(VOCABULARY[p][0]) for p, v in COMPOUND.items())


def _fits(pred: str, kind: list[str], args: list[Any], f: tuple, ids_for: dict) -> bool:
    """Whether a fact meets a claim, argument by argument, or through a compound value."""
    if all(_matches(k, a, v, ids_for) for k, a, v in zip(kind, args, f, strict=True)):
        return True
    pair = COMPOUND.get(pred)
    if pair is None:
        return False
    names = VOCABULARY[pred][0]
    i, j = names.index(pair[0]), names.index(pair[1])
    if args[i] is not None or args[j] is None:
        return False
    alt = list(f)
    alt[j] = f"{f[i]} {f[j]}"
    return all(_matches(k, a, v, ids_for) for k, a, v in zip(kind, args, alt, strict=True))


@dataclass
class Pending:
    """A claim read and resolved, awaiting its verdict from the rules (verdicts.mg): the
    facts that meet it, the facts that give a rival value, and the entity it names where
    a rule reads the record itself. `prefix` and `note` lead the eventual because."""

    claim: Claim
    note: str
    kind: list[str]
    args: list[Any]  # read by kind, ids repaired
    hits: list[tuple[str, tuple]]
    rivals: list[tuple]
    names: list[str]
    prefix: str = ""
    # What the matching found for an absent or unrecorded claim, one record per item; the
    # rules read it through _EVIDENCE_ROLES and the because cites it.
    evidence: list[Evidence] = field(default_factory=list)
    # For an aggregate claim: the derivation computed for it and how the two compare.
    derived: DerivedCheck | None = None


@dataclass(frozen=True)
class DerivedCheck:
    """A total derived for an aggregate claim, as a range: at least `lo`, at most `hi` (None
    when the tools may not have seen every record), with what is known of its rows and how
    the claimed value stands to it (numeric.compare)."""

    fact: tuple
    lo: Fraction
    hi: Fraction | None
    rows: int
    complete: bool
    identity: bool
    cmp: str


@dataclass(frozen=True)
class Evidence:
    """One thing the matching found for an absent or unrecorded claim. `role` is the
    verdicts.mg predicate it is stated as (or `searched`, because-only: a search of the
    source for something else); `about` the record id, query or CVE; `call` the tool call
    it came from; `source` the source it belongs to. `off_question` and `gives` are the
    flags the rules read beside it (`off_question(C, F)`, `record_gives(C, F, G)`)."""

    role: str
    about: str
    call: str
    source: str = ""
    label: str = ""  # a name for the because (the held record's)
    off_question: bool = False  # a search under a name the question never used
    gives: tuple | None = None  # the fact the record carries for the attribute said unrecorded


# How each evidence role reaches verdicts.mg: whether the fact names its source as a third
# argument. A role not here (`searched`) is for the because only. Together with the flag
# predicates and _VERDICT_FIXED this must cover every declared predicate (asserted below).
_EVIDENCE_ROLES: dict[str, bool] = {
    "held": False,
    "no_match_for": False,
    "not_listed_for": False,
    "record_of": True,
}
_EVIDENCE_FLAGS = frozenset({"off_question", "record_gives"})


def _reread(
    c: Claim, as_what: str, m: mangle.Model, ids_for, names_of, asked, text
) -> Checked | Pending:
    """A claim checked as its denial, the verdict saying so."""
    r = _check_one(c, m, ids_for, names_of, asked, text)
    if isinstance(r, Pending):
        r.prefix = f"as {as_what}: {r.prefix}"
        return r
    return dataclasses.replace(r, because=f"as {as_what}: {r.because}")


# Derived predicates: (how, the base predicate, claim argument -> base argument for the
# group, the base's date argument, the base's summed argument). The value is computed from
# the base facts the claim's group and period select, and added to the model as a fact
# derived from them, so the usual match, rival, source and staleness paths apply, and the
# solver checks the derivation together with the sentence's literal (numeric.Derived).
DERIVED: dict[str, tuple[str, str, dict[str, str], str, str | None]] = {
    "trades_count": (
        "count",
        "stock_trade",
        {"member": "member", "ticker": "ticker", "side": "side"},
        "date",
        None,
    ),
    "contract_sum": ("sum", "contract_action", {"ticker": "ticker"}, "date", "obligation"),
    "lobbying_sum": ("sum", "lobbying_spend", {"client": "client"}, "date", "amount"),
    "lobbying_sum_on": ("sum", "lobbying_spend", {"client": "client"}, "date", "amount"),
    "contribution_sum": (
        "sum",
        "fec_contribution",
        {"contributor": "contributor", "recipient": "recipient"},
        "date",
        "amount",
    ),
    "price_change": ("change", "close_price", {"ticker": "ticker"}, "date", "price"),
}
assert all(VOCABULARY[p][3] == len(VOCABULARY[p][0]) - 1 for p in DERIVED)


def _bound(iso: str | None, end: bool) -> str | None:
    """A date argument as the first (or last) day it covers: "2024" is 2024-01-01 (or
    2024-12-31), "2024-05" is 2024-05-01 (or 2024-05-31); a full date is itself."""
    if iso is None:
        return None
    s = str(iso)
    if len(s) == 4:
        return f"{s}-12-31" if end else f"{s}-01-01"
    if len(s) == 7:
        return f"{s}-31" if end else f"{s}-01"
    return s


def _quarter_end(first_day: str) -> str:
    y, mth = int(first_day[:4]), int(first_day[5:7])
    return f"{y:04d}-{mth + 2:02d}-31"


def _in_window(day: str, since: str | None, until: str | None) -> bool:
    return (since is None or str(day) >= since) and (until is None or str(day) <= until)


def _derive(pred: str, args: list[Any], m: mangle.Model, ids_for: dict) -> tuple | None:
    """The fact `pred` derives from the model's base facts for the claim's group and period,
    added to the model with its premises; None when no base fact meets them (missing facts
    are missing, never zero)."""
    op, base, group, date_arg, summed = DERIVED[pred]
    names = VOCABULARY[pred][0]
    bnames = VOCABULARY[base][0]
    claim = dict(zip(names, args, strict=True))
    since, until = _bound(claim.get("since"), False), _bound(claim.get("until"), True)

    def selected(base_pred: str, whole_quarters: bool = False) -> list[tuple]:
        cols = VOCABULARY[base_pred][0]
        out = []
        for f in m.facts.get(base_pred, ()):
            row = dict(zip(cols, f, strict=True))
            if not all(_matches(ARG_KIND[a], claim[a], row[b], ids_for) for a, b in group.items()):
                continue
            day = str(row[date_arg])
            if whole_quarters:
                if _in_window(day, since, None) and _in_window(_quarter_end(day), None, until):
                    out.append(f)
            elif _in_window(day, since, until):
                out.append(f)
        return sorted(out, key=repr)

    premises: list[mangle.Fact] = []
    if op == "change":
        if (
            since is None
            or until is None
            or since != _bound(claim["since"], True)
            or until != _bound(claim["until"], False)
        ):
            return None  # two full dates, or there is no pair of closes to compare
        old = [f for f in selected(base) if str(f[bnames.index(date_arg)]) == since]
        new = [f for f in selected(base) if str(f[bnames.index(date_arg)]) == until]
        if len(old) != 1 or len(new) != 1 or not old[0][bnames.index(summed)]:
            return None
        premises = [(base, old[0]), (base, new[0])]
        value = numeric.Derived(
            "change", (float(old[0][bnames.index(summed)]), float(new[0][bnames.index(summed)]))
        )
    else:
        parts = selected(base)
        used = base
        if pred == "lobbying_sum_on":
            # Only the filings that name the bill: a total about a bill is never compared
            # with the client's whole spend (TKT-0024 read $860k on H.R. 5376 against $1.6M).
            naming = {
                (f[0], f[1], str(f[2]))
                for f in m.facts.get("lobbied_in", ())
                if _matches(ARG_KIND["bill"], claim["bill"], f[3], ids_for)
            }
            parts = [f for f in parts if (f[0], f[1], str(f[3])) in naming]
        if not parts and pred == "contract_sum":
            # No actions in the period: the provider's quarterly totals, whole quarters only.
            used, summed = "contract_quarter", "amount"
            parts = selected(used, whole_quarters=True)
        if not parts and pred == "contribution_sum":
            # The recipient named is the member, not the committee: the receipts the rules
            # ascribe to the member through campaign_committee.
            used = "member_receipt"
            group = {"contributor": "contributor", "recipient": "member"}
            parts = selected(used)
        if not parts:
            return None
        premises = [(used, f) for f in parts]
        if op == "count":
            value = numeric.Derived("count", tuple(1.0 for _ in parts))
        else:
            i = VOCABULARY[used][0].index(summed)
            value = numeric.Derived("sum", tuple(float(f[i]) for f in parts))
    fact: tuple = tuple(
        value if n == names[-1] else ("any" if claim[n] is None else claim[n]) for n in names
    )
    if fact not in m.facts[pred]:
        m.facts[pred].add(fact)
        m.why[(pred, fact)] = mangle.Why(
            rule=f"{op} over {len(premises)} {premises[0][0]} fact(s)", premises=tuple(premises)
        )
    return fact


# Aggregates over a population of records; price_change is a ratio of two point facts and
# keeps the rival rule (design §7).
AGGREGATES = frozenset(DERIVED) - {"price_change"}
# The source whose `coverage` facts (shown of on_file, no window) say whether a derived total
# saw every record it sums. The source's on-file count must be exact for a whole coverage to
# mean complete: LDA's is; OpenFEC's is approximate, so fec_contributions records a whole
# coverage only when its page was not full (design §3.4).
_COVERED_BY = {
    "lobbying_sum": "lda",
    "lobbying_sum_on": "lda",
    "contribution_sum": "fec",
}
# Whether a derivation's rows are one per real-world record is a fact the tool records
# (`identity`), as completeness is (`coverage`, `reach`): phase 2 of the derived-totals
# design. Below such a floor is refuted; below an unresolved one (Quiver lobbying rows, which
# carry no filing id) is only bounded.
_POP = "p0"


def _num(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _filter_keys(pred: str, args: list[Any]) -> list[tuple[str, Any]]:
    """The entities an aggregate claim selects its rows by (member, ticker, client...), as
    (kind, value): what a coverage or reach fact's query must name to apply to it."""
    names = VOCABULARY[pred][0][:-3]  # before since, until and the value
    return [
        (ARG_KIND[n], v)
        for n, v in zip(names, args, strict=False)
        if ARG_KIND[n] == "entity" and v not in (None, "")
    ]


def _covers(keys: list[tuple[str, Any]], query: Any, ids_for: dict) -> bool:
    """Whether a tool fact's query (`all`, or an entity it searched for) applies to a claim
    selecting its rows by `keys`."""
    return query == "all" or any(_matches(k, v, query, ids_for) for k, v in keys)


def _identity(pred: str, args: list[Any], m: mangle.Model, ids_for: dict) -> bool:
    """Whether the rows the derivation sums were recorded one per real-world record: an
    identity fact for the rows' predicate whose query covers the claim's entities."""
    rows = DERIVED[pred][1]
    keys = _filter_keys(pred, args)
    return any(f[1] == rows and _covers(keys, f[2], ids_for) for f in m.facts.get("identity", ()))


def _derive_empty(pred: str, args: list[Any], m: mangle.Model, ids_for: dict) -> tuple:
    """The total of a window the tool saw whole and found no record in: zero, so a claim of
    any other value is refuted (phase 2). Only ever called when _complete holds; its premises
    are the reach and coverage facts that say the window was seen whole."""
    op, rows = DERIVED[pred][0], DERIVED[pred][1]
    names = VOCABULARY[pred][0]
    claim = dict(zip(names, args, strict=True))
    keys = _filter_keys(pred, args)
    premises = tuple(
        ("reach", f)
        for f in m.facts.get("reach", ())
        if f[1] == rows and _covers(keys, f[2], ids_for)
    ) + tuple(
        ("coverage", f)
        for f in m.facts.get("coverage", ())
        if f[0] == _COVERED_BY.get(pred) and _covers(keys, f[1], ids_for)
    )
    value = numeric.Derived(op, ())
    fact: tuple = tuple(
        value if n == names[-1] else ("any" if claim[n] is None else claim[n]) for n in names
    )
    if fact not in m.facts[pred]:
        m.facts[pred].add(fact)
        m.why[(pred, fact)] = mangle.Why(
            rule=f"{op} over 0 {rows} fact(s) in a window the tool saw whole", premises=premises
        )
    return fact


def _complete(
    pred: str, args: list[Any], m: mangle.Model, ids_for: dict, derived: tuple | None = None
) -> bool:
    """Whether the derivation saw every record of its population. Positive evidence only:
    a coverage fact for the source that is whole (every one for the entity, since coverage
    has no window), a reach fact over the claim's rows whose span starts at or before the
    claim's window (the tool saw every record from there to the newest), or for contracts
    the provider's own quarterly totals."""
    if pred == "contract_sum" and _contracts_complete(args, m, ids_for, derived):
        return True
    keys = _filter_keys(pred, args)

    def covers(query: Any) -> bool:
        return _covers(keys, query, ids_for)

    if (source := _COVERED_BY.get(pred)) is not None:
        seen = [f for f in m.facts.get("coverage", ()) if f[0] == source and covers(f[1])]
        if seen and all((_num(f[2]) or 0) >= (_num(f[3]) or 1) for f in seen):
            return True
    since = _bound(args[-3], False)
    rows = DERIVED[pred][1]
    for f in m.facts.get("reach", ()):
        if f[1] != rows or not covers(f[2]):
            continue
        if (_num(f[5]) or 0) >= (_num(f[6]) or 1):
            return True  # every record on file was recorded
        if since is not None and str(f[3]) < since:
            # Rows come newest first, so every record dated after the oldest shown was seen;
            # records on the oldest day itself may not all have been.
            return True
    return False


def _contracts_complete(
    args: list[Any], m: mangle.Model, ids_for: dict, derived: tuple | None
) -> bool:
    """The total is the provider's own: summed from its quarterly contract totals (whole
    quarters), or from award actions that add up to those totals for every quarter in the
    window."""
    if derived is None:
        return False
    why = m.why.get(("contract_sum", derived))
    if why is not None and "contract_quarter" in (why.rule or ""):
        return True
    since, until = _bound(args[1], False), _bound(args[2], True)
    if since is None or until is None:
        return False
    quarters = [
        f
        for f in m.facts.get("contract_quarter", ())
        if _matches(ARG_KIND["ticker"], args[0], f[0], ids_for)
        and _in_window(str(f[1]), since, None)
        and _in_window(_quarter_end(str(f[1])), None, until)
    ]
    starts = {str(f[1]) for f in quarters}
    y0, y1 = int(since[:4]), int(until[:4])
    wanted = {
        f"{y:04d}-{q:02d}-01"
        for y in range(y0, y1 + 1)
        for q in (1, 4, 7, 10)
        if _in_window(f"{y:04d}-{q:02d}-01", since, None)
        and _in_window(_quarter_end(f"{y:04d}-{q:02d}-01"), None, until)
    }
    # The window must be whole quarters, each with its provider total, or award actions in
    # a partial quarter would be summed against nothing.
    if not wanted or starts != wanted or since != min(wanted) or until != _quarter_end(max(wanted)):
        return False
    provider = sum(Fraction(repr(float(f[2]))) for f in quarters)
    seen = sum((Fraction(repr(float(x))) for x in derived[-1].parts), Fraction(0))
    return abs(provider - seen) < 1


def _derived_check(
    c: Claim,
    kind: list[str],
    args: list[Any],
    derived: tuple,
    met: bool,
    m: mangle.Model,
    ids_for: dict,
) -> DerivedCheck:
    """The derivation as a range, and how the claimed value stands to it. A derivation that
    meets the claim is `inside` (phase 1 keeps today's proofs); otherwise the comparison is
    exact (numeric.compare), and an incomplete derivation is a floor only."""
    value = derived[-1]
    lo = sum((Fraction(repr(float(x))) for x in value.parts), Fraction(0))
    if value.op == "count":
        lo = Fraction(len(value.parts))
    complete = _complete(c.predicate, args, m, ids_for, derived)
    hi = lo if complete else None
    if met:
        cmp = "inside"
    else:
        claimed = args[-1]
        if claimed is None:
            return DerivedCheck(derived, lo, hi, len(value.parts), complete, False, "overlap")
        cmp = numeric.compare(numeric.interval(kind[-1], claimed, c.sentence), lo, hi)
        if cmp == "inside":
            cmp = "overlap"  # fits could not read the sentence: no proof from the comparison
    return DerivedCheck(
        derived, lo, hi, len(value.parts), complete, _identity(c.predicate, args, m, ids_for), cmp
    )


def _registrant_in(sentence: str, client: Any, m: mangle.Model, ids_for: dict) -> str | None:
    """A registrant firm from the lobbying facts that the sentence names, other than the
    client itself (a company that lobbies in house is its own registrant)."""

    def plain(x: Any) -> str:
        return _norm(x).replace(".", "").replace("$", "")

    text = f" {plain(sentence)} "
    firms = sorted({f[1] for f in _str_facts(m, "lobbying_spend")}, key=lambda x: (-len(x), x))
    for firm in firms:
        if _matches("entity", client, firm, ids_for) or plain(firm) in plain(client):
            continue
        if (n := plain(firm)) and f" {n} " in text:
            return firm
    return None


def _check_one(
    c: Claim,
    m: mangle.Model,
    ids_for: dict[str, set[str]],
    names_of: dict[str, set[str]],
    asked: str | None,
    text: str | None,
) -> Checked | Pending:
    spec = VOCABULARY.get(c.predicate)
    if spec is None or len(c.args) != len(spec[0]):
        return Checked(c, "mistranslated", f"{c.predicate} is not in the vocabulary")
    if c.predicate in TOOL_ONLY:
        return Checked(
            c,
            "mistranslated",
            f"{c.predicate} is what a tool did, not a claim; the claim form is absent",
        )
    single = spec[3]
    if c.predicate in NEGATIVE and not re.search(NEGATIVE[c.predicate], c.sentence, re.I):
        return Checked(c, "mistranslated", "the sentence states no negation")
    # A denied positive claim is the denial, mis-filed: check it as that.
    if denied := _denied(c.predicate, c.sentence, c.args):
        if (again := _as_denial(c)) is not None:
            return _reread(again, denied, m, ids_for, names_of, asked, text)
        return Checked(c, "mistranslated", f"the sentence denies this; it reads as {denied}")
    # A value that is not of its kind says nothing about the world: never "contradicted".
    args, problem = _typed(c)
    if problem:
        # An attribute claim with no value in a sentence that denies ("the record does not
        # state an incorporation date") is the attribute's absence from the record.
        if (
            c.predicate in ATTRIBUTES
            and problem == f"the claim states no {spec[0][1]}"
            and re.search(f"{_DENIAL}|{_LACKING}", _polarity_scope(c.sentence, c.args), re.I)
            and (again := _as_denial(c)) is not None
        ):
            return _reread(again, "unrecorded", m, ids_for, names_of, asked, text)
        return Checked(c, "mistranslated", problem)
    repaired = []
    while text is not None and (guessed := _invented(args, text, names_of)):
        fix = _repaired(guessed, c, args, names_of, ids_for)
        if fix is None:
            return Checked(c, "mistranslated", f"the answer does not give the id {guessed}")
        args = [fix if a == guessed else a for a in args]
        repaired.append(f"{guessed} read as {fix}")
    stated = {
        KINDS[ARG_KIND[a]].family for a, v in zip(spec[0], args, strict=True) if v is not None
    }
    rival = _rival(c.predicate, stated, c.sentence)
    if rival:
        return Checked(c, "mistranslated", f"the sentence reads as {rival}")
    note = "".join(f"{r}; " for r in repaired)
    if c.predicate == "absent":
        p = _absence_pending(c, args, m, ids_for, asked)
        p.note = note
        return p
    if c.predicate == "unrecorded":
        p = _unrecorded_pending(c, args, m, ids_for)
        p.note = note
        return p
    kind = [ARG_KIND[a] for a in spec[0]]
    if c.predicate in DERIVED:
        # A count of trades with nothing to meet is the provider's overall count.
        if c.predicate == "trades_count" and all(a is None for a in args[1:5]):
            again = Claim(
                sentence=c.sentence,
                predicate="member_trade_count",
                args=[c.args[0], c.args[5]],
                assessment=c.assessment,
            )
            return _reread(again, "member_trade_count", m, ids_for, names_of, asked, text)
        # A lobbying total that names a registrant firm on file is one filing line.
        if c.predicate == "lobbying_sum" and (
            firm := _registrant_in(c.sentence, args[0], m, ids_for)
        ):
            again = Claim(
                sentence=c.sentence,
                predicate="lobbying_spend",
                args=[c.args[0], firm, c.args[3], c.args[1] or c.args[2]],
                assessment=c.assessment,
            )
            return _reread(again, "lobbying_spend", m, ids_for, names_of, asked, text)
        # The claim meets the fact derived for it, or is contradicted by it: never another
        # claim's derivation that a loose date happens to match.
        derived = _derive(c.predicate, args, m, ids_for)
        if (
            derived is None
            and c.predicate in AGGREGATES
            and _complete(c.predicate, args, m, ids_for)
        ):
            # No row in a window the tool saw whole: the total is zero, not unknown.
            derived = _derive_empty(c.predicate, args, m, ids_for)
        met = derived is not None and _fits(c.predicate, kind, args, derived, ids_for)
        if c.predicate not in AGGREGATES:
            # A ratio of two point facts (price_change): one true value, so a rival.
            return Pending(
                c,
                note,
                kind,
                args,
                [(c.predicate, derived)] if met and derived is not None else [],
                [derived] if not met and derived is not None else [],
                [],
            )
        check = None
        if derived is not None:
            check = _derived_check(c, kind, args, derived, met, m, ids_for)
        hit = [(c.predicate, derived)] if met and derived is not None else []
        return Pending(c, note, kind, args, hit, [], [], derived=check)
    hits = sorted(
        (
            (p, f)
            for p in SAME_ROLE.get(c.predicate, (c.predicate,))
            for f in m.facts.get(p, ())
            if _fits(c.predicate, kind, args, f, ids_for)
        ),
        key=repr,
    )
    rivals = []
    if single is not None and not hits:
        rivals = sorted(
            (
                f
                for f in m.facts.get(c.predicate, ())
                if all(
                    _matches(kind[i], a, v, ids_for)
                    for i, (a, v) in enumerate(zip(args, f, strict=True))
                    if i != single
                )
            ),
            key=repr,
        )
    # The KEV rules read the opposite record directly: the subjects it may be about.
    opposite = {"kev": "not_in_kev", "not_in_kev": "kev"}.get(c.predicate)
    names = (
        sorted(
            {f[0] for f in _str_facts(m, opposite) if _matches("entity", args[0], f[0], ids_for)}
        )
        if opposite
        else []
    )
    return Pending(c, note, kind, args, hits, rivals, names)


def _money(x: Fraction) -> str:
    return f"{float(x):,.0f}"


def _derived_because(pred: str, d: DerivedCheck, verdict: str, m: mangle.Model) -> str:
    """What the derivation showed, for the footer and the rewrite: its bounds and rows."""
    rows = f"{d.rows} record{'s' if d.rows != 1 else ''}"
    srcs = "; ".join(sorted(_sources(m, (pred, d.fact)))) if (pred, d.fact) in m.why else ""
    tail = f" — {srcs}" if srcs else ""
    if verdict == "contradicted":
        if d.rows == 0:
            return f"no record in this period, which the tool saw whole{tail}"
        if d.cmp == "disjoint":
            return f"records show {_money(d.lo)} across {rows}, every record on file{tail}"
        return f"below the {_money(d.lo)} already on file across {rows}{tail}"
    if verdict == "not_comparable":
        return f"the total on file ({_money(d.lo)}, {rows}) covers a different set of records{tail}"
    if d.cmp == "below_floor":
        return (
            f"the tools summed {_money(d.lo)} across {rows}, which may cover more than the "
            f"sentence's scope; total not judged{tail}"
        )
    return f"at least {_money(d.lo)} across the {rows} shown; total not confirmed{tail}"


def _linked(result: Checked, p: Pending, rule: str, m: mangle.Model) -> Checked:
    """The result with the rule that decided it and the derivation and sources of the fact it
    rests on (the meeting fact, else the rival), for the per-claim log."""
    fact = p.hits[0] if p.hits else ((p.claim.predicate, p.rivals[0]) if p.rivals else None)
    if fact is None and p.derived is not None:
        fact = (p.claim.predicate, p.derived.fact)
    derived_by: tuple[str, ...] = ()
    sources: tuple[str, ...] = ()
    if fact is not None and fact in m.why:
        steps = m.proof(fact)
        derived_by = tuple(w.rule for _, w in steps if w.rule)
        sources = tuple(sorted({w.source for _, w in steps if w.source}))
    elif p.claim.predicate in ("absent", "unrecorded"):
        sources = tuple(sorted(_support_sources(p)))
    return dataclasses.replace(result, rule=rule, derived_by=derived_by, sources=sources)


def _settle(
    p: Pending, verdict: Verdict, m: mangle.Model, ids_for: dict, research: Research | None = None
) -> Checked:
    """The rules' verdict, with the because the evidence behind it gives."""
    c, note = p.claim, p.prefix + p.note
    if verdict == "stale":
        if c.predicate in ("absent", "unrecorded"):
            srcs = sorted(_support_sources(p))
        else:
            srcs = sorted(_sources(m, p.hits[0]))
        seen = [research.observed[s] for s in srcs if research and s in research.observed]
        when = min(seen) if seen else "?"
        now = (research.now if research else None) or instant(time.time())
        try:
            age = _age_text(
                datetime.fromisoformat(now.replace("Z", "+00:00")).timestamp()
                - datetime.fromisoformat(when.replace("Z", "+00:00")).timestamp()
            )
        except ValueError:
            age = "?"
        hours = min(
            (research.window[s] for s in srcs if research and s in research.window), default=None
        )
        limit = f", past its {_age_text(hours * 3600)} window" if hours is not None else ""
        aged = f"held as of {when[:16]}Z, {age} before this check{limit}"
        if c.predicate == "absent":
            return Checked(c, "stale", f"{note}{_absence_because(p, 'proved')}; {aged}")
        if c.predicate == "unrecorded":
            return Checked(c, "stale", f"{note}{_unrecorded_because(p, 'proved')}; {aged}")
        return Checked(c, "stale", f"{note}{aged} — {'; '.join(srcs)}")
    if c.predicate == "absent":
        return Checked(c, verdict, note + _absence_because(p, verdict))
    if c.predicate == "unrecorded":
        return Checked(c, verdict, note + _unrecorded_because(p, verdict))
    if p.derived is not None and verdict in (
        "contradicted",
        "consistent_with_bound",
        "not_comparable",
    ):
        return Checked(c, verdict, note + _derived_because(c.predicate, p.derived, verdict, m))
    if verdict == "proved":
        steps = m.proof(p.hits[0])
        sources = sorted({w.source for _, w in steps if w.source})
        rules = [w.rule for _, w in steps if w.rule]
        because = "; ".join(sources) + (f" via {', '.join(rules)}" if rules else "")
        return Checked(c, "resolved" if c.predicate in REFERENCE else "proved", note + because)
    if verdict == "contradicted":
        if p.rivals:
            f = p.rivals[0]
            return Checked(
                c,
                "contradicted",
                f"{note}source says {_fmt((c.predicate, f))} — "
                + "; ".join(sorted(_sources(m, (c.predicate, f)))),
            )
        if c.predicate == "kev":
            return Checked(c, "contradicted", f"{note}KEV lookup returned: not listed")
        f = sorted(f for f in m.facts.get("kev", ()) if f[0] in p.names)[0]
        return Checked(
            c, "contradicted", f"{note}KEV lists it, added {f[1]} — {m.why[('kev', f)].source}"
        )
    if gap := _identity_gap(c.predicate, p.kind, p.args, m, ids_for):
        because, names, source = gap
        return Checked(
            c, "unsupported", note + because, unconfirmed_names=names, figures_from=source
        )
    return Checked(c, "unsupported", f"{note}no recorded fact or rule gives this")


def _support_sources(p: Pending) -> set[str]:
    """The calls an absent or unrecorded claim's support came from: the searches that found
    nothing under the question's name, the not-listed answers, the records on file."""
    return {
        e.call
        for e in p.evidence
        if e.call
        and (
            (e.role in ("no_match_for", "not_listed_for") and not e.off_question)
            or e.role == "record_of"
        )
    }


def _absence_because(p: Pending, verdict: str) -> str:
    source = p.args[0]
    by = {
        r: [e for e in p.evidence if e.role == r]
        for r in ("held", "no_match_for", "not_listed_for")
    }
    if verdict == "contradicted":
        e = by["held"][0]
        name = f" ({e.label})" if e.label else ""
        return f"{source} has {e.about}{name} — {e.call}"
    if verdict in ("proved", "stale"):
        if by["not_listed_for"]:
            return f"KEV lookup returned: not listed — {by['not_listed_for'][0].call}"
        e = next(e for e in by["no_match_for"] if not e.off_question)
        return f"{source} search for {e.about!r} found nothing — {e.call}"
    if by["no_match_for"]:
        q = by["no_match_for"][0].about
        return f"{source} was searched for {q!r}, a name the question does not use"
    searched = [e.about for e in p.evidence if e.role in ("no_match_for", "searched")]
    if searched:
        shown = ", ".join(repr(q) for q in searched[:3])
        return f"{source} was searched only for {shown}"
    return f"no search of {source} is recorded"


def _unrecorded_because(p: Pending, verdict: str) -> str:
    subject, attr = p.args
    recs = [e for e in p.evidence if e.role == "record_of"]
    if verdict == "contradicted":
        e = next(e for e in recs if e.gives is not None)
        assert e.gives is not None  # the filter above
        return f"the record gives {_fmt((attr, e.gives))} — {e.call}"
    if verdict in ("proved", "stale"):
        e = next(
            e
            for e in recs
            if e.source not in NEEDS_EXPLICIT_NEGATIVE and attr in RECORDED_BY.get(e.source, ())
        )
        return f"the {e.source} record of {e.about} has no {attr} — {e.call}"
    if not recs:
        return f"no record of {subject} is on file"
    if any(
        e.source in NEEDS_EXPLICIT_NEGATIVE and attr in RECORDED_BY.get(e.source, ()) for e in recs
    ):
        return f"no explicit evidence establishes that {subject} lacks {attr}"
    return f"the {recs[0].source} tool does not record {attr}"


def _sources(m: mangle.Model, fact: tuple[str, tuple]) -> set[str]:
    """The calls a fact rests on: its own, or for a derived fact its ground premises'."""
    return {w.source for _, w in m.proof(fact) if w.source}


def _verdicts(
    pending: list[Pending], m: mangle.Model, research: Research | None = None
) -> list[tuple[Verdict, str | None, str]]:
    """One engine run over every pending claim: its verdict (proved, contradicted,
    unsupported or stale), for a claim that assesses its target as contradicted the
    assessment's own verdict, and the name of the verdict rule that decided."""
    if not pending:
        return []
    v = _verdict_model(pending, m, research)
    mangle.evaluate(v, _VERDICT_TAGS.__getitem__, "verdicts")
    decisions: tuple[Verdict, ...] = (
        "proved",
        "contradicted",
        "unsupported",
        "consistent_with_bound",
        "not_comparable",
    )
    out = []
    for i in range(len(pending)):
        got = [x for x in decisions if (f"c{i}",) in v.facts.get(x, ())]
        if len(got) != 1:
            raise mangle.EngineError(f"claim c{i} has verdicts {got}; the rules must give one")
        # Proved, but about the present and only from data past its window.
        verdict: Verdict = "stale" if (f"c{i}",) in v.facts.get("stale", ()) else got[0]
        assessed = [a for c, a in _str_facts(v, "assessment") if c == f"c{i}"]
        rule = v.why[(verdict, (f"c{i}",))].rule or ""
        out.append((verdict, assessed[0] if assessed else None, rule))
    return out


def _verdict_model(
    pending: list[Pending], m: mangle.Model, research: Research | None = None
) -> mangle.Model:
    """What verdicts.mg is given, unevaluated: claim c<i> with what met or opposed it, each
    piece of absent/unrecorded evidence as c<i>.e<j> in its role, the call behind every fact
    id, the time facts, and the tables (RECORDED_BY, NEEDS_EXPLICIT_NEGATIVE)."""
    v = mangle.Model()
    # Time: which calls each fact a claim rests on came from, when they were observed, and
    # the time the verdicts are for.
    observed = research.observed if research else {}
    as_of = research.as_of if research else {}
    used: set[str] = set()

    def source(fid: str, *srcs: str) -> None:
        for src in srcs:
            if src:
                v.add("source_of", (fid, src), "check")
                used.add(src)

    for i, p in enumerate(pending):
        cid = f"c{i}"
        facts = [(f"h{j}", h) for j, h in enumerate(p.hits)] + [
            (f"r{j}", (p.claim.predicate, f)) for j, f in enumerate(p.rivals)
        ]
        for fid, fact in facts:
            source(f"{cid}.{fid}", *_sources(m, fact))
        if p.claim.predicate == "absent":
            v.add("about_source", (cid, p.args[0]), "check")
        if p.claim.predicate == "unrecorded":
            v.add("attr_of", (cid, p.args[1]), "check")
        for j, e in enumerate(p.evidence):
            if e.role not in _EVIDENCE_ROLES:
                continue  # because-only
            fid = f"{cid}.e{j}"
            v.add(e.role, (cid, fid, e.source) if _EVIDENCE_ROLES[e.role] else (cid, fid), "check")
            source(fid, e.call)
            if e.off_question:
                v.add("off_question", (cid, fid), "check")
            if e.gives is not None:
                v.add("record_gives", (cid, fid, f"{fid}.g"), "check")
        if p.claim.assessment == "contradicted":
            v.add("assesses", (cid,), "check")
    for src, attrs in RECORDED_BY.items():
        for attr in sorted(attrs):
            v.add("records_attr", (src, attr), "check")
    for src in sorted(NEEDS_EXPLICIT_NEGATIVE):
        v.add("needs_explicit_negative", (src,), "check")
    window = research.window if research else {}
    for src in sorted(used):
        if src in observed:
            v.add("observed", (src, observed[src]), "check")
        if src in as_of:
            v.add("as_of", (src, as_of[src]), "check")
        if src in window:
            v.add("window", (src, int(window[src])), "check")
    for i, p in enumerate(pending):
        if _about_now(p):
            v.add("about_now", (f"c{i}",), "check")
    now = (research.now if research else None) or instant(time.time())
    v.add("eval_time", (now,), "check")
    for i, p in enumerate(pending):
        cid = f"c{i}"
        v.add("claim", (cid,), "check")
        v.add("claim_of", (cid, p.claim.predicate), "check")
        for j, _ in enumerate(p.hits):
            v.add("meets", (cid, f"{cid}.h{j}"), "check")
        for j, _ in enumerate(p.rivals):
            v.add("rival", (cid, f"{cid}.r{j}"), "check")
        for name in p.names:
            v.add("names", (cid, name), "check")
        if (d := p.derived) is not None:
            did = f"{cid}.d"
            v.add("derived_for", (cid, did), "check")
            v.add("claim_pop", (cid, _POP), "check")
            hi = "unbounded" if d.hi is None else str(d.hi)
            v.add("derived_total", (did, _POP, str(d.lo), hi), "check")
            v.add("cmp", (cid, did, d.cmp), "check")
            if d.complete:
                v.add("complete_pop", (did,), "check")
            if d.identity:
                v.add("identity_resolved", (did,), "check")
    named = {n for p in pending for n in p.names}
    for pred in ("kev", "not_in_kev"):
        for f in m.facts.get(pred, ()):
            if f[0] in named:
                v.add(pred, f, m.why[(pred, f)].source or "")
    return v


# A sentence that speaks of the past is not about the present: it has its own date (any
# stated argument of the date kind) or past tense. Everything else is read as about now.
_PAST = re.compile(
    r"\b(?:as of|was|were|had|at the time|back in|formerly|previously|used to|"
    r"in (?:19|20)\d\d|on (?:19|20)\d\d-\d\d)\b",
    re.I,
)


def _about_now(p: Pending) -> bool:
    """Whether the claim speaks of the present, so that aged evidence cannot prove it."""
    for k, a in zip(p.kind, p.args, strict=True):
        if a is not None and KINDS[k].family == "date":
            return False
    return not _PAST.search(p.claim.sentence)


def _age_text(seconds: float) -> str:
    h = seconds / 3600
    return f"{h:.0f}h" if h < 48 else f"{h / 24:.0f}d"


# How each verdict-program argument travels (mangle.evaluate): KEV dates as times.
_VERDICT_TAGS = {
    "claim": ["s"],
    "claim_of": ["s", "s"],
    "meets": ["s", "s"],
    "rival": ["s", "s"],
    "names": ["s", "s"],
    "kev": ["s", "d", "d"],
    "not_in_kev": ["s"],
    "source_of": ["s", "s"],
    "observed": ["s", "d"],
    "as_of": ["s", "d"],
    "eval_time": ["d"],
    "window": ["s", "n"],
    "about_now": ["s"],
    "about_source": ["s", "s"],
    "held": ["s", "s"],
    "no_match_for": ["s", "s"],
    "off_question": ["s", "s"],
    "not_listed_for": ["s", "s"],
    "record_of": ["s", "s", "s"],
    "record_gives": ["s", "s", "s"],
    "attr_of": ["s", "s"],
    "records_attr": ["s", "s"],
    "needs_explicit_negative": ["s"],
    "assesses": ["s"],
    "derived_for": ["s", "s"],
    "derived_total": ["s", "s", "s", "s"],
    "claim_pop": ["s", "s"],
    "complete_pop": ["s"],
    "identity_resolved": ["s"],
    "cmp": ["s", "s", "s"],
}
assert set(_VERDICT_TAGS) == set(mangle.declared("verdicts")), "verdicts.mg declarations"
# Every declared predicate has one place in _verdict_model that states it: the fixed ones
# below, an evidence role, or a flag on one. A predicate declared in verdicts.mg with no
# emitter fails here, not as a rule that silently never fires.
_VERDICT_FIXED = frozenset(
    {
        "claim", "claim_of", "meets", "rival", "names", "kev", "not_in_kev",
        "source_of", "observed", "as_of", "eval_time", "window", "about_now",
        "about_source", "attr_of", "records_attr", "needs_explicit_negative", "assesses",
        "derived_for", "derived_total", "claim_pop", "complete_pop", "identity_resolved", "cmp",
    }
)  # fmt: skip
assert _VERDICT_FIXED | set(_EVIDENCE_ROLES) | _EVIDENCE_FLAGS == set(_VERDICT_TAGS), (
    "verdicts.mg predicates without an emitter in _verdict_model"
)
assert all(
    len(_VERDICT_TAGS[r]) == (3 if with_src else 2) for r, with_src in _EVIDENCE_ROLES.items()
), "evidence role arity"


def _identity_gap(
    pred: str, kind: list[str], args: list[Any], m: mangle.Model, ids_for: dict
) -> tuple[str, str, str] | None:
    """A fact of the predicate that carries the claim's measured values for a subject the
    claim names differently: the tool measured it, and the answer's name for one party
    came from the model. "Westlake to Amazon SEA33 is 0.3 miles" against
    leg_distance(Westlake Metro Station…, Amazon Blackfoot…, walking, 0.483): the route
    was measured; that Blackfoot is SEA33 was not. The doubt belongs to the identity.
    Returns (the reason, the names, the source call), or None."""
    ents = [i for i, k in enumerate(kind) if k == "entity"]
    rest = [i for i, k in enumerate(kind) if k != "entity" and args[i] is not None]
    if not ents or not rest:
        return None
    for f in m.facts.get(pred, ()):
        if not all(_matches(kind[i], args[i], f[i], ids_for) for i in rest):
            continue
        hit = [i for i in ents if _matches("entity", args[i], f[i], ids_for)]
        miss = [i for i in ents if args[i] is not None and i not in hit]
        if hit and miss:
            src = m.why[(pred, f)].source
            names = "; ".join(f"'{args[i]!s}' is the answer's name for '{f[i]}'" for i in miss)
            return (
                f"only the name is unconfirmed: {names}, which no tool result states; "
                f"the figures are the tool's ({_fmt((pred, f))} — {src})",
                names,
                str(src),
            )
    return None


def check(
    research: Research, claims: list[Claim], asked: str | None = None, text: str | None = None
) -> list[Checked]:
    """Each claim's verdict. `asked` is what the user asked, which scopes absence claims;
    `text` is the answer, which an id in a claim must come from."""
    m = research.model()
    ids_for = _ids(m)
    names_of = _names_of(m) if text is not None else {}
    first = []
    for c in claims:
        token = kinds.SENTENCE.set(c.sentence)
        try:
            first.append(_check_one(c, m, ids_for, names_of, asked, text))
        finally:
            kinds.SENTENCE.reset(token)
    pending = [r for r in first if isinstance(r, Pending)]
    decided = iter(_verdicts(pending, m, research))
    results = []
    for c, r in zip(claims, first, strict=True):
        assessed = None
        if isinstance(r, Pending):
            verdict, assessed, rule = next(decided)
            result = _linked(_settle(r, verdict, m, ids_for, research), r, rule, m)
        else:
            result = r
        if c.assessment == "contradicted":
            # The assessment's verdict is the rules' (verdicts.mg, `assessment`); a claim
            # that never reached them (not read) is judged on what it is.
            if not _asserts_contradiction(c.sentence):
                # The translator marked an assessment the sentence does not make ("Previously,
                # X was credited with 13 trades"): the sentence asserts the claim; judge that.
                result = Checked(
                    c,
                    result.verdict,
                    f"assessment ignored, the sentence asserts no contradiction; {result.because}",
                )
            elif (assessed or _assess(result.verdict)) == "proved":
                result = Checked(c, "proved", f"contradiction established: {result.because}")
            elif (assessed or _assess(result.verdict)) == "contradicted":
                result = Checked(
                    c,
                    "contradicted",
                    f"the target claim is supported, not contradicted: {result.because}",
                )
            else:
                result = Checked(
                    c,
                    "unsupported",
                    f"contradiction not established; {result.because}. Missing evidence is not opposing evidence",
                )
        results.append(result)
    return results


def _assess(target: str) -> str:
    """What the rules say of an assessment, for a target that never reached them."""
    if target == "contradicted":
        return "proved"
    if target in ("proved", "resolved", "stale"):
        return "contradicted"
    return "unsupported"


def _signature(pred: str) -> str:
    args = VOCABULARY[pred][0]
    opt = OPTIONAL.get(pred, set())
    shown = (f"{a}{'?' if a in opt else ''}: {KINDS[ARG_KIND[a]].note}" for a in args)
    return f"{pred}({', '.join(shown)})"


EXTRACT_SYSTEM = (
    "You translate an answer's factual sentences into claims. You do not judge them. "
    "For every sentence that states a fact covered by a predicate below, emit one claim per "
    "fact: copy the sentence exactly, pick the predicate, and fill its arguments. "
    "Use ids where the answer gives them (an LEI, UEI, ICIJ node id as icij:<n>, a CVE id), "
    "otherwise the name as written. Each argument has a type: write numbers as numbers "
    "(a CVSS score of 9.8 is 9.8; an EPSS of 76% is 0.76) and dates as shown. "
    "Use null for any argument the sentence does not state. Never guess one, and never "
    "replace the sentence's value with one you believe is right. Arguments marked ? are "
    "often unstated. Translate what the sentence SAYS, even if you believe it is wrong: an "
    "acquisition is `acquired`, never `created`. A sentence that DENIES something IS a "
    "claim, in the predicate that states the denial: 'no evidence that X is exploited' is "
    "not_in_kev(X); 'reports no parent' is parent_unreported; 'X does not appear in the "
    "Offshore Leaks' is absent; 'the record does not state an incorporation date' is "
    "unrecorded(X, created). Never translate a denial into a positive claim. 'LEI issued "
    "<date>' is lei_issued, not created. A name or id given in passing ('X (LEI 1234) owns "
    "Y') is not a `name` claim; only a sentence that states what something is called is. "
    "For tables, use the column headers to interpret each cell and copy the full row as "
    "the sentence; do not confuse a neighboring severity label with a date or score. "
    "An answer's assertion that a claim is contradicted, disproved, refuted or false IS "
    "checkable: emit the target predicate and the REJECTED argument values, with "
    "assessment='contradicted'. Do not substitute the corrected values. Also emit any "
    "separately asserted corrected facts with assessment=null. Do not treat a quotation "
    "of a rejected draft as the answer asserting it. Copy the assertion of contradiction "
    "as the sentence; resolve its target only from the answer, never from memory. "
    "Travel: name a place as the answer writes it, or by its place_id as place:<id>; a "
    "video by its YouTube link; a FRED series by its id. '4.6★' is rating 4.6; '1,558 "
    "reviews' is review_count 1558; write distances and durations as the sentence does "
    "('26.1 km', '1h02', '26 min'); 'nonstop' or 'direct' is flight_stops 0; a price goes "
    "in `price` without its sign and the sign or code in `currency`; a route's legs are one "
    "leg_distance or leg_time claim each. What reviewers like or dislike is opinion, not a "
    "claim; how many reviews mention a topic is review_topic. "
    "Markets: a count or total that meets a qualifier or covers a period ('14 NVDA trades in "
    "2024', '$3.2M in lobbying since 2023', '$1.2B in federal awards over 2024') is "
    "trades_count, lobbying_sum, contract_sum or contribution_sum ('$12,500 from Goldman "
    "employees in 2024'), with since and until as the sentence gives "
    "them ('in 2024' is since 2024, until 2024; 'since 2023' leaves until null); a stock's "
    "move between two closes ('rose 5.6% from March 3 to June 30') is price_change, the "
    "fraction signed (a fall is negative). A member's overall trade count with no ticker, "
    "side or period is member_trade_count. One filing's figure ('the October 2026 filing "
    "puts it at $180,000', '$60,000 through Monument Advocacy') is lobbying_spend with the "
    "registrant and the filing's date as given (a month is '2026-10'), not lobbying_sum. "
    "A number the sentence gives as a range ('between 9 and 12 trades', '$1.1M to $1.3M', "
    "'5-6%') is the string lo-hi ('9-12', '1.1M-1.3M', '5-6%'), never one endpoint. "
    "Skip opinions, advice and anything no predicate covers.\n"
)


def extract_system() -> str:
    """The translation prompt with every claimable predicate, read when the call is made so
    a predicate registered since import (an approved rule's head) is offered too."""
    return (
        _EXTRACT_BASE
        + "Predicates:\n"
        + "\n".join(f"- {_signature(p)}: {VOCABULARY[p][1]}" for p in CLAIMABLE)
    )


_EXTRACT_BASE = EXTRACT_SYSTEM
EXTRACT_SYSTEM = extract_system()  # as of import; extract() reads extract_system()


_MONTHS = [
    "january",
    "february",
    "march",
    "april",
    "may",
    "june",
    "july",
    "august",
    "september",
    "october",
    "november",
    "december",
]
_YEAR = r"(?<![\d-])((?:19|20)\d{2})(?![\d-])"


def _stated_day(sentence: str, day: int) -> bool:
    """Whether the sentence gives this day of the month as a number of its own."""
    return re.search(rf"(?<![\d:.,-]){day}(?:st|nd|rd|th)?(?![\d:.]|,\d)", sentence) is not None


def _stated_month(sentence: str, month: int) -> bool:
    return (
        re.search(rf"\b{_MONTHS[month - 1][:3]}\w*\b", sentence, re.I) is not None
        or re.search(rf"\d{{4}}-{month:02d}\b", sentence) is not None
        or re.search(rf"(?<!\d){month}/\d{{1,2}}/\d{{2,4}}", sentence) is not None
    )


def _as_stated(sentence: str, value: Any) -> Any:
    """A full date cut back to the precision the sentence gives: 'the July 2026 filing' is
    2026-07, not an invented 2026-07-01, and 'in 2026' is 2026. A date the sentence writes
    in full, or whose year it does not give, is left alone."""
    m = re.fullmatch(r"(\d{4})-(\d{2})-(\d{2})", str(value or ""))
    if not m or str(value) in sentence or m.group(1) not in sentence:
        return value
    y, mo, d = m.groups()
    if _stated_day(sentence, int(d)):
        return value
    return f"{y}-{mo}" if _stated_month(sentence, int(mo)) else y


def _year_window(sentence: str) -> tuple[str | None, str | None] | None:
    """(since, until) read from a sentence's years: 'in 2026' and 'during 2026' are a
    year; 'since 2023' leaves until open; 'from 2023 to 2025' spans. None when the
    sentence gives no year, more than two, or a full date (not a window)."""
    if re.search(r"\d{4}-\d{2}", sentence):
        return None
    years = re.findall(_YEAR, sentence)
    if not years or len(years) > 2:
        return None
    if len(years) == 2:
        a, b = sorted(years)
        return (a, b) if re.search(rf"{a}\s*(?:to|through|until|and|-|–)\s*{b}", sentence) else None
    (y,) = years
    if re.search(
        rf"\b(?:since|from|after|starting(?: in)?|beginning(?: in)?)\s+{y}", sentence, re.I
    ):
        return (y, None)
    if re.search(rf"\b(?:until|through|before|up to|to)\s+{y}", sentence, re.I):
        return (None, y)
    return (y, y)


def _names_ticker(member: Any, ticker: Any) -> bool:
    """A member slot holding the company the ticker names ("JPMorgan Chase (JPM)", "JPM"):
    the symbol in capitals as a word of it. A person's name never carries one."""
    if not isinstance(member, str) or not isinstance(ticker, str):
        return False
    symbol = ticker.strip().lstrip("$").upper()
    return (
        bool(symbol)
        and re.search(rf"(?<![A-Za-z]){re.escape(symbol)}(?![A-Za-z])", member) is not None
    )


def repair(claims: list[Claim]) -> list[Claim]:
    """What the translation step gets wrong in ways the sentence itself settles. Applied to
    every extraction (the live step and the eval's stored runs alike):
    - a ticker-wide count with the company in the member slot ('421 trades in JPMorgan
      Chase (JPM)' read as a member named JPMorgan Chase) counts every member;
    - a date written more precisely than the sentence states is cut back (_as_stated);
    - a total or count over a period whose since/until the step left null takes the
      sentence's year ('2 trades in 2027' is a 2027 window, not a lifetime count);
    - a member's count with a year in the sentence is trades_count over that year, not
      member_trade_count (whose definition is: no period)."""
    out = []
    for c in claims:
        spec = VOCABULARY.get(c.predicate)
        if spec is None or len(c.args) != len(spec[0]):
            out.append(c)
            continue
        names, args = spec[0], list(c.args)
        pred = c.predicate
        if pred == "member_trade_count" and (w := _year_window(c.sentence)):
            pred, args = "trades_count", [args[0], None, None, w[0], w[1], args[1]]
            names = VOCABULARY[pred][0]
        for i, n in enumerate(names):
            if KINDS[ARG_KIND[n]].family == "date":
                args[i] = _as_stated(c.sentence, args[i])
        if pred == "trades_count" and _names_ticker(args[0], args[1]):
            args[0] = None
        if pred in AGGREGATES and "since" in names:
            i, j = names.index("since"), names.index("until")
            if args[i] is None and args[j] is None and (w := _year_window(c.sentence)):
                args[i], args[j] = w
        out.append(Claim(sentence=c.sentence, predicate=pred, args=args, assessment=c.assessment))
    return out


async def extract(answer: str, model: Any) -> list[Claim]:
    """The narrow translation step: one structured call, no tools, no research."""
    prompt = [{"role": "user", "content": [{"text": f"Answer to translate:\n\n{answer[:6000]}"}]}]
    out = None
    async for event in model.structured_output(Claims, prompt, system_prompt=extract_system()):
        out = event.get("output", out)
    return repair([untyped(t) for t in out.claims]) if isinstance(out, Claims) else []


# Sentences a model writes from memory and the translation step tends to skip because
# they are hedged: an acquisition or deal with a year or an amount. No tool records
# acquisitions, so an untranslated one is still unsupported.
_DEAL = re.compile(r"acqui|bought|purchas|took over|takeover|merg|\bdeal\b", re.I)
_YEAR_OR_MONEY = re.compile(r"\b(19|20)\d{2}\b|\$\s?\d")

# Coverage hints only: these words never constitute opposing evidence.
_CONTRADICTION = re.compile(
    r"\b(?:contradict(?:ed|s)|disprov(?:ed|es)|refut(?:ed|es)|false)\b", re.I
)
_QUALIFIED_CONTRADICTION = re.compile(
    r"\b(?:not|never|no|cannot|can't|doesn't|isn't|aren't|wasn't)\b|"
    r"\b(?:may|might|could|whether|if|requires?|needs?|would)\b",
    re.I,
)


def _asserts_contradiction(sentence: str) -> bool:
    """Detect unqualified assessment wording, not its truth or its target."""
    for match in _CONTRADICTION.finditer(sentence):
        # Restrict qualifiers to the local clause; a previous bullet may deny something else.
        prefix = re.split(
            r"[.!?;:\n,]|[—–]|\b(?:but|and|so|therefore|yet)\b",
            sentence[: match.start()],
            flags=re.I,
        )[-1]
        if not _QUALIFIED_CONTRADICTION.search(prefix):
            return True
    return False


def unchecked_assessments(answer: str, results: list[Checked]) -> list[Checked]:
    """Unmapped contradiction assertions are unknown, never silently certified."""
    out = []
    for sentence in re.split(r"(?<=[.!?])\s+|\n+", answer):
        if not _asserts_contradiction(sentence):
            continue
        covered = any(
            r.claim.assessment == "contradicted"
            and _statement_key(r.claim.sentence) == _statement_key(sentence)
            for r in results
        )
        if not covered:
            out.append(
                Checked(
                    Claim(sentence=sentence, predicate="assessment", args=[]),
                    "unsupported",
                    "no checked opposing evidence is bound to this assertion of contradiction; missing data only leaves a claim unsupported",
                )
            )
    return out


def _statement_key(sentence: str) -> str:
    """Ignore outer Markdown/bullet decoration and whitespace, never words or values."""
    return " ".join(sentence.strip(" \t\r\n-*•`").split())


def unclaimed(answer: str, claims: list[Claim]) -> list[Checked]:
    """Deal sentences with a date or amount that no extracted claim covers."""
    covered = " ".join(c.sentence for c in claims)
    out = []
    for sentence in re.split(r"(?<=[.!?])\s+|\n+", answer):
        sentence = sentence.strip(" -*•")
        if (
            _DEAL.search(sentence)
            and _YEAR_OR_MONEY.search(sentence)
            and sentence[:60] not in covered
            and not sentence.startswith("#")
        ):
            out.append(
                Checked(
                    Claim(sentence=sentence, predicate="acquired", args=[]),
                    "unsupported",
                    "an acquisition with a date or amount; no tool records acquisitions",
                )
            )
    return out


# A figure the reader will take as data: a thousands-grouped or decimal number, a percentage,
# an amount of money, five or more digits, or a count with a unit. A bare year is not one.
_FIGURE = re.compile(
    r"(?<![\w.])(?:\$\s?\d|\d{1,3}(?:,\d{3})+\b|\d+\.\d+(?!\.\d)\b|\d+(?:\.\d+)?\s?%|\d{5,}\b"
    r"|\d+\s+(?:acres|hectares|fires|deaths|people|homes|structures|mph|km/?h|miles|km|tonnes|tons|votes)\b)",
    re.I,
)
# Wording that presents the draft's figures as checked when no tool recorded them.
_ASSERTS_VERIFIED = re.compile(
    r"\b(confirmed|verified|primary (?:data|source)s?|official (?:figures?|data|numbers?|statistics)"
    r"|exact(?:ly)?|per the (?:report|table|data)|from the (?:report|table|dataset))\b",
    re.I,
)
_URL = re.compile(r"https?://\S+")
# "not independently verified", "never confirmed": a disclaimer, not an assertion.
_NEGATED = re.compile(r"\b(?:not|never|no)\s+(?:\w+\s+){0,2}(?:verified|confirmed)\b", re.I)


def ungrounded_figures(answer: str) -> list[Checked]:
    """Sentences carrying a figure in an answer whose tools recorded NO fact: prose sources
    (search results, pages, corpus passages) are not checked, so the figures are unverified,
    counted in the footer and otherwise left as written (a figure quoted from a fetched page
    is a quotation, not a fabrication). A sentence that presents them as confirmed is the
    unsupported claim: the revision rewrites that sentence, and the feedback turn acts on it."""
    out = []
    sentences = []
    for sentence in re.split(r"(?<=[.!?])\s+|\n+", answer):
        bare = sentence.strip(" \t-*•|`>")
        if not bare or bare.startswith(("-#", "#", "http")) or "```" in bare:
            continue
        sentences.append((sentence, _NEGATED.sub("", _URL.sub("", bare))))
    # "I verified it" with no figure anywhere is the ledger's business (agent.UNVERIFIED), not
    # this check's: the claim of verification is read only where there are figures to verify.
    has_figure = any(_FIGURE.search(plain) for _, plain in sentences)
    for sentence, plain in sentences:
        if has_figure and _ASSERTS_VERIFIED.search(plain):
            out.append(
                Checked(
                    Claim(sentence=sentence, predicate="verification", args=[]),
                    "unsupported",
                    "the draft presents its figures as confirmed, but no tool recorded any "
                    "fact this turn: they come from prose or memory, not from checked data. "
                    "Say where they were read, not that they were verified",
                )
            )
        if _FIGURE.search(plain):
            out.append(
                Checked(
                    Claim(sentence=sentence, predicate="figure", args=[]),
                    "unverified",
                    "a figure no tool recorded as a fact; the prose this turn read (search "
                    "results, pages, passages) is not checked",
                )
            )
    return out


def with_unverified(answer: str, results: list[Checked]) -> list[Checked]:
    """`results` plus an `unverified` entry for each figure sentence no checked claim covers:
    a turn whose facts tools recorded something still quotes prose figures the checker has
    no predicate for, and the footer must not read as a clean check of them."""
    covered = {_statement_key(r.claim.sentence) for r in results}
    extra = [
        r
        for r in ungrounded_figures(answer)
        if r.verdict == "unverified" and _statement_key(r.claim.sentence) not in covered
    ]
    return results + extra


def prose_checks(answer: str) -> list[Checked]:
    """Everything checkable about an answer with no recorded facts."""
    return unchecked_assessments(answer, []) + ungrounded_figures(answer)


MARK = "-# 🔎 checked:"


def footer(
    results: list[Checked],
    revised: tuple[int, int] | None = None,
    researched: tuple[int, int] | None = None,
) -> str:
    """One line for the reader, plus a line per claim that did not hold. `revised` is the
    (contradicted, unsupported) count of the draft this answer was rendered from;
    `researched`, of the draft whose failed claims sent the agent back to its tools."""
    if not results and not revised:
        return ""
    # One verdict per sentence and claim kind, so a sentence counted twice reads once.
    distinct = {
        (r.verdict, r.claim.sentence, r.claim.predicate, repr(r.claim.args), r.claim.assessment): r
        for r in results
    }
    counts = {v: sum(r.verdict == v for r in distinct.values()) for v in COUNTED_VERDICTS}
    # A sentence whose figures the tool measured, under a name the tool never used ("PHL"
    # for Philadelphia International Airport), is not an unestablished claim: say so apart.
    named = sum(r.verdict == "unsupported" and bool(r.unconfirmed_names) for r in distinct.values())
    counts["unsupported"] -= named
    head = f"{MARK} {counts['proved']} proved from tool facts"
    if counts["contradicted"]:
        head += f" · ⚠️ {counts['contradicted']} contradicted"
    if counts["stale"]:
        head += f" · ⏳ {counts['stale']} stale"
    if counts["unsupported"]:
        head += f" · {counts['unsupported']} not established by the research"
    if named:
        head += (
            f" · {named} name{'s' if named != 1 else ''} not confirmed by a tool "
            "(the figures were measured for the place the tool named; check the name)"
        )
    if counts["consistent_with_bound"]:
        n = counts["consistent_with_bound"]
        head += f" · {n} total{'s' if n != 1 else ''} not confirmed (only part of the records seen)"
    if counts["not_comparable"]:
        n = counts["not_comparable"]
        head += f" · {n} total{'s' if n != 1 else ''} over a different set of records"
    if counts["unverified"]:
        n = counts["unverified"]
        head += f" · {n} figure{'s' if n != 1 else ''} from prose sources, unverified"
    if counts["mistranslated"]:
        head += f" · {counts['mistranslated']} could not be read"
    if revised:
        n = sum(revised)
        head += f" · ✍️ revised from a draft with {n} failed claim{'s' if n != 1 else ''}"
    if researched:
        n = sum(researched)
        head += f" · 🔁 re-researched after {n} failed claim{'s' if n != 1 else ''}"
    lines = [head]
    shown: set[tuple[str, str]] = set()
    for r in results:
        if (r.verdict, r.claim.sentence) in shown:
            continue
        shown.add((r.verdict, r.claim.sentence))
        if r.verdict in (
            "contradicted",
            "unsupported",
            "stale",
            "consistent_with_bound",
            "not_comparable",
        ):
            # Unverified figures are counted in the head only: with no facts there is nothing
            # to say per sentence, and a line per figure would bury the answer.
            label = {
                "contradicted": "contradicted",
                "stale": "stale",
                "consistent_with_bound": "total not confirmed",
                "not_comparable": "not comparable",
            }.get(r.verdict, "unverified")
            s = r.claim.sentence.strip()
            if r.unconfirmed_names:
                # Lead with the name, which is the only thing in doubt; the sentence follows
                # as the place it appears, with its figures attributed to the tool.
                s = s if len(s) <= 90 else s[:87] + "…"
                lines.append(
                    # Not an endorsement of the sentence: the tool measured these figures
                    # for the place it named, and nothing says the answer's name is that place.
                    f"-# · name not confirmed: {r.unconfirmed_names[:160]}. The figures in "
                    f"“{s}” are what the tool measured for the place it named "
                    f"({r.figures_from[:60]}); the name is the answer's own."
                )
                continue
            s = s if len(s) <= 140 else s[:137] + "…"
            lines.append(f"-# · {label}: “{s}” ({r.because[:260]})")
    return "\n".join(lines[:8])


def unchecked_note(seconds: float) -> str:
    """The footer of an answer whose check did not finish: the reader must not take silence
    for a clean check."""
    return (
        f"{MARK} ⏱ the claim check did not finish within {seconds:.0f}s; nothing above was verified"
    )


class Revision(BaseModel):
    """The answer rewritten from its verdicts."""

    model_config = ConfigDict(extra="forbid")
    text: str


REVISE_SYSTEM = (
    "You rewrite a draft answer so that it states only what the research established. "
    "You are given the draft and, for some of its sentences, a verdict and a note. Keep "
    "every sentence that has no verdict exactly as written. For a sentence marked "
    "CONTRADICTED, the note names the recorded value and its source: state that value "
    "instead of the draft's, keeping the sentence otherwise. For a sentence marked "
    "UNSUPPORTED, remove the assertion, or say plainly that the research did not establish "
    "it; never keep it as a fact. Never add a fact, number, date or name that is not in the "
    "draft or in a note. Keep the structure, tone and Markdown, and keep any lines beginning "
    "with '-#' unchanged. Return the complete rewritten answer."
)

# What the last review did, for the evaluation harness (evals/eval_claims.py natural):
# the failed-claim counts before and after the revision, and whether it was kept.
last_review: dict[str, Any] = {}


def _failed(results: list[Checked]) -> tuple[int, int]:
    """(contradicted, unsupported) claims, the ones a revision must reduce."""
    return (
        sum(r.verdict == "contradicted" for r in results),
        sum(r.verdict == "unsupported" for r in results),
    )


async def revise(answer: str, results: list[Checked], model: Any) -> str | None:
    """The draft rewritten from its verdicts: one structured call, no tools."""
    notes = "\n".join(
        f'- "{r.claim.sentence.strip()[:300]}" -> {r.verdict.upper()}: {r.because[:400]}'
        for r in results
        if r.verdict in RETRY_VERDICTS
    )
    prompt = [
        {
            "role": "user",
            "content": [{"text": f"Draft:\n\n{answer[:6000]}\n\nVerdicts:\n{notes}"}],
        }
    ]
    out = None
    async for event in model.structured_output(Revision, prompt, system_prompt=REVISE_SYSTEM):
        out = event.get("output", out)
    return out.text.strip() if isinstance(out, Revision) and out.text.strip() else None


async def _checked(
    answer: str, research: Research, model: Any, asked: str | None
) -> tuple[list[Checked], bool]:
    """(results, whether the translation step ran). A failed translation leaves only the
    deterministic coverage checks, which is not a verification."""
    ok = True
    try:
        claims = await extract(answer, model)
    except Exception:  # noqa: BLE001 -- retain deterministic coverage checks on extraction failure
        log.exception("claim extraction failed")
        claims, ok = [], False
    results = check(research, claims, asked, text=answer) + unclaimed(answer, claims)
    return results + unchecked_assessments(answer, results), ok


async def review(
    answer: str,
    research: Research,
    model: Any,
    asked: str | None = None,
    revise_failed: bool = True,
    revise_seconds: float = 60.0,
    researched: tuple[int, int] | None = None,
) -> tuple[str, list[Checked]]:
    """`answer` with the check's footer, or unchanged if there is nothing to check.
    `researched` is the (contradicted, unsupported) count of the draft this answer was
    re-researched from (agent._check_claims' feedback turn), for the footer.

    Claims first, in the verify-then-render form: the draft's claims are checked, and when
    any is contradicted or unsupported the draft is rendered again from the verdicts
    (`revise`) and checked again. The revision is kept only when it fails fewer claims and
    contradicts nothing new; the footer says it was revised. The reader sees prose written
    from verified claims, and the footer still reports whatever remains."""
    global last_review
    again: list[Checked] | None  # the revision's results, in either branch below
    if not answer.strip():
        return answer, []
    if not research.facts:
        # Nothing recorded to check against. Contradiction wording and figures are still
        # read: an answer that calls prose-sourced figures confirmed is rewritten so it
        # does not, under the same revision rule as a checked draft.
        results = prose_checks(answer)
        before = _failed(results)
        revised: tuple[int, int] | None = None
        if revise_failed and sum(before) != 0:
            try:
                draft = await asyncio.wait_for(
                    revise(answer, results, model), revise_seconds or None
                )
            except TimeoutError:
                log.warning(
                    "claim revision timed out after %.0fs; the draft stands", revise_seconds
                )
                draft = None
            except Exception:  # noqa: BLE001 -- the draft stands; the footer reports it
                log.exception("claim revision failed")
                draft = None
            if draft:
                again = prose_checks(draft)
                if verified_better(results, again):
                    answer, results, revised = draft, again, before
            log.info(
                "prose figures revised kept=%s unsupported %d->%d",
                revised is not None,
                before[1],
                _failed(results)[1],
            )
        note = footer(results, revised)
        return (f"{answer.rstrip()}\n{note}" if note else answer), results
    results, _ = await _checked(answer, research, model, asked)
    results = with_unverified(answer, results)
    before = _failed(results)
    revised = None
    if revise_failed and sum(before) != 0:
        # Under its own budget, so a slow revision costs the revision, never the footer.
        async def rendered() -> tuple[str | None, list[Checked] | None, bool]:
            draft = await revise(answer, results, model)
            if not draft:
                return None, None, False
            again, ok = await _checked(draft, research, model, asked)
            return draft, with_unverified(draft, again), ok

        try:
            draft, again, ok = await asyncio.wait_for(rendered(), revise_seconds or None)
        except TimeoutError:
            log.warning("claim revision timed out after %.0fs; the draft stands", revise_seconds)
            draft, again, ok = None, None, False
        except Exception:  # noqa: BLE001 -- the draft stands; the footer reports it
            log.exception("claim revision failed")
            draft, again, ok = None, None, False
        if draft and again is not None and ok:
            after = _failed(again)
            if verified_better(results, again):
                answer, results, revised = draft, again, before
            log.info(
                "claims revised kept=%s contradicted %d->%d unsupported %d->%d",
                revised is not None,
                before[0],
                after[0],
                before[1],
                after[1],
            )
    last_review = {
        "before": before,
        "after": _failed(results),
        "revised": revised is not None,
        "feedback": False,
    }
    # The request these verdicts belong to, so a log query joins them to the turn's other
    # lines (the trace, docs/agent-api.md); "-" outside a handled message (the eval scorer).
    try:
        from .context import current

        rid = current().request_id or "-"
    except Exception:  # noqa: BLE001 -- no request context
        rid = "-"
    for i, r in enumerate(results):
        # One line per claim, key=value, so a log query can answer "which rule fired".
        log.info(
            "verdict rid=%s claim=c%d verdict=%s predicate=%s rule=%r derived_by=%s sources=%s",
            rid,
            i,
            r.verdict,
            r.claim.predicate,
            r.rule,
            ";".join(r.derived_by) or "-",
            ";".join(r.sources) or "-",
        )
    log.info(
        "claims checked rid=%s n=%d %s",
        rid,
        len(results),
        " ".join(
            f"{r.verdict}:{r.claim.predicate}{r.claim.args!r}"[:160]
            + f" assessment={r.claim.assessment}"
            + (f" reason={r.because[:160]}" if r.verdict == "mistranslated" else "")
            for r in results
        ),
    )
    note = footer(results, revised, researched)
    return (f"{answer.rstrip()}\n{note}" if note else answer), results


def verified_better(before: list[Checked], after: list[Checked]) -> bool:
    """Whether a second rendering of an answer is verified to be better than the first:
    fewer failed claims, nothing newly contradicted, no proved claim lost, and every
    contradicted claim that went away is now proved (corrected, not dropped: a rewrite must
    not dodge the check by saying less). The acceptance test of the revise pass and of the
    feedback turn alike."""
    b, a = _failed(before), _failed(after)
    proved = sum(r.verdict == "proved" for r in before)
    proved_after = sum(r.verdict == "proved" for r in after)
    corrected = b[0] - a[0]
    return sum(a) < sum(b) and a[0] <= b[0] and proved_after >= proved + corrected


# ── scaffolding a new fact family ────────────────────────────────────────────


def scaffold(signature: str) -> str:
    """What adding `pred(arg: kind, ...)` takes, as text to paste: the `facts:` block for a
    data-source spec, and the Python entries for a tool with its own code. Problems the
    tables would raise are reported first (a core predicate, an argument whose kind the core
    fixes, an unknown kind)."""
    m = re.fullmatch(r"\s*([a-z][a-z0-9_]*)\s*\((.*)\)\s*", signature)
    if not m:
        return "give a signature like pred(id: entity, period: date, usd: money)"
    pred = m.group(1)
    args: list[str] = []
    kinds_by_arg: dict[str, str] = {}
    for part in [p for p in m.group(2).split(",") if p.strip()]:
        name, _, kind = part.partition(":")
        name, kind = name.strip(), kind.strip()
        args.append(name)
        if kind:
            kinds_by_arg[name] = kind
        elif name in ARG_KIND:
            kinds_by_arg[name] = ARG_KIND[name]
    problem = extension_problem(pred, args, kinds_by_arg, "x" * 12)
    lines = [f"{pred}({', '.join(f'{a}: {kinds_by_arg.get(a, "?")}' for a in args)})"]
    if problem is not None:
        lines.append(f"PROBLEM: {problem}")
    if pred in CORE_PREDICATES:
        lines.append("A core predicate: a spec records into it with `args` (and `prefix`) only.")
    core_kinds = {a: ARG_KIND[a] for a in args if a in ARG_KIND}
    if core_kinds:
        lines.append(
            "Argument names the core already types (a spec may omit their kinds): "
            + ", ".join(f"{a}={k}" for a, k in core_kinds.items())
        )
    kind_lines = ", ".join(f"{a}: {kinds_by_arg.get(a, '?')}" for a in args)
    lines += [
        "",
        "# sources/<id>.yaml, under the operation that returns the rows:",
        "    facts:",
        f"      {pred}:",
        "        meaning: <one line: what a fact says>",
        "        cues: <regex of words that cue it in a sentence>",
        "        args: {" + ", ".join(f"{a}: <column>" for a in args) + "}",
        "        kinds: {" + kind_lines + "}",
        f"        single: {args[-1] if args else '<arg>'}   # the one-valued argument, or omit",
        "        prefix: {" + (f'{args[0]}: "<source>:"' if args else "") + "}",
        "        as_of: <column with the source's own date, or omit>",
        "",
        "# or, for a tool with its own code (app/reasoning.py and the tool):",
        f'    VOCABULARY["{pred}"] = (({", ".join(repr(a) for a in args)},), "<meaning>", r"<cues>", {len(args) - 1 if args else None})',
        "    ARG_KIND: "
        + (
            ", ".join(f'"{a}": "{k}"' for a, k in kinds_by_arg.items() if a not in ARG_KIND)
            or "nothing new"
        ),
        f'    OPTIONAL["{pred}"] = {{...}}  # arguments a sentence may leave unstated, if any',
        f"    _DOMAINS[<domain>].add({pred!r}); tools.DOMAIN_TOOLS[<domain>] names the tool",
        f'    reasoning.record("{pred}", {", ".join(args)})  # in the tool, from structured fields',
        f"    reasoner/rules.mg: Decl {pred}({', '.join(a.capitalize() for a in args)}).  # if a rule reads it",
        "    tests/boot/contracts_test.py: a fact recorded; claims_semantics_test.py: a claim proved, a rival contradicted",
        "    docs/claims-eval.md: judged on a NEW seed if it moves verdicts",
    ]
    return "\n".join(lines)


if __name__ == "__main__":  # python -m app.reasoning scaffold 'pred(a: kind, b: kind)'
    import sys

    if len(sys.argv) == 3 and sys.argv[1] == "scaffold":
        print(scaffold(sys.argv[2]))
    else:
        print(
            __doc__.split("\n\n")[0], "\n\nusage: python -m app.reasoning scaffold 'pred(a: kind)'"
        )
