"""Money-in-politics tools: congress.gov, OpenFEC and lda.gov against canned responses."""

from _check import check_true, summary  # noqa: E402

import asyncio
import tempfile
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx

from app import congress_graph as cg, reasoning, tools
from app.config import settings

tmp = tempfile.TemporaryDirectory()
seen: list[httpx.Request] = []

WAHAB = {
    "bioguideId": "W000832",
    "district": 14,
    "name": "Wahab, Aisha",
    "partyName": "Democratic",
    "state": "California",
    "terms": {"item": [{"chamber": "House of Representatives", "startYear": 2026}]},
}
CRUZ = {
    "bioguideId": "C001098",
    "name": "Cruz, Ted",
    "partyName": "Republican",
    "state": "Texas",
    "terms": {"item": [{"chamber": "Senate", "startYear": 2013}]},
}
FILING = {
    "filing_uuid": "12ebc743",
    "filing_year": 2025,
    "filing_period_display": "1st Quarter (Jan 1 - Mar 31)",
    "filing_type": "Q1",
    "dt_posted": "2025-04-21T18:48:46-04:00",
    "income": "80000.00",
    "expenses": None,
    "filing_document_url": "https://lda.gov/filings/public/filing/12ebc743/print/",
    "client": {"name": "KALSHI, INC", "state": "NY", "country": "US"},
    "registrant": {"id": 401104313, "name": "MILLER STRATEGIES, LLC"},
    "lobbying_activities": [
        {
            "general_issue_code": "CDT",
            "general_issue_code_display": "Commodities (big ticket)",
            "description": "Issues regarding rule proposal before the CFTC; H.R. 1 and S. 1 "
            "(prediction markets); not U.S. 2024 or Section S 5",
            "lobbyists": [
                {
                    "lobbyist": {"first_name": "JEFFREY", "last_name": "MILLER"},
                    "covered_position": "Deputy Chief of Staff, House Majority Whip",
                },
                {"lobbyist": {"first_name": "JESSICA", "last_name": "MANDEL"}},
            ],
        }
    ],
}
CRUZ_CANDIDATE = {
    "candidate_id": "S2TX00312",
    "name": "CRUZ, RAFAEL EDWARD  TED",
    "office": "S",
    "state": "TX",
    "principal_committees": [{"committee_id": "C00492785", "name": "TED CRUZ FOR SENATE"}],
}
WAHAB_CANDIDATE = {
    "candidate_id": "H6CA14001",
    "name": "WAHAB, AISHA",
    "office": "H",
    "state": "CA",
    "principal_committees": [{"committee_id": "C00900001", "name": "WAHAB FOR CONGRESS"}],
}
RECEIPT = {
    "sub_id": "4070720251207673554",
    "contributor_name": "RICHARDS, CARLEEN",
    "contributor_employer": "GOLDMAN. SACHS",
    "contributor_occupation": "VICE PRESIDENT",
    "contribution_receipt_amount": 200.0,
    "contribution_receipt_date": "2024-10-16T00:00:00",
    "committee_id": "C00492785",
    "committee": {"name": "TED CRUZ FOR SENATE"},
    "entity_type": "IND",
    "pdf_url": "https://docquery.fec.gov/cgi-bin/fecimg/?202507049762681528",
}
DISBURSEMENT = {
    "recipient_name": "WAHAB FOR CONGRESS",
    "recipient_committee_id": "C00900001",
    "disbursement_amount": 5000.0,
    "disbursement_date": "2026-03-02T00:00:00",
    "disbursement_description": "CONTRIBUTION",
    "pdf_url": "https://docquery.fec.gov/x",
}
BILL = {
    "title": "One Big Beautiful Bill Act",
    "introducedDate": "2025-05-20",
    "originChamber": "House",
    "policyArea": {"name": "Economics and Public Finance"},
    "sponsors": [{"fullName": "Rep. Arrington, Jodey C. [R-TX-19]", "bioguideId": "A000375"}],
    "latestAction": {"actionDate": "2025-07-04", "text": "Became Public Law No: 119-21."},
}
ACTIONS = [
    {
        "actionDate": "2025-07-03",
        "text": "On motion that the House agree to the Senate amendment Agreed to by "
        "recorded vote: 218 - 214 (Roll no. 190).",
        "recordedVotes": [
            {
                "chamber": "House",
                "rollNumber": 190,
                "sessionNumber": 1,
                "url": "https://clerk.house.gov/evs/2025/roll190.xml",
            }
        ],
    },
    {
        "actionDate": "2025-07-01",
        "text": "Passed Senate with an amendment by Yea-Nay Vote. 51 - 50. Record Vote "
        "Number: 374.",
        "recordedVotes": [
            {
                "chamber": "Senate",
                "rollNumber": 374,
                "sessionNumber": 1,
                "url": "https://www.senate.gov/x",
            }
        ],
    },
    {"actionDate": "2025-05-20", "text": "Introduced in House"},
]
MEMBER_VOTES = [
    {
        "bioguideID": "A000055",
        "firstName": "Robert",
        "lastName": "Aderholt",
        "voteCast": "Aye",
        "voteParty": "R",
        "voteState": "AL",
    },
    {
        "bioguideID": "A000148",
        "firstName": "Jake",
        "lastName": "Auchincloss",
        "voteCast": "No",
        "voteParty": "D",
        "voteState": "MA",
    },
    {
        "bioguideID": "W000832",
        "firstName": "Aisha",
        "lastName": "Wahab",
        "voteCast": "Not Voting",
        "voteParty": "D",
        "voteState": "CA",
    },
]


def congress(request: httpx.Request) -> httpx.Response:
    seen.append(request)
    path, q = request.url.path, request.url.params
    if path == "/v3/member":
        return httpx.Response(200, json={"members": [WAHAB, CRUZ], "pagination": {"count": 2}})
    if path == "/v3/member/TX":
        return httpx.Response(200, json={"members": [CRUZ], "pagination": {"count": 1}})
    if path == "/v3/member/C001098":
        return httpx.Response(
            200,
            json={
                "member": {**CRUZ, "directOrderName": "Ted Cruz", "terms": CRUZ["terms"]["item"]}
            },
        )
    if path == "/v3/bill/119/hr/1":
        return httpx.Response(200, json={"bill": BILL})
    if path == "/v3/bill/119/hr/1/actions":
        return httpx.Response(200, json={"actions": ACTIONS})
    if path == "/v3/bill/119/s/9999":
        return httpx.Response(404, json={"error": "not found"})
    if path == "/v3/house-vote/119/1/190/members":
        return httpx.Response(200, json={"houseRollCallVoteMemberVotes": {"results": MEMBER_VOTES}})
    return httpx.Response(404, json={"error": f"unexpected {path} {dict(q)}"})


def fec(request: httpx.Request) -> httpx.Response:
    seen.append(request)
    path, q = request.url.path, request.url.params
    if path == "/v1/candidates/search/":
        hit = "cruz" in (q.get("q") or "").lower() or q.get("candidate_id") == "S2TX00312"
        wahab = "wahab" in (q.get("q") or "").lower()
        rows = [CRUZ_CANDIDATE] if hit else [WAHAB_CANDIDATE] if wahab else []
        return httpx.Response(200, json={"results": rows})
    if path == "/v1/committee/C00492785/":
        return httpx.Response(200, json={"results": [{"name": "TED CRUZ FOR SENATE"}]})
    if path == "/v1/committees/":
        return httpx.Response(200, json={"results": []})
    if path == "/v1/schedules/schedule_a/":
        rows = [RECEIPT] if "goldman" in (q.get("contributor_employer") or "").lower() else []
        return httpx.Response(200, json={"results": rows, "pagination": {"count": len(rows)}})
    if path == "/v1/schedules/schedule_a/by_employer/":
        return httpx.Response(
            200,
            json={
                "results": [{"employer": "GOLDMAN SACHS", "total": 12500.0, "count": 9}],
                "pagination": {"count": 15794},
            },
        )
    if path == "/v1/schedules/schedule_b/":
        return httpx.Response(200, json={"results": [DISBURSEMENT], "pagination": {"count": 1}})
    return httpx.Response(404, json={"error": f"unexpected {path} {dict(q)}"})


def _phrma(uuid, period, kind, firm, income, posted, issue="Medicare drug price negotiation"):
    return {
        **FILING,
        "filing_uuid": uuid,
        "filing_year": 2022,
        "filing_period": period,
        "filing_period_display": kind,
        "filing_type": kind,
        "dt_posted": posted,
        "income": income,
        "filing_document_url": f"https://lda.gov/filings/public/filing/{uuid}/print/",
        "client": {"name": "PHRMA", "state": "DC"},
        "registrant": {"name": firm},
        "lobbying_activities": [{"general_issue_code": "HCR", "description": issue}],
    }


# What lda.gov returned for PhRMA + "H.R. 5376" in 2022: one Q3 report five times (once per
# matching activity) and a Q4 report beside the amendment that replaced it.
PHRMA_ROWS = [
    _phrma("4a", "fourth_quarter", "4A", "TARPLIN", "80000.00", "2024-02-08", "H.R. 5376"),
    _phrma("q4", "fourth_quarter", "Q4", "TARPLIN", "80000.00", "2023-01-20"),
    *[_phrma("ft", "third_quarter", "Q3", "FORBES-TATE", "80000.00", "2022-10-20", "H.R. 5376")]
    * 5,
    _phrma("tb", "third_quarter", "Q3", "TIBER CREEK", "60000.00", "2022-10-16"),
]


def lda(request: httpx.Request) -> httpx.Response:
    seen.append(request)
    q = request.url.params
    if request.url.path == "/api/v1/filings/":
        name = (q.get("client_name") or "").lower()
        rows = [FILING] if "kalshi" in name else PHRMA_ROWS if "phrma" in name else []
        return httpx.Response(200, json={"count": 16 if rows else 0, "results": rows})
    return httpx.Response(404, json={"detail": "unexpected"})


def client(handler, base: str) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url=base)


def ok(cond, label):
    return check_true(label, cond)


async def main():
    names = {t["function"]["name"] for t in tools.build_tools("admin")}
    ok(
        {"member_lookup", "lobbying_filings", "fec_contributions", "congress_votes"} <= names,
        "politics tools offered without any key",
    )
    with (
        patch.object(settings, "upstream_cache_path", str(Path(tmp.name) / "c.db")),
        patch.object(settings, "congress_api_key", ""),
        patch.object(settings, "fec_api_key", "fec-secret"),
        patch.object(tools, "_congress", client(congress, "https://api.congress.gov/v3/")),
        patch.object(tools, "_fec", client(fec, "https://api.open.fec.gov/v1/")),
        patch.object(tools, "_lda", client(lda, "https://lda.gov/api/v1/")),
        # The congress.gov path below: the store holds none of these roll calls (it is
        # exercised on its own after them).
        patch.object(settings, "congress_store", True),
        patch.object(cg, "rollcall_positions", AsyncMock(return_value=("", []))),
    ):
        # lobbying_filings
        with reasoning.collecting() as facts:
            out = tools.unwrapped(await tools.lobbying_filings(client="Kalshi", year=2025))
        ok("16 rows on file" in out and "client KALSHI, INC (NY)" in out, "filing count + client")
        ok("registrant MILLER STRATEGIES, LLC · income $80,000 · posted 2025-04-21" in out, "row")
        ok("CDT Commodities (big ticket): Issues regarding rule proposal" in out, "issues")
        ok("lobbyists: Jeffrey Miller, Jessica Mandel" in out, "lobbyists")
        ok(
            ("lobbying_spend", ("KALSHI, INC", "MILLER STRATEGIES, LLC", 80000.0, "2025-04-21"))
            in facts,
            "lobbying_spend fact",
        )
        ok(
            (
                "revolving_lobbyist",
                ("Jeffrey Miller", "Deputy Chief of Staff, House Majority Whip", "KALSHI, INC"),
            )
            in facts,
            "a covered position is a revolving-door fact",
        )
        ok(
            ("lobbied_on", ("KALSHI, INC", "bill:hr1-119")) in facts
            and ("lobbied_on", ("KALSHI, INC", "bill:s1-119")) in facts
            and len([f for f in facts if f[0] == "lobbied_on"]) == 2,
            "bills named in the issues text are lobbied_on facts of the filing's Congress",
        )
        lda_calls = [r for r in seen if r.url.host == "lda.gov"]
        ok(
            lda_calls[-1].url.params["filing_year"] == "2025"
            and "Authorization" not in lda_calls[-1].headers,
            "year filter; no token without a key",
        )
        with reasoning.collecting() as facts:
            out = tools.unwrapped(await tools.lobbying_filings(client="PhRMA", year=2022))
        ok(
            out.count("registrant FORBES-TATE") == 1,
            "a filing repeated per activity is listed once",
        )
        ok(
            out.count("registrant TARPLIN") == 1 and "filing 4a" in out and "filing q4" not in out,
            "an amendment stands for its quarter; the report it replaced is left out",
        )
        ok("showing 3 distinct filings" in out, "the header counts distinct filings")
        ok(
            "4 repeated rows" in out and "1 report replaced by a later amendment" in out,
            "the header says what was left out",
        )
        ok(
            len([f for f in facts if f[0] == "lobbying_spend"]) == 3,
            "one lobbying_spend fact per distinct filing",
        )
        with reasoning.collecting() as facts:
            out = await tools.lobbying_filings(client="nobody")
        ok(isinstance(out, tools.Failure) and out.outcome == "empty", "no filings is empty")
        ok(("no_match", ("lda", "nobody")) in facts, "no match recorded")
        ok(isinstance(await tools.lobbying_filings(), tools.Failure), "needs a filter")
        ok(isinstance(await tools.lobbying_filings(client="x", year=1990), tools.Failure), "year")

        # fec_contributions
        with reasoning.collecting() as facts:
            out = tools.unwrapped(
                await tools.fec_contributions(candidate="Ted Cruz", employer="Goldman", cycle=2024)
            )
        ok("receipts for TED CRUZ FOR SENATE employer Goldman in the 2024 cycle" in out, "head")
        ok(
            "2024-10-16 · $200 from RICHARDS, CARLEEN (IND; GOLDMAN. SACHS, VICE PRESIDENT) to "
            "TED CRUZ FOR SENATE (C00492785)" in out,
            "receipt row",
        )
        ok(
            ("fec_contribution", ("RICHARDS, CARLEEN", "fec:C00492785", 200.0, "2024-10-16"))
            in facts
            and ("name", ("fec:C00492785", "TED CRUZ FOR SENATE")) in facts,
            "a receipt names its committee by FEC id, the id named",
        )
        q = [r for r in seen if r.url.path == "/v1/schedules/schedule_a/"][-1].url.params
        ok(
            q["committee_id"] == "C00492785"
            and q["two_year_transaction_period"] == "2024"
            and q["contributor_employer"] == "Goldman",
            "receipt filters",
        )
        with reasoning.collecting() as facts:
            out = tools.unwrapped(
                await tools.fec_contributions(committee="C00492785", direction="given", cycle=2026)
            )
        ok("disbursements by TED CRUZ FOR SENATE (C00492785) in the 2026 cycle" in out, "given")
        ok("2026-03-02 · $5,000 to WAHAB FOR CONGRESS (C00900001) · CONTRIBUTION" in out, "row")
        ok(
            (
                "fec_contribution",
                ("fec:C00492785", "fec:C00900001", 5000.0, "2026-03-02"),
            )
            in facts
            and ("name", ("fec:C00900001", "WAHAB FOR CONGRESS")) in facts,
            "a disbursement to a committee is a contribution fact, both committees by id",
        )
        out = tools.unwrapped(
            await tools.fec_contributions(committee="C00492785", by_employer=True, cycle=2024)
        )
        ok("totalled by the donors' self-reported employer (15794 employers" in out, "by employer")
        ok("- GOLDMAN SACHS · $12,500 over 9 contributions" in out, "employer row")
        with reasoning.collecting() as facts:
            out = await tools.fec_contributions(candidate="Ted Cruz", employer="Nobody", cycle=2024)
        ok(
            any(f[0] == "no_match" and f[1][0] == "fec" and "Nobody" in f[1][1] for f in facts),
            "an empty receipts search records what was searched and found nothing",
        )
        ok(isinstance(out, tools.Failure) and out.outcome == "empty", "no receipts is empty")
        out = await tools.fec_contributions(candidate="Nobody", cycle=2024)
        ok(isinstance(out, tools.Failure) and out.outcome == "empty", "unknown candidate")
        ok(isinstance(await tools.fec_contributions(), tools.Failure), "needs a subject")
        ok(
            isinstance(
                await tools.fec_contributions(committee="C00492785", cycle=2023), tools.Failure
            ),
            "odd cycle refused",
        )
        ok(
            isinstance(
                await tools.fec_contributions(contributor="x", direction="given"), tools.Failure
            ),
            "given needs the committee",
        )

        # congress_votes
        with reasoning.collecting() as facts:
            out = tools.unwrapped(
                await tools.congress_votes("H.R. 1", congress=119, member="Wahab")
            )
        ok("H.R. 1 (119th Congress): One Big Beautiful Bill Act" in out, "bill head")
        ok("sponsor Rep. Arrington, Jodey C. [R-TX-19] (bioguide A000375)" in out, "sponsor")
        ok("2 recorded votes, newest 2:" in out, "roll count")
        ok("2025-07-03 House roll 190 (session 1): On motion" in out, "house roll")
        ok("2025-07-01 Senate roll 374" in out, "senate roll listed")
        ok("House roll 190 (2025-07-03; congress.gov), 3 members: " in out, "tally head")
        ok("Aye 1 (R 1)" in out and "No 1 (D 1)" in out, "tally by party")
        ok("Aisha Wahab (D-CA, bioguide W000832): Not Voting" in out, "member position")
        ok(("vote", ("bioguide:W000832", "bill:hr1-119", "not_voting")) in facts, "vote fact")
        ok(("name", ("bill:hr1-119", "One Big Beautiful Bill Act")) in facts, "bill title fact")
        ok(("alias", ("bill:hr1-119", "H.R. 1")) in facts, "bill number alias")
        ok(
            ("bill_status", ("bill:hr1-119", "became_law", "2025-07-04")) in facts,
            "the latest action is a bill_status fact",
        )
        ok(
            ("vote_tally", ("bill:hr1-119", "House 190", "yea", "all", 218)) in facts
            and ("vote_tally", ("bill:hr1-119", "House 190", "nay", "all", 214)) in facts
            and ("vote_tally", ("bill:hr1-119", "Senate 374", "yea", "all", 51)) in facts
            and ("vote_tally", ("bill:hr1-119", "Senate 374", "nay", "all", 50)) in facts,
            "the counts in each roll call's action text are tally facts",
        )
        ok(
            ("vote_tally", ("bill:hr1-119", "House 190", "yea", "republican", 1)) in facts
            and ("vote_tally", ("bill:hr1-119", "House 190", "nay", "democratic", 1)) in facts
            and ("vote_tally", ("bill:hr1-119", "House 190", "not_voting", "democratic", 1))
            in facts,
            "the House roll's tally by party is recorded",
        )
        with reasoning.collecting() as facts:
            out = tools.unwrapped(await tools.congress_votes("H.R. 1", congress=119, position="No"))
        ok(
            "1 members voted nay on House roll 190:" in out
            and "D (1): Jake Auchincloss (MA, A000148)" in out,
            "position list",
        )
        ok(
            ("vote", ("bioguide:A000148", "bill:hr1-119", "nay")) in facts,
            "every listed member is a vote fact",
        )
        ok(
            isinstance(
                await tools.congress_votes("H.R. 1", congress=119, position="maybe"), tools.Failure
            ),
            "bad position",
        )
        verdict = reasoning.check(
            reasoning.Research([(p, a, "S votes") for p, a in facts]),
            [
                reasoning.Claim(
                    sentence="H.R. 1 passed the House 218-214 on roll 190.",
                    predicate="vote_tally",
                    args=["H.R. 1", "House 190", "yea", "all", 218],
                ),
                reasoning.Claim(
                    sentence="On roll 190, 2 Democrats voted no.",
                    predicate="vote_tally",
                    args=["H.R. 1", "House 190", "nay", "D", 2],
                ),
            ],
        )
        ok(
            [r.verdict for r in verdict] == ["proved", "contradicted"],
            f"tally claims: {[r.verdict for r in verdict]}",
        )
        ok(
            ("vote", ("bioguide:A000055", "bill:hr1-119", "yea")) not in facts,
            "only the asked member",
        )
        out = tools.unwrapped(await tools.congress_votes("hr1", congress=119, roll=374))
        ok("Roll 374 is a Senate vote" in out, "senate positions unavailable")
        out = tools.unwrapped(await tools.congress_votes("H.R.1", congress=119, roll=7))
        ok("No recorded vote on H.R. 1 has roll number 7" in out, "unknown roll")
        out = await tools.congress_votes("S. 9999", congress=119)
        ok(isinstance(out, tools.Failure) and out.outcome == "empty", "unknown bill is empty")
        ok(isinstance(await tools.congress_votes("the budget"), tools.Failure), "bad bill")
        ok(isinstance(await tools.congress_votes("H.R. 1", congress=12), tools.Failure), "congress")

        # Member positions from the congress store (Voteview) first: both chambers, every
        # Congress it holds, matched by the clerk's numbers; congress.gov only as a fallback.
        store_house = [
            {"bioguideID": "W000832", "firstName": "Aisha", "lastName": "Wahab",
             "voteParty": "D", "voteState": "CA", "voteCast": "Nay"},
            {"bioguideID": "A000055", "firstName": "Robert", "lastName": "Aderholt",
             "voteParty": "R", "voteState": "AL", "voteCast": "Yea"},
        ]  # fmt: skip
        before = sum("house-vote" in r.url.path for r in seen)
        with (
            patch.object(cg, "rollcall_positions", AsyncMock(return_value=("h119-190", store_house))) as rp,
            reasoning.collecting() as facts,
        ):  # fmt: skip
            out = tools.unwrapped(
                await tools.congress_votes("H.R. 1", congress=119, member="Wahab")
            )
        ok(
            rp.call_args.args == ("House", 119, 1, 190),
            f"store looked up by clerk numbers {rp.call_args}",
        )
        ok("House roll 190 (2025-07-03; Voteview via the congress store, h119-190), 2 members" in out,
           "store positions name their source")  # fmt: skip
        ok("Aisha Wahab (D-CA, bioguide W000832): Nay" in out, "member position from the store")
        ok(("vote", ("bioguide:W000832", "bill:hr1-119", "nay")) in facts, "store vote is a fact")
        ok(sum("house-vote" in r.url.path for r in seen) == before, "congress.gov not asked")

        store_senate = [
            {"bioguideID": "C001098", "firstName": "Ted", "lastName": "Cruz",
             "voteParty": "R", "voteState": "TX", "voteCast": "Yea"},
            {"bioguideID": "S000148", "firstName": "Charles", "lastName": "Schumer",
             "voteParty": "D", "voteState": "NY", "voteCast": "Nay"},
        ]  # fmt: skip
        with (
            patch.object(cg, "rollcall_positions", AsyncMock(return_value=("s119-372", store_senate))),
            reasoning.collecting() as facts,
        ):  # fmt: skip
            out = tools.unwrapped(
                await tools.congress_votes("H.R. 1", congress=119, roll=374, member="Cruz")
            )
        ok("Senate roll 374 (2025-07-01; Voteview via the congress store, s119-372)" in out
           and "Ted Cruz (R-TX, bioguide C001098): Yea" in out, f"senate positions from the store {out[-400:]}")  # fmt: skip
        ok(("vote_tally", ("bill:hr1-119", "Senate 374", "yea", "republican", 1)) in facts
           and ("vote", ("bioguide:C001098", "bill:hr1-119", "yea")) in facts, "senate tally and vote facts")  # fmt: skip

        with patch.object(cg, "rollcall_positions", AsyncMock(return_value=None)):
            out = tools.unwrapped(
                await tools.congress_votes("H.R. 1", congress=119, member="Wahab")
            )
        ok("(2025-07-03; congress.gov)" in out, "store down: congress.gov answers")

        with (
            patch.object(settings, "congress_store", False),
            patch.object(cg, "rollcall_positions", AsyncMock()) as rp,
        ):
            await tools.congress_votes("H.R. 1", congress=119, member="Wahab")
        ok(not rp.called, "store switched off: not asked")  # fmt: skip

        def no_positions(request: httpx.Request) -> httpx.Response:
            if "house-vote" in request.url.path:
                return httpx.Response(404, json={"error": "No Vote matches the given query."})
            return congress(request)

        with (
            patch.object(settings, "upstream_cache_path", str(Path(tmp.name) / "c2.db")),
            patch.object(tools, "_congress", client(no_positions, "https://api.congress.gov/v3/")),
        ):
            out = await tools.congress_votes("H.R. 1", congress=119, member="Wahab")
        ok(not isinstance(out, tools.Failure) and "neither the congress store nor congress.gov" in tools.unwrapped(out)
           and "One Big Beautiful Bill Act" in tools.unwrapped(out),
           "no positions anywhere: the bill still answers, and says so")  # fmt: skip

        # The rules over one message's research: the crosswalk joins the committee's
        # receipts to the member, and the member's vote to whoever funded or lobbied.
        with reasoning.collecting() as facts:
            await tools.member_lookup("Wahab")
            await tools.fec_contributions(committee="C00492785", direction="given", cycle=2026)
            await tools.lobbying_filings(client="Kalshi", year=2025)
            await tools.congress_votes("H.R. 1", congress=119, member="Wahab")
        research = reasoning.Research([(p, a, "S politics") for p, a in facts])
        m = research.model()
        ok(
            m.query("funded_by", "bioguide:W000832", None)
            == [("bioguide:W000832", "fec:C00492785")],
            "the committee's gift funds the member who owns the receiving committee",
        )
        ok(
            m.query("lobbied_vote", None, None, None, None)
            == [("KALSHI, INC", "bioguide:W000832", "bill:hr1-119", "not_voting")],
            "lobbying beside the vote",
        )

        def claim(sentence, pred, *args):
            return reasoning.Claim(sentence=sentence, predicate=pred, args=list(args))

        verdicts = [
            r.verdict
            for r in reasoning.check(
                research,
                [
                    claim(
                        "Aisha Wahab's campaign took money from Ted Cruz for Senate.",
                        "funded_by",
                        "Aisha Wahab",
                        "Ted Cruz for Senate",
                    ),
                    claim(
                        "In 2026 Ted Cruz for Senate gave Aisha Wahab $5,000.",
                        "contribution_sum",
                        "Ted Cruz for Senate",
                        "Aisha Wahab",
                        "2026",
                        "2026",
                        5000,
                    ),
                    claim(
                        "In 2026 Ted Cruz for Senate gave Aisha Wahab $6,000.",
                        "contribution_sum",
                        "Ted Cruz for Senate",
                        "Aisha Wahab",
                        "2026",
                        "2026",
                        6000,
                    ),
                    claim(
                        "Kalshi lobbied on H.R. 1, on which Wahab did not vote.",
                        "lobbied_vote",
                        "Kalshi",
                        "Aisha Wahab",
                        "H.R. 1",
                        "not_voting",
                    ),
                    claim(
                        "Kalshi lobbied on HR 1, which Wahab voted for.",
                        "lobbied_vote",
                        "Kalshi",
                        "Aisha Wahab",
                        "HR 1",
                        "yea",
                    ),
                    claim(
                        "Cruz's committee, a Wahab donor, saw Wahab skip the H.R. 1 vote.",
                        "funded_vote",
                        "Ted Cruz for Senate",
                        "Aisha Wahab",
                        "H.R. 1",
                        "not_voting",
                    ),
                ],
            )
        ]
        ok(
            # $6,000 against the $5,000 seen: the FEC page held fewer rows than asked, so the
            # search saw every record (tools._fec_on_file) and the wrong total is refuted.
            verdicts == ["proved", "proved", "contradicted", "proved", "contradicted", "proved"],
            f"verdicts over the joined facts: {verdicts}",
        )

        # Lobbying totals: dated by the quarter covered, scoped to a bill, and a floor when
        # the search showed fewer filings than are on file (TKT-0024, 2026-11-06).
        with reasoning.collecting() as facts:
            await tools.lobbying_filings(client="PhRMA", year=2022)
        ok(
            ("lobbying_spend", ("PHRMA", "FORBES-TATE", 80000.0, "2022-07-01")) in facts,
            "a Q3 report posted in October is dated by the quarter it covers",
        )
        ok(
            ("lobbied_in", ("PHRMA", "FORBES-TATE", "2022-07-01", "bill:hr5376-117")) in facts
            and not any(f[0] == "lobbied_in" and f[1][1] == "TIBER CREEK" for f in facts),
            "each filing that names the bill is a lobbied_in fact",
        )
        ok(("coverage", ("lda", "PhRMA", 8, 16)) in facts, "the search records what it saw")
        research = reasoning.Research([(p, a, "S lda") for p, a in facts])
        lobbying = [
            r.verdict
            for r in reasoning.check(
                research,
                [
                    claim("PhRMA paid $140,000 for Q3 2022 lobbying.", "lobbying_sum",
                          "PhRMA", "2022-07-01", "2022-09-30", 140000),
                    claim("Filings naming H.R. 5376 total $160,000.", "lobbying_sum_on",
                          "PhRMA", "bill:hr5376-117", "2022", "2022", 160000),
                    claim("Filings naming H.R. 5376 total $220,000.", "lobbying_sum_on",
                          "PhRMA", "bill:hr5376-117", "2022", "2022", 220000),
                    claim("PhRMA spent $1,605,000 on lobbying in 2022.", "lobbying_sum",
                          "PhRMA", "2022", "2022", 1605000),
                    claim("PhRMA spent $100,000 on lobbying in 2022.", "lobbying_sum",
                          "PhRMA", "2022", "2022", 100000),
                ],
            )
        ]  # fmt: skip
        ok(
            lobbying
            == [
                "proved",
                "proved",
                "consistent_with_bound",
                "consistent_with_bound",
                "contradicted",
            ],
            "per-quarter sum proved; a bill-scoped total proved; a total above a partial "
            f"search's floor only bounded; one below the deduplicated floor contradicted: {lobbying}",
        )

    raise SystemExit(summary())


asyncio.run(main())
