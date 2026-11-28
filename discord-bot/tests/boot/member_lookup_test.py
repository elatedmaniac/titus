"""member_lookup end to end: the congress store first (roster match, state delegation,
fallback when the store is down), the FEC namesake match, and the congress.gov / OpenFEC
crosswalk against canned upstream envelopes (ids, facts, key headers, filters)."""

from _check import check, check_true, section, summary  # noqa: E402

import asyncio
import datetime as dt
import os
import tempfile
from pathlib import Path
from unittest.mock import AsyncMock, patch

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

import httpx  # noqa: E402

from app import congress_store, reasoning, roster, tools  # noqa: E402
from app.config import settings  # noqa: E402


def check_true_(cond, label):
    return check_true(label, cond)


def run(coro):
    return asyncio.run(coro)


# --- 1. the congress store first -------------------------------------------------------
IDX = roster.build(
    [{"id": {"bioguide": "T000463", "fec": ["H2OH03067"]},
      "name": {"first": "Michael", "last": "Turner", "official_full": "Michael R. Turner"},
      "terms": [{"type": "rep", "start": "2003-01-03", "end": "2027-01-03", "state": "OH", "district": 10}]}],
    [],
)  # fmt: skip
SEAT = congress_store.Seat(
    "T000463", "Michael R. Turner", "Michael", "Turner", "house", "OH", 10, "Republican",
    dt.date(2025, 1, 3), dt.date(2027, 1, 3), True, ("H2OH03067",),
)  # fmt: skip
HELD = [("HSAS", "House Committee on Armed Services", ""), ("HSIG", "Permanent Select Committee on Intelligence", ""),
        ("HSAS28", "House Committee on Armed Services: Strategic Forces", "Chairman")]  # fmt: skip


async def no_api(*args, **kwargs):
    raise AssertionError(f"congress.gov called: {args[2] if len(args) > 2 else args}")


def store_first():
    common = [
        patch.object(roster, "index", AsyncMock(return_value=IDX)),
        patch.object(tools, "_fec_candidate_for", AsyncMock(return_value=("H2OH03067", []))),
        patch.object(tools.reasoning, "record", lambda *a, **k: None),
        patch.object(settings, "congress_store", True),
    ]
    for p in common:
        p.start()
    try:
        with (
            patch.object(congress_store, "seats", AsyncMock(return_value={"T000463": SEAT})),
            patch.object(congress_store, "committees", AsyncMock(return_value=HELD)),
            patch.object(tools, "_json_get", no_api),
        ):
            out = str(run(tools.member_lookup("Mike Turner")))
        check_true(
            "a roster match is answered from the store",
            "R-OH-10" in out and "bioguide T000463" in out,
            out,
        )
        check_true("committees come from the store, subcommittees counted",
                   "Armed Services" in out and "Intelligence" in out and "+1 more" in out, out)  # fmt: skip

        with (
            patch.object(congress_store, "sitting", AsyncMock(return_value=[SEAT])),
            patch.object(congress_store, "committees", AsyncMock(return_value=[])),
            patch.object(tools, "_json_get", no_api),
            patch.object(tools, "_congress_pages", no_api),
        ):
            out = str(run(tools.member_lookup(state="OH", chamber="house")))
        check_true(
            "a state query lists the sitting delegation from the store",
            "Turner" in out and "R-OH-10" in out,
            out,
        )

        calls = []

        async def api(*args, **kwargs):
            calls.append(args[2])
            return [{"member": {"bioguideId": "T000463", "directOrderName": "Michael R. Turner", "state": "Ohio",
                                "partyHistory": [{"partyName": "Republican"}], "district": 10,
                                "terms": [{"chamber": "House of Representatives"}]}}]  # fmt: skip

        with (
            patch.object(congress_store, "seats", AsyncMock(return_value=None)),
            patch.object(tools, "_json_get", api),
        ):
            out = str(run(tools.member_lookup("Turner")))
        check_true(
            "a store that is down falls back to congress.gov",
            calls == ["member/T000463"] and "R-OH-10" in out,
            out,
        )
    finally:
        for p in common:
            p.stop()
    with patch.object(congress_store.settings, "congress_store", False):
        check("off means no query", run(congress_store.query("SELECT 1")), None)


# --- 2. the FEC match: the member, not the first namesake ------------------------------
TURNER = [
    {"candidate_id": "H0OH11056", "name": "TURNER, JOEL CARL", "cycles": [2002, 2004], "last_file_date": "2000-01-04", "candidate_status": "P", "district": "11"},
    {"candidate_id": "H2OH03067", "name": "TURNER, MICHAEL R REP.", "cycles": [2024, 2026], "last_file_date": "2025-09-24", "candidate_status": "C", "district": "10"},
    {"candidate_id": "H2OH11151", "name": "TURNER, NINA", "cycles": [2020, 2022], "last_file_date": "2021-09-24", "candidate_status": "C", "district": "11"},
]  # fmt: skip
FOXX = [
    {"candidate_id": "H0NC06225", "name": "FOXX, RHONDA", "cycles": [2020, 2022], "last_file_date": "2019-12-13", "candidate_status": "P", "district": "06"},
    {"candidate_id": "H4NC05146", "name": "FOXX, VIRGINIA ANN", "cycles": [2024, 2026], "last_file_date": "2025-02-05", "candidate_status": "C", "district": "05"},
]  # fmt: skip


def fec_match():
    best = tools._fec_best_candidate(TURNER, "Michael R. Turner", "Turner", 10)
    check("Michael Turner, not Joel or Nina", best["candidate_id"], "H2OH03067")
    best = tools._fec_best_candidate(FOXX, "Virginia Foxx", "Foxx", 5)
    check("Virginia Foxx, not Rhonda", best["candidate_id"], "H4NC05146")
    best = tools._fec_best_candidate(TURNER, "Mike Turner", "Turner", None)
    check(
        "a nickname still lands on the current candidate by recency",
        best["candidate_id"],
        "H2OH03067",
    )
    check(
        "no surname match, no candidate",
        tools._fec_best_candidate(FOXX, "Ann Wagner", "Wagner", None),
        None,
    )

    body = {"results": [{"candidate_id": "H0LA01087", "name": "SCALISE, STEVE MR", "cycles": [2024, 2026], "candidate_status": "C",
             "principal_committees": [
                 {"committee_id": "C00342790", "name": "FRIENDS OF STEVE SCALISE FOR CONGRESS", "last_file_date": "2000-02-18"},
                 {"committee_id": "C00394957", "name": "SCALISE FOR CONGRESS", "last_file_date": "2026-10-29"}]}]}  # fmt: skip
    with patch.object(tools, "_json_get", AsyncMock(return_value=(body, None))):
        cand, pcs = run(
            tools._fec_candidate_for(
                {"name": "Scalise, Steve", "state": "Louisiana", "district": 1}, "House"
            )
        )
    check("Scalise's candidate id", cand, "H0LA01087")
    check(
        "his current committee first", [c["committee_id"] for c in pcs], ["C00394957", "C00342790"]
    )


# --- 3. the congress.gov / OpenFEC crosswalk (genuine upstream envelopes) ---------------
WAHAB = {
    "bioguideId": "W000832", "district": 14, "name": "Wahab, Aisha", "partyName": "Democratic",
    "state": "California", "terms": {"item": [{"chamber": "House of Representatives", "startYear": 2026}]},
}  # fmt: skip
CRUZ = {
    "bioguideId": "C001098", "name": "Cruz, Ted", "partyName": "Republican", "state": "Texas",
    "terms": {"item": [{"chamber": "Senate", "startYear": 2013}]},
}  # fmt: skip
CRUZ_CANDIDATE = {
    "candidate_id": "S2TX00312", "name": "CRUZ, RAFAEL EDWARD  TED", "office": "S", "state": "TX",
    "principal_committees": [{"committee_id": "C00492785", "name": "TED CRUZ FOR SENATE"}],
}  # fmt: skip
seen: list[httpx.Request] = []


def congress(request: httpx.Request) -> httpx.Response:
    seen.append(request)
    path = request.url.path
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
    return httpx.Response(404, json={"error": f"unexpected {path}"})


def fec(request: httpx.Request) -> httpx.Response:
    seen.append(request)
    path, q = request.url.path, request.url.params
    if path == "/v1/candidates/search/":
        hit = "cruz" in (q.get("q") or "").lower() or q.get("candidate_id") == "S2TX00312"
        return httpx.Response(200, json={"results": [CRUZ_CANDIDATE] if hit else []})
    if path == "/v1/committee/C00492785/":
        return httpx.Response(200, json={"results": [{"name": "TED CRUZ FOR SENATE"}]})
    return httpx.Response(404, json={"error": f"unexpected {path}"})


def client(handler, base: str) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url=base)


def crosswalk():
    tmp = tempfile.TemporaryDirectory()

    async def go():
        with (
            patch.object(settings, "upstream_cache_path", str(Path(tmp.name) / "c.db")),
            patch.object(settings, "congress_api_key", ""),
            patch.object(settings, "fec_api_key", "fec-secret"),
            patch.object(settings, "congress_store", False),
            patch.object(tools, "_congress", client(congress, "https://api.congress.gov/v3/")),
            patch.object(tools, "_fec", client(fec, "https://api.open.fec.gov/v1/")),
        ):
            # member_lookup: the crosswalk
            with reasoning.collecting() as facts:
                out = tools.unwrapped(await tools.member_lookup("Cruz"))
            check_true_("- Ted Cruz (R-TX) · Senate · bioguide C001098" in out, "member line")
            check_true_(
                "FEC candidate S2TX00312" in out and "C00492785 (TED CRUZ FOR SENATE)" in out,
                "FEC ids",
            )
            check_true_("Aisha Wahab" not in out, "name filter")
            check_true_(("name", ("bioguide:C001098", "Ted Cruz")) in facts, "member name fact")
            check_true_(("alias", ("bioguide:C001098", "Sen. Cruz")) in facts, "member alias fact")
            check_true_(
                ("fec_candidate", ("bioguide:C001098", "fec:S2TX00312")) in facts, "candidate fact"
            )
            check_true_(
                ("campaign_committee", ("bioguide:C001098", "fec:C00492785")) in facts
                and ("name", ("fec:C00492785", "TED CRUZ FOR SENATE")) in facts,
                "committee facts",
            )
            congress_calls = [r for r in seen if r.url.host == "api.congress.gov"]
            check_true_(
                congress_calls[-1].headers["X-Api-Key"] == "DEMO_KEY", "no key -> DEMO_KEY header"
            )
            fec_calls = [r for r in seen if r.url.host == "api.open.fec.gov"]
            check_true_(
                fec_calls[-1].headers["X-Api-Key"] == "fec-secret"
                and "api_key" not in str(fec_calls[-1].url),
                "FEC key travels in a header, never the URL",
            )
            check_true_(
                fec_calls[-1].url.params["office"] == "S", "FEC search narrowed to the office"
            )
            out = tools.unwrapped(await tools.member_lookup("Wahab", chamber="senate"))
            check_true_("lists no current member" in out, "chamber filter can empty the match")
            out = tools.unwrapped(await tools.member_lookup("", state="tx"))
            check_true_("Ted Cruz" in out, "by state")
            out = tools.unwrapped(await tools.member_lookup("C001098"))
            check_true_("bioguide C001098" in out, "by bioguide id")
            check_true_(
                isinstance(await tools.member_lookup(""), tools.Failure), "needs a name or state"
            )
            check_true_(
                isinstance(await tools.member_lookup("x", chamber="lords"), tools.Failure),
                "bad chamber",
            )

    run(go())
    tmp.cleanup()


section(store_first)
section(fec_match)
section(crosswalk)
raise SystemExit(summary())
