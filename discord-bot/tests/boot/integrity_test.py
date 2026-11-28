"""Integrity tools: GLEIF, SEC EDGAR, USAspending against canned responses."""

from _check import check_true, summary  # noqa: E402

import asyncio
import json
import tempfile
from pathlib import Path
from unittest.mock import patch

import httpx

from app import reasoning, tools
from app.config import settings

tmp = tempfile.TemporaryDirectory()
seen: list[httpx.Request] = []

PARENT, CHILD, ORPHAN = "765LHXWGK1KXCLTFYQ30", "549300ABCDEFGHIJKL12", "549300ZZZZZZZZZZZZ99"


def lei_record(lei: str, name: str, country: str = "US") -> dict:
    return {
        "type": "lei-records",
        "id": lei,
        "attributes": {
            "lei": lei,
            "entity": {
                "legalName": {"name": name},
                "otherNames": [{"name": f"{name} OLD"}],
                "legalAddress": {
                    "addressLines": ["1 Main St"],
                    "city": "Wilmington",
                    "region": "US-DE",
                    "country": country,
                },
                "jurisdiction": country,
                "registeredAs": "123",
                "status": "ACTIVE",
                "creationDate": "2020-01-02T00:00:00Z",
            },
            "registration": {"status": "ISSUED"},
        },
    }


def gleif(request: httpx.Request) -> httpx.Response:
    seen.append(request)
    path = request.url.path.removeprefix("/api/v1/")
    if path == "lei-records":
        if request.url.params["filter[fulltext]"] == "nothing":
            return httpx.Response(200, json={"data": [], "meta": {"pagination": {"total": 0}}})
        return httpx.Response(
            200,
            json={"data": [lei_record(PARENT, "ACME INC.")], "meta": {"pagination": {"total": 7}}},
        )
    if path in (f"lei-records/{CHILD}", f"lei-records/{ORPHAN}", f"lei-records/{PARENT}"):
        return httpx.Response(200, json={"data": lei_record(path[-20:], "SUB LTD", "KY")})
    if path in (f"lei-records/{CHILD}/direct-parent", f"lei-records/{CHILD}/ultimate-parent"):
        return httpx.Response(200, json={"data": lei_record(PARENT, "ACME INC.")})
    if path == f"lei-records/{ORPHAN}/ultimate-parent-reporting-exception":
        return httpx.Response(200, json={"data": {"attributes": {"reason": "NO_KNOWN_PERSON"}}})
    if path == f"lei-records/{PARENT}/direct-children":
        return httpx.Response(
            200,
            json={
                "data": [lei_record(CHILD, "SUB LTD", "KY")],
                "meta": {"pagination": {"total": 40}},
            },
        )
    return httpx.Response(404, json={"errors": [{"status": "404"}]})


def sec(request: httpx.Request) -> httpx.Response:
    seen.append(request)
    url, q = request.url, request.url.params
    if url.host == "efts.sec.gov" and "keysTyped" in q:
        hits = (
            []
            if q["keysTyped"] == "nobody"
            else [{"_id": "78003", "_source": {"entity": "ACME   INC (ACM)"}}]
        )
        return httpx.Response(200, json={"hits": {"hits": hits}})
    if url.host == "efts.sec.gov":
        src = {
            "ciks": ["0001795851"],
            "display_names": ["Stewards, Inc. (SWRD) (CIK 0001795851)"],
            "file_date": "2026-09-29",
            "form": "8-K",
            "inc_states": ["NV"],
            "file_description": "AGREEMENT",
        }
        return httpx.Response(
            200,
            json={
                "hits": {
                    "total": {"value": 105},
                    "hits": [{"_id": "0001663577-26-000311:ex4_1.htm", "_source": src}],
                }
            },
        )
    if url.host == "data.sec.gov":
        return httpx.Response(
            200,
            json={
                "name": "ACME INC",
                "tickers": ["ACM"],
                "entityType": "operating",
                "sic": "2834",
                "sicDescription": "Pharma",
                "stateOfIncorporation": "DE",
                "category": "Large accelerated filer",
                "addresses": {
                    "business": {
                        "street1": "1 Main St",
                        "city": "NEW YORK",
                        "stateOrCountry": "NY",
                        "zipCode": "10001",
                    }
                },
                "formerNames": [{"name": "ACME HOLDINGS", "to": "2019-01-01T00:00:00.000Z"}],
                "filings": {
                    "recent": {
                        "form": ["4", "8-K", "10-K"],
                        "accessionNumber": ["0001-26-1", "0001-26-2", "0001-26-3"],
                        "primaryDocument": ["a.xml", "b.htm", "c.htm"],
                        "filingDate": ["2026-10-01", "2026-09-01", "2026-02-01"],
                        "primaryDocDescription": ["4", "CURRENT REPORT", "10-K"],
                        "items": ["", "5.02", ""],
                    }
                },
            },
        )
    return httpx.Response(404)


def usa(request: httpx.Request) -> httpx.Response:
    seen.append(request)
    path = request.url.path.removeprefix("/api/v2/")
    body = json.loads(request.content or b"{}")
    if path == "recipient/":
        if body["keyword"] == "nobody":
            return httpx.Response(200, json={"results": []})
        return httpx.Response(
            200,
            json={
                "results": [
                    {"id": "abc-P", "name": "ACME INC", "uei": "U1", "recipient_level": "P"},
                    {"id": "abc-C", "name": "ACME INC", "uei": "U1", "recipient_level": "C"},
                ]
            },
        )
    if path == "recipient/abc-C/":
        return httpx.Response(
            200,
            json={
                "name": "ACME INC",
                "uei": "U1",
                "parent_name": "ACME HOLDINGS",
                "parent_uei": "U0",
                "alternate_names": ["ACME SHELL LLC", "ACME TWO LLC"],
                "business_types": ["us_owned_business"],
                "location": {
                    "address_line1": "1 Main St",
                    "city_name": "DOVER",
                    "state_code": "DE",
                    "country_name": "UNITED STATES",
                },
                "total_transaction_amount": 1066475794.88,
                "total_transactions": 12,
            },
        )
    if path == "search/spending_by_award/":
        if body["filters"].get("keywords") == ["nothing"]:
            return httpx.Response(200, json={"results": []})
        if body["sort"] not in ("Award Amount", "Loan Value"):
            return httpx.Response(400, json={"detail": "bad sort"})
        return httpx.Response(
            200,
            json={
                "results": [
                    {
                        "Recipient Name": "ACME INC",
                        "Recipient UEI": "U1",
                        "Award Amount": 11110134065.68,
                        "Awarding Agency": "Department of Defense",
                        "Start Date": "2020-12-22",
                        "Description": "WIDGETS",
                        "generated_internal_id": "CONT_AWD_X",
                    }
                ]
            },
        )
    return httpx.Response(404)


def client(handler, base: str = "") -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url=base)


async def main():
    names = [t["function"]["name"] for t in tools.build_tools("admin")]
    check_true(
        "keyless sources always offered",
        {"lei_lookup", "sec_company", "sec_search", "federal_recipient", "federal_awards"}
        <= set(names),
    )

    with (
        patch.object(settings, "sec_user_agent", "test-agent admin@example.org"),
        patch.object(settings, "upstream_cache_path", str(Path(tmp.name) / "c.db")),
        patch.object(tools, "_gleif", client(gleif, "https://api.gleif.org/api/v1/")),
        patch.object(tools, "_sec", client(sec)),
        patch.object(tools, "_usaspending", client(usa, "https://api.usaspending.gov/api/v2/")),
    ):
        # GLEIF
        out = tools.unwrapped(await tools.lei_lookup(query="acme"))
        check_true("name search", "7 GLEIF records" in out and f"LEI {PARENT}" in out)
        check_true("address + other names", "Wilmington" in out and "ACME INC. OLD" in out)
        out = tools.unwrapped(await tools.lei_lookup(lei=CHILD.lower()))
        check_true("direct parent", f"direct parent: ACME INC. ({PARENT})" in out)
        check_true("ultimate parent", f"ultimate parent: ACME INC. ({PARENT})" in out)
        with reasoning.collecting() as facts:
            await tools.lei_lookup(lei=CHILD)
        check_true(
            "GLEIF records parent, jurisdiction and creation facts",
            ("ultimate_parent", (f"lei:{CHILD}", f"lei:{PARENT}")) in facts
            and ("jurisdiction", (f"lei:{CHILD}", "KY")) in facts
            and ("created", (f"lei:{CHILD}", "2020-01-02")) in facts,
        )
        with reasoning.collecting() as facts:
            out = tools.unwrapped(await tools.lei_lookup(lei=ORPHAN))
        check_true(
            "a reporting exception is a fact too",
            ("parent_unreported", (f"lei:{ORPHAN}", "ultimate", "NO_KNOWN_PERSON")) in facts,
        )
        check_true(
            "reporting exception", "ultimate parent: not reported, reason: NO_KNOWN_PERSON" in out
        )
        check_true("no parent, no exception", "direct parent: none reported" in out)
        out = tools.unwrapped(await tools.lei_lookup(lei=PARENT, children=True))
        check_true("children", "40 direct children" in out and CHILD in out)
        check_true("signals-only caveat", "not findings" in out)
        check_true("bad LEI refused", isinstance(await tools.lei_lookup(lei="nope"), tools.Failure))
        check_true("needs a query", isinstance(await tools.lei_lookup(), tools.Failure))
        out = await tools.lei_lookup(query="nothing")
        check_true("no match is empty", isinstance(out, tools.Failure) and out.outcome == "empty")

        # SEC
        out = tools.unwrapped(await tools.sec_company("acme"))
        check_true(
            "filer profile", "ACME INC · CIK 0000078003" in out and "incorporated in DE" in out
        )
        check_true("former names", "Former names: ACME HOLDINGS (to 2019-01-01)" in out)
        check_true("filing line", "2026-09-01 8-K items 5.02 — CURRENT REPORT" in out)
        check_true(
            "filing link", "https://www.sec.gov/Archives/edgar/data/78003/0001262/b.htm" in out
        )
        check_true(
            "SEC user agent", seen[-1].headers["User-Agent"] == "test-agent admin@example.org"
        )
        out = tools.unwrapped(await tools.sec_company("78003", forms=["10-k"]))
        check_true("form filter", "10-K" in out and "8-K" not in out.split("filings of")[1])
        check_true("unknown filer", isinstance(await tools.sec_company("nobody"), tools.Failure))
        out = tools.unwrapped(
            await tools.sec_search('"shell company"', forms=["8-K"], since="2026-09-01")
        )
        check_true("full-text hits", "105 matching documents" in out and "incorporated NV" in out)
        check_true("full-text document link", "/1795851/000166357726000311/ex4_1.htm" in out)
        q = seen[-1].url.params
        check_true(
            "full-text filters",
            q["forms"] == "8-K" and q["dateRange"] == "custom" and q["startdt"] == "2026-09-01",
        )
        check_true(
            "bad date", isinstance(await tools.sec_search("x", since="yesterday"), tools.Failure)
        )

        # USAspending
        out = tools.unwrapped(await tools.federal_recipient("acme"))
        check_true("recipient parent", "parent ACME HOLDINGS (UEI U0)" in out)
        check_true("alternate names", "also paid as: ACME SHELL LLC, ACME TWO LLC" in out)
        check_true("total + address", "$1,066,475,795 over 12" in out and "DOVER" in out)
        check_true("parent-level duplicate row dropped", out.count("- ACME INC") == 1)
        check_true(
            "no recipient", isinstance(await tools.federal_recipient("nobody"), tools.Failure)
        )
        out = tools.unwrapped(
            await tools.federal_awards(
                recipient="acme", since="2024-01-01", agency="Department of Defense"
            )
        )
        check_true(
            "award row", "$11,110,134,066 · ACME INC (UEI U1) · Department of Defense" in out
        )
        check_true("award link", "usaspending.gov/award/CONT_AWD_X" in out)
        body = json.loads(seen[-1].content)
        check_true(
            "award filters",
            body["filters"]["award_type_codes"] == ["A", "B", "C", "D"]
            and body["filters"]["time_period"][0]["start_date"] == "2024-01-01"
            and body["filters"]["agencies"][0]["name"] == "Department of Defense",
        )
        await tools.federal_awards(recipient="acme", award_type="loans")
        check_true("loans sort by loan value", json.loads(seen[-1].content)["sort"] == "Loan Value")
        check_true(
            "needs recipient or keyword", isinstance(await tools.federal_awards(), tools.Failure)
        )
        check_true(
            "bad award type",
            isinstance(await tools.federal_awards(keyword="x", award_type="bribes"), tools.Failure),
        )
        out = await tools.federal_awards(keyword="nothing")
        check_true("no awards is empty", isinstance(out, tools.Failure) and out.outcome == "empty")

    raise SystemExit(summary())


asyncio.run(main())
