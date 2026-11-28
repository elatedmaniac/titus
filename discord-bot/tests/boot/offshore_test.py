"""Offshore Leaks tools: query parameters, escaping, fallbacks and wording, with the graph stubbed."""

from _check import check_true, summary  # noqa: E402

import asyncio
from unittest.mock import patch

from app import reasoning, tools
from app.config import settings

calls: list[tuple[str, dict]] = []
answers: list = []


async def fake_read(cypher, params):
    calls.append((cypher, params))
    return answers.pop(0) if answers else []


ENTITY = {
    "id": 10054734,
    "kind": "Entity",
    "name": "ACME HOLDINGS LTD.",
    "jurisdiction": "British Virgin Islands",
    "countries": "Panama",
    "incorporated": "2006-03-23",
    "inactivated": None,
    "status": "Active",
    "provider": "Mossack Fonseca",
    "source": "Panama Papers",
    "links": 7,
    "score": 9.1,
}


async def main():
    with patch.object(settings, "offshore_graph_url", ""):
        check_true(
            "hidden without a graph",
            "offshore_search" not in [t["function"]["name"] for t in tools.build_tools("admin")],
        )
        check_true("unconfigured", "not configured" in await tools.offshore_search("x"))

    with (
        patch.object(settings, "offshore_graph_url", "bolt+s://offshore-graph:7687"),
        patch.object(settings, "offshore_graph_password", "pw"),
        patch.object(tools, "_offshore_read", fake_read),
    ):
        names = [t["function"]["name"] for t in tools.build_tools("admin")]
        check_true("offered", {"offshore_search", "offshore_node", "offshore_path"} <= set(names))

        answers[:] = [[ENTITY]]
        out = tools.unwrapped(await tools.offshore_search("acme holdings", country="pan"))
        cypher, params = calls[-1]
        check_true(
            "all words required", params["q"] == "+acme +holdings" and params["country"] == "PAN"
        )
        check_true(
            "any kind; deep slice for a country",
            params["index"] == "offshore_names" and params["fetch"] == 5000,
        )
        check_true(
            "row", "Entity 10054734: ACME HOLDINGS LTD." in out and "via Mossack Fonseca" in out
        )
        check_true("node link", "offshoreleaks.icij.org/nodes/10054734" in out)
        check_true("ICIJ caveat and attribution", "legitimate uses" in out and "ODbL" in out)
        check_true("search text is a parameter", "$q" in cypher and "acme" not in cypher)

        answers[:] = [[], [ENTITY]]
        out = tools.unwrapped(await tools.offshore_search("acme zzz"))
        check_true(
            "loose fallback is disclosed", calls[-1][1]["q"] == "acme zzz" and "SOME words" in out
        )

        calls.clear()
        answers[:] = [[]]
        await tools.offshore_search('a+b (c) "d" e:f', kind="address")
        q = calls[0][1]  # the strict query; an empty answer then retries loosely
        check_true("lucene syntax escaped", q["q"] == '+a\\+b +\\(c\\) +\\"d\\" +e\\:f')
        check_true("address index", q["index"] == "offshore_addresses")
        answers[:] = [[]]
        await tools.offshore_search("mossack", kind="intermediary")
        check_true(
            "kind has its own index",
            calls[-1][1]["index"] == "offshore_intermediary" and calls[-1][1]["fetch"] == 10,
        )

        check_true(
            "bad kind", isinstance(await tools.offshore_search("x", kind="ship"), tools.Failure)
        )
        check_true(
            "country must be ISO3",
            isinstance(await tools.offshore_search("x", country="Panama"), tools.Failure),
        )
        check_true("needs a name", isinstance(await tools.offshore_search("  "), tools.Failure))
        answers[:] = [[]]
        out = await tools.offshore_search("nobody")
        check_true("no hit is empty", isinstance(out, tools.Failure) and out.outcome == "empty")

        head = {
            **ENTITY,
            "address": "1 MAIN ST",
            "former_name": None,
            "company_type": None,
            "counts": ["OFFICER_OF 2", "REGISTERED_ADDRESS 1"],
        }
        conns = [
            {
                "type": "OFFICER_OF",
                "outgoing": False,
                "link": "shareholder of",
                "start": "2006-04-01",
                "end": None,
                "id": 12000001,
                "kind": "Officer",
                "name": "JANE DOE",
                "jurisdiction": None,
                "countries": "Monaco",
            },
            {
                "type": "SAME_NAME_AS",
                "outgoing": True,
                "link": None,
                "start": None,
                "end": None,
                "id": 10000002,
                "kind": "Entity",
                "name": "ACME HOLDINGS LTD",
                "jurisdiction": None,
                "countries": None,
            },
        ]
        answers[:] = [[head], conns]
        with reasoning.collecting() as facts:
            out = tools.unwrapped(await tools.offshore_node("10054734"))
        links = [f for f in facts if f[0] == "offshore_link"]
        check_true(
            "recorded links keep direction; name-similarity guesses are not facts",
            links == [("offshore_link", ("icij:12000001", "OFFICER_OF", "icij:10054734"))]
            and ("created", ("icij:10054734", "2006-03-23")) in facts,
        )
        check_true(
            "incoming officer link",
            "<-[OFFICER_OF]- Officer 12000001: JANE DOE · shareholder of · from 2006-04-01" in out,
        )
        check_true("outgoing link", "-[SAME_NAME_AS]-> Entity 10000002" in out)
        check_true("weak links flagged", "name-similarity guesses" in out)
        check_true("type counts", "connections by type: OFFICER_OF 2, REGISTERED_ADDRESS 1" in out)
        check_true("node address", "address: 1 MAIN ST" in out)
        check_true("node params", calls[-1][1] == {"id": 10054734, "rel": None, "limit": 40})
        answers[:] = [[head], []]
        await tools.offshore_node(10054734, rel_type="officer_of")
        check_true("rel type normalised", calls[-1][1]["rel"] == "OFFICER_OF")
        check_true(
            "rel type validated",
            isinstance(
                await tools.offshore_node(1, rel_type="X) DETACH DELETE n //"), tools.Failure
            ),
        )
        check_true(
            "id must be numeric", isinstance(await tools.offshore_node("abc"), tools.Failure)
        )
        answers[:] = [[]]
        out = await tools.offshore_node(99)
        check_true("unknown node", isinstance(out, tools.Failure) and out.outcome == "empty")

        answers[:] = [
            [
                {
                    "nodes": [
                        {"id": 1, "kind": "Officer", "name": "JANE DOE"},
                        {"id": 2, "kind": "Entity", "name": "ACME"},
                        {"id": 3, "kind": "Address", "name": "1 MAIN ST"},
                    ],
                    "rels": ["OFFICER_OF", "REGISTERED_ADDRESS"],
                }
            ]
        ]
        out = tools.unwrapped(await tools.offshore_path(1, 3, max_hops=99))
        cypher, params = calls[-1]
        check_true("hops capped at 6", "[*..6]" in cypher)
        check_true("name matches excluded by default", "SAME_NAME_AS" in params["weak"])
        check_true(
            "chain",
            "Shortest chain between 1 and 3: 2 links." in out
            and "-[OFFICER_OF]- Entity 2 ACME" in out,
        )
        check_true("shared-hub caveat", "not that the ends are related" in out)
        answers[:] = [[]]
        out = tools.unwrapped(await tools.offshore_path(1, 3, name_matches=True))
        check_true("no path", calls[-1][1]["weak"] == [] and "No chain of at most 4" in out)

        check_true("contractors tool offered", "offshore_contractors" in names)
        answers[:] = [
            [
                {
                    "id": 900000001,
                    "name": "ACME CORP",
                    "uei": "U1",
                    "amount": 5e8,
                    "link": "family",
                    "total": 4,
                    "hits": [
                        {
                            "method": "ultimate",
                            "parent": "ACME CORP (LEI L1)",
                            "child": "ACME BVI LTD (LEI L2, VG)",
                            "oid": 10000001,
                            "okind": "Entity",
                            "oname": "ACME BVI LTD",
                            "ojur": "British Virgin Islands",
                            "osource": "Panama Papers",
                        }
                    ],
                },
                {
                    "id": 900000002,
                    "name": "BETA LLC",
                    "uei": None,
                    "amount": 1e6,
                    "link": "direct",
                    "total": 1,
                    "hits": [
                        {
                            "method": "normalized-name",
                            "tier": "medium",
                            "parent": None,
                            "child": None,
                            "oid": 12000009,
                            "okind": "Officer",
                            "oname": "BETA LTD",
                            "ojur": None,
                            "osource": "Paradise Papers",
                        }
                    ],
                },
            ]
        ]
        with reasoning.collecting() as facts:
            out = tools.unwrapped(await tools.offshore_contractors(name=" Acme ", link="any"))
        check_true(
            "contractor matches recorded as facts with their tier",
            ("leak_match", ("uei:U1", "icij:10000001", "family")) in facts
            and ("leak_match", ("icij:900000002", "icij:12000009", "medium")) in facts
            and ("offshore_record", ("icij:12000009", "Officer", "Paradise Papers")) in facts,
        )
        cypher, params = calls[-1]
        check_true(
            "both link kinds", params == {"name": "acme", "limit": 20} and " UNION " in cypher
        )
        check_true("contractor row", "ACME CORP · UEI U1 · $500,000,000 in contracts" in out)
        check_true(
            "family chain",
            "GLEIF parent ACME CORP (LEI L1) <-[ultimate parent of]- ACME BVI LTD (LEI L2, VG)"
            in out,
        )
        check_true(
            "direct match with tier", "medium normalized-name = Officer 12000009 BETA LTD" in out
        )
        check_true(
            "family tier, scoped CALL", "strong: GLEIF parent" in out and "CALL () {" in cypher
        )
        check_true("lead caveat", "leads to check, not findings" in out)
        answers[:] = [[]]
        await tools.offshore_contractors(link="family")
        check_true("family only", " UNION " not in calls[-1][0] and calls[-1][1]["name"] is None)
        check_true(
            "bad link", isinstance(await tools.offshore_contractors(link="x"), tools.Failure)
        )

    raise SystemExit(summary())


asyncio.run(main())
