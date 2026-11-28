"""quiver_data: dataset routing, ticker history, limits, and plan refusals, offline."""

from _check import check_true, expect, summary  # noqa: E402

import asyncio
import tempfile
from pathlib import Path
from unittest.mock import patch

import httpx

from app import tools, upstream_cache
from app.config import settings

tmp = tempfile.TemporaryDirectory()

seen: list[httpx.Request] = []


# A Hobbyist key: Tier 1 answers, every other tier is refused.
_ABOVE = {
    (q.live or q.by_ticker.format(ticker="AAPL"))
    for q in tools._QUIVER_DATASETS.values()
    if q.tier != "Tier 1"
}


def handler(request: httpx.Request) -> httpx.Response:
    seen.append(request)
    path = request.url.path
    if path.removeprefix("/beta/") in _ABOVE:
        return httpx.Response(403, json={"detail": "Upgrade your subscription plan"})
    if path.endswith("/historical/dailyprices/AAPL"):
        return httpx.Response(200, json=[{"Date": "2026-10-27", "Close": 1.0}])
    if path.endswith("/live/congresstrading"):
        rows = [{"Ticker": "AAPL" if i % 2 else "HD", "Amount": str(i)} for i in range(60)]
        return httpx.Response(200, json=rows)
    if path.endswith("/historical/congresstrading/AAPL"):
        return httpx.Response(200, json=[{"Ticker": "AAPL", "Amount": "7"}])
    if path.endswith("/live/flights"):
        return httpx.Response(200, json=[{"Ticker": "HD"}, {"Ticker": "AAPL"}, {"Ticker": "HD"}])
    if path.endswith("/live/offexchange") or "insiders" in path:
        return httpx.Response(403, json={"detail": "Upgrade your subscription plan"})
    if path.endswith("/live/lobbying"):
        return httpx.Response(200, json=[])
    if path.endswith("/bulk/trumpstocktrades"):
        rows = [
            {
                "Ticker": "MRNA",
                "Company": "MODERNA INC",
                "Transaction": "Purchase",
                "Amount": "$1,001 - $15,000",
                "Filed": "2026-10-08",
                "Traded": "2026-08-28 00:00:00",
            },
            {
                "Ticker": "AAPL",
                "Company": "APPLE",
                "Transaction": "Sale",
                "Amount": "$15,001 - $50,000",
                "Filed": "2026-10-08",
                "Traded": "2026-08-20 00:00:00",
            },
        ]
        return httpx.Response(200, json=rows)
    if path.endswith("/live/bill_summaries"):
        q = request.url.params.get("query", "")
        rows = (
            [
                {
                    "title": "Tax relief for working families",
                    "congress": 119,
                    "number": "1156",
                    "billType": "HRES",
                    "summary": "<p>Expresses support.</p>",
                    "lastAction": "Introduced in House",
                    "lastActionDate": "2026-10-15",
                }
            ]
            if q == "tax relief"
            else []
        )
        return httpx.Response(200, json=rows)
    if path.endswith("/live/legislation"):
        return httpx.Response(200, json=[{"bill": "A bill", "billID": "S.3577", "congress": "119"}])
    return httpx.Response(404, text="<html>Not Found</html>")


client = httpx.AsyncClient(
    transport=httpx.MockTransport(handler), base_url="https://api.quiverquant.com/beta/"
)


async def main():
    pass
    with patch.object(settings, "quiverquant_api_key", ""):
        expect("not configured" in await tools.quiver_data("congress_trading"))

    with (
        patch.object(settings, "quiverquant_api_key", "k-test"),
        patch.object(settings, "upstream_cache_path", str(Path(tmp.name) / "c.db")),
        patch.object(tools, "_quiver", client),
    ):
        tiers = await tools.quiver_probe("k-test", force=True)
        check_true(tiers, tiers["Tier 1"] is True and tiers["Tier 2"] is False)
        offered = tools.quiver_offered("k-test")
        check_true(offered, "congress_trading" in offered and "insiders" not in offered)
        expect({"revolving_door", "daily_prices", "polymarket_trades"} <= set(offered))
        check_true(offered, {"trump_trades", "legislation", "bill_summaries"} <= set(offered))

        # Trump trades: one page of 200 asked for, filtered by ticker here.
        out = await tools.quiver_data("trump_trades", ticker="aapl")
        check_true(seen[-1].url, seen[-1].url.path.endswith("/bulk/trumpstocktrades"))
        check_true(seen[-1].url, seen[-1].url.params["page_size"] == "200")
        check_true(out[:300], '"AAPL"' in out and '"MRNA"' not in out)
        # Bill summaries take the keyword; the keyword travels as `query`, with the page
        # size and summary length; a dataset with no search refuses the keyword.
        out = await tools.quiver_data("bill_summaries", query="  tax   relief ")
        q = seen[-1].url.params
        check_true(
            q, (q["query"], q["page_size"], q["summary_limit"]) == ("tax relief", "200", "600")
        )
        check_true(out[:300], "Tax relief for working families" in out)
        out = await tools.quiver_data("bill_summaries", query="nothing")
        check_true(out, isinstance(out, tools.Failure) and out.outcome == "empty")
        check_true(out, "filter is literal" in str(out) and "ONE word" in str(out))
        out = await tools.quiver_data("congress_trading", query="tax")
        check_true(out, isinstance(out, tools.Failure) and out.outcome == "invalid")

        out = await tools.quiver_data("congress_trading")
        expect(seen[-1].headers["authorization"] == "Bearer k-test")
        check_true(out[:300], "60 rows, showing 25" in out and out.count('"Amount"') == 25)
        expect("GET https://api.quiverquant.com/beta/live/congresstrading" in out)

        # The second identical call is served from the cache and says so.
        n = len(seen)
        out = await tools.quiver_data("congress_trading", limit=3)
        check_true(out[:200], len(seen) == n and "· age " in out and "showing 3" in out)
        expect("stale" not in out.split("\n\n", 1)[0])
        out = await tools.quiver_data("congress_trading", limit=3, fresh=True)
        expect(len(seen) == n + 1 and "· age " not in out.split("\n\n", 1)[0])
        expect(upstream_cache.counters[("quiver_data", "hit")] >= 1)

        out = await tools.quiver_data("congress_trading", ticker="aapl", limit=5)
        check_true(seen[-1].url, seen[-1].url.path.endswith("/historical/congresstrading/AAPL"))
        expect("1 rows, showing 1" in out)

        # No per-ticker history for this set: the live rows are filtered here.
        out = await tools.quiver_data("flights", ticker="HD", limit=500)
        expect(seen[-1].url.path.endswith("/live/flights"))
        expect("2 rows, showing 2" in out and "AAPL" not in out.split("\n\n", 1)[1])

        out = await tools.quiver_data("congress_trading", ticker="not a ticker")
        expect(isinstance(out, tools.Failure) and out.outcome == "invalid")
        out = await tools.quiver_data("insiders")
        check_true(out, isinstance(out, tools.Failure) and out.outcome == "unavailable")
        expect("not in this key's plan (Tier 2)" in out)
        out = await tools.quiver_data("no_such_set")
        expect(isinstance(out, tools.Failure) and "Unknown dataset" in out)
        # A per-company set without a ticker is refused before any request.
        n = len(seen)
        out = await tools.quiver_data("daily_prices")
        expect(isinstance(out, tools.Failure) and "pass a ticker" in out and len(seen) == n)
        out = await tools.quiver_data("daily_prices", ticker="AAPL")
        expect(seen[-1].url.path.endswith("/historical/dailyprices/AAPL") and "1 rows" in out)
        out = await tools.quiver_data("off_exchange")
        check_true(out, isinstance(out, tools.Failure) and out.outcome == "unavailable")
        expect("subscription" in out)
        check_true("a refused set is dropped alone", "off_exchange" not in tools.quiver_offered())
        expect("congress_trading" in tools.quiver_offered())
        out = await tools.quiver_data("lobbying")
        expect(isinstance(out, tools.Failure) and out.outcome == "empty")

    # The tool is offered only with a key, at operator and above.
    with patch.object(settings, "quiverquant_api_key", ""):
        expect("quiver_data" not in [t["function"]["name"] for t in tools.build_tools("admin")])
    with patch.object(settings, "quiverquant_api_key", "k"):
        names = [t["function"]["name"] for t in tools.build_tools("operator")]
        expect("quiver_data" in names)
        expect("quiver_data" not in [t["function"]["name"] for t in tools.build_tools("reader")])
        spec = next(t for t in tools.build_tools("admin") if t["function"]["name"] == "quiver_data")
        enum = spec["function"]["parameters"]["properties"]["dataset"]["enum"]
        # The schema lists every dataset: whose key runs the call, and so which tiers it
        # reaches, is known only at call time (docs/byok.md); a refused set is still dropped.
        check_true(enum, enum == tools.quiver_offered() and "insiders" in enum)


def merged_quiver_top():
    """Folded in from quiver_top_test.py: quiver_top: ranking over the whole set, date windows, groups, duplicates, refusals."""
    print("\n── quiver_top_test ──")
    from _check import check_true  # noqa: E402

    import asyncio
    import tempfile
    from pathlib import Path
    from unittest.mock import patch

    import httpx

    from app import tools
    from app.config import settings

    tmp = tempfile.TemporaryDirectory()

    LOBBYING = [
        # Newest first, as Quiver serves it; the largest amount is NOT the newest row.
        {
            "Date": "2026-10-11",
            "Amount": "80000.0",
            "Client": "SAIC",
            "Registrant": "H&K",
            "Ticker": "SAIC",
            "Issue": "Veterans",
        },
        {
            "Date": "2026-10-10",
            "Amount": "1000000.0",
            "Client": "CARNIVAL",
            "Registrant": "A",
            "Ticker": "CCL",
            "Issue": "Travel",
        },
        {
            "Date": "2026-10-10",
            "Amount": "1000000.0",
            "Client": "CARNIVAL",
            "Registrant": "A",
            "Ticker": "CCL",
            "Issue": "Travel",
        },
        {
            "Date": "2026-10-09",
            "Amount": "250000.0",
            "Client": "CARNIVAL",
            "Registrant": "B",
            "Ticker": "CCL",
            "Issue": "Health",
        },
        {
            "Date": "2026-10-08",
            "Amount": None,
            "Client": "NOAMT",
            "Registrant": "C",
            "Ticker": "X",
            "Issue": "Tax",
        },
        {
            "Date": "2026-09-01",
            "Amount": "9000000.0",
            "Client": "OLD",
            "Registrant": "D",
            "Ticker": "OLD",
            "Issue": "Tax",
        },
    ]
    CONGRESS = [
        {
            "Representative": "A",
            "ReportDate": "2026-10-07",
            "TransactionDate": "2026-09-25",
            "Ticker": "MCD",
            "Transaction": "Sale",
            "Range": "$1,001 - $15,000",
            "Amount": "1001.0",
            "Party": "D",
            "House": "Representatives",
        },
        {
            "Representative": "B",
            "ReportDate": "2026-10-06",
            "TransactionDate": "2026-10-01",
            "Ticker": "BRK.B",
            "Transaction": "Purchase",
            "Range": "$100,001 - $250,000",
            "Amount": "100001.0",
            "Party": "R",
            "House": "Senate",
        },
    ]
    CONTRACTS = [
        {"Ticker": "INVE", "Amount": "122589.87", "Qtr": 1, "Year": 2023},
        {"Ticker": "GWRS", "Amount": "50000.0", "Qtr": 3, "Year": 2025},
    ]
    OFFEX = [
        {
            "Ticker": "OFAL",
            "Date": "2026-10-09",
            "OTC_Short": 104558853,
            "OTC_Total": 190618890,
            "DPI": 0.548,
        },
        {"Ticker": "ZKP", "Date": "2026-10-09", "OTC_Short": 1, "OTC_Total": 1, "DPI": 1.0},
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        for suffix, rows in (
            ("/live/lobbying", LOBBYING),
            ("/live/congresstrading", CONGRESS),
            ("/live/govcontracts", CONTRACTS),
            ("/live/offexchange", OFFEX),
        ):
            if path.endswith(suffix):
                return httpx.Response(200, json=rows)
        return httpx.Response(404)

    client = httpx.AsyncClient(
        transport=httpx.MockTransport(handler), base_url="https://api.quiverquant.com/beta/"
    )

    async def main():
        with (
            patch.object(settings, "quiverquant_api_key", "k-test"),
            patch.object(settings, "upstream_cache_path", str(Path(tmp.name) / "c.db")),
            patch.object(tools, "_quiver", client),
        ):
            out = await tools.quiver_top("lobbying", n=2, days=7)
            body = tools.unwrapped(out)
            check_true(
                "ranked by amount, not date",
                "1000000.0" in body and body.index("CARNIVAL") < body.index("250000"),
            )
            check_true(
                "the 7-day window ends at the newest row and drops older ones", "OLD" not in body
            )
            check_true(
                "identical rows are counted, not ranked twice", "1 exact duplicates removed" in body
            )
            check_true("rows lacking the metric are reported", "1 with no Amount" in body)
            check_true("window is stated", "Date 2026-10-05..2026-10-11" in body)
            check_true("scan counts are stated", "6 rows scanned, 5 in window" in body)

            out = tools.unwrapped(await tools.quiver_top("lobbying", group_by="Client", days=7))
            check_true(
                "groups sum after de-duplication",
                '"CARNIVAL","sum(Amount)":1250000.0,"rows":2' in out,
            )

            out = tools.unwrapped(
                await tools.quiver_top(
                    "lobbying", group_by="Client", aggregate="count", since="2026-01-01"
                )
            )
            check_true("count aggregate", '"rank":1,"Client":"CARNIVAL","count(Amount)":2' in out)

            out = tools.unwrapped(
                await tools.quiver_top(
                    "congress_trading", date_field="TransactionDate", since="2026-09-30"
                )
            )
            check_true("window on transaction date", "BRK.B" in out and "MCD" not in out)
            check_true(
                "range caveat and the Range itself",
                "LOWER bound" in out and "$100,001 - $250,000" in out,
            )

            out = tools.unwrapped(
                await tools.quiver_top("congress_trading", contains={"Transaction": "purch"})
            )
            check_true("substring filter", "BRK.B" in out and "MCD" not in out)

            out = tools.unwrapped(await tools.quiver_top("gov_contracts", since="2025-01-01"))
            check_true(
                "quarter dates",
                "GWRS" in out and "INVE" not in out and '"Quarter":"2025-07-01"' in out,
            )

            out = tools.unwrapped(
                await tools.quiver_top("off_exchange", metric="DPI", order="asc", n=1)
            )
            check_true("other metrics, ascending", '"Ticker":"OFAL"' in out and "ZKP" not in out)

            out = tools.unwrapped(await tools.quiver_top("lobbying", min_value=500000, days=7))
            check_true("min_value", "SAIC" not in out and "CARNIVAL" in out)

            for bad, why in (
                ({"dataset": "flights"}, "does not rank"),
                ({"dataset": "lobbying", "metric": "Client"}, "cannot be ranked"),
                ({"dataset": "lobbying", "group_by": "Issue"}, "cannot be grouped"),
                ({"dataset": "lobbying", "since": "last week"}, "YYYY-MM-DD"),
                ({"dataset": "lobbying", "date_field": "TransactionDate"}, "no date field"),
            ):
                out = await tools.quiver_top(**bad)
                check_true(f"refuses {bad}", isinstance(out, tools.Failure) and why in out)
            out = await tools.quiver_top("lobbying", since="2030-01-01")
            check_true(
                "empty window says what was scanned",
                isinstance(out, tools.Failure) and "6 rows scanned" in out,
            )

        with patch.object(settings, "quiverquant_api_key", ""):
            check_true("unconfigured", "not configured" in await tools.quiver_top("lobbying"))

        return

    asyncio.run(main())


from _check import section as _section  # noqa: E402

_section(merged_quiver_top)
asyncio.run(main())
raise SystemExit(summary())
