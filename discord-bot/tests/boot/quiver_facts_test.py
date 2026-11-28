"""QuiverQuant rows become facts: each dataset family projects the fact its row states,
under its own contract, read into the claim vocabulary's kinds; the names a row carries
for its entities (a member's surname and title, $SYM, a lobbying client's company) are
alias facts; quiver_top's group totals are facts over the window they summed; and a
claim about a trade, written as answers write names, is proved or contradicted."""

from __future__ import annotations

from _check import check, summary  # noqa: E402

import asyncio
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import httpx

from _evidence import QUIVER_ROWS, collect
from app import evidence, reasoning, tools


def facts_of(dataset, rows):
    return collect(tools._quiver_facts, dataset, rows)


from app.config import settings


def handler(request: httpx.Request) -> httpx.Response:
    if "/historical/corporatedonors/" in request.url.path:
        # This endpoint alone answers with a paginated envelope.
        return httpx.Response(
            200,
            json={
                "data": [
                    {
                        "CandidateName": "REED, JOHN F.",
                        "TransactionAmount": 3000,
                        "TransactionDate": "2026-08-25",
                        "Ticker": "LMT",
                        "CommitteeName": "THE REED COMMITTEE",
                    }
                ],
                "pagination": {"page": 1, "page_size": 500, "total": 9324, "total_pages": 19},
            },
        )
    if request.url.path.endswith("/live/lobbying"):
        return httpx.Response(
            200,
            json=[
                {"Client": "Boeing", "Registrant": "A", "Amount": "50000", "Date": "2026-07-10"},
                {"Client": "Boeing", "Registrant": "B", "Amount": "30000", "Date": "2026-07-20"},
                {"Client": "Pfizer", "Registrant": "C", "Amount": "60000", "Date": "2026-07-15"},
            ],
        )
    return httpx.Response(200, json=[])


async def main() -> int:
    print("quiver facts\n")

    tmp = tempfile.TemporaryDirectory()
    client = httpx.AsyncClient(
        transport=httpx.MockTransport(handler), base_url="https://api.quiverquant.com/beta/"
    )
    receipts: list[evidence.Observation] = []
    with (
        patch.object(settings, "quiverquant_api_key", "k-test"),
        patch.object(settings, "upstream_cache_path", str(Path(tmp.name) / "c.db")),
        patch.object(tools, "_quiver", client),
        patch.dict(tools._quiver_tiers, {tools._key_digest("k-test"): {"Tier 1": True}}),
    ):
        mark = evidence.SINK.set(receipts)
        try:
            with reasoning.collecting() as sink:
                out = await tools.quiver_top("lobbying", metric="Amount", group_by="Client")
        finally:
            evidence.SINK.reset(mark)
    totals = sorted(f for f in sink if f[0] == "quiver_total")
    check("3. quiver_top grouped: one total per group", len(totals), 2)
    with (
        patch.object(settings, "quiverquant_api_key", "k-test"),
        patch.object(settings, "upstream_cache_path", str(Path(tmp.name) / "c.db")),
        patch.object(tools, "_quiver", client),
        patch.dict(tools._quiver_tiers, {tools._key_digest("k-test"): {"Tier 1": True}}),
    ):
        mark = evidence.SINK.set([])
        try:
            with reasoning.collecting() as sink2:
                donors = await tools.quiver_data("corporate_donors", ticker="LMT")
        finally:
            evidence.SINK.reset(mark)
    check(
        "3d. a paginated envelope is unwrapped, its page said, and its rows record facts",
        (
            "page 1 of 19; 9324 rows upstream" in donors,
            "1 rows, showing 1" in donors,
            ("pac_donation", ("LMT", "REED, JOHN F.", 3000.0, "2026-08-25")) in sink2,
        ),
        (True, True, True),
    )
    boeing = (
        "quiver_total",
        reasoning.canonical(
            "quiver_total", ("lobbying", "Boeing", "sum(Amount)", 80000, "2026-07-10", "2026-07-20")
        ),
    )
    check("3b. ...the Boeing total, over the span of the rows it summed", boeing in totals, True)
    check("3c. ...and the tool output is unchanged in shape", '"sum(Amount)":80000' in out, True)

    # The facts settle claims. A member may trade a ticker both ways in a day, so a trade is
    # not single-valued: the wrong side is unsupported, never contradicted. A close is.
    research = reasoning.Research(
        [
            (p, a, "S1 quiver_data(dataset=congress_trading)")
            for p, a in facts_of("congress_trading", [QUIVER_ROWS["congress_trading"][0]])[0]
        ]
        + [
            (p, a, "S2 quiver_data(dataset=daily_prices)")
            for p, a in facts_of("daily_prices", [QUIVER_ROWS["daily_prices"][0]])[0]
        ]
    )
    claims = [
        reasoning.Claim(
            sentence="Pelosi bought NVDA on 2026-09-12.",
            predicate="stock_trade",
            args=["Nancy Pelosi", "NVDA", "bought", "2026-09-12"],
        ),
        reasoning.Claim(
            sentence="Pelosi sold NVDA on 2026-09-12.",
            predicate="stock_trade",
            args=["Nancy Pelosi", "NVDA", "sold", "2026-09-12"],
        ),
        reasoning.Claim(
            sentence="AAPL closed at 231.50 on 2026-10-24.",
            predicate="close_price",
            args=["AAPL", "2026-10-24", "231.50"],
        ),
        reasoning.Claim(
            sentence="AAPL closed at 245 on 2026-10-24.",
            predicate="close_price",
            args=["AAPL", "2026-10-24", "245"],
        ),
        # The alias gap: the answer shortens the member and writes the symbol with a sign.
        reasoning.Claim(
            sentence="Rep. Pelosi bought $NVDA on 2026-09-12.",
            predicate="stock_trade",
            args=["Rep. Pelosi", "$NVDA", "bought", "2026-09-12"],
        ),
        reasoning.Claim(
            sentence="Pelosi sold $NVDA on 2026-09-12.",
            predicate="stock_trade",
            args=["Pelosi", "$NVDA", "sold", "2026-09-12"],
        ),
        reasoning.Claim(
            sentence="$AAPL closed at 231.50 on 2026-10-24.",
            predicate="close_price",
            args=["$AAPL", "2026-10-24", "231.50"],
        ),
    ]
    verdicts = [r.verdict for r in reasoning.check(research, claims)]
    check(
        "4. trade proved; the other side unsupported; close proved; a wrong close contradicted;"
        " the surname, title and $SYM forms resolve through the alias facts",
        verdicts,
        ["proved", "unsupported", "proved", "contradicted", "proved", "unsupported", "proved"],
    )

    return summary()


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
