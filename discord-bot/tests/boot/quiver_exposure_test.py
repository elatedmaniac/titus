"""quiver_exposure: one company's congressional trading, lobbying and federal contracts in
one call. Each section's whole-history totals are quiver_total facts, so a sentence quoting
them is proved (or contradicted) by the claim checker; a section that fails says why
without hiding the others. A 429 holds back its whole rate-limit group for as long as
Retry-After says, while cached answers in that group still serve."""

from __future__ import annotations

from _check import check, summary  # noqa: E402

import asyncio
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

import httpx

from app import evidence, quiver_evidence, reasoning, tools
from app.config import settings

calls: dict[str, int] = {}

TRADES = [
    {
        "Representative": "Jane Doe",
        "Ticker": "LMT",
        "Transaction": "Purchase",
        "TransactionDate": "2026-03-02",
        "Range": "$1,001 - $15,000",
        "Amount": "1001.0",
    },
    # The same disclosure twice (a report and its amendment): counted once.
    {
        "Representative": "Jane Doe",
        "Ticker": "LMT",
        "Transaction": "Purchase",
        "TransactionDate": "2026-03-02",
        "Range": "$1,001 - $15,000",
        "Amount": "1001.0",
    },
    {
        "Representative": "John Roe",
        "Ticker": "LMT",
        "Transaction": "Sale (Full)",
        "TransactionDate": "2026-05-20",
        "Range": "$15,001 - $50,000",
        "Amount": "15001.0",
    },
    # A second sale the same day in another band: a separate trade, counted by the tool
    # and by the checker alike (the band is in the stock_trade fact; 2026-11-14 LMT had
    # the checker at 167 against the tool's 171 without it).
    {
        "Representative": "John Roe",
        "Ticker": "LMT",
        "Transaction": "Sale (Full)",
        "TransactionDate": "2026-05-20",
        "Range": "$50,001 - $100,000",
        "Amount": "50001.0",
    },
]
LOBBYING = [
    {
        "Client": "Lockheed Martin",
        "Ticker": "LMT",
        "Registrant": "A",
        "Amount": "50000",
        "Date": "2026-01-10",
        "Issue": "Defense \n Budget/Appropriations",
    },
    # The same line again with its issues in another order (JPM, 2026-11-14): one line.
    {
        "Client": "Lockheed Martin",
        "Ticker": "LMT",
        "Registrant": "A",
        "Amount": "50000",
        "Date": "2026-01-10",
        "Issue": "Budget/Appropriations \n Defense",
    },
    {
        "Client": "Lockheed Martin",
        "Ticker": "LMT",
        "Registrant": "B",
        "Amount": "30000",
        "Date": "2026-04-20",
    },
]


def handler(request: httpx.Request) -> httpx.Response:
    path = request.url.path
    calls[path] = calls.get(path, 0) + 1
    if path.endswith("/historical/congresstrading/LMT"):
        return httpx.Response(200, json=TRADES)
    if path.endswith("/historical/lobbying/LMT"):
        return httpx.Response(200, json=LOBBYING)
    if path.endswith("/historical/govcontracts/LMT"):
        return httpx.Response(
            429,
            headers={"Retry-After": "30"},
            json={"detail": "Request was throttled. Expected available in 30 seconds."},
        )
    return httpx.Response(200, json=[])


async def main() -> int:
    print("quiver exposure\n")

    check("1. Retry-After in seconds", tools._retry_after("42"), 42.0)
    check("1b. ...absent: a minute", tools._retry_after(None), 60.0)
    later = time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime(time.time() + 120))
    check("1c. ...as an HTTP date", 100 < tools._retry_after(later) <= 121, True)
    check(
        "2. the three per-ticker histories share the 10/minute group",
        {
            tools._quiver_group(p)
            for p in (
                "historical/congresstrading/LMT",
                "historical/lobbying/LMT?page_size=5",
                "historical/govcontracts/LMT",
            )
        },
        {"10/minute"},
    )

    check(
        "2b. a quarterly span ends on its quarter's last day",
        (tools._span_end("Quarter", "2026-10-01"), tools._span_end("Quarter", "2024-01-01")),
        ("2026-12-31", "2024-03-31"),
    )
    check(
        "2c. lobbying repeats collapse, but lobbying gets no identity (its sums stay bounds)",
        (len(tools._distinct_rows("lobbying", LOBBYING)[0]), "lobbying" in tools._UNIDENTIFIED),
        (2, True),
    )
    perdue = [
        {
            "Senator": "David Perdue",
            "Ticker": "JPM",
            "Transaction": kind,
            "Date": "2020-04-14",
            "Range": "$15,001 - $50,000",
            "Amount": "15001.0",
        }
        for kind in ("Sale (Partial)", "Sale (Full)")
    ]
    check(
        "2e. two sales the tool counts as two are two facts (JPM, 2026-11-14)",
        len(
            {
                reasoning.canonical("stock_trade", tuple(quiver_evidence._trade(r).values()))
                for r in tools._distinct_rows("senate_trading", perdue)[0]
            }
        ),
        2,
    )
    fixed = reasoning.repair(
        [
            reasoning.Claim(
                sentence=s,
                predicate="trades_count",
                args=[member, "JPM", None, None, None, n],
            )
            for s, member, n in (
                ("421 trades in JPMorgan Chase (JPM).", "JPMorgan Chase (JPM)", 421),
                ("JPM saw 421 trades.", "JPM", 421),
                ("Kevin Hern bought JPM 16 times.", "Kevin Hern", 16),
            )
        ]
    )
    check(
        "2d. the company in a count's member slot is cleared; a member stays",
        [c.args[0] for c in fixed],
        [None, None, "Kevin Hern"],
    )

    tmp = tempfile.TemporaryDirectory()
    client = httpx.AsyncClient(
        transport=httpx.MockTransport(handler), base_url="https://api.quiverquant.com/beta/"
    )
    digest = tools._key_digest("k-test")
    with (
        patch.object(settings, "quiverquant_api_key", "k-test"),
        patch.object(settings, "upstream_cache_path", str(Path(tmp.name) / "c.db")),
        patch.object(tools, "_quiver", client),
        patch.dict(tools._quiver_tiers, {digest: {"Tier 1": True}}),
        patch.dict(tools._quiver_wait, {}, clear=True),
    ):
        mark = evidence.SINK.set([])
        try:
            with reasoning.collecting() as sink:
                out = await tools.quiver_exposure("lmt")
            # Every endpoint in the group waits now; the two answered ones serve from cache.
            again = await tools.quiver_exposure("LMT")
        finally:
            evidence.SINK.reset(mark)

        check(
            "3. one report: trading, lobbying, and the rate-limited contracts section",
            (
                "Political exposure of LMT" in out,
                "3 trades, disclosed at least $66,003" in out,
                "1 purchases, 2 sales, by 2 members" in out,
                "2 filing lines, $80,000" in out,
                "frees up in about 30 s" in out,
            ),
            (True, True, True, True, True),
        )
        check(
            "3b. ...wrapped as untrusted, not a failure",
            out.startswith("<untrusted_content>"),
            True,
        )
        check(
            "4. the 429 held its group: the second call sent nothing upstream",
            (
                calls.get("/beta/historical/govcontracts/LMT"),
                calls.get("/beta/historical/congresstrading/LMT"),
                "frees up in about" in again and "2 filing lines" in again,
            ),
            (1, 1, True),
        )

        totals = {f for f in sink if f[0] == "quiver_total"}
        lobby = reasoning.canonical(
            "quiver_total",
            ("lobbying", "LMT", "sum(Amount)", 80000, "2026-01-10", "2026-04-20"),
        )
        trades = reasoning.canonical(
            "quiver_total", ("congress_trading", "LMT", "count", 3, "2026-03-02", "2026-05-20")
        )
        check(
            "5. the whole-history totals are facts over the span they cover",
            (("quiver_total", lobby) in totals, ("quiver_total", trades) in totals),
            (True, True),
        )

        research = reasoning.Research([(p, a, "S1 quiver_exposure(ticker=LMT)") for p, a in sink])
        span = ["2026-01-10", "2026-04-20"]
        claims = [
            reasoning.Claim(
                sentence="Lockheed's lobbying on file totals $80,000.",
                predicate="quiver_total",
                args=["lobbying", "LMT", "sum(Amount)", "80000", *span],
            ),
            reasoning.Claim(
                sentence="Lockheed's lobbying on file totals $95,000.",
                predicate="quiver_total",
                args=["lobbying", "LMT", "sum(Amount)", "95000", *span],
            ),
        ]
        verdicts = [r.verdict for r in reasoning.check(research, claims)]
        # quiver_total has no single-valued argument (a total over one window must not
        # refute a sentence about another), so a wrong total is unsupported, which sends
        # the answer back for a retry like a contradiction does.
        check(
            "6. a quoted total is proved; a wrong one is not (unsupported, retried)",
            (verdicts, all(v in reasoning.RETRY_VERDICTS for v in verdicts[1:])),
            (["proved", "unsupported"], True),
        )

        # The shapes the claim translator writes for whole-history totals (seen live on
        # LMT, 2026-11-14): row-derived sums and counts, not quiver_total. They are proved
        # because quiver_exposure records every row's facts and a complete reach.
        derived = [
            reasoning.Claim(
                sentence="Lockheed Martin spent $80,000 on lobbying in all.",
                predicate="lobbying_sum",
                args=["Lockheed Martin", None, None, "80000"],
            ),
            reasoning.Claim(
                sentence="Members of Congress made 3 trades in LMT.",
                predicate="trades_count",
                args=[None, "LMT", None, None, None, "3"],
            ),
            reasoning.Claim(
                sentence="Jane Doe bought LMT once.",
                predicate="trades_count",
                args=["Jane Doe", "LMT", "buy", None, None, "1"],
            ),
            # The ticker in the client slot names the company (JPM, 2026-11-14).
            reasoning.Claim(
                sentence="LMT spent $80,000 on lobbying.",
                predicate="lobbying_sum",
                args=["LMT", None, None, "80000"],
            ),
            reasoning.Claim(
                sentence="John Roe sold LMT twice.",
                predicate="trades_count",
                args=["John Roe", "LMT", "sell", None, None, "2"],
            ),
        ]
        got = [(r.verdict, r.because) for r in reasoning.check(research, derived)]
        check(
            "8. whole-history sums and counts in the translator's own shapes are proved",
            [v if v == "proved" else (v, b) for v, b in got],
            ["proved", "proved", "proved", "proved", "proved"],
        )

        # Facts stored before stock_trade had its band (frozen eval seeds, saved research)
        # still count: the band reads as unstated.
        old = reasoning.Research(
            [
                ("stock_trade", ("Jane Doe", "LMT", "buy", "2026-03-02"), "S1 quiver_data"),
                ("stock_trade", ("John Roe", "LMT", "sell", "2026-04-02"), "S1 quiver_data"),
            ]
            + [
                (
                    "reach",
                    ("quiver", "stock_trade", "LMT", "2026-01-01", "2026-05-01", 2, 2),
                    "S1 quiver_data",
                )
            ]
        )
        check(
            "9. a stored four-argument trade fact still proves a count",
            [r.verdict for r in reasoning.check(old, derived[2:3])],
            ["proved"],
        )

    # Nothing on file anywhere: an empty answer, not three error sections.
    tools._quiver_wait.clear()
    with (
        patch.object(settings, "quiverquant_api_key", "k-test"),
        patch.object(settings, "upstream_cache_path", str(Path(tmp.name) / "c2.db")),
        patch.object(tools, "_quiver", client),
        patch.dict(tools._quiver_tiers, {digest: {"Tier 1": True}}),
    ):
        none = await tools.quiver_exposure("ZZZZ")
        bad = await tools.quiver_exposure("not a ticker")
    check("7. nothing on file is the empty outcome", getattr(none, "outcome", None), "empty")
    check("7b. a non-ticker is invalid", getattr(bad, "outcome", None), "invalid")
    return summary()


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
