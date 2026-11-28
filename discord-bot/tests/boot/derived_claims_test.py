"""Derived claims: a count of trades meeting a qualifier, a sum over awards or filings, the
change between two closes. Each is computed at check time from the recorded facts and added
to the model as a fact derived from them, so it is proved or contradicted with the parts named,
goes stale with them, and is decided by the solver together with the sentence's own literal.
Also: an assessment the sentence does not make is ignored, not a reason to drop the claim."""

from __future__ import annotations

from _check import check, summary  # noqa: E402

import sys
import time

from app import reasoning


S1 = "S1 quiver_data(dataset=congress_trading)"
S2 = "S2 quiver_data(dataset=daily_prices)"
S3 = "S3 quiver_data(dataset=gov_contract_awards)"
S4 = "S4 quiver_data(dataset=lobbying)"
FACTS = [
    ("stock_trade", ("Nancy Pelosi", "NVDA", "buy", "2024-03-05", "$1,001 - $15,000"), S1),
    ("stock_trade", ("Nancy Pelosi", "NVDA", "sell", "2024-06-20", "$1,001 - $15,000"), S1),
    ("stock_trade", ("Nancy Pelosi", "NVDA", "buy", "2024-11-02", "$1,001 - $15,000"), S1),
    ("stock_trade", ("Nancy Pelosi", "AAPL", "buy", "2024-04-01", "$1,001 - $15,000"), S1),
    ("stock_trade", ("Nancy Pelosi", "MSFT", "sell", "2023-12-30", "$1,001 - $15,000"), S1),
    ("alias", ("Nancy Pelosi", "Pelosi"), S1),
    ("alias", ("Nancy Pelosi", "Rep. Pelosi"), S1),
    ("alias", ("NVDA", "$NVDA"), S1),
    ("member_trade_count", ("Nancy Pelosi", 241), S1),
    ("close_price", ("NVDA", "2024-03-01", 100.0), S2),
    ("close_price", ("NVDA", "2024-06-28", 105.6), S2),
    ("contract_action", ("LMT", "DoD", 1500000.0, "2024-02-10"), S3),
    ("contract_action", ("LMT", "DoD", 2011347.95, "2024-07-19"), S3),
    ("contract_action", ("LMT", "NASA", -100000.0, "2024-09-01"), S3),
    ("contract_quarter", ("LMT", "2023-01-01", 3.0e8), S3),
    ("contract_quarter", ("LMT", "2023-04-01", 2.0e8), S3),
    ("contract_quarter", ("LMT", "2023-07-01", 2.5e8), S3),
    ("contract_quarter", ("LMT", "2023-10-01", 2.6e8), S3),
    ("lobbying_spend", ("Caterpillar Inc", "DUBERSTEIN", 100000.0, "2024-01-20"), S4),
    ("lobbying_spend", ("Caterpillar Inc", "DUBERSTEIN", 120000.0, "2024-04-20"), S4),
    ("lobbying_spend", ("Caterpillar Inc", "AKIN GUMP", 80000.0, "2023-11-01"), S4),
    # In-house lobbying: the client is its own registrant.
    ("lobbying_spend", ("Olin Corporation", "OLIN CORPORATION", 500000.0, "2024-02-01"), S4),
    ("lobbying_spend", ("Olin Corporation", "OLIN CORPORATION", 496000.0, "2024-05-01"), S4),
]


def claim(sentence, pred, args, **kw):
    return reasoning.Claim(sentence=sentence, predicate=pred, args=args, **kw)


def verdicts(research, cases, **kw):
    results = reasoning.check(research, [claim(*c) for c in cases], **kw)
    return [r.verdict for r in results], results


def main() -> int:
    print("derived claims\n")
    research = reasoning.Research(list(FACTS))

    got, results = verdicts(
        research,
        [
            (
                "Pelosi made 3 NVDA trades in 2024.",
                "trades_count",
                ["Pelosi", "NVDA", None, "2024", "2024", 3],
            ),
            (
                "Rep. Pelosi made 4 trades in 2024.",
                "trades_count",
                ["Rep. Pelosi", None, None, "2024", "2024", 4],
            ),
            (
                "Rep. Pelosi made 5 trades in 2024.",
                "trades_count",
                ["Rep. Pelosi", None, None, "2024", "2024", 5],
            ),
            (
                "Pelosi bought $NVDA 2 times in 2024.",
                "trades_count",
                ["Pelosi", "$NVDA", "bought", "2024", "2024", 2],
            ),
            (
                "Pelosi made 3 trades between March 1, 2024 and June 30, 2024.",
                "trades_count",
                ["Pelosi", None, None, "2024-03-01", "2024-06-30", 3],
            ),
            (
                "Pelosi made 9 TSLA trades in 2024.",
                "trades_count",
                ["Pelosi", "TSLA", None, "2024", "2024", 9],
            ),
        ],
    )
    check(
        "1. a count over a ticker and year, the aliases resolving; the right count proved, a "
        "larger one only bounded (the trades seen are a floor); a side; a day window; no "
        "matching trades is unsupported",
        got,
        ["proved", "proved", "consistent_with_bound", "proved", "proved", "unsupported"],
    )
    check(
        "1b. the because names the count's premises and the derivation",
        "via count over 3 stock_trade fact(s)" in results[0].because and S1 in results[0].because,
        True,
    )
    check(
        "1c. a bounded total cites the floor and its sources",
        "at least 4 across the 4 records" in results[2].because and S1 in results[2].because,
        True,
    )

    got, results = verdicts(
        research,
        [
            (
                "Pelosi has about 240 trades on record.",
                "trades_count",
                ["Pelosi", None, None, None, None, 240],
            )
        ],
    )
    check(
        "2. a trade count with no ticker, side or period is the provider's count",
        (got, results[0].because.startswith("as member_trade_count:")),
        (["proved"], True),
    )

    got, results = verdicts(
        research,
        [
            (
                "NVDA rose 5.6% between March 1, 2024 and June 28, 2024.",
                "price_change",
                ["NVDA", "2024-03-01", "2024-06-28", 0.056],
            ),
            (
                "NVDA fell 5.6% between March 1, 2024 and June 28, 2024.",
                "price_change",
                ["NVDA", "2024-03-01", "2024-06-28", -0.056],
            ),
            (
                "NVDA gained about 6% from March 1, 2024 to June 28, 2024.",
                "price_change",
                ["NVDA", "2024-03-01", "2024-06-28", 0.06],
            ),
            (
                "NVDA rose 12% between March 1, 2024 and June 28, 2024.",
                "price_change",
                ["NVDA", "2024-03-01", "2024-06-28", 0.12],
            ),
            (
                "NVDA rose 5.6% between March 2024 and June 2024.",
                "price_change",
                ["NVDA", "2024-03", "2024-06", 0.056],
            ),
        ],
    )
    check(
        "3. a change between two closes: the move proved, the opposite direction and a wrong "
        "size contradicted, a rounded 'about' proved; month-only dates give no pair",
        got,
        ["proved", "contradicted", "proved", "contradicted", "unsupported"],
    )

    got, results = verdicts(
        research,
        [
            (
                "Over 2024, LMT took in about $3.4M in federal contract awards.",
                "contract_sum",
                ["LMT", "2024", "2024", 3.4e6],
            ),
            (
                "Over 2024, LMT took in $3,411,348 in federal contract awards.",
                "contract_sum",
                ["LMT", "2024", "2024", 3411348],
            ),
            (
                "Over 2024, LMT took in $5.1M in federal contract awards.",
                "contract_sum",
                ["LMT", "2024", "2024", 5.1e6],
            ),
            (
                "Across 2023, LMT's federal contracts came to $1.01 billion.",
                "contract_sum",
                ["LMT", "2023", "2023", 1.01e9],
            ),
            (
                "Across 2023, LMT's federal contracts came to $1.5 billion.",
                "contract_sum",
                ["LMT", "2023", "2023", 1.5e9],
            ),
        ],
    )
    check(
        "4. a sum over awards (a de-obligation counted negative): rounded and exact proved, "
        "a different total over award rows only bounded; with no awards in the period, the "
        "provider's whole-quarter totals are summed, complete, so a wrong total is contradicted",
        got,
        ["proved", "proved", "consistent_with_bound", "proved", "contradicted"],
    )
    check(
        "4b. the quarter fallback says so",
        "sum over 4 contract_quarter fact(s)" in results[3].because,
        True,
    )

    got, results = verdicts(
        research,
        [
            (
                "Over 2024, Caterpillar reported $220,000 in lobbying.",
                "lobbying_sum",
                ["Caterpillar", "2024", "2024", 220000],
            ),
            (
                "Since 2023, Caterpillar reported $300,000 in lobbying.",
                "lobbying_sum",
                ["Caterpillar", "2023", None, 300000],
            ),
            (
                "Since 2023, Caterpillar reported $400,000 in lobbying.",
                "lobbying_sum",
                ["Caterpillar", "2023", None, 400000],
            ),
            (
                "Over 2022, Caterpillar reported $400,000 in lobbying.",
                "lobbying_sum",
                ["Caterpillar", "2022", "2022", 400000],
            ),
        ],
    )
    check(
        "5. a sum over filings, an open-ended 'since' (a larger total with no coverage fact "
        "only bounded), and an empty period",
        got,
        ["proved", "proved", "consistent_with_bound", "unsupported"],
    )

    got, results = verdicts(
        research,
        [
            (
                "As of the 2024 filing, Caterpillar disclosed $100,000 in lobbying through Duberstein.",
                "lobbying_sum",
                ["Caterpillar", "2024", "2024", 100000],
            ),
            (
                "As of the 2024 filing, Caterpillar disclosed $150,000 in lobbying through Duberstein.",
                "lobbying_sum",
                ["Caterpillar", "2024", "2024", 150000],
            ),
        ],
    )
    got2, _ = verdicts(
        research,
        [
            (
                "Over 2024, Olin Corporation reported spending $996,000 on lobbying.",
                "lobbying_sum",
                ["Olin Corporation", "2024", "2024", 996000],
            )
        ],
    )
    check("5c. ...but a company that lobbies in house is not its own filing line", got2, ["proved"])
    check(
        "5b. a lobbying total that names a registrant firm on file is one filing line",
        (got, results[0].because.startswith("as lobbying_spend:")),
        (["proved", "unsupported"], True),
    )

    # Staleness: a dated derivation is not about now; an undated present-tense one is.
    aged = reasoning.Research(list(FACTS))
    aged.observed = {S1: reasoning.instant(time.time() - 3 * 86400)}
    aged.window = {S1: 24.0}
    got, _ = verdicts(
        aged,
        [
            (
                "Pelosi made 3 NVDA trades in 2024.",
                "trades_count",
                ["Pelosi", "NVDA", None, "2024", "2024", 3],
            ),
            (
                "Pelosi has 3 NVDA trades on record.",
                "trades_count",
                ["Pelosi", "NVDA", None, None, None, 3],
            ),
        ],
    )
    check(
        "6. a dated count stays proved on aged data; an undated present-tense one is stale",
        got,
        ["proved", "stale"],
    )

    # An assessment the sentence does not make: judged as the assertion it is.
    results = reasoning.check(
        research,
        [
            claim(
                "Previously, Rep. Pelosi was credited with 13 stock trades.",
                "member_trade_count",
                ["Rep. Pelosi", 13],
                assessment="contradicted",
            ),
            claim(
                "Previously, Rep. Pelosi was credited with 241 stock trades.",
                "member_trade_count",
                ["Rep. Pelosi", 241],
                assessment="contradicted",
            ),
            claim(
                "The claim that Pelosi has 13 trades is contradicted by the data.",
                "member_trade_count",
                ["Pelosi", 13],
                assessment="contradicted",
            ),
        ],
    )
    check(
        "7. an assessment the sentence does not assert is ignored: the wrong count is "
        "contradicted, the right one proved; a real assessment still judges its target",
        [r.verdict for r in results],
        ["contradicted", "proved", "proved"],
    )
    check(
        "7b. ...and the because says so",
        results[0].because.startswith("assessment ignored"),
        True,
    )

    got, results = verdicts(
        research,
        [
            (
                "Pelosi made between 2 and 4 NVDA trades in 2024.",
                "trades_count",
                ["Pelosi", "NVDA", None, "2024", "2024", "2-4"],
            ),
            (
                "Pelosi made 5 to 8 NVDA trades in 2024.",
                "trades_count",
                ["Pelosi", "NVDA", None, "2024", "2024", "5-8"],
            ),
            ("Pelosi has 200–250 trades on record.", "member_trade_count", ["Pelosi", "200-250"]),
            (
                "Over 2024, LMT took in $3M to $4M in federal contract awards.",
                "contract_sum",
                ["LMT", "2024", "2024", "3M-4M"],
            ),
        ],
    )
    check(
        "9. a range in the number slot: the recorded or derived value inside it is proved, a "
        "range above a floor only bounded",
        got,
        ["proved", "consistent_with_bound", "proved", "proved"],
    )

    # Rule-linked observability: every verdict names the verdict rule that decided it and the
    # derivation and sources of the fact it rests on.
    results = reasoning.check(
        research,
        [
            claim(
                "Pelosi made 3 NVDA trades in 2024.",
                "trades_count",
                ["Pelosi", "NVDA", None, "2024", "2024", 3],
            ),
            claim(
                "Rep. Pelosi made 5 trades in 2024.",
                "trades_count",
                ["Rep. Pelosi", None, None, "2024", "2024", 5],
            ),
            claim(
                "Pelosi made 9 TSLA trades in 2024.",
                "trades_count",
                ["Pelosi", "TSLA", None, "2024", "2024", 9],
            ),
        ],
    )
    check(
        "10. a proved claim carries the verdict rule, its derivation and its sources",
        (results[0].rule, results[0].derived_by, results[0].sources),
        ("something on file supports the claim", ("count over 3 stock_trade fact(s)",), (S1,)),
    )
    check(
        "10b. a bounded claim names the derivation and sources; an unsupported one names the rule alone",
        (
            results[1].rule,
            results[1].derived_by,
            results[1].sources,
            results[2].rule,
            results[2].sources,
        ),
        (
            "a derivation judged the claim, but neither proves nor refutes it: the total seen is a bound",
            ("count over 4 stock_trade fact(s)",),
            (S1,),
            "nothing recorded meets the claim or opposes it",
            (),
        ),
    )

    # The vocabulary: the derived predicates are claimable, in the markets domain, and the
    # translation prompt describes them.
    check(
        "8. derived predicates are claimable and the prompt names them",
        all(p in reasoning.CLAIMABLE and p in reasoning.EXTRACT_SYSTEM for p in reasoning.DERIVED),
        True,
    )

    return summary()


if __name__ == "__main__":
    sys.exit(main())
