"""Derived totals, phase 1 (docs/derived-totals-plan.md): a total computed from the rows the
tools saw refutes a claim only on positive evidence — a complete derivation the claim lies
outside, or a deduplicated floor the claim is below. Every other mismatch is
consistent_with_bound, which is reported but neither rewrites the draft nor sends the agent
back to its tools."""

from _check import check, summary  # noqa: E402

import os
from fractions import Fraction

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from app import agent, numeric, reasoning  # noqa: E402


def claim(sentence, pred, *args):
    return reasoning.Claim(sentence=sentence, predicate=pred, args=list(args))


def verdicts(facts, claims):
    research = reasoning.Research([(p, a, "S test") for p, a in facts])
    return reasoning.check(research, claims)


# ── exact comparison ──────────────────────────────────────────────────────────
F = Fraction
check("inside", numeric.compare((F(855_000), F(865_000)), F(860_000), F(860_000)), "inside")
check("disjoint", numeric.compare((F(495_000), F(505_000)), F(860_000), F(860_000)), "disjoint")
check("below floor", numeric.compare((F(495_000), F(505_000)), F(860_000), None), "below_floor")
check("overlap", numeric.compare((F(1_600_000), F(1_610_000)), F(860_000), None), "overlap")
check("at least", numeric.compare((F(900_000), None), F(860_000), None), "overlap")
check(
    "precision read from the sentence",
    numeric.interval("money", 860000.0, "The total was $860,000."),
    (F(859_999.5), F(860_000.5)),
)
check(
    "approximate widens to five percent",
    numeric.interval("money", 1_000_000.0, "about $1,000,000")[0],
    F(950_000),
)

# ── lobbying: LDA counts are exact, rows deduplicated per filing ─────────────
ROWS = [
    ("lobbying_spend", ("PHRMA", "FORBES-TATE", 80000.0, "2022-07-01")),
    ("lobbying_spend", ("PHRMA", "TARPLIN", 80000.0, "2022-07-01")),
    ("lobbying_spend", ("PHRMA", "WILLIAMS & JENSEN", 50000.0, "2022-04-01")),
]
IDENT_LDA = [("identity", ("lda", "lobbying_spend", "PhRMA"))]
PARTIAL = [("coverage", ("lda", "PhRMA", 3, 5))] + IDENT_LDA
WHOLE = [("coverage", ("lda", "PhRMA", 3, 3))] + IDENT_LDA


def lobbying(amount, sentence=None):
    text = sentence or f"PhRMA spent ${amount:,} on lobbying in 2022."
    return claim(text, "lobbying_sum", "PhRMA", "2022", "2022", amount)


got = verdicts(ROWS + PARTIAL, [lobbying(500_000), lobbying(100_000), lobbying(210_000)])
check(
    "partial search: above the floor bounded, below it contradicted, equal proved",
    [r.verdict for r in got],
    ["consistent_with_bound", "contradicted", "proved"],
)
check("the bounded total says what was seen", "at least 210,000" in got[0].because, True)
check("the floor refutation names the floor", "below the 210,000" in got[1].because, True)

got = verdicts(ROWS + WHOLE, [lobbying(500_000), lobbying(210_000)])
check(
    "complete search: a different total contradicted, the total proved",
    [r.verdict for r in got],
    ["contradicted", "proved"],
)
check("complete refutation says so", "every record on file" in got[0].because, True)

got = verdicts(ROWS, [lobbying(500_000)])
check("no coverage fact: never complete", got[0].verdict, "consistent_with_bound")
got = verdicts(ROWS + [("coverage", ("lda", "PhRMA", 3, 5))], [lobbying(100_000)])
check(
    "no identity fact (Quiver lobbying rows): below the floor is only bounded",
    got[0].verdict,
    "consistent_with_bound",
)

# ── trades: complete when the tool's reach fact covers the window ────────────
TRADES = [
    ("stock_trade", ("Nancy Pelosi", "NVDA", "buy", f"2024-0{i}-01", "$1,001 - $15,000"))
    for i in range(1, 6)
]
TRADE_CLAIMS = [
    claim("Pelosi bought NVDA 7 times in 2024.", "trades_count",
          "Nancy Pelosi", "NVDA", "buy", "2024", "2024", 7),
    claim("Pelosi bought NVDA 3 times in 2024.", "trades_count",
          "Nancy Pelosi", "NVDA", "buy", "2024", "2024", 3),
    claim("Pelosi bought NVDA 5 times in 2024.", "trades_count",
          "Nancy Pelosi", "NVDA", "buy", "2024", "2024", 5),
]  # fmt: skip
got = verdicts(TRADES, TRADE_CLAIMS)
# Below the floor is not refuted for trades: their rows carry no record id, so two
# disclosures of one trade cannot be told from one (phase 2).
check(
    "trades, no reach fact: above and below the rows seen bounded, equal proved",
    [r.verdict for r in got],
    ["consistent_with_bound", "consistent_with_bound", "proved"],
)
# The tool saw every NVDA trade back to 2023-11-01 (rows newest first): a 2024 total is
# complete, so a different count is refuted.
REACH_PAST = [("reach", ("quiver", "stock_trade", "NVDA", "2023-11-01", "2024-05-01", 5, 40))]
got = verdicts(TRADES + REACH_PAST, TRADE_CLAIMS)
check(
    "trades, reach back past the window: wrong counts contradicted",
    [r.verdict for r in got],
    ["contradicted", "contradicted", "proved"],
)
# The rows reach only to 2024-01-01 and older ones exist: the 2024 window is not covered.
REACH_SHORT = [("reach", ("quiver", "stock_trade", "NVDA", "2024-01-01", "2024-05-01", 5, 40))]
got = verdicts(TRADES + REACH_SHORT, TRADE_CLAIMS)
check(
    "trades, reach short of the window: still bounded",
    [r.verdict for r in got],
    ["consistent_with_bound", "consistent_with_bound", "proved"],
)
REACH_ALL = [("reach", ("quiver", "stock_trade", "all", "2024-01-01", "2024-05-01", 5, 5))]
got = verdicts(TRADES + REACH_ALL, TRADE_CLAIMS[:1])
check("trades, every row on file recorded: complete", got[0].verdict, "contradicted")
OTHER = [("reach", ("quiver", "stock_trade", "AAPL", "2023-01-01", "2024-05-01", 5, 5))]
got = verdicts(TRADES + OTHER, TRADE_CLAIMS[:1])
check("a reach fact for another ticker does not apply", got[0].verdict, "consistent_with_bound")

# ── phase 2: identity makes the floor hard, and an empty whole window is zero ─
IDENT_Q = [("identity", ("quiver", "stock_trade", "NVDA"))]
got = verdicts(TRADES + REACH_SHORT + IDENT_Q, TRADE_CLAIMS)
check(
    "trades one per record (identity fact): below the floor contradicted, above bounded",
    [r.verdict for r in got],
    ["consistent_with_bound", "contradicted", "proved"],
)
check("the refutation names the floor", "below the 5" in got[1].because, True)
got = verdicts(
    TRADES + REACH_SHORT + [("identity", ("quiver", "stock_trade", "AAPL"))], TRADE_CLAIMS[1:2]
)
check("an identity fact for another ticker does not apply", got[0].verdict, "consistent_with_bound")
EMPTY_CLAIMS = [
    claim("Pelosi bought NVDA 2 times in 2027.", "trades_count",
          "Nancy Pelosi", "NVDA", "buy", "2027", "2027", 2),
    claim("Pelosi bought NVDA 0 times in 2027.", "trades_count",
          "Nancy Pelosi", "NVDA", "buy", "2027", "2027", 0),
]  # fmt: skip
got = verdicts(TRADES + REACH_PAST, EMPTY_CLAIMS)
check(
    "a window the tool saw whole with no row in it: the total is zero",
    [r.verdict for r in got],
    ["contradicted", "proved"],
)
check("...and says so", "no record in this period" in got[0].because, True)
# The rows reach back only to 2024-01-01: a 2023 window was not seen whole, so its emptiness
# in the rows says nothing.
got = verdicts(
    TRADES + REACH_SHORT,
    [claim("Pelosi bought NVDA 2 times in 2023.", "trades_count",
           "Nancy Pelosi", "NVDA", "buy", "2023", "2023", 2)],
)  # fmt: skip
check("an empty window the tool did not see whole stays unknown", got[0].verdict, "unsupported")

# ── the tool's own report: totals the model quotes, and the reach fact behind them ──
from app import tools  # noqa: E402

ROWS_Q = [
    {"Representative": "Nancy Pelosi", "Ticker": "NVDA", "Transaction": "Purchase",
     "Amount": "1000001", "TransactionDate": "2024-05-01"},
    {"Representative": "Nancy Pelosi", "Ticker": "NVDA", "Transaction": "Purchase",
     "Amount": "250001", "TransactionDate": "2024-03-01"},
    {"Representative": "Ro Khanna", "Ticker": "NVDA", "Transaction": "Sale",
     "Amount": "1001", "TransactionDate": "2024-01-15"},
]  # fmt: skip
with reasoning.collecting() as facts:
    block = tools._quiver_totals("congress_trading", "NVDA", ROWS_Q, 40)
check(
    "the block names the span and that older rows exist",
    "2024-01-15 → 2024-05-01; 37 older rows on file are not shown" in block,
    True,
)
check("...and tells the model to quote, not add", tools.TOTALS_RULE in block, True)
check(
    "groups are counted with a disclosed floor",
    "- Nancy Pelosi · Purchase: 2 trades, disclosed at least $1,250,002" in block,
    True,
)
check(
    "the reach fact says the same",
    ("reach", ("quiver", "stock_trade", "NVDA", "2024-01-15", "2024-05-01", 3, 40)) in facts,
    True,
)
block = tools._quiver_totals("congress_trading", None, ROWS_Q, 3)
check("all rows on file: totals, not floors", "all 3 on file" in block, True)
check(
    "no dataset totals for bill text", tools._quiver_totals("bill_summaries", None, ROWS_Q, 3), ""
)
prices = [
    {"Ticker": "NVDA", "Date": "2024-06-03", "Close": "150"},
    {"Ticker": "NVDA", "Date": "2024-01-02", "Close": "100"},
]
check(
    "prices: the change is computed for the model",
    "+50.00%" in tools._quiver_totals("daily_prices", "NVDA", prices, 2),
    True,
)
check(
    "FEC: a short page proves the search saw everything",
    tools._fec_on_file([1, 2], 10, 2),
    (2, True),
)
check("FEC: a full page never does", tools._fec_on_file([1] * 10, 10, 10), (11, False))
kept, dropped = tools._distinct_rows("congress_trading", [ROWS_Q[0], dict(ROWS_Q[0]), ROWS_Q[1]])
check("a trade disclosed twice is one row", (len(kept), dropped), (2, 1))
_LINE = {"Client": "C", "Registrant": "R", "Amount": "5", "Date": "2026-01-01"}
check(
    "lobbying: an exact repeat collapses; a line differing in amount is kept",
    tools._distinct_rows("lobbying", [_LINE, dict(_LINE), {**_LINE, "Amount": "6"}])[1],
    1,
)
kept, dropped = tools._fec_distinct(
    [
        {"sub_id": "1", "a": 1},
        {"sub_id": "1", "a": 2},
        {"sub_id": "2", "memo_code": "X"},
        {"sub_id": "3"},
    ]
)
check(
    "FEC: repeated sub_id and memo entries dropped",
    ([r["sub_id"] for r in kept], dropped),
    (["1", "3"], 2),
)

GIFTS = [("fec_contribution", ("Ted Cruz for Senate", "Aisha Wahab", 5000.0, "2026-03-01"))]
got = verdicts(
    GIFTS,
    [
        claim("In 2026 Cruz's committee gave Wahab $6,000.", "contribution_sum",
              "Ted Cruz for Senate", "Aisha Wahab", "2026", "2026", 6000),
        claim("In 2026 Cruz's committee gave Wahab $5,000.", "contribution_sum",
              "Ted Cruz for Senate", "Aisha Wahab", "2026", "2026", 5000),
    ],
)  # fmt: skip
check(
    "FEC: approximate counts never make a total complete",
    [r.verdict for r in got],
    ["consistent_with_bound", "proved"],
)

# price_change is one ratio of two closes, not a population: it keeps the rival rule.
CLOSES = [
    ("close_price", ("NVDA", "2024-01-02", 100.0)),
    ("close_price", ("NVDA", "2024-06-03", 150.0)),
]
got = verdicts(
    CLOSES,
    [claim("NVDA rose 20% from 2024-01-02 to 2024-06-03.", "price_change",
           "NVDA", "2024-01-02", "2024-06-03", 0.2)],
)  # fmt: skip
check("price change still contradicted by its rival", got[0].verdict, "contradicted")

# ── what the agent does with them ─────────────────────────────────────────────
bounded = verdicts(ROWS + PARTIAL, [lobbying(500_000)])
check("a bounded total starts no feedback turn", agent._observation(bounded).count("->"), 0)
summary_ = agent._review_summary(bounded)
check("the review summary counts it", summary_.get("consistent_with_bound"), 1)
check("and does not list it as failed", summary_["failed"], [])
footer = reasoning.footer(bounded)
check("the footer reports it", "1 total not confirmed" in footer, True)
check("with the sentence", "total not confirmed: “PhRMA spent" in footer, True)

raise SystemExit(summary())
