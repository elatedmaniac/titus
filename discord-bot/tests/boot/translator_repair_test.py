"""The repair pass after translation (reasoning.repair): what the step gets wrong in ways
the sentence itself settles. Dates are cut back to the precision the sentence gives, a
dropped year window is read from the sentence, and a member's count over a year is a
windowed trades_count."""

from _check import check, summary  # noqa: E402

import os

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from app import reasoning  # noqa: E402


def claim(sentence, pred, *args):
    return reasoning.Claim(sentence=sentence, predicate=pred, args=list(args))


def fixed(sentence, pred, *args):
    (c,) = reasoning.repair([claim(sentence, pred, *args)])
    return c.predicate, c.args


# ── dates as stated ───────────────────────────────────────────────────────────
check(
    "a month the sentence gives as a month loses the invented day",
    fixed(
        "As of the July 2026 filing, Insulet disclosed $220,000 through Insulet Corporation.",
        "lobbying_spend", "Insulet Corporation", "Insulet Corporation", 220000, "2026-07-01",
    )[1][3],
    "2026-07",
)  # fmt: skip
check(
    "a full date written in the sentence is kept",
    fixed(
        "Rep. Hern sold DVN on 2026-09-04.",
        "stock_trade",
        "Kevin Hern",
        "DVN",
        "sell",
        "2026-09-04",
    )[1][3],
    "2026-09-04",
)
check(
    "a day written in words is kept",
    fixed(
        "On August 31, 2026, Meuser sold NVDA.",
        "stock_trade",
        "Daniel Meuser",
        "NVDA",
        "sell",
        "2026-08-31",
    )[1][3],
    "2026-08-31",
)
check(
    "a day is not read from a dollar amount",
    fixed(
        "The July 2026 filing shows $18,000 through Forbes-Tate.",
        "lobbying_spend",
        "X",
        "Forbes-Tate",
        18000,
        "2026-07-18",
    )[1][3],
    "2026-07",
)
check(
    "a year alone is a year",
    fixed(
        "Spending in 2026 ran through Forbes-Tate at $18,000.",
        "lobbying_spend",
        "X",
        "Forbes-Tate",
        18000,
        "2026-07-18",
    )[1][3],
    "2026",
)
check(
    "a date whose year the sentence does not give is left alone",
    fixed("The latest filing shows $18,000.", "lobbying_spend", "X", "Y", 18000, "2026-07-18")[1][
        3
    ],
    "2026-07-18",
)

# ── the dropped year window ───────────────────────────────────────────────────
check(
    "'during 2027' is a 2027 window, not a lifetime count",
    fixed(
        "Kevin Hern logged 2 trades in Ptc Inc. during 2027.",
        "trades_count",
        "Kevin Hern",
        "PTC",
        None,
        None,
        None,
        2,
    )[1][3:5],
    ["2027", "2027"],
)
check(
    "'over the course of 2025' likewise",
    fixed(
        "Meuser logged 2 trades in $NVDA over the course of 2025.",
        "trades_count",
        "Daniel Meuser",
        "NVDA",
        None,
        None,
        None,
        2,
    )[1][3:5],
    ["2025", "2025"],
)
check(
    "'since 2023' leaves until open",
    fixed(
        "PhRMA spent $3.2M on lobbying since 2023.", "lobbying_sum", "PhRMA", None, None, 3200000
    )[1][1:3],
    ["2023", None],
)
check(
    "'from 2023 to 2025' spans",
    fixed(
        "PTC's awards came to $3.7M from 2023 to 2025.", "contract_sum", "PTC", None, None, 3700000
    )[1][1:3],
    ["2023", "2025"],
)
check(
    "a window the step filled is not overwritten",
    fixed(
        "PTC's awards came to $3.7M in 2026.",
        "contract_sum",
        "PTC",
        "2026-01-01",
        "2026-12-31",
        3700000,
    )[1][1:3],
    ["2026", "2026"],
)
check(
    "no year, no window",
    fixed("Hern has made 2 trades.", "trades_count", "Kevin Hern", None, None, None, None, 2)[1][
        3:5
    ],
    [None, None],
)
check(
    "two years without a span word are not a window",
    fixed(
        "Trades in 2024 outnumbered those in 2022.", "trades_count", "X", None, None, None, None, 2
    )[1][3:5],
    [None, None],
)

# ── a member's count over a year is trades_count ─────────────────────────────
check(
    "member_trade_count with a year becomes a windowed trades_count",
    fixed(
        "The filings list 2 trades by Rep Meuser during 2026.",
        "member_trade_count",
        "Rep Meuser",
        2,
    ),
    ("trades_count", ["Rep Meuser", None, None, "2026", "2026", 2]),
)
check(
    "a lifetime count stays",
    fixed(
        "The provider lists 83 trades for Daniel Meuser.", "member_trade_count", "Daniel Meuser", 83
    ),
    ("member_trade_count", ["Daniel Meuser", 83]),
)

# ── end to end: the repaired claim is judged on its window ────────────────────
TRADES = [
    ("stock_trade", ("Kevin Hern", "PTC", "buy", f"2026-0{i}-01", "$1,001 - $15,000"))
    for i in (3, 5)
]
REACH = [("reach", ("quiver", "stock_trade", "PTC", "2024-01-01", "2026-05-01", 2, 2))]
research = reasoning.Research([(p, a, "S test") for p, a in TRADES + REACH])
got = reasoning.check(
    research,
    reasoning.repair(
        [
            claim(
                "Kevin Hern logged 2 trades in PTC during 2027.",
                "trades_count",
                "Kevin Hern",
                "PTC",
                None,
                None,
                None,
                2,
            )
        ]
    ),
)
# The reach fact says every PTC trade since 2024 was seen, so the empty 2027 window is a
# total of zero (phase 2); before the repair the claim was PROVED against the lifetime count.
check("a wrong-year total is contradicted once the year is read", got[0].verdict, "contradicted")

# ── an argument the model leaves out reads as "not stated" ─────────────────────
# Seed 20261108: four answers failed every run because the model omitted `ticker` on a
# trades_count claim with no ticker, and a missing key failed the whole answer's schema.
omitted = reasoning.TYPED["trades_count"].model_validate(
    {
        "sentence": "Julie Johnson bought stocks 3 times in 2025.",
        "predicate": "trades_count",
        "member": "Julie Johnson",
        "side": "buy",
        "since": "2025",
        "until": "2025",
        "count": 3,
    }
)
check(
    "an omitted argument is None",
    reasoning.untyped(omitted).args,
    ["Julie Johnson", None, "buy", "2025", "2025", 3],
)
check(
    "the schema still offers every argument",
    sorted(reasoning.TYPED["trades_count"].model_json_schema(by_alias=True)["properties"]),
    ["assessment", "count", "member", "predicate", "sentence", "side", "since", "ticker", "until"],
)

raise SystemExit(summary())
