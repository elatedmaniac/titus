"""The numeric slice: a number is read with the precision and the modifiers the sentence
wrote, so a rounded figure in prose is not a contradiction and a nudged one still is."""

from __future__ import annotations

from _check import check, summary  # noqa: E402

import sys

from app import kinds, numeric, reasoning


def main() -> int:
    print("numeric slice\n")
    check("0. z3 is installed", numeric.z3 is not None, True)
    cases = [
        # (kind, claimed, recorded, sentence, want)
        (
            "money",
            1.2e9,
            1176027208.36,
            "Contract data puts HON's federal awards at about $1.2B.",
            True,
        ),
        ("money", 1.2e9, 1176027208.36, "HON's federal awards came to $1.2B.", True),
        ("money", 1.2e9, 1176027208.36, "HON's federal awards came to $1.20B.", False),
        ("money", 4e6, 3511347.95, "the total was roughly $4M.", True),
        ("money", 4e6, 3511347.95, "the total was $4,000,000.", False),
        ("money", 1250000.5, 1250000.5, "worth $1,250,000.50", True),
        ("money", 1.3e6, 1250000.5, "worth about $1.3 million", True),
        ("money", 1.5e6, 1250000.5, "worth about $1.5 million", False),
        ("score", 9.8, 9.8, "CVE-1 has a CVSS score of 9.8.", True),
        ("score", 9.8, 9.4, "CVE-1 has a CVSS score of 9.8.", False),
        ("score", 9.0, 9.4, "CVE-1 scores over 9 under CVSS.", True),
        ("score", 9.0, 8.7, "CVE-1 scores over 9 under CVSS.", False),
        ("score", 5.0, 4.6, "CVE-1 scores under 5.", True),
        ("probability", 0.76, 0.7612, "an EPSS of 76%", True),
        ("probability", 0.76, 0.7712, "an EPSS of 76%", False),
        ("probability", 0.9, 0.92, "EPSS above 90%", True),
        ("count", 1200, 1176, "has 1,200 trades on record", False),
        ("count", 1200, 1176, "has roughly 1,200 trades on record", True),
        ("count", 1.2e6, 1176000, "has 1.2 million views", True),
        ("count", 57, 57, "the provider lists 57 trades", True),
    ]
    for i, (kind, claimed, value, sentence, want) in enumerate(cases, 1):
        check(f"1.{i} {sentence!r} vs {value}", numeric.fits(kind, claimed, value, sentence), want)
    check(
        "2. no literal near the claimed number: the kind's own tolerance decides",
        numeric.fits("money", 5e6, 4.9e6, "something else entirely"),
        None,
    )
    for i, (sentence, want) in enumerate(
        (
            ("CVE-1 scores not more than 9 under CVSS.", None),
            ("CVE-1 scores no less than 9.", None),
            ("the score isn't over 9", None),
            ("CVE-1 scores over the 9 mark", True),
            ("roughly speaking, the score is 9.0", False),
        ),
        1,
    ):
        check(f"2c.{i} modifiers: {sentence!r}", numeric.fits("score", 9.0, 9.4, sentence), want)
    check(
        "2b. a literal that is not the claimed number (a miscopy) is left to the kind",
        numeric.fits("money", 1355, 1255, "TAP's nonstop is $1,255."),
        None,
    )
    # Through the kind: the sentence is read only while a claim is being checked.
    check(
        "3. without a sentence, the 0.5% rule stands",
        kinds.same("money", 1.2e9, 1176027208.36, {}),
        False,
    )
    tok = kinds.SENTENCE.set("about $1.2B in awards")
    try:
        check(
            "3b. with the sentence, the written precision decides",
            kinds.same("money", 1.2e9, 1176027208.36, {}),
            True,
        )
    finally:
        kinds.SENTENCE.reset(tok)
    # Through the checker: the renderer's rounding is no longer a contradiction, a nudge is.
    research = reasoning.Research(
        [
            (
                "contract_quarter",
                ("HON", "2026-10-01", 1176027208.36),
                "S1 quiver_data(dataset=gov_contracts)",
            )
        ]
    )
    claims = [
        reasoning.Claim(
            sentence="Contract data puts HON's federal awards at about $1.2B for Q4 2026.",
            predicate="contract_quarter",
            args=["HON", "2026-10-01", 1200000000],
        ),
        reasoning.Claim(
            sentence="Contract data puts HON's federal awards at $1.5B for Q4 2026.",
            predicate="contract_quarter",
            args=["HON", "2026-10-01", 1500000000],
        ),
    ]
    check(
        "4. a rounded figure proved, a wrong one contradicted",
        [r.verdict for r in reasoning.check(research, claims)],
        ["proved", "contradicted"],
    )

    # Derived values: the solver sees the parts, with the literal's precision and modifier.
    D = numeric.Derived
    awards = D("sum", (1500000.0, 2011347.95, -100000.0))
    check(
        "d1. a sum over awards as a rounded 'about'",
        numeric.fits("money", 3.4e6, awards, "about $3.4M across its awards"),
        True,
    )
    check(
        "d2. ...exact to the dollar",
        numeric.fits("money", 3411348, awards, "$3,411,348 across its awards"),
        True,
    )
    check(
        "d3. ...a wrong total",
        numeric.fits("money", 5.1e6, awards, "$5.1M across its awards"),
        False,
    )
    check(
        "d4. a count of parts",
        numeric.fits("count", 3, D("count", (1.0, 1.0, 1.0)), "made 3 trades in 2024"),
        True,
    )
    check(
        "d5. ...'over 2' holds, 'over 4' does not",
        (
            numeric.fits("count", 2, D("count", (1.0,) * 3), "over 2 trades"),
            numeric.fits("count", 4, D("count", (1.0,) * 3), "over 4 trades"),
        ),
        (True, False),
    )
    move = D("change", (100.0, 105.6))
    check(
        "d6. a change between two closes, 'rose 5.6%'",
        numeric.fits("change", 0.056, move, "rose 5.6% between the two dates"),
        True,
    )
    check(
        "d7. ...'fell 5.6%' is the opposite sign",
        numeric.fits("change", -0.056, move, "fell 5.6% between the two dates"),
        False,
    )
    check(
        "d8. ...'gained about 6%'",
        numeric.fits("change", 0.06, move, "gained about 6% from March to June"),
        True,
    )
    check(
        "d9. ...'was down 5.6%' against a real fall",
        numeric.fits(
            "change", -0.056, D("change", (105.6, 99.6864)), "was down 5.6% over the period"
        ),
        True,
    )
    check(
        "d10. the fall word signs the literal even when the claim is unsigned",
        round(numeric.literals("change", "the stock dropped 5.6% that week")[0].value, 9),
        -0.056,
    )
    check(
        "d11. a derived value prints as its number",
        (str(awards), float(move)),
        ("3.41135e+06", 0.056),
    )
    try:
        D("change", (0.0, 1.0))
        check("d12. a change needs a non-zero start", False, True)
    except ValueError:
        check("d12. a change needs a non-zero start", True, True)
    check(
        "d16. 'adds up to' states a total, not a ceiling",
        numeric.fits(
            "money",
            144000,
            D("sum", (30000.0, 50000.0)),
            "its filings add up to $144,000 in lobbying",
        ),
        False,
    )
    check(
        "d17. ...while 'spent up to' is still a bound",
        numeric.fits(
            "money", 144000, D("sum", (30000.0, 50000.0)), "it spent up to $144,000 on lobbying"
        ),
        True,
    )
    # Ranges: the translator writes "lo-hi"; the sentence's endpoints bound the value.
    R = numeric.Range
    check(
        "r1. a count inside the range",
        numeric.fits("count", R(9, 12), 10, "made between 9 and 12 trades in 2024"),
        True,
    )
    check(
        "r2. ...at an endpoint",
        numeric.fits("count", R(9, 12), 12, "made 9 to 12 trades in 2024"),
        True,
    )
    check(
        "r3. ...outside",
        numeric.fits("count", R(9, 12), 14, "made between 9 and 12 trades in 2024"),
        False,
    )
    check(
        "r4. a derived count against a range",
        numeric.fits("count", R(9, 12), D("count", (1.0,) * 11), "made 9–12 trades"),
        True,
    )
    check(
        "r5. money endpoints carry their precision",
        numeric.fits(
            "money", R(1.1e6, 1.3e6), 1340000, "spent between $1.1 million and $1.3 million"
        ),
        True,
    )
    check(
        "r6. ...and a sum well outside is not",
        numeric.fits(
            "money", R(1.1e6, 1.3e6), D("sum", (900000.0, 700000.0)), "spent $1.1M to $1.3M"
        ),
        False,
    )
    check(
        "r7. a range the sentence did not write is left to the kind",
        numeric.fits("count", R(9, 12), 10, "made about ten trades"),
        None,
    )
    check(
        "r8. the kind reads the range forms",
        [
            kinds.read(k, s)[0]
            for k, s in (
                ("count", "9-12"),
                ("money", "1.1M-1.3M"),
                ("money", "$1.1M to $1.3M"),
                ("probability", "5-6%"),
            )
        ],
        [R(9, 12), R(1.1e6, 1.3e6), R(1.1e6, 1.3e6), R(0.05, 0.06)],
    )
    check(
        "r9. a reversed or ill-typed range is not read",
        (kinds.read("count", "12-9")[0], kinds.read("score", "9-12")[0]),
        (None, None),
    )
    check(
        "r10. a negative money amount is not a range",
        kinds.read("signed_money", "-100000")[0],
        -100000.0,
    )
    kinds.SENTENCE.set(None)
    check(
        "r11. without a sentence the kind compares against the endpoints",
        (kinds.same("count", R(9, 12), 10, {}), kinds.same("count", R(9, 12), 13, {})),
        (True, False),
    )
    check(
        "r12. a fact never carries a range",
        reasoning.canonical("member_trade_count", ("Pelosi", "9-12")),
        None,
    )

    # The kind reads a derived value where a fact value is expected.
    kinds.SENTENCE.set("about $3.4M across its awards")
    check(
        "d13. the money kind compares a claim to a derived sum through the solver",
        kinds.same("money", 3.4e6, awards, {}),
        True,
    )
    kinds.SENTENCE.set(None)
    check(
        "d14. ...and falls back to the strict rule without a sentence",
        kinds.same("money", 3411348, awards, {}),
        True,
    )
    check(
        "d15. a percent is read as a change by the kind",
        (round(kinds.read("change", "5.6%")[0], 9), kinds.read("change", "5.6%")[1]),
        (0.056, None),
    )

    return summary()


if __name__ == "__main__":
    sys.exit(main())
