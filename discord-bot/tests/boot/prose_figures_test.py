"""Answers from turns whose tools recorded no fact (web search, page fetches and corpus
passages are prose): their figures are read as unverified and the footer says so; a draft
that calls such figures confirmed has that sentence unsupported, is revised so it no longer does,
and the agent's claims check no longer skips the turn."""

from _check import check, check_contains, summary  # noqa: E402

import asyncio
import os

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from unittest.mock import AsyncMock, patch  # noqa: E402

from app import agent, reasoning  # noqa: E402

PROSE = (
    "The 2023 season was quiet nationally.\n"
    "- California burned 332,722 acres, the most of any state.\n"
    "- Alaska followed with 314,276 acres.\n"
    "Fires rose in 2023 compared with 2022.\n"
    "Source: https://www.nifc.gov/fire-information/statistics/2023.pdf"
)
CONFIRMED = (
    "What I confirmed from primary data (2023 annual report):\n"
    "- Oregon: 1,797,796 acres\n"
    "- Texas: 1,314,903 acres\n"
    "I could not compute the ten-year averages."
)
REWRITTEN = (
    "From the pages read this turn (not independently verified):\n"
    "- Oregon: 1,797,796 acres\n"
    "- Texas: 1,314,903 acres\n"
    "I could not compute the ten-year averages."
)


def verdicts(results):
    return [r.verdict for r in results]


print("── which sentences carry a figure ───────────────────────")
found = reasoning.ungrounded_figures(PROSE)
check("two figure sentences, no bare years, no URL digits", len(found), 2)
check("  ...both unverified when nothing claims verification", set(verdicts(found)), {"unverified"})
check("  ...the predicate is 'figure'", {r.claim.predicate for r in found}, {"figure"})
check("a bare year is not a figure", reasoning.ungrounded_figures("Fires rose in 2023."), [])
check(
    "a version string is not a figure", reasoning.ungrounded_figures("Use pandas 2.2.1 here."), []
)
check(
    "a count with a unit is",
    len(reasoning.ungrounded_figures("Gusts reached 67 mph at the airport.")),
    1,
)
check("a percentage is", len(reasoning.ungrounded_figures("Acreage fell 64% from 2022.")), 1)
check(
    "footer lines and headings are skipped",
    reasoning.ungrounded_figures("# Totals 1,000,000\n-# 🔎 checked: 3 proved 12,345"),
    [],
)
check(
    "a claim of verification with no figure anywhere is not this check's",
    reasoning.ungrounded_figures("I checked: it's fine. I verified it again."),
    [],
)
asserted = reasoning.ungrounded_figures(CONFIRMED)
check(
    "the confirming sentence is unsupported; the figures stay unverified",
    verdicts(asserted),
    ["unsupported", "unverified", "unverified"],
)
check("  ...under its own predicate", asserted[0].claim.predicate, "verification")
check_contains(
    "  ...and the reason says why", asserted[0].because, "presents its figures as confirmed"
)
check("prose_checks bundles the contradiction guard", len(reasoning.prose_checks(PROSE)), 2)


async def main():
    print("── review without facts: footer only ────────────────────")
    empty = reasoning.Research([])
    text, results = await reasoning.review(PROSE, empty, model=None, revise_failed=True)
    check("two unverified figures reported", verdicts(results), ["unverified", "unverified"])
    check_contains("the footer counts them", text, "2 figures from prose sources, unverified")
    check_contains("  ...and says nothing was proved", text, "0 proved from tool facts")
    check("  ...without a line per figure", text.count("-# ·"), 0)
    check("the answer itself is untouched", text.startswith(PROSE), True)
    text, results = await reasoning.review("Nothing to see here.", empty, model=None)
    check("an answer without figures gets no footer", (text, results), ("Nothing to see here.", []))

    print("── review without facts: a confirmed draft is revised ──")
    with patch.object(reasoning, "revise", AsyncMock(return_value=REWRITTEN)) as revise:
        text, results = await reasoning.review(CONFIRMED, empty, model=None, revise_failed=True)
    check("the revision was asked for", revise.await_count, 1)
    check(
        "  ...with the verdicts",
        {r.verdict for r in revise.await_args.args[1]},
        {"unsupported", "unverified"},
    )
    check("the rewritten draft is kept", text.startswith(REWRITTEN), True)
    check(
        "  ...its figures now unverified, not unsupported",
        verdicts(results),
        ["unverified", "unverified"],
    )
    check_contains(
        "  ...and the footer says it was revised", text, "revised from a draft with 1 failed claim"
    )
    with patch.object(reasoning, "revise", AsyncMock(return_value=CONFIRMED)):
        text, results = await reasoning.review(CONFIRMED, empty, model=None, revise_failed=True)
    check("a revision that still asserts is not kept", text.startswith(CONFIRMED), True)
    check_contains(
        "  ...and the footer reports the failure", text, "1 not established by the research"
    )
    text, results = await reasoning.review(CONFIRMED, empty, model=None, revise_failed=False)
    check(
        "with revision off the verdicts stand",
        verdicts(results),
        ["unsupported", "unverified", "unverified"],
    )

    print("── figures beside recorded facts ────────────────────────")
    some = reasoning.Research([("name", ("lei:X", "Acme"), "S1 lei_lookup(query=acme)")])
    with patch.object(reasoning, "_checked", AsyncMock(return_value=([], True))):
        text, results = await reasoning.review(PROSE, some, model=None, revise_failed=False)
    check(
        "figures no claim covers are unverified even with facts",
        verdicts(results),
        ["unverified", "unverified"],
    )
    check_contains("  ...and the footer says so", text, "2 figures from prose sources, unverified")
    proved = reasoning.Checked(
        reasoning.Claim(
            sentence="- California burned 332,722 acres, the most of any state.",
            predicate="x",
            args=[],
        ),
        "proved",
        "ok",
    )
    with patch.object(reasoning, "_checked", AsyncMock(return_value=([proved], True))):
        text, results = await reasoning.review(PROSE, some, model=None, revise_failed=False)
    check("a sentence a claim covers is not doubled", verdicts(results), ["proved", "unverified"])

    print("── the agent's check runs for prose turns ───────────────")
    summary_ = agent._review_summary(reasoning.prose_checks(CONFIRMED))
    check("the review summary counts unverified", "unverified" in summary_, True)
    check("  ...and the failed list carries the confirmation claim", len(summary_["failed"]), 1)
    check(
        "the gate that skipped prose turns now sees figures",
        bool(reasoning.prose_checks(CONFIRMED)) and not reasoning.prose_checks("Hello."),
        True,
    )


asyncio.run(main())
raise SystemExit(summary())
