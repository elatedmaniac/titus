"""Citations for web pages: a real title, and an in-text form a human can read."""

import sys

from _check import check, summary  # noqa: E402
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # /app, when run by path

from app import cite  # noqa: E402


def main():
    print("web-page citations\n")

    # ── repairing what is already stored ────────────────────────────────────
    check(
        "9. a stored slug is de-slugged at render time",
        cite.deslug("the-state-of-browser-security-report-2026"),
        "The State of Browser Security Report 2026",
    )
    check(
        "9b. minor words stay lowercase, the first word never does",
        cite.deslug("the-art-of-the-deal"),
        "The Art of the Deal",
    )
    check("10. a real title is untouched", cite.deslug("A Real Title"), "A Real Title")
    check("10b. so is a filename", cite.deslug("paper.pdf"), "paper.pdf")

    # ── the in-text form ────────────────────────────────────────────────────
    check(
        "11. no author -> MLA's shortened TITLE in quotes, cut on a word",
        cite.short({}, title="the-state-of-browser-security-report-2026"),
        '"The State of Browser Security Report"',
    )
    check(
        "12. and never left dangling on a preposition",
        cite.short({}, title="finding-that-one-weird-endpoint-with-bambdas"),
        '"Finding That One Weird Endpoint"',
    )
    check(
        "13. an author still wins over the title",
        cite.short({"authors": ["Alice Marchand", "Bob Ray", "Cy Poe"]}),
        "Marchand et al.",
    )

    # ── the works-cited entry: title AND the site AND the URL ───────────────
    check(
        "14. a web source cites as title, container, URL",
        cite.mla(
            {},
            "the-state-of-browser-security-report-2026",
            "https://keepaware.com/resources/guides/x",
            None,
        ),
        '"The State of Browser Security Report 2026." keepaware.com, n.d., '
        "https://keepaware.com/resources/guides/x",
    )
    check(
        "15. a stamped site name beats the bare host",
        cite.mla(
            {"source_name": "PortSwigger Research"}, "x-y-z-w", "https://portswigger.net/a", None
        ),
        '"X Y Z W." PortSwigger Research, n.d., https://portswigger.net/a',
    )

    return summary()


if __name__ == "__main__":
    sys.exit(main())
