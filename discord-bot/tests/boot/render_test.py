"""Does what the bot sends actually render in Discord?"""

from _check import check, summary  # noqa: E402
import os
import sys

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from app import render  # noqa: E402


NARROW = """| Model | Score |
|---|---:|
| Qwen3-14B | 108/108 |
| Qwen3.8-27B | 107/108 |"""

WIDE = """| Control | Why it matters for an agent | Where it is enforced today |
|---|---|---|
| Egress proxy | a page cannot reach off-allowlist hosts | not built, needs --proxy-server |
| Tool gating | browser_evaluate runs arbitrary page JS | agent layer, BeforeToolCallEvent |"""


def main():
    print("Discord markdown repair\n")

    # ── tables: the headline defect ─────────────────────────────────────────
    narrow = render.for_discord(NARROW)
    check(
        "1. a narrow table becomes an aligned code block, not raw pipes",
        (narrow.startswith("```"), "|" in narrow),
        (True, False),
    )
    rows = [ln for ln in narrow.splitlines() if ln and not ln.startswith(("```", "-"))]
    offsets = {ln.find(tok) for ln, tok in zip(rows, ("Score", "108/108", "107/108"), strict=False)}
    check(
        "1b. and its columns line up under the header",
        (len(rows), len(offsets), min(offsets) > 0, "Qwen3-14B     108/108" in narrow),
        (3, 1, True, True),
    )

    wide = render.for_discord(WIDE)
    check(
        "2. a wide table becomes nested bullets, which reflow on a phone",
        (wide.startswith("- **Egress proxy**"), "```" in wide, "|" in wide),
        (True, False, False),
    )
    check(
        "2b. and keeps the column name with each value",
        "  - Where it is enforced today: not built, needs --proxy-server" in wide,
    )

    # ── the rest of the unsupported set ─────────────────────────────────────
    h = render.for_discord("# One\n## Two\n### Three\n#### Four")
    check(
        "3. ### and shallower are left alone; #### becomes bold",
        h,
        "# One\n## Two\n### Three\n**Four**",
    )
    check(
        "3b. deep headings are NOT demoted to ###, which would flatten levels",
        "###" not in h.split("\n")[-1],
    )

    check(
        "4. a --- rule is dropped, not printed as dashes",
        render.for_discord("Before\n\n---\n\nAfter"),
        "Before\n\nAfter",
    )
    check(
        "5. an image becomes a link, since images do not render",
        render.for_discord("See ![chart](https://x/y.png)."),
        "See [chart](https://x/y.png).",
    )

    # ── the one that matters most ───────────────────────────────────────────
    fenced = "```\n| a | b |\n|---|---|\n#### literal\n---\n```"
    check("6. NOTHING inside a code fence is repaired", render.for_discord(fenced), fenced)

    check(
        "7. prose containing a pipe is not eaten as a table",
        render.for_discord("Use a | b for alternatives."),
        "Use a | b for alternatives.",
    )
    check(
        "7b. a table needs its |---| divider to count as one",
        render.for_discord("| not | a table |"),
        "| not | a table |",
    )

    # ── wiring: repair cannot be forgotten, splitting still works ───────────
    check(
        "8. chunks() repairs as well as splits, so no caller can skip it",
        "```" in render.chunks(NARROW)[0],
    )
    check(
        "8b. short answers still pass through, empty still sends nothing",
        (render.chunks("hi"), render.chunks("")),
        (["hi"], []),
    )

    big = "filler line\n" * 180 + NARROW
    cs = render.chunks(big)
    check(
        "9. a fence opened by repair is closed across a chunk seam",
        all(c.count("```") % 2 == 0 for c in cs) and len(cs) > 1,
    )
    check(
        "9b. and no chunk exceeds Discord's 2000-character cap",
        max(len(c) for c in cs) <= render.LIMIT,
    )

    return summary()


if __name__ == "__main__":
    sys.exit(main())
