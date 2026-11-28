"""ds-kernel path construction: ownership, collisions, containment."""

from _check import check, summary  # noqa: E402

import os
import sys

os.environ.setdefault("DS_AUTHORIZED_EMAILS", "eval@example.com")
# ASSIGNED, not setdefault.
os.environ["DS_WORKSPACE_DIR"] = os.environ.get("PATHS_TEST_SCRATCH", "/tmp/selftest-ws")

from app import notebook as nb  # noqa: E402


ROOT = os.environ["DS_WORKSPACE_DIR"]
assert ROOT.startswith("/tmp/"), f"refusing to run against {ROOT}: this suite deletes"


def main():
    print("ds-kernel paths")

    # ── owner_slug ──────────────────────────────────────────────────────────
    a, b = nb.owner_slug("alice@a.com"), nb.owner_slug("alice@b.com")
    check("same local part at different domains does not collide", a == b, False)
    check("the slug does not carry the address", "@" in a or "a.com" in a, False)
    check("owner_slug is stable across calls", nb.owner_slug("alice@a.com"), a)

    # ── the regression ──────────────────────────────────────────────────────
    # Two owners choosing the same notebook title must not share a file.
    pa = nb.session_dir(a, "111") / "analysis.ipynb"
    pb = nb.session_dir(b, "222") / "analysis.ipynb"
    check("two owners, same title -> different files", pa == pb, False)

    # One owner, two threads, same title — the other half of the same bug.
    p1 = nb.session_dir(a, "111") / "analysis.ipynb"
    p2 = nb.session_dir(a, "222") / "analysis.ipynb"
    check("one owner, two threads, same title -> different files", p1 == p2, False)

    # And the layout is actually owner/session scoped, not merely different.
    check(
        "path is owner- AND session-scoped", str(p1).startswith(f"{ROOT}/discord/u/{a}/111/"), True
    )

    # ── containment survives the new segment ──────────────────────────────── Containment, not
    # rejection: a traversal string is reduced to something harmless rather than raising, the
    # same property tests/console asserts.
    for evil in ("..", "../..", "/etc", "../../etc/passwd", "....//", "\x00"):
        check(
            f"session_id={evil!r} stays inside the workspace",
            str(nb.session_dir(a, evil)).startswith(ROOT),
            True,
        )
    for evil in ("..", "../../etc/cron.d/x", "/etc/passwd"):
        check(
            f"owner={evil!r} stays inside the workspace",
            str(nb.session_dir(nb.owner_slug(evil), "s")).startswith(ROOT),
            True,
        )

    # ── legacy layout is not mistaken for an owned one ────────────────────── Grandfathering
    # guarantee: `discord/<session>/` (the old shape) lives outside `discord/u/`, so it can never
    # be resolved as somebody's directory.
    check(
        "new layout is under discord/u/", f"{ROOT}/discord/u/" in str(nb.session_dir(a, "s")), True
    )

    sys.exit(summary())


main()
