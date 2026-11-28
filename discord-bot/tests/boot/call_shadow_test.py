"""The Cedar call policy: the Discord user is the principal, every call through
authorize() is decided under policies/calls.cedar beside the live checks. In shadow the
verdict never changes what happens to the call; with call_policy enforce, a deny is final."""

from __future__ import annotations

from _check import check, summary  # noqa: E402

import asyncio
import os
import sys

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from app import callauthz, principals, toolauthz, tools  # noqa: E402
from app.context import RequestContext, bind  # noqa: E402


ROSTER = "reader@example.com reader\nop@example.com operator\nboss@example.com admin"
EMAIL = {"reader": "reader@example.com", "operator": "op@example.com", "admin": "boss@example.com"}
seen: list[tuple] = []


def ctx(tier="reader", answer=False, **kw) -> RequestContext:
    async def ask(_approval):
        return answer

    async def no_file(_n, _b):
        return None

    base = {
        "google_email": EMAIL[tier],
        "discord_id": "111222333",
        "channel_id": "c1",
        "thread_id": "t1",
        "is_admin": tier == "admin",
        "exec_preapproved": False,
        "request_approval": ask,
        "emit_file": no_file,
        "request_id": "shadow-test",
        "tier": tier,
    } | kw
    return RequestContext(**base)


async def run(c: RequestContext, name: str, args=None):
    """(live result, the shadow record) for one call."""
    seen.clear()
    with bind(c):
        try:
            out = await tools.authorize(name, args or {})
        except Exception as exc:  # noqa: BLE001 -- a gated path past the shadow; not under test
            out = exc
    return out, (seen[-1] if seen else None)


def pick(pred) -> str:
    return next(n for n in sorted(tools.DISPATCH) if pred(n))


def plain(n: str) -> bool:
    return (
        n not in tools.APPROVAL
        and n not in tools._METERED
        and n not in tools.SERVER_GATED
        and tools.tool_enabled(n)
    )


async def main() -> int:
    print("cedar call policy (shadow and enforce)\n")
    os.environ["DISCORD_PRINCIPALS"] = ROSTER
    os.environ["DISCORD_PRINCIPALS_FILE"] = ""
    principals._cache = None  # noqa: SLF001 — the roster is process state; this is the reset
    tools.settings.principals = ROSTER
    tools.settings.principals_file = None
    tools.settings.call_policy = "shadow"
    toolauthz.load_policy()
    callauthz.load_policy()
    real = callauthz.record
    callauthz.record = lambda *a: (seen.append(a), real(*a))[1]

    # 0: every policy is named, so a log line can say which one decided
    check("0. every policy carries an @id", len(callauthz._IDS), 12)

    reader_tool = pick(lambda n: tools.TOOL_TIER.get(n) == "reader" and plain(n))
    admin_tool = pick(lambda n: tools.TOOL_TIER.get(n) == "admin" and plain(n))
    asking = pick(
        lambda n: (
            n in tools.APPROVAL
            and n not in tools.SERVER_GATED
            and n not in tools._STANDING_BYPASS
            and tools.TOOL_TIER.get(n) in ("reader", "operator")
            and tools.tool_enabled(n)
        )
    )

    # 1: the principal is the Discord user, and agreement on a plain call
    out, rec = await run(ctx(), reader_tool)
    check("1. a reader's plain reader tool runs (live)", out, None)
    check("1b. the principal is the Discord user", rec[1].discord_id, "111222333")
    check(
        "1c. cedar allows it by the tier ladder",
        (rec[3], rec[5], rec[6][:1]),
        ("allow", "allow", ["tier-reader"]),
    )

    # 2: above the caller's tier
    out, rec = await run(ctx(), admin_tool)
    check("2. an admin tool is refused to a reader (live)", type(out).__name__, "Failure")
    check("2b. cedar denies it, with no permit", (rec[3], rec[5], rec[6]), ("deny", "deny", []))

    # 3: the agent role narrows the surface; a forbid names itself
    out, rec = await run(ctx(tier="admin", role="research"), admin_tool)
    if tools.role_allows("research", admin_tool):
        check("3. (role allows the admin tool; skipped)", True, True)
    else:
        check(
            "3. outside the agent role: both deny, by agent-role",
            (rec[3], rec[5], "agent-role" in rec[6]),
            ("deny", "deny", True),
        )

    # 4: a tool that asks a human first; the declined answer is still an ask
    tier = "operator" if tools.TOOL_TIER[asking] == "operator" else "reader"
    out, rec = await run(ctx(tier=tier, answer=False), asking)
    check(f"4. {asking} asks before it runs: both ask", (rec[3], rec[5]), ("ask", "ask"))

    # 5: private research admits only private tools
    private_out = pick(
        lambda n: tools.TOOL_TIER.get(n) == "reader" and plain(n) and n not in tools.PRIVATE_TOOLS
    )
    out, rec = await run(ctx(private_research=True), private_out)
    check(
        "5. outside private research: both deny, by private-research",
        (rec[3], rec[5], "private-research" in rec[6]),
        ("deny", "deny", True),
    )

    # 6: past the paid-call allowance a card is due, whatever the answer
    metered = sorted(tools._METERED)[0]
    mtier = tools.TOOL_TIER[metered]
    keys = (
        tools.settings.tavily_api_key,
        tools.settings.serp_api_key,
        tools.settings.metered_calls_per_run,
    )
    tools.settings.tavily_api_key = tools.settings.serp_api_key = "set-for-test"
    tools.settings.metered_calls_per_run = 0
    try:
        out, rec = await run(ctx(tier=mtier, answer=True), metered)
        check(
            f"6. {metered} past the allowance, approved: both ask", (rec[3], rec[5]), ("ask", "ask")
        )
        check("6b. ...and the approved call runs (shadow changed nothing)", out, None)
        out, rec = await run(ctx(tier=mtier, answer=False), metered)
        check(
            "6c. declined: still an ask, by over-budget",
            (rec[3], rec[5], "over-budget" in rec[6]),
            ("ask", "ask", True),
        )
    finally:
        (
            tools.settings.tavily_api_key,
            tools.settings.serp_api_key,
            tools.settings.metered_calls_per_run,
        ) = keys

    # 7: the feed poller acts for the feed's owner
    tools.settings.feed_owner_id = "999"
    out, rec = await run(ctx(discord_id="feed-poller"), reader_tool)
    check("7. a feed-poller call is attributed to the feed owner", rec[1].discord_id, "999")

    # 8: off means off; a broken policy never breaks a call
    tools.settings.call_policy = "off"
    out, rec = await run(ctx(), reader_tool)
    check("8. call_policy off: no shadow record", rec, None)
    tools.settings.call_policy = "shadow"

    def broken_cedar(*_a, **_k):
        raise RuntimeError("cedar unavailable")

    real_decide = callauthz.decide
    callauthz.decide = broken_cedar
    try:
        out, rec = await run(ctx(), reader_tool)
    finally:
        callauthz.decide = real_decide
    check(
        "8b. a policy evaluation error records an error and the call still runs",
        (out, rec[5]),
        (None, "error"),
    )
    callauthz._POLICY_SET = None
    out, rec = await run(ctx(), reader_tool)
    check(
        "8d. a process that never loaded the policy loads it on first use",
        (out, rec[5], callauthz._POLICY_SET is not None),
        (None, "allow", True),
    )
    check(
        "8c. the counter keeps (live, cedar) pairs",
        callauthz.shadow_counts[("allow", "error")] >= 1,
        True,
    )

    # 9: enforcement. A permitted call runs as before; a denied one is refused by the
    # policy before any hook runs; a policy that cannot be evaluated refuses (closed).
    tools.settings.call_policy = "enforce"
    out, rec = await run(ctx(), reader_tool)
    check(
        "9. enforce: a permitted call runs, recorded as agreeing",
        (out, rec[3], rec[5]),
        (None, "allow", "allow"),
    )
    out, rec = await run(ctx(), admin_tool)
    check(
        "9b. enforce: a call the policy forbids is refused by the policy itself",
        (type(out).__name__, getattr(out, "outcome", None), "call policy" in str(out), rec[3:6]),
        ("Failure", "refused", True, ("deny", "cedar", "deny")),
    )
    real_decide = callauthz.decide
    callauthz.decide = lambda who, tool, context: ("deny", ["test-forbid"])
    try:
        out, rec = await run(ctx(), reader_tool)
    finally:
        callauthz.decide = real_decide
    check(
        "9c. enforce: the policy's deny is final even where the live checks would allow",
        (type(out).__name__, "test-forbid" in str(out)),
        ("Failure", True),
    )
    callauthz.decide = broken_cedar
    try:
        out, rec = await run(ctx(), reader_tool)
    finally:
        callauthz.decide = real_decide
    check(
        "9d. enforce: a policy that cannot be evaluated refuses the call (fail closed)",
        (type(out).__name__, getattr(out, "outcome", None), rec[5]),
        ("Failure", "refused", "error"),
    )
    from app import revocations

    def broken(*_a, **_k):
        raise OSError("revocation projection unreadable")

    real_require = revocations.require_current
    revocations.require_current = broken
    try:
        out, rec = await run(ctx(), reader_tool)
        check(
            "9e. enforce: inputs that cannot be read refuse the call (fail closed)",
            (type(out).__name__, getattr(out, "outcome", None), rec),
            ("Failure", "refused", None),
        )
        tools.settings.call_policy = "shadow"
        out, rec = await run(ctx(), reader_tool)
        check("9f. shadow: the same failure records no verdict (the live path decides)", rec, None)
    finally:
        revocations.require_current = real_require
    tools.settings.call_policy = "shadow"

    return summary()


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
