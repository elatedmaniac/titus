"""/approvals: one command, pending records with buttons; Approve shows the whole card
and acts only on Confirm, Decline is one click, nothing truncates a card."""

from _check import check_contains, expect, summary  # noqa: E402

import asyncio
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

from app import approval_commands as commands, bot as gateway


def record(ident, lines=1, state="pending", origin="discord"):
    return {
        "id": f"APR-{ident}",
        "tool": "graph_write",
        "state": state,
        "origin": origin,
        "expires_at": 1_800_000_000,
        "card": {
            "title": "Run this write on the graph?",
            "lines": [(f"cypher{i}", "CREATE (n)" * 60) for i in range(lines)],
        },
    }


def interaction():
    return NS(
        user=NS(id=42),
        channel_id=7,
        response=NS(defer=AsyncMock(), is_done=lambda: True, send_message=AsyncMock()),
        edit_original_response=AsyncMock(),
        original_response=AsyncMock(),
        followup=NS(send=AsyncMock(return_value=NS(edit=AsyncMock()))),
    )


ctx = NS(discord_id="1", google_email="op@example.com", request_id="r1", thread_id="7")


async def main():
    pass
    records = [
        record("aaaaaaaaaaaa"),
        record("bbbbbbbbbbbb"),
        record("cccccccccccc", state="approved"),
    ]
    calls = []

    async def fake_call(method, *args):
        calls.append((method, args))
        if method == "approval_list":
            return records
        ident, _, approve = args
        for r in records:
            if r["id"] == ident:
                r["state"] = "approved" if approve else "declined"
                return r
        raise AssertionError(ident)

    with (
        patch.object(commands, "_call", fake_call),
        patch.object(commands, "identity", AsyncMock(return_value=ctx)),
    ):
        it = interaction()
        await commands.approvals_cmd.callback(it)
        kwargs = it.edit_original_response.await_args.kwargs
        view = kwargs["view"]
        expect("APR-aaaaaaaaaaaa" in kwargs["content"] and "Recent:" in kwargs["content"])
        labels = [b.label for b in view.children]
        expect(
            labels
            == [
                "Approve aaaaaaaaaaaa",
                "Decline aaaaaaaaaaaa",
                "Approve bbbbbbbbbbbb",
                "Decline bbbbbbbbbbbb",
            ]
        )

        # Approve: the full card is confirmed in its own message; declining the card approves nothing.
        shown = []

        def fake_view(*a, **k):
            return NS(result=False, wait=AsyncMock(), message=None)

        it2 = interaction()
        with patch.object(gateway, "ApprovalView", fake_view):
            await view.children[0].callback(it2)
        sent = it2.followup.send.await_args_list
        expect(any("Approve this?" in c.args[0] and "CREATE (n)" in c.args[0] for c in sent))
        expect(any("Not approved" in c.args[0] for c in sent))
        expect(not any(m == "approval_decide" for m, _ in calls))

        # Confirmed: approval_decide runs once, the list is rebuilt without that record.
        def confirm_view(*a, **k):
            return NS(result=True, wait=AsyncMock(), message=None)

        it3 = interaction()
        with patch.object(gateway, "ApprovalView", confirm_view):
            await view.children[0].callback(it3)
        decided = [args for m, args in calls if m == "approval_decide"]
        expect(decided == [("APR-aaaaaaaaaaaa", "1", True)])
        shown = it3.followup.send.await_args_list[-1].args[0]
        expect("CREATE (n)" in shown)
        content = it3.edit_original_response.await_args.kwargs["content"]
        expect(content.startswith("Approved `APR-aaaaaaaaaaaa`"))
        new_view = it3.edit_original_response.await_args.kwargs["view"]
        expect(
            [b.label for b in new_view.children]
            == [
                "Approve bbbbbbbbbbbb",
                "Decline bbbbbbbbbbbb",
            ]
        )

        # Decline is one click, no confirmation card.
        it4 = interaction()
        await new_view.children[1].callback(it4)
        expect(
            [args for m, args in calls if m == "approval_decide"][-1]
            == (
                "APR-bbbbbbbbbbbb",
                "1",
                False,
            )
        )
        expect(it4.followup.send.await_count == 0)
        expect(it4.edit_original_response.await_args.kwargs["view"] is None)

    # A card that would not fit whole is never cut: it is shown alone.
    big = record("dddddddddddd", lines=6)
    small = record("eeeeeeeeeeee")
    shown_records, text = commands.listing([small, big])
    expect([r["id"] for r in shown_records] == ["APR-eeeeeeeeeeee"] and "1 more pending" in text)
    shown_records, text = commands.listing([big, small])
    expect([r["id"] for r in shown_records] == ["APR-dddddddddddd"] and commands.card(big) in text)

    expect("/approvals" in __import__("app.command_help", fromlist=["x"]).command_help("operator"))


async def negatives():
    from app.config import settings
    from app.identity import ApprovalRefused
    from _check import check  # noqa: E402

    async def refusal(coro):
        try:
            await coro
        except ValueError as exc:
            return str(exc)
        return "<decided>"

    # Non-operator: the command tree refuses /approvals to a reader before any callback.
    it = NS(
        guild_id=int(settings.guild_id),
        user=NS(id=42),
        data={"name": "approvals"},
        response=NS(send_message=AsyncMock()),
    )
    with patch.object(gateway.bot.link, "resolve", AsyncMock(return_value="reader@example.com")):
        check(
            "non-operator: a reader is refused /approvals",
            await gateway.bot.tree.interaction_check(it),
            False,
        )
    with patch.object(gateway.bot.link, "resolve", AsyncMock(return_value="op@example.com")):
        check(
            "...while an operator is admitted (the refusal is the tier, not the command)",
            await gateway.bot.tree.interaction_check(it),
            True,
        )

    # Non-requester: another Discord user clicking the list's buttons is refused, and no
    # call reaches discord-link.
    calls = []

    async def spy(method, *args):
        calls.append(method)
        return [record("aaaaaaaaaaaa")]

    view = commands.ApprovalsView(42, [record("aaaaaaaaaaaa")])
    other = interaction()
    other.user = NS(id=99)
    other.response.send_message = AsyncMock()
    with patch.object(commands, "_call", spy):
        check(
            "non-requester: another user's click fails the view check",
            await view.interaction_check(other),
            False,
        )
    check("...and nothing was listed or decided for them", calls, [])
    check_contains(
        "...they are told why",
        other.response.send_message.await_args.args[0],
        "Only the person who asked",
    )

    # Non-requester at the server: discord-link's 403 renders as a refusal, never a decision.
    class Link:
        def __init__(self, decide_status=None, rows=()):
            self.decide_status, self.rows = decide_status, rows

        async def approval_list(self, _who):
            return list(self.rows)

        async def approval_decide(self, *_a):
            raise ApprovalRefused(self.decide_status)

        async def aclose(self):
            pass

    stranger = NS(discord_id="99", google_email="contrib@example.com")
    with patch.object(commands, "LinkClient", lambda: Link(403, [record("aaaaaaaaaaaa")])):
        check_contains(
            "non-requester: discord-link 403 refuses the decision",
            await refusal(commands.decide(stranger, "APR-aaaaaaaaaaaa", True)),
            "Only the person who asked",
        )

    # Expired: a record past expires_at is not pending; it is never offered and never decided.
    expired = record("ffffffffffff", state="expired")
    expired["expires_at"] = 1
    decided = []

    async def listed(method, *args):
        if method == "approval_decide":
            decided.append(args)
        return [expired]

    shown_records, _ = commands.listing([expired])
    check("expired: an expired record gets no buttons", shown_records, [])
    with patch.object(commands, "_call", listed):
        try:
            await commands.decide(ctx, "APR-ffffffffffff", True)
            refused = ""
        except ValueError as exc:
            refused = str(exc)
    check_contains(
        "expired: deciding it is refused as no longer pending", refused, "already decided"
    )
    check("...and approval_decide was never called", decided, [])
    # Still listed "pending" by a stale read but expired at the server: its 409 is a refusal.
    stale = record("999999999999")
    stale["expires_at"] = 1
    with patch.object(commands, "LinkClient", lambda: Link(409, [stale])):
        check_contains(
            "expired at the server: the 409 renders as a refusal",
            await refusal(commands.decide(ctx, "APR-999999999999", True)),
            "already decided",
        )


asyncio.run(main())
asyncio.run(negatives())
raise SystemExit(summary())
