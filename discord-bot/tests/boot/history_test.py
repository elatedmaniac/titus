"""Discord replay regressions: parent starter, recent window, and missing starter."""

from _check import expect, summary  # noqa: E402

import asyncio
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

import discord
from app import bot as gateway
from app.config import settings


def message(mid, text, bot=False):
    return NS(
        id=mid,
        content=text,
        author=NS(id=9 if bot else 1, bot=bot, display_name="Alice"),
        role_mentions=[],
    )


class Thread:
    id = 100
    type = discord.ChannelType.public_thread

    def __init__(self, rows, starter):
        self.rows = rows
        self.parent = NS(fetch_message=AsyncMock(return_value=starter))

    async def history(self, *, limit, before, oldest_first):
        rows = sorted(
            (m for m in self.rows if m.id < before.id), key=lambda m: m.id, reverse=not oldest_first
        )
        for m in rows[:limit]:
            yield m


async def main():
    before = message(200, "Add those papers")
    starter = message(100, "Research validation")
    answer = message(102, "Paper A: https://example.org/paper")
    with patch.object(gateway.bot._connection, "user", NS(id=9)):
        thread = Thread([message(101, "", True), message(102, answer.content, True)], starter)
        turns = await gateway.replay(thread, before)
        expect(
            turns
            == [
                {"role": "user", "content": starter.content},
                {"role": "assistant", "content": answer.content},
            ]
        )
        thread.parent.fetch_message.assert_awaited_once_with(100)
        print("  [PASS] opening question and first answer survive follow-up")

        with patch.object(settings, "history_limit", 2):
            thread = Thread([message(i, str(i)) for i in range(110, 120)], starter)
            turns = await gateway.replay(thread, before)
            expect([m["content"] for m in turns] == [starter.content, "118", "119"])
        print("  [PASS] newest bounded window replays chronologically")

        thread = Thread([message(102, answer.content, True)], starter)
        thread.parent.fetch_message.side_effect = discord.NotFound(
            NS(status=404, reason="Not Found"), "deleted"
        )
        turns = await gateway.replay(thread, before)
        expect(turns == [{"role": "assistant", "content": answer.content}])
        print("  [PASS] missing starter never erases assistant history")

        thread = Thread([starter, message(102, answer.content, True)], starter)
        turns = await gateway.replay(thread, before)
        expect(len(turns) == 2)
        thread.parent.fetch_message.assert_not_awaited()
        print("  [PASS] existing starter is not duplicated")

        thread = Thread([message(102, answer.content, True)], starter)
        thread.type = discord.ChannelType.private_thread
        await gateway.replay(thread, before)
        thread.parent.fetch_message.assert_not_awaited()
        print("  [PASS] private thread does not read parent messages")
    raise SystemExit(summary())


if __name__ == "__main__":
    asyncio.run(main())
