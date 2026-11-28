"""A valid token for the wrong application must never register commands."""

from _check import expect, summary  # noqa: E402

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from app import ingest_tracking
from app.bot import ResearchBot
from app.config import settings


async def main():
    tree = SimpleNamespace(
        sync=AsyncMock(), copy_global_to=Mock(), remove_command=Mock(), get_commands=lambda: []
    )
    client = SimpleNamespace(
        application_id=123, tree=tree, add_view=Mock(), add_dynamic_items=Mock()
    )
    with patch.object(settings, "application_id", "456"):
        try:
            await ResearchBot.setup_hook(client)
        except RuntimeError:
            pass
        else:
            raise AssertionError("Wrong bot identity accepted")
        tree.sync.assert_not_called()
        tree.copy_global_to.assert_not_called()
        client.add_view.assert_not_called()
        client.add_dynamic_items.assert_not_called()
    with (
        patch.object(settings, "application_id", "123"),
        patch.object(settings, "metrics_port", 0),
        patch.object(settings, "feed_poll_seconds", 0),
        patch.object(settings, "onboard_notice_seconds", 0),
        patch("app.bot.local_api.start", AsyncMock(return_value=Mock())),
        patch("app.bot.command_policy.worker", AsyncMock()),
    ):
        client.loop = asyncio.get_running_loop()
        await ResearchBot.setup_hook(client)
        await client._command_roles_task
        expect(tree.sync.await_count == 2)
        client.add_view.assert_called_once()
        expect(client.add_view.call_args.args[0].is_persistent())
        # Track-ingest buttons are rebuilt from their custom_id after a restart.
        client.add_dynamic_items.assert_called_once_with(ingest_tracking.TrackButton)
    raise SystemExit(summary())


asyncio.run(main())
