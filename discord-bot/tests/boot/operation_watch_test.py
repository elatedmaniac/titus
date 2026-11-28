"""A running operation is remembered for its thread and reported there once, on the callback."""

from _check import check_true, expect, summary  # noqa: E402

import asyncio
import json
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from app import metrics, operation_watch
from app.config import settings

create = json.dumps(
    {
        "resource": {"id": "res-1", "kind": "graph", "name": "security-cpg", "state": "starting"},
        "operation": {
            "id": "op-1",
            "resource_id": "res-1",
            "action": "provision",
            "state": "requested",
        },
    }
)
mutate = json.dumps({"id": "op-2", "resource_id": "res-1", "action": "mutate", "state": "running"})
finished = json.dumps(
    {"id": "op-3", "resource_id": "res-1", "action": "mutate", "state": "succeeded"}
)

expect(
    operation_watch.pending_operation(create)
    == {
        "operation_id": "op-1",
        "resource_id": "res-1",
        "action": "provision",
        "name": "security-cpg",
    }
)
expect(operation_watch.pending_operation(mutate)["operation_id"] == "op-2")
for text in (finished, "Resource request refused or unavailable.", "[]", json.dumps({"ok": True})):
    check_true(text, operation_watch.pending_operation(text) is None)

with (
    tempfile.TemporaryDirectory() as d,
    patch.object(settings, "feed_db_path", str(Path(d) / "feeds.db")),
):
    expect(operation_watch.record(create, tool="resource_create", thread_id="777", email="a@x.io"))
    expect(
        not operation_watch.record(finished, tool="graph_write", thread_id="777", email="a@x.io")
    )
    expect(operation_watch.take("nope") is None)
    entry = operation_watch.take("op-1")
    expect(
        entry["thread_id"] == "777" and entry["label"] == "resource_create provision (security-cpg)"
    )
    expect(operation_watch.take("op-1") is None)  # told once

    text = operation_watch.message(entry, {"outcome": "succeeded"})
    expect(text.startswith("Done:") and "security-cpg" in text and "ready to use" in text)
    text = operation_watch.message(
        entry, {"outcome": "failed", "error": "authorization_or_state_changed"}
    )
    expect(text.startswith("Failed:") and "authorization_or_state_changed" in text)

    # The callback posts to the recorded thread, and only while someone waits.
    operation_watch.record(mutate, tool="graph_write", thread_id="888", email="a@x.io")
    channel = SimpleNamespace(send=AsyncMock())
    bot = SimpleNamespace(get_channel=Mock(return_value=channel), fetch_channel=AsyncMock())

    async def main():
        pass
        expect(
            await metrics.operation_completed({"operation_id": "op-2", "outcome": "succeeded"}, bot)
            == "posted"
        )
        bot.get_channel.assert_called_with(888)
        expect("graph_write mutate" in channel.send.call_args.args[0])
        expect(
            await metrics.operation_completed({"operation_id": "op-2", "outcome": "succeeded"}, bot)
            == "nobody waiting"
        )
        expect(await metrics.operation_completed({}, bot) == "no operation id")
        # A thread the gateway cannot see is reported, not raised.
        bot.get_channel.return_value = None
        bot.fetch_channel.side_effect = RuntimeError("gone")
        operation_watch.record(
            mutate.replace("op-2", "op-9"), tool="graph_write", thread_id="1", email="a@x.io"
        )
        expect(
            (await metrics.operation_completed({"operation_id": "op-9"}, bot)).startswith(
                "delivery pending"
            )
        )

    asyncio.run(main())

# The tool result gains the note only for a still-running operation.
expect(operation_watch.NOTE.startswith(" This continues in the background"))
expect("resource_create" in operation_watch.TOOLS and "graph_query" not in operation_watch.TOOLS)

raise SystemExit(summary())
