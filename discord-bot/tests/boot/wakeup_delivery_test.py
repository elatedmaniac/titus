"""Durable callback acceptance, delivery retry, duplicate suppression and lease recovery."""

from _check import run_unittest  # noqa: E402

from pathlib import Path
import tempfile
from types import SimpleNamespace
import time
import unittest
from unittest.mock import AsyncMock, Mock, patch

from aiohttp import ClientSession, web

from app import wakeup_delivery as delivery
from app.config import settings


class Delivery(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.setting = patch.object(
            settings, "feed_db_path", str(Path(self.directory.name) / "feeds.db")
        )
        self.setting.start()
        self.addCleanup(self.setting.stop)
        self.payload = {
            "kind": "goal_wakeup",
            "ticket": "TKT-0001",
            "wakeup_id": "w1",
            "thread_id": "123",
        }
        self.channel = SimpleNamespace(send=AsyncMock())
        self.bot = SimpleNamespace(
            get_channel=Mock(return_value=self.channel), fetch_channel=AsyncMock()
        )

    async def test_send_failure_retained_then_restart_retry_and_dedup(self):
        key = delivery.enqueue(self.payload)
        self.channel.send.side_effect = RuntimeError("offline")
        self.assertTrue((await delivery.deliver(self.bot, key)).startswith("delivery pending"))
        with delivery.connect() as conn, conn:
            self.assertEqual(conn.execute("SELECT state FROM inbox").fetchone()[0], "pending")
        self.assertEqual(await delivery.deliver(self.bot, key), "nobody waiting", "backoff holds")
        self.channel.send.side_effect = None
        later = time.time() + 3601  # past the longest backoff
        with patch.object(delivery, "_now", lambda: later):
            self.assertEqual(await delivery.deliver(self.bot, key), "posted")
        self.assertEqual(delivery.enqueue(self.payload), key)
        self.assertEqual(await delivery.deliver(self.bot, key), "nobody waiting")
        self.assertEqual(self.channel.send.await_count, 2)

    async def test_claim_lease_prevents_double_send_and_recovers_after_expiry(self):
        key = delivery.enqueue(self.payload)
        old = delivery.claim(key)
        self.assertIsNone(delivery.claim(key))
        later = time.time() + 61  # past the 60 s lease
        with patch.object(delivery, "_now", lambda: later):
            new = delivery.claim(key)
        delivery.finish(old)
        with delivery.connect() as conn:
            self.assertEqual(conn.execute("SELECT state FROM inbox").fetchone()[0], "pending")
        delivery.finish(new)

    async def test_conflicting_identity_and_oversized_payload_refused(self):
        delivery.enqueue(self.payload)
        with self.assertRaises(ValueError):
            delivery.enqueue({**self.payload, "thread_id": "456"})
        with self.assertRaises(ValueError):
            delivery.enqueue({**self.payload, "padding": "x" * 8192})

    async def test_delivery_is_notification_only(self):
        key = delivery.enqueue(self.payload)
        self.assertEqual(await delivery.deliver(self.bot, key), "posted")
        self.assertIn("fresh authorization", self.channel.send.call_args.args[0])

    async def test_http_accepts_only_authenticated_durable_enqueue(self):
        from app import metrics

        app = web.Application()
        app["bot"] = self.bot
        app.router.add_post("/operations/completed", metrics._operation_handler)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        try:
            with patch.object(settings, "operation_notify_token", "fixture-token" * 3):
                async with ClientSession() as client:
                    url = f"http://127.0.0.1:{port}/operations/completed"
                    async with client.post(url, json=self.payload) as response:
                        self.assertEqual(response.status, 401)
                    async with client.post(
                        url,
                        json=self.payload,
                        headers={"Authorization": "Bearer " + "fixture-token" * 3},
                    ) as response:
                        body = await response.json()
                        print(f"POST loopback /operations/completed: {response.status} {body}")
                        self.assertEqual(response.status, 200)
                        self.assertEqual(body["delivery"], "durably queued")
                    self.channel.send.assert_not_awaited()
                    with delivery.connect() as conn:
                        self.assertEqual(
                            conn.execute("SELECT state FROM inbox").fetchone()[0], "pending"
                        )
        finally:
            await runner.cleanup()


if __name__ == "__main__":
    raise SystemExit(run_unittest(Delivery))
