"""Feed commands: authorization, adversarial inputs, dates and revocation."""

import asyncio
import json
import os
import subprocess
import tempfile
import unittest
from contextlib import ExitStack
from datetime import UTC, datetime
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, Mock, patch

import discord

from app import bot as gateway, feed_reports, feeds, tools
from app.config import settings

OWNER = "eval@example.com"
NOW = datetime(2026, 3, 10, tzinfo=UTC)
INJECTION = "x'; DROP TABLE sources; --"


def interaction():
    member = Mock(spec=discord.Member)
    member.id = 123
    member.roles = [NS(id=1)]
    return NS(
        guild=NS(id=1),
        channel=NS(id=1),
        channel_id=1,
        user=member,
        response=NS(send_message=AsyncMock(), defer=AsyncMock()),
        edit_original_response=AsyncMock(),
        followup=NS(send=AsyncMock()),
    )


class FeedCommands(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        directory = self.stack.enter_context(tempfile.TemporaryDirectory())
        self.stack.enter_context(patch.object(settings, "feed_db_path", f"{directory}/feeds.db"))
        self.stack.enter_context(patch.object(settings, "public_corpus_owner", OWNER))
        self.identity = NS(resolve=AsyncMock(return_value=OWNER), tokens=AsyncMock())
        self.stack.enter_context(patch.object(gateway.bot, "link", self.identity))
        feeds.sources()
        with feeds._connect() as conn:
            conn.execute("UPDATE sources SET enabled=0")
        feeds.add_source(
            feeds.Source("sample", "Sample", "https://example.org/feed", auto_ingest=True),
            actor=OWNER,
        )

    def item(
        self,
        key,
        published,
        *,
        raw=None,
        source="sample",
        title="A security report",
        summary="Publisher account",
    ):
        with feeds._connect() as conn:
            conn.execute(
                "INSERT INTO items(id,source,title,link,summary,cves,published_at,published,first_seen,ingested,next_check_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,1,?)",
                (
                    key,
                    source,
                    title,
                    "https://example.org/" + key,
                    summary,
                    "CVE-2026-12345",
                    published,
                    raw,
                    "2026-03-08T12:00:00+00:00",
                    "2026-03-01T00:00:00+00:00",
                ),
            )

    def snapshot(self, **kwargs):
        return feed_reports.daily_snapshot(
            day="2026-03-08", timezone="America/Los_Angeles", now=NOW, **kwargs
        )

    def transition(self, enabled, *, actor=OWNER, version=None, key="sample"):
        if version is None:
            version = feeds.source_by_key(key).version
        return feeds.set_source_enabled(key, enabled, actor=actor, version=version)

    def test_dates_and_read_only_digest(self):
        self.item("start", "2026-03-08T08:00:00+00:00")
        self.item("last", "2026-03-09T06:59:59+00:00")
        self.item("end", "2026-03-09T07:00:00+00:00")
        self.item("old", "2026-01-01T00:00:00+00:00")
        self.item("unknown", None)
        self.item("legacy", None, raw="Sun, 08 Mar 2026 12:00:00 GMT")
        self.item("disabled", "2026-03-08T12:00:00+00:00", source="sei")
        with feeds._connect() as conn:
            before = [tuple(row) for row in conn.execute("SELECT * FROM items ORDER BY id")]
        report = self.snapshot()
        self.assertEqual(report["total"], 3)
        self.assertEqual(report["undated"], 1)
        self.assertEqual(report["start"], "2026-03-08T08:00:00+00:00")
        self.assertEqual(report["end"], "2026-03-09T07:00:00+00:00")
        self.assertEqual({row["id"] for row in report["entries"]}, {"start", "last", "legacy"})
        with feeds._connect() as conn:
            self.assertEqual(
                before, [tuple(row) for row in conn.execute("SELECT * FROM items ORDER BY id")]
            )

    def test_report_limits_and_invalid_inputs(self):
        for index in range(12):
            self.item(str(index), "2026-03-08T12:00:00+00:00")
        self.assertEqual(len(self.snapshot(limit=100)["entries"]), 10)
        for kwargs in (
            {"day": INJECTION},
            {"day": "2026-02-30"},
            {"day": "2027-01-01"},
            {"timezone": "../../etc/passwd"},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                feed_reports.daily_snapshot(now=NOW, **kwargs)

    def test_sql_values_cannot_change_queries(self):
        self.item(INJECTION, "2026-03-08T12:00:00+00:00", title=INJECTION, summary=INJECTION)
        for operation in (
            lambda: self.snapshot(source=INJECTION),
            lambda: feeds.set_source_enabled(INJECTION, False, actor=OWNER, version=1),
            lambda: feeds.mark([INJECTION], "ingested=0; DROP TABLE sources; --"),
        ):
            with self.assertRaises(ValueError):
                operation()
        # Both bound IDs and stored publisher strings remain literal values.
        feeds.mark([INJECTION], "alerted")
        feeds.mark(["' OR 1=1 --"], "ingested")
        report = self.snapshot()
        self.assertEqual(report["entries"][0]["title"], INJECTION)
        with feeds._connect() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM sources").fetchone()[0], 15)
            self.assertEqual(
                conn.execute("SELECT alerted FROM items WHERE id=?", (INJECTION,)).fetchone()[0], 1
            )

    def test_audited_removal_restore_and_optimistic_version(self):
        self.item("kept", "2026-03-08T12:00:00+00:00")
        source = feeds.source_by_key("sample")
        with self.assertRaises(PermissionError):
            self.transition(False, actor="boss@example.com")
        self.assertTrue(self.transition(False))
        self.assertFalse(feeds.pollable(source, ingest=True))
        self.assertFalse(self.transition(False))
        self.assertEqual(self.snapshot()["total"], 0)
        with self.assertRaises(ValueError):
            self.snapshot(source="sample")
        with self.assertRaises(ValueError):
            self.transition(True, version=source.version)
        self.assertTrue(self.transition(True))
        self.assertTrue(feeds.pollable(source, ingest=True))
        with feeds._connect() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM items").fetchone()[0], 1)
            audit = conn.execute(
                "SELECT action,actor,detail FROM source_audit WHERE source_key='sample' ORDER BY id"
            ).fetchall()
        self.assertEqual([row["action"] for row in audit], ["add", "remove", "enable"])
        self.assertEqual(audit[1]["actor"], OWNER)
        self.assertEqual(json.loads(audit[2]["detail"])["to_version"], 3)

    async def test_removal_during_fetch_discards_response(self):
        source = feeds.source_by_key("sample")

        async def fetched(*_args):
            self.transition(False)
            return {
                "status_code": 200,
                "body": b"<rss><channel/></rss>",
                "final_url": source.url,
                "fetched_at": NOW.isoformat(),
                "body_sha256": "test",
            }

        with patch.object(
            feeds, "_parse_feed", side_effect=AssertionError("disabled response parsed")
        ):
            self.assertEqual(await feeds.poll_once(source, fetched), (0, []))
        fetch = AsyncMock(side_effect=AssertionError("disabled source fetched"))
        self.assertEqual(await feeds.poll_once(source, fetch), (0, []))
        fetch.assert_not_awaited()

    async def test_removal_during_ingestion_stops_next_submission(self):
        source = feeds.source_by_key("sample")
        rows = [
            {
                "id": key,
                "link": "https://example.org/" + key,
                "title": key,
                "ingested": 0,
                "ingest_job_id": None,
            }
            for key in ("one", "two")
        ]
        self.identity.tokens.return_value = {tools.DOCLING_AUDIENCE: "signed"}

        async def submit(*_args, **_kwargs):
            self.transition(False)
            return {"job_id": "accepted", "doc_id": "doc", "deduplicated": False}

        with (
            patch.object(feeds, "recent", return_value=rows),
            patch.object(feeds, "mark"),
            patch.object(feeds, "mark_submitted") as accepted,
            patch.object(tools, "_submit_ingest_url", side_effect=submit) as submitted,
        ):
            await gateway.bot._ingest_new(source, OWNER)
        self.assertEqual(submitted.await_count, 1)
        accepted.assert_called_once_with("one", "accepted", "doc")

    async def test_mutation_requires_owner_and_current_admin(self):
        for actor in (None, "reader@example.com", "boss@example.com"):
            self.identity.resolve.return_value = actor
            await gateway._feed_transition(interaction(), "sample", False)
            self.assertTrue(feeds.source_by_key("sample").enabled)
        self.identity.resolve.return_value = OWNER
        with patch.object(
            gateway.principals, "is_at_least", side_effect=lambda _email, tier: tier == "reader"
        ):
            await gateway._feed_transition(interaction(), "sample", False)
        self.assertTrue(feeds.source_by_key("sample").enabled)
        await gateway._feed_transition(interaction(), "sample", False)
        self.assertFalse(feeds.source_by_key("sample").enabled)
        await gateway._feed_transition(interaction(), "sample", True)
        self.assertTrue(feeds.source_by_key("sample").enabled)
        self.identity.tokens.assert_not_awaited()

    async def test_wrong_guild_channel_role_deny_before_identity(self):
        for target in ("guild", "channel", "role"):
            event = interaction()
            if target == "guild":
                event.guild.id = 2
            elif target == "channel":
                event.channel.id = 2
            else:
                event.user.roles = []
            await gateway.feed_summary_cmd.callback(event)
            event.response.send_message.assert_awaited_once()
        self.identity.resolve.assert_not_awaited()

    async def test_identity_failure_denies_reads(self):
        self.identity.resolve.side_effect = RuntimeError("unavailable")
        with patch.object(
            feed_reports, "daily_summary", side_effect=AssertionError("unauthorized read")
        ):
            event = interaction()
            await gateway.feed_summary_cmd.callback(event)
        self.assertIn("unavailable", event.edit_original_response.call_args.kwargs["content"])

    async def test_publisher_text_never_reaches_execution(self):
        self.item(
            "malicious",
            "2026-03-08T12:00:00+00:00",
            title="@everyone $(touch /tmp/pwned)",
            summary="<script>evil()</script> `sh -c evil` CVE-2026-12345 [bad](javascript:evil)",
        )
        self.identity.resolve.return_value = "reader@example.com"
        event = interaction()
        with (
            patch.object(subprocess, "Popen", side_effect=AssertionError("process spawn")),
            patch.object(os, "system", side_effect=AssertionError("shell execution")),
            patch.object(
                asyncio, "create_subprocess_exec", side_effect=AssertionError("async exec")
            ),
            patch.object(
                asyncio, "create_subprocess_shell", side_effect=AssertionError("async shell")
            ),
        ):
            await gateway.feed_summary_cmd.callback(event, day="2026-03-08")
            await gateway.feed_list_cmd.callback(interaction(), "sample")
        content = event.edit_original_response.call_args.kwargs["content"]
        self.assertNotIn("@everyone", content)
        self.assertIn("$(touch /tmp/pwned)", content)
        self.assertIn("CVE-2026-12345", content)
        self.assertEqual(
            event.edit_original_response.call_args.kwargs["allowed_mentions"].to_dict(),
            {"parse": []},
        )
        event.response.defer.assert_awaited_once_with(ephemeral=True)
        self.identity.tokens.assert_not_awaited()
        self.assertEqual(feed_reports.link("javascript:alert(1)"), "Source URL unavailable.")
        self.assertEqual(
            feed_reports.link("https://example.org/>@everyone"),
            "<https://example.org/%3E%40everyone>",
        )


result = unittest.TextTestRunner().run(
    unittest.defaultTestLoader.loadTestsFromTestCase(FeedCommands)
)
failures = len(result.errors) + len(result.failures)
print(f"{result.testsRun - failures} passed, {failures} failed")
raise SystemExit(bool(failures))
