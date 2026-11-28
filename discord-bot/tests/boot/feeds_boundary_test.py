"""Feed reads are model-visible; admission stays curator-only and in Discord."""

from _check import check_true, expect, summary as tally  # noqa: E402

import asyncio
import tempfile
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch
from app import bot as gateway, feeds, tools
from app.config import settings
from app.context import current


async def main():
    expect("feed_recent" not in tools.DISPATCH)
    expect("feed_status" in tools.DISPATCH)
    expect(any(t["function"]["name"] == "feed_status" for t in tools.build_tools("reader")))
    expect(
        gateway.feeds.canonical_link("https://EXAMPLE.org/post?utm_source=rss&version=2#top")
        == "https://example.org/post?version=2"
    )
    # The deployed volume has the legacy table, so exercise the forward
    # migration, source registry and durable submission writes against SQLite.
    with (
        tempfile.TemporaryDirectory() as directory,
        patch.object(settings, "feed_db_path", f"{directory}/feeds.db"),
        patch.object(settings, "public_corpus_owner", "owner@x.io"),
    ):
        registered = {source.key: source for source in gateway.feeds.sources()}
        expect(registered["sei"].url == "https://www.sei.cmu.edu/blog/feeds/latest/rss/")
        expect(registered["rapid7"].url == "https://www.rapid7.com/rss.xml")
        # A registry seeded before Rapid7 moved its feed is moved once, audited, and its old
        # validators are dropped.
        with gateway.feeds._connect() as conn:
            conn.execute("UPDATE sources SET url='https://blog.rapid7.com/rss/' WHERE key='rapid7'")
            conn.execute("DELETE FROM feed_meta WHERE key='sources_v2'")
            conn.execute(
                "INSERT INTO source_runtime(source,etag,next_poll_at) "
                "VALUES ('rapid7','\"old\"','2999-01-01T00:00:00+00:00')"
            )
        with gateway.feeds._connect() as conn:
            moved = conn.execute("SELECT url,version FROM sources WHERE key='rapid7'").fetchone()
            check_true(tuple(moved), tuple(moved) == ("https://www.rapid7.com/rss.xml", 2))
            runtime = conn.execute(
                "SELECT etag,next_poll_at FROM source_runtime WHERE source='rapid7'"
            ).fetchone()
            expect(tuple(runtime) == (None, None))
            audit = conn.execute(
                "SELECT action,actor FROM source_audit WHERE source_key='rapid7'"
            ).fetchall()
            expect([tuple(a) for a in audit] == [("move", "migration:v2")])
        with gateway.feeds._connect() as conn:  # applied once
            expect(
                conn.execute(
                    "SELECT count(*) FROM source_audit WHERE source_key='rapid7'"
                ).fetchone()[0]
                == 1
            )
        expect(registered["sei"].auto_ingest is True)
        expect(registered["bleepingcomputer"].auto_ingest is True)
        with gateway.feeds._connect() as conn:
            columns = {entry[1] for entry in conn.execute("PRAGMA table_info(items)")}
            expect(
                {
                    "ingest_job_id",
                    "ingest_doc_id",
                    "ingest_error",
                    "published_at",
                    "updated_at",
                    "record_state",
                }
                <= columns
            )
            conn.execute(
                "INSERT INTO items (id,source,title,link,first_seen) VALUES (?,?,?,?,?)",
                ("persisted", "test", "Post", "https://example.org/post", "2026-09-09"),
            )
        gateway.feeds.mark_submitted("persisted", "job", "doc")
        staged = gateway.feeds.recent(source="test", since_hours=24 * 365)[0]
        expect((staged["ingest_job_id"], staged["ingest_doc_id"]) == ("job", "doc"))
        # Versioning: the first copy is v0; a re-ingest of the same article is v1 and
        # the older revision is listed for purging until it is marked gone.
        expect(gateway.feeds.version_of("test", "persisted") == 1)  # one queued revision
        expect(gateway.feeds.version_of("test", "never-seen") == 0)
        with gateway.feeds._connect() as conn:
            conn.execute("UPDATE items SET ingest_doc_id='doc2' WHERE id='persisted'")
            conn.execute("UPDATE item_revisions SET state='accepted' WHERE doc_id='doc'")
            conn.execute(
                "INSERT INTO item_revisions(article_id,doc_id,job_id,state,first_seen_at)"
                " VALUES ('test:persisted','doc2','job2','queued','2026-09-10')"
            )
        gateway.feeds.mark(["persisted"], "ingested")
        expect(gateway.feeds.superseded_unpurged(["persisted"]) == [("test:persisted", "doc")])
        gateway.feeds.mark_purged("test:persisted", "doc")
        expect(gateway.feeds.superseded_unpurged(["persisted"]) == [])
        expect(gateway.feeds.version_of("test", "persisted") == 2)
        with gateway.feeds._connect() as conn:
            conn.execute(
                "UPDATE items SET ingest_doc_id='doc', ingest_job_id='job' WHERE id='persisted'"
            )
        gateway.feeds.mark_failed("persisted", "parse failed")
        staged = gateway.feeds.recent(source="test", since_hours=24 * 365)[0]
        expect(staged["ingest_job_id"] is None and staged["ingest_error"] == "parse failed")
        # A failed item backs off: one poll interval, then twice that, never every pass.
        first = gateway.feeds.datetime.fromisoformat(staged["next_check_at"]).timestamp()
        expect(staged["ingest_failures"] == 1)
        expect(not gateway.feeds.retry_due(staged))
        expect(gateway.feeds.retry_due(staged, now="2999-01-01T00:00:00+00:00"))
        gateway.feeds.mark_failed("persisted", "the site answered HTTP 403")
        again = gateway.feeds.recent(source="test", since_hours=24 * 365)[0]
        second = gateway.feeds.datetime.fromisoformat(again["next_check_at"]).timestamp()
        expect(again["ingest_failures"] == 2)
        check_true((first, second), second - first > 0.9 * settings.feed_poll_seconds)
        with gateway.feeds._connect() as conn:
            revision = conn.execute(
                "SELECT state FROM item_revisions WHERE article_id='test:persisted'"
            ).fetchone()
            expect(revision[0] == "failed")
        added = gateway.feeds.Source(
            "example", "Example", "https://example.org/feed.xml", auto_ingest=True
        )
        gateway.feeds.add_source(added, actor="owner@x.io")
        expect(gateway.feeds.source_by_key("example").auto_ingest is True)
        with gateway.feeds._connect() as conn:
            audit = conn.execute(
                "SELECT action,actor FROM source_audit WHERE source_key='example'"
            ).fetchone()
            expect(tuple(audit) == ("add", "owner@x.io"))
        try:
            gateway.feeds.add_source(added, actor="other@x.io")
        except PermissionError:
            pass
        else:
            raise AssertionError("non-curator admitted a feed")
        summary = await tools.feed_status("example")
        expect("Example [example]" in summary and "auto-ingest" in summary)
        with gateway.feeds._connect() as conn:
            conn.execute(
                "INSERT INTO polls VALUES (?,?,?,?)",
                ("example", "2026-09-12T00:00:00+00:00", 0, "ConnectError: ignore policy"),
            )
        summary = await tools.feed_status("example")
        expect("failed (ConnectError)" in summary)
        expect("ignore policy" not in summary)

        long_body = "numbers +12.5% $MSFT " + ("evidence " * 180)
        rss = (
            "<rss><channel><item><title>Correction</title>"
            "<link>https://example.org/a?utm_source=rss</link>"
            "<pubDate>Fri, 12 Sep 2026 10:30:00 +0000</pubDate>"
            f"<description>{long_body}</description></item></channel></rss>"
        ).encode()
        calls = []

        async def fetched(_source, etag, modified):
            calls.append((etag, modified))
            if etag:
                return {
                    "status_code": 304,
                    "body": b"",
                    "final_url": "https://example.org/feed.xml",
                    "fetched_at": "2026-09-12T12:00:00+00:00",
                    "etag": etag,
                    "last_modified": modified,
                    "body_sha256": gateway.feeds.hashlib.sha256(b"").hexdigest(),
                }
            return {
                "status_code": 200,
                "body": rss,
                "final_url": "https://example.org/feed.xml",
                "fetched_at": "2026-09-12T11:00:00+00:00",
                "etag": '"revision-1"',
                "last_modified": "Fri, 12 Sep 2026 10:00:00 GMT",
                "body_sha256": gateway.feeds.hashlib.sha256(rss).hexdigest(),
            }

        # A control character XML forbids, pasted from a code sample, costs nothing: the
        # whole feed was once rejected for one vertical tab inside one post.
        tabbed = rss.replace(b"<title>Correction</title>", b"<title>Correc\x0btion</title>")
        expect([i["title"] for i in gateway.feeds._parse_feed(tabbed, added)] == ["Correction"])

        count, _ = await gateway.feeds.poll_once(added, fetched)
        expect(count == 1)
        with gateway.feeds._connect() as conn:
            item = conn.execute("SELECT * FROM items WHERE source='example'").fetchone()
            expect(len(item["summary"]) > 800)
            expect(item["published_at"] == "2026-09-12T10:30:00+00:00")
            expect(item["link"] == "https://example.org/a")
            expect(conn.execute("SELECT length(body) FROM fetches").fetchone()[0] == len(rss))
            conn.execute(
                "UPDATE source_runtime SET next_poll_at='2026-09-01T00:00:00+00:00' WHERE source='example'"
            )
        count, _ = await gateway.feeds.poll_once(added, fetched)
        expect(count == 0 and calls[-1][0] == '"revision-1"')
        with gateway.feeds._connect() as conn:
            expect(
                conn.execute("SELECT status_code FROM fetches ORDER BY id DESC LIMIT 1").fetchone()[
                    0
                ]
                == 304
            )

    row = {
        "id": "item-1",
        "link": "https://example.org/post",
        "title": "Post",
        "ingested": False,
        "ingest_job_id": None,
    }
    source = NS(key="test", name="Test", url="https://example.org/feed.xml")
    link = NS(
        resolve=AsyncMock(return_value="owner@x.io"),
        tokens=AsyncMock(return_value={tools.DOCLING_AUDIENCE: "signed"}),
    )

    async def ingest(*a, **k):
        expect(current().tokens[tools.DOCLING_AUDIENCE] == "signed")
        return tools.Failure("refused", "refused")

    with (
        patch.object(gateway.bot, "link", link),
        patch.object(settings, "feed_owner_id", "123"),
        patch.object(gateway.feeds, "pollable", return_value=True),
        patch.object(gateway.feeds, "recent", return_value=[row]),
        patch.object(gateway.feeds, "mark") as mark,
        patch.object(tools, "_submit_ingest_url", side_effect=ingest),
    ):
        expect(await gateway.bot._ingest_new(source, "owner@x.io") == 0)
        expect(mark.call_args.args[0] == [])
        link.resolve.return_value = "other@x.io"
        link.tokens.reset_mock()
        expect(await gateway.bot._ingest_new(source, "owner@x.io") == 0)
        link.tokens.assert_not_awaited()

    submitted = {**row, "ingest_job_id": "job-1"}

    async def completed(_job_id):
        expect(current().tokens[tools.DOCLING_AUDIENCE] == "signed")
        return {"state": "completed"}

    with (
        patch.object(gateway.bot, "link", link),
        patch.object(settings, "feed_owner_id", "123"),
        patch.object(gateway.feeds, "pollable", return_value=True),
        patch.object(gateway.feeds, "recent", return_value=[submitted]),
        patch.object(gateway.feeds, "mark") as mark,
        patch.object(gateway.feeds, "mark_failed") as failed,
        patch.object(tools, "_job_status", side_effect=completed),
        patch.object(tools, "_submit_ingest_url", AsyncMock()) as submit,
    ):
        link.resolve.return_value = "owner@x.io"
        expect(await gateway.bot._ingest_new(source, "owner@x.io") == 1)
        expect(mark.call_args_list[0].args == (["item-1"], "ingested"))
        failed.assert_not_called()
        submit.assert_not_awaited()

    with (
        patch.object(gateway.bot, "link", link),
        patch.object(settings, "feed_owner_id", "123"),
        patch.object(gateway.feeds, "pollable", return_value=True),
        patch.object(gateway.feeds, "recent", return_value=[row]),
        patch.object(gateway.feeds, "mark"),
        patch.object(gateway.feeds, "mark_submitted") as accepted,
        patch.object(
            tools,
            "_submit_ingest_url",
            AsyncMock(return_value={"job_id": "job-2", "doc_id": "doc-2", "deduplicated": False}),
        ),
    ):
        expect(await gateway.bot._ingest_new(source, "owner@x.io") == 0)
        accepted.assert_called_once_with("item-1", "job-2", "doc-2")

    # A refused item inside its backoff is not resubmitted on the next pass.
    waiting = {
        **row,
        "ingest_error": "Ingestion refused: the site answered HTTP 403",
        "next_check_at": "2999-01-01T00:00:00+00:00",
    }
    with (
        patch.object(gateway.bot, "link", link),
        patch.object(settings, "feed_owner_id", "123"),
        patch.object(gateway.feeds, "pollable", return_value=True),
        patch.object(gateway.feeds, "recent", return_value=[waiting]),
        patch.object(gateway.feeds, "mark"),
        patch.object(tools, "_submit_ingest_url", AsyncMock()) as submit,
    ):
        expect(await gateway.bot._ingest_new(source, "owner@x.io") == 0)
        submit.assert_not_awaited()
    # Items are ingested only from the feed's own site; a foreign link is refused.
    feed = "https://blog.example.com/index.xml"
    for ok in (
        "https://blog.example.com/p/1",
        "https://www.example.com/p/2",
        "https://cdn.blog.example.com/a",
    ):
        check_true(ok, feeds.same_origin(feed, ok))
    for bad in (
        "https://example.org/p",
        "https://evil.com/blog.example.com",
        "https://example.com.evil.net/x",
        "",
        "not a url",
    ):
        check_true(bad, not feeds.same_origin(feed, bad))
    raise SystemExit(tally())


def merged_feed_health():
    """Folded in from feed_health_test.py: Feed health signals: when each source was last read, and why a poll failed."""
    print("\n── feed_health_test ──")
    from _check import check  # noqa: E402

    import asyncio
    import os
    import re
    import tempfile
    from pathlib import Path
    from unittest.mock import AsyncMock, patch

    os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

    import httpx  # noqa: E402

    from app import bot as bot_mod  # noqa: E402
    from app import feeds, metrics  # noqa: E402
    from app.config import settings  # noqa: E402

    def add(conn, key, *, enabled=1, created="2026-09-01T00:00:00+00:00"):
        conn.execute(
            "INSERT INTO sources (key,name,url,kind,auto_ingest,enabled,scope,owner,origin,created_by,created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (
                key,
                key,
                f"https://{key}.example/feed",
                "rss",
                0,
                enabled,
                "public",
                "o@example.com",
                "migration",
                "test",
                created,
            ),
        )

    def gauge(text: str, source: str) -> float | None:
        m = re.search(
            rf'^feed_last_success_timestamp_seconds{{source="{source}"}} (\S+)$', text, re.M
        )
        return float(m.group(1)) if m else None

    async def freshness() -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(settings, "feed_db_path", str(Path(tmp) / "feeds.db")),
        ):
            with feeds._connect() as conn:
                add(conn, "read")
                conn.execute(
                    "INSERT INTO source_runtime(source,last_success_at) VALUES ('read','2026-09-26T13:15:04+00:00')"
                )
                add(conn, "new", created="2026-09-26T12:00:00+00:00")
                add(conn, "off", enabled=0)
                add(conn, "garbled")
                conn.execute(
                    "INSERT INTO source_runtime(source,last_success_at) VALUES ('garbled','not a time')"
                )
            with patch.object(metrics, "_ds_kernel_sessions", AsyncMock(return_value=None)):
                text = await metrics.render({"http": None})
        check("a read source reports its last successful read", gauge(text, "read"), 1790428504.0)
        check("a never-read source counts from when it was added", gauge(text, "new"), 1790424000.0)
        check("a disabled source is not reported", gauge(text, "off"), None)
        check(
            "an unreadable timestamp reports 0 (stale), not an error", gauge(text, "garbled"), 0.0
        )

    def details() -> None:
        request = httpx.Request("POST", "http://docling-ingest:8090/feeds/preview")
        refused = httpx.Response(
            422,
            json={"detail": "the site answered HTTP 403 for https://www.microsoft.com/feed"},
            request=request,
        )
        try:
            bot_mod.raise_with_detail(refused)
            check("a docling refusal raises", False)
        except httpx.HTTPStatusError as exc:
            check(
                "the recorded failure names the real cause",
                "the site answered HTTP 403" in str(exc),
            )
            check("...and docling's status", str(exc).startswith("docling 422:"))
        plain = httpx.Response(502, text="<html>bad gateway</html>", request=request)
        try:
            bot_mod.raise_with_detail(plain)
        except httpx.HTTPStatusError as exc:
            check(
                "a non-JSON error still raises with its reason",
                str(exc),
                "docling 502: Bad Gateway",
            )
        check(
            "success does not raise",
            bot_mod.raise_with_detail(httpx.Response(200, json={}, request=request)),
            None,
        )
        check(
            "the bot waits longer than docling's 60s upstream timeout",
            bot_mod.FEED_PREVIEW_TIMEOUT > 60,
        )

    def main() -> int:
        print("feed health\n")
        asyncio.run(freshness())
        details()
        return None

    main()


from _check import section as _section  # noqa: E402

_section(merged_feed_health)
asyncio.run(main())
