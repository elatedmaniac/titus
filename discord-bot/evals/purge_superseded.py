"""Remove superseded feed revisions from the corpus; only the newest copy of an article stays.

One-off backfill for revisions recorded before purging was part of ingestion
(app/bot.py `_purge_superseded`). Run inside the bot with AGENT_TOKENS:
  scripts/test.sh purge-superseded [--dry-run]
"""

from __future__ import annotations

import asyncio
import sys

from app import feeds, tools
from app.context import bind
from evals.load_graph_records import context


async def main(dry_run: bool) -> int:
    with feeds._connect() as conn:
        rows = conn.execute(
            "SELECT article_id, doc_id FROM item_revisions WHERE state='superseded' AND purged_at IS NULL"
        ).fetchall()
    print(f"{len(rows)} superseded revisions still in the corpus")
    ctx = context("purge-superseded")
    purged = failed = 0
    for row in rows:
        if dry_run:
            print("would delete", row["doc_id"][:12], row["article_id"])
            continue
        with bind(ctx):
            result = await tools.rag_delete(row["doc_id"])
        if isinstance(result, tools.Failure):
            failed += 1
            print("FAILED", row["doc_id"][:12], row["article_id"], result)
            continue
        feeds.mark_purged(row["article_id"], row["doc_id"])
        purged += 1
        print(str(result)[:100])
    print(f"purged {purged}, failed {failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main("--dry-run" in sys.argv)))
