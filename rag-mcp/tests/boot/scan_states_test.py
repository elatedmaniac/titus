"""rag-mcp's job polling understands docling's malware hash-check states."""

import asyncio
import os
import sys

from _check import check_true, summary  # noqa: E402
from unittest.mock import patch

import httpx

os.environ.setdefault("RAG_MCP_ACTING_USER", "eval@example.com")
os.environ.setdefault("RAG_MCP_AUTHORIZED_EMAILS", "eval@example.com")

from app import server as srv  # noqa: E402


def answering(job):
    async def get(path, **kwargs):
        return httpx.Response(200, json=job, request=httpx.Request("GET", "http://d" + path))

    return get


async def poll(job, timeout=5):
    with patch.object(srv._docling, "get", answering(job)):
        return await srv._await_job("job-1", timeout)


async def main():
    held = await poll({"state": "held", "scan": {"sha256": "c" * 64}})
    check_true("held ends polling", held.startswith("Held for curator review"))
    check_true("held says not to re-ingest", "do not ingest it again" in held)
    check_true("held names the hash prefix", "c" * 12 in held)
    blocked = await poll({"state": "quarantined", "scan": {"malicious": 3, "harmless": 1}})
    check_true("quarantined ends polling", blocked.startswith("Blocked"))
    check_true("quarantined reports engines", "3/4" in blocked)
    waiting = await poll({"state": "scanning", "scan": {"queue_position": 2, "eta_seconds": 9000}})
    check_true("a long scan wait returns early", "position 2" in waiting)
    check_true("and points to rag_job", "rag_job(job-1)" in waiting)
    cancelled = await poll({"state": "cancelled"})
    check_true("cancelled ends polling", "cancelled" in cancelled)
    done = await poll(
        {"state": "completed", "doc_id": "d1", "scan": {"status": "unknown", "flags": ["unknown"]}}
    )
    check_true("an unknown text admission is flagged", "unknown to VirusTotal" in done)
    check_true(
        "a held job without a scan summary still reads plainly",
        srv._parked({"state": "held"}).startswith("Held for curator review"),
    )

    sys.exit(summary())


asyncio.run(main())
