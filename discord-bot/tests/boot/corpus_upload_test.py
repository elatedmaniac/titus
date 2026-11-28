"""Discord attachments into the corpus, and scan-aware status for every poller.

The bot never contacts VirusTotal; these checks pin what it does with docling's verdicts:
bounded downloads from the fixed CDN only, private scope by default, no signed URL ever
reaching the model or the corpus, parked jobs ending polling with a plain answer, and the
curator-only quarantine review.
"""

from _check import check, summary  # noqa: E402

import asyncio
from contextlib import asynccontextmanager
import hashlib
import json
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

import httpx

from app import (
    bot as gateway,
    command_policy as policy,
    corpus_commands,
    corpus_upload,
    scan_status,
    task_grants,
    tools,
    workload_identity,
)
from app.command_help import command_help
from app.config import settings
from app.context import RequestContext, bind

CDN = "https://cdn.discordapp.com/attachments/1/2/paper.pdf?ex=1&is=2&hm=3"


def context(email="op@example.com", *, private=False, attachments=()):
    return RequestContext(
        google_email=email,
        discord_id="42",
        channel_id="1",
        thread_id="1",
        is_admin=False,
        exec_preapproved=False,
        request_approval=AsyncMock(return_value=True),
        emit_file=AsyncMock(),
        request_id="rid",
        tier="operator",
        private_research=private,
        attachments=tuple(attachments),
    )


def attachment(name="paper.pdf", size=11, url=CDN):
    return NS(filename=name, size=size, url=url)


def body(chunks):
    """A fake bounded CDN response yielding exactly these chunks."""

    @asynccontextmanager
    async def response(provider, url):
        assert provider == "discord"

        async def aiter_raw():
            for chunk in chunks:
                yield chunk

        yield NS(aiter_raw=aiter_raw)

    return response


async def refused(coro):
    try:
        await coro
    except (ValueError, PermissionError):
        return True
    return False


async def main():
    print("── attachment download limits ──")
    data = b"hello world"
    with patch.object(corpus_upload.sources, "response", body([b"hello ", b"world"])):
        got, sha = await corpus_upload.fetch_attachment(attachment(size=len(data)))
    check("bytes are returned whole", got, data)
    check("sha256 is computed while streaming", sha, hashlib.sha256(data).hexdigest())
    check(
        "a data file is not a corpus document",
        await refused(corpus_upload.fetch_attachment(attachment("table.csv"))),
        True,
    )
    check(
        "oversize is refused before any download",
        await refused(corpus_upload.fetch_attachment(attachment(size=corpus_upload.CAP + 1))),
        True,
    )
    check(
        "a host outside the Discord CDN is refused",
        await refused(
            corpus_upload.fetch_attachment(attachment(url="https://example.com/paper.pdf"))
        ),
        True,
    )
    with patch.object(corpus_upload.sources, "response", body([b"hello"])):
        check(
            "a short read is refused",
            await refused(corpus_upload.fetch_attachment(attachment(size=len(data)))),
            True,
        )
    with patch.object(corpus_upload.sources, "response", body([data, b"!"])):
        check(
            "a body longer than its declared size is refused",
            await refused(corpus_upload.fetch_attachment(attachment(size=len(data)))),
            True,
        )

    print("── docling submission ──")
    seen = {}

    async def post(path, **kwargs):
        seen.update(path=path, **kwargs)
        return httpx.Response(202, json={"job_id": "job-1", "doc_id": "d1", "state": "scanning"})

    with patch.object(tools._docling, "post", post), bind(context()):
        job = await corpus_upload.submit(data, "paper.pdf", title="T", sha256="ab" * 32)
    check("submission returns docling's job", job["job_id"], "job-1")
    check("uploads are private by default", seen["headers"], {"X-RAG-Scope": "private"})
    options = json.loads(seen["data"]["options"])
    check(
        "provenance never carries the signed URL",
        "cdn.discordapp.com" in json.dumps(options),
        False,
    )
    check(
        "metadata names the attachment source", options["metadata"]["source"], "discord-attachment"
    )
    with bind(context()):
        check(
            "only the curator may target the public corpus",
            await refused(corpus_upload.submit(data, "paper.pdf", public=True)),
            True,
        )
    with patch.object(settings, "public_corpus_owner", "curator@example.com"):
        with patch.object(tools._docling, "post", post), bind(context("curator@example.com")):
            await corpus_upload.submit(data, "paper.pdf", public=True)
        check("the curator's public upload carries no private scope", seen["headers"], {})

    async def known_bad(path, **kwargs):
        return httpx.Response(
            409, json={"detail": "quarantined", "scan": {"malicious": 7, "harmless": 3}}
        )

    with patch.object(tools._docling, "post", known_bad), bind(context()):
        job = await corpus_upload.submit(data, "paper.pdf")
    check("known-malicious content is reported, not raised", job["state"], "quarantined")
    check("and worded with engine counts", "7/10" in scan_status.parked(job), True)

    print("── the model never sees attachment URLs ──")
    message = NS(
        content="please index this",
        mentions=[],
        attachments=[attachment(), attachment("notes.md", 5)],
    )
    with patch.object(gateway, "_strip_mention", lambda m: m.content):
        composed = gateway._compose(message)
    check("_compose emits no URL", "https://" in composed, False)
    check("_compose names attachments by index", "- 2: notes.md" in composed, True)
    check("_compose points to rag_ingest_attachment", "rag_ingest_attachment" in composed, True)
    refusal = await tools.rag_ingest_url(CDN)
    check("rag_ingest_url refuses a Discord CDN link", isinstance(refusal, tools.Failure), True)
    check("and names the replacement tool", "rag_ingest_attachment" in str(refusal), True)
    with bind(context(attachments=[attachment()])):
        bad_index = await tools.rag_ingest_attachment(2)
        check("an out-of-range index is refused", isinstance(bad_index, tools.Failure), True)
        card = tools.APPROVAL["rag_ingest_attachment"]({"index": 1})
        check("the approval card names the file", "paper.pdf" in card.detail, True)
        check("the approval card carries no URL", "https://" in card.detail, False)
    check(
        "rag_ingest_attachment is an operator tool",
        tools.TOOL_TIER["rag_ingest_attachment"],
        "operator",
    )
    check(
        "it is curated like rag_ingest_url",
        "rag_ingest_attachment" in tools.CURATED_TOOLS,
        True,
    )

    print("── pollers ──")
    jobs = []

    async def status(job_id):
        return jobs.pop(0) if len(jobs) > 1 else jobs[0]

    with patch.object(tools, "_job_status", status):
        jobs[:] = [{"state": "held", "scan": {"sha256": "c" * 64, "reason": "unknown"}}]
        held = await tools._await_job("j", timeout=5)
        check("held ends polling with a plain answer", isinstance(held, tools.Failure), False)
        check("held names curator review", "curator review" in held, True)
        jobs[:] = [{"state": "quarantined", "scan": {"malicious": 2, "undetected": 60}}]
        blocked = await tools._await_job("j", timeout=5)
        check("quarantined is a plain answer", isinstance(blocked, tools.Failure), False)
        check("quarantined reports engines", "2/62" in blocked, True)
        jobs[:] = [{"state": "scanning", "scan": {"queue_position": 3, "eta_seconds": 7200}}]
        waiting = await tools._await_job("j", timeout=5)
        check("a long scan wait returns early", "position 3" in waiting, True)
        check("and says not to re-ingest", "do NOT ingest it again" in waiting, True)
        jobs[:] = [
            {
                "state": "completed",
                "doc_id": "d1",
                "chunks_indexed": 4,
                "scan": {"status": "suspicious", "suspicious": 1},
            }
        ]
        with patch.object(tools._docling, "get", AsyncMock(side_effect=httpx.ConnectError("x"))):
            done = await tools._await_job("j", timeout=5)
        check("a suspicious admission is noted", "suspicious" in done, True)
    print("── scope of a private upload ──")
    from app.context import current

    seen = []

    async def scoped_status(job_id):
        seen.append(current().private_research)
        return {"state": "completed", "doc_id": "d1"}

    async def ignore(_text):
        return None

    with bind(context()), patch.object(tools, "_job_status", scoped_status):
        await corpus_upload.follow("j", ignore, interval=0, timeout=5)
        check("a private upload is polled in the private workspace", seen, [True])
        seen.clear()
        await corpus_upload.follow("j", ignore, public=True, interval=0, timeout=5)
        check("a public upload is polled in the public corpus", seen, [False])
        check("the caller's own scope is restored", current().private_research, False)
    check(
        "a parked feed item is recorded as quarantined",
        tools.feed_scan_detail({"state": "held", "scan": {}}).startswith("quarantined:"),
        True,
    )
    check(
        "a malicious feed item carries engine counts",
        tools.feed_scan_detail({"state": "quarantined", "scan": {"malicious": 1}}),
        "quarantined: virustotal malicious 1/1",
    )
    check(
        "scanning is described as waiting",
        scan_status.describe({"state": "scanning"}).startswith("Checking"),
        True,
    )

    print("── task grants ──")
    client = AsyncMock()
    client.task_bundle.return_value = {
        "task_id": "t",
        "expires_at": 9e12,
        "grants": {"docling": "grant"},
    }
    fake = AsyncMock()
    fake.token = AsyncMock(return_value="workload")
    with (
        patch.object(task_grants, "LinkClient", return_value=client),
        patch.object(task_grants, "operation", lambda *a: "quarantine.release"),
        patch.object(workload_identity, "client", return_value=fake),
    ):
        request = httpx.Request("POST", "http://docling/quarantine/" + "a" * 64 + "/release")
        await task_grants.attach(request, "docling-ingest", context())
    check(
        "quarantine.* maps to the research.quarantine capability",
        client.task_bundle.call_args.kwargs["capabilities"],
        ["research.quarantine"],
    )
    check(
        "and asks for exactly that operation",
        client.task_bundle.call_args.kwargs["operations"],
        ["quarantine.release"],
    )

    print("── commands ──")
    check(
        "/corpus has upload, status, cancel, quarantine, sources and feeds",
        {c.name for c in corpus_commands.corpus_group.commands},
        {"upload", "status", "cancel", "quarantine", "sources", "feeds"},
    )
    tree = {c.name for c in gateway.bot.tree.get_commands()}
    check(
        "the group is installed once, the old quarantine group is gone",
        ("corpus" in tree, "corpus_quarantine" in tree),
        (True, False),
    )
    check("upload is an operator command", policy.MINIMUM["corpus"], "operator")
    check("quarantine review is the curator's", policy.required("corpus", "quarantine"), "owner")
    check(
        "an operator cannot review quarantine",
        policy.allowed("corpus", "operator", sub="quarantine"),
        False,
    )
    check(
        "an admin who is not the curator cannot either",
        policy.allowed("corpus", "admin", False, sub="quarantine"),
        False,
    )
    check("help lists /corpus for operators", "/corpus upload" in command_help("operator"), True)
    check(
        "help lists quarantine review only for the curator",
        (
            "/corpus quarantine" in command_help("admin", owner=True),
            "/corpus quarantine" in command_help("admin", owner=False),
        ),
        (True, False),
    )
    rules = corpus_commands.release_reason
    check(
        "a held release needs a reason",
        await refused(asyncio.to_thread(rules, {"status": "held"}, "short", False)),
        True,
    )
    check(
        "a held release with a reason passes",
        rules({"status": "held"}, "reviewed the paper", False),
        "reviewed the paper",
    )
    check(
        "a malicious release needs the override flag",
        await refused(asyncio.to_thread(rules, {"status": "quarantined"}, "x" * 40, False)),
        True,
    )
    check(
        "and a long reason",
        await refused(
            asyncio.to_thread(rules, {"status": "quarantined"}, "too short reason", True)
        ),
        True,
    )
    check(
        "an override with both passes",
        rules({"status": "quarantined"}, "known false positive on this vendor paper", True),
        "known false positive on this vendor paper",
    )
    check(
        "a short hash is refused",
        await refused(asyncio.to_thread(corpus_commands.digest, "abc")),
        True,
    )
    check("a full hash is accepted", corpus_commands.digest("A" * 64), "a" * 64)

    return summary()


raise SystemExit(asyncio.run(main()))
