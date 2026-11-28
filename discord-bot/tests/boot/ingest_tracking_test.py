"""Track-ingest buttons: every ingest started from Discord can be followed to the corpus.

Pins the persistent custom_id format and its strict parser, the private-scope rule (a
private job resolves only in the clicker's own workspace), the status card for each job
state, the per-turn collection that puts buttons on the agent's reply, and the job ID and
destination in tool results and /corpus upload messages.
"""

from _check import check, summary  # noqa: E402

import asyncio
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch


import httpx

from app import (
    bot as gateway,
    corpus_upload,
    data_commands,
    ingest_tracking as tracking,
    tools,
)
from app.config import settings
from app.context import RequestContext, bind, current

JOB = "c14f12cec9ec487e8857cf2257cdb565"
DOC = "42bd1a6eae9330a9"


def context(*, private=False, attachments=()):
    return RequestContext(
        google_email="op@example.com",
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


def response(status, body):
    return httpx.Response(status, json=body, request=httpx.Request("GET", "http://docling/x"))


def docling(jobs, documents=None, seen=None):
    """A fake docling GET that records the scope each request ran under."""

    async def get(path, **_):
        private = current().private_research
        if seen is not None:
            seen.append((path, private))
        key = "p" if private else "s"
        if path.startswith("/jobs/"):
            job = jobs.get((key, path.rsplit("/", 1)[-1]))
            return response(200, job) if job else response(404, {"detail": "unknown job"})
        if path.startswith("/documents/"):
            doc = (documents or {}).get((key, path.rsplit("/", 1)[-1]))
            return response(200, doc) if doc else response(404, {"detail": "no document"})
        raise AssertionError(path)

    return get


def interaction():
    return NS(
        response=NS(is_done=lambda: True, send_message=AsyncMock()),
        edit_original_response=AsyncMock(),
    )


def card(fake):
    kwargs = fake.edit_original_response.await_args.kwargs
    embed = kwargs.get("embed")
    fields = {f.name: f.value for f in embed.fields} if embed else {}
    return kwargs, fields


async def click(job, public, jobs, documents=None, seen=None):
    fake = interaction()
    with (
        patch.object(data_commands, "identity", AsyncMock(return_value=context())),
        patch.object(tools._docling, "get", docling(jobs, documents, seen)),
    ):
        await tracking.respond(fake, job, public)
    return fake


async def main():
    print("── custom_id ──")
    cid = tracking.custom_id(JOB, public=False)
    check("private ids end in :p", cid, f"ingest:{JOB}:p")
    check("round trip private", tracking.parse(cid), (JOB, False))
    check("round trip shared", tracking.parse(tracking.custom_id(JOB, True)), (JOB, True))
    for bad in (
        f"ingest:{JOB[:-1]}:p",
        f"ingest:{JOB.upper()}:p",
        f"ingest:{JOB}:x",
        f"ingest:{JOB}:p:extra",
        f"other:{JOB}:p",
        f"ingest:{JOB}:p" + "x" * 100,
        "",
        None,
    ):
        try:
            tracking.parse(bad)
        except ValueError:
            check(f"refuses {str(bad)[:24]!r}", True, True)
        else:
            check(f"refuses {str(bad)[:24]!r}", False, True)
    button = tracking.TrackButton(JOB, False)
    check("the button carries the parsed id", button.item.custom_id, cid)
    rebuilt = await tracking.TrackButton.from_custom_id(None, NS(custom_id=cid), None)
    check("rebuilt after a restart", (rebuilt.job_id, rebuilt.public), (JOB, False))
    check("ids fit Discord's limit", len(cid) <= 100, True)

    print("── click: status card ──")
    seen = []
    done = {
        ("p", JOB): {
            "job_id": JOB,
            "doc_id": DOC,
            "state": "completed",
            "filename": "false-gods-40k.pdf",
            "chunks_indexed": 333,
            "scan": {
                "status": "clean",
                "sha256": "a" * 64,
                "malicious": 0,
                "undetected": 64,
                "flags": ["monitor"],
            },
        }
    }
    docs = {("p", DOC): {"doc_id": DOC, "num_pages": 101, "num_chunks": 333}}
    fake = await click(JOB, False, done, docs, seen)
    kwargs, fields = card(fake)
    check("private reads run in the private workspace", {p for _, p in seen}, {True})
    check("destination is named", fields.get("Destination"), "your private corpus")
    check("the full job id is shown", fields.get("Job ID"), f"`{JOB}`")
    check("completed reads as done", fields.get("Stage", "").startswith("Done"), True)
    check("pages and chunks", fields.get("Document"), f"`{DOC}`: 101 pages, 333 chunks")
    check("VirusTotal engines", "0/64 engines" in fields.get("VirusTotal", ""), True)
    check("monitor mode is said", "monitor mode" in fields.get("VirusTotal", ""), True)
    refresh = kwargs.get("view")
    check(
        "the card offers a refresh",
        [i.item.label for i in refresh.children] if refresh else None,
        ["Refresh"],
    )
    check("the reply is ephemeral (deferred edit)", fake.response.send_message.await_count, 0)

    def state(name, **extra):
        return {("p", JOB): {"job_id": JOB, "doc_id": DOC, "state": name, **extra}}

    _, fields = card(await click(JOB, False, state("queued")))
    check("queued is stage 1", fields.get("Stage"), "Queued (1/7)")
    _, fields = card(
        await click(
            JOB,
            False,
            state(
                "scanning",
                scan={
                    "status": "pending",
                    "sha256": "b" * 64,
                    "queue_position": 2,
                    "eta_seconds": 120,
                },
            ),
        )
    )
    check("scanning is the hash check", fields.get("Stage"), "Malware hash check (2/7)")
    check("with queue position", "position 2" in fields.get("VirusTotal", ""), True)
    _, fields = card(
        await click(JOB, False, state("held", scan={"sha256": "c" * 64, "reason": "unknown"}))
    )
    check("held explains curator review", "curator review" in fields.get("Stage", ""), True)
    _, fields = card(
        await click(
            JOB,
            False,
            state("quarantined", scan={"sha256": "d" * 64, "malicious": 3, "undetected": 60}),
        )
    )
    check("quarantined is blocked", "Blocked" in fields.get("Stage", ""), True)
    _, fields = card(await click(JOB, False, state("failed", error="bad PDF")))
    check("failed shows the reason", fields.get("Stage"), "Failed: bad PDF")

    print("── click: scope ──")
    fake = await click(JOB, False, {("s", JOB): {"job_id": JOB, "doc_id": DOC, "state": "queued"}})
    kwargs, _ = card(fake)
    check(
        "someone else's private job is not visible",
        "someone else's private corpus" in kwargs.get("content", ""),
        True,
    )
    seen = []
    await click(
        JOB, True, {("s", JOB): {"job_id": JOB, "doc_id": DOC, "state": "queued"}}, seen=seen
    )
    check("shared jobs read the shared corpus", {p for _, p in seen}, {False})

    print("── reply collection ──")
    ctx = context()
    with bind(ctx):
        check("a job is recorded", tracking.record(JOB, public=False, label="a.pdf"), True)
        check("a duplicate is not", tracking.record(JOB, public=False, label="a.pdf"), False)
        check("a bad id is refused", tracking.record("not-a-job", public=False), False)
        for n in range(6):
            tracking.record(f"{n:032x}", public=True, label=f"doc{n}")
    thread = NS(send=AsyncMock())
    await gateway._post_answer(thread, ctx, ["first part", "second part"])
    calls = thread.send.await_args_list
    check(
        "buttons only on the last message",
        [("view" in c.kwargs) for c in calls],
        [False, False, True],
    )
    check("at most five buttons", len(calls[-1].kwargs["view"].children), 5)
    check("the rest are listed by id", f"{5:032x}" in calls[-1].args[0], True)
    thread = NS(send=AsyncMock())
    await gateway._post_answer(thread, context(), ["plain answer"])
    check("no ingest, no button", "view" in thread.send.await_args.kwargs, False)

    # Model text goes out verbatim, so no send on the answer path may ping anyone.
    # AllowedMentions has no __eq__, so compare the flags that matter.
    def silent(mentions):
        return mentions is not None and not (
            mentions.everyone or mentions.users or mentions.roles or mentions.replied_user
        )

    thread = NS(send=AsyncMock())
    await gateway._post_answer(thread, context(), ["hi @everyone", "and @here"])
    check(
        "answers never ping",
        [silent(c.kwargs.get("allowed_mentions")) for c in thread.send.await_args_list],
        [True, True],
    )
    check("client default silences the rest", silent(gateway.bot.allowed_mentions), True)

    print("── tool results ──")
    attachment = NS(filename="paper.pdf", size=10, url="https://cdn.discordapp.com/a/b/paper.pdf")
    ctx = context(attachments=[attachment])
    with (
        bind(ctx),
        patch.object(corpus_upload, "fetch_attachment", AsyncMock(return_value=(b"x", "e" * 64))),
        patch.object(
            corpus_upload, "submit", AsyncMock(return_value={"job_id": JOB, "state": "queued"})
        ),
        patch.object(tools, "_await_job", AsyncMock(return_value=f"Indexed as {DOC}.")),
    ):
        text = await tools.rag_ingest_attachment(1, scope="private")
    check("the attachment result names the job", JOB in text, True)
    check("and the private destination", "private corpus" in text, True)
    check("the job is recorded for a button", ctx.ingest_jobs[0][:2], (JOB, False))
    pending = tools.Failure("Still parsing after 180s.", "pending")
    ctx = context()
    with (
        bind(ctx),
        patch.object(settings, "public_corpus_owner", "op@example.com"),
        patch.object(
            tools, "_submit_ingest_url", AsyncMock(return_value={"job_id": JOB, "state": "queued"})
        ),
        patch.object(tools, "_await_job", AsyncMock(return_value=pending)),
    ):
        text = await tools._ingest_url("https://example.org/paper.pdf")
    check("a URL ingest names the shared corpus", "shared corpus" in text, True)
    check("still running is said", "still processing" in text, True)
    check("the button is mentioned", "Track ingest button" in text, True)
    check("the pending outcome is kept", getattr(text, "outcome", None), "pending")
    check("recorded as shared", ctx.ingest_jobs[0][:2], (JOB, True))

    print("── /corpus upload final line ──")
    finished = {"job_id": JOB, "doc_id": DOC, "state": "completed"}
    with patch.object(
        tools._docling,
        "get",
        docling({("p", JOB): finished}, {("p", DOC): {"num_pages": 101, "num_chunks": 333}}),
    ):
        line = await tracking.completion_line(context(), finished, False)
    check(
        "names destination, document and counts",
        line,
        f"Indexed into your private corpus as `{DOC}`: 101 pages, 333 chunks.",
    )

    return summary()


raise SystemExit(asyncio.run(main()))
