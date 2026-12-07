"""Ticket phase 4 (docs/work-items-api.md): hybrid recall and the /ticket search render, history cursor and attach
(the history page and subcommand surface are ticket_commands_test's).

Pins reciprocal rank fusion (k=60) of the full-text and semantic ticket searches: each
ticket appears once, ordering follows the fused score, the label says which searches
matched, and one side failing degrades to the other with a note. Also pins the recall
budget, the docling semantic request, and /ticket search, history (paged, one message)
and attach (confirmed, attaches this thread).
"""

from _check import check, summary  # noqa: E402

import asyncio
import os
from types import SimpleNamespace as NS

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

import httpx  # noqa: E402

from app import tools, ticket_commands  # noqa: E402
from app.config import settings  # noqa: E402
from app.context import RequestContext, bind  # noqa: E402


def context():
    async def approve(_item):
        return True

    async def emit(_name, _data):
        return None

    return RequestContext(
        google_email="eval@example.com",
        discord_id="1",
        channel_id="1",
        thread_id="thread-1",
        is_admin=False,
        exec_preapproved=False,
        request_approval=approve,
        emit_file=emit,
        request_id="ticket-search-test",
        tier="operator",
    )


def hit(ref, snippet, **extra):
    return {
        "ref": ref,
        "summary": f"summary of {ref}",
        "status": "open",
        "kind": "note",
        "at": "2026-10-05T00:00:00Z",
        "snippet": snippet,
        **extra,
    }


def rrf():
    print("reciprocal rank fusion")
    text = [hit("TKT-0001", "text one"), hit("TKT-0002", "text two"), hit("TKT-0002", "dup")]
    semantic = [hit("TKT-0003", "sem three"), hit("TKT-0002", "sem two")]
    merged = tools.rrf_merge(text, semantic)
    refs = [m["ref"] for m in merged]
    check("1. each ticket appears once", sorted(refs), ["TKT-0001", "TKT-0002", "TKT-0003"])
    check("1b. found by both ranks first", refs[0], "TKT-0002")
    expected = 1 / (60 + 2) + 1 / (60 + 2)
    check("1c. its fused score is 1/(60+2) + 1/(60+2)", merged[0]["rrf"], round(expected, 6))
    check("1d. labelled both", merged[0]["matched"], "both")
    check(
        "1e. single-source hits are labelled by their search",
        {m["ref"]: m["matched"] for m in merged[1:]},
        {"TKT-0001": "text", "TKT-0003": "semantic"},
    )
    check(
        "1f. a rank-1 hit beats a rank-2 hit (ties broken by rank)",
        refs[1:],
        ["TKT-0001", "TKT-0003"],
    )
    check("1g. a duplicate within one search is ignored", merged[0]["snippet"], "text two")
    early = tools.rrf_merge([hit("TKT-0009", "late text")] * 1, [hit("TKT-0009", "first sem")])
    check("1h. the best-ranked hit's snippet is shown", early[0]["snippet"], "late text")
    check("1i. limit caps the result", len(tools.rrf_merge(text, semantic, limit=2)), 2)
    check("1j. nothing found is an empty list", tools.rrf_merge([], []), [])


async def hybrid():
    print("hybrid recall")
    real_text, real_sem = tools._text_ticket_search, tools._semantic_ticket_search
    prior = settings.ticket_backend
    settings.ticket_backend = "control-plane"

    async def text_ok(query, limit=10):
        return [hit("TKT-0005", "we chose MERGE batches"), hit("TKT-0006", "unrelated")]

    async def sem_ok(query, limit=10):
        return [hit("TKT-0007", "batching decision"), hit("TKT-0005", "MERGE")]

    async def down(query, limit=10):
        raise httpx.ConnectError("down")

    try:
        with bind(context()):
            tools._text_ticket_search, tools._semantic_ticket_search = text_ok, sem_ok
            both = await tools.ticket_recall(query="MERGE batches")
            check("2. both sides merge", "TKT-0005" in both and "TKT-0007" in both)
            check("2b. the shared ticket shows once", both.count("- TKT-0005 "), 1)
            check("2c. it says how it matched", "(both)" in both)
            check("2d. results stay untrusted data", both.startswith("<untrusted_content"))
            check("2e. no degradation note when both work", "unavailable" in both, False)

            tools._semantic_ticket_search = down
            text_only = await tools.ticket_recall(query="MERGE batches")
            check("3. semantic down: full-text results remain", "TKT-0005" in text_only)
            check(
                "3b. ...with a note",
                "semantic ticket search was unavailable" in text_only.lower(),
            )

            tools._text_ticket_search, tools._semantic_ticket_search = down, sem_ok
            sem_only = await tools.ticket_recall(query="MERGE batches")
            check("4. full-text down: semantic results remain", "TKT-0007" in sem_only)
            check(
                "4b. ...with a note", "full-text ticket search was unavailable" in sem_only.lower()
            )

            tools._semantic_ticket_search = down
            neither = await tools.ticket_recall(query="MERGE batches")
            check("5. both down is unavailable", getattr(neither, "outcome", None), "unavailable")

            async def many(query, limit=10):
                return [hit(f"TKT-{n:04d}", "x" * 300) for n in range(1, 11)]

            tools._text_ticket_search, tools._semantic_ticket_search = many, many
            big = await tools.ticket_recall(query="anything")
            check("6. recall stays within its budget", len(big) <= tools.RECALL_BUDGET + 200)

            async def nothing(query, limit=10):
                return []

            tools._text_ticket_search, tools._semantic_ticket_search = nothing, nothing
            empty = await tools.ticket_recall(query="zebra")
            check("7. no match is empty, not an error", getattr(empty, "outcome", None), "empty")
    finally:
        tools._text_ticket_search, tools._semantic_ticket_search = real_text, real_sem
        settings.ticket_backend = prior

    print("the semantic request")
    seen = []

    def handler(request):
        seen.append((request.method, request.url.path, request.read()))
        return httpx.Response(
            200,
            json={"hits": [hit("TKT-0008", "s"), hit("TKT-0031", "theirs"), hit("TKT-0032", "x")]},
        )

    # The ticket store answers for this person's own ticket, not for another person's
    # (404, as for a missing one), and one read fails outright.
    asked = []

    async def store_get(ref):
        asked.append(ref)
        if ref == "TKT-0032":
            raise httpx.ConnectError("down")
        return httpx.Response(200 if ref == "TKT-0008" else 404, json={})

    real_get = tools.ticket_client.get
    tools.ticket_client.get = store_get

    client = httpx.AsyncClient(base_url="http://docling", transport=httpx.MockTransport(handler))
    real = tools._docling
    tools._docling = client
    try:
        hits = await tools._semantic_ticket_search("batching", 7)
    finally:
        tools._docling = real
        tools.ticket_client.get = real_get
        await client.aclose()
    check("8. POST /tickets/search on docling", seen[0][:2], ("POST", "/tickets/search"))
    check(
        "8b. query, limit and status are sent",
        all(part in seen[0][2] for part in (b'"batching"', b'"limit":7', b'"status":"all"')),
    )
    check("8c. its hits are returned", hits[0]["ref"], "TKT-0008")
    check(
        "8d. each hit's ticket is checked with the ticket store",
        sorted(asked),
        ["TKT-0008", "TKT-0031", "TKT-0032"],
    )
    check(
        "8e. hits on tickets this person cannot read are dropped",
        [h["ref"] for h in hits],
        ["TKT-0008"],
    )


async def commands():
    print("/ticket search, history and attach")
    merged = tools.rrf_merge([hit(f"TKT-{n:04d}", "y" * 250) for n in range(1, 26)], [])
    shown = ticket_commands.search_lines("batches", merged, ["Semantic search was unavailable."])
    check("10. search fits one message", len(shown) <= ticket_commands.MESSAGE_LIMIT)
    check("10b. it keeps the degradation note", shown.endswith("Semantic search was unavailable."))

    calls, replies = [], []

    async def fake_identity(_interaction):
        return context()

    async def fake_confirm(_interaction, ctx, _text):
        return ctx

    class Resp:
        def __init__(self, body):
            self.body = body

        def json(self):
            return self.body

    async def fake_vault(_ctx, method, path, **kwargs):
        calls.append((method, path, kwargs))
        if method == "GET":
            return Resp({"id": "TKT-0013", "summary": "s", "last_event_seq": 9})
        return Resp({"id": "TKT-0013"})

    async def fake_reply(_interaction, text, **_kw):
        replies.append(text)

    saved = (
        ticket_commands.identity,
        ticket_commands.confirm,
        ticket_commands.vault,
        ticket_commands.reply,
    )
    ticket_commands.identity, ticket_commands.confirm = fake_identity, fake_confirm
    ticket_commands.vault, ticket_commands.reply = fake_vault, fake_reply
    try:
        await ticket_commands.attach_cmd.callback(NS(channel_id=555), "tkt-13")
        check(
            "12. attach posts this thread to the ticket",
            calls[-1],
            ("POST", "/work/TKT-0013/attach", {"json": {"thread": "555"}}),
        )
        check("12b. and confirms", replies[-1], "This thread now continues TKT-0013.")
        calls.clear()
        await ticket_commands.history_cmd.callback(NS(channel_id=555), "TKT-0013", None)
        check(
            "13. history starts after the newest event",
            calls[-1],
            ("GET", "/work/TKT-0013/events", {"params": {"before": 10, "limit": 20}}),
        )
        calls.clear()
        await ticket_commands.history_cmd.callback(NS(channel_id=555), "TKT-0013", 5)
        check("13b. an explicit cursor is used", calls[-1][2]["params"]["before"], 5)
        try:
            await ticket_commands.history_cmd.callback(NS(channel_id=555), "TKT-0013", 0)
        except ValueError:
            check("13c. a non-positive cursor is refused", True)
        else:
            check("13c. a non-positive cursor is refused", False)
    finally:
        (
            ticket_commands.identity,
            ticket_commands.confirm,
            ticket_commands.vault,
            ticket_commands.reply,
        ) = saved


async def main():
    rrf()
    await hybrid()
    await commands()
    raise SystemExit(summary())


asyncio.run(main())
