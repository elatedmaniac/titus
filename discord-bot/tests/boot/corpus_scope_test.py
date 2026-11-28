"""Corpus scope: every search and ingest tool can target the shared or the private corpus.

Pins the `scope` enum on each corpus tool, that an explicit scope reaches docling as the
X-RAG-Scope header and a matching workspace grant for that ONE call (the conversation's
own scope and tool gating are untouched), that attachments now default to the corpus the
conversation searches, the curator-only rule for shared writes, origin labels on results,
the /corpus upload scope default, and the scope shown on approval cards.
"""

from _check import check, summary  # noqa: E402

import asyncio
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

import httpx

from app import corpus_commands, corpus_upload, task_grants, tools
from app.config import settings
from app.context import RequestContext, bind, current

CURATOR = "boss@example.com"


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


def fake_docling(seen):
    """A docling stand-in behind the REAL request hook; it records each call's scope."""

    def handler(request):
        seen.append((request.method, request.url.path, request.headers.get("x-rag-scope")))
        if request.url.path == "/search":
            return httpx.Response(
                200,
                json={
                    "hits": [
                        {
                            "score": 0.9,
                            "text": "passage",
                            "chunk_index": 0,
                            "citation": {
                                "doc_id": "d1",
                                "filename": "false-gods-40k.pdf",
                                "title": "False Gods",
                                "pages": [3],
                            },
                        }
                    ],
                    "score_threshold": 0.3,
                },
            )
        if request.url.path == "/documents" and request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "total": 1,
                    "documents": [
                        {"doc_id": "d1", "filename": "false-gods-40k.pdf", "num_chunks": 333}
                    ],
                },
            )
        if request.method == "DELETE":
            return httpx.Response(200, json={"deleted": True})
        raise AssertionError(request.url.path)

    return httpx.AsyncClient(
        base_url="http://docling",
        transport=httpx.MockTransport(handler),
        event_hooks={"request": [tools._acting_user(tools.DOCLING_AUDIENCE)]},
    )


async def main():
    print("── every corpus tool takes the scope enum ──")
    specs = {t["function"]["name"]: t["function"] for t in tools._RAG}
    for name in tools.SCOPED_CORPUS_TOOLS:
        prop = specs[name]["parameters"]["properties"].get("scope", {})
        want = ["shared", "private", "both"] if name == "rag_search" else ["shared", "private"]
        check(f"{name} offers scope {'|'.join(want)}", prop.get("enum"), want)
        check(
            f"{name} keeps scope optional", "scope" in specs[name]["parameters"]["required"], False
        )
    check(
        "the description says what each scope means",
        "only the requesting user's own corpus" in tools.SCOPE_SCHEMA["description"],
        True,
    )

    print("── defaults follow the conversation ──")
    with bind(context()):
        check("a server channel defaults to shared", tools.corpus_scope(None), "shared")
        check("an explicit choice wins", tools.corpus_scope("private"), "private")
    with bind(context(private=True)):
        check("a DM defaults to private", tools.corpus_scope(None), "private")
        check("a DM may read shared on request", tools.corpus_scope("shared"), "shared")
    print("── ingest defaults: shared for those who may write it, else private ──")
    with patch.object(settings, "public_corpus_owner", CURATOR):
        with bind(context(CURATOR)):
            check("a curator in a channel ingests to shared", tools.ingest_scope(None), "shared")
            check(
                "no fallback note for the curator", tools.fell_back_private(None, "shared"), False
            )
        with bind(context()):
            check("anyone else in a channel ingests privately", tools.ingest_scope(None), "private")
            check("that fallback is announced", tools.fell_back_private(None, "private"), True)
            check(
                "the shared-write gate does not refuse the private fallback",
                str(tools.access_denial("rag_ingest_url", {"url": "https://example.com/a"}))
                != tools.CURATOR_ONLY_SHARED,
                True,
            )
            check(
                "an explicit shared choice still targets shared",
                tools.ingest_scope("shared"),
                "shared",
            )
            check(
                "no note when the user chose private",
                tools.fell_back_private("private", "private"),
                False,
            )
            kept = tools._with_fallback_note(tools.Failure("down", "unavailable"), None, "private")
            check("a failure keeps its classification", isinstance(kept, tools.Failure), True)
            check(
                "a successful channel ingest carries the private note",
                tools._with_fallback_note("ok", None, "private").startswith(
                    tools.FELL_BACK_PRIVATE
                ),
                True,
            )
        with bind(context(CURATOR, private=True)):
            check(
                "a DM ingests privately, even for the curator", tools.ingest_scope(None), "private"
            )
            check(
                "a DM private ingest is not a fallback",
                tools.fell_back_private(None, "private"),
                False,
            )
    with bind(context()):
        check(
            "an unknown scope is refused, not guessed",
            isinstance(await tools.rag_list(scope="everyone"), tools.Failure),
            True,
        )

    print("── one call's scope reaches docling; the conversation's is untouched ──")
    seen, grants = [], []

    async def record_grant(request, audience, ctx):
        grants.append((request.headers.get("x-rag-scope"), ctx.private_research))

    client = fake_docling(seen)
    with (
        bind(context()) as ctx,
        patch.object(tools, "_docling", client),
        patch.object(settings, "task_grants_required", True),
        patch.object(task_grants, "attach", record_grant),
    ):
        text = await tools.rag_search("false gods", scope="private")
        check("the private search sends the private header", seen[-1][2], "private")
        check("and its grant is minted for the private workspace", grants[-1], ("private", True))
        check("the hit says which corpus it came from", "(private corpus)" in text, True)
        check("the conversation is still shared afterwards", current().private_research, False)
        check("the bound context is the same one", current() is ctx, True)
        listing = await tools.rag_list()
        check("an omitted scope reads the shared corpus", seen[-1][2], None)
        check("with a shared-workspace grant", grants[-1], (None, False))
        check("the listing names its corpus", "in the shared corpus" in listing, True)
        deleted = await tools.rag_delete("d1", scope="private")
        check(
            "delete targets the chosen corpus",
            seen[-1][:2] + (seen[-1][2],),
            ("DELETE", "/documents/d1", "private"),
        )
        check("and says so", "from the private corpus" in deleted, True)
    await client.aclose()

    print("── gating reads the corpus a call writes to ──")
    with bind(context()):
        check(
            "a shared write is curator-gated",
            tools._writes_shared("rag_ingest_url", {"url": "u", "scope": "shared"}),
            True,
        )
        check(
            "a private write is not",
            tools._writes_shared("rag_ingest_url", {"url": "u", "scope": "private"}),
            False,
        )
        check(
            "an omitted scope in a channel writes private for a non-curator",
            tools._writes_shared("rag_ingest_attachment", {"index": 1}),
            False,
        )
        with patch.object(settings, "public_corpus_owner", "op@example.com"):
            check(
                "and shared for the curator",
                tools._writes_shared("rag_ingest_attachment", {"index": 1}),
                True,
            )
        check(
            "offering a curated tool never assumes shared",
            tools._writes_shared("rag_ingest_url", None),
            False,
        )
        check("reads are never curator-gated", tools._writes_shared("rag_search", {}), False)
    with bind(context(private=True)):
        check(
            "an omitted scope in a DM writes private",
            tools._writes_shared("rag_ingest_attachment", {"index": 1}),
            False,
        )
        check(
            "a DM can still be asked to write shared",
            tools._writes_shared("rag_ingest_attachment", {"index": 1, "scope": "shared"}),
            True,
        )

    print("── attachments land where the conversation searches ──")
    attachment = NS(filename="paper.pdf", size=10, url="https://cdn.discordapp.com/a/b/paper.pdf")
    for private, want_public, label in ((False, True, "shared"), (True, False, "private")):
        submit = AsyncMock(return_value={"job_id": "a" * 32, "state": "queued"})
        ctx = context(CURATOR, private=private, attachments=[attachment])
        with (
            bind(ctx),
            patch.object(settings, "public_corpus_owner", CURATOR),
            patch.object(
                corpus_upload, "fetch_attachment", AsyncMock(return_value=(b"x", "e" * 64))
            ),
            patch.object(corpus_upload, "submit", submit),
            patch.object(tools, "_await_job", AsyncMock(return_value="Indexed as d1.")),
        ):
            text = await tools.rag_ingest_attachment(1)
        check(
            f"{'a DM' if private else 'a channel'} attachment goes to the {label} corpus",
            submit.await_args.kwargs.get("public"),
            want_public,
        )
        check(f"and the button records the {label} corpus", ctx.ingest_jobs[0][1], want_public)
        check(f"and the result names the {label} corpus", f"{label} corpus" in text, True)

    print("── only the curator adds to the shared corpus ──")
    with (
        bind(context("op@example.com")),
        patch.object(settings, "public_corpus_owner", CURATOR),
    ):
        try:
            await corpus_upload.submit(b"x", "paper.pdf", public=True)
        except PermissionError as exc:
            check("the refusal explains the private option", str(exc), tools.CURATOR_ONLY_SHARED)
        else:
            check("a non-curator shared upload is refused", False, True)
    check(
        "the refusal names scope=private",
        "use scope=private" in tools.CURATOR_ONLY_SHARED,
        True,
    )

    print("── /corpus upload follows the conversation ──")
    check(
        "in a DM it defaults to private",
        corpus_commands.upload_scope(NS(guild=None), None),
        "private",
    )
    with patch.object(settings, "public_corpus_owner", CURATOR):
        check(
            "in a server the curator defaults to shared",
            corpus_commands.upload_scope(NS(guild=object()), None, CURATOR),
            "shared",
        )
        check(
            "in a server anyone else defaults to their private corpus",
            corpus_commands.upload_scope(NS(guild=object()), None, "op@example.com"),
            "private",
        )
    check(
        "an explicit choice wins",
        corpus_commands.upload_scope(NS(guild=object()), "private"),
        "private",
    )
    try:
        corpus_commands.upload_scope(NS(guild=None), "everyone")
    except ValueError:
        check("an unknown scope is refused", True, True)
    else:
        check("an unknown scope is refused", False, True)

    print("── approval cards show the destination ──")
    with bind(context()), patch.object(settings, "public_corpus_owner", "op@example.com"):
        check(
            "ingest names the private corpus",
            "private corpus"
            in tools.APPROVAL["rag_ingest_url"]({"url": "u", "scope": "private"}).title,
            True,
        )
        check(
            "ingest defaults to the shared corpus in a channel",
            "shared corpus" in tools.APPROVAL["rag_ingest_arxiv"]({"arxiv_id": "2403.04651"}).title,
            True,
        )
        check(
            "delete names its corpus",
            "private corpus"
            in tools.APPROVAL["rag_delete"]({"doc_id": "d1", "scope": "private"}).title,
            True,
        )
        check(
            "attachments name their corpus",
            "shared corpus" in tools.APPROVAL["rag_ingest_attachment"]({"index": 1}).title,
            True,
        )

    print("── search: merged in DMs, hint-only in channels ──")

    def corpora(shared, private, calls):
        """Docling whose shared and private corpora return the given (doc, score) hits."""

        def hit(doc, score):
            return {
                "score": score,
                "text": f"text of {doc}",
                "chunk_index": 0,
                "citation": {"doc_id": doc, "filename": f"{doc}.pdf", "title": doc, "pages": [1]},
            }

        def handler(request):
            scope = request.headers.get("x-rag-scope") or "shared"
            calls.append(scope)
            found = private if scope == "private" else shared
            return httpx.Response(
                200, json={"hits": [hit(d, sc) for d, sc in found], "score_threshold": 0.63}
            )

        return httpx.AsyncClient(
            base_url="http://docling",
            transport=httpx.MockTransport(handler),
            event_hooks={"request": [tools._acting_user(tools.DOCLING_AUDIENCE)]},
        )

    async def search(private_conversation, shared, private, **kw):
        calls = []
        with (
            bind(context(private=private_conversation)),
            patch.object(tools, "_docling", corpora(shared, private, calls)),
        ):
            return str(await tools.rag_search("horus heresy", **kw)), calls

    text, calls = await search(True, [("shared-doc", 0.73)], [("my-pdf", 0.79)])
    check("a DM searches both corpora by default", sorted(calls), ["private", "shared"])
    check(
        "the stronger private hit comes first",
        text.index("my-pdf") < text.index("shared-doc"),
        True,
    )
    check(
        "each hit names its corpus", "(private corpus)" in text and "(shared corpus)" in text, True
    )

    text, calls = await search(False, [("shared-doc", 0.73)], [("my-pdf", 0.79)])
    check("a channel shows only shared content", "text of my-pdf" not in text, True)
    check("but notes the stronger private match", "private corpus has 1 match" in text, True)
    check("and never names the private document", "my-pdf" not in text, True)

    text, calls = await search(False, [("shared-doc", 0.75)], [("my-pdf", 0.70)])
    check(
        "no note when shared is strong and private is weaker", "private corpus has" in text, False
    )

    text, calls = await search(False, [("shared-doc", 0.64)], [("my-pdf", 0.60)])
    check(
        "a weak shared result notes any private matches", "private corpus has 1 match" in text, True
    )

    text, calls = await search(False, [], [("my-pdf", 0.79)])
    check(
        "an empty shared result also carries the note", "private corpus has 1 match" in text, True
    )

    text, calls = await search(False, [("shared-doc", 0.73)], [("my-pdf", 0.79)], scope="both")
    check("an explicit both in a channel shows private content", "text of my-pdf" in text, True)

    text, calls = await search(False, [("shared-doc", 0.73)], [("my-pdf", 0.79)], scope="shared")
    check("an explicit shared choice skips the private check", calls, ["shared"])

    text, calls = await search(False, [], [], scope="sideways")
    check("an unknown search scope is refused", "scope must be" in text, True)

    raise SystemExit(summary())


asyncio.run(main())
