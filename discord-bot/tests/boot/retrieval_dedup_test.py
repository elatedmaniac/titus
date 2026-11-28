"""rag_search: does a passage already shown this turn get sent again?"""

from _check import check, summary  # noqa: E402
import asyncio
import os
import sys
import types

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from app import tools  # noqa: E402
from app.context import RequestContext, bind, current  # noqa: E402


def hit(doc, chunk, score=0.70):
    """One search hit, in docling's SearchHit shape."""
    return {
        "score": score,
        "chunk_index": chunk,
        "text": f"BODY-{doc}-{chunk}-" + "x" * 200,
        "citation": {
            "doc_id": doc,
            "filename": f"{doc}.pdf",
            "title": "A Title",
            "pages": [7],
            "headings": ["3 Methods"],
            "short": f"Auth{doc[:3]}",
            "mla": f"Author. *A Title*. 2026. [{doc}]",
        },
        "metadata": {},
    }


class FakeDocling:
    """Returns the next scripted hit list. Only .post('/search') is reached."""

    def __init__(self):
        self.script: list[list[dict]] = []

    async def post(self, _path, json=None, *, timeout):  # noqa: A002
        assert timeout.read == 360 and timeout.connect == 10 and timeout.pool == 10
        # A channel search also checks the user's private corpus (count only); this
        # suite scripts the shared answers, so the private check finds nothing.
        private = current().private_research
        hits = [] if private or not self.script else self.script.pop(0)
        return types.SimpleNamespace(
            json=lambda: {"hits": hits, "score_threshold": 0.5},
            raise_for_status=lambda: None,
        )


def ctx():
    async def approve(_a):
        return True

    async def no_file(_n, _b):
        return None

    return RequestContext(
        google_email="eval@example.com",
        discord_id="e",
        channel_id="e",
        thread_id="e",
        is_admin=True,
        exec_preapproved=False,
        request_approval=approve,
        emit_file=no_file,
        request_id="dedup-test",
        tier="admin",
    )


def untrusted_part(s):
    """The part the model is told to treat as data, and the part it is not."""
    tag = "</untrusted_content>"
    return (s.split(tag)[0], s.split(tag)[1] if tag in s else "")


async def main():
    print("rag_search de-duplication\n")
    fake = FakeDocling()
    real = tools._docling
    tools._docling = fake
    try:
        # ── 1-3: the same chunk twice in one turn ───────────────────────────
        fake.script = [[hit("aaa", 1), hit("aaa", 2)], [hit("aaa", 1), hit("bbb", 9)]]
        with bind(ctx()):
            first = await tools.rag_search("q1")
            second = await tools.rag_search("q2")

        check("1. the first search returns the passage text", "BODY-aaa-1-" in first, True)
        check(
            "2. the SAME chunk in a later search does not repeat its text",
            "BODY-aaa-1-" in second,
            False,
        )
        check(
            "2b. a new chunk in that same search still arrives in full",
            "BODY-bbb-9-" in second,
            True,
        )
        # The header is ~150 chars against ~1,100 of body: keeping it costs
        # almost nothing and is what lets the model cite the passage at all.
        check(
            "3. the repeat keeps its citation header, so it stays citable",
            ("[id aaa]" in second, "already returned" in second),
            (True, True),
        )

        # ── 4: state is per REQUEST, not per process ────────────────────────
        fake.script = [[hit("aaa", 1)]]
        with bind(ctx()):
            fresh = await tools.rag_search("q1")
        check(
            "4. a new request starts with no memory of the last one", "BODY-aaa-1-" in fresh, True
        )

        # ── 5-6: the read nudge ─────────────────────────────────────────────
        fake.script = [[hit("ccc", i)] for i in range(4)]
        with bind(ctx()):
            r1 = await tools.rag_search("a")
            r2 = await tools.rag_search("b")
            r3 = await tools.rag_search("c")
            r4 = await tools.rag_search("d")
        check(
            "5. the read nudge fires at the threshold and NOT before",
            ("rag_read_document" in r1, "rag_read_document" in r2, "rag_read_document" in r3),
            (False, False, True),
        )
        check("5b. and never again, so it stays worth reading", "rag_read_document" in r4, False)

        data, advice = untrusted_part(r3)
        check(
            "6. the nudge is OUTSIDE <untrusted_content>, where it is obeyed",
            ("rag_read_document" in advice, "rag_read_document" in data),
            (True, False),
        )

        # ── 7: a search that adds nothing says so ───────────────────────────
        fake.script = [[hit("ddd", 1), hit("ddd", 2)], [hit("ddd", 1), hit("ddd", 2)]]
        with bind(ctx()):
            await tools.rag_search("a")
            allrep = await tools.rag_search("b")
        _, advice = untrusted_part(allrep)
        check(
            "7. an all-repeat search says it added nothing, outside the wrapper",
            "added nothing" in advice,
            True,
        )
        check("7b. and none of its passage text is resent", "BODY-ddd-1-" in allrep, False)
    finally:
        tools._docling = real

    return summary()


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
