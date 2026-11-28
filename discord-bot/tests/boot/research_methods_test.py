"""Method retrieval keeps source IDs and distinguishes query misses from absence."""

from _check import expect, summary  # noqa: E402

import asyncio
import copy
from unittest.mock import AsyncMock, patch
import httpx
from app import tools
from app.research_methods import select_passages
from app.context import RequestContext, bind


def hit(doc, heading, score, title="ESLII"):
    return {
        "score": score,
        "text": "A training set and test set support time series forecast validation. " * 5,
        "chunk_index": 1,
        "citation": {
            "doc_id": doc,
            "title": title,
            "filename": title,
            "headings": [heading],
            "pages": [12],
        },
        "metadata": {},
    }


async def main():
    hits = [
        hit("index", "Index", 0.95),
        hit("method", "Time series validation", 0.72),
        hit("references", "Bibliographic Notes", 0.91),
    ]
    original = copy.deepcopy(hits)
    selected = select_passages(hits, 1)
    expect(selected[0]["citation"]["doc_id"] == "method")
    expect(selected[0]["citation"]["title"] == "The Elements of Statistical Learning (2nd edition)")
    expect(hits == original)
    ctx = RequestContext(
        "eval@example.com", "1", "1", "method-test", False, False, AsyncMock(), AsyncMock()
    )
    response = httpx.Response(
        200, json={"hits": hits}, request=httpx.Request("POST", "http://test/search")
    )
    with bind(ctx), patch.object(tools._docling, "post", AsyncMock(return_value=response)) as post:
        result = await tools.rag_search("forecast evaluation", limit=1, purpose="methodology")
        # The first call is the shared search; a channel also checks the private corpus.
        expect(post.call_args_list[0].kwargs["json"]["limit"] == 4)
        expect("method" in ctx.loop.methodology_docs)
        expect("[id method]" in result)
    empty = httpx.Response(
        200, json={"hits": []}, request=httpx.Request("POST", "http://test/search")
    )
    with patch.object(tools._docling, "post", AsyncMock(return_value=empty)):
        result = await tools.rag_search("unmatched")
        expect("does not establish" in result)
        expect(tools.outcome_of(result) == "empty")
    expect(isinstance(await tools.rag_search("x", 10000), tools.Failure))
    raise SystemExit(summary())


asyncio.run(main())
