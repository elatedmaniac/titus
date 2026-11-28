"""The official Qdrant SDK must carry the budget to both server and HTTP client."""

from _check import expect, summary  # noqa: E402

import httpx
from qdrant_client import QdrantClient
from app.config import settings
from app.store import VectorStore

seen = []


def respond(request):
    expect(request.url.params["timeout"] == "300")
    expect(request.extensions["timeout"]["read"] == 300)
    seen.append(request)
    return httpx.Response(200, json={"result": {"points": []}, "status": "ok", "time": 0})


expect(settings.query_timeout_seconds == 300)
store = VectorStore.__new__(VectorStore)
store.collection = "budget-test"
store.client = QdrantClient(
    url="http://localhost:6333",
    timeout=60,
    check_compatibility=False,
    transport=httpx.MockTransport(respond),
)
try:
    expect(store.search([0.1, 0.2], limit=1) == [])
    expect(len(seen) == 1)
finally:
    store.client.close()
raise SystemExit(summary())
