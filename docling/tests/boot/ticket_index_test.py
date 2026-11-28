"""Semantic ticket index: feed tailing, deterministic upserts, checkpointing, search route.

Pins docs/work-items-api.md phase 4: one point per text-bearing event with a uuid5 id,
the checkpoint advancing only after a confirmed upsert, status changes rewritten on every
point of a ticket, errors backing off without moving the checkpoint, the indexer off by
default, and POST /tickets/search returning the best hit per ticket.
"""

from _check import check_true, expect, summary  # noqa: E402

import asyncio
import json
import tempfile
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from app import authz, main, principals, ticket_index
from app.config import settings
from app.registry import Registry


def ok(condition, label):
    return check_true(label, condition)


def vector(text):
    """A tiny deterministic bag-of-words vector."""
    out = [0.0] * 8
    for word in text.lower().split():
        out[sum(map(ord, word)) % 8] += 1.0
    return out


class FakeEmbedder:
    def __init__(self):
        self.passages = []

    def embed_passages(self, texts):
        texts = list(texts)
        self.passages += texts
        return [vector(t) for t in texts]

    def embed_query(self, text):
        return vector(text)


class FakeClient:
    """Just the Qdrant calls the indexer and search make."""

    def __init__(self):
        self.points = {}
        self.upserts = 0
        self.fail_upsert = False
        self.last_query = None

    def upsert(self, collection_name, points, wait):
        check_true("upserts must be confirmed before the checkpoint moves", wait is True)
        if self.fail_upsert:
            raise RuntimeError("qdrant down")
        self.upserts += 1
        for p in points:
            self.points[p.id] = {"vector": p.vector, "payload": dict(p.payload)}

    def set_payload(self, collection_name, payload, points, wait):
        expect(wait is True)
        ref = points.must[0].match.value
        for point in self.points.values():
            if point["payload"]["ref"] == ref:
                point["payload"].update(payload)

    def query_points(self, **kwargs):
        self.last_query = kwargs
        query = kwargs["query"]
        allowed = None
        if kwargs.get("query_filter"):
            allowed = set(kwargs["query_filter"].must[0].match.any)
        scored = []
        for pid, point in self.points.items():
            if allowed is not None and point["payload"].get("status") not in allowed:
                continue
            score = sum(a * b for a, b in zip(query, point["vector"], strict=True)) / 100.0
            scored.append(SimpleNamespace(id=pid, score=0.7 + score, payload=point["payload"]))
        scored.sort(key=lambda p: p.score, reverse=True)
        return SimpleNamespace(points=scored[: kwargs["limit"]])


class FakeStore:
    def __init__(self):
        self.client = FakeClient()
        self.collection = "work-items"
        self.ensured = []

    def ensure_collection(self, collection=None):
        self.ensured.append(collection)


def event(seq, kind, payload, ref="TKT-0013", status="open", summary="Index tickets"):
    return {
        "seq": seq,
        "item": ref,
        "ref": ref,
        "kind": kind,
        "at": f"2026-10-05T00:00:{seq:02d}Z",
        "actor": "max@x.io",
        "payload": payload,
        "summary": summary,
        "status": status,
        "imported": False,
    }


FEED = [
    event(1, "opened", {"summary": "Index tickets", "exit_criteria": "Search finds decisions"}),
    event(2, "note", {"text": "Started with the feed client", "evidence": ["commit abc"]}),
    event(3, "decision", {"text": "Use reciprocal rank fusion with k=60"}),
    event(4, "auto_trace", {"completed": "(auto) tools ran", "auto": True}),
    event(
        5,
        "checkpoint",
        {
            "completed": "client",
            "current_state": "upserts",
            "next_step": "search",
            "open_questions": ["which threshold"],
        },
    ),
    event(6, "attached", {"thread": "t2"}),
    event(7, "blocker", {"text": "Waiting for the feed route"}, status="blocked"),
    event(8, "unblocked", {"reason": "Route shipped"}),
    event(
        9,
        "amended",
        {
            "before": {},
            "after": {"summary": "Index tickets semantically", "constraints": ["no uploads"]},
            "reason": "clearer",
        },
    ),
    event(10, "close_proposed", {"outcome": "Search works end to end", "evidence": ["eval run"]}),
    event(11, "closed", {"commits": [], "reason": "done"}, status="done"),
    event(12, "checkpoint", {"completed": "x", "placeholder": True}),
    event(
        13,
        "opened",
        {"summary": "Second ticket", "exit_criteria": "Exists"},
        ref="WI-0005",
        summary="Second ticket",
    ),
]


class FakeFeed:
    def __init__(self, events):
        self.events = events
        self.calls = []
        self.fail = False

    def __call__(self, after, limit):
        self.calls.append((after, limit))
        if self.fail:
            raise httpx.ConnectError("control plane down")
        page = [e for e in self.events if e["seq"] > after][:limit]
        head = self.events[-1]["seq"] if self.events else 0
        more = page and page[-1]["seq"] < head
        return {"events": page, "next": page[-1]["seq"] if more else None, "head": head}


root = Path(tempfile.mkdtemp())
checkpoint_path = root / "ticket-index" / "checkpoint.json"

# ── off by default ───────────────────────────────────────────────────────────
ok(settings.ticket_index_enabled is False, "the indexer is off unless enabled")
ok(
    "docling_ticket_index_lag_events 0" in "\n".join(ticket_index.metrics_lines(None)),
    "metrics are emitted, as zero, while indexing is off",
)

# ── text per event kind ──────────────────────────────────────────────────────
texts = {e["seq"]: ticket_index.event_text(e) for e in FEED}
ok(texts[1] == "Index tickets\nSearch finds decisions", "opened: summary and done-when")
ok(texts[2] == "Started with the feed client (evidence: commit abc)", "note carries its evidence")
ok(texts[3] == "Use reciprocal rank fusion with k=60", "decision text")
ok(texts[4] is None, "automatic traces add nothing")
ok(texts[5] == "client\nupserts\nsearch\nwhich threshold", "handoff fields and open questions")
ok(texts[6] is None, "attachments add nothing")
ok(texts[7] == "Waiting for the feed route", "blocker text")
ok(texts[8] is None, "unblocked is a status change, not indexed text")
ok(texts[9] == "clearer\nIndex tickets semantically\nno uploads", "amendment reason and new values")
ok(texts[10] == "Search works end to end (evidence: eval run)", "close proposal outcome")
ok(texts[11] is None, "closed carries no text")
ok(texts[12] is None, "placeholder checkpoints add nothing")
long = event(99, "note", {"text": "x" * 5000})
ok(len(ticket_index.event_text(long)) == 2000, "text is capped at 2000 characters")
ok(ticket_index.point_id(5) == ticket_index.point_id(5), "point ids are deterministic")
ok(ticket_index.point_id(5) != ticket_index.point_id(6), "one point per event")
ok(uuid.UUID(ticket_index.point_id(5)).version == 5, "point ids are uuid5")

# ── paging, checkpoint, resume ───────────────────────────────────────────────
store, embedder, feed = FakeStore(), FakeEmbedder(), FakeFeed(FEED)
indexer = ticket_index.TicketIndexer(
    store=store,
    embedder=embedder,
    checkpoint=ticket_index.Checkpoint(checkpoint_path),
    feed=feed,
    batch=5,
)
ok(indexer.position == 0, "a fresh index starts at the beginning")
ok(indexer.poll_once() is True, "a full page reports more waiting")
ok(store.ensured == ["work-items"], "the collection is ensured before the first upsert")
ok(indexer.position == 5, "the checkpoint is the last event of the page")
ok(json.loads(checkpoint_path.read_text()) == {"seq": 5}, "the checkpoint is persisted")
ok(oct(checkpoint_path.stat().st_mode & 0o777) == "0o600", "the checkpoint file is private")
ok(indexer.lag == 8, "lag is head minus the checkpoint")
ok(len(store.client.points) == 4, "only text-bearing events become points")

# A restart: a new indexer resumes from the saved position.
resumed = ticket_index.TicketIndexer(
    store=store,
    embedder=embedder,
    checkpoint=ticket_index.Checkpoint(checkpoint_path),
    feed=feed,
    batch=5,
)
ok(resumed.position == 5, "a restart resumes from the checkpoint")
while resumed.poll_once():
    pass
ok(feed.calls[-1][0] == 10, "each page asks only for events after the checkpoint")
ok(resumed.position == 13 and resumed.lag == 0, "caught up with the head")
ok(resumed.poll_once() is False, "nothing new: idle")
ok(len(store.client.points) == 8, "every text-bearing event is indexed exactly once")

payload = store.client.points[ticket_index.point_id(3)]["payload"]
ok(
    payload["ref"] == "TKT-0013" and payload["kind"] == "decision" and payload["seq"] == 3,
    "payload names the ticket, kind and seq",
)
ok(
    set(payload) == {"ref", "seq", "kind", "at", "actor", "status", "summary", "text"},
    "payload carries exactly the contract fields",
)

# ── status propagation ───────────────────────────────────────────────────────
statuses = {
    p["payload"]["status"]
    for p in store.client.points.values()
    if p["payload"]["ref"] == "TKT-0013"
}
ok(statuses == {"done"}, "closing a ticket rewrites status on all its points")
ok(
    store.client.points[ticket_index.point_id(13)]["payload"]["status"] == "open",
    "other tickets keep their own status",
)

# ── idempotent replay ────────────────────────────────────────────────────────
replay_path = root / "replay" / "checkpoint.json"
replay = ticket_index.TicketIndexer(
    store=store,
    embedder=FakeEmbedder(),
    checkpoint=ticket_index.Checkpoint(replay_path),
    feed=FakeFeed(FEED),
    batch=50,
)
replay.poll_once()
ok(len(store.client.points) == 8, "replaying the whole feed rewrites the same points")

# ── errors never move the checkpoint ─────────────────────────────────────────
fail_path = root / "fail" / "checkpoint.json"
failing_store = FakeStore()
failing_store.client.fail_upsert = True
failing = ticket_index.TicketIndexer(
    store=failing_store,
    embedder=FakeEmbedder(),
    checkpoint=ticket_index.Checkpoint(fail_path),
    feed=FakeFeed(FEED),
    batch=5,
)
try:
    failing.poll_once()
except RuntimeError:
    ok(True, "an upsert failure surfaces")
ok(failing.position == 0 and not fail_path.exists(), "a failed upsert leaves the checkpoint")

down = FakeFeed(FEED)
down.fail = True
offline = ticket_index.TicketIndexer(
    store=FakeStore(),
    embedder=FakeEmbedder(),
    checkpoint=ticket_index.Checkpoint(root / "down" / "checkpoint.json"),
    feed=down,
    batch=5,
)
waits = []


async def run_with_backoff():
    stop = asyncio.Event()

    async def sleep(seconds):
        waits.append(seconds)
        if len(waits) >= 4:
            stop.set()

    with (
        patch.object(settings, "ticket_index_interval_seconds", 10.0),
        patch.object(settings, "ticket_index_max_backoff_seconds", 25.0),
    ):
        await offline.run(stop, sleep=sleep)


asyncio.run(run_with_backoff())
ok(waits == [10.0, 20.0, 25.0, 25.0], "errors back off exponentially up to the ceiling")
ok(offline.errors_total == 4 and offline.position == 0, "errors are counted; nothing advances")
lines = "\n".join(ticket_index.metrics_lines(offline))
ok("docling_ticket_index_errors_total 4" in lines, "error counter exported")

# ── the search route ─────────────────────────────────────────────────────────
search_store = FakeStore()
search_feed = FakeFeed(
    FEED
    + [
        event(
            14,
            "decision",
            {"text": "Use reciprocal rank fusion again"},
            ref="WI-0005",
            summary="Second ticket",
        ),
        event(
            15,
            "note",
            {"text": "rank fusion " * 60},
            ref="TKT-0020",
            summary="Long one",
            status="blocked",
        ),
    ]
)
ticket_index.TicketIndexer(
    store=search_store,
    embedder=FakeEmbedder(),
    checkpoint=ticket_index.Checkpoint(root / "search" / "checkpoint.json"),
    feed=search_feed,
    batch=50,
).poll_once()

previous_registry = getattr(main.app.state, "registry", None)
main.app.state.registry = Registry(root / "registry")
previous_store = getattr(main.app.state, "ticket_store", None)
previous_embedder = getattr(main.app.state, "embedder", None)
main.app.state.ticket_store = search_store
main.app.state.embedder = FakeEmbedder()
client = TestClient(main.app)


def call(path="/tickets/search", email="max@x.io", tier="admin", **kwargs):
    with (
        patch.object(authz, "principal_of", return_value=email),
        patch.object(principals, "tier_of", return_value=tier),
        patch.object(settings, "authz_enabled", True),
    ):
        authz.load_policy()
        return client.post(path, **kwargs)


try:
    body = call(json={"query": "reciprocal rank fusion", "limit": 10}).json()
    refs = [h["ref"] for h in body["hits"]]
    ok(len(refs) == len(set(refs)), "one hit per ticket")
    ok(set(refs) == {"TKT-0013", "WI-0005", "TKT-0020"}, "every matching ticket appears")
    scores = [h["score"] for h in body["hits"]]
    ok(scores == sorted(scores, reverse=True), "best tickets first")
    ok(all(len(h["snippet"]) <= 300 for h in body["hits"]), "snippets are at most 300 characters")
    ok(
        set(body["hits"][0])
        == {"ref", "seq", "kind", "at", "summary", "status", "score", "snippet"},
        "hits carry the contract fields",
    )
    one = call(json={"query": "reciprocal rank fusion", "limit": 1}).json()
    ok(len(one["hits"]) == 1, "limit caps tickets, not points")
    live = call(json={"query": "reciprocal rank fusion", "status": "open"}).json()
    ok({h["status"] for h in live["hits"]} <= {"open", "blocked"}, "open means live tickets")
    ok("TKT-0013" not in {h["ref"] for h in live["hits"]}, "closed tickets are filtered out")
    ok(search_store.client.last_query["query_filter"] is not None, "the filter runs in Qdrant")
    ok(call(json={"query": ""}).status_code == 422, "an empty query is refused")
    ok(call(json={"query": "x", "limit": 0}).status_code == 422, "limit is bounded")
    ok(call(json={"query": "x", "status": "done"}).status_code == 422, "status is open or all")
    ok(call(json={"query": "x" * 501}).status_code == 422, "queries are bounded")
    ok(
        call(json={"query": "x"}, headers={"x-rag-scope": "private"}).status_code == 400,
        "tickets are public: the private scope is refused",
    )
    ok(
        call(email="stranger@x.io", tier="", json={"query": "x"}).status_code in {401, 403},
        "an unauthorized caller is refused",
    )
    main.app.state.ticket_store = None
    ok(call(json={"query": "x"}).status_code == 503, "search answers 503 while indexing is off")
finally:
    main.app.state.registry._conn.close()
    main.app.state.registry = previous_registry
    main.app.state.ticket_store = previous_store
    main.app.state.embedder = previous_embedder

raise SystemExit(summary())
