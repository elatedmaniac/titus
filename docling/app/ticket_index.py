"""Semantic index of ticket events (docs/work-items-api.md, phase 4).

The control plane owns tickets: an append-only, hash-chained event log. This module
tails its read-only event feed with docling's own workload token, embeds the events
that carry text, and upserts one point per event into the `work-items` collection.

- Point ids are deterministic (uuid5 of the event seq), so a replay rewrites the same
  points and never duplicates them.
- The checkpoint (the last fully indexed seq) is written only after Qdrant confirmed the
  upsert (`wait=True`), so a crash or error never skips events.
- Status changes rewrite the `status` payload on every point of that ticket, so search
  can filter live tickets.
- It runs as its own low-priority task, one page at a time, and never touches the
  document ingest queue.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import tempfile
import threading
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
from beepboop_security import project_tls
from qdrant_client.models import (
    FieldCondition,
    Filter,
    MatchAny,
    MatchValue,
    PointStruct,
)

from .config import settings

log = logging.getLogger("docling.ticket_index")

# Fixed, so a point's id depends only on the event it indexes.
TICKET_EVENT_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "urn:vulkan:ticket-event")
TEXT_KINDS = frozenset(
    {
        "opened",
        "note",
        "decision",
        "finding",
        "blocker",
        "checkpoint",
        "amended",
        "close_proposed",
    }
)
# Events after which a ticket's status may differ from what its older points carry.
STATUS_KINDS = frozenset({"closed", "reopened", "blocker", "unblocked"})
# "open" in a search means a live ticket: open or blocked.
LIVE_STATUSES = ("open", "blocked")
TEXT_LIMIT = 2000
SNIPPET_LIMIT = 300


def point_id(seq: int) -> str:
    return str(uuid.uuid5(TICKET_EVENT_NAMESPACE, f"ticket-event:{seq}"))


def _text(value: Any) -> str:
    if isinstance(value, str):
        return value.strip()
    if value is None:
        return ""
    return str(value).strip()


def _strings(value: Any) -> list[str]:
    if isinstance(value, list):
        return [s for s in (_text(v) for v in value) if s]
    return []


def _with_evidence(text: str, evidence: Any) -> str:
    proof = _strings(evidence)
    return f"{text} (evidence: {'; '.join(proof)})" if proof and text else text


def event_text(event: dict[str, Any]) -> str | None:
    """The text one event contributes to semantic search, or None if it carries none.

    Mirrors the control plane's full-text `searchable()`, plus close proposals.
    Automatic traces and placeholder checkpoints add nothing.
    """
    kind = event.get("kind")
    if kind not in TEXT_KINDS:
        return None
    p = event.get("payload") or {}
    if not isinstance(p, dict):
        return None
    parts: list[str]
    if kind == "opened":
        parts = [_text(p.get("summary")), _text(p.get("exit_criteria"))]
    elif kind in {"note", "decision", "finding", "blocker"}:
        parts = [_with_evidence(_text(p.get("text")), p.get("evidence"))]
    elif kind == "checkpoint":
        if p.get("placeholder") is True or p.get("auto") is True:
            return None
        parts = [
            _text(p.get("completed")),
            _text(p.get("current_state")),
            _text(p.get("next_step")),
        ]
        parts += _strings(p.get("open_questions"))
    elif kind == "amended":
        after = p.get("after") if isinstance(p.get("after"), dict) else {}
        parts = [
            _text(p.get("reason")),
            _text(after.get("summary")),
            _text(after.get("exit_criteria")),
        ]
        parts += _strings(after.get("constraints"))
    else:  # close_proposed
        parts = [_with_evidence(_text(p.get("outcome")), p.get("evidence"))]
    text = "\n".join(part for part in parts if part)
    return text[:TEXT_LIMIT] or None


def snippet(text: str, limit: int = SNIPPET_LIMIT) -> str:
    flat = " ".join((text or "").split())
    return flat if len(flat) <= limit else flat[: limit - 1].rstrip() + "…"


class Checkpoint:
    """The last fully indexed event seq, in docling's data volume. Atomic writes."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def load(self) -> int:
        try:
            data = json.loads(self.path.read_text())
        except FileNotFoundError:
            return 0
        except (OSError, ValueError):
            log.error("ticket index checkpoint unreadable; refusing to guess a position")
            raise
        seq = data.get("seq") if isinstance(data, dict) else None
        if type(seq) is not int or seq < 0:
            raise ValueError("ticket index checkpoint is malformed")
        return seq

    def save(self, seq: int) -> None:
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, temp = tempfile.mkstemp(prefix=".checkpoint-", dir=self.path.parent)
        try:
            with os.fdopen(fd, "w") as out:
                json.dump({"seq": seq}, out)
                out.flush()
                os.fsync(out.fileno())
            Path(temp).chmod(0o600)
            Path(temp).replace(self.path)
        except BaseException:
            Path(temp).unlink(missing_ok=True)
            raise
        directory = os.open(self.path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)


class FeedClient:
    """GET /v1/tickets/feed with this service's own workload token, audience control-plane.

    The route is workload-only (no task grant): tickets are public and the feed exposes
    nothing ticket.read doesn't.
    """

    def __init__(self, base_url: str, token: Callable[[], str], transport=None) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.transport = transport

    def __call__(self, after: int, limit: int) -> dict[str, Any]:
        with httpx.Client(
            base_url=self.base_url,
            timeout=httpx.Timeout(30.0, connect=5.0),
            trust_env=False,
            follow_redirects=False,
            transport=self.transport,
            verify=project_tls.verify(self.base_url),
        ) as client:
            response = client.get(
                "/v1/tickets/feed",
                params={"after": after, "limit": limit},
                headers={"X-Service-Token": self.token()},
            )
        response.raise_for_status()
        body = response.json()
        if not isinstance(body, dict) or not isinstance(body.get("events"), list):
            raise ValueError("ticket feed returned an unexpected body")
        return body


def default_feed() -> FeedClient:
    from . import workload_identity

    return FeedClient(
        settings.ticket_feed_url, lambda: workload_identity.service_token("control-plane")
    )


class TicketIndexer:
    def __init__(
        self,
        *,
        store,
        embedder,
        checkpoint: Checkpoint,
        feed: Callable[[int, int], dict[str, Any]] | None = None,
        batch: int | None = None,
    ) -> None:
        self.store = store
        self.embedder = embedder
        self.checkpoint = checkpoint
        self.feed = feed or default_feed()
        self.batch = batch or settings.ticket_index_batch
        self.position = checkpoint.load()
        self.head: int | None = None
        self.points_total = 0
        self.errors_total = 0
        self.ready = False
        # Serializes poll_once: the run loop and any caller never index concurrently.
        self._lock = threading.Lock()

    @property
    def lag(self) -> int:
        return max(0, (self.head or 0) - self.position)

    def _collection(self) -> str:
        return self.store.collection

    def _ensure(self) -> None:
        if not self.ready:
            self.store.ensure_collection(self._collection())
            self.ready = True

    def poll_once(self) -> bool:
        """Index one feed page. True when more events are already waiting."""
        with self._lock:
            self._ensure()
            page = self.feed(self.position, self.batch)
            events = [e for e in page["events"] if int(e.get("seq", 0)) > self.position]
            head = page.get("head")
            if isinstance(head, int):
                self.head = head
            if not events:
                return False
            events.sort(key=lambda e: int(e["seq"]))
            texts = [(e, t) for e in events if (t := event_text(e))]
            if texts:
                vectors = self.embedder.embed_passages([t for _, t in texts])
                points = [
                    PointStruct(
                        id=point_id(int(e["seq"])),
                        vector=vector,
                        payload={
                            "ref": e.get("ref") or e.get("item"),
                            "seq": int(e["seq"]),
                            "kind": e.get("kind"),
                            "at": e.get("at"),
                            "actor": e.get("actor"),
                            "status": e.get("status"),
                            "summary": e.get("summary"),
                            "text": text,
                        },
                    )
                    for (e, text), vector in zip(texts, vectors, strict=True)
                ]
                self.store.client.upsert(
                    collection_name=self._collection(), points=points, wait=True
                )
            # The status each changed ticket ends this page with, applied to all its points.
            statuses: dict[str, str] = {}
            for e in events:
                if e.get("kind") in STATUS_KINDS and e.get("status"):
                    statuses[e.get("ref") or e.get("item")] = e["status"]
            for ref, status in statuses.items():
                self.store.client.set_payload(
                    collection_name=self._collection(),
                    payload={"status": status},
                    points=Filter(must=[FieldCondition(key="ref", match=MatchValue(value=ref))]),
                    wait=True,
                )
            last = int(events[-1]["seq"])
            self.checkpoint.save(last)
            self.position = last
            self.points_total += len(texts)
            if self.head is not None and self.head < last:
                self.head = last
            return page.get("next") is not None

    async def run(self, stop: asyncio.Event, *, sleep=None) -> None:
        """Poll until stopped. Errors back off exponentially; the checkpoint never moves."""
        sleep = sleep or _sleep_or_stop(stop)
        interval = settings.ticket_index_interval_seconds
        delay = interval
        while not stop.is_set():
            try:
                more = await asyncio.to_thread(self.poll_once)
            except Exception as exc:  # noqa: BLE001 -- any failure retries; nothing advances
                self.errors_total += 1
                log.warning(
                    "event=ticket_index_error reason=%s position=%d retry_in=%.0fs",
                    exc.__class__.__name__,
                    self.position,
                    delay,
                )
                await sleep(delay)
                delay = min(delay * 2, settings.ticket_index_max_backoff_seconds)
                continue
            delay = interval
            # A full page means more is waiting: yield, then continue without the idle wait.
            await sleep(0 if more else interval)

    def metrics_lines(self) -> list[str]:
        return metrics_lines(self)


def _sleep_or_stop(stop: asyncio.Event):
    async def wait(seconds: float) -> None:
        if seconds <= 0:
            await asyncio.sleep(0)
            return
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), timeout=seconds)

    return wait


def metrics_lines(indexer: TicketIndexer | None) -> list[str]:
    """Always emitted, zero when indexing is off: a series that appears only on trouble
    cannot be alerted on."""
    lag = indexer.lag if indexer else 0
    points = indexer.points_total if indexer else 0
    errors = indexer.errors_total if indexer else 0
    return [
        "# HELP docling_ticket_index_lag_events Ticket events behind the feed head.",
        "# TYPE docling_ticket_index_lag_events gauge",
        f"docling_ticket_index_lag_events {lag}",
        "# HELP docling_ticket_index_points_total Ticket event points upserted.",
        "# TYPE docling_ticket_index_points_total counter",
        f"docling_ticket_index_points_total {points}",
        "# HELP docling_ticket_index_errors_total Ticket index polls that failed.",
        "# TYPE docling_ticket_index_errors_total counter",
        f"docling_ticket_index_errors_total {errors}",
    ]


def search(store, embedder, query: str, *, limit: int, status: str) -> list[dict[str, Any]]:
    """Best hit per ticket, highest score first."""
    must = []
    if status == "open":
        must.append(FieldCondition(key="status", match=MatchAny(any=list(LIVE_STATUSES))))
    points = store.client.query_points(
        collection_name=store.collection,
        query=embedder.embed_query(query),
        limit=min(100, limit * 4),
        query_filter=Filter(must=must) if must else None,
        score_threshold=settings.search_score_threshold,
        with_payload=True,
        timeout=settings.query_timeout_seconds,
    ).points
    best: dict[str, Any] = {}
    for point in points:
        payload = point.payload or {}
        ref = payload.get("ref")
        if not ref:
            continue
        if ref not in best or point.score > best[ref].score:
            best[ref] = point
    ranked = sorted(best.values(), key=lambda p: p.score, reverse=True)[:limit]
    return [
        {
            "ref": p.payload["ref"],
            "seq": int(p.payload.get("seq") or 0),
            "kind": p.payload.get("kind") or "",
            "at": p.payload.get("at") or "",
            "summary": p.payload.get("summary") or "",
            "status": p.payload.get("status") or "",
            "score": float(p.score),
            "snippet": snippet(p.payload.get("text") or ""),
        }
        for p in ranked
    ]
