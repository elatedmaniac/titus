"""Qdrant CRUD."""

from __future__ import annotations

import hashlib
import logging
import uuid
from datetime import datetime, UTC
from typing import Any
from collections.abc import Iterable

from qdrant_client import QdrantClient
from qdrant_client.models import (
    Distance,
    FieldCondition,
    Filter,
    FilterSelector,
    MatchAny,
    MatchValue,
    PayloadSchemaType,
    PointStruct,
    VectorParams,
)

from .config import settings
from .parser import Chunk

logger = logging.getLogger(__name__)

# Fixed namespace so point IDs are reproducible across restarts and rebuilds.
POINT_NAMESPACE = uuid.UUID("6f9619ff-8b86-d011-b42d-00c04fc964ff")


def compute_doc_id(data: bytes) -> str:
    """Content address. Identical bytes always yield the same document."""
    return hashlib.sha256(data).hexdigest()[:16]


def point_id(doc_id: str, chunk_index: int) -> str:
    return str(uuid.uuid5(POINT_NAMESPACE, f"{doc_id}:{chunk_index}"))


def _doc_filter(doc_id: str) -> Filter:
    return Filter(must=[FieldCondition(key="doc_id", match=MatchValue(value=doc_id))])


class VectorStore:
    """Qdrant, addressed by collection PER CALL rather than per service."""

    def __init__(self, *, collection=None, token_provider=None) -> None:
        self.collection = collection or settings.collection
        self.scoped = token_provider is not None
        self.credential = token_provider
        self.client = QdrantClient(
            url=settings.qdrant_url,
            api_key=None if token_provider else settings.qdrant_api_key,
            auth_token_provider=token_provider,
            # Verify the self-signed cert against the project CA rather than
            # passing verify=False. Same posture as cedar_rag_test.py.
            verify=str(settings.qdrant_ca_cert),
            timeout=60,
        )

    def _name(self, collection: str | None) -> str:
        """The collection this call addresses. `None` means the corpus."""
        return collection or getattr(self, "collection", settings.collection)

    # ── lifecycle ────────────────────────────────────────────────────────────

    def ensure_collection(self, collection: str | None = None) -> None:
        """Create the collection and its payload indexes, or validate the existing one."""
        name = self._name(collection)
        if getattr(self, "scoped", False):
            info = self.client.get_collection(name)
            if info.config.params.vectors.size != settings.embedding_dim:
                raise RuntimeError("embedding dimension mismatch")
            return  # creation/indexing belongs to the provisioner
        if not self.client.collection_exists(name):
            logger.info("creating collection %s (dim=%d)", name, settings.embedding_dim)
            self.client.create_collection(
                collection_name=name,
                vectors_config=VectorParams(
                    size=settings.embedding_dim,
                    distance=Distance.COSINE,
                ),
            )
        else:
            info = self.client.get_collection(name)
            existing = info.config.params.vectors.size  # type: ignore[union-attr]
            if existing != settings.embedding_dim:
                raise RuntimeError(
                    f"collection {name!r} stores {existing}-dim vectors but "
                    f"{settings.embedding_model} produces {settings.embedding_dim}-dim. "
                    "Point INGEST_COLLECTION at a new collection name."
                )

        # Without these indexes, every delete-by-filter and every doc-scoped
        # search degrades into a full scan of the collection.
        for field, schema in (
            ("doc_id", PayloadSchemaType.KEYWORD),
            ("ingest_run", PayloadSchemaType.KEYWORD),
        ):
            try:
                self.client.create_payload_index(
                    collection_name=name,
                    field_name=field,
                    field_schema=schema,
                )
            except Exception:  # noqa: BLE001 - already exists is the common case
                logger.debug("payload index %s already present", field)

    def healthy(self) -> bool:
        try:
            self.client.get_collections()
            return True
        except Exception:  # noqa: BLE001
            return False

    # ── create / update ──────────────────────────────────────────────────────

    def replace_document(
        self,
        *,
        doc_id: str,
        chunks: list[Chunk],
        vectors: list[list[float]],
        ingest_run: str,
        base_payload: dict[str, Any],
        collection: str | None = None,
    ) -> int:
        """Write this document's chunks, then remove anything left from a prior ingest of the same document."""
        now = datetime.now(UTC).isoformat()

        points = [
            PointStruct(
                id=point_id(doc_id, chunk.index),
                vector=vector,
                payload={
                    **base_payload,
                    "doc_id": doc_id,
                    "chunk_index": chunk.index,
                    "text": chunk.text,
                    "headings": chunk.headings,
                    "pages": chunk.pages,
                    "ingest_run": ingest_run,
                    "embedding_model": settings.embedding_model,
                    "ingested_at": now,
                },
            )
            for chunk, vector in zip(chunks, vectors, strict=True)
        ]

        for batch in _batched(points, 128):
            self.client.upsert(collection_name=self._name(collection), points=batch, wait=True)

        # Reap: same doc, any run that is not this one.
        self.client.delete(
            collection_name=self._name(collection),
            points_selector=FilterSelector(
                filter=Filter(
                    must=[FieldCondition(key="doc_id", match=MatchValue(value=doc_id))],
                    must_not=[FieldCondition(key="ingest_run", match=MatchValue(value=ingest_run))],
                )
            ),
            wait=True,
        )
        return len(points)

    # ── read ─────────────────────────────────────────────────────────────────

    def count_chunks(self, doc_id: str, collection: str | None = None) -> int:
        return self.client.count(
            collection_name=self._name(collection),
            count_filter=_doc_filter(doc_id),
            exact=True,
        ).count

    def get_chunks(
        self, doc_id: str, limit: int = 1000, collection: str | None = None
    ) -> list[dict[str, Any]]:
        records, _ = self.client.scroll(
            collection_name=self._name(collection),
            scroll_filter=_doc_filter(doc_id),
            limit=limit,
            with_payload=True,
            with_vectors=False,
        )
        payloads = [r.payload or {} for r in records]
        return sorted(payloads, key=lambda p: p.get("chunk_index", 0))

    def search(
        self,
        vector: list[float],
        *,
        limit: int,
        score_threshold: float | None = None,
        doc_ids: list[str] | None = None,
        tags: list[str] | None = None,
        source: str | None = None,
        collection: str | None = None,
    ) -> list[Any]:
        # Conditions are ANDed; a list WITHIN one condition is ORed.
        must = []
        if doc_ids:
            must.append(FieldCondition(key="doc_id", match=MatchAny(any=doc_ids)))
        if tags:
            must.append(FieldCondition(key="metadata.tags", match=MatchAny(any=tags)))
        if source:
            must.append(FieldCondition(key="metadata.source", match=MatchAny(any=[source])))
        query_filter = Filter(must=must) if must else None
        return self.client.query_points(
            # The official SDK also applies this as the per-request HTTP timeout.
            timeout=settings.query_timeout_seconds,
            collection_name=self._name(collection),
            query=vector,
            limit=limit,
            query_filter=query_filter,
            # Applied server-side, so weak matches never cross the wire.
            score_threshold=score_threshold,
            with_payload=True,
        ).points

    def distinct_doc_ids(self, collection: str | None = None) -> dict[str, int]:
        """doc_id -> chunk count, for reconciliation."""
        counts: dict[str, int] = {}
        offset = None
        while True:
            records, offset = self.client.scroll(
                collection_name=self._name(collection),
                limit=1000,
                offset=offset,
                with_payload=["doc_id"],
                with_vectors=False,
            )
            for record in records:
                doc_id = (record.payload or {}).get("doc_id")
                if doc_id:
                    counts[doc_id] = counts.get(doc_id, 0) + 1
            if offset is None:
                break
        return counts

    # ── delete ───────────────────────────────────────────────────────────────

    def delete_document(self, doc_id: str, collection: str | None = None) -> int:
        deleted = self.count_chunks(doc_id, collection=collection)
        self.client.delete(
            collection_name=self._name(collection),
            points_selector=FilterSelector(filter=_doc_filter(doc_id)),
            wait=True,
        )
        return deleted


def _batched(items: list[Any], size: int) -> Iterable[list[Any]]:
    for start in range(0, len(items), size):
        yield items[start : start + size]
