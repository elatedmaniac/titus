"""FastEmbed wrapper."""

from __future__ import annotations

import logging
from collections.abc import Iterable

from fastembed import TextEmbedding

from .config import resolve_device, settings

logger = logging.getLogger(__name__)


class Embedder:
    def __init__(self) -> None:
        logger.info("loading embedding model %s", settings.embedding_model)
        # cuda=True needs onnxruntime-gpu, present only in the GPU image; the
        # CPU image ignores it. resolve_device() has already logged which path.
        use_cuda = resolve_device() == "cuda"
        self._model = TextEmbedding(model_name=settings.embedding_model, cuda=use_cuda)
        if use_cuda:
            # cuda=True is a request, not a guarantee: FastEmbed falls back to the CPU provider
            # when onnxruntime-gpu cannot load CUDA.
            import onnxruntime as ort

            providers = ort.get_available_providers()
            if "CUDAExecutionProvider" in providers:
                logger.info("embedding on GPU (CUDAExecutionProvider)")
            else:
                logger.warning(
                    "cuda requested but onnxruntime has no CUDA provider (%s) — embedding on CPU",
                    providers,
                )

        actual = int(self._model.embedding_size)
        if actual != settings.embedding_dim:
            # Fail at startup, not at upsert time.
            raise RuntimeError(
                f"embedding model {settings.embedding_model} produces {actual}-dim "
                f"vectors but INGEST_EMBEDDING_DIM is {settings.embedding_dim}. "
                "Change the setting and use a fresh collection -- an existing "
                "collection's vector size is immutable."
            )
        self.dim = actual

    def embed_passages(self, texts: Iterable[str]) -> list[list[float]]:
        return [
            v.tolist()
            for v in self._model.passage_embed(texts, batch_size=settings.embed_batch_size)
        ]

    def embed_query(self, text: str) -> list[float]:
        return next(iter(self._model.query_embed(text))).tolist()
