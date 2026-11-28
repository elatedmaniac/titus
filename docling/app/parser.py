"""Docling conversion + chunking."""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from io import BytesIO
from pathlib import Path
from typing import Any

from docling.chunking import HybridChunker
from docling.datamodel.accelerator_options import AcceleratorDevice, AcceleratorOptions
from docling.datamodel.base_models import ConversionStatus, DocumentStream, InputFormat
from docling.datamodel.pipeline_options import (
    PdfPipelineOptions,
    TableFormerMode,
    TableStructureOptions,
)
from docling.document_converter import DocumentConverter, PdfFormatOption
from docling_core.transforms.chunker.tokenizer.huggingface import HuggingFaceTokenizer

from .config import resolve_device, settings

# trafilatura's metadata reader, which SUBSUMED app/webmeta.py's hand-rolled
# og:title/<title>/<h1> cascade.
from .extract import title_of as html_title

logger = logging.getLogger(__name__)

# Formats worth accepting for a research corpus.
SUPPORTED_FORMATS = [
    InputFormat.PDF,
    InputFormat.DOCX,
    InputFormat.HTML,
    InputFormat.MD,
    InputFormat.XML_JATS,
    InputFormat.LATEX,
]

EXTENSION_HINT = {
    ".pdf": "application/pdf",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".html": "text/html",
    ".htm": "text/html",
    ".md": "text/markdown",
    ".xml": "application/xml",
    ".tex": "application/x-latex",
}


@dataclass
class Chunk:
    index: int
    text: str  # what a human reads / what an LLM is shown
    embed_text: str  # what actually gets vectorised (heading-contextualised)
    pages: list[int] = field(default_factory=list)
    headings: list[str] = field(default_factory=list)


@dataclass
class ParsedDocument:
    markdown: str
    num_pages: int | None
    title: str | None
    chunks: list[Chunk]


class Parser:
    def __init__(self) -> None:
        artifacts = os.environ.get("DOCLING_ARTIFACTS_PATH")
        self._artifacts_path = Path(artifacts) if artifacts else None

        # The chunker's tokenizer MUST be the embedding model's tokenizer.
        logger.info("loading tokenizer for %s", settings.embedding_model)
        self._tokenizer = HuggingFaceTokenizer.from_pretrained(
            model_name=settings.embedding_model,
            max_tokens=settings.max_tokens,
        )
        # One chunker per token budget, because the budget now VARIES per document -- see
        # _chunk().
        self._chunkers: dict[int, HybridChunker] = {}
        self._converters: dict[tuple[bool, str], DocumentConverter] = {}

    def _chunker_for(self, budget: int) -> HybridChunker:
        if budget not in self._chunkers:
            self._chunkers[budget] = HybridChunker(
                tokenizer=HuggingFaceTokenizer(
                    tokenizer=self._tokenizer.get_tokenizer(), max_tokens=budget
                ),
                merge_peers=True,
            )
        return self._chunkers[budget]

    # ── converters ───────────────────────────────────────────────────────────

    def _converter(self, ocr: bool, table_mode: str) -> DocumentConverter:
        """One converter per option combination, built lazily and reused."""
        key = (ocr, table_mode)
        if key in self._converters:
            return self._converters[key]

        pipeline_options = PdfPipelineOptions(
            do_ocr=ocr,
            do_table_structure=True,
            table_structure_options=TableStructureOptions(
                mode=TableFormerMode.ACCURATE if table_mode == "accurate" else TableFormerMode.FAST,
                do_cell_matching=True,
            ),
            # CPU only: vLLM owns the GPU (see the Dockerfile's torch note).
            accelerator_options=AcceleratorOptions(
                device=AcceleratorDevice.CUDA
                if resolve_device() == "cuda"
                else AcceleratorDevice.CPU
            ),
            document_timeout=settings.document_timeout,
            # No page images: we index text, and rasterising every page at
            # scale costs memory and disk for output nothing here consumes.
            generate_page_images=False,
            generate_picture_images=False,
            # Refuse to call out to remote model endpoints.
            enable_remote_services=False,
        )
        if self._artifacts_path is not None:
            pipeline_options.artifacts_path = self._artifacts_path

        converter = DocumentConverter(
            allowed_formats=SUPPORTED_FORMATS,
            format_options={InputFormat.PDF: PdfFormatOption(pipeline_options=pipeline_options)},
        )
        self._converters[key] = converter
        return converter

    # ── parsing ──────────────────────────────────────────────────────────────

    def parse(
        self,
        data: bytes,
        filename: str,
        *,
        ocr: bool = False,
        table_mode: str = "accurate",
        max_pages: int | None = None,
        page_range: tuple[int, int] | None = None,
        title: str | None = None,
    ) -> ParsedDocument:
        """Convert bytes to a chunked document. Blocking and CPU-heavy -- always
        called from a worker thread, never from the event loop."""
        converter = self._converter(ocr, table_mode)
        stream = DocumentStream(name=filename, stream=BytesIO(data))

        # max_num_pages is admission control: a document longer than this is rejected outright.
        # page_range is the slice.
        convert_kwargs: dict[str, Any] = {
            "max_file_size": settings.max_upload_bytes,
            "raises_on_error": True,
        }
        if (limit := max_pages or settings.max_pages) is not None:
            convert_kwargs["max_num_pages"] = limit
        if page_range is not None:
            convert_kwargs["page_range"] = tuple(page_range)

        result = converter.convert(stream, **convert_kwargs)

        if result.status == ConversionStatus.FAILURE:
            errors = "; ".join(str(e.error_message) for e in result.errors) or "unknown error"
            raise RuntimeError(f"docling failed to convert {filename}: {errors}")
        if result.status == ConversionStatus.PARTIAL_SUCCESS:
            # Worth indexing, worth knowing about. A partial parse usually means
            # a handful of malformed pages, not a useless document.
            logger.warning(
                "partial conversion of %s: %s",
                filename,
                "; ".join(str(e.error_message) for e in result.errors),
            )

        document = result.document
        # The EFFECTIVE title, resolved here rather than by the caller after the fact, because
        # the chunker has to size its chunks against it.
        effective_title = (title or "").strip() or html_title(data) or _safe_title(document)
        chunks = self._chunk(document, effective_title)

        return ParsedDocument(
            markdown=document.export_to_markdown(),
            num_pages=_safe_num_pages(document),
            title=effective_title,
            chunks=chunks,
        )

    def _chunk(self, document: Any, title: str | None = None) -> list[Chunk]:
        """Chunk a document, optionally prefixing its title to the EMBEDDED text."""
        prefix, budget = "", settings.max_tokens
        t = (title or "").strip()[:200]
        if settings.embed_title_prefix and t:
            # +4 covers special tokens and the fact that concatenation can
            # tokenize differently from the pieces counted separately.
            cost = self._tokenizer.count_tokens(f"{t}\n\n") + 4
            if cost <= settings.max_tokens // 4:
                prefix, budget = f"{t}\n\n", settings.max_tokens - cost
            else:
                # A pathological title would eat the chunk it is meant to
                # describe. Skip it rather than shrink every chunk.
                logger.warning("title too long to prefix (%d tokens), skipping: %.60s", cost, t)

        chunker = self._chunker_for(budget)
        chunks: list[Chunk] = []
        for index, raw in enumerate(chunker.chunk(dl_doc=document)):
            meta = raw.meta
            headings = list(meta.headings or [])

            # Page numbers come from each layout item's provenance record.
            pages = sorted(
                {
                    prov.page_no
                    for item in (meta.doc_items or [])
                    for prov in (getattr(item, "prov", None) or [])
                    if getattr(prov, "page_no", None) is not None
                }
            )

            # contextualize() prefixes the heading path onto the chunk text.
            chunks.append(
                Chunk(
                    index=index,
                    text=raw.text,
                    embed_text=prefix + chunker.contextualize(chunk=raw),
                    pages=pages,
                    headings=headings,
                )
            )
        return chunks


def _safe_num_pages(document: Any) -> int | None:
    try:
        return int(document.num_pages())
    except Exception:  # noqa: BLE001 - non-paginated formats (HTML, MD, JATS)
        return None


def _safe_title(document: Any) -> str | None:
    name = getattr(document, "name", None)
    return str(name) if name else None
