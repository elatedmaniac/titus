"""Web article extraction: the admission gate, the metadata, and /extract."""

from __future__ import annotations

import contextlib
import logging
from dataclasses import dataclass

log = logging.getLogger("docling.extract")

# Below this many characters of extracted article text, a page is chrome.
MIN_ARTICLE_CHARS = 250


@dataclass(frozen=True, slots=True)
class Article:
    text: str
    markdown: str
    title: str | None
    date: str | None  # Original publication date in ISO format.
    author: str | None
    sitename: str | None


class ExtractorUnavailable(RuntimeError):
    """Raised when unattended HTML ingestion cannot clean its input."""


ARTICLE_TRANSFORM_VERSION = "trafilatura-2.0.0-markdown-v1"

_REJECTION_MARKERS = {
    "paywall": ("subscribe to continue", "subscription required", "already a subscriber"),
    "login_wall": ("sign in to continue", "log in to continue"),
    "http_error_page": ("access denied", "error 403", "error 404", "page not found"),
}


def rejection_reason(html: str | bytes) -> str:
    """Name common non-article responses; the raw evidence remains reviewable."""
    if isinstance(html, bytes):
        html = html.decode("utf-8", errors="replace")
    lowered = html.lower()
    for reason, markers in _REJECTION_MARKERS.items():
        if any(marker in lowered for marker in markers):
            return reason
    return "empty_or_boilerplate"


def article(html: str | bytes, url: str | None = None) -> Article | None:
    """The article in this page, or None if there is not one."""
    try:
        import trafilatura
        from trafilatura.settings import use_config
    except Exception as exc:  # noqa: BLE001
        log.error("trafilatura unavailable; refusing unattended HTML ingestion")
        raise ExtractorUnavailable("article extractor is unavailable") from exc

    cfg = use_config()
    # trafilatura fetches referenced resources for some metadata paths.
    cfg.set("DEFAULT", "EXTRACTION_TIMEOUT", "20")

    if isinstance(html, bytes):
        html = html.decode("utf-8", errors="replace")

    common = {
        "include_tables": True,
        "include_comments": False,
        "include_links": False,
        "favor_precision": True,
        "config": cfg,
    }
    text = (
        trafilatura.extract(
            html,
            url=url,
            output_format="txt",
            **common,
        )
        or ""
    )
    markdown = (
        trafilatura.extract(
            html,
            url=url,
            output_format="markdown",
            include_formatting=True,
            **common,
        )
        or ""
    ).strip()

    # Metadata is best-effort: a page with no og:/JSON-LD/<time> is common and is
    # not a reason to lose the article text we already extracted.
    meta = None
    with contextlib.suppress(Exception):
        meta = trafilatura.extract_metadata(html, default_url=url)

    def _get(name):
        v = getattr(meta, name, None) if meta else None
        v = (v or "").strip() if isinstance(v, str) else v
        return v or None

    art = Article(
        text=text.strip(),
        markdown=markdown + "\n" if markdown else "",
        title=_get("title"),
        # htmldate defaults to the MODIFIED date; trafilatura asks it for the original where it
        # can.
        date=_get("date"),
        author=_get("author"),
        sitename=_get("sitename"),
    )
    if len(art.text) < MIN_ARTICLE_CHARS:
        return None
    return art


# The separators a site brand actually hangs off.
_BRAND_SEPARATORS = ("|", "·", "•", "»", "—")
_RAW_TITLE = __import__("re").compile(
    r"<title[^>]*>(.*?)</title>", __import__("re").S | __import__("re").I
)


def title_of(html: str | bytes, url: str | None = None) -> str | None:
    """Just the title."""
    text = html if isinstance(html, str) else html.decode("utf-8", errors="replace")
    try:
        import trafilatura

        meta = trafilatura.extract_metadata(text, default_url=url)
        t = (getattr(meta, "title", None) or "").strip()
    except Exception:  # noqa: BLE001
        return None
    if not t:
        return None

    # Did trafilatura shorten a raw <title> at a DASH? If so, keep the original.
    m = _RAW_TITLE.search(text)
    if m:
        import html as _html

        raw = _html.unescape(re_sub_ws(m.group(1))).strip()
        if raw and raw != t and raw.startswith(t):
            tail = raw[len(t) :].lstrip()
            if tail[:1] in ("-", "\u2013") and not any(sep in raw for sep in _BRAND_SEPARATORS):
                return raw
    return t


def re_sub_ws(v: str) -> str:
    """Collapse whitespace and strip tags from a raw <title> body."""
    import re

    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", v))
