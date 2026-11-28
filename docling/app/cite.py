"""Citation rendering, owned by the service that holds the metadata."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse


# Words MLA leaves lowercase inside a title. Only consulted when de-slugging,
# where there is no original capitalisation to preserve.
_MINOR = frozenset(
    [
        "a",
        "an",
        "and",
        "as",
        "at",
        "but",
        "by",
        "for",
        "from",
        "in",
        "nor",
        "of",
        "on",
        "or",
        "the",
        "to",
        "via",
        "vs",
        "with",
    ]
)
_SLUGGY = re.compile(r"^[a-z0-9]+(?:[-_][a-z0-9]+){2,}$")


def deslug(text: str) -> str:
    """Turn a URL slug back into something a reader can scan."""
    if not _SLUGGY.match(text):
        return text
    words = text.replace("_", "-").split("-")
    return " ".join(w if i and w in _MINOR else w.capitalize() for i, w in enumerate(words))


def _surname_first(name: str) -> str:
    parts = name.split()
    return f"{parts[-1]}, {' '.join(parts[:-1])}" if len(parts) > 1 else name


def short(meta: dict[str, Any], filename: str = "", title: str | None = None) -> str:
    """The in-text form: 'Marchand et al.' — what a reader actually scans."""
    authors = meta.get("authors") or []
    if not authors:
        raw = deslug((title or meta.get("title") or filename or "Unknown").strip())
        # Trim on a word boundary, never mid-word.
        words, out, n = raw.split(), [], 0
        for w in words:
            if out and n + 1 + len(w) > 40:
                break
            n += (1 if out else 0) + len(w)
            out.append(w)
        # Never end a shortened title on a preposition or article -- "Finding That One Weird
        # Endpoint with" reads as truncation, which is exactly what a shortened title is meant
        # not to look like.
        while len(out) > 1 and out[-1].lower().strip(",;:") in _MINOR:
            out.pop()
        return f'"{" ".join(out) or raw[:40]}"'
    surname = authors[0].split()[-1]
    if len(authors) == 1:
        return surname
    if len(authors) == 2:
        return f"{surname} and {authors[1].split()[-1]}"
    return f"{surname} et al."


def mla(
    meta: dict[str, Any], filename: str = "", source: str | None = None, title: str | None = None
) -> str:
    """One MLA Works-Cited entry from stored fields."""
    authors = meta.get("authors") or []
    if not authors:
        who = ""
    elif len(authors) == 1:
        who = f"{_surname_first(authors[0])}. "
    elif len(authors) == 2:
        who = f"{_surname_first(authors[0])}, and {authors[1]}. "
    else:
        who = f"{_surname_first(authors[0])}, et al. "

    title_s = deslug((title or meta.get("title") or filename or "Untitled").strip())
    year = meta.get("year") or "n.d."

    if meta.get("arxiv_id"):
        return f'{who}"{title_s}." arXiv, {year}, arXiv:{meta["arxiv_id"]}.'

    # Container: the stamped site name, else the URL's host, else nothing.
    container = (meta.get("source_name") or "").strip()
    if not container and source:
        container = urlparse(source).netloc.removeprefix("www.")

    parts = [f'{who}"{title_s}."']
    if container:
        parts.append(f"{container},")
    parts.append(f"{year}," if source else f"{year}.")
    if source:
        parts.append(source)
    return " ".join(parts)
