"""Where documents come from: arXiv and PubMed Central."""

from __future__ import annotations

import re
from defusedxml import ElementTree as ET  # network XML: no entities, DTDs or external refs
from typing import Any
from urllib.parse import urlsplit

import httpx

ARXIV_API = "https://export.arxiv.org/api/query"
EUTILS = "https://eutils.ncbi.nlm.nih.gov/entrez/eutils"
_ATOM = {"a": "http://www.w3.org/2005/Atom"}

# 2403.04651, 2403.04651v2, arXiv:2403.04651, or a full abs/pdf URL.
_ARXIV_ID = re.compile(r"(\d{4}\.\d{4,5})(v\d+)?")


def arxiv_id_of_url(url: str) -> str | None:
    """The arXiv id a URL names, when the URL is on arxiv.org or a subdomain of it. The host
    decides, not the text: a URL elsewhere that merely contains "arxiv.org" is not arXiv's."""
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return None
    if host != "arxiv.org" and not host.endswith(".arxiv.org"):
        return None
    return normalise_arxiv_id(url)


def normalise_arxiv_id(raw: str) -> str | None:
    m = _ARXIV_ID.search(raw or "")
    return m.group(1) if m else None


def _text(node: ET.Element | None) -> str:
    return " ".join((node.text or "").split()) if node is not None else ""


def _entry_to_dict(e: ET.Element) -> dict[str, Any]:
    published = _text(e.find("a:published", _ATOM))
    entry_id = _text(e.find("a:id", _ATOM))
    aid = normalise_arxiv_id(entry_id) or ""
    return {
        "arxiv_id": aid,
        "title": _text(e.find("a:title", _ATOM)),
        "authors": [_text(a.find("a:name", _ATOM)) for a in e.findall("a:author", _ATOM)],
        "year": published[:4],
        "published": published[:10],
        "summary": _text(e.find("a:summary", _ATOM)),
        "categories": [c.get("term", "") for c in e.findall("a:category", _ATOM)],
        "abs_url": f"https://arxiv.org/abs/{aid}" if aid else entry_id,
        "pdf_url": f"https://arxiv.org/pdf/{aid}" if aid else "",
    }


async def arxiv_search(
    client: httpx.AsyncClient,
    query: str,
    *,
    max_results: int = 8,
    categories: list[str] | None = None,
    sort: str = "relevance",
) -> list[dict[str, Any]]:
    """Search arXiv. `query` accepts the arXiv query grammar (ti:, au:, abs:)."""
    q = query
    if categories:
        cats = " OR ".join(f"cat:{c}" for c in categories)
        q = f"({query}) AND ({cats})"
    params = {
        "search_query": q,
        "max_results": str(max(1, min(max_results, 25))),
        "sortBy": {"relevance": "relevance", "date": "submittedDate"}.get(sort, "relevance"),
        "sortOrder": "descending",
    }
    r = await client.get(ARXIV_API, params=params, timeout=30.0)
    r.raise_for_status()
    root = ET.fromstring(r.text)
    return [_entry_to_dict(e) for e in root.findall("a:entry", _ATOM)]


async def arxiv_metadata(client: httpx.AsyncClient, arxiv_id: str) -> dict[str, Any] | None:
    """Bibliography for one paper. This is why ingested arXiv papers get real
    MLA entries: the metadata comes from the API, not from guessing at the PDF."""
    r = await client.get(ARXIV_API, params={"id_list": arxiv_id}, timeout=30.0)
    r.raise_for_status()
    entries = ET.fromstring(r.text).findall("a:entry", _ATOM)
    return _entry_to_dict(entries[0]) if entries else None


async def pmc_search(
    client: httpx.AsyncClient, query: str, *, max_results: int = 8
) -> list[dict[str, Any]]:
    """Search PubMed Central (full-text, open access subset)."""
    r = await client.get(
        f"{EUTILS}/esearch.fcgi",
        timeout=30.0,
        params={
            "db": "pmc",
            "term": query,
            "retmax": str(max(1, min(max_results, 25))),
            "retmode": "json",
            "sort": "relevance",
        },
    )
    r.raise_for_status()
    ids = (r.json().get("esearchresult") or {}).get("idlist") or []
    if not ids:
        return []
    s = await client.get(
        f"{EUTILS}/esummary.fcgi",
        timeout=30.0,
        params={"db": "pmc", "id": ",".join(ids), "retmode": "json"},
    )
    s.raise_for_status()
    result = s.json().get("result") or {}
    out = []
    for pmcid in ids:
        d = result.get(pmcid) or {}
        out.append(
            {
                "pmcid": f"PMC{pmcid}",
                "title": d.get("title", ""),
                # NCBI writes "Smith AB" -- surname FIRST, then initials. arXiv writes "Alice
                # Smith" -- surname last.
                "authors": [_pmc_name(a.get("name", "")) for a in (d.get("authors") or [])],
                "year": (d.get("pubdate") or "")[:4],
                "journal": d.get("fulljournalname", ""),
                "jats_url": jats_url(pmcid),
            }
        )
    return out


def _pmc_name(name: str) -> str:
    """ "Smith AB" -> "AB Smith", so downstream surname-last logic is right."""
    parts = name.split()
    return f"{' '.join(parts[1:])} {parts[0]}" if len(parts) > 1 else name


def jats_url(pmcid: str) -> str:
    """The fast path. JATS XML is already structured, so docling runs no layout
    model: sub-second instead of the 30-90 s a PDF of the same paper costs."""
    num = pmcid.upper().removeprefix("PMC")
    return f"{EUTILS}/efetch.fcgi?db=pmc&id={num}&rettype=xml"
