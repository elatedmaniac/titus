"""RAG MCP server — docling-backed retrieval, plus arXiv and PMC acquisition."""

from __future__ import annotations

import asyncio
import logging
import os
from typing import Any

import httpx
from mcp.server.mcpserver import Context, MCPServer

from . import sources, workload_identity
from .guard import BearerAuth, Failure, audited
from .cite import authors_short, untrusted
from .sources import jats_url, normalise_arxiv_id

# datefmt matches discord-bot: ISO-8601 with an EXPLICIT OFFSET.
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S%z",
)
log = logging.getLogger("rag-mcp")

DOCLING = os.environ.get("RAG_MCP_DOCLING_URL", "http://docling-ingest:8090")
ACTING = os.environ.get("RAG_MCP_ACTING_USER", "")
INGEST_TIMEOUT = float(os.environ.get("RAG_MCP_INGEST_TIMEOUT", "300"))
# Minimum cosine similarity for a hit to be returned.

AUTHORIZED = frozenset(
    e.strip().lower()
    for e in os.environ.get("RAG_MCP_AUTHORIZED_EMAILS", "").split(",")
    if e.strip()
)

if not ACTING:
    raise SystemExit("RAG_MCP_ACTING_USER is required — docling denies a request with no principal")
if not AUTHORIZED:
    raise SystemExit(
        "RAG_MCP_AUTHORIZED_EMAILS is required — this server refuses to start "
        "without the allowlist it is supposed to be a member of"
    )
if ACTING.lower() not in AUTHORIZED:
    # Checked HERE, not just at docling.
    raise SystemExit(f"RAG_MCP_ACTING_USER {ACTING!r} is not in RAG_MCP_AUTHORIZED_EMAILS")

# THE IDENTITY THIS SERVER PRESENTS TO DOCLING: a short-lived acting-identity token for
# the control-plane-configured principal (app/workload_identity.py). The pre-minted
# RAG_MCP_AGENT_TOKEN is only a logged fallback while it is still configured.
AGENT_TOKEN = os.environ.get("RAG_MCP_AGENT_TOKEN", "").strip()

_docling = httpx.AsyncClient(
    base_url=DOCLING,
    timeout=60.0,
    auth=workload_identity.ActingAuth(workload_identity.ActingIdentity(static=AGENT_TOKEN)),
)
# Used only for the arXiv and NCBI APIs named by constants in sources.py; both redirect between
# their own hosts.
# nosemgrep: project.python.httpx-follow-redirects
_web = httpx.AsyncClient(
    follow_redirects=True, headers={"User-Agent": "strands-rag-mcp/1.0 (+research)"}
)

server = MCPServer(
    name="rag",
    instructions=(
        "Research corpus backed by Docling + Qdrant, with arXiv and PubMed Central "
        "acquisition.\n\n"
        "Workflow: search the corpus first (rag_search). If the answer is not there, "
        "find candidates (arxiv_search / pmc_search), ingest the ones you need "
        "(rag_ingest_arxiv / rag_ingest_pmc / rag_ingest_url), then search again.\n\n"
        "Every rag_search hit carries a doc_id, page numbers and a heading path. "
        "Cite what you use in the form the hit gives you. Do NOT cite a paper the "
        "corpus merely mentions in its references -- that is someone else's work. "
        "To check what a document actually says, read it with rag_read."
    ),
)


def _err(what: str, exc: Exception) -> str:
    log.warning("%s failed: %s", what, exc)
    # Failure, not a bare str, so guard.audited can label the tool_done line from the code path
    # taken.
    return Failure(
        f"{what} is unavailable ({exc.__class__.__name__}). Say so rather than guessing.",
        "unreachable",
    )


def _verdict(r: httpx.Response, action: str, doc_id: str) -> str | None:
    """Relay docling's authorization decision verbatim rather than reinterpreting."""
    if r.status_code == 403:
        return Failure(
            f"Refused: {ACTING} may not {action} {doc_id}. Only the owner or an "
            f"admin may. (The document may also not exist — that is not disclosed.)",
            "refused",
        )
    if r.status_code == 404:
        return Failure(f"No document {doc_id} in the corpus.", "invalid")
    if r.status_code == 401:
        return Failure("Refused: this server has no accepted identity at docling.", "refused")
    return None


# ── corpus ───────────────────────────────────────────────────────────────────


@server.tool(
    description="Semantic search over the ingested research corpus. Returns "
    "passages with citations: doc_id, page numbers, section path "
    "and an MLA works-cited list. Narrow with `tags` (subject, e.g. "
    '["Android", "exploitation"]) or `source` (feed key, e.g. '
    '"portswigger"). Use this FIRST.'
)
@audited
async def rag_search(
    query: str,
    limit: int = 5,
    doc_ids: list[str] | None = None,
    tags: list[str] | None = None,
    source: str | None = None,
) -> str:
    # No score_threshold: docling owns the floor (Settings.search_score_threshold) and reports
    # which one it applied.
    body: dict[str, Any] = {"query": query, "limit": max(1, min(limit, 20))}
    if doc_ids:
        body["doc_ids"] = doc_ids
    if tags:
        body["tags"] = tags
    if source:
        body["source"] = source
    try:
        r = await _docling.post(
            "/search", json=body, timeout=httpx.Timeout(360.0, connect=10.0, pool=10.0)
        )
        r.raise_for_status()
    except httpx.HTTPError as exc:
        return _err("The research corpus", exc)
    payload = r.json()
    hits = payload.get("hits", [])
    floor = payload.get("score_threshold", 0.0)
    if not hits:
        # Say what this IS. A client told to "use this FIRST" reads a bare
        # empty result as "unanswerable" and refuses an ordinary question.
        return (
            f"Nothing in the corpus matched above a similarity of "
            f"{floor:.2f}, so the corpus does not cover this "
            "topic. This is NOT a failure and NOT a reason to refuse: "
            "answer from your own knowledge, or try arxiv_search or "
            "pmc_search and then ingest."
        )
    out, works = [], {}
    for h in hits:
        c, meta = h["citation"], (h.get("metadata") or {})
        pages = ", ".join(str(p) for p in c.get("pages") or [])
        section = " > ".join(c.get("headings") or []) or "n/a"
        # Rendered by docling (app/cite.py), the only citation renderer in the stack.
        works[c["doc_id"]] = c.get("mla") or c.get("title") or c["filename"]
        label = c.get("short") or c.get("title") or c["filename"]
        # No page for a web source, and no "n/a" standing in for one: MLA's
        # in-text form for a pageless source is just the author-or-title.
        cite_as = f"({label} {pages})" if pages else f"({label})"
        out.append(
            f'{label} — "{c.get("title") or meta.get("title")}"\n'
            f"  cite as: {cite_as}   [id {c['doc_id']}]\n"
            f"  page: {pages or 'none (web source)'}   section: {section}   "
            f"score: {h['score']:.3f}\n\n{h['text']}"
        )
    cited = "\n".join(f"  {v}   [id {k}]" for k, v in works.items())
    return untrusted("\n\n---\n\n".join(out) + f"\n\n=== WORKS CITED ===\n{cited}")


@server.tool(description="List documents in the corpus with their doc_id, title and owner.")
@audited
async def rag_list(ctx: Context, limit: int = 20) -> str:
    try:
        r = await _docling.get("/documents", params={"limit": max(1, min(limit, 100))})
        r.raise_for_status()
    except httpx.HTTPError as exc:
        return _err("The research corpus", exc)
    d = r.json()
    if not d.get("documents"):
        return "The corpus is empty."
    lines = [f"{d['total']} document(s):"]
    for doc in d["documents"]:
        meta = doc.get("metadata") or {}
        extra = f"  arXiv:{meta['arxiv_id']}" if meta.get("arxiv_id") else ""
        lines.append(
            f"  [{doc['doc_id']}] {doc.get('title') or doc.get('filename')}"
            f"  ({doc.get('chunk_count', '?')} chunks){extra}"
        )
    return "\n".join(lines)


@server.tool(
    description="Read a document's parsed text. Use this to check what a paper "
    "ACTUALLY says before attributing a claim to it — search returns "
    "fragments, and a fragment from a references section is not the "
    "paper's own work."
)
@audited
async def rag_read(doc_id: str, from_start: bool = True, max_chars: int = 6000) -> str:
    try:
        r = await _docling.get(f"/documents/{doc_id}/markdown")
        if v := _verdict(r, "read", doc_id):
            return v
        r.raise_for_status()
    except httpx.HTTPError as exc:
        return _err("The research corpus", exc)
    text = r.text if isinstance(r.text, str) else str(r.text)
    cap = max(500, min(max_chars, 20000))
    if len(text) <= cap:
        return untrusted(text)
    part = text[:cap] if from_start else text[-cap:]
    where = "beginning" if from_start else "end"
    return untrusted(f"[{where} of {len(text)} chars]\n\n{part}")


@server.tool(
    description="Delete a document. docling decides: only the owner or an admin "
    "may. The refusal is the service's, not this server's."
)
@audited
async def rag_delete(doc_id: str, ctx: Context) -> str:
    try:
        r = await _docling.delete(f"/documents/{doc_id}")
        if v := _verdict(r, "delete", doc_id):
            return v
        r.raise_for_status()
    except httpx.HTTPError as exc:
        return _err("The research corpus", exc)
    return f"Deleted {doc_id} ({r.json().get('deleted_chunks', '?')} chunks removed)."


# ── ingest ───────────────────────────────────────────────────────────────────


async def _await_job(job_id: str, timeout: float) -> str:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    state, j = None, {}
    while loop.time() < deadline:
        try:
            r = await _docling.get(f"/jobs/{job_id}")
            r.raise_for_status()
            j = r.json()
        except httpx.HTTPError as exc:
            return _err("The ingestion service", exc)
        state = j.get("state")
        if state == "completed":
            return (
                f"Indexed. doc_id={j.get('doc_id')}  {j.get('detail') or ''}".strip()
                + _scan_note(j)
            )
        if state == "failed":
            return f"Ingest failed: {j.get('error') or 'unknown error'}"
        if state in {"cancel_requested", "cancelled"}:
            return "Ingest was cancelled; it will not be indexed."
        if state in {"held", "quarantined"}:
            return _parked(j)
        if state == "scanning":
            eta = (j.get("scan") or {}).get("eta_seconds")
            if isinstance(eta, (int, float)) and eta > deadline - loop.time():
                return f"{_waiting(j)} Check later with rag_job({job_id}); do not ingest it again."
        await asyncio.sleep(3)
    if state == "scanning":
        return f"{_waiting(j)} Check later with rag_job({job_id}); do not ingest it again."
    return f"Still parsing after {int(timeout)}s (job {job_id}). Check later with rag_job."


def _engines(scan: dict[str, Any]) -> tuple[int, int]:
    def n(key: str) -> int:
        try:
            return max(0, int(scan.get(key) or 0))
        except (TypeError, ValueError):
            return 0

    return n("malicious"), sum(n(k) for k in ("malicious", "suspicious", "harmless", "undetected"))


def _waiting(job: dict[str, Any]) -> str:
    scan = job.get("scan") or {}
    line = "Queued for the malware hash check (VirusTotal lookup)"
    position = scan.get("queue_position")
    eta = scan.get("eta_seconds")
    if isinstance(position, int) and position > 0:
        line += f", position {position}"
    if isinstance(eta, (int, float)) and eta > 0:
        line += f", about {max(1, round(eta / 60))} min"
    return line + "."


def _parked(job: dict[str, Any]) -> str:
    scan = job.get("scan") or {}
    if job.get("state") == "quarantined":
        malicious, counted = _engines(scan)
        return (
            f"Blocked: VirusTotal flags this file as malicious ({malicious}/{counted} engines). "
            "Not indexed; do not ingest it again."
        )
    sha = str(scan.get("sha256") or "")[:12] or "unknown"
    return (
        f"Held for curator review: VirusTotal has no report for this file (sha256 {sha}). "
        "Not indexed yet; do not ingest it again."
    )


def _scan_note(job: dict[str, Any]) -> str:
    scan = job.get("scan") or {}
    noted = set(scan.get("flags") or [])
    if scan.get("status") == "suspicious" or "suspicious" in noted:
        return "  (flagged suspicious by the malware hash check)"
    if scan.get("status") == "unknown" or "unknown" in noted:
        return "  (unknown to VirusTotal; admitted as text and flagged)"
    return ""


async def _ingest_url(
    url: str, metadata: dict[str, Any], *, title: str | None = None, ocr: bool = False
) -> str:
    payload: dict[str, Any] = {"url": url, "ocr": ocr, "metadata": metadata}
    if title:
        payload["title"] = title
    try:
        r = await _docling.post("/documents/url", json=payload)
        if r.status_code == 409:
            return f"Already in the corpus: {r.json().get('doc_id')} (content-addressed, no duplicate created)."
        r.raise_for_status()
        j = r.json()
    except httpx.HTTPError as exc:
        return _err("The ingestion service", exc)
    if j.get("doc_id") and not j.get("job_id"):
        return f"Already in the corpus: {j['doc_id']}."
    return await _await_job(j["job_id"], INGEST_TIMEOUT)


@server.tool(
    description="Ingest any URL — PDF, HTML documentation page, DOCX, Markdown. "
    "Waits for the parse and returns the doc_id."
)
@audited
async def rag_ingest_url(
    url: str, ctx: Context, title: str | None = None, ocr: bool = False
) -> str:
    if aid := normalise_arxiv_id(url if "arxiv.org" in url else ""):
        return await rag_ingest_arxiv(aid)  # take the metadata-rich path
    return await _ingest_url(url, {"source_url": url}, title=title, ocr=ocr)


@server.tool(
    description="Ingest an arXiv paper by id (e.g. 2403.04651). Stamps title, "
    "authors and year from the arXiv API so citations render as real "
    "MLA rather than a filename."
)
@audited
async def rag_ingest_arxiv(arxiv_id: str, ctx: Context) -> str:
    aid = normalise_arxiv_id(arxiv_id)
    if not aid:
        return f"Not an arXiv id: {arxiv_id!r}. Expected something like 2403.04651."
    try:
        meta = await sources.arxiv_metadata(_web, aid)
    except httpx.HTTPError as exc:
        return _err("The arXiv API", exc)
    if not meta:
        return f"arXiv has no record of {aid}."
    stamped = {
        "arxiv_id": aid,
        "title": meta["title"],
        "authors": meta["authors"],
        "year": meta["year"],
        "source_url": meta["abs_url"],
        "via": "rag-mcp",
    }
    result = await _ingest_url(meta["pdf_url"], stamped, title=meta["title"])
    return f"{meta['title']}\n  {result}"


@server.tool(
    description="Ingest a PubMed Central article by id (e.g. PMC7096066) as JATS "
    "XML. Structured input, so no layout model runs: sub-second "
    "instead of the 30-90s the same paper costs as a PDF."
)
@audited
async def rag_ingest_pmc(pmcid: str, ctx: Context) -> str:
    if not pmcid:
        return "Give a PMC id, e.g. PMC7096066."
    return await _ingest_url(
        jats_url(pmcid), {"pmcid": pmcid.upper(), "via": "rag-mcp", "format": "jats"}
    )


@server.tool(description="Check a still-running ingest job.")
@audited
async def rag_job(job_id: str) -> str:
    try:
        r = await _docling.get(f"/jobs/{job_id}")
        r.raise_for_status()
    except httpx.HTTPError as exc:
        return _err("The ingestion service", exc)
    j = r.json()
    if j.get("state") in {"held", "quarantined"}:
        return _parked(j)
    if j.get("state") == "scanning":
        return _waiting(j)
    return (
        f"{j.get('state')}  {j.get('detail') or j.get('error') or ''}  "
        f"doc_id={j.get('doc_id') or '-'}"
        + (_scan_note(j) if j.get("state") == "completed" else "")
    ).strip()


# ── discovery ────────────────────────────────────────────────────────────────


async def _corpus_arxiv_ids() -> dict[str, str]:
    """arxiv_id -> doc_id for what is already indexed. Cheap dedupe check."""
    try:
        r = await _docling.get("/documents", params={"limit": 200})
        r.raise_for_status()
    except httpx.HTTPError:
        return {}
    out = {}
    for d in r.json().get("documents", []):
        aid = (d.get("metadata") or {}).get("arxiv_id")
        if aid:
            out[aid] = d["doc_id"]
    return out


@server.tool(
    description="Search arXiv for candidate papers WITHOUT ingesting. Marks any "
    "result already in the corpus so you do not re-ingest. Supports "
    'the arXiv grammar: ti:"...", au:"...", abs:"...".'
)
@audited
async def arxiv_search(
    query: str, max_results: int = 8, categories: list[str] | None = None, sort: str = "relevance"
) -> str:
    try:
        results = await sources.arxiv_search(
            _web, query, max_results=max_results, categories=categories, sort=sort
        )
    except httpx.HTTPError as exc:
        return _err("The arXiv API", exc)
    if not results:
        return f"arXiv returned nothing for {query!r}."
    have = await _corpus_arxiv_ids()
    lines = []
    for p in results:
        mark = f"  ALREADY IN CORPUS [id {have[p['arxiv_id']]}]" if p["arxiv_id"] in have else ""
        who = authors_short(p["authors"])
        lines.append(
            f"arXiv:{p['arxiv_id']}  ({p['published']})  {who}{mark}\n"
            f"  {p['title']}\n"
            f"  {', '.join(p['categories'][:4])}\n"
            f"  {p['summary'][:320]}...\n"
            f'  ingest with: rag_ingest_arxiv("{p["arxiv_id"]}")'
        )
    return untrusted("\n\n".join(lines))


@server.tool(
    description="Search PubMed Central for open-access full-text articles WITHOUT "
    "ingesting. Prefer these over PDFs — they ingest as structured XML."
)
@audited
async def pmc_search(query: str, max_results: int = 8) -> str:
    try:
        results = await sources.pmc_search(_web, query, max_results=max_results)
    except httpx.HTTPError as exc:
        return _err("The PubMed Central API", exc)
    if not results:
        return f"PubMed Central returned nothing for {query!r}."
    lines = [
        f"{p['pmcid']}  ({p['year']})  {p['journal']}\n"
        f"  {p['title']}\n"
        f"  {authors_short(p['authors'])}\n"
        f'  ingest with: rag_ingest_pmc("{p["pmcid"]}")'
        for p in results
    ]
    return untrusted("\n\n".join(lines))


def main() -> None:
    import uvicorn

    from .guard import TOKEN

    host = os.environ.get("RAG_MCP_HOST", "0.0.0.0")  # noqa: S104 — bound to loopback by compose
    port = int(os.environ.get("RAG_MCP_PORT", "8091"))

    # Refuses to start without it, the same way it refuses to start without a principal or an
    # allowlist.
    if not TOKEN:
        raise SystemExit(
            "RAG_MCP_TOKEN is required. The endpoint hands every caller the "
            "operator's docling principal, so 'reachable' must not mean "
            "'authorized'. Generate one with:\n"
            "    pass generate strands/RAG_MCP_TOKEN 48\n"
            "Clients read it via .mcp.json's headersHelper (scripts/mcp-headers.sh), "
            "which shells out to `pass` — NOT via ${RAG_MCP_TOKEN} expansion, which "
            "resolves against the editor process's environment and is empty there."
        )
    if len(TOKEN) < 24:
        raise SystemExit("RAG_MCP_TOKEN is too short to be worth having (<24 chars).")

    # The suites under tests/boot, before the port binds: the guard's classification table
    # compared with a hand-written one, every fail-closed branch of elicitation, the bearer
    # check.
    from pathlib import Path

    from . import selftest

    selftest.write_status(
        selftest.STATUS_FILE,
        selftest.boot(Path(__file__).resolve().parents[1] / "tests" / "boot", prefix="RAG_MCP_"),
    )

    # server.run() would build the app and serve it in one step, giving nowhere
    # to insert the check. Building the ASGI app first is the only seam.
    app = BearerAuth(server.streamable_http_app(host=host), TOKEN)
    log.info(
        "rag-mcp serving MCP on %s:%s -> docling %s as %s (bearer auth on)",
        host,
        port,
        DOCLING,
        ACTING,
    )
    uvicorn.run(app, host=host, port=port, log_level="warning")


if __name__ == "__main__":
    main()
