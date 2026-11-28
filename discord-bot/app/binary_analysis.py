"""Client for the binary-analysis sidecar (binary-analysis/): static reverse engineering
of a file a person attached.

The sidecar runs REA and Ghidra under gVisor on an internal network and never runs what it
is given. This module streams one attachment to it and asks for views of it. Everything
that comes back is text taken from the submitted file, so the callers in app/tools.py hand
it to the model as untrusted content.
"""

from __future__ import annotations

import hashlib
import json

import httpx

from . import corpus_upload
from .config import settings

# One analysis of a large file can take minutes (Ghidra's auto-analysis); the sidecar's own
# limits end it before this does.
TIMEOUT = httpx.Timeout(660.0, connect=10.0)
CAP = corpus_upload.DISCORD_LIMIT
RESULT_CHARS = 14_000
VIEWS = (
    "overview",
    "strings",
    "functions",
    "function",
    "assembly",
    "xrefs",
    "called_by",
    "calls",
    "callgraph",
    "trace",
    "imports",
    "exports",
    "segments",
    "entropy",
    "bytes",
    "format",
    # A file uploaded to a ticket (the vault), at any size: type, entropy map, notable
    # strings and the members of a container. The other views are for attachments.
    "triage",
)
KINDS = (
    "go",
    "rust",
    "dotnet",
    "pe_resources",
    "pe_certificates",
    "pe_tls",
    "elf_notes",
    "kernel_module",
    "pyc",
    "beam",
    "apk",
    "macho",
)


class Refused(Exception):
    """The sidecar answered and said no; the text is safe to show."""

    def __init__(self, message: str, status: int, data: dict | None = None):
        super().__init__(message)
        self.status = status
        self.data = data or {}


def configured() -> bool:
    return bool(settings.binary_analysis_url)


def owner_key(email: str) -> str:
    """Whose files these are, as the sidecar addresses them: not the address itself."""
    return hashlib.sha256(email.strip().lower().encode()).hexdigest()[:32]


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(base_url=settings.binary_analysis_url, timeout=TIMEOUT)


def _answer(response: httpx.Response) -> dict:
    try:
        data = response.json()
    except ValueError:
        data = {}
    if response.status_code != 200:
        raise Refused(
            str(data.get("error") or f"HTTP {response.status_code}")[:800],
            response.status_code,
            data if isinstance(data, dict) else None,
        )
    return data


async def submit(attachment, email: str) -> dict:
    """Stream one Discord attachment into the sidecar. Returns its {sha256, size, name, type}."""
    if not 0 < int(attachment.size) <= CAP:
        raise ValueError(f"Files for analysis are limited to {CAP // 1024**2} MiB.")
    async with corpus_upload.attachment_chunks(attachment) as (chunks, state), _client() as client:
        response = await client.put(
            f"/v1/files/{owner_key(email)}",
            params={"name": attachment.filename or "target.bin"},
            content=chunks,
        )
        stored = _answer(response)
        if stored.get("sha256") != state.digest.hexdigest():
            raise ValueError("The stored file does not match what was downloaded.")
    return stored


async def inspect(email: str, sha256: str, view: str, **options) -> dict:
    body = {"owner": owner_key(email), "sha256": sha256, "view": view}
    body.update({k: v for k, v in options.items() if v is not None})
    async with _client() as client:
        return _answer(await client.post("/v1/inspect", json=body))


async def triage(sha256: str, *, start: bool = True) -> dict:
    """Triage of a vault file: {"state", "result"?}. Starts it when it has not been run."""
    async with _client() as client:
        response = await client.get(f"/v1/triage/{sha256}")
        found = _answer(response)
        if found.get("state") == "absent" and start:
            response = await client.post(f"/v1/triage/{sha256}")
            if response.status_code not in (200, 202):
                _answer(response)
            found = response.json()
    return found


async def analysis(sha256: str) -> dict:
    """Code analysis of a ticket file: {"state": absent|running|ready|failed|replaced}."""
    async with _client() as client:
        return _answer(await client.get(f"/v1/analyze/{sha256}"))


async def analyze(sha256: str) -> dict:
    """Start code analysis of a ticket file (a background job in the sandbox)."""
    async with _client() as client:
        response = await client.post(f"/v1/analyze/{sha256}")
        if response.status_code == 202:
            return response.json()
        return _answer(response)


async def inspect_ticket(sha256: str, view: str, **options) -> dict:
    """One view of a ticket file's code. Refused with 409 until its analysis is ready; the
    refusal's `data["analysis"]` says where that stands."""
    body = {"source": "ticket", "sha256": sha256, "view": view}
    body.update({k: v for k, v in options.items() if v is not None})
    async with _client() as client:
        return _answer(await client.post("/v1/inspect", json=body))


async def extract(sha256: str, member: str) -> dict:
    """Take one member out of a ticket file: {sha256, size, name, parent, type}."""
    async with _client() as client:
        return _answer(await client.post("/v1/extract", json={"sha256": sha256, "member": member}))


TRIAGE_STRINGS = 8  # per class, in the model's view
TRIAGE_WINDOWS = 32


def triage_view(result: dict, pattern: str | None = None, limit: int | None = None) -> dict:
    """A triage result cut to what a model should read: the entropy map thinned, a few
    strings per class, the largest members and the first `limit`. `pattern` (a regular
    expression) keeps only the strings and member paths it matches."""
    import re

    wanted = re.compile(pattern) if pattern else None
    keep = (lambda text: bool(wanted.search(str(text)))) if wanted else (lambda _text: True)
    out: dict = {"size": result.get("size"), "type": result.get("type")}
    entropy = result.get("entropy") or {}
    windows = entropy.get("windows") or []
    step = max(1, len(windows) // TRIAGE_WINDOWS)
    out["entropy"] = {
        "mean": entropy.get("mean"),
        "high_share": entropy.get("high_share"),
        "map": [[w["offset"], w["entropy"]] for w in windows[::step]],
        "note": entropy.get("note"),
    }
    found = result.get("strings") or {}
    classes = {}
    for name, got in (found.get("classes") or {}).items():
        shown = [r for r in got.get("shown") or [] if keep(r.get("value"))][:TRIAGE_STRINGS]
        if shown:
            classes[name] = {"count": got.get("count"), "shown": shown}
    out["strings"] = {
        "classes": classes,
        "scanned_bytes": found.get("scanned_bytes"),
        "complete": found.get("complete"),
        "note": found.get("note"),
    }
    inside = result.get("contents") or {}
    if inside.get("readable"):
        members = [m for m in inside.get("shown") or [] if keep(m.get("path"))]
        shown = members[: limit or 60]
        out["contents"] = {
            "members": inside.get("members"),
            "files": inside.get("files"),
            "bytes_inside": inside.get("bytes_inside"),
            "largest": [m for m in inside.get("largest") or [] if keep(m.get("path"))],
            "shown": shown,
            "not_shown": max(0, int(inside.get("members") or 0) - len(shown)),
            "note": inside.get("note"),
        }
    else:
        out["contents"] = {"readable": False, "why": inside.get("why")}
    if result.get("errors"):
        out["errors"] = result["errors"]
    return out


def render(answer: dict) -> str:
    """One view as text for the model: compact JSON, cut at RESULT_CHARS with the cut said."""
    text = json.dumps(answer.get("result"), ensure_ascii=False, separators=(",", ":"))
    notes = []
    cut = answer.get("cut") or {}
    if cut.get("rows_not_shown"):
        notes.append(
            f"{cut['rows_not_shown']} more row(s) were not shown; narrow with pattern or raise limit."
        )
    if cut.get("characters_not_shown"):
        notes.append(
            f"{cut['characters_not_shown']} more character(s) of long text were not shown."
        )
    if len(text) > RESULT_CHARS:
        notes.append(
            f"The result was cut at {RESULT_CHARS:,} of {len(text):,} characters; ask for a narrower view."
        )
        text = text[:RESULT_CHARS]
    return text + ("\n\n" + " ".join(notes) if notes else "")
