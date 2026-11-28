"""Discord attachments into the corpus: bounded download, docling upload, scan-aware follow.

The bot never contacts VirusTotal. It downloads the attachment immediately (signed CDN
URLs expire), posts the bytes to docling, and docling checks the hash before parsing.
"""

import asyncio
from contextlib import asynccontextmanager
import hashlib
import json
from pathlib import PurePosixPath
from types import SimpleNamespace

from . import data_sources as sources, scan_status
from .config import settings
from contextlib import contextmanager
from dataclasses import replace

from .context import bind, current

CORPUS_SUFFIXES = frozenset(
    {".pdf", ".docx", ".pptx", ".xlsx", ".html", ".htm", ".md", ".txt", ".xml", ".tex"}
)
DISCORD_LIMIT = 25 * 1024**2
# Discord's own attachment limit; docling's upload cap (100 MB) is larger.
CAP = DISCORD_LIMIT
CDN_HOSTS = frozenset({"cdn.discordapp.com", "media.discordapp.net"})
FOLLOW_INTERVAL = 5.0
FOLLOW_TIMEOUT = 15 * 60.0


@asynccontextmanager
async def attachment_chunks(attachment, timeout=90):
    """Stream exactly `attachment.size` bytes from the fixed Discord CDN, hashing as they pass.

    Yields `(chunks, state)`; `state.count` and `state.digest` are final once the generator
    is exhausted. A longer or shorter body raises ValueError.
    """
    sources.check_url("discord", attachment.url)
    state = SimpleNamespace(count=0, digest=hashlib.sha256())
    async with asyncio.timeout(timeout), sources.response("discord", attachment.url) as response:

        async def chunks():
            async for chunk in response.aiter_raw():
                state.count += len(chunk)
                if state.count > attachment.size:
                    raise ValueError("Attachment exceeds its admitted size.")
                state.digest.update(chunk)
                yield chunk
            if state.count != attachment.size:
                raise ValueError("Incomplete attachment.")

        yield chunks(), state


def admissible(attachment):
    """Refuse before any download: suffix and declared size."""
    suffix = PurePosixPath(attachment.filename or "").suffix.lower()
    if suffix not in CORPUS_SUFFIXES:
        raise ValueError(
            "Upload a document ("
            + ", ".join(sorted(CORPUS_SUFFIXES))
            + ") to add it to the corpus."
        )
    if not 0 < int(attachment.size) <= CAP:
        raise ValueError(f"Attachments for the corpus are limited to {CAP // 1024**2} MiB.")
    return suffix


async def fetch_attachment(attachment):
    """Download one admissible attachment; returns `(bytes, sha256)`."""
    admissible(attachment)
    parts = []
    async with attachment_chunks(attachment) as (chunks, state):
        async for chunk in chunks:
            parts.append(chunk)
    return b"".join(parts), state.digest.hexdigest()


def is_curator(email):
    owner = settings.public_corpus_owner.strip().lower()
    return bool(owner) and email.strip().lower() == owner


@contextmanager
def scoped(public):
    """Bind the scope an upload targets, so submission and every later job read agree.

    A private upload's job lives in the uploader's workspace registry; polling it with
    the public scope would report an unknown job.
    """
    with bind(replace(current(), private_research=not public)) as ctx:
        yield ctx


async def submit(data, filename, *, title=None, public=False, provenance=None, sha256=""):
    """POST the bytes to docling under the caller's task grant.

    Private by default. Returns docling's JobAccepted, or a dict with `state` set to
    `quarantined` when docling already knows the content is malicious.
    """
    from . import tools

    ctx = current()
    if public and not is_curator(ctx.google_email):
        from .tools import CURATOR_ONLY_SHARED

        raise PermissionError(CURATOR_ONLY_SHARED)
    meta = {
        "source": "discord-attachment",
        "discord_id": ctx.discord_id,
        "channel_id": ctx.channel_id,
        "sha256": sha256,
        **(provenance or {}),
    }
    # The signed CDN URL is never stored: it expires and identifies the uploader's message.
    meta = {k: v for k, v in meta.items() if v not in (None, "")}
    options = {"metadata": meta}
    if title:
        options["title"] = str(title).strip()[:300]
    headers = {} if public else {"X-RAG-Scope": "private"}
    with scoped(public):
        response = await tools._docling.post(
            "/documents",
            files={"file": (PurePosixPath(filename).name[:200], data, "application/octet-stream")},
            data={"options": json.dumps(options)},
            headers=headers,
        )
    if response.status_code == 409:
        try:
            body = response.json()
        except ValueError:
            body = {}
        if body.get("detail") == "quarantined":
            return {"state": "quarantined", "scan": body.get("scan") or {}}
    if response.status_code >= 400:
        raise ValueError(f"Ingestion refused ({response.status_code}): {response.text[:300]}")
    return response.json()


async def follow(job_id, edit, *, public=False, interval=FOLLOW_INTERVAL, timeout=FOLLOW_TIMEOUT):
    """Poll one job, in the scope it was submitted to, narrating through `edit(text)`."""
    with scoped(public):
        return await _follow(job_id, edit, interval=interval, timeout=timeout)


async def _follow(job_id, edit, *, interval, timeout):
    from . import tools

    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    last = None
    while loop.time() < deadline:
        job = await tools._job_status(job_id)
        if isinstance(job, tools.Failure):
            await edit(str(job))
            return None
        text = scan_status.describe(job)
        if text != last:
            await edit(text)
            last = text
        if job.get("state") in {"completed", "failed", "cancelled"} | scan_status.PARKED:
            return job
        await asyncio.sleep(interval)
    await edit(f"{last or 'Still in progress.'} Use the Track ingest button to check later.")
    return None
