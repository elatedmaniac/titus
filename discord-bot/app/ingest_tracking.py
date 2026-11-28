"""A persistent "Track ingest" button for every document ingest started from Discord.

The button's custom_id carries everything needed to answer a click after a restart:
``ingest:<32-hex job id>:<p|s>``, where ``p`` is the uploader's private corpus and ``s``
the shared one. A click re-runs the identity gate and reads the job under the clicker's
own task grant; a private job resolves only in the clicker's private workspace, so
nobody can track someone else's private upload.

Refresh is the same button on the answer: clicking it again posts a fresh status. That is
stateless and keeps working across restarts, unlike an editable message.
"""

from __future__ import annotations

from dataclasses import replace
import logging
import re
from typing import Any

import discord
import httpx

from . import scan_status
from .context import bind, current

log = logging.getLogger("discord-bot.ingest-tracking")

PREFIX = "ingest"
TEMPLATE = r"ingest:(?P<job>[0-9a-f]{32}):(?P<scope>[ps])"
_PATTERN = re.compile(TEMPLATE)
JOB_ID = re.compile(r"[0-9a-f]{32}")
# Discord allows five buttons per row and 100 characters per custom_id.
MAX_BUTTONS = 5

STAGES = ("queued", "scanning", "parsing", "chunking", "embedding", "indexing", "completed")
STAGE_WORDS = {
    "queued": "Queued",
    "scanning": "Malware hash check",
    "parsing": "Parsing",
    "chunking": "Chunking",
    "embedding": "Embedding",
    "indexing": "Indexing",
    "completed": "Done: searchable",
}


def destination(public: bool) -> str:
    return "shared corpus" if public else "your private corpus"


def custom_id(job_id: str, public: bool) -> str:
    value = f"{PREFIX}:{job_id}:{'s' if public else 'p'}"
    parse(value)  # never emit an id the parser would refuse
    return value


def parse(value: str) -> tuple[str, bool]:
    """(job_id, public) from a custom_id; anything not exactly the template is refused."""
    if not isinstance(value, str) or len(value) > 100:
        raise ValueError("not an ingest tracking id")
    match = _PATTERN.fullmatch(value)
    if not match:
        raise ValueError("not an ingest tracking id")
    return match["job"], match["scope"] == "s"


def record(job_id: Any, *, public: bool, label: str = "") -> bool:
    """Remember a job this turn started, so the reply can carry its Track button."""
    if not isinstance(job_id, str) or not JOB_ID.fullmatch(job_id):
        return False
    try:
        jobs = current().ingest_jobs
    except RuntimeError:
        return False
    if any(job == job_id for job, _, _ in jobs):
        return False
    jobs.append((job_id, bool(public), str(label or "")[:80]))
    return True


def stage(job: dict[str, Any]) -> str:
    """The job's stage in plain English, with its position in the pipeline."""
    state = str(job.get("state") or "?")
    if state in STAGES:
        n = STAGES.index(state) + 1
        return f"{STAGE_WORDS[state]} ({n}/{len(STAGES)})"
    if state in scan_status.PARKED:
        return scan_status.parked(job)
    if state == "failed":
        return f"Failed: {job.get('error') or 'unknown error'}"
    if state in {"cancel_requested", "cancelled"}:
        return "Cancelled; it will not be indexed."
    return f"In progress: {state}"


def scan_line(job: dict[str, Any]) -> str | None:
    """The VirusTotal hash-check result, or None when scanning is off for this job."""
    scan = job.get("scan")
    if not isinstance(scan, dict) or not scan:
        return None
    status = str(scan.get("status") or "pending")
    malicious, counted = scan_status.engines(scan)
    if status == "pending":
        line = scan_status.waiting(job).rstrip(".")
    elif counted:
        line = f"{status}: {malicious}/{counted} engines flag it malicious"
    else:
        line = status
    if "monitor" in (scan.get("flags") or []):
        line += " (monitor mode: recorded, not enforced)"
    return line


def describe(job: dict[str, Any], document: dict[str, Any] | None, public: bool) -> discord.Embed:
    """A compact status card for one job."""
    name = str(job.get("filename") or (document or {}).get("filename") or "Document")
    embed = discord.Embed(title=discord.utils.escape_markdown(name)[:250])
    embed.add_field(name="Destination", value=destination(public), inline=True)
    embed.add_field(name="Job ID", value=f"`{job.get('job_id', '?')}`", inline=False)
    embed.add_field(name="Stage", value=stage(job)[:1000], inline=False)
    if line := scan_line(job):
        embed.add_field(name="VirusTotal", value=line[:1000], inline=False)
    if job.get("state") == "completed":
        doc = job.get("doc_id") or "?"
        detail = f"`{doc}`"
        if document:
            pages, chunks = document.get("num_pages"), document.get("num_chunks")
            if pages is not None or chunks is not None:
                detail += f": {pages if pages is not None else '?'} pages, "
                detail += f"{chunks if chunks is not None else '?'} chunks"
        embed.add_field(name="Document", value=detail, inline=False)
        if note := scan_status.flags(job).strip():
            embed.add_field(name="Note", value=note[:1000], inline=False)
    return embed


class NotVisible(LookupError):
    """The job is not in the scope the clicker can read."""


async def lookup(ctx, job_id: str, public: bool) -> tuple[dict, dict | None]:
    """The job and, once complete, its document record, read in the job's own scope."""
    from . import tools

    scoped = replace(ctx, private_research=not public)
    with bind(scoped):
        response = await tools._docling.get(f"/jobs/{job_id}")
        if response.status_code == 404:
            raise NotVisible(job_id)
        response.raise_for_status()
        job = response.json()
        document = None
        if job.get("state") == "completed" and job.get("doc_id"):
            try:
                found = await tools._docling.get(f"/documents/{job['doc_id']}")
                if found.status_code == 200:
                    document = found.json()
            except httpx.HTTPError:
                document = None  # counts are decoration; the job status stands without them
    return job, document


async def completion_line(ctx, job: dict, public: bool) -> str:
    """'Indexed into your private corpus as `doc` — 101 pages, 333 chunks.'"""
    document = None
    if job.get("state") == "completed" and job.get("doc_id"):
        try:
            _, document = await lookup(ctx, job["job_id"], public)
        except (NotVisible, httpx.HTTPError):
            document = None
    text = f"Indexed into {destination(public)} as `{job.get('doc_id')}`"
    if document and document.get("num_pages") is not None:
        text += f": {document.get('num_pages')} pages, {document.get('num_chunks')} chunks"
    return text + "." + scan_status.flags(job)


class TrackButton(discord.ui.DynamicItem[discord.ui.Button], template=TEMPLATE):  # type: ignore[call-arg]  # discord is untyped here; the base class takes it
    """Persistent: rebuilt from its custom_id on any click, including after a restart."""

    def __init__(self, job_id: str, public: bool, *, label: str = "Track ingest") -> None:
        self.job_id = job_id
        self.public = public
        super().__init__(
            discord.ui.Button(
                label=label[:80],
                style=discord.ButtonStyle.secondary,
                emoji="📄",
                custom_id=custom_id(job_id, public),
            )
        )

    @classmethod
    async def from_custom_id(cls, interaction, item, match):  # noqa: ARG003
        job_id, public = parse(item.custom_id)
        return cls(job_id, public)

    async def callback(self, interaction: discord.Interaction) -> None:
        await respond(interaction, self.job_id, self.public)


def view(jobs) -> tuple[discord.ui.View | None, str]:
    """Buttons for up to five jobs, plus a note naming any that did not fit."""
    jobs = list(jobs)
    if not jobs:
        return None, ""
    shown, rest = jobs[:MAX_BUTTONS], jobs[MAX_BUTTONS:]
    tracker = discord.ui.View(timeout=None)
    for job_id, public, label in shown:
        title = f"Track: {label}" if label and len(jobs) > 1 else "Track ingest"
        tracker.add_item(TrackButton(job_id, public, label=title))
    note = ""
    if rest:
        note = "More ingest jobs (use /corpus status): " + ", ".join(
            f"`{job_id}`" for job_id, _, _ in rest
        )
    return tracker, note


async def respond(interaction: discord.Interaction, job_id: str, public: bool) -> None:
    """Answer one Track click with a private status card and a fresh Track button."""
    from .bot import Denied
    from .data_commands import identity

    try:
        ctx = await identity(interaction)
        job, document = await lookup(ctx, job_id, public)
    except NotVisible:
        message = (
            "This upload is in someone else's private corpus; only they can track it."
            if not public
            else f"No ingest job `{job_id}` in the shared corpus."
        )
        await _say(interaction, content=message)
        return
    except (ValueError, PermissionError, Denied) as exc:
        await _say(interaction, content=str(exc) or "Access refused.")
        return
    except httpx.HTTPError:
        log.warning("ingest_track failed job=%s", job_id[:8])
        await _say(interaction, content="The ingestion service is unavailable; try again shortly.")
        return
    refresh = discord.ui.View(timeout=None)
    refresh.add_item(TrackButton(job_id, public, label="Refresh"))
    await _say(interaction, embed=describe(job, document, public), view=refresh)


async def _say(interaction: discord.Interaction, **kwargs) -> None:
    kwargs.setdefault("allowed_mentions", discord.AllowedMentions.none())
    if interaction.response.is_done():
        await interaction.edit_original_response(**kwargs)
    else:
        await interaction.response.send_message(ephemeral=True, **kwargs)
