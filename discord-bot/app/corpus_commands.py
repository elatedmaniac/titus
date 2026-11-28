"""Corpus uploads from Discord, and the curator's malware-quarantine review.

Uploads land in the corpus this conversation searches (shared in server channels,
private in DMs) unless the uploader picks a scope; only the curator adds to shared.
Docling checks each file's SHA-256 with VirusTotal before parsing; this module only
reports what docling decided. Quarantine review is `/corpus quarantine`, admitted to the
curator admin only (command_policy.SUBCOMMANDS, the same "owner" rule as feeds).
"""

from dataclasses import replace
import logging
import re
import uuid

import discord
from discord import app_commands

from . import corpus_upload, ingest_tracking, scan_status, tools
from .context import bind
from .data_commands import identity, reply
from .resource_commands import confirm

log = logging.getLogger("discord-bot.corpus")
from .command_groups import corpus_group

SHA256 = re.compile(r"[0-9a-f]{64}")
HELD_REASON = 10
OVERRIDE_REASON = 20


def escape(value):
    return discord.utils.escape_markdown(str(value))


def digest(value):
    value = str(value).strip().lower()
    if not SHA256.fullmatch(value):
        raise ValueError("Provide the full 64-character SHA-256.")
    return value


def job_identifier(value):
    try:
        return str(uuid.UUID(str(value).strip()))
    except ValueError:
        value = str(value).strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]{6,80}", value):
            raise ValueError("Provide a job id from /corpus upload.") from None
        return value


async def docling(ctx, method, path, **kwargs):
    """One docling call under the caller's task grant; refusals become readable errors."""
    with bind(ctx):
        # Every caller passes a path that starts with / on the docling client (ids in it are
        # checked by job_id above or come from docling's own listing).
        # nosemgrep: project.python.httpx-url-not-fixed
        response = await tools._docling.request(method, path, **kwargs)
    if response.status_code >= 400:
        try:
            detail = response.json().get("detail", response.text)
        except ValueError:
            detail = response.text
        raise ValueError(f"Refused ({response.status_code}): {str(detail)[:300]}")
    return response.json()


def item_line(item):
    malicious, counted = scan_status.engines(item)
    return (
        f"`{item.get('sha256', '')[:12]}` · **{item.get('status', '?')}** · "
        f"{escape(item.get('filename') or item.get('doc_id') or '?')} · "
        f"{malicious}/{counted} malicious · {escape(item.get('reason') or '')} · "
        f"{item.get('source_kind', '?')} · held {item.get('held_at', '?')}"
    )


@corpus_group.command(
    name="upload", description="Add an attached document to your corpus (hash-checked first)"
)
@app_commands.describe(
    attachment="PDF, Office, HTML, Markdown, text, XML or LaTeX, up to 25 MiB",
    title="Optional title",
    scope=(
        "shared = the common research corpus (curator only); private = only your own corpus. "
        "Default: shared in server channels, private in DMs"
    ),
)
@app_commands.choices(
    scope=[app_commands.Choice(name=name, value=name) for name in tools.CORPUS_SCOPES]
)
async def upload_cmd(
    interaction: discord.Interaction,
    attachment: discord.Attachment,
    title: str | None = None,
    scope: str | None = None,
):
    ctx = await identity(interaction)
    corpus_upload.admissible(attachment)
    chosen = upload_scope(interaction, scope, ctx.google_email)
    public = chosen == "shared"
    if public and not corpus_upload.is_curator(ctx.google_email):
        raise PermissionError(tools.CURATOR_ONLY_SHARED)
    where = "the shared corpus" if public else "your private corpus"
    fallback = (
        tools.FELL_BACK_PRIVATE + "\n" if not scope and not public and interaction.guild else ""
    )
    ctx = await confirm(
        interaction,
        ctx,
        f"{fallback}Add {escape(attachment.filename)} ({attachment.size:,} bytes) to {where}?\n"
        "Only the file's SHA-256, never its contents, is checked with VirusTotal. "
        "Unknown binary files are held for curator review.",
    )
    if ctx is None:
        return
    with bind(ctx):
        data, sha256 = await corpus_upload.fetch_attachment(attachment)
        job = await corpus_upload.submit(
            data,
            attachment.filename,
            title=title,
            public=public,
            sha256=sha256,
            provenance={"discord_interaction": str(interaction.id)},
        )
    log.info(
        "corpus_upload rid=%s sha=%s public=%s state=%s",
        ctx.request_id,
        sha256[:12],
        public,
        job.get("state"),
    )
    if job.get("state") == scan_status.QUARANTINED:
        await reply(interaction, scan_status.parked(job), view=None)
        return
    if job.get("deduplicated"):
        await reply(
            interaction,
            f"Already indexed in {ingest_tracking.destination(public)} as `{job.get('doc_id')}`.",
            view=None,
        )
        return
    tracker, _ = ingest_tracking.view([(job["job_id"], public, attachment.filename)])
    header = (
        f"`{escape(attachment.filename)}` → {ingest_tracking.destination(public)}\n"
        f"Job ID: `{job['job_id']}`\n"
    )

    async def edit(text):
        await reply(interaction, header + text, view=tracker)

    with bind(ctx):
        final = await corpus_upload.follow(job["job_id"], edit, public=public)
    if isinstance(final, dict) and final.get("state") == "completed":
        await edit(await ingest_tracking.completion_line(ctx, final, public))


def upload_scope(interaction: discord.Interaction, scope: str | None, email: str = "") -> str:
    """The explicit scope, else by conversation: private in a DM; in a channel, shared
    when the uploader may write there, otherwise their own private corpus."""
    if scope in tools.CORPUS_SCOPES:
        return scope
    if scope:
        raise ValueError("scope must be 'shared' or 'private'.")
    if interaction.guild is None:
        return "private"
    return "shared" if tools.can_write_shared(email) else "private"


@corpus_group.command(name="status", description="Show an upload's scan and indexing status")
async def status_cmd(interaction: discord.Interaction, job_id: str):
    ctx = await identity(interaction)
    path = f"/jobs/{job_identifier(job_id)}"
    # Uploads default to the caller's private workspace; fall back to the public corpus.
    try:
        job = await docling(replace(ctx, private_research=True), "GET", path)
    except ValueError as exc:
        if "(404)" not in str(exc):
            raise
        job = await docling(ctx, "GET", path)
    await reply(interaction, scan_status.describe(job))


def _decisions(item):
    return "\n".join(
        f"- {d.get('created_at', '?')} · {d.get('decision')} by {escape(d.get('actor', '?'))}"
        f"{' (override)' if d.get('override_malicious') else ''}: {escape(d.get('reason', ''))}"
        for d in item.get("decisions") or []
    )


class DecisionModal(discord.ui.Modal):
    """The reason for a release or a denial; submitting it is the deliberate step."""

    reason = discord.ui.TextInput(
        label="Reason", style=discord.TextStyle.paragraph, min_length=HELD_REASON, max_length=500
    )
    override = discord.ui.TextInput(
        label="Type OVERRIDE to release a malicious verdict", required=False, max_length=8
    )

    def __init__(self, view, sha256, release):
        super().__init__(title=("Release" if release else "Reject") + f" {sha256[:12]}…")
        self.view, self.sha256, self.release = view, sha256, release
        if not release:
            self.remove_item(self.override)

    async def on_submit(self, interaction: discord.Interaction):
        ctx = await identity(interaction)
        item = await docling(ctx, "GET", f"/quarantine/{self.sha256}")
        if self.release:
            override = str(self.override.value or "").strip().upper() == "OVERRIDE"
            reason = release_reason(item, str(self.reason.value), override)
            result = await docling(
                ctx,
                "POST",
                f"/quarantine/{self.sha256}/release",
                json={"reason": reason, "override_malicious": override},
            )
            text = (
                f"Released `{self.sha256[:12]}`; {len(result.get('released_jobs') or [])} job(s) "
                f"resume indexing. Decision {result.get('decision_id')}."
            )
        else:
            reason = str(self.reason.value).strip()
            if len(reason) < HELD_REASON:
                raise ValueError(f"Give a reason of at least {HELD_REASON} characters.")
            result = await docling(
                ctx, "POST", f"/quarantine/{self.sha256}/deny", json={"reason": reason}
            )
            text = (
                f"Rejected `{self.sha256[:12]}`; {len(result.get('cancelled_jobs') or [])} job(s) "
                f"cancelled, bytes {'purged' if result.get('purged') else 'retained'}."
            )
        log.info(
            "quarantine_decision sha=%s release=%s by=%s",
            self.sha256[:12],
            self.release,
            ctx.google_email,
        )
        await reply(interaction, text)

    async def on_error(self, interaction, error):
        await on_error(interaction, error)


class QuarantineView(discord.ui.View):
    """Pick a held file, read its verdict and decisions, then release or reject it."""

    def __init__(self, author_id, items):
        super().__init__(timeout=300)
        self.author_id = author_id
        self.items = {str(i.get("sha256", "")): i for i in items if i.get("sha256")}
        self.selected = None
        self.select.options = [
            discord.SelectOption(
                label=f"{str(i.get('filename') or i.get('doc_id') or '?')[:60]}",
                value=sha,
                description=f"{i.get('status', '?')} · {sha[:12]}… · {str(i.get('reason') or '')[:40]}"[
                    :100
                ],
            )
            for sha, i in list(self.items.items())[:25]
        ]
        self.release.disabled = self.deny.disabled = True

    async def interaction_check(self, interaction):
        if interaction.user.id != self.author_id:
            await interaction.response.send_message(
                "Only the person who asked can use this.", ephemeral=True
            )
            return False
        return True

    @discord.ui.select(placeholder="Choose a held file", min_values=1, max_values=1)
    async def select(self, interaction, select):
        self.selected = select.values[0]
        item = self.items[self.selected]
        self.release.disabled = self.deny.disabled = False
        decisions = _decisions(item)
        await interaction.response.edit_message(
            content=(
                item_line(item)
                + f"\nJobs: {', '.join(item.get('job_ids') or []) or 'none'}"
                + (f"\nDecisions:\n{decisions}" if decisions else "")
            )[:1900],
            view=self,
        )

    @discord.ui.button(label="Release", style=discord.ButtonStyle.success, emoji="✅")
    async def release(self, interaction, _button):
        await interaction.response.send_modal(DecisionModal(self, self.selected, True))

    @discord.ui.button(label="Reject and purge", style=discord.ButtonStyle.danger, emoji="🗑️")
    async def deny(self, interaction, _button):
        await interaction.response.send_modal(DecisionModal(self, self.selected, False))


@corpus_group.command(
    name="quarantine", description="Review files held by the malware hash check (curator)"
)
@app_commands.choices(
    status=[app_commands.Choice(name=name, value=name) for name in ("held", "quarantined", "all")]
)
async def quarantine_cmd(interaction: discord.Interaction, status: str = "all"):
    ctx = await identity(interaction)
    params: dict[str, int | str] = {"limit": 25, "offset": 0}
    if status in {"held", "quarantined"}:
        params["status"] = status
    page = await docling(ctx, "GET", "/quarantine", params=params)
    items = page.get("items") or []
    if not items:
        await reply(interaction, "Nothing is held or quarantined.")
        return
    await reply(
        interaction,
        f"{page.get('total', len(items))} file(s):\n" + "\n".join(item_line(i) for i in items),
        view=QuarantineView(interaction.user.id, items),
    )


def release_reason(item, reason, override_malicious):
    """The curator rules, checked before the card; docling enforces them again."""
    reason = (reason or "").strip()
    if item.get("status") == scan_status.QUARANTINED:
        if not override_malicious:
            raise ValueError(
                "This file is flagged malicious. Releasing it needs override_malicious and a reason."
            )
        if len(reason) < OVERRIDE_REASON:
            raise ValueError(
                f"Overriding a malicious verdict needs a reason of {OVERRIDE_REASON}+ characters."
            )
    elif len(reason) < HELD_REASON:
        raise ValueError(f"Give a reason of at least {HELD_REASON} characters.")
    return reason


async def on_error(interaction, exc):
    original = getattr(exc, "original", exc)
    from .bot import Denied

    if isinstance(original, (ValueError, PermissionError, Denied)):
        message = str(original) or "Access refused."
    else:
        message = "The corpus request could not complete; nothing further was done."
    log.warning("corpus_command failed kind=%s", type(original).__name__)
    if interaction.response.is_done():
        await reply(interaction, message, view=None)
    else:
        await interaction.response.send_message(
            message, ephemeral=True, allowed_mentions=discord.AllowedMentions.none()
        )


corpus_group.on_error = on_error


def install(bot):
    """The group is installed by the gateway; the commands above attach at import."""
