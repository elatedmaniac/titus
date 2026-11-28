"""Discord data/source/map UX. Identity and session admission precede work."""

from dataclasses import replace
import io
import json
import logging
from pathlib import PurePosixPath
from types import SimpleNamespace
import uuid

import discord

from . import (
    data_catalog as catalog,
    data_sources as sources,
    principals,
    tools,
    toolauthz,
    revocations,
)
from .context import bind

log = logging.getLogger("discord-bot.data")
from .command_groups import admin_group, corpus_group, data_group


async def reply(interaction, message, **kwargs):
    await interaction.edit_original_response(
        content=str(message)[:1900], allowed_mentions=discord.AllowedMentions.none(), **kwargs
    )


async def identity(interaction, *, session=False, create=False, acknowledge=True):
    from . import bot as gateway

    if acknowledge:
        await interaction.response.defer(ephemeral=True)
    if session and not isinstance(interaction.channel, (discord.Thread, discord.DMChannel)):
        raise ValueError("Use a research thread or a private DM with this bot for session data.")
    message = SimpleNamespace(
        author=interaction.user, channel=interaction.channel, guild=interaction.guild
    )
    ctx = await gateway.gate(message, uuid.uuid4().hex[:12])
    if session and not principals.is_at_least(ctx.google_email, "operator"):
        raise PermissionError("Data and mapping require the operator tier.")

    async def emit(name, content):
        # Slash-command output remains private even inside a shared channel.
        revocations.require_current(ctx.google_email, ctx.admitted_ns)
        await interaction.followup.send(
            file=discord.File(io.BytesIO(content), filename=name),
            ephemeral=True,
            allowed_mentions=discord.AllowedMentions.none(),
        )

    ctx = replace(ctx, emit_file=emit)
    if session:
        with bind(ctx):
            result = await tools._ds.request(
                "POST" if create else "GET", f"/sessions/{ctx.thread_id}/admission"
            )
        if result.status_code != 200:
            raise PermissionError(
                "Session admission refused. Ask its owner to invite you with /session_member."
            )
    return ctx


async def confirm(interaction, ctx, text):
    from .bot import ApprovalView

    view = ApprovalView(
        interaction.user.id,
        timeout=180,
        rid=ctx.request_id,
        email=ctx.google_email,
        thread_id=ctx.thread_id,
    )
    await reply(interaction, "🔐 " + text, view=view)
    view.message = await interaction.original_response()
    await view.wait()
    if view.result is not True:
        await reply(interaction, "Not approved; no action taken.", view=None)
        return None
    # A click is not a fresh proof of current Google identity or guild role.
    refreshed = await identity(interaction, session=True, acknowledge=False)
    if refreshed.google_email != ctx.google_email or refreshed.thread_id != ctx.thread_id:
        raise PermissionError("Identity changed since preview; request a new approval.")
    log.info("data_approval rid=%s session=%s outcome=grant", ctx.request_id, ctx.thread_id)
    return refreshed


def install(bot):
    """Groups are installed by the gateway; the commands below attach at import."""


class ProposeSourceModal(discord.ui.Modal, title="Propose a data provider"):  # type: ignore[call-arg]  # discord is untyped here; the base class takes it
    name = discord.ui.TextInput(label="Provider name", max_length=80)
    website = discord.ui.TextInput(
        label="Website (not fetched, not enabled by this)", max_length=200
    )
    reason = discord.ui.TextInput(label="Why", style=discord.TextStyle.paragraph, max_length=500)

    async def on_submit(self, interaction: discord.Interaction):
        ctx = await identity(interaction)
        key = catalog.propose(
            str(self.name.value), str(self.website.value), str(self.reason.value), ctx.google_email
        )
        await reply(
            interaction,
            f"Proposal {key} recorded for owner review. Its URL has not been fetched or enabled.",
        )

    async def on_error(self, interaction, error):
        message = (
            str(error)
            if isinstance(error, (ValueError, PermissionError))
            else "The proposal was not recorded."
        )
        if interaction.response.is_done():
            await reply(interaction, message)
        else:
            await interaction.response.send_message(message, ephemeral=True)


class SourcesView(discord.ui.View):
    def __init__(self, author_id):
        super().__init__(timeout=300)
        self.author_id = author_id

    async def interaction_check(self, interaction):
        if interaction.user.id != self.author_id:
            await interaction.response.send_message(
                "Only the person who asked can use this.", ephemeral=True
            )
            return False
        return True

    @discord.ui.button(label="Propose a provider", style=discord.ButtonStyle.primary, emoji="➕")
    async def propose(self, interaction, _button):
        await interaction.response.send_modal(ProposeSourceModal())


@corpus_group.command(
    name="sources", description="Approved data providers and their enablement; propose one"
)
async def source_list(interaction: discord.Interaction):
    await identity(interaction)
    await reply(
        interaction,
        "\n".join(
            f"{r['key']}: {'enabled' if r['enabled'] else 'disabled'} (policy v{r['version']})"
            for r in catalog.providers()
        )
        or "No providers are installed.",
        view=SourcesView(interaction.user.id),
    )


@admin_group.command(name="providers-review", description="Owner-only queue of proposed providers")
async def source_review(interaction: discord.Interaction):
    ctx = await identity(interaction)
    rows = catalog.proposals(ctx.google_email)
    await reply(
        interaction,
        "\n\n".join(
            f"{r['id']} · {discord.utils.escape_markdown(r['name'])}\n{discord.utils.escape_markdown(r['website'])}\n{discord.utils.escape_markdown(r['reason'])}"
            for r in rows
        )
        or "No proposals.",
    )


@admin_group.command(
    name="providers-enable", description="Owner-only enable/disable of an installed adapter"
)
async def source_enable(
    interaction: discord.Interaction, provider: str, enabled: bool, version: int
):
    ctx = await identity(interaction)
    catalog.enable(provider, enabled, ctx.google_email, version)
    await reply(
        interaction,
        f"{provider} {'enabled' if enabled else 'disabled'}. New downloads reread this policy.",
    )


@data_group.command(
    name="search", description="Find data or geographic regions in an approved provider"
)
async def data_search(interaction: discord.Interaction, provider: str, query: str = ""):
    ctx = await identity(interaction)
    with bind(ctx):
        rows = await sources.search(provider, query[:200])
    await reply(
        interaction, "\n".join(discord.utils.escape_markdown(r) for r in rows) or "No matches."
    )


@data_group.command(
    name="files", description="Inspect dataset files and the resolved provider revision"
)
async def data_files(
    interaction: discord.Interaction, provider: str, reference: str, revision: str = "main"
):
    ctx = await identity(interaction)
    with bind(ctx):
        version, rows, truncated = await sources.files(provider, reference, revision)
    await reply(
        interaction,
        f"Version: {version}\n"
        + "\n".join(
            discord.utils.escape_markdown(f"{r['name']} · {r['size']} bytes") for r in rows[:15]
        )
        + ("\nShowing the first 15 files." if truncated or len(rows) > 15 else ""),
    )


@data_group.command(
    name="add", description="Preview and approve a dataset or map download into this session"
)
async def data_add(
    interaction: discord.Interaction,
    provider: str,
    reference: str,
    file: str = "",
    revision: str = "main",
):
    ctx = await identity(interaction, session=True, create=True)
    with bind(ctx):
        if not toolauthz.may_invoke(ctx.google_email, "dataset_fetch"):
            raise PermissionError("Dataset acquisition is not authorized.")
        plan = await sources.resolve(provider, reference, file, revision)
        hard = await tools._hard_limit()
    if hard is None or (plan.size is not None and plan.size > hard):
        raise ValueError("Sandbox limits are unavailable or this file exceeds them.")
    ctx = await confirm(
        interaction,
        ctx,
        discord.utils.escape_markdown(plan.summary)
        + f"\nDestination: this session. Maximum {hard:,} bytes. Stage this download?",
    )
    if ctx is None:
        return
    with bind(ctx):
        await reply(interaction, "Downloading into this session…", view=None)
        asset = await sources.download(plan, approved=True)
    await reply(
        interaction,
        f"Ready for analysis: `{asset['id']}`\nFile: `{asset['filename']}` · {asset['bytes']:,} bytes\nSHA-256: `{asset['sha256']}`\nBytes staged. An isolated profile check was attempted; ask the agent to use dataset_profile for statistics or table selection. Use /data list or /map create.",
    )


@data_group.command(name="upload", description="Stage an attached data file in this session")
async def data_upload(interaction: discord.Interaction, attachment: discord.Attachment):
    ctx = await identity(interaction, session=True, create=True)
    suffix = PurePosixPath(attachment.filename).suffix.lower()
    if suffix not in sources.SUFFIXES or attachment.size > 25 * 1024**2:
        raise ValueError("Upload an allowed data file up to 25 MiB.")
    # Discord supplied this signed URL; it still passes the fixed CDN guard.
    sources.check_url("discord", attachment.url)
    ctx = await confirm(
        interaction,
        ctx,
        f"Stage {discord.utils.escape_markdown(attachment.filename)} ({attachment.size:,} bytes) in this session?",
    )
    if ctx is None:
        return
    ident = uuid.uuid4().hex[:16]
    name = f"asset-{ident}{suffix}"
    from .corpus_upload import attachment_chunks

    with bind(ctx):
        catalog.create_asset(
            ctx.thread_id, ctx.google_email, "attachment", "Discord upload", name, ident
        )
        try:
            async with attachment_chunks(attachment) as (chunks, state):
                path, _ = await tools._stash_stream(name, chunks, attachment.size)
                if not path.startswith("/workspace/"):
                    raise ValueError("Sandbox refused the attachment.")
            count = state.count
            catalog.finish(
                ident,
                ctx.thread_id,
                "ready",
                {
                    "path": path,
                    "bytes": count,
                    "sha256": state.digest.hexdigest(),
                    "revision": "attachment",
                    "validation": "staged bytes",
                },
            )
        except BaseException:
            catalog.finish(ident, ctx.thread_id, "failed", {"reason": "upload incomplete"})
            raise
        await tools.dataset_profile(name)
    await reply(
        interaction, f"Ready for analysis: `{ident}` · `{name}` ({count:,} bytes).", view=None
    )


@data_group.command(name="list", description="Show this session's assets and their provenance")
async def data_list(interaction: discord.Interaction):
    ctx = await identity(interaction, session=True, create=True)
    rows = catalog.assets(ctx.thread_id)
    await reply(
        interaction,
        "\n\n".join(
            f"`{r['id']}` · {r['state']} · {r['provider']}\n`{r['filename']}` · {discord.utils.escape_markdown(r['reference'])}"
            for r in rows[:15]
        )
        or "No assets yet. Use /data add or /data upload.",
    )


@data_group.command(
    name="remove", description="Owner-only removal of an asset; stops the session's Python worker"
)
async def data_remove(interaction: discord.Interaction, asset: str):
    ctx = await identity(interaction, session=True)
    item = catalog.asset(ctx.thread_id, asset, ready_only=False)
    if item["state"] == "downloading":
        raise ValueError("Wait for the active transfer to finish before removing it.")
    with bind(ctx):
        admission = await tools._ds.get(f"/sessions/{ctx.thread_id}/admission")
    if admission.status_code != 200 or admission.json().get("owner") != ctx.google_email:
        raise PermissionError("Only the session owner may remove assets.")
    ctx = await confirm(
        interaction,
        ctx,
        f"Remove asset {asset}? This stops the session's Python worker. Derived copies and other assets remain.",
    )
    if ctx is None:
        return
    with bind(ctx):
        result = await tools._ds.delete(
            f"/sessions/{ctx.thread_id}/data", params={"name": item["filename"]}
        )
    if result.status_code != 200:
        raise PermissionError("Removal refused; only the session owner can remove assets.")
    catalog.finish(
        asset, ctx.thread_id, "removed", json.loads(item["receipt"]), actor=ctx.google_email
    )
    await reply(
        interaction,
        "Asset removed and worker stopped. Other assets and derived files remain.",
        view=None,
    )


@data_group.command(
    name="map", description="Map session coordinates or GeoJSON on a regional geographic basemap"
)
async def map_create(
    interaction: discord.Interaction,
    asset: str,
    latitude: str = "latitude",
    longitude: str = "longitude",
    label: str = "",
    category: str = "",
    approximate: str = "",
):
    ctx = await identity(interaction, session=True)
    item = catalog.asset(ctx.thread_id, asset)
    if PurePosixPath(item["filename"]).suffix not in {
        ".csv",
        ".tsv",
        ".parquet",
        ".geojson",
        ".json",
    }:
        raise ValueError(
            "Map a CSV, TSV, Parquet or GeoJSON asset. First extract archives in the sandbox."
        )
    bases = [
        r
        for r in catalog.assets(ctx.thread_id)
        if r["provider"] == "naturalearth"
        and r["reference"] == "countries"
        and r["state"] == "ready"
    ]
    with bind(ctx):
        catalog.policy("naturalearth")
        plan = None if bases else await sources.resolve("naturalearth", "countries")
    ctx = await confirm(
        interaction,
        ctx,
        "Create a regional map from this asset's coordinates?"
        + (
            " This first downloads Natural Earth country geography into this session (public domain, bounded by the sandbox upload limit)."
            if plan
            else " Reuses this session's Natural Earth basemap."
        ),
    )
    if ctx is None:
        return
    with bind(ctx):
        if not toolauthz.may_invoke(ctx.google_email, "run_python"):
            raise PermissionError("Sandbox execution is not authorized.")
        await reply(
            interaction, "Preparing geography and rendering inside the isolated worker…", view=None
        )
        background = await sources.download(plan, approved=True) if plan else bases[0]
        args = {
            "filename": item["filename"],
            "basemap": background["filename"],
            "latitude": latitude,
            "longitude": longitude,
            "label": label,
            "category": category,
            "approximate": approximate,
            "expected_sha": json.loads(item["receipt"])["sha256"],
            "basemap_sha": background.get("sha256") or json.loads(background["receipt"])["sha256"],
        }
        # Parameters become Python literals; no strings are executed as code.
        output = await tools.run_python(
            "import map_assets\nmap_assets.create(**" + repr(args) + ")"
        )
    if isinstance(output, tools.Failure):
        raise ValueError("Map could not be rendered: " + str(output)[:1200])
    await reply(
        interaction,
        "Map rendered from the supplied coordinates. Output: map.png, map.geojson and map-manifest.json.\n"
        + str(output)[-1000:],
        view=None,
    )


async def error(interaction, exc):
    original = getattr(exc, "original", exc)
    from .bot import Denied

    if isinstance(original, (ValueError, PermissionError, Denied)):
        message = str(original) or "Access refused."
    else:
        message = "The operation could not complete. No success is assumed; check /data list before retrying."
    log.warning("data_command failed kind=%s", type(original).__name__)
    if interaction.response.is_done():
        await reply(interaction, message, view=None)
    else:
        await interaction.response.send_message(
            message, ephemeral=True, allowed_mentions=discord.AllowedMentions.none()
        )


data_group.on_error = error
for _command in (source_list, source_review, source_enable):
    _command.on_error = error
