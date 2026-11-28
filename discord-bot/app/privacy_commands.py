"""Human-only erasure requests and owner approval; never an LLM tool.

Requests and status live under `/account privacy`; approval and completion are
owner steps under `/admin`.
"""

import json

import discord

from .command_groups import admin_group, privacy_group
from .data_commands import identity, reply


async def personal_identity(interaction):
    from types import SimpleNamespace

    from .config import settings

    if interaction.guild_id != int(settings.guild_id):
        raise ValueError("Use privacy commands in the configured server")
    await interaction.response.defer(ephemeral=True)
    # The service resolves only an existing verified association. This path
    # intentionally remains usable after sign-out/offboard/ban.
    return SimpleNamespace(discord_id=str(interaction.user.id))


async def call(ctx, action, **data):
    from .bot import bot

    response = await bot.link._client.post(
        "/privacy", json={"actor_id": ctx.discord_id, "action": action, **data}
    )
    if response.is_error:
        raise ValueError(response.json().get("detail", "Privacy request refused"))
    return response.json()


@privacy_group.command(
    name="request",
    description="Request account, private research and owned session deletion; owner approval required",
)
async def request(interaction: discord.Interaction):
    ctx = await personal_identity(interaction)
    row = await call(ctx, "request")
    await reply(
        interaction,
        f"Deletion request `{row['id']}` recorded. No data has been deleted. Give this ID to the owner for an inventory and approval. Your private workspace and creator-owned session files are included, even in shared threads. Shared corpus contributions and tickets remain unless the owner explicitly includes required removals.",
    )


@privacy_group.command(
    name="status", description="View your request or, as owner, its maintenance plan"
)
async def status(interaction: discord.Interaction, request_id: str):
    ctx = await personal_identity(interaction)
    row = await call(ctx, "status", request_id=request_id)
    import io

    await reply(
        interaction,
        f"State: **{row['state']}**. Plan SHA: `{row['sha'] or 'not inventoried'}`. Full report attached.",
    )
    await interaction.followup.send(
        file=discord.File(
            io.BytesIO(json.dumps(row, indent=2).encode()), filename="privacy-plan.json"
        ),
        ephemeral=True,
        allowed_mentions=discord.AllowedMentions.none(),
    )


@admin_group.command(
    name="privacy-approve",
    description="Owner only: authorize this exact deletion plan for host execution within one hour",
)
async def approve(interaction: discord.Interaction, request_id: str, plan_sha: str):
    ctx = await identity(interaction)
    row = await call(ctx, "approve", request_id=request_id, sha=plan_sha)
    await reply(
        interaction,
        f"Owner approval recorded for `{row['id']}`. No deletion ran. The owner must run the host maintenance command within one hour.",
    )


@admin_group.command(
    name="privacy-complete",
    description="Owner only: attest residual cleanup after verified primary-store deletion",
)
async def complete(
    interaction: discord.Interaction,
    request_id: str,
    discord_evidence: str,
    logs: str,
    backups: str,
    shared_content: str,
    exports: str,
):
    ctx = await identity(interaction)
    await call(
        ctx,
        "attest",
        request_id=request_id,
        evidence={
            "discord": discord_evidence,
            "logs": logs,
            "backups": backups,
            "shared_content": shared_content,
            "exports": exports,
        },
    )
    await reply(
        interaction,
        "Owner attestation recorded. Automated primary-store verification and manual residual evidence are recorded separately.",
    )


async def error(interaction, exc):
    message = "Privacy request failed; no approval or completion is implied."
    if isinstance(getattr(exc, "original", exc), ValueError):
        message = str(getattr(exc, "original", exc))
    if interaction.response.is_done():
        await reply(interaction, message)
    else:
        await interaction.response.send_message(message, ephemeral=True)


privacy_group.on_error = error
for _command in (approve, complete):
    _command.on_error = error

COMMANDS = ("request", "status", "privacy-approve", "privacy-complete")


def install(bot):
    """Groups are installed by the gateway; the commands above attach at import."""
