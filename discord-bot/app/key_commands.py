"""`/keys set|list|clear`: a person's own third-party API keys (app/user_credentials, docs/byok.md).

The key is typed into a modal, never into a message: nothing a channel can read holds it.
The bot checks its shape, tries it once against the provider, hands it to the control plane
(sealed per principal) and answers ephemerally with the name and whether the probe passed.
DM-capable: a key is the person's own.
"""

from __future__ import annotations

import datetime as dt
import logging

import discord
from discord import app_commands

from . import source_specs, user_credentials
from .command_policy import tiered
from .data_commands import identity, reply

log = logging.getLogger("discord-bot.keys")
keys_group = tiered("reader")(
    app_commands.Group(name="keys", description="Your own API keys for the agent's tools")
)


def choices() -> list[app_commands.Choice[str]]:
    """The providers and the keyed YAML sources, as the `provider` option offers them."""
    out = [
        app_commands.Choice(name=p.label[:100], value=p.name)
        for p in user_credentials.PROVIDERS.values()
    ]
    for sid, spec in sorted(source_specs.load().items()):
        if spec.auth.kind != "none" and source_specs.baked(sid):
            out.append(
                app_commands.Choice(name=f"{spec.title} (source)"[:100], value=f"source:{sid}")
            )
    return out[:25]


def label(name: str) -> str:
    provider = user_credentials.PROVIDERS.get(name)
    if provider is not None:
        return provider.label
    spec = source_specs.get(name.removeprefix("source:"))
    return spec.title if spec is not None else name


def where(name: str) -> str:
    provider = user_credentials.PROVIDERS.get(name)
    if provider is not None:
        return provider.where
    spec = source_specs.get(name.removeprefix("source:"))
    return spec.hosts[0] if spec is not None else ""


async def listing_text(email: str) -> str:
    rows = await user_credentials.listing(email)
    metered = ", ".join(
        user_credentials.PROVIDERS[n].label.split(" (")[0] for n in sorted(user_credentials.METERED)
    )
    if not rows:
        return (
            "No API keys on file. `/keys set` stores one for a provider; it is sealed in the "
            f"identity store and used only for your own questions. {metered} run only on a "
            "key of your own; the other providers fall back to the operator's key."
        )
    lines = []
    for row in rows:
        name = str(row.get("name", ""))
        when = dt.datetime.fromtimestamp(int(row.get("created_ns") or 0) / 1e9, dt.UTC)
        state = {"verified": "verified", "invalid": "refused by the provider; replace it"}.get(
            str(row.get("status", "")), "stored, not verified"
        )
        lines.append(f"- **{name}** ({label(name)}) · {state} · set {when:%Y-%m-%d}")
    return "API keys on file (yours alone; values are never shown):\n" + "\n".join(lines)


class KeyModal(discord.ui.Modal):
    """One secret field; the value goes to the control plane and nowhere else."""

    value = discord.ui.TextInput(label="API key", style=discord.TextStyle.short, max_length=256)

    def __init__(self, name: str) -> None:
        super().__init__(title=f"Key for {label(name)}"[:45])
        self.name = name

    async def on_submit(self, interaction: discord.Interaction):
        ctx = await identity(interaction)
        value = str(self.value.value).strip()
        problem = user_credentials.valid_value(self.name, value)
        if problem:
            raise ValueError(f"Not stored: {problem}.")
        user_credentials.bound_hosts(self.name)  # a source with no spec is refused here
        outcome = await user_credentials.checked_probe(ctx.google_email, self.name, value)
        if outcome == "refused":
            raise ValueError(f"Not stored: {label(self.name)} refused that key (401/403).")
        await user_credentials.remember(ctx.google_email, self.name, value)
        if outcome == "ok":
            await user_credentials.set_status(ctx.google_email, self.name, "verified")
        log.info(
            "credential set rid=%s email=%s name=%s probe=%s",
            ctx.request_id,
            ctx.google_email,
            self.name,
            outcome,
        )
        note = {
            "ok": "verified against the provider",
            "budget": "stored; your verification budget is spent for now, it is checked later",
        }.get(outcome, "stored; the provider could not be reached to verify it")
        await reply(
            interaction,
            f"Key for **{self.name}** {note}. Your questions now use it.\n\n"
            + await listing_text(ctx.google_email),
        )

    async def on_error(self, interaction, error):
        message = (
            str(error)
            if isinstance(error, (ValueError, PermissionError))
            else "The key could not be stored."
        )
        log.warning("keys modal failed kind=%s", type(error).__name__)
        if interaction.response.is_done():
            await reply(interaction, message)
        else:
            await interaction.response.send_message(message, ephemeral=True)


@keys_group.command(name="set", description="Store your own API key for a provider")
@app_commands.describe(provider="Which provider the key is for")
@app_commands.choices(provider=choices())
async def set_cmd(interaction: discord.Interaction, provider: app_commands.Choice[str]):
    name = provider.value
    if not user_credentials.valid_name(name):
        raise ValueError("Unknown provider.")
    # The modal must be the first response; identity is checked when it is submitted.
    await interaction.response.send_modal(KeyModal(name))


@keys_group.command(name="list", description="The API keys you have stored (names only)")
async def list_cmd(interaction: discord.Interaction):
    ctx = await identity(interaction)
    await reply(interaction, await listing_text(ctx.google_email))


@keys_group.command(name="clear", description="Remove one of your API keys, or all of them")
@app_commands.describe(provider="Which key to remove; omitted removes every key")
@app_commands.choices(provider=choices())
async def clear_cmd(
    interaction: discord.Interaction, provider: app_commands.Choice[str] | None = None
):
    ctx = await identity(interaction)
    name = provider.value if provider is not None else "*"
    removed = await user_credentials.clear(ctx.google_email, name)
    log.info(
        "credential clear rid=%s email=%s name=%s removed=%d",
        ctx.request_id,
        ctx.google_email,
        name,
        removed,
    )
    await reply(
        interaction, f"Removed {removed} key(s).\n\n" + await listing_text(ctx.google_email)
    )


async def on_error(interaction: discord.Interaction, error: app_commands.AppCommandError):
    original = getattr(error, "original", error)
    message = (
        str(original) or "Refused."
        if isinstance(original, (ValueError, PermissionError))
        else "The keys request could not complete."
    )
    log.warning("keys command failed kind=%s", type(original).__name__)
    if interaction.response.is_done():
        await reply(interaction, message, view=None)
    else:
        await interaction.response.send_message(message, ephemeral=True)


keys_group.on_error = on_error


def install(bot) -> None:
    bot.tree.add_command(keys_group)
