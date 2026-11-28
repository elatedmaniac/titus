"""`/prefs show` and `/prefs clear`: the structured preferences a person stated (app/preferences).

Setting one is the agent's `preference_note` tool, called when the person states a preference
and confirmed by them on a card; here they see what is on file and clear one or all of it.
DM-capable: a preference is the person's own, so a DM is the natural place to review it.
"""

import datetime as dt
import logging

import discord
from discord import app_commands

from .command_policy import tiered

from . import preferences
from .data_commands import identity, reply

log = logging.getLogger("discord-bot.prefs")
prefs_group = tiered("reader")(
    app_commands.Group(name="prefs", description="Preferences you stated to the agent")
)


def listing_text(email: str) -> str:
    rows = preferences.listing(email)
    if not rows:
        return (
            'No preferences on file. State one in a message ("answer in Spanish", "use the 2024 '
            'cycle for FEC lookups"); the agent asks you to confirm it on a card and keeps it.'
        )
    lines = [
        f"- **{p.key}**: {discord.utils.escape_markdown(p.render().split(': ', 1)[1])} · stated "
        f"{dt.datetime.fromtimestamp(at, dt.UTC).strftime('%Y-%m-%d')}"
        for p, at in rows
    ]
    return "Preferences on file (applied to every answer, never restated):\n" + "\n".join(lines)


class ClearView(discord.ui.View):
    """A menu of the person's preferences to clear one, and a button to clear all."""

    def __init__(self, author_id: int, email: str, keys: list[str]):
        super().__init__(timeout=180)
        self.author_id = author_id
        self.email = email
        self.pick.options = [discord.SelectOption(label=k, value=k) for k in keys[:25]]

    async def interaction_check(self, interaction):
        if interaction.user.id != self.author_id:
            await interaction.response.send_message(
                "Only the person who asked can clear their preferences.", ephemeral=True
            )
            return False
        return True

    @discord.ui.select(placeholder="Clear one preference", min_values=1, max_values=1)
    async def pick(self, interaction, select):
        await interaction.response.defer()
        ctx = await identity(interaction, acknowledge=False)
        preferences.forget(ctx.google_email, select.values[0])
        self.stop()
        await reply(
            interaction,
            f"Cleared {select.values[0]}.\n\n" + listing_text(ctx.google_email),
            view=None,
        )

    @discord.ui.button(label="Clear all", style=discord.ButtonStyle.danger)
    async def clear_all(self, interaction, _button):
        await interaction.response.defer()
        ctx = await identity(interaction, acknowledge=False)
        n = preferences.forget(ctx.google_email)
        self.stop()
        await reply(interaction, f"Cleared {n} preference(s).", view=None)

    async def on_error(self, interaction, error, item):  # noqa: D102 -- discord.py hook
        log.warning("prefs view failed kind=%s", type(error).__name__)
        message = (
            str(error)
            if isinstance(error, (ValueError, PermissionError))
            else "That could not be done."
        )
        if interaction.response.is_done():
            await reply(interaction, message, view=None)
        else:
            await interaction.response.send_message(message, ephemeral=True)


@prefs_group.command(name="show", description="The preferences you have stated")
async def show_cmd(interaction: discord.Interaction):
    ctx = await identity(interaction)
    await reply(interaction, listing_text(ctx.google_email))


@prefs_group.command(name="clear", description="Clear one of your preferences, or all of them")
async def clear_cmd(interaction: discord.Interaction):
    ctx = await identity(interaction)
    keys: list[str] = [p.key for p, _at in preferences.listing(ctx.google_email)]
    if not keys:
        await reply(interaction, listing_text(ctx.google_email))
        return
    await reply(
        interaction,
        listing_text(ctx.google_email),
        view=ClearView(interaction.user.id, ctx.google_email, keys),
    )


async def on_error(interaction: discord.Interaction, error: app_commands.AppCommandError):
    original = getattr(error, "original", error)
    message = (
        str(original) or "Refused."
        if isinstance(original, (ValueError, PermissionError))
        else "The preferences request could not complete."
    )
    log.warning("prefs command failed kind=%s", type(original).__name__)
    if interaction.response.is_done():
        await reply(interaction, message, view=None)
    else:
        await interaction.response.send_message(message, ephemeral=True)


prefs_group.on_error = on_error


def install(bot) -> None:
    bot.tree.add_command(prefs_group)
