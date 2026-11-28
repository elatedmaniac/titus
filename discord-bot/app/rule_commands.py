"""Rules the agent proposed (app/hypotheses.py): one command lists them with Approve and
Reject buttons. Admins only: an approved rule runs with the core program for everyone and
its head becomes a checkable predicate. A decision never outlives a fresh identity check."""

import logging

import discord
from discord import app_commands

from .command_policy import tiered

from . import hypotheses
from .data_commands import identity, reply

log = logging.getLogger("discord-bot.rules")
PER_PAGE = 5


def escape(value):
    return discord.utils.escape_markdown(str(value))


def card(p: hypotheses.Proposal) -> str:
    return (
        f"**{escape(p.name)}** `{p.id}` · {p.status}\n"
        f"`{escape(p.clause)[:400]}`\n"
        f"{escape(p.head)}({', '.join(f'{a}: {p.kinds.get(a, "?")}' for a in p.args)}) — "
        f"{escape(p.meaning)[:300]}\n"
        f"proposed by {escape(p.proposer or '?')}"
        + (f" on {escape(p.ticket)}" if p.ticket else "")
        + f" · {p.hits} shadow derivation(s)"
        + (f" · {escape(p.note)[:200]}" if p.note else "")
    )


def listing(rows, limit=1950):
    pending = [r for r in rows if r.status == "proposed"]
    decided = [r for r in rows if r.status != "proposed"][:5]
    shown, parts, used = [], [], 0
    for p in pending[:PER_PAGE]:
        text = card(p)
        if shown and used + len(text) + 2 > limit:
            break
        shown.append(p)
        parts.append(text)
        used += len(text) + 2
    if len(pending) > len(shown):
        parts.append(f"… {len(pending) - len(shown)} more proposed; decide these first.")
    if decided:
        parts.append(
            "Recent: " + "; ".join(f"`{p.id}` {p.status} ({escape(p.name)[:40]})" for p in decided)
        )
    if not parts:
        parts.append(
            "No proposed rules. The agent proposes one with rule_propose; approved rules run with the core."
        )
    return shown, "\n\n".join(parts)[:limit]


class RulesView(discord.ui.View):
    def __init__(self, author_id, pending):
        super().__init__(timeout=300)
        self.author_id = author_id
        for p in pending:
            short = p.id.replace("RUL-", "")
            for approve, label, style in (
                (True, f"Approve {short}", discord.ButtonStyle.success),
                (False, f"Reject {short}", discord.ButtonStyle.secondary),
            ):
                button = discord.ui.Button(label=label[:80], style=style)
                button.callback = self._handler(p.id, approve)
                self.add_item(button)

    async def interaction_check(self, interaction):
        if interaction.user.id != self.author_id:
            await interaction.response.send_message(
                "Only the person who asked can use this.", ephemeral=True
            )
            return False
        return True

    def _handler(self, rule_id, approve):
        async def callback(interaction):
            await interaction.response.defer()
            ctx = await identity(interaction, acknowledge=False)
            if ctx.tier != "admin":
                raise PermissionError("Only an admin can decide a rule.")
            decided = hypotheses.decide(rule_id, approve, ctx.google_email)
            log.info("rule_command id=%s state=%s by=%s", rule_id, decided.status, ctx.google_email)
            pending, text = listing(hypotheses.listing())
            await interaction.edit_original_response(
                content=(f"{decided.status.capitalize()} `{rule_id}`.\n\n" + text)[:1950],
                view=RulesView(self.author_id, pending) if pending else None,
            )

        return callback

    async def on_error(self, interaction, error, item):
        from .bot import Denied

        message = (
            str(error) or "Access refused."
            if isinstance(error, (ValueError, PermissionError, Denied))
            else "The decision could not complete; nothing was decided."
        )
        log.warning("rules_view failed kind=%s", type(error).__name__)
        if interaction.response.is_done():
            await interaction.followup.send(message, ephemeral=True)
        else:
            await interaction.response.send_message(message, ephemeral=True)


@tiered("admin")
@app_commands.command(
    name="rules", description="Rules the agent proposed, with Approve/Reject buttons (admins)"
)
async def rules_cmd(interaction: discord.Interaction):
    ctx = await identity(interaction)
    if ctx.tier != "admin":
        raise PermissionError("Only an admin can review proposed rules.")
    pending, text = listing(hypotheses.listing())
    await reply(
        interaction, text, view=RulesView(interaction.user.id, pending) if pending else None
    )


async def on_error(interaction: discord.Interaction, error: app_commands.AppCommandError):
    original = getattr(error, "original", error)
    from .bot import Denied

    if isinstance(original, (ValueError, PermissionError, Denied)):
        message = str(original) or "Access refused."
    else:
        message = "The rules command could not complete; nothing was decided."
    log.warning("rules_command failed kind=%s", type(original).__name__)
    if interaction.response.is_done():
        await reply(interaction, message, view=None)
    else:
        await interaction.response.send_message(
            message, ephemeral=True, allowed_mentions=discord.AllowedMentions.none()
        )


rules_cmd.on_error = on_error


def install(bot):
    bot.tree.add_command(rules_cmd)
