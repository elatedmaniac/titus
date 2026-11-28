"""Approvals held by discord-link: one command lists them with a button per decision.

The agent's gated catalog tools (corpus ingest and delete, graph writes, ticket close)
ask through a discord-link record. In a Discord turn the card appears inline; from the
Claude Code bridge, which has no one to click, the record waits here until its
requester or an admin decides. Every click re-runs the identity gate; a decision never
outlives a fresh identity check.
"""

import logging

import discord
from discord import app_commands

from .command_policy import tiered

from .data_commands import identity, reply
from .identity import ApprovalRefused, LinkClient

log = logging.getLogger("discord-bot.approvals")
_REFUSED = {
    400: "That is not an approval id (they look like APR-1a2b3c4d5e6f).",
    403: "Only the person who asked, or an admin, can decide that approval.",
    404: "No such approval.",
    409: "That approval was already decided, used or cancelled.",
    429: "Too many approval requests right now.",
}
PER_PAGE = 5


def escape(value):
    return discord.utils.escape_markdown(str(value))


def card(record):
    lines = [f"**{escape(record['card'].get('title', record['tool']))}** `{record['id']}`"]
    for name, value in record["card"].get("lines", []):
        lines.append(f"{escape(name)}: `{escape(value)[:600]}`")
    lines.append(
        f"{record['tool']} · {record['state']} · from {record['origin']} · "
        f"<t:{record['expires_at']}:R>"
    )
    return "\n".join(lines)


async def _call(method, *args):
    link = LinkClient()
    try:
        return await getattr(link, method)(*args)
    except ApprovalRefused as exc:
        raise ValueError(_REFUSED.get(exc.status, f"Refused ({exc.status}).")) from None
    finally:
        await link.aclose()


async def decide(ctx, approval_id, approve):
    """The one decision path: the record must still be pending for this caller."""
    records = {r["id"]: r for r in await _call("approval_list", ctx.discord_id)}
    record = records.get(approval_id)
    if record is None:
        raise ValueError(_REFUSED[404])
    if record["state"] != "pending":
        raise ValueError(_REFUSED[409])
    decided = await _call("approval_decide", approval_id, ctx.discord_id, approve)
    log.info(
        "approval_command id=%s tool=%s state=%s by=%s",
        approval_id,
        decided["tool"],
        decided["state"],
        ctx.google_email,
    )
    return decided


def listing(records, limit=1950):
    """Pending cards that fit whole, never a truncated one; the rest are counted."""
    pending = [r for r in records if r["state"] == "pending"]
    recent = [r for r in records if r["state"] != "pending"][:5]
    shown, parts, used = [], [], 0
    for record in pending[:PER_PAGE]:
        text = card(record)
        if shown and used + len(text) + 2 > limit:
            break
        shown.append(record)
        parts.append(text)
        used += len(text) + 2
    if len(pending) > len(shown):
        parts.append(f"…and {len(pending) - len(shown)} more pending; decide these first.")
    if recent and used < limit - 200:
        parts.append(
            "Recent: " + ", ".join(f"`{r['id']}` {r['tool']} {r['state']}" for r in recent)
        )
    return shown, "\n\n".join(parts)


def _chunks(text, size=1900):
    return [text[i : i + size] for i in range(0, len(text), size)] or [""]


async def confirm_record(interaction, ctx, record):
    """The whole pinned call in its own message, Confirm/Cancel, a fresh identity on Confirm."""
    from .bot import ApprovalView

    view = ApprovalView(
        interaction.user.id,
        timeout=180,
        rid=ctx.request_id,
        email=ctx.google_email,
        thread_id=ctx.thread_id,
    )
    pieces = _chunks("🔐 Approve this?\n" + card(record))
    for piece in pieces[:-1]:
        await interaction.followup.send(
            piece, ephemeral=True, allowed_mentions=discord.AllowedMentions.none()
        )
    view.message = await interaction.followup.send(
        pieces[-1],
        view=view,
        ephemeral=True,
        wait=True,
        allowed_mentions=discord.AllowedMentions.none(),
    )
    await view.wait()
    if view.result is not True:
        return None
    refreshed = await identity(interaction, acknowledge=False)
    if refreshed.google_email != ctx.google_email:
        raise PermissionError("Identity changed since preview; request a new approval.")
    return refreshed


class ApprovalsView(discord.ui.View):
    """Approve or Decline, one pair per pending record. Decline is one click; Approve shows
    the record's full card by itself and acts only on Confirm."""

    def __init__(self, author_id, pending):
        super().__init__(timeout=300)
        self.author_id = author_id
        for record in pending:
            short = record["id"].replace("APR-", "")[:12]
            for approve, label, style in (
                (True, f"Approve {short}", discord.ButtonStyle.success),
                (False, f"Decline {short}", discord.ButtonStyle.secondary),
            ):
                button = discord.ui.Button(label=label[:80], style=style)
                button.callback = self._handler(record["id"], approve)
                self.add_item(button)

    async def interaction_check(self, interaction):
        if interaction.user.id != self.author_id:
            await interaction.response.send_message(
                "Only the person who asked can use this.", ephemeral=True
            )
            return False
        return True

    def _handler(self, approval_id, approve):
        async def callback(interaction):
            await interaction.response.defer()
            ctx = await identity(interaction, acknowledge=False)
            records = {r["id"]: r for r in await _call("approval_list", ctx.discord_id)}
            record = records.get(approval_id)
            if record is None:
                raise ValueError(_REFUSED[404])
            if record["state"] != "pending":
                raise ValueError(_REFUSED[409])
            if approve:
                ctx = await confirm_record(interaction, ctx, record)
                if ctx is None:
                    await interaction.followup.send(
                        "Not approved; no action taken.", ephemeral=True
                    )
                    return
            decided = await decide(ctx, approval_id, approve)
            follow = (
                " Ask the agent to make the same call again; it runs once."
                if approve and decided["origin"] == "bridge"
                else ""
            )
            pending, text = listing(await _call("approval_list", ctx.discord_id))
            await interaction.edit_original_response(
                content=(f"{decided['state'].capitalize()} `{approval_id}`.{follow}\n\n" + text)[
                    :1950
                ],
                view=ApprovalsView(self.author_id, pending) if pending else None,
            )

        return callback

    async def on_error(self, interaction, error, item):
        from .bot import Denied

        message = (
            str(error) or "Access refused."
            if isinstance(error, (ValueError, PermissionError, Denied))
            else "The approval request could not complete; nothing was decided."
        )
        log.warning("approval_view failed kind=%s", type(error).__name__)
        if interaction.response.is_done():
            await interaction.followup.send(message, ephemeral=True)
        else:
            await interaction.response.send_message(message, ephemeral=True)


@tiered("operator")
@app_commands.command(
    name="approvals", description="Actions the agent asked to take, with Approve/Decline buttons"
)
async def approvals_cmd(interaction: discord.Interaction):
    ctx = await identity(interaction)
    records = await _call("approval_list", ctx.discord_id)
    if not records:
        await reply(interaction, "No approvals.")
        return
    pending, text = listing(records)
    await reply(
        interaction, text, view=ApprovalsView(interaction.user.id, pending) if pending else None
    )


async def on_error(interaction: discord.Interaction, error: app_commands.AppCommandError):
    original = getattr(error, "original", error)
    from .bot import Denied

    if isinstance(original, (ValueError, PermissionError, Denied)):
        message = str(original) or "Access refused."
    else:
        message = "The approval request could not complete; nothing was decided."
    log.warning("approval_command failed kind=%s", type(original).__name__)
    if interaction.response.is_done():
        await reply(interaction, message, view=None)
    else:
        await interaction.response.send_message(
            message, ephemeral=True, allowed_mentions=discord.AllowedMentions.none()
        )


approvals_cmd.on_error = on_error


def install(bot):
    bot.tree.add_command(approvals_cmd)
