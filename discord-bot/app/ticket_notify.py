"""Pings for the ticket page: tell a person in Discord that a ticket needs them, with a link
to where they answer (docs/ticket-workspace.md, step 3). Discord is the notification channel;
the page is where the answer is given.

A ping goes to the ticket's own Discord thread when it has one, otherwise to the person's DM.
Only people on the roster with a linked Discord account can be pinged, and a message mentions
exactly the people it names: never a role, never everyone. Best effort throughout: a ping that
cannot be delivered is logged and reported to the caller, never raised.
"""

from __future__ import annotations

import logging
from typing import Any

import discord

from .config import settings

log = logging.getLogger("discord-bot.ticket_notify")

_bot: Any = None
PEOPLE_MAX = 8


def install(bot: Any) -> None:
    """Called once at startup (bot.setup_hook)."""
    global _bot  # noqa: PLW0603 -- the one client this process has
    _bot = bot


def ticket_url(ref: str) -> str:
    """The ticket's page."""
    return f"{settings.tickets_url.rstrip('/')}/#/t/{ref}"


def _plain(text: Any, limit: int) -> str:
    flat = " ".join(str(text or "").split())
    return discord.utils.escape_markdown(discord.utils.escape_mentions(flat))[:limit]


async def _discord_ids(emails: list[str]) -> dict[str, int]:
    """email -> linked Discord id, for the emails that have one."""
    found: dict[str, int] = {}
    for email in emails[:PEOPLE_MAX]:
        try:
            person = await _bot.link.person(email)
        except Exception as exc:  # noqa: BLE001 -- the identity service is down: nobody is pinged
            log.warning("ping lookup failed kind=%s", type(exc).__name__)
            continue
        discord_id = str((person or {}).get("discord_id") or "")
        if discord_id.isdigit():
            found[email] = int(discord_id)
    return found


async def _channel(thread: str) -> Any:
    if not str(thread).isdigit():
        return None  # an API or bridge session has no Discord thread
    try:
        return _bot.get_channel(int(thread)) or await _bot.fetch_channel(int(thread))
    except discord.HTTPException:
        return None


async def question(ticket: dict[str, Any], asked: dict[str, Any]) -> list[str]:
    """Ping the people a question is addressed to (or the ticket's owner when it names
    nobody). Returns the emails that were pinged."""
    if _bot is None:
        return []
    ref = str(ticket.get("id") or "")
    emails = [str(e).strip().lower() for e in asked.get("to") or [] if str(e).strip()]
    if not emails and ticket.get("requester"):
        emails = [str(ticket["requester"]).strip().lower()]
    people = await _discord_ids(emails)
    if not people:
        return []
    how = {
        "choice": "Options: " + " | ".join(_plain(o, 120) for o in asked.get("options") or []),
        "yes_no": "A yes or no answer.",
        "number": "A number.",
        "file": "A file.",
    }.get(str(asked.get("answer_type") or "text"), "")
    lines = [
        f"`{ref}` has a question for you ({asked.get('id')}):",
        f"**{_plain(asked.get('text'), 600)}**",
    ]
    if how:
        lines.append(how)
    lines.append(f"Answer on the ticket page: <{ticket_url(ref)}>")
    body = "\n".join(lines)
    channel = await _channel(str(ticket.get("thread") or ""))
    pinged: list[str] = []
    if channel is not None:
        mentions = " ".join(f"<@{i}>" for i in people.values())
        try:
            await channel.send(
                f"{mentions} {body}",
                allowed_mentions=discord.AllowedMentions(
                    users=[discord.Object(id=i) for i in people.values()],
                    roles=False,
                    everyone=False,
                ),
            )
            pinged = list(people)
        except discord.HTTPException as exc:
            log.warning("ping thread failed ticket=%s kind=%s", ref, type(exc).__name__)
    if not pinged:
        for email, discord_id in people.items():
            try:
                user = _bot.get_user(discord_id) or await _bot.fetch_user(discord_id)
                await (await user.create_dm()).send(body)
                pinged.append(email)
            except (discord.HTTPException, AttributeError) as exc:
                log.warning("ping dm failed ticket=%s kind=%s", ref, type(exc).__name__)
    log.info("ticket ping ticket=%s question=%s people=%d", ref, asked.get("id"), len(pinged))
    return pinged
