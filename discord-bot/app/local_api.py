"""Bounded, stateless owner bridge behind the verified Nginx Access gate."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import time
import uuid
from typing import TYPE_CHECKING

import discord
from aiohttp import web

from . import active_sessions, agent, principals, revocations, tools
from .config import settings
from .context import Approval, RequestContext, bind

if TYPE_CHECKING:
    from .bot import ResearchBot
    from .mcp_api import Runner

log = logging.getLogger("discord-bot.local-api")


def deadline_seconds() -> float | None:
    """The optional bridge deadline; None when it is off. A turn is no longer cut at the
    Access token's expiry: the credential is checked at admission, and revocation cancels
    a running turn (active_sessions). Cut at expiry, a turn admitted late in a token's life
    died mid-answer with nothing said (2026-11-14: JPM and LMT, ~300 s in)."""
    return settings.agent_api_timeout_seconds or None


async def _deny(_approval: Approval) -> bool:
    return False


async def _reject_file(_name: str, _data: bytes) -> None:
    raise ValueError("File delivery requires Discord")


TIERS = ("reader", "operator", "admin")


async def _identity(bot: ResearchBot, email: str, admitted_ns: int) -> str:
    """Admit a verified Access email and return the Discord id it is bound to.

    Access (the invited group, docs/settings-spa-plan.md) says who may knock; this says who
    may act: the email must be on the roster, linked to a Discord account the control plane
    still considers live, and that member must hold the guild's required role (the owner
    also the admin role). Every API route is scoped to the person this returns, and the
    owner-only routes (`logs_api._gate`) check the owner separately.
    """
    revocations.require_current(email, admitted_ns)
    tier = principals.tier_of(email)
    if tier not in TIERS:
        raise web.HTTPForbidden(text="Invited identity required")
    owner = email == settings.public_corpus_owner.strip().lower()
    if owner and tier != "admin":
        raise web.HTTPForbidden(text="Current owner identity required")
    if not settings.required_role or (
        owner and not (settings.feed_owner_id and settings.admin_role)
    ):
        raise web.HTTPServiceUnavailable(text="Discord roles are not configured")
    try:
        person = await bot.link.person(email)
    except Exception as exc:  # noqa: BLE001 -- the identity service is down; fail closed
        raise web.HTTPServiceUnavailable(text="Identity service unavailable") from exc
    if not person or str(person.get("tier")) != tier:
        raise web.HTTPUnauthorized(text="Discord link required")
    discord_id = str(person.get("discord_id") or "")
    if not discord_id.isdigit() or (owner and discord_id != str(settings.feed_owner_id)):
        raise web.HTTPUnauthorized(text="Discord link required")
    guild = bot.get_guild(int(settings.guild_id))
    if guild is None:
        raise web.HTTPServiceUnavailable(text="Discord guild unavailable")
    try:
        member = await guild.fetch_member(int(discord_id))
    except discord.HTTPException as exc:
        raise web.HTTPForbidden(text="Discord membership unavailable") from exc
    roles = {str(role.id) for role in member.roles}
    needed = {settings.required_role, settings.admin_role} if owner else {settings.required_role}
    if not needed.issubset(roles):
        raise web.HTTPForbidden(text="Discord roles required")
    revocations.require_current(email, admitted_ns)
    return discord_id


async def _execute(request: web.Request, email: str, admitted_ns: int) -> web.Response:
    try:
        payload = await request.json()
    except (ValueError, UnicodeError) as exc:
        raise web.HTTPBadRequest(text="JSON body required") from exc
    if not isinstance(payload, dict) or set(payload) - {"prompt", "session"}:
        raise web.HTTPBadRequest(text="Invalid request fields")
    prompt, session = payload.get("prompt"), payload.get("session", "default")
    if (
        not isinstance(prompt, str)
        or not 0 < len(prompt.strip()) <= 20_000
        or not isinstance(session, str)
        or not 0 < len(session.strip()) <= 80
    ):
        raise web.HTTPBadRequest(text="Invalid prompt or session")
    bot = request.app["bot"]
    discord_id = await _identity(bot, email, admitted_ns)
    rid = uuid.uuid4().hex
    tokens = await bot.link.tokens(discord_id, tools.AUDIENCES, rid=rid)
    thread = "local-" + hashlib.sha256(f"{email}:{session}".encode()).hexdigest()[:24]
    ctx = RequestContext(
        google_email=email,
        discord_id=discord_id,
        channel_id="local-mcp",
        thread_id=thread,
        is_admin=False,  # Local requests cannot use standing approval bypasses.
        exec_preapproved=False,
        request_approval=_deny,
        # Nobody can approve from here: closing a ticket becomes a proposal.
        approvals_available=False,
        emit_file=_reject_file,
        admitted_ns=admitted_ns,
        request_id=rid,
        private_research=False,
        tier=principals.tier_of(email) or "reader",
        tokens=tokens,
    )
    active_sessions.register(ctx)
    try:
        with bind(ctx):
            result = await agent.run([], prompt.strip())
        await _identity(bot, email, admitted_ns)
        if result.suspended:
            raise web.HTTPConflict(text="This action requires approval in Discord")
        log.info("local answered rid=%s stop=%s", rid, result.stop_reason)
        return web.json_response(
            {"text": result.text, "request_id": rid, "stop_reason": result.stop_reason},
            headers={"Cache-Control": "no-store"},
        )
    finally:
        await agent.abandon(rid)


async def query(request: web.Request) -> web.Response:
    admitted_ns = getattr(request, "admitted_ns", time.time_ns())
    if not settings.agent_api_enabled:
        raise web.HTTPServiceUnavailable(text="Local bridge is disabled")
    if request.remote != settings.agent_api_proxy:
        raise web.HTTPForbidden(text="Nginx proxy required")
    email = request.headers.get("X-Auth-Email", "").strip().lower()
    if not email:
        raise web.HTTPForbidden(text="Verified identity required")
    try:
        remaining = int(request.headers.get("X-Access-Expires", "")) - time.time()
    except ValueError as exc:
        raise web.HTTPUnauthorized(text="Verified expiry required") from exc
    if remaining <= 0:
        raise web.HTTPUnauthorized(text="Access session expired")
    if request.content_type != "application/json":
        raise web.HTTPUnsupportedMediaType(text="JSON required")
    if request.app["busy"]:
        raise web.HTTPTooManyRequests(text="Agent bridge busy", headers={"Retry-After": "5"})
    request.app["busy"] = True
    try:
        async with asyncio.timeout(deadline_seconds()):
            # A dedicated task makes revocation registration end with this request.
            return await asyncio.create_task(_execute(request, email, admitted_ns))
    except TimeoutError as exc:
        raise web.HTTPGatewayTimeout(text="Agent request deadline exceeded") from exc
    except ValueError as exc:
        raise web.HTTPForbidden(text="Authorization or delivery unavailable") from exc
    finally:
        request.app["busy"] = False


async def start(bot: ResearchBot) -> Runner | None:
    if not settings.agent_api_enabled:
        log.info("local agent API disabled")
        return None
    from . import mcp_api

    return await mcp_api.start(bot)
