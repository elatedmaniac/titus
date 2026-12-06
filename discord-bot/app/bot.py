"""Discord gateway client: gating, threads, and the approval UI."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import io
import hashlib
import logging
import re
import sqlite3
import time
import unicodedata
import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urljoin

import discord
import httpx
from beepboop_security import project_tls
from discord import app_commands

from . import (
    goal_runtime,
    active_sessions,
    channels,
    revocations,
    agent,
    feed_reports,
    feeds,
    ingest_tracking,
    local_api,
    metrics,
    principals,
    render,
    tools,
    command_policy,
    workload_identity,
)
from .config import settings
from .command_help import command_help
from .context import Approval, RequestContext, bind, current
from .identity import LinkClient, LinkUnavailable, is_authorized

log = logging.getLogger("discord-bot")

SCAFFOLD = ("🔐", "⚠️", "🔗", "📄")

# Longer than docling's own 60s upstream timeout, so docling's reason arrives first.
FEED_PREVIEW_TIMEOUT = 75.0


def raise_with_detail(response: httpx.Response) -> None:
    """raise_for_status, keeping docling's reason (e.g. "the site answered HTTP 403")."""
    if not response.is_error:
        return
    try:
        detail = str(response.json().get("detail", ""))
    except ValueError:
        detail = ""
    detail = " ".join(detail.split())[:160] or response.reason_phrase
    raise httpx.HTTPStatusError(
        f"docling {response.status_code}: {detail}", request=response.request, response=response
    )


class ResearchBot(discord.Client):
    def __init__(self) -> None:
        intents = discord.Intents.default()
        intents.message_content = True
        # Model output is echoed verbatim into channels: nothing it says may ping anyone.
        super().__init__(intents=intents, allowed_mentions=discord.AllowedMentions.none())
        self.tree = command_policy.CommandTree(self)
        self.link = LinkClient()

    async def setup_hook(self) -> None:
        if str(self.application_id) != settings.application_id:
            raise RuntimeError("Discord bot token does not match the configured application ID")
        self.add_view(OnboardingView())
        # Track-ingest buttons are rebuilt from their custom_id, so they survive restarts.
        self.add_dynamic_items(ingest_tracking.TrackButton)
        command_policy.configure(self.tree)
        # Two scopes, no command in both (a command in both shows twice in the server):
        # the DM-capable commands are global with the DM context (global sync takes up to
        # an hour to propagate), everything else is guild-scoped and syncs at once.
        guild = discord.Object(id=int(settings.guild_id))
        self.tree.copy_global_to(guild=guild)
        for name in command_policy.DM_COMMANDS:
            self.tree.remove_command(name, guild=guild)
        await self.tree.sync(guild=guild)
        for command in list(self.tree.get_commands()):
            if command.name not in command_policy.DM_COMMANDS:
                self.tree.remove_command(command.name)
        await self.tree.sync()
        log.info(
            "commands synced: %s global (server and DMs), the rest to guild %s; command role "
            "overrides must be configured",
            ", ".join(sorted(command_policy.DM_COMMANDS)),
            settings.guild_id,
        )
        self._command_roles_task = self.loop.create_task(command_policy.worker(self))
        from . import ticket_notify, wakeup_delivery

        ticket_notify.install(self)  # pings that link a person to the ticket page

        self._wakeup_delivery_task = self.loop.create_task(wakeup_delivery.worker(self))
        if settings.goals_enabled:
            from . import goal_worker

            self._goal_worker_task = self.loop.create_task(goal_worker.worker(self))
        if settings.inference_oauth:
            from . import inference_auth

            self._inference_identity_task = self.loop.create_task(inference_auth.worker())
        if settings.metrics_port:
            try:
                self._metrics = await metrics.start(settings.metrics_port, self)
            except Exception:  # noqa: BLE001
                log.exception("metrics listener failed to start — continuing without it")
        self._local_api = await local_api.start(self)
        if settings.onboard_notice_seconds > 0:
            self._onboard_task = self.loop.create_task(self._announce_redemptions())
        if settings.feed_poll_seconds > 0:
            self._feed_task = self.loop.create_task(self._poll_feeds())
            log.info(
                "feeds: polling %d sources every %ds",
                len(feeds.sources()),
                settings.feed_poll_seconds,
            )

    async def _announce_redemptions(self) -> None:
        """DM the inviting admin as soon as an /admin onboard invitation is redeemed.

        The one real misuse of an invitation is someone else redeeming it (a
        forwarded /link URL). Telling the admin within a minute, with the Google
        account that linked, turns that into a prompt /admin offboard.
        """
        await asyncio.sleep(15)
        while not self.is_closed():
            try:
                for item in await self.link.redeemed_invitations():
                    await self._announce_redemption(item)
            except Exception as exc:  # noqa: BLE001 — retried on the next pass
                log.warning("onboard notice poll failed err=%s", exc.__class__.__name__)
            await asyncio.sleep(settings.onboard_notice_seconds)

    async def _announce_redemption(self, item: dict) -> None:
        text = (
            f"✅ <@{item['discord_id']}> redeemed your invitation and linked Google account "
            f"`{item.get('consumed_email')}` as **{item.get('tier')}**.\n"
            "Not who you expected? Run `/admin offboard` for them now."
        )
        delivered = False
        try:
            admin = await self.fetch_user(int(item["notify_discord_id"]))
            await admin.send(text, allowed_mentions=discord.AllowedMentions.none())
            delivered = True
        except (discord.HTTPException, ValueError):
            pass
        # Acknowledge either way: a closed DM must not re-announce every 30s.
        # The audit row and /admin status still hold the email.
        log.info(
            "onboard redeemed target_discord=%s email=%s tier=%s admin=%s dm=%s",
            item["discord_id"],
            item.get("consumed_email"),
            item.get("tier"),
            item.get("notify_discord_id"),
            delivered,
        )
        await self.link.invitation_noticed(item["discord_id"])

    async def _poll_feeds(self) -> None:
        """Poll the security feeds for curator-authorized RAG ingestion."""
        await asyncio.sleep(20)  # let the gateway settle before any work

        if not settings.feed_owner_id or not settings.public_corpus_owner:
            log.warning(
                "feeds: configure the curator's Discord ID and corpus owner; ingest disabled"
            )
            return
        while not self.is_closed():
            acting = settings.public_corpus_owner.strip().lower()
            alerts, ingested = [], 0
            try:
                verified = await self.link.resolve(settings.feed_owner_id)
                if verified != acting:
                    raise LinkUnavailable("curator binding missing or changed")
                minted = await self.link.tokens(settings.feed_owner_id, [tools.DOCLING_AUDIENCE])
            except LinkUnavailable:
                log.exception("feeds: cannot acquire curator identity; pass deferred")
                await asyncio.sleep(max(300, settings.feed_poll_seconds))
                continue

            async def guarded_fetch(
                source, etag, last_modified, *, tokens=minted, principal=acting
            ):
                ctx = RequestContext(
                    tokens=tokens,
                    google_email=principal,
                    discord_id="feed-poller",
                    channel_id="feeds",
                    thread_id=f"feeds-{source.key}",
                    is_admin=False,
                    exec_preapproved=False,
                    request_approval=_refuse_approval,
                    emit_file=_discard_file,
                    request_id=f"feed{uuid.uuid4().hex[:8]}",
                )
                with bind(ctx):
                    response = await tools._docling.post(
                        "/feeds/preview",
                        json={
                            "url": source.url,
                            "etag": etag,
                            "last_modified": last_modified,
                        },
                        timeout=FEED_PREVIEW_TIMEOUT,
                    )
                raise_with_detail(response)
                result = response.json()
                result["body"] = base64.b64decode(result.pop("content_base64"), validate=True)
                return result

            for source in feeds.sources():
                try:
                    count, high = await feeds.poll_once(source, fetcher=guarded_fetch)
                except Exception:  # noqa: BLE001
                    log.exception("feeds: poll_once raised for %s", source.key)
                    continue
                alerts += high
                if source.auto_ingest:
                    try:
                        ingested += await self._ingest_new(source, acting)
                    except Exception:
                        log.exception("feeds: ingestion failed for %s; will retry", source.key)
            log.info("feeds: pass complete, %d alert(s), %d ingested", len(alerts), ingested)
            await asyncio.sleep(max(300, settings.feed_poll_seconds))

    async def _ingest_new(self, source: feeds.Source, acting: str, cap: int = 3) -> int:
        """Add new posts from a curator-approved source to the corpus."""
        if not feeds.pollable(source, ingest=True):
            return 0
        rows = [
            r
            for r in feeds.recent(source=source.key, since_hours=24 * 30, limit=50)
            if not r["ingested"]
        ]
        if not rows:
            return 0
        verified = await self.link.resolve(settings.feed_owner_id)
        if verified != acting:
            log.warning("feeds: curator binding missing or changed; refusing ingestion")
            return 0
        minted = await self.link.tokens(settings.feed_owner_id, [tools.DOCLING_AUDIENCE])
        ctx = RequestContext(
            tokens=minted,
            google_email=acting,
            discord_id="feed-poller",
            channel_id="feeds",
            thread_id=f"feeds-{source.key}",
            is_admin=False,
            exec_preapproved=False,
            request_approval=_refuse_approval,
            emit_file=_discard_file,
            request_id=f"feed{uuid.uuid4().hex[:8]}",
        )
        done: list[str] = []
        ready = []
        for row in rows:
            job_id = row["ingest_job_id"]
            if not job_id:
                # A failed item waits out its backoff (feeds.mark_failed).
                if feeds.retry_due(row):
                    ready.append(row)
                continue
            with bind(ctx):
                status = await tools._job_status(job_id)
            if isinstance(status, tools.Failure):
                continue
            if status["state"] == "completed":
                done.append(row["id"])
            elif status["state"] == "failed":
                # Retried once its backoff runs out, not again in this pass.
                feeds.mark_failed(row["id"], status.get("error") or "unknown parse failure")
            elif status["state"] in tools.scan_status.PARKED:
                # Parked by the malware hash check: not retried; a curator decides.
                feeds.mark_failed(row["id"], tools.feed_scan_detail(status))

        feeds.mark(done, "ingested")

        for row in ready[:cap]:
            if not feeds.pollable(source, ingest=True):
                break
            if not feeds.same_origin(source.url, row["link"]):
                log.warning(
                    "feeds: off-origin link refused source=%s item=%s", source.key, row["id"]
                )
                feeds.mark_failed(row["id"], "off-origin link refused")
                continue
            row_data = dict(row)
            with bind(ctx):
                result = await tools._submit_ingest_url(
                    row["link"],
                    title=row["title"],
                    idempotency_key=f"feed:{source.key}:{row['id']}:{row_data.get('attempt_key') or 'initial'}",
                    meta={
                        "via": "feed",
                        "source": source.key,
                        "source_name": source.name,
                        "feed_item_id": row["id"],
                        "article_id": f"{source.key}:{row['id']}",
                        "version": feeds.version_of(source.key, row["id"]),
                        "feed_published_raw": row_data.get("published"),
                        "feed_updated_raw": row_data.get("updated"),
                        "published_at": row_data.get("published_at"),
                        "updated_at": row_data.get("updated_at"),
                        "first_seen_at": row_data.get("first_seen"),
                    },
                )
            log.info(
                "feeds: ingest source=%s url=%s -> %s",
                source.key,
                row["link"],
                str(result)[:110].replace("\n", " "),
            )
            if isinstance(result, tools.Failure):
                if result.outcome != "unreachable":
                    feeds.mark_failed(row["id"], str(result))
                continue
            if result.get("deduplicated"):
                feeds.mark_submitted(row["id"], "", result["doc_id"])
                done.append(row["id"])
                continue
            feeds.mark_submitted(row["id"], result["job_id"], result["doc_id"])
        feeds.mark(done, "ingested")
        await self._purge_superseded(ctx, done)
        return len(done)

    async def _purge_superseded(self, ctx: RequestContext, item_ids: list[str]) -> int:
        """Only the newest revision of an article stays in the corpus."""
        purged = 0
        for article_id, doc_id in feeds.superseded_unpurged(item_ids):
            with bind(ctx):
                result = await tools.rag_delete(doc_id)
            if isinstance(result, tools.Failure):
                log.warning("feeds: purge of %s (%s) failed: %s", doc_id[:12], article_id, result)
                continue
            feeds.mark_purged(article_id, doc_id)  # deleted, or already gone
            purged += 1
            log.info("feeds: purged superseded revision %s of %s", doc_id[:12], article_id)
        return purged

    async def close(self) -> None:
        wakeup_task = getattr(self, "_wakeup_delivery_task", None)
        if wakeup_task is not None:
            wakeup_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await wakeup_task
        for name in ("_command_roles_task", "_onboard_task", "_inference_identity_task"):
            pending = getattr(self, name, None)
            if pending is not None:
                pending.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await pending
        local_runner = getattr(self, "_local_api", None)
        if local_runner is not None:
            with contextlib.suppress(Exception):
                await local_runner.cleanup()
        started = getattr(self, "_metrics", None)
        if started is not None:
            runner, client = started
            with contextlib.suppress(Exception):
                await runner.cleanup()
            with contextlib.suppress(Exception):
                await client.aclose()
        task = getattr(self, "_feed_task", None)
        if task is not None:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        await _abandon_pending()
        await self.link.aclose()
        await tools.aclose()
        await super().close()


bot = ResearchBot()
from .command_groups import account_group, admin_group, corpus_group, data_group, feeds_group

for _group in (account_group, admin_group, corpus_group, data_group):
    bot.tree.add_command(_group)


# ── gate ─────────────────────────────────────────────────────────────────────


def _root_channel_id(channel: Any) -> str:
    """The channel a message belongs to, following threads to their parent."""
    if isinstance(channel, discord.Thread) and channel.parent_id:
        return str(channel.parent_id)
    return str(channel.id)


async def _refuse_approval(ask: Approval) -> bool:
    """Reject approval requests from the background poller."""
    log.warning("poller refused approval title=%.60s", ask.title)
    return False


async def _discard_file(name: str, data: bytes) -> None:
    """The poller has no channel to emit files to."""


def is_reason(item: dict) -> str:
    return feeds.is_high_signal(item) or "flagged"


def _has_role(member: Any, role_id: str) -> bool:
    if not role_id or not isinstance(member, discord.Member):
        return False
    return any(str(r.id) == role_id for r in member.roles)


_MENTION = re.compile(r"<@[!&]?(\d+)>")


def _mentions_bot(message: discord.Message) -> bool:
    """True when this message is addressed to the bot."""
    me = bot.user
    if me is None:
        return False
    if any(u.id == me.id for u in message.mentions):
        return True
    return any(r.tags is not None and r.tags.bot_id == me.id for r in message.role_mentions)


def _own_thread(thread: discord.Thread) -> bool:
    """True for a thread this bot opened — i.e. a conversation already underway."""
    return bot.user is not None and thread.owner_id == bot.user.id


def _strip_mention(message: discord.Message) -> str:
    """Message text with the bot's OWN mention removed."""
    me = bot.user
    text = message.content.strip()
    if me is None:
        return text
    ids = {str(me.id)} | {
        str(r.id) for r in message.role_mentions if r.tags is not None and r.tags.bot_id == me.id
    }
    out = _MENTION.sub(lambda m: "" if m.group(1) in ids else m.group(0), text)
    return re.sub(r"[ \t]{2,}", " ", out).strip()


class Denied(Exception):
    """Gate refusal carrying the text to show the user (or None to stay silent)."""

    def __init__(self, message: str | None = None, *, link_needed: bool = False) -> None:
        super().__init__(message or "")
        self.message = message
        self.link_needed = link_needed


async def gate(message: discord.Message, rid: str = "") -> RequestContext:
    """Resolve a Discord message to a verified, authorized identity."""
    admitted_ns = time.time_ns()
    who = f"discord_id={message.author.id}"
    private = isinstance(message.channel, discord.DMChannel)
    member = message.author
    if private:
        guild = bot.get_guild(int(settings.guild_id))
        try:
            member = await guild.fetch_member(message.author.id) if guild else None
        except discord.HTTPException:
            member = None
        if member is None:
            raise Denied("Private research requires membership in the configured server.")
    if not private and (message.guild is None or str(message.guild.id) != settings.guild_id):
        log.warning(
            "gate deny rid=%s %s reason=wrong-guild guild=%s",
            rid,
            who,
            message.guild.id if message.guild else None,
        )
        raise Denied(None)
    if not private and _root_channel_id(message.channel) not in channels.allowed():
        log.info(
            "gate deny rid=%s %s reason=channel-not-allowed channel=%s",
            rid,
            who,
            _root_channel_id(message.channel),
        )
        raise Denied(None)
    if not _has_role(member, settings.required_role):
        log.warning(
            "gate deny rid=%s %s reason=missing-role required=%s", rid, who, settings.required_role
        )
        raise Denied("⚠️ You don't have the role required to use this bot.")

    discord_id = str(message.author.id)
    try:
        email = await bot.link.resolve(discord_id)
    except Exception as exc:  # noqa: BLE001 — fail closed on any fault
        log.exception("gate deny rid=%s %s reason=link-unreachable", rid, who)
        raise Denied(
            f"⚠️ Identity service unavailable ({exc.__class__.__name__}). Try again shortly."
        ) from exc

    if email is None:
        log.info("gate deny rid=%s %s reason=not-linked", rid, who)
        raise Denied(
            "🔗 Your Discord account isn't linked to a Google identity yet — "
            "or the link has expired. Press **Get started** below to connect it, "
            "or run `/login`.",
            link_needed=True,
        )
    # Re-checked here, every message, so removing an email from the allowlist
    # takes effect immediately instead of at the next re-link.
    if not is_authorized(email):
        log.warning("gate deny rid=%s %s reason=not-authorized email=%s", rid, who, email)
        raise Denied(f"⚠️ `{email}` is not authorized to use this bot.")

    tokens: dict[str, str] = {}
    try:
        tokens = await bot.link.tokens(discord_id, tools.AUDIENCES, rid=rid)
    except Exception as exc:  # noqa: BLE001 — never deny a turn over this yet
        log.warning(
            "gate rid=%s %s reason=token-mint-failed err=%s", rid, who, exc.__class__.__name__
        )

    channel_id = _root_channel_id(message.channel)
    is_admin = _has_role(member, settings.admin_role)
    tier = principals.tier_of(email) or "reader"  # is_authorized() just proved it is set
    log.info(
        "gate allow rid=%s %s email=%s tier=%s channel=%s admin=%s token=%s",
        rid,
        who,
        email,
        tier,
        channel_id,
        is_admin,
        ",".join(sorted(tokens)) or "none",
    )
    ctx = RequestContext(
        admitted_ns=admitted_ns,
        tier=tier,
        private_research=private,
        google_email=email,
        discord_id=discord_id,
        channel_id=channel_id,
        thread_id=("dm-" + hashlib.sha256(email.encode()).hexdigest()[:24])
        if private
        else str(message.channel.id),
        is_admin=is_admin,
        exec_preapproved=channel_id in channels.exec_allowed(),
        request_approval=_approver(message, rid),
        emit_file=_emitter(message.channel),
        request_id=rid,
        tokens=tokens,
        attachments=tuple(getattr(message, "attachments", None) or ()),
    )
    try:
        revocations.require_current(ctx.google_email, ctx.admitted_ns)
        active_sessions.register(ctx)
    except ValueError:
        raise Denied("🔐 This session was revoked. Run `/login` again.") from None
    return ctx


# ── approval UI ──────────────────────────────────────────────────────────────


class ApprovalView(discord.ui.View):
    """Display approval and rejection buttons for a proposed action."""

    def __init__(
        self,
        author_id: int,
        timeout: float = 300,
        *,
        rid: str = "",
        email: str = "",
        thread_id: str = "",
    ) -> None:
        super().__init__(timeout=timeout)
        self.author_id = author_id
        self.result: bool | None = None
        # Keep the sent card for timeout updates.
        self.message: Any = None
        self.rid, self.email, self.thread_id = rid, email, thread_id
        self.started = time.monotonic()
        self.abandoned = False

    async def on_timeout(self) -> None:
        """Take the buttons DOWN when the timer expires."""
        self.result = None
        if self.message is None:
            return
        with contextlib.suppress(Exception):  # the message may be gone
            await self.message.edit(content="🔐 Timed out — not approved.", view=None)

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        if interaction.user.id != self.author_id:
            await interaction.response.send_message(
                "Only the person who asked can approve this.", ephemeral=True
            )
            return False
        if self.result is not None:
            await interaction.response.send_message("That was already answered.", ephemeral=True)
            return False
        return True

    async def _answer(self, interaction: discord.Interaction, ok: bool, label: str) -> None:
        self.result = ok
        try:
            await interaction.response.edit_message(content=label, view=None)
        except Exception:  # noqa: BLE001
            with contextlib.suppress(Exception):
                await interaction.response.send_message(label, ephemeral=True)
        self.stop()

    async def settle(self, ok: bool, label: str) -> None:
        """Answer the card from outside Discord's buttons (a decision on the record)."""
        if self.result is not None or self.is_finished():
            return
        self.result = ok
        with contextlib.suppress(Exception):
            if self.message is not None:
                await self.message.edit(content=label, view=None)
        self.stop()

    @discord.ui.button(label="Approve", style=discord.ButtonStyle.success, emoji="✅")
    async def approve(self, interaction: discord.Interaction, _: discord.ui.Button) -> None:
        await self._answer(interaction, True, "🔐 Approved.")

    @discord.ui.button(label="No", style=discord.ButtonStyle.secondary, emoji="❌")
    async def reject(self, interaction: discord.Interaction, _: discord.ui.Button) -> None:
        await self._answer(interaction, False, "🔐 Declined.")


_pending_cards: set[ApprovalView] = set()


async def _abandon_pending() -> None:
    """Take down every card a restart is about to orphan, and close its session."""
    for view in list(_pending_cards):
        _pending_cards.discard(view)
        view.abandoned = True
        view.stop()
        with contextlib.suppress(Exception):
            if view.message is not None:
                await view.message.edit(
                    content="🔐 The bot restarted before this was answered — ask again.",
                    view=None,
                )
        log.warning(
            "answered rid=%s email=%s turns=0 stop=abandoned thread=%s ms=%d",
            view.rid,
            view.email,
            view.thread_id,
            (time.monotonic() - view.started) * 1000,
        )


# Discord caps a message at 2000 characters; the rest is title, fences and the preview notice.
_CARD_PREVIEW = 1500
_CARD_SUFFIX = {"python": "py", "cypher": "cypher"}


def _approval_card(item: Approval) -> tuple[str, bytes | None, str]:
    """Card text, plus the exact payload as an attachment whenever the preview is not exact."""
    shown: list[str] = []
    escaped = False
    for c in item.detail:
        if c == "`":
            shown.append("`​")  # cannot close the fence
            escaped = True
        elif c not in "\n\t" and unicodedata.category(c) in {"Cc", "Cf", "Co", "Cs", "Zl", "Zp"}:
            shown.append(f"\\u{ord(c):04x}")  # bidi overrides and invisible characters
            escaped = True
        else:
            shown.append(c)
    preview = "".join(shown)
    truncated = len(preview) > _CARD_PREVIEW
    if truncated:
        preview = preview[:_CARD_PREVIEW]
    body = f"{item.title[:200]}\n```{item.lang}\n{preview}\n```"
    if not (truncated or escaped):
        return body, None, ""
    why = []
    if truncated:
        why.append(f"shows {_CARD_PREVIEW} of {len(item.detail)} characters")
    if escaped:
        why.append("backticks and invisible characters are escaped")
    filename = f"approval-{item.sha}.{_CARD_SUFFIX.get(item.lang, 'txt')}"
    body += (
        f"\n⚠️ Preview only: it {' and '.join(why)}. The exact payload is attached as "
        f"`{filename}`; read it before approving. sha256 `{item.sha}`"
    )
    return body, item.detail.encode("utf-8", "replace"), filename


def _approver(message: discord.Message, rid: str = ""):
    """Suspend the turn and ask."""

    async def ask(item: Approval) -> bool:
        handle = agent.interruptible()
        if handle is None:
            log.warning("approval deny rid=%s reason=not-suspendable title=%.60s", rid, item.title)
            return False
        return bool(handle.interrupt(item.kind, reason=item))

    return ask


async def _resolve(
    message: discord.Message,
    thread: Any,
    rid: str,
    interrupts: list[Any],
    *,
    timeout: float | None = None,
    ctx: RequestContext | None = None,
) -> dict[str, bool]:
    """Put every pending decision to the human AT ONCE. A card for a server-gated tool
    is also settled by a decision on its discord-link record (/approvals), and a card
    that times out leaves that record pending for a later decision."""
    answers: dict[str, bool] = {}
    posted: list[tuple[Any, Approval, ApprovalView]] = []
    watchers: list[asyncio.Task] = []
    for pending in interrupts:
        item = pending.reason
        if not isinstance(item, Approval):
            log.warning("approval deny rid=%s reason=unknown-interrupt id=%.40s", rid, pending.id)
            answers[pending.id] = False
            continue
        view = ApprovalView(
            message.author.id,
            timeout=timeout or settings.approval_timeout_seconds,
            rid=rid,
            email=str(getattr(message.author, "id", "")),
            thread_id=str(getattr(thread, "id", "")),
        )
        body, exact, filename = _approval_card(item)
        extra = {"file": discord.File(io.BytesIO(exact), filename=filename)} if exact else {}
        try:
            prompt = await thread.send(
                f"<@{message.author.id}> Approval needed.\n{body}",
                view=view,
                allowed_mentions=discord.AllowedMentions(
                    users=[discord.Object(id=message.author.id)],
                    roles=False,
                    everyone=False,
                    replied_user=False,
                ),
                **extra,
            )
        except Exception as exc:  # noqa: BLE001 -- Discord refused the send
            log.warning(
                "approval deny rid=%s reason=card-not-posted err=%s title=%.60s",
                rid,
                exc.__class__.__name__,
                item.title,
            )
            answers[pending.id] = False
            continue
        view.message = prompt
        _pending_cards.add(view)
        posted.append((pending, item, view))
        if item.record:
            watchers.append(
                asyncio.ensure_future(
                    _watch_record(view, item.record, str(message.author.id), bot.link)
                )
            )
    if not posted:
        return answers

    # True == timed out; on_timeout has already edited that card.
    timed_out = await asyncio.gather(*(view.wait() for _, _, view in posted))
    for task in watchers:
        task.cancel()
    granted: list[tuple[Any, Approval, ApprovalView]] = []
    for (pending, item, view), late in zip(posted, timed_out, strict=True):
        _pending_cards.discard(view)
        if view.abandoned:
            # Shutdown swept it; `_abandon_pending` wrote the session's end.
            answers[pending.id] = False
        elif late:
            log.info(
                "approval timeout rid=%s discord_id=%s title=%.60s subject=%s sha=%s record=%s",
                rid,
                message.author.id,
                item.title,
                item.subject,
                item.sha,
                item.record,
            )
            answers[pending.id] = False
            if item.record and ctx is not None:
                ctx.loop.timed_out_records.add(item.record)
                with contextlib.suppress(Exception):
                    await view.message.edit(
                        content=f"🔐 Timed out here. Approval `{item.record}` is still pending: "
                        "decide it with `/approvals`; the next run makes this call again.",
                        view=None,
                    )
        elif not view.result:
            log.info(
                "approval declined rid=%s discord_id=%s title=%.60s subject=%s sha=%s",
                rid,
                message.author.id,
                item.title,
                item.subject,
                item.sha,
            )
            answers[pending.id] = False
        else:
            granted.append((pending, item, view))
    if not granted:
        return answers

    email, problem = await _reprove(str(message.author.id), rid)
    for pending, item, view in granted:
        if email is None:
            with contextlib.suppress(Exception):
                await view.message.edit(content=problem, view=None)
            answers[pending.id] = False
            continue
        log.info(
            "approval grant rid=%s discord_id=%s email=%s title=%.60s subject=%s sha=%s",
            rid,
            message.author.id,
            email,
            item.title,
            item.subject,
            item.sha,
        )
        answers[pending.id] = True
    return answers


RECORD_POLL_SECONDS = 5.0


async def _watch_record(view: ApprovalView, record: str, discord_id: str, link: Any) -> None:
    """Settle the card when its discord-link record is decided elsewhere (/approvals)."""
    while view.result is None and not view.is_finished():
        await asyncio.sleep(RECORD_POLL_SECONDS)
        try:
            states = {r["id"]: r["state"] for r in await link.approval_list(discord_id)}
        except Exception as exc:  # noqa: BLE001 -- the card's own timeout still applies
            log.debug("approval record poll failed record=%s kind=%s", record, type(exc).__name__)
            continue
        state = states.get(record, "pending")
        if state == "pending":
            continue
        await view.settle(
            state == "approved",
            f"🔐 {'Approved' if state == 'approved' else state.capitalize()} via /approvals ({record}).",
        )
        return


async def _reprove(discord_id: str, rid: str) -> tuple[str | None, str]:
    """Re-resolve the Google binding at the moment of consent."""
    try:
        email = await bot.link.resolve(discord_id)
    except Exception as exc:  # noqa: BLE001 — fail closed
        log.warning(
            "approval deny rid=%s discord_id=%s reason=link-unreachable err=%s",
            rid,
            discord_id,
            exc.__class__.__name__,
        )
        return None, "🔐 Approved, but the identity service is unreachable — not run."
    if email is None or not is_authorized(email):
        log.warning(
            "approval deny rid=%s discord_id=%s reason=identity-stale email=%s",
            rid,
            discord_id,
            email,
        )
        return (
            None,
            "🔐 Your Google link expired or was revoked during this turn — not run. Run `/login`.",
        )
    return email, ""


def _emitter(channel: Any):
    async def emit(filename: str, data: bytes) -> None:
        ctx = current()
        revocations.require_current(ctx.google_email, ctx.admitted_ns)
        await channel.send(file=discord.File(io.BytesIO(data), filename=filename))

    return emit


# ── history ──────────────────────────────────────────────────────────────────


async def replay(thread: discord.Thread, before: discord.Message | None) -> list[dict[str, Any]]:
    """Rebuild the conversation as Messages API turns. `before` is None for a run the bot
    starts itself: the whole thread is the history."""
    raw = [
        m
        async for m in thread.history(
            limit=settings.history_limit, before=before, oldest_first=False
        )
    ]

    raw.reverse()
    parent = getattr(thread, "parent", None)
    if (
        thread.type == discord.ChannelType.public_thread
        and parent is not None
        and hasattr(parent, "fetch_message")
        and (before is None or thread.id < before.id)
        and all(m.id != thread.id for m in raw)
    ):
        try:
            starter = await parent.fetch_message(thread.id)
        except (discord.NotFound, discord.Forbidden):
            log.warning("history: starter unavailable thread=%s", thread.id)
        else:
            raw.insert(0, starter)

    humans = {m.author.id for m in raw if not m.author.bot}
    shared = len(humans) > 1

    turns: list[dict[str, Any]] = []
    for m in raw:
        text = _strip_mention(m)
        if not text:
            continue
        if m.author.id == (bot.user.id if bot.user else 0):
            if text.startswith(SCAFFOLD):
                continue
            if tools.claims_tools_blocked(text):
                log.warning(
                    "history: dropped an assistant turn claiming tools were blocked thread=%s",
                    thread.id,
                )
                continue
            role = "assistant"
        elif m.author.bot:
            continue
        else:
            role = "user"
            if shared:
                text = f"[{m.author.display_name}] {text}"
        # Plain strings, not Anthropic content blocks: the OpenAI chat format
        # takes content as a string.
        turns.append({"role": role, "content": text})

    log.info("history: replay thread=%s messages=%d turns=%d", thread.id, len(raw), len(turns))
    return turns


def _compose(message: discord.Message) -> str:
    """The user turn, including situational context."""
    parts = [_strip_mention(message)]
    if message.attachments:
        # Indexes only: signed CDN URLs expire and must not reach the model or the corpus.
        parts.append(
            "\nAttached files (to add one to the corpus, call rag_ingest_attachment with its index):\n"
            + "\n".join(
                f"- {i}: {a.filename} ({a.size:,} bytes)"
                for i, a in enumerate(message.attachments, start=1)
            )
        )
    return "\n".join(p for p in parts if p)


# ── events ───────────────────────────────────────────────────────────────────


@bot.event
async def on_ready() -> None:
    log.info(
        "connected as %s | ds-kernel=%s | tools=%d",
        bot.user,
        settings.ds_kernel_url or "disabled",
        len(tools.build_tools("admin")),
    )


@bot.event
async def on_message(message: discord.Message) -> None:
    if message.author.bot or not message.content.strip():
        return

    in_own_thread = isinstance(message.channel, discord.Thread) and _own_thread(message.channel)
    if not (
        _mentions_bot(message) or in_own_thread or isinstance(message.channel, discord.DMChannel)
    ):
        return

    # One id per Discord message, short enough to eyeball in a log line and
    # wide enough not to collide within a retention window.
    rid = uuid.uuid4().hex[:12]
    started = time.monotonic()
    try:
        ctx = await gate(message, rid)
    except Denied as d:
        if d.message:
            if d.link_needed:
                await message.reply(d.message, view=OnboardingView(), mention_author=False)
            else:
                await message.reply(d.message, mention_author=False)
        return

    if _strip_mention(message).strip().casefold() in {"help", "commands", "slash commands"}:
        await message.reply(
            command_help(
                ctx.tier, owner=ctx.google_email == settings.public_corpus_owner.strip().lower()
            ),
            mention_author=False,
        )
        return

    if isinstance(message.channel, discord.DMChannel):
        from . import goal_worker

        routed = goal_worker.nudge(str(message.author.id), message.content)
        if routed == "?":
            await message.reply(
                "You have several goals running. Start the message with the ticket it is for "
                "(`TKT-0017: ...`).",
                mention_author=False,
            )
            return
        if routed is not None:
            reopened = None
            try:
                with bind(ctx):
                    reopened = await goal_worker.answer_block(routed, message.content)
            except Exception as exc:  # noqa: BLE001 -- the note still lands as guidance
                log.warning("unblock failed ticket=%s kind=%s", routed, type(exc).__name__)
            if reopened is not None:
                await message.reply(
                    f"📝 Recorded as your decision on `{routed}`; milestone {reopened[0]} is "
                    "active again and the next run starts within a minute.",
                    mention_author=False,
                )
                return
            await message.reply(
                f"📝 Noted for `{routed}`; the next unattended run reads it and starts within a "
                "minute. `/goal pause` frees this DM for private research.",
                mention_author=False,
            )
            return
    if isinstance(message.channel, (discord.Thread, discord.DMChannel)):
        thread = message.channel
        history = await replay(thread, before=message)
    else:
        thread = await message.create_thread(name=_strip_mention(message)[:80] or "research")
        history = []
        ctx = RequestContext(
            **{**ctx.__dict__, "thread_id": str(thread.id), "emit_file": _emitter(thread)}
        )

    prompt = _compose(message)
    if ctx.private_research:
        prompt = (
            "[Private research: RAG addresses your private corpus; Python and data assets use your private session. Shared graph and tickets are unavailable.]\n"
            + prompt
        )
    await drive(message, ctx, thread, history, prompt, rid, started)


async def drive(
    message: Any,
    ctx: RequestContext,
    thread: Any,
    history: list,
    prompt: str,
    rid: str,
    started: float,
) -> Any:
    """Run one turn in `thread` and post its answer: the shared path for a Discord message
    and for a run the goal worker starts. `message` only supplies the approver's id.
    Returns the AgentResult, or None when the turn crashed or was abandoned."""
    async with thread.typing():
        try:
            with bind(ctx):
                result = await agent.run(history, prompt)
            goal_turn = ctx.loop.goal_run is not None
            cap = (
                settings.goal_approvals_per_run if goal_turn else settings.max_approvals_per_message
            )
            for _ in range(cap):
                if not result.suspended:
                    break
                answers = await _resolve(
                    message,
                    thread,
                    rid,
                    result.interrupts or [],
                    timeout=settings.goal_approval_timeout_seconds
                    if ctx.loop.goal_run is not None
                    else None,
                    ctx=ctx,
                )
                with bind(ctx):
                    result = await agent.resume(result, answers)
            else:
                if result.suspended:
                    log.warning(
                        "approval loop capped rid=%s email=%s n=%d goal=%s",
                        ctx.request_id,
                        ctx.google_email,
                        cap,
                        goal_turn,
                    )
                    await agent.abandon(ctx.request_id)
                    if goal_turn:
                        # Release the run's lease: the suspended turn never reaches end().
                        with bind(ctx):
                            await goal_runtime.end()
                    await thread.send(
                        f"⚠️ {cap} approval rounds in one turn — stopping here"
                        + (
                            "; the next unattended run continues from the ticket's handoff "
                            "(DISCORD_GOAL_APPROVALS_PER_RUN raises the limit)."
                            if goal_turn
                            else ". Ask again with a narrower request."
                        )
                    )
                    return None
        except Exception as exc:  # noqa: BLE001
            log.exception(
                "answered rid=%s email=%s turns=0 stop=crashed thread=%s ms=%d",
                ctx.request_id,
                ctx.google_email,
                ctx.thread_id,
                (time.monotonic() - started) * 1000,
            )
            await thread.send(f"⚠️ Something broke: `{exc.__class__.__name__}: {exc}`")
            # Ingests the turn already started keep running; never lose their tracking.
            tracker, _ = ingest_tracking.view(ctx.ingest_jobs)
            if tracker is not None:
                await thread.send(
                    "Ingests started before the error are still running:", view=tracker
                )
            return None

    tokens_in, tokens_out = _usage(result)
    log.info(
        "answered rid=%s email=%s turns=%d stop=%s thread=%s ms=%d tokens_in=%d tokens_out=%d",
        ctx.request_id,
        ctx.google_email,
        result.turns,
        result.stop_reason,
        ctx.thread_id,
        (time.monotonic() - started) * 1000,
        tokens_in,
        tokens_out,
    )
    await _post_answer(thread, ctx, render.chunks(result.text))
    return result


async def _post_answer(thread, ctx, chunks: list[str]) -> None:
    """Post the answer; the last message carries a Track button per ingest started."""
    tracker, note = ingest_tracking.view(ctx.ingest_jobs)
    chunks = list(chunks)
    if note:
        chunks.append(note)
    if tracker is not None and not chunks:
        chunks = ["Ingest started; track it below."]
    for n, chunk in enumerate(chunks):
        revocations.require_current(ctx.google_email, ctx.admitted_ns)
        quiet = {"allowed_mentions": discord.AllowedMentions.none()}
        if tracker is not None and n == len(chunks) - 1:
            await thread.send(chunk, view=tracker, **quiet)
        else:
            await thread.send(chunk, **quiet)


def _usage(result: Any) -> tuple[int, int]:
    """(input, output) tokens from the SDK's metrics, or zeros when there are none."""
    usage = getattr(getattr(result, "metrics", None), "accumulated_usage", None) or {}
    try:
        return int(usage.get("inputTokens") or 0), int(usage.get("outputTokens") or 0)
    except (TypeError, ValueError, AttributeError):
        return 0, 0


# ── slash commands ───────────────────────────────────────────────────────────


@admin_group.command(name="tier", description="Set a person's access tier (admins only)")
@app_commands.describe(user="Who to change", tier="reader, operator or admin")
@app_commands.choices(
    tier=[app_commands.Choice(name=t, value=t) for t in ("reader", "operator", "admin")]
)
async def tier_cmd(
    interaction: discord.Interaction, user: discord.Member, tier: app_commands.Choice[str]
) -> None:
    """In-band membership management: the writable path into the graph."""
    rid = uuid.uuid4().hex[:12]
    if interaction.guild is None or str(interaction.guild.id) != settings.guild_id:
        await interaction.response.send_message("Not available here.", ephemeral=True)
        return
    try:
        by = await bot.link.resolve(str(interaction.user.id))
        target = await bot.link.resolve(str(user.id))
    except Exception:  # noqa: BLE001 — fail closed
        log.exception("tier_change rid=%s reason=link-unreachable", rid)
        await interaction.response.send_message("⚠️ Identity service unavailable.", ephemeral=True)
        return
    if by is None or not principals.is_at_least(by, "admin"):
        log.warning(
            "tier_change deny rid=%s discord_id=%s email=%s reason=not-admin",
            rid,
            interaction.user.id,
            by,
        )
        await interaction.response.send_message("⚠️ Only admins can change tiers.", ephemeral=True)
        return
    if target is None:
        await interaction.response.send_message(
            f"⚠️ {user.mention} hasn't linked a Google identity yet — they need to run `/login` first.",
            ephemeral=True,
        )
        return
    link_token = ""
    try:
        minted = await bot.link.tokens(
            str(interaction.user.id), [tools.DISCORD_LINK_AUDIENCE], rid=rid
        )
        link_token = minted.get(tools.DISCORD_LINK_AUDIENCE, "")
    except Exception as exc:  # noqa: BLE001
        log.warning(
            "tier_change rid=%s reason=token-mint-failed err=%s", rid, exc.__class__.__name__
        )
    try:
        res = await bot.link.set_tier(target, tier.value, by=by, rid=rid, token=link_token)
    except LinkUnavailable as exc:
        await interaction.response.send_message(f"⚠️ {exc}", ephemeral=True)
        return
    except Exception:  # noqa: BLE001
        log.exception("tier_change rid=%s failed", rid)
        await interaction.response.send_message("⚠️ Could not change the tier.", ephemeral=True)
        return
    # Attributed like every other decision, and joinable by rid.
    log.info(
        "tier_change rid=%s by=%s target=%s from=%s to=%s",
        rid,
        by,
        target,
        res.get("from"),
        res.get("to"),
    )
    await interaction.response.send_message(
        f"🔐 {user.mention}: **{res.get('from') or 'none'} → {res['to']}**. "
        f"Takes effect on their next message.",
        ephemeral=True,
    )


# ── channel registry: where the bot answers ─────────────────────────────────────────


async def _admin_link(interaction: discord.Interaction, rid: str, what: str) -> tuple[str, str]:
    """The caller's email and a link token for an admin write, or a Denied with the reply
    already chosen. Same gate as /admin tier: admin tier in the roster, this guild only."""
    if interaction.guild is None or str(interaction.guild.id) != settings.guild_id:
        raise Denied("Not available here.")
    try:
        by = await bot.link.resolve(str(interaction.user.id))
    except Exception:  # noqa: BLE001 — fail closed
        log.exception("%s rid=%s reason=link-unreachable", what, rid)
        raise Denied("⚠️ Identity service unavailable.") from None
    if by is None or not principals.is_at_least(by, "admin"):
        log.warning(
            "%s deny rid=%s discord_id=%s email=%s reason=not-admin",
            what,
            rid,
            interaction.user.id,
            by,
        )
        raise Denied(f"⚠️ Only admins can {what.replace('_', ' ')}.")
    token = ""
    try:
        minted = await bot.link.tokens(
            str(interaction.user.id), [tools.DISCORD_LINK_AUDIENCE], rid=rid
        )
        token = minted.get(tools.DISCORD_LINK_AUDIENCE, "")
    except Exception as exc:  # noqa: BLE001
        log.warning("%s rid=%s reason=token-mint-failed err=%s", what, rid, exc.__class__.__name__)
    return by, token


def _registry_channel(channel: Any) -> str:
    """Threads register their parent: the registry holds root channels, as the gate reads."""
    return _root_channel_id(channel)


@admin_group.command(
    name="channel",
    description="Where the bot answers: register, unregister or list channels (admins only)",
)
@app_commands.describe(
    action="register (or update), unregister, or list",
    channel="The channel (threads inherit from their parent); defaults to this one",
    exec="register only: run Python there without an approval card",
    label="register only: a short note for the listing",
)
@app_commands.choices(
    action=[app_commands.Choice(name=a, value=a) for a in ("register", "unregister", "list")]
)
async def channel_cmd(
    interaction: discord.Interaction,
    action: app_commands.Choice[str],
    channel: discord.TextChannel | discord.ForumChannel | None = None,
    exec: bool = False,
    label: str = "",
) -> None:
    """One deterministic command over the registry; the control plane holds the record."""
    rid = uuid.uuid4().hex[:12]
    what = f"{action.value}_channel"
    try:
        by, token = await _admin_link(interaction, rid, what)
        if action.value == "list":
            reg = channels.registry()
            rendered = settings.channels_file is not None and settings.channels_file.exists()
            source = "rendered registry" if rendered else "env seed (no rendered registry yet)"
            lines = [
                f"- <#{cid}> — {'exec pre-approved' if pre else 'chat'}"
                for cid, pre in sorted(reg.items())
            ]
            await interaction.response.send_message(
                f"📡 **{len(reg)} registered channel(s)** ({source}):\n" + "\n".join(lines),
                ephemeral=True,
            )
            return
        target = channel or interaction.channel
        if target is None or getattr(target, "guild", None) is None:
            raise Denied("Pick a channel in this server.")
        if str(target.guild.id) != settings.guild_id:
            raise Denied("Not available here.")
        cid = _registry_channel(target)
        if action.value == "register":
            res = await bot.link.set_channel(cid, label=label[:80], exec=exec, rid=rid, token=token)
            was = res.get("was")
            log.info(
                "%s rid=%s by=%s channel=%s was=%s exec=%s", what, rid, by, cid, was, res["exec"]
            )
            await interaction.response.send_message(
                f"📡 <#{cid}> {'registered' if was is None else 'updated'}: "
                f"**{'exec pre-approved' if res['exec'] else 'chat'}**. The bot answers there "
                "from the next message; no restart.",
                ephemeral=True,
            )
            return
        if cid in channels.allowed() and len(channels.allowed()) == 1:
            raise Denied("⚠️ That is the last registered channel; register another first.")
        res = await bot.link.remove_channel(cid, rid=rid, token=token)
        log.info("%s rid=%s by=%s channel=%s removed=%s", what, rid, by, cid, res["removed"])
        await interaction.response.send_message(
            f"📡 <#{cid}>: "
            + ("no longer registered." if res["removed"] else "was not registered."),
            ephemeral=True,
        )
    except Denied as exc:
        await interaction.response.send_message(
            exc.message or "Not available here.", ephemeral=True
        )
    except LinkUnavailable as exc:
        await interaction.response.send_message(f"⚠️ {exc}", ephemeral=True)
    except Exception:  # noqa: BLE001
        log.exception("%s rid=%s failed", what, rid)
        await interaction.response.send_message(
            "⚠️ Could not change the channel registry.", ephemeral=True
        )


# ── onboarding: an admin's /admin onboard IS the allow-listing ─────────────────────


async def _moderate(interaction, user, reason, action):
    await interaction.response.defer(ephemeral=True)
    rid = uuid.uuid4().hex[:12]
    actor = await _admin_actor(interaction, rid, action)
    if actor is None:
        return
    view = ApprovalView(interaction.user.id, timeout=120)
    effect = (
        "Revoke access and block future onboarding/linking. Cloudflare logout and Discord role cleanup may finish asynchronously."
        if action == "ban"
        else "Remove the application ban. Access, roles and old links will not be restored; a new invitation is required."
    )
    await interaction.edit_original_response(
        content=f"Confirm **{action}** for {user.mention}? {effect}\nReason: {discord.utils.escape_markdown(reason)}",
        view=view,
        allowed_mentions=discord.AllowedMentions.none(),
    )
    view.message = await interaction.original_response()
    await view.wait()
    if view.result is not True:
        await interaction.edit_original_response(content="No change made.", view=None)
        return
    actor = await _admin_actor(interaction, rid, action)
    if actor is None:
        return
    try:
        response = await bot.link._client.post(
            f"/moderation/{user.id}/{action}",
            json={"reason": reason},
            headers=bot.link._admin_headers(rid, actor[1]),
        )
        bot.link._refusal(response)
        result = response.json()
        await interaction.edit_original_response(
            content=(
                f"**{action.title()} recorded** for {user.mention}. "
                + (
                    f"Local access is revoked. Cloudflare logout: {result['cloudflare']}. Role cleanup will retry automatically."
                    if action == "ban"
                    else "No access was restored. Use `/admin onboard` to issue a new invitation."
                )
            ),
            view=None,
            allowed_mentions=discord.AllowedMentions.none(),
        )
    except (httpx.HTTPError, LinkUnavailable) as exc:
        message = (
            str(exc)
            if isinstance(exc, LinkUnavailable)
            else "Unable to confirm the result. Check account status before retrying."
        )
        await interaction.edit_original_response(content=message, view=None)


@admin_group.command(name="ban", description="Revoke application access and prevent re-onboarding")
async def ban_cmd(
    interaction: discord.Interaction, user: discord.User, reason: app_commands.Range[str, 1, 500]
):
    await _moderate(interaction, user, reason, "ban")


@admin_group.command(name="unban", description="Lift an application ban without restoring access")
async def unban_cmd(
    interaction: discord.Interaction, user: discord.User, reason: app_commands.Range[str, 1, 500]
):
    await _moderate(interaction, user, reason, "unban")


async def _admin_actor(
    interaction: discord.Interaction, rid: str, event: str
) -> tuple[str, str] | None:
    """(admin email, discord-link identity token) for a DEFERRED interaction, or None.

    Sends its own refusal. discord-link re-checks the admin tier on every write.
    """
    if interaction.guild is None or str(interaction.guild.id) != settings.guild_id:
        await interaction.edit_original_response(content="Not available here.")
        return None
    try:
        by = await bot.link.resolve(str(interaction.user.id))
    except Exception:  # noqa: BLE001 — fail closed
        log.exception("%s rid=%s reason=link-unreachable", event, rid)
        await interaction.edit_original_response(content="⚠️ Identity service unavailable.")
        return None
    if by is None or not principals.is_at_least(by, "admin"):
        log.warning(
            "%s deny rid=%s discord_id=%s email=%s reason=not-admin",
            event,
            rid,
            interaction.user.id,
            by,
        )
        await interaction.edit_original_response(content="⚠️ Only admins can do that.")
        return None
    token = ""
    try:
        minted = await bot.link.tokens(
            str(interaction.user.id), [tools.DISCORD_LINK_AUDIENCE], rid=rid
        )
        token = minted.get(tools.DISCORD_LINK_AUDIENCE, "")
    except Exception as exc:  # noqa: BLE001 — discord-link refuses the write without one
        log.warning("%s rid=%s reason=token-mint-failed err=%s", event, rid, exc.__class__.__name__)
    return by, token


def _setup_link_view(url: str, label: str = "Get started") -> discord.ui.View:
    view = discord.ui.View(timeout=3600)
    view.add_item(discord.ui.Button(label=label, style=discord.ButtonStyle.link, url=url))
    return view


PAGE_BUTTON = "Open setup page"


def _page_invitation(tier: str, expires_at: int) -> str:
    """The DM for an invitation whose setup happens on the onboarding page: the page carries
    the instructions, so this says only what the button is and how long it works."""
    return (
        f"You've been invited to Titus as a **{tier}**.\n"
        f"Press **{PAGE_BUTTON}** below: the page connects your Google account and walks "
        "you through sign-in. The link is yours alone; never share it.\n"
        f"It works until <t:{expires_at}:f>. For a fresh one, run `/login` in the server."
    )


async def _invite_page(user: discord.abc.User) -> tuple[str, int] | None:
    """The onboarding page link for `user`, or None when there is none to give (no live
    invitation, no page configured, or the identity service did not answer)."""
    try:
        return await bot.link.invite_page(str(user.id), f"{user.display_name} (@{user.name})")
    except Exception as exc:  # noqa: BLE001 — the direct link still works without the page.
        log.warning("invite page unavailable error=%s", type(exc).__name__)
        return None


async def _setup_event(discord_id: str, event: str) -> bool:
    try:
        await bot.link.onboarding_event(discord_id, event)
        return True
    except Exception as exc:  # noqa: BLE001 — activity failure must not prevent delivery.
        log.warning("onboarding activity pending event=%s error=%s", event, type(exc).__name__)
        return False


def _plausible_email(value: str) -> bool:
    """Shape check only; the identity service validates and lowercases the address."""
    local, _, domain = value.partition("@")
    return (
        bool(local) and "." in domain and len(value) <= 254 and not any(c.isspace() for c in value)
    )


def _link_lifetime(expires_at: int) -> str:
    """Human wording for a setup link's remaining life ("one hour", "24 hours")."""
    seconds = max(0, expires_at - int(time.time()))
    hours = max(1, round(seconds / 3600))
    return "one hour" if hours == 1 else f"{hours} hours"


def _onboard_instructions(
    tier: str, *, dm: bool = False, lifetime: str = "one hour", email: str = ""
) -> str:
    entry = (
        "Press **Get started** below to open your private setup link. "
        if dm
        else "Check your DM for one **Get started** link. If you cannot use DMs, "
        "press **Get started** below for a private link. "
    )
    return (
        f"You've been invited to Titus as a **{tier}**.\n"
        + entry
        + (f"Sign in with Google as **{email}**. " if email else "Sign in with Google. ")
        + "When Cloudflare asks for a second factor, pick "
        "**Biometrics** (Touch ID, Face ID, Windows Hello or your phone's screen lock) "
        "or a security key; **Authenticator application** also works. If you choose "
        "the authenticator app on the same phone, copy the manual setup key into it "
        "instead of scanning the QR code.\n"
        + (
            "Your account links as soon as you sign in; the page shows both accounts. "
            if email
            else "Check the Google and Discord accounts shown, then press **Confirm link**. "
        )
        + "If MFA enrollment leaves you in the Cloudflare launcher, reopen this same "
        "private setup link to finish. Never share your link.\n"
        f"The private link lasts {lifetime}. For a fresh link, use **Get started** "
        "in the server or run `/login` there. The invitation lasts 48 hours. "
        "If your authenticator is unavailable, contact an admin. "
        "After confirmation, return to the server and mention Titus with your question."
    )


def _invitation_table(invite: dict, user: discord.abc.User) -> str:
    """Render a compact Discord-safe record table without exposing the setup token."""

    def clean(value: object) -> str:
        return " ".join(str(value or "—").replace("`", "'").split())[:90]

    def utc(value: object) -> str:
        try:
            # A value that is not a number raises TypeError, handled below.
            seconds = int(value)  # type: ignore[call-overload]
            return datetime.fromtimestamp(seconds, UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        except (TypeError, ValueError, OSError):
            return "—"

    state = {
        "valid": "VALID · UNUSED",
        "used": "USED",
        "revoked": "CANCELLED / REVOKED",
        "expired": "EXPIRED",
        "superseded": "SUPERSEDED",
        "none": "NONE",
    }.get(invite.get("status", ""), clean(invite.get("status")))
    delivery = {
        "dm_delivered": "DM SENT",
        "dm_unavailable": "DM BLOCKED / UNAVAILABLE",
        "setup_requested": "SETUP REQUESTED",
    }.get(invite.get("delivery_status", ""), "PENDING")
    rows = (
        ("Invitation ID", invite.get("invitation_id")),
        ("Recipient", f"{user.display_name} ({user.id})"),
        ("Origin channel", invite.get("channel_id")),
        ("Server ID", invite.get("guild_id")),
        ("Created", utc(invite.get("created_at"))),
        ("Expires", utc(invite.get("expires_at"))),
        ("Tier", invite.get("tier")),
        ("Google account", invite.get("email") or "— (browser asks to confirm)"),
        ("State", state),
        ("Delivery", delivery),
    )
    return (
        "```text\n" + "\n".join(f"{label:<16} | {clean(value)}" for label, value in rows) + "\n```"
    )


@admin_group.command(
    name="onboard", description="Invite someone: grant the role and let them link (admins only)"
)
@app_commands.describe(
    user="Who to invite",
    tier="Access tier once they link (default reader)",
    email="Their Google address: the link then completes on sign-in for that address alone",
)
@app_commands.choices(tier=[app_commands.Choice(name=t, value=t) for t in ("reader", "operator")])
@app_commands.default_permissions(manage_roles=True)
async def onboard_cmd(
    interaction: discord.Interaction,
    user: discord.Member,
    tier: app_commands.Choice[str] | None = None,
    email: str | None = None,
) -> None:
    rid = uuid.uuid4().hex[:12]
    level = tier.value if tier else "reader"
    address = (email or "").strip().lower()
    await interaction.response.defer(ephemeral=True, thinking=True)
    if address and not _plausible_email(address):
        await interaction.edit_original_response(
            content="⚠️ That does not look like a Google address. Give `name@domain` or leave it out."
        )
        return
    actor = await _admin_actor(interaction, rid, "onboard")
    if actor is None:
        return
    by, token = actor
    if user.bot or user.id == interaction.user.id:
        await interaction.edit_original_response(content="⚠️ Pick another (human) member.")
        return
    try:
        linked = await bot.link.resolve(str(user.id))
    except Exception:  # noqa: BLE001
        linked = None
    if linked and is_authorized(linked):
        await interaction.edit_original_response(
            content=f"{user.mention} is already linked and on the roster. Use `/admin tier` to change their access."
        )
        return
    # The invitation first: a role without an invitation would be a dead end.
    try:
        invite = await bot.link.invite(
            str(user.id),
            level,
            notify=str(interaction.user.id),
            guild_id=str(interaction.guild.id),
            channel_id=str(interaction.channel.id),
            email=address,
            rid=rid,
            token=token,
        )
    except LinkUnavailable as exc:
        log.warning("onboard deny rid=%s by=%s target_discord=%s reason=%s", rid, by, user.id, exc)
        await interaction.edit_original_response(content=f"⚠️ {exc}")
        return
    except Exception:  # noqa: BLE001
        log.exception("onboard rid=%s invite failed", rid)
        await interaction.edit_original_response(content="⚠️ Identity service unavailable.")
        return

    role_note = "role already present"
    role = interaction.guild.get_role(int(settings.required_role)) if interaction.guild else None
    if role is None:
        role_note = "⚠️ required role not found — check DISCORD_REQUIRED_ROLE"
    elif role not in user.roles:
        try:
            await user.add_roles(role, reason=f"/admin onboard by {by} rid={rid}")
            role_note = f"granted **{role.name}**"
        except discord.Forbidden:
            role_note = (
                f"⚠️ could not grant **{role.name}**: give the bot *Manage Roles* and move its "
                "role above it, then re-run /admin onboard"
            )
        except discord.HTTPException:
            role_note = f"⚠️ Discord refused the **{role.name}** grant; retry shortly"

    dm = False
    try:
        page = await _invite_page(user)
        if page:
            await user.send(
                _page_invitation(level, page[1]), view=_setup_link_view(page[0], PAGE_BUTTON)
            )
        else:
            url, expires_at = await bot.link.mint_link(
                str(user.id), f"{user.display_name} (@{user.name})"
            )
            await user.send(
                _onboard_instructions(
                    level, dm=True, lifetime=_link_lifetime(expires_at), email=address
                ),
                view=_setup_link_view(url),
            )
        dm = True
    except (discord.HTTPException, LinkUnavailable):
        pass
    except Exception as exc:  # noqa: BLE001 — report private delivery failure to the admin.
        log.warning("onboard private link unavailable error=%s", type(exc).__name__)
    activity_ok = await _setup_event(str(user.id), "dm_delivered" if dm else "dm_unavailable")
    receipt = dict(invite)
    receipt["delivery_status"] = "dm_delivered" if dm else "dm_unavailable"

    log.info(
        "onboard allow rid=%s by=%s target_discord=%s tier=%s role=%s dm=%s",
        rid,
        by,
        user.id,
        level,
        role_note.split(":")[0],
        dm,
    )
    await interaction.edit_original_response(
        content=(
            f"✅ Invited {user.mention} as **{level}** (expires <t:{invite.get('expires_at', 0)}:R>).\n"
            f"{_invitation_table(receipt, user)}\n"
            f"• Role: {role_note}\n"
            f"• Private instructions: {'DM sent' if dm else 'DM blocked or unavailable'}\n"
            "No onboarding announcement was posted in the channel. "
            + (
                ""
                if dm
                else "Ask the invited user to run `/login` in the server for their own private setup link. "
            )
            + "I'll DM you which Google account they link, as soon as they do. "
            + (
                ""
                if activity_ok
                else "Activity history could not record delivery; this message shows the result."
            )
        ),
        allowed_mentions=discord.AllowedMentions.none(),
    )


@admin_group.command(
    name="onboard-status", description="Where someone's invitation stands (admins only)"
)
@app_commands.describe(user="Who to check")
@app_commands.default_permissions(manage_roles=True)
async def onboard_status_cmd(interaction: discord.Interaction, user: discord.User) -> None:
    rid = uuid.uuid4().hex[:12]
    await interaction.response.defer(ephemeral=True)
    actor = await _admin_actor(interaction, rid, "onboard_status")
    if actor is None:
        return
    try:
        inv = await bot.link.invitation(str(user.id))
        linked = await bot.link.resolve(str(user.id))
        history = await bot.link.onboarding_history(str(user.id), rid=rid, token=actor[1])
    except Exception:  # noqa: BLE001
        log.exception("onboard_status rid=%s failed", rid)
        await interaction.edit_original_response(content="⚠️ Identity service unavailable.")
        return
    state = inv.get("status", "none")
    lines = [f"**{user.display_name}** — invitation: **{state}**", _invitation_table(inv, user)]
    lines.append(f"• application ban: **{'active' if history.get('banned') else 'none'}**")
    if inv.get("tier"):
        lines.append(f"• tier on link: {inv['tier']} (invited by {inv.get('invited_by')})")
    if state == "valid":
        lines.append(f"• expires <t:{inv['expires_at']}:R>")
    if inv.get("consumed_email"):
        lines.append(f"• linked Google account: `{inv['consumed_email']}`")
    lines.append(f"• current binding: `{linked}`" if linked else "• not linked")
    older = inv.get("records", [])[1:6]
    if older:
        lines.append(
            "• earlier invitations: "
            + ", ".join(f"`{item['invitation_id']}` {item['status']}" for item in older)
        )
    cleanup = history.get("cleanup")
    if cleanup:
        lines.append(f"• Cloudflare cleanup: **{cleanup['phase']}**")
        lines.extend(f"  {step}: {state}" for step, state in cleanup["steps"].items())
        if cleanup.get("error"):
            lines.append(f"• pending reason: `{cleanup['error']}`")
        if cleanup.get("needs_mfa_inventory"):
            lines.append(
                "• Owner: rerun `/admin offboard` with remove_identity=true and MFA device IDs (or none after checking Cloudflare)."
            )
        if cleanup.get("retry_at"):
            lines.append(f"• next retry <t:{cleanup['retry_at']}:R>")
    await interaction.edit_original_response(
        content="\n".join(lines),
        embed=_onboarding_history_embed(history),
        allowed_mentions=discord.AllowedMentions.none(),
    )


def _onboarding_history_embed(history: dict) -> discord.Embed:
    labels = {
        "invite": "Invitation created",
        "cleanup_requested": "Identity cleanup requested",
        "cleanup_step": "Cloudflare cleanup progress",
        "cleanup_released": "Offboarding block released",
        "invite_revoke": "Invitation revoked",
        "link_issued": "Link issued — awaiting authentication",
        "dm_delivered": "Private setup DM delivered",
        "dm_unavailable": "Private setup DM unavailable — user must run /login",
        "setup_requested": "Setup link requested",
        "confirmation_reached": "Confirmation page reached",
        "confirmation_unavailable": "Confirmation refused",
        "confirmation_invalid": "Confirmation refused",
        "refuse": "Link refused",
        "link": "Linked",
        "relink": "Link renewed",
        "onboard": "Access granted",
        "ban": "Application access banned",
        "unban": "Ban lifted; access not restored",
    }
    attempt = history.get("latest_attempt")
    summary = (
        f"Latest attempt `{attempt['id']}`: **{attempt['outcome']}**"
        if attempt
        else "No traced link attempt recorded yet."
    )
    lines = [summary]
    for event in reversed(history.get("events", [])[:8]):
        label = labels.get(event["action"], event["action"])
        # Discord names and stored audit details are untrusted display text.
        detail = discord.utils.escape_markdown(" ".join((event.get("detail") or "").split())[:100])
        aid = f" · `{event['attempt_id']}`" if event.get("attempt_id") else ""
        lines.append(f"<t:{event['at']}:f> {label}{aid}" + (f" — {detail}" if detail else ""))
    embed = discord.Embed(title="Recent onboarding history", description="\n".join(lines))
    embed.set_footer(
        text="Cloudflare / Google / browser MFA steps are outside this history. Missing completion does not mean MFA failed."
    )
    return embed


@admin_group.command(
    name="offboard", description="Remove someone's access, binding and role (admins only)"
)
@app_commands.describe(
    user="Who to remove",
    remove_identity="Owner only: also block Access and delete Cloudflare identity/MFA",
    mfa_devices="All MFA device IDs from Cloudflare, comma-separated; none only after checking",
)
@app_commands.default_permissions(manage_roles=True)
async def offboard_cmd(
    interaction: discord.Interaction,
    user: discord.Member,
    remove_identity: bool = False,
    mfa_devices: str | None = None,
) -> None:
    rid = uuid.uuid4().hex[:12]
    await interaction.response.defer(ephemeral=True, thinking=True)
    actor = await _admin_actor(interaction, rid, "offboard")
    if actor is None:
        return
    if remove_identity:
        if actor[0] != settings.public_corpus_owner:
            await interaction.edit_original_response(
                content="Only the owner may delete Cloudflare identity and MFA."
            )
            return
        view = ApprovalView(interaction.user.id, timeout=120)
        await interaction.edit_original_response(
            content=f"Remove {user.mention}'s Titus access, block Access re-registration, revoke sessions, and delete their Cloudflare MFA registrations and identity across this organization? "
            "MFA device IDs must come from Cloudflare Users → MFA devices. Use `none` only after checking there are no registrations. "
            "Without IDs cleanup pauses for that inventory. Saved codes/passkeys on their devices are not erased.",
            view=view,
            allowed_mentions=discord.AllowedMentions.none(),
        )
        view.message = await interaction.original_response()
        await view.wait()
        if view.result is not True:
            await interaction.edit_original_response(content="No change made.", view=None)
            return
        actor = await _admin_actor(interaction, rid, "offboard")
        if actor is None:
            return
        await interaction.edit_original_response(content="Queuing cleanup…", view=None)
    by, token = actor
    try:
        res = await bot.link.offboard(
            str(user.id),
            rid=rid,
            token=token,
            remove_identity=remove_identity,
            mfa_devices=mfa_devices if remove_identity else None,
        )
    except LinkUnavailable as exc:
        await interaction.edit_original_response(content=f"⚠️ {exc}")
        return
    except Exception:  # noqa: BLE001
        log.exception("offboard rid=%s failed", rid)
        await interaction.edit_original_response(content="⚠️ Identity service unavailable.")
        return
    await active_sessions.cancel_user(str(user.id))
    role_note = "role not present"
    role = interaction.guild.get_role(int(settings.required_role)) if interaction.guild else None
    if role is not None and role in user.roles:
        try:
            await user.remove_roles(role, reason=f"/admin offboard by {by} rid={rid}")
            role_note = f"removed **{role.name}**"
        except discord.HTTPException:
            role_note = f"⚠️ could not remove **{role.name}** (Manage Roles / role order)"
    log.info(
        "offboard allow rid=%s by=%s target_discord=%s email=%s removed=%s cloudflare=%s",
        rid,
        by,
        user.id,
        res.get("email"),
        res.get("removed"),
        res.get("cloudflare"),
    )
    await interaction.edit_original_response(
        content=(
            f"🚪 Offboarded {user.mention}.\n"
            f"• roster: {'removed `' + res['email'] + '`' if res.get('removed') else 'nothing to remove'}\n"
            f"• sessions cancelled; Cloudflare sign-out: {res.get('cloudflare', 'n/a')}\n"
            f"• {role_note}"
        ),
        allowed_mentions=discord.AllowedMentions.none(),
    )


@admin_group.command(
    name="restore",
    description="Owner: release a completed offboarding block for a fresh invitation",
)
async def restore_cmd(interaction: discord.Interaction, user: discord.User) -> None:
    await interaction.response.defer(ephemeral=True)
    rid = uuid.uuid4().hex[:12]
    actor = await _admin_actor(interaction, rid, "restore")
    if actor is None:
        return
    if actor[0] != settings.public_corpus_owner:
        await interaction.edit_original_response(
            content="Only the owner may release the Cloudflare offboarding block."
        )
        return
    try:
        response = await bot.link._client.post(
            f"/offboard/{user.id}/release",
            headers=bot.link._admin_headers(rid, actor[1]),
            timeout=60,
        )
        bot.link._refusal(response)
        await interaction.edit_original_response(
            content="Offboarding block released. No membership or credentials restored. Use `/admin onboard` for a fresh invitation."
        )
    except (httpx.HTTPError, LinkUnavailable):
        await interaction.edit_original_response(
            content="Release was not confirmed. Check `/admin status` and retry after resolving the pending step."
        )


async def _feed_identity(
    interaction: discord.Interaction, rid: str, *, curator: bool = False
) -> str | None:
    """One guild/channel/role/linked-roster gate for feed slash commands."""
    if (
        interaction.guild is None
        or str(interaction.guild.id) != settings.guild_id
        or interaction.channel is None
        or _root_channel_id(interaction.channel) not in channels.allowed()
    ):
        await interaction.response.send_message("Not available here.", ephemeral=True)
        return None
    if not _has_role(interaction.user, settings.required_role):
        await interaction.response.send_message(
            "⚠️ You don't have the role required to use this bot.", ephemeral=True
        )
        return None
    # Acknowledge before a potentially slow identity lookup consumes Discord's
    # interaction deadline. All command results stay private to their caller.
    await interaction.response.defer(ephemeral=True)
    try:
        actor = await bot.link.resolve(str(interaction.user.id))
    except Exception:  # noqa: BLE001 — identity faults fail closed
        log.exception("feed_command deny rid=%s reason=link-unreachable", rid)
        await interaction.edit_original_response(content="⚠️ Identity service unavailable.")
        return None
    if not actor or not principals.is_at_least(actor, "reader"):
        await interaction.edit_original_response(
            content="🔗 A linked, authorized Google identity is required. Use `/login`."
        )
        return None
    actor = actor.strip().lower()
    if curator and (
        actor != settings.public_corpus_owner.strip().lower()
        or not principals.is_at_least(actor, "admin")
    ):
        log.warning("feed_command deny rid=%s reason=not-curator-admin", rid)
        await interaction.edit_original_response(
            content="⚠️ Only the public corpus owner with the admin tier can manage feeds."
        )
        return None
    log.info("feed_command allow rid=%s by=%s curator=%s", rid, actor, curator)
    return actor


async def _feed_reply(interaction: discord.Interaction, content: str) -> None:
    parts = list(render.chunks(content))
    await interaction.edit_original_response(
        content=parts[0], allowed_mentions=discord.AllowedMentions.none()
    )
    for part in parts[1:]:
        await interaction.followup.send(
            part, ephemeral=True, allowed_mentions=discord.AllowedMentions.none()
        )


class FeedsView(discord.ui.View):
    """One Enable/Remove button per registered feed; each click re-runs the curator gate."""

    def __init__(self, author_id: int, rows: list[dict[str, Any]]) -> None:
        super().__init__(timeout=300)
        self.author_id = author_id
        for row in rows[:12]:
            enabled = bool(row["enabled"])
            button = discord.ui.Button(
                label=f"{'Remove' if enabled else 'Enable'} {str(row['key'])[:60]}",
                style=discord.ButtonStyle.secondary if enabled else discord.ButtonStyle.success,
                custom_id=f"feed:{'off' if enabled else 'on'}:{row['key']}"[:100],
            )
            button.callback = self._handler(str(row["key"]), not enabled)
            self.add_item(button)

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        if interaction.user.id != self.author_id:
            await interaction.response.send_message(
                "Only the person who asked can use this.", ephemeral=True
            )
            return False
        return True

    def _handler(self, key: str, enabled: bool):
        async def callback(interaction: discord.Interaction) -> None:
            await _feed_transition(interaction, key, enabled)

        return callback


@feeds_group.command(
    name="list", description="Feeds, their state and health, with Enable/Remove buttons"
)
@app_commands.describe(source="Optional source key from the feed registry")
async def feed_list_cmd(interaction: discord.Interaction, source: str = "") -> None:
    rid = uuid.uuid4().hex[:12]
    if await _feed_identity(interaction, rid) is None:
        return
    try:
        content = feed_reports.source_list(source.strip().lower())
        rows = feeds.status(source.strip().lower())["sources"]
    except (ValueError, OSError, sqlite3.Error) as exc:
        log.warning("feed_list failed rid=%s error=%s", rid, type(exc).__name__)
        await _feed_reply(interaction, "⚠️ Unknown source or feed registry unavailable.")
        return
    view = FeedsView(interaction.user.id, rows) if rows else None
    parts = list(render.chunks(content))
    await interaction.edit_original_response(
        content=parts[0], allowed_mentions=discord.AllowedMentions.none(), view=view
    )
    for part in parts[1:]:
        await interaction.followup.send(
            part, ephemeral=True, allowed_mentions=discord.AllowedMentions.none()
        )


async def _feed_transition(interaction: discord.Interaction, source: str, enabled: bool) -> None:
    rid = uuid.uuid4().hex[:12]
    actor = await _feed_identity(interaction, rid, curator=True)
    if actor is None:
        return
    try:
        candidate = feeds.source_by_key(source.strip().lower())
        if candidate is None:
            raise ValueError("Unknown source; use /feeds list for its key.")
        changed = feeds.set_source_enabled(
            candidate.key, enabled, actor=actor, version=candidate.version
        )
    except (ValueError, PermissionError) as exc:
        await _feed_reply(interaction, f"⚠️ {exc}")
        return
    except (OSError, sqlite3.Error):
        log.exception("feed_transition failed rid=%s", rid)
        await _feed_reply(interaction, "⚠️ Feed registry unavailable; no change was confirmed.")
        return
    state = "enabled" if enabled else "removed from polling"
    content = f"**{feed_reports.text(candidate.name, 100)}** (`{candidate.key}`) is {state}."
    if not changed:
        content += " It was already in that state."
    if enabled:
        content += " The existing ingestion policy resumes on the next poll pass."
    else:
        content += (
            " Existing RAG documents and feed history are retained. "
            "An already accepted ingest job may finish. Restore from `/corpus feeds list`."
        )
    log.info(
        "feed_transition rid=%s by=%s source=%s enabled=%s changed=%s",
        rid,
        actor,
        candidate.key,
        enabled,
        changed,
    )
    await _feed_reply(interaction, content)


@feeds_group.command(
    name="summary", description="Daily security digest from cached feed descriptions and CVEs"
)
@app_commands.describe(
    day="Publication date YYYY-MM-DD; defaults to today in the selected timezone",
    timezone="IANA timezone, e.g. UTC or America/Los_Angeles (default UTC)",
    source="Optional source key; defaults to all enabled feeds",
    limit="Maximum entries to show (1-10)",
)
async def feed_summary_cmd(
    interaction: discord.Interaction,
    day: str = "",
    timezone: str = "UTC",
    source: str = "",
    limit: app_commands.Range[int, 1, 10] = 6,
) -> None:
    rid = uuid.uuid4().hex[:12]
    if await _feed_identity(interaction, rid) is None:
        return
    try:
        content = feed_reports.daily_summary(
            day=day.strip(), timezone=timezone.strip(), source=source.strip().lower(), limit=limit
        )
    except ValueError as exc:
        content = f"⚠️ {exc}"
    except (OSError, sqlite3.Error):
        log.exception("feed_summary failed rid=%s", rid)
        content = "⚠️ Feed registry unavailable; a digest could not be generated."
    await _feed_reply(interaction, content)


@feeds_group.command(name="add", description="Validate and admit a public corpus feed")
@app_commands.describe(
    key="Stable lowercase source key",
    name="Publisher name",
    url="Direct HTTPS RSS or Atom URL",
    kind="Feed format",
    auto_ingest="Automatically ingest new entries into the public corpus",
    revisit_hours="Hours between article correction checks (1-720)",
)
@app_commands.choices(
    kind=[app_commands.Choice(name=value.upper(), value=value) for value in ("rss", "atom")]
)
async def feed_add_cmd(
    interaction: discord.Interaction,
    key: str,
    name: str,
    url: str,
    kind: app_commands.Choice[str],
    auto_ingest: bool = False,
    revisit_hours: app_commands.Range[int, 1, 720] = 24,
) -> None:
    """Human control-plane admission; never reachable as a model tool."""
    rid = uuid.uuid4().hex[:12]
    owner = await _feed_identity(interaction, rid, curator=True)
    if owner is None:
        return
    candidate = feeds.Source(
        key.strip().lower(),
        name.strip(),
        url.strip(),
        kind.value,
        auto_ingest,
        owner=owner,
        revisit_hours=revisit_hours,
    )
    try:
        feeds.validate_source(candidate)
    except ValueError as exc:
        await _feed_reply(interaction, f"⚠️ {exc}")
        return

    try:
        minted = await bot.link.tokens(str(interaction.user.id), [tools.DOCLING_AUDIENCE], rid=rid)
        ctx = RequestContext(
            tokens=minted,
            google_email=owner,
            discord_id=str(interaction.user.id),
            channel_id=str(interaction.channel_id),
            thread_id=str(interaction.channel_id),
            is_admin=False,
            exec_preapproved=False,
            request_approval=_refuse_approval,
            emit_file=_discard_file,
            request_id=rid,
            tier=principals.tier_of(owner) or "reader",
        )
        with bind(ctx):
            fetched = await tools._docling.post(
                "/feeds/preview", json={"url": candidate.url}, timeout=FEED_PREVIEW_TIMEOUT
            )
            raise_with_detail(fetched)
            body = base64.b64decode(fetched.json()["content_base64"], validate=True)
            entries = feeds.preview(body, candidate)
            article_url = feeds.canonical_link(entries[0]["link"])
            article = await tools._docling.post(
                "/extract", json={"url": article_url, "max_chars": 500}
            )
            article.raise_for_status()
            if not article.json().get("found"):
                raise ValueError("the newest linked page failed the article admission gate")
        if (
            await bot.link.resolve(str(interaction.user.id))
        ) != owner or not principals.is_at_least(owner, "admin"):
            raise PermissionError("Curator identity or admin tier changed during validation.")
        feeds.add_source(candidate, actor=owner)
    except (httpx.HTTPError, LinkUnavailable):
        log.exception("feed_add failed rid=%s source=%s reason=service", rid, candidate.key)
        await interaction.edit_original_response(
            content="⚠️ The feed or article could not be validated through Docling."
        )
        return
    except (ValueError, KeyError, PermissionError) as exc:
        log.warning("feed_add refused rid=%s source=%s reason=%s", rid, candidate.key, exc)
        await interaction.edit_original_response(content=f"⚠️ Feed refused: {exc}")
        return
    log.info(
        "feed_add rid=%s by=%s source=%s kind=%s auto_ingest=%s",
        rid,
        owner,
        candidate.key,
        candidate.kind,
        candidate.auto_ingest,
    )
    await interaction.edit_original_response(
        content=(
            f"Added **{feed_reports.text(candidate.name, 100)}** as `{candidate.key}` ({candidate.kind}, "
            f"{'auto-ingest' if candidate.auto_ingest else 'staging-only'}, "
            f"revisit every {candidate.revisit_hours}h). "
            f"Validated {len(entries)} feed entries and the newest linked article."
        )
    )


@account_group.command(
    name="login", description="Connect your Discord account to your Google identity"
)
async def link_cmd(interaction: discord.Interaction) -> None:
    # From a DM as from the server: the same link ceremony the Finish setup button runs.
    await _send_link(interaction, allow_dm=True)


class OnboardingView(discord.ui.View):
    """A persistent entry point; every click links only the clicking member."""

    def __init__(self) -> None:
        super().__init__(timeout=None)

    @discord.ui.button(
        label="Get started",
        style=discord.ButtonStyle.primary,
        custom_id="vulkan:onboarding:link:v1",
        emoji="🔗",
    )
    async def finish_setup(
        self, interaction: discord.Interaction, button: discord.ui.Button
    ) -> None:
        await _send_link(interaction, allow_dm=True)


async def _send_link(interaction: discord.Interaction, *, allow_dm: bool = False) -> None:
    # Acknowledge before membership/API calls so slow responses don't time out.
    await interaction.response.defer(ephemeral=True, thinking=True)
    if interaction.guild is None or str(interaction.guild.id) != settings.guild_id:
        if interaction.guild is not None or not allow_dm:
            await interaction.edit_original_response(
                content="Not available here. Use Get started in the server."
            )
            return
        guild = bot.get_guild(int(settings.guild_id))
        try:
            member = await guild.fetch_member(interaction.user.id) if guild else None
        except discord.HTTPException:
            member = None
        if member is None:
            await interaction.edit_original_response(
                content="Join the configured Discord server before linking."
            )
            return

    # An invited person sets up on the onboarding page; everyone else (a re-link, a
    # deployment without the page) gets the single-use link directly.
    page = await _invite_page(interaction.user)
    if page:
        await _setup_event(str(interaction.user.id), "setup_requested")
        await interaction.edit_original_response(
            content=(
                f"Press **{PAGE_BUTTON}** to connect your Google account. The link is yours "
                f"alone; never share it. It works until <t:{page[1]}:f>."
            ),
            view=_setup_link_view(page[0], PAGE_BUTTON),
        )
        return

    tag = f"{interaction.user.display_name} (@{interaction.user.name})"
    try:
        url, expires_at = await bot.link.mint_link(str(interaction.user.id), tag)
    except LinkUnavailable as exc:
        await interaction.edit_original_response(content=f"⚠️ {exc}")
        return
    except Exception:  # noqa: BLE001
        log.exception("mint_link failed")
        await interaction.edit_original_response(content="⚠️ Identity service unavailable.")
        return

    await _setup_event(str(interaction.user.id), "setup_requested")
    view = _setup_link_view(url)

    embed = discord.Embed(
        title="Connect your Google identity",
        description=(
            "This binds **this Discord account** to **your Google account**, so the "
            "bot can act on your behalf and the corpus can record who ingested what.\n\n"
            "You'll be asked to approve **name, email and profile picture**."
        ),
        colour=0x4285F4,
    )
    embed.add_field(
        name="Complete setup in your browser",
        value="Press **Get started**. Sign in with Google, then choose **Biometrics** "
        "(Touch ID, Face ID, Windows Hello or phone screen lock), a security key, or "
        "**Authenticator application** for the second factor. With the authenticator app "
        "on the same phone, copy the manual setup key into it. If enrollment leaves "
        "you in the Cloudflare launcher, reopen this same link. "
        "If your admin invited your Google address, the link completes as soon as you "
        "sign in; otherwise check the accounts shown and press **Confirm link**.",
        inline=False,
    )
    embed.add_field(
        name="Need a fresh link?",
        value="Use **Get started** in the server or run `/login` there. "
        "The setup button also works in this bot's DMs. "
        "Contact an admin if you cannot access your authenticator.",
        inline=False,
    )
    embed.set_footer(text=f"This link expires in {_link_lifetime(expires_at)}. Never share it.")

    await interaction.edit_original_response(embed=embed, view=view)


DEAUTH_RETENTION = (
    "\n\n**Sign-out does not delete** your Cloudflare user record, enrolled MFA methods, "
    "or saved passkeys. To remove an MFA registration, open **Manage sign-in methods**, "
    "sign in again, then choose **Account → MFA devices → Remove MFA device**. Cloudflare may require your "
    "existing MFA method; contact the owner if you cannot verify. "
    "This can affect other apps in this Cloudflare organization. "
    "After removing the registration, delete its saved passkey from your device or "
    "password manager (such as Dashlane), or its code entry from your authenticator app. "
    "Fingerprint/face data stays on your device; Titus and Cloudflare do not receive it. "
    "For Cloudflare user-record or Titus account/data deletion, contact the owner."
)


def _mfa_management_view() -> discord.ui.View:
    view = discord.ui.View(timeout=None)
    view.add_item(
        discord.ui.Button(
            label="Manage sign-in methods",
            style=discord.ButtonStyle.link,
            url=urljoin(settings.access_launcher_url, "/"),
        )
    )
    return view


@account_group.command(
    name="logout",
    description="Sign out of Titus and Cloudflare; keep your role, data and MFA methods",
)
async def deauth_cmd(interaction: discord.Interaction) -> None:
    await interaction.response.defer(ephemeral=True)
    discord_id = str(interaction.user.id)
    try:
        result = await bot.link.deauth(discord_id)
    except Exception as exc:  # noqa: BLE001 -- fails closed: unconfirmed sign-out still cancels work
        log.warning("deauth unconfirmed discord_id=%s err=%s", discord_id, exc.__class__.__name__)
        await active_sessions.cancel_user(discord_id)
        await interaction.followup.send(
            "🔐 Sign-out could not be confirmed. Active bot work was cancelled. "
            "Retry `/logout` in the server; contact the owner if it continues to fail."
            + DEAUTH_RETENTION,
            ephemeral=True,
            view=_mfa_management_view(),
        )
        return
    await active_sessions.cancel_user(discord_id)
    if result["local"] == "not_linked":
        message = "🔐 No linked identity or previous sign-out request was found."
    else:
        message = (
            "🔐 Discord unlinked; previously issued BeepBoop user/service tokens revoked. "
            "Active bot work cancelled; affected sandbox workers are being stopped. "
            "Already accepted ingestion jobs continue; use `/ingest_cancel` to cancel them. "
        )
        message += (
            "Cloudflare Access confirmed session revocation. "
            if result["cloudflare"] == "complete"
            else "Cloudflare Access logout is PENDING and will retry automatically. "
            "The owner must check the logout API credential/service; sign-out is incomplete. "
        )
        message += (
            "Your role and saved data remain. Use `/login` in the server after sign-out completes."
        )
    await interaction.followup.send(
        message + DEAUTH_RETENTION, ephemeral=True, view=_mfa_management_view()
    )


@corpus_group.command(name="cancel", description="Cancel an accepted ingestion job you submitted")
@app_commands.describe(job_id="Ingestion job ID; use the same shared channel or private DM scope")
async def ingest_cancel_cmd(interaction: discord.Interaction, job_id: str):
    from .data_commands import identity as command_identity, reply

    try:
        ctx = await command_identity(interaction)
        if not re.fullmatch(r"[0-9a-f]{32}", job_id):
            raise ValueError("Expected a 32-character ingestion job ID.")
        with bind(ctx):
            response = await tools._docling.delete(f"/jobs/{job_id}")
        if response.status_code != 200:
            await reply(
                interaction, "Cancellation refused: check the job ID, workspace, and job ownership."
            )
            return
        result = response.json()
        await reply(
            interaction,
            "Cancellation recorded. Parsing may finish its current stage; no new indexing stage will start."
            if result["cancel_requested"]
            else "This job is already terminal; existing indexed data remains.",
        )
    except (ValueError, PermissionError, Denied, httpx.HTTPError, LinkUnavailable) as exc:
        await reply(interaction, f"Ingestion cancellation unavailable: {type(exc).__name__}")


@account_group.command(name="status", description="Show your link status and what this bot can do")
async def status_cmd(interaction: discord.Interaction) -> None:
    binding = await bot.link.resolve_profile(str(interaction.user.id))
    email = (binding or {}).get("google_email")
    who = (binding or {}).get("given_name") or ""
    lines = [
        f"**Identity:** {'`' + email + '`' if email else 'not linked — run `/login`'}"
        + (f"  — {who}" if who else ""),
        f"**Authorized:** {'yes' if email and is_authorized(email) else 'no'}",
        f"**Model:** `{settings.model}` (effort: {settings.effort})",
        f"**Sandbox:** {'available' if settings.ds_kernel_url else 'not deployed'}",
        f"**Code runs without approval here:** "
        f"{'yes' if str(interaction.channel_id) in channels.exec_allowed() else 'no'}",
    ]
    await interaction.response.send_message("\n".join(lines), ephemeral=True)


@account_group.command(
    name="session", description="Invite or remove a Python session participant (owner only)"
)
@app_commands.describe(
    user="Linked Discord user", remove="Remove access and stop the current kernel"
)
async def session_member_cmd(
    interaction: discord.Interaction, user: discord.Member, remove: bool = False
):
    if (
        interaction.guild is None
        or str(interaction.guild.id) != settings.guild_id
        or not isinstance(interaction.channel, discord.Thread)
        or _root_channel_id(interaction.channel) not in channels.allowed()
    ):
        await interaction.response.send_message(
            "Use this in an allowed research thread.", ephemeral=True
        )
        return
    await interaction.response.defer(ephemeral=True)
    try:
        target = await bot.link.resolve(str(user.id))
        if not target:
            await interaction.edit_original_response(content="That user must run /login first.")
            return
        bundle = await bot.link.task_bundle(
            str(interaction.user.id),
            capabilities=["session.manage"],
            operations=["session.manage"],
            session=str(interaction.channel_id),
        )
        async with httpx.AsyncClient(
            timeout=30, verify=project_tls.verify(settings.ds_kernel_url)
        ) as client:
            r = await client.request(
                "DELETE" if remove else "PUT",
                f"{settings.ds_kernel_url}/sessions/{interaction.channel_id}/members",
                headers={
                    "Authorization": "Bearer " + bundle["grants"]["session"],
                    "X-Service-Token": await workload_identity.service_token(
                        "ds-kernel", settings.ds_task_actor_token
                    ),
                },
                json={"email": target},
            )
        if r.status_code != 200:
            await interaction.edit_original_response(
                content="Membership change refused. Only the session owner may invite registered operators or remove participants; create a session first."
            )
            return
        text = (
            "Access removed; the current Python kernel was stopped."
            if remove
            else "Participant invited to this Python session."
        )
        await interaction.edit_original_response(content=text)
    except (httpx.HTTPError, LinkUnavailable):
        await interaction.edit_original_response(
            content="Identity or sandbox service unavailable; membership change could not be confirmed."
        )


# Register after gateway definitions to avoid a circular import at startup.
@command_policy.tiered("public")
@bot.tree.command(name="help", description="Show commands available for your current access tier")
async def help_cmd(interaction: discord.Interaction):
    await interaction.response.defer(ephemeral=True)
    email = await bot.link.resolve(str(interaction.user.id))
    tier = principals.tier_of(email) if email else None
    await interaction.edit_original_response(
        content=command_help(tier, owner=email == settings.public_corpus_owner.strip().lower())
    )


from . import data_commands

data_commands.install(bot)

from . import privacy_commands

privacy_commands.install(bot)

from . import resource_commands

resource_commands.install(bot)

from . import corpus_commands

corpus_commands.install(bot)

from . import ticket_commands

ticket_commands.install(bot)

from . import approval_commands

approval_commands.install(bot)

from . import rule_commands

rule_commands.install(bot)

from . import key_commands, preference_commands

preference_commands.install(bot)
key_commands.install(bot)
