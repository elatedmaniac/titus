"""/onboard, /onboard_status and /offboard: admin-only, invite before role, nothing leaks publicly."""

import re
import time
import unittest
from contextlib import ExitStack
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, Mock, patch

import discord

from app import bot as gateway
from app.config import settings
from app.identity import LinkUnavailable

ADMIN, FRIEND = "owner@example.com", "friend@example.com"
# A link the identity service says lives a day from now (the compose default).
LINK_EXPIRES = int(time.time()) + 86400
ROLE_ID = 555


def member(uid, roles=()):
    m = Mock(spec=discord.Member)
    m.id, m.bot, m.roles = uid, False, list(roles)
    m.mention, m.display_name = f"<@{uid}>", f"user{uid}"
    m.name = f"user{uid}"
    m.add_roles, m.remove_roles, m.send = AsyncMock(), AsyncMock(), AsyncMock()
    return m


def interaction(role):
    return NS(
        guild=NS(id=int(settings.guild_id), get_role=lambda rid: role if rid == ROLE_ID else None),
        channel=NS(id=1, send=AsyncMock()),
        user=member(1),
        response=NS(defer=AsyncMock(), send_message=AsyncMock()),
        edit_original_response=AsyncMock(),
    )


def forbidden():
    return discord.Forbidden(NS(status=403, reason="Forbidden"), "Missing Permissions")


def named_commands(text):
    """Every `/group sub` the text tells someone to run, each checked to be registered now."""
    import re

    from app.command_groups import admin_group, account_group, corpus_group, data_group

    groups = {g.name: g for g in (admin_group, account_group, corpus_group, data_group)}
    found = re.findall(r"/([a-z-]+) ([a-z-]+)", text)
    for group, sub in found:
        assert group in groups and sub in {c.name for c in groups[group].commands}, (group, sub)
    return found


class Onboard(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(settings, "required_role", str(ROLE_ID)))
        self.calls = []

        async def resolve(discord_id):
            return ADMIN if discord_id == "1" else self.linked

        async def invite(discord_id, tier, **kw):
            self.calls.append(("invite", discord_id, tier))
            return {
                "invitation_id": "a" * 32,
                "discord_id": discord_id,
                "status": "valid",
                "tier": tier,
                "guild_id": settings.guild_id,
                "channel_id": "1",
                "created_at": 1_799_827_200,
                "expires_at": 1_800_000_000,
            }

        self.linked = None
        self.link = NS(
            onboarding_event=AsyncMock(),
            mint_link=AsyncMock(
                return_value=("https://link.example.com/link?t=private-test-token", LINK_EXPIRES)
            ),
            # No onboarding page unless a test gives one: the direct link is the fallback.
            invite_page=AsyncMock(return_value=None),
            resolve=AsyncMock(side_effect=resolve),
            tokens=AsyncMock(return_value={"discord-link": "tok"}),
            invite=AsyncMock(side_effect=invite),
            invitation=AsyncMock(
                return_value={
                    "invitation_id": "b" * 32,
                    "status": "used",
                    "guild_id": settings.guild_id,
                    "channel_id": "1",
                    "created_at": 1_799_827_200,
                    "expires_at": 1_800_000_000,
                    "consumed_email": FRIEND,
                    "tier": "reader",
                    "invited_by": ADMIN,
                }
            ),
            onboarding_history=AsyncMock(return_value={"events": [], "latest_attempt": None}),
            offboard=AsyncMock(
                return_value={"email": FRIEND, "removed": True, "cloudflare": "complete"}
            ),
        )
        self.stack.enter_context(patch.object(gateway.bot, "link", self.link))
        self.tiers = {ADMIN: "admin"}
        self.stack.enter_context(
            patch.object(
                gateway.principals, "is_at_least", lambda e, t: self.tiers.get(e) == "admin"
            )
        )
        self.stack.enter_context(patch.object(gateway, "is_authorized", lambda e: e in self.tiers))
        self.role = NS(id=ROLE_ID, name="Invocation")

    def texts(self, inter):
        return [c.kwargs.get("content", "") for c in inter.edit_original_response.await_args_list]

    async def test_setup_button_uses_clicking_identity_and_keeps_link_private(self):
        inter = interaction(self.role)
        inter.user = member(42)
        view = gateway.OnboardingView()
        self.assertTrue(view.is_persistent())
        button = next(b for b in view.children if b.custom_id)
        await button.callback(inter)
        self.assertEqual(self.link.mint_link.call_args.args[0], "42")
        inter.response.defer.assert_awaited_once_with(ephemeral=True, thinking=True)
        inter.channel.send.assert_not_called()
        private_view = inter.edit_original_response.call_args.kwargs["view"]
        self.assertIn(self.link.mint_link.return_value[0], [b.url for b in private_view.children])

    async def test_setup_button_in_dm_checks_current_server_membership(self):
        inter = interaction(self.role)
        inter.guild = None
        guild = NS(fetch_member=AsyncMock(return_value=member(1)))
        with patch.object(gateway.bot, "get_guild", return_value=guild):
            await gateway._send_link(inter, allow_dm=True)
        guild.fetch_member.assert_awaited_once_with(inter.user.id)
        self.link.mint_link.assert_awaited_once()

    async def test_setup_button_refuses_nonmember_and_wrong_server(self):
        inter = interaction(self.role)
        inter.guild = None
        guild = NS(fetch_member=AsyncMock(side_effect=forbidden()))
        with patch.object(gateway.bot, "get_guild", return_value=guild):
            await gateway._send_link(inter, allow_dm=True)
        self.link.mint_link.assert_not_called()
        self.assertIn("Join", self.texts(inter)[-1])
        inter.guild = NS(id=0)
        await gateway._send_link(inter, allow_dm=True)
        self.link.mint_link.assert_not_called()

    async def test_link_command_acknowledges_before_requesting_private_url(self):
        inter = interaction(self.role)

        async def mint(*args):
            inter.response.defer.assert_awaited_once()
            return "https://link.example.com/link?t=private-test-token", LINK_EXPIRES

        self.link.mint_link.side_effect = mint
        await gateway.link_cmd.callback(inter)
        # The footer states the lifetime the identity service returned, not a fixed hour.
        self.assertIn(
            "24 hours", inter.edit_original_response.call_args.kwargs["embed"].footer.text
        )

    async def test_link_refusal_is_private_and_has_no_url(self):
        inter = interaction(self.role)
        self.link.mint_link.side_effect = LinkUnavailable("Too many attempts")
        await gateway._send_link(inter)
        self.assertIn("Too many attempts", self.texts(inter)[-1])
        self.assertNotIn("view", inter.edit_original_response.call_args.kwargs)

    async def test_unlinked_message_offers_setup_button(self):
        msg = NS(author=NS(bot=False), content="help", channel=NS(), reply=AsyncMock())
        with (
            patch.object(gateway, "_mentions_bot", return_value=True),
            patch.object(
                gateway,
                "gate",
                AsyncMock(side_effect=gateway.Denied("not linked", link_needed=True)),
            ),
        ):
            await gateway.on_message(msg)
        self.assertTrue(msg.reply.call_args.kwargs["view"].is_persistent())

    async def test_command_help_replies_without_model_or_research_thread(self):
        msg = NS(
            author=NS(bot=False),
            content="help",
            channel=NS(),
            reply=AsyncMock(),
            create_thread=AsyncMock(),
        )
        with (
            patch.object(gateway, "_mentions_bot", return_value=True),
            patch.object(gateway, "_strip_mention", return_value=" Help "),
            patch.object(
                gateway, "gate", AsyncMock(return_value=NS(tier="reader", google_email=FRIEND))
            ) as gate,
            patch.object(gateway.agent, "run", AsyncMock()) as run,
        ):
            await gateway.on_message(msg)
        gate.assert_awaited_once()
        msg.reply.assert_awaited_once_with(gateway.command_help("reader"), mention_author=False)
        run.assert_not_called()
        msg.create_thread.assert_not_called()

    async def test_command_help_preserves_access_denial(self):
        msg = NS(author=NS(bot=False), content="help", channel=NS(), reply=AsyncMock())
        with (
            patch.object(gateway, "_mentions_bot", return_value=True),
            patch.object(gateway, "gate", AsyncMock(side_effect=gateway.Denied("denied"))),
            patch.object(gateway.agent, "run", AsyncMock()) as run,
        ):
            await gateway.on_message(msg)
        msg.reply.assert_awaited_once_with("denied", mention_author=False)
        run.assert_not_called()

    def test_help_examples_are_registered_commands(self):
        names = {command.qualified_name for command in gateway.bot.tree.walk_commands()}
        examples = set(
            re.findall(r"`/([a-z_]+(?: [a-z_]+)?)`", gateway.command_help("admin", owner=True))
        )
        self.assertTrue(examples)
        self.assertFalse(examples - names)

    async def test_non_admin_is_refused_without_side_effects(self):
        self.tiers = {}
        inter, friend = interaction(self.role), member(42)
        await gateway.onboard_cmd.callback(inter, friend, None)
        self.assertIn("Only admins", self.texts(inter)[-1])
        self.link.invite.assert_not_called()
        friend.add_roles.assert_not_called()
        inter.channel.send.assert_not_called()

    async def test_success_invites_before_role_and_delivers_only_privately(self):
        inter, friend = interaction(self.role), member(42)
        order = []
        self.link.invite.side_effect = lambda *a, **k: (
            order.append("invite")
            or {
                "invitation_id": "a" * 32,
                "status": "valid",
                "tier": "reader",
                "guild_id": settings.guild_id,
                "channel_id": "1",
                "created_at": 1,
                "expires_at": 1_800_000_000,
            }
        )
        friend.add_roles.side_effect = lambda *a, **k: order.append("role")
        await gateway.onboard_cmd.callback(inter, friend, None)
        self.assertEqual(order, ["invite", "role"])
        self.assertEqual(self.link.invite.call_args.args[1], "reader")
        self.assertEqual(self.link.invite.call_args.kwargs["guild_id"], settings.guild_id)
        self.assertEqual(self.link.invite.call_args.kwargs["channel_id"], "1")
        reason = friend.add_roles.call_args.kwargs["reason"]
        self.assertIn(ADMIN, reason)
        self.assertIn("rid=", reason)
        inter.channel.send.assert_not_called()
        inter.response.defer.assert_awaited_once_with(ephemeral=True, thinking=True)
        dm = friend.send.call_args
        self.assertIn("private setup link", dm.args[0])
        self.assertIn("manual setup key", dm.args[0])
        buttons = dm.kwargs["view"].children
        self.assertEqual(len(buttons), 1)
        self.assertEqual(buttons[0].label, "Get started")
        self.assertEqual(buttons[0].url, self.link.mint_link.return_value[0])
        self.link.mint_link.assert_awaited_once_with("42", "user42 (@user42)")
        self.link.onboarding_event.assert_awaited_once_with("42", "dm_delivered")
        for text in [friend.send.call_args.args[0], *self.texts(inter)]:
            self.assertNotIn("/link?t=", text)
        self.assertNotIn(
            self.link.mint_link.return_value[0], str(inter.edit_original_response.call_args)
        )
        self.assertIn("Invited", self.texts(inter)[-1])
        self.assertIn("Invitation ID", self.texts(inter)[-1])
        self.assertIn("VALID · UNUSED", self.texts(inter)[-1])
        self.assertIn("DM SENT", self.texts(inter)[-1])

    async def test_invitation_dm_carries_the_onboarding_page_and_no_direct_link(self):
        inter, friend = interaction(self.role), member(42)
        page = "https://onboarding.example.com/i/private-page-secret"
        self.link.invite_page.return_value = (page, 1_800_000_000)
        await gateway.onboard_cmd.callback(inter, friend, None, "friend@example.com")
        self.link.invite_page.assert_awaited_once_with("42", "user42 (@user42)")
        # The page starts the Google link itself; the bot mints none.
        self.link.mint_link.assert_not_awaited()
        dm = friend.send.call_args
        self.assertIn("**reader**", dm.args[0])
        self.assertIn("<t:1800000000:f>", dm.args[0])
        # The setup instructions live on the page, not in Discord.
        for moved in ("Biometrics", "manual setup key", "Confirm link"):
            self.assertNotIn(moved, dm.args[0])
        (button,) = dm.kwargs["view"].children
        self.assertEqual((button.label, button.url), (gateway.PAGE_BUTTON, page))
        # The secret is in the button only: not in the DM text, not in the admin's receipt.
        self.assertNotIn("private-page-secret", dm.args[0])
        self.assertNotIn("private-page-secret", str(inter.edit_original_response.call_args))
        self.link.onboarding_event.assert_awaited_once_with("42", "dm_delivered")
        inter.channel.send.assert_not_called()

    async def test_login_gives_an_invited_person_the_page_and_others_the_direct_link(self):
        inter = interaction(self.role)
        inter.user = member(42)
        page = "https://onboarding.example.com/i/private-page-secret"
        self.link.invite_page.return_value = (page, 1_800_000_000)
        await gateway.link_cmd.callback(inter)
        self.link.mint_link.assert_not_awaited()
        sent = inter.edit_original_response.call_args.kwargs
        self.assertEqual([b.url for b in sent["view"].children], [page])
        self.assertNotIn("private-page-secret", sent["content"])
        inter.response.defer.assert_awaited_once_with(ephemeral=True, thinking=True)

        # No live invitation (a re-link): the single-use link, as before.
        again = interaction(self.role)
        again.user = member(42)
        self.link.invite_page.return_value = None
        await gateway.link_cmd.callback(again)
        self.link.mint_link.assert_awaited_once()

    async def test_page_failure_falls_back_to_the_direct_link(self):
        inter, friend = interaction(self.role), member(42)
        self.link.invite_page.side_effect = RuntimeError("identity down")
        await gateway.onboard_cmd.callback(inter, friend, None)
        self.link.mint_link.assert_awaited_once()
        self.assertEqual(
            friend.send.call_args.kwargs["view"].children[0].url,
            self.link.mint_link.return_value[0],
        )

    async def test_invited_address_reaches_identity_dm_and_receipt(self):
        inter, friend = interaction(self.role), member(42)
        self.link.invite.side_effect = lambda *a, **k: {
            "invitation_id": "a" * 32,
            "status": "valid",
            "tier": "reader",
            "email": k.get("email"),
            "guild_id": settings.guild_id,
            "channel_id": "1",
            "created_at": 1,
            "expires_at": 1_800_000_000,
        }
        await gateway.onboard_cmd.callback(inter, friend, None, " Friend@Example.com ")
        # Lowercased and trimmed before it leaves the bot; the service validates again.
        self.assertEqual(self.link.invite.call_args.kwargs["email"], "friend@example.com")
        dm = friend.send.call_args.args[0]
        self.assertIn("as **friend@example.com**", dm)
        self.assertIn("links as soon as you sign in", dm)
        self.assertNotIn("Confirm link", dm)
        self.assertIn("friend@example.com", self.texts(inter)[-1])
        # Nothing about the invitee's address is posted where others can read it.
        inter.channel.send.assert_not_called()

    async def test_invitation_without_address_keeps_the_confirmation_step(self):
        inter, friend = interaction(self.role), member(42)
        await gateway.onboard_cmd.callback(inter, friend, None)
        self.assertEqual(self.link.invite.call_args.kwargs["email"], "")
        self.assertIn("Confirm link", friend.send.call_args.args[0])
        self.assertIn("browser asks to confirm", self.texts(inter)[-1])

    async def test_malformed_address_is_refused_before_any_side_effect(self):
        inter, friend = interaction(self.role), member(42)
        await gateway.onboard_cmd.callback(inter, friend, None, "friend at example")
        self.link.invite.assert_not_called()
        friend.add_roles.assert_not_called()
        friend.send.assert_not_called()
        self.assertIn("does not look like a Google address", self.texts(inter)[-1])

    async def test_failed_dm_keeps_token_private_and_records_fallback(self):
        inter, friend = interaction(self.role), member(42)
        friend.send.side_effect = forbidden()
        await gateway.onboard_cmd.callback(inter, friend, None)
        self.link.onboarding_event.assert_awaited_once_with("42", "dm_unavailable")
        inter.channel.send.assert_not_called()
        inter.response.defer.assert_awaited_once_with(ephemeral=True, thinking=True)
        self.assertNotIn(
            self.link.mint_link.return_value[0], str(inter.edit_original_response.call_args)
        )
        self.assertIn("run `/login`", self.texts(inter)[-1])
        self.assertIn("DM blocked", self.texts(inter)[-1])

    async def test_activity_failure_does_not_hide_successful_delivery(self):
        self.link.onboarding_event.side_effect = RuntimeError("unavailable")
        inter, friend = interaction(self.role), member(42)
        await gateway.onboard_cmd.callback(inter, friend, None)
        self.assertIn("DM sent", self.texts(inter)[-1])
        self.assertIn("could not record delivery", self.texts(inter)[-1])

    async def test_invitation_names_the_admin_to_notify(self):
        inter, friend = interaction(self.role), member(42)
        await gateway.onboard_cmd.callback(inter, friend, None)
        self.assertEqual(self.link.invite.call_args.kwargs["notify"], "1")
        self.assertIn("48 hours", friend.send.call_args.args[0])

    async def test_redemption_dms_the_admin_with_the_linked_email(self):
        admin = member(1)
        self.link.invitation_noticed = AsyncMock()
        item = {
            "discord_id": "42",
            "consumed_email": FRIEND,
            "tier": "reader",
            "notify_discord_id": "1",
        }
        with patch.object(gateway.bot, "fetch_user", AsyncMock(return_value=admin)):
            await gateway.bot._announce_redemption(item)
        text = admin.send.call_args.args[0]
        self.assertIn(FRIEND, text)
        self.assertEqual(named_commands(text), [("admin", "offboard")])  # a registered command
        self.link.invitation_noticed.assert_awaited_once_with("42")

    async def test_closed_dm_is_still_acknowledged(self):
        admin = member(1)
        admin.send.side_effect = forbidden()
        self.link.invitation_noticed = AsyncMock()
        item = {
            "discord_id": "42",
            "consumed_email": FRIEND,
            "tier": "reader",
            "notify_discord_id": "1",
        }
        with patch.object(gateway.bot, "fetch_user", AsyncMock(return_value=admin)):
            await gateway.bot._announce_redemption(item)
        self.link.invitation_noticed.assert_awaited_once_with("42")

    async def test_already_rostered_member_is_pointed_at_tier(self):
        self.linked, self.tiers[FRIEND] = FRIEND, "reader"
        inter, friend = interaction(self.role), member(42)
        await gateway.onboard_cmd.callback(inter, friend, None)
        self.assertEqual(named_commands(self.texts(inter)[-1]), [("admin", "tier")])
        self.link.invite.assert_not_called()

    async def test_refused_invitation_grants_no_role(self):
        self.link.invite.side_effect = LinkUnavailable("Already linked and on the roster")
        inter, friend = interaction(self.role), member(42)
        await gateway.onboard_cmd.callback(inter, friend, None)
        friend.add_roles.assert_not_called()
        self.assertIn("Already linked", self.texts(inter)[-1])

    async def test_missing_manage_roles_is_explained_and_dm_failure_tolerated(self):
        inter, friend = interaction(self.role), member(42)
        friend.add_roles.side_effect = forbidden()
        friend.send.side_effect = forbidden()
        await gateway.onboard_cmd.callback(inter, friend, None)
        summary = self.texts(inter)[-1]
        self.assertIn("Manage Roles", summary)
        self.assertIn("DM blocked", summary)
        self.assertIn("Invited", summary)

    async def test_status_shows_bound_email(self):
        inter = interaction(self.role)
        self.linked = FRIEND
        await gateway.onboard_status_cmd.callback(inter, member(42))
        self.assertIn(FRIEND, self.texts(inter)[-1])
        self.assertIn("used", self.texts(inter)[-1])
        self.assertEqual(self.link.onboarding_history.call_args.kwargs["token"], "tok")
        inter.response.defer.assert_awaited_once_with(ephemeral=True)

    async def test_status_reports_missing_completion_without_inventing_mfa_failure(self):
        self.link.onboarding_history.return_value = {
            "latest_attempt": {"id": "a" * 16, "outcome": "completion not observed"},
            "events": [
                {"at": 1800000000, "action": "link_issued", "attempt_id": "a" * 16, "detail": None}
            ],
        }
        inter = interaction(self.role)
        await gateway.onboard_status_cmd.callback(inter, member(42))
        embed = inter.edit_original_response.call_args.kwargs["embed"]
        self.assertIn("completion not observed", embed.description)
        self.assertIn("Link issued", embed.description)
        self.assertIn("outside this history", embed.footer.text)

    async def test_status_non_admin_never_requests_history(self):
        self.tiers = {}
        await gateway.onboard_status_cmd.callback(interaction(self.role), member(42))
        self.link.onboarding_history.assert_not_called()

    def test_history_embed_bounds_and_escapes_untrusted_detail(self):
        event = {
            "at": 1800000000,
            "action": "refuse",
            "attempt_id": "b" * 16,
            "detail": "**bad**\n" * 200,
        }
        embed = gateway._onboarding_history_embed({"events": [event] * 30, "latest_attempt": None})
        self.assertLess(len(embed.description), 4096)
        self.assertEqual(embed.description.count("Link refused"), 8)
        self.assertNotIn("**bad**", embed.description)

    async def test_full_cleanup_is_refused_for_nonowner_before_confirmation(self):
        inter = interaction(self.role)
        with patch.object(settings, "public_corpus_owner", "other-owner@example.com"):
            await gateway.offboard_cmd.callback(inter, member(42), remove_identity=True)
        self.link.offboard.assert_not_called()
        self.assertIn("Only the owner", self.texts(inter)[-1])

    async def test_full_cleanup_confirmation_can_be_cancelled(self):
        inter = interaction(self.role)
        inter.original_response = AsyncMock()
        view = NS(result=False, wait=AsyncMock())
        with (
            patch.object(settings, "public_corpus_owner", ADMIN),
            patch.object(gateway, "ApprovalView", return_value=view),
        ):
            await gateway.offboard_cmd.callback(inter, member(42), remove_identity=True)
        self.link.offboard.assert_not_called()
        self.assertIn("No change", self.texts(inter)[-1])

    async def test_offboard_removes_access_then_role(self):
        inter, friend = interaction(self.role), member(42, roles=[self.role])
        with patch.object(gateway.active_sessions, "cancel_user", AsyncMock()) as cancel:
            await gateway.offboard_cmd.callback(inter, friend)
            cancel.assert_awaited_once_with("42")
        self.link.offboard.assert_awaited_once()
        friend.remove_roles.assert_awaited_once()
        self.assertIn(FRIEND, self.texts(inter)[-1])

    async def test_offboard_refusal_keeps_role(self):
        self.link.offboard.side_effect = LinkUnavailable("Refusing to offboard an admin")
        inter, friend = interaction(self.role), member(42, roles=[self.role])
        await gateway.offboard_cmd.callback(inter, friend)
        friend.remove_roles.assert_not_called()
        self.assertIn("Refusing", self.texts(inter)[-1])


result = unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Onboard))
failures = len(result.errors) + len(result.failures)
print(f"{result.testsRun - failures} passed, {failures} failed")
raise SystemExit(bool(failures))
