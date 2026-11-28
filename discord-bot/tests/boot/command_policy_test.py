"""Menus are tier-scoped; forged/stale Discord roles never authorize dispatch."""

from _check import check_true, expect, summary  # noqa: E402

import asyncio
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

import discord

from app import bot as gateway, command_policy as policy
from app.command_permissions import plan
from app.command_help import command_help
from app.config import settings
from app.context import bind


async def main():
    public = {"help", "account"}
    # A person's own preferences and API keys need a linked identity.
    reader = public | {"prefs", "keys"}
    operator = reader | {"data", "resources", "corpus", "ticket", "goal", "approvals"}
    admin = operator | {"admin", "rules"}  # proposed rules are approved by admins only
    for tier, is_owner, expected in (
        (None, False, public),
        ("reader", False, reader),
        ("operator", False, operator),
        ("admin", False, admin),
        ("admin", True, admin),
    ):
        expect(
            {name for name in policy.MINIMUM if policy.allowed(name, tier, is_owner)} == expected
        )
    expect(not policy.allowed("unregistered", "admin", True))
    # Stricter subcommands: logout needs a tier, sessions an operator, feeds and quarantine
    # the curator, owner steps under /admin the curator too.
    expect(policy.allowed("account", None, sub="login"))
    expect(not policy.allowed("account", None, sub="logout"))
    expect(policy.allowed("account", "reader", sub="logout"))
    expect(not policy.allowed("account", "reader", sub="session"))
    expect(policy.allowed("account", "operator", sub="session"))
    expect(policy.allowed("corpus", "operator", sub="upload"))
    expect(not policy.allowed("corpus", "operator", sub="feeds"))
    expect(not policy.allowed("corpus", "admin", False, sub="quarantine"))
    expect(policy.allowed("corpus", "admin", True, sub="quarantine"))
    expect(policy.allowed("admin", "admin", False, sub="tier"))
    expect(not policy.allowed("admin", "admin", False, sub="providers-enable"))
    expect(policy.allowed("admin", "admin", True, sub="privacy-approve"))
    expect(
        policy.subcommand_of({"name": "account", "options": [{"type": 1, "name": "logout"}]})
        == "logout"
    )
    expect(
        policy.subcommand_of(
            {"name": "corpus", "options": [{"type": 2, "name": "feeds", "options": []}]}
        )
        == "feeds"
    )
    expect(policy.subcommand_of({"name": "help"}) is None)
    expect("/admin" not in command_help("reader"))
    expect("/corpus feeds" not in command_help("admin"))
    expect("/corpus feeds" in command_help("admin", owner=True))
    expect("/account privacy request" in command_help())
    expect("/ticket list" in command_help("operator"))
    expect("/ticket list" not in command_help("reader"))
    expect("/approvals" in command_help("operator"))
    expect("/approvals" not in command_help("reader"))
    names = {c.name for c in gateway.bot.tree.get_commands()}
    check_true(names, names == admin)
    expect(
        {c.name for c in gateway.admin_group.commands}
        >= {
            "onboard",
            "onboard-status",
            "tier",
            "offboard",
            "ban",
            "unban",
            "restore",
        }
    )
    policy.configure(gateway.bot.tree)
    check_true(
        "MINIMUM is derived from the declarations on the tree",
        {c.name: policy.declared(c) for c in gateway.bot.tree.get_commands()} == policy.MINIMUM,
    )
    # An undecorated command fails startup.
    from discord import app_commands

    @app_commands.command(name="zz-undeclared", description="no tier")
    async def undeclared(interaction):
        pass

    probe = NS(get_commands=lambda: [*gateway.bot.tree.get_commands(), undeclared])
    try:
        policy.configure(probe)
        refused = False
    except ValueError:
        refused = True
    check_true("configure refuses a command without @tiered", refused)
    try:
        policy.tiered("superuser")
        bad_tier = False
    except ValueError:
        bad_tier = True
    check_true("tiered refuses an unknown tier", bad_tier)
    for command in gateway.bot.tree.get_commands():
        if command.name not in public:
            expect(command.default_permissions == discord.Permissions.none())
    roles = {"reader": "101", "operator": "102", "admin": "103", "owner": "104"}
    commands = [{"id": str(i), "name": name} for i, name in enumerate(sorted(admin))]
    desired = {row["name"]: row["permissions"] for row in plan(commands, roles, "1")}
    expect(
        desired["admin"]
        == [
            {"id": "1", "type": 1, "permission": False},
            {"id": "103", "type": 1, "permission": True},
            {"id": "104", "type": 1, "permission": True},
        ]
    )
    expect({p["id"] for p in desired["data"] if p["permission"]} == {"102", "103", "104"})
    expect(desired["account"] == [{"id": "1", "type": 1, "permission": True}])
    for invalid in (commands[:-1], commands + [{"id": "999", "name": "unexpected"}]):
        try:
            plan(invalid, roles, "1")
        except ValueError:
            pass
        else:
            raise AssertionError("Incomplete live inventory accepted")
    # Simulate a Discord admin with no Titus authorization. Discord's native
    # Administrator bypasses menu overrides, but cannot bypass this check.
    interaction = NS(
        guild_id=int(settings.guild_id),
        user=NS(id=42, roles=["admin"]),
        data={"name": "admin"},
        response=NS(send_message=AsyncMock()),
    )
    with patch.object(gateway.bot.link, "resolve", AsyncMock(return_value=None)):
        expect(not await gateway.bot.tree.interaction_check(interaction))
    with patch.object(gateway.bot.link, "resolve", AsyncMock(return_value="reader@example.com")):
        expect(not await gateway.bot.tree.interaction_check(interaction))
        interaction.data = {"name": "data"}
        expect(not await gateway.bot.tree.interaction_check(interaction))
        interaction.data = {"name": "account", "options": [{"type": 1, "name": "logout"}]}
        expect(await gateway.bot.tree.interaction_check(interaction))
        interaction.data = {"name": "account", "options": [{"type": 1, "name": "session"}]}
        expect(not await gateway.bot.tree.interaction_check(interaction))
        interaction.data = {"name": "corpus", "options": [{"type": 2, "name": "feeds"}]}
        expect(not await gateway.bot.tree.interaction_check(interaction))
    interaction.data = {
        "name": "account",
        "options": [{"type": 2, "name": "privacy", "options": [{"type": 1, "name": "request"}]}],
    }
    with patch.object(
        gateway.bot.link,
        "resolve",
        AsyncMock(side_effect=AssertionError("Public privacy must not require an active binding")),
    ):
        expect(await gateway.bot.tree.interaction_check(interaction))
    interaction.guild_id = 999
    expect(not await gateway.bot.tree.interaction_check(interaction))
    # A DM: the DM-capable commands for a server member, nothing for anyone else.
    interaction.guild_id = None
    member = AsyncMock(return_value=NS(id=42))
    guild = NS(fetch_member=member)
    with (
        patch.object(gateway.bot, "get_guild", return_value=guild),
        patch.object(gateway.bot.link, "resolve", AsyncMock(return_value="op@example.com")),
        patch.object(policy.principals, "tier_of", return_value="operator"),
    ):
        interaction.data = {"name": "goal", "options": [{"type": 1, "name": "status"}]}
        expect(await gateway.bot.tree.interaction_check(interaction))
        interaction.data = {"name": "data"}
        check_true("guild-only command", not await gateway.bot.tree.interaction_check(interaction))
        interaction.data = {"name": "help"}
        expect(await gateway.bot.tree.interaction_check(interaction))
        member.side_effect = discord.NotFound(NS(status=404, reason="x"), "unknown member")
        check_true("not a member", not await gateway.bot.tree.interaction_check(interaction))
        member.side_effect = None
        interaction.data = {"name": "goal"}
    with (
        patch.object(gateway.bot, "get_guild", return_value=guild),
        patch.object(gateway.bot.link, "resolve", AsyncMock(return_value="reader@example.com")),
        patch.object(policy.principals, "tier_of", return_value="reader"),
    ):
        check_true("tier still decides", not await gateway.bot.tree.interaction_check(interaction))
    expect(
        {c.name for c in gateway.bot.tree.get_commands() if c.allowed_contexts.dm_channel}
        == set(policy.DM_COMMANDS)
    )
    expect(
        all(
            c.allowed_installs.guild
            and not c.allowed_installs.user
            and not c.allowed_contexts.private_channel
            for c in gateway.bot.tree.get_commands()
        )
    )
    # The permission plan covers the global commands too, given a merged inventory.
    interaction.guild_id = int(settings.guild_id)
    # A confirmation card isn't lasting admin authority.
    interaction = NS(
        user=NS(id=42),
        response=NS(defer=AsyncMock()),
        edit_original_response=AsyncMock(),
        original_response=AsyncMock(),
    )
    view = NS(result=True, wait=AsyncMock())
    with (
        patch.object(
            gateway, "_admin_actor", AsyncMock(side_effect=[("admin@example.com", "token"), None])
        ),
        patch.object(gateway, "ApprovalView", return_value=view),
        patch.object(gateway.bot.link._client, "post", AsyncMock()) as post,
    ):
        await gateway._moderate(interaction, NS(id=43, mention="target"), "test", "ban")
        post.assert_not_called()

    # Role reconciliation removes stale privilege before granting the new tier.
    roles_by_id = {
        ident: NS(id=ident, managed=False, permissions=discord.Permissions.none())
        for ident in (1, 101, 102, 103, 104)
    }
    member = NS(
        roles=[roles_by_id[1], roles_by_id[101]], remove_roles=AsyncMock(), add_roles=AsyncMock()
    )
    guild = NS(get_role=roles_by_id.get, fetch_member=AsyncMock(return_value=member))
    rows = [{"discord_id": "42", "tier": "operator", "owner": False, "eligible": True}]
    client = NS(
        get_guild=lambda _: guild,
        link=NS(
            _client=NS(
                get=AsyncMock(return_value=NS(raise_for_status=lambda: None, json=lambda: rows))
            )
        ),
    )
    with patch.object(policy, "role_ids", return_value=roles):
        await policy.reconcile(client)
        member.remove_roles.assert_awaited_once_with(
            roles_by_id[101], reason="Titus authorization reconciliation"
        )
        member.add_roles.assert_awaited_once_with(
            roles_by_id[102], reason="Titus authorization reconciliation"
        )
        member.roles = [roles_by_id[1], roles_by_id[102]]
        member.remove_roles.reset_mock()
        member.add_roles.reset_mock()
        rows[0].update(tier=None, eligible=False)
        await policy.reconcile(client)
        member.remove_roles.assert_awaited_once_with(
            roles_by_id[1], roles_by_id[102], reason="Titus authorization reconciliation"
        )
        member.add_roles.assert_not_called()
        # A misconfigured role must be rejected before making any grants.
        roles_by_id[103].permissions = discord.Permissions(administrator=True)
        try:
            await policy.reconcile(client)
        except ValueError:
            pass
        else:
            raise AssertionError("Discord administrative role accepted as a tier role")
    channel = NS(send=AsyncMock())
    with (
        bind(NS(google_email="reader@example.com", admitted_ns=1)),
        patch.object(gateway.revocations, "require_current", side_effect=ValueError("revoked")),
    ):
        try:
            await gateway._emitter(channel)("private.txt", b"private result")
        except ValueError:
            pass
        else:
            raise AssertionError("Revoked session published a file")
        channel.send.assert_not_called()
        expect(await gateway.tools.authorize("rag_search", {}) is not None)
    await dm_gate()
    raise SystemExit(summary())


async def dm_gate():
    """A DM is private research, and still needs current membership, role and a verified link."""
    from unittest.mock import Mock

    channel = Mock(spec=discord.DMChannel)
    channel.id = 2
    message = NS(channel=channel, guild=None, author=NS(id=1))
    member = Mock(spec=discord.Member)
    member.roles = [NS(id=1)]
    guild = NS(fetch_member=AsyncMock(return_value=member))
    link = NS(resolve=AsyncMock(return_value="eval@example.com"), tokens=AsyncMock(return_value={}))
    with (
        patch.object(gateway.bot, "get_guild", return_value=guild),
        patch.object(gateway.bot, "link", link),
    ):
        resolved = await gateway.gate(message)
        check_true("dm: a member's DM resolves as private research", resolved.private_research)
        check_true("dm: in a dm- thread namespace", resolved.thread_id.startswith("dm-"))
        check_true(
            "dm: membership was fetched live for that author",
            guild.fetch_member.await_args == ((1,), {}),
        )
        guild.fetch_member.return_value = None
        denied = False
        try:
            await gateway.gate(message)
        except gateway.Denied:
            denied = True
        check_true("dm: a non-member's DM is denied", denied)


asyncio.run(main())
