"""Command menu policy and server-side admission; Discord roles are a projection."""

import asyncio
import logging

import discord
from discord import app_commands

from .config import settings
from . import principals

log = logging.getLogger(__name__)
# Admission per top-level command: the tier a member needs to see and use it (None: anyone).
# Declared where each command is defined, with @tiered(...); this table is derived from
# those declarations as the command modules load, and configure(tree) refuses a command
# that carries none.
PUBLIC = "public"
MINIMUM: dict[str, str | None] = {}


def tiered(tier: str):
    """Declare a top-level command's (or group's) admission tier: "public", a tier in
    principals.TIERS. Apply it outermost, over @app_commands.command / tree.command, or
    call it on an app_commands.Group."""
    if tier != PUBLIC and tier not in principals.TIERS:
        raise ValueError(f"unknown command tier {tier!r}")
    need = None if tier == PUBLIC else tier

    def mark(command):
        extras = getattr(command, "extras", None)
        if extras is None or not getattr(command, "name", ""):
            raise TypeError("@tiered applies to an app_commands.Command or Group")
        if MINIMUM.get(command.name, need) != need:
            raise ValueError(f"/{command.name} declared with two tiers")
        extras["tier"] = need
        MINIMUM[command.name] = need
        return command

    return mark


def declared(command) -> str | None:
    """The tier a top-level command declared with @tiered; ValueError when it declared none."""
    extras = getattr(command, "extras", None) or {}
    if "tier" not in extras:
        raise ValueError(
            f"Command lacks an admission policy (@command_policy.tiered): {command.name}"
        )
    return extras["tier"]


# Commands registered globally with the DM context, so a member can use them in a DM with the
# bot: the ones that read or steer their own work (a plan's buttons, approvals, tickets) and
# the account commands. Admission in a DM has no Discord role layer; the linked identity's
# tier decides, after a check that the user is a member of the configured server. Everything
# else stays guild-scoped and immediate to sync.
DM_COMMANDS = frozenset({"help", "account", "ticket", "goal", "approvals", "prefs", "keys"})
# Stricter admission for a subcommand (or a nested group) than its top-level entry.
# "owner" is the public corpus owner holding the admin tier.
SUBCOMMANDS = {
    ("account", "logout"): "reader",
    ("account", "session"): "operator",
    ("corpus", "quarantine"): "owner",
    ("corpus", "feeds"): "owner",
    ("admin", "privacy-approve"): "owner",
    ("admin", "privacy-complete"): "owner",
    ("admin", "providers-review"): "owner",
    ("admin", "providers-enable"): "owner",
}


def required(name, sub=None):
    """The tier a (command, subcommand) needs; None when anyone may use it."""
    if name not in MINIMUM:
        raise KeyError(name)
    return SUBCOMMANDS.get((name, sub), MINIMUM[name]) if sub else MINIMUM[name]


def allowed(name, tier, owner=False, sub=None):
    if name not in MINIMUM:
        return False
    need = required(name, sub)
    if need is None:
        return True
    if need == "owner":
        return tier == "admin" and owner
    return tier in principals.TIERS and principals.TIERS.index(tier) >= principals.TIERS.index(need)


def subcommand_of(data):
    """The first subcommand or subcommand-group name in an interaction payload, if any."""
    for option in (data or {}).get("options") or []:
        if option.get("type") in (1, 2):
            return option.get("name", "")
    return None


class CommandTree(app_commands.CommandTree):
    async def member_of_server(self, user_id) -> bool:
        """Whether the user is a member of the configured server (a DM carries no member)."""
        guild = self.client.get_guild(int(settings.guild_id))
        if guild is None:
            return False
        try:
            return await guild.fetch_member(int(user_id)) is not None
        except discord.HTTPException:
            return False

    async def interaction_check(self, interaction):
        name = (interaction.data or {}).get("name", "")
        sub = subcommand_of(interaction.data)
        if interaction.guild_id is None:
            # A DM: only the DM-capable commands, and only for a member of the server.
            if name not in DM_COMMANDS or not await self.member_of_server(interaction.user.id):
                await interaction.response.send_message(
                    "Use slash commands in the configured server. In this DM, members can use "
                    + ", ".join(f"/{n}" for n in sorted(DM_COMMANDS))
                    + ".",
                    ephemeral=True,
                )
                return False
        elif interaction.guild_id != int(settings.guild_id):
            await interaction.response.send_message(
                "Use slash commands in the configured server. Finish setup buttons also work in bot DMs.",
                ephemeral=True,
            )
            return False
        try:
            if name in MINIMUM and required(name, sub) is None:
                return True
            email = await self.client.link.resolve(str(interaction.user.id))
            tier = principals.tier_of(email) if email else None
            owner = bool(email) and email == settings.public_corpus_owner.strip().lower()
            if allowed(name, tier, owner, sub):
                return True
            message = "This command requires a higher access tier or a current linked identity. Use /help for your commands."
        except Exception:  # noqa: BLE001 -- dependency failure must deny command dispatch
            message = "Identity service unavailable; please retry shortly."
        await interaction.response.send_message(message, ephemeral=True)
        return False


def configure(tree):
    """Restrict menus until an owner applies explicit Discord role overrides, and declare where
    each command may be used: DM-capable commands in the server and in DMs, the rest in the
    server only. Never a user install: the bot acts only as this server's bot."""
    for command in tree.get_commands():
        if declared(command) is not None:
            command.default_permissions = discord.Permissions.none()
        dm = command.name in DM_COMMANDS
        command.allowed_contexts = app_commands.AppCommandContext(
            guild=True, dm_channel=dm, private_channel=False
        )
        command.allowed_installs = app_commands.AppInstallationType(guild=True, user=False)


def role_ids():
    result = {
        tier: getattr(settings, f"command_{tier}_role") for tier in (*principals.TIERS, "owner")
    }
    nonempty = [value for value in result.values() if value]
    if len(nonempty) != len(set(nonempty)) or settings.required_role in nonempty:
        raise ValueError(
            "Command tier roles must be distinct from each other and the invocation role"
        )
    return result


async def reconcile(client):
    """Retry from authoritative desired state; no acknowledgement can lose an update."""
    roles = role_ids()
    guild = client.get_guild(int(settings.guild_id))
    if guild is None:
        return
    # Never turn a Titus tier into a grant of unrelated Discord capabilities.
    for ident in roles.values():
        if ident:
            role = guild.get_role(int(ident))
            if role is None or role.managed or role.permissions.value:
                raise ValueError(
                    "Command roles must exist, be unmanaged, and have no Discord permissions"
                )
    response = await client.link._client.get("/command-access")
    response.raise_for_status()
    rows = response.json()
    for row in rows:
        try:
            member = await guild.fetch_member(int(row["discord_id"]))
            desired = {roles.get(row["tier"], ""), roles["owner"] if row["owner"] else ""} - {""}
            managed = set(roles.values()) - {""}
            # The invocation role may be granted by onboarding before linking;
            # remove it after offboard/ban without otherwise claiming ownership.
            if not row["eligible"]:
                managed.add(settings.required_role)
            remove = [r for r in member.roles if str(r.id) in managed - desired]
            add = [
                guild.get_role(int(role))
                for role in desired
                if not any(str(r.id) == role for r in member.roles)
            ]
            if remove:
                await member.remove_roles(*remove, reason="Titus authorization reconciliation")
            if any(role is None for role in add):
                raise ValueError("Configured command role does not exist")
            if add:
                await member.add_roles(*add, reason="Titus authorization reconciliation")
        except discord.NotFound:
            continue  # Left the guild; the persistent ban still applies on return.
        except (discord.HTTPException, ValueError) as exc:
            log.warning(
                "command role reconciliation pending member=%s error=%s",
                row["discord_id"],
                type(exc).__name__,
            )


async def worker(client):
    await client.wait_until_ready()
    while not client.is_closed():
        try:
            await reconcile(client)
        except Exception as exc:  # noqa: BLE001 -- durable desired state is retried
            log.warning("command role reconciliation failed error=%s", type(exc).__name__)
        await asyncio.sleep(60)
