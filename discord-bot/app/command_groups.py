"""The slash-command tree: eight top-level entries, defined once so every module
attaches to the same groups without importing the gateway.

Admission is per top-level name, declared here with @command_policy.tiered, with stricter
per-subcommand rules in command_policy.SUBCOMMANDS; Discord's own permission
flags only shape the picker and are never trusted for authorization.
"""

import discord
from discord import app_commands

from .command_policy import tiered

account_group = tiered("public")(
    app_commands.Group(
        name="account", description="Link, sign out, your status, sessions and privacy"
    )
)
privacy_group = app_commands.Group(
    name="privacy",
    description="Request deletion or review an owner-approved maintenance plan",
    parent=account_group,
)
admin_group = tiered("admin")(
    app_commands.Group(
        name="admin",
        description="Onboarding, tiers, bans, erasure approvals and providers (admins)",
        default_permissions=discord.Permissions(administrator=True),
    )
)
corpus_group = tiered("operator")(
    app_commands.Group(
        name="corpus", description="Documents, uploads, quarantine review, sources and feeds"
    )
)
feeds_group = app_commands.Group(
    name="feeds", description="Corpus feeds (curator)", parent=corpus_group
)
data_group = tiered("operator")(
    app_commands.Group(name="data", description="Find and manage data in this thread or private DM")
)

TOP_LEVEL = (
    "help",
    "account",
    "prefs",
    "keys",
    "admin",
    "corpus",
    "data",
    "resources",
    "ticket",
    "goal",
    "approvals",
    "rules",
)
