"""Review/apply Discord picker overrides: python -m app.command_permissions.

Bot credentials read the command inventory. Writes deliberately require a
separate user Bearer token with applications.commands.permissions.update.
The default prints a plan; --apply saves a rollback snapshot before writing.
"""

import argparse
import asyncio
import json
import os
from pathlib import Path

import httpx

from .command_policy import MINIMUM, allowed, role_ids
from .config import settings


def plan(commands, roles, guild_id):
    if set(roles) != {"reader", "operator", "admin", "owner"} or not all(roles.values()):
        raise ValueError("Configure all four DISCORD_COMMAND_*_ROLE values first")
    if len(set(roles.values())) != 4 or guild_id in roles.values():
        raise ValueError("Tier roles must be distinct and cannot be @everyone")
    if {command["name"] for command in commands} != set(MINIMUM):
        raise ValueError(
            "Live command inventory differs from the policy; sync this bot version first"
        )
    output = []
    for command in commands:
        name = command["name"]
        permissions = [{"id": guild_id, "type": 1, "permission": MINIMUM[name] is None}]
        if MINIMUM[name] is not None:
            permissions += [
                {"id": ident, "type": 1, "permission": True}
                for tier, ident in roles.items()
                if allowed(name, "admin" if tier == "owner" else tier, tier == "owner")
            ]
        output.append({"id": command["id"], "name": name, "permissions": permissions})
    return output


async def run(args):
    app = f"https://discord.com/api/v10/applications/{settings.application_id}"
    base = f"{app}/guilds/{settings.guild_id}/commands"
    async with httpx.AsyncClient(timeout=20, trust_env=False, follow_redirects=False) as client:
        # The DM-capable commands are global (command_policy.DM_COMMANDS); their overrides
        # are still written per guild, under the same guild permissions endpoint.
        inventory = []
        for url in (base, f"{app}/commands"):
            # An operator's CLI: both URLs are discord.com/api paths built above from the
            # application and guild ids in settings.
            # nosemgrep: project.python.httpx-url-not-fixed
            response = await client.get(url, headers={"Authorization": "Bot " + settings.bot_token})
            response.raise_for_status()
            inventory += response.json()
        desired = plan(inventory, role_ids(), settings.guild_id)
        if not args.apply:
            print(json.dumps(desired, indent=2))
            return
        if not args.bearer_file or not args.backup:
            raise ValueError("--apply requires --bearer-file and --backup")
        path = Path(args.bearer_file)
        if path.stat().st_mode & 0o077:
            raise ValueError("Bearer token file must be private (chmod 600)")
        token = path.read_text().strip()
        if not token or any(c.isspace() for c in token):
            raise ValueError("Invalid Bearer token file")
        headers = {"Authorization": "Bearer " + token}
        # As above: `base` is the discord.com/api path built from settings.
        # nosemgrep: project.python.httpx-url-not-fixed
        current = await client.get(base + "/permissions", headers=headers)
        current.raise_for_status()
        # Exclusive creation prevents overwriting the original rollback evidence.
        fd = os.open(args.backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as stream:
            json.dump(current.json(), stream, indent=2)
        for command in desired:
            endpoint = f"{base}/{command['id']}/permissions"
            # As above, plus a command id read from Discord's own inventory.
            # nosemgrep: project.python.httpx-url-not-fixed
            response = await client.put(
                endpoint, headers=headers, json={"permissions": command["permissions"]}
            )
            response.raise_for_status()
            # As above.
            # nosemgrep: project.python.httpx-url-not-fixed
            actual = await client.get(endpoint, headers=headers)
            actual.raise_for_status()
            canonical = lambda values: sorted(
                (str(p["id"]), p["type"], p["permission"]) for p in values
            )
            if canonical(actual.json()["permissions"]) != canonical(command["permissions"]):
                raise ValueError("Discord permission readback differs from the requested policy")
        print(f"Verified picker permissions for {len(desired)} commands. Backup: {args.backup}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--bearer-file")
    parser.add_argument("--backup")
    try:
        asyncio.run(run(parser.parse_args()))
    except httpx.HTTPError as exc:
        # Never print credential-bearing request or response objects.
        code = (
            exc.response.status_code
            if isinstance(exc, httpx.HTTPStatusError)
            else type(exc).__name__
        )
        raise SystemExit(
            f"Discord API refused or unavailable ({code}); some writes may have completed. Use the backup and rerun after resolving the error."
        ) from None
