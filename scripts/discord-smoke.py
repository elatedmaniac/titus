#!/usr/bin/env python3
"""Discord transport tests using dedicated bot credentials, never a user token."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import urllib.error
import urllib.request

HOME_BOTS_ID = "1540866852987600997"
API = "https://discord.com/api/v10"


def secret(name):
    result = subprocess.run(
        ["pass", "show", "strands/" + name], capture_output=True, text=True, check=False
    )
    if result.returncode:
        raise RuntimeError("Cannot load the requested pass entry")
    return result.stdout.strip()


def configuration(name):
    """Use the shell override or parse .env; never execute configuration text."""
    value = os.environ.get(name)
    if value is None:
        result = subprocess.run(
            ["direnv", "dotenv", "json", str(Path(__file__).resolve().parents[1] / ".env")],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode:
            raise RuntimeError("Cannot parse .env; load configuration with direnv first")
        value = json.loads(result.stdout).get(name)
    if not value:
        raise RuntimeError(f"Set {name} in .env and reload direnv")
    return value


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bot", choices=("homebots", "beepboop"), default="homebots")
    parser.add_argument(
        "--channel",
        help="Configured channel ID for a temporary create/read/edit/delete message test; HomeBots only",
    )
    args = parser.parse_args()
    if args.channel and (args.bot != "homebots" or not re.fullmatch(r"[0-9]{1,32}", args.channel)):
        parser.error("Message tests require HomeBots and a numeric channel ID")
    expected = (
        HOME_BOTS_ID if args.bot == "homebots" else configuration("BEEPBOOP_DISCORD_CLIENT_ID")
    )
    token = secret("DISCORD_BOT_TOKEN" if args.bot == "homebots" else "BEEPBOOP_DISCORD_BOT_TOKEN")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def request(method, path, body=None):
        # API is the literal https://discord.com/api/v10; only the path varies.
        req = urllib.request.Request(  # noqa: S310
            API + path,
            method=method,
            headers={
                "Authorization": "Bot " + token,
                "Content-Type": "application/json",
                "User-Agent": "DiscordBot (https://github.com/elatedmaniac/titus, 1.0)",
            },
            data=json.dumps(body).encode() if body is not None else None,
        )
        try:
            with opener.open(req, timeout=20) as response:
                payload = response.read(1024 * 1024)
                return json.loads(payload) if payload else None
        except urllib.error.HTTPError as exc:
            raise RuntimeError(
                f"Discord {method} failed: HTTP {exc.code}; no credentials or response body printed"
            ) from None

    user = request("GET", "/users/@me")
    if not user.get("bot") or user.get("id") != expected:
        raise RuntimeError("Credential belongs to an unexpected identity; refusing actions")
    print(f"Verified {args.bot}: {user['id']} ({user['username']})")
    if not args.channel:
        return
    allowed = {v.strip() for v in configuration("DISCORD_ALLOWED_CHANNELS").split(",")}
    if args.channel not in allowed:
        raise RuntimeError("Channel is outside the configured test scope")
    channel = request("GET", "/channels/" + args.channel)
    if channel.get("guild_id") != configuration("DISCORD_GUILD_ID") or channel.get("type") != 0:
        raise RuntimeError("Expected a configured guild text channel")
    content = "[HomeBots transport test] Temporary create/read/edit/delete check. No agent execution or user authorization is being tested."
    base = "/channels/" + args.channel + "/messages"
    message = request("POST", base, {"content": content, "allowed_mentions": {"parse": []}})
    path = base + "/" + message["id"]
    try:
        read = request("GET", path)
        if read.get("content") != content or read.get("author", {}).get("id") != expected:
            raise RuntimeError("Readback mismatch")
        edited = request(
            "PATCH",
            path,
            {"content": content + " Readback verified.", "allowed_mentions": {"parse": []}},
        )
        if edited.get("content") != content + " Readback verified.":
            raise RuntimeError("Edit readback mismatch")
    finally:
        request("DELETE", path)
        print("Temporary test message deleted")
    print(
        "PASS: Discord create/read/edit/delete transport; human slash commands and Google linking remain separate tests"
    )


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, urllib.error.URLError) as exc:
        raise SystemExit(str(exc)) from None
