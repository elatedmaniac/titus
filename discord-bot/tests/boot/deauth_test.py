"""Revocation cancels only the affected user's active Discord handler."""

from _check import expect, summary  # noqa: E402

import asyncio
import json
import os
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from app import active_sessions, revocations
from app.bot import bot, deauth_cmd
from app.config import settings


async def run():
    account = bot.tree.get_command("account")
    expect(account is not None and account.get_command("logout") is not None)
    expect(bot.tree.get_command("logout") is None and bot.tree.get_command("unlink") is None)
    with tempfile.TemporaryDirectory() as directory:
        projection = Path(directory) / "revocations.json"
        projection.write_text(json.dumps({"version": 1, "cutoffs": {}}))
        with patch.dict(os.environ, {"AUTH_REVOCATIONS_FILE": str(projection)}):
            contexts = {}

            async def handler(email, ident):
                contexts[email] = SimpleNamespace(
                    google_email=email,
                    discord_id=ident,
                    admitted_ns=time.time_ns(),
                    request_id=f"rid-{ident}",
                    tokens={"rag": "t"},
                )
                active_sessions.register(contexts[email])
                await asyncio.Future()

            first = asyncio.create_task(handler("first@example.com", "1"))
            other = asyncio.create_task(handler("other@example.com", "2"))
            await asyncio.sleep(0)
            projection.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "cutoffs": {
                            revocations.subject_key("first@example.com"): time.time_ns(),
                        },
                    }
                )
            )
            done, _ = await asyncio.wait({first}, timeout=3)
            expect(first in done and first.cancelled() and not other.done())
            # Revocation, not token expiry, ends a running turn: it leaves the active list
            # with its downstream tokens cleared; the other person's turn is untouched.
            expect(active_sessions.active() == [("other@example.com", "rid-2")])
            expect(contexts["first@example.com"].tokens == {})
            expect(contexts["other@example.com"].tokens == {"rag": "t"})
            other.cancel()
            await asyncio.gather(first, other, return_exceptions=True)
            await asyncio.sleep(0)
            expect(not active_sessions._active)


async def signout_receipts():
    for result in (
        {"local": "revoked", "cloudflare": "complete"},
        {"local": "revoked", "cloudflare": "pending"},
        {"local": "not_linked", "cloudflare": "not_applicable"},
        RuntimeError("unavailable"),
    ):
        inter = SimpleNamespace(
            user=SimpleNamespace(id=42),
            response=SimpleNamespace(defer=AsyncMock()),
            followup=SimpleNamespace(send=AsyncMock()),
        )
        deauth = (
            AsyncMock(side_effect=result)
            if isinstance(result, Exception)
            else AsyncMock(return_value=result)
        )
        with (
            patch.object(bot.link, "deauth", deauth),
            patch.object(active_sessions, "cancel_user", AsyncMock()) as cancel,
            patch.object(settings, "access_launcher_url", "https://lab.example.com/AddMfaDevice"),
        ):
            await deauth_cmd.callback(inter)
        deauth.assert_awaited_once_with("42")
        cancel.assert_awaited_once_with("42")
        receipt = inter.followup.send.call_args
        text = receipt.args[0]
        expect(receipt.kwargs["ephemeral"] is True)
        expect(len(text) <= 2000)
        expect("Sign-out does not delete" in text)
        expect("Cloudflare user record" in text and "MFA devices" in text)
        expect(receipt.kwargs["view"].children[0].url == "https://lab.example.com/")
        if isinstance(result, Exception):
            expect("could not be confirmed" in text)
        elif result["cloudflare"] == "pending":
            expect("PENDING" in text and "confirmed session revocation" not in text)
        elif result["local"] == "not_linked":
            expect("No linked identity" in text)
        else:
            expect("confirmed session revocation" in text)


asyncio.run(run())
asyncio.run(signout_receipts())
raise SystemExit(summary())
