"""Exercise bridge admission, approval and cancellation with synthetic identities."""

from _check import expect, summary  # noqa: E402

import asyncio
import json
import time
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from aiohttp import web

from app import active_sessions, local_api
from app.config import settings
from app.context import current


async def denied(request, exception):
    pass
    try:
        await local_api.query(request)
    except exception:
        pass
        return
    raise AssertionError(f"expected {exception.__name__}")


async def main():
    pass
    member = SimpleNamespace(roles=[SimpleNamespace(id=1), SimpleNamespace(id=2)])
    guild = SimpleNamespace(fetch_member=AsyncMock(return_value=member))
    bot = SimpleNamespace(
        get_guild=lambda _: guild,
        link=SimpleNamespace(
            person=AsyncMock(return_value={"discord_id": "123", "tier": "admin"}),
            tokens=AsyncMock(return_value={}),
        ),
    )
    app = {"bot": bot, "busy": False}

    def request(**kwargs):
        fields = {
            "remote": "172.20.0.15",
            "headers": {
                "X-Auth-Email": "owner@example.com",
                "X-Access-Expires": str(int(time.time()) + 60),
            },
            "content_type": "application/json",
            "app": app,
            "json": AsyncMock(return_value={"prompt": "hello"}),
        }
        fields.update(kwargs)
        return SimpleNamespace(**fields)

    async def run(history, prompt):
        expect(history == [] and prompt == "hello")
        ctx = current()
        expect(not ctx.is_admin and not ctx.exec_preapproved)
        expect(not await ctx.request_approval(None))
        return SimpleNamespace(text="answer", stop_reason="end", suspended=False)

    with ExitStack() as stack:
        for name, value in {
            "agent_api_enabled": True,
            "agent_api_proxy": "172.20.0.15",
            "public_corpus_owner": "owner@example.com",
            "feed_owner_id": "123",
            "guild_id": "456",
            "required_role": "1",
            "admin_role": "2",
        }.items():
            stack.enter_context(patch.object(settings, name, value))
        stack.enter_context(patch("app.local_api.principals.tier_of", return_value="admin"))
        revocation = stack.enter_context(patch("app.local_api.revocations.require_current"))
        agent_run = stack.enter_context(patch("app.local_api.agent.run", side_effect=run))
        abandon = stack.enter_context(patch("app.local_api.agent.abandon", new_callable=AsyncMock))
        resume = stack.enter_context(patch("app.local_api.agent.resume", new_callable=AsyncMock))
        with patch.object(settings, "agent_api_enabled", False):
            expect(await local_api.start(bot) is None)
            await denied(request(), web.HTTPServiceUnavailable)
        await denied(request(remote="172.20.0.99"), web.HTTPForbidden)
        await denied(request(headers={}), web.HTTPForbidden)
        for expiry in (None, "invalid", "0"):
            headers = {"X-Auth-Email": "owner@example.com"}
            if expiry is not None:
                headers["X-Access-Expires"] = expiry
            await denied(request(headers=headers), web.HTTPUnauthorized)
        await denied(request(content_type="text/plain"), web.HTTPUnsupportedMediaType)
        for payload in (
            [],
            None,
            {"prompt": 12},
            {"prompt": " "},
            {"prompt": "x" * 20001},
            {"prompt": "hello", "session": []},
            {"prompt": "hello", "is_admin": True},
        ):
            await denied(request(json=AsyncMock(return_value=payload)), web.HTTPBadRequest)
        await denied(request(json=AsyncMock(side_effect=ValueError())), web.HTTPBadRequest)
        # The owner must be bound to the configured owner account; another binding, no
        # binding, or an identity service outage all refuse.
        bot.link.person.return_value = {"discord_id": "124", "tier": "admin"}
        await denied(request(), web.HTTPUnauthorized)
        bot.link.person.return_value = None
        await denied(request(), web.HTTPUnauthorized)
        bot.link.person.side_effect = RuntimeError("down")
        await denied(request(), web.HTTPServiceUnavailable)
        bot.link.person.side_effect = None
        bot.link.person.return_value = {"discord_id": "123", "tier": "admin"}
        member.roles = [SimpleNamespace(id=1)]
        await denied(request(), web.HTTPForbidden)
        member.roles.append(SimpleNamespace(id=2))
        with patch("app.local_api.principals.tier_of", return_value="user"):
            await denied(request(), web.HTTPForbidden)
        with patch("app.local_api.principals.tier_of", return_value=None):
            await denied(request(), web.HTTPForbidden)
        # An invited reader: rostered, linked to their own account, holding the required
        # role only. Admitted, and the session runs as that person, not the owner.
        reader = request(
            headers={
                "X-Auth-Email": "reader@example.com",
                "X-Access-Expires": str(int(time.time()) + 60),
            }
        )
        bot.link.person.return_value = {"discord_id": "999", "tier": "reader"}
        seen = {}

        async def as_reader(history, prompt):
            ctx = current()
            seen.update(discord_id=ctx.discord_id, tier=ctx.tier, email=ctx.google_email)
            return SimpleNamespace(text="hi", stop_reason="end", suspended=False)

        with (
            patch("app.local_api.principals.tier_of", return_value="reader"),
            patch("app.local_api.agent.run", side_effect=as_reader),
        ):
            member.roles = [SimpleNamespace(id=1)]
            response = await local_api.query(reader)
            expect(json.loads(response.text)["text"] == "hi")
            expect(seen == {"discord_id": "999", "tier": "reader", "email": "reader@example.com"})
            expect(bot.link.tokens.await_args.args[0] == "999")
            # The control plane's view of the tier must agree with the roster.
            bot.link.person.return_value = {"discord_id": "999", "tier": "operator"}
            await denied(reader, web.HTTPUnauthorized)
            bot.link.person.return_value = {"discord_id": "999", "tier": "reader"}
            # A reader without the required role is refused even though Access let them in.
            member.roles = []
            await denied(reader, web.HTTPForbidden)
        member.roles = [SimpleNamespace(id=1), SimpleNamespace(id=2)]
        bot.link.person.return_value = {"discord_id": "123", "tier": "admin"}
        abandon.reset_mock()
        revocation.side_effect = ValueError("revoked")
        await denied(request(), web.HTTPForbidden)
        revocation.side_effect = None
        agent_run.assert_not_called()
        response = await local_api.query(request())
        expect(json.loads(response.text)["text"] == "answer")
        expect(response.headers["Cache-Control"] == "no-store")
        expect(not app["busy"])
        abandon.assert_awaited_once()
        agent_run.side_effect = None
        agent_run.return_value = SimpleNamespace(suspended=True)
        await denied(request(), web.HTTPConflict)
        resume.assert_not_called()

        entered = asyncio.Event()

        async def blocked(*_):
            entered.set()
            await asyncio.Event().wait()

        agent_run.side_effect = blocked
        with patch.object(settings, "agent_api_timeout_seconds", 0.05):
            task = asyncio.create_task(local_api.query(request()))
            await entered.wait()
            await denied(request(), web.HTTPTooManyRequests)
            try:
                await task
            except web.HTTPGatewayTimeout:
                pass
            else:
                raise AssertionError("missing deadline")
        expect(not app["busy"])
        entered.clear()
        task = asyncio.create_task(local_api.query(request()))
        await entered.wait()
        revocation.side_effect = ValueError("revoked during run")
        try:
            await asyncio.wait_for(task, 2)
        except asyncio.CancelledError:
            pass
        else:
            raise AssertionError("revoked request survived")
        revocation.side_effect = None
        await asyncio.sleep(0)
        expect(not app["busy"] and not active_sessions._active)
        expect(abandon.await_count == 4)
    raise SystemExit(summary())


asyncio.run(main())
