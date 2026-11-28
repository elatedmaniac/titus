"""Exercise the actual stateless MCP transport with synthetic proxy identity."""

from _check import check_true, expect, summary  # noqa: E402

import asyncio
import json
import time
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx
from aiohttp import web

from app import mcp_api
from app.config import settings


def messages(r):
    """JSON-RPC messages in a response, whether plain JSON or an SSE stream."""
    if r.headers.get("content-type", "").startswith("application/json"):
        return [r.json()]
    return [
        json.loads(line[5:])
        for line in r.text.splitlines()
        if line.startswith("data:") and line[5:].strip()
    ]


def rpc(r):
    """The response (not a notification) among a reply's messages."""
    return next(m for m in messages(r) if "id" in m)


async def main():
    bot = SimpleNamespace()
    with ExitStack() as stack:
        stack.enter_context(patch.object(settings, "agent_api_enabled", True))
        stack.enter_context(patch.object(settings, "agent_execution_enabled", False))
        stack.enter_context(patch.object(settings, "agent_api_proxy", "127.0.0.1"))
        admission = stack.enter_context(patch("app.local_api._identity", new_callable=AsyncMock))
        query = stack.enter_context(patch("app.local_api.query", new_callable=AsyncMock))
        app = mcp_api.create_app(bot)
        # Drive ASGI lifespan so the real SDK session manager owns its tasks.
        queue = asyncio.Queue()
        started = asyncio.Event()

        async def receive():
            return await queue.get()

        async def send(message):
            if message["type"] == "lifespan.startup.complete":
                started.set()

        lifespan = asyncio.create_task(
            app({"type": "lifespan", "asgi": {"version": "3.0"}}, receive, send)
        )
        await queue.put({"type": "lifespan.startup"})
        await asyncio.wait_for(started.wait(), 5)
        headers = {
            "Host": "agent.example.com",
            "Accept": "application/json, text/event-stream",
            "X-Auth-Email": "owner@example.com",
            "X-Access-Expires": str(int(time.time()) + 60),
        }
        try:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 1234)),
                base_url="http://agent.example.com",
            ) as client:
                init = {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "clientInfo": {"name": "test", "version": "1"},
                    },
                }
                for changed, status in (
                    ({"Origin": "https://evil.example"}, 403),
                    ({"Host": "evil.example"}, 403),
                    ({"X-Access-Expires": "0"}, 401),
                    ({"X-Access-Expires": "bad"}, 401),
                ):
                    r = await client.post("/mcp", headers={**headers, **changed}, json=init)
                    check_true(r.text, r.status_code == status)
                with patch.object(settings, "agent_api_enabled", False):
                    r = await client.post("/mcp", headers=headers, json=init)
                    expect(r.status_code == 503)
                with patch.object(settings, "agent_api_proxy", "172.20.0.15"):
                    r = await client.post("/mcp", headers=headers, json=init)
                    expect(r.status_code == 403)
                admission.side_effect = web.HTTPForbidden()
                r = await client.post("/mcp", headers=headers, json=init)
                expect(r.status_code == 403)
                admission.side_effect = None
                r = await client.post("/mcp", headers={**headers, "X-Auth-Email": ""}, json=init)
                expect(r.status_code == 401)

                async def stalled(*_):
                    await asyncio.sleep(60)

                admission.side_effect = stalled
                with (
                    patch.object(settings, "agent_api_timeout_seconds", 0.01),
                    patch.object(mcp_api, "_DEADLINE_GRACE_SECONDS", 0),
                ):
                    r = await client.post("/mcp", headers=headers, json=init)
                    expect(r.status_code == 504 and app.active == 0)
                pending = [
                    asyncio.create_task(client.post("/mcp", headers=headers, json=init))
                    for _ in range(4)
                ]
                try:
                    async with asyncio.timeout(2):
                        # app.active is a plain counter the fixture app bumps; there is no
                        # event to await, and the timeout above bounds the poll.
                        while app.active != 4:  # noqa: ASYNC110
                            await asyncio.sleep(0.001)
                    r = await client.post("/mcp", headers=headers, json=init)
                    expect(r.status_code == 429)
                finally:
                    for task in pending:
                        task.cancel()
                    await asyncio.gather(*pending, return_exceptions=True)
                expect(app.active == 0)
                admission.side_effect = None
                r = await client.post("/mcp", headers=headers, json=init)
                check_true(r.text, r.status_code == 200 and "result" in rpc(r))
                expect("mcp-session-id" not in r.headers)
                for method in ("notifications/initialized",):
                    r = await client.post(
                        "/mcp", headers=headers, json={"jsonrpc": "2.0", "method": method}
                    )
                    check_true(r.text, r.status_code == 202)
                r = await client.post(
                    "/mcp",
                    headers=headers,
                    json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                )
                check_true(
                    r.text,
                    {t["name"] for t in rpc(r)["result"]["tools"]}
                    == {
                        "identity",
                        "ask_discord_agent",
                    },
                )

                async def call(name, arguments=None):
                    return await client.post(
                        "/mcp",
                        headers=headers,
                        json={
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {"name": name, "arguments": arguments or {}},
                        },
                    )

                r = await call("identity")
                check_true(
                    r.text, "owner@example.com" in r.text and not rpc(r)["result"].get("isError")
                )
                r = await call("ask_discord_agent", {"prompt": "hello"})
                check_true(r.text, rpc(r)["result"]["isError"])
                query.assert_not_called()
                with patch.object(settings, "agent_execution_enabled", True):
                    for payload in (
                        {"text": "<tool_call>unexecuted</tool_call>", "stop_reason": "end_turn"},
                        {"text": "Partial research", "stop_reason": "budget"},
                        {"text": "Backend unavailable", "stop_reason": "error"},
                        {"text": "", "stop_reason": "end_turn"},
                    ):
                        query.return_value = web.json_response(payload)
                        r = await call("ask_discord_agent", {"prompt": "hello"})
                        check_true(r.text, rpc(r)["result"]["isError"])
                        expect("<tool_call>" not in r.text)
                    query.return_value = web.json_response({"text": "synthetic answer"})
                    r = await call("ask_discord_agent", {"prompt": "hello"})
                    check_true(r.text, "synthetic answer" in r.text)
                    req = query.call_args.args[0]
                    expect(
                        req.headers["X-Auth-Email"] == "owner@example.com"
                        and req.admitted_ns <= time.time_ns()
                    )
                stopped = asyncio.Event()

                async def slow_query(*_):
                    try:
                        await asyncio.sleep(60)
                    finally:
                        stopped.set()

                query.side_effect = slow_query
                with (
                    patch.object(settings, "agent_execution_enabled", True),
                    patch.object(settings, "agent_api_timeout_seconds", 0.05),
                    patch.object(mcp_api, "_DEADLINE_GRACE_SECONDS", 0),
                ):
                    r = await call("ask_discord_agent", {"prompt": "hello"})
                    check_true(
                        r.text, r.status_code == 200 and not any("id" in m for m in messages(r))
                    )
                    await asyncio.wait_for(stopped.wait(), 1)
                    expect(app.active == 0)

                async def deadline_query(*_):
                    raise web.HTTPGatewayTimeout(text="Agent request deadline exceeded")

                query.side_effect = deadline_query
                with patch.object(settings, "agent_execution_enabled", True):
                    r = await call("ask_discord_agent", {"prompt": "hello"})
                    result = rpc(r)["result"]
                    check_true(r.text, result["isError"] and "deadline" in r.text)

                async def long_query(*_):
                    await asyncio.sleep(0.25)
                    return web.json_response({"text": "late answer", "stop_reason": "end_turn"})

                query.side_effect = long_query
                with (
                    patch.object(settings, "agent_execution_enabled", True),
                    patch.object(mcp_api, "_HEARTBEAT_SECONDS", 0.05),
                ):
                    r = await call("ask_discord_agent", {"prompt": "hello"})
                    check_true(r.headers, r.headers["content-type"].startswith("text/event-stream"))
                    beats = [m for m in messages(r) if m.get("method") == "notifications/message"]
                    check_true(r.text, beats and "still working" in beats[0]["params"]["data"])
                    check_true(r.text, "late answer" in json.dumps(rpc(r)["result"]))
                    progress_call = await client.post(
                        "/mcp",
                        headers=headers,
                        json={
                            "jsonrpc": "2.0",
                            "id": 4,
                            "method": "tools/call",
                            "params": {
                                "name": "ask_discord_agent",
                                "arguments": {"prompt": "hello"},
                                "_meta": {"progressToken": "p1"},
                            },
                        },
                    )
                    beats = [
                        m
                        for m in messages(progress_call)
                        if m.get("method") == "notifications/progress"
                    ]
                    check_true(
                        progress_call.text, beats and beats[0]["params"]["progressToken"] == "p1"
                    )
                query.side_effect = None
                r = await client.post("/mcp", headers=headers, content=b"x" * 32769)
                check_true(r.text, r.status_code in (400, 413, 415))
                r = await client.get("/mcp", headers=headers)
                check_true(r.text, r.status_code == 405)
                r = await client.post("/query", headers=headers, json={"prompt": "hello"})
                expect(r.status_code == 404)
                expect(app.active == 0)
        finally:
            await queue.put({"type": "lifespan.shutdown"})
            await asyncio.wait_for(lifespan, 5)
    raise SystemExit(summary())


asyncio.run(main())
