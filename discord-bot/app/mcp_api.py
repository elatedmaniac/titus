"""Stateless MCP transport and the HTTP session API, behind one verified-proxy gate."""

import asyncio
import contextlib
import json
import time
from contextvars import ContextVar
from collections.abc import Iterator
from types import SimpleNamespace
from typing import TYPE_CHECKING

import uvicorn
from aiohttp import web
from mcp.server.fastmcp import Context, FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import PlainTextResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from . import local_api, session_api
from .config import settings

if TYPE_CHECKING:
    from .bot import ResearchBot

_identity: ContextVar[tuple[dict[str, str], int]] = ContextVar("mcp_identity")
# Cloudflare's proxy drops a response that sends nothing for 100s, and a long
# agent turn sends nothing until it answers. Tool calls therefore stream (SSE)
# and emit a notification well inside that window.
_HEARTBEAT_SECONDS = 20.0
# Admission outlives the bridge's own deadline by this much, so the tool's
# deadline error reaches the client before the transport is torn down.
_DEADLINE_GRACE_SECONDS = 5.0


async def _heartbeat(ctx: Context) -> None:
    """Keep the stream and the client's idle timer alive during a long turn."""
    started, beat = time.monotonic(), 0
    meta = ctx.request_context.meta
    while True:
        await asyncio.sleep(_HEARTBEAT_SECONDS)
        beat += 1
        message = f"Agent still working ({int(time.monotonic() - started)}s)"
        with contextlib.suppress(Exception):
            # Progress resets a client's per-request timeout where supported;
            # it needs the client's token. A log line needs nothing.
            if meta is not None and meta.progressToken is not None:
                await ctx.report_progress(beat, None, message)
            else:
                await ctx.info(message)


# The one origin this API is served from, and its Host header (config.site_origin).
SITE_ORIGIN = settings.site_origin
SITE_HOST = SITE_ORIGIN.removeprefix("https://")
BROWSER_CLIENTS = frozenset({"titus-settings"})


def _csrf_problem(request: Request) -> str | None:
    """Why a state-changing /api request may be a cross-site forgery, or None.

    A browser always sends `Origin` (and, today, `Sec-Fetch-Site`) on a POST or DELETE, so a
    request carrying either is a browser's, authenticated by the Access cookie alone. It must
    then show what only same-origin script can produce: the exact `Origin`, `Sec-Fetch-Site:
    same-origin` when present, the custom `X-Requested-With` header a cross-origin page cannot
    add without a CORS preflight (never answered), and a JSON body (no form post). A request
    with neither header is an API client (the VS Code extension, the Claude Code bridge): it
    proved itself to Access with its own token and nginx forwards no cookie or Authorization
    to this process, so its contract is unchanged."""
    origin = request.headers.get("origin")
    site = request.headers.get("sec-fetch-site")
    if origin is None and site is None:
        return None
    if origin != SITE_ORIGIN:
        return "Origin must be the site for cookie-authenticated writes"
    if site is not None and site != "same-origin":
        return "Cross-site request refused"
    if request.headers.get("x-requested-with") not in BROWSER_CLIENTS:
        return "Settings client header required"
    if request.method == "POST" and not request.headers.get("content-type", "").startswith(
        "application/json"
    ):
        return "JSON body required"
    return None


def create_app(bot: "ResearchBot") -> ASGIApp:
    state = {"bot": bot, "busy": False}
    server = FastMCP(
        "vulkan-discord",
        json_response=False,
        stateless_http=True,
        max_request_body_size=32 * 1024,
        transport_security=TransportSecuritySettings(
            allowed_hosts=[SITE_HOST],
            allowed_origins=[SITE_ORIGIN],
        ),
    )

    @server.tool()
    async def identity() -> dict:  # type: ignore[type-arg]  # FastMCP: a typed dict adds a schema
        """Report the authenticated identity and whether agent execution is enabled."""
        headers, _ = _identity.get()
        return {
            "email": headers["X-Auth-Email"],
            "execution_enabled": settings.agent_execution_enabled,
        }

    @server.tool()
    async def ask_discord_agent(prompt: str, ctx: Context, session: str = "default") -> str:
        """Ask the research agent. Each call starts with no chat history.

        `session` names the conversation and keys its ticket, the agent's durable
        memory: each call resumes from that ticket's last handoff, so reuse the exact
        same `session` string to continue a piece of work, and use a new one to start
        another. To pick up an existing ticket (TKT-0013, or an older WI-0005) in a
        new session, ask the agent to continue it; it attaches the session with
        `ticket_start(ref=...)`. Actions needing human approval must use Discord;
        closing a ticket from here is recorded as a close proposal that the ticket's
        owner or an admin confirms with `/ticket close` in Discord.
        """
        if not settings.agent_execution_enabled:
            raise ValueError("Agent execution is disabled during authentication validation")
        headers, admitted_ns = _identity.get()

        async def payload() -> dict[str, str]:
            return {"prompt": prompt, "session": session}

        request = SimpleNamespace(
            remote=settings.agent_api_proxy,
            headers=headers,
            content_type="application/json",
            app=state,
            json=payload,
            admitted_ns=admitted_ns,
        )
        beating = asyncio.create_task(_heartbeat(ctx))
        try:
            response = await local_api.query(request)
        except web.HTTPException as exc:
            raise ValueError(exc.text) from None
        finally:
            beating.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await beating
        from .agent import invalid_answer

        result = json.loads(response.text)
        if result.get("stop_reason") not in (None, "end_turn") or invalid_answer(result["text"]):
            raise ValueError(
                "Agent task incomplete: "
                + ("Invalid final output." if invalid_answer(result["text"]) else result["text"])
            )
        text: str = result["text"]
        return text

    sdk_app = server.streamable_http_app()
    api_app = session_api.create_app()

    class Admission:
        def __init__(self) -> None:
            self.state = state  # bot, busy, sessions: shared by both routes
            self.active = 0  # MCP calls in flight
            self.polling = 0  # API requests in flight; polls are short and cheap

        async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
            if scope["type"] != "http":
                await sdk_app(scope, receive, send)
                return None
            request = Request(scope, receive)

            async def deny(status: int, message: str) -> None:
                await PlainTextResponse(message, status, headers={"Cache-Control": "no-store"})(
                    scope, receive, send
                )

            if not settings.agent_api_enabled:
                return await deny(503, "MCP disabled")
            if not request.client or request.client.host != settings.agent_api_proxy:
                return await deny(403, "Verified proxy required")
            api = request.url.path.startswith("/api/")
            if request.url.path != "/mcp" and not api:
                return await deny(404, "Not found")
            if request.headers.get("host") != SITE_HOST:
                return await deny(403, "Invalid host")
            origin = request.headers.get("origin")
            if origin is not None and origin != SITE_ORIGIN:
                return await deny(403, "Invalid origin")
            try:
                remaining = int(request.headers.get("x-access-expires", "")) - time.time()
            except ValueError:
                return await deny(401, "Verified expiry required")
            if remaining <= 0:
                return await deny(401, "Access expired")
            if api:
                if request.method not in ("GET", "POST", "DELETE"):
                    return await deny(405, "Method not supported")
                if request.method != "GET" and (why := _csrf_problem(request)):
                    return await deny(403, why)
                if self.polling >= 8:
                    return await deny(429, "API busy")
                self.polling += 1
            else:
                if self.active >= 4:
                    return await deny(429, "MCP busy")
                if request.method != "POST":
                    return await deny(405, "Only POST is supported")
                self.active += 1
            admitted_ns = time.time_ns()
            email = request.headers.get("x-auth-email", "").strip().lower()
            token = None
            response_started = False

            async def guarded_send(message: Message) -> None:
                nonlocal response_started
                if message["type"] == "http.response.start":
                    response_started = True
                    message["headers"] = [
                        *message.get("headers", []),
                        (b"cache-control", b"no-store"),
                    ]
                await send(message)

            try:
                cap = local_api.deadline_seconds()
                async with asyncio.timeout(cap + _DEADLINE_GRACE_SECONDS if cap else None):
                    if not email:
                        return await deny(401, "Verified identity required")
                    try:
                        await local_api._identity(bot, email, admitted_ns)
                    except web.HTTPException as exc:
                        return await deny(exc.status, exc.text)
                    except ValueError:
                        return await deny(403, "Authorization unavailable")
                    token = _identity.set(
                        (
                            {
                                "X-Auth-Email": email,
                                "X-Access-Expires": request.headers["x-access-expires"],
                            },
                            admitted_ns,
                        )
                    )
                    if api:
                        scope.setdefault("state", {}).update(identity=_identity.get(), shared=state)
                        await api_app(scope, receive, guarded_send)
                    else:
                        await sdk_app(scope, receive, guarded_send)
            except TimeoutError:
                if response_started:
                    # A stream is already open; end it rather than crash the
                    # connection. The client sees a call with no result.
                    with contextlib.suppress(Exception):
                        await send({"type": "http.response.body", "body": b"", "more_body": False})
                    return None
                return await deny(504, "Request deadline exceeded")
            finally:
                if token is not None:
                    _identity.reset(token)
                if api:
                    self.polling -= 1
                else:
                    self.active -= 1

    return Admission()


class Runner:
    def __init__(self, server: "EmbeddedServer", task: "asyncio.Task[None]") -> None:
        self.server, self.task = server, task

    async def cleanup(self) -> None:
        self.server.should_exit = True
        await self.task


class EmbeddedServer(uvicorn.Server):
    @contextlib.contextmanager
    def capture_signals(self) -> Iterator[None]:
        yield


async def start(bot: "ResearchBot") -> Runner:
    server = EmbeddedServer(
        uvicorn.Config(
            create_app(bot),
            host=settings.agent_api_host,
            port=settings.agent_api_port,
            proxy_headers=False,
            access_log=False,
            server_header=False,
            timeout_graceful_shutdown=10,
        )
    )
    task = asyncio.create_task(server.serve())
    try:
        async with asyncio.timeout(10):
            while not server.started:
                if task.done():
                    await task
                    raise RuntimeError("MCP server failed to start")
                await asyncio.sleep(0.01)
    except BaseException:
        server.should_exit = True
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        raise
    return Runner(server, task)
