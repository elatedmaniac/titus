"""The agent's browser, over MCP."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from typing import Any

from . import context
from .config import settings

log = logging.getLogger("discord-bot.browser")

_TIMEOUT = 60.0

_LEASE_WAIT = 20.0

_client: Any = None
_lock = asyncio.Lock()

# The lease. See _claim().
_lease = asyncio.Lock()
_holder: str | None = None


class Busy(RuntimeError):
    """Another turn holds the browser. Distinct from 'the browser is down'."""


class ToolError(RuntimeError):
    """The server ran the tool and it failed. Distinct from 'it did not run'."""


async def _claim() -> None:
    """Take the browser for this turn, or say who has it."""
    global _holder
    rid = context.current().request_id or "anonymous"
    if _holder == rid:
        return
    try:
        await asyncio.wait_for(_lease.acquire(), timeout=_LEASE_WAIT)
    except TimeoutError:
        raise Busy(
            "The browser is in use by another request and did not free up. "
            "Try a source that does not need it, or ask again shortly."
        ) from None
    _holder = rid


async def release(rid: str) -> None:
    """End this turn's lease and DISCARD the page."""
    global _holder
    if _holder is None or _holder != rid:
        return
    _holder = None
    if _client is not None:
        with contextlib.suppress(Exception):
            await asyncio.wait_for(
                _client.call_tool_async("release", "browser_close", {}), timeout=15.0
            )
    with contextlib.suppress(RuntimeError):
        _lease.release()


def enabled() -> bool:
    """False ships inert: no URL, no tools, and the model is never shown them."""
    return bool(settings.browser_mcp_url)


async def _connect() -> Any:
    """The MCP session, started once and kept."""
    global _client
    async with _lock:
        if _client is None:
            from strands.tools.mcp import MCPClient

            client = MCPClient(url=settings.browser_mcp_url, startup_timeout=30)
            await asyncio.to_thread(client.start)
            _client = client
            log.info("browser: connected to %s", settings.browser_mcp_url)
            await _reconcile(client)
        return _client


EXPECTED = (
    "browser_navigate",
    "browser_snapshot",
    "browser_click",
    "browser_type",
    "browser_wait_for",
    "browser_close",
)

NEVER = (
    "browser_evaluate",  # arbitrary JavaScript in the page
    "browser_run_code_unsafe",  # arbitrary Playwright code
    "browser_file_upload",  # reaches the filesystem
    "browser_network_requests",  # every request the page made, query strings included
    "browser_network_request",  # SINGULAR: issues one. An HTTP client with no host pinning
)


async def _reconcile(client: Any) -> None:
    """Check the server still offers what we call."""
    try:
        offered = {t.tool_name for t in await asyncio.to_thread(client.list_tools_sync)}
    except Exception as exc:  # noqa: BLE001 — a probe, not a dependency
        log.warning("browser: could not list tools (%s); continuing", exc.__class__.__name__)
        return
    missing = sorted(set(EXPECTED) - offered)
    if missing:
        log.error(
            "browser: server no longer offers %s — those tools will fail at call "
            "time; the server is at a version this bot was not written against",
            ", ".join(missing),
        )
    log.info(
        "browser: %d tools offered, %d mapped, %d unmapped%s",
        len(offered),
        len(set(EXPECTED) & offered),
        len(offered - set(EXPECTED)),
        ""
        if not (offered & set(NEVER))
        else f" (including {len(offered & set(NEVER))} we deliberately never call)",
    )


async def aclose() -> None:
    """Shut the session down. Never raises -- this runs on the way out."""
    global _client
    if _client is not None:
        with contextlib.suppress(Exception):
            await asyncio.to_thread(_client.stop, None, None, None)
        _client = None


async def call(name: str, arguments: dict[str, Any]) -> str:
    """Invoke one playwright-mcp tool and return its text."""
    await _claim()
    for attempt in (1, 2):
        client = await _connect()
        try:
            result = await asyncio.wait_for(
                client.call_tool_async(f"b{attempt}", name, arguments), timeout=_TIMEOUT
            )
            break
        except TimeoutError:
            raise
        except Exception:
            if attempt == 2:
                raise
            log.warning("browser: session lost on %s, reconnecting", name)
            await aclose()
    return _text_of(result, name)


def _text_of(result: Any, name: str) -> str:
    """The text of an MCP tool result, or an exception if it failed."""
    if isinstance(result, dict):
        blocks = result.get("content") or []
        failed = bool(result.get("isError")) or result.get("status") == "error"
    else:  # pragma: no cover — the SDK's shape today is a dict
        blocks = getattr(result, "content", None) or []
        failed = bool(getattr(result, "isError", False))
    parts = []
    for block in blocks:
        if isinstance(block, dict):
            parts.append(block.get("text") or f"[{sorted(block)} content]")
        else:
            parts.append(getattr(block, "text", None) or f"[{type(block).__name__}]")
    text = "\n".join(p for p in parts if p).strip()
    if failed:
        raise ToolError(f"{name}: {text[:300] or 'the browser reported an error'}")
    return text
