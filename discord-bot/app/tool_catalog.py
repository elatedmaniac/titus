"""The control plane's datastore tool catalog, merged into the model's tool list.

discord-link decides which datastore tools (RAG, graph, tickets) a person may see:
live tier, private research and the corpus curator's shared scope. The bot keeps
deciding what it is wired to reach (`tools.tool_enabled`). A tool is offered only
when both agree.

DISCORD_TOOL_CATALOG:
  off     the bot's own tables decide (default)
  shadow  the bot's tables decide; the catalog is fetched and every disagreement logged
  on      the catalog decides who; an unreachable catalog offers no datastore tools
"""

from __future__ import annotations

import json
import logging
import time
from contextvars import ContextVar
from typing import Any

from .config import settings
from .context import RequestContext, current
from .identity import LinkClient

log = logging.getLogger("discord-bot.tool_catalog")

# Tools whose services take task grants, so discord-link must know them to mint one.
# preference_note is not here: it writes the bot's own preference store and never asks for
# a grant (the catalog refuses an entry with no operations).
CATALOG_TOOLS = frozenset(
    {
        "rag_search",
        "rag_list",
        "rag_read_document",
        "rag_ingest_url",
        "rag_ingest_arxiv",
        "rag_delete",
        "graph_schema",
        "graph_query",
        "graph_write",
        "graph_list",
        "graph_status",
        "graph_create",
        "graph_recover",
        "ticket_start",
        "ticket_log",
        "ticket_handoff",
        "report_publish",
        "ticket_recall",
        "ticket_update",
        "ticket_close",
    }
)
# A tier change reaches the offered list within this long; every call is still
# authorized live, so a stale list can only offer a tool that is then refused.
TTL_SECONDS = 60.0

# The catalog tool whose handler is running, set by trusted dispatch code (never the
# model), and the approval granted for this call. Task bundles minted while a catalog
# tool runs name it, so discord-link can hold the bundle to that tool's operations.
current_tool: ContextVar[str | None] = ContextVar("catalog_tool", default=None)
current_approval: ContextVar[str | None] = ContextVar("catalog_approval", default=None)

_cache: dict[tuple[str, str, str], tuple[float, dict[str, Any]]] = {}
counters = {"mismatch": 0, "unavailable": 0}


def bundle_scope() -> dict[str, str]:
    """Extra `/task-bundles` fields for the running catalog tool (empty when none)."""
    tool = current_tool.get()
    if tool is None or settings.tool_catalog == "off":
        return {}
    approval = current_approval.get()
    return {"tool": tool, **({"approval_id": approval} if approval else {})}


def scope_key() -> tuple[str, ...]:
    """Part of a grant cache key: a bundle renews only for the tool (and approval)
    it was minted for, since discord-link compares the persisted manifest."""
    scope = bundle_scope()
    if not scope:
        return ()  # bundles naming no tool keep their established cache keys
    return (scope["tool"], scope.get("approval_id", ""))


def _discord_id(ctx: RequestContext) -> str:
    # Feed polling acts for the configured curator binding (as task_grants does).
    return settings.feed_owner_id if ctx.discord_id == "feed-poller" else ctx.discord_id


def _valid(body: Any) -> bool:
    if not isinstance(body, dict) or not isinstance(body.get("revision"), str):
        return False
    listed = body.get("tools")
    if not isinstance(listed, list):
        return False
    for tool in listed:
        spec = tool.get("spec") if isinstance(tool, dict) else None
        if (
            not isinstance(spec, dict)
            or tool.get("name") not in CATALOG_TOOLS
            or spec.get("name") != tool["name"]
            or not isinstance(spec.get("parameters"), dict)
        ):
            return False
    return True


async def fetch(ctx: RequestContext) -> dict[str, Any] | None:
    """This caller's catalog, cached briefly; None when it cannot be had."""
    workspace = "private" if ctx.private_research else "public"
    key = (_discord_id(ctx), workspace, ctx.role)
    hit = _cache.get(key)
    if hit and hit[0] > time.monotonic():
        return hit[1]
    client = LinkClient()
    try:
        body = await client.tool_catalog(key[0], workspace=workspace, role=ctx.role or None)
    except Exception as exc:  # noqa: BLE001 -- any failure means "no catalog"
        counters["unavailable"] += 1
        log.warning("tool catalog unavailable rid=%s err=%s", ctx.request_id, type(exc).__name__)
        return None
    finally:
        await client.aclose()
    if not _valid(body):
        counters["unavailable"] += 1
        log.warning("tool catalog malformed rid=%s", ctx.request_id)
        return None
    _cache[key] = (time.monotonic() + TTL_SECONDS, body)
    return body


def _name(spec: dict[str, Any]) -> str:
    return spec["function"]["name"]


def _comparable(spec: dict[str, Any]) -> dict[str, Any]:
    """A spec without its scope enum: the catalog narrows that one on purpose."""
    spec = json.loads(json.dumps(spec))
    scope = spec.get("parameters", {}).get("properties", {}).get("scope")
    if isinstance(scope, dict):
        scope.pop("enum", None)
    return spec


# Modes in which an unreachable catalog withholds the datastore tools rather than falling
# back to the local list. selfcheck checks these are legal settings.tool_catalog values.
FAIL_CLOSED_MODES = frozenset({"enforce"})


async def surface(local: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The tool list to offer: `local` (from tools.build_tools) per the catalog mode."""
    mode = settings.tool_catalog
    if mode == "off":
        return local
    from .tools import tool_enabled  # tools imports this module's callers

    ctx = current()
    catalog = await fetch(ctx)
    if catalog is None:
        if mode in FAIL_CLOSED_MODES:  # an unreachable catalog offers no datastore tool
            return [t for t in local if _name(t) not in CATALOG_TOOLS]
        return local
    offered = {t["name"]: t for t in catalog["tools"] if tool_enabled(t["name"])}
    if mode == "shadow":
        mine = {_name(t): t["function"] for t in local if _name(t) in CATALOG_TOOLS}
        drift = sorted(
            n
            for n in set(mine) & set(offered)
            if _comparable(mine[n]) != _comparable(offered[n]["spec"])
        )
        if set(mine) != set(offered) or drift:
            counters["mismatch"] += 1
            log.warning(
                "tool catalog mismatch rid=%s revision=%s only_bot=%s only_catalog=%s drift=%s",
                ctx.request_id,
                catalog["revision"],
                sorted(set(mine) - set(offered)),
                sorted(set(offered) - set(mine)),
                drift,
            )
        return local
    # on: keep the bot's ordering; catalog specs replace the bot's for its tools.
    out: list[dict[str, Any]] = []
    for spec in local:
        name = _name(spec)
        if name not in CATALOG_TOOLS:
            out.append(spec)
        elif name in offered:
            out.append({"type": "function", "function": offered.pop(name)["spec"]})
    out += [{"type": "function", "function": t["spec"]} for t in offered.values()]
    return out
