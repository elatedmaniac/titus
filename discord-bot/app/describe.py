"""What this bot is, read from the code that runs it: python -m app.describe [--json].

Offline and secret-free: no network, no tokens, no message content. The generator
(scripts/describe.py) turns this into docs/SYSTEM.md, so the commands, tools,
datastores and listeners documented there are the ones this build mounts.
"""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path
from typing import Any


def _commands() -> list[dict[str, Any]]:
    from . import bot as gateway
    from .command_policy import MINIMUM, SUBCOMMANDS

    out = []
    for cmd in sorted(gateway.bot.tree.get_commands(), key=lambda c: c.name):
        entry: dict[str, Any] = {
            "name": cmd.name,
            "description": cmd.description,
            "tier": MINIMUM.get(cmd.name),
            "leaves": [],
        }
        stack: list[tuple[tuple[str, ...], Any]] = [((), cmd)]
        while stack:
            path, node = stack.pop()
            subs = getattr(node, "commands", None)
            if subs:
                for sub in subs:
                    stack.append(((*path, sub.name), sub))
            elif path:
                entry["leaves"].append(
                    {
                        "name": " ".join(path),
                        "description": node.description,
                        "tier": SUBCOMMANDS.get((cmd.name, path[0]), MINIMUM.get(cmd.name)),
                    }
                )
        entry["leaves"].sort(key=lambda leaf: leaf["name"])
        out.append(entry)
    return out


def _tools() -> dict[str, Any]:
    from . import tool_catalog, tool_provider, tools
    from .config import settings

    names = sorted(tools.DISPATCH)
    gated = set(tools.APPROVAL)
    rows = []
    for name in names:
        domain = tool_provider.domain_of(name)
        rows.append(
            {
                "name": name,
                "domain": domain or "-",
                "tier": tools.TOOL_TIER.get(name),
                "approval": name in gated,
                "catalog": name in tool_catalog.CATALOG_TOOLS,
                "enabled": bool(tools.tool_enabled(name)),
            }
        )
    return {
        "surface": settings.tool_surface,
        "core": sorted(tool_provider.CORE),
        "domains": {
            d: {"summary": summary, "tools": sorted(members)}
            for d, (summary, members) in sorted(tool_provider.DOMAINS.items())
        },
        "max_loads_per_message": tool_provider.MAX_LOADS,
        "tools": rows,
    }


def _cache() -> dict[str, Any]:
    from . import upstream_cache

    return {
        name: {
            "ttl_s": p.ttl,
            "stale_while_revalidate_s": p.stale_while_revalidate,
            "stale_if_error_s": p.stale_if_error,
            "negative_ttl_s": p.negative_ttl,
        }
        for name, p in sorted(upstream_cache.POLICIES.items())
    }


def _datastores() -> list[dict[str, str]]:
    from .config import settings

    feeds = Path(settings.feed_db_path)
    rows = [
        ("feed index", feeds),
        ("upstream cache", Path(settings.upstream_cache_path)),
        ("operation watch", feeds.with_name("operation-watch.sqlite")),
        ("data catalog", feeds.with_name("data-catalog.sqlite")),
    ]
    return [{"name": n, "path": str(p), "kind": "sqlite"} for n, p in rows]


def _mcp_tools() -> list[str]:
    tree = ast.parse((Path(__file__).parent / "mcp_api.py").read_text())
    found = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for deco in node.decorator_list:
                target = deco.func if isinstance(deco, ast.Call) else deco
                if isinstance(target, ast.Attribute) and target.attr == "tool":
                    found.append(node.name)
    return sorted(found)


def _listeners() -> list[dict[str, Any]]:
    from .config import settings

    out = []
    if settings.metrics_port:
        out.append(
            {
                "name": "metrics",
                "port": settings.metrics_port,
                "path": "GET /metrics",
                "auth": "network",
            }
        )
        out.append(
            {
                "name": "operation completions",
                "port": settings.metrics_port,
                "path": "POST /operations/completed",
                "auth": "bearer OPERATION_NOTIFY_TOKEN",
                "enabled": bool(settings.operation_notify_token),
            }
        )
    out.append(
        {
            "name": "MCP agent API",
            "port": settings.agent_api_port,
            "path": "streamable HTTP (FastMCP)",
            "auth": "Cloudflare Access identity headers",
            "enabled": bool(settings.agent_api_enabled),
            "tools": _mcp_tools(),
        }
    )
    from .session_api import OPENAPI

    out.append(
        {
            "name": "HTTP agent API",
            "port": settings.agent_api_port,
            "path": "/api (OpenAPI 3.1 at /api/openapi.json)",
            "auth": "Cloudflare Access identity headers",
            "enabled": bool(settings.agent_api_enabled),
            "tools": [
                f"{method.upper()} {path}"
                for path, item in OPENAPI["paths"].items()
                for method in item
                if method != "parameters"
            ],
        }
    )
    return out


def describe() -> dict[str, Any]:
    return {
        "service": "discord-bot",
        "commands": _commands(),
        "tool_surface": _tools(),
        "upstream_cache": _cache(),
        "datastores": _datastores(),
        "listeners": _listeners(),
    }


def main(argv: list[str]) -> int:
    data = describe()
    if "--json" in argv:
        print(json.dumps(data, indent=2, sort_keys=True))
        return 0
    for cmd in data["commands"]:
        print(
            f"/{cmd['name']} ({cmd['tier'] or 'everyone'}): "
            + ", ".join(leaf["name"] for leaf in cmd["leaves"])
        )
    print(
        f"tool surface: {data['tool_surface']['surface']}, {len(data['tool_surface']['tools'])} tools"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
