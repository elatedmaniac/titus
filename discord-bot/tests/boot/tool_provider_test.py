"""The catalog tool provider: flat mode equals today's list, domains partition it."""

from _check import check_true, expect, summary  # noqa: E402

import asyncio
from unittest.mock import patch

from strands.tools.tool_provider import ToolProvider

from app import agent, tool_provider, tools
from app.config import settings


def names(specs):
    return [s["function"]["name"] for s in specs]


# Every tool the bot can ever offer, whatever is configured here.
static = []
for group in (
    tools._WEB,
    tools._RAG,
    tools._BROWSER,
    tools._TICKET,
    tools._REASONING,
    tools._INTEL,
    tools._MARKETS,
    tools._MACRO,
    tools._TRAVEL,
    tools._VIDEO,
    tools._TIME,
    tools._INTEGRITY,
    tools._OFFSHORE,
    tools._SANCTIONS,
    tools._POLITICS,
    tools._DS,
    tools._BINARY,
    tools._GRAPH,
    tools._GRAPH_PROVISIONING,
    tools._RESOURCE_TOOLS,
):
    static += names(group)


# Core and the domains place every tool exactly once, and name only real tools.
placed = [n for n in static if tool_provider.domain_of(n) is not None]
check_true(sorted(set(static) - set(placed)), placed == static)
listed = set(tool_provider.CORE)
for _, members in tool_provider.DOMAINS.values():
    check_true(listed & members, not (listed & members))
    listed |= members
check_true(listed - set(static), listed <= set(static))

expect(isinstance(agent.provider, ToolProvider))


async def main():
    pass
    with patch.object(settings, "tool_catalog", "off"):
        for tier in ("reader", "operator", "admin"):
            flat = await agent.provider.specs(tier=tier)
            check_true(tier, flat == tools.build_tools(tier))
            # The domains cover the flat list, keeping its order.
            parts = list(await agent.provider.specs(domain="core", tier=tier))
            for d in tool_provider.DOMAINS:
                parts += await agent.provider.specs(domain=d, tier=tier)
            check_true(tier, sorted(names(parts)) == sorted(names(flat)))
            expect([s for s in flat if s in parts] == flat)

        graph = names(await agent.provider.specs(tier="admin", domain="graph"))
        check_true(graph, graph and set(graph) <= tool_provider.DOMAINS["graph"][1])
        expect("rag_search" not in graph)

        loaded = await agent.provider.load_tools(tier="operator")
        expect([t.tool_name for t in loaded] == names(tools.build_tools("operator")))

        # No tier, an unknown tier or an unknown domain is refused, never widened.
        for bad in (
            lambda: agent.provider.load_tools(),
            lambda: agent.provider.specs(tier="root"),
            lambda: agent.provider.specs(tier="reader", domain="everything"),
        ):
            try:
                await bad()
            except ValueError:
                pass
            else:
                raise AssertionError("fail-open")

        # A patched builder is what the provider offers.
        stub = [tools._fn("only_tool", "Only.", {}, [])]
        with patch.object(agent, "build_tools", return_value=stub):
            expect(names(await agent.provider.specs(tier="reader")) == ["only_tool"])


asyncio.run(main())
raise SystemExit(summary())
