"""The tiered surface: core plus load_tools at the start, one domain per load, capped."""

from _check import check_true, expect, summary  # noqa: E402

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from strands.tools.registry import ToolRegistry

from app import agent, tool_provider, tools
from app.config import settings
from app.context import RequestContext, bind, current

ctx = RequestContext(
    google_email="op@example.com",
    discord_id="1",
    channel_id="2",
    thread_id="2",
    is_admin=False,
    exec_preapproved=False,
    request_approval=AsyncMock(return_value=False),
    emit_file=AsyncMock(),
    tier="operator",
    request_id="r1",
)


def names(specs):
    return [s["function"]["name"] for s in specs]


def handle(registry):
    return SimpleNamespace(agent=SimpleNamespace(tool_registry=registry), invocation_state={})


async def main():
    pass
    # Task grants are another suite's concern: here every tool the tier allows is held.
    with (
        patch.object(settings, "tool_catalog", "off"),
        patch.object(tools, "access_denial", lambda name, args=None: None),
        bind(ctx),
    ):
        # flat: what it always was.
        with patch.object(settings, "tool_surface", "flat"):
            expect(names(await agent._offered("operator")) == names(tools.build_tools("operator")))

        with patch.object(settings, "tool_surface", "tiered"):
            avail = names(tools.build_tools("operator"))
            offered = names(await agent._offered("operator"))
            core = [n for n in avail if n in tool_provider.CORE]
            check_true(offered, offered == core + [tool_provider.LOAD_TOOLS])
            expect("run_python" not in offered and "rag_ingest_url" not in offered)

            # A domain whose tools this caller actually holds, and one it does not.
            domain = next(
                d for d, (_, members) in tool_provider.DOMAINS.items() if members & set(avail)
            )
            members = tool_provider.DOMAINS[domain][1]
            with patch.object(settings, "tool_surface_preload", f"{domain}, nope"):
                pre = names(await agent._offered("operator"))
                check_true(
                    pre,
                    pre == core + [n for n in avail if n in members] + [tool_provider.LOAD_TOOLS],
                )

            # The router loads one domain into a live registry, once.
            registry = ToolRegistry()
            registry.process_tools([agent._as_tool(s) for s in await agent._offered("operator")])
            h = handle(registry)
            text = await agent._load_domain(h, {"domain": domain})
            check_true(text, text.startswith(f"Loaded the {domain} tools"))
            expect(set(registry.registry) == set(offered) | (members & set(avail)))
            # The reply names each tool with its parameters, required first, optional marked.
            first = sorted(members & set(avail))[0]
            check_true(text, f"{first}(" in text and "before answering" in text)
            again = await agent._load_domain(h, {"domain": domain})
            check_true(again, "already loaded" in again and f"{first}(" in again)
            # Loading the same domain over and over is a repeated call: throttled past the
            # cap, so the loop guard ends the turn instead of the model looping on the router.
            with patch.object(settings, "max_repeat_tool_calls", 2):
                before = current().loop.throttled_in_a_row
                again = await agent._load_domain(h, {"domain": domain})
                check_true(again, again.startswith("Throttled:") and f"{first}(" in again)
                expect(current().loop.throttled_in_a_row == before + 1)
            expect("Unknown domain" in await agent._load_domain(h, {"domain": "everything"}))

            # Tier still applies inside a loaded domain: nothing beyond build_tools appears.
            second = next(d for d in tool_provider.DOMAINS if d != domain)
            await agent._load_domain(h, {"domain": second})
            allowed = set(avail) | {tool_provider.LOAD_TOOLS}
            check_true(set(registry.registry) - allowed, set(registry.registry) <= allowed)

            # Two domains per message, then the router says so.
            third = next(d for d in tool_provider.DOMAINS if d not in (domain, second))
            text = await agent._load_domain(h, {"domain": third})
            check_true(text, "No more domains" in text)
            expect(not (tool_provider.DOMAINS[third][1] & set(registry.registry)))

            # No agent to register on (a transport that cannot): a plain refusal.
            expect(
                "cannot be loaded"
                in await agent._load_domain(
                    SimpleNamespace(agent=None, invocation_state={}), {"domain": domain}
                )
            )

            # Systems of record: a question that names one gets its domain from the start.
            expect(tool_provider.records_for("What is MITRE ATT&CK technique T1584?") == ["intel"])
            expect(tool_provider.records_for("Who owns King.com Limited?") == ["integrity"])
            expect(tool_provider.records_for("Is CVE-2024-3094 in KEV?") == ["intel"])
            expect(tool_provider.records_for("What is a mango? Co-founders dissolved it.") == [])
            # A sanctions question loads the integrity tools but does not hold the web back:
            # a category question needs a search to find the names to screen.
            crypto = "Tell me about sanctioned people in the crypto industry."
            expect(tool_provider.records_for(crypto) == [])
            expect(tool_provider.domains_for(crypto) == ["integrity"])
            expect(tool_provider.record_first(crypto, [], "web_search") is None)
            expect(
                tool_provider.domains_for("Is Acme Ltd sanctioned?") == ["integrity"]
                and tool_provider.record_first("Is Acme Ltd sanctioned?", [], "web_search")
            )
            for record_domain in tool_provider.RECORDS:
                members = tool_provider.DOMAINS[record_domain][1]
                if not members & set(avail):
                    continue
                q = {
                    "intel": "Is CVE-2024-3094 in KEV?",
                    "politics": "Which PACs donated to Senator Cruz, and how did he vote on H.R. 1?",
                }.get(record_domain, "Who owns Acme Ltd?")
                pre = names(await agent._offered("operator", q))
                check_true(
                    pre,
                    pre == core + [n for n in avail if n in members] + [tool_provider.LOAD_TOOLS],
                )
                # Loading a domain already offered says so instead of "none available".
                registry = ToolRegistry()
                registry.process_tools(
                    [agent._as_tool(s) for s in await agent._offered("operator", q)]
                )
                text = await agent._load_domain(handle(registry), {"domain": record_domain})
                check_true(text, "already offered" in text)
            # The web waits for the record; a non-web tool never does.
            wait = tool_provider.record_first("Is CVE-2024-3094 in KEV?", [], "web_search")
            check_true(wait, wait and "threat_lookup" in wait)
            expect(
                tool_provider.record_first(
                    "Is CVE-2024-3094 in KEV?", ["threat_lookup"], "web_search"
                )
                is None
            )
            expect(tool_provider.record_first("Is CVE-2024-3094 in KEV?", [], "rag_search") is None)
            expect(tool_provider.record_first("What is a mango?", [], "web_search") is None)


async def out_of_tier_dispatch():
    """Under `tiered`, a tool that exists in DISPATCH but sits above the caller's tier is
    refused at dispatch even when the model names it directly, and its handler never runs."""
    from app import toolauthz

    toolauthz.load_policy()
    above = sorted(n for n, need in tools.TOOL_TIER.items() if need == "admin")
    check_true("there is an admin-only tool to try", bool(above))
    spy = AsyncMock(return_value="MUST NOT RUN")
    with (
        patch.object(settings, "tool_surface", "tiered"),
        bind(ctx),
    ):
        offered = set(names(await agent._offered("operator")))
        for domain in tool_provider.DOMAINS:
            offered |= set(names(await agent.provider.specs(tier="operator", domain=domain)))
        check_true("no domain offers an operator any admin-only tool", not (offered & set(above)))
        for name in above[:3]:
            with patch.dict(agent.DISPATCH, {name: spy}):
                result = await agent._run_tool(name, {})
            check_true(
                f"out-of-tier {name} dispatched by name is refused",
                "MUST NOT RUN" not in str(result),
            )
        check_true("...and no out-of-tier handler ran", spy.await_count == 0)


asyncio.run(main())
asyncio.run(out_of_tier_dispatch())
raise SystemExit(summary())
