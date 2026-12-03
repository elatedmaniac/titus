"""The tools offered to the model, loaded by domain.

One strands `ToolProvider` fronts both the bot's own tables (`tools.build_tools`)
and the control-plane catalog (`tool_catalog.surface`), so every path that
offers tools -- the flat surface today, `load_tools(domain)` and external MCP
servers later -- goes through the same filters and the same adapter.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable, Sequence
from typing import Any

from strands.tools.tool_provider import ToolProvider
from strands.types.tools import AgentTool

from . import sanctions, tool_catalog

log = logging.getLogger("discord-bot.tool_provider")

TIERS = ("reader", "operator", "admin")

# Always offered: finding things, reading them, and the ticket the work lives on.
CORE: frozenset[str] = frozenset(
    {
        "rag_search",
        "rag_read_document",
        "web_fetch",
        "web_search",
        "ticket_start",
        "ticket_log",
        "ticket_ask",
        "ticket_handoff",
        "ticket_recall",
        "ticket_update",
        "ticket_close",
        "goal_plan",
        "goal_milestone",
        "report_publish",
        "preference_note",
        # Registered databases come before web search for numbers, so they are always offered.
        "source_describe",
        "source_fetch",
        # Reasons over what any domain's tools recorded, so it belongs to none of them.
        "research_brief",
        "rule_propose",
        # The model has no clock: every question about "today" starts here.
        "time_now",
    }
)

# Loaded on demand. The one-line summary is what the model routes on.
DOMAINS: dict[str, tuple[str, frozenset[str]]] = {
    "corpus": (
        "Add to, list, or remove from the research library; arXiv search and feeds.",
        frozenset(
            {
                "feed_status",
                "rag_ingest_url",
                "rag_ingest_attachment",
                "arxiv_search",
                "rag_ingest_arxiv",
                "rag_list",
                "rag_delete",
            }
        ),
    ),
    "datasets": (
        "Find and fetch public datasets (Kaggle, Hugging Face) and JSON data APIs.",
        frozenset({"dataset_search", "dataset_files", "dataset_fetch", "data_api_get"}),
    ),
    "compute": (
        "Run Python in the sandbox: profile, prepare, query (SQL), rank, model, trend and forecast data, "
        "save notebooks.",
        frozenset(
            {
                "dataset_trend",
                "dataset_forecast",
                "dataset_profile",
                "dataset_prepare",
                "dataset_rank",
                "dataset_baseline",
                "dataset_query",
                "run_python",
                "save_notebook",
            }
        ),
    ),
    "graph": (
        "Graph, collection and database resources: query, write, provision, import, share.",
        frozenset(
            {
                "graph_schema",
                "graph_query",
                "graph_write",
                "graph_create",
                "graph_list",
                "graph_status",
                "graph_recover",
                "resource_list",
                "resource_create",
                "resource_status",
                "resource_recover",
                "resource_purge",
                "resource_permissions",
                "resource_share",
                "resource_unshare",
                "collection_info",
                "collection_query",
                "collection_upsert",
                "collection_delete_points",
                "operation_cancel",
                "import_plan",
                "import_status",
                "import_approve",
                "import_execute",
                "import_cancel",
                "database_schema",
                "database_query",
                "database_mutate",
                "database_plan",
                "database_backup",
                "database_restore",
            }
        ),
    ),
    "markets": (
        "Market and policy data from QuiverQuant: congressional and Trump trades, lobbying, "
        "government contracts, a company's political exposure in one call, off-exchange "
        "volume, corporate flights, recent legislation and keyword-searchable bill summaries.",
        frozenset({"quiver_data", "quiver_top", "quiver_exposure"}),
    ),
    "macro": (
        "US economic data from FRED: GDP, jobs, inflation, rates, sentiment, wages and "
        "buying power; any FRED series by id or search.",
        frozenset({"economy_snapshot", "fred_series", "fred_search"}),
    ),
    "travel": (
        "Trip planning from Google Maps and Google Flights: places ranked by rating near "
        "where you stay, what reviewers say about one, routes between stops, and fares.",
        frozenset({"places_search", "place_reviews", "route_plan", "flights_search"}),
    ),
    "video": (
        "YouTube videos on a topic: talks, tutorials, walkthroughs and demos, for people "
        "who learn by watching.",
        frozenset({"youtube_search"}),
    ),
    "integrity": (
        "Company ownership, filings, federal money: GLEIF legal entities "
        "and parents, SEC EDGAR filers and full-text search, USAspending recipients and "
        "awards, ICIJ Offshore Leaks (Panama/Paradise/Pandora Papers) companies, officers "
        "and connections, and federal contractors matched to them; sanctions, politically exposed "
        "persons and watch lists (OpenSanctions). For fraud, shell companies and who-owns-what.",
        frozenset(
            {
                "lei_lookup",
                "sec_company",
                "sec_search",
                "federal_recipient",
                "federal_awards",
                "offshore_search",
                "offshore_node",
                "offshore_path",
                "offshore_contractors",
                "sanctions_screen",
            }
        ),
    ),
    "politics": (
        "Money in politics from the primary records: Lobbying Disclosure Act filings "
        "(who paid whom to lobby on what), FEC itemized contributions and PAC disbursements, "
        "members of Congress with their FEC ids, and bills with their recorded roll-call "
        "votes; since 1987, members' committees, caucuses and voting partners from the local "
        "congress graph. For lobbying, campaign finance, voting records and who sits with whom.",
        frozenset(
            {
                "member_lookup",
                "lobbying_filings",
                "fec_contributions",
                "congress_votes",
                "congress_graph",
            }
        ),
    ),
    "reversing": (
        "Static reverse engineering of an attached executable, library, firmware or other "
        "binary: what it is, its notable strings, imports, functions and decompiled code. "
        "The file is analysed, never run.",
        frozenset({"binary_open", "binary_inspect", "binary_extract"}),
    ),
    "intel": (
        "Threat intelligence: look up and export indicators.",
        frozenset({"threat_lookup", "threat_export"}),
    ),
    "browser": (
        "Drive a web browser for pages that need clicks, typing or JavaScript.",
        frozenset({"browser_navigate", "browser_click", "browser_type", "browser_wait_for"}),
    ),
}


LOAD_TOOLS = "load_tools"
# Domains the model may load in one message: a wrong guess gets one retry.
MAX_LOADS = 2


def load_tools_spec() -> dict[str, Any]:
    """The model-facing router: one line per domain, and the domain is an enum."""
    index = "\n".join(f"- {name}: {summary}" for name, (summary, _) in DOMAINS.items())
    return {
        "type": "function",
        "function": {
            "name": LOAD_TOOLS,
            "description": (
                "Load a group of tools for the rest of this message. Call this FIRST "
                "when the task needs one of these and the tool is not offered yet:\n"
                f"{index}\nAt most {MAX_LOADS} domains per message, so choose the one "
                "the task actually needs."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "domain": {"type": "string", "enum": list(DOMAINS)},
                },
                "required": ["domain"],
            },
        },
    }


def capabilities(tier: str, *, private: bool = False) -> str:
    """How the harness runs tools, and what this tier can reach, generated from the code: the
    domains whose tools the tier holds (from DOMAINS and build_tools), and the registered
    sources (source_specs). A model asked what it can do had answered from memory that it
    could not call tools in parallel and had no structured data beyond Comtrade; neither was
    true. This is the place it reads the answer instead."""
    from . import source_specs, tools
    from .config import settings

    held = {s["function"]["name"] for s in tools.build_tools(tier)}
    if private:
        held &= tools.PRIVATE_TOOLS
    domains = [
        f"{name} ({len(members & held)})"
        for name, (_summary, members) in DOMAINS.items()
        if members & held and name != "core"
    ]
    sources = sorted(source_specs.load())
    # From tools.parallelizable: what serialises a batch is a shared exclusive resource or the
    # metered budget, nothing else (an approval card does not).
    shared = sorted(
        set(tools._EXCLUSIVE.values()) - {v for v in tools._EXCLUSIVE.values() if ":" in v}
    )
    lines = [
        "How your tools run here (from the harness, not a guess): calls you make together in "
        "one turn run at the same time, except two that need the same "
        + " or ".join(shared)
        + ", or metered searches past this message's budget ("
        + str(settings.metered_calls_per_run)
        + "). So ask for independent lookups together. An approval card shows the exact URL, "
        "statement, sample rows or value before anything runs.",
    ]
    if domains:
        lines.append(
            "Tool domains you can load with load_tools (tools you hold in each): "
            + ", ".join(domains)
            + ". Each domain has its own dedicated tools for its records (FEC, congress.gov, "
            "FRED, QuiverQuant, NVD and so on); those are not 'registered sources'."
        )
    if sources and not private:
        lines.append(
            "Registered sources for source_describe and source_fetch: " + ", ".join(sources) + "."
        )
    lines.append(
        "When asked what you can do, answer from this and from the tool list, or call a tool "
        "to check; never describe your own tools or limits from memory."
    )
    return "\n\n" + "\n".join(lines)


def preload_domains() -> list[str]:
    """Domains to load before the first model call, from settings; unknown names are dropped."""
    from .config import settings

    wanted = [d.strip() for d in settings.tool_surface_preload.split(",") if d.strip()]
    unknown = [d for d in wanted if d not in DOMAINS]
    if unknown:
        log.warning("tool_surface_preload names unknown domains: %s", unknown)
    return [d for d in wanted if d in DOMAINS]


# Systems of record: a domain whose tools ARE the record for a kind of subject, and the
# evidence in a question that it is about such a subject. A question that names one gets
# the domain's tools from its first step (no load_tools round trip), and the open web is
# refused until the record has been consulted. The evidence is deliberately specific: an
# identifier, a source's name, or the vocabulary of that kind of subject.
RECORDS: dict[str, tuple[str, re.Pattern[str]]] = {
    "intel": (
        "a CVE or an ATT&CK technique, group or software",
        re.compile(
            r"\bCVE-\d{4}-\d{4,}\b|\b(?:T|TA|G|S|M)\d{4}(?:\.\d{3})?\b|att&ck|\bmitre\b|"
            r"\bkev\b|\bepss\b|\bcvss\b|\bnvd\b|known exploited",
            re.I,
        ),
    ),
    "integrity": (
        "a company's identity, status, owners, federal awards or Offshore Leaks records",
        re.compile(
            r"\blei\b|gleif|usaspending|\bedgar\b|\bsec filing|federal (?:contract|award|"
            r"money|recipient|fund)|offshore leaks|\bicij\b|(?:panama|paradise|pandora) "
            r"papers|parent company|ultimate parent|subsidiar|incorporated|struck off|"
            r"shell compan|beneficial owner|ownership chain|intermediar|"
            r"\b(?:ltd|limited|inc|llc|plc|gmbh|s\.a\.|s\.r\.l\.|s\.à r\.l\.|sarl|pte|"
            r"b\.v\.|n\.v\.|aps|a/s|pty|corp|co\.)(?![\w-])",
            re.I,
        ),
    ),
    "politics": (
        "a lobbying filing, a campaign contribution, a PAC, a member of Congress or a roll call",
        re.compile(
            r"lobby|\bpacs?\b|super pac|\bfec\b|campaign (?:contribution|donation|finance|"
            r"money)|donors?\b|roll[- ]call|voted (?:for|against|on|to)|\bh\.?r\.? ?\d|"
            r"\bs\. ?\d{2,}|congress(?:man|woman|member|ional)|\bsenators?\b|"
            r"\brepresentatives?\b|lawmakers?",
            re.I,
        ),
    ),
}
assert set(RECORDS) <= set(DOMAINS)
OPEN_WEB: frozenset[str] = frozenset({"web_search", "web_fetch", "browser_navigate"})


# Subjects that load a domain's tools but do not hold the web back: a question about a
# category ("sanctioned people in crypto") needs a search to find the names the record
# tool takes, so gating the web behind the record made the model screen the topic word.
TOPIC_CUES: dict[str, re.Pattern[str]] = {"integrity": sanctions.CUE}
assert set(TOPIC_CUES) <= set(DOMAINS)


def records_for(question: str) -> list[str]:
    """The record domains a question's text is evidence for (these gate the web)."""
    return [d for d, (_, cue) in RECORDS.items() if cue.search(question or "")]


def domains_for(question: str) -> list[str]:
    """Every domain the question's text cues: the record domains, then topic-only ones."""
    found = records_for(question)
    return found + [
        d for d, cue in TOPIC_CUES.items() if d not in found and cue.search(question or "")
    ]


def record_first(question: str, called: Sequence[str], tool: str) -> str | None:
    """Why `tool` must wait: the record domain the question names whose tools have not run
    yet, when `tool` is the open web. None when the call may proceed."""
    if tool not in OPEN_WEB:
        return None
    for d in records_for(question):
        members = DOMAINS[d][1]
        if not members & set(called):
            about = RECORDS[d][0]
            return (
                f"This question is about {about}, and {', '.join(sorted(members))} are the "
                f"record for that. Consult the record before the web: call one of them "
                f"first, say what it returned (including that it has no entry), then "
                f"{tool} if the question still needs it."
            )
    return None


def domain_of(name: str) -> str | None:
    """`"core"`, a domain name, or None for a tool the tables do not place."""
    if name in CORE:
        return "core"
    return next((d for d, (_, names) in DOMAINS.items() if name in names), None)


class CatalogToolProvider(ToolProvider):
    """Loads tool specs for one domain (or all of them) and adapts them for the SDK.

    `local` builds the bot's flat list for a tier and role (so a test that
    patches `agent.build_tools` still takes effect); `adapt` turns one OpenAI
    spec into an `AgentTool`.
    """

    def __init__(
        self,
        local: Callable[[str, str], list[dict[str, Any]]],
        adapt: Callable[[dict[str, Any]], AgentTool],
    ) -> None:
        self._local = local
        self._adapt = adapt

    async def specs(
        self, *, tier: str, domain: str | None = None, role: str = ""
    ) -> list[dict[str, Any]]:
        """OpenAI specs after the catalog has had its say; `domain=None` is the flat surface.

        The caller's tier is required: there is no surface to offer without one.
        """
        if tier not in TIERS:
            raise ValueError(f"unknown tier {tier!r}")
        if domain is not None and domain != "core" and domain not in DOMAINS:
            raise ValueError(f"unknown tool domain {domain!r}")
        surfaced = await tool_catalog.surface(self._local(tier, role))
        if domain is None:
            return surfaced
        wanted = CORE if domain == "core" else DOMAINS[domain][1]
        out = []
        for spec in surfaced:
            name = tool_catalog._name(spec)
            if name in wanted:
                out.append(spec)
            elif domain_of(name) is None:
                log.warning("tool %s belongs to no domain; offered only on the flat surface", name)
        return out

    async def load_tools(self, **kwargs: Any) -> Sequence[AgentTool]:
        """Requires `tier=`; the SDK's bare `load_tools()` gets nothing, not everything."""
        if "tier" not in kwargs:
            raise ValueError("CatalogToolProvider.load_tools needs the caller's tier")
        return [self._adapt(spec) for spec in await self.specs(**kwargs)]

    def add_consumer(self, consumer_id: Any, **kwargs: Any) -> None:
        pass

    def remove_consumer(self, consumer_id: Any, **kwargs: Any) -> None:
        pass
