"""One registration per agent tool. Every per-tool table in app/tools.py (DISPATCH, TOOL_TIER,
GROUNDING, SERVER_GATED, _METERED, DOMAIN_TOOLS, PRIVATE_TOOLS, CURATED_TOOLS) is derived
from SPECS, and `validate()` runs when app.tools is imported, so a tool registered without a
classification, a handler, or a receipt mechanism stops the process instead of being offered.

Fields:
  tier          reader | operator | admin: the least access tier that may call it.
  grounding     facts | prose | internal: what it leaves for the claims checker.
  receipts      facts tools only, required: "contract" (records through an evidence.Contract
                adapter, so each fact carries an observation receipt) or "hand_coded" (records
                with reasoning.record directly and leaves no observation).
  handler       the function's name in app.tools ("resource" = _RESOURCE_HANDLERS[name]);
                defaults to the tool's name.
  metered       counts against settings.metered_calls_per_run.
  server_gated  the control plane holds the approval (needs an APPROVAL card and the tool in
                tool_catalog.CATALOG_TOOLS).
  private       may run in an owner-only DM session.
  curated       belongs to the configured public-corpus curator.
  domains       claim domains (reasoning._DOMAINS) it records facts for.

The validators forbid omission, never a combination: add a field here, not a side table.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

TIERS = ("reader", "operator", "admin")
GROUNDINGS = ("facts", "prose", "internal")


@dataclass(frozen=True)
class ToolSpec:
    name: str
    tier: Literal["reader", "operator", "admin"]
    grounding: Literal["facts", "prose", "internal"]
    receipts: Literal["contract", "hand_coded", ""] = ""
    handler: str = ""
    metered: bool = False
    server_gated: bool = False
    private: bool = False
    curated: bool = False
    domains: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        problems = spec_problems(self)
        if problems:
            raise ValueError(f"tool {self.name!r}: " + "; ".join(problems))


def spec_problems(s: ToolSpec) -> list[str]:
    """What is missing or contradictory in one registration."""
    out = []
    if s.tier not in TIERS:
        out.append(f"tier {s.tier!r} is not one of {TIERS}")
    if s.grounding not in GROUNDINGS:
        out.append(f"grounding {s.grounding!r} is not one of {GROUNDINGS}")
    if s.grounding == "facts" and s.receipts not in ("contract", "hand_coded"):
        out.append("a facts tool must say how it records: receipts='contract' or 'hand_coded'")
    if s.grounding != "facts" and s.receipts:
        out.append("receipts applies only to a facts tool")
    if s.domains and s.grounding != "facts":
        out.append("only a facts tool records for a claim domain")
    return out


T = ToolSpec

SPECS: dict[str, ToolSpec] = {
    s.name: s
    for s in (
        T("source_describe", "reader", "prose"),
        T("source_fetch", "operator", "prose"),  # domains: sources/*.yaml `facts:` (app.tools)
        T("web_search", "operator", "prose", metered=True),
        T("web_fetch", "operator", "prose"),
        T("data_api_get", "operator", "prose"),
        T("quiver_data", "operator", "facts", receipts="contract", domains=("markets",)),
        T("quiver_top", "operator", "facts", receipts="contract", domains=("markets",)),
        T("quiver_exposure", "operator", "facts", receipts="contract", domains=("markets",)),
        T("economy_snapshot", "operator", "facts", receipts="hand_coded", domains=("economy",)),
        T("fred_series", "operator", "facts", receipts="contract", domains=("economy",)),
        T("fred_search", "operator", "facts", receipts="hand_coded", domains=("economy",)),
        T(
            "places_search",
            "operator",
            "facts",
            receipts="contract",
            metered=True,
            domains=("travel",),
        ),
        T(
            "place_reviews",
            "operator",
            "facts",
            receipts="contract",
            metered=True,
            domains=("travel",),
        ),
        T(
            "route_plan",
            "operator",
            "facts",
            receipts="contract",
            metered=True,
            domains=("travel",),
        ),
        T(
            "flights_search",
            "operator",
            "facts",
            receipts="contract",
            metered=True,
            domains=("travel",),
        ),
        T(
            "youtube_search",
            "operator",
            "facts",
            receipts="contract",
            metered=True,
            domains=("video",),
        ),
        T("lei_lookup", "operator", "facts", receipts="contract", domains=("corruption",)),
        T("sec_company", "operator", "prose"),
        T("sec_search", "operator", "prose"),
        T("federal_recipient", "operator", "facts", receipts="contract", domains=("corruption",)),
        T("federal_awards", "operator", "facts", receipts="contract", domains=("corruption",)),
        T("member_lookup", "operator", "facts", receipts="contract", domains=("politics",)),
        T("lobbying_filings", "operator", "facts", receipts="hand_coded", domains=("politics",)),
        T("fec_contributions", "operator", "facts", receipts="hand_coded", domains=("politics",)),
        T("congress_votes", "operator", "facts", receipts="hand_coded", domains=("politics",)),
        T("congress_graph", "operator", "facts", receipts="hand_coded", domains=("politics",)),
        T("offshore_search", "operator", "facts", receipts="hand_coded", domains=("corruption",)),
        T("offshore_node", "operator", "facts", receipts="contract", domains=("corruption",)),
        T("offshore_path", "operator", "prose"),
        # OpenSanctions candidates (app/sanctions.py): scored name matches, not recorded facts.
        # A hit is a lead and an empty answer proves nothing, so neither is a claim the checker
        # should endorse; the text says so.
        T("sanctions_screen", "operator", "prose"),
        T(
            "offshore_contractors",
            "operator",
            "facts",
            receipts="contract",
            domains=("corruption",),
        ),
        T("rag_search", "reader", "prose", private=True),
        T("feed_status", "reader", "internal", private=True),
        T("rag_ingest_url", "operator", "internal", server_gated=True, private=True, curated=True),
        T("rag_ingest_attachment", "operator", "internal", private=True, curated=True),
        T("dataset_search", "operator", "prose", private=True),
        T("dataset_files", "operator", "prose", private=True),
        T("dataset_fetch", "operator", "prose", private=True),
        T("arxiv_search", "reader", "prose"),
        T(
            "rag_ingest_arxiv",
            "operator",
            "internal",
            server_gated=True,
            private=True,
            curated=True,
        ),
        T("rag_list", "reader", "internal", private=True),
        T("rag_delete", "operator", "internal", server_gated=True, private=True, curated=True),
        T("rag_read_document", "reader", "prose", private=True),
        T("run_python", "operator", "internal", private=True),
        T("dataset_profile", "operator", "prose", private=True),
        # Static reverse engineering (app/binary_analysis.py). Prose: what comes back is the
        # submitted file's own text and an engine's reading of it, not a recorded fact.
        T("binary_open", "operator", "prose", private=True),
        T("binary_inspect", "operator", "prose", private=True),
        T("binary_extract", "operator", "prose", private=True),
        T("dataset_trend", "operator", "prose", private=True),
        T("dataset_forecast", "operator", "prose", private=True),
        T("dataset_prepare", "operator", "prose", private=True),
        T("dataset_rank", "operator", "prose", private=True),
        T("dataset_baseline", "operator", "prose", private=True),
        T("dataset_query", "operator", "prose", private=True),
        T("ticket_start", "operator", "internal"),
        T("ticket_log", "operator", "internal"),
        T("ticket_ask", "operator", "internal"),
        T("ticket_handoff", "operator", "internal"),
        T("report_publish", "operator", "internal"),
        T("preference_note", "reader", "internal", private=True),
        T("ticket_recall", "reader", "internal"),
        T("research_brief", "reader", "internal"),
        T("time_now", "reader", "internal"),
        T("rule_propose", "operator", "internal"),
        T("ticket_update", "operator", "internal"),
        T("ticket_close", "operator", "internal", server_gated=True),
        T("goal_plan", "operator", "internal"),
        T("goal_milestone", "operator", "internal"),
        T("browser_navigate", "operator", "prose"),
        T("browser_click", "operator", "prose"),
        T("browser_type", "operator", "prose"),
        T("browser_wait_for", "operator", "prose"),
        T("save_notebook", "operator", "internal", private=True),
        T("threat_lookup", "reader", "facts", receipts="hand_coded", domains=("cyber",)),
        T("threat_export", "operator", "prose"),
        T("graph_schema", "admin", "prose"),
        T("graph_query", "admin", "prose"),
        T("graph_write", "admin", "internal", server_gated=True),
        T("resource_list", "admin", "prose", handler="resource"),
        T("resource_create", "admin", "internal", handler="resource"),
        T("resource_status", "admin", "prose", handler="resource"),
        T("resource_recover", "admin", "internal", handler="resource"),
        T("resource_purge", "admin", "internal", handler="resource"),
        T("collection_info", "admin", "prose", handler="resource"),
        T("collection_query", "admin", "prose", handler="resource"),
        T("collection_upsert", "admin", "internal", handler="resource"),
        T("collection_delete_points", "admin", "internal", handler="resource"),
        T("operation_cancel", "admin", "internal", handler="resource"),
        T("resource_permissions", "admin", "prose", handler="resource"),
        T("resource_share", "admin", "internal", handler="resource"),
        T("resource_unshare", "admin", "internal", handler="resource"),
        T("import_plan", "admin", "prose", handler="resource"),
        T("import_status", "admin", "prose", handler="resource"),
        T("import_approve", "admin", "internal", handler="resource"),
        T("import_execute", "admin", "internal", handler="resource"),
        T("import_cancel", "admin", "internal", handler="resource"),
        T("database_schema", "admin", "prose", handler="resource"),
        T("database_query", "admin", "prose", handler="resource"),
        T("database_mutate", "admin", "internal", handler="resource"),
        T("database_plan", "admin", "prose", handler="resource"),
        T("database_backup", "admin", "internal", handler="resource"),
        T("database_restore", "admin", "internal", handler="resource"),
        T("graph_create", "admin", "internal", server_gated=True),
        T("graph_list", "admin", "internal"),
        T("graph_status", "admin", "internal"),
        T("graph_recover", "admin", "internal", server_gated=True),
    )
}


def validate(dispatch: dict, approval: dict, catalog) -> None:
    """Cross-table rules, run once app.tools has built DISPATCH. Raises at import."""
    problems = []
    for name in sorted(set(dispatch) ^ set(SPECS)):
        problems.append(f"{name}: in {'DISPATCH' if name in dispatch else 'SPECS'} only")
    for name in sorted(set(approval) - set(SPECS)):
        problems.append(f"{name}: has an APPROVAL card but no ToolSpec")
    for s in SPECS.values():
        if s.server_gated and s.name not in approval:
            problems.append(f"{s.name}: server_gated needs an APPROVAL card")
        if s.server_gated and s.name not in catalog:
            problems.append(f"{s.name}: server_gated needs the tool in tool_catalog.CATALOG_TOOLS")
    if problems:
        raise RuntimeError("tool registry: " + "; ".join(problems))


def flagged(flag: str) -> frozenset[str]:
    """The tools whose `flag` field is set."""
    return frozenset(n for n, s in SPECS.items() if getattr(s, flag))
