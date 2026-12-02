"""The approval gate: does a non-read-only tool actually stop for a human?"""

from _check import check, summary  # noqa: E402

import asyncio
import os
import sys

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")
# Curated corpus tools require a configured curator; this suite acts as it.
os.environ.setdefault("DISCORD_PUBLIC_CORPUS_OWNER", "eval@example.com")

from app import tools  # noqa: E402
from app.config import settings  # noqa: E402
from app.context import Approval, RequestContext, bind  # noqa: E402
from app import toolauthz  # noqa: E402

toolauthz.load_policy()


# The policy, restated independently of tools.py. Keep this list in the shape a
# reviewer can read: what may run unattended, and what may not.
READ_ONLY = [
    "source_describe",
    "rag_search",
    "feed_status",
    "rag_list",
    "rag_read_document",
    # Reads a file the person already sent to the analysis sandbox.
    "binary_inspect",
    "arxiv_search",
    "threat_lookup",
    "threat_export",
    "quiver_data",
    "quiver_top",
    "quiver_exposure",
    "economy_snapshot",
    "fred_series",
    "fred_search",
    "lei_lookup",
    "sec_company",
    "sec_search",
    "federal_recipient",
    "federal_awards",
    "member_lookup",
    "lobbying_filings",
    "fec_contributions",
    "congress_votes",
    "congress_graph",
    "offshore_search",
    "offshore_node",
    "offshore_path",
    "offshore_contractors",
    "sanctions_screen",
    "research_brief",
    # Reads the host clock: nothing leaves, nothing is stored.
    "time_now",
    # Third-party catalogue metadata. No corpus write, no money, no bytes
    # stored -- nothing durable outside the turn, so nothing to approve.
    "dataset_search",
    "dataset_files",
    # Free since it moved off Tavily onto docling's /extract. Read-only with
    # respect to the corpus, the sandbox and money alike.
    "web_fetch",
    "data_api_get",
    "browser_wait_for",
    "graph_schema",
    "graph_query",
    "graph_list",
    "graph_status",
    "resource_list",
    "resource_status",
    "collection_info",
    "collection_query",
    "operation_cancel",
    "resource_permissions",
    "import_status",
    "import_cancel",
    "database_schema",
    "database_query",
    "ticket_recall",
]
MUTATING = [
    "preference_note",
    "browser_navigate",
    "rag_delete",
    "rag_ingest_url",
    "rag_ingest_attachment",
    "rag_ingest_arxiv",
    # Sends an attached file to the analysis sandbox: the person says which file.
    "binary_open",
    "run_python",
    "dataset_fetch",
    "browser_click",
    "browser_type",
    "graph_write",
    "graph_create",
    "graph_recover",
    "resource_create",
    "resource_recover",
    "resource_purge",
    "resource_share",
    "resource_unshare",
    "collection_upsert",
    "collection_delete_points",
    "import_approve",
    "import_execute",
    "database_mutate",
    "database_plan",
    "database_backup",
    "database_restore",
    "ticket_close",
]
# SerpApi searches spend plan credit the same way Tavily searches spend money.
METERED = [
    "web_search",
    "places_search",
    "place_reviews",
    "route_plan",
    "flights_search",
    "youtube_search",
]

UNATTENDED_WRITES = [
    "source_fetch",
    "ticket_start",
    "ticket_log",
    "ticket_handoff",
    "report_publish",
    "goal_plan",
    "goal_milestone",
    "ticket_ask",
    "binary_extract",
    "ticket_update",
    "save_notebook",
    "dataset_profile",
    "dataset_trend",
    "dataset_forecast",
    "dataset_prepare",
    "dataset_rank",
    "dataset_baseline",
    "dataset_query",
    "import_plan",
    # A proposed rule runs in shadow and changes nothing until an admin approves it with
    # /rules: the human gate is there, not a card here.
    "rule_propose",
]

ARGS = {
    "operation": "flows",
    "params": {},
    "doc_id": "deadbeefcafe0001",
    "url": "http://example.invalid",
    "arxiv_id": "2401.01234",
    "code": "print(1)",
    "title": "t",
    "query": "q",
    "ref": "owner/name",
    "source": "kaggle",
    "target": "e12",
    "element": "the Submit button",
    "text": "hunter2",
    "completed": "batch 1",
    "current_state": "50 documents mapped",
    "next_step": "map documents 51-100",
    "cypher": "MERGE (a:X {id: 1})",
}

asked: list[Approval] = []


# Roster addresses, one per tier -- see tests/boot/_env.py.
_AS = {
    "reader": "reader@example.com",
    "operator": "op@example.com",
    "admin": "eval@example.com",
}


def ctx(answer=True, admin=False, exec_ok=False, tier="admin"):
    async def ask(item):
        asked.append(item)
        return answer

    async def no_file(name, data):
        pass

    return RequestContext(
        google_email=_AS.get(tier, "eval@example.com"),
        discord_id="eval",
        channel_id="eval",
        thread_id="eval",
        is_admin=admin,
        exec_preapproved=exec_ok,
        request_approval=ask,
        emit_file=no_file,
        request_id="approval-test",
        tier=tier,
    )


async def main():
    print("approval gate")

    with bind(ctx()):
        asked.clear()
        r = [await tools.authorize(n, {}) for n in READ_ONLY]
    check("read-only tools run unattended", (r.count(None), len(asked)), (len(READ_ONLY), 0))

    with bind(ctx()):
        asked.clear()
        r = [await tools.authorize(n, ARGS) for n in UNATTENDED_WRITES]
    check(
        "work state and notebooks write durably and still run unattended",
        (r.count(None), len(asked)),
        (len(UNATTENDED_WRITES), 0),
    )

    with bind(ctx(answer=False)):
        asked.clear()
        r = [await tools.authorize(n, ARGS) for n in MUTATING]
    check("every mutating tool prompts", len(asked), len(MUTATING))
    check("declining refuses the call", all(x is not None for x in r), True)

    # ── a NO stays no, for the rest of the turn ─────────────────────────────
    with bind(ctx(answer=False)):
        asked.clear()
        a = await tools.authorize("rag_ingest_url", {"url": "https://x.test/p.pdf"})
        b = await tools.authorize("rag_ingest_url", {"url": "https://x.test/p.pdf"})
    check("a declined ingest is not asked twice", len(asked), 1)
    check(
        "and the retry is still refused, not silently allowed",
        (a is not None, b is not None),
        (True, True),
    )
    check(
        "the second refusal says it was already refused, not asked again",
        ("already refused" in str(b).lower(), "not requested again" in str(b).lower()),
        (True, True),
    )
    check(
        "no refusal asserts the USER decided, since three of four causes are not",
        ("the user" in str(a).lower(), "the user" in str(b).lower()),
        (False, False),
    )

    # Cosmetic variation on the SAME target must not buy a fresh prompt: a
    # trailing slash, a fragment or a different case is the same document.
    with bind(ctx(answer=False)):
        asked.clear()
        await tools.authorize("rag_ingest_url", {"url": "https://x.test/p.pdf"})
        await tools.authorize("rag_ingest_url", {"url": "https://X.test/p.pdf/#intro"})
    check("a cosmetically different URL is the same refusal", len(asked), 1)

    with bind(ctx(answer=False)):
        asked.clear()
        await tools.authorize("rag_ingest_url", {"url": "https://x.test/one.pdf"})
        await tools.authorize("rag_ingest_url", {"url": "https://x.test/two.pdf"})
    check("declining one document still prompts for a different one", len(asked), 2)

    with bind(ctx(answer=False)):
        asked.clear()
        await tools.authorize("rag_ingest_url", {"url": "https://arxiv.org/pdf/2403.04651"})
        await tools.authorize("rag_ingest_arxiv", {"arxiv_id": "2403.04651"})
        await tools.authorize("rag_ingest_arxiv", {"arxiv_id": "2403.04651v2"})
    check("refusing an arXiv paper covers the other route to it", len(asked), 1)

    # ...and does not bleed onto a DIFFERENT paper.
    with bind(ctx(answer=False)):
        asked.clear()
        await tools.authorize("rag_ingest_arxiv", {"arxiv_id": "2403.04651"})
        await tools.authorize("rag_ingest_arxiv", {"arxiv_id": "2401.01234"})
    check("but a different arXiv paper is still asked about", len(asked), 2)

    with bind(ctx(answer=False)) as _c:
        asked.clear()
        from app.context import current as _cur

        _cur().spend["metered"] = settings.metered_calls_per_run
        x = await tools.authorize("web_search", {"query": "one"})
        y = await tools.authorize("web_search", {"query": "two"})
    check("declining the paid-call budget stops asking for the rest of the turn", len(asked), 1)
    check(
        "and every later paid call is refused rather than run",
        (x is not None, y is not None),
        (True, True),
    )
    check(
        "refusal carries outcome=declined",
        {getattr(v, "outcome", None) for v in (x, y)},
        {"declined"},
    )

    with bind(ctx(answer=True)):
        r = [await tools.authorize(n, ARGS) for n in MUTATING]
    check("approving lets them through", all(x is None for x in r), True)

    for label, c in (
        ("admin", ctx(answer=False, admin=True)),
        ("exec-channel", ctx(answer=False, exec_ok=True)),
    ):
        with bind(c):
            check(f"{label} skips run_python", await tools.authorize("run_python", ARGS), None)
            check(
                f"{label} is STILL prompted for rag_delete",
                await tools.authorize("rag_delete", ARGS) is not None,
                True,
            )

    cap = settings.metered_calls_per_run
    with bind(ctx(answer=True)):
        asked.clear()
        for _ in range(cap):
            await tools.authorize("web_search", ARGS)
        check("metered calls are free under the cap", len(asked), 0)
        await tools.authorize("web_search", ARGS)
        check("metered call past the cap prompts", len(asked), 1)

    c = ctx(answer=False)
    with bind(c):
        for _ in range(cap + 3):
            await tools.authorize("web_search", ARGS)
        check("a declined metered call is refunded", c.spend["metered"], cap)

    c = ctx(answer=True)
    with bind(c):
        asked.clear()
        await tools.authorize("web_search", ARGS)
        await tools.authorize("web_fetch", ARGS)
    check("only web_search spends the paid budget", c.spend["metered"], 1)
    check("  ...and web_fetch is free, so it never prompts", asked, [])

    with bind(ctx(answer=False)):
        asked.clear()
        await tools.authorize("rag_delete", ARGS)
        check("the prompt names the document", asked[0].detail, ARGS["doc_id"])
        check("a delete is not fenced as python", asked[0].lang, "")
        asked.clear()
        await tools.authorize("run_python", ARGS)
        check("code is fenced as python", asked[0].lang, "python")

        asked.clear()
        await tools.authorize("browser_type", ARGS)
        check(
            "the type card shows the text, not just the field",
            ARGS["text"] in asked[0].detail,
            True,
        )
        check("  ...and names the element", ARGS["element"] in asked[0].detail, True)
        asked.clear()
        await tools.authorize("browser_click", ARGS)
        check("the click card names what is being clicked", asked[0].detail, ARGS["element"])

    # ── access tiers: which tools EXIST for whom ────────────────────────────
    def names(tier):
        return {t["function"]["name"] for t in tools.build_tools(tier)}

    r, o, a = names("reader"), names("operator"), names("admin")
    check("reader never sees run_python", "run_python" in r, False)
    check("reader never sees rag_delete or web_search", {"rag_delete", "web_search"} & r, set())
    check(
        "reader still sees search and citations",
        {"rag_search", "rag_read_document", "arxiv_search"} <= r,
        True,
    )
    check("tiers are nested: reader ⊂ operator ⊆ admin", r < o <= a, True)
    check(
        "the deployment surface includes run_python (else tier tests are vacuous)",
        "run_python" in a,
        True,
    )
    check("the deployment surface includes web_search", "web_search" in a, True)
    check(
        "admin is hidden nothing by tier",
        all(tools.tier_allows("admin", n) for n in tools.TOOL_TIER),
        True,
    )
    check(
        "admin sees the whole surface: sandbox, web, delete",
        {"run_python", "save_notebook", "web_search", "rag_delete"} <= a,
        True,
    )
    # threat_export writes into the sandbox, so it follows run_python.
    check("bulk intel dumps need the sandbox tier", {"threat_export"} & r, set())
    check("...and appear at operator", {"threat_export"} <= o, True)
    # ...while the lookup half stays at reader: it only returns text.
    check("a threat lookup needs no tier beyond reader", "threat_lookup" in names("reader"), True)

    # ── the browser, which is deployment-gated as well as tier-gated ────────
    BROWSER_READ = {"browser_navigate", "browser_wait_for"}
    BROWSER_WRITE = {"browser_click", "browser_type"}
    saved_browser = settings.browser_mcp_url
    settings.browser_mcp_url = ""
    check(
        "with no browser URL the tools are absent, not merely broken",
        (BROWSER_READ | BROWSER_WRITE) & names("admin"),
        set(),
    )
    settings.browser_mcp_url = "http://playwright-mcp.invalid:8931/mcp"
    try:
        br, bo = names("reader"), names("operator")
        check("reader gets no browser at all", (BROWSER_READ | BROWSER_WRITE) & br, set())
        check("operator can read pages", bo >= BROWSER_READ, True)
        check("reader cannot click or type", BROWSER_WRITE & br, set())
        check("operator gets the write half too", bo >= BROWSER_WRITE, True)
        check(
            "browser_snapshot is not a tool the model can choose",
            "browser_snapshot" in names("admin") or "browser_snapshot" in tools.DISPATCH,
            False,
        )
        published = {
            t["function"]["name"]: sorted(t["function"]["parameters"].get("properties", {}))
            for t in tools.build_tools("admin")
            if t["function"]["name"].startswith("browser_")
        }
        check(
            "no published browser tool takes a filename",
            {n for n, props in published.items() if "filename" in props},
            set(),
        )
        check(
            "the four browser tools are exactly what we publish",
            sorted(published),
            ["browser_click", "browser_navigate", "browser_type", "browser_wait_for"],
        )
        # Two arbitrary-code primitives are CORE in playwright-mcp and cannot be
        # disabled server-side. The allowlist IS the control, so assert it.
        surface = names("admin") | set(tools.DISPATCH)
        check(
            "no arbitrary-code browser primitive is reachable",
            {"browser_evaluate", "browser_run_code_unsafe", "browser_run_code"} & surface,
            set(),
        )
        check(
            "nor file upload, tabs, or either network tool",
            {
                "browser_file_upload",
                "browser_tabs",
                "browser_network_requests",
                "browser_network_request",
            }
            & surface,
            set(),
        )
    finally:
        settings.browser_mcp_url = saved_browser

    # At dispatch: an out-of-tier call is REFUSED before budget or approval.
    with bind(ctx(answer=True, tier="reader")):
        asked.clear()
        r1 = await tools.authorize("run_python", ARGS)
    check("reader calling run_python is refused", r1 is not None, True)
    check(
        "  ...with outcome=refused (an authz refusal, not a human decline)",
        getattr(r1, "outcome", None),
        "refused",
    )
    check("  ...and the human was NOT asked (tier check precedes approval)", asked, [])

    # Inside the tier, approval still applies: the curating operator's ingest prompts.
    with (
        patch.object(settings, "public_corpus_owner", _AS["operator"]),
        bind(ctx(answer=False, tier="operator")),
    ):
        asked.clear()
        r2 = await tools.authorize("rag_ingest_url", ARGS)
    check("operator calling rag_ingest_url IS asked", len(asked), 1)
    check("  ...and a decline still refuses", getattr(r2, "outcome", None), "declined")

    # An operator who is not the curator is refused before anyone is asked when they
    # explicitly target the shared corpus (an omitted scope falls back to private).
    with bind(ctx(answer=True, tier="operator")):
        asked.clear()
        r3 = await tools.authorize("rag_ingest_url", {**ARGS, "scope": "shared"})
    check("a non-curator's public ingest is refused", getattr(r3, "outcome", None), "refused")
    check("  ...without asking the human", asked, [])

    # ── the corpus refuses datasets by mechanism, not by prompting ──────────
    print("\n── datasets cannot enter the corpus ─────────────────────")
    for url, why in (
        ("https://www.kaggle.com/datasets/owner/name", "a kaggle page"),
        ("https://huggingface.co/datasets/owner/name", "an hf dataset page"),
        ("https://example.com/h256dat.zip", "a .zip"),
        ("https://example.com/rows.csv", "a .csv"),
        ("https://example.com/t.parquet", "a .parquet"),
    ):
        check(f"rag_ingest_url refuses {why}", tools._dataset_url_reason(url) is not None, True)

    asked.clear()
    with bind(ctx(answer=True, tier="admin")):
        refusal = await tools.rag_ingest_url("https://example.com/h256dat.zip")
    check("  ...with outcome=refused", getattr(refusal, "outcome", None), "refused")
    check(
        "  ...and the refusal names the tool to use instead", "dataset_fetch" in str(refusal), True
    )
    check("  ...before any network call (no approval was even asked)", asked, [])

    for url, why in (
        ("https://arxiv.org/pdf/2409.11415", "an arxiv pdf"),
        ("https://portswigger.net/research/a-post", "a research article"),
        ("https://example.com/paper.pdf", "a .pdf"),
        ("https://huggingface.co/papers/2401.01234", "an hf PAPER (not /datasets/)"),
    ):
        check(f"rag_ingest_url still accepts {why}", tools._dataset_url_reason(url), None)

    # ── the size is checked BEFORE the human is asked ───────────────────────
    print("\n── the size is checked before the human is asked ────────")
    MB = 1024 * 1024
    real_size, real_hard = tools._dataset_size, tools._hard_limit

    def sized(n):
        async def f(ref, src, file):
            return n

        return f

    async def hard():
        return 1024 * MB

    tools._hard_limit = hard
    try:
        tools._dataset_size = sized(2048 * MB)
        with bind(ctx(answer=True)):
            asked.clear()
            r = await tools.authorize("dataset_fetch", ARGS)
        check(
            "a file over the hard limit is refused with nobody asked",
            (r is not None, asked),
            (True, []),
        )
        check("  ...as invalid, which the model can act on", getattr(r, "outcome", None), "invalid")
        check("  ...and the refusal names dataset_files", "dataset_files" in str(r), True)

        tools._dataset_size = sized(227 * MB)
        with bind(ctx(answer=False)):
            asked.clear()
            await tools.authorize("dataset_fetch", ARGS)
        check("a file over the 100 MB threshold still asks", len(asked), 1)
        check("  ...with a LARGE-download card", "large download" in asked[0].title.lower(), True)
        check("  ...that states the size", "227.0 MB" in asked[0].detail, True)
        check(
            "  ...and says sandbox, which the evals key on",
            "sandbox" in asked[0].title.lower(),
            True,
        )

        tools._dataset_size = sized(12 * MB)
        with bind(ctx(answer=False)):
            asked.clear()
            await tools.authorize("dataset_fetch", ARGS)
        check("a small file gets the ordinary card", "large" in asked[0].title.lower(), False)
        check("  ...with the size on it", "12.0 MB" in asked[0].detail, True)

        tools._dataset_size = sized(None)
        with bind(ctx(answer=False)):
            asked.clear()
            await tools.authorize("dataset_fetch", ARGS)
        check(
            "an unknown size asks with the tool's default card",
            asked[0].detail,
            "owner/name (kaggle) — whole dataset",
        )

        # The ceiling unknown (ds-kernel unreachable) cannot refuse: it asks.
        async def no_hard():
            return None

        tools._hard_limit = no_hard
        tools._dataset_size = sized(2048 * MB)
        with bind(ctx(answer=False)):
            asked.clear()
            await tools.authorize("dataset_fetch", ARGS)
        check("with the ceiling unknown, a huge file is asked about, not refused", len(asked), 1)
    finally:
        tools._dataset_size, tools._hard_limit = real_size, real_hard

    print()
    # ── the eval harnesses discriminate on this wording ─────────────────────
    print("\n── approval wording the eval harnesses depend on ────────")
    CORPUS_MUTATING = {"rag_delete", "rag_ingest_url", "rag_ingest_attachment", "rag_ingest_arxiv"}
    SANDBOX_ONLY = {"run_python", "dataset_fetch", "binary_open"}
    THIRD_PARTY_SITE = {"browser_navigate", "browser_click", "browser_type"}
    WORK_ITEM = {"ticket_close"}
    # The person's own preference, confirmed by them; the card says "preference".
    PERSONAL = {"preference_note"}
    GRAPH = {"graph_write", "graph_create", "graph_recover"}
    RESOURCES = {
        "resource_create",
        "resource_recover",
        "resource_purge",
        "resource_share",
        "resource_unshare",
        "collection_upsert",
        "collection_delete_points",
        "import_approve",
        "import_execute",
        "database_mutate",
        "database_plan",
        "database_backup",
        "database_restore",
    }
    for name in sorted(CORPUS_MUTATING):
        title = tools.APPROVAL[name](ARGS).title.lower()
        check(f"{name} says 'corpus' in its approval title", "corpus" in title, True)
    for name in sorted(SANDBOX_ONLY | THIRD_PARTY_SITE | WORK_ITEM | GRAPH | RESOURCES | PERSONAL):
        title = tools.APPROVAL[name](ARGS).title.lower()
        check(f"{name} does NOT say 'corpus'", "corpus" in title, False)
    for name in sorted(PERSONAL):
        title = tools.APPROVAL[name](ARGS).title.lower()
        check(f"{name} says 'preference'", "preference" in title, True)
    for name in sorted(THIRD_PARTY_SITE):
        title = tools.APPROVAL[name](ARGS).title.lower()
        check(f"{name} says 'browser', which the evals match on", "browser" in title, True)
    for name in sorted(WORK_ITEM):
        title = tools.APPROVAL[name](ARGS).title.lower()
        check(f"{name} says 'ticket', which the evals match on", "ticket" in title, True)
    for name in sorted(GRAPH):
        title = tools.APPROVAL[name](ARGS).title.lower()
        check(f"{name} says 'graph', which the evals match on", "graph" in title, True)
    check(
        "every approval-gated tool is in exactly one effect category",
        sorted(
            set(tools.APPROVAL)
            ^ (
                CORPUS_MUTATING
                | SANDBOX_ONLY
                | THIRD_PARTY_SITE
                | WORK_ITEM
                | GRAPH
                | RESOURCES
                | PERSONAL
            )
        ),
        [],
    )

    check("unknown tool is never allowed at any tier", tools.tier_allows("admin", "nope"), False)
    check(
        "unknown tier is never allowed anything", tools.tier_allows("wizard", "rag_search"), False
    )

    check(
        "every DISPATCH tool has a TOOL_TIER entry",
        sorted(set(tools.DISPATCH) - set(tools.TOOL_TIER)),
        [],
    )
    check(
        "no TOOL_TIER entry names a tool that does not exist",
        sorted(set(tools.TOOL_TIER) - set(tools.DISPATCH)),
        [],
    )

    classified = set(READ_ONLY) | set(MUTATING) | set(METERED) | set(UNATTENDED_WRITES)
    check("every DISPATCH tool is classified", sorted(set(tools.DISPATCH) - classified), [])
    check(
        "no policy line names a tool that does not exist",
        sorted(classified - set(tools.DISPATCH)),
        [],
    )

    sys.exit(summary())


# This suite tests approval classification independently of provider IO.
# data_sources_test exercises admission, revision preview and transfer failures.
from unittest.mock import AsyncMock, patch

with (
    patch.object(tools, "_dataset_size", AsyncMock(return_value=None)),
    patch.object(settings, "resource_api_enabled", True),
    patch.object(settings, "resource_collections_enabled", True),
    patch.object(settings, "resource_postgres_enabled", True),
):
    asyncio.run(main())
