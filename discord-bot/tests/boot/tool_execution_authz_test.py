"""Every dispatch entry checks authority; approval waits cannot preserve revoked access."""

import os

# Resource tools are dispatchable here so the role/tier surface covers them too.
os.environ["DISCORD_RESOURCE_API_ENABLED"] = "true"
os.environ["DISCORD_RESOURCE_COLLECTIONS_ENABLED"] = "true"
os.environ["DISCORD_RESOURCE_POSTGRES_ENABLED"] = "true"

from _check import check, check_true, expect, summary  # noqa: E402

import asyncio
from dataclasses import replace
from unittest.mock import AsyncMock, patch

from app import agent, principals, toolauthz, tools
from app.context import RequestContext, bind


def context(email="eval@example.com", role="", approval=None):
    return RequestContext(
        google_email=email,
        discord_id="42",
        channel_id="1",
        thread_id="1",
        is_admin=True,
        exec_preapproved=False,
        tier="admin",
        role=role,
        request_approval=approval or AsyncMock(return_value=True),
        emit_file=AsyncMock(),
    )


async def run():
    toolauthz.load_policy()
    # No backend arguments are supplied: refusal must occur before handler invocation.
    for name, handler in tools.DISPATCH.items():
        result = await handler()
        check_true(name, isinstance(result, tools.Failure))
        with bind(context("unknown@example.invalid")):
            check_true(name, isinstance(await handler(), tools.Failure))
        with (
            bind(context()),
            patch.object(tools.revocations, "require_current", side_effect=ValueError),
        ):
            check_true(name, isinstance(await handler(), tools.Failure))
        with bind(context(role="unknown-role")):
            check_true(name, isinstance(await handler(), tools.Failure))
    # Stale claimed admin status cannot override the current roster.
    with bind(context("reader@example.com")):
        expect(isinstance(await tools.DISPATCH["graph_write"](cypher="CREATE ()"), tools.Failure))
        expect(not any(t["function"]["name"] == "graph_write" for t in tools.build_tools("admin")))
    with bind(context(role="research")):
        expect(isinstance(await tools.DISPATCH["graph_query"](cypher="RETURN 1"), tools.Failure))
        expect(not any(t["function"]["name"] == "graph_query" for t in tools.build_tools("admin")))
    revoked = False

    async def approve(_):
        nonlocal revoked
        revoked = True
        return True

    def live_revocation(*_):
        if revoked:
            raise ValueError("revoked during approval")

    handler = AsyncMock(return_value="MUST NOT RUN")
    with (
        bind(context(approval=approve)),
        patch.object(tools.revocations, "require_current", side_effect=live_revocation),
        patch.dict(agent.DISPATCH, graph_write=handler),
    ):
        result = await agent._run_tool("graph_write", {"cypher": "CREATE ()"})
        expect(isinstance(result, tools.Failure))
        handler.assert_not_awaited()
    # A roster demotion after approval likewise prevents execution.
    demoted = False

    async def approve_demote(_):
        nonlocal demoted
        demoted = True
        return True

    with (
        bind(context(approval=approve_demote)),
        patch.object(principals, "tier_of", side_effect=lambda _: "reader" if demoted else "admin"),
        patch.dict(agent.DISPATCH, graph_write=handler),
    ):
        expect(
            isinstance(await agent._run_tool("graph_write", {"cypher": "CREATE ()"}), tools.Failure)
        )
        handler.assert_not_awaited()
    with bind(context()):
        expect(isinstance(await tools.authorize("unknown-tool", {}), tools.Failure))
    cedar_ladder()
    role_surface()
    await private_surface()
    raise SystemExit(summary())


# Roster tiers from the boot overlay (tests/boot/_env.py).
WHO = {"reader": "reader@example.com", "operator": "op@example.com", "admin": "boss@example.com"}
TIERS = ("reader", "operator", "admin")


def names(specs) -> set[str]:
    return {t["function"]["name"] for t in specs}


def cedar_ladder():
    """The Cedar tool policy: the floor, the ladder, and every way absence must refuse."""
    for tier, email in sorted(WHO.items()):
        check(
            f"cedar: {tier} may invoke rag_search (the reader floor)",
            toolauthz.may_invoke(email, "rag_search"),
            True,
        )
    for tool in ("run_python", "rag_ingest_url"):
        for tier, email in sorted(WHO.items()):
            want = tier != "reader"
            check(
                f"cedar: {tier} {'may' if want else 'may NOT'} invoke {tool} (operator)",
                toolauthz.may_invoke(email, tool),
                want,
            )
    check(
        "cedar: someone not on the roster is refused a reader tool",
        toolauthz.may_invoke("stranger@nowhere.test", "rag_search"),
        False,
    )
    check("cedar: an empty principal is refused", toolauthz.may_invoke("", "rag_search"), False)
    check(
        "cedar: a tool with no Tool entity is refused even for an admin (absence is no bypass)",
        [
            toolauthz.may_invoke(WHO["admin"], t)
            for t in ("tool_that_does_not_exist", "rm_rf_slash")
        ],
        [False, False],
    )
    check(
        "cedar: the answer follows the roster, not anything the caller asserts",
        [
            toolauthz.may_invoke(WHO["reader"], t)
            for t in ("rag_search", "run_python", "rag_delete")
        ],
        [True, False, False],
    )
    admin_can = {t for t in tools.DISPATCH if toolauthz.may_invoke(WHO["admin"], t)}
    reader_can = {t for t in tools.DISPATCH if toolauthz.may_invoke(WHO["reader"], t)}
    check(
        "cedar: an admin may invoke every tool in DISPATCH",
        sorted(set(tools.DISPATCH) - admin_can),
        [],
    )
    check(
        "cedar: a reader may invoke strictly fewer, but not none",
        (reader_can < admin_can, bool(reader_can)),
        (True, True),
    )


def role_surface():
    """Roles narrow a tier; they never widen it, and an unknown role fails closed."""
    rank = {t: i for i, t in enumerate(TIERS)}
    for tier in TIERS:
        by_tier = {n for n, need in tools.TOOL_TIER.items() if rank[tier] >= rank[need]}
        for role in sorted(tools.ROLES):
            check(
                f"roles: {role}@{tier} is exactly TOOL_TIER ∩ ROLES",
                names(tools.build_tools(tier, role)),
                by_tier & tools.ROLES[role],
            )
    check(
        "roles: a reader with the datasci role still gets no sandbox",
        sorted(
            names(tools.build_tools("reader", "datasci"))
            & {"run_python", "save_notebook", "dataset_fetch"}
        ),
        [],
    )
    check(
        "roles: ...while an operator with the same role does",
        "run_python" in names(tools.build_tools("operator", "datasci")),
        True,
    )
    for role in sorted(tools.ROLES):
        check(
            f"roles: {role!r} offers a non-empty surface to an admin",
            bool(names(tools.build_tools("admin", role))),
            True,
        )
    for tier in TIERS:
        check(
            f"roles: no role at all == the full {tier} surface",
            names(tools.build_tools(tier, "")),
            names(tools.build_tools(tier)),
        )
    check(
        "roles: an unknown role offers nothing, rather than everything",
        names(tools.build_tools("admin", "reserch")),
        set(),
    )


async def private_surface():
    """A private-research (DM) turn is offered exactly PRIVATE_TOOLS and refused the rest."""
    from app.context import RequestContext

    ctx = RequestContext(
        google_email="op@example.com",
        discord_id="1",
        channel_id="2",
        thread_id="2",
        is_admin=False,
        exec_preapproved=False,
        request_approval=AsyncMock(return_value=False),
        emit_file=AsyncMock(),
        private_research=True,
        tier="operator",
        tokens={tools.DOCLING_AUDIENCE: "signed"},
    )
    with bind(ctx):
        check(
            "private: the offered surface is exactly PRIVATE_TOOLS",
            names(tools.build_tools("operator")),
            set(tools.PRIVATE_TOOLS),
        )
        for name in ("graph_write", "graph_query", "ticket_start", "ticket_log", "ticket_handoff"):
            check_true(
                f"private: {name} is refused outside the private surface",
                isinstance(await tools.authorize(name, {}), tools.Failure),
            )
    with bind(replace(ctx, private_research=False)):
        check_true(
            "private: the same operator outside a DM may be offered graph/ticket tools",
            names(tools.build_tools("operator")) != set(tools.PRIVATE_TOOLS),
        )


if __name__ == "__main__":
    asyncio.run(run())
