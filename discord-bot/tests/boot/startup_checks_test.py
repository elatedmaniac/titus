"""Startup refuses configurations that would silently stop enforcing."""

from _check import check, summary  # noqa: E402

import os
import sys
from unittest.mock import patch


def revocation(selfcheck) -> None:
    for value in ("", "relative.json"):
        with patch.dict(os.environ, {"AUTH_REVOCATIONS_FILE": value}):
            check(
                f"revocation path {value!r} refuses to start",
                selfcheck._revocation_is_configured() is not None,
            )
    with patch.dict(os.environ, {"AUTH_REVOCATIONS_FILE": "/roster/revocations.json"}):
        check("an absolute revocation path passes", selfcheck._revocation_is_configured(), None)
    with patch.dict(os.environ, {"AUTH_REVOCATIONS_FILE": ""}):
        try:
            selfcheck.run()
            refused = False
        except RuntimeError as exc:
            refused = "revocation projection is configured" in str(exc)
        check("startup as a whole refuses an unset revocation path", refused)


def faults(selfcheck):
    """One injected fault per selfcheck.CHECKS entry: each check passes on the shipped code
    and names the fault when it is introduced, so none of them is vacuous."""

    from app import mangle, tool_catalog, tool_specs, tools, toolauthz

    toolauthz.load_policy()
    real_schemas = tools.all_schemas
    real_source = mangle.source
    contract = next(n for n, s in tool_specs.SPECS.items() if s.receipts == "contract")
    ungated = next(n for n in tools.DISPATCH if n not in tools.APPROVAL)

    def unguarded(**_kw):
        return "no authorization wrapper"

    def no_receipts(**_kw):
        return "records nothing"

    no_receipts.__tool_authorization__ = contract

    injected = {
        selfcheck._revocation_is_configured: lambda: patch.dict(
            os.environ, {"AUTH_REVOCATIONS_FILE": ""}
        ),
        selfcheck._registry_is_complete: lambda: patch.dict(
            tools.DISPATCH, {"ghost_tool": unguarded}
        ),
        selfcheck._dispatch_is_guarded: lambda: patch.dict(tools.DISPATCH, {ungated: unguarded}),
        selfcheck._cedar_agrees_with_tool_tier: lambda: patch.dict(
            tools.TOOL_TIER,
            {"rag_search": "admin" if tools.TOOL_TIER["rag_search"] != "admin" else "reader"},
        ),
        selfcheck._roles_name_real_tools: lambda: patch.dict(
            tools.ROLES, {"bogus": frozenset({"ghost_tool"})}
        ),
        selfcheck._bypass_only_bypasses_gated_tools: lambda: patch.object(
            tools, "_STANDING_BYPASS", frozenset({ungated})
        ),
        selfcheck._tool_schemas_are_bounded: lambda: patch.object(
            tools,
            "all_schemas",
            lambda: real_schemas()
            + [{"name": "ghost_tool", "parameters": {"properties": {"n": {"type": "integer"}}}}],
        ),
        selfcheck._facts_tools_leave_receipts: lambda: patch.dict(
            tools.DISPATCH, {contract: no_receipts}
        ),
        selfcheck._core_programs_lint_clean: lambda: patch.object(
            mangle,
            "source",
            lambda program: real_source(program) + "\nghost_head(X) :- ghost_body_zz(X).\n",
        ),
        selfcheck._catalog_modes_are_legal: lambda: patch.object(
            tool_catalog, "FAIL_CLOSED_MODES", frozenset({"enforce", "on"})
        ),
        selfcheck._audiences_are_sane: lambda: patch.object(tools, "AUDIENCES", []),
    }
    check(
        "every CHECKS entry has an injected fault here",
        sorted(fn.__name__ for _, fn in selfcheck.CHECKS),
        sorted(fn.__name__ for fn in injected),
    )
    for name, fn in selfcheck.CHECKS:
        if fn not in injected:
            continue
        with patch.dict(os.environ, {"AUTH_REVOCATIONS_FILE": "/roster/revocations.json"}):
            check(f"selfcheck clean: {name}", fn(), None)
            with injected[fn]():
                try:
                    problem = fn()
                except Exception as exc:  # noqa: BLE001 — run() reports a raising check as failed
                    problem = f"raised {exc!r}"
                check(f"selfcheck fault caught: {name}", bool(problem), True)
    with patch.dict(os.environ, {"AUTH_REVOCATIONS_FILE": "/roster/revocations.json"}):
        check("audiences: duplicates are refused too", bool(_dup(selfcheck, tools)), True)


def _dup(selfcheck, tools):
    with patch.object(tools, "AUDIENCES", [tools.AUDIENCES[0], tools.AUDIENCES[0]]):
        return selfcheck._audiences_are_sane()


def main() -> int:
    from app import selfcheck, tools
    from app.config import settings

    revocation(selfcheck)
    faults(selfcheck)
    with patch.object(settings, "public_corpus_owner", ""):
        check(
            "with no curator, nobody may delete from the corpus",
            tools.curator_allows("rag_delete", "boss@example.com"),
            False,
        )
        check(
            "...or ingest into it",
            tools.curator_allows("rag_ingest_url", "boss@example.com"),
            False,
        )
        check(
            "...while other tools are unaffected",
            tools.curator_allows("web_fetch", "boss@example.com"),
        )
    with patch.object(settings, "public_corpus_owner", "Boss@Example.com"):
        check("the curator may curate", tools.curator_allows("rag_delete", "boss@example.com "))
        check("nobody else may", tools.curator_allows("rag_delete", "op@example.com"), False)
    return summary()


if __name__ == "__main__":
    sys.exit(main())
