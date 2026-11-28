"""Invariants this service must satisfy to be worth starting."""

from __future__ import annotations

import logging

from . import callauthz, toolauthz, tools

PREFIX = "DISCORD_"
log = logging.getLogger("discord-bot.selfcheck")


def _registry_is_complete() -> str | None:
    """Every tool has exactly one ToolSpec (app/tool_specs.py); the tables derive from it.
    tools.py already ran this at import; repeating it keeps a monkeypatched table honest."""
    from . import tool_catalog, tool_specs

    try:
        tool_specs.validate(tools.DISPATCH, tools.APPROVAL, tool_catalog.CATALOG_TOOLS)
    except RuntimeError as exc:
        return str(exc)
    schemas = {s["name"] for s in tools.all_schemas()}
    if unschema := sorted(set(tools.DISPATCH) - schemas):
        return f"tools without a schema in tools.all_schemas(): {unschema}"
    return None


# Schema properties that predate the bound/pattern rule. This list may only shrink: a new
# tool, or a new property on an old one, must declare minimum+maximum (integers) or a
# pattern/enum (string *_id) — the rule forbids omission, not any particular range.
_SCHEMA_DEBT: frozenset[str] = frozenset()


def _schema_problems() -> list[str]:
    out = []

    def walk(tool: str, props: dict, path: str = "") -> None:
        for prop, s in (props or {}).items():
            kinds = s.get("type") if isinstance(s.get("type"), list) else [s.get("type")]
            where = f"{tool}.{path}{prop}"
            if "integer" in kinds and not ("minimum" in s and "maximum" in s):
                out.append(f"{where}: integer without minimum and maximum")
            if prop.endswith("_id") and "string" in kinds and not ("pattern" in s or "enum" in s):
                out.append(f"{where}: *_id string without a pattern")
            if s.get("type") == "object":
                walk(tool, s.get("properties"), f"{path}{prop}.")

    for spec in tools.all_schemas():
        walk(spec["name"], spec.get("parameters", {}).get("properties"))
    return out


def _tool_schemas_are_bounded() -> str | None:
    """Integer arguments carry bounds and id arguments a pattern, so the model's call is
    refused at the schema rather than clamped (or not) inside each handler."""
    found = _schema_problems()
    new = sorted(p for p in found if p.split(":")[0] not in _SCHEMA_DEBT)
    paid = sorted(_SCHEMA_DEBT - {p.split(":")[0] for p in found})
    problems = []
    if new:
        problems.append(f"unbounded tool arguments: {new}")
    if paid:
        problems.append(f"fixed, so remove from selfcheck._SCHEMA_DEBT: {paid}")
    return "; ".join(problems) or None


def _facts_tools_leave_receipts() -> str | None:
    """A facts tool declared to record through an evidence contract must reach an adapter
    (an `*_evidence` module or app.evidence) from its handler or a helper it calls; one that
    records by hand must say so in its ToolSpec (receipts='hand_coded')."""
    import ast
    import inspect

    from . import tool_specs

    def source(fn) -> str:
        try:
            return inspect.getsource(inspect.unwrap(fn))
        except (OSError, TypeError):
            return ""

    missing = []
    for name, spec in tool_specs.SPECS.items():
        if spec.receipts != "contract":
            continue
        # The handler and the module helpers it calls, followed a few calls deep (a
        # handler that renders through a shared section helper reaches its adapter there).
        texts, frontier, seen = [], [source(tools.DISPATCH[name])], set()
        for _ in range(3):
            calls = []
            for text in frontier:
                texts.append(text)
                try:
                    tree = ast.parse(
                        inspect.cleandoc("\n" + text) if text.startswith(" ") else text
                    )
                except SyntaxError:
                    continue
                for node in ast.walk(tree):
                    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                        helper = getattr(tools, node.func.id, None)
                        if inspect.isfunction(helper) and node.func.id not in seen:
                            seen.add(node.func.id)
                            calls.append(source(helper))
            frontier = calls
        texts += frontier
        if not any("evidence." in t for t in texts):
            missing.append(name)
    return (
        f"receipts='contract' but no evidence adapter is reached: {sorted(missing)}"
        if missing
        else None
    )


def _core_programs_lint_clean() -> str | None:
    """The shipped Mangle programs meet the same house rules a proposed rule must."""
    from . import mangle, rulelint

    bad = []
    for program in ("research", "operational", "verdicts", "loop", "next", "runbooks"):
        errors = rulelint.errors(rulelint.project_lint(mangle.source(program), program))
        bad += [f"{program}: {e}" for e in errors]
    return f"core programs fail the rule linter: {bad}" if bad else None


def _catalog_modes_are_legal() -> str | None:
    """A mode branch in tool_catalog that names a value settings.tool_catalog cannot hold is
    dead code; when it was the fail-closed branch, `enforce` failed open."""
    import typing

    from . import tool_catalog
    from .config import Settings

    legal = set(typing.get_args(Settings.model_fields["tool_catalog"].annotation))
    stray = sorted(tool_catalog.FAIL_CLOSED_MODES - legal)
    return f"tool_catalog.FAIL_CLOSED_MODES names illegal modes {stray}" if stray else None


def _dispatch_is_guarded() -> str | None:
    missing = sorted(
        name
        for name, handler in tools.DISPATCH.items()
        if getattr(handler, "__tool_authorization__", None) != name
    )
    return f"unguarded tool entry points: {missing}" if missing else None


def _bypass_only_bypasses_gated_tools() -> str | None:
    """A standing bypass for an ungated tool means someone misread the table."""
    stray = sorted(tools._STANDING_BYPASS - set(tools.APPROVAL))
    return f"standing bypass names ungated tools: {stray}" if stray else None


def _audiences_are_sane() -> str | None:
    """The bot must ask for exactly the audiences it will stamp."""
    if not tools.AUDIENCES:
        return "AUDIENCES is empty; every downstream call would be anonymous"
    if len(set(tools.AUDIENCES)) != len(tools.AUDIENCES):
        return f"AUDIENCES has duplicates: {tools.AUDIENCES}"
    return None


def _roles_name_real_tools() -> str | None:
    """A role naming a tool that does not exist offers nothing and reads as policy."""
    stray = sorted({n for names in tools.ROLES.values() for n in names} - set(tools.DISPATCH))
    return f"roles name tools that do not exist: {stray}" if stray else None


def _cedar_agrees_with_tool_tier() -> str | None:
    """The policy file and TOOL_TIER must name the same tier for every tool."""
    declared = toolauthz.declared_tools()
    problems = []
    if missing := sorted(set(tools.TOOL_TIER) - set(declared)):
        problems.append(f"in TOOL_TIER but not in tools.entities.json: {missing}")
    if extra := sorted(set(declared) - set(tools.TOOL_TIER)):
        problems.append(f"in tools.entities.json but not in TOOL_TIER: {extra}")
    if mismatched := sorted(
        f"{n}(policy={declared[n]}, code={tools.TOOL_TIER[n]})"
        for n in set(declared) & set(tools.TOOL_TIER)
        if declared[n] != tools.TOOL_TIER[n]
    ):
        problems.append(f"tier disagreement: {mismatched}")
    return "; ".join(problems) or None


def _revocation_is_configured() -> str | None:
    """Unset would once have meant "nothing is revoked"; now every check would deny."""
    from . import revocations

    return revocations.configuration_problem()


CHECKS = (
    ("the revocation projection is configured", _revocation_is_configured),
    ("every tool has one complete registration", _registry_is_complete),
    ("every dispatch entry enforces authorization", _dispatch_is_guarded),
    ("the Cedar tool policy agrees with TOOL_TIER", _cedar_agrees_with_tool_tier),
    ("roles name real tools", _roles_name_real_tools),
    ("standing bypass only names gated tools", _bypass_only_bypasses_gated_tools),
    ("tool arguments are bounded and ids patterned", _tool_schemas_are_bounded),
    ("facts tools leave receipts", _facts_tools_leave_receipts),
    ("the core Mangle programs lint clean", _core_programs_lint_clean),
    ("the tool catalog's modes are legal", _catalog_modes_are_legal),
    ("token audiences are sane", _audiences_are_sane),
)


def run() -> None:
    toolauthz.load_policy()
    callauthz.load_policy()
    failures = []
    for name, check in CHECKS:
        try:
            problem = check()
        except Exception as exc:  # noqa: BLE001
            problem = f"check itself raised: {exc.__class__.__name__}: {exc}"
        if problem:
            failures.append(f"{name}: {problem}")
        else:
            log.info("selfcheck ok: %s", name)
    if failures:
        raise RuntimeError(
            "startup invariants failed, refusing to start:\n  - " + "\n  - ".join(failures)
        )


# ── the independent restatements ─────────────────────────────────────────────

from pathlib import Path  # noqa: E402

TESTS = Path(__file__).resolve().parents[1] / "tests"


def suites() -> dict:
    """Run tests/boot per `<PREFIX>SELFTEST`; return what /healthz reports."""
    from . import selftest  # type: ignore[attr-defined]  # copied in at image build from shared/selftest.py

    return selftest.boot(TESTS / "boot", prefix=PREFIX)
