#!/usr/bin/env python3
"""Generate the dispatch bridge Joern needs to see the bot's tool calls.

    security/joern/scripts/bridge_gen.py            write bridge_spec.json and _bridge.py
    security/joern/scripts/bridge_gen.py --check    fail when they no longer match the bot

The bot calls a tool by name: `tools.DISPATCH[name](**args)`, where DISPATCH is built from
`tool_specs.SPECS` by looking each handler up in `tools`' globals. No static analyser follows
that. The bridge states it as ordinary Python: `dispatch(name, args)` is an if-chain calling
every handler with its own parameters, and `model(prompt)` calls every tool with the prompt
in every argument, which is what a model can do with text a person sent it.

The bot is read as source (`ast`), never imported. The bridge is for a scratch copy of
`discord-bot/app` only (see ../README.md); it is never shipped in the bot.
"""

from __future__ import annotations

import argparse
import ast
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
APP = HERE.parents[2] / "discord-bot/app"
SPEC = HERE / "bridge_spec.json"
BRIDGE = HERE / "_bridge.py"
HANDLERS = HERE.parent / "codeql/ToolHandlers.qll"


def module(name: str) -> ast.Module:
    return ast.parse((APP / f"{name}.py").read_text(), filename=f"{name}.py")


def functions(tree: ast.Module) -> dict[str, ast.FunctionDef | ast.AsyncFunctionDef]:
    """The module's own top-level functions; a later definition replaces an earlier one."""
    return {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)}


def imports(tree: ast.Module) -> dict[str, tuple[str, str]]:
    """Names `tools` binds from sibling modules: local name -> (module, name in it)."""
    out: dict[str, tuple[str, str]] = {}
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module:
            for alias in node.names:
                out[alias.asname or alias.name] = (node.module, alias.name)
    return out


def specs() -> dict[str, str]:
    """Tool name -> its `handler` field ("" when the handler is named after the tool)."""
    out: dict[str, str] = {}
    for node in ast.walk(module("tool_specs")):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)):
            continue
        if node.func.id not in ("T", "ToolSpec") or not node.args:
            continue
        name = node.args[0]
        if not (isinstance(name, ast.Constant) and isinstance(name.value, str)):
            continue
        handler = next((k.value for k in node.keywords if k.arg == "handler"), None)
        out[name.value] = handler.value if isinstance(handler, ast.Constant) else ""
    return out


def resource_handlers(tree: ast.Module) -> dict[str, tuple[str, str]]:
    """`tools._RESOURCE_HANDLERS`: tool name -> (module, function)."""
    for node in tree.body:
        target = node.target if isinstance(node, ast.AnnAssign) else None
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
        if not (isinstance(target, ast.Name) and target.id == "_RESOURCE_HANDLERS"):
            continue
        value = node.value
        if not isinstance(value, ast.Dict):
            break
        out = {}
        for key, item in zip(value.keys, value.values, strict=True):
            if (
                isinstance(key, ast.Constant)
                and isinstance(item, ast.Attribute)
                and isinstance(item.value, ast.Name)
            ):
                out[key.value] = (item.value.id, item.attr)
        return out
    return {}


def parameters(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    args = [a.arg for a in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs)]
    return [a for a in args if a not in ("self", "cls")]


def build() -> tuple[dict[str, dict], list[str]]:
    """The bridge's table and the tools whose handler could not be found in source."""
    tools = module("tools")
    own, bound, resource = functions(tools), imports(tools), resource_handlers(tools)
    cache: dict[str, dict] = {}

    def of(mod: str) -> dict:
        if mod not in cache:
            cache[mod] = functions(module(mod)) if (APP / f"{mod}.py").is_file() else {}
        return cache[mod]

    table: dict[str, dict] = {}
    unresolved: list[str] = []
    for name, handler in specs().items():
        if handler == "resource":
            where = resource.get(name)
        else:
            target = handler or name
            where = ("tools", target) if target in own else bound.get(target)
        fn = (
            (own if where and where[0] == "tools" else of(where[0])).get(where[1])
            if where
            else None
        )
        if fn is None or where is None:
            unresolved.append(name)
            continue
        table[name] = {
            "call": f"{where[0]}.{where[1]}",
            "params": parameters(fn),
            "async": isinstance(fn, ast.AsyncFunctionDef),
        }
    return table, sorted(unresolved)


def render(table: dict[str, dict]) -> str:
    mods = sorted({entry["call"].split(".")[0] for entry in table.values()})
    out = [
        '"""Synthetic bridge for static analysis only (not shipped): makes dynamic dispatch',
        "explicit. Generated by security/joern/scripts/bridge_gen.py; do not edit.",
        "",
        "dispatch(name, args) is what the agent does via DISPATCH[name](**args); model(prompt)",
        'states that the model may place any text a person sent into any tool argument."""',
        "",
        "# Generated: a formatter must not rewrite it, or `bridge_gen.py --check` reports it stale.",
        "# fmt: off",
        f"from . import {', '.join(mods)}",
        "",
        "",
        "async def dispatch(name, args):",
    ]
    for name, entry in table.items():
        passed = ", ".join(f'{p}=args["{p}"]' for p in entry["params"])
        wait = "await " if entry["async"] else ""
        out += [f'    if name == "{name}":', f"        return {wait}{entry['call']}({passed})"]
    out += ["    return None", "", "", "async def model(prompt):"]
    for name, entry in table.items():
        given = ", ".join(f'"{p}": prompt' for p in entry["params"])
        out.append(f'    await dispatch("{name}", {{{given}}})')
    return "\n".join(out) + "\n"


def render_ql(table: dict[str, dict]) -> str:
    """The handlers as a CodeQL predicate, for codeql/tool-arg-flows.ql."""
    pairs = sorted({tuple(entry["call"].split(".", 1)) for entry in table.values()})
    rows = " or\n".join(f'  file = "{m}.py" and name = "{f}"' for m, f in pairs)
    return (
        "/** The bot's tool handlers. Generated by security/joern/scripts/bridge_gen.py. */\n\n"
        f"predicate toolHandler(string file, string name) {{\n{rows}\n}}\n"
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="compare, write nothing")
    args = ap.parse_args()
    table, unresolved = build()
    spec = json.dumps({"tools": table, "unresolved": unresolved}, indent=1) + "\n"
    bridge = render(table)
    print(f"{len(table)} tools bridged, {len(unresolved)} unresolved")
    for name in unresolved:
        print(
            f"  unresolved: {name} (its handler is not a function in tools.py or a module it imports)"
        )
    if args.check:
        stale = [
            p.name
            for p, text in ((SPEC, spec), (BRIDGE, bridge), (HANDLERS, render_ql(table)))
            if not p.is_file() or p.read_text() != text
        ]
        for name in stale:
            print(f"  stale: {name} under security/joern (run scripts/bridge_gen.py)")
        return 1 if stale or unresolved else 0
    SPEC.write_text(spec)
    BRIDGE.write_text(bridge)
    HANDLERS.write_text(render_ql(table))
    return 1 if unresolved else 0


if __name__ == "__main__":
    sys.exit(main())
