#!/usr/bin/env python3
"""Turn the Joern results into import records for the managed graph.

Writes three JSONL sets under results/graph/ for one control-plane import plan
each (docs: discord-bot/evals/load_cpg_graph.py):

  methods.jsonl   Method nodes: id, name, file, line, params, service, entry
                  (route/tool/discord/mcp/-), authed (yes/no/-), auth_how, tier
  calls.jsonl     CALLS relationships between internal methods
  flows.jsonl     FLOWS relationships: source method -> sink method, with the
                  entry parameter, sink class, sink line, sanitizer tags

usage: graph_records.py --callgraph bot.callgraph.json [--callgraph docling.callgraph.json ...]
       (the call graphs come from export.sc; everything else is read from results/)
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
RESULTS = HERE.parent / "results"
ROOT = HERE.parents[2]
OUT = RESULTS / "graph"

ROUTE_RE = re.compile(
    r"^\s+(GET|POST|PUT|PATCH|DELETE)\s+(\S+)\s+(\w+)\s+L(\d+)\s+deps=(\S+)\s+params=(\S*)"
)


def tool_tiers() -> dict[str, str]:
    """TOOL_TIER from tools.py, read as source so no bot import is needed."""
    tree = ast.parse((ROOT / "discord-bot/app/tools.py").read_text())
    for node in ast.walk(tree):
        targets = (
            node.targets
            if isinstance(node, ast.Assign)
            else [node.target]
            if isinstance(node, ast.AnnAssign)
            else []
        )
        if (
            any(isinstance(t, ast.Name) and t.id == "TOOL_TIER" for t in targets)
            and node.value is not None
        ):
            if isinstance(node.value, ast.Dict):
                # Only the literal pairs; a computed value (e.g. a spread) is not a tool name.
                return {
                    k.value: v.value
                    for k, v in zip(node.value.keys, node.value.values, strict=True)
                    if isinstance(k, ast.Constant) and isinstance(v, ast.Constant)
                }
            break
    return {}


def docling_routes() -> dict[str, dict]:
    out = {}
    for line in (RESULTS / "entries.summary.txt").read_text().splitlines():
        m = ROUTE_RE.match(line)
        if not m:
            continue
        method, path, fn, line_no, deps, params = m.groups()
        signature_auth = bool({"acting", "actor"} & set(params.split(",")))
        authed = deps != "-" or signature_auth or path in ("/lease", "/dashboard-lease")
        how = []
        if deps != "-":
            how.append("dependencies=" + deps)
        if signature_auth:
            how.append("Annotated[.., Depends(authz.require)]")
        if path in ("/lease", "/dashboard-lease"):
            how.append("inline bearer check")
        out[fn] = {
            "entry": "route",
            "route": f"{method} {path}",
            "authed": "yes" if authed else "no",
            "auth_how": "; ".join(how) or "-",
        }
    return out


def bot_entries() -> dict[str, dict]:
    out = {}
    for line in (RESULTS / "bot.entries.jsonl").read_text().splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        deco = row.get("decorator", "")
        if row["kind"] != "decorated":
            continue
        if ".command(" in deco or "bot.event" in deco or "bot.tree" in deco:
            out[row["name"]] = {
                "entry": "discord",
                "route": deco.split("(")[0][-40:],
                "authed": "-",
                "auth_how": "in-body tier check",
            }
        elif "mcp" in row["file"] or "tool(" in deco:
            out[row["name"]] = {
                "entry": "mcp",
                "route": row["file"],
                "authed": "-",
                "auth_how": "-",
            }
    return out


def main() -> int:
    print(
        "LEGACY HEURISTICS: authed/sanitized are pattern-derived hints, not enforcement "
        "verdicts. Use package_analyzer.py for snapshot-qualified descriptive evidence.",
        file=sys.stderr,
    )
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--callgraph", action="append", required=True, type=Path)
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    tiers = tool_tiers()
    routes = docling_routes()
    discord = bot_entries()

    methods: dict[str, dict] = {}
    calls: list[dict] = []
    for path in a.callgraph:
        service = "docling" if "docling" in path.name else "bot"
        data = json.loads(path.read_text())
        internal = {n["id"] for n in data["nodes"]}
        for n in data["nodes"]:
            name = n["name"]
            tag = {"entry": "-", "route": "-", "authed": "-", "auth_how": "-", "tier": "-"}
            if service == "docling" and name in routes:
                tag.update(routes[name])
            elif (
                service == "bot"
                and name in tiers
                and n["file"] in ("tools.py", "resource_tools.py")
            ):
                tag.update(
                    entry="tool",
                    route="tools.DISPATCH",
                    authed="yes",
                    auth_how="TOOL_TIER + Cedar",
                    tier=tiers[name],
                )
            elif service == "bot" and name in discord:
                tag.update(discord[name])
            methods[f"{service}:{n['id']}"] = {
                "id": f"{service}:{n['id']}",
                "name": name,
                "file": n["file"],
                "line": n["line"],
                "params": n["params"],
                "service": service,
                **tag,
            }
        for e in data["edges"]:
            if e["external"] or e["to"] not in internal:
                continue
            calls.append(
                {"from": f"{service}:{e['from']}", "to": f"{service}:{e['to']}", "line": e["line"]}
            )

    by_name: dict[tuple[str, str, str], str] = {}
    for m in methods.values():
        by_name[(m["service"], m["file"], m["name"])] = m["id"]
    flows = []
    for service in ("bot", "docling"):
        p = RESULTS / f"{service}.flows2.jsonl"
        if not p.exists():
            continue
        for line in p.read_text().splitlines():
            if not line.strip():
                continue
            f = json.loads(line)
            src = by_name.get((service, f["source_file"], f["source_method"]))
            dst = by_name.get((service, f["sink_file"], f["sink_method"]))
            if not src or not dst:
                continue
            flows.append(
                {
                    "from": src,
                    "to": dst,
                    "origin": f["origin"],
                    "param": f["source"],
                    "sink_class": f["sink_class"],
                    "sink_line": f["sink_line"],
                    "sink": f["sink"][:160],
                    "sanitized": f["sanitized"] or "none",
                    "interprocedural": f["interprocedural"],
                    "path": f["path_methods"][:400],
                }
            )

    seen = set()
    calls = [
        c for c in calls if not ((c["from"], c["to"]) in seen or seen.add((c["from"], c["to"])))
    ]
    for name, rows in (("methods", list(methods.values())), ("calls", calls), ("flows", flows)):
        with (OUT / f"{name}.jsonl").open("w") as fh:
            for r in rows:
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
        print(f"{name}: {len(rows)} records -> {OUT / (name + '.jsonl')}")
    entries = [m for m in methods.values() if m["entry"] != "-"]
    print(f"entries: {len(entries)} (unauthed: {sum(m['authed'] == 'no' for m in entries)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
