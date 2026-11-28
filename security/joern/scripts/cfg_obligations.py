#!/usr/bin/env python3
"""Check explicit checkpoint visitation in an exported, intraprocedural CFG."""

import argparse
from collections import deque
import json
from pathlib import Path

import package_analyzer as analyzer


def path_to(graph, entries, target, blocked=()):
    blocked = set(blocked)
    parents = {entry: None for entry in entries if entry not in blocked}
    queue = deque(parents)
    while queue:
        node = queue.popleft()
        if node == target:
            path = []
            while node is not None:
                path.append(node)
                node = parents[node]
            return list(reversed(path))
        for successor in graph.get(node, ()):
            if successor not in blocked and successor not in parents:
                parents[successor] = node
                queue.append(successor)
    return None


def assess(method, checkpoints, target):
    """The checkpoint set means any member suffices, not all members."""
    entries = method.get("entry_nodes", [])
    cfg = method.get("cfg", [])
    graph = {n["id"]: [s["id"] for s in n.get("successors", [])] for n in cfg}
    known = set(graph)
    problems = []
    if len(graph) != len(cfg):
        problems.append("duplicate_cfg_ids")
    if not entries or any(e not in known for e in entries):
        problems.append("missing_cfg_entry")
    if target not in known:
        problems.append("target_not_in_cfg")
    if not checkpoints or any(c not in known for c in checkpoints):
        problems.append("missing_checkpoint")
    if target in checkpoints:
        problems.append("target_is_checkpoint")
    # A dangling reachable edge could hide a bypass; do not assume it is an exit.
    reachable = set()
    queue = deque(entries)
    while queue:
        node = queue.popleft()
        if node in reachable:
            continue
        reachable.add(node)
        queue.extend(graph.get(node, ()))
    if reachable - known:
        problems.append("reachable_cfg_edges_leave_export")
    normal = path_to(graph, entries, target)
    bypass = path_to(graph, entries, target, checkpoints)
    status = "unknown"
    if not problems:
        if normal is None:
            status = "target_unreachable_in_export"
        elif bypass is not None:
            status = "path_without_checkpoint"
        else:
            status = "all_exported_paths_visit_checkpoint_set"
    nodes = {n["id"]: n for n in method.get("ast", [])}

    def witness(path):
        return (
            [
                {
                    "id": n,
                    "line": nodes.get(n, {}).get("line"),
                    "kind": nodes.get(n, {}).get("kind"),
                }
                for n in path
            ]
            if path
            else []
        )

    return {
        "status": status,
        "issues": problems,
        "method_id": method["id"],
        "method": method["symbol"],
        "checkpoints": checkpoints,
        "target": target,
        "checkpoint_semantics": "any checkpoint in set must be visited before target",
        "target_path": witness(normal),
        "bypass_path": witness(bypass),
        "enforcement": "not_assessed",
        "limitations": [
            "Intraprocedural exported CFG only; no branch feasibility or polarity reasoning",
            "Call visitation does not establish successful return, checked result, or argument identity",
            "Missing exception, await/resume or frontend edges cannot be repaired by this query",
            "No authentication, authorization, validation or source-truth verdict",
        ],
    }


def query(run, spec):
    manifest = analyzer.verify(run)
    data = json.loads((run / "behavior.json").read_text())
    reports = []
    for obligation in spec["obligations"]:
        methods = [m for m in data["methods"] if m["symbol"] == obligation["method"]]
        if len(methods) != 1:
            reports.append(
                {
                    "name": obligation["name"],
                    "status": "unknown",
                    "issues": ["method_selector_not_unique"],
                    "enforcement": "not_assessed",
                }
            )
            continue
        method = methods[0]

        def select(selector, method=method):
            if set(selector) != {"id"} and set(selector) != {"code"}:
                raise ValueError("A call selector must contain exactly id or code")
            key, value = next(iter(selector.items()))
            return [
                c["id"]
                for c in method["calls"]
                if c.get(key) == value and (key == "id" or not c.get("code_truncated", False))
            ]

        targets = select(obligation["target"])
        selected = [select(s) for s in obligation["checkpoints"]]
        if len(targets) != 1 or not selected or any(len(s) != 1 for s in selected):
            reports.append(
                {
                    "name": obligation["name"],
                    "status": "unknown",
                    "issues": ["call_selector_not_unique"],
                    "enforcement": "not_assessed",
                    "target_candidates": targets,
                    "checkpoint_candidates": selected,
                }
            )
            continue
        reports.append(
            {"name": obligation["name"], **assess(method, [s[0] for s in selected], targets[0])}
        )
    provenance = {
        "snapshot_id": manifest["snapshot_id"],
        "analysis_id": manifest["analysis_id"],
        "engine_sha256": analyzer.file_digest(Path(__file__)),
        "spec": spec,
    }
    return {
        "schema": "cfg-checkpoint-obligations-v1",
        "provenance": provenance,
        "measurement_id": analyzer.identity(provenance),
        "obligations": reports,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("--spec", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    result = query(args.run.resolve(), json.loads(args.spec.read_text()))
    with args.out.open("x") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print(
        json.dumps(
            [{k: r[k] for k in ("name", "status", "issues")} for r in result["obligations"]],
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
