"""Measure source-definition correspondence against a verified Python CPG export."""

import argparse
import ast
from collections import Counter
import json
from pathlib import Path
import platform

import package_analyzer as analyzer


def inventory(data, filename):
    tree = ast.parse(data, filename=filename)
    records, scope = [], []

    class Visitor(ast.NodeVisitor):
        def definition(self, node):
            is_class = isinstance(node, ast.ClassDef)
            if not is_class:
                body = list(node.body)
                if (
                    body
                    and isinstance(body[0], ast.Expr)
                    and isinstance(body[0].value, ast.Constant)
                    and isinstance(body[0].value.value, str)
                ):
                    body = body[1:]
                stub = bool(body) and all(
                    isinstance(n, ast.Pass)
                    or (
                        isinstance(n, ast.Expr)
                        and isinstance(n.value, ast.Constant)
                        and n.value.value is Ellipsis
                    )
                    for n in body
                )
                records.append(
                    {
                        "file": filename,
                        "kind": type(node).__name__,
                        "name": node.name,
                        "scope": ".".join(scope),
                        "symbol": ".".join([*scope, node.name]),
                        "line": node.lineno,
                        "column": node.col_offset,
                        "stub_like": stub,
                    }
                )
            # Defaults, decorators and bases are evaluated in the enclosing scope.
            for field, value in ast.iter_fields(node):
                if field != "body":
                    for child in value if isinstance(value, list) else [value]:
                        if isinstance(child, ast.AST):
                            self.visit(child)
            scope.append(node.name)
            for child in node.body:
                self.visit(child)
            scope.pop()

        visit_FunctionDef = definition
        visit_AsyncFunctionDef = definition
        visit_ClassDef = definition

        def visit_Lambda(self, node):
            records.append(
                {
                    "file": filename,
                    "kind": "Lambda",
                    "name": "<lambda>",
                    "scope": ".".join(scope),
                    "symbol": None,
                    "line": node.lineno,
                    "column": node.col_offset,
                    "stub_like": False,
                }
            )
            self.visit(node.args)
            scope.append("<lambda>")
            self.visit(node.body)
            scope.pop()

    Visitor().visit(tree)
    return records


def compare(definitions, methods):
    rows = []
    for definition in definitions:
        prefix = definition["file"] + ":<module>"
        candidates = []
        for method in methods:
            if (
                method["file"].removeprefix("/source/") != definition["file"]
                or method["line"] != definition["line"]
            ):
                continue
            if definition["kind"] == "Lambda":
                parent = prefix + ("." + definition["scope"] if definition["scope"] else "")
                matches = method["symbol"].rsplit(".", 1)[0] == parent and method[
                    "name"
                ].startswith("<lambda>")
            else:
                matches = (
                    method["symbol"] == prefix + "." + definition["symbol"]
                    and method["name"] == definition["name"]
                )
            if matches:
                candidates.append(method["id"])
        rows.append({**definition, "candidate_ids": candidates})
    uses = Counter(r["candidate_ids"][0] for r in rows if len(r["candidate_ids"]) == 1)
    for row in rows:
        candidates = row["candidate_ids"]
        row["status"] = (
            "matched"
            if len(candidates) == 1 and uses[candidates[0]] == 1
            else "ambiguous"
            if candidates
            else "not_in_export"
        )
    return rows


def summarize(rows):
    matched = sum(r["status"] == "matched" for r in rows)
    return {
        "source_definitions": len(rows),
        "matched": matched,
        "ambiguous": sum(r["status"] == "ambiguous" for r in rows),
        "not_in_export": sum(r["status"] == "not_in_export" for r in rows),
        "recall_percent": 100 * matched / len(rows) if rows else None,
    }


def measure(run):
    manifest = analyzer.verify(run)
    if manifest["recipe"].get("language", "python") != "python":
        raise ValueError("Python capture required")
    behavior = json.loads((run / "behavior.json").read_text())
    definitions, errors = [], []
    for item in manifest["files"]:
        if item["role"] != "source":
            continue
        try:
            definitions.extend(
                inventory(
                    analyzer.safe_path(run / "source", item["path"]).read_bytes(), item["path"]
                )
            )
        except (SyntaxError, UnicodeError, LookupError, RecursionError) as exc:
            errors.append({"file": item["path"], "error": type(exc).__name__})
    rows = compare(definitions, behavior["methods"])
    named = [r for r in rows if r["kind"] != "Lambda"]
    matched_ids = {r["candidate_ids"][0] for r in rows if r["status"] == "matched"}
    provenance = {
        "snapshot_id": manifest["snapshot_id"],
        "analysis_id": manifest["analysis_id"],
        "measurement_sha256": analyzer.file_digest(Path(__file__)),
        "python": platform.python_version(),
        "git_commit": manifest["git_commit"],
    }
    return {
        "schema": "python-function-recall-v1",
        "provenance": provenance,
        "measurement_id": analyzer.identity(provenance),
        "source_inventory_complete": not errors,
        "source_parse_errors": errors,
        "full_cpg_method_export": len(behavior["methods"])
        == behavior["coverage"]["cpg_internal_methods"],
        "named": summarize(named),
        "lambdas": summarize([r for r in rows if r["kind"] == "Lambda"]),
        "stub_like_named": summarize([r for r in named if r["stub_like"]]),
        "non_stub_named": summarize([r for r in named if not r["stub_like"]]),
        "per_file": {
            f: summarize([r for r in named if r["file"] == f])
            for f in sorted({r["file"] for r in named})
        },
        "unmatched_cpg_method_names": dict(
            Counter(m["name"] for m in behavior["methods"] if m["id"] not in matched_ids)
        ),
        "definitions": rows,
        "limitations": [
            "Source-definition correspondence, not correct bodies, calls, CFG, or security enforcement",
            "Scope is captured Python files, not the whole repository or dependencies",
            "Exact Joern Python symbol convention and definition line; mismatches are not automatically parser omissions",
            "Lambdas require unique scope/line correspondence; same-line and nested lambdas may remain ambiguous or unmatched",
            "Unparsed source files have unknown denominators; filtered exports provide only export-relative recall",
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    result = measure(args.run.resolve())
    if args.out:
        # Preserve earlier measurements rather than replacing them.
        with args.out.open("x") as stream:
            json.dump(result, stream, indent=2)
            stream.write("\n")
    print(json.dumps({k: v for k, v in result.items() if k != "definitions"}, indent=2))


if __name__ == "__main__":
    main()
