#!/usr/bin/env python3
"""Describe Python lexical call candidates without importing target packages."""

import argparse
import ast
from collections import Counter, defaultdict
from email.parser import BytesParser
import json
from pathlib import Path, PurePosixPath
import platform
import re
import tomllib

import package_analyzer as analyzer


def dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return base + "." + node.attr if base else None
    return None


class Scope:
    def __init__(self, name, parent=None, kind="module"):
        self.name, self.parent, self.kind = name, parent, kind
        self.bindings = defaultdict(list)
        self.unsafe = set()
        self.wildcard = False

    def resolve(self, name, seen=()):
        key = (id(self), name)
        if key in seen or name in self.unsafe or self.wildcard:
            return []
        values = self.bindings.get(name, [])
        if values:
            # Any competing write invalidates a lexical candidate, even a later write.
            if len(values) != 1:
                return []
            item = values[0]
            if item["kind"] == "alias":
                parts = item["target"].split(".")
                return [
                    dict(v, target=v["target"] + "".join("." + p for p in parts[1:]))
                    for v in self.resolve(parts[0], (*seen, key))
                ]
            return [item] if item["kind"] in ("import", "declaration") else []
        parent = self.parent
        while parent and parent.kind == "class":
            parent = parent.parent
        return parent.resolve(name, (*seen, key)) if parent else []


def inventory(data, filename):
    tree = ast.parse(data, filename=filename)
    calls, scopes = [], []
    module = str(PurePosixPath(filename).with_suffix("")).replace("/", ".")
    package = module.rsplit(".", 1)[0] if "." in module else ""
    if filename.endswith("/__init__.py"):
        package = module.removesuffix(".__init__")

    class Visitor(ast.NodeVisitor):
        scope = Scope("<module>")

        def bind(self, name, kind, node, target=None):
            self.scope.bindings[name].append(
                {"kind": kind, "target": target, "line": node.lineno, "scope": self.scope.name}
            )

        def visit_Name(self, node):
            if isinstance(node.ctx, (ast.Store, ast.Del)):
                self.bind(node.id, "write", node)

        def visit_Attribute(self, node):
            if isinstance(node.ctx, (ast.Store, ast.Del)) and dotted(node):
                self.scope.unsafe.add(dotted(node).split(".")[0])
            self.generic_visit(node)

        def visit_Global(self, node):
            self.scope.unsafe.update(node.names)
            root = self.scope
            while root.parent:
                root = root.parent
            root.unsafe.update(node.names)

        def visit_Nonlocal(self, node):
            current = self.scope
            while current:
                current.unsafe.update(node.names)
                current = current.parent

        def visit_Import(self, node):
            for alias in node.names:
                self.bind(
                    alias.asname or alias.name.split(".")[0],
                    "import",
                    node,
                    alias.name if alias.asname else alias.name.split(".")[0],
                )

        def visit_ImportFrom(self, node):
            prefix = node.module or ""
            if node.level:
                parts = package.split(".") if package else []
                if node.level > len(parts):
                    prefix = "<unresolved-relative>"
                else:
                    prefix = ".".join(
                        parts[: len(parts) - node.level + 1] + ([prefix] if prefix else [])
                    )
            for alias in node.names:
                if alias.name == "*":
                    self.scope.wildcard = True
                else:
                    self.bind(
                        alias.asname or alias.name,
                        "import",
                        node,
                        prefix + "." + alias.name if prefix else alias.name,
                    )

        def visit_Assign(self, node):
            target = dotted(node.value)
            if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and target:
                self.bind(node.targets[0].id, "alias", node, target)
                self.visit(node.value)
            else:
                self.generic_visit(node)

        def visit_ExceptHandler(self, node):
            if node.name:
                self.bind(node.name, "write", node)
            self.generic_visit(node)

        def visit_MatchAs(self, node):
            if node.name:
                self.bind(node.name, "write", node)
            self.generic_visit(node)

        visit_MatchStar = visit_MatchAs

        def visit_MatchMapping(self, node):
            if node.rest:
                self.bind(node.rest, "write", node)
            self.generic_visit(node)

        def definition(self, node):
            self.bind(node.name, "declaration", node, self.scope.name + "." + node.name)
            # Decorators, annotations and defaults execute outside the body scope.
            for field, value in ast.iter_fields(node):
                if field != "body":
                    for child in value if isinstance(value, list) else [value]:
                        if isinstance(child, ast.AST):
                            self.visit(child)
            previous = self.scope
            self.scope = Scope(
                previous.name + "." + node.name,
                previous,
                "class" if isinstance(node, ast.ClassDef) else "function",
            )
            scopes.append(self.scope)
            if hasattr(node, "args"):
                for arg in ast.walk(node.args):
                    if isinstance(arg, ast.arg):
                        self.bind(arg.arg, "parameter", arg)
            for child in node.body:
                self.visit(child)
            self.scope = previous

        visit_FunctionDef = definition
        visit_AsyncFunctionDef = definition
        visit_ClassDef = definition

        def isolated(self, node):
            previous = self.scope
            # Assignment expressions in comprehensions may bind in the outer scope.
            for child in ast.walk(node):
                if isinstance(child, ast.NamedExpr) and isinstance(child.target, ast.Name):
                    previous.unsafe.add(child.target.id)
            self.scope = Scope(previous.name + ".<dynamic-scope>", previous, "function")
            self.scope.wildcard = True
            self.generic_visit(node)
            self.scope = previous

        visit_Lambda = isolated
        visit_ListComp = isolated
        visit_SetComp = isolated
        visit_DictComp = isolated
        visit_GeneratorExp = isolated

        def visit_Call(self, node):
            calls.append((node, self.scope))
            self.generic_visit(node)

    visitor = Visitor()
    scopes.append(visitor.scope)
    visitor.visit(tree)
    # Attribute writes in nested scopes may affect imported module objects globally.
    unsafe = set().union(*(s.unsafe for s in scopes))
    for scope in scopes:
        scope.unsafe.update(unsafe)
    rows = []
    for node, scope in calls:
        name = dotted(node.func)
        parts = name.split(".") if name else []
        candidates = scope.resolve(parts[0]) if parts else []
        candidates = [
            dict(c, target=c["target"] + "".join("." + p for p in parts[1:])) for c in candidates
        ]
        rows.append(
            {
                "file": filename,
                "line": node.lineno,
                "column": node.col_offset,
                "scope": scope.name,
                "expression": ast.unparse(node),
                "lexical_candidates": candidates,
            }
        )
    return rows


def package_context(root, captured, metadata=()):
    """Read layout and explicit metadata files; never discover via imports."""
    result = {
        "omitted_files": [],
        "layout_evidence": [],
        "metadata_evidence": [],
        "dependency_declarations": [],
        "dependencies": [],
    }
    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(root).as_posix()
        try:
            safe = analyzer.safe_path(root, rel)
        except ValueError:
            continue
        digest = analyzer.file_digest(safe)
        if rel in captured and digest != captured[rel]:
            raise ValueError("Package context differs from captured source: " + rel)
        result["layout_evidence"].append({"file": rel, "sha256": digest})
        if rel not in captured:
            result["omitted_files"].append(rel)
    for rel in metadata:
        path = analyzer.safe_path(root, rel)
        raw = path.read_bytes()
        receipt = {"file": rel, "sha256": analyzer.file_digest(path)}
        result["metadata_evidence"].append(receipt)
        if path.name == ".python-version":
            version = raw.decode().strip()
            if not re.fullmatch(r"3\.\d+(?:\.\d+)?", version):
                raise ValueError("Expected one explicit Python version")
            result["target_python"] = version
        elif path.name == "pyproject.toml":
            project = tomllib.loads(raw.decode()).get("project", {})
            result["requires_python"] = project.get("requires-python")
            result["dependency_declarations"].extend(
                {
                    "requirement": d,
                    "evidence": receipt,
                    "scope": path.parent.relative_to(root).as_posix(),
                }
                for d in project.get("dependencies", [])
            )
        elif path.name == "METADATA":
            parsed = BytesParser().parsebytes(raw)
            top_rel = path.with_name("top_level.txt").relative_to(root).as_posix()
            top = analyzer.safe_path(root, top_rel)
            imports = top.read_text().split() if top.exists() else []
            if top.exists():
                result["metadata_evidence"].append(
                    {"file": top_rel, "sha256": analyzer.file_digest(top)}
                )
            result["dependencies"].append(
                {
                    "distribution": parsed.get("Name"),
                    "version": parsed.get("Version"),
                    "imports": imports,
                    "evidence": receipt,
                    "artifact_verification": "not_verified",
                }
            )
        else:
            raise ValueError(
                "Supported metadata: pyproject.toml, .python-version, dist-info/METADATA"
            )
    return result


def ownership(candidate, filename, files, context):
    if candidate["kind"] == "declaration":
        return {"kind": "captured_local", "evidence": [filename], "behavior": "source_available"}
    target = candidate["target"]
    local = []
    # Roots are explicit analysis assumptions, not the scanner's sys.path.
    for root in context.get("import_roots", [""]):
        for path in files:
            rel = PurePosixPath(path)
            if root:
                try:
                    rel = rel.relative_to(root)
                except ValueError:
                    continue
            symbol = str(rel.with_suffix("")).replace("/", ".").removesuffix(".__init__")
            if target == symbol or target.startswith(symbol + "."):
                local.append(path)
    if local:
        kinds = {"captured_local" if files[p] else "omitted_local" for p in local}
        return {
            "kind": next(iter(kinds)) if len(kinds) == 1 else "ambiguous_local",
            "evidence": sorted(set(local)),
            "behavior": "unknown",
        }
    top = target.split(".")[0]
    stdlib = context.get("stdlib", {})
    if (
        context.get("target_python")
        and stdlib.get("python") == context["target_python"]
        and top in stdlib.get("modules", [])
    ):
        return {
            "kind": "stdlib_candidate",
            "evidence": [stdlib.get("provenance", "user-supplied catalog")],
            "behavior": "unknown",
        }
    deps = [d for d in context.get("dependencies", []) if top in d.get("imports", [])]
    if deps:
        return {"kind": "third_party_candidate", "evidence": deps, "behavior": "unknown"}
    hosts = [d for d in context.get("host_apis", []) if top in d.get("imports", [])]
    if hosts:
        return {"kind": "host_api_candidate", "evidence": hosts, "behavior": "unknown"}
    return {"kind": "unknown", "evidence": [], "behavior": "unknown"}


def measure(run, context):
    manifest = analyzer.verify(run)
    if manifest["recipe"].get("language", "python") != "python":
        raise ValueError("Python capture required")
    captured = {f["path"]: True for f in manifest["files"] if f["role"] == "source"}
    files = dict.fromkeys(context.get("omitted_files", []), False) | captured
    behavior = json.loads((run / "behavior.json").read_text())
    index = defaultdict(list)
    for method in behavior["methods"]:
        nodes = {n["id"]: n for n in method["ast"]}
        for call in method["calls"]:
            if call["operator"] or call.get("code_truncated"):
                continue
            try:
                normalized = ast.unparse(ast.parse(call["code"], mode="eval").body)
            except (SyntaxError, ValueError):
                continue
            refs = []
            for arg in call["arguments"]:
                n = nodes.get(arg["id"], {})
                if n.get("references"):
                    refs.append({"identifier_id": n["id"], "references": n["references"]})
            index[(method["file"].removeprefix("/source/"), call["line"], normalized)].append(
                {
                    "id": call["id"],
                    "callees": call["callee_candidates"],
                    "declaration_references": refs,
                }
            )
    rows, errors = [], []
    for filename in captured:
        try:
            rows.extend(
                inventory(analyzer.safe_path(run / "source", filename).read_bytes(), filename)
            )
        except (SyntaxError, UnicodeError, RecursionError) as exc:
            errors.append({"file": filename, "error": type(exc).__name__})
    counts = Counter((r["file"], r["line"], r["expression"]) for r in rows)
    for row in rows:
        key = (row["file"], row["line"], row["expression"])
        joins = index.get(key, [])
        row["joern_join"] = "unique" if len(joins) == counts[key] == 1 else "ambiguous_or_missing"
        row["joern_evidence"] = joins if row["joern_join"] == "unique" else []
        callees = joins[0]["callees"] if row["joern_join"] == "unique" else []
        row["joern_binding"] = (
            "unique_candidate"
            if len(callees) == 1
            else "multiple_candidates"
            if callees
            else "unresolved_or_unjoined"
        )
        row["behavior_evidence"] = {
            "internal_candidate_ids": [c["id"] for c in callees if not c["external"]],
            "external_candidate_ids": [c["id"] for c in callees if c["external"]],
            "summaries": [],
        }
        row["ownership_candidates"] = [
            ownership(c, row["file"], files, context) for c in row["lexical_candidates"]
        ]
        row["binding"] = (
            "lexical_candidate" if row["lexical_candidates"] else "dynamic_or_unresolved"
        )
        row["runtime_binding"] = "not_proven"
        row["behavior"] = "unknown"
    provenance = {
        "snapshot_id": manifest["snapshot_id"],
        "analysis_id": manifest["analysis_id"],
        "classifier_sha256": analyzer.file_digest(Path(__file__)),
        "host_python": platform.python_version(),
        "context": context,
    }
    return {
        "schema": "python-call-classification-v1",
        "provenance": provenance,
        "measurement_id": analyzer.identity(provenance),
        "parse_errors": errors,
        "summary": {
            "source_calls": len(rows),
            "binding": dict(Counter(r["binding"] for r in rows)),
            "joern_join": dict(Counter(r["joern_join"] for r in rows)),
            "joern_binding": dict(Counter(r["joern_binding"] for r in rows)),
            "ownership": dict(Counter(c["kind"] for r in rows for c in r["ownership_candidates"])),
        },
        "limitations": [
            "Lexical candidates, not runtime resolution or enforcement",
            "Context is an explicit assumption set; dependency versions are not installed-artifact verification",
            "No object type inference; lambda/comprehension scopes remain unresolved",
            "Whole-scope competing writes are conservative; conditional imports may not execute",
            "No dependency source expansion or behavior summaries",
        ],
        "calls": rows,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("--context", type=Path)
    parser.add_argument("--package-root", type=Path)
    parser.add_argument(
        "--metadata", action="append", default=[], help="Metadata relative to package root"
    )
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    context = json.loads(args.context.read_text()) if args.context else {}
    if args.package_root:
        manifest = analyzer.verify(args.run.resolve())
        captured = {f["path"]: f["sha256"] for f in manifest["files"] if f["role"] == "source"}
        layout = package_context(args.package_root.resolve(), captured, args.metadata)
        # Preserve both extracted and explicitly supplied dependency evidence.
        layout["dependencies"].extend(context.get("dependencies", []))
        context = {**context, **layout}
    elif args.metadata:
        parser.error("--metadata requires --package-root")
    result = measure(args.run.resolve(), context)
    with args.out.open("x") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print(json.dumps(result["summary"], indent=2))


if __name__ == "__main__":
    main()
