"""Exact-source Python AST facts. No execution, CFG synthesis or auth verdicts."""

import ast
import hashlib
import io
import tokenize


def extract(data, filename):
    encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
    source = data.decode(encoding).replace("\r\n", "\n").replace("\r", "\n")
    tree = ast.parse(source, filename=filename)
    lines = [line.encode("utf-8") for line in source.split("\n")]
    prefix = hashlib.sha256(filename.encode() + b"\0" + data).hexdigest()
    nodes, functions = [], []

    def visit(node, path, scope):
        identity = prefix + ":" + path
        line = getattr(node, "lineno", None)
        end = getattr(node, "end_lineno", None)
        record = {
            "id": identity,
            "kind": type(node).__name__,
            "line": line,
            "end_line": end,
            "column": getattr(node, "col_offset", None),
            "end_column": getattr(node, "end_col_offset", None),
            "scope": scope,
            "children": [],
            "fields": {},
        }
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            scope = f"{scope}.{node.name}" if scope else node.name
            if not isinstance(node, ast.ClassDef):
                functions.append(
                    {
                        "id": identity,
                        "name": node.name,
                        "symbol": scope,
                        "line": line,
                        "end_line": end,
                    }
                )
        # Spans reference the captured file; avoid copying large function bodies.
        if isinstance(node, ast.expr):
            pieces = lines[line - 1 : end]
            if len(pieces) == 1:
                text = pieces[0][node.col_offset : node.end_col_offset].decode("utf-8")
            else:
                text = (
                    pieces[0][node.col_offset :]
                    + b"\n"
                    + b"\n".join(pieces[1:-1])
                    + (b"\n" if len(pieces) > 2 else b"")
                    + pieces[-1][: node.end_col_offset]
                ).decode("utf-8")
            record["expression"] = text[:240]
            record["expression_truncated"] = len(text) > 240
        nodes.append(record)
        for field, value in ast.iter_fields(node):
            values = value if isinstance(value, list) else [value]
            for index, child in enumerate(values):
                if isinstance(child, ast.AST):
                    child_id = visit(child, f"{path}.{field}.{index}", scope)
                    record["children"].append({"field": field, "index": index, "id": child_id})
                else:
                    record["fields"].setdefault(field, []).append(repr(child))
        return identity

    visit(tree, "root", "")
    return {
        "file": filename,
        "sha256": hashlib.sha256(data).hexdigest(),
        "status": "parsed",
        "functions": functions,
        "nodes": nodes,
        "semantics": "AST field relationships only; body/orelse are syntax arms, not proven reachable CFG edges",
    }
