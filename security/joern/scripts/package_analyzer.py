#!/usr/bin/env python3
"""Capture a scoped package, run Joern, and query integrity-checked evidence."""

import argparse
import datetime
import hashlib
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import uuid

from source_evidence import extract
from frontends import FRONTENDS, select_language
from value_reasoning import analyze, validate_spec

HERE = Path(__file__).resolve().parent
SCHEMA = "package-analysis-v2"
BASE_SCRIPTS = ("package_analyzer.py", "source_evidence.py", "behavior.sc")
SCRIPTS = (*BASE_SCRIPTS, "frontends.py", "value_reasoning.py")
DEFAULT_IMAGE = (
    "ghcr.io/joernio/joern@sha256:fc4ff30b2e315be6a78c27ceb76048bd7c72721c75bccb993231d58cba716b65"
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def identity(value):
    return digest(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def safe_path(root, relative):
    """Reject traversal and symlinks, including symlinked parent directories."""
    if root.is_symlink():
        raise ValueError("Symlink capture root is not supported")
    path = Path(relative)
    if path.is_absolute() or not path.parts or any(p in ("..", ".") for p in path.parts):
        raise ValueError(f"Expected a relative file path: {relative}")
    current = root
    for part in path.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError(f"Symlink input is not supported: {relative}")
    if not current.resolve().is_relative_to(root.resolve()):
        raise ValueError("Path escapes capture root")
    return current


def config_checked(value):
    allowed = {"methods", "flows", "path_limit", "resolve_relative_imports", "max_code_chars"}
    if not isinstance(value, dict) or set(value) - allowed:
        raise ValueError("Unknown analysis configuration fields")
    config = {"methods": [], "flows": [], "path_limit": 32, **value}
    if "max_code_chars" in config and (
        type(config["max_code_chars"]) is not int or not 64 <= config["max_code_chars"] <= 65536
    ):
        raise ValueError("max_code_chars must be 64..65536")
    if (
        "resolve_relative_imports" in config
        and type(config["resolve_relative_imports"]) is not bool
    ):
        raise ValueError("resolve_relative_imports must be Boolean")
    if type(config["path_limit"]) is not int or not 1 <= config["path_limit"] <= 256:
        raise ValueError("path_limit must be 1..256")
    if not isinstance(config["methods"], list) or not all(
        isinstance(s, str) and s for s in config["methods"]
    ):
        raise ValueError("methods must contain exact names or full names")
    if not isinstance(config["flows"], list) or len(config["flows"]) > 32:
        raise ValueError("At most 32 flow selectors are supported")
    required = {"source_method", "source_parameter", "sink_method", "sink_call"}
    optional = {"sink_code", "sink_argument_index", "sink_argument_name"}
    for flow in config["flows"]:
        if (
            not isinstance(flow, dict)
            or not required <= set(flow)
            or set(flow) - required - optional
        ):
            raise ValueError("Invalid flow selector fields")
        if not all(isinstance(flow[k], str) and flow[k] for k in required):
            raise ValueError("Flow selectors require nonempty exact strings")
        if ("sink_argument_index" in flow) == ("sink_argument_name" in flow):
            raise ValueError("Select one named or positional sink argument")
        if "sink_argument_index" in flow and type(flow["sink_argument_index"]) is not int:
            raise ValueError("Sink argument index must be an integer")
        for key in ("sink_argument_name", "sink_code"):
            if key in flow and (not isinstance(flow[key], str) or not flow[key]):
                raise ValueError(f"{key} must be a nonempty string")
    return config


def write_json(path, data):
    with path.open("w") as stream:
        json.dump(data, stream, ensure_ascii=True, separators=(",", ":"))
        stream.write("\n")


def capture(
    root,
    run,
    sources,
    context,
    config,
    image,
    timeout,
    language="auto",
    rust_edition="2021",
    memory_gib=4,
    heap_gib=3,
):
    sources = [Path(p).as_posix() for p in sources]
    context = [Path(p).as_posix() for p in context]
    language = select_language(sources, language)
    if (
        type(memory_gib) is not int
        or type(heap_gib) is not int
        or not 2 <= memory_gib <= 32
        or not 1 <= heap_gib < memory_gib
    ):
        raise ValueError("Require 2..32 GiB container memory and 1 <= heap GiB < memory GiB")
    if rust_edition not in ("2015", "2018", "2021", "2024"):
        raise ValueError("Unsupported Rust edition")
    if not sources or len(sources) != len(set(sources)) or len(context) != len(set(context)):
        raise ValueError("Explicit, nonduplicate source files are required")
    if set(sources) & set(context):
        raise ValueError("Source and context sets must be disjoint")
    if timeout < 1 or timeout > 3600:
        raise ValueError("Stage timeout must be 1..3600 seconds")
    config = config_checked(config)
    captured = []
    total = 0
    for role, paths in (("source", sources), ("context", context)):
        for rel in sorted(paths):
            origin = safe_path(root, rel)
            if not origin.is_file() or origin.stat().st_size > 32 * 1024 * 1024:
                raise ValueError(f"Missing or oversized input: {rel}")
            data = origin.read_bytes()
            total += len(data)
            if total > 128 * 1024 * 1024:
                raise ValueError("Capture exceeds 128 MiB")
            captured.append((role, Path(rel).as_posix(), data))
    run.mkdir(parents=True, exist_ok=False)
    files = []
    for role, rel, data in captured:
        target = run / role / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        files.append({"role": role, "path": rel, "bytes": len(data), "sha256": digest(data)})
    for f in files:
        if digest(safe_path(root, f["path"]).read_bytes()) != f["sha256"]:
            raise ValueError("Input changed during capture")
    scripts = {}
    for name in SCRIPTS:
        data = (HERE / name).read_bytes()
        (run / name).write_bytes(data)
        scripts[name] = digest(data)
    recipe = {
        "image": image,
        "scripts": scripts,
        "config": config,
        "python": platform.python_version(),
        "frontend": FRONTENDS[language]["joern"],
        "language": language,
        "source_ast": FRONTENDS[language]["source_ast"],
        "cpu": 2,
        "memory": f"{memory_gib}g",
        "heap": f"{heap_gib}g",
        "timeout_seconds": timeout,
        "semantics": "Joern defaults; no bridge or custom summaries",
    }
    if language == "rust":
        recipe["rust_edition"] = rust_edition
        recipe["rust_project"] = {
            "crates": [
                {"root_module": "/source/" + f, "edition": rust_edition, "deps": [], "cfg": []}
                for f in sorted(sources)
            ]
        }
        recipe["frontend_args"] = ["--no-sysroot", "--no-resolve-cfg"]
        recipe["rust_scope"] = (
            "Explicit source fragments, each a crate root; no Cargo, dependency loading, build scripts or proc-macro server"
        )
        write_json(run / "source" / "rust-project.json", recipe["rust_project"])
    snapshot = identity({"schema": SCHEMA, "files": files})
    git = subprocess.run(  # noqa: S603 -- fixed argv; `root` is the value of -C
        ["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True, check=False
    )
    manifest = {
        "schema": SCHEMA,
        "files": files,
        "snapshot_id": snapshot,
        "analysis_id": identity({"snapshot_id": snapshot, "recipe": recipe}),
        "recipe": recipe,
        "execution_id": uuid.uuid4().hex,
        "captured_at": datetime.datetime.now(datetime.UTC).isoformat(),
        "git_commit": git.stdout.strip() if git.returncode == 0 else None,
        "status": "captured",
        "outputs": {},
        "receipts": [],
    }
    write_json(run / "config.json", config)
    write_json(run / "manifest.json", manifest)
    return manifest


def syntax_evidence(run, manifest):
    files = []
    for item in manifest["files"]:
        if item["role"] != "source":
            continue
        data = safe_path(run / "source", item["path"]).read_bytes()
        if manifest["recipe"].get("language", "python") != "python":
            files.append(
                {
                    "file": item["path"],
                    "sha256": digest(data),
                    "status": "joern_only",
                    "reason": "Native AST is in behavior.json; no independent source AST adapter",
                    "nodes": [],
                    "functions": [],
                }
            )
            continue
        try:
            files.append(extract(data, item["path"]))
        except (SyntaxError, UnicodeError, LookupError, RecursionError) as exc:
            files.append(
                {
                    "file": item["path"],
                    "status": "unparsed",
                    "reason": type(exc).__name__,
                    "nodes": [],
                    "functions": [],
                }
            )
    return {"schema": "source-ast-v1", "files": files}


def stage(run, manifest, name, command):
    container = "package-analysis-" + manifest["execution_id"] + "-" + name
    recipe = manifest["recipe"]
    args = [
        "docker",
        "run",
        "--rm",
        "--name",
        container,
        "--network",
        "none",
        "--hostname",
        "joern-analyzer",
        "--add-host",
        "joern-analyzer:127.0.0.1",
        "--cpus",
        "2",
        "--memory",
        recipe["memory"],
        "--pids-limit",
        "512",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "-e",
        "JAVA_OPTS=-Xmx" + recipe["heap"],
        "-v",
        f"{run / 'source'}:/source:ro",
        "-v",
        f"{run}:/out",
        "-w",
        "/out",
        "--entrypoint",
        "timeout",
        recipe["image"],
        str(recipe["timeout_seconds"]) + "s",
        *command,
    ]
    try:
        # The argv is the fixed `docker run` above: the image is the id `docker image
        # inspect` returned, and `command` runs inside the container with no network.
        result = subprocess.run(  # noqa: S603
            args, capture_output=True, timeout=recipe["timeout_seconds"] + 30, check=False
        )
        code, output = result.returncode, result.stdout + result.stderr
    except subprocess.TimeoutExpired as exc:
        subprocess.run(  # noqa: S603 -- the container name this function made
            ["docker", "rm", "-f", container], capture_output=True, timeout=20, check=False
        )
        code, output = 124, (exc.stdout or b"") + (exc.stderr or b"")
    (run / f"{name}.log").write_bytes(output)
    manifest["receipts"].append({"stage": name, "exit_code": code, "log_sha256": digest(output)})
    manifest["status"] = name + ("_complete" if code == 0 else "_failed")
    write_json(run / "manifest.json", manifest)
    if code:
        raise RuntimeError(f"{name} failed ({code}); see {run / (name + '.log')}")


def scan(args):
    # `--` so the operator's --image value is read as a name, never as a docker option.
    image = subprocess.check_output(  # noqa: S603
        ["docker", "image", "inspect", "--format", "{{.Id}}", "--", args.image], text=True
    ).strip()
    config = json.loads(args.config.read_text()) if args.config else {}
    run = args.out.resolve()
    manifest = capture(
        args.root.resolve(),
        run,
        args.source,
        args.context,
        config,
        image,
        args.timeout,
        args.language,
        args.rust_edition,
        args.memory_gib,
        args.heap_gib,
    )
    write_json(run / "syntax.json", syntax_evidence(run, manifest))
    parse_command = [
        "joern-parse",
        "--language",
        manifest["recipe"]["frontend"],
        "/source",
        "-o",
        "/out/cpg.bin",
    ]
    if manifest["recipe"].get("frontend_args"):
        parse_command += ["--frontend-args", *manifest["recipe"]["frontend_args"]]
    stage(
        run,
        manifest,
        "parse",
        parse_command,
    )
    return finish_query(run, manifest)


def requery(args):
    parent_run = args.run.resolve()
    parent = verify(parent_run)
    config = json.loads(args.config.read_text())
    run = args.out.resolve()
    memory = getattr(args, "memory_gib", None)
    heap = getattr(args, "heap_gib", None)
    with tempfile.TemporaryDirectory(prefix="package-requery-") as temp:
        root = Path(temp)
        for item in parent["files"]:
            target = safe_path(root, item["path"])
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(safe_path(parent_run / item["role"], item["path"]), target)
        manifest = capture(
            root,
            run,
            [f["path"] for f in parent["files"] if f["role"] == "source"],
            [f["path"] for f in parent["files"] if f["role"] == "context"],
            config,
            parent["recipe"]["image"],
            args.timeout,
            parent["recipe"].get("language", "python"),
            parent["recipe"].get("rust_edition", "2021"),
            int(parent["recipe"]["memory"].removesuffix("g")) if memory is None else memory,
            int(parent["recipe"]["heap"].removesuffix("g")) if heap is None else heap,
        )
    manifest["git_commit"] = parent["git_commit"]
    origin = (parent_run / "manifest.json").read_bytes()
    (run / "parent_manifest.json").write_bytes(origin)
    manifest["recipe"]["cpg_input"] = {
        "analysis_id": parent["analysis_id"],
        "sha256": parent["outputs"]["cpg.bin"],
        "manifest_sha256": digest(origin),
    }
    manifest["analysis_id"] = identity(
        {"snapshot_id": manifest["snapshot_id"], "recipe": manifest["recipe"]}
    )
    shutil.copyfile(parent_run / "cpg.bin", run / "cpg.bin")
    if file_digest(run / "cpg.bin") != parent["outputs"]["cpg.bin"]:
        raise ValueError("Cached CPG changed during copy")
    shutil.copyfile(parent_run / "parse.log", run / "parse.log")
    manifest["receipts"] = [
        {**parent["receipts"][0], "reused_from_execution": parent["execution_id"]}
    ]
    manifest["outputs"]["parent_manifest.json"] = digest(origin)
    write_json(run / "syntax.json", syntax_evidence(run, manifest))
    write_json(run / "manifest.json", manifest)
    return finish_query(run, manifest)


def finish_query(run, manifest):
    cpg_hash = file_digest(run / "cpg.bin")
    namespace = identity({"analysis_id": manifest["analysis_id"], "cpg_sha256": cpg_hash})
    stage(
        run,
        manifest,
        "query",
        [
            "joern",
            "--script",
            "/out/behavior.sc",
            "--param",
            "cpgFile=/out/cpg.bin",
            "--param",
            "outFile=/out/behavior.json",
            "--param",
            "namespace=" + namespace,
            "--param",
            "configFile=/out/config.json",
        ],
    )
    data = json.loads((run / "behavior.json").read_text())
    represented = {
        f.removeprefix("/source/") for f in data["coverage"].get("internal_method_files", [])
    }
    data["coverage"]["files_without_method_evidence"] = [
        f["path"]
        for f in manifest["files"]
        if f["role"] == "source" and f["path"] not in represented
    ]
    data["coverage"]["exported_unknown_ast_nodes"] = sum(
        n["kind"] == "UNKNOWN" for m in data["methods"] for n in m.get("ast", [])
    )
    resolution = {
        "non_operator_calls": 0,
        "no_candidates": 0,
        "external_only": 0,
        "has_internal_candidate": 0,
        "multiple_candidates": 0,
    }
    truncated = 0
    for method in data["methods"]:
        truncated += sum(n.get("code_truncated", False) for n in method.get("ast", []))
        for call in method["calls"]:
            if call.get("operator"):
                continue
            targets = call["callee_candidates"]
            resolution["non_operator_calls"] += 1
            resolution["no_candidates"] += not targets
            resolution["external_only"] += bool(targets) and all(t["external"] for t in targets)
            resolution["has_internal_candidate"] += any(not t["external"] for t in targets)
            resolution["multiple_candidates"] += len(targets) > 1
    data["coverage"]["exported_call_resolution"] = resolution
    data["coverage"]["exported_ast_code_previews_truncated"] = truncated
    data["frontend"] = {
        "language": manifest["recipe"].get("language", "python"),
        "name": manifest["recipe"]["frontend"],
        "source_ast": manifest["recipe"].get("source_ast", "python_ast"),
        "scope": manifest["recipe"].get(
            "rust_scope", "Explicit source files; context not evaluated"
        ),
        "arguments": manifest["recipe"].get("frontend_args", []),
    }
    write_json(run / "behavior.json", data)
    for name in ("cpg.bin", "behavior.json", "syntax.json", "config.json"):
        manifest["outputs"][name] = file_digest(run / name)
    if "rust_project" in manifest["recipe"]:
        manifest["outputs"]["source/rust-project.json"] = digest(
            (run / "source/rust-project.json").read_bytes()
        )
    if data["coverage"]["cpg_internal_methods"] == 0:
        manifest["status"] = "coverage_failed"
        write_json(run / "manifest.json", manifest)
        raise RuntimeError(
            "Frontend produced no internal methods; inspect parse.log and coverage before using this capture"
        )
    manifest["evidence_namespace"] = namespace
    manifest["status"] = "complete"
    write_json(run / "manifest.json", manifest)
    verify(run)
    return {
        "run": str(run),
        "snapshot_id": manifest["snapshot_id"],
        "analysis_id": manifest["analysis_id"],
        "status": "complete",
    }


def verify(run):
    manifest = json.loads((run / "manifest.json").read_text())
    if manifest["schema"] != SCHEMA or manifest["status"] != "complete":
        raise ValueError("Unsupported or incomplete run")
    for f in manifest["files"]:
        if f["role"] not in ("source", "context"):
            raise ValueError("Invalid input role")
        data = safe_path(run / f["role"], f["path"]).read_bytes()
        if len(data) != f["bytes"] or digest(data) != f["sha256"]:
            raise ValueError("Captured input hash mismatch")
    snapshot = identity({"schema": SCHEMA, "files": manifest["files"]})
    if (
        snapshot != manifest["snapshot_id"]
        or identity({"snapshot_id": snapshot, "recipe": manifest["recipe"]})
        != manifest["analysis_id"]
    ):
        raise ValueError("Analysis identity mismatch")
    if set(manifest["recipe"]["scripts"]) not in (
        set(BASE_SCRIPTS),
        {*BASE_SCRIPTS, "frontends.py"},
        set(SCRIPTS),
    ):
        raise ValueError("Missing captured analyzer scripts")
    required = {"cpg.bin", "behavior.json", "syntax.json", "config.json"}
    if "rust_project" in manifest["recipe"]:
        required.add("source/rust-project.json")
    if "cpg_input" in manifest["recipe"]:
        required.add("parent_manifest.json")
        origin = manifest["recipe"]["cpg_input"]
        if origin["sha256"] != manifest["outputs"]["cpg.bin"] or origin[
            "manifest_sha256"
        ] != digest((run / "parent_manifest.json").read_bytes()):
            raise ValueError("Cached CPG provenance mismatch")
        parent = json.loads((run / "parent_manifest.json").read_text())
        if (
            parent["analysis_id"] != origin["analysis_id"]
            or parent["snapshot_id"] != manifest["snapshot_id"]
        ):
            raise ValueError("Parent analysis mismatch")
    if set(manifest["outputs"]) != required:
        raise ValueError("Missing required outputs")
    for name, expected in {**manifest["recipe"]["scripts"], **manifest["outputs"]}.items():
        if file_digest(safe_path(run, name)) != expected:
            raise ValueError("Artifact hash mismatch: " + name)
    if json.loads((run / "config.json").read_text()) != manifest["recipe"]["config"]:
        raise ValueError("Configuration mismatch")
    if [r["stage"] for r in manifest["receipts"]] != ["parse", "query"]:
        raise ValueError("Missing stage receipts")
    for receipt in manifest["receipts"]:
        if (
            receipt["exit_code"] != 0
            or digest((run / (receipt["stage"] + ".log")).read_bytes()) != receipt["log_sha256"]
        ):
            raise ValueError("Stage failure or log hash mismatch")
    namespace = identity(
        {"analysis_id": manifest["analysis_id"], "cpg_sha256": manifest["outputs"]["cpg.bin"]}
    )
    if namespace != manifest["evidence_namespace"]:
        raise ValueError("Evidence namespace mismatch")
    behavior = json.loads((run / "behavior.json").read_text())
    if behavior["schema"] != "joern-behavior-v2" or behavior["namespace"] != namespace:
        raise ValueError("Behavior namespace or schema mismatch")
    if behavior["coverage"].get("cpg_internal_methods", 0) == 0:
        raise ValueError("No internal method evidence in this capture")
    return manifest


def packet(run, selector, limit):
    if not 1 <= limit <= 1000:
        raise ValueError("Packet limit must be 1..1000")
    manifest = verify(run)
    behavior = json.loads((run / "behavior.json").read_text())
    methods = [m for m in behavior["methods"] if selector in (m["symbol"], m["id"])]
    if len(methods) != 1:
        raise ValueError("Select exactly one exported full method name or ID")
    method = methods[0]
    calls = method["calls"][:limit]
    syntax = json.loads((run / "syntax.json").read_text())
    files = [f for f in syntax["files"] if f["file"] == method["file"].removeprefix("/source/")]
    candidates = []
    syntax_nodes = []
    if len(files) == 1:
        candidates = [
            f
            for f in files[0]["functions"]
            if f["name"] == method["name"] and f["line"] <= method["line"] <= f["end_line"]
        ]
        if len(candidates) == 1:
            prefix = candidates[0]["id"]
            syntax_nodes = [
                n
                for n in files[0]["nodes"]
                if n["id"] == prefix or n["id"].startswith(prefix + ".")
            ]
    flows = [
        {
            **{k: v for k, v in q.items() if k != "paths"},
            "paths": [p for p in q["paths"] if any(n["method"] == method["symbol"] for n in p)][
                :limit
            ],
            "returned_paths_in_query": len(q["paths"]),
            "matching_paths": sum(
                any(n["method"] == method["symbol"] for n in p) for p in q["paths"]
            ),
            "omitted_matching_paths": max(
                0, sum(any(n["method"] == method["symbol"] for n in p) for p in q["paths"]) - limit
            ),
        }
        for q in behavior["flows"]
    ]
    return {
        "schema": "method-evidence-v2",
        "snapshot_id": manifest["snapshot_id"],
        "analysis_id": manifest["analysis_id"],
        "execution_id": manifest["execution_id"],
        "evidence_namespace": manifest["evidence_namespace"],
        "projection_sha256": digest(Path(__file__).read_bytes()),
        "method": {k: v for k, v in method.items() if k not in ("calls", "cfg", "ast")},
        "calls": calls,
        "omitted_calls": len(method["calls"]) - len(calls),
        "cfg": method["cfg"][:limit],
        "omitted_cfg_nodes": max(0, len(method["cfg"]) - limit),
        "source_function_candidates": candidates,
        "source_match": "candidate_by_name_and_span",
        "syntax": syntax_nodes[:limit],
        "joern_ast": method.get("ast", [])[:limit],
        "node_layout": behavior.get("node_layout", "Legacy inline node records"),
        "code_text": behavior.get("code_text", {"max_characters": None}),
        "relative_import_resolution": behavior.get(
            "relative_import_resolution", {"enabled": False}
        ),
        "omitted_joern_ast_nodes": max(0, len(method.get("ast", [])) - limit),
        "omitted_syntax_nodes": max(0, len(syntax_nodes) - limit),
        "flows": flows,
        "coverage": behavior["coverage"],
        "frontend": behavior.get("frontend", {"name": manifest["recipe"]["frontend"]}),
        "source_coverage": [
            {k: v for k, v in f.items() if k in ("file", "status", "reason")}
            for f in syntax["files"]
        ],
        "parser_warnings": [
            line
            for line in (run / "parse.log").read_text(errors="replace").splitlines()
            if "WARN" in line
        ],
        "limitations": behavior["limitations"]
        + [
            "AST arm names describe syntax, not auth success/failure or exception reachability",
            "No flow queries means dataflow was not queried; zero returned paths is not proof of absence",
            "Dependency and policy context is captured, not evaluated or resolved to installed artifacts",
            "Hash verification checks integrity, not authenticity against a malicious writer",
        ],
    }


def graph(run):
    """Record projection preserving parallel evidence; never contacts a service."""
    manifest = verify(run)
    behavior = json.loads((run / "behavior.json").read_text())
    prefix = manifest["evidence_namespace"]
    nodes, edges = {}, []
    methods = {m["symbol"]: m["id"] for m in behavior["methods"]}

    def node(key, kind, properties):
        if key not in nodes:
            nodes[key] = {"id": key, "kind": kind, "properties": properties}
        return key

    def edge(source, target, kind):
        edges.append({"from": source, "to": target, "type": kind})

    def method_ref(symbol, external=None, node_id=None):
        key = node_id or methods.get(symbol, prefix + ":symbol:" + identity(symbol))
        return node(
            key, "Method", {"symbol": symbol, "external": external, "exported": symbol in methods}
        )

    for method in behavior["methods"]:
        node(
            method["id"],
            "Method",
            {k: v for k, v in method.items() if k not in ("calls", "cfg", "ast")},
        )
    for method in behavior["methods"]:
        for call in method["calls"]:
            node(call["id"], "CallSite", call)
            edge(method["id"], call["id"], "HAS_CALL")
            for target in call["callee_candidates"]:
                edge(
                    call["id"],
                    method_ref(target["symbol"], target["external"], target.get("id")),
                    "MAY_CALL",
                )
    for index, query in enumerate(behavior["flows"]):
        query_id = prefix + ":query:" + str(index)
        node(query_id, "FlowQuery", {k: v for k, v in query.items() if k != "paths"})
        for ordinal, path in enumerate(query["paths"]):
            flow_id = query_id + ":flow:" + str(ordinal)
            node(flow_id, "Flow", {"path": path, "status": "static_candidate"})
            edge(query_id, flow_id, "RETURNED")
            if path:
                edge(
                    method_ref(path[0]["method"], node_id=path[0].get("method_id")),
                    flow_id,
                    "FLOW_SOURCE",
                )
                edge(
                    flow_id,
                    method_ref(path[-1]["method"], node_id=path[-1].get("method_id")),
                    "FLOW_SINK",
                )
    return {
        "schema": "package-graph-v2",
        "snapshot_id": manifest["snapshot_id"],
        "analysis_id": manifest["analysis_id"],
        "namespace": prefix,
        "projection_sha256": digest(Path(__file__).read_bytes()),
        "nodes": list(nodes.values()),
        "edges": edges,
        "limitations": behavior["limitations"]
        + [
            "Not the legacy managed-import format; no graph service was modified",
            "CFG and source AST remain in the verified run; this projection indexes calls and flows",
        ],
    }


def reason(run, selector, spec, max_states=2048):
    manifest = verify(run)
    validate_spec(spec)
    data = json.loads((run / "behavior.json").read_text())
    methods = [m for m in data["methods"] if selector in (m["id"], m["symbol"])]
    if len(methods) != 1:
        raise ValueError("Select exactly one exported method by full name or ID")
    result = analyze(methods[0], spec, manifest["recipe"].get("language", "python"), max_states)
    provenance = {
        "analysis_id": manifest["analysis_id"],
        "snapshot_id": manifest["snapshot_id"],
        "method_id": methods[0]["id"],
        "model_sha256": identity(spec),
        "engine_sha256": digest((HERE / "value_reasoning.py").read_bytes()),
        "max_states": max_states,
    }
    return {
        **result,
        "provenance": provenance,
        "reasoning_id": identity(provenance),
        "models": spec,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    scan_parser = sub.add_parser("scan")
    scan_parser.add_argument("--root", type=Path, required=True)
    scan_parser.add_argument("--source", action="append", required=True)
    scan_parser.add_argument("--context", action="append", default=[])
    scan_parser.add_argument("--out", type=Path, required=True)
    scan_parser.add_argument("--image", default=DEFAULT_IMAGE)
    scan_parser.add_argument("--config", type=Path)
    scan_parser.add_argument("--timeout", type=int, default=120)
    scan_parser.add_argument("--memory-gib", type=int, default=4)
    scan_parser.add_argument("--heap-gib", type=int, default=3)
    scan_parser.add_argument(
        "--rust-edition", choices=("2015", "2018", "2021", "2024"), default="2021"
    )
    scan_parser.add_argument(
        "--language", choices=("auto", "python", "rust", "javascript", "typescript"), default="auto"
    )
    query_parser = sub.add_parser("requery")
    query_parser.add_argument("run", type=Path)
    query_parser.add_argument("--config", type=Path, required=True)
    query_parser.add_argument("--out", type=Path, required=True)
    query_parser.add_argument("--timeout", type=int, default=120)
    query_parser.add_argument("--memory-gib", type=int)
    query_parser.add_argument("--heap-gib", type=int)
    reason_parser = sub.add_parser("reason")
    reason_parser.add_argument("run", type=Path)
    reason_parser.add_argument("--method", required=True)
    reason_parser.add_argument("--spec", type=Path, required=True)
    reason_parser.add_argument("--max-states", type=int, default=2048)
    for name in ("verify", "list", "packet", "graph"):
        child = sub.add_parser(name)
        child.add_argument("run", type=Path)
        if name == "packet":
            child.add_argument("--method", required=True)
            child.add_argument("--limit", type=int, default=64)
    args = parser.parse_args()
    if args.command == "scan":
        result = scan(args)
    elif args.command == "requery":
        result = requery(args)
    elif args.command == "reason":
        result = reason(
            args.run.resolve(), args.method, json.loads(args.spec.read_text()), args.max_states
        )
    elif args.command == "packet":
        result = packet(args.run.resolve(), args.method, args.limit)
    elif args.command == "graph":
        result = graph(args.run.resolve())
    else:
        manifest = verify(args.run.resolve())
        result = {"status": "verified", "analysis_id": manifest["analysis_id"]}
        if args.command == "list":
            data = json.loads((args.run / "behavior.json").read_text())
            result["methods"] = [
                {k: m[k] for k in ("id", "symbol", "name", "file", "line")} for m in data["methods"]
            ]
            result["coverage"] = data["coverage"]
    print(json.dumps(result, ensure_ascii=True, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
