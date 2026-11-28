"""Host stdlib runner: create isolated containers, retain evidence, always clean up."""

import argparse
import datetime
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import time
import uuid
from pathlib import Path

from mutations import MUTATIONS, apply_mutation
from fincen import acquire

ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path(__file__).resolve().parent


def docker(*args, timeout=60):
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, timeout=timeout, check=True
    ).stdout.strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--runtime-image",
        help="Existing image with the bot's Python dependencies; recorded by immutable ID",
    )
    parser.add_argument(
        "--neo4j-image", help="Neo4j 5.26 image; defaults to the running graph's immutable image ID"
    )
    parser.add_argument("--samples", type=int, default=100)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--dataset", choices=["synthetic", "fincen"], default="synthetic")
    parser.add_argument("--transport", choices=["python", "rust"], default="python")
    parser.add_argument(
        "--oauth-fixture",
        type=Path,
        help="Ephemeral Keycloak tokens and public verifier configuration",
    )
    parser.add_argument(
        "--diagnostics",
        action="store_true",
        help="Run FinCEN compilation/CyVer coverage using a diagnostics runtime image",
    )
    parser.add_argument(
        "--mcp-image", help="Local official Neo4j MCP image; defaults to neo4j-mcp-read's image ID"
    )
    parser.add_argument(
        "--security-only", action="store_true", help="Skip performance and MCP container"
    )
    parser.add_argument(
        "--mutation",
        choices=sorted(MUTATIONS),
        help="Weaken only the isolated source snapshot; expected to fail",
    )
    args = parser.parse_args()
    if args.diagnostics and args.dataset != "fincen":
        parser.error("--diagnostics requires --dataset fincen")
    if args.samples < 20 or args.rounds < 2:
        parser.error("at least 20 samples and two rounds required")
    runtime = (
        docker("image", "inspect", args.runtime_image, "--format", "{{.Id}}")
        if args.runtime_image
        else docker("inspect", "discord-bot", "--format", "{{.Image}}")
    )
    database = (
        docker("image", "inspect", args.neo4j_image, "--format", "{{.Id}}")
        if args.neo4j_image
        else docker("inspect", "neo4j-graph", "--format", "{{.Image}}")
    )
    mcp_image = None
    if not args.security_only:
        mcp_image = (
            docker("image", "inspect", args.mcp_image, "--format", "{{.Id}}")
            if args.mcp_image
            else docker("inspect", "neo4j-mcp-read", "--format", "{{.Image}}")
        )
    stamp = (
        datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    )
    output = ROOT / ".agents" / "benchmarks" / "runs" / "capability-broker" / stamp
    output.mkdir(parents=True)
    # The isolated runtime uses a numeric UID; evidence contains no private fixture keys.
    output.chmod(0o777)
    dataset = acquire(output / "dataset") if args.dataset == "fincen" else None
    snapshot = output / "source"
    shutil.copytree(
        SOURCE, snapshot, ignore=shutil.ignore_patterns("__pycache__", ".ruff_cache", "target")
    )
    shared = output / "shared-security"
    shutil.copytree(
        ROOT / "discord-link" / "app",
        snapshot / "identity-service" / "app",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    shutil.copyfile(
        ROOT / "discord-link" / "requirements.txt",
        snapshot / "identity-service" / "requirements.txt",
    )
    shutil.copytree(
        ROOT / "shared" / "security" / "beepboop_security",
        shared / "beepboop_security",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    if args.mutation:
        apply_mutation(args.mutation, snapshot, shared)
    checksums = {
        str(path.relative_to(output)): hashlib.sha256(path.read_bytes()).hexdigest()
        for directory in (snapshot, shared)
        for path in directory.rglob("*")
        if path.is_file()
    }
    manifest = {
        "status": "incomplete",
        "runtime_image": runtime,
        "neo4j_image": database,
        "mcp_image": mcp_image,
        "security_only": args.security_only,
        "oauth": bool(args.oauth_fixture),
        "transport": args.transport,
        "diagnostics": args.diagnostics,
        "dataset": dataset or "synthetic",
        "samples": args.samples,
        "rounds": args.rounds,
        "mutation": args.mutation,
        "source_sha256": checksums,
        "command": [
            "python",
            "security/capability-broker-poc/run.py",
            "--runtime-image",
            runtime,
            "--neo4j-image",
            database,
            "--samples",
            str(args.samples),
            "--rounds",
            str(args.rounds),
            "--dataset",
            args.dataset,
            "--transport",
            args.transport,
        ],
        "boundaries": {
            "network": "dedicated internal Docker network",
            "host_ports": [],
            "production_volumes": [],
            "broker_loopback": True,
        },
    }
    if args.mutation:
        manifest["command"].extend(["--mutation", args.mutation])
    if args.security_only:
        manifest["command"].append("--security-only")
    if args.diagnostics:
        manifest["command"].append("--diagnostics")
    if mcp_image:
        manifest["command"].extend(["--mcp-image", mcp_image])
    network, db, runner, mcp = [
        "cap-poc-" + stamp.lower() + suffix for suffix in ("-net", "-db", "-runner", "-mcp")
    ]
    password = secrets.token_urlsafe(32)
    created, network_created, exit_code = [], False, 1
    print(f"Evidence: {output}", flush=True)
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    try:
        docker("network", "create", "--internal", network)
        network_created = True
        docker(
            "create",
            "--name",
            db,
            "--network",
            network,
            "--network-alias",
            "neo4j-poc",
            "--user",
            "7474:7474",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--memory",
            "2g",
            "--cpus",
            "2",
            "--pids-limit",
            "256",
            "--tmpfs",
            "/data:uid=7474,gid=7474,size=1g",
            "--tmpfs",
            "/logs:uid=7474,gid=7474,size=64m",
            "--env",
            "NEO4J_AUTH=neo4j/" + password,
            "--env",
            "NEO4J_server_memory_heap_initial__size=256M",
            "--env",
            "NEO4J_server_memory_heap_max__size=512M",
            "--env",
            "NEO4J_server_memory_pagecache_size=128M",
            "--env",
            "NEO4J_db_transaction_timeout=3s",
            "--env",
            "NEO4J_db_memory_transaction_total_max=128MiB",
            "--env",
            "NEO4J_dbms_security_allow__csv__import__from__file__urls=false",
            "--env",
            "NEO4J_dbms_usage__report_enabled=false",
            "--env",
            "NEO4J_server_directories_plugins=/var/lib/neo4j/labs",
            "--env",
            "NEO4J_dbms_security_procedures_allowlist=apoc.meta.schema",
            "--env",
            "NEO4J_dbms_security_procedures_unrestricted=apoc.meta.schema",
            database,
        )
        created.append(db)
        docker("start", db)
        if mcp_image:
            docker(
                "create",
                "--name",
                mcp,
                "--network",
                network,
                "--network-alias",
                "mcp-poc",
                "--read-only",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges:true",
                "--memory",
                "256m",
                "--cpus",
                "2",
                "--pids-limit",
                "64",
                "--env",
                "NEO4J_MCP_TRANSPORT_MODE=http",
                "--env",
                "NEO4J_MCP_HTTP_HOST=0.0.0.0",
                "--env",
                "NEO4J_MCP_HTTP_PORT=8000",
                "--env",
                "NEO4J_MCP_URI=bolt://neo4j-poc:7687",
                "--env",
                "NEO4J_MCP_DATABASE=neo4j",
                "--env",
                "NEO4J_MCP_READ_ONLY=true",
                "--env",
                "NEO4J_MCP_TELEMETRY=false",
                "--env",
                "NEO4J_MCP_LOG_FORMAT=json",
                "--env",
                "NEO4J_MCP_HTTP_ALLOW_UNAUTHENTICATED_PING=false",
                "--env",
                "NEO4J_MCP_HTTP_ALLOW_UNAUTHENTICATED_TOOLS_LIST=false",
                mcp_image,
            )
            created.append(mcp)
            docker("start", mcp)
        docker(
            "create",
            "--name",
            runner,
            "--network",
            network,
            "--user",
            f"{os.getuid()}:{os.getgid()}",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--memory",
            "512m",
            "--cpus",
            "2",
            "--pids-limit",
            "128",
            "--tmpfs",
            "/tmp:size=64m,mode=1777",
            "--workdir",
            "/poc",
            "--mount",
            f"type=bind,src={snapshot},dst=/poc,readonly",
            "--mount",
            f"type=bind,src={shared},dst=/shared,readonly",
            "--mount",
            f"type=bind,src={output},dst=/evidence",
            "--env",
            "PYTHONPATH=/shared:/poc",
            "--env",
            "PYTHONDONTWRITEBYTECODE=1",
            "--env",
            "POC_DB_PASSWORD=" + password,
            "--env",
            "POC_TRANSPORT=" + args.transport,
            *(
                [
                    "--mount",
                    f"type=bind,src={args.oauth_fixture.resolve()},dst=/oauth-fixture.json,readonly",
                    "--env",
                    "POC_OAUTH_FIXTURE=/oauth-fixture.json",
                ]
                if args.oauth_fixture
                else []
            ),
            "--entrypoint",
            "python",
            runtime,
            "-u",
            "/poc/evaluate.py",
            "--output",
            "/evidence",
            "--samples",
            str(args.samples),
            "--rounds",
            str(args.rounds),
            *(["--security-only"] if args.security_only else []),
            *(["--diagnostics"] if args.diagnostics else []),
            "--dataset",
            args.dataset,
        )
        created.append(runner)
        docker("start", runner)
        samples = []
        deadline = time.monotonic() + 600
        while time.monotonic() < deadline:
            state = json.loads(docker("inspect", runner, "--format", "{{json .State}}"))
            if not state["Running"]:
                exit_code = state["ExitCode"]
                break
            raw = docker("stats", "--no-stream", "--format", "{{json .}}", *created)
            samples.append(
                {"time": time.time(), "containers": [json.loads(line) for line in raw.splitlines()]}
            )
            time.sleep(1)
        else:
            manifest["timeout"] = True
            docker("stop", "--time", "5", runner)
        (output / "container-stats.json").write_text(json.dumps(samples, indent=2) + "\n")
        manifest["exit_code"] = exit_code
        manifest["status"] = "passed" if exit_code == 0 else "failed"
    finally:
        for name in reversed(created):
            try:
                logs = subprocess.run(
                    ["docker", "logs", name],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    timeout=30,
                    check=True,
                ).stdout
                log_name = (
                    "runner.log" if name == runner else "mcp.log" if name == mcp else "neo4j.log"
                )
                (output / log_name).write_text(logs)
            except subprocess.CalledProcessError:
                manifest.setdefault("log_failures", []).append(name)
            try:
                docker("rm", "-f", "-v", name)
            except subprocess.CalledProcessError:
                manifest.setdefault("cleanup_failures", []).append(name)
        if network_created:
            try:
                docker("network", "rm", network)
            except subprocess.CalledProcessError:
                manifest.setdefault("cleanup_failures", []).append(network)
        (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"{manifest['status']}: {output}", flush=True)
    if (output / "runner.log").exists():
        print((output / "runner.log").read_text()[-8000:])
    return exit_code or int(bool(manifest.get("cleanup_failures")))


if __name__ == "__main__":
    raise SystemExit(main())
