#!/usr/bin/env python3
"""Plan and apply an operator-run identity migration."""

import argparse
import fcntl
import json
import os
from pathlib import Path
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ["docker", "compose", "--profile", "discord"]
WRITERS = [
    "nginx",
    "discord-bot",
    "rag-mcp",
    "docling-ingest",
    "ds-kernel",
    "data-broker",
]


def run(args):
    result = subprocess.run(args, cwd=ROOT, text=True, capture_output=True, check=False)
    if result.returncode:
        raise RuntimeError(
            "Maintenance command failed; inspect service logs securely. Writers remain stopped if maintenance began."
        )
    return result.stdout


def control(action, sha=None, backup_name=None):
    # Compose run inherits the service's static IP and conflicts with the live
    # issuer during planning. Maintenance needs no network or service secrets.
    cid = run(COMPOSE + ["ps", "--all", "--quiet", "data-broker"]).strip()
    mounts = json.loads(run(["docker", "inspect", cid, "--format", "{{json .Mounts}}"]))
    selected = {
        m["Destination"]: m for m in mounts if m["Destination"] in {"/data/link", "/roster"}
    }
    if set(selected) != {"/data/link", "/roster"} or any(
        m["Type"] != "volume" for m in selected.values()
    ):
        raise RuntimeError("Expected named identity and roster volumes")
    args = [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--memory",
        "256m",
        "--pids-limit",
        "64",
        "--tmpfs",
        "/tmp:rw,nosuid,nodev,size=16m",
        "-e",
        "LINK_DATA_DIR=/data/link",
        "-e",
        "AUTH_REVOCATIONS_FILE=/roster/revocations.json",
    ]
    for target, mount in selected.items():
        args += [
            "--mount",
            f"type=volume,src={mount['Name']},dst={target}"
            + (",readonly" if action == "plan" else ""),
        ]
    args += ["strands-data-broker:latest", "identity-migration", action]
    if sha:
        args += ["--sha", sha]
    if backup_name:
        args += ["--backup-name", backup_name]
    return json.loads(run(args))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["plan", "apply", "rollback", "start"])
    parser.add_argument("--sha")
    args = parser.parse_args()
    directory = ROOT / ".identity-maintenance"
    directory.mkdir(mode=0o700, exist_ok=True)
    state = directory / "state.json"
    with (directory / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.action == "plan":
            print(json.dumps(control("plan")))
            return
        if args.action in {"start", "rollback"}:
            saved = json.loads(state.read_text())
            if args.action == "rollback":
                running = set(
                    run(COMPOSE + ["ps", "--status", "running", "--services"]).splitlines()
                )
                if running.intersection(WRITERS):
                    raise RuntimeError("Stop all application writers before rollback")
                result = control("rollback", backup_name=saved["backup_name"])
                saved["phase"] = "restored"
                with state.open("w") as stream:
                    json.dump(saved, stream)
                    stream.flush()
                    os.fsync(stream.fileno())
                print(json.dumps(result))
                return
            if saved["phase"] not in {"migrated", "restored"}:
                raise RuntimeError("Migration is incomplete; repair or restore before restarting")
            if saved["running"]:
                run(
                    COMPOSE
                    + [
                        "up",
                        "-d",
                        "--no-deps",
                        "--wait",
                        "--wait-timeout",
                        "300",
                        *saved["running"],
                    ]
                )
            state.rename(directory / "completed.json")
            print("Services restarted; users must relink.")
            return
        if not args.sha or state.exists():
            raise RuntimeError(
                "Supply a reviewed --sha; an existing maintenance journal requires recovery"
            )
        if control("plan")["sha256"] != args.sha:
            raise RuntimeError("Inventory changed; plan again")
        running = set(run(COMPOSE + ["ps", "--status", "running", "--services"]).splitlines())
        saved = {
            "phase": "stopping",
            "running": [s for s in WRITERS if s in running],
            "backup_name": "identity-backup-" + str(time.time_ns()),
        }

        def save():
            temp = directory / "state.tmp"
            with temp.open("w") as stream:
                os.fchmod(stream.fileno(), 0o600)
                json.dump(saved, stream)
                stream.flush()
                os.fsync(stream.fileno())
            temp.replace(state)

        save()
        if saved["running"]:
            run(COMPOSE + ["stop", *saved["running"]])
        if run(
            ["docker", "ps", "-aq", "--filter", "label=strands.sandbox-broker=production"]
        ).strip():
            raise RuntimeError("Orphan sandbox workers remain; resolve them before migration")
        saved["phase"] = "stopped"
        save()
        result = control("apply", args.sha, saved["backup_name"])
        saved.update(phase="migrated", result=result)
        save()
        print(json.dumps(result))


if __name__ == "__main__":
    main()
