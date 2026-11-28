#!/usr/bin/env python3
"""One management interface for the existing Compose project; no extra daemon."""

import argparse
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ["docker", "compose", "--profile", "discord"]
GROUPS = {
    "identity": ["data-broker"],
    "research": [
        "llama-cpp",
        "discord-bot",
        "docling-ingest",
        "qdrant",
        "rag-mcp",
    ],
    "execution": ["playwright-mcp", "browser-egress"],
    "monitoring": [
        "grafana",
        "loki",
        "prometheus",
        "alertmanager",
        "alloy",
        "docker-exporter",
        "docker-read-api",
    ],
    "ingress": ["nginx", "cloudflared"],
}


def command(action, services):
    return (
        COMPOSE
        + {
            "status": ["ps", "--all"],
            "logs": ["logs", "--tail", "100", "--follow"],
            "restart": ["restart"],
            "up": ["up", "-d", "--wait", "--wait-timeout", "180"],
            "stop": ["stop"],
            "build": ["build"],
        }[action]
        + services
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action", choices=["groups", "status", "logs", "restart", "up", "stop", "build", "backup"]
    )
    parser.add_argument("group", nargs="?", default="all", choices=["all", *GROUPS])
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    if args.action == "groups":
        for name, services in GROUPS.items():
            print(f"{name}: {', '.join(services)}")
        return
    services = sum(GROUPS.values(), []) if args.group == "all" else GROUPS[args.group]
    config = subprocess.check_output(COMPOSE + ["config", "--format", "json"], cwd=ROOT, text=True)
    deployed = json.loads(config)["services"]
    if set(sum(GROUPS.values(), [])) != set(deployed):
        parser.error("service groups differ from Compose; update scripts/stack.py before operating")
    if args.action == "backup":
        if args.group != "identity":
            parser.error(
                "automated backup currently supports identity only; see docs/stack-management.md for other stores"
            )
        # Create a consistent SQLite backup, including pending WAL writes.
        code = """import sqlite3, datetime, pathlib
root = pathlib.Path('/data/link/backups')
root.mkdir(mode=0o700, exist_ok=True)
path = root / (datetime.datetime.now(datetime.UTC).strftime('%Y%m%dT%H%M%S%fZ') + '.sqlite')
with sqlite3.connect('/data/link/bindings.sqlite') as source:
    with sqlite3.connect(path) as target:
        source.backup(target)
        assert target.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
path.chmod(0o600)
print(path)
"""
        argv = COMPOSE + ["exec", "-T", "data-broker", "python", "-c", code]
    else:
        argv = command(args.action, services)
    if args.dry_run:
        import shlex

        print(shlex.join(argv))
    else:
        # An operator's own command line, turned into a docker compose argv list; no shell.
        # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args
        subprocess.run(argv, cwd=ROOT, check=True)


if __name__ == "__main__":
    main()
