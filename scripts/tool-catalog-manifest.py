#!/usr/bin/env python3
"""Regenerate control-plane/tools/datastore.json from the bot's tool tables.

Run on the host, under direnv, after building the bot image:

  direnv exec . python3 scripts/tool-catalog-manifest.py > control-plane/tools/datastore.json

It renders the discord-bot service's environment with `docker compose config` (rollout
gates such as `resource_api_enabled` change `required`), hands it to a throwaway
`docker run --network none` of the freshly built strands-agents-discord-bot image through a
file in a private (0700) temporary directory that is deleted when the run ends, and prints what that container printed.
Nothing runs inside the live container, and the schemas come from the image about to be
deployed, not the one that is deployed. Pass `--image NAME` for another image.

Shadow mode (DISCORD_TOOL_CATALOG=shadow) logs `drift=` when the two disagree.
"""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ENV_FILE = "/run/manifest-env.json"
IMAGE = "strands-agents-discord-bot"


def from_image() -> int:
    """Host side: render the service env, run this script inside the image, relay its output."""
    image = IMAGE
    if "--image" in sys.argv:
        image = sys.argv[sys.argv.index("--image") + 1]
    rendered = subprocess.run(
        ["docker", "compose", "--profile", "discord", "config", "--format", "json"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    env = json.loads(rendered)["services"]["discord-bot"].get("environment", {})
    if not env.get("DISCORD_BOT_TOKEN"):
        sys.exit("discord-bot environment is empty: run under `direnv exec .`")
    with tempfile.TemporaryDirectory() as d:
        env_path = Path(d) / "env.json"
        env_path.write_text(json.dumps(env))
        env_path.chmod(
            0o644
        )  # the image's user reads it; the 0700 directory keeps other host users out
        run = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                "-w",
                "/app",
                "-e",
                "PYTHONPATH=/app",
                "-v",
                f"{env_path}:{ENV_FILE}:ro",
                "-v",
                f"{Path(__file__).resolve()}:/manifest.py:ro",
                "--entrypoint",
                "python",
                image,
                "/manifest.py",
            ],
            check=False,
            capture_output=True,
            text=True,
        )
    sys.stderr.write(run.stderr)
    if run.returncode:
        return run.returncode
    json.loads(run.stdout)  # the manifest must parse before it can replace the committed one
    sys.stdout.write(run.stdout)
    return 0


if not Path("/app/app/tools.py").exists():
    sys.exit(from_image())

if Path(ENV_FILE).exists():
    os.environ.update(json.loads(Path(ENV_FILE).read_text()))

from app import tools  # noqa: E402

CATEGORIES = {
    "rag": [
        "rag_search",
        "rag_list",
        "rag_read_document",
        "rag_ingest_url",
        "rag_ingest_arxiv",
        "rag_delete",
    ],
    "graph": [
        "graph_schema",
        "graph_query",
        "graph_write",
        "graph_list",
        "graph_status",
        "graph_create",
        "graph_recover",
    ],
    "ticket": [
        "ticket_start",
        "ticket_log",
        "ticket_handoff",
        "report_publish",
        "ticket_recall",
        "ticket_update",
        "ticket_close",
    ],
}
READ_ONLY = {
    "rag_search",
    "rag_list",
    "rag_read_document",
    "graph_schema",
    "graph_query",
    "graph_list",
    "graph_status",
    "ticket_recall",
}
DESTRUCTIVE = {"rag_delete", "graph_write"}
# Task operations each handler may mint (on any backend it can be wired to). A task
# bundle that names a catalog tool is limited to these.
OPS = {
    "rag_search": ["read"],
    "rag_list": ["read"],
    "rag_read_document": ["read"],
    "rag_ingest_url": ["read", "ingest"],
    "rag_ingest_arxiv": ["read", "ingest"],
    "rag_delete": ["read", "delete"],
    "graph_schema": ["graph.schema"],
    "graph_query": ["graph.query"],
    "graph_write": ["graph.mutate", "operations.inspect"],
    "graph_list": ["resources.list", "graph.list"],
    "graph_status": ["resources.inspect", "graph.status"],
    "graph_create": ["resources.create", "graph.create"],
    "graph_recover": ["resources.recover", "operations.inspect", "graph.recover"],
    "ticket_start": ["ticket.read", "ticket.write"],
    "ticket_log": ["ticket.read", "ticket.write"],
    "ticket_handoff": ["ticket.read", "ticket.write"],
    # Reads the thread's ticket, then writes the report's line on it.
    "report_publish": ["ticket.read", "ticket.write"],
    "ticket_recall": ["ticket.read", "read"],
    "ticket_update": ["ticket.read", "ticket.write"],
    "ticket_close": ["ticket.read", "ticket.write", "ticket.close"],
}
# Approval-gated operations; the fields an approval pins (an argument, or a value the
# bot derives before asking that the service can also see); the plain queue card.
ARXIV_PDF = r"^https://arxiv\.org/pdf/[0-9A-Za-z._/-]{4,64}$"
TICKET_REF = r"^(WI|TKT)-[0-9]{4,9}$"
GATES = {
    "rag_ingest_url": (
        ["ingest"],
        [{"field": "url", "arg": "url"}],
        "Add this web page to the research corpus?",
        ["url", "scope"],
    ),
    "rag_ingest_arxiv": (
        ["ingest"],
        [{"field": "url", "derived": ARXIV_PDF}],
        "Add this arXiv paper to the research corpus?",
        ["url", "scope"],
    ),
    "rag_delete": (
        ["delete"],
        [{"field": "doc_id", "arg": "doc_id"}],
        "Delete this document from the research corpus?",
        ["doc_id", "scope"],
    ),
    "graph_write": (
        ["graph.mutate"],
        [
            {"field": "resource_id", "arg": "graph_id"},
            {"field": "cypher", "arg": "cypher"},
            {"field": "parameters", "arg": "params", "default": {}},
        ],
        "Run this write on the graph?",
        ["resource_id", "cypher", "parameters"],
    ),
    "graph_create": (
        ["resources.create", "graph.create"],
        [{"field": "name", "arg": "name"}],
        "Create a persistent graph instance?",
        ["name"],
    ),
    "graph_recover": (
        ["resources.recover", "graph.recover"],
        [{"field": "resource_id", "arg": "graph_id"}],
        "Recover this graph using its existing storage?",
        ["resource_id"],
    ),
    "ticket_close": (
        ["ticket.close"],
        [{"field": "ticket", "derived": TICKET_REF}],
        "Close this ticket?",
        ["ticket", "outcome"],
    ),
}


def gate(name):
    if name not in GATES:
        return None
    ops, bind, title, show = GATES[name]
    return {"ops": ops, "bind": bind, "card": {"title": title, "show": show}}


specs = {
    s["function"]["name"]: s["function"]
    for s in tools._RAG + tools._TICKET + tools._GRAPH + tools._GRAPH_PROVISIONING
}
out = []
for category, names in CATEGORIES.items():
    for name in names:
        out.append(
            {
                "name": name,
                "category": category,
                "min_tier": tools.TOOL_TIER[name],
                "private_ok": name in tools.PRIVATE_TOOLS,
                "curated": name in tools.CURATED_TOOLS,
                "roles": sorted(r for r, members in tools.ROLES.items() if name in members),
                "approval": "required" if name in tools.APPROVAL else "none",
                "annotations": {"readOnly": name in READ_ONLY, "destructive": name in DESTRUCTIVE},
                "ops": OPS[name],
                "gate": gate(name),
                "spec": specs[name],
            }
        )
assert {t["name"] for t in out if t["approval"] == "required"} == set(GATES)
print(json.dumps({"version": 1, "tools": out}, indent=2, ensure_ascii=False))
