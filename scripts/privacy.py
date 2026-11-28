#!/usr/bin/env python3
"""Inventory and execute Discord-owner-approved user erasure on this lab host."""

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
OPS = ROOT / "scripts/ablation/ops.py"
COMPOSE = ["docker", "compose", "--profile", "discord"]
WRITERS = [
    "discord-bot",
    "ds-kernel",
    "docling-ingest",
    "rag-mcp",
    "data-broker",
    "nginx",
]
SERVICES = {
    "sessions": "ds-kernel",
    "catalog": "discord-bot",
    "docling": "docling-ingest",
    "qdrant": "data-broker",
    "graph": "discord-bot",
}
RESIDUALS = {
    "discord": "Delete or redact Discord messages/threads and bot outputs as permitted; replays can recreate data. Record IDs and outcome privately.",
    "logs": "Remove target records from Loki and upstream Docker/Cloudflare/support audit sources or document their controlled expiry. Log-store deletion is not implemented by this command.",
    "backups": "Clean or expire every snapshot and backup; apply deletion exclusions before any restoration, including identity SQLite backups.",
    "shared_content": "Shared corpus contributions and tickets remain by default. Review personal/Discord data or other content requiring owner removal, including copies in other users' sessions and unstructured graph contributions. Record permitted retention and required removals separately; provenance is incomplete.",
    "stored_turns": "Stored agent turns (the model's inputs and answers for turns in ticket threads) are not removed by this command. Run `control-plane ticket-turns erase <stable principal id>` in the data-broker container and record the count. The ticket's turn events keep only a digest, tool names and counts.",
    "uploaded_files": "Files uploaded for analysis are not removed by this command. The file vault keeps a holding per upload, keyed by the person's email, in /vault/meta/vault.sqlite3 (file-vault container); delete their holdings rows and let the hourly sweep remove bytes nobody else holds, or wait for the one-year expiry. Triage results stay on the tickets.",
    "exports": "Review ticket syncs and Git history, local POCs/downloads, email and external-provider copies. This command cannot verify their erasure. When the malware hash gate is on, VirusTotal received the SHA-256 (never the bytes) of each submitted file and may retain that lookup; it cannot be recalled.",
}


def run(argv, payload=None):
    result = subprocess.run(
        argv, cwd=ROOT, input=payload, text=True, capture_output=True, check=False
    )
    if result.returncode:
        # Do not echo Compose's interpolated configuration or credential-bearing
        # exception objects. The service name/step is reported by the caller.
        raise RuntimeError(
            "Maintenance subprocess failed; services remain stopped if execution began"
        )
    return result.stdout


def plane_operation(service, payload):
    # Maintenance keeps the unified writer stopped. Helpers get only the two
    # volumes and configuration needed for this operation, never its Docker socket.
    cid = run(COMPOSE + ["ps", "--all", "--quiet", "data-broker"]).strip()
    config = json.loads(run(["docker", "inspect", cid]))[0]
    identity = service == "identity"
    targets = {"/data/link", "/roster"} if identity else {"/data/docling", "/certs"}
    image = (
        config["Config"]["Image"]
        if identity
        else json.loads(run(["docker", "inspect", "docling-ingest"]))[0]["Config"]["Image"]
    )
    argv = [
        "docker",
        "run",
        "--rm",
        "-i",
        "--network",
        "none" if identity else "rag-net",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--user",
        "10001:10001",
        "--memory",
        "512m",
        "--pids-limit",
        "64",
        "--tmpfs",
        "/tmp:size=32m,mode=1777",
    ]
    for mount in config["Mounts"]:
        if mount["Destination"] in targets:
            if mount["Type"] != "volume":
                raise RuntimeError("Expected named maintenance volumes")
            argv += [
                "--mount",
                "type=volume,source="
                + mount["Name"]
                + ",target="
                + mount["Destination"]
                + (",readonly" if mount["Destination"] == "/certs" else ""),
            ]
    allowed = (
        {
            "LINK_DATA_DIR",
            "LINK_ROSTER_PATH",
            "LINK_DASHBOARD_OWNER",
            # No service credentials: the native maintenance command reads only the
            # identity store, roster and revocation paths.
            "LINK_PRINCIPALS",
            "AUTH_REVOCATIONS_FILE",
        }
        if identity
        else {
            "INGEST_DATA_DIR",
            "INGEST_QDRANT_URL",
            "INGEST_QDRANT_API_KEY",
            "INGEST_QDRANT_CA_CERT",
            "INGEST_COLLECTION",
            "INGEST_WORK_COLLECTION",
        }
    )
    for entry in config["Config"]["Env"]:
        if entry.split("=", 1)[0] in allowed:
            argv += ["--env", entry]
    if not identity:
        argv += ["--env", "INGEST_QDRANT_CA_CERT=/certs/ca.crt"]
    if identity:
        # The control-plane image carries no Python; its native subcommand reads the
        # same JSON request on stdin and prints the same row.
        argv += [image, "privacy-maintenance"]
    else:
        argv += ["--entrypoint", "python", image, "-c", OPS.read_text()]
    return json.loads(run(argv, json.dumps(payload)))


def control(action, ident, **kwargs):
    return plane_operation(
        "identity", {"service": "identity", "action": action, "id": ident, **kwargs}
    )


def adapter(service, action, email, **kwargs):
    if service == "qdrant":
        return plane_operation(
            service, {"service": service, "action": action, "email": email, **kwargs}
        )
    return json.loads(
        run(
            COMPOSE
            + [
                "run",
                "--rm",
                "--no-deps",
                "-T",
                "--volume",
                f"{OPS.parent}:/privacy:ro",
                "--entrypoint",
                "python",
                SERVICES[service],
                "/privacy/ops.py",
            ],
            json.dumps({"service": service, "action": action, "email": email, **kwargs}),
        )
    )


def inventory(row, graph_nodes=None, remove_shared=False):
    email = row["email"]
    tenant = adapter("qdrant", "inventory", email)
    docs = adapter("docling", "inventory", email, uid=tenant["uid"])
    tenant = adapter(
        "qdrant",
        "inventory",
        email,
        documents=docs["documents"],
        tickets=[t["id"] for t in docs["tickets"]],
    )
    return {
        "version": 2,
        "scope": "identity, private workspace and creator-owned session files; shared contributions retained unless explicitly selected",
        "remove_shared": remove_shared,
        "email": email,
        "discord_id": row["discord_id"],
        "sessions": adapter("sessions", "inventory", email),
        "catalog": adapter("catalog", "inventory", email),
        "docling": docs,
        "qdrant": tenant,
        "graph_nodes": sorted(set(graph_nodes or [])),
        "graph": adapter("graph", "inventory", email, graph_nodes=sorted(set(graph_nodes or []))),
        "residual_review": RESIDUALS,
        "maintenance_stops": WRITERS,
        "side_effects": [
            "All active worker scratch and in-memory conversations are lost during maintenance",
            "Owned shared-session files are deleted for every participant",
            "Attributed shared documents and tickets are deleted"
            if remove_shared
            else "Shared documents, tickets and vector points remain; owner review handles required removals",
            "Selected graph nodes and all their attached relationships are deleted",
            "Recreating stopped writers removes their Docker logs for all users; shipped logs remain",
        ],
    }


def hash_plan(plan):
    return hashlib.sha256(
        json.dumps(plan, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def running():
    return set(run(COMPOSE + ["ps", "--services", "--status", "running"]).splitlines())


def no_workers():
    # The broker owns these labels; no model controls them. Refuse rather than
    # guessing which orphan to destroy. Broker restart performs its own cleanup.
    if run(["docker", "ps", "-aq", "--filter", "label=strands.sandbox-broker=production"]).strip():
        raise RuntimeError("Sandbox workers remain; restart/stop the broker and retry")


def verify_primary(row, plan):
    check = inventory(row)
    assert (
        not check["sessions"]["owned_sessions"]
        and not check["sessions"]["memberships"]
        and not check["sessions"]["files"]
    ), "Session data remains"
    assert not any(check["catalog"].values()), "Catalog data remains"
    if plan["remove_shared"]:
        assert not check["docling"]["documents"] and not check["docling"]["tickets"], (
            "Selected shared documents/tickets remain"
        )
    else:
        for key in ("documents", "tickets"):
            assert check["docling"][key] == plan["docling"][key], "Retained shared content changed"
    uid = plan["qdrant"]["uid"]
    remaining = adapter("docling", "inventory", row["email"], uid=uid)
    assert not remaining["private_files"], "Private files remain"
    vectors = adapter(
        "qdrant",
        "inventory",
        row["email"],
        uid=uid,
        documents=plan["docling"]["documents"],
        tickets=[t["id"] for t in plan["docling"]["tickets"]],
    )
    assert check["qdrant"]["uid"] is None and not vectors["private_exists"], "Vectors remain"
    if plan["remove_shared"]:
        assert not any(vectors["shared_points"].values()), "Selected shared vectors remain"
    else:
        assert vectors["shared_points"] == plan["qdrant"]["shared_points"], (
            "Retained shared vector counts changed"
        )
    graph = adapter("graph", "inventory", row["email"], graph_nodes=plan["graph_nodes"])
    assert not graph["nodes"] and not graph["relationships"], "Graph selection remains"
    return {
        "primary_verified": True,
        "shared_contributions_retained": not plan["remove_shared"],
        "residual_review": RESIDUALS,
    }


def execute(ident, expected):
    row = control("check", ident, sha=expected)
    if row["sha"] != expected or row["state"] not in {"approved", "applying", "review"}:
        raise PermissionError("No matching owner-approved plan")
    plan = json.loads(row["plan"])
    if plan.get("version") != 2 or not isinstance(plan.get("remove_shared"), bool):
        raise ValueError("Unsupported plan: generate and approve a current plan before maintenance")
    previous = sorted(running().intersection(WRITERS))
    state = ROOT / ".privacy-maintenance" / (ident + ".json")
    if state.is_symlink():
        raise ValueError("Symlink maintenance state refused")
    if state.exists():
        previous = json.loads(state.read_text())
        if not isinstance(previous, list) or not set(previous).issubset(WRITERS):
            raise ValueError("Invalid maintenance resume state")
    else:
        fd = os.open(state, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as out:
            json.dump(previous, out)
    # Stop writers before checking final inventory and approval.
    if previous:
        run(COMPOSE + ["stop", "--timeout", "60", *previous])
    no_workers()
    if (
        row["state"] == "approved"
        and hash_plan(inventory(row, plan["graph_nodes"], plan["remove_shared"])) != expected
    ):
        if previous:
            run(COMPOSE + ["up", "-d", *previous])
        state.unlink()
        raise ValueError("Inventory changed. Run plan and obtain a fresh owner approval")
    row = control("claim", ident, sha=expected)
    plan = json.loads(row["plan"])
    email, uid = row["email"], plan["qdrant"]["uid"]
    # The unified authority and other writers stay offline. Scoped one-shot
    # helpers read approvals and update the existing databases during maintenance.
    for service, options in [
        ("sessions", {}),
        ("catalog", {}),
        ("docling", {"uid": uid, "remove_shared": plan["remove_shared"]}),
        (
            "qdrant",
            {
                "uid": uid,
                "remove_shared": plan["remove_shared"],
                "documents": plan["docling"]["documents"],
                "tickets": [t["id"] for t in plan["docling"]["tickets"]],
            },
        ),
        ("graph", {"graph_nodes": plan["graph_nodes"]}),
    ]:
        print(f"Erasing {service}...", flush=True)
        adapter(service, "erase", email, **options)
    result = verify_primary(row, plan)
    control("finish", ident, result=result)
    # Recreate writers to discard their old Docker logs and process memory.
    # This does not delete logs already shipped to Loki or external providers.
    if previous:
        run(COMPOSE + ["up", "-d", "--force-recreate", *previous])
    state.unlink()
    print(
        "Primary stores verified; request is in REVIEW, not complete. Owner residual attestation required."
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["request", "plan", "show", "apply"])
    parser.add_argument("request_id")
    parser.add_argument(
        "--email",
        default="",
        help="Target email for a host-created request; positional ID is the verified Discord ID",
    )
    parser.add_argument("--approved-sha", default="")
    parser.add_argument(
        "--remove-shared-attributed",
        action="store_true",
        help="Include this user's attributed shared documents, tickets and vectors in the owner-approved deletion plan (plan only)",
    )
    parser.add_argument(
        "--graph-node",
        action="append",
        default=[],
        help="Reviewed Neo4j element ID to include, repeatable (plan only)",
    )
    args = parser.parse_args()
    if args.action == "request":
        if not re.fullmatch(r"[0-9]{1,32}", args.request_id) or not args.email:
            parser.error("request requires a verified Discord ID and --email")
    elif not re.fullmatch(r"[0-9a-f]{32}", args.request_id):
        parser.error("Request ID must be 32 lowercase hex characters")
    if args.action == "apply" and not re.fullmatch(r"[0-9a-f]{64}", args.approved_sha):
        parser.error("apply requires the full owner-approved plan SHA")
    if args.graph_node and args.action != "plan":
        parser.error("Graph selections belong to the plan approved in Discord")
    if args.remove_shared_attributed and args.action != "plan":
        parser.error("Shared deletion must be included in the plan approved in Discord")
    directory = ROOT / ".privacy-maintenance"
    directory.mkdir(mode=0o700, exist_ok=True)
    # Host maintenance commands are serialized across targets and retries.
    fd = os.open(directory / "lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.action == "request":
            print(json.dumps(control("request", args.request_id, email=args.email), indent=2))
        elif args.action == "apply":
            execute(args.request_id, args.approved_sha)
        else:
            row = control("get", args.request_id)
            if args.action == "plan":
                row = control(
                    "plan",
                    args.request_id,
                    plan=inventory(row, args.graph_node, args.remove_shared_attributed),
                )
            # Plans contain personal identifiers and file names; keep them in the
            # identity service, not in Git or an unprotected local report file.
            print(json.dumps(row, indent=2))


if __name__ == "__main__":
    main()
