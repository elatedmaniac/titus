"""Load JSONL record sets into an owned managed graph through approved import plans.

Generic over the record sets: a targets JSON names the sets, their load order,
a filename prefix and the control-plane import `target` for each (the shapes in
research-graph/import_targets.py and discord-bot/evals/load_cpg_graph.py). The
flow is the same as any import, two steps of it approved by a human in Discord:

  stage    stash <prefix>-<set>.jsonl into a DS session the acting principal
           belongs to, and register each as a session asset
  plan     one import plan per record set against the graph; prints plan ids
           and digests (approve each with /resources import in Discord)
  execute  submit approved plans as durable operations
  clean    delete the staging session

Run inside the bot with AGENT_TOKENS (scripts/test.sh cpg-graph|content-graph).
The graph itself is created in Discord (/resources create needs approval).
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import json
import os
import sqlite3
import sys
import uuid
from pathlib import Path
from unittest.mock import AsyncMock

from app import data_catalog, principals, resource_tools, toolauthz, tools
from app.config import settings
from app.context import RequestContext, bind


def context(session: str) -> RequestContext:
    tokens = json.loads(os.environ.get("AGENT_TOKENS", "{}") or "{}")
    roster = principals.roster()
    acting = next((e for e in roster if principals.at_least(roster, e, "operator")), None)
    if acting is None:
        sys.exit("no operator-or-above principal to act as")
    return RequestContext(
        tokens=tokens,
        google_email=acting,
        discord_id=settings.feed_owner_id,
        channel_id="graph-load",
        thread_id=session,
        request_id=uuid.uuid4().hex[:12],
        is_admin=(roster[acting] == "admin"),
        exec_preapproved=False,
        request_approval=AsyncMock(return_value=False),
        emit_file=AsyncMock(),
        tier=roster[acting],
    )


def load_targets(path: Path) -> tuple[list[str], str, dict]:
    spec = json.loads(path.read_text())
    targets = spec["targets"]
    order = spec.get("order") or sorted(targets)
    missing = [n for n in order if n not in targets]
    if missing:
        sys.exit(f"targets {path} lists sets without a target: {missing}")
    return order, spec.get("prefix", "records"), targets


async def stage(session: str, records: Path, prefix: str, sets: list[str]) -> int:
    ctx = context(session)
    with bind(ctx):
        for name in sets:
            source = records / f"{name}.jsonl"
            if not source.exists():
                print(f"{name}: missing {source}")
                return 1
            data = source.read_bytes()
            filename = f"{prefix}-{name}.jsonl"
            path = await tools._stash(filename, data)
            if not str(path).startswith("/workspace/"):
                print(f"{name}: {path}")
                return 1
            sha = hashlib.sha256(data).hexdigest()
            # Asset ids are global: key them by session and name as well as content.
            key = hashlib.sha256(f"{session}:{filename}:{sha}".encode()).hexdigest()[:16]
            with contextlib.suppress(sqlite3.IntegrityError):
                data_catalog.create_asset(
                    session, ctx.google_email, "attachment", f"{prefix} {name}", filename, key
                )
            data_catalog.finish(
                key, session, "ready", {"sha256": sha, "path": path, "bytes": len(data)}
            )
            print(f"{name}: {len(data)} bytes -> {path}")
    return 0


async def plan(session: str, graph: str, prefix: str, sets: list[str], targets: dict) -> int:
    ctx = context(session)
    with bind(ctx):
        for name in sets:
            out = await resource_tools.import_plan(
                graph,
                [{"session": session, "name": f"{prefix}-{name}.jsonl", "format": "jsonl"}],
                targets[name],
            )
            try:
                parsed = json.loads(out)
                status = parsed.get("status", {})
                src = (status.get("plan") or {}).get("sources", [{}])[0]
                print(
                    f"== {name}: plan {parsed['id']} digest {parsed['digest']} "
                    f"records {src.get('records', '?')} state {status.get('state', '?')}"
                )
            except (ValueError, KeyError, TypeError, IndexError):
                print(f"== {name}\n{out}\n")
    print("Approve each plan in Discord with /resources import, then run: execute --plan <id> ...")
    return 0


async def execute(session: str, graph: str, plans: list[str]) -> int:
    ctx = context(session)
    with bind(ctx):
        for plan_id in plans:
            await resource_tools.import_execute(plan_id, graph, str(uuid.uuid4()))
            status = await resource_tools.import_status(plan_id, graph)
            try:
                parsed = json.loads(status)
                op = parsed.get("operation") or {}
                print(
                    f"== {plan_id}: {parsed.get('state')} operation {op.get('id', '?')} {op.get('state', '')}"
                )
            except (ValueError, AttributeError):
                print(f"== {plan_id}\n{status}\n")
    return 0


async def clean(session: str) -> int:
    ctx = context(session)
    with bind(ctx):
        r = await tools._ds.delete(f"/sessions/{session}")
        print(f"delete session {session}: HTTP {r.status_code}")
        return 0 if r.status_code < 400 else 1


def main(argv: list[str] | None = None) -> int:
    toolauthz.load_policy()
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("step", choices=("stage", "plan", "execute", "clean"))
    ap.add_argument("--session", required=True, help="DS session (Discord thread id)")
    ap.add_argument("--graph", help="owned graph id (plan, execute)")
    ap.add_argument("--records", type=Path, required=True, help="directory of <set>.jsonl files")
    ap.add_argument(
        "--targets", type=Path, required=True, help="targets JSON: order, prefix, targets"
    )
    ap.add_argument("--plan", action="append", default=[], help="plan id (execute); repeatable")
    ap.add_argument("--only", action="append", default=[], help="limit stage/plan to these sets")
    a = ap.parse_args(argv)
    order, prefix, targets = load_targets(a.targets)
    sets = [s for s in order if not a.only or s in a.only]
    if a.step == "stage":
        return asyncio.run(stage(a.session, a.records, prefix, sets))
    if a.step == "clean":
        return asyncio.run(clean(a.session))
    if not a.graph:
        ap.error("--graph is required")
    if a.step == "plan":
        return asyncio.run(plan(a.session, a.graph, prefix, sets, targets))
    if not a.plan:
        ap.error("--plan is required")
    return asyncio.run(execute(a.session, a.graph, a.plan))


if __name__ == "__main__":
    sys.exit(main())
