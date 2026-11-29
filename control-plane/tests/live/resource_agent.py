"""Run the real agent graph tools against the gated local catalog API.

Requires the catalog cutover and a candidate agent image; creates and purges only
one UUID-marked test graph. Existing identity bindings and tiers are never changed.
"""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import uuid

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import _control  # noqa: E402

parser = argparse.ArgumentParser()
parser.add_argument("--container", default="strands-agents-data-broker-1")
parser.add_argument("--agent-image", default="titus-agent:resource-candidate")
parser.add_argument("--output", type=Path, required=True)
args = parser.parse_args()
args.output.mkdir(parents=True, exist_ok=False, mode=0o700)


def run(command, data=None):
    result = subprocess.run(command, check=False, input=data, capture_output=True, text=True)
    if result.returncode:
        failure = args.output / "failure.txt"
        failure.write_text(result.stdout + "\n" + result.stderr)
        failure.chmod(0o600)
        raise RuntimeError("Live graph flow failed; private diagnostics retained")
    return result.stdout


run(
    [
        "python3",
        str(Path.home() / ".agents/skills/rust-poc-dynamic-testing/scripts/sandbox_guard.py"),
        "https://127.0.0.1:8113",
    ]
)
# The live administrator binding, read through the native identity API.
identity = _control.admin_identity(args.container)
# Agent steps run inside the running bot, so every hop presents the bot's own
# workload token; --agent-image is accepted for compatibility and no longer used.
state = {
    "run_id": str(uuid.uuid4()),
    "target": _control.CATALOG,
    "identity_url": _control.IDENTITY,
    "identity": identity,
}
source = (
    (HERE / "agent_flow.py")
    .read_text()
    .replace(
        "inputs = json.load(sys.stdin)",
        'inputs = json.load(sys.stdin)\nsettings.resource_api_enabled = True\nsettings.link_url = inputs["identity_url"]',
    )
)
cleanup = """
import asyncio,json,sys
from app import resources
from app.config import settings
from app.context import RequestContext,bind
inputs=json.load(sys.stdin)
settings.resource_api_enabled=True
settings.link_url=inputs["identity_url"]
settings.graph_provisioner_url=inputs["target"]
async def approve(_): return True
async def emit(*_): raise AssertionError("No publication is part of cleanup")
async def main():
    ctx=RequestContext(google_email=inputs["identity"]["google_email"],discord_id=inputs["identity"]["discord_id"],channel_id="local-control-validation",thread_id="local-control-validation",tier="admin",role="datasci",is_admin=True,exec_preapproved=False,request_approval=approve,emit_file=emit)
    with bind(ctx):
        graph=inputs["graph_id"]
        row=await resources.request("GET","/v1/resources/"+graph,"resources.inspect",resource_id=graph)
        assert row["name"] == "Control flow test "+inputs["run_id"]
        assert row["owner"] == inputs["identity"]["principal_id"]
        result=await resources.execute(graph,{"operation":"delete","arguments":{"revision":row["revision"]}},"resources.delete")
        assert result["state"]=="succeeded", "Purge did not complete; inspect retained operation"
        row=await resources.request("GET","/v1/resources/"+graph,"resources.inspect",resource_id=graph)
        assert row["state"]=="deleted"
        print(json.dumps({"purge":True,"catalog_tombstone":True}))
asyncio.run(main())
"""


def agent(code, payload):
    """One agent-side step inside the running bot; diagnostics retained privately."""
    try:
        return _control.bot_exec(code, json.dumps(payload))
    except _control.CommandFailed as failed:
        failure = args.output / "failure.txt"
        failure.write_text(failed.stdout + "\n" + failed.stderr)
        failure.chmod(0o600)
        raise RuntimeError("Live graph flow failed; private diagnostics retained") from None


(args.output / "state.json").write_text(
    json.dumps({k: v for k, v in state.items() if k != "identity"})
)
created = json.loads(agent(source, {**state, "phase": "create"}))
state["graph_id"] = created["graph_id"]
(args.output / "state.json").write_text(
    json.dumps({k: v for k, v in state.items() if k != "identity"})
)
try:
    exercised = json.loads(agent(source, {**state, "phase": "exercise"}))
    report = {
        **created,
        "agent_query": exercised["agent_query"],
        "agent_schema": exercised["agent_schema"],
    }
    (args.output / "result.json").write_text(json.dumps(report, indent=2) + "\n")
    probes = json.loads(
        agent(
            (HERE / "resource_probe.py").read_text(),
            {**state, "legacy_grants": exercised["grants"]},
        )
    )
    (args.output / "probes.json").write_text(json.dumps(probes, indent=2) + "\n")
finally:
    purged = json.loads(agent(cleanup, state))
    (args.output / "cleanup.json").write_text(json.dumps(purged) + "\n")
print(
    "Actual agent catalog flow passed: idempotent create/list, write, exact query/schema, and revision-confirmed purge."
)
