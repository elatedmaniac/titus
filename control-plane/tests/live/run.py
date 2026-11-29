"""Exercise the candidate with deployed auth and the authoritative graph registry.

Requires a running candidate on the provisioner's existing private networks.
Creates one owned test graph. Never changes identity bindings or authorization tiers.
"""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import _control  # noqa: E402

parser = argparse.ArgumentParser()
parser.add_argument("--container", default="strands-agents-data-broker-1")
parser.add_argument("--output", type=Path, required=True)
parser.add_argument(
    "--deployed", action="store_true", help="Verify the agent uses its configured production URL"
)
parser.add_argument(
    "--retry-create",
    action="store_true",
    help="Retry the recorded creation through the configured agent",
)
args = parser.parse_args()
args.output.mkdir(parents=True, exist_ok=True, mode=0o700)
args.output.chmod(0o700)


def run(command, data=None):
    result = subprocess.run(command, check=False, input=data, capture_output=True, text=True)
    if result.returncode:
        diagnostic = args.output / "failure.txt"
        diagnostic.write_text(result.stderr + "\n" + result.stdout)
        diagnostic.chmod(0o600)
        raise RuntimeError("Execution failed; private diagnostics saved")
    return result.stdout


identity = _control.admin_identity(args.container)
state_path = args.output / "state.json"
# The name the agent dials must be on the candidate's certificate (docs/encryption.md).
target = "https://" + _control.tls_name(args.container) + ":8113"
if state_path.exists():
    state = json.loads(state_path.read_text())
    state["target"] = target
else:
    state = {"run_id": str(uuid.uuid4()), "target": target}
    state_path.write_text(json.dumps(state))
if args.deployed:
    state["target"] = _control.CATALOG
state["verify_config"] = args.deployed


def agent(phase):
    return json.loads(
        run(
            [
                "docker",
                "exec",
                "-i",
                "discord-bot",
                "python",
                "-c",
                (HERE / "agent_flow.py").read_text(),
            ],
            json.dumps({**state, "phase": phase, "identity": identity}),
        )
    )


created_this_run = "graph_id" not in state
wrote_this_run = not state.get("written")
if created_this_run:
    created = agent("create")
    state.update(created)
    state_path.write_text(json.dumps(state))
    print("Real agent create/list and idempotent retry passed.", flush=True)
if args.retry_create and not created_this_run:
    retried = agent("create")
    assert retried["graph_id"] == state["graph_id"]
    print("Real agent provisioning retry and listing passed.", flush=True)
exercised = agent("exercise" if not state.get("written") else "recheck")
exercised["run_id"] = state["run_id"]
state["written"] = True
state_path.write_text(json.dumps(state))
print("Real agent " + ("write/" if wrote_this_run else "") + "query/schema passed.", flush=True)
registry_volume = _control.mounts(args.container)["/data/docling"]


def registry_rows():
    return _control.sql(
        registry_volume, "graphs/registry.sqlite3", [["SELECT * FROM graphs ORDER BY id", []]]
    )[0]


before = registry_rows()
row = next(r for r in before if r["id"] == state["graph_id"])
assert row["owner"] == identity["principal_id"] and row["request_id"] == state["run_id"]
assert row["volume_known"] == row["runtime_known"] == 1
image = run(["docker", "inspect", "discord-bot", "--format", "{{.Image}}"]).strip()
run(
    [
        "python3",
        str(Path.home() / ".agents/skills/rust-poc-dynamic-testing/scripts/sandbox_guard.py"),
        "https://127.0.0.1:8113",
    ]
)
# The client shares the local target's namespace; credentials travel only over stdin.
probe = subprocess.run(
    [
        "docker",
        "run",
        "--rm",
        "-i",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--network",
        "container:" + args.container,
        # The probe verifies the listener against the CA the candidate itself mounts.
        "--mount",
        "type=volume,source={},target={},readonly".format(*_control.ca_volume(args.container)[:2]),
        "--entrypoint",
        "python",
        image,
        "-c",
        _control.PROJECT_CA + (HERE / "probe.py").read_text(),
    ],
    check=False,
    input=json.dumps(exercised),
    capture_output=True,
    text=True,
)
(args.output / "transcript.json").write_text(probe.stdout)
if probe.returncode:
    (args.output / "probe-error.txt").write_text(probe.stderr)
    raise RuntimeError("Probe failed; inspect the saved transcript")
after = registry_rows()
assert before == after, "Denied requests changed the authoritative graph table"
summary = {
    "actual_linked_identity": True,
    "actual_registry_owner_verified": True,
    "agent_create_list": created_this_run or args.retry_create,
    "agent_write": wrote_this_run,
    "agent_query_schema": True,
    "deployed_agent_configuration_verified": args.deployed,
    "idempotent_provisioning": created_this_run or args.retry_create,
    "denied_requests_preserved_registry": True,
    "negative_probe_results": json.loads(probe.stdout)["passed"],
    "cross_owner_and_nonadmin": "not tested: only one linked administrator is available",
    "fresh_google_browser_login": "not tested: reused existing live identity binding",
    "graph_id": state["graph_id"],
}
(args.output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
print(json.dumps(summary))
