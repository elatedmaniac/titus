"""Operator-only live collection test; no synthetic principals or authorization edits."""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _control  # noqa: E402

parser = argparse.ArgumentParser()
parser.add_argument("--container", default="strands-agents-data-broker-1")
parser.add_argument("--agent-image", default="titus-agent:resource-candidate")
parser.add_argument("--output", type=Path, required=True)
args = parser.parse_args()
args.output.mkdir(mode=0o700, parents=True, exist_ok=False)


def run(command, data=None):
    result = subprocess.run(command, check=False, input=data, capture_output=True, text=True)
    if result.returncode:
        path = args.output / "failure.txt"
        path.write_text(result.stdout + "\n" + result.stderr)
        path.chmod(0o600)
        raise RuntimeError("Collection validation failed; private diagnostics retained")
    return result.stdout


run(
    [
        "python3",
        str(Path.home() / ".agents/skills/rust-poc-dynamic-testing/scripts/sandbox_guard.py"),
        "https://127.0.0.1:8113",
    ]
)
identity = _control.admin_identity(args.container)
state = {"run_id": str(uuid.uuid4()), "target": _control.CATALOG}
(args.output / "state.json").write_text(json.dumps(state))
inputs = state | {"identity": identity, "identity_url": _control.IDENTITY}
source = Path(__file__).with_name("collection_flow.py").read_text()
# Agent code runs inside the running bot so it presents the bot's own workload
# credentials; --agent-image is accepted for compatibility and no longer used.
try:
    result = _control.bot_exec(source, json.dumps(inputs))
except _control.CommandFailed as failure:
    path = args.output / "failure.txt"
    path.write_text(failure.stdout + "\n" + failure.stderr)
    path.chmod(0o600)
    raise RuntimeError("Collection validation failed; private diagnostics retained") from None
(args.output / "result.json").write_text(
    json.dumps([json.loads(line) for line in result.splitlines()], indent=2) + "\n"
)
print("Actual identity collection create/inspect/query/dimension refusal/purge passed.")
