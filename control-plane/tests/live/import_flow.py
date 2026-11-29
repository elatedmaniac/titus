"""Operator-only live import test: staged session sources into owned stores.

Proves plan -> digest-bound approval -> checkpointed execution against the live
control plane with the acting administrator's real grants: a collection and a
PostgreSQL database receive three records each, a completed plan re-executes without
duplicates, a stale approval and a changed source are refused with no effects, and a
cancelled large run resumes from its checkpoint. All resources, the session, its
workspace and the grant rows are UUID-marked and removed on exit.
"""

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
parser.add_argument("--agent-image", default="strands-agents-discord-bot")
parser.add_argument("--output", type=Path, required=True)
args = parser.parse_args()
args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
run_id = str(uuid.uuid4())
session = "import-flow-" + run_id.replace("-", "")


def run(command, data=None):
    result = subprocess.run(command, check=False, input=data, capture_output=True, text=True)
    if result.returncode:
        path = args.output / "failure.txt"
        path.write_text(result.stdout + "\n" + result.stderr)
        path.chmod(0o600)
        raise RuntimeError("Import flow failed; private diagnostics retained")
    return result.stdout


run(
    [
        "python3",
        str(Path.home() / ".agents/skills/rust-poc-dynamic-testing/scripts/sandbox_guard.py"),
        "https://127.0.0.1:8113",
    ]
)
metadata = _control.inspect(args.container)
env = _control.env(args.container, metadata)
for flag in (
    "CONTROL_RESOURCE_API",
    "CONTROL_RESOURCE_COLLECTIONS",
    "CONTROL_RESOURCE_POSTGRES",
    "CONTROL_NATIVE_DS",
):
    assert env.get(flag) == "true", f"{flag} must be enabled on the control plane"
volumes = _control.mounts(args.container, metadata)
identity = _control.admin_identity(args.container)
bundle = _control.task_bundle(
    args.container,
    identity["discord_id"],
    ["session.execute", "session.store", "session.read", "session.manage"],
    session=session,
)
state = {
    "run_id": run_id,
    "session": session,
    "task": bundle["task_id"],
    "target": _control.CATALOG,
}
(args.output / "state.json").write_text(json.dumps(state, indent=2) + "\n")
# A second live linked principal (never fabricated) lets the stale-approval step run.
others = _control.sql(
    volumes["/data/link"],
    "bindings.sqlite",
    [
        [
            "SELECT s.id FROM stable_principal s JOIN auth_principals a ON a.email=s.storage_alias "
            "JOIN binding b ON b.discord_id=s.discord_id AND b.google_email=s.storage_alias "
            "WHERE s.issuer IS NOT NULL AND s.external_subject IS NOT NULL "
            "AND b.reattest_by>strftime('%s','now') AND a.tier IN ('reader','operator','admin') AND s.id!=?",
            [identity["principal_id"]],
        ]
    ],
)[0]
inputs = {
    "other_principal": others[0]["id"] if others else None,
    "run_id": run_id,
    "session": session,
    "target": state["target"],
    "identity": identity,
    "grant": bundle["grants"]["session"],
    "identity_url": _control.IDENTITY,
    "supervisor_url": _control.SUPERVISOR,
}
source = Path(__file__).with_name("import_flow_agent.py").read_text()
relpath = _control.session_relpath(identity["google_email"], session)
try:
    # Inside the running bot: every hop presents the bot's own workload token,
    # fetched per request (a 20,000-row run outlives one 300 s token).
    try:
        result = _control.bot_exec(source, json.dumps(inputs))
    except _control.CommandFailed as failure:
        path = args.output / "failure.txt"
        path.write_text(failure.stdout + "\n" + failure.stderr)
        path.chmod(0o600)
        raise RuntimeError("Import flow failed; private diagnostics retained") from None
    (args.output / "result.json").write_text(
        json.dumps([json.loads(line) for line in result.splitlines()], indent=2) + "\n"
    )
finally:
    _control.sql(
        volumes["/data/link"],
        "bindings.sqlite",
        [["DELETE FROM task_authorization WHERE task_id=?", [bundle["task_id"]]]],
        readonly=False,
    )
    cleanup = r"""
import json,sys,shutil,sqlite3
from pathlib import Path
p=json.load(sys.stdin);assert p['session'].startswith('import-flow-') and len(p['session'])==44
root=Path('/workspace')/p['relpath']
if root.exists():
    assert not root.is_symlink()
    shutil.rmtree(root)
db=sqlite3.connect('/state/sessions.sqlite3')
with db:
    db.execute('DELETE FROM sessions WHERE id=?',(p['session'],))
    for table in ('session_runtime','session_cells'):
        try: db.execute('DELETE FROM '+table+' WHERE session=?',(p['session'],))
        except sqlite3.OperationalError: pass
print('Exact import-flow workspace and session rows removed')
"""
    _control.helper(
        cleanup,
        json.dumps({"session": session, "relpath": relpath}),
        volumes=[
            (volumes["/workspace"], "/workspace", False),
            (volumes["/state"], "/state", False),
        ],
        user="10001:1000",
    )
    (args.output / "cleanup.txt").write_text(
        "Exact test grant, session rows and workspace removed.\n"
    )
print("Approved import flow (collection + database, refusals, cancel/resume) passed; cleaned up.")
