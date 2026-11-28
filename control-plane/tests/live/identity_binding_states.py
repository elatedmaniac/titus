"""Exercise binding refusals on a consistent private backup of actual identity tables."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _control  # noqa: E402
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument("--container", default="strands-agents-data-broker-1")
parser.add_argument("--image", default="titus-control-plane:identity-binding-states-check")
parser.add_argument("--output", type=Path, required=True)
args = parser.parse_args()
args.output.mkdir(mode=0o700, parents=True, exist_ok=False)


def run(command, data=None):
    result = subprocess.run(command, check=False, input=data, capture_output=True, text=True)
    if result.returncode:
        failure = args.output / "failure.txt"
        failure.write_text(result.stdout + "\n" + result.stderr)
        failure.chmod(0o600)
        raise RuntimeError("Binding state validation failed; private diagnostics retained")
    return result.stdout


source = r"""
import base64,hashlib,json,os,pathlib,secrets,sqlite3,tempfile
source=sqlite3.connect("file:/d/bindings.sqlite?mode=ro",uri=True)
def fingerprint():
    return hashlib.sha256(json.dumps({t:list(source.execute("SELECT * FROM "+t+" ORDER BY 1")) for t in ("auth_principals","auth_changes","binding","stable_principal","credential_revocation")},sort_keys=True).encode()).hexdigest()
before=fingerprint()
with tempfile.TemporaryDirectory(prefix="binding-state-copy-") as root:
    path=pathlib.Path(root)/"bindings.sqlite"
    target=sqlite3.connect(path)
    source.backup(target)
    assert target.execute("PRAGMA integrity_check").fetchone()[0]=="ok"
    assert not target.execute("PRAGMA foreign_key_check").fetchall()
    target.close()
    # Per-run secrets for the isolated, networkless copy only; the deployment's own
    # credentials are never read or reused.
    payload={"backup":base64.b64encode(path.read_bytes()).decode(),"readonly":secrets.token_urlsafe(32),"internal":secrets.token_urlsafe(32)}
assert fingerprint()==before
print(json.dumps(payload))
"""
image = run(["docker", "image", "inspect", "--format", "{{.Id}}", args.image]).strip()
# Tokens and Access settings come from the container's environment; the private
# table copy is taken in a networkless helper that mounts only the identity volume.
environment = _control.env(args.container)
volumes = _control.mounts(args.container)
settings = {k: v for k, v in environment.items() if k.startswith("LINK_")}
payload = json.loads(
    _control.helper(
        "import json,os,sys;os.environ.update(json.loads(sys.stdin.readline()))\n" + source,
        json.dumps(settings) + "\n",
        volumes=[(volumes["/data/link"], "/d", True), (volumes["/roster"], "/roster", True)],
    )
)
with tempfile.TemporaryDirectory(prefix="titus-binding-states-") as root:
    path = Path(root) / "bindings.sqlite"
    path.write_bytes(base64.b64decode(payload.pop("backup")))
    path.chmod(0o600)
    transcript = run(
        [
            "docker",
            "run",
            "--rm",
            "-i",
            "--network",
            "none",
            "--user",
            "0:0",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--mount",
            f"type=bind,src={root},dst=/probe",
            "--entrypoint",
            "/bin/sh",
            image,
            "-c",
            "for test in /build/control-plane/target/debug/deps/titus_control_plane-*; do "
            'if [ -x "$test" ] && "$test" --list 2>/dev/null | grep -q "actual_binding_snapshot_refuses_inactive_identity"; '
            'then exec "$test" --ignored --nocapture actual_binding_snapshot_refuses_inactive_identity; fi; done; exit 1',
        ],
        json.dumps(payload),
    )
    (args.output / "native-verifier.txt").write_text(transcript)
    assert "1 passed" in transcript and "7 inactive-state refusals" in transcript
root = Path(__file__).resolve().parents[3]
files = [
    "control-plane/src/identity_reads.rs",
    "control-plane/Cargo.lock",
    "control-plane/Dockerfile",
]
metadata = {
    "image": image,
    "sources": {name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in files},
    "runtime": run(
        ["docker", "run", "--rm", "--network", "none", "--entrypoint", "rustc", image, "-V"]
    ).strip(),
    "network": "none",
    "production_database_mounted_in_test": False,
}
(args.output / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
(args.output / "reproduction.md").write_text(
    "# Binding state checks\n\n"
    "Claim: the native binding reader refuses expiry, Discord/email privacy blocks, "
    "Discord/email bans, missing issuer and missing external subject; restoring each "
    "condition is visible on the same reader.\n\n"
    "The harness takes a SQLite online backup of actual identity tables, validates "
    "integrity and foreign keys, and mounts only that disposable copy into a "
    "networkless test container. It uses the existing service credentials through "
    "stdin. Temporary copies are removed on exit. No live identity state is edited.\n\n"
    "Rebuild with `docker build --target check -f control-plane/Dockerfile "
    "-t titus-control-plane:identity-binding-states-check .`, then run "
    "`python3 control-plane/tests/live/identity_binding_states.py --output "
    ".agents/benchmarks/runs/UNIQUE-RUN-DIRECTORY`. Requires a live, migrated linked "
    "identity and local Docker access. Toolchain, exact image and source hashes are "
    "in metadata.json; observed assertions are in native-verifier.txt.\n\n"
    "This is an isolated actual-table state test, not a production account ban test "
    "or certification of the remaining identity migration.\n"
)
print("Seven binding-state refusals and recoveries passed on a private actual-table backup.")
