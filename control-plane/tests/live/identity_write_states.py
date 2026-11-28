"""Native link transaction checks on actual tables copied with SQLite backup."""

import argparse
import base64
import json
from pathlib import Path
import secrets
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _control  # noqa: E402
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument("--container", default="strands-agents-data-broker-1")
parser.add_argument("--image", default="titus-control-plane:identity-writes-check")
parser.add_argument("--output", type=Path, required=True)
args = parser.parse_args()
args.output.mkdir(mode=0o700, parents=True, exist_ok=False)


def run(command, data=None):
    result = subprocess.run(command, check=False, input=data, capture_output=True, text=True)
    if result.returncode:
        path = args.output / "failure.txt"
        path.write_text(result.stdout + "\n" + result.stderr)
        path.chmod(0o600)
        raise RuntimeError("Identity write check failed; private diagnostics retained")
    return result.stdout


image = run(["docker", "image", "inspect", "--format", "{{.Id}}", args.image]).strip()
source = r"""
import base64,json,os,pathlib,sqlite3,tempfile
source=sqlite3.connect("file:/d/bindings.sqlite?mode=ro",uri=True)
with tempfile.TemporaryDirectory(prefix="native-identity-copy-") as root:
    path=pathlib.Path(root)/"bindings.sqlite"
    target=sqlite3.connect(path);source.backup(target)
    assert target.execute("PRAGMA integrity_check").fetchone()[0]=="ok"
    assert not target.execute("PRAGMA foreign_key_check").fetchall()
    target.close()
    names=["LINK_CF_ACCESS_TEAM_DOMAIN","LINK_CF_ACCESS_AUD","LINK_PUBLIC_URL"]
    env={name:os.environ[name] for name in names}
    print(json.dumps({"backup":base64.b64encode(path.read_bytes()).decode(),"env":env,"revocations":pathlib.Path("/roster/revocations.json").read_text()}))
"""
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
with tempfile.TemporaryDirectory(prefix="titus-identity-write-") as root:
    root = Path(root)
    db = root / "bindings.sqlite"
    db.write_bytes(base64.b64decode(payload["backup"]))
    db.chmod(0o600)
    revocations = root / "revocations.json"
    revocations.write_text(payload["revocations"])
    revocations.chmod(0o600)
    env = payload["env"] | {
        # A per-run secret for the isolated, networkless copy only. The live
        # deployment's internal secret is never read or reused here.
        "LINK_INTERNAL_TOKEN": secrets.token_urlsafe(32),
        "LINK_DATA_DIR": "/probe",
        "AUTH_REVOCATIONS_FILE": "/probe/revocations.json",
        "LINK_ROSTER_PATH": "/probe/principals",
    }
    assert all("\n" not in value for value in env.values())
    config = root / "test.env"
    config.write_text("".join(f"{key}={value}\n" for key, value in env.items()))
    config.chmod(0o600)
    transcript = run(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--user",
            "0:0",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--env-file",
            str(config),
            "--mount",
            f"type=bind,src={root},dst=/probe",
            "--entrypoint",
            "/bin/sh",
            image,
            "-c",
            "for test in /build/control-plane/target/debug/deps/titus_control_plane-*; do "
            'if [ -x "$test" ] && "$test" --list 2>/dev/null | grep -q "actual_identity_copy_preserves_atomic_link_writes"; '
            'then exec "$test" --ignored --nocapture actual_identity_copy_preserves_atomic_link_writes; fi; done; exit 1',
        ]
    )
    (args.output / "native-verifier.txt").write_text(transcript)
    assert "1 passed" in transcript and "actual-table copy:" in transcript
(args.output / "metadata.json").write_text(
    json.dumps(
        {
            "image": image,
            "network": "none",
            "live_identity_writes": False,
            "external_jwt_verification": "not exercised; requires browser replay",
        },
        indent=2,
    )
    + "\n"
)
print("Native link transactions passed on an actual-table backup; live identity unchanged.")
