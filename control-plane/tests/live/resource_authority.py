"""Verify native resource auth with an actual linked account and identity tables.

Requires the pinned check image built from current source. Issues a bounded list
 grant through the candidate issuer, removes only that task afterward, and never
 changes bindings, tiers, revocations, or resource data. No network probes.
"""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _control  # noqa: E402

parser = argparse.ArgumentParser()
parser.add_argument("--container", default="strands-agents-data-broker-1")
parser.add_argument("--image", default="titus-control-plane:native-all-check")
parser.add_argument("--output", type=Path, required=True)
args = parser.parse_args()
args.output.mkdir(parents=True, exist_ok=False, mode=0o700)


def run(command, data=None):
    result = subprocess.run(command, check=False, input=data, capture_output=True, text=True)
    if result.returncode:
        failure = args.output / "failure.txt"
        failure.write_text(result.stdout + "\n" + result.stderr)
        failure.chmod(0o600)
        raise RuntimeError("Validation failed; diagnostics saved privately")
    return result.stdout


TABLES = ("binding", "auth_principals", "stable_principal", "credential_revocation")
link_volume = _control.mounts(args.container)["/data/link"]


def fingerprint():
    rows = _control.sql(
        link_volume, "bindings.sqlite", [[f"SELECT * FROM {t} ORDER BY 1", []] for t in TABLES]
    )
    return hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()


identity = _control.sql(
    link_volume,
    "bindings.sqlite",
    [
        [
            "SELECT b.discord_id FROM binding b JOIN auth_principals a ON a.email=b.google_email "
            "WHERE b.reattest_by>strftime('%s','now') ORDER BY b.discord_id LIMIT 1",
            [],
        ]
    ],
)[0]
assert identity, "An existing current linked identity is required"
before = fingerprint()
# A bounded list grant from the native issuer, requested as the bot workload.
bundle = _control.task_bundle(
    args.container,
    identity[0]["discord_id"],
    ["resource.catalog"],
    operations=["resources.list"],
)
jwks = _control.http(args.container, "GET", "/jwks")["body"]
# The bot's own short-lived catalog credential; never printed.
actor = _control.workload_token("control-plane")
payload = {
    "headers": {
        "authorization": "Bearer " + bundle["grants"]["control-plane"],
        "x-service-token": actor,
    },
    "public_key": jwks["keys"][0]["x"],
    "jwks": jwks,
    "principal_id": bundle["principal_id"],
    "task_id": bundle["task_id"],
    "resource": "resources:" + bundle["principal_id"],
    "identity_before": before,
}
assert fingerprint() == before
try:
    transcript = run(
        [
            "docker",
            "run",
            "--rm",
            "-i",
            "--network",
            "none",
            "--volumes-from",
            args.container,  # SQLite read-only connections may need WAL sidecar files.
            # Public signer keys only: the verifier checks the workload token against them.
            "--env",
            "WORKLOAD_TOKEN_PUBLIC_KEY=" + json.dumps(jwks),
            "--entrypoint",
            "/bin/sh",
            args.image,
            "-c",
            "for test in /build/control-plane/target/debug/deps/authority_live-*; do "
            'if [ -x "$test" ]; then exec "$test" --ignored --nocapture; fi; done; exit 1',
        ],
        json.dumps(payload),
    )
    (args.output / "native-verifier.txt").write_text(transcript)
finally:
    row = _control.sql(
        link_volume,
        "bindings.sqlite",
        [
            [
                "SELECT principal_id,manifest FROM task_authorization WHERE task_id=?",
                [payload["task_id"]],
            ]
        ],
    )[0]
    assert row and row[0]["principal_id"] == payload["principal_id"]
    manifest = json.loads(row[0]["manifest"])
    assert manifest["capabilities"] == ["resource.catalog"] and manifest["operations"] == [
        "resources.list"
    ]
    assert manifest["resource"] == payload["resource"]
    deleted = _control.sql(
        link_volume,
        "bindings.sqlite",
        [
            [
                "DELETE FROM task_authorization WHERE task_id=? AND principal_id=?",
                [payload["task_id"], payload["principal_id"]],
            ]
        ],
        readonly=False,
    )[0]
    assert deleted == 1
    assert fingerprint() == payload["identity_before"]
    (args.output / "cleanup.txt").write_text(
        "test task removed; bindings, tiers, principal mappings and revocations unchanged\n"
    )
print("Native resource verifier accepted the actual task and refused four credential mutations.")
print("Bindings, tiers, stable identities and revocations were unchanged; test task removed.")
