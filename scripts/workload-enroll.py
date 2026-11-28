#!/usr/bin/env python3
"""Enroll a running workload's public keys; private keys never leave its volume.

    python3 scripts/workload-enroll.py <discord-bot|docling-ingest|rag-mcp> [--reenroll]

The workload prints only its public JWK set; the control plane stores only that.
"""

import argparse
import json
import subprocess

# client -> (container, module that prints public keys, module that owns the keyring)
WORKLOADS = {
    "discord-bot": ("discord-bot", "app.workload_identity", "app.inference_auth"),
    "docling-ingest": ("docling-ingest", "app.workload_identity", "app.workload_identity"),
    "rag-mcp": ("rag-mcp", "app.workload_identity", "app.workload_identity"),
}
CONTROL = ["docker", "exec", "-i", "strands-agents-data-broker-1", "control-plane"]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("client", choices=sorted(WORKLOADS))
    parser.add_argument(
        "--reenroll",
        action="store_true",
        help="Explicit recovery: invalidate its workload tokens and replace its registered keys",
    )
    args = parser.parse_args(argv)
    container, printer, owner = WORKLOADS[args.client]
    if args.reenroll:
        # Disable first; an interrupted recovery must leave the workload refused.
        subprocess.run(
            CONTROL + ["identity-keys", "disable", "--client", args.client],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [
                "docker",
                "exec",
                container,
                "python",
                "-c",
                f"from {owner} import ring;ring().recover()",
            ],
            check=True,
            capture_output=True,
        )
    public = subprocess.run(
        ["docker", "exec", container, "python", "-m", printer],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    keys = json.loads(public)
    assert 1 <= len(keys["keys"]) <= 2
    assert all("d" not in key for key in keys["keys"])
    result = subprocess.run(
        CONTROL
        + ["identity-keys", "reenroll" if args.reenroll else "enroll", "--client", args.client],
        check=False,
        input=public,
        capture_output=True,
        text=True,
    )
    if result.returncode:
        raise SystemExit(
            f"Enrollment of {args.client} failed; check whether it is already enrolled. "
            "No credentials printed."
        )
    print(f"Enrolled {args.client} public keys; its next renewal can obtain workload tokens.")


if __name__ == "__main__":
    main()
