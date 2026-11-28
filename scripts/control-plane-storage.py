#!/usr/bin/env python3
"""Back up offline authority volumes and prepare their consolidated ownership."""

import argparse
from datetime import datetime, UTC
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def run(args):
    p = subprocess.run(args, check=False, cwd=ROOT, capture_output=True, text=True)
    if p.returncode:
        raise RuntimeError("Storage preparation failed; no credential-bearing diagnostics printed")
    return p.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup-directory", type=Path)
    args = parser.parse_args()
    config = json.loads(
        run(["docker", "compose", "--profile", "discord", "config", "--format", "json"])
    )
    volumes = {
        name: config["volumes"][name]["name"]
        for name in ["link-data", "roster", "rag-tenants", "control-sockets"]
    }
    running = run(["docker", "ps", "-q"]).split()
    if running:
        for container in json.loads(run(["docker", "inspect", *running])):
            if any(m.get("Name") in volumes.values() and m["RW"] for m in container["Mounts"]):
                raise RuntimeError(
                    "Stop every writer of the authority/socket volumes before preparation"
                )
    image = config["services"]["data-broker"]["image"]
    run(["docker", "image", "inspect", image])
    directory = args.backup_directory or Path.home() / ".local/state/vulkan" / (
        "control-storage-" + datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
    )
    directory.mkdir(parents=True, mode=0o700, exist_ok=False)
    for name in ["link-data", "roster", "rag-tenants"]:
        volume = volumes[name]
        run(["docker", "volume", "inspect", volume])
        fd = os.open(
            directory / (name + ".tar"), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
        )
        with os.fdopen(fd, "wb") as out:
            p = subprocess.run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--network",
                    "none",
                    "--user",
                    "0:0",
                    "--mount",
                    "type=volume,source=" + volume + ",target=/backup,readonly",
                    "--entrypoint",
                    "tar",
                    image,
                    "-C",
                    "/backup",
                    "-cpf",
                    "-",
                    ".",
                ],
                check=False,
                stdout=out,
                stderr=subprocess.PIPE,
            )
            if p.returncode:
                raise RuntimeError("Offline backup failed; ownership was not changed")
    run(
        [
            "docker",
            "volume",
            "create",
            "--label",
            "com.docker.compose.project=" + config["name"],
            "--label",
            "com.docker.compose.volume=control-sockets",
            volumes["control-sockets"],
        ]
    )
    command = ["docker", "run", "--rm", "--network", "none", "--user", "0:0"]
    for name, target in [
        ("link-data", "/data/link"),
        ("roster", "/roster"),
        ("control-sockets", "/sockets"),
    ]:
        command += ["--mount", "type=volume,source=" + volumes[name] + ",target=" + target]
    # The native subcommand refuses symlinks, moves UID 10002 files to 10001 and
    # creates the private socket directory; it runs as root in this one-shot only.
    run(command + [image, "storage-prepare"])
    print("Offline authority backups saved to " + str(directory))
    print("Identity ownership and private socket directory prepared; no services started.")


if __name__ == "__main__":
    main()
