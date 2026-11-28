#!/usr/bin/env python3
"""Back up stopped DS volumes, then grant the control plane group access."""

import argparse
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import subprocess


def run(command):
    result = subprocess.run(command, check=False, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError("DS preparation failed; credential-bearing diagnostics suppressed")
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--container", default="ds-kernel")
    parser.add_argument("--backup-directory", type=Path, required=True)
    args = parser.parse_args()
    source = json.loads(run(["docker", "inspect", args.container]))[0]
    volumes = {
        m["Destination"]: m["Name"]
        for m in source["Mounts"]
        if m["Destination"] in ("/workspace", "/state") and m["Type"] == "volume"
    }
    if len(volumes) != 2:
        raise RuntimeError("Expected the existing named workspace and session-state volumes")
    running = run(["docker", "ps", "-q"]).split()
    for item in json.loads(run(["docker", "inspect", *running])) if running else []:
        if item["Config"].get("Labels", {}).get("strands.sandbox-broker") is not None:
            raise RuntimeError("Stop active sandbox workers before DS preparation")
        if any(m.get("Name") in volumes.values() and m["RW"] for m in item["Mounts"]):
            raise RuntimeError("Stop every workspace/session-state writer before preparation")
    backup = args.backup_directory.resolve()
    backup.mkdir(mode=0o700, parents=True, exist_ok=False)
    image = source["Image"]
    for target, volume in volumes.items():
        path = backup / (target.lstrip("/") + ".tar")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as output:
            result = subprocess.run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--network",
                    "none",
                    "--user",
                    "0:0",
                    "--mount",
                    f"type=volume,src={volume},dst=/backup,readonly",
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
                stdout=output,
                stderr=subprocess.PIPE,
            )
        if result.returncode:
            raise RuntimeError("Backup failed; no permissions were changed")
    # Validate the complete tree before mutation; retain UIDs and original modes in backup.
    code = r"""
import os,stat,sqlite3
from pathlib import Path
roots=[Path('/state'),Path('/workspace')]
paths=[p for root in roots for p in [root,*root.rglob('*')]]
# Symlinks are never followed by either supervisor; leave them untouched rather than abort.
paths=[p for p in paths if not stat.S_ISLNK(p.lstat().st_mode)]
for p in paths:
 s=p.lstat()
 if not (stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode)):
  raise RuntimeError('Unsupported entry in DS volumes')
 if s.st_uid not in (0,10001,10004) or s.st_gid not in (0,1000):
  raise RuntimeError('Unexpected ownership in DS volumes')
db=sqlite3.connect('file:/state/sessions.sqlite3?mode=ro',uri=True)
assert db.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
assert not db.execute('PRAGMA foreign_key_check').fetchall()
db.close()
for p in paths:
 s=p.lstat();os.chown(p,-1,1000)
 os.chmod(p,stat.S_IMODE(s.st_mode) | (0o2070 if p.is_dir() else 0o060))
"""
    command = ["docker", "run", "--rm", "--network", "none", "--user", "0:0"]
    for target, volume in volumes.items():
        command += ["--mount", f"type=volume,src={volume},dst={target}"]
    run(command + ["--entrypoint", "python", image, "-c", code])
    (backup / "receipt.json").write_text(
        json.dumps(
            {
                "prepared_at": datetime.now(UTC).isoformat(),
                "volumes": volumes,
                "ownership": "UIDs retained; group 1000; group read/write; setgid directories",
            },
            indent=2,
        )
        + "\n"
    )
    print(f"Offline DS backups saved to {backup}; group permissions prepared. No services started.")


if __name__ == "__main__":
    main()
