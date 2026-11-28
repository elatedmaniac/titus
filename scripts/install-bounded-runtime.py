#!/usr/bin/env python3
"""Install the bounded runtime alongside runsc; reload, never restart Docker."""

import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import time

root = Path.home()
target = root / ".local/libexec/strands/runsc-bounded"
target.parent.mkdir(parents=True, exist_ok=True)
shutil.copyfile(Path(__file__).with_name("runsc-bounded.py"), target)
target.chmod(0o755)
config = root / ".config/docker/daemon.json"
data = json.loads(config.read_text())
backup = config.with_name(f"daemon.json.before-bounded-{time.time_ns()}")
shutil.copy2(config, backup)
data.setdefault("runtimes", {})["runsc-bounded"] = {"path": str(target)}
config.write_text(json.dumps(data, indent=2) + "\n")
# Docker supports live runtime-map reload. Existing containers keep their
# runtime; no GPU model reload or kernel interruption is necessary.
pids = subprocess.check_output(
    ["pgrep", "-u", str(os.getuid()), "-x", "dockerd"], text=True
).split()
if len(pids) != 1:
    raise RuntimeError("expected exactly one rootless dockerd; refusing to signal anything")
os.kill(int(pids[0]), signal.SIGHUP)
print(f"Installed {target}; prior config: {backup}")
