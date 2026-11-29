#!/usr/bin/python3
"""Apply and verify delegated cgroup limits before starting gVisor."""

import json
import math
import os
from pathlib import Path
import random
import re
import sys
import subprocess
import contextlib


def sandbox_cpus(quota, period):
    """How many CPUs a sandbox with this CFS quota is given to see: the quota rounded up,
    and never fewer than two (gVisor's own floor: some programs drop their locking when
    they see a single CPU)."""
    return max(2, math.ceil(quota / period))


def main():
    args = [a for a in sys.argv[1:] if not a.startswith(("--systemd-cgroup", "--ignore-cgroups"))]
    if "create" in args or "run" in args:
        bundle = None
        for i, arg in enumerate(args):
            if arg in ("--bundle", "-b"):
                bundle = Path(args[i + 1])
            elif arg.startswith("--bundle="):
                bundle = Path(arg.split("=", 1)[1])
        bundle = bundle or Path.cwd()
        spec_path = bundle / "config.json"
        spec = json.loads(spec_path.read_text())
        limits = spec["linux"].get("resources", {})
        if not (
            limits.get("memory", {}).get("limit", 0) > 0
            and limits.get("pids", {}).get("limit", 0) > 0
            and limits.get("cpu", {}).get("quota", 0) > 0
        ):
            raise RuntimeError("runsc-bounded requires memory, pids and CPU quota limits")
        cid = args[-1]
        if not re.fullmatch(r"[a-f0-9]{64}", cid):
            raise RuntimeError("expected Docker container ID")
        current = next(
            line[3:]
            for line in Path("/proc/self/cgroup").read_text().splitlines()
            if line.startswith("0::")
        )
        # Locate this user's delegated app.slice, never the host cgroup root.
        match = re.match(r"(/user.slice/user-\d+.slice/user@\d+.service/app.slice)(?:/|$)", current)
        if not match:
            raise RuntimeError(f"not under a delegated user app.slice: {current}")
        parent = Path("/sys/fs/cgroup" + match[1])
        if not {"cpu", "memory", "pids"} <= set(
            (parent / "cgroup.subtree_control").read_text().split()
        ):
            raise RuntimeError("cpu, memory and pids must be delegated to app.slice")
        group = parent / ("strands-runsc-" + cid)
        group.mkdir(exist_ok=False)
        values = {
            "memory.max": str(limits["memory"]["limit"]),
            "memory.swap.max": "0",
            "memory.oom.group": "1",
            "pids.max": str(limits["pids"]["limit"]),
            "cpu.max": f"{limits['cpu']['quota']} {limits['cpu'].get('period', 100000)}",
        }
        try:
            for name, value in values.items():
                (group / name).write_text(value)
                if (group / name).read_text().strip() != value:
                    raise RuntimeError(f"limit not enforced: {name}")
            (group / "cgroup.procs").write_text("0")
        except BaseException:
            with contextlib.suppress(OSError):
                group.rmdir()
            raise
        # gVisor sizes the sandbox's CPU count from the CPUs this process may run on. It would
        # lower that to the quota itself (--cpu-num-from-quota, on by default), but it reads the
        # quota from the cgroup it manages, and here it manages none (--ignore-cgroups). Without
        # this the sandbox reports every host CPU, and libraries that size a thread pool from
        # the CPU count (polars, duckdb) start one thread per host CPU inside a one-CPU quota.
        # So the affinity is narrowed before the exec, to as many CPUs as the quota covers and,
        # as gVisor does, never fewer than two. The CPUs are picked at random so that sandboxes
        # spread over the host.
        cpu = limits["cpu"]
        wanted = sandbox_cpus(cpu["quota"], cpu.get("period", 100000))
        allowed = sorted(os.sched_getaffinity(0))
        if wanted < len(allowed):
            os.sched_setaffinity(0, random.sample(allowed, wanted))
    command = ["/usr/local/bin/runsc", "--ignore-cgroups", *args]
    if "delete" in args:
        result = subprocess.run(command, check=False)
        cid = args[-1]
        if re.fullmatch(r"[a-f0-9]{64}", cid):
            current = next(
                line[3:]
                for line in Path("/proc/self/cgroup").read_text().splitlines()
                if line.startswith("0::")
            )
            match = re.match(
                r"(/user.slice/user-\d+.slice/user@\d+.service/app.slice)(?:/|$)", current
            )
            if match:
                with contextlib.suppress(OSError):
                    (Path("/sys/fs/cgroup" + match[1]) / ("strands-runsc-" + cid)).rmdir()
        sys.exit(result.returncode)
    # This wrapper exists to exec runsc with the arguments Docker passed it, after adding limits.
    # nosemgrep: python.lang.security.audit.dangerous-os-exec-audit.dangerous-os-exec-audit
    os.execv(command[0], command)


if __name__ == "__main__":
    main()
