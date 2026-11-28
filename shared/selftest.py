"""Run the service's own test suites at boot, and say whether they passed."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import logging
import os
import re
import runpy
import socket
import subprocess
import sys
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

log = logging.getLogger("selftest")

# Where a service with no HTTP surface leaves its result for the HEALTHCHECK.
# /tmp is a tmpfs in every container here, so it is writable under read_only.
STATUS_FILE = Path("/tmp/selftest/status.json")  # noqa: S108  -- the container's own tmpfs

# What every suite prints last. scripts/test.sh greps for the same thing.
_SUMMARY = re.compile(r"^\s*(\d+) passed, (\d+) failed(?:, \d+ skipped)?\s*$", re.M)

_GUARD = r"""
import socket as _s
_ALLOW = {"127.0.0.1", "::1", "localhost", ""}
def _host(addr):
    return addr[0] if isinstance(addr, tuple) and addr and isinstance(addr[0], str) else None
_connect, _connect_ex, _gai = _s.socket.connect, _s.socket.connect_ex, _s.getaddrinfo
def _guard(fn):
    def wrapped(self, addr, *a, **k):
        h = _host(addr)
        if h is not None and h not in _ALLOW:
            raise OSError(f"selftest: network is forbidden in a boot suite (tried {h})")
        return fn(self, addr, *a, **k)
    return wrapped
_s.socket.connect = _guard(_connect)
_s.socket.connect_ex = _guard(_connect_ex)
def _gai_guard(host, *a, **k):
    if isinstance(host, bytes):
        host = host.decode()
    if host is not None and host not in _ALLOW:
        raise _s.gaierror(f"selftest: DNS is forbidden in a boot suite (tried {host})")
    return _gai(host, *a, **k)
_s.getaddrinfo = _gai_guard
"""

_LAUNCH = r"""
import sys as _sys, runpy as _rp, pathlib as _pl
_path = _sys.argv[1]
_sys.argv = [_path]
_sys.path.insert(0, str(_pl.Path(_path).parent))
_rp.run_path(_path, run_name="__main__")
"""

# Anything matching this is a credential whatever prefix it carries.
_SECRETISH = re.compile(r"(TOKEN|KEY|PASSWORD|SECRET|PASS)$", re.I)


@dataclasses.dataclass(frozen=True)
class Policy:
    """What a suite directory's `_env.py` declares."""

    prefix: str  # the service's env prefix, e.g. "DISCORD_"
    overlay: dict[str, str]  # laid over the environment the suites see
    inherit: bool = False  # keep the deployment's own <prefix>* variables
    guard: bool = True  # forbid non-loopback sockets in the suite
    timeout: float = 180.0  # per suite, seconds; a hung suite must not hang boot
    jobs: int = 0  # suites run at once; 0 = min(8, cpus). SELFTEST_JOBS overrides.


@dataclasses.dataclass(frozen=True)
class SuiteResult:
    name: str
    passed: int
    failed: int
    seconds: float
    rc: int
    flaky: bool = False
    tail: str = ""  # the last lines of output, kept only when it failed

    @property
    def ok(self) -> bool:
        return self.rc == 0 and self.failed == 0 and self.passed > 0


def policy(root: Path) -> Policy:
    """Read `<root>/_env.py`. Executed by path, not imported, so a suite
    directory needs no package and the runner needs no import path."""
    ns = runpy.run_path(str(root / "_env.py"))
    return Policy(
        prefix=ns["PREFIX"],
        overlay=dict(ns.get("OVERLAY", {})),
        inherit=bool(ns.get("INHERIT", False)),
        guard=bool(ns.get("GUARD", True)),
        timeout=float(ns.get("TIMEOUT", 180.0)),
        jobs=int(ns.get("JOBS", 0)),
    )


def discover(root: Path) -> list[Path]:
    """Every `*_test.py` under `root`, in name order."""
    return sorted(p for p in root.glob("*_test.py") if p.is_file())


def suite_env(
    pol: Policy, extra: dict[str, str] | None = None, *, suite: str = "shared"
) -> dict[str, str]:
    """The environment a suite sees. `{suite}` in an overlay value becomes the suite's name,
    so state paths (sqlite files, data dirs) are private to one suite and suites can run in
    parallel without sharing a file."""
    if pol.inherit:
        env = dict(os.environ)
    else:
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(pol.prefix) and not _SECRETISH.search(k)
        }
    env.update({k: v.replace("{suite}", suite) for k, v in pol.overlay.items()})
    env.update(extra or {})
    env[f"{pol.prefix}SELFTEST"] = "off"
    env[f"{pol.prefix}SELFTEST_LIVE"] = "off"
    env.setdefault("PYTHONPATH", "/app")
    env.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    env.setdefault("PYTHONUNBUFFERED", "1")
    env.setdefault("HOME", "/tmp")  # noqa: S108  -- the container's own tmpfs
    return env


def _run_once(path: Path, env: dict[str, str], pol: Policy) -> tuple[int, str, float]:
    t0 = time.monotonic()
    prelude = (_GUARD if pol.guard else "") + _LAUNCH
    try:
        proc = subprocess.run(  # noqa: S603 — argv is ours, no shell
            [sys.executable, "-c", prelude, str(path)],
            env=env,
            cwd=env["PYTHONPATH"].split(os.pathsep)[0],
            capture_output=True,
            text=True,
            timeout=pol.timeout,
            check=False,
        )
        out, rc = proc.stdout + proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as exc:
        out = f"{exc.stdout or ''}{exc.stderr or ''}\nselftest: suite exceeded {pol.timeout:.0f}s and was killed"
        rc = 124
    return rc, out, time.monotonic() - t0


def run_suite(path: Path, env: dict[str, str], pol: Policy, *, retry: bool = True) -> SuiteResult:
    name = path.stem.removesuffix("_test")
    rc, out, secs = _run_once(path, env, pol)
    flaky = False
    if rc != 0 and retry:
        log.warning("selftest %s failed (rc=%s); re-running once", name, rc)
        rc2, out2, secs2 = _run_once(path, env, pol)
        flaky = rc2 == 0
        rc, out, secs = rc2, out2, secs + secs2
    last = None
    for last in _SUMMARY.finditer(out):  # noqa: B007 — the LAST summary line is the one
        pass
    passed, failed = (int(last.group(1)), int(last.group(2))) if last else (0, 0)
    if rc == 0 and last is None:
        rc = 3  # exited clean without reporting: a suite that did nothing
        out += "\nselftest: suite printed no 'N passed, M failed' summary"
    if rc == 0 and failed == 0:
        tail = ""
    else:
        lines = out.strip().splitlines()
        fails = [ln for ln in lines if "FAIL" in ln or "Traceback" in ln or "Error" in ln]
        tail = "\n".join(fails[:40] + ["..."] + lines[-15:])
    return SuiteResult(name, passed, failed, round(secs, 2), rc, flaky, tail)


def run(root: Path, *, mode: str, extra: dict[str, str] | None = None) -> list[SuiteResult]:
    """Run every suite under `root` per its `_env.py`."""
    if mode == "off":
        log.warning("selftest: suites under %s NOT run (mode=off)", root)
        return []
    pol = policy(root)
    suites = discover(root)
    if not suites:
        log.warning("selftest: no suites under %s", root)
        return []
    jobs = int(os.environ.get("SELFTEST_JOBS") or pol.jobs or min(8, os.cpu_count() or 1))

    def one(p: Path) -> SuiteResult:
        return run_suite(p, suite_env(pol, extra, suite=p.stem.removesuffix("_test")), pol)

    t0 = time.monotonic()
    with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        results = Results(pool.map(one, suites))  # map keeps name order
    results.wall = time.monotonic() - t0
    for r in results:
        if r.ok:
            log.info(
                "selftest ok: %s %d passed (%.1fs)%s",
                r.name,
                r.passed,
                r.seconds,
                " FLAKY: passed only on retry" if r.flaky else "",
            )
        else:
            log.error(
                "selftest FAILED: %s %d passed, %d failed, rc=%d (%.1fs)\n%s",
                r.name,
                r.passed,
                r.failed,
                r.rc,
                r.seconds,
                r.tail,
            )
    bad = [r.name for r in results if not r.ok]
    if bad and mode == "require":
        raise RuntimeError(
            f"self-test suites failed, refusing to serve: {bad} "
            f"(set {pol.prefix}SELFTEST=warn to serve anyway; the failure stays on /healthz)"
        )
    if bad:
        log.error("selftest: %s failed but mode=%s, serving anyway", bad, mode)
    flaky = [r.name for r in results if r.flaky]
    if flaky:
        log.warning("selftest FLAKY (passed only on retry): %s", flaky)
    return results


class Results(list[SuiteResult]):
    """The suite results in name order, plus how long the whole run took on the clock.
    Suites run in parallel, so the sum of their own durations overstates the boot cost."""

    wall: float | None = None


def status(results: list[SuiteResult], *, mode: str) -> dict:
    """What /healthz reports. `seconds` is the wall-clock cost of the run when known
    (suites run in parallel); `suite_seconds` is the sum of the suites' own durations."""
    if mode == "off":
        return {"status": "off", "mode": mode, "passed": 0, "failed": 0, "suites": {}}
    ok = bool(results) and all(r.ok for r in results)
    suite_seconds = round(sum(r.seconds for r in results), 1)
    wall = getattr(results, "wall", None)
    return {
        "status": "ok" if ok else "fail",
        "mode": mode,
        "passed": sum(r.passed for r in results),
        "failed": sum(r.failed for r in results) + sum(1 for r in results if r.rc and not r.failed),
        "seconds": round(wall, 1) if wall is not None else suite_seconds,
        "suite_seconds": suite_seconds,
        # Passed only on the retry: green, but not to be mistaken for stable.
        "flaky": sorted(r.name for r in results if r.flaky),
        "at": datetime.now(UTC).isoformat(timespec="seconds"),
        "suites": {
            r.name: {
                "ok": r.ok,
                "passed": r.passed,
                "failed": r.failed,
                "seconds": r.seconds,
                **({"flaky": True} if r.flaky else {}),
                **({"rc": r.rc} if r.rc else {}),
            }
            for r in results
        },
    }


def metric_lines(payload: dict | None, service: str) -> list[str]:
    """Prometheus exposition for one boot payload (it is per-boot, so gauges):
    `selftest_flaky_total{service,suite}` is 1 when the suite passed only on the
    retry, `selftest_failed_total{service,suite}` its failed count (1 for a crash
    with no summary). Every suite gets a sample, so 0 is a real "not flaky"."""
    suites = (payload or {}).get("suites") or {}
    if not suites:
        return []

    def esc(v: str) -> str:
        return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")

    flaky, failed = [], []
    for name, s in sorted(suites.items()):
        labels = f'service="{esc(service)}",suite="{esc(name)}"'
        flaky.append(f"selftest_flaky_total{{{labels}}} {1 if s.get('flaky') else 0}")
        n = int(s.get("failed") or 0) or (1 if s.get("rc") else 0)
        failed.append(f"selftest_failed_total{{{labels}}} {n}")
    return [
        "# HELP selftest_flaky_total 1 when this boot's suite passed only on the retry.",
        "# TYPE selftest_flaky_total gauge",
        *flaky,
        "# HELP selftest_failed_total Failed checks in this boot's suite (served under mode=warn).",
        "# TYPE selftest_failed_total gauge",
        *failed,
    ]


def healthy(boot: dict | None, live: dict | None = None) -> bool:
    """The one rule a healthcheck applies."""

    def _ok(s: dict | None) -> bool:
        if s is None:
            return True
        return s.get("status") in ("ok", "off") or s.get("mode") == "warn"

    return _ok(boot) and _ok(live)


def mode_from_env(prefix: str, *, live: bool = False) -> str:
    """`<PREFIX>SELFTEST` defaults to require; `<PREFIX>SELFTEST_LIVE` defaults
    to off and accepts 1/true/on as require, since it is a switch first."""
    name = f"{prefix}SELFTEST_LIVE" if live else f"{prefix}SELFTEST"
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return "off" if live else "require"
    if live and raw in ("1", "true", "on", "yes"):
        return "require"
    if raw in ("0", "false", "no"):
        return "off"
    if raw not in ("require", "warn", "off"):
        raise RuntimeError(f"{name} must be require|warn|off, not {raw!r}")
    return raw


def write_status(path: Path, payload: dict) -> None:
    """For a service with no HTTP surface, the healthcheck reads this file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, indent=1))
    tmp.replace(path)


def read_status(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def boot(root: Path, *, prefix: str) -> dict:
    """The whole boot step: run tests/boot per its mode, return the /healthz
    payload. Raises (mode=require) if a suite failed."""
    mode = mode_from_env(prefix)
    results = run(root, mode=mode)
    return status(results, mode=mode)


async def live_later(
    root: Path,
    *,
    prefix: str,
    port: int,
    publish: Callable[[dict], None],
    extra: dict[str, str] | None = None,
) -> dict | None:
    """Schedule tests/live to run once the service's own listener answers."""
    mode = mode_from_env(prefix, live=True)
    if mode == "off":
        return None

    async def _go() -> None:
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                await asyncio.sleep(0.5)
        else:
            publish({"status": "fail", "mode": mode, "error": f"port {port} never answered"})
            return
        try:
            results = await asyncio.to_thread(run, root, mode="warn", extra=extra)
        except Exception as exc:  # noqa: BLE001 — must not kill the server
            publish({"status": "fail", "mode": mode, "error": f"{exc.__class__.__name__}: {exc}"})
            return
        payload = status(results, mode=mode)
        publish(payload)
        log.log(
            logging.INFO if payload["status"] == "ok" else logging.ERROR,
            "selftest live: %s (%d passed, %d failed, %.0fs)",
            payload["status"],
            payload["passed"],
            payload["failed"],
            payload.get("seconds", 0),
        )

    asyncio.get_running_loop().create_task(_go())
    return {"status": "pending", "mode": mode}
