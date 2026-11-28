"""The kernel audit hook: where it is installed, and what a cell cannot do to it."""

from _check import check, summary  # noqa: E402

import os
import subprocess
import sys
import sysconfig
from pathlib import Path


BASE_ENV = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/tmp"}
AUDITED = {**BASE_ENV, "DS_AUDIT": "1", "DS_AUDIT_SESSION": "audit-test"}


def run(code: str, env: dict[str, str]) -> str:
    """Run `code` in a fresh interpreter; return what reached its real stderr."""
    proc = subprocess.run(  # noqa: S603 — argv is ours, no shell
        [sys.executable, "-c", code],
        env=env,
        cwd="/tmp",
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    return proc.stderr


def audited(stderr: str, event: str) -> bool:
    return any(f"session=audit-test event={event} " in line for line in stderr.splitlines())


def placement() -> None:
    where = run(
        "import sitecustomize; print(sitecustomize.__file__, file=__import__('sys').stderr)",
        BASE_ENV,
    )
    purelib = sysconfig.get_paths()["purelib"]
    check(
        "the hook loads from the interpreter's own site-packages", where.strip().startswith(purelib)
    )
    check(
        "...which the sandboxed user cannot rewrite",
        os.access(Path(purelib) / "sitecustomize.py", os.W_OK),
        False,
    )
    quiet = run("import os; os.system('true')", BASE_ENV)
    check(
        "the supervisor's own interpreters are not audited", "event=hook-installed" in quiet, False
    )


def tampering() -> None:
    # The shell commands below are fixed literals (`true`); the suite needs a real os.system event.
    base = run("import os; os.system('true')", AUDITED)
    check("a kernel's os.system is audited", audited(base, "os.system"))

    flag = run("import sitecustomize, os; sitecustomize._busy = True; os.system('true')", AUDITED)
    check("setting the old module-level busy flag does not silence it", audited(flag, "os.system"))

    swapped = run(
        "import io, os, sys; sys.__stderr__ = sys.stderr = io.StringIO(); os.system('true')",
        AUDITED,
    )
    check("replacing sys.__stderr__ does not blind it", audited(swapped, "os.system"))

    closed = run("import os; os.close(2); os.system('true')", AUDITED)
    check("closing fd 2 does not blind it", audited(closed, "os.system"))

    probe = run("import gc; gc.get_objects()", AUDITED)
    check("walking the interpreter's objects is itself audited", audited(probe, "gc.get_objects"))

    forged = run(
        "import socket\ntry: socket.getaddrinfo('x\\nINFO forged allow', 80)\nexcept OSError: pass",
        AUDITED,
    )
    lines = [ln for ln in forged.splitlines() if "forged" in ln]
    check(
        "a cell cannot split an audit record into a forged line",
        bool(lines) and all(ln.startswith("audit ") for ln in lines),
    )


def gating() -> None:
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "audit_under_test", Path(sysconfig.get_paths()["purelib"]) / "sitecustomize.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # DS_AUDIT is unset here, so nothing installs
    check(
        "a worker container is recognised by its PID 1",
        mod._worker_container(b"uvicorn\0worker.server:app\0"),
    )
    check("...and the supervisor is not", mod._worker_container(b"uvicorn\0app.main:app\0"), False)
    check(
        "the session comes from PID 1's environment",
        mod._session(b"A=1\0WORKER_SESSION=s-42\0"),
        "s-42",
    )


def main() -> int:
    print("kernel audit hook\n")
    placement()
    tampering()
    gating()
    return summary()


if __name__ == "__main__":
    sys.exit(main())
