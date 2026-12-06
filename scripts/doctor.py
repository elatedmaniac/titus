#!/usr/bin/env python3
"""Check this host for what the repo needs, and say how to fix what is missing.

Two groups: what the checks need (lint, tests, commits) and what running the stack needs
(Docker, the sandbox runtime, settings and credentials). Read-only: it starts nothing and
prints no setting or secret value. Exits 1 when something in the first group is missing;
the second group is reported, since a contributor can lint and test without a stack.

    python3 scripts/doctor.py        (or: mise run doctor)
"""

import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FRONT_ENDS = ("settings-ui", "onboarding-ui", "vscode-extension")
HOOKS = ("pre-commit", "commit-msg")
MINIMUM_PYTHON = (3, 12)


def output(*argv: str) -> str | None:
    """A command's stdout, or None when it is missing, fails or hangs."""
    if shutil.which(argv[0]) is None:
        return None
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=20, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout.strip() if done.returncode == 0 else None


def tool(label: str, *argv: str, fix: str) -> tuple[str, bool, str]:
    """One row: `argv` (default `<label> --version`) answers, or `fix` says what to do."""
    found = output(*(argv or (label, "--version")))
    if found is None:
        return label, False, fix
    # The first line that carries a version: some tools open with a banner.
    lines = [line.strip(" =") for line in found.splitlines() if any(c.isdigit() for c in line)]
    return label, True, lines[0] if lines else "found"


def contributing() -> list[tuple[str, bool, str]]:
    mise = "run `mise install` (https://mise.jdx.dev)"
    rows = [
        (
            f"python >= {'.'.join(map(str, MINIMUM_PYTHON))}",
            sys.version_info >= MINIMUM_PYTHON,
            sys.version.split()[0] if sys.version_info >= MINIMUM_PYTHON else mise,
        ),
        tool("git", fix="install git"),
        tool("uv", fix=mise),
        tool("node", fix=mise),
        tool("npm", fix=mise),
        tool("go", "go", "version", fix=mise),
        tool("cargo", fix=mise),
        tool("cargo clippy", "cargo", "clippy", "--version", fix=mise),
        tool("cargo fmt", "cargo", "fmt", "--version", fix=mise),
        tool("pre-commit", fix=mise),
        # Gitleaks, hadolint and Trivy run from pinned images, so the checks need Docker too.
        tool("docker", fix="install Docker Engine with the Compose plugin"),
    ]
    hooks = ROOT / ".git" / "hooks"
    missing = [name for name in HOOKS if not (hooks / name).is_file()]
    rows.append(
        (
            "git hooks",
            not missing,
            "installed"
            if not missing
            else f"run `pre-commit install` (missing: {', '.join(missing)})",
        )
    )
    missing = [name for name in FRONT_ENDS if not (ROOT / name / "node_modules").is_dir()]
    rows.append(
        (
            "front end dependencies",
            not missing,
            "installed" if not missing else f"run `mise run setup` (missing: {', '.join(missing)})",
        )
    )
    return rows


def running() -> list[tuple[str, bool, str]]:
    rows = [
        tool("docker compose", "docker", "compose", "version", fix="install the Compose plugin")
    ]
    info = output("docker", "info", "--format", "{{json .Runtimes}}")
    try:
        runtimes = sorted(json.loads(info)) if info else []
    except ValueError:
        runtimes = []
    rows.append(
        (
            "sandbox runtime (runsc-bounded)",
            "runsc-bounded" in runtimes,
            "registered"
            if "runsc-bounded" in runtimes
            else "see scripts/enable-gvisor.sh and scripts/install-bounded-runtime.py",
        )
    )
    rows.append(tool("direnv", fix="install direnv, then `direnv allow` after reading .envrc"))
    rows.append(tool("pass", fix="install pass; credentials are read from `pass strands/`"))
    rows.append(
        (
            ".env",
            (ROOT / ".env").is_file(),
            "present" if (ROOT / ".env").is_file() else "copy .env.example to .env and fill it in",
        )
    )
    return rows


def show(title: str, rows: list[tuple[str, bool, str]]) -> int:
    print(title)
    width = max(len(name) for name, _, _ in rows)
    for name, ok, detail in rows:
        print(f"  {'ok     ' if ok else 'MISSING'}  {name:<{width}}  {detail}")
    return sum(not ok for _, ok, _ in rows)


def main() -> int:
    needed = show("To lint, test and commit:", contributing())
    print()
    optional = show("To run the stack (docs/setup.md):", running())
    print()
    if needed:
        print(f"{needed} thing(s) missing for contributing.")
    elif optional:
        print(f"Ready to contribute. {optional} thing(s) missing for running the stack.")
    else:
        print("Ready.")
    return 1 if needed else 0


if __name__ == "__main__":
    sys.exit(main())
