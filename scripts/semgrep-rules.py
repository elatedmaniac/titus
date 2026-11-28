#!/usr/bin/env python3
"""Semgrep (community edition) for this repo, run locally from rule files on disk.

    scripts/semgrep-rules.py scan [-v] [path ...]   every rule over the repo (or the paths)
    scripts/semgrep-rules.py test                   each project rule against its fixtures
    scripts/semgrep-rules.py --check                the community rules match the lock
    scripts/semgrep-rules.py fetch [--clone DIR]    get the community rules the lock names
    scripts/semgrep-rules.py sync [--clone DIR]     rebuild them and rewrite the lock
    scripts/semgrep-rules.py deps [-v] [--upload]   vulnerable dependencies (Semgrep platform)

Two rule sets. `security/semgrep/project/` is this repo's own and is tracked.
`security/semgrep/community/` is chosen community rules at one commit (what and why:
`security/semgrep/community.toml`); their licence does not allow redistributing them, so the
directory is not tracked. What is tracked is `security/semgrep/community.lock.json`: the
commit and a digest of the tree the config produces from it. `fetch` builds the directory
and refuses a tree that differs from the lock; `sync` is the maintainer's command, after a
change to the config, and writes a new lock. Both use the network (a `git fetch` of the rules
repository at the pinned commit). Nothing is fetched at scan time and nothing is sent: every
rule is a local file, and metrics and the version check are off on the command line and in
the environment. `deps` is the exception to all of this: it is Semgrep Supply Chain, which
runs against the Semgrep platform with a token.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOME = ROOT / "security/semgrep"
CONFIG = HOME / "community.toml"
COMMUNITY = HOME / "community"
PROJECT = HOME / "project"
LOCK = HOME / "community.lock.json"
SEMGREP_VERSION = "1.185.0"  # the one pin; pre-commit and scripts/lint.sh both run this file
OFFLINE = {"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"}
TOKEN = "SEMGREP_APP_TOKEN"
TOKEN_ENTRY = "strands/SEMGREP_APP_TOKEN"  # in pass; read only by `deps`, never exported


def command() -> list[str]:
    """How to run the pinned Semgrep: an installed `semgrep` when it is exactly that version
    (the CI job runs in Semgrep's own image, pinned by digest), otherwise `uvx`."""
    found = shutil.which("semgrep")
    if found:
        got = subprocess.run([found, "--version"], capture_output=True, text=True, check=False)
        if got.stdout.strip() == SEMGREP_VERSION:
            return [found]
    return ["uvx", "--quiet", f"semgrep@{SEMGREP_VERSION}"]


def semgrep(*args: str, capture: bool = False) -> subprocess.CompletedProcess[str]:
    """Run from the community directory: a rule's id is then its path there, which `sync`
    lays out to be its registry id (`python.lang.security.audit.x.x`), and a project rule's
    is `project.…`. A `# nosemgrep: <id>` comment names exactly that."""
    return subprocess.run(
        [*command(), *args],
        cwd=COMMUNITY,
        env=local_env(),
        text=True,
        capture_output=capture,
        check=False,
    )


def local_env() -> dict[str, str]:
    """The environment for a local scan: metrics off, and no platform token, so a shell that
    happens to hold one cannot turn a local scan into a logged-in one."""
    env = {k: v for k, v in os.environ.items() if k != TOKEN}
    return {**env, **OFFLINE}


# ── vendoring ────────────────────────────────────────────────────────────────


def config() -> dict:
    return tomllib.loads(CONFIG.read_text())


def selection(cfg: dict) -> str:
    """What the community tree is built from; a change here means `sync` must run again."""
    picked = {k: cfg[k] for k in ("source", "commit", "category", "families", "disabled")}
    return hashlib.sha256(json.dumps(picked, sort_keys=True).encode()).hexdigest()


def tree_digest() -> str:
    h = hashlib.sha256()
    for f in sorted(COMMUNITY.rglob("*")):
        if f.is_file():
            h.update(f.relative_to(COMMUNITY).as_posix().encode() + b"\0" + f.read_bytes() + b"\0")
    return h.hexdigest()


def split_rules(text: str) -> tuple[str, list[str]]:
    """A rule file as (everything up to and including `rules:`, one text block per rule).
    The community files are uniform: each rule starts `- id:` at the list's own indent."""
    lines = text.splitlines(keepends=True)
    start = next(i for i, line in enumerate(lines) if line.rstrip() == "rules:")
    first = next(i for i in range(start + 1, len(lines)) if lines[i].lstrip().startswith("- "))
    indent = len(lines[first]) - len(lines[first].lstrip())
    heads = [
        i
        for i in range(first, len(lines))
        if lines[i].startswith(" " * indent + "- ")
        and len(lines[i]) - len(lines[i].lstrip()) == indent
    ]
    blocks = ["".join(lines[a:b]) for a, b in zip(heads, [*heads[1:], len(lines)], strict=True)]
    return "".join(lines[:first]), blocks


def rule_id(block: str) -> str:
    m = re.search(r"^\s*(?:- )?id:\s*(\S+)\s*$", block, re.M)
    if not m:
        raise ValueError(f"a rule without an id:\n{block[:200]}")
    return m.group(1)


def sync(clone: Path | None, *, write_lock: bool) -> int:
    """Build the community directory from the pinned commit. With `write_lock` the result
    becomes the lock; without it the result must be the tree the lock already names."""
    cfg = config()
    if not write_lock:
        if not LOCK.exists():
            print(f"{LOCK.relative_to(ROOT)} is missing: run scripts/semgrep-rules.py sync")
            return 1
        if json.loads(LOCK.read_text())["selection"] != selection(cfg):
            print(f"{CONFIG.relative_to(ROOT)} changed since the lock was written: run sync")
            return 1
    with tempfile.TemporaryDirectory() as tmp:
        src = clone
        if src is None:
            src = Path(tmp) / "rules"
            for cmd in (
                ["git", "init", "-q", str(src)],
                [
                    "git",
                    "-C",
                    str(src),
                    "fetch",
                    "-q",
                    "--depth",
                    "1",
                    cfg["source"],
                    cfg["commit"],
                ],
                ["git", "-C", str(src), "checkout", "-q", "FETCH_HEAD"],
            ):
                subprocess.run(cmd, check=True)
        head = subprocess.run(
            ["git", "-C", str(src), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
        ).stdout.strip()
        if head != cfg["commit"]:
            print(f"{src} is at {head}, the config pins {cfg['commit']}")
            return 1
        if COMMUNITY.exists():
            shutil.rmtree(COMMUNITY)
        COMMUNITY.mkdir(parents=True)
        shutil.copyfile(src / "LICENSE", COMMUNITY / "LICENSE")
        wanted = re.compile(rf"^\s+category:\s*[\"']?{re.escape(cfg['category'])}[\"']?\s*$", re.M)
        disabled, used, kept = dict(cfg["disabled"]), set(), 0
        for family in cfg["families"]:
            if not (src / family).is_dir():
                print(f"no such rule directory at this commit: {family}")
                return 1
            for f in sorted((src / family).rglob("*.y*ml")):
                if f.suffix not in (".yaml", ".yml") or ".test." in f.name or ".fixed." in f.name:
                    continue  # a rule's own fixtures, not a rule
                text = f.read_text()
                if not re.search(r"^rules:\s*$", text, re.M):
                    continue
                head_text, blocks = split_rules(text)
                keep = []
                for block in blocks:
                    if not wanted.search(block):
                        continue
                    if rule_id(block) in disabled:
                        used.add(rule_id(block))
                        continue
                    keep.append(block)
                if keep:
                    # One directory per rule file, named after it: a rule's id is then the
                    # id the Semgrep registry gives it (path, file name, rule name), so one
                    # `nosemgrep` comment holds for a local scan and a hosted one.
                    rel = f.relative_to(src)
                    out = COMMUNITY / rel.parent / rel.stem / rel.name
                    out.parent.mkdir(parents=True, exist_ok=True)
                    out.write_text(head_text + "".join(keep))
                    kept += len(keep)
        if unknown := sorted(set(disabled) - used):
            print(f"disabled in {CONFIG.name} but not among the chosen rules: {unknown}")
            return 1
        built = {
            "commit": cfg["commit"],
            "rules": kept,
            "disabled": len(used),
            "selection": selection(cfg),
            "sha256": tree_digest(),
        }
    if write_lock:
        LOCK.write_text(json.dumps(built, indent=2) + "\n")
    elif built != json.loads(LOCK.read_text()):
        # Not left in place: a tree the lock does not name must not be scanned with.
        shutil.rmtree(COMMUNITY)
        print(f"the rules built from {cfg['commit'][:12]} are not the ones the lock names")
        return 1
    print(f"{kept} community rules ({len(used)} disabled) from {cfg['commit'][:12]}")
    return 0


def check() -> int:
    """The community rules are exactly what the lock names: not edited, not stale."""
    if not LOCK.exists():
        print(f"{LOCK.relative_to(ROOT)} is missing: run scripts/semgrep-rules.py sync")
        return 1
    if not COMMUNITY.is_dir():
        print(f"{COMMUNITY.relative_to(ROOT)} is missing: run scripts/semgrep-rules.py fetch")
        return 1
    manifest = json.loads(LOCK.read_text())
    problems = []
    if manifest["selection"] != selection(config()):
        problems.append(f"{CONFIG.relative_to(ROOT)} changed since the lock was written: run sync")
    if manifest["sha256"] != tree_digest():
        problems.append(
            f"a file under {COMMUNITY.relative_to(ROOT)} was edited, added or removed: run fetch "
            f"(to change a rule, disable it in {CONFIG.name} and put this repo's version in "
            "project/)"
        )
    for p in problems:
        print(p)
    if not problems:
        print(f"{manifest['rules']} community rules match {LOCK.relative_to(ROOT)}")
    return 1 if problems else 0


# ── scanning ─────────────────────────────────────────────────────────────────


def configs() -> list[str]:
    families = sorted(d.name for d in COMMUNITY.iterdir() if d.is_dir())
    return [arg for name in [*families, "../project"] for arg in ("--config", name)]


def relative(path: str) -> str:
    p = Path(path)
    return p.relative_to(ROOT).as_posix() if p.is_absolute() and p.is_relative_to(ROOT) else path


def scan(paths: list[str], verbose: bool) -> int:
    if check():
        return 1
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "report.json"
        run = semgrep(
            "scan",
            *configs(),
            "--metrics=off",
            "--disable-version-check",
            # Seconds one rule may spend on one file (Semgrep's default is 5). A rule that
            # times out leaves the file unchecked, which fails the scan; the largest module
            # (discord-bot/app/tools.py) passes that default on a hosted CI runner.
            "--timeout",
            "30",
            "--quiet",
            "--json",
            "--output",
            str(report),
            *[str((ROOT / p).resolve()) for p in (paths or ["."])],
            capture=True,
        )
        if not report.exists():
            print(run.stdout + run.stderr)
            return 2
        data = json.loads(report.read_text())
    findings = sorted(
        (relative(r["path"]), r["start"]["line"], r["check_id"], r["extra"]["severity"])
        for r in data["results"]
    )
    # A file a rule could not read is a file that was not checked: it fails the gate too.
    unread = sorted(
        {
            (relative(e.get("path") or "?"), str(e.get("message", "")).strip())
            for e in data["errors"]
        }
    )
    known = config().get("unscanned", {})
    unread = [(p, m) for p, m in unread if not (p in known and known[p] in m)]
    for path, message in unread:
        print(f"not scanned: {path}: {message.splitlines()[-1] if message else '?'}")
    if verbose:
        for path, line, rule, severity in findings:
            print(f"{path}:{line}: {severity} {rule}")
    else:
        for rule, n in Counter(f[2] for f in findings).most_common(8):
            print(f"{n:5} {rule}")
    scanned = len(data["paths"]["scanned"])
    print(f"{len(findings)} finding(s), {len(unread)} file(s) not scanned, {scanned} scanned")
    return 1 if findings or unread else 0


def test() -> int:
    """Every project rule against the fixture beside it (`# ruleid:` / `# ok:` lines)."""
    return semgrep("test", "../project").returncode  # local files only; env keeps metrics off


# ── dependencies (Semgrep Supply Chain: the one command that talks to Semgrep) ───────────────


def deps(upload: bool, verbose: bool) -> int:
    """Known-vulnerable dependencies, by Semgrep Supply Chain. Unlike everything above this
    is not local: the advisory rules come from the Semgrep platform and the request carries
    the account token. Without `--upload` it is a dry run and the findings stay here."""
    got = subprocess.run(["pass", "show", TOKEN_ENTRY], capture_output=True, text=True, check=False)
    if got.returncode or not got.stdout.strip():
        print(f"no token: pass insert {TOKEN_ENTRY}")
        return 2
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "report.json"
        run = subprocess.run(
            [
                *command(),
                "ci",
                "--supply-chain",
                *([] if upload else ["--dry-run"]),
                "--metrics=off",
                "--disable-version-check",
                "--quiet",
                "--json",
                "--output",
                str(report),
            ],
            cwd=ROOT,
            env={**os.environ, **OFFLINE, TOKEN: got.stdout.strip()},
            text=True,
            capture_output=True,
            check=False,
        )
        if not report.exists():
            print((run.stdout + run.stderr).strip())
            print(
                "no report: the platform did not start a scan. Check that the token in "
                f"{TOKEN_ENTRY} has the Agent (CI) scope and that Supply Chain is enabled."
            )
            return 2
        data = json.loads(report.read_text())
    rows = []
    for r in data["results"]:
        sca = r["extra"].get("sca_info", {})
        found = sca.get("dependency_match", {}).get("found_dependency", {})
        rows.append(
            (
                r["extra"]["severity"],
                "reachable" if sca.get("reachable") else "present",
                f"{found.get('package', '?')}@{found.get('version', '?')}",
                relative(r["path"]),
                r["check_id"].rsplit(".", 1)[-1],
            )
        )
    rows.sort()
    if verbose:
        for row in rows:
            print("  ".join(row))
    else:
        for (severity, reach), n in sorted(Counter((r[0], r[1]) for r in rows).items()):
            print(f"{n:5} {severity} {reach}")
    print(f"{len(rows)} dependency finding(s), {len({r[2] for r in rows})} package version(s)")
    return 1 if any(r[1] == "reachable" for r in rows) else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true")
    sub = ap.add_subparsers(dest="command")
    s = sub.add_parser("scan")
    s.add_argument("-v", "--verbose", action="store_true")
    s.add_argument("paths", nargs="*")
    sub.add_parser("test")
    for name in ("fetch", "sync"):
        y = sub.add_parser(name)
        y.add_argument("--clone", type=Path, help="an existing clone at the pinned commit")
    d = sub.add_parser("deps")
    d.add_argument("-v", "--verbose", action="store_true")
    d.add_argument("--upload", action="store_true", help="record the findings in the platform")
    args = ap.parse_args()
    if args.check:
        return check()
    if args.command == "scan":
        return scan(args.paths, args.verbose)
    if args.command == "test":
        return test()
    if args.command == "deps":
        return deps(args.upload, args.verbose)
    if args.command in ("fetch", "sync"):
        return sync(args.clone, write_lock=args.command == "sync")
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
