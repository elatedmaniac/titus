#!/usr/bin/env python3
"""Generate TESTS.md's Summary and Index from the tree.

    python3 scripts/tests-index.py            # rewrite TESTS.md
    python3 scripts/tests-index.py --check    # exit 1 if TESTS.md is stale or a test is unindexed

Everything above `## Summary` in TESTS.md is hand-written and kept. Below it, every row
comes from the file itself: the description from its docstring or header comment, the
count from `def test_` / `#[test]` / `func Test` / `it(` occurrences ("suite" for a script
that counts its own checks). Ignored Rust tests and env-gated Python tests are counted
apart, because a skipped test is not a passing one. A test-shaped file that no section
claims fails --check, so "indexed" and "on disk" cannot drift apart.
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "TESTS.md"
MARK = "## Summary"

# (heading, type, how it runs, globs)
SECTIONS: list[tuple[str, str, str, tuple[str, ...]]] = [
    (
        "discord-bot",
        "Unit / boot",
        "`scripts/test.sh boot discord-bot`; also at container start.",
        ("discord-bot/tests/boot/*_test.py",),
    ),
    (
        "discord-bot (+ docling-test)",
        "Live smoke",
        "`scripts/test.sh bot`.",
        ("discord-bot/tests/live/*_test.py",),
    ),
    (
        "discord-bot (reasoner build stage)",
        "Unit (Go)",
        "`go test ./...` in the image build.",
        ("discord-bot/reasoner/*_test.go",),
    ),
    (
        "docling-ingest",
        "Unit / boot",
        "`scripts/test.sh boot docling`; also at container start.",
        ("docling/tests/boot/*_test.py",),
    ),
    ("docling-test", "Live smoke", "`scripts/test.sh live`.", ("docling/tests/live/*_test.py",)),
    (
        "binary-analysis",
        "Unit / boot",
        "`scripts/test.sh boot binary-analysis`; also at container start.",
        ("binary-analysis/tests/boot/*_test.py",),
    ),
    (
        "file-vault",
        "Unit / boot",
        "`scripts/test.sh boot file-vault`; also at container start.",
        ("file-vault/tests/boot/*_test.py",),
    ),
    (
        "docling-ingest, qdrant",
        "Live security",
        "by hand against docling-test and qdrant.",
        ("docling/tests/security/*.py",),
    ),
    (
        "ds-kernel",
        "Unit / boot",
        "`scripts/test.sh boot ds-kernel` (builds its own `:boot` tag; the live image is not touched).",
        ("ds-kernel/tests/boot/*_test.py",),
    ),
    (
        "rag-mcp",
        "Unit / boot",
        "`scripts/test.sh boot rag-mcp`; also at container start.",
        ("rag-mcp/tests/boot/*_test.py",),
    ),
    (
        "shared library (discord-bot, docling, rag-mcp, ds-kernel)",
        "Unit",
        "copied into each image as /app/security_contract_tests.",
        ("shared/security/tests/*.py",),
    ),
    (
        "data-broker (control plane)",
        "Unit / integration (Rust)",
        "`cargo test` in the image build, network off.",
        ("control-plane/src/**/*.rs", "control-plane/tests/*.rs"),
    ),
    (
        "data-broker (control plane), live",
        "Live integration",
        "`scripts/test.sh control-plane` runs probe, resource_probe, tool_catalog and tool_approvals; "
        "the rest by hand against the running stack.",
        ("control-plane/tests/live/*.py",),
    ),
    (
        "congress-sync",
        "Unit + DB integration",
        "unit tests in `docker build congress/sync`; the loader tests need Postgres: "
        "`scripts/test.sh congress` (throwaway database; a skip fails it).",
        ("congress/sync/tests/test_*.py",),
    ),
    ("sandbox-broker", "Unit (Rust)", "`cargo test`.", ("sandbox-broker/src/*.rs",)),
    ("nginx", "Unit (Rust)", "`cargo test` in the nginx image build.", ("nginx/runtime/src/*.rs",)),
    (
        "nginx ws-guard",
        "Unit (Rust)",
        "`cargo test` in the nginx image build (second build stage); the binary runs under "
        "nginx-runtime on Grafana Live's WebSocket path, and `nginx-runtime healthcheck` probes it.",
        ("nginx/ws-guard/src/*.rs",),
    ),
    (
        "docker-read-api",
        "Unit (Rust)",
        "`cargo test` in its image build.",
        ("security/docker-read-api/src/*.rs",),
    ),
    (
        "browser-egress",
        "Unit (Rust)",
        "`cargo test` in its image build.",
        ("security/browser-egress/src/*.rs",),
    ),
    (
        "llama-cpp launcher",
        "Unit (Rust)",
        "`cargo test` in its image build.",
        ("llama-cpp/launch/src/*.rs",),
    ),
    (
        "broker-authn",
        "Unit (Rust)",
        "`cargo test` in the control plane's image build (`control-plane/Dockerfile`).",
        ("broker-authn/**/*.rs",),
    ),
    ("joern", "By hand", "see security/joern/README.", ("security/joern/tests/*",)),
    (
        "Semgrep project rules",
        "Rule fixtures",
        "`python3 scripts/semgrep-rules.py test` (run by `scripts/lint.sh`): each rule against "
        "the fixture beside it.",
        (
            "security/semgrep/project/*/*.py",
            "security/semgrep/project/*/*.ts",
            "security/semgrep/project/*/*.rs",
        ),
    ),
    (
        "host (cross-service)",
        "Cross-service",
        "`scripts/test.sh cross` (contracts, alerting, container policy, env loading); "
        "`scripts/test.sh boundaries|gateway --output DIR` for the image contracts.",
        ("tests/cross/*.py",),
    ),
    (
        "research-graph (host)",
        "Unit",
        "`scripts/test.sh cross`.",
        ("research-graph/tests/test_*.py",),
    ),
    (
        "host scripts",
        "Unit",
        "`scripts/test.sh cross` (in the docling image).",
        ("scripts/ablation/test_*.py",),
    ),
    (
        "docker-exporter",
        "Unit",
        "in its image build.",
        ("monitoring/docker-exporter/tests/*_test.py",),
    ),
    (
        "VS Code extension (host Node)",
        "Unit (TypeScript)",
        "`npm test` (vitest) in vscode-extension.",
        ("vscode-extension/test/*.test.ts",),
    ),
    (
        "Settings page (host Node)",
        "Unit (TypeScript)",
        "`npm test` (vitest) in settings-ui: the renderer never uses markup; a value with `<script>` renders as text.",
        ("settings-ui/test/*.test.ts",),
    ),
    (
        "Onboarding page (host Node)",
        "Unit (TypeScript)",
        "`npm test` (vitest) in onboarding-ui: what the page shows for each invitation state, its two calls, and that it holds no token and no inline script or style.",
        ("onboarding-ui/test/*.test.ts", "onboarding-ui/test/*.test.tsx"),
    ),
    (
        "prometheus",
        "Alert rule test",
        "`promtool test rules`.",
        ("monitoring/prometheus/tests/*.yml",),
    ),
]

HELPERS = {
    "__init__.py",
    "__main__.py",
    "_env.py",
    "fakes.py",
    "fake_tickets.py",
    "_scripted.py",
    "_evidence.py",
    "fixtures.py",
    "conftest.py",
    "_control.py",
}
SKIP_DIRS = {
    ".git",
    ".agents",
    ".claude",  # ignored by git; agent worktrees (whole checkouts) live under it
    ".local",
    "node_modules",
    "target",
    "__pycache__",
    "evals",
    "out",
    "fixtures",
    ".venv",
    "dist",
}


def walk() -> list[Path]:
    out = []
    stack = [ROOT]
    while stack:
        d = stack.pop()
        for p in d.iterdir():
            if p.is_dir():
                if p.name not in SKIP_DIRS:
                    stack.append(p)
            elif p.is_file():
                out.append(p)
    return out


def test_shaped(p: Path) -> bool:
    """Would a reader call this a test file?"""
    n, rel = p.name, p.relative_to(ROOT).as_posix()
    if n in HELPERS:
        return False
    if n.endswith(("_test.py", "_test.go", ".test.ts")) or re.match(r"test_.*\.py$", n):
        return True
    if p.suffix == ".py" and "/tests/" in f"/{rel}":
        return True
    if p.suffix == ".rs":
        return bool(re.search(r"#\[(tokio::)?test\b", p.read_text(errors="replace")))
    return rel.startswith("monitoring/prometheus/tests/") and p.suffix == ".yml"


def describe(p: Path) -> str:
    text = p.read_text(errors="replace")
    first = ""
    if p.suffix == ".py":
        try:
            first = ast.get_docstring(ast.parse(text)) or ""
        except SyntaxError:
            first = ""
        if not first:
            m = re.match(r"(?:#![^\n]*\n)?((?:#[^\n]*\n)+)", text)
            first = re.sub(r"^#\s?", "", m.group(1), flags=re.M) if m else ""
    elif p.suffix == ".rs":
        lines = [ln[3:].strip() for ln in text.splitlines() if ln.startswith("//!")]
        first = " ".join(lines)
    else:
        m = re.search(r"^\s*(?://|#)\s?(.+)$", text, re.M)
        first = m.group(1) if m else ""
    para = re.split(r"\n\s*\n", first.strip())[0] if first.strip() else ""
    para = " ".join(para.split()).replace("|", "\\|")
    return para[:300] + ("…" if len(para) > 300 else "")


def count(p: Path) -> str:
    text = p.read_text(errors="replace")
    if p.suffix == ".py":
        n = len(re.findall(r"^\s*(?:async )?def test_", text, re.M))
        gated = len(re.findall(r"skip(?:Unless|If)\(", text))
        base = str(n) if n else "suite"
        return f"{base} ({gated} env-gated)" if gated else base
    if p.suffix == ".rs":
        n = len(re.findall(r"#\[(?:tokio::)?test\b", text))
        ign = len(re.findall(r"#\[ignore\b", text))
        return f"{n} ({ign} ignored)" if ign else str(n)
    if p.suffix == ".go":
        return str(len(re.findall(r"^func Test", text, re.M)))
    if p.suffix == ".ts":
        return str(len(re.findall(r"^\s*(?:it|test)\(", text, re.M)))
    return "suite"


def generate() -> tuple[str, list[str]]:
    files = sorted(p for p in walk() if test_shaped(p))
    claimed: dict[Path, int] = {}
    for i, (_, _, _, globs) in enumerate(SECTIONS):
        for g in globs:
            for p in ROOT.glob(g):
                if p in set(files) and p not in claimed:
                    claimed[p] = i
    orphans = [p.relative_to(ROOT).as_posix() for p in files if p not in claimed]
    summary = ["| Container | Files | Tests | Ignored / env-gated |", "|---|---|---|---|"]
    index = ["## Index", ""]
    for i, (head, kind, how, _) in enumerate(SECTIONS):
        mine = sorted((p for p, j in claimed.items() if j == i), key=lambda p: p.as_posix())
        if not mine:
            continue
        counts = [count(p) for p in mine]
        tests = sum(int(re.match(r"\d+", c).group()) for c in counts if re.match(r"\d+", c))
        skipped = sum(int(m) for c in counts for m in re.findall(r"\((\d+) ", c))
        suites = sum(c.startswith("suite") for c in counts)
        summary.append(
            f"| {head} | {len(mine)} | {tests}"
            + (f" + {suites} suites" if suites else "")
            + f" | {skipped} |"
        )
        index += [
            f"### {head}",
            "",
            f"Run: {how}",
            "",
            "| File | Type | Tests | Covers |",
            "|---|---|---|---|",
        ]
        for p, c in zip(mine, counts, strict=True):
            index.append(f"| `{p.relative_to(ROOT).as_posix()}` | {kind} | {c} | {describe(p)} |")
        index.append("")
    tail = [
        'Tests counts are `def test_`, `#[test]`, `func Test*` or `it(...)` occurrences; "suite" '
        'marks a script that counts its own checks and prints `N passed, M failed`. "ignored" and '
        '"env-gated" tests do not run in the default gate. This section is generated by '
        "`scripts/tests-index.py`; `scripts/test.sh cross` fails when it is stale.",
        "",
    ]
    body = "\n".join([MARK, "", *summary, "", *index, *tail])
    return body, orphans


def main() -> int:
    current = DOC.read_text()
    head = current.split(MARK, 1)[0]
    body, orphans = generate()
    want = head + body
    if "--check" in sys.argv:
        ok = True
        if orphans:
            print(f"  [FAIL] test files no TESTS.md section claims: {orphans}")
            ok = False
        if want != current:
            print("  [FAIL] TESTS.md is stale: run python3 scripts/tests-index.py")
            ok = False
        print(f"\n{int(ok)} passed, {int(not ok)} failed")
        return 0 if ok else 1
    DOC.write_text(want)
    if orphans:
        print(f"unclaimed test files (add a section): {orphans}", file=sys.stderr)
        return 1
    print(f"wrote {DOC.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
