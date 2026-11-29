# Contributing

<!-- kind: runbook -->

What to run before a change is proposed, where the tests live, and how the documentation and
the wiki are produced.

## Checks

Keep changes focused and update the doc that describes a behavior in the same change. Service dependencies and Python tests live in their container images;
there is no root Python environment to install, and the control-plane image has
no interpreter at all (its checks are Rust tests in the `check` build stage). Host cross-service tests use
Python's standard library. Rust services use locked dependencies and pinned
Docker build toolchains.

```sh
pre-commit run --all-files
python -m unittest discover -s tests/cross -p '*_test.py'
bash scripts/test.sh status
bash scripts/test.sh
```

Read a test's requirements before running it: some integration checks need
running containers, credentials, a GPU, or disposable gVisor workers. After Rust
changes, run `bash scripts/lint-rust.sh <changed-files...>` and the affected
crate's pinned Docker build checks. Compose supplies shared build contexts;
standalone builds need equivalent `--build-context` arguments.

## Secrets in commits

The secrets hook scans **staged additions**, even with `--all-files`, using a
pinned Docker image with redacted output. Docker must be available; the first run
may download the scanner. Use `bash scripts/check-secrets.sh history` to scan
locally available history. Keep real emails, tokens and passwords out of source;
use reserved example addresses in fixtures. Hooks supplement manual review.
Gitleaks exceptions belong in `.gitleaks.toml`, scoped to exact fixture values
and paths; `pyproject.toml` exclusions configure Ruff only.

## Documentation and the wiki

The published documentation is the Markdown tracked in this repository: `README.md`, `docs/`
and the `README.md` of a service. [INDEX.md](INDEX.md) lists every one with its kind;
`python3 scripts/docs-index.py` regenerates it and refuses a doc that names a path that does
not exist. [SYSTEM.md](SYSTEM.md) and [TESTS.md](../TESTS.md) are generated from the code and
are never edited by hand.

The GitHub wiki is a copy, never a second source. `scripts/wiki.py` builds one page per
tracked doc, turns the links between docs into links between pages and every other link into
one to the file on `main`, and writes the sidebar from the index's kinds.
`.github/workflows/wiki.yml` runs it on each push to `main` and pushes the result, so a page
edited on the wiki is overwritten by the next push; `tests/cross/wiki_test.py` builds the wiki
from the checkout and checks its links.

```mermaid
flowchart LR
    D[README.md, docs/, service READMEs] --> I[scripts/docs-index.py<br/>titles, kinds, broken paths]
    I --> X[docs/INDEX.md]
    D --> W[scripts/wiki.py<br/>one page per doc, links rewritten]
    I --> W
    W -->|push to main: wiki.yml| G[(GitHub wiki)]
```

Prefer a Mermaid diagram to a paragraph that describes one. Keep source comments and
docstrings to one or two sentences about behavior. Operator notes, deployment receipts and
research notes that are not meant for publication stay under the Git-ignored
`.agents/development/`.

## Local benchmark results

Recorded baselines, comparison answers and research evidence belong in the
Git-ignored `.agents/benchmarks/` directory. Keep reusable evaluation code and
question fixtures in the service `evals/` directories. Never stage run outputs.
Local agents can start at `.agents/benchmarks/README.md`; this private context
is not included in clones or container images and needs a separate backup.
