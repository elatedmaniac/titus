<!-- kind: rationale -->
# Linting and static analysis

One gate, `bash scripts/lint.sh`, runs every static check in this repo. It runs at the two
points the OWASP DevSecOps guideline names for linting (1-b): at commit, through the
pre-commit hooks, and at build, as the first step of `bash scripts/test.sh`. Both run the same
commands at the same versions, so a finding cannot appear at one point and not the other.

`bash scripts/lint.sh -v` prints every finding; without `-v` each check prints one line, or
its most frequent findings. The live count for any check is that command's output: no count
is recorded in this document.

## What runs

| Check | Covers | Version pinned in |
|---|---|---|
| mypy | Python types, per service | `scripts/lint.sh` (`MYPY_VERSION`) |
| ruff, ruff format | Python bugs, security call shapes, formatting | `.pre-commit-config.yaml` (`rev`), read by `scripts/lint.sh` |
| tsc | TypeScript, both front ends, strict | each project's `package-lock.json` |
| go vet | the reasoner | the Go toolchain |
| hadolint | Dockerfiles | the pre-commit hook |
| clippy, rustfmt | Rust: defaults plus the panic and cast lints, warnings are errors | each crate's toolchain; also run inside the image builds |
| container-policy | users, privileges and mounts in the compose file | `scripts/container-policy.py` |
| Semgrep | patterns ruff and clippy cannot see | `scripts/semgrep-rules.py` (`SEMGREP_VERSION`) |

The rule lists and their reasons are in `pyproject.toml` (ruff, mypy) and
`security/semgrep/community.toml` (Semgrep).

## Rules for adding a check

1. **Report first, then block.** A new rule is run report-only, its findings are fixed or
   suppressed, and only then is it added to the gate. The gate is always clean, so a new
   finding is always one somebody just introduced.
2. **A suppression states its reason** at the site: what makes this use safe, in terms a
   reader can check. `# noqa: S608` or `# nosemgrep: <rule id>` with nothing beside it is not
   accepted in review.
3. **One owner per finding.** Where two tools flag the same call, one is turned off for it.
   Two suppressions on one line teach people to suppress without reading.
4. **Style families stay out.** Annotation coverage, complexity limits, magic numbers and
   boolean-argument rules produce thousands of findings and bury the ones that matter. That
   is the failure the guideline warns about.

## Who owns what

- **ruff** owns Python call shapes it can name: a shell (`S602`–`S605`, `S609`), the
  `subprocess` module (`S603`, `S607`, `PLW1510`), SQL text (`S608`), `urllib` opens (`S310`),
  fixed temp paths (`S108`), blocking calls in `async def` (`ASYNC`), zone-less dates (`DTZ`).
  Host scripts and tests are exempt from `S603`/`S607`/`S108`; the reason is in
  `pyproject.toml`.
- **mypy** owns types. The bot's admission and identity modules are held to the strict flags;
  the list is in `pyproject.toml` and only grows.
- **clippy** owns Rust. Every deployed crate forbids `unsafe` and, above the default groups,
  refuses what turns a malformed input into a panic or a wrong number: `unwrap`, `expect`,
  `panic!`, `todo!`, a string sliced by byte offsets, and an `as` cast that can truncate, wrap
  or lose a sign. The list is the `[lints.clippy]` table in each `Cargo.toml`. Test code is
  exempt, through each crate's `clippy.toml` and an `allow` at the top of each `tests/*.rs`.
  The control plane's replacements are in `control-plane/src/safe.rs`: conversions that
  saturate and a slice that returns the empty string.
- **Semgrep** owns what those two cannot see: `httpx` requests, redirects, `asyncio`
  subprocesses, JWT handling, Cypher text, secrets passed to a logger, nginx configuration,
  DOM sinks in the TypeScript, Dockerfiles, and the Rust and Go security rules.

## A Rust lint left off on purpose

`clippy::indexing_slicing` is not in the table. In the control plane it reports every
`value["key"]` on a `serde_json::Value`, which returns null for a missing key and cannot
panic, and clippy has no setting to exempt that type. Those lookups are about two thirds of
what the lint reports there (`cargo clippy -- -W clippy::indexing_slicing` in
`control-plane/` prints the live list), so turning it on means rewriting hundreds of lines
that are not defects: rule 4 above. The slice and array indexes it also reports were read by
hand when this was decided; the request routers and the text parsers check the length before
they index. That reading is not a gate. A new unchecked index is caught only by review and by
the tests.

## Semgrep

Semgrep is the community edition, run by `scripts/semgrep-rules.py` from rule files kept in
this repo. Nothing is fetched at scan time and nothing is sent: every `--config` is a local
directory, and metrics and the version check are turned off on the command line and in the
environment. The scan passes with networking removed (`unshare -rn python3
scripts/semgrep-rules.py scan`), which is the check that this stays true.

There are two rule sets.

**`security/semgrep/community/`** is a copy of chosen rules from the community rules
repository at one commit. `security/semgrep/community.toml` says which commit, which rule
directories, and which rules are disabled and why. Only rules whose metadata says
`category: security` are taken.

The rules are under the Semgrep Rules License v1.0, which allows using them and does not
allow redistributing them, so the directory is gitignored. What is tracked is the config and
`security/semgrep/community.lock.json`: the commit and a digest of the tree the config
produces from it. `scripts/semgrep-rules.py fetch` builds the directory in a fresh clone and
removes a tree whose digest is not the lock's. The copy is never edited:
`scripts/semgrep-rules.py --check` (part of every scan) fails if a file under it differs from
the lock. To change the set, edit the config and run `scripts/semgrep-rules.py sync`, which
writes a new lock. `fetch` and `sync` are the only commands that use the network.

**`security/semgrep/project/`** holds this repo's own rules. Each has a fixture beside it
with `ruleid:` and `ok:` lines, and `scripts/semgrep-rules.py test` runs every rule against
its fixture. A project rule exists where a community rule was too broad for this code (the
logger rule), or where no community rule covers a dependency this repo uses (`httpx`, the
Neo4j driver, the VS Code API).

A rule id is its path under the community directory, or `project.<language>.<id>`. `sync` gives
each community rule file its own directory, so the id is the one the Semgrep registry uses:
path, file name, rule name (`python.jwt.security.unverified-jwt-decode.unverified-jwt-decode`).
One `# nosemgrep: <id>` comment on the line above a finding therefore suppresses it in a
local scan and in a hosted one; the reason goes on the lines above that.

**Paths built from a parameter** (`project.python.path-segment-unchecked`). Because Semgrep
here follows a value inside one function only, this rule does not ask where a value came
from. It reports every path join in service code (`*/app/*.py`, `shared/*.py`) whose operand
is a parameter of the enclosing function, or a Starlette path or query parameter, unless the
same function checks it first. The checks it recognises are listed in the rule's message: a
validator call, a guard on a compiled pattern, a guard on a fixed set. A check made by a
caller does not count, on purpose: the check sits where the path is built, so a new caller
cannot skip it. A value that cannot come from a request carries a `nosemgrep` with the reason.

**In CI.** `.github/workflows/sast.yml` runs `--check`, `test` and `scan` on every pull
request, in the Semgrep image the script's version pins. Its first step is `fetch`, the one
step that uses the network; the scan reads local files only. It needs no token. `scripts/semgrep-rules.py` runs an installed `semgrep` when it is exactly the
pinned version and `uvx` otherwise. A failing job is shown on the pull request; it stops a
merge only where the repository's plan allows required status checks.

`.semgrepignore` lists what is not scanned: tests, evals, the proof-of-concept's Python, prose
docs, build output and third-party trees. Tests exercise the dangerous cases on purpose; ruff
still checks them. Lockfiles are not ignored: the dependency scan reads them. The Rust
crate that began in the proof of concept is `broker-authn/` now, outside the ignored folder:
the control plane compiles it in, so it is scanned and linted.

### Known limits

- The `httpx` rule is syntactic. It reports a request whose URL is not a literal, a module
  constant or a setting, and it recognises a client by the names this repo uses (`client`,
  `http`, `_docling`-style module clients). A client under another name is not seen.
- One community rule (`regex_dos`) cannot analyse `discord-bot/app/kinds.py`. The file and the
  message are recorded under `[unscanned]` in `community.toml`; any other unread file fails
  the scan.
- The path rule reads `/` as a path join only when the left side reads as a directory (a
  name containing root, dir, path, folder, vault and the like; the list is in the rule). A
  directory under another name is not seen.
- Semgrep community edition analyses one file at a time. A value that crosses a function
  boundary in another file is not followed. The structural tests remain the check for those
  invariants: `discord-bot/tests/boot/api_security_test.py` walks the route table, and
  `discord-bot/app/selfcheck.py` walks the tool table.

## Dependencies and the hosted scan

`python3 scripts/semgrep-rules.py deps` reports dependencies with a known vulnerability,
using Semgrep Supply Chain. It is the one command here that is not local: the advisory rules
come from the Semgrep platform and the request carries the account's token, read from
`pass` (`strands/SEMGREP_APP_TOKEN`) by that command only. The token is never exported, and a
local scan removes it from its environment. Without `--upload` the run is a dry run and the
findings stay on this machine. It is not part of `scripts/lint.sh`: it needs the network and
its result changes without a code change.

The repository is also scanned by the platform itself (`.github/workflows/semgrep.yml`), with
the platform's rule set, which is larger than the locked one. Three of its rules are turned
off there with `--exclude-rule`, for the reasons `community.toml` gives for the first two:

- `python-logger-credential-disclosure` and `dynamic-urllib-use-detected`: disabled locally too.
- `sqlalchemy-execute-raw-query`: this repo does not use SQLAlchemy; the rule fires on
  `psycopg`'s `sql.SQL(...).format(sql.Identifier(...))`, which is that driver's safe way to
  compose identifiers. ruff `S608` owns SQL text.

That workflow needs the `SEMGREP_APP_TOKEN` secret, and fails when it is empty: without a
token `semgrep ci` scans nothing and still exits 0, which would leave the required check
`semgrep/ci` passing on nothing. Dependabot's pull requests read their own copy of the secret
(`gh secret set SEMGREP_APP_TOKEN --app dependabot`). A pull request from a fork is never
given secrets, so there the hosted scan is skipped with a warning and `sast/repo-rules` is
the gate.

What the dependency scan does not see: the Python `requirements.txt` files pin top-level
packages only, so a vulnerable package that arrives transitively is not reported.

**Brotli (CVE-2026-111497).** `pyarrow` and `duckdb` bundle a Brotli decoder with an
out-of-bounds write, and no wheel with a fixed decoder has been published; the finding stays
open. Two controls stand in for the fix.

- *Admission.* Every file uploaded to a session passes `control-plane/src/upload_scan.rs`
  before it gets its name in the session directory. It reads content, not the extension. A
  Parquet file's footer names each column's codec and is not itself compressed, so the codec
  is read without decoding a page; a file with a Brotli column is refused, and so is one
  whose footer cannot be followed. An archive is refused if a member is a Parquet file or
  another archive, since either would carry a file past this check; zip and gzip members are
  inflated and read to their end for that, up to a size no worker could hold. Formats it
  cannot look inside (tar, bzip2, xz, zstd, lz4, 7z, rar) are refused. A file is judged by
  its last bytes as well as its first, because Parquet and zip readers find their data from
  the end, so bytes placed in front hide nothing. The caller gets HTTP 415 with the reason,
  and `uploads_refused` counts them. Text formats have no signature and are admitted.
- *Containment.* The kernel that would decode the file is the session worker
  `sandbox-broker/src/lib.rs` starts: gVisor (`runsc-bounded`), no network, read-only root,
  no capabilities, memory, CPU and process limits, the session's inputs mounted read-only,
  and no credential in its environment. `sandbox-broker/src/tests.rs` and
  `tests/cross/rust_boundaries_test.py` hold it to that.

What is left: a Brotli Parquet file that never passes admission, because notebook code
built it inside its own session or decoded it out of some other format. Such a file could
run code in that one worker, which already runs that session's code and can reach nothing
else. `session_data.open_parquet` in the kernel refuses Brotli too, for the profile and map
helpers. The legacy `ds-kernel` service (`--profile legacy-ds`) has its own upload route
without the admission check; do not start it while this finding is open.

Remove the admission refusal when a fixed wheel is pinned: `polars` reads Brotli with its
own decoder, and people do have such files.

## Secrets

`scripts/check-secrets.sh` runs Gitleaks from an image pinned by digest, with no network, by
the rules in `.gitleaks.toml`: its defaults plus this repo's. The commit hook scans what is
staged. `.github/workflows/secrets.yml` scans the whole checkout and every commit on each pull
request, which covers a skipped hook and a credential added and removed inside one pull
request (a squash merge keeps it off `main`, but the pull request's commits stay public).

The repo's own rules are of two kinds. Some recognise a credential by its shape wherever it
appears, in a command line, a URL or a pasted log: OAuth tokens and client secrets, the
Cloudflare tunnel token, Discord webhook URLs and bot tokens, bearer tokens in a header. The
others recognise a literal value beside a name: a variable named like this stack's credentials
(`*_TOKEN`, `*_API_KEY`, `*_PASSWORD`, `*_SIGNING_KEY`) or an OAuth field (`client_secret`,
`refresh_token`). The second kind exists because the default generic rule requires more
randomness than a 32-character hex key reliably has.

`tests/cross/secret_patterns_test.py` generates one credential of each shape at run time and
holds each rule to finding it, and holds the scan to passing over the placeholders the tree is
full of (`${NAME:-}`, `Bearer <token>`, a file path beside `_KEY`). A new rule gets a sample
there. GitHub's own secret scanning and push protection are on for the repository as well;
its custom patterns and generic-password detection are not available to a personal account,
which is why these rules live here.

## Updating the community rules

1. Set `commit` in `security/semgrep/community.toml` to the new commit.
2. `python3 scripts/semgrep-rules.py sync`.
3. `python3 scripts/semgrep-rules.py scan -v`. Fix, suppress with a reason, or disable in the
   config with a reason.
4. Commit the config, the lock and the fixes together.
