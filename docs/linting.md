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
| hadolint | Dockerfiles: lint | `scripts/check-dockerfiles.sh` (image digest) |
| Trivy (`config`) | Dockerfiles: insecure build configuration | `scripts/check-dockerfiles.sh` (image digest) |
| clippy, rustfmt | Rust: defaults plus the panic and cast lints, warnings are errors | each crate's toolchain; also run inside the image builds |
| container-policy | users, privileges and mounts in the compose file | `scripts/container-policy.py` |
| Semgrep | patterns ruff and clippy cannot see | `scripts/semgrep-rules.py` (`SEMGREP_VERSION`) |

The rule lists and their reasons are in `pyproject.toml` (ruff, mypy),
`security/semgrep/community.toml` (Semgrep), `.hadolint.yaml` and `.trivyignore.yaml`.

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

`.semgrepignore` lists what is not scanned: tests, evals, prose docs and build output. Tests exercise the dangerous cases on purpose; ruff
still checks them. Lockfiles are not ignored: the dependency scan reads them.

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
else. `ds-kernel/session_parquet.py` refuses Brotli too, for the profile and map helpers.

Those helpers never parse Parquet in the kernel's own process. Arrow's reader ends the
process on some malformed files (a footer naming a compression codec that does not exist is
one): it throws a C++ exception that nothing turns into a Python one. So the helpers start a
child that opens the file, refuses Brotli, decodes it and hands back Arrow record batches; a
child that dies is reported as an unreadable file. The cost is one interpreter start per
Parquet load, and a `subprocess.Popen` line in the kernel's audit log for each of the first
three. `ds-kernel/tests/boot/loader_properties_test.py` pins one such file, found by the
random search described under "Property tests in the Python services".

Remove the admission refusal when a fixed wheel is pinned: `polars` reads Brotli with its
own decoder, and people do have such files.

## Compiled code in CI

`.github/workflows/rust.yml` (check `rust/control-plane`) and `.github/workflows/go.yml`
(check `go/reasoner`) run on a pull request or a push to `main` that changes an input of the
stage they build. Neither holds a command of its own: each builds one stage of the image the
code ships in, so a pull request and a deploy run the same checks on the same pinned toolchain.

The inputs are what the stage copies in, its Dockerfile and the workflow file; each
workflow's `paths` filter lists them, and `tests/cross/ci_paths_test.py` fails when the
Dockerfile copies something the filter does not name. Both checks can be filtered this way
because neither is a required check. A required check cannot: a workflow that does not run
leaves its check waiting, and the pull request cannot merge.

- `rust/control-plane` builds the `check` stage of `control-plane/Dockerfile`: `cargo fmt
  --check`, clippy with warnings as errors, and the tests of `control-plane`, `broker-authn`
  and `sandbox-broker` with no network.
- `go/reasoner` builds the `reasoner` stage of `discord-bot/Dockerfile`: gofmt, `go vet`, the
  static build and `go test`.

The other Rust crates (`nginx/runtime`, `nginx/ws-guard`, `llama-cpp/launch`,
`security/docker-read-api`, `security/browser-egress`) are checked only when their image is
built.

## Property tests in the control plane

Some control-plane tests generate their inputs (`proptest`, a dev-dependency; it is not in
the shipped binary). They sit in a `properties` module inside the test module of the code
they check and run with every other test, in the image's `check` stage. Shared generators
(JSON values, awkward strings) are in `control-plane/src/test_strategies.rs`.

A property states something that must hold for every input, for example "a Parquet footer
with a Brotli column is refused whatever bytes sit in front of it", or "an approved call
binds exactly the fields its gate names". When one fails, proptest prints the smallest input
it could reduce the failure to and writes it under `control-plane/proptest-regressions/`;
commit that file with the fix so the input is replayed first on every later run.

A new property must be shown to fail: break the code it guards, watch it fail, restore the
code. One that cannot fail is checking the generator, not the code.

## Property tests in the Python services

The same idea for Python, with [Hypothesis](https://hypothesis.readthedocs.io). A property
suite is a boot suite like any other (`*_properties_test.py` under a service's `tests/boot`),
so it ships in the image and runs at every start. Hypothesis is pinned in the service's
`requirements-test.txt`, installed in an image layer of its own.

A boot suite decides whether a service serves, so it must give the same verdict on every
start. `holds` in `shared/_check.py` runs each property with examples derived from the test
itself and no example database: the inputs are the same on every run until the test or the
Hypothesis version changes. The search for new inputs is a separate, manual run:

```bash
PROPERTY_EXAMPLES=5000 bash scripts/test.sh boot ds-kernel   # n random inputs per property
```

When that run finds a failure, Hypothesis prints the smallest input it could reduce it to. Fix
the code and pin the input on the property with `@example(...)`, so every later run replays it.
The rule above holds here too: break the guarded code and watch the property fail.

Generators must build the same bytes from the same draws. An archive written with
`zipfile.writestr(name, ...)` carries the current time and fails as
`FlakyStrategyDefinition`; give each member a fixed date.

## Fuzzing the control plane

The property tests above try a few hundred generated inputs per run. The fuzz targets in
`control-plane/fuzz` let libFuzzer search instead: it keeps every input that reaches code
no earlier input reached and mutates from there, millions of inputs a minute.

- **Entry points** are in `control-plane/src/fuzzing.rs`, compiled only with the crate's
  `fuzzing` feature (the release build takes no features; the `check` stage lints and
  compiles it with `--all-features`). Each takes bytes, drives one reader of untrusted
  input and panics when a stated property fails. `bash scripts/fuzz.sh list` names them.
- **Running:** `bash scripts/fuzz.sh <target> [seconds]` or `all`. The targets need a
  nightly compiler, so the script runs them in a nightly Rust image pinned by digest, with
  the repository mounted read-only. Nothing else in the repository uses nightly.
- **On a schedule:** `.github/workflows/fuzz.yml` runs every target weekly and on request,
  keeping each corpus between runs. It is not a pull-request check.
- **A crash** is written to `control-plane/fuzz/artifacts/<target>/` (in CI, an artifact of
  the run). Write an ordinary test that fails on that input, fix the code, and move the
  input into `control-plane/fuzz/seeds/<target>/`: every run replays the seeds first.
- **A new target** is a function in `fuzzing.rs`, a two-line file in `fuzz/fuzz_targets/`, a
  `[[bin]]` entry in `fuzz/Cargo.toml` and its name in the workflow's matrix (the workflow
  fails if the matrix and the script's list differ).

## Dockerfiles

`scripts/check-dockerfiles.sh` is the one caller of both tools: the commit hook ("Lint
Dockerfiles", hadolint on the staged files), `scripts/lint.sh` and
`.github/workflows/containers.yml` (checks `containers/hadolint` and
`containers/trivy-config`, on every pull request and every push to `main`) run it. It names
each tool's image by digest and runs it with no network, and it reads every tracked
Dockerfile whatever its name (`Dockerfile`, `x.Dockerfile`, `Dockerfile.x`).

- `bash scripts/check-dockerfiles.sh hadolint [file...]` lints by `.hadolint.yaml`, the only
  list of rules turned off for the whole repo. A rule turned off for one line is an inline
  `# hadolint ignore=<rule>`; the `DL3022` ones mark a `COPY --from` that names a compose
  `additional_contexts` entry, which hadolint cannot know is a build context.
- `bash scripts/check-dockerfiles.sh trivy` runs `trivy config` with the checks built into
  the image, so the result changes only when the image or a Dockerfile does. A finding of
  any severity fails. `.trivyignore.yaml` lists what is accepted: one check, the files it is
  accepted for, the reason. No check is turned off for the whole tree.

Trivy was chosen over Checkov by running both here. Checkov reported a checksummed
`ADD <url>` and a `FROM ${ARG}` as defects, and it filters by severity only with a platform
API key. Trivy's GitHub Action tags and its 0.69.4 to 0.69.6 images were replaced with
malware in March 2026 (GHSA-69fq-xp46-6x23); the advisory says images named by digest were
not affected. The action is not used here, and the scan has no network and no token to lose.

What these do not cover:

- `docker-compose.yml`. Neither Trivy nor Checkov has checks for compose files;
  `scripts/container-policy.py` is the check for users, privileges and mounts there, and it
  runs at commit and in `scripts/lint.sh`, not in CI.
- What is inside an image. Nothing here builds one, so packages in a base image or installed
  by a build step are not scanned for known vulnerabilities.
- Where the two tools overlap (an unpinned base image, `sudo`, `cd` in a `RUN`), both report.
  The tree is clean for both; if one rule ever needs a suppression in both files, turn it
  off in one tool instead (rule 3 above).

To move either image: change the tag and digest in the script, run both commands, and fix
or record what the new version reports.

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
