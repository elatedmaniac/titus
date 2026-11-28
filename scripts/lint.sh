#!/usr/bin/env bash
# Lint the project; -v prints individual findings; --only mypy runs the type check alone.
set -uo pipefail

PROJECT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT"
verbose=0; [ "${1:-}" = "-v" ] && verbose=1
only=""; [ "${1:-}" = "--only" ] && { only=${2:-}; verbose=1; }
rc=0

# step <name> <dir> <command...>: a check that is clean or prints its tail.
step() {
  local name=$1 dir=$2 out; shift 2
  if out=$(cd "$dir" && "$@" 2>&1); then echo "$name: clean"
  else
    rc=1; echo "$name: FAILED"
    if [ "$verbose" = 1 ]; then printf '%s\n' "$out" | sed 's/^/  /'
    else printf '%s\n' "$out" | tail -12 | sed 's/^/  /'; fi
  fi
}
# Types, per service from its own directory (each calls its package `app`); the version is
# pinned here only. Services join this list as they come clean (docs: the linting plan).
MYPY_VERSION=1.18.2
for svc in discord-bot; do
  step "mypy $svc" "$svc" uvx --quiet "mypy@$MYPY_VERSION" --cache-dir=/dev/null \
    --config-file "$PROJECT/pyproject.toml" app
done
[ "$only" = mypy ] && exit $rc


# One ruff version: the one pre-commit pins.
ruff_version=$(sed -n '/ruff-pre-commit/{n;s/.*rev: v//p}' .pre-commit-config.yaml)
[ -n "$ruff_version" ] || { echo "ruff: no pinned version in .pre-commit-config.yaml"; exit 1; }
ruff() { uvx --quiet "ruff@$ruff_version" "$@"; }

py=$(ruff check --output-format concise . 2>&1 | grep -E '^[^ ].*:[0-9]+:[0-9]+:' || true)
n_py=$(printf '%s' "$py" | grep -c . || true)
if [ "$n_py" -gt 0 ]; then
  rc=1
  echo "ruff: $n_py finding(s)"
  if [ "$verbose" = 1 ]; then printf '%s\n' "$py" | sed 's/^/  /'
  else printf '%s\n' "$py" | awk '{print $2}' | sort | uniq -c | sort -rn | head -8 | sed 's/^/  /'; fi
else
  echo "ruff: clean"
fi

fmt=$(ruff format --check . 2>&1 | grep '^Would reformat' || true)
if [ -n "$fmt" ]; then
  rc=1; echo "ruff format: $(printf '%s\n' "$fmt" | grep -c .) file(s) unformatted"
  [ "$verbose" = 1 ] && printf '%s\n' "$fmt" | sed 's/^/  /'
else
  echo "ruff format: clean"
fi

step "tsc settings-ui" settings-ui npm run -s lint
step "tsc vscode-extension" vscode-extension npm run -s lint
step "go vet reasoner" discord-bot/reasoner go vet ./...

n_df=0; df_out=""
while IFS= read -r d; do
  o=$(docker run --rm -i hadolint/hadolint hadolint --no-color \
        --ignore DL3008 --ignore DL3059 --ignore DL3025 - < "$d" 2>&1) || true
  if [ -n "$o" ]; then
    n_df=$((n_df + $(printf '%s\n' "$o" | grep -c .)))
    df_out="${df_out}${d#./}\n$(printf '%s\n' "$o" | sed 's/^-:/  line /')\n"
  fi
done < <(find . -name "Dockerfile" -not -path "./cedar/*" -not -path "./.venv/*" 2>/dev/null)

if [ "$n_df" -gt 0 ]; then
  rc=1; echo "hadolint: $n_df finding(s)"
  [ "$verbose" = 1 ] && printf "$df_out" | sed 's/^/  /'
else
  echo "hadolint: clean"
fi
rust_out=$(bash "$PROJECT/scripts/lint-rust.sh" 2>&1)
rust_rc=$?
if [ "$rust_rc" -ne 0 ]; then
  rc=1
  echo "clippy: FAILED"
  if [ "$verbose" = 1 ]; then printf '%s\n' "$rust_out"
  else printf '%s\n' "$rust_out" | tail -12; fi
else
  echo "clippy: clean"
fi
policy_out=$(python "$PROJECT/scripts/container-policy.py" 2>&1)
policy_rc=$?
if [ "$policy_rc" -ne 0 ]; then
  rc=1
  echo "container-policy: FAILED"
  printf '%s\n' "$policy_out" | tail -15
else
  echo "container-policy: clean"
fi
# Semgrep, from the rules kept in security/semgrep (no network, nothing sent): the scan, then
# each project rule against its own fixture.
if [ "$verbose" = 1 ]; then step semgrep . python3 scripts/semgrep-rules.py scan -v
else step semgrep . python3 scripts/semgrep-rules.py scan; fi
step "semgrep rule tests" . python3 scripts/semgrep-rules.py test
exit $rc
