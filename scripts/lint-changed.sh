#!/usr/bin/env bash
# Lint one changed file and report a bounded number of findings.
set -uo pipefail

MAX=5
PROJECT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Wrap hook findings in the editor notification format.
as_json=0
if [ "${1:-}" = "--hook" ]; then as_json=1; shift; fi

f="${1:-}"
# Accept the documented relative-path CLI form as well as hook absolute paths.
[ -z "$f" ] || f=$(realpath -m -- "$f")
[ -n "$f" ] && [ -f "$f" ] || exit 0
case "$f" in "$PROJECT"/*) ;; *) exit 0 ;; esac                       # ours only
case "$f" in *"/cedar/"*|*"/cedar-examples/"*|*"/.venv/"*) exit 0 ;; esac

rel="${f#"$PROJECT"/}"

emit() {  # $1=tool  $2=raw output
  [ -n "$2" ] || return 0
  local n body
  n=$(printf '%s\n' "$2" | grep -c .)
  body="$(printf '%s %s — %s finding(s)\n' "$1" "$rel" "$n")"
  body="$body$(printf '%s\n' "$2" | head -"$MAX" | sed "s|$PROJECT/||; s|^-:|  line |; s|^|  |" | cut -c1-110)"
  [ "$n" -gt "$MAX" ] && body="$body
  … +$((n - MAX)) more (run: bash scripts/lint.sh)"

  if [ "$as_json" = 1 ]; then
    # Encode linter output as a JSON string.
    printf '%s' "$body" | jq -Rs '{hookSpecificOutput:{hookEventName:"PostToolUse",additionalContext:.}}'
  else
    printf '%s\n' "$body"
  fi
  return 0
}

# Container policy is a blocking manual gate; hooks carry the same findings.
case "$rel" in
  *Dockerfile|*.dockerfile|*compose*.yml|*compose*.yaml|*.sh|security/container-policy/*|scripts/container-policy.py)
    policy_out=$(python "$PROJECT/scripts/container-policy.py" 2>&1)
    policy_status=$?
    if [ "$policy_status" -ne 0 ]; then
      emit container-policy "$policy_out"
      [ "$as_json" = 1 ] || exit "$policy_status"
    fi
    ;;
esac

case "$f" in
  *.rs|*/Cargo.toml|*/Cargo.lock)
    out=$(bash "$PROJECT/scripts/lint-rust.sh" "$f" 2>&1)
    status=$?
    if [ "$status" -ne 0 ]; then
      emit clippy "$out"
      # Hooks deliver diagnostic context; the manual command also fails closed.
      [ "$as_json" = 1 ] || exit "$status"
    fi
    ;;
  *.py)
    # Run Ruff with the project configuration.
    out="$(cd "$PROJECT" && uvx --quiet "ruff@$(sed -n '/ruff-pre-commit/{n;s/.*rev: v//p}' .pre-commit-config.yaml)" check --output-format concise "$f" 2>&1 \
           | grep -vE '^(All checks passed|Found |\[\*\])' )" || true
    emit ruff "$out"
    ;;
  *Dockerfile|*.dockerfile)
    # Use the cached linter image and the repository warning exclusions.
    out="$(docker run --rm -i hadolint/hadolint hadolint --no-color \
             --ignore DL3008 --ignore DL3059 --ignore DL3025 - < "$f" 2>&1)" || true
    emit hadolint "$out"
    ;;
esac
exit 0
