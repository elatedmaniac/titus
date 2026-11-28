#!/usr/bin/env bash
# Scan for credentials without printing their values: the index (the commit hook), every
# commit (history), or the files of a clean checkout (checkout: what CI runs; on a working
# machine it would also read ignored files such as .env).
set -euo pipefail
root=$(git rev-parse --show-toplevel)
mode=${1:-staged}
case "$mode" in
  staged) scan=(git --pre-commit --staged) ;;
  history) scan=(git --log-opts=--all) ;;
  checkout) scan=(dir .) ;;
  *) echo 'Usage: bash scripts/check-secrets.sh [staged|history|checkout]' >&2; exit 2 ;;
esac
exec docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges \
  --env GIT_CONFIG_COUNT=1 --env GIT_CONFIG_KEY_0=safe.directory \
  --env GIT_CONFIG_VALUE_0=/repo \
  --volume "$root:/repo:ro" --workdir /repo \
  zricethezav/gitleaks:v8.24.2@sha256:b5918eb91b8d2473cec722f066abb4352e4ffdc4ec9f4283ec143aba9ec9ebc4 \
  "${scan[@]}" --config /repo/.gitleaks.toml --redact=100 --no-banner --verbose
