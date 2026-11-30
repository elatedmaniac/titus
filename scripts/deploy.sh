#!/usr/bin/env bash
# Deploy compose services, one at a time, each through the same gates in the same order:
#
#   build -> scan -> boot suites -> start -> verdict
#
# A step that fails stops the deploy before the next one, so a service is started only from an
# image with no fixable HIGH or CRITICAL vulnerability (scripts/test.sh scan; what is accepted,
# and until when, is in .trivyignore.yaml) that has passed its own boot suites.
#
#   bash scripts/deploy.sh docling-ingest discord-bot
#
# The worker image (ds-kernel) is never started here: the control plane launches it for each
# session. Its suites and scan run on a separate tag first, so a failing build never replaces
# the image live sessions are started from.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
[ "$#" -gt 0 ] || { echo 'usage: bash scripts/deploy.sh <compose service>...' >&2; exit 2; }

compose() { direnv exec . docker compose --profile discord --profile build "$@"; }
step() { printf '== %s: %s\n' "$1" "$2"; }
# The name scripts/test.sh boot knows a service by, when its image carries boot suites.
boot_target() {
  case $1 in
    docling-ingest) echo docling ;;
    discord-bot | rag-mcp | binary-analysis | file-vault) echo "$1" ;;
  esac
}

for svc in "$@"; do
  if [ "$svc" = ds-kernel ]; then
    step "$svc" 'boot suites (builds the :boot tag)'; bash scripts/test.sh boot ds-kernel
    step "$svc" scan; bash scripts/test.sh scan strands-agents-ds-kernel:boot
    step "$svc" 'build the image sessions start from'; compose build ds-kernel
    continue
  fi
  step "$svc" build; compose build "$svc"
  step "$svc" scan; bash scripts/test.sh scan "$svc"
  target=$(boot_target "$svc")
  if [ -n "$target" ]; then step "$svc" 'boot suites'; bash scripts/test.sh boot "$target"; fi
  step "$svc" start; compose up -d "$svc"
done
step all verdict; bash scripts/test.sh status
