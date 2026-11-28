#!/usr/bin/env bash
# commit-msg hook: refuse a message that carries a Claude session link. Those links are a
# privacy and data-leakage concern in a pushed repo. Argument: the message file.
set -euo pipefail
if grep -Eiq 'claude\.ai/(code/)?session|^[[:space:]]*Claude-Session:' "$1"; then
  echo "commit message contains a Claude session link or Claude-Session trailer; remove it" >&2
  exit 1
fi
