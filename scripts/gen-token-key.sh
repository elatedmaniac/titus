#!/usr/bin/env bash
# Generate the Ed25519 signing keypair and print it to stdout.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; cd "$HERE"

IMAGE=strands-data-broker
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  echo "error: $IMAGE is not built. Run: docker compose --profile discord build data-broker" >&2
  exit 1
fi

# The control plane generates the seed natively; nothing is read from stdin.
docker run --rm --network none "$IMAGE" gen-token-key
