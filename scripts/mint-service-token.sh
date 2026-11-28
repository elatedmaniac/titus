#!/usr/bin/env bash
# Mint a scoped identity token using the control-plane image.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; cd "$HERE"

SUB="${1:-}"; AUD="${2:-}"; TTL="${3:-900}"
if [ -z "$SUB" ] || [ -z "$AUD" ]; then
  echo "usage: $0 <email> <audience> [ttl-seconds]" >&2
  echo "  audiences: docling-ingest | ds-kernel | discord-link" >&2
  exit 2
fi
if [ -z "${LINK_TOKEN_SIGNING_KEY:-}" ] && [ -z "${LINK_TOKEN_SIGNING_KEYS:-}" ]; then
  echo "error: LINK_TOKEN_SIGNING_KEY is not set." >&2
  echo "  direnv should export it from pass. Generate a pair with scripts/gen-token-key.sh." >&2
  exit 1
fi

# The signer reads only the seed(s) and the optional MINT_SVC claim; no service
# configuration, storage or network is needed to mint.
docker run --rm --network none \
  -e LINK_TOKEN_SIGNING_KEY -e LINK_TOKEN_SIGNING_KEYS \
  -e MINT_SVC="${MINT_SVC:-}" \
  strands-data-broker mint-token "$SUB" "$AUD" "$TTL"
