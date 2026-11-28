#!/usr/bin/env bash
# Read the rag MCP credential from pass and emit its authorization header as JSON.
set -euo pipefail

entry="${1:-strands/RAG_MCP_TOKEN}"

if ! command -v pass >/dev/null 2>&1; then
  echo "mcp-headers: 'pass' not installed — cannot read $entry" >&2
  exit 1
fi

# head -n1: `pass` stores the secret on the first line and allows notes below it.
if ! token=$(pass show "$entry" 2>/dev/null | head -n1); then
  echo "mcp-headers: could not read $entry. If the GPG agent is locked, run" >&2
  echo "  pass show $entry" >&2
  echo "once in a terminal to unlock it — this helper has a 10s timeout and" >&2
  echo "cannot answer a passphrase prompt." >&2
  exit 1
fi

if [ -z "$token" ]; then
  echo "mcp-headers: $entry is empty. Generate one with:" >&2
  echo "  pass generate $entry 48" >&2
  exit 1
fi

# Escape the credential for JSON output.
token=${token//\\/\\\\}
token=${token//\"/\\\"}

printf '{"Authorization":"Bearer %s"}\n' "$token"
