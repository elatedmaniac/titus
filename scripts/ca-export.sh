#!/usr/bin/env bash
# Export the public project CA certificate for host clients.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; cd "$HERE"

# Read the public CA from its volume, including when Qdrant is stopped.
if [ -z "${CA_VOLUME:-}" ]; then
  project=$(docker compose config --format json 2>/dev/null \
            | python3 -c 'import json,sys; print(json.load(sys.stdin).get("name",""))' 2>/dev/null || true)
  CA_VOLUME="${project:-strands-agents}_ca-pub"
fi
VOLUME="$CA_VOLUME"
BUSYBOX=busybox@sha256:f85340bf132ae937d2c2a763b8335c9bab35d6e8293f70f606b9c6178d84f42b
CERTIFI=~/.local/share/uv/tools/mcp-server-qdrant/lib/python3.12/site-packages/certifi/cacert.pem

if ! docker volume inspect "$VOLUME" >/dev/null 2>&1; then
  echo "error: no volume '$VOLUME'. qdrant creates and populates it on its first start:" >&2
  echo "    docker compose up -d qdrant" >&2
  echo "  (override the name with CA_VOLUME=... if this project is not 'strands-agents')" >&2
  exit 1
fi

mkdir -p certs
if ! docker run --rm -v "$VOLUME":/c:ro "$BUSYBOX" cat /c/ca.crt > certs/ca.crt.new 2>/dev/null \
   || ! grep -q 'BEGIN CERTIFICATE' certs/ca.crt.new; then
  rm -f certs/ca.crt.new
  echo "error: '$VOLUME' holds no ca.crt yet. Start qdrant once so it mints one:" >&2
  echo "    docker compose up -d qdrant && docker compose logs qdrant | grep qdrant-tls" >&2
  exit 1
fi

# Report certificate changes only.
if cmp -s certs/ca.crt.new certs/ca.crt 2>/dev/null; then
  rm -f certs/ca.crt.new
  echo "certs/ca.crt is already current ($(openssl x509 -in certs/ca.crt -noout -enddate | cut -d= -f2))"
else
  mv certs/ca.crt.new certs/ca.crt
  echo "wrote certs/ca.crt — CA CHANGED. Recreate the verifiers so they trust it:"
  echo "    docker compose up -d --force-recreate docling-ingest prometheus"
  echo "  and re-append it to the MCP server's bundle:  bash scripts/ca-export.sh --certifi"
fi
openssl x509 -in certs/ca.crt -noout -subject -enddate | sed 's/^/  /'

if [ "${1:-}" = "--certifi" ]; then
  if [ ! -f "$CERTIFI" ]; then
    echo "error: no certifi bundle at $CERTIFI — is mcp-server-qdrant installed?" >&2
    exit 1
  fi
  # Replace the installed certificate rather than appending it.
  CA_PEM="$PWD/certs/ca.crt" python3 - "$CERTIFI" <<'PY'
import os, re, sys
from pathlib import Path

bundle = Path(sys.argv[1])
ours = Path(os.environ["CA_PEM"]).read_text().strip() + "\n"
text = bundle.read_text()
blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----\n?", text, re.S)

# Identify project certificates by their subject.
import subprocess
def subject(pem):
    r = subprocess.run(["openssl", "x509", "-noout", "-subject"],
                       input=pem, capture_output=True, text=True)
    return r.stdout.strip()

keep, dropped = [], 0
for b in blocks:
    if "O = StrandsAgents" in subject(b) or "O=StrandsAgents" in subject(b):
        dropped += 1
    else:
        keep.append(b if b.endswith("\n") else b + "\n")

bundle.write_text("".join(keep) + ours)
print(f"  bundle: {len(blocks)} roots -> {len(keep)} public + 1 ours "
      f"({dropped} stale StrandsAgents root(s) removed)")
PY
  echo "  the qdrant MCP server now trusts exactly this CA"
fi
