#!/bin/sh
# Run a Joern script in the pinned image. usage: scripts/run.sh script.sc param=value ...
# The repo is mounted read-only at /repo; everything Joern writes lands in security/joern/out.
set -eu
IMG=ghcr.io/joernio/joern@sha256:fc4ff30b2e315be6a78c27ceb76048bd7c72721c75bccb993231d58cba716b65
ROOT=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
OUT=$ROOT/security/joern/out
mkdir -p "$OUT"
script=$1; shift
params=""
for p in "$@"; do params="$params --param $p"; done
docker run --rm -v "$ROOT":/repo:ro -v "$OUT":/out -v "$ROOT/security/joern/scripts":/scripts:ro -w /out \
  -e JAVA_OPTS="-Xmx6g" "$IMG" joern --script "/scripts/$script" $params 2>&1 \
  | grep -v "jline\|dumb terminal\|^Oct \|^$"
