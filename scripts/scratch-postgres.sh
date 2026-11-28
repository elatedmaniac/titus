#!/usr/bin/env bash
# A throwaway PostgreSQL started the way docker-compose.yml starts tickets-db and congress-db:
# a certificate from the issuer image (under a throwaway CA, in throwaway volumes), the same
# entrypoint and client authentication file (postgres/), the same user and no capabilities.
# Test harnesses source this, so what they exercise is the TLS-only server the stack runs.
#
#   source scripts/scratch-postgres.sh
#   scratch_postgres_start NAME LEAF SANS [docker run arguments...]
#   scratch_postgres_stop NAME
#
# NAME  the container's name and the prefix of its volumes.
# LEAF  a name in tls-issuer/leaves.conf (the image has a directory for each).
# SANS  the names clients will dial it by here, comma-separated.
# After a start, SCRATCH_CA is a host file holding the throwaway CA certificate, and the
# volume NAME-pub holds it as ca.crt for clients that run in containers.

SCRATCH_ISSUER=scratch-tls-issuer

scratch_postgres_stop() {
  docker rm -f "$1" >/dev/null 2>&1 || true
  docker volume rm -f "$1-ca" "$1-pub" "$1-leaf" >/dev/null 2>&1 || true
  rm -rf "${SCRATCH_DIR:-}"
}

scratch_postgres_start() {
  local name=$1 leaf=$2 sans=$3 root image
  shift 3
  root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  image=$(grep -m1 -oE 'postgres:18-bookworm@sha256:[0-9a-f]{64}' "$root/docker-compose.yml")
  docker build -q -t "$SCRATCH_ISSUER" "$root/tls-issuer" >/dev/null || return 1
  SCRATCH_DIR=$(mktemp -d)
  chmod 755 "$SCRATCH_DIR"
  echo "$leaf 999 $sans" > "$SCRATCH_DIR/leaves.conf"
  docker run --rm --network none --read-only --tmpfs /tmp --user 10013:1000 --group-add 999 \
    --cap-drop ALL --security-opt no-new-privileges:true \
    -v "$SCRATCH_DIR/leaves.conf:/etc/tls-issuer/leaves.conf:ro" \
    -v "$name-ca:/ca" -v "$name-pub:/pub" -v "$name-leaf:/leaf/$leaf" \
    "$SCRATCH_ISSUER" 2>"$SCRATCH_DIR/issuer.log" \
    || { cat "$SCRATCH_DIR/issuer.log" >&2; return 1; }
  SCRATCH_CA="$SCRATCH_DIR/ca.crt"
  docker run --rm --network none -v "$name-pub:/pub:ro" --entrypoint cat "$SCRATCH_ISSUER" \
    /pub/ca.crt > "$SCRATCH_CA" || return 1
  docker run -d --name "$name" --user 999:999 --cap-drop ALL --security-opt no-new-privileges:true \
    -v "$root/postgres:/pgconf:ro" -v "$name-leaf:/tls:ro" \
    --tmpfs /var/lib/postgresql:uid=999,gid=999 --tmpfs /var/run/postgresql:uid=999,gid=999 \
    --tmpfs /run/pgtls:uid=999,gid=999,mode=0700 \
    --entrypoint /bin/bash "$@" "$image" /pgconf/tls-start.sh postgres >/dev/null || return 1
  # The image's entrypoint runs the first-start scripts against a socket-only server and then
  # restarts it, so the server is ready when it answers over TCP.
  for _ in $(seq 60); do
    docker exec "$name" pg_isready -q -h 127.0.0.1 2>/dev/null && return 0
    sleep 1
  done
  echo "scratch-postgres: $name did not start" >&2
  docker logs "$name" 2>&1 | tail -20 >&2
  return 1
}
