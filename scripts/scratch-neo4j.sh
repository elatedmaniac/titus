#!/usr/bin/env bash
# A throwaway Neo4j started the way docker-compose.yml starts congress-graph and
# offshore-graph: a certificate from the issuer image (under a throwaway CA, in throwaway
# volumes), the TLS settings read from that service's own environment in the compose file,
# the same user, helpers and no capabilities. Test harnesses source this, so what they
# exercise is the TLS-only server the stack runs.
#
#   source scripts/scratch-neo4j.sh
#   scratch_neo4j_start NAME LEAF SANS [docker run arguments...]
#   scratch_neo4j_stop NAME
#
# NAME  the container's name and the prefix of its volumes.
# LEAF  a Neo4j service in tls-issuer/leaves.conf (the image has a directory for each).
# SANS  the names clients will dial it by here, comma-separated; the first is the hostname.
# After a start, the volume NAME-pub holds the throwaway CA certificate as ca.crt, and
# SCRATCH_NEO4J_AUTH is what the server's one user, neo4j, authenticates with: random, made
# for this start.

SCRATCH_ISSUER=scratch-tls-issuer

scratch_neo4j_stop() {
  docker rm -f "$1" >/dev/null 2>&1 || true
  docker volume rm -f "$1-ca" "$1-pub" "$1-leaf" >/dev/null 2>&1 || true
  rm -rf "${SCRATCH_NEO4J_DIR:-}"
}

# The service's settings for bolt, TLS and the HTTP ports, as -e arguments: what makes the
# compose service serve TLS only is what the scratch server is started with.
scratch_neo4j_settings() {  # $1 compose file, $2 service
  python3 - "$1" "$2" <<'PY'
import re, sys
text, service = open(sys.argv[1]).read(), sys.argv[2]
block = re.search(rf"^  {re.escape(service)}:\n(.*?)(?=^  \S)", text, re.S | re.M).group(1)
for key, value in re.findall(r"^      (NEO4J_(?:server_bolt|server_https?|dbms_ssl)_\w+): (.*)$", block, re.M):
    print("-e"); print(f"{key}={value.strip().strip(chr(34))}")
PY
}

scratch_neo4j_start() {
  local name=$1 leaf=$2 sans=$3 root image settings
  shift 3
  root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  image=$(grep -m1 -oE 'neo4j:[0-9.]+-community@sha256:[0-9a-f]{64}' "$root/docker-compose.yml")
  mapfile -t settings < <(scratch_neo4j_settings "$root/docker-compose.yml" "$leaf")
  [ "${#settings[@]}" -gt 0 ] || { echo "scratch-neo4j: no TLS settings for $leaf in docker-compose.yml" >&2; return 1; }
  docker build -q -t "$SCRATCH_ISSUER" "$root/tls-issuer" >/dev/null || return 1
  SCRATCH_NEO4J_AUTH=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
  SCRATCH_NEO4J_DIR=$(mktemp -d)
  chmod 755 "$SCRATCH_NEO4J_DIR"
  echo "$leaf 7474 $sans" > "$SCRATCH_NEO4J_DIR/leaves.conf"
  docker run --rm --network none --read-only --tmpfs /tmp --user 10013:1000 --group-add 7474 \
    --cap-drop ALL --security-opt no-new-privileges:true \
    -v "$SCRATCH_NEO4J_DIR/leaves.conf:/etc/tls-issuer/leaves.conf:ro" \
    -v "$name-ca:/ca" -v "$name-pub:/pub" -v "$name-leaf:/leaf/$leaf" \
    "$SCRATCH_ISSUER" 2>"$SCRATCH_NEO4J_DIR/issuer.log" \
    || { cat "$SCRATCH_NEO4J_DIR/issuer.log" >&2; return 1; }
  docker run -d --name "$name" --hostname "${sans%%,*}" --user 7474:7474 \
    --cap-drop ALL --security-opt no-new-privileges:true \
    -v "$name-leaf:/tls:ro" -v "$name-pub:/certs:ro" -v "$root/neo4j:/neo4jconf:ro" \
    --tmpfs /data:uid=7474,gid=7474 --tmpfs /logs:uid=7474,gid=7474 \
    --tmpfs /var/lib/neo4j/run:uid=7474,gid=7474 \
    -e NEO4J_AUTH="neo4j/$SCRATCH_NEO4J_AUTH" -e NEO4J_dbms_usage__report_enabled=false \
    -e NEO4J_server_memory_heap_max__size=512M -e NEO4J_server_memory_pagecache_size=128M \
    "${settings[@]}" "$@" "$image" >/dev/null || return 1
  # Ready when the service's own healthcheck passes and a query is answered.
  for _ in $(seq 90); do
    docker exec "$name" bash /neo4jconf/healthcheck.sh 2>/dev/null \
      && echo "RETURN 1;" | docker exec -i "$name" bash /neo4jconf/cypher.sh >/dev/null 2>&1 \
      && return 0
    sleep 2
  done
  echo "scratch-neo4j: $name did not start" >&2
  docker logs "$name" 2>&1 | tail -20 >&2
  return 1
}
