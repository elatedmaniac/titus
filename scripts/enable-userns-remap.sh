#!/usr/bin/env bash
# Prepare, migrate, and verify Docker user-namespace remapping.
set -euo pipefail

PROJECT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKUP="$(ls -d "$HOME"/strands-volume-backup-* 2>/dev/null | sort | tail -1 || true)"
DAEMON=/etc/docker/daemon.json
# Declare stateful volumes and their required container owners.
VOLUMES=(
  qdrant-data qdrant-snapshots qdrant-tls docling-data agent-workspace
  link-data roster ticket-vault feed-data
)

# Numeric ownership each volume root must end up with, in CONTAINER uid space.
declare -A OWNER=(
  [qdrant-data]=10013:1000      [qdrant-snapshots]=10013:1000
  [qdrant-tls]=10013:1000       [docling-data]=10001:10001
  [agent-workspace]=10004:1000  [link-data]=10002:10002
  [roster]=10002:10002
  [ticket-vault]=10001:10001    [feed-data]=10003:10003
)
# The public CA is republished at startup; only its private source is migrated.

base() {  # the subuid base allocated to dockremap
  grep '^dockremap:' /etc/subuid 2>/dev/null | cut -d: -f2
}

case "${1:-}" in

prepare)
  echo "==> Pre-flight"
  [ -n "$BACKUP" ] || { echo "    ABORT: no volume backup found in ~/strands-volume-backup-*"; exit 1; }
  for v in "${VOLUMES[@]}"; do
    [ -f "$BACKUP/$v.tar.gz" ] || { echo "    ABORT: missing $BACKUP/$v.tar.gz"; exit 1; }
  done
  echo "    backups present in $BACKUP"
  sudo cp -a "$DAEMON" "$DAEMON.pre-userns"
  echo "    saved $DAEMON.pre-userns"

  echo "==> Adding userns-remap to $DAEMON (preserving existing keys)"
  sudo python3 - "$DAEMON" <<'PY'
import json, sys
p = sys.argv[1]
cfg = json.load(open(p))
cfg["userns-remap"] = "default"
json.dump(cfg, open(p, "w"), indent=4)
print("   ", json.dumps(cfg))
PY

  echo "==> Stopping the stack cleanly (its volumes are about to become invisible)"
  cd "$PROJECT" && docker compose --profile discord down || true

  cat <<'NOTE'

==> NOW RUN, yourself:

      sudo systemctl restart docker

    Docker creates the `dockremap` user and a subuid range on first start, then
    initialises an EMPTY storage root. `docker images` and `docker volume ls`
    will look empty. That is expected, not data loss — see rollback.

    Then:  bash scripts/enable-userns-remap.sh restore
NOTE
  ;;

restore)
  B="$(base)"; [ -n "$B" ] || { echo "ABORT: dockremap has no /etc/subuid entry — did docker restart?"; exit 1; }
  echo "==> dockremap subuid base: $B"
  docker info --format '    storage root now: {{.DockerRootDir}}'

  # Restore TLS state from backup; a replacement CA requires refreshed clients.

  echo "==> Rebuilding images into the remapped storage root"
  cd "$PROJECT" && docker compose --profile discord build

  echo "==> Restoring volumes"
  for v in "${VOLUMES[@]}"; do
    VOL="strands-agents_$v"
    docker volume create "$VOL" >/dev/null
    docker run --rm -v "$VOL":/v -v "$BACKUP":/bk:ro python:3.12.14-slim-bookworm@sha256:782412e85d0f0984994c290652577d4018aff08145c85b262bb63dc0c7522254 \
      sh -c "tar xzf /bk/$v.tar.gz --numeric-owner -C /v && chown -R ${OWNER[$v]} /v"
    printf "    restored %-22s owner %s\n" "$v" "${OWNER[$v]}"
  done

  echo "==> Bringing the stack up"
  docker compose up -d
  echo "    then: bash scripts/enable-userns-remap.sh verify"
  ;;

verify)
  B="$(base)"
  echo "==> Remap active?"
  docker info --format '    root dir: {{.DockerRootDir}}   security: {{.SecurityOptions}}'
  echo "==> Container uid -> host uid"
  for c in $(docker ps --format '{{.Names}}'); do
    CU=$(docker exec "$c" id -u 2>/dev/null) || continue
    PID=$(docker inspect "$c" --format '{{.State.Pid}}')
    HU=$(ps -o uid= -p "$PID" 2>/dev/null | tr -d ' ')
    printf "    %-16s container %-6s host %-8s %s\n" "$c" "$CU" "$HU" \
      "$([ -n "$B" ] && [ "$HU" = "$((B + CU))" ] && echo OK || echo CHECK)"
  done
  echo "==> Health"
  docker compose ps --format '    {{.Name}}\t{{.Status}}'
  ;;

rollback)
  echo "==> Reverting $DAEMON"
  sudo cp -a "$DAEMON.pre-userns" "$DAEMON"
  cd "$PROJECT" && docker compose --profile discord down || true
  cat <<'NOTE'

==> NOW RUN:  sudo systemctl restart docker

    The original storage root (/var/lib/docker) was never touched, so your
    pre-remap images and volumes return exactly as they were. Then:
        docker compose up -d
NOTE
  ;;

*)
  sed -n '2,32p' "$0"; exit 1 ;;
esac
