#!/bin/bash
# Nightly custom-format dump of congress-db into the congress-db-backup volume, the newest seven kept. The graph is
# not backed up: congress-sync rebuilds it from the store. Restore (congress/README.md):
#   pg_restore -h congress-db -U congress_sync -d congress --clean --if-exists /var/lib/postgresql/backups/<file>
set -uo pipefail
DIR=/var/lib/postgresql/backups
mkdir -p "$DIR"
export PGPASSWORD="$CONGRESS_DB_PASSWORD"
# The server is verified against the project CA or not dumped at all: docker-compose.yml sets
# both, and a container started without them stops here instead of falling back to libpq's
# default, which encrypts without checking who answered.
[ "${PGSSLMODE:-}" = verify-full ] && [ -r "${PGSSLROOTCERT:-}" ] || {
  echo "backup: PGSSLMODE must be verify-full and PGSSLROOTCERT a readable CA certificate" >&2
  exit 1
}
while true; do
  now=$(date -u +%Y%m%dT%H%M%SZ)
  if pg_dump -h congress-db -U congress_sync -d congress -Fc -f "$DIR/congress-$now.dump.partial"; then
    mv "$DIR/congress-$now.dump.partial" "$DIR/congress-$now.dump"
    echo "backup ok congress-$now.dump $(stat -c %s "$DIR/congress-$now.dump") bytes"
    ls -1t $DIR/congress-*.dump | tail -n +8 | xargs -r rm -f
  else
    rm -f "$DIR/congress-$now.dump.partial"
    echo "backup FAILED at $now"
  fi
  # 03:30 UTC, before the daily loads.
  sleep $(( ( $(date -u -d 'tomorrow 03:30' +%s) - $(date -u +%s) ) % 86400 + 60 ))
done
