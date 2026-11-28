#!/bin/bash
# Nightly custom-format dump of tickets-db into the tickets-db-backup volume, the newest seven
# kept. Turn bodies can be erased on request, so their rows are left out of the dump: a dump
# that held them would keep an erased turn for a week. The event log keeps each turn's digest.
# Restore into an empty database (docs/ticket-storage-roadmap.md):
#   pg_restore -h tickets-db -U tickets_owner -d tickets --clean --if-exists /var/lib/postgresql/backups/<file>
set -uo pipefail
DIR=/var/lib/postgresql/backups
mkdir -p "$DIR"
export PGPASSWORD="$TICKETS_BACKUP_PASSWORD"
# The server is verified against the project CA or not dumped at all: docker-compose.yml sets
# both, and a container started without them stops here instead of falling back to libpq's
# default, which encrypts without checking who answered.
[ "${PGSSLMODE:-}" = verify-full ] && [ -r "${PGSSLROOTCERT:-}" ] || {
  echo "backup: PGSSLMODE must be verify-full and PGSSLROOTCERT a readable CA certificate" >&2
  exit 1
}
while true; do
  now=$(date -u +%Y%m%dT%H%M%SZ)
  if pg_dump -h tickets-db -U tickets_backup -d tickets -n tickets -Fc \
       --exclude-table-data='tickets.turns' -f "$DIR/tickets-$now.dump.partial"; then
    mv "$DIR/tickets-$now.dump.partial" "$DIR/tickets-$now.dump"
    echo "backup ok tickets-$now.dump $(stat -c %s "$DIR/tickets-$now.dump") bytes"
    ls -1t $DIR/tickets-*.dump | tail -n +8 | xargs -r rm -f
  else
    rm -f "$DIR/tickets-$now.dump.partial"
    echo "backup FAILED at $now"
  fi
  # 03:45 UTC, after the congress dump.
  sleep $(( ( $(date -u -d 'tomorrow 03:45' +%s) - $(date -u +%s) ) % 86400 + 60 ))
done
