#!/usr/bin/env bash
# Migrate tickets-db, or copy the SQLite ticket store into it (docs/ticket-storage-roadmap.md).
#
#   direnv exec . bash scripts/tickets-pg.sh migrate   # create or update the schema
#   direnv exec . bash scripts/tickets-pg.sh import    # copy what tickets-db does not have yet
#
# Each runs the control plane's own image once, on tickets-net, with the control plane's data
# volume and the project CA (ca-pub, to verify tickets-db) mounted read-only. migrate connects as tickets_owner, import as tickets_app; the
# passwords come from the environment direnv loads from pass. Both can be run again: the
# migration is the same statements each time, and the import starts after tickets-db's head.
set -euo pipefail
cd "$(dirname "$0")/.."

case "${1:-}" in
  migrate) command=ticket-pg-migrate secret=TICKETS_DB_PASSWORD ;;
  import) command=ticket-pg-import secret=TICKETS_APP_PASSWORD ;;
  *)
    echo "usage: tickets-pg.sh migrate|import" >&2
    exit 2
    ;;
esac
if [ -z "${!secret:-}" ]; then
  echo "tickets-pg: $secret is not set; run under direnv" >&2
  exit 1
fi

project=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' tickets-db)
image=$(docker inspect -f '{{.Config.Image}}' "${project}-data-broker-1")
# Named and labelled so its output is findable in Loki (container, role). The durable record
# is the row each command adds to ticket_operations.
exec docker run --rm --name "tickets-pg-$1" --label strands.role=tickets-admin --network "${project}_tickets-net" -e "$secret" \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  -v "${project}_rag-tenants:/data/docling:ro" -v "${project}_ca-pub:/certs:ro" \
  "$image" "$command"
