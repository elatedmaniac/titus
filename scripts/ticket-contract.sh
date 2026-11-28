#!/usr/bin/env bash
# The ticket store's contract suite against PostgreSQL (control-plane/tests/ticket_contract.rs).
#
# Starts a scratch server from the image and role script tickets-db uses, on a loopback port
# with throwaway passwords and no volume, runs the suite's ignored tests against it, and
# removes it. It never touches tickets-db. Extra arguments go to the test binary:
#
#   bash scripts/ticket-contract.sh                  # the whole suite
#   bash scripts/ticket-contract.sh an_import        # tests whose name contains "an_import"
set -euo pipefail
cd "$(dirname "$0")/.."

image=$(grep -m1 -oE 'postgres:18-bookworm@sha256:[0-9a-f]{64}' docker-compose.yml)
name="tickets-contract-$$"
export POSTGRES_DB=tickets POSTGRES_USER=tickets_owner
POSTGRES_PASSWORD=$(openssl rand -hex 16)
TICKETS_APP_PASSWORD=$(openssl rand -hex 16)
TICKETS_BACKUP_PASSWORD=$(openssl rand -hex 16)
export POSTGRES_PASSWORD TICKETS_APP_PASSWORD TICKETS_BACKUP_PASSWORD

docker run -d --rm --name "$name" -p 127.0.0.1::5432 \
  -e POSTGRES_DB -e POSTGRES_USER -e POSTGRES_PASSWORD \
  -e TICKETS_APP_PASSWORD -e TICKETS_BACKUP_PASSWORD \
  -v "$PWD/tickets/initdb:/docker-entrypoint-initdb.d:ro" \
  --tmpfs /var/lib/postgresql "$image" >/dev/null
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT

# The entrypoint runs the role script against a socket-only server and then restarts it, so
# the server is ready when it answers over TCP.
for _ in $(seq 60); do
  if docker exec "$name" pg_isready -q -h 127.0.0.1 -U tickets_owner -d tickets 2>/dev/null; then
    ready=1
    break
  fi
  sleep 1
done
if [ -z "${ready:-}" ]; then
  echo "ticket-contract: the scratch server did not start" >&2
  docker logs "$name" 2>&1 | tail -20 >&2
  exit 1
fi
port=$(docker port "$name" 5432/tcp | head -1 | sed 's/.*://')

cd control-plane
TICKETS_TEST_HOST=127.0.0.1 TICKETS_TEST_PORT="$port" \
  TICKETS_TEST_OWNER_PASSWORD="$POSTGRES_PASSWORD" \
  TICKETS_TEST_APP_PASSWORD="$TICKETS_APP_PASSWORD" \
  cargo test --locked --test ticket_contract -- --include-ignored "$@"
