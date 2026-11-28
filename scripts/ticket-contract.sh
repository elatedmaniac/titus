#!/usr/bin/env bash
# The ticket store's contract suite against PostgreSQL (control-plane/tests/ticket_contract.rs).
#
# Starts a scratch server the way tickets-db is started (scripts/scratch-postgres.sh: the same
# image, role script, TLS-only entrypoint and client authentication file, under a throwaway
# CA), on a loopback port with throwaway passwords and no volume, runs the suite's ignored
# tests against it, and removes it. It never touches tickets-db. The suite connects as the
# control plane does: TLS, verifying the server against the CA. Extra arguments go to the
# test binary:
#
#   bash scripts/ticket-contract.sh                  # the whole suite
#   bash scripts/ticket-contract.sh an_import        # tests whose name contains "an_import"
set -euo pipefail
cd "$(dirname "$0")/.."

name="tickets-contract-$$"
export POSTGRES_DB=tickets POSTGRES_USER=tickets_owner
POSTGRES_PASSWORD=$(openssl rand -hex 16)
TICKETS_APP_PASSWORD=$(openssl rand -hex 16)
TICKETS_BACKUP_PASSWORD=$(openssl rand -hex 16)
export POSTGRES_PASSWORD TICKETS_APP_PASSWORD TICKETS_BACKUP_PASSWORD

# shellcheck source=scripts/scratch-postgres.sh
source scripts/scratch-postgres.sh
trap 'scratch_postgres_stop "$name"' EXIT
# The certificate names 127.0.0.1 and not localhost: the suite dials both, and must be
# refused by the second.
scratch_postgres_start "$name" tickets-db tickets-db,127.0.0.1 -p 127.0.0.1::5432 \
  -e POSTGRES_DB -e POSTGRES_USER -e POSTGRES_PASSWORD \
  -e TICKETS_APP_PASSWORD -e TICKETS_BACKUP_PASSWORD \
  -v "$PWD/tickets/initdb:/docker-entrypoint-initdb.d:ro"
port=$(docker port "$name" 5432/tcp | head -1 | sed 's/.*://')
# A CA that signed nothing here: the suite must refuse the server under it.
# Its key goes to /dev/null: nothing is ever signed with it, so there is no key to protect.
# nosemgrep: trailofbits.generic.openssl-insecure-flags.openssl-insecure-flags
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=another CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" \
  -keyout /dev/null -out "$SCRATCH_DIR/other-ca.crt" 2>/dev/null

cd control-plane
TICKETS_TEST_HOST=127.0.0.1 TICKETS_TEST_PORT="$port" \
  TICKETS_TEST_OWNER_PASSWORD="$POSTGRES_PASSWORD" \
  TICKETS_TEST_APP_PASSWORD="$TICKETS_APP_PASSWORD" \
  TICKETS_TEST_CA="$SCRATCH_CA" TICKETS_TEST_OTHER_CA="$SCRATCH_DIR/other-ca.crt" \
  TICKETS_TEST_UNNAMED_HOST=localhost \
  cargo test --locked --test ticket_contract -- --include-ignored "$@"
