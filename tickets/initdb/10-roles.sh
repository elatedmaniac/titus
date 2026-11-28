#!/bin/bash
# First start only (an empty volume). Three roles, least privilege each:
#   tickets_owner   POSTGRES_USER. Owns the schema and runs migrations; nothing else uses it.
#   tickets_app     the control plane. Table privileges are granted by the schema migration,
#                   table by table: it may INSERT and SELECT events, never UPDATE or DELETE them.
#   tickets_backup  read-only, for the nightly dump.
# docs/ticket-storage-roadmap.md describes the store.
set -euo pipefail
: "${TICKETS_APP_PASSWORD:?set TICKETS_APP_PASSWORD in pass}"
: "${TICKETS_BACKUP_PASSWORD:?set TICKETS_BACKUP_PASSWORD in pass}"
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v app_pw="$TICKETS_APP_PASSWORD" -v backup_pw="$TICKETS_BACKUP_PASSWORD" <<'SQL'
CREATE ROLE tickets_app LOGIN PASSWORD :'app_pw';
CREATE ROLE tickets_backup LOGIN PASSWORD :'backup_pw';
CREATE SCHEMA IF NOT EXISTS tickets AUTHORIZATION CURRENT_USER;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA tickets TO tickets_app, tickets_backup;
ALTER ROLE tickets_app SET search_path = tickets;
ALTER ROLE tickets_backup SET search_path = tickets;
-- The dump role reads everything the owner creates, and can never write.
ALTER DEFAULT PRIVILEGES IN SCHEMA tickets GRANT SELECT ON TABLES TO tickets_backup;
ALTER DEFAULT PRIVILEGES IN SCHEMA tickets GRANT SELECT ON SEQUENCES TO tickets_backup;
ALTER ROLE tickets_backup SET default_transaction_read_only = on;
-- A request that runs away is cut, not queued behind.
ALTER ROLE tickets_app SET statement_timeout = '30s';
ALTER ROLE tickets_app SET idle_in_transaction_session_timeout = '60s';
SQL
