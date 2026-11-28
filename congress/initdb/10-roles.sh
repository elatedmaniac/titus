#!/bin/bash
# First start only (an empty volume): the bot's read-only role. The sync job connects as
# POSTGRES_USER, which owns the congress schema it creates.
set -euo pipefail
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v reader_pw="$CONGRESS_READER_PASSWORD" <<'SQL'
CREATE ROLE congress_reader LOGIN PASSWORD :'reader_pw';
CREATE SCHEMA IF NOT EXISTS congress AUTHORIZATION CURRENT_USER;
GRANT USAGE ON SCHEMA congress TO congress_reader;
ALTER DEFAULT PRIVILEGES IN SCHEMA congress GRANT SELECT ON TABLES TO congress_reader;
ALTER ROLE congress_reader SET default_transaction_read_only = on;
ALTER ROLE congress_reader SET statement_timeout = '5s';
SQL
