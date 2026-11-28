#!/bin/bash
# Entrypoint of tickets-db and congress-db: start PostgreSQL serving TLS only
# (docs/encryption.md), then hand over to the image's own entrypoint with the command given.
#
# The settings are command-line arguments, not lines in the data directory, so they apply to
# a data directory initialised before this file existed exactly as to a new one, and removing
# this entrypoint restores the server that directory describes.
#
# PostgreSQL refuses a key file its own user does not own. The issuer cannot create a file
# owned by another user (it holds no capability), so /tls/key.pem is owned by the issuer and
# readable by this server's group; it is copied here into memory (/run/pgtls, a tmpfs only
# this user can enter) as a file this user owns.
set -euo pipefail
[ -r /tls/cert.pem ] && [ -r /tls/key.pem ] || {
  echo "tls-start: no readable /tls/cert.pem and /tls/key.pem; tls-issuer writes them before this service starts" >&2
  exit 1
}
[ "${1:-}" = postgres ] || { echo "tls-start: the command must start with 'postgres'" >&2; exit 1; }
install -m 0600 /tls/key.pem /run/pgtls/key.pem
install -m 0644 /tls/cert.pem /run/pgtls/cert.pem
exec docker-entrypoint.sh "$@" \
  -c ssl=on \
  -c ssl_cert_file=/run/pgtls/cert.pem \
  -c ssl_key_file=/run/pgtls/key.pem \
  -c ssl_min_protocol_version=TLSv1.3 \
  -c hba_file=/pgconf/pg_hba.conf
