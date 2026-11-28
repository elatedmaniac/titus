#!/bin/bash
# cypher-shell inside congress-graph or offshore-graph, over verified TLS (docs/encryption.md):
#
#   echo "MATCH (n) RETURN count(n);" | docker exec -i congress-graph bash /neo4jconf/cypher.sh
#
# Bolt answers only over TLS, and cypher-shell, like every client, must check who answers.
# Java reads its trusted CAs from a keystore, not a PEM file, so the published CA certificate
# is put into one for this run; it holds that certificate and nothing else, so no other CA is
# trusted. The server is dialled by this container's own name, which is the name in its
# certificate (localhost is not). The keystore's password protects nothing: the file holds
# one public certificate.
set -euo pipefail
ca=/certs/ca.crt
[ -r "$ca" ] || { echo "cypher.sh: $ca is not readable; the graph mounts ca-pub there" >&2; exit 1; }
[ -n "${NEO4J_AUTH:-}" ] || { echo "cypher.sh: NEO4J_AUTH is not set; run this inside the graph's container" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
keytool -importcert -noprompt -alias project-ca -file "$ca" \
  -keystore "$work/ca.p12" -storetype PKCS12 -storepass changeit >/dev/null 2>&1 \
  || { echo "cypher.sh: could not read $ca as a certificate" >&2; exit 1; }
export JAVA_OPTS="-Djavax.net.ssl.trustStore=$work/ca.p12 -Djavax.net.ssl.trustStoreType=PKCS12 -Djavax.net.ssl.trustStorePassword=changeit"
NEO4J_USERNAME=neo4j NEO4J_PASSWORD="${NEO4J_AUTH#neo4j/}" \
  cypher-shell -a "bolt+s://$(hostname):7687" "$@"
