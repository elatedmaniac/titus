#!/bin/sh
# Provision TLS material, then execute Qdrant's entrypoint.
set -eu

TLS_DIR=/qdrant/tls
PUB_DIR=/certs
CA_DAYS="${QDRANT_TLS_CA_DAYS:-3650}"
LEAF_DAYS="${QDRANT_TLS_LEAF_DAYS:-397}"   # the CA/Browser Forum maximum; nothing here enforces it, but it is a sane ceiling
RENEW_DAYS="${QDRANT_TLS_RENEW_DAYS:-30}"

# Collect the server's DNS names.
NAMES="localhost qdrant qdrant-rag $(hostname)"
# Collect all current container IP addresses.
IPS="127.0.0.1 $(hostname -i 2>/dev/null || echo)"

# Deduplicate and sort subject alternative names.
uniq_words() { printf '%s\n' "$@" | awk 'NF && !seen[$0]++'; }

san=""
n=0
for h in $(uniq_words $NAMES ${QDRANT_TLS_EXTRA_SANS:-}); do
    case "$h" in *[!a-zA-Z0-9.-]*|"") continue ;; esac
    n=$((n + 1)); san="${san}DNS.${n} = ${h}
"
done
i=0
for a in $(uniq_words $IPS); do
    case "$a" in *[!0-9.:]*|"") continue ;; esac
    i=$((i + 1)); san="${san}IP.${i} = ${a}
"
done

# Record the normalized certificate identity.
WANT_SANS=$(printf '%s' "$san" | sed 's/^[A-Z]*\.[0-9]* = //' | sort | tr '\n' ' ')

log() { echo "qdrant-tls: $*" >&2; }
CA_SUBJECT="/C=US/ST=State/L=City/O=StrandsAgents/CN=StrandsAgentsCA"

# ── the CA: once, and only once ──────────────────────────────────────────────
if [ ! -f "$TLS_DIR/ca.key" ] || [ ! -f "$TLS_DIR/ca.crt" ]; then
    log "no CA in $TLS_DIR — minting one (${CA_DAYS}d). Every verifier must be"
    log "recreated to pick it up, and the host bundle re-exported:"
    log "    bash scripts/ca-export.sh"
    # A service key the server must read unattended at start: there is no one to type a
    # passphrase. The key file is mode 0600 on a volume only this container mounts.
    # nosemgrep: trailofbits.generic.openssl-insecure-flags.openssl-insecure-flags
    openssl req -x509 -newkey rsa:4096 -nodes -sha256 -days "$CA_DAYS" \
        -keyout "$TLS_DIR/ca.key" -out "$TLS_DIR/ca.crt" \
        -subj "$CA_SUBJECT" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -addext "subjectKeyIdentifier=hash" >/dev/null 2>&1
    chmod 600 "$TLS_DIR/ca.key"
fi

# ── an older CA certificate without keyUsage ─────────────────────────────────
# Strict X.509 verification, the default in Python 3.13 and later, refuses a CA certificate
# that does not state keyCertSign. Certificates minted before this script set the extension
# lack it. The certificate is re-issued from the SAME key, with the same subject and the
# same expiry, so every server certificate already signed by this CA stays valid; only the
# public ca.crt changes, and verifiers pick it up when they restart.
if ! openssl x509 -in "$TLS_DIR/ca.crt" -noout -ext keyUsage 2>/dev/null | grep -q 'Certificate Sign'; then
    # Only a certificate that is still valid is re-issued, and only for the time it had
    # left. An expired CA, or an expiry this script cannot read, is never given a new life:
    # that needs a new key, minted deliberately (remove ca.key and ca.crt).
    end=$(openssl x509 -in "$TLS_DIR/ca.crt" -noout -enddate | cut -d= -f2)
    end_s=$(date -d "$end" +%s 2>/dev/null || echo "")
    case "$end_s" in '' | *[!0-9]*) left=0 ;; *) left=$(( (end_s - $(date +%s)) / 86400 )) ;; esac
    if [ "$left" -le 0 ]; then
        log "the CA certificate lacks keyUsage and is expired or its expiry is unreadable;"
        log "not re-issuing it. Strict clients will refuse it until a new CA is minted."
    elif openssl req -x509 -new -key "$TLS_DIR/ca.key" -sha256 -days "$left" \
            -subj "$CA_SUBJECT" \
            -addext "basicConstraints=critical,CA:TRUE" \
            -addext "keyUsage=critical,keyCertSign,cRLSign" \
            -addext "subjectKeyIdentifier=hash" \
            -out "$TLS_DIR/ca.crt.new" >/dev/null 2>&1 \
       && { [ ! -f "$TLS_DIR/cert.pem" ] \
            || openssl verify -x509_strict -CAfile "$TLS_DIR/ca.crt.new" "$TLS_DIR/cert.pem" >/dev/null 2>&1; }; then
        mv "$TLS_DIR/ca.crt.new" "$TLS_DIR/ca.crt"
        log "re-issued the CA certificate with keyUsage from the existing key (${left}d left)."
        log "Restart every verifier and re-export the host bundle: bash scripts/ca-export.sh"
    else
        rm -f "$TLS_DIR/ca.crt.new"
        log "could not re-issue the CA certificate with keyUsage; strict clients will refuse it"
    fi
fi

# ── the leaf: whenever it stops describing this container ────────────────────
reason=""
if [ ! -f "$TLS_DIR/cert.pem" ] || [ ! -f "$TLS_DIR/key.pem" ]; then
    reason="no server certificate"
elif [ "$(cat "$TLS_DIR/.sans" 2>/dev/null || echo)" != "$WANT_SANS" ]; then
    # Regenerate the leaf certificate when its SAN set changes.
    reason="SAN set changed (want: $WANT_SANS)"
elif ! openssl x509 -in "$TLS_DIR/cert.pem" -noout -checkend $((RENEW_DAYS * 86400)) >/dev/null 2>&1; then
    reason="expires within ${RENEW_DAYS}d ($(openssl x509 -in "$TLS_DIR/cert.pem" -noout -enddate | cut -d= -f2))"
elif ! openssl verify -CAfile "$TLS_DIR/ca.crt" "$TLS_DIR/cert.pem" >/dev/null 2>&1; then
    # Regenerate the leaf certificate if CA verification fails.
    reason="not signed by the CA in $TLS_DIR (the CA was replaced)"
fi

if [ -n "$reason" ]; then
    log "issuing a server certificate: $reason"
    cat > "$TLS_DIR/openssl.cnf" <<EOF
[req]
distinguished_name = dn
prompt = no
[dn]
C = US
ST = State
L = City
O = StrandsAgents
CN = qdrant
[v3]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt
[alt]
$san
EOF
    # A service key the server must read unattended at start: there is no one to type a
    # passphrase. The key file is mode 0600 on a volume only this container mounts.
    # nosemgrep: trailofbits.generic.openssl-insecure-flags.openssl-insecure-flags
    openssl req -new -newkey rsa:2048 -nodes \
        -keyout "$TLS_DIR/key.pem.new" -out "$TLS_DIR/server.csr" \
        -config "$TLS_DIR/openssl.cnf" >/dev/null 2>&1
    openssl x509 -req -in "$TLS_DIR/server.csr" -days "$LEAF_DAYS" -sha256 \
        -CA "$TLS_DIR/ca.crt" -CAkey "$TLS_DIR/ca.key" -CAcreateserial \
        -extfile "$TLS_DIR/openssl.cnf" -extensions v3 \
        -out "$TLS_DIR/cert.pem.new" >/dev/null 2>&1
    # Publish the key and certificate after both are created.
    chmod 600 "$TLS_DIR/key.pem.new"
    mv "$TLS_DIR/cert.pem.new" "$TLS_DIR/cert.pem"
    mv "$TLS_DIR/key.pem.new" "$TLS_DIR/key.pem"
    rm -f "$TLS_DIR/server.csr"
    printf '%s' "$WANT_SANS" > "$TLS_DIR/.sans"
fi

# Copy the public CA certificate on every startup.
if ! cmp -s "$TLS_DIR/ca.crt" "$PUB_DIR/ca.crt" 2>/dev/null; then
    cp "$TLS_DIR/ca.crt" "$PUB_DIR/ca.crt.new" && mv "$PUB_DIR/ca.crt.new" "$PUB_DIR/ca.crt"
    chmod 644 "$PUB_DIR/ca.crt"
    log "published ca.crt to $PUB_DIR"
fi

log "serving $(openssl x509 -in "$TLS_DIR/cert.pem" -noout -enddate | cut -d= -f2) — SANs: $WANT_SANS"

# Replace the wrapper process with the configured command.
[ "$#" -gt 0 ] || set -- ./entrypoint.sh
exec "$@"
