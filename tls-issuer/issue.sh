#!/bin/sh
# The project's certificate issuer (docs/encryption.md). Runs once, before the services that
# serve TLS, and exits:
#
#   /ca            the CA key and certificate. Created once, in an empty volume, and never
#                  replaced: anything else that is not a matching key and certificate stops
#                  the run.
#   /pub           the public CA certificate, for every verifier (the ca-pub volume).
#   /leaf/<name>   one server certificate and key per line of leaves.conf.
#
# A leaf is issued again when it is missing, when its names differ from leaves.conf, when it
# expires within the renewal window, or when this CA did not sign it. A second run with
# nothing to do writes nothing. A leaf is derived state and is replaced freely; the CA is not.
set -eu

CA_DIR=/ca
PUB_DIR=/pub
LEAF_ROOT=/leaf
LEAVES=/etc/tls-issuer/leaves.conf
CA_DAYS="${TLS_CA_DAYS:-3650}"
LEAF_DAYS="${TLS_LEAF_DAYS:-397}"   # the CA/Browser Forum maximum; nothing here enforces it, but it is a sane ceiling
RENEW_DAYS="${TLS_RENEW_DAYS:-30}"
CA_SUBJECT="/C=US/ST=State/L=City/O=StrandsAgents/CN=StrandsAgentsCA"

log() { echo "tls-issuer: $*" >&2; }
die() { log "REFUSING: $*"; exit 1; }
public_of_key() { openssl pkey -in "$1" -pubout 2>/dev/null; }
public_of_cert() { openssl x509 -in "$1" -noout -pubkey 2>/dev/null; }
expiry() { openssl x509 -in "$1" -noout -enddate | cut -d= -f2; }

for days in "$CA_DAYS" "$LEAF_DAYS" "$RENEW_DAYS"; do
    case "$days" in '' | *[!0-9]*) die "TLS_CA_DAYS, TLS_LEAF_DAYS and TLS_RENEW_DAYS are whole days" ;; esac
done
[ "$RENEW_DAYS" -lt "$LEAF_DAYS" ] || die "the renewal window ($RENEW_DAYS d) must be shorter than a leaf's life ($LEAF_DAYS d)"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
umask 077

# ── the CA: once, and only once ──────────────────────────────────────────────
[ -d "$CA_DIR" ] || die "$CA_DIR is not mounted"
if [ ! -e "$CA_DIR/ca.key" ] && [ ! -e "$CA_DIR/ca.crt" ]; then
    # Minting is for an empty volume only. Files without a CA are a half-restored or foreign
    # volume: a new CA there would silently orphan whatever certificates they belong to.
    [ -z "$(ls -A "$CA_DIR")" ] || die "$CA_DIR holds files but no ca.key and ca.crt; restore the CA or empty the volume"
    log "no CA in $CA_DIR: minting one (${CA_DAYS}d). Every verifier must be recreated to"
    log "pick it up, and the host bundle re-exported: bash scripts/ca-export.sh"
    # A CA key the issuer must read unattended: there is no one to type a passphrase. The
    # key file is mode 0600 on a volume only this container mounts.
    # nosemgrep: trailofbits.generic.openssl-insecure-flags.openssl-insecure-flags
    openssl req -x509 -newkey rsa:4096 -nodes -sha256 -days "$CA_DAYS" \
        -keyout "$CA_DIR/ca.key.new" -out "$CA_DIR/ca.crt.new" \
        -subj "$CA_SUBJECT" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -addext "subjectKeyIdentifier=hash" >/dev/null 2>&1 || die "could not mint a CA"
    chmod 600 "$CA_DIR/ca.key.new"
    chmod 644 "$CA_DIR/ca.crt.new"
    mv "$CA_DIR/ca.key.new" "$CA_DIR/ca.key"
    mv "$CA_DIR/ca.crt.new" "$CA_DIR/ca.crt"
fi
[ -f "$CA_DIR/ca.key" ] && [ -f "$CA_DIR/ca.crt" ] \
    || die "$CA_DIR holds only one of ca.key and ca.crt; restore the missing one (a new CA is minted only in an empty volume)"
ca_public=$(public_of_cert "$CA_DIR/ca.crt") && [ -n "$ca_public" ] || die "$CA_DIR/ca.crt is not a readable certificate"
[ "$(public_of_key "$CA_DIR/ca.key")" = "$ca_public" ] || die "$CA_DIR/ca.key is not the key of $CA_DIR/ca.crt"
openssl x509 -in "$CA_DIR/ca.crt" -noout -ext basicConstraints 2>/dev/null | grep -q 'CA:TRUE' \
    || die "$CA_DIR/ca.crt is not a CA certificate"
openssl x509 -in "$CA_DIR/ca.crt" -noout -checkend 0 >/dev/null 2>&1 \
    || die "the CA certificate expired on $(expiry "$CA_DIR/ca.crt"); a new CA is a deliberate act (docs/encryption.md)"

# ── an older CA certificate without keyUsage ─────────────────────────────────
# Strict X.509 verification, the default in Python 3.13 and later, refuses a CA certificate
# that does not state keyCertSign. Certificates minted before the extension was set lack it.
# The certificate is re-issued from the SAME key, with the same subject and the same expiry,
# so every server certificate already signed by this CA stays valid; only the public ca.crt
# changes, and verifiers pick it up when they restart.
if ! openssl x509 -in "$CA_DIR/ca.crt" -noout -ext keyUsage 2>/dev/null | grep -q 'Certificate Sign'; then
    end_s=$(date -d "$(expiry "$CA_DIR/ca.crt")" +%s 2>/dev/null || echo "")
    case "$end_s" in '' | *[!0-9]*) left=0 ;; *) left=$(( (end_s - $(date +%s)) / 86400 )) ;; esac
    reissued=""
    if [ "$left" -gt 0 ] && openssl req -x509 -new -key "$CA_DIR/ca.key" -sha256 -days "$left" \
            -subj "$CA_SUBJECT" \
            -addext "basicConstraints=critical,CA:TRUE" \
            -addext "keyUsage=critical,keyCertSign,cRLSign" \
            -addext "subjectKeyIdentifier=hash" \
            -out "$WORK/ca.crt" >/dev/null 2>&1; then
        reissued=yes
        # Every leaf this CA already signed must verify under the new certificate.
        for old in "$LEAF_ROOT"/*/cert.pem "$CA_DIR/cert.pem"; do
            [ -f "$old" ] || continue
            openssl verify -CAfile "$CA_DIR/ca.crt" "$old" >/dev/null 2>&1 || continue
            openssl verify -x509_strict -CAfile "$WORK/ca.crt" "$old" >/dev/null 2>&1 || reissued=""
        done
    fi
    if [ -n "$reissued" ]; then
        chmod 644 "$WORK/ca.crt"
        cp "$WORK/ca.crt" "$CA_DIR/ca.crt.new" && mv "$CA_DIR/ca.crt.new" "$CA_DIR/ca.crt"
        log "re-issued the CA certificate with keyUsage from the existing key (${left}d left)."
        log "Restart every verifier and re-export the host bundle: bash scripts/ca-export.sh"
    else
        log "the CA certificate lacks keyUsage and could not be re-issued (${left}d left);"
        log "strict clients will refuse it until a new CA is minted deliberately."
    fi
fi
openssl x509 -in "$CA_DIR/ca.crt" -noout -checkend $((LEAF_DAYS * 86400)) >/dev/null 2>&1 \
    || log "WARNING: the CA certificate expires on $(expiry "$CA_DIR/ca.crt"), before a leaf issued today would"

# ── the public certificate, for verifiers ────────────────────────────────────
[ -d "$PUB_DIR" ] || die "$PUB_DIR is not mounted"
if ! cmp -s "$CA_DIR/ca.crt" "$PUB_DIR/ca.crt" 2>/dev/null; then
    cp "$CA_DIR/ca.crt" "$PUB_DIR/ca.crt.new"
    chmod 644 "$PUB_DIR/ca.crt.new"
    mv "$PUB_DIR/ca.crt.new" "$PUB_DIR/ca.crt"
    log "published ca.crt to $PUB_DIR"
fi

# ── the leaves ───────────────────────────────────────────────────────────────
# "DNS:a IP:1.2.3.4 " in sorted order: the form both leaves.conf and a certificate reduce to.
wanted_names() {
    for san in $(printf '%s' "$1" | tr ',' ' '); do
        case "$san" in
            *[!0-9.]*) echo "DNS:$san" ;;
            *) echo "IP:$san" ;;
        esac
    done | sort -u | tr '\n' ' '
}
names_of_cert() {
    openssl x509 -in "$1" -noout -ext subjectAltName 2>/dev/null | sed 1d | tr ',' '\n' \
        | sed 's/^ *//; s/^IP Address:/IP:/' | sort -u | tr '\n' ' '
}

leaf() {
    name=$1 gid=$2 sans=$3
    dir="$LEAF_ROOT/$name"
    want=$(wanted_names "$sans")
    [ -d "$dir" ] || die "$dir does not exist: the image was built from another leaves.conf"
    [ -O "$dir" ] && [ -w "$dir" ] \
        || die "$dir is not the issuer's to write: the tls-$name volume must be mounted there, and first by the issuer"
    for found in "$dir"/* "$dir"/.[!.]*; do
        [ -e "$found" ] || continue
        case "${found##*/}" in
            cert.pem | key.pem | cert.pem.new | key.pem.new) ;;
            *) die "$found is not something the issuer wrote" ;;
        esac
    done

    reason=""
    if [ ! -f "$dir/cert.pem" ] || [ ! -f "$dir/key.pem" ]; then
        reason="no certificate yet"
    elif [ "$(public_of_key "$dir/key.pem")" != "$(public_of_cert "$dir/cert.pem")" ]; then
        reason="the key and the certificate do not belong together"
    elif [ "$(names_of_cert "$dir/cert.pem")" != "$want" ]; then
        reason="its names changed (want: $want)"
    elif ! openssl x509 -in "$dir/cert.pem" -noout -checkend $((RENEW_DAYS * 86400)) >/dev/null 2>&1; then
        reason="it expires within ${RENEW_DAYS}d ($(expiry "$dir/cert.pem"))"
    elif ! openssl verify -CAfile "$CA_DIR/ca.crt" "$dir/cert.pem" >/dev/null 2>&1; then
        reason="the CA in $CA_DIR did not sign it"
    fi

    if [ -n "$reason" ]; then
        log "$name: issuing a certificate: $reason"
        {
            printf '[req]\ndistinguished_name = dn\nprompt = no\n'
            printf '[dn]\nC = US\nST = State\nL = City\nO = StrandsAgents\nCN = %s\n' "$name"
            printf '[v3]\nbasicConstraints = critical, CA:FALSE\n'
            printf 'keyUsage = critical, digitalSignature, keyEncipherment\n'
            printf 'extendedKeyUsage = serverAuth\n'
            printf 'subjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid\n'
            printf 'subjectAltName = %s\n' "$(printf '%s' "$want" | sed 's/ $//; s/ /, /g')"
        } > "$WORK/leaf.cnf"
        rm -f "$dir/key.pem.new" "$dir/cert.pem.new"
        # A service key the server must read unattended at start: there is no one to type a
        # passphrase. The file is mode 0640 for the service's group, on a volume only the
        # issuer and that service mount.
        # nosemgrep: trailofbits.generic.openssl-insecure-flags.openssl-insecure-flags
        openssl req -new -newkey rsa:2048 -nodes \
            -keyout "$dir/key.pem.new" -out "$WORK/leaf.csr" \
            -config "$WORK/leaf.cnf" >/dev/null 2>&1 || die "$name: could not create a key"
        # A random serial: nothing is written beside the CA key on an ordinary run.
        openssl x509 -req -in "$WORK/leaf.csr" -days "$LEAF_DAYS" -sha256 \
            -CA "$CA_DIR/ca.crt" -CAkey "$CA_DIR/ca.key" -set_serial "0x01$(openssl rand -hex 15)" \
            -extfile "$WORK/leaf.cnf" -extensions v3 \
            -out "$dir/cert.pem.new" >/dev/null 2>&1 || die "$name: could not sign the certificate"
        openssl verify -x509_strict -CAfile "$CA_DIR/ca.crt" "$dir/cert.pem.new" >/dev/null 2>&1 \
            || die "$name: the new certificate does not verify under the CA"
        [ "$(names_of_cert "$dir/cert.pem.new")" = "$want" ] || die "$name: the new certificate does not carry $want"
        # Access first, then the names servers read: the certificate, then the key.
        chgrp "$gid" "$dir/key.pem.new" "$dir/cert.pem.new" \
            || die "$name: cannot give the files to group $gid; the issuer needs it in group_add"
        chmod 640 "$dir/key.pem.new"
        chmod 644 "$dir/cert.pem.new"
        mv "$dir/cert.pem.new" "$dir/cert.pem"
        mv "$dir/key.pem.new" "$dir/key.pem"
    fi

    # The directory: the service's group may list and read, nobody else.
    if [ "$(stat -c '%g %a' "$dir")" != "$gid 750" ]; then
        chgrp "$gid" "$dir" || die "$name: cannot give $dir to group $gid; the issuer needs it in group_add"
        chmod 750 "$dir"
    fi
    [ "$(stat -c '%g %a' "$dir/key.pem")" = "$gid 640" ] || die "$name: $dir/key.pem is not group $gid mode 640"
    log "$name: valid until $(expiry "$dir/cert.pem"): $want"
}

[ -f "$LEAVES" ] || die "$LEAVES is missing"
seen=" "
count=0
while read -r name gid sans extra; do
    case "$name" in '' | '#'*) continue ;; esac
    [ -z "$extra" ] || die "leaves.conf: $name has more than three fields"
    case "$name" in *[!a-z0-9-]*) die "leaves.conf: '$name' is not a service name" ;; esac
    case "$gid" in '' | 0 | *[!0-9]*) die "leaves.conf: $name needs a numeric, non-root gid" ;; esac
    case "$sans" in '' | *[!a-z0-9.,-]* | ,* | *, | *,,*) die "leaves.conf: $name needs comma-separated DNS names or IPv4 addresses" ;; esac
    case "$seen" in *" $name "*) die "leaves.conf: $name is listed twice" ;; esac
    seen="$seen$name "
    leaf "$name" "$gid" "$sans"
    count=$((count + 1))
done < "$LEAVES"
[ "$count" -gt 0 ] || die "leaves.conf names no service"
log "done: $count certificates under the CA valid until $(expiry "$CA_DIR/ca.crt")"
