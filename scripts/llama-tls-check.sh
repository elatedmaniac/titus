#!/usr/bin/env bash
# What the inference server does on the wire, tried against the real thing: the llama-cpp
# image started the way docker-compose.yml starts it (same user, read-only root, no
# capabilities, its certificate from the issuer image under a throwaway CA), on an internal
# throwaway network, without a GPU and with a model you name. Nothing of the running stack is
# touched: every container, volume and network is named llama-tls-check-<pid>-* and removed
# at exit.
#
#   bash scripts/llama-tls-check.sh MODEL.gguf
#
# MODEL.gguf  any GGUF the server can load on a CPU; a megabyte-sized one is enough, since
#             no completion is asked for (for example tinyllamas/stories260K.gguf from
#             huggingface.co/ggml-org/models).
# LLAMA_IMAGE, ISSUER_IMAGE  the images to try; the default is what `docker compose build
#             llama-cpp tls-issuer` tags.
#
# Checked: a verified TLS 1.3 request is answered; TLS 1.2, plaintext, another CA and
# another name are refused; the API key is still asked for inside TLS; the image's own
# healthcheck passes; Prometheus, with the repository's scrape configuration, scrapes it;
# and a server without its certificate does not start. The gateway's client is not here:
# its refusals are the `backend_tls` tests of broker-authn/src/inference.rs.
set -euo pipefail

model=${1:?usage: bash scripts/llama-tls-check.sh MODEL.gguf}
[ -f "$model" ] || { echo "no such file: $model" >&2; exit 2; }
model=$(realpath "$model")
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
project=${COMPOSE_PROJECT_NAME:-strands-agents}
llama=${LLAMA_IMAGE:-$project-llama-cpp}
issuer=${ISSUER_IMAGE:-$project-tls-issuer}
prometheus=$(sed -n 's/^    image: \(prom\/prometheus:.*\)$/\1/p' "$root/docker-compose.yml")
[ -n "$prometheus" ] || { echo "docker-compose.yml names no prom/prometheus image" >&2; exit 2; }

p=llama-tls-check-$$
key=check-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
failed=0

cleanup() {
  docker rm -f "$p-server" "$p-bare" "$p-prometheus" >/dev/null 2>&1 || true
  docker volume ls -q --filter "name=^$p-" | xargs -r docker volume rm -f >/dev/null 2>&1 || true
  docker network rm "$p-net" >/dev/null 2>&1 || true
}
trap cleanup EXIT

pass() { printf '  pass  %s\n' "$1"; }
fail() { printf '  FAIL  %s\n' "$1"; failed=1; }
# expect DESCRIPTION WANTED-EXIT COMMAND...: the command's exit status is the check.
expect() {
  local what=$1 want=$2 got=0
  shift 2
  "$@" >/dev/null 2>&1 || got=$?
  if { [ "$want" = 0 ] && [ "$got" = 0 ]; } || { [ "$want" != 0 ] && [ "$got" != 0 ]; }; then
    pass "$what"
  else
    fail "$what (exit $got)"
  fi
}

# ── certificates: the issuer image, a throwaway CA, every leaf of leaves.conf ──
leaves=()
groups=()
while read -r name gid _; do
  leaves+=(-v "$p-leaf-$name:/leaf/$name")
  groups+=(--group-add "$gid")
done < <(grep -vE '^[[:space:]]*(#|$)' "$root/tls-issuer/leaves.conf")
issue() {  # $1: the volume that holds the CA
  docker run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL \
    "${groups[@]}" -v "$1:/ca" -v "$p-pub-${1##*-}:/pub" "${leaves[@]}" "$issuer" >/dev/null 2>&1
}
issue "$p-ca-own" || { echo "the issuer image $issuer did not issue" >&2; exit 2; }
# A second CA that signed nothing the server holds: what a client trusting it must refuse.
other=$(docker volume create "$p-ca-other")
docker run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL \
  -v "$other:/ca" -v "$p-pub-other:/pub" --tmpfs /leaf:uid=10013,gid=1000 \
  --entrypoint /bin/sh "$issuer" -c '
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
      -subj "/CN=another CA" -addext "basicConstraints=critical,CA:TRUE" \
      -keyout /tmp/ca.key -out /pub/ca.crt' >/dev/null 2>&1

# ── the server, as the compose file runs it, minus the GPU ───────────────────
docker network create --internal "$p-net" >/dev/null
server=(--network "$p-net" --user 10010:1000 --read-only --cap-drop ALL
  --security-opt no-new-privileges:true --tmpfs /tmp:size=64m,mode=1777
  -v "$model:/model/check.gguf:ro" -v "$p-pub-own:/certs:ro"
  -e "LLAMA_API_KEY=$key" -e LLAMA_MODEL=/model/check.gguf -e LLAMA_NGL=0 -e LLAMA_CTX=512
  # An unquantised KV cache: the image's q8_0 default does not fit a very small model's heads.
  -e LLAMA_CACHE_K=f16 -e LLAMA_CACHE_V=f16)
docker run -d --name "$p-server" --network-alias llama-cpp "${server[@]}" \
  -v "$p-leaf-llama-cpp:/tls:ro" "$llama" >/dev/null
for _ in $(seq 60); do
  docker logs "$p-server" 2>&1 | grep -q 'listening on' && break
  [ "$(docker inspect -f '{{.State.Running}}' "$p-server")" = true ] || break
  sleep 1
done
echo "server: $(docker logs "$p-server" 2>&1 | grep -o 'listening on .*' || echo 'did not start')"
docker logs "$p-server" 2>&1 | grep -q 'listening on https://' \
  || { docker logs "$p-server" 2>&1 | tail -20 >&2; exit 1; }

# A client on the server's network: OpenSSL from the issuer image, given one CA.
client() {  # $1: own|other, $2: a shell command
  docker run --rm --network "$p-net" --read-only --tmpfs /tmp --cap-drop ALL \
    -v "$p-pub-$1:/certs:ro" -e "KEY=$key" --entrypoint /bin/bash "$issuer" -c "$2"
}
# A request over TLS; succeeds when the first line of the answer carries the wanted status.
request() {  # $1 CA, $2 status, $3 path, $4... s_client arguments
  local ca=$1 status=$2 path=$3
  shift 3
  client "$ca" "printf 'GET $path HTTP/1.0\r\nHost: llama-cpp\r\n%s\r\n' \"\$AUTH\" \
    | openssl s_client -connect llama-cpp:8000 -CAfile /certs/ca.crt -verify_return_error \
        -quiet $* 2>/dev/null | head -n 1 | grep -q ' $status '"
}
verified="-verify_hostname llama-cpp"

AUTH='' expect "TLS 1.3, certificate and name verified: /health answers 200" 0 \
  request own 200 /health -tls1_3 "$verified"
expect "TLS 1.2 is refused" 1 request own 200 /health -tls1_2 "$verified"
expect "a client trusting another CA refuses the server" 1 request other 200 /health "$verified"
expect "a client dialling it by another name refuses the server" 1 \
  request own 200 /health -verify_hostname some-other-service
expect "plaintext HTTP gets no answer" 1 client own \
  "exec 3<>/dev/tcp/llama-cpp/8000; printf 'GET /health HTTP/1.0\r\n\r\n' >&3; timeout 5 head -c 12 <&3 | grep -q HTTP"
expect "inside TLS, /v1/models without the API key answers 401" 0 \
  request own 401 /v1/models "$verified"
expect "inside TLS, /v1/models with the API key answers 200" 0 client own \
  "printf 'GET /v1/models HTTP/1.0\r\nHost: llama-cpp\r\nAuthorization: Bearer %s\r\n\r\n' \"\$KEY\" \
    | openssl s_client -connect llama-cpp:8000 -CAfile /certs/ca.crt -verify_return_error \
        $verified -quiet 2>/dev/null | head -n 1 | grep -q ' 200 '"
expect "the image's healthcheck (/launch health) passes" 0 docker exec "$p-server" /launch health

# ── Prometheus, with the repository's scrape configuration ───────────────────
docker run -d --name "$p-prometheus" --network "$p-net" --cap-drop ALL \
  -v "$root/monitoring/prometheus/prometheus.yml:/etc/prometheus/prometheus.yml:ro" \
  -v "$p-pub-own:/certs:ro" --tmpfs /run/prom:uid=65534,gid=65534,mode=0700 \
  --tmpfs /prometheus:uid=65534,gid=65534 -e "VLLM_API_KEY=$key" \
  -e DASHBOARD_URL=https://dashboard.invalid --entrypoint /bin/sh "$prometheus" -c '
    umask 077; printf "%s" "$VLLM_API_KEY" > /run/prom/llamacpp.key
    exec /bin/prometheus --config.file=/etc/prometheus/prometheus.yml --storage.tsdb.path=/prometheus' \
  >/dev/null
scraped() {
  # nosemgrep: trailofbits.generic.wget-unencrypted-url.wget-unencrypted-url
  docker exec "$p-prometheus" wget -qO- 'http://127.0.0.1:9090/api/v1/query?query=up{job="llama-cpp"}' \
    2>/dev/null | grep -q '"value":\[[0-9.]*,"1"\]'
}
up=1
for _ in $(seq 45); do
  if scraped; then up=0; break; fi
  sleep 1
done
expect "Prometheus scrapes it with monitoring/prometheus/prometheus.yml (up == 1)" 0 test "$up" = 0

# ── no certificate, no server ────────────────────────────────────────────────
docker volume create "$p-empty" >/dev/null
docker run -d --name "$p-bare" "${server[@]}" -v "$p-empty:/tls:ro" "$llama" >/dev/null
bare=$(docker wait "$p-bare")
expect "without its certificate the server exits instead of serving" 0 test "$bare" != 0
docker logs "$p-bare" 2>&1 | grep -q 'there is no plaintext start' \
  || fail "the launcher did not say why it refused"

[ "$failed" = 0 ] && echo "llama-tls-check: all checks passed" || echo "llama-tls-check: FAILED"
exit "$failed"
