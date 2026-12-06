#!/usr/bin/env bash
# Run cross-service checks and container test tiers.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; cd "$HERE"
rc=0
run() {  # $1 label, rest = command; prints only the summary line unless it fails
  local label=$1; shift
  local out; out="$("$@" 2>&1)"; local r=$?
  local summary; summary=$(printf '%s\n' "$out" | grep -E "passed," | tail -1)
  if [ $r -eq 0 ] && [ -n "$summary" ]; then printf '  %-14s %s\n' "$label" "$summary"
  else printf '  %-14s FAILED\n' "$label"; printf '%s\n' "$out" | grep -E "FAIL|Traceback|Error|error|refus" | head -12 | sed 's/^/      /'; rc=1; fi
}
# Every linter, one line each (scripts/lint.sh); its findings are the output.
lint() { bash scripts/lint.sh | sed 's/^/  /'; [ "${PIPESTATUS[0]}" -eq 0 ] || rc=1; }
running() { [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = "true" ]; }
DOCLING_IMAGE="strands-agents-docling-ingest:${INGEST_DEVICE:-cpu}"

# Run the image boot suite without network access and with a timeout.
boot_one() {  # $1 service
  local svc=$1 image mounts=()
  case $svc in
    discord-bot)  image=strands-agents-discord-bot
                  mounts+=(-v "$PWD/monitoring/grafana/dashboards:/dashboards:ro"
                           -v "$PWD/monitoring/alloy/config.alloy:/collector/config.alloy:ro") ;;
    docling)      image=$DOCLING_IMAGE ;;
    rag-mcp)      image=strands-agents-rag-mcp ;;
    # Its own tag: strands-agents-ds-kernel itself is what the control plane launches for live
    # sessions, so the suite build must not replace it. Built here because nothing else does.
    ds-kernel)    image=strands-agents-ds-kernel:boot
                  docker build -q --build-context shared-security=shared/security --build-context shared-http=shared \
                    --build-arg DS_UID=10004 --build-arg DS_GID=1000 -t "$image" ds-kernel >/dev/null || return 1 ;;
    binary-analysis) image=strands-agents-binary-analysis ;;
    file-vault)   image=strands-agents-file-vault ;;
    *) echo "unknown service: $svc"; return 2 ;;
  esac
  if [ "${SELFTEST_DEV:-}" = 1 ]; then
    # Ask the image where its site-packages is: the Python minor version moves with the base.
    local site; site=$(docker run --rm --network none --entrypoint python "$image" \
      -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])') || return 1
    mounts+=(-v "$PWD/$svc/tests:/app/tests:ro" -v "$PWD/shared/selftest.py:/app/app/selftest.py:ro"
             -v "$PWD/shared/_check.py:$site/_check.py:ro")
  fi
  # PROPERTY_EXAMPLES=<n>: the property suites try n random inputs each (docs/linting.md).
  timeout -k 15 900 docker run --rm --network none "${mounts[@]}" -e PROPERTY_EXAMPLES --entrypoint python "$image" -m tests.boot
}
# The image a compose service runs, or the argument itself when it already names an image.
image_of() {
  docker image inspect "$1" >/dev/null 2>&1 && { echo "$1"; return; }
  docker compose --profile discord --profile build --profile test config --format json 2>/dev/null \
    | python3 -c 'import json,sys; c=json.load(sys.stdin); s=c["services"][sys.argv[1]]
print(s.get("image") or c["name"] + "-" + sys.argv[1])  # compose names an image it builds itself' "$1" 2>/dev/null
}
# Fail on a HIGH or CRITICAL vulnerability with a fixed version in a built image.
scan_one() {  # $1 compose service or image
  local image; image=$(image_of "$1")
  [ -n "$image" ] || { echo "  scan:$1 no such compose service or image"; rc=1; return; }
  bash scripts/check-dockerfiles.sh image "$image" | sed 's/^/  /'
  [ "${PIPESTATUS[0]}" -eq 0 ] || rc=1
}
boot_all() { for s in discord-bot docling rag-mcp ds-kernel binary-analysis file-vault; do run "boot:$s" boot_one "$s"; done; }

# Read each service health verdict.
STATUS_PY=$(cat <<'EOS'
import json, sys
c = sys.argv[1]
d = json.load(sys.stdin)
b = d.get("selftest") or {}
l = d.get("selftest_live")
line = "  %-18s %-10s boot %s (%s passed, %s failed, mode=%s)" % (
    c, d.get("status", "?"), b.get("status", "?"), b.get("passed", 0), b.get("failed", 0), b.get("mode", "?"))
if b.get("flaky"):
    line += "  FLAKY: " + ",".join(b["flaky"])
if l is not None:
    line += "   live %s (%s passed, %s failed)" % (l.get("status", "?"), l.get("passed", 0), l.get("failed", 0))
    for name, st in (l.get("suites") or {}).items():
        if not st.get("ok"):
            line += "\n%22slive FAIL %s" % ("", name)
    if l.get("error"):
        line += "\n%22s%s" % ("", l["error"])
print(line)
EOS
)
FILE_PY=$(cat <<'EOS'
import json, sys
c = sys.argv[1]
try:
    b = json.load(open("/tmp/selftest/status.json"))
except Exception as e:
    print("  %-18s NO STATUS FILE (%s) -- boot suites did not record" % (c, e.__class__.__name__)); sys.exit()
ok = b.get("status") in ("ok", "off") or b.get("mode") == "warn"
print("  %-18s %-10s boot %s (%s passed, %s failed, mode=%s)" % (
    c, "healthy" if ok else "unhealthy", b["status"], b["passed"], b["failed"], b["mode"]))
if b.get("flaky"):
    print("  %-18s FLAKY (passed only on retry): %s" % ("", ",".join(b["flaky"])))
EOS
)
status() {
  local c port
  for c in docling-ingest:8090 docling-test:8090 binary-analysis:8130 file-vault:8140; do
    port=${c#*:}; c=${c%%:*}
    running "$c" || continue
    docker exec "$c" python -c 'import urllib.request,sys;print(urllib.request.urlopen(sys.argv[1],timeout=10).read().decode())' "http://localhost:$port/healthz" 2>/dev/null | python3 -c "$STATUS_PY" "$c" 2>/dev/null \
      || printf '  %-18s UNHEALTHY (no /healthz answer)\n' "$c"
  done
  # The control plane has no interpreter: read its identity and DS verdicts from its network namespace.
  if running strands-agents-data-broker-1; then
    # Both listeners answer over TLS only (docs/encryption.md): they are verified against the
    # CA volume the control plane itself mounts.
    local ca; ca=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/certs"}}{{.Name}}{{end}}{{end}}' strands-agents-data-broker-1)
    for url in https://127.0.0.1:8110 https://127.0.0.1:8100; do
      docker run --rm --network container:strands-agents-data-broker-1 -v "$ca:/certs:ro" --entrypoint python strands-agents-discord-bot \
        -c 'import ssl,sys,urllib.request
context=None
if sys.argv[1].startswith("https://"):
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); context.minimum_version=ssl.TLSVersion.TLSv1_3
    context.load_verify_locations("/certs/ca.crt")
print(urllib.request.urlopen(sys.argv[1],timeout=10,context=context).read().decode())' "$url/healthz" 2>/dev/null \
        | python3 -c "$STATUS_PY" "control-plane:${url##*:}" 2>/dev/null \
        || printf '  %-18s UNHEALTHY (no /healthz answer)\n' "control-plane:${url##*:}"
    done
  fi
  for c in discord-bot rag-mcp; do
    running "$c" || continue
    docker exec "$c" python -c "$FILE_PY" "$c"
  done
}

# Start isolated live-test services and wait for their health verdicts.
T_ADMIN="X-Auth-Email: boss@example.com"   # docling-test honours the header: no Access verification there
corpus_purge() {
  running docling-test || return 0
  docker exec docling-test curl -sf -o /dev/null -X POST -H "$T_ADMIN" http://localhost:8090/admin/reconcile || true
  for id in $(docker exec docling-test curl -sf -H "$T_ADMIN" "http://localhost:8090/documents?limit=500" \
              | python3 -c 'import json,sys;[print(d["doc_id"]) for d in json.load(sys.stdin)["documents"]]' 2>/dev/null); do
    docker exec docling-test curl -sf -o /dev/null -X DELETE -H "$T_ADMIN" "http://localhost:8090/documents/$id"
  done
}
live_up() {  # $@ services
  # Recreate rather than reuse: the live suite runs at START, so a container
  # left over from a previous run would report that run's verdict.
  docker compose --profile test rm -sf "$@" >/dev/null 2>&1
  local out; out=$(docker compose --profile test up -d --wait --wait-timeout "${LIVE_WAIT:-900}" "$@" 2>&1) && return 0
  # Show compose's own words first: a container that never STARTED has no log
  # lines, and "did not become healthy" would send the reader to the wrong place.
  printf '%s\n' "$out" | grep -viE 'warning|Creating|Created|Starting|Started|Waiting' | sed 's/^/      /'
  local s; for s in "$@"; do
    echo "  --- $s: last log lines"; docker logs --tail 25 "$s" 2>&1 | sed 's/^/      /'
  done
  return 1
}
live_down() {
  corpus_purge
  docker compose --profile test rm -sf docling-test >/dev/null 2>&1
  # Drop the test collection to release its allocated storage.
  if [ -n "${QDRANT_API_KEY:-}" ]; then
    curl -sS --max-time 20 --cacert certs/ca.crt -H "api-key: $QDRANT_API_KEY" \
         -o /dev/null -X DELETE "https://127.0.0.1:6333/collections/test-research-docs" \
      || echo "  note: could not drop test-research-docs (it will be reused, not leaked)"
  fi
}
live() {  # [service]
  local want=${1:-all} svcs=()
  case $want in
    all)          svcs=(docling-test) ;;
    docling)      svcs=(docling-test) ;;
    *) echo "unknown live target: $want"; return 2 ;;
  esac
  local ok=0; live_up "${svcs[@]}" || ok=1
  # IFS is changed inside the $( ) subshell only, to join the names with |.
  # nosemgrep: bash.lang.security.ifs-tampering.ifs-tampering
  status | grep -E "$(IFS='|'; echo "${svcs[*]}")"
  return $ok
}

# Mint harness tokens for the selected acting identity.
_first_operator=$(printf '%s\n' "${PRINCIPALS:-}" | awk '
  { sub(/#.*/, ""); if (NF == 0) next; t = (NF >= 2 ? tolower($2) : "reader");
    if (t == "operator" || t == "admin") { print tolower($1); exit } }')
ACTING="${ACTING:-${DS_TEST_ACTING_USER:-${_first_operator:-${ADMIN_USER:-}}}}"
mint() { bash "$HERE/scripts/mint-service-token.sh" "$1" "$2" "${3:-1800}" 2>/dev/null; }
agent_tokens() {  # {"docling-ingest": jwt, "ds-kernel": jwt} for ACTING
  [ -n "${LINK_TOKEN_SIGNING_KEY:-}" ] && [ -n "$ACTING" ] || { echo "{}"; return; }
  local d k; d=$(mint "$ACTING" docling-ingest) || return; k=$(mint "$ACTING" ds-kernel) || return
  printf '{"docling-ingest":"%s","ds-kernel":"%s"}' "$d" "$k"
}
smoke_tokens() {  # {email: {"docling-ingest": jwt}} for the fixture identities docling-test knows
  [ -n "${LINK_TOKEN_SIGNING_KEY:-}" ] || { echo "{}"; return; }
  local out="{" first=1 e t
  for e in owner@example.com eval@example.com boss@example.com nobody@nowhere.test; do
    t=$(mint "$e" docling-ingest 900) || continue
    [ $first -eq 1 ] || out="$out,"; out="$out\"$e\":{\"docling-ingest\":\"$t\"}"; first=0
  done
  echo "$out}"
}
need_bot() { running discord-bot || { echo "  discord-bot is not running (profile discord); the harnesses run inside it"; return 1; }; }

# Check nginx health and credential-free artifact denials.
artifacts() {
  docker exec nginx /usr/local/bin/nginx-runtime healthcheck
}

# congress-sync's loader tests against a throwaway Postgres and a throwaway Neo4j on a
# private, internal bridge, each started the way the stack starts its own
# (scripts/scratch-postgres.sh, scripts/scratch-neo4j.sh): TLS only, and the tests connect as
# the service does, verifying the server against the CA.
# A skipped test fails this target: here both servers are present, so nothing may skip.
congress_db() {
  local net="congress-test-$$" db="congress-test-db-$$" graph="congress-test-graph-$$"
  docker compose build congress-sync >/dev/null 2>&1 || { echo "  congress-sync build FAILED"; return 1; }
  docker network create --internal "$net" >/dev/null || return 1
  # shellcheck source=scripts/scratch-postgres.sh
  source "$HERE/scripts/scratch-postgres.sh"
  # shellcheck source=scripts/scratch-neo4j.sh
  source "$HERE/scripts/scratch-neo4j.sh"
  congress_stop() { scratch_postgres_stop "$db"; scratch_neo4j_stop "$graph"; docker network rm "$net" >/dev/null 2>&1; }
  scratch_postgres_start "$db" congress-db congress-db --network "$net" --network-alias congress-db \
      -e POSTGRES_PASSWORD=test -e POSTGRES_DB=congress \
    || { congress_stop; return 1; }
  # A second alias the certificate does not carry: the name a verifying client must refuse.
  scratch_neo4j_start "$graph" congress-graph congress-graph --network "$net" \
      --network-alias congress-graph --network-alias graph-by-another-name \
    || { congress_stop; return 1; }
  run congress docker run --rm --network "$net" -w /app -v "$db-pub:/certs:ro" -v "$graph-pub:/graph-certs:ro" \
      -e CONGRESS_TEST_DB_URL="postgresql://postgres:test@congress-db:5432/congress?sslmode=verify-full&sslrootcert=/certs/ca.crt" \
      -e CONGRESS_TEST_GRAPH_URL="bolt+s://congress-graph:7687" -e CONGRESS_TEST_GRAPH_CA=/graph-certs/ca.crt \
      -e CONGRESS_TEST_GRAPH_PASSWORD="$SCRATCH_NEO4J_AUTH" -e CONGRESS_TEST_GRAPH_OTHER_NAME=graph-by-another-name \
      -e UNITTEST_FAIL_ON_SKIP=1 -v "$HERE/scripts/unittest-summary.py:/tmp/unittest-summary.py:ro" \
      --entrypoint python strands-agents-congress-sync /tmp/unittest-summary.py tests . "test_*.py"
  congress_stop
}

# Control-plane checks that need the running stack; until now only run by hand.
control_plane_live() {
  running strands-agents-data-broker-1 || { echo "  control plane is not running"; return 1; }
  local s
  for s in probe resource_probe tool_catalog tool_approvals; do
    [ -f "control-plane/tests/live/$s.py" ] || continue
    run "cp:$s" python3 "control-plane/tests/live/$s.py"
  done
}

# Stop only the test containers started by this invocation.
TEARDOWN=0
trap '[ "$TEARDOWN" = 1 ] && live_down' EXIT

case "${1:-all}" in
  cross)     run cross python3 tests/cross/contracts_test.py
             run research-graph python3 scripts/unittest-summary.py research-graph/tests .
             run alerting python3 scripts/unittest-summary.py tests/cross - alerting_test.py
             run container-pol python3 scripts/unittest-summary.py tests/cross - container_policy_test.py
             run secret-patterns python3 scripts/unittest-summary.py tests/cross - secret_patterns_test.py
             run tls python3 scripts/unittest-summary.py tests/cross - tls_test.py
             run ci-paths python3 scripts/unittest-summary.py tests/cross - ci_paths_test.py
             run env-loading python3 tests/cross/env_loading_test.py
             run offshore-dl python3 scripts/unittest-summary.py tests/cross - offshore_download_test.py
             run tests-index python3 scripts/tests-index.py --check
             # The ablation helpers need qdrant_client and yaml: run them where those are installed.
             run ablation docker run --rm --network none -v "$PWD/scripts:/s:ro" -w /s/ablation \
                 --entrypoint python "$DOCLING_IMAGE" /s/unittest-summary.py /s/ablation - "test_*.py" ;;
  lint)      lint ;;
  scan)      shift; [ "$#" -gt 0 ] || { echo 'usage: scripts/test.sh scan <service|image>...'; exit 2; }
             for s in "$@"; do scan_one "$s"; done ;;
  congress)  congress_db ;;
  control-plane) control_plane_live ;;
  boundaries) shift; python3 tests/cross/rust_boundaries_test.py "$@"; rc=$? ;;
  gateway)   shift; python3 tests/cross/docker_read_api_test.py "$@"; rc=$? ;;
  boot)      if [ -n "${2:-}" ]; then run "boot:$2" boot_one "$2"; else boot_all; fi ;;
  status)    status ;;
  live)      TEARDOWN=1; live "${2:-all}" || rc=1 ;;
  bot)
    need_bot || exit 1
    TEARDOWN=1; live_up docling-test || exit 1
    SMOKE=$(smoke_tokens)
    run bot docker exec -e DISCORD_DOCLING_URL=http://docling-test:8090 -e SMOKE_TOKENS="$SMOKE" \
        discord-bot python -m tests.live ;;
  artifacts) running nginx || { echo "  nginx is not running"; exit 1; }; run artifacts artifacts ;;
  eval)
    # Bound the agent, evaluation harness, and outer process independently.
    shift; need_bot || exit 1
    timeout --kill-after=30s "${EVAL_HARD_LIMIT:-900}" docker exec \
      -e AGENT_TOKENS="$(agent_tokens)" ${EVAL_BUDGET_SECONDS:+-e EVAL_BUDGET_SECONDS=$EVAL_BUDGET_SECONDS} \
      ${EVAL_ANSWER_LINES:+-e EVAL_ANSWER_LINES=$EVAL_ANSWER_LINES} \
      discord-bot python -m evals.eval_chain "$@"
    rc=$?; [ $rc -eq 124 ] && echo "  eval KILLED by the outer limit (${EVAL_HARD_LIMIT:-900}s) — neither the agent nor the harness stopped in time"
    exit $rc ;;
  routing)
    # Allow 45 minutes for the complete routing evaluation.
    shift; need_bot || exit 1
    timeout --kill-after=30s "${ROUTING_HARD_LIMIT:-2700}" docker exec \
      -e AGENT_TOKENS="$(agent_tokens)" discord-bot ${ROUTING_ENTRY:-python -m evals.eval_routing} "$@"  # ROUTING_ENTRY: run a staged copy
    rc=$?; [ $rc -eq 124 ] && echo "  routing eval KILLED by the outer limit (${ROUTING_HARD_LIMIT:-2700}s)"
    exit $rc ;;
  claims)
    # Claim-checker evaluation (discord-bot/evals/eval_claims.py). JSON in on stdin, out on stdout.
    #   live:    claims sample|extract|natural [args]   (in the running bot; extract/natural use the model)
    #   offline: claims build|oracle|score [args]        (fresh container, no network; files under /work)
    shift; step=${1:-}; [ $# -gt 0 ] && shift
    case $step in
      sample|extract|natural)
        need_bot || exit 1
        timeout --kill-after=30s "${CLAIMS_HARD_LIMIT:-14400}" docker exec -i discord-bot \
          python -m evals.eval_claims "$step" "$@" ;;
      build|oracle|score|sheet|score-natural)
        docker run --rm -i --network none -v "$PWD/discord-bot/evals/claims:/work:ro" \
          --entrypoint python strands-agents-discord-bot -m evals.eval_claims "$step" "$@" ;;
      *) echo "usage: $0 claims sample|build|oracle|extract|natural|score [args]"; exit 2 ;;
    esac
    rc=$?
    # Every look at the sealed test split is recorded, so overuse is visible in review.
    if [ "$step" = score ] || [ "$step" = score-natural ]; then
      case " $* " in *" --split test "*|*" --split=test "*|*" --split all "*|*" --split=all "*)
        echo "$(date -u +%FT%TZ) $(git rev-parse --short HEAD) rc=$rc $*" >> discord-bot/evals/claims/test-scorings.txt ;;
      esac
    fi
    exit $rc ;;
  probe)     need_bot || exit 1; docker exec -e AGENT_TOKENS="$(agent_tokens)" discord-bot python -m evals.overlap_probe; exit $? ;;
  cpg-graph)
    # Load the Joern records into an owned graph: stage | plan --graph ID | execute --graph ID --plan ID | clean
    shift; need_bot || exit 1
    # The rootfs is read-only (docker cp refuses); /tmp is a writable tmpfs, so stream a tar in.
    docker exec discord-bot mkdir -p /tmp/cpg-graph
    tar -C security/joern/results/graph -cf - . | docker exec -i discord-bot tar -xf - -C /tmp/cpg-graph
    docker exec -e AGENT_TOKENS="$(agent_tokens)" discord-bot python -m evals.load_cpg_graph "$@"; exit $? ;;
  purge-superseded)  # remove superseded feed revisions from the corpus (backfill; ingestion now does this itself)
    shift; docker exec -e AGENT_TOKENS="$(agent_tokens)" discord-bot python -m evals.purge_superseded "$@"; exit $? ;;
  content-graph)
    # Research content graph (docs/content-graph-plan.md): extract | stats | stage | plan --graph ID | execute --graph ID --plan ID | clean
    # extract/stats run the deterministic extractor inside docling-ingest against the live registry and copy out/ back;
    # the load steps run inside the bot like cpg-graph.
    shift; step="${1:-extract}"
    case "$step" in
      extract|stats)
        running docling-ingest || { echo "  docling-ingest is not running"; exit 1; }
        docker exec docling-ingest sh -c 'rm -rf /tmp/research-graph && mkdir -p /tmp/research-graph'
        tar -C research-graph --exclude=out --exclude=tests --exclude=__pycache__ -cf - . | docker exec -i docling-ingest tar -xf - -C /tmp/research-graph
        flag=""; [ "$step" = stats ] && flag="--stats"
        docker exec docling-ingest python -I /tmp/research-graph/extract.py --out /tmp/research-graph/out $flag || exit $?
        rm -rf research-graph/out && mkdir -p research-graph/out
        docker exec docling-ingest tar -C /tmp/research-graph/out -cf - . | tar -xf - -C research-graph/out
        python3 research-graph/import_targets.py --write research-graph/targets.json
        echo "  wrote research-graph/out/ ($(ls research-graph/out | wc -l) files)"; exit 0 ;;
      *)
        need_bot || exit 1
        [ -f research-graph/targets.json ] || python3 research-graph/import_targets.py --write research-graph/targets.json
        docker exec discord-bot sh -c 'rm -rf /tmp/research-graph && mkdir -p /tmp/research-graph'
        tar -C research-graph -cf - out targets.json | docker exec -i discord-bot tar -xf - -C /tmp/research-graph
        docker exec -e AGENT_TOKENS="$(agent_tokens)" discord-bot python -m evals.load_graph_records "$@" \
          --records /tmp/research-graph/out --targets /tmp/research-graph/targets.json; exit $? ;;
    esac ;;
  all)
    lint
    run cross python3 tests/cross/contracts_test.py
    boot_all
    if running nginx; then run artifacts artifacts
    else printf '  %-14s skipped (nginx not running)\n' artifacts; fi
    echo; echo "  running services, as they report themselves:"; status
    echo; echo "  the live tier -- docling-test -- is: bash scripts/test.sh live; control-plane checks live in control-plane/tests/live/" ;;
  *) echo "usage: $0 [all|lint|cross|boot [service]|scan <service|image>...|status|live [service]|bot|artifacts|eval <prompt>|routing [args]|claims <step> [args]|cpg-graph <step> [args]|content-graph <step> [args]|gateway --output <directory>|boundaries --output <directory>|probe]"; exit 2 ;;
esac
exit $rc
