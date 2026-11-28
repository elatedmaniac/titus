#!/usr/bin/env bash
# Load (or reload) the ICIJ Offshore Leaks release into the offshore-graph service.
#
#   direnv exec . offshore-leaks/load.sh            # download if missing, then load
#   direnv exec . offshore-leaks/load.sh --refresh  # fetch the latest release first
#   direnv exec . offshore-leaks/load.sh --indexes-only  # rebuild indexes, keep the data
#
# Steps: download + unzip -> prepare.py -> crossmatch.py -> neo4j-admin bulk import into the
# stopped service's volume -> start writable to build indexes -> restart
# read-only. Replaces whatever the graph held. Data: ICIJ, ODbL; attribute it.
set -euo pipefail

cd "$(dirname "$0")/.."
here=offshore-leaks
url=https://offshoreleaks-data.icij.org/offshoreleaks/csv/full-oldb.LATEST.zip

[[ -n ${OFFSHORE_GRAPH_PASSWORD:-} ]] || { echo "OFFSHORE_GRAPH_PASSWORD is not set (run under direnv)" >&2; exit 1; }

# cypher-shell in the graph's container, over TLS verified against the project CA
# (neo4j/cypher.sh, docs/encryption.md).
cypher() {
  docker exec -i offshore-graph bash /neo4jconf/cypher.sh
}
wait_up() {
  for _ in $(seq 1 60); do
    echo "RETURN 1;" | cypher >/dev/null 2>&1 && return 0
    sleep 5
  done
  echo "offshore-graph did not come up" >&2; return 1
}
indexes_only=false
[[ ${1:-} == --indexes-only ]] && indexes_only=true

if ! $indexes_only; then
if [[ ${1:-} == --refresh || ! -f $here/raw/oldb.zip ]]; then
  mkdir -p "$here/raw"
  echo "downloading $url"
  curl -fsSL -o "$here/raw/oldb.zip.part" "$url"
  mv "$here/raw/oldb.zip.part" "$here/raw/oldb.zip"
fi
rm -rf "$here/raw/csv" && mkdir -p "$here/raw/csv"
unzip -q -o "$here/raw/oldb.zip" -d "$here/raw/csv"
rm -rf "$here/import"
python3 -I "$here/prepare.py" "$here/raw/csv" "$here/import"
# Federal contractors that appear in the leaks, directly or via their GLEIF family.
refresh=(); [[ ${1:-} == --refresh ]] && refresh=(--refresh)
python3 -I "$here/crossmatch.py" fetch "$here/raw" "${refresh[@]}"
python3 -I "$here/crossmatch.py" match "$here/raw" "$here/import"

echo "bulk import (replaces the current graph)"
docker compose stop offshore-graph >/dev/null 2>&1 || true
docker compose run --rm --no-deps -T \
  -v "$PWD/$here/import:/import:ro" \
  offshore-graph neo4j-admin database import full neo4j \
  --overwrite-destination --id-type=INTEGER --multiline-fields=true \
  --skip-bad-relationships --skip-duplicate-nodes --bad-tolerance=100000 \
  --report-file=/data/import.report \
  --nodes=/import/entity.csv --nodes=/import/officer.csv \
  --nodes=/import/intermediary.csv --nodes=/import/address.csv \
  --nodes=/import/other.csv --relationships=/import/relationships.csv \
  --nodes=/import/contractor.csv --nodes=/import/legalentity.csv \
  --relationships=/import/crossmatch.csv

fi

echo "building indexes"
OFFSHORE_GRAPH_READ_ONLY=false docker compose up -d --no-deps offshore-graph
wait_up
cypher <<'CYPHER'
CREATE INDEX node_id IF NOT EXISTS FOR (n:Node) ON (n.node_id);
CREATE INDEX entity_jurisdiction IF NOT EXISTS FOR (n:Entity) ON (n.jurisdiction);
CREATE INDEX contractor_amount IF NOT EXISTS FOR (n:Contractor) ON (n.contract_amount);
CREATE FULLTEXT INDEX offshore_names IF NOT EXISTS
  FOR (n:Entity|Officer|Intermediary|Other) ON EACH [n.name, n.original_name, n.former_name];
CREATE FULLTEXT INDEX offshore_addresses IF NOT EXISTS FOR (n:Address) ON EACH [n.address];
// One per kind, so a kind filter runs inside the index rather than after its top hits.
CREATE FULLTEXT INDEX offshore_entity IF NOT EXISTS
  FOR (n:Entity) ON EACH [n.name, n.original_name, n.former_name];
CREATE FULLTEXT INDEX offshore_officer IF NOT EXISTS FOR (n:Officer) ON EACH [n.name];
CREATE FULLTEXT INDEX offshore_intermediary IF NOT EXISTS FOR (n:Intermediary) ON EACH [n.name];
CALL db.awaitIndexes(1800);
CYPHER
if ! $indexes_only; then
release=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["release"] or "")' "$here/import/manifest.json")
[[ $release =~ ^[0-9]*$ ]] || release=""
echo "MATCH (r:Release) DELETE r; CREATE (:Release {loaded_at: toString(datetime()), source: 'ICIJ Offshore Leaks', release: '$release'});" | cypher
fi

echo "serving read-only"
docker compose up -d --no-deps offshore-graph
wait_up
echo "MATCH (n:Node) RETURN count(n) AS nodes; MATCH ()-[r]->() RETURN count(r) AS relationships;" | cypher
