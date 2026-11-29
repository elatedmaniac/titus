#!/usr/bin/env bash
# Check the tracked Dockerfiles: lint them (hadolint, rules in .hadolint.yaml) or scan them for
# insecure build configuration (trivy, suppressions in .trivyignore.yaml). The commit hook,
# scripts/lint.sh and .github/workflows/containers.yml all call this script, so they run one
# image, pinned by digest, with one configuration. Both run with no network: hadolint has
# nothing to fetch and Trivy uses the checks built into its image.
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
mode=${1:-}
[ "$#" -gt 0 ] && shift

HADOLINT=ghcr.io/hadolint/hadolint:v2.15.1@sha256:32dac94127fd60b7b7e3fbfc65e1383b9b5e25c9bfd7b8536de7a539fe68a12d
TRIVY=ghcr.io/aquasecurity/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb

# Every tracked Dockerfile, whatever its name: Dockerfile, x.Dockerfile, Dockerfile.x. A
# Dockerfile.dockerignore is an ignore list, not a Dockerfile.
tracked() {
  git ls-files -z -- ':(glob)**/Dockerfile' ':(glob)**/Dockerfile.*' \
    ':(glob)**/*.Dockerfile' ':(glob)**/*.dockerfile' ':(exclude,glob)**/*.dockerignore'
}
sandbox=(docker run --rm --network none --read-only --cap-drop ALL
  --security-opt no-new-privileges)

case "$mode" in
  hadolint)
    # The files named (the commit hook names the staged ones), or all of them.
    if [ "$#" -eq 0 ]; then
      mapfile -d '' -t files < <(tracked)
      set -- "${files[@]}"
    fi
    [ "$#" -gt 0 ] || { echo 'No tracked Dockerfile found.' >&2; exit 1; }
    exec "${sandbox[@]}" --volume "$root:/repo:ro" --workdir /repo \
      "$HADOLINT" hadolint --no-color --config /repo/.hadolint.yaml "$@"
    ;;
  trivy)
    # Trivy scans a directory and does not read .gitignore, so it is given a copy holding
    # the tracked Dockerfiles only: the same files hadolint reads, at the same paths.
    tree=$(mktemp -d)
    trap 'rm -rf "$tree"' EXIT
    tracked | tar --null --files-from=- --create --file=- | tar --extract --file=- --directory="$tree"
    [ -n "$(ls -A "$tree")" ] || { echo 'No tracked Dockerfile found.' >&2; exit 1; }
    chmod -R a+rX "$tree"
    "${sandbox[@]}" --tmpfs /tmp --env TRIVY_CACHE_DIR=/tmp/trivy \
      --volume "$tree:/repo:ro" --volume "$root/.trivyignore.yaml:/trivyignore.yaml:ro" \
      --workdir /repo "$TRIVY" config --skip-check-update --skip-version-check \
      --disable-telemetry --ignorefile /trivyignore.yaml --exit-code 1 .
    ;;
  *) echo 'Usage: bash scripts/check-dockerfiles.sh hadolint [file...] | trivy' >&2; exit 2 ;;
esac
