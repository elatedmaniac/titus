#!/usr/bin/env bash
# Check the tracked Dockerfiles: lint them (hadolint, rules in .hadolint.yaml) or scan them for
# insecure build configuration (trivy, suppressions in .trivyignore.yaml). The commit hook,
# scripts/lint.sh and .github/workflows/containers.yml all call this script, so they run one
# image, pinned by digest, with one configuration. Both run with no network: hadolint has
# nothing to fetch and Trivy uses the checks built into its image.
#
# `image` scans built images for known vulnerabilities and fails on a HIGH or CRITICAL one
# that has a fixed version, less what .trivyignore.yaml accepts. It is the one mode with a
# network: Trivy fetches its advisory database, kept in the `trivy-db` volume between runs.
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
  image)
    [ "$#" -gt 0 ] || { echo 'Usage: bash scripts/check-dockerfiles.sh image <image>...' >&2; exit 2; }
    # Trivy reads a saved archive, so it needs no Docker socket.
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    chmod a+rx "$work"
    status=0
    for ref in "$@"; do
      # A bare repository name saves every tag it has, and Trivy reads one image per archive.
      case "${ref##*/}" in *:* | *@*) ;; *) ref="$ref:latest" ;; esac
      docker save "$ref" --output "$work/image.tar" || exit 1
      chmod a+r "$work/image.tar"
      found=0
      docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
        --tmpfs /tmp --env TRIVY_CACHE_DIR=/cache --volume trivy-db:/cache \
        --volume "$work:/in:ro" --volume "$root/.trivyignore.yaml:/trivyignore.yaml:ro" \
        "$TRIVY" image --quiet --skip-version-check --disable-telemetry --scanners vuln \
        --severity HIGH,CRITICAL --ignore-unfixed --ignorefile /trivyignore.yaml \
        --exit-code 3 --input /in/image.tar || found=$?
      # 3 is the code asked for above; anything else is a scan that did not run.
      case "$found" in
        0) echo "scan $ref: no fixable HIGH or CRITICAL finding" ;;
        3) echo "scan $ref: FAILED (fixable HIGH or CRITICAL findings above)"; status=1 ;;
        *) echo "scan $ref: FAILED (the scan did not complete, exit $found)"; status=1 ;;
      esac
    done
    exit "$status"
    ;;
  *) echo 'Usage: bash scripts/check-dockerfiles.sh hadolint [file...] | trivy | image <image>...' >&2; exit 2 ;;
esac
