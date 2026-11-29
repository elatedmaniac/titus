#!/usr/bin/env bash
# Run the control plane's coverage-guided fuzz targets (control-plane/fuzz; docs/linting.md).
#
#   scripts/fuzz.sh list                 the targets
#   scripts/fuzz.sh <target> [seconds]   fuzz one target (default 60 s)
#   scripts/fuzz.sh all [seconds]        each target in turn, that long each
#
# The targets need a nightly compiler, which nothing else here uses, so they build and run
# in the image named below, pinned by digest. The repository is mounted read-only. What a run
# writes goes to control-plane/fuzz/corpus (inputs that reached new code, reused by the next
# run), control-plane/fuzz/artifacts (an input that crashed its target) and FUZZ_CACHE (the
# build and the cargo-fuzz binary). A crash exits non-zero.
set -euo pipefail

IMAGE='rustlang/rust@sha256:9a3b809e5e89858f81796901f5d6a08abd12be3fbe9e8628338d69db36e1e284'
CARGO_FUZZ='0.13.2'

PROJECT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
FUZZ="$PROJECT/control-plane/fuzz"
CACHE="${FUZZ_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/titus-fuzz}"

targets() {
  sed -n 's/^name = "\(.*\)"$/\1/p' "$FUZZ/Cargo.toml" | grep -v '^titus-control-plane-fuzz$'
}

what="${1:-}"
seconds="${2:-60}"
case "$what" in
  list) targets; exit 0 ;;
  all) chosen="$(targets)" ;;
  '') echo "usage: $0 list | <target> [seconds] | all [seconds]" >&2; exit 2 ;;
  *) targets | grep -qx -- "$what" || { echo "no such target: $what" >&2; exit 2; }
     chosen="$what" ;;
esac
[[ "$seconds" =~ ^[0-9]+$ ]] || { echo "seconds must be a whole number" >&2; exit 2; }

mkdir -p "$CACHE/cargo" "$CACHE/target" "$CACHE/tools" "$FUZZ/corpus" "$FUZZ/artifacts"
for target in $chosen; do
  mkdir -p "$FUZZ/corpus/$target" "$FUZZ/artifacts/$target"
done

# Files the run writes must belong to the caller. Under rootless Docker the container's
# root already is the caller; under a root daemon the container runs as the caller's ids.
user=(--user "$(id -u):$(id -g)")
if docker info --format '{{.SecurityOptions}}' 2>/dev/null | grep -q rootless; then
  user=()
fi

# shellcheck disable=SC2086  # $chosen is a list of names from Cargo.toml
docker run --rm --init "${user[@]}" \
  --cap-drop ALL --security-opt no-new-privileges \
  --tmpfs /tmp:exec,size=1g \
  -e HOME=/tmp -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/target \
  -e SECONDS_EACH="$seconds" -e CARGO_FUZZ="$CARGO_FUZZ" \
  -v "$PROJECT:/src:ro" \
  -v "$FUZZ/corpus:/src/control-plane/fuzz/corpus" \
  -v "$FUZZ/artifacts:/src/control-plane/fuzz/artifacts" \
  -v "$CACHE:/cache" \
  -w /src/control-plane/fuzz \
  "$IMAGE" bash -euo pipefail -c '
    export PATH="/cache/tools/bin:$PATH"
    if [[ "$(cargo fuzz --version 2>/dev/null)" != "cargo-fuzz $CARGO_FUZZ" ]]; then
      cargo install cargo-fuzz --version "$CARGO_FUZZ" --locked --root /cache/tools
    fi
    for target in "$@"; do
      echo "== $target: ${SECONDS_EACH}s"
      seeds=()
      [[ -d "seeds/$target" ]] && seeds=("seeds/$target")
      cargo fuzz run "$target" "corpus/$target" "${seeds[@]}" -- \
        -max_total_time="$SECONDS_EACH" -max_len=65536 -timeout=20 \
        -artifact_prefix="artifacts/$target/" -print_final_stats=1
    done
  ' fuzz $chosen
