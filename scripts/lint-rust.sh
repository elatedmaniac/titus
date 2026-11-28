#!/usr/bin/env bash
# Check affected crates once, or every crate when called without filenames.
# Host Clippy is the fast feedback path; Docker builds retain the pinned check.
set -uo pipefail
PROJECT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT"
declare -A manifests=()

if [ "$#" -eq 0 ]; then
  while IFS= read -r manifest; do
    manifests["$PROJECT/$manifest"]=1
  done < <(rg --files -g Cargo.toml -g '!research/**')
else
  for file in "$@"; do
    # Changes to this runner affect every crate, including from pre-commit.
    if [ "$file" = scripts/lint-rust.sh ] || [ "$file" = "$PROJECT/scripts/lint-rust.sh" ]; then
      exec bash "$PROJECT/scripts/lint-rust.sh"
    fi
    path=$(realpath -m -- "$file")
    case "$path" in "$PROJECT"/*) ;; *) continue ;; esac
    directory=$(dirname -- "$path")
    while :; do
      if [ -f "$directory/Cargo.toml" ]; then
        manifests["$directory/Cargo.toml"]=1
        break
      fi
      [ "$directory" != "$PROJECT" ] && [ "$directory" != / ] || break
      directory=$(dirname -- "$directory")
    done
  done
fi
[ "${#manifests[@]}" -gt 0 ] || exit 0
if ! command -v cargo >/dev/null 2>&1; then
  echo 'clippy: cargo is required; install the Rust toolchain and Clippy' >&2
  exit 1
fi
rc=0
while IFS= read -r manifest; do
  echo "clippy: ${manifest#"$PROJECT/"}"
  # Run from the crate so its Cargo configuration/toolchain selection applies.
  (cd "$(dirname -- "$manifest")" && cargo clippy --quiet --all-targets --all-features --locked --message-format short -- -D warnings) || rc=1
done < <(printf '%s\n' "${!manifests[@]}" | sort)
exit "$rc"
