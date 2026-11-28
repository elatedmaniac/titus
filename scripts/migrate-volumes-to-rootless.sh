#!/usr/bin/env bash
# Copy named volumes from the root Docker daemon to the rootless daemon.

set -euo pipefail

SRC_CTX="${SRC_CTX:-default}"
DST_CTX="${DST_CTX:-rootless}"
PREFIX="${PREFIX:-strands-agents_}"
STAGE="${STAGE:-$HOME/volume-migration}"
HELPER="${HELPER:-alpine:3.20}"
FORCE="${FORCE:-0}"
KEEP="${KEEP:-0}"
# Select gzip or plain tar; extraction detects either format.
COMPRESS="${COMPRESS:-gzip}"
case "$COMPRESS" in
  gzip) TAR_C="czf"; EXT="tar.gz" ;;
  none) TAR_C="cf";  EXT="tar"    ;;
  *) printf 'error: COMPRESS must be gzip or none\n' >&2; exit 1 ;;
esac

if [[ -t 1 ]]; then
  B=$'\e[1m'; R=$'\e[31m'; G=$'\e[32m'; Y=$'\e[33m'; D=$'\e[2m'; N=$'\e[0m'
else
  B=""; R=""; G=""; Y=""; D=""; N=""
fi

src() { sudo docker --context "$SRC_CTX" "$@"; }
dst() { docker --context "$DST_CTX" "$@"; }

die()  { printf '%serror:%s %s\n' "$R" "$N" "$*" >&2; exit 1; }
info() { printf '%s==>%s %s\n' "$B" "$N" "$*"; }
warn() { printf '%swarn:%s %s\n' "$Y" "$N" "$*" >&2; }

# ---------------------------------------------------------------- preflight
preflight() {
  command -v docker >/dev/null || die "docker not found"
  dst version >/dev/null 2>&1 \
    || die "rootless daemon unreachable on context '$DST_CTX' (systemctl --user status docker)"
  # Check source-daemon access and authentication separately.
  if ! sudo -n true 2>/dev/null; then
    if [[ ! -t 0 ]]; then
      die "sudo needs a password, but stdin is not a terminal so it cannot prompt.
       Run this directly in an interactive shell. Wrappers that drop the TTY
       (Claude Code's '!' prefix, CI runners, 'ssh host cmd') all fail here."
    fi
    info "sudo will prompt for your password…"
    sudo -v || die "sudo authentication failed"
  fi
  info "checking root daemon…"
  src version >/dev/null 2>&1 \
    || die "root daemon unreachable on context '$SRC_CTX'.
       sudo works, so this is the daemon: try 'sudo systemctl status docker'"
  mkdir -p "$STAGE"

  for ctx in src dst; do
    if ! $ctx image inspect "$HELPER" >/dev/null 2>&1; then
      info "pulling $HELPER on the ${ctx} daemon"
      $ctx pull -q "$HELPER" >/dev/null
    fi
  done
}

discover() {
  src volume ls --format '{{.Name}}' | grep -E "^${PREFIX}" | sort || true
}

# stats "<fn>" "<volume>" -> "<file-count> <apparent-bytes>"
stats() {
  local fn="$1" vol="$2"
  $fn run --rm -v "${vol}:/v:ro" "$HELPER" sh -c '
    find /v -type f 2>/dev/null | wc -l
    find /v -type f -exec stat -c %s {} + 2>/dev/null | awk "{s+=\$1} END {print s+0}"
  ' 2>/dev/null | tr '\n' ' ' | awk '{print $1" "$2}'
}

users_of() {
  src ps --filter "volume=$1" --format '{{.Names}}' 2>/dev/null | tr '\n' ' ' | sed 's/ *$//'
}

human() { numfmt --to=iec --suffix=B "${1:-0}" 2>/dev/null || echo "${1:-0}B"; }

# --------------------------------------------------------------------- list
cmd_list() {
  preflight
  local vols; mapfile -t vols < <(discover)
  [[ ${#vols[@]} -gt 0 ]] || die "no volumes matching '^${PREFIX}' on the root daemon"

  printf '\n%-38s %8s %12s  %s\n' "VOLUME" "FILES" "SIZE" "IN USE BY"
  printf '%s\n' "$(printf '─%.0s' {1..92})"
  local total=0
  for v in "${vols[@]}"; do
    read -r n b <<<"$(stats src "$v")"
    total=$(( total + ${b:-0} ))
    local u; u="$(users_of "$v")"
    printf '%-38s %8s %12s  %s\n' "$v" "${n:-?}" "$(human "${b:-0}")" \
      "${u:-${D}—${N}}"
  done
  printf '%s\n' "$(printf '─%.0s' {1..92})"
  printf '%-38s %8s %12s\n\n' "TOTAL" "" "$(human "$total")"

  local avail; avail=$(df -B1 --output=avail "$STAGE" | tail -1)
  printf 'staging dir : %s (%s free)\n' "$STAGE" "$(human "$avail")"
  printf 'needed      : ~%s for tarballs, plus the same again in the rootless store\n\n' \
    "$(human "$total")"
  (( avail > total * 2 )) || warn "staging space looks tight — set STAGE= to a roomier filesystem"
}

# ------------------------------------------------------------------ migrate
migrate_one() {
  # Accept a volume name or a source:destination rename.
  local spec="$1" v d stem tarball
  v="${spec%%:*}"
  d="${spec#*:}"
  [[ "$d" == "$spec" ]] && d="$v"
  stem="$(printf '%s' "$d" | tr -c 'A-Za-z0-9_.-' '_')"
  tarball="$STAGE/${stem}.${EXT}"

  local u; u="$(users_of "$v")"
  if [[ -n "$u" && "$FORCE" != "1" ]]; then
    warn "SKIP $v — in use by running container(s): $u"
    warn "      stop them first, or re-run with FORCE=1 to accept a torn copy"
    return 1
  fi

  info "exporting ${v:0:24}$([[ ${#v} -gt 24 ]] && echo '…')"
  src run --rm \
    -v "${v}:/from:ro" \
    -v "${STAGE}:/to" \
    "$HELPER" \
    sh -c "tar ${TAR_C} /to/${stem}.${EXT} --numeric-owner -C /from . && chown $(id -u):$(id -g) /to/${stem}.${EXT}"

  if [[ "$d" != "$v" ]]; then
    info "creating destination volume $d  (renamed from ${v:0:12}…)"
  else
    info "creating destination volume $d"
  fi
  dst volume create "$d" >/dev/null

  info "importing into $d on the rootless daemon"
  dst run --rm \
    -v "${d}:/to" \
    -v "${STAGE}:/from:ro" \
    "$HELPER" \
    sh -c "tar xf /from/${stem}.${EXT} --numeric-owner -C /to"

  [[ "$KEEP" == "1" ]] || rm -f "$tarball"
  return 0
}

cmd_migrate() {
  preflight
  local vols
  if [[ $# -gt 0 ]]; then vols=("$@"); else mapfile -t vols < <(discover); fi
  [[ ${#vols[@]} -gt 0 ]] || die "nothing to migrate"

  printf '\n%sAbout to copy %d volume(s) from the root daemon to the rootless one.%s\n' \
    "$B" "${#vols[@]}" "$N"
  printf '%sSource volumes are read-only throughout; nothing is deleted.%s\n\n' "$D" "$N"
  printf '  %s\n' "${vols[@]}"
  printf '\nProceed? [y/N] '
  read -r reply
  [[ "$reply" =~ ^[Yy]$ ]] || die "aborted"

  local ok=() failed=()
  for v in "${vols[@]}"; do
    if migrate_one "$v"; then ok+=("$v"); else failed+=("$v"); fi
  done

  printf '\n%s%d migrated%s' "$G" "${#ok[@]}" "$N"
  [[ ${#failed[@]} -gt 0 ]] && printf ', %s%d skipped%s' "$Y" "${#failed[@]}" "$N"
  printf '\n\n'
  [[ ${#ok[@]} -gt 0 ]] && cmd_verify "${ok[@]}"
  [[ ${#failed[@]} -eq 0 ]]
}

# ------------------------------------------------------------------- verify
cmd_verify() {
  local vols
  if [[ $# -gt 0 ]]; then vols=("$@"); else mapfile -t vols < <(discover); fi

  printf '%-44s %-18s %-18s %s\n' "VOLUME" "ROOT (files/bytes)" "ROOTLESS" "MATCH"
  printf '%s\n' "$(printf '─%.0s' {1..94})"
  local bad=0
  for spec in "${vols[@]}"; do
    local v d label
    v="${spec%%:*}"
    d="${spec#*:}"
    [[ "$d" == "$spec" ]] && d="$v"
    label="$d"
    [[ "$d" != "$v" ]] && label="${v:0:10}…→ $d"
    read -r sn sb <<<"$(stats src "$v")"
    if ! dst volume inspect "$d" >/dev/null 2>&1; then
      printf '%-44s %-18s %-18s %sMISSING%s\n' "$label" "${sn}/${sb}" "—" "$R" "$N"
      bad=1; continue
    fi
    read -r dn db <<<"$(stats dst "$d")"
    if [[ "$sn" == "$dn" && "$sb" == "$db" ]]; then
      printf '%-44s %-18s %-18s %sOK%s\n' "$label" "${sn}/${sb}" "${dn}/${db}" "$G" "$N"
    else
      printf '%-44s %-18s %-18s %sDIFFERS%s\n' "$label" "${sn}/${sb}" "${dn}/${db}" "$R" "$N"
      bad=1
    fi
  done
  printf '%s\n\n' "$(printf '─%.0s' {1..94})"
  return $bad
}

case "${1:-}" in
  list)    shift; cmd_list "$@" ;;
  migrate) shift; cmd_migrate "$@" ;;
  verify)  shift; preflight; cmd_verify "$@" ;;
  *) sed -n '2,36p' "$0" | sed 's/^#\{1,2\} \{0,1\}//'; exit 1 ;;
esac
