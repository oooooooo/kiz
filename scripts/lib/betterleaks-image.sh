# shellcheck shell=bash
# betterleaks_image <who>: print the Betterleaks image versions.env pins: ghcr.io/betterleaks/betterleaks at
# v$BETTERLEAKS_VERSION (the version the agents on the servers download), by digest. Otherwise say why on stderr,
# naming <who>, and return 1. The value comes from versions.env only, never from the environment.
# A tag can be moved to another image, and this one reads kiz server's apps.
betterleaks_image() {
  local who="$1" fix value version pinned lines
  fix="On kiz server, run ./kiz update (it brings the versions.env of this kiz). If versions.env was changed there, put kiz's back first (./kiz update does not take new code over local changes): git checkout -- versions.env"
  # grep -c prints 0 and exits 1 when no line matches; nothing at all when versions.env is missing (refused below)
  lines="$(grep -Ec '^[[:space:]]*(export[[:space:]]+)?BETTERLEAKS_IMAGE[[:space:]]*[=:]' versions.env 2>/dev/null)" || true
  if [[ "${lines:-0}" =~ ^[0-9]+$ ]] && (( ${lines:-0} > 1 )); then
    echo "$who: BETTERLEAKS_IMAGE is in versions.env more than once, so nothing was scanned. $fix" >&2
    return 1
  fi
  value="$(sed -n 's/^BETTERLEAKS_IMAGE=//p' versions.env 2>/dev/null)"
  version="$(sed -n 's/^BETTERLEAKS_VERSION=//p' versions.env 2>/dev/null)"
  pinned='^ghcr\.io/betterleaks/betterleaks:v([0-9]+\.[0-9]+\.[0-9]+)@sha256:[0-9a-f]{64}$'
  if [[ ! "$value" =~ $pinned || "${BASH_REMATCH[1]}" != "$version" ]]; then
    echo "$who: BETTERLEAKS_IMAGE in versions.env is ${value:-missing}, not ghcr.io/betterleaks/betterleaks:v${version:-<BETTERLEAKS_VERSION>}@sha256:<digest>, so nothing was scanned. $fix" >&2
    return 1
  fi
  printf '%s' "$value"
}
