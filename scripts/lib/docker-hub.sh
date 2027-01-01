# shellcheck shell=bash
# Docker Hub lookups for ./kiz update --dry-run (scripts/update-dry-run.sh) and kiz's tests of the pins in versions.env.

# docker_hub_digest <repository>:<tag>: the digest that tag points to now (for a multi-architecture image the index's,
# which a pull by tag gets: Renovate and crane digest take the same); nothing when it cannot be looked up
docker_hub_digest() {
  local ref="$1" repo tag now
  [[ "$ref" == *:* ]] || return 0
  repo="${ref%:*}" tag="${ref##*:}"
  [[ "$repo" == */* ]] || repo="library/$repo"
  now="$(set -o pipefail; curl -fsSL --max-time 20 "https://hub.docker.com/v2/repositories/$repo/tags/$tag" |
    python3 -I -c 'import json, re, sys
d = json.load(sys.stdin).get("digest")
print(d if isinstance(d, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", d) else "")' 2>/dev/null)" || now=""
  printf '%s\n' "$now"
}
