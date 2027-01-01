#!/usr/bin/env bash
# ./kiz update, once the new parts run: removes the images of Wazuh's three parts that versions.env no longer pins and
# no container uses. Each is 2-3 GB, and an upgrade keeps the old ones: Wazuh 4.14.9 -> 4.14.10 filled the dev EC2's
# 38 GB disk (2026-11-22). By digest, not tag: kiz pulls by digest, so a newer image has no tag at all.
# Only these three repositories: other images on kiz server are not kiz's to remove.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/lib/ui.sh
source scripts/lib/ui.sh

used="$(docker ps -aq | xargs -r docker inspect -f '{{.Image}}')" ||
  { warn "kiz could not list the containers, so it removed no old Wazuh image"; exit 0; }
for key in WAZUH_MANAGER_IMAGE WAZUH_INDEXER_IMAGE WAZUH_DASHBOARD_IMAGE; do
  value="$(sed -n "s/^$key=//p" versions.env | tail -n 1)"
  if [[ ! "$value" =~ ^([^:@[:space:]]+):[^@[:space:]]+@(sha256:[0-9a-f]{64})$ ]]; then
    warn "$key in versions.env is not <repo>:<tag>@sha256:<digest>, so kiz removed no old Wazuh image"
    exit 0   # without the pin every image would look old, the running ones too
  fi
  repo="${BASH_REMATCH[1]}" pinned="${BASH_REMATCH[2]}"
  if ! images="$(docker images --no-trunc --digests --format '{{.ID}} {{.Digest}} {{.Tag}}' "$repo")"; then
    warn "kiz could not list the images of $repo (see above), so it removed none of its older ones"
    continue
  fi
  while read -r id digest tag; do
    [[ -n "$id" && "$digest" != "$pinned" ]] || continue
    ! grep -qxF "$id" <<< "$used" || continue
    if [[ "$tag" != "<none>" && -n "$tag" ]]; then name="$repo:$tag"; else name="$repo@${digest:0:19}"; fi
    if docker image rm "$id" >/dev/null 2>&1; then
      say "removed $name (an older Wazuh image)"
    else
      warn "kiz could not remove $name (an older Wazuh image). To free its space: docker image rm $id"
    fi
  done <<< "$images"
done
