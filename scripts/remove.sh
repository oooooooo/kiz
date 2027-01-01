#!/usr/bin/env bash
# Drop results from kiz server: a scan replaces only what it read, so this is how they go.
#
#   ./kiz remove <ssh-host> <folder>          the apps under a folder of a server (as ./kiz scan shows it)
#   ./kiz remove kiz-server <folder>          the same for kiz server itself
#   ./kiz remove --aws <profile> <region>     a region of an AWS account
#   ./kiz remove app01 /  |  --aws prod all     everything of that target (also puts aside results that cannot be read)
#   ./kiz remove <ssh-host> <folder> --secrets   only the secret values found in those apps (after fixing them: a
#                                             target's secret values cannot be checked again yet)
#
# Only kiz server's stored results change: nothing on the target or in AWS.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/lib/ui.sh
source scripts/lib/ui.sh

usage() {
  echo "usage: ./kiz remove <ssh-host> <folder> [--secrets]  |  ./kiz remove kiz-server <folder>  |  ./kiz remove --aws <profile> <region>${1:+ ($1)}" >&2
  exit 2
}

if [[ "${1:-}" == --aws ]]; then
  (( $# == 3 )) || usage
  profile="$2" region="$3"
  [[ "$profile" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || usage "not an AWS profile name: $profile"
  [[ "$region" =~ ^[a-z0-9][a-z0-9-]*$ ]] || usage "not an AWS region: $region"
  exec scripts/on-server.sh ./kiz core forget "$profile" --region "$region"
fi
secrets=()
if (( $# == 3 )) && [[ "$3" == --secrets ]]; then secrets=(--secrets); set -- "$1" "$2"; fi
(( $# == 2 )) || usage
target="$1" folder="$2"
# the same names ./kiz scan takes; kiz server itself is stored as "kiz server"
[[ "$target" =~ ^[A-Za-z0-9][A-Za-z0-9._@-]*$ ]] || usage "not an ssh name: $target"
[[ "$folder" == /* && "$folder" != *$'\n'* ]] || usage "the folder is a full path, starting with /: $folder"
[[ "$target" != kiz-server ]] || target="kiz server"
exec scripts/on-server.sh ./kiz core forget "$target" --folder "$folder" ${secrets[@]+"${secrets[@]}"}
