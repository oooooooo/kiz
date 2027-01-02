#!/usr/bin/env bash
# Run a ./kiz command on kiz server, passing stdin through.
#   scripts/on-server.sh ./kiz aws-ingest prod < inventory.json
# Where it runs:  KIZ_SERVER / .kiz-server (production, over SSH)
#                 otherwise the development EC2 (scripts/dev-ec2.sh), if one exists
#                 otherwise this machine.
set -euo pipefail
cd "$(dirname "$0")/.."

# shellcheck source=scripts/lib/kiz-server.sh
source scripts/lib/kiz-server.sh
# shellcheck source=scripts/lib/target-ssh.sh
source scripts/lib/target-ssh.sh
# shellcheck source=scripts/lib/remote-quote.sh
source scripts/lib/remote-quote.sh
quoted="$(kiz_remote_quote "$@")"
server="$(kiz_server_name)" || exit 1
if [[ -n "$server" ]]; then
  # relative to the home folder, where ssh starts; quoted: it goes into the server's shell
  dir="${KIZ_SERVER_DIR:-kiz}"
  # shellcheck disable=SC2088  # the ~ is for the server's shell, not this one
  if [[ "$dir" == "~/"* ]]; then qdir="~/$(kiz_remote_quote "${dir#\~/}")"; else qdir="$(kiz_remote_quote "$dir")"; fi
  # kiz's own ssh settings, as for a target (scripts/lib/target-ssh.sh; ClearAllForwardings: a Host with LocalForward,
  # README's `Host kiz`, would take the screens' ports here too), and no connection the user opened
  exec ssh "${KIZ_SSH_OPTS[@]}" -o ControlMaster=no -o ControlPath=none "$server" "cd $qdir && $quoted"
fi
if [[ -z "${KIZ_LOCAL:-}" ]] && command -v aws >/dev/null && [[ "$(scripts/dev-ec2.sh status 2>/dev/null)" == *running* ]]; then
  exec scripts/dev-ec2.sh ssh "cd ~/kiz && $quoted"
fi
exec "$@"
