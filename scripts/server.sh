#!/usr/bin/env bash
# The production kiz server, from your PC over SSH (./kiz server <command>).
#   ./kiz server ssh                shell on the server
#   ./kiz server tunnel             dashboard (:5490), Zabbix (:5491) and Wazuh (:5492) on localhost
#   ./kiz server status             whether kiz's parts run on the server (in color, like ./kiz status there)
#   ./kiz server logs [service...]  follow logs on the server
# Target: KIZ_SERVER, or the one name in .kiz-server (gitignored; scripts/lib/kiz-server.sh). Anything ssh accepts:
# a Host from ~/.ssh/config (recommended: keeps user, key and port there) or user@host.
#   echo monitor01 > .kiz-server
# KIZ_SERVER_DIR: where kiz lives on the server (default: kiz, i.e. ~/kiz).
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/lib/ui.sh
source scripts/lib/ui.sh

usage() { echo "usage: ./kiz server ssh|tunnel|status|logs [part...]" >&2; exit 2; }

# shellcheck source=scripts/lib/kiz-server.sh
source scripts/lib/kiz-server.sh
# shellcheck source=scripts/lib/remote-quote.sh
source scripts/lib/remote-quote.sh
target="$(kiz_server_name)" || exit 1
dir="${KIZ_SERVER_DIR:-kiz}"

cmd="${1:-}"
case "$cmd" in ssh | tunnel | status | logs) ;; *) usage ;; esac
shift
if [[ -z "$target" ]]; then
  die_cmd "no kiz server set. Write its ssh name here once:" "echo <ssh name> > .kiz-server" \
    "<ssh name>" "the name you use with ssh to log in to kiz server (a Host in ~/.ssh/config), e.g. kiz"
fi
# Goes into a command the server's shell runs: quoted, except a leading ~/ (the home folder there)
# shellcheck disable=SC2088  # the ~ is for the server's shell, not this one
if [[ "$dir" == "~" ]]; then qdir="~"
elif [[ "$dir" == "~/"* ]]; then qdir="~/$(kiz_remote_quote "${dir#\~/}")"
else qdir="$(kiz_remote_quote "$dir")"; fi

# A Host with LocalForward (README's `Host kiz`, the block ./kiz install prints) would open the screens' ports on
# every ssh to it: a second ssh, while `ssh kiz` holds them, would fail. Only the tunnel forwards.
noforward=(-o ClearAllForwardings=yes)
case "$cmd" in
  ssh)
    exec ssh "${noforward[@]}" "$target"
    ;;
  tunnel)
    echo "Dashboard: http://localhost:5490   Zabbix: http://localhost:5491   Wazuh: http://localhost:5492   (Ctrl+C to close)"
    if [[ -z "${KIZ_NO_BROWSER:-}" ]] && command -v open >/dev/null; then
      (for _ in $(seq 30); do
        if curl -s -o /dev/null --max-time 1 http://localhost:5490/healthz; then open http://localhost:5490/; break; fi
        sleep 1
      done) &
    fi
    # Per port: one the config already forwards on localhost, forwarded again, ends ssh (ExitOnForwardFailure);
    # one it does not would never open. Matched on the listen side as `ssh -G` prints it ("5490",
    # "[127.0.0.1]:5490", "[]:5490"), whole port only (15490 is the dev EC2's tunnel). Any address (empty, *,
    # 0.0.0.0, ::) holds localhost's port too; a LAN address does not, so localhost still needs its own.
    cfg="$(ssh -G -- "$target" 2>/dev/null)" || cfg=""
    forwards=()
    for port in 5490 5491 5492; do
      if ! awk -v p="$port" '
        tolower($1) == "localforward" {
          if ($2 == p) f = 1
          else if ((i = match($2, ":[0-9]+$")) && substr($2, i + 1) == p) {
            bind = tolower(substr($2, 1, i - 1)); gsub(/^\[|\]$/, "", bind)
            if (bind == "" || bind ~ /^(\*|0\.0\.0\.0|::|localhost|127\.0\.0\.1|::1)$/) f = 1
          }
        }
        END {exit !f}' <<< "$cfg"; then
        forwards+=(-L "$port:127.0.0.1:$port")
      fi
    done
    # ${a[@]+...}: an empty array is an unbound variable under set -u on macOS's bash 3.2
    exec ssh -N -o ExitOnForwardFailure=yes ${forwards[@]+"${forwards[@]}"} "$target"
    ;;
  status)
    # Over ssh the server's output is not a terminal, so it would print no colors: ask for them when
    # this terminal shows them (the same rule as scripts/lib/ui.sh).
    color=""
    if [[ -z "${NO_COLOR:-}" ]] && { [[ "${CLICOLOR_FORCE:-}" == 1 ]] || [[ -t 1 ]]; }; then color="CLICOLOR_FORCE=1 "; fi
    exec ssh "${noforward[@]}" "$target" "cd $qdir && ${color}./kiz status"
    ;;
  logs)
    services=""
    if [[ $# -gt 0 ]]; then services=" $(kiz_remote_quote "$@")"; fi
    exec ssh "${noforward[@]}" -t "$target" "cd $qdir && ./kiz logs -f --tail 100$services"
    ;;
esac
