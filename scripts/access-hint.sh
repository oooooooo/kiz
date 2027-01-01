#!/usr/bin/env bash
# ./kiz install, the end: how to open the screens, checked rather than guessed, so nobody has to
# look up what to put in "ssh -L ... <server>" or wonder whether a tunnel is needed at all.
#   1. the dashboard must answer on this server first; if not, say how to look into it
#   2. WSL, not over SSH: ask Windows itself (curl.exe) whether it reaches localhost:5490
#   3. a desktop session here (DISPLAY / WAYLAND_DISPLAY, not over SSH): open it in this browser
#   4. otherwise the screens are out of reach from the PC by design (127.0.0.1 only):
#      print the ~/.ssh/config lines and the SSH tunnel, filled in with the address the user came in on
#      (SSH_CONNECTION)
# When the dashboard is reachable, only its URL is printed. --urls-shown (./kiz install, which lists the
# URLs itself): nothing then; only what the user has to do (a tunnel, a fix) is printed.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/lib/ui.sh
source scripts/lib/ui.sh
# shellcheck source=scripts/lib/env.sh
source scripts/lib/env.sh

urls_shown=false
[[ "${1:-}" != --urls-shown ]] || urls_shown=true
proc="${KIZ_PROC:-/proc}"   # tests point this at a fake /proc/version
# the ports can be moved in .env (a port another program uses); the tunnel keeps the same numbers on the PC
dash="$(env_get KIZ_DASHBOARD_PORT 5490)"
url="http://localhost:$dash"
reachable() { $urls_shown || echo "  $(cyan "$url")"; }
tunnel="" forwards=()
for port in "$dash" "$(env_get KIZ_ZABBIX_WEB_PORT 5491)" "$(env_get KIZ_WAZUH_WEB_PORT 5492)"; do
  tunnel+="${tunnel:+ }-L $port:127.0.0.1:$port"
  forwards+=("LocalForward 127.0.0.1:$port 127.0.0.1:$port")
done
user="${USER:-$(id -un)}"

# 1. Here first (the dashboard may still be starting).
answered=false
for _ in $(seq 0 "${KIZ_HEALTH_WAIT:-60}"); do
  if curl -fsS -o /dev/null --max-time 3 "http://127.0.0.1:$dash/healthz" 2>/dev/null; then answered=true; break; fi
  sleep 1
done
if ! $answered; then
  echo "  $(yellow "The dashboard does not answer on this server yet") (http://127.0.0.1:$dash)."
  echo "  Look at:  $(cyan ./kiz ps)   and   $(cyan ./kiz logs kiz-dashboard)"
  exit 0
fi

if [[ -z "${SSH_CONNECTION:-}" ]]; then
  # 2. WSL: this PC is kiz server; Windows reaches WSL's localhost unless localhostForwarding is off.
  if grep -qi microsoft "$proc/version" 2>/dev/null; then
    if command -v curl.exe >/dev/null; then
      code="$(curl.exe -s -o NUL -w '%{http_code}' --max-time 5 "$url/healthz" 2>/dev/null | tr -d '\r' || true)"
      if [[ "$code" == 200 ]]; then
        reachable
      else
        echo "  $(yellow "Windows does not reach $url") (WSL's localhost forwarding is off)."
        echo "  Turn it on: in Windows, add to %UserProfile%\\.wslconfig"
        echo "      $(cyan "[wsl2]")"
        echo "      $(cyan "localhostForwarding=true")"
        echo "  then run in Windows PowerShell:  $(cyan "wsl --shutdown")   and start WSL and $(cyan "./kiz up -d") again."
      fi
    else
      echo "  $(cyan "$url") $(dim "(not checked from Windows)")"
    fi
    exit 0
  fi
  # 3. A browser on this machine.
  if [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]]; then
    reachable
    exit 0
  fi
fi

# 4. From another PC, through an SSH tunnel: the lines for ~/.ssh/config, filled in to be copied as they are.
port=22 how=""
if [[ -n "${SSH_CONNECTION:-}" ]]; then
  # "client-ip client-port server-ip server-port": the address this session reached the server on
  read -r _ _ address port <<< "$SSH_CONNECTION"
  # a private address (a cloud VPC, NAT) is the server's own side: the PC may come in by another one
  if [[ "$address" =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|fd|fe80) ]]; then
    how="$(dim "$address is this server's address on its own network. If your PC reaches it at another address (a public IP), put that after HostName.")"
  fi
else
  address="$(hostname -f 2>/dev/null || hostname)"
  how="$(dim "Replace $address with the name you use to log in to this server with ssh (or its address).")"
fi
port_opt=""
[[ "$port" == 22 ]] || port_opt="-p $port "

# the screens listen on this server's 127.0.0.1 only: an SSH tunnel is the way in
echo "  To open the screens from your PC, add this to ~/.ssh/config $(bold "on your PC"):"
echo
echo "      $(cyan "Host kiz")"
echo "        $(cyan "HostName $address")"
echo "        $(cyan "User $user")"
[[ "$port" == 22 ]] || echo "        $(cyan "Port $port")"
echo "        $(cyan "ExitOnForwardFailure yes")"
for f in "${forwards[@]}"; do echo "        $(cyan "$f")"; done
echo
echo "  Then run this $(bold "on your PC") and open $(cyan "$url") (Ctrl+C closes it):"
echo
echo "      $(cyan "ssh kiz")"
echo
echo "  Or, without ~/.ssh/config:"
echo "      $(cyan "ssh $port_opt$tunnel $user@$address")"
if [[ -n "$how" ]]; then
  echo
  echo "  $how"
fi
