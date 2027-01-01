#!/usr/bin/env bash
# Share the dashboard through a Cloudflare Tunnel, behind Cloudflare Access (passkeys or Entra ID). Run on kiz server.
#   scripts/share.sh setup    ask for the values, write .env, start share-tunnel
#   scripts/share.sh status   show the address and check that Cloudflare Access is in front of it
#   scripts/share.sh off      stop sharing (the dashboard is local-only again)
# No port is opened on this server: cloudflared connects out to Cloudflare. The tunnel token is read with
# masked input, kept in .env only and handed to cloudflared as a secret file; it is never printed.
# kiz does not change anything in Cloudflare: the steps there are shown for the user to do.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/lib/env.sh
source scripts/lib/env.sh
# shellcheck source=scripts/lib/ui.sh
source scripts/lib/ui.sh
[[ -f .env ]] || die_cmd ".env not found: kiz is not installed here yet. Install it:" "./kiz install"

get_env() { env_get "$1" ""; }   # as Compose reads it (quotes off), the same as the containers see
TEAM_RE='^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'
AUD_RE='^[0-9a-f]{64}$'
HOST_RE='^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$'

# A Cloudflare tunnel token is base64 of {"a": account, "t": tunnel id, "s": secret}; read on stdin (not argv)
is_tunnel_token() {
  python3 -c '
import base64, json, sys
try:
    d = json.loads(base64.b64decode(sys.stdin.read().strip(), validate=True))
    ok = isinstance(d, dict) and all(isinstance(d.get(k), str) and d[k] for k in ("a", "t", "s"))
except Exception:
    ok = False
sys.exit(0 if ok else 1)' <<< "$1"
}

case "${1:-setup}" in
  off)
    env_set COMPOSE_PROFILES ""
    ./kiz stop share-tunnel >/dev/null 2>&1 || true
    ./kiz rm -f share-tunnel >/dev/null 2>&1 || true
    ./kiz up -d kiz-dashboard >/dev/null
    echo "Sharing is off."
    echo "The tunnel and the Access application stay in Cloudflare; delete them there if you will not share again."
    exit 0 ;;
  status)
    host="$(get_env KIZ_SHARE_HOST)" team="$(get_env KIZ_SHARE_TEAM)"
    [[ -n "$host" && "$(get_env COMPOSE_PROFILES)" == *share* ]] || { echo "Sharing is off."; exit 0; }
    answer="$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' --max-time 15 "https://$host/" || true)"
    # this team's sign-in only: another team's Access, or the name further down the URL, lets anyone in
    if [[ -n "$team" && "$answer" == "302 https://$team.cloudflareaccess.com/"* ]]; then
      echo "https://$host/ -> Cloudflare Access sign-in: OK"
      exit 0
    fi
    echo "https://$host/ answers '${answer:-nothing}', not the Cloudflare Access sign-in." >&2
    echo "  Check in Cloudflare: an Access application (self-hosted) for $host, and the tunnel's public hostname." >&2
    exit 1 ;;
  setup) ;;
  *) echo "usage: ./kiz share setup|status|off" >&2; exit 1 ;;
esac

[[ -t 0 ]] || { echo "run this in an interactive terminal" >&2; exit 1; }
ask() {  # ask VAR "question" regex
  local cur value; cur="$(get_env "$1")"
  while true; do
    read -r -p "$2${cur:+ [$cur]}: " value
    value="${value:-$cur}"
    [[ "$value" =~ $3 ]] && { printf '%s' "$value"; return; }
    echo "  That is not in the right form. Try again." >&2
  done
}
cat <<'TXT'
This shares the dashboard through Cloudflare (no port is opened on this server). First, in Cloudflare:
  1. Have Cloudflare run the DNS of the domain to share on
  2. In Zero Trust, create a tunnel (cloudflared) and keep the token it shows
  3. Add a public hostname to that tunnel (e.g. kiz.example.com) with the service http://kiz-dashboard:8090
  4. Create an Access application (self-hosted) for the same hostname
       - Login methods: Passkeys (and Entra ID if you need it)
       - Policy (Allow): the e-mail addresses or the domain of the people who may look
       - Keep the application's AUD tag (64 characters)
  5. Keep your team name (<team> in <team>.cloudflareaccess.com)
  Give the Cloudflare account itself a passkey or a security key too: whoever takes it over can let anyone in.
TXT
host="$(ask KIZ_SHARE_HOST "Public hostname (e.g. kiz.example.com)" "$HOST_RE")"
team="$(ask KIZ_SHARE_TEAM "Cloudflare Access team name" "$TEAM_RE")"
aud="$(ask KIZ_SHARE_AUD "Access application AUD tag (64 characters)" "$AUD_RE")"

token=""
if [[ -n "$(get_env KIZ_SHARE_TUNNEL_TOKEN)" ]]; then
  read -r -p "Enter the tunnel token again? [y/N]: " again
  [[ "$again" == [yY]* ]] || token="$(get_env KIZ_SHARE_TUNNEL_TOKEN)"
fi
while [[ -z "$token" ]]; do
  saved="$(stty -g)"; trap 'stty "$saved"; printf "\n"; exit 130' INT TERM
  stty -echo; printf 'Tunnel token (not shown): '
  IFS= read -r token || true; stty "$saved"; trap - INT TERM; printf '\n'
  if [[ -z "$token" ]]; then echo "Nothing was entered, so .env was not changed." >&2; exit 1; fi
  if ! is_tunnel_token "$token"; then
    echo "  That is not in the right form (not a Cloudflare tunnel token). Try again." >&2
    token=""
  fi
done
echo "Got the token (${#token} characters)."

env_set KIZ_SHARE_HOST "$host"
env_set KIZ_SHARE_TEAM "$team"
env_set KIZ_SHARE_AUD "$aud"
env_set KIZ_SHARE_TUNNEL_TOKEN "$token"
env_set COMPOSE_PROFILES share
./kiz up -d kiz-dashboard
# cloudflared reads the token once at start, and a changed secret does not make Compose recreate it
./kiz up -d --force-recreate share-tunnel
cat <<TXT

Sharing started: https://$host/
  - Viewers register their passkey on the sign-in screen: "Don't have a passkey? Set one up."
  - Check it:  ./kiz share status
  - Stop it:   ./kiz share off
TXT
