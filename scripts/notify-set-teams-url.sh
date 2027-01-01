#!/usr/bin/env bash
# Set or replace one secret in .env with masked input, then apply it.
# (Editing .env by hand works too: then run ./kiz update.)
#   scripts/notify-set-teams-url.sh TEAMS_SEC_URL
# The value is never printed; only its host and length are shown for confirmation.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/lib/env.sh
source scripts/lib/env.sh
# shellcheck source=scripts/lib/ui.sh
source scripts/lib/ui.sh

var="${1:?usage: scripts/notify-set-teams-url.sh VAR_NAME}"
[[ "$var" =~ ^[A-Z_][A-Z0-9_]*$ ]] || { echo "invalid variable name: $var" >&2; exit 1; }
[[ -t 0 ]] || { echo "run this in an interactive terminal" >&2; exit 1; }

# saving is 1 only while env_set runs: the script ends there only when env_set fails (set -e), and the EXIT trap
# then says the URL was not saved
not_saved() {
  if (( saving )); then
    die_cmd "$var was not saved: .env keeps the old value (the reason is above). Who may write .env and its folder:" \
      "ls -ld $(printf '%q %q' "$PWD" "$PWD/.env")"
  fi
}
saved="$(stty -g)"
# On Ctrl-C, read puts back the terminal it found (echo off) after the INT trap: the terminal is restored on
# exit, after that (and .env's temporary copy removed, as env.sh's own EXIT trap does)
saving=0
trap 'stty "$saved"; _kiz_env_cleanup; not_saved' EXIT
trap 'printf "\n"; exit 130' INT   # TERM: bash's own end (143) runs the EXIT trap too
stty -echo                      # echo off for the whole input (pasted text never shows)
printf '%s: ' "$var"
value="" shown=0
while IFS= read -r -n1 c; do
  [[ -z "$c" ]] && break
  if [[ "$c" == $'\x7f' || "$c" == $'\b' ]]; then
    if [[ -n "$value" ]]; then
      value="${value%?}"
      if (( ${#value} < 40 && shown > 0 )); then printf '\b \b'; shown=$((shown - 1)); fi
    fi
    continue
  fi
  value+="$c"
  if (( shown < 40 )); then printf '*'; shown=$((shown + 1)); fi
done
stty "$saved"; trap - INT
if (( ${#value} > 40 )); then printf '…'; fi
printf '\n'

[[ -n "$value" ]] || { echo "nothing entered; .env unchanged" >&2; exit 1; }
if [[ "$value" == https://* ]]; then
  host="${value#https://}"
  echo "Received: https://${host%%[/?]*}/… (${#value} characters)"
else
  echo "Received: ${#value} characters"
fi

[[ -f .env ]] || die_cmd ".env not found: kiz is not installed here yet. Install it:" "./kiz install"
if [[ "$var" == *_URL && "$value" != https://* ]]; then
  echo "$var must be an https:// URL; .env unchanged" >&2; exit 1
fi
saving=1
env_set "$var" "$value"
saving=0
echo "Updated $var in .env"

# Docker refusing (no docker group) is not "kiz server is stopped": it may run with the old URL
projects="$(docker compose ls -q)" ||
  die_cmd "Docker did not say whether kiz server runs (see above), so nothing may use the new URL yet. Apply it with:" \
    "./kiz update"
if grep -qx kiz <<<"$projects"; then
  # kiz.toml is read with the new URL before kiz-core is made again: one that does not read would leave kiz-core
  # stopped, its watchdogs too
  ./kiz run --rm --no-deps kiz-core check-config >/dev/null ||
    die_cmd "config/kiz.toml does not read with the new URL (see above), so kiz-core still sends to the old one. After fixing config/kiz.toml, apply it with:" "./kiz update"
  ./kiz up -d kiz-core ||
    die_cmd "kiz-core did not start again with the new URL. Whether kiz server's parts run:" "./kiz status"
  ./kiz core check-config >/dev/null ||
    die_cmd "kiz-core is not running with the new URL. Whether kiz server's parts run:" "./kiz status"
  # the test goes out from kiz-core: sent while Zabbix still has the old URL, it would hide that
  ./kiz core bootstrap >/dev/null ||
    die_cmd "Zabbix did not take the new URL, so its alerts still go to the old one, and no test was sent. Apply it again with:" "./kiz update"
  echo "Applied to Zabbix"
  ./kiz core test-notify
else
  echo "kiz server is not running here, so nothing uses the new URL yet. Start kiz server with it, then send a test:"
  cmd_out "./kiz update"
  cmd_out "./kiz notify test"
fi
