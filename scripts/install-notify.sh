#!/usr/bin/env bash
# ./kiz install, step "notifications": ask for the Teams Workflows URL and save it in .env.
# Notifications are optional: pressing Enter (or running without a terminal and without
# TEAMS_SEC_URL in the environment) writes an empty TEAMS_SEC_URL=, which kiz reads as
# "not set up yet". The next ./kiz install asks again; ./kiz notify set-teams-url sets it any time.
# The URL is a secret: it is never printed (only its host and length).
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/lib/ui.sh
source scripts/lib/ui.sh
# shellcheck source=scripts/lib/env.sh
source scripts/lib/env.sh


# Read a secret from the terminal, echoing one '*' per character (max 40 shown,
# so a pasted 300-character URL does not flood the screen). Backspace works.
# Result in SECRET.
read_secret() {
  local prompt="$1" char shown=0 max=40
  SECRET=""
  # Turn terminal echo off for the WHOLE input. `read -s` alone re-enables echo between
  # characters, and a pasted URL arriving in that gap would be printed in clear text.
  _KIZ_STTY="$(stty -g)"
  trap 'stty "$_KIZ_STTY"; printf "\n"; exit 130' INT TERM
  stty -echo
  printf '%s' "$prompt"
  while IFS= read -r -n1 char; do
    [[ -z "$char" ]] && break                      # Enter
    if [[ "$char" == $'\x7f' || "$char" == $'\b' ]]; then
      if [[ -n "$SECRET" ]]; then
        SECRET="${SECRET%?}"
        if (( ${#SECRET} < max && shown > 0 )); then printf '\b \b'; shown=$((shown - 1)); fi
      fi
      continue
    fi
    SECRET+="$char"
    if (( shown < max )); then printf '*'; shown=$((shown + 1)); fi
  done
  stty "$_KIZ_STTY"
  trap - INT TERM
  if (( ${#SECRET} > max )); then printf '…'; fi
  printf '\n'
}

# Show enough of a URL to confirm it is the right one, without revealing the signature.
describe_url() {
  local host="${1#https://}"
  printf 'https://%s/… (%d characters)' "${host%%[/?]*}" "${#1}"
}

[[ -f .env ]] || die_cmd ".env not found: kiz is not installed here yet. Install it:" "./kiz install"
if grep -q '^TEAMS_SEC_URL=.' .env; then
  say "Teams: already set (kept)"
  exit 0
fi

url="${TEAMS_SEC_URL:-}"
if [[ -z "$url" && -t 0 ]]; then
  echo "Where should kiz send alerts? Paste a Teams Workflows webhook URL"
  echo "(Teams > channel > Workflows > 'Post to a channel when a webhook request is received')."
  for attempt in 1 2 3; do
    read_secret "Teams URL (Enter to skip): "
    url="$SECRET"
    [[ -z "$url" || "$url" == https://* ]] && break
    warn "That does not start with https:// ($attempt/3)"
    url=""
  done
fi

if [[ -z "$url" ]]; then
  env_set TEAMS_SEC_URL ""
  say "Teams: $(yellow "skipped.") kiz will not send alerts until you set it: $(cyan ./kiz notify set-teams-url)"
  exit 0
fi
[[ "$url" == https://* ]] || die "TEAMS_SEC_URL must be an https:// URL"
env_set TEAMS_SEC_URL "$url"
say "Teams: received $(describe_url "$url")"
