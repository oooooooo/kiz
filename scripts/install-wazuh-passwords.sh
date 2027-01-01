#!/usr/bin/env bash
# Part of ./kiz install and ./kiz update: Wazuh without its published default passwords.
#
#   scripts/install-wazuh-passwords.sh env    add the missing passwords to .env (nothing is started)
#   scripts/install-wazuh-passwords.sh apply  start the indexer and set its two users' passwords from .env;
#                                             demo users still on their published password get a random one
#   scripts/install-wazuh-passwords.sh screen  after the start: the Wazuh screen takes a changed API password
#
# KIZ_WAZUH_ADMIN_PASSWORD         the indexer's admin: the Wazuh screen's login, and the manager's Filebeat
#                                  (never in a container's environment: the manager gets it as a Compose
#                                  secret, see compose/wazuh-manager/kiz-indexer-password.sh)
# KIZ_WAZUH_KIBANASERVER_PASSWORD  the Wazuh screen's own user in the indexer
# KIZ_WAZUH_API_PASSWORD           the Wazuh API user wazuh-wui (the manager sets it on every start)
# compose/wazuh.override.yml hands them to the manager and the Wazuh screen.
#
# The indexer users are changed through its security REST API with its admin certificate, from inside
# its container: only the two passwords change (users people added in the screen are kept), and the
# values go in on stdin, never on a command line. They are never printed.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/lib/ui.sh
. scripts/lib/ui.sh
# shellcheck source=scripts/lib/env.sh
. scripts/lib/env.sh

NAMES="KIZ_WAZUH_ADMIN_PASSWORD KIZ_WAZUH_KIBANASERVER_PASSWORD KIZ_WAZUH_API_PASSWORD"
CERTS=/usr/share/wazuh-indexer/config/certs

# A password every part takes: 8-64 characters with upper and lower case, a digit and a symbol (the
# API's rule), and nothing a compose file ($), JSON, or the official scripts' sed and YAML could misread.
new_password() {
  local raw value
  raw="$(openssl rand -base64 48)" || return 1
  value="$(printf '%s' "$raw" | tr -dc 'A-Za-z0-9' | head -c 28)"
  (( ${#value} == 28 )) || return 1
  printf 'Kz9.%s' "$value"
}

cmd_env() {
  local name added=0 value
  for name in $NAMES; do
    [[ -n "$(env_get "$name" "")" ]] && continue
    value="$(new_password)" || die "could not make a random password (openssl rand failed)"
    env_set "$name" "$value"
    added=$((added + 1))
  done
  (( added == 0 )) || say "Generated $added Wazuh password(s) in .env (the Wazuh screen's login is admin / KIZ_WAZUH_ADMIN_PASSWORD)"
}

# indexer METHOD PATH: the request body comes on stdin; sets $status and $body
status="" body=""
indexer() {
  local out
  out="$(./kiz exec -T wazuh.indexer curl -sS --max-time 10 --resolve wazuh.indexer:9200:127.0.0.1 \
    --cacert "$CERTS/root-ca.pem" --cert "$CERTS/admin.pem" --key "$CERTS/admin-key.pem" \
    -H 'Content-Type: application/json' -X "$1" --data-binary @- -w '\n%{http_code}' \
    "https://wazuh.indexer:9200$2")" || { status=000; body="$out"; return 0; }
  status="${out##*$'\n'}"
  body="${out%$'\n'*}"
}

cmd_apply() {
  local name user pw
  # all three before anything starts: the manager reads the API password at its start, and the Wazuh
  # screen's settings (YAML) take only these characters as they are
  for name in $NAMES; do
    pw="$(env_get "$name" "")"
    [[ -n "$pw" ]] || die_cmd "$name is missing from .env. Make it:" "./kiz update"
    [[ "$pw" =~ ^[A-Za-z0-9._-]{8,64}$ ]] || die "$name in .env must be 8-64 letters, digits, '.', '_' or '-'"
  done
  ./kiz up -d wazuh.indexer
  local waited=0
  # the security API, not /: the indexer answers / (to the admin certificate) before its security index is
  # ready, and a password set then fails with HTTP 500 "Security index not initialized"
  until indexer GET /_plugins/_security/api/internalusers/admin < /dev/null && [[ "$status" == 200 ]]; do
    (( waited < ${KIZ_WAIT_SECONDS:-180} )) ||
      die_cmd "Wazuh indexer's users were not ready for ${KIZ_WAIT_SECONDS:-180} seconds (HTTP $status). Look at its log:" "./kiz logs wazuh.indexer"
    sleep 5; waited=$((waited + 5))
  done
  for user in admin kibanaserver; do
    if [[ "$user" == admin ]]; then name=KIZ_WAZUH_ADMIN_PASSWORD; else name=KIZ_WAZUH_KIBANASERVER_PASSWORD; fi
    pw="$(env_get "$name" "")"
    indexer PATCH "/_plugins/_security/api/internalusers/$user" \
      <<< "[{\"op\": \"add\", \"path\": \"/password\", \"value\": \"$pw\"}]"
    [[ "$status" == 200 ]] ||
      die "Wazuh indexer: setting the password of $user failed (HTTP $status): $(printf '%s' "$body" | head -c 200)"
  done
  close_demo_users
}

# The official users file also has demo users (kibanaro, logstash, readall, snapshotrestore) whose
# password is their own name, as published; kibanaro and readall can log in to the Wazuh screen and
# read. The indexer hides its hashes, so kiz tries that published password (without the admin
# certificate, which would log in by itself): a user it lets in gets a random password nobody keeps.
# Users whose password someone changed, and users people added, are left as they are.
OFFICIAL_USERS=vendor/wazuh-docker/single-node/config/wazuh_indexer/internal_users.yml
close_demo_users() {
  [[ -f "$OFFICIAL_USERS" ]] || die "$OFFICIAL_USERS is missing from the Wazuh deployment in vendor/"
  local users user code
  users="$(sed -n 's/^\([A-Za-z0-9_.-]*\):$/\1/p' "$OFFICIAL_USERS")"
  while IFS= read -r user; do
    case "$user" in "" | _meta | admin | kibanaserver) continue ;; esac
    code="$(printf 'user = "%s:%s"\n' "$user" "$user" | ./kiz exec -T wazuh.indexer curl -s --max-time 10 -o /dev/null \
      -w '%{http_code}' -K - --resolve wazuh.indexer:9200:127.0.0.1 --cacert "$CERTS/root-ca.pem" \
      "https://wazuh.indexer:9200/_plugins/_security/authinfo")" || code=000
    code="${code##*$'\n'}"
    case "$code" in
      200) ;;
      401) continue ;;                      # not the published password any more
      *) die "Wazuh indexer: could not check the demo user $user (HTTP $code)" ;;
    esac
    indexer PATCH "/_plugins/_security/api/internalusers/$user" \
      <<< "[{\"op\": \"add\", \"path\": \"/password\", \"value\": \"$(new_password)\"}]"
    [[ "$status" == 200 ]] || die "Wazuh indexer: closing the demo user $user failed (HTTP $status)"
    say "Closed the demo user $user (its published password no longer works)"
  done <<< "$users"
}

# The Wazuh screen writes its API settings once, at its first start (the official wazuh_app_config.sh
# keeps an existing file). After KIZ_WAZUH_API_PASSWORD changed, the password there is replaced; the
# value is read inside the container from its own environment, never from a command line.
cmd_screen() {
  local result
  # shellcheck disable=SC2016  # the awk program and $f are for the container's shell
  result="$(./kiz exec -T wazuh.dashboard sh -c '
    f=/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml
    [ -f "$f" ] || { echo missing; exit 0; }
    awk '\''BEGIN { pw = ENVIRON["API_PASSWORD"] }
      /^ *- 1513629884013:/ { ours = 1 } /^ *- [0-9]+:/ && !/1513629884013/ { ours = 0 }
      ours && /^ *password: / { line = $0; sub(/password: .*/, "", line); line = line "password: " pw; if (line != $0) changed = 1; $0 = line }
      { print } END { exit changed ? 0 : 3 }'\'' "$f" > "$f.kiz" && mv "$f.kiz" "$f" && echo changed ||
      { rc=$?; rm -f "$f.kiz"; [ "$rc" = 3 ] && echo same || echo "failed $rc"; }')" ||
    die_cmd "could not read the Wazuh screen's API settings. Look at its log:" "./kiz logs wazuh.dashboard"
  case "$result" in
    same | missing) ;;
    changed) say "The Wazuh screen takes the new API password: restarting it"; ./kiz restart wazuh.dashboard ;;
    *) die "could not update the Wazuh screen's API settings ($result)" ;;
  esac
}

case "${1:-}" in
  env) cmd_env ;;
  apply) cmd_apply ;;
  screen) cmd_screen ;;
  *) echo "usage: scripts/install-wazuh-passwords.sh env|apply|screen" >&2; exit 2 ;;
esac
