#!/usr/bin/env bash
# The keys agents send to kiz server with. None is ever shown: each goes to a clipboard or a pipe only.
#   Zabbix: one key per target, computed by kiz server from the master key in .env (KIZ_ZABBIX_AGENT_MASTER_KEY,
#   docs/decisions.md, 70.): kiz-core makes the target's Zabbix host with it (kiz_core/zabbix/hostkey.py), and the
#   agent sends with it (scripts/zabbix-agent-setup.sh). The key every target shared before (KIZ_ZABBIX_AGENT_PSK)
#   is kept for the hosts not moved yet, and never handed out again.
#   Wazuh: one key per agent, made by kiz server's Wazuh manager (docs/decisions.md, 3.): the agent connects with it
#   and enrolls no other way (scripts/wazuh-agent-setup.sh).
#   OTel: a one-time token for one target's certificate, from kiz's CA (compose/step-ca/token.sh, docs/decisions.md
#   86.): valid 15 minutes, for that name only, taken once. The target's Collector sends with the certificate it
#   gets; the target renews it itself. The CA's password (KIZ_CA_PASSWORD) never leaves kiz server.
#
#   ./kiz agent-key --copy zabbix|wazuh|otel <name>  put it on the clipboard of the machine you run this on (never shown); the
#                              line ./kiz scan <host> prints asks for it on the target, where you paste it. Nothing is
#                              written to the target from here (AGENTS.md: only what the user runs there)
#   scripts/agent-key.sh env   ./kiz install, ./kiz update: make the Zabbix keys and the CA's password in .env when
#                              missing (never printed; the CA's password is never replaced: the CA's keys open with it)
#   ./kiz agent-key --print zabbix|wazuh|otel <name>  the key alone, for a pipe only (what --copy on a PC asks kiz server for,
#                              and what kiz server's own Wazuh line pipes into the setup)
#   scripts/agent-key.sh keyed wazuh <name>  on kiz server, for ./kiz scan <host>: whether kiz made the key of every
#                              registration of <name>: kiz, other or none. Changes nothing
#   scripts/agent-key.sh prune wazuh [--dry-run]  ./kiz update: once enrollment is closed, removes the registrations
#                              kiz did not key, once; later ones are only named
set -euo pipefail

# kiz_is_key <text>: a key Zabbix takes: hex, whole bytes, 16 to 256 of them (32 to 512 digits). Two checks, not
# ^[0-9a-f]{32,512}$: macOS's regex counts at most 255 repeats, and that would also take an odd number of digits.
kiz_is_key() { [[ "$1" =~ ^[0-9a-f]+$ ]] && (( ${#1} >= 32 && ${#1} <= 512 && ${#1} % 2 == 0 )); }
# kiz_is_token <text>: a one-time token's form (a JWT: three base64url parts), what compose/step-ca/token.sh prints
kiz_is_token() { [[ "$1" =~ ^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$ ]]; }
cd "$(dirname "$0")/.."
# shellcheck source=scripts/lib/ui.sh
. scripts/lib/ui.sh
# shellcheck source=scripts/lib/env.sh
. scripts/lib/env.sh

# kiz_wazuh_name <name>: a name Wazuh takes for an agent (its rule: letters, digits and . _ -, 2 to 128 long), and
# not starting with . _ or - (the line ./kiz scan prints takes names of that start only, and - would read as an
# option of manage_agents). The agent's name is the ssh name the scan gives the line (WAZUH_AGENT_NAME=<ssh name>).
kiz_wazuh_name() { [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] && (( ${#1} >= 2 && ${#1} <= 128 )); }

# The agents whose keys kiz made, one file per agent ID, in the manager's volume: "<name> <sha256 of its client.keys
# line>". The hash, not the ID and name alone: records outlive agents and Wazuh may give an ID again, so an agent
# someone enrolled through 1515 under that ID and name would pass as kiz's. A file of its own per agent, not one
# list, so two runs at once cannot drop each other's line. The hash is taken inside the container from stdin (an
# argument would show in ps). /var/ossec/etc is the wazuh group's to write: a link put in place of the folder is
# refused, not followed by chown and chmod.
KEYED=/var/ossec/etc/kiz-keyed
# shellcheck disable=SC2016  # expanded by the manager container's shell
RECORD_SH='set -e
umask 027
if [ -L "$1" ]; then echo "$1 is a link: kiz does not follow it as root" >&2; exit 1; fi
mkdir -p "$1"
if [ "$(id -u)" = 0 ]; then chown root:wazuh "$1"; fi
chmod 750 "$1"
h="$(sha256sum | cut -d " " -f 1)"
t="$(mktemp "$1/.new.XXXXXX")"
trap '\''rm -f "$t"'\'' EXIT
trap "exit 130" INT TERM HUP
printf "%s %s\n" "$3" "$h" > "$t"
if [ "$(id -u)" = 0 ]; then chown root:wazuh "$t"; fi
chmod 640 "$t"
mv -f "$t" "$1/$2"'
# prints "kiz" when the record of ID $2 is name $3 with the hash of the client.keys line on stdin
# shellcheck disable=SC2016  # expanded by the manager container's shell
CHECK_SH='set -e
h="$(sha256sum | cut -d " " -f 1)"
if [ -f "$1/$2" ] && [ "$(cat "$1/$2")" = "$3 $h" ]; then echo kiz; else echo other; fi'

# kiz_wazuh_line <id> <name> [<seconds>]: the agent's key (base64) and its client.keys line, as "<base64> <line>" on stdout, as
# the manager has them. Its shape is not checked here: a registration kiz did not make may hold an address instead of
# "any", and it must still be judged and removed (kiz_wazuh_shape checks a key before it is handed out).
# <seconds>: asked again for that long; right after an add, Wazuh at times says the ID is not present yet.
kiz_wazuh_line() {
  local id="$1" name="$2" left="${3:-0}" out b64 line re
  until out="$("${m[@]}" /var/ossec/bin/manage_agents -j -e "$id" </dev/null 2>/dev/null)"; do
    (( left > 0 )) ||
      die_cmd "kiz server's Wazuh did not give the key of $name (ID $id). Whether kiz server's parts run:" "./kiz status"
    left=$((left - 1))
    sleep 1
  done
  re='^[[:space:]]*\{"error":[[:space:]]*0,[[:space:]]*"data":[[:space:]]*"([A-Za-z0-9+/]+=*)"[[:space:]]*\}[[:space:]]*$'
  [[ "$out" =~ $re ]] || die "kiz server's Wazuh gave the key of $name (ID $id) in a form kiz does not know, so it is not handed out."
  b64="${BASH_REMATCH[1]}"
  # the key reaches base64 on its stdin, never in its arguments (ps shows those to every user)
  line="$(base64 -d <<< "$b64" 2>/dev/null)" || die "kiz server's Wazuh gave a key of $name (ID $id) that is not base64, so nothing was changed."
  [[ -n "$line" && "$line" != *[[:cntrl:]]* ]] || die "kiz server's Wazuh gave a key of $name (ID $id) that is not one line, so nothing was changed."
  printf '%s %s\n' "$b64" "$line"
}

# kiz_wazuh_shape <id> <name> <client.keys line>: stop unless it is "<id> <name> any <64 hex>", the shape of a key
# kiz made (manage_agents -a any)
kiz_wazuh_shape() {
  local re='^([0-9]{3,8}) ([A-Za-z0-9._-]+) any [0-9a-f]{64}$'
  if ! [[ "$3" =~ $re && "${BASH_REMATCH[1]}" == "$1" && "${BASH_REMATCH[2]}" == "$2" ]]; then
    die "kiz server's Wazuh gave a key of $2 (ID $1) that is not \"<ID> <name> any <64 hex digits>\", so it is not handed out."
  fi
}

# kiz_wazuh_whose <name>: sorts kiz server's registrations of agent <name>: the one whose key kiz made goes to
# $mine (its ID) and $b64 (its key), the others to $others. Reads only: nothing is made or removed here.
kiz_wazuh_whose() {
  local name="$1" listed ids id got whose
  listed="$("${m[@]}" /var/ossec/bin/agent_control -l </dev/null 2>/dev/null)" ||
    die_cmd "kiz server's Wazuh did not answer (its list of agents), so no key was made or changed. Whether kiz server's parts run:" "./kiz status"
  ids="$(awk -v n="$name" -F', ' '$2 == ("Name: " n) {sub(/^ *ID: /, "", $1); print $1}' <<< "$listed")"
  for id in $ids; do
    [[ "$id" =~ ^[0-9]{3,8}$ ]] || die "kiz server's Wazuh lists $name with an ID kiz does not know ($id), so nothing was changed. This is a kiz bug: report it with that line of ./kiz exec -T wazuh.manager /var/ossec/bin/agent_control -l."
    got="$(kiz_wazuh_line "$id" "$name")" || exit 1
    whose="$(printf '%s\n' "${got#* }" | "${m[@]}" sh -c "$CHECK_SH" sh "$KEYED" "$id" "$name")" ||
      die_cmd "could not read which agents kiz made a key for (on kiz server's Wazuh), so nothing was changed. Whether kiz server's parts run:" "./kiz status"
    if [[ "$whose" == kiz ]]; then
      if [[ -n "$mine" ]]; then
        die "kiz noted more than one agent named $name as its own (IDs $mine $id), so nothing was changed. kiz makes one per name: this is a kiz bug. Report it with these IDs."
      fi
      kiz_wazuh_shape "$id" "$name" "${got#* }"
      mine="$id" b64="${got%% *}"
    else
      others+=("$id")
    fi
  done
}

# kiz_wazuh_closed: whether kiz server's Wazuh takes no enrollment through port 1515: 0 closed, 1 open or not closed
# in the running settings (the container was not made again yet), 2 not known (the manager did not answer).
# Removed agents would enroll again at once through an open 1515, under their names.
kiz_wazuh_closed() {
  local published
  # ":0": not published (as docker compose port says it); anything else may be open
  published="$(./kiz port wazuh.manager 1515 2>/dev/null)" || return 2
  [[ "$published" == :0 ]] || return 1
  # its answer printed: docker exec exits 1 for a manager that does not answer too
  local said
  said="$("${m[@]}" sh -c "if $CLOSED_SH; then echo closed; else echo open; fi" sh /var/ossec/etc/ossec.conf </dev/null 2>/dev/null)" ||
    said=""
  case "$said" in closed) return 0 ;; open) return 1 ;; *) return 2 ;; esac
}

# kiz_wazuh_key <name>: on kiz server, the Wazuh key of agent <name> alone on stdout: base64 of its client.keys line
# "<id> <name> any <64 hex>", what Wazuh's own manage_agents -e gives. What was done goes to stderr, without the key.
kiz_wazuh_key() {
  local name="$1" id got mine="" others=() b64="" line="" out re
  kiz_wazuh_whose "$name"
  if (( ${#others[@]} )) && [[ -n "$keep_others" ]]; then
    echo "kiz server's Wazuh has a registration of $name whose key kiz did not make (ID ${others[*]}), so kiz did not change it and gave no key." >&2
    exit 3
  fi
  if (( ${#others[@]} )); then
    local closed=0
    kiz_wazuh_closed || closed=$?
    if (( closed == 1 )); then
      die_cmd "kiz server's Wazuh still takes enrollment through port 1515, so nothing was changed: a registration of $name removed now could enroll again at once. Close it: run this on kiz server, then this command again:" "./kiz update"
    elif (( closed != 0 )); then
      die_cmd "kiz could not tell whether kiz server's Wazuh still takes enrollment through port 1515 (its manager did not answer), so nothing was changed. Whether kiz server's parts run (on kiz server):" "./kiz status"
    fi
  fi
  # registered without a key from kiz (through port 1515 before kiz closed it, or by a person): whoever did holds those keys
  for id in ${others[@]+"${others[@]}"}; do
    "${m[@]}" /var/ossec/bin/manage_agents -r "$id" </dev/null >/dev/null 2>&1 ||
      die_cmd "kiz server's Wazuh did not remove the agent $name (ID $id), which was registered without a key from kiz, so no key was made. Whether kiz server's parts run:" "./kiz status"
  done
  if [[ -n "$mine" ]]; then
    echo "kiz server's Wazuh: the key kiz made for $name (ID $mine)." >&2
    (( ${#others[@]} == 0 )) || echo "kiz server's Wazuh: removed the other registrations of $name (ID ${others[*]}), which were not made by kiz." >&2
    printf '%s\n' "$b64"
    return 0
  fi
  if ! out="$("${m[@]}" /var/ossec/bin/manage_agents -a any -n "$name" </dev/null 2>&1)"; then
    if (( ${#others[@]} )); then
      printf '%s %s\n' "$(paint_err '1;31' 'ERROR:')" "kiz server's Wazuh did not add the agent $name again: $(printf '%s' "$out" | tail -n 1 | tr -d '\000-\037'), and the old registration of $name (ID ${others[*]}) is gone, so $name sends nothing to kiz server until this works. Whether kiz server's parts run, then the same command again (it makes $name):" >&2
      cmd_err "./kiz status"
      cmd_err "./kiz agent-key --copy wazuh $name"
      exit 1
    fi
    die_cmd "kiz server's Wazuh did not add the agent $name: $(printf '%s' "$out" | tail -n 1 | tr -d '\000-\037'). Whether kiz server's parts run:" "./kiz status"
  fi
  re='Agent added with ID ([0-9]{3,8})\.'
  [[ "$out" =~ $re ]] || die "kiz server's Wazuh added the agent $name but did not say its ID. Run this again: kiz makes it again."
  id="${BASH_REMATCH[1]}"
  got="$(kiz_wazuh_line "$id" "$name" 15)" || exit 1
  b64="${got%% *}" line="${got#* }" got=""
  kiz_wazuh_shape "$id" "$name" "$line"
  printf '%s\n' "$line" | "${m[@]}" sh -c "$RECORD_SH" sh "$KEYED" "$id" "$name" >/dev/null ||
    die "kiz server's Wazuh added the agent $name (ID $id), but kiz could not note that it made it. Run this again: kiz makes it again."
  if (( ${#others[@]} )); then
    echo "kiz server's Wazuh: $name (ID ${others[*]}) was not registered with a key from kiz, so kiz removed it and added it again (ID $id). Its old key no longer connects." >&2
  else
    echo "kiz server's Wazuh: added the agent $name (ID $id)." >&2
  fi
  printf '%s\n' "$b64"
}

# The registrations in the manager's client.keys, one line each: "kiz <id> <name>" when kiz made that key (its
# record holds the line's hash), else "other <id> <name>". Run inside the container: the keys never leave it.
# shellcheck disable=SC2016  # expanded by the manager container's shell
SORT_SH='keys="$1" keyed="$2"
[ -f "$keys" ] || exit 0
while IFS= read -r line || [ -n "$line" ]; do
  id="${line%% *}"; rest="${line#* }"; name="${rest%% *}"
  case "$id" in ""|"#"*|"!"*) continue ;; esac
  case "$name" in ""|"!"*) continue ;; esac
  sum="$(printf "%s\n" "$line" | sha256sum)" || exit 1
  h="${sum%% *}"
  case "$h" in ????????????????????????????????????????????????????????????????) ;; *) exit 1 ;; esac
  # a record kiz cannot read is no answer: kiz would take its own agent for one it did not key
  rec=""
  if [ -e "$keyed/$id" ]; then rec="$(cat "$keyed/$id")" || exit 1; fi
  if [ "$rec" = "$name $h" ]; then echo "kiz $id $name"; else echo "other $id $name"; fi
done < "$keys"'
# exit 0 when the running settings close enrollment (<remote_enrollment>no inside <auth>)
# shellcheck disable=SC2016  # expanded by the manager container's shell
CLOSED_SH='awk '\''/<auth>/ {a = 1} /<\/auth>/ {a = 0}
  a && /<remote_enrollment>[[:space:]]*no[[:space:]]*<\/remote_enrollment>/ {ok = 1} END {exit !ok}'\'' "$1"'
# the clean-up of the registrations from before enrollment was closed is done (kiz-keyed/.pruned)
# shellcheck disable=SC2016  # expanded by the manager container's shell
PRUNED_SH='if [ -f "$1/.pruned" ]; then echo yes; else echo no; fi'
# shellcheck disable=SC2016  # expanded by the manager container's shell
MARK_SH='set -e
umask 027
if [ -L "$1" ]; then echo "$1 is a link: kiz does not follow it as root" >&2; exit 1; fi
mkdir -p "$1"
: > "$1/.pruned"'

# kiz_lock: one ./kiz agent-key at a time changes kiz server's agents. An agent is added before kiz notes it as its
# own (RECORD_SH): a clean-up in between would take it for one registered without a key from kiz and remove it.
# kiz_lock [seconds]: without seconds, waits KIZ_LOCK_SECONDS and stops kiz when it is taken; with seconds, returns 1
kiz_lock() {
  command -v flock >/dev/null ||
    die "flock is missing on this machine (util-linux), and kiz needs it to change kiz server's Wazuh agents one at a time, so nothing was changed. Install util-linux, then run this again."
  mkdir -p config
  { exec 9>>config/.wazuh-agents.lock; } 2>/dev/null ||
    die "kiz cannot write $(pwd)/config/.wazuh-agents.lock (owner, group, mode: $(ls -ld config/.wazuh-agents.lock 2>/dev/null || echo missing)), so nothing was changed. Run this as the user that runs kiz."
  flock -w "${1:-${KIZ_LOCK_SECONDS:-120}}" 9 || {
    [[ -z "${1:-}" ]] || return 1   # a reader with its own wait: it says it was busy
    die "another ./kiz agent-key (or ./kiz update) is changing kiz server's agents, so nothing was changed. Run this again when it has ended."
  }
  export KIZ_AGENTS_LOCKED=1   # ./kiz core zabbix-host-key, run from here, is inside this lock
}

# kiz_shown <name>: a name from the manager, safe to print (registrations through 1515 chose their own names)
kiz_shown() { printf '%q' "${1//[[:cntrl:]]/}"; }

# kiz_add_steps <name>: how the user gives <name> a key from kiz (which also removes a registration kiz did not key)
kiz_add_steps() {
  local name="$1" version
  if [[ "$name" == kiz-server ]]; then
    local line
    version="$(sed -n 's/^WAZUH_VERSION=//p' versions.env)"
    if line="$(WAZUH_VERSION="$version" scripts/install-host-agent.sh --line)" && [[ -n "$line" ]]; then
      echo "    Run on kiz server (it gives kiz server's own agent a key from kiz):" >&2
      cmd_err "$line"
    else
      echo "    kiz could not make the line that gives kiz server's own agent a key (scripts/install-host-agent.sh, above). ./kiz update shows it again." >&2
    fi
  elif kiz_wazuh_name "$name"; then
    echo "    To give it a key from kiz, on your PC in the kiz folder (it prints the line to run on $name and the key's step):" >&2
    cmd_err "./kiz scan $name"
  else
    echo "    Its name is not one kiz gives a server, so kiz has no line for it. If it is one of your servers, set it up with ./kiz scan <its ssh name> (the name kiz then gives it is its ssh name)." >&2
  fi
}

# kiz_wazuh_prune [--dry-run]: on kiz server, after enrollment is closed (docs/decisions.md, 3.): the registrations
# made through port 1515 before (no key from kiz) are removed, once. Later ones a person added: only named (the
# user's decision of 2026-11-16). --dry-run: names what would be removed on stdout, changes nothing.
kiz_wazuh_prune() {
  local dry="${1:-}" sorted done_ verdict id name rc=0 published bug=" "
  local -a ours=() todo=()
  if ! sorted="$("${m[@]}" sh -c "$SORT_SH" sh /var/ossec/etc/client.keys "$KEYED" </dev/null 2>/dev/null)" ||
     ! done_="$("${m[@]}" sh -c "$PRUNED_SH" sh "$KEYED" </dev/null 2>/dev/null)"; then
    warn_cmd "kiz server's Wazuh did not answer (its registrations), so kiz removed none. Whether kiz server's parts run:" "./kiz status"
    return 1
  fi
  # two registrations under one name that kiz noted as its own: a kiz bug, that name is left as it is
  while read -r verdict id name; do
    [[ "$verdict" == kiz ]] || continue
    if [[ " ${ours[*]-} " == *" $name "* ]]; then bug+="$name "; fi
    ours+=("$name")
  done <<< "$sorted"
  while read -r verdict id name; do
    [[ "$verdict" == other ]] || continue
    if [[ "$bug" == *" $name "* ]]; then continue; fi
    todo+=("$id $name")
  done <<< "$sorted"
  for name in $bug; do
    warn "kiz noted more than one registration of $(kiz_shown "$name") as its own, so kiz removed none of that name. kiz makes one per name: this is a kiz bug. Report it with that name."
    rc=1
  done
  if [[ "$dry" == --dry-run ]]; then
    [[ "$done_" == no ]] || return "$rc"
    for id in "${todo[@]+"${todo[@]}"}"; do
      echo "  $(kiz_shown "${id#* }") (ID ${id%% *})"
    done
    return "$rc"
  fi
  if [[ "$done_" == yes ]]; then
    for id in "${todo[@]+"${todo[@]}"}"; do
      name="${id#* }" id="${id%% *}"
      warn "kiz server's Wazuh has a registration of $(kiz_shown "$name") (ID $id) whose key kiz did not make. kiz removed the ones from before it closed enrollment, and leaves this one: added by a person, or one kiz could not note as its own."
      kiz_add_steps "$name"
    done
    return "$rc"
  fi
  if ! kiz_wazuh_closed; then
    warn_cmd "kiz server's Wazuh still takes enrollment through port 1515, or kiz could not tell, so kiz removed no registration (an agent removed now could enroll again at once). Whether kiz server's parts run, then ./kiz update again:" "./kiz status"
    return 1
  fi
  for id in "${todo[@]+"${todo[@]}"}"; do
    name="${id#* }" id="${id%% *}"
    if "${m[@]}" /var/ossec/bin/manage_agents -r "$id" </dev/null >/dev/null 2>&1; then
      warn "kiz server's Wazuh: removed $(kiz_shown "$name") (ID $id), registered through port 1515 before kiz closed it, without a key from kiz. Its agent sends nothing to kiz server until it has its own key, and kiz server drops what it knew of that server (its packages) until then."
      kiz_add_steps "$name"
    else
      warn "kiz server's Wazuh did not remove $(kiz_shown "$name") (ID $id), registered without a key from kiz. ./kiz update tries again."
      rc=1
    fi
  done
  if (( rc == 0 )); then
    "${m[@]}" sh -c "$MARK_SH" sh "$KEYED" </dev/null >/dev/null ||
      { warn "kiz could not note that the clean-up is done: ./kiz update checks again."; rc=1; }
  fi
  return "$rc"
}

NAME=KIZ_ZABBIX_AGENT_PSK
m=(./kiz exec -T wazuh.manager)
# --keep-others (./kiz scan, docs/decisions.md 75. 1-A): a registration of the name kiz did not make stops it (exit 3),
# checked in the same step, under the same lock, as the key is taken; without it such registrations are made again
keep_others=""
if [[ "${1:-}" == --print && "${2:-}" == wazuh && $# -eq 4 && "$4" == --keep-others ]]; then
  keep_others=1
  set -- "$1" "$2" "$3"
fi
mode="${1:-}" tool="" agent=""
if [[ "$mode" == prune ]]; then
  [[ "${2:-}" == wazuh && $# -le 3 && ( $# -lt 3 || "$3" == --dry-run ) ]] ||
    die "usage: scripts/agent-key.sh prune wazuh [--dry-run] (./kiz update: the Wazuh registrations kiz did not key)"
  kiz_lock
  kiz_wazuh_prune "${3:-}"
  exit $?
fi
if [[ ( "$mode" == --print || "$mode" == --copy ) && $# -le 1 ]]; then
  # it let one broken-into server send as any other (2026-11-21): each server has its own key now
  if [[ "$mode" == --print && -f .env ]]; then   # asked by ./kiz agent-key --copy of a PC with kiz from before
    die_cmd "kiz server no longer hands out the Zabbix key every server shared: each server has its own. A PC asks for that key only with a kiz older than kiz server's (its ./kiz agent-key --copy): update kiz on that PC (in its kiz folder: git pull), then there, for each server:" \
      "./kiz agent-key --copy zabbix <name>" "<name>" "the name ./kiz scan gives that server"
  fi
  die_cmd "each server has its own Zabbix key (kiz no longer hands out one for every server). For one server:" \
    "./kiz agent-key $mode zabbix <name>" "<name>" "the name ./kiz scan gives that server"
fi
if [[ "$mode" == keyed ]] || [[ "$mode" == --print || "$mode" == --copy ]]; then
  tool="${2:-}" agent="${3:-}"
  [[ "$mode" != keyed || ( "$tool" == wazuh && $# -eq 3 ) ]] || die "usage: scripts/agent-key.sh keyed wazuh <name> (whether kiz made the Wazuh key of <name>: kiz, other or none)"
  [[ ( "$tool" == wazuh || "$tool" == zabbix || "$tool" == otel ) && $# -eq 3 ]] || die_cmd "usage: ./kiz agent-key $mode zabbix|wazuh|otel <name> (the Zabbix or Wazuh key, or the OTel token, of one server)" "./kiz agent-key $mode zabbix <name>" "<name>" "the name ./kiz scan gives that server"
  what="Wazuh cannot take $(printf '%q' "$agent") as an agent name"
  [[ "$tool" != zabbix ]] || what="kiz gives no Zabbix key to a server named $(printf '%q' "$agent")"
  [[ "$tool" != otel ]] || what="kiz gives no OTel token to a server named $(printf '%q' "$agent")"
  if ! kiz_wazuh_name "$agent"; then
    if [[ "$agent" == *@* ]]; then
      die_cmd "$what (no @). Give the server a name in ~/.ssh/config (Host <name>, with HostName and User), then:" "./kiz scan <name>" "<name>" "the name you gave it in ~/.ssh/config"
    fi
    die "$what: letters, digits and . _ - only, 2 to 128 of them, starting with a letter or a digit."
  fi
  # kiz server's own agent has a key of its own (KIZ_ZABBIX_SELF_PSK): a target must never get a key in its name
  if [[ "$tool" == zabbix && "$(printf '%s' "$agent" | tr '[:upper:]' '[:lower:]')" == kiz-server ]]; then
    die "kiz-server is kiz server's own name in Zabbix, and its agent has its own key (./kiz install sets it up), so kiz gives no target a key in that name. Give the server another name in ~/.ssh/config."
  fi
  # an IP address: kiz's CA would name an address, not a server, and the gateway takes names only
  if [[ "$tool" == otel && "$agent" =~ ^[0-9.]+$ ]]; then
    die_cmd "$agent is an IP address: kiz gives OTel tokens to server names only. Give the server a name in ~/.ssh/config (Host <name>, with HostName $agent), then:" "./kiz scan <name>" "<name>" "the name you gave it in ~/.ssh/config"
  fi
  # kiz server's own values, the gateway's and the CA's names (kiz_core/otlp_gateway.py refuses them too)
  case "$(printf '%s' "$agent" | tr '[:upper:]' '[:lower:]')" in
    kiz-server | kiz-otlp | kiz-ca | localhost)
      [[ "$tool" != otel ]] || die "$agent is a name of kiz server's own (its values, its gateway, its CA), so kiz gives no target a token in that name. Give the server another name in ~/.ssh/config." ;;
  esac
fi
case "$mode" in
  env)
    # the targets' shared key (kept for the hosts not moved yet), kiz server's own agent's (KIZ_ZABBIX_SELF_PSK,
    # compose.yaml) and the master key each target's own key comes from: never one for two, or a target could send
    # the values of kiz server, or make the key of every other server
    for name in "$NAME" KIZ_ZABBIX_SELF_PSK KIZ_ZABBIX_AGENT_MASTER_KEY; do
      have="$(env_get "$name" "")"
      if [[ -n "$have" ]] && ! kiz_is_key "$have"; then
        # no agent can have registered with it (Zabbix refuses it, and so did bootstrap): a new one costs nothing
        warn "$name in .env was not a key Zabbix takes (32 to 512 hex digits): kiz makes a new one."
        have=""
      elif [[ "$name" == KIZ_ZABBIX_SELF_PSK && -n "$have" && "$have" == "$(env_get "$NAME" "")" ]]; then
        # bootstrap refuses it, and only kiz server's own agent has it: ./kiz update recreates that agent
        warn "$name in .env was the targets' key ($NAME), so a target could send as kiz server: kiz makes a new one."
        have=""
      elif [[ "$name" == KIZ_ZABBIX_AGENT_MASTER_KEY && -n "$have" &&
              ( "$have" == "$(env_get "$NAME" "")" || "$have" == "$(env_get KIZ_ZABBIX_SELF_PSK "")" ) ]]; then
        # kiz-core refuses it: a target holding the shared key would make every server's own key from it
        warn "$name in .env was another of kiz's Zabbix keys, so a target could make every server's key from it: kiz makes a new one (the servers given a key from it get theirs again with ./kiz agent-key --copy zabbix <name>)."
        have=""
      fi
      if [[ -z "$have" ]]; then
        # the agents already registered keep theirs: a new key only when there is none
        key="$(openssl rand -hex 32)" || die "could not make a random key (openssl rand failed)"
        [[ "$key" =~ ^[0-9a-f]{64}$ ]] || die "could not make a random key (openssl rand gave no 64 hex digits)"
        env_set "$name" "$key"
      fi
    done
    # the CA's keys are locked with it when the CA is set up (compose/step-ca/start.sh): made once, never replaced
    if [[ -z "$(env_get KIZ_CA_PASSWORD "")" ]]; then
      key="$(openssl rand -hex 32)" || die "could not make a random password (openssl rand failed)"
      [[ "$key" =~ ^[0-9a-f]{64}$ ]] || die "could not make a random password (openssl rand gave no 64 hex digits)"
      env_set KIZ_CA_PASSWORD "$key"
    fi ;;
  keyed)   # on kiz server, for ./kiz scan <host>: kiz (its key is kiz's), other (a registration kiz did not key), none,
           # busy (a key is being made: added before kiz notes it as its own, it would read as "other")
    kiz_lock "${KIZ_KEYED_LOCK_SECONDS:-10}" || { echo busy; exit 0; }
    mine="" others=() b64=""
    kiz_wazuh_whose "$agent"
    b64=""
    if (( ${#others[@]} )); then echo other; elif [[ -n "$mine" ]]; then echo kiz; else echo none; fi ;;
  --print)
    if [[ -t 1 ]]; then
      die_cmd "the agents' key is a secret: it goes to a clipboard or a pipe, never to the screen. To put it on this machine's clipboard:" \
        "./kiz agent-key --copy${tool:+ $tool $agent}"
    fi
    if [[ ! -f .env ]]; then   # a PC: kiz server has it
      [[ -z "${KIZ_FORWARDED:-}" ]] || die_cmd "kiz is not installed on this machine." "./kiz install"
      [[ "$tool" != wazuh ]] || KIZ_FORWARDED=1 exec scripts/on-server.sh ./kiz agent-key --print "$tool" "$agent" ${keep_others:+--keep-others}
      said="$(mktemp)"
      trap 'rm -f "$said"' EXIT
      rc=0
      KIZ_FORWARDED=1 scripts/on-server.sh ./kiz agent-key --print "$tool" "$agent" 2>"$said" || rc=$?
      cat "$said" >&2
      if (( rc )) && [[ "$tool" == zabbix ]] && grep -q 'usage: ./kiz agent-key --print wazuh' "$said"; then
        # kiz server's agent-key.sh from before knows the Wazuh keys only
        die_cmd "kiz server runs a kiz older than this PC's, which has no key per server for Zabbix yet. Update it: on kiz server, in its kiz folder:" "./kiz update"
      fi
      if (( rc )) && [[ "$tool" == otel ]] && grep -qE 'usage: ./kiz agent-key --print (wazuh|zabbix\|wazuh) ' "$said"; then
        # kiz server's agent-key.sh from before knows no OTel tokens
        die_cmd "kiz server runs a kiz older than this PC's, which has no CA for the servers' certificates yet. Update it: on kiz server, in its kiz folder:" "./kiz update"
      fi
      exit "$rc"
    fi
    if [[ "$tool" == otel ]]; then
      # kiz's CA makes it (compose/step-ca/token.sh); stdin closed: docker exec would read what a caller pipes in
      said="$(mktemp)"
      trap 'rm -f "$said"' EXIT
      token="$(./kiz exec -T step-ca /kiz/token.sh "$agent" 2>"$said" </dev/null)" || {
        sed 's/^/  /' "$said" >&2
        die_cmd "kiz's CA gave no token for $agent. Whether kiz server's parts run (the CA is step-ca):" "./kiz status"
      }
      kiz_is_token "$token" ||
        die "kiz's CA gave no token for $agent (not a token's form), so nothing was handed out."
      # kiz-core notes the server, to say when its values never come (kiz_core/otel_cards.py): no note, no token
      ./kiz exec -T kiz-core python -m kiz_core otel-token "$agent" 2>"$said" </dev/null || {
        sed 's/^/  /' "$said" >&2
        # kiz-core's image from before this kiz knows no otel-token: the scripts were updated, the image was not
        grep -q "invalid choice" "$said" &&
          die_cmd "kiz-core runs an image older than this kiz, so it could not note that $agent is given a token, and none was handed out. Update kiz server's parts: on kiz server, in its kiz folder:" "./kiz update"
        die_cmd "kiz-core could not note that $agent is given a token, so none was handed out. Whether kiz server's parts run:" "./kiz status"
      }
      printf '%s\n' "$token"
      exit 0
    fi
    kiz_lock
    if [[ "$tool" == wazuh ]]; then kiz_wazuh_key "$agent"; exit 0; fi
    # kiz-core in the one-shot kiz-bootstrap container (the Admin password's only one): the key alone on stdout,
    # what it did on stderr
    said="$(mktemp)"
    trap 'rm -f "$said"' EXIT
    rc=0
    # stdin closed: compose run would read on what the caller pipes in (a script run with bash -s, 2026-11-21)
    key="$(./kiz core zabbix-host-key "$agent" 2>"$said" </dev/null)" || rc=$?
    cat "$said" >&2
    if (( rc )); then
      if grep -q "invalid choice: 'zabbix-host-key'" "$said"; then
        # git pull ran here, ./kiz update not yet: the kiz-core image is the one from before
        die_cmd "kiz server's kiz-core is older than its kiz folder, so it makes no Zabbix key per server yet. Build it (on kiz server):" "./kiz update"
      fi
      exit 1
    fi
    [[ "$key" =~ ^[0-9a-f]{64}$ ]] || die "kiz server's Zabbix gave no key of $agent (not 64 hex digits), so nothing was handed out."
    printf '%s\n' "$key" ;;
  --copy)
    clip=() paste=() clear=()   # this machine's clipboard, how to read it back (and clear it): WSL, macOS, Wayland, X
    if command -v clip.exe >/dev/null; then clip=(clip.exe) paste=(powershell.exe -NoProfile -Command Get-Clipboard)
    elif command -v pbcopy >/dev/null; then clip=(pbcopy) paste=(pbpaste)
    elif command -v wl-copy >/dev/null; then clip=(wl-copy) paste=(wl-paste -n) clear=(wl-copy --clear)
    elif command -v xclip >/dev/null; then clip=(xclip -selection clipboard) paste=(xclip -selection clipboard -o)
    elif command -v xsel >/dev/null; then clip=(xsel --clipboard --input) paste=(xsel --clipboard --output)
    fi
    (( ${#clip[@]} )) || die "this machine ($(hostname)) has no clipboard command (clip.exe, pbcopy, wl-copy, xclip or xsel), so the key cannot be copied without showing it. Run ./kiz agent-key --copy on the PC you log in to the target from (where kiz is checked out)."
    key="$(scripts/agent-key.sh --print "$tool" "$agent")" || exit 1
    if [[ "$tool" == wazuh ]]; then
      [[ "$key" =~ ^[A-Za-z0-9+/]+=*$ ]] || die "kiz server gave no Wazuh key of $agent (not base64), so nothing was copied."
    elif [[ "$tool" == otel ]]; then
      kiz_is_token "$key" || die "kiz server gave no OTel token of $agent (not a token's form), so nothing was copied."
    else
      [[ "$key" =~ ^[0-9a-f]{64}$ ]] || die "kiz server gave no Zabbix key of $agent (not 64 hex digits), so nothing was copied."
    fi
    printf '%s' "$key" | "${clip[@]}" || die "${clip[0]} did not take the key"
    if [[ "$tool" == otel ]]; then
      say "The OTel key of $agent is on the clipboard of this machine ($(hostname)). Paste it where the line on $agent asks for it (OTel key:). It holds for 15 minutes, once."
    elif [[ "$tool" == wazuh ]]; then
      say "The Wazuh key of $agent is on the clipboard of this machine ($(hostname)). Paste it where the line on $agent asks for it (Wazuh key:)."
    else
      say "The Zabbix key of $agent is on the clipboard of this machine ($(hostname)). Paste it where the line on $agent asks for it (Agent key:)."
    fi
    # off the clipboard after a while (copy, ssh, sudo's password, paste), unless something else was copied since.
    # Only where kiz can read the clipboard back: else it would clear the user's.
    wait_s="${KIZ_CLIPBOARD_SECONDS:-180}"
    [[ "$wait_s" =~ ^[0-9]+$ ]] || wait_s=180
    back="$("${paste[@]}" 2>/dev/null | tr -d '\r\n')" || back=""
    if [[ "$back" == "$key" ]]; then
      (
        trap '' HUP   # the terminal closing (ssh to the target in another window, then this one closed) stops nothing
        sleep "$wait_s"
        now="$("${paste[@]}" 2>/dev/null | tr -d '\r\n')" || now=""
        if [[ "$now" == "$key" ]]; then
          if (( ${#clear[@]} )); then "${clear[@]}"; else printf '' | "${clip[@]}"; fi
        fi
      ) </dev/null >/dev/null 2>&1 &
      disown 2>/dev/null || true
      echo "kiz clears the clipboard in $wait_s seconds if it still holds the key."
    else
      echo "kiz cannot read this clipboard back (${paste[0]} did not return the key), so it does not clear it: clear it yourself after pasting (copy something else)."
    fi
    if [[ "${clip[0]}" == clip.exe ]]; then
      echo "Windows also keeps it in the clipboard history when that is on (Win+V): after pasting, open Win+V and delete it there."
    fi ;;
  *) die_cmd "usage: ./kiz agent-key --copy zabbix|wazuh|otel <name> (the Zabbix or Wazuh key, or the OTel token, of one server, on this machine's clipboard, never shown)" "./kiz agent-key --copy zabbix <name>" "<name>" "the name ./kiz scan gives that server" ;;
esac
