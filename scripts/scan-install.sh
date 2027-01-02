#!/usr/bin/env bash
# ./kiz scan <ssh-host>, when the Wazuh agent or the kiz agent of <ssh-host> must be set up or upgraded: does it on
# <ssh-host> over kiz's own ssh connection (scripts/scan-host.sh opened it) and the target's sudo (docs/decisions.md 75.)
#
#   scripts/scan-install.sh <ssh-host> <its host name, as the scan read it> <kiz's ssh connection (socket)>
#
# What runs as root there is scripts/wazuh-agent-setup.sh of this folder, with the versions and hashes of this
# folder's versions.env. kiz server (KIZ_SERVER, else .kiz-server; never the dev EC2 or this machine) gives the agent's
# key, and only once the root process on <ssh-host> has said it is ready for it: sudo has taken the password (if it
# asks for one) and the setup's own checks passed. A sudo password is asked here on the PC's terminal, never echoed, and
# goes only to sudo there. Neither the key nor the password goes into a file, the clipboard, an argument, an
# environment variable, the screen or a log, on either machine: both go on the ssh connection, the password to sudo,
# the key to the root process (sudo's log_input records what the command reads; the setup stops where sudo records it).
# Exit 0: set up (connected, or waiting for its first report); 1: not set up, and what was done is said.
set -euo pipefail

# is_newer <version there> <version of this kiz>: 0 when the package there is newer than the one this kiz installs
# (<version>-1, Wazuh's release), 1 when not, 2 when it is no version kiz reads. dpkg's and rpm's form: an epoch ("1:",
# newer than any without one), x.y.z, a release ("-2"; none is 1). Base 10: "08" is no octal
is_newer() {
  local re='^(([0-9]{1,9}):)?([0-9]{1,9})\.([0-9]{1,9})\.([0-9]{1,9})(-([0-9]{1,9}))?$' a b
  [[ "$1" =~ $re ]] || return 2
  a=("${BASH_REMATCH[2]:-0}" "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}" "${BASH_REMATCH[5]}" "${BASH_REMATCH[7]:-1}")
  [[ "$2-1" =~ $re ]] || return 2
  b=("${BASH_REMATCH[2]:-0}" "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}" "${BASH_REMATCH[5]}" "${BASH_REMATCH[7]:-1}")
  local i
  for i in 0 1 2 3 4; do
    if (( 10#${a[i]} != 10#${b[i]} )); then (( 10#${a[i]} > 10#${b[i]} )); return; fi
  done
  return 1
}
# key_is_for <key> <host>: 0 when kiz server's answer is one key of the form kiz makes for <host>: base64 of
# "<3 to 8 digit ID> <host> any <64 hex>", whole (no byte dropped on the way: bash drops a NUL), nothing more
key_is_for() {
  local LC_ALL=C line pad re='^[0-9]{3,8} ([A-Za-z0-9._-]+) any [0-9a-f]{64}$'
  [[ "$1" =~ ^[A-Za-z0-9+/]+(=?=?)$ ]] && (( ${#1} % 4 == 0 && ${#1} <= 512 )) || return 1
  pad="${BASH_REMATCH[1]}"
  line="$(printf '%s' "$1" | base64 -d 2> /dev/null)" || return 1
  # as many bytes as the base64 holds: none was a NUL or a last newline, which $(...) drops
  (( ${#line} == ${#1} * 3 / 4 - ${#pad} )) || return 1
  [[ "$line" =~ $re && "${BASH_REMATCH[1]}" == "$2" ]]
}
# fact <facts> <name>: the value of the first "<name>=" line of what the target said
fact() { awk -v k="$2" 'index($0, k "=") == 1 && !d {print substr($0, length(k) + 2); d = 1}' <<< "$1"; }
(return 0 2> /dev/null) && return 0   # sourced (tests): define the functions only

cd "$(dirname "$0")/.."
# shellcheck source=scripts/lib/ui.sh
source scripts/lib/ui.sh
# shellcheck source=scripts/lib/secrets-skip.sh
source scripts/lib/secrets-skip.sh
# shellcheck source=scripts/lib/setup-line.sh
source scripts/lib/setup-line.sh
# shellcheck source=scripts/lib/target-ssh.sh
source scripts/lib/target-ssh.sh
# shellcheck source=scripts/lib/kiz-server.sh
source scripts/lib/kiz-server.sh
# the secrets' variables, never exported (a value assigned to a variable the caller exported stays exported)
unset p key more

host="$1" target_hostname="$2" sock="$3"
again="./kiz scan $(printf '%q' "$host")"
# stop_foreign: kiz server has a registration of $host kiz did not make: kiz leaves it, and says how the user replaces it
# (decided 2026-12-28, 1-A: no option of ./kiz scan does it)
stop_foreign() {
  printf '%s %s\n' "$(paint_err '1;31' 'ERROR:')" "kiz server's Wazuh has a registration of $host whose key kiz did not make (registered through port 1515 before kiz closed it, or added by a person), so kiz did not change it, nor anything on $host. To replace it with one kiz makes (its old key stops working), on this PC in the kiz folder (it also puts the new key on the clipboard; kiz clears it), then scan again:" >&2
  cmd_err "./kiz agent-key --copy wazuh $(printf '%q' "$host")"
  cmd_err "$again"
  exit 1
}
# stop <what happened>: nothing was changed on the target, and how to try again
stop() {
  printf '%s %s\n' "$(paint_err '1;31' 'ERROR:')" "$1" >&2
  echo "    To try $host again, on this PC in the kiz folder:" >&2
  cmd_err "$again"
  exit 1
}

# kiz server: named, never guessed (a dev EC2 or this machine would make keys another kiz server does not know)
server="$(kiz_server_name)" || stop "kiz cannot tell which kiz server to get $host's Wazuh key from (above), so nothing was changed on $host."
if [[ -z "$server" ]]; then
  printf '%s %s\n' "$(paint_err '1;31' 'ERROR:')" "no kiz server is named on this PC, so kiz cannot get $host's Wazuh key, and nothing was changed on $host. Name it once, in the kiz folder, then scan again:" >&2
  cmd_err "echo <ssh name of kiz server> > .kiz-server"
  fill_err "<ssh name of kiz server>" "the name you use with ssh to log in to kiz server as its admin"
  cmd_err "$again"
  exit 1
fi
# the one asked from here on (scripts/on-server.sh): .kiz-server may change while the user types the password
export KIZ_SERVER="$server"
# kiz server's address, as the target is to send to it (the address of the admin ssh)
# (awk reads to the end: exiting at the first match would stop ssh with SIGPIPE, a failure under pipefail)
manager="$(ssh -G -- "$server" 2>/dev/null | awk '$1 == "hostname" && !h {h = $2} END {print h}')" || manager=""
[[ "$manager" =~ ^[A-Za-z0-9][A-Za-z0-9.:-]*$ ]] || stop "ssh gives no address for kiz server ($server) the agents could send to (ssh -G $server)."
case "$(printf '%s' "$host" | tr '[:upper:]' '[:lower:]')" in
  kiz-server) stop "kiz-server is kiz server's own agent's name, so kiz gives no target its key. Give $host another name in ~/.ssh/config." ;;
esac

# what goes to the target: this folder's pinned versions and hashes, the setup and the kiz agent
vars=()
for v in WAZUH_VERSION WAZUH_REPO_KEY_FPR BETTERLEAKS_VERSION BETTERLEAKS_SHA256_LINUX_X64 BETTERLEAKS_SHA256_LINUX_ARM64; do
  val="$(version_of "$v")" || exit 1
  case "$v" in
    WAZUH_VERSION | BETTERLEAKS_VERSION) [[ "$val" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] ;;
    WAZUH_REPO_KEY_FPR) [[ "$val" =~ ^[0-9A-F]{40}$ ]] ;;
    *) [[ "$val" =~ ^[0-9a-f]{64}$ ]] ;;
  esac || stop "$v in versions.env is $val, not a version (1.9.0), a sha256 (64 hex) or a key's fingerprint (40 hex, upper case)"
  vars+=("$v=$val")
done
wazuh_version="${vars[0]#*=}"
if ! agent="$(gz64_code scripts/kiz-agent)" || ! conf="$(gz64 config/betterleaks.toml)" ||
   ! setup="$(gz64_code scripts/wazuh-agent-setup.sh)"; then
  stop "could not read scripts/kiz-agent, config/betterleaks.toml or scripts/wazuh-agent-setup.sh of this kiz folder."
fi

# kiz server: reachable, its Wazuh of the version this PC installs, and what it would hand out for $host
said="$(scripts/on-server.sh ./kiz exec -T wazuh.manager /var/ossec/bin/wazuh-control info -v < /dev/null)" ||
  stop "could not reach kiz server ($server) over ssh, or its Wazuh did not answer (above), so nothing was changed on $host."
running="${said#v}"
running="${running%%[[:space:]]*}"
[[ "$running" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || stop "kiz server's Wazuh did not say its version (it said: $(printf '%s' "$said" | head -n 1 | tr -d '\000-\037')), so nothing was changed on $host."
if [[ "$running" != "$wazuh_version" ]]; then
  # an agent newer than its manager is refused by it; an older one is listed as outdated at every scan
  stop "kiz server's Wazuh is $running, and the kiz on this PC installs $wazuh_version, so nothing was changed on $host. Bring both to the same kiz: on kiz server, ./kiz update; on this PC, in the kiz folder, git pull."
fi
# the files config/kiz.toml skips: without them the kiz agent would read what the user chose to skip (10.)
if ! answer="$(scripts/on-server.sh ./kiz core secrets-skip < /dev/null 2> /dev/null)" || ! skip="$(secrets_skip_list "$answer")"; then
  stop "could not get the files to skip from kiz server (config/kiz.toml [secrets] skip: kiz-core does not run there, or runs a kiz older than this PC's: ./kiz update on kiz server), so nothing was changed on $host."
fi
# whose registration of $host kiz server's Wazuh has: kiz's is kept with its key (an upgrade), none is a new one;
# one kiz did not make is not replaced here (decided 2026-11-28: a key is made again only when the user says so)
keyed="$(scripts/on-server.sh ./kiz agent-key keyed wazuh "$host" < /dev/null 2> /dev/null)" || keyed=""
case "$keyed" in
  kiz | none) ;;
  other) stop_foreign ;;
  busy) stop "another ./kiz agent-key or ./kiz update is changing kiz server's Wazuh agents, so nothing was changed on $host. Try again in a minute." ;;
  *) stop "could not tell whose registration of $host kiz server's Wazuh has (kiz server did not answer, or runs a kiz older than this PC's: ./kiz update on kiz server), so nothing was changed on $host." ;;
esac

# What $host says, read as the ssh user (read-only): whether its sudo asks for a password, needs a terminal or is not
# allowed (C locale: sudo translates its messages), its Wazuh agent's version (kiz_wazuh_installed, as the setup reads
# it), whether it reaches kiz server's 1514, and the room for /var and /opt (where /opt is not yet: on /).
fn="$(bash -c 'source scripts/wazuh-agent-setup.sh && declare -f kiz_wazuh_installed')" ||
  stop "could not read scripts/wazuh-agent-setup.sh of this kiz folder."
# shellcheck disable=SC2016  # runs on $host
ask="$fn"'
LC_ALL=C; export LC_ALL
  if s="$(sudo -k -n -- /usr/bin/env true 2>&1 < /dev/null)"; then echo sudo=free
  else case "$s" in
    *"must have a tty"*) echo sudo=tty ;;
    *"password is required"* | *"interactive authentication is required"*) echo sudo=asks ;;
    *) echo "sudo=no $(printf "%s" "$s" | head -n 1 | tr -cd "[:print:]")" ;;
  esac; fi
  if command -v apt-get > /dev/null 2>&1; then echo pm=apt
  elif command -v dnf > /dev/null 2>&1 || command -v yum > /dev/null 2>&1; then echo pm=dnf
  else echo pm=none; fi
  echo "installed=$(kiz_wazuh_installed)"
  if timeout 8 bash -c '"$(printf '%q' "</dev/tcp/$manager/1514")"' > /dev/null 2>&1; then echo reach=ok; else echo reach=no; fi
  for d in /var /opt; do
    e="$d"; [ -e "$e" ] || e=/
    df -Pk "$e" 2> /dev/null | awk -v d="$d" "NR == 2 {print \"free=\" d \" \" \$4}"
  done'
# shellcheck disable=SC2016  # $(...) runs on $host, in the ssh user's shell there
facts="$(kiz_ssh "$sock" "$host" < /dev/null 'bash -c "$(echo '"$(printf '%s' "$ask" | gzip -9nc | base64 | tr -d '\n')"' | base64 -d | gunzip)"')" ||
  stop "could not ask $host whether it can be set up (ssh failed, above), so nothing was changed on it."
facts="$(no_control "$facts")"
sudo_says="$(fact "$facts" sudo)"
user="$(ssh -G -- "$host" 2> /dev/null | awk '$1 == "user" {u = $2} END {print u}')" || user="the ssh user"
case "$sudo_says" in
  free | asks) ;;
  tty) stop "sudo on $host needs a terminal (requiretty), and kiz runs it without one (a terminal there could record what is typed), so no password was asked and nothing was changed on $host. To let kiz set it up, take requiretty out of $host's sudo settings for your user (sudo visudo there)." ;;
  *) stop "$user may not run commands as root with sudo on $host (sudo said: ${sudo_says#no }), so nothing was changed on $host." ;;
esac
[[ "$(fact "$facts" pm)" != none ]] ||
  stop "$host has neither apt nor dnf or yum, which kiz installs the Wazuh agent with (Ubuntu, Debian and RHEL-like servers), so nothing was changed there."
installed="$(fact "$facts" installed)"
if [[ "$installed" == broken ]]; then
  stop "the Wazuh agent's package on $host is half installed or half removed, so kiz changed nothing there. On $host, finish it (sudo dpkg --configure -a), then scan again."
fi
# the version there must not go down (kiz holds the agent at the version of kiz server's Wazuh)
if [[ -n "$installed" ]]; then
  rc=0
  is_newer "$installed" "$wazuh_version" || rc=$?
  (( rc != 2 )) || stop "kiz could not read the version of the Wazuh agent on $host ($(printf '%s' "$installed" | tr -cd '[:print:]')), so nothing was changed there."
  (( rc != 0 )) || stop "the Wazuh agent on $host is $installed, newer than $wazuh_version-1 that this kiz installs, and kiz does not take it back, so nothing was changed there."
fi
[[ "$(fact "$facts" reach)" == ok ]] ||
  stop "$host cannot reach kiz server ($manager) on 1514 (tcp), where the Wazuh agent sends, so kiz made no key for it and changed nothing there. Open 1514 on kiz server (KIZ_AGENT_LISTEN=0.0.0.0 in its .env, then ./kiz update there) and in any firewall between."
for mount in /var /opt; do
  kb="$(awk -v m="$mount" 'index($0, "free=" m " ") == 1 {print substr($0, length(m) + 7); exit}' <<< "$facts")"
  [[ "$kb" =~ ^[0-9]{1,15}$ ]] || stop "kiz could not read the free space on $mount of $host (df -Pk), so nothing was changed there."
  # the agent takes about 50 MB (wazuh-agent 4.14.10: 48 MB installed, 14 MB downloaded), Betterleaks less; the rest
  # is room for its queue and logs
  (( kb >= 500 * 1024 )) || stop "$host has $((kb / 1024)) MB free on $mount, and kiz wants 500 MB there for the Wazuh agent, the kiz agent and their logs, so nothing was changed on $host."
done

# the password, when sudo there asks for one: here, on this PC's terminal, one host at a time
p=""
tty_open=""
restore_tty() { if [[ -n "$tty_open" ]]; then stty echo <&5 2> /dev/null || true; fi; }
if [[ "$sudo_says" == asks ]]; then
  if ! { exec 5<> "${KIZ_TTY:-/dev/tty}"; } 2> /dev/null; then
    stop "sudo on $host asks for a password, and this run has no terminal to ask it on (cron, or a pipe), so nothing was changed on $host. Run it at a terminal."
  fi
  tty_open=1
  trap 'restore_tty' EXIT
  trap 'restore_tty; exit 130' INT TERM HUP
  stty -echo <&5 2> /dev/null || true   # before the question: read -s hides only what is typed after it has started
  printf '%s' "sudo password of $user on $host (asked here on this PC; kiz gives it only to sudo on $host): " >&5
  while :; do   # a second at a time: bash leaves a Ctrl-C that comes just before read waits until read ends
    rc=0
    began=$SECONDS
    more=""   # bash 3.2 leaves it as it was after a second with nothing
    IFS= read -r -s -t 1 more <&5 || rc=$?
    p+="$more"   # what was typed in the second is not given again
    # bash 3.2 (macOS) says 1 for a second with nothing, as for the end of the input
    if (( rc > 128 || (rc && BASH_VERSINFO[0] < 4 && SECONDS > began) )); then continue; fi
    (( rc == 0 )) || { printf '\n' >&5; stop "no password was typed, so nothing was changed on $host."; }
    break
  done
  restore_tty
  printf '\n' >&5
fi

# The setup, through the same connection: a program run as the ssh user there starts sudo, which reads the connection
# itself: the password first (if it asks for one), then the root process reads the key. Nothing of the ssh user's
# reads either (it could pass them on); sudo reads one line for its password, so the key, sent only once the root
# process said kiz-ready, never reaches sudo's question. A wrong password, or a second question, waits for a line that
# does not come: kiz stops it after 60 s. The root process says kiz-root once sudo let it run, kiz-ready once its
# checks passed, kiz-configured once the agents are set up; each with this run's random word.
nonce="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
[[ "$nonce" =~ ^[0-9a-f]{32}$ ]] || stop "could not make a random value here (od /dev/urandom)."
mode="$sudo_says"
envs=("${vars[@]}" "WAZUH_MANAGER=$manager" "WAZUH_AGENT_NAME=$host" "KIZ_TARGET_HOSTNAME=$target_hostname"
      "KIZ_SECRETS_SKIP=$skip" "KIZ_AGENT_GZ=$agent" "KIZ_BL_CONFIG_GZ=$conf")
# shellcheck disable=SC2016  # runs on $host
wrapper='set -u
envs=('"$(printf '%q ' "${envs[@]}")"')
setup="$(printf "%s" '"$setup"' | base64 -d | gunzip)" || exit 70
run=(/usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LC_ALL=C "${envs[@]}" KIZ_FROM_PC=1
     KIZ_NONCE='"$nonce"' "KIZ_SUDO_USER=$(id -un)" /bin/bash -c "$setup")
'
# shellcheck disable=SC2016  # runs on $host
if [[ "$mode" == asks ]]; then
  wrapper+='exec env LC_ALL=C sudo -k -S -p "" -- "${run[@]}"'
else
  wrapper+='exec env LC_ALL=C sudo -k -n -- "${run[@]}"'
fi
remote="$(printf '%s' "$wrapper" | gzip -9nc | base64 | tr -d '\n')"

# shown <line>: a line $host sent, on the screen
shown() { printf '%s\n' "$(no_control "$1")" >&2; }
# wait_for <word> <seconds>: reads $host's lines until "<word> <nonce>" (0), its end (1) or <seconds> from the call
# (2: lines that keep coming do not make it longer); other lines are shown
wait_for() {
  local line rc end=$((SECONDS + $2))
  while true; do
    (( SECONDS < end )) || return 2
    rc=0
    IFS= read -r -t "$((end - SECONDS))" line <&4 || rc=$?
    if (( rc > 128 )); then return 2; fi
    if (( rc )); then return 1; fi
    if [[ "$line" == "$1 $nonce" ]]; then return 0; fi
    shown "$line"
  done
}
# stop_ssh: ends kiz's ssh of the setup: asked first, made after 5 s
stop_ssh() {
  local i
  [[ -n "$pid" ]] || return 0
  kill "$pid" 2> /dev/null || true
  for i in 1 2 3 4 5; do kill -0 "$pid" 2> /dev/null || break; sleep 1; done
  kill -KILL "$pid" 2> /dev/null || true
  wait "$pid" 2> /dev/null || true
  pid=""
}
# ended <why>: the connection to $host ended before the key went; nothing was changed there
ended() {
  exec 3>&-
  stop_ssh
  stop "$1"
}
work="$(mktemp -d "${TMPDIR:-/tmp}/kiz-install.XXXXXX")"
pid=""
finish() {
  restore_tty
  stop_ssh
  rm -rf "$work"
}
trap finish EXIT
trap 'finish; exit 130' INT TERM HUP
mkfifo "$work/in" "$work/out"
# ssh itself in the background ($! is ssh): stopping it ends the setup's session there (a subshell would leave it)
kiz_ssh_argv "$sock" "$host"
# shellcheck disable=SC2016  # $(...) runs on $host, in the ssh user's shell there
"${KIZ_SSH_ARGV[@]}" 'bash -c "$(echo '"$remote"' | base64 -d | gunzip)"' < "$work/in" > "$work/out" &
pid=$!
exec 3> "$work/in"
exec 4< "$work/out"
# the connection may end at any time: a write to it then would end this script unsaid
trap '' PIPE
if [[ "$mode" == asks ]] && ! printf '%s\n' "$p" >&3 2> /dev/null; then
  p=""
  ended "the connection to $host ended before the password was sent. Nothing was changed on $host."
fi
p=""
# how long each step may take (the tests make them short)
sudo_s="${KIZ_SUDO_SECONDS:-60}" ready_s="${KIZ_READY_SECONDS:-120}" setup_s="${KIZ_SETUP_SECONDS:-3600}"
rc=0
wait_for kiz-root "$sudo_s" || rc=$?
if (( rc )); then
  why="sudo on $host did not run the setup without a password (sudo's message is above)"
  (( rc != 2 )) || why="sudo on $host did not run the setup within $sudo_s s (what came from $host is above)"
  # with a password, a second question is what keeps it waiting
  [[ "$mode" != asks ]] || why="sudo on $host did not take the password, or asked again (sudo's message, if any, is above), so the setup did not run"
  ended "$why. Nothing was changed on $host, and kiz server made no key for it."
fi
rc=0
wait_for kiz-ready "$ready_s" || rc=$?
(( rc == 0 )) || ended "the setup on $host stopped before it took the key (its message is above). Nothing was changed on $host, and kiz server made no key for it."

# the key, now that the root process waits for it: kiz server makes it for a new host, or gives the one it has
# --keep-others: kiz server checks the owner again in this same step (a registration kiz did not make may have come
# since the check above) and then gives no key (exit 3)
rc=0
key="$(scripts/on-server.sh ./kiz agent-key --print wazuh "$host" --keep-others < /dev/null)" || rc=$?
if (( rc == 3 )); then
  key=""
  exec 3>&-
  stop_ssh
  stop_foreign
fi
# exactly one line: base64 of "<id> <name> any <64 hex>", for this host (what kiz_wazuh_key_line checks there too)
if ! key_is_for "$key" "$host"; then
  key=""
  ended "kiz server ($server) gave no Wazuh key of $host in the form kiz makes (its message, if any, is above), so none was sent. Nothing was changed on $host (kiz server may have made its registration: the next scan takes it)."
fi
# the connection may be gone by now (the root process waits 300 s)
if ! printf 'kiz-key %s %s\n' "$nonce" "$key" >&3 2> /dev/null; then
  key=""
  ended "the connection to $host ended before the key was sent. Nothing was changed on $host (kiz server has its registration: the next scan takes it)."
fi
key=""
exec 3>&-
# the setup: what it does is shown as it goes, up to 30 minutes without a line, and $setup_s s in all (Wazuh's
# package, Betterleaks' download of at most 300 s, the wait for its connection)
end=$((SECONDS + setup_s))
rc=0 configured=""
while (( SECONDS < end )); do
  left=$((end - SECONDS))
  (( left < 1800 )) || left=1800
  IFS= read -r -t "$left" out <&4 || rc=$?
  (( rc == 0 )) || break
  if [[ "$out" == "kiz-configured $nonce" ]]; then configured=1; else shown "$out"; fi
done
exec 4<&-
# its output ended: ssh ends with it, but no later than the end
while (( rc <= 128 && SECONDS < end )) && kill -0 "$pid" 2> /dev/null; do sleep 1; done
if (( rc > 128 || SECONDS >= end )) && kill -0 "$pid" 2> /dev/null || (( rc > 128 )); then
  stop_ssh
  why="said nothing for 30 minutes"
  (( SECONDS < end )) || why="did not end within $setup_s s"
  printf '%s %s\n' "$(paint_err '1;31' 'ERROR:')" "the setup on $host $why, so kiz closed its connection. What it changed so far is above; kiz server has $host's registration and key, and the setup takes them again." >&2
  echo "    To try $host again, on this PC in the kiz folder:" >&2
  cmd_err "$again"
  exit 1
fi
rc=0
wait "$pid" || rc=$?
pid=""
# exit 2 is "not connected within 60 s" only after kiz-configured: set -e ends the setup with a failed command's status
case "$configured:$rc" in
  1:0) wazuh="configured, connected to kiz server" ;;
  1:2) wazuh="configured, waiting for a report (not connected to kiz server within 60 s; ./kiz scan $host again shows it)" ;;
  *) printf '%s %s\n' "$(paint_err '1;31' 'ERROR:')" "the setup on $host stopped (exit $rc; its message is above). kiz server has $host's registration and key; the setup takes them again." >&2
     echo "    To try $host again, on this PC in the kiz folder:" >&2
     cmd_err "$again"
     exit 1 ;;
esac
say "$host: Wazuh agent: $wazuh" >&2
say "$host: kiz agent: configured, waiting for its first report (it runs when the Wazuh agent starts; ./kiz scan $host again shows it)" >&2
