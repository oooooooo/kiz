#!/usr/bin/env bash
# Install (or set up again) kiz's CrowdSec on THIS machine, a target server: SSH password guessing and probes of its
# web servers reach kiz server through the Wazuh agent already here (docs/decisions.md 83.). Runs as root; safe to
# re-run. ./kiz scan <ssh-host> prints the one line that runs it there:
#
#   sudo env CROWDSEC_AGENT_NAME=app01 KIZ_TARGET_HOSTNAME=app01.example CROWDSEC_VERSION=... bash -c "$(...)"   on app01
#
# In this order, so that nothing here changes before every check has passed:
#   1. this is the machine the line is for, an x86_64 one (CrowdSec builds no other for Linux), with kiz's Wazuh agent
#   2. CrowdSec from its GitHub release, and the rules kiz chose with the data they read from the crowdsecurity/hub
#      and sec-lists repositories at a fixed commit, each checked against the sha256 kiz pinned
#      (scripts/crowdsec-items.txt): no hub index, no download by CrowdSec itself, no country map
#   3. a new /opt/kiz-crowdsec: CrowdSec, the rules, kiz's settings (no central API: decisions.md 84.; its own API on a
#      socket in its own run folder, no port; a JSON line per alert into a file only it and root read)
#   4. CrowdSec runs as the system user kiz-crowdsec, which may read every file (the logs) but write only its own
#      folders, with no network: it reads lines attackers write
#   5. the file the alerts go to, made before CrowdSec starts: the Wazuh agent reads a file found later from its end
#   6. the Wazuh agent reads that file (a block of its own in ossec.conf), CrowdSec's systemd unit, both started
# CrowdSec decides bans, but nothing here applies them (no bouncer): it only writes the file. kiz server's Wazuh
# manager turns its lines into alerts (compose/wazuh-manager/kiz_rules.xml), by the file's whole path.

set -euo pipefail

KIZ_CS_OPT=/opt/kiz-crowdsec
# its parent folder is root's alone: no one else can swap the alerts' folder
KIZ_CS_VAR=/var/lib/kiz-crowdsec
KIZ_CS_LOG=/var/lib/kiz-crowdsec/alerts
KIZ_CS_ALERTS=/var/lib/kiz-crowdsec/alerts/alerts.json
KIZ_CS_STATE=/var/lib/kiz-crowdsec/db
KIZ_CS_USER=kiz-crowdsec
KIZ_CS_UNIT=/etc/systemd/system/kiz-crowdsec.service
KIZ_CS_LOCK=/run/kiz-crowdsec.lock
# the lines that change ossec.conf (Falco's, CrowdSec's) take this one while they do
KIZ_WAZUH_CONF_LOCK=/run/kiz-wazuh-conf.lock
KIZ_CS_SOCKET=/run/kiz-crowdsec/lapi.sock
KIZ_WAZUH_CONF=/var/ossec/etc/ossec.conf

# kiz_here_name: this machine's host name as the scan reads it: the full name, or the short one when the full one is
# localhost (/etc/hosts "127.0.0.1 localhost app01" makes hostname -f say localhost even after hostnamectl)
kiz_here_name() {
  local h
  h="$(hostname -f 2>/dev/null || true)"
  case "$h" in "" | localhost*) h="$(hostname 2>/dev/null || true)" ;; esac
  printf '%s' "$h"
}
# kiz_on_target <host name the scan read> <ssh name>: stop when this line runs on another machine (it was run on
# the user's PC once, 2026-11-14). No host name from the scan: the line cannot tell, so it stops too.
kiz_on_target() (
  set -euo pipefail
  want="$1" name="$2"
  if [[ -z "$want" || "$want" == localhost* ]]; then   # localhost: every machine, this PC too
    echo "This line has no host name of $name's own (KIZ_TARGET_HOSTNAME=${want:-nothing}), so it cannot tell $name from another machine: nothing was changed here." >&2
    echo "On your PC, in the kiz folder, scan $name again and run the new line it prints:" >&2
    echo "  ./kiz scan $name" >&2
    exit 1
  fi
  here="$(kiz_here_name)"
  if [[ -z "$here" ]]; then   # no name: any line's ".x" would have the same short name, ""
    echo "This machine has no host name (hostname -f and hostname print nothing), so this line cannot tell it is $name: nothing was changed here." >&2
    echo "Give it its name (sudo hostnamectl set-hostname <name>), then on your PC, in the kiz folder, scan $name again and run the new line it prints:" >&2
    echo "  ./kiz scan $name" >&2
    exit 1
  fi
  # host names ignore case; two full names are compared whole (app01 of another domain is another machine),
  # the short name only when one side has no domain
  a="$(printf '%s' "$here" | tr '[:upper:]' '[:lower:]')" b="$(printf '%s' "$want" | tr '[:upper:]' '[:lower:]')"
  [[ "$a" == "$b" ]] && exit 0
  [[ ( "$a" != *.* || "$b" != *.* ) && "${a%%.*}" == "${b%%.*}" ]] && exit 0
  echo "This line is for $name (host name $want), but this machine is $here: nothing was changed here." >&2
  echo "Log in to $name and run the line there:" >&2
  echo "  ssh $name" >&2
  exit 1
)

# kiz_cs_inputs: the line's values, each the shape kiz gives; anything else stops before a thing is done. The list of
# pinned files: one "<sha256> hub <path>" or "<sha256> sec-lists <path> <name>" a line, each path under the folder
# kiz puts it in (no .., no leading /)
kiz_cs_inputs() {
  local v line sum kind path name n=0
  [[ "$CROWDSEC_AGENT_NAME" =~ ^[A-Za-z0-9][A-Za-z0-9._@-]*$ && ${#CROWDSEC_AGENT_NAME} -le 128 ]] ||
    { echo "not a server name: $CROWDSEC_AGENT_NAME" >&2; exit 1; }
  [[ "$CROWDSEC_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "not a version: $CROWDSEC_VERSION" >&2; exit 1; }
  [[ "$CROWDSEC_SHA256_LINUX_X64" =~ ^[0-9a-f]{64}$ ]] || { echo "not a sha256: $CROWDSEC_SHA256_LINUX_X64" >&2; exit 1; }
  for v in "$CROWDSEC_HUB_COMMIT" "$CROWDSEC_SECLISTS_COMMIT"; do
    [[ "$v" =~ ^[0-9a-f]{40}$ ]] || { echo "not a commit: $v" >&2; exit 1; }
  done
  if ! KIZ_CS_ITEMS="$(printf '%s' "$KIZ_CROWDSEC_ITEMS_GZ" | base64 -d 2>/dev/null | gunzip 2>/dev/null)"; then
    echo "The list of CrowdSec's files in this line (KIZ_CROWDSEC_ITEMS_GZ) does not unpack: nothing was changed here. Print the line again on your PC (./kiz scan $CROWDSEC_AGENT_NAME)." >&2
    exit 1
  fi
  local seg='[A-Za-z0-9_][A-Za-z0-9._-]*'
  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    read -r sum kind path name <<< "$line"
    if [[ "$sum" =~ ^[0-9a-f]{64}$ && "$path" =~ ^($seg/)*$seg$ && "$path" != *..* ]] &&
       { [[ "$kind" == hub && -z "$name" && "$path" =~ ^(parsers|scenarios)/ && "$path" == *.yaml ]] ||
         [[ "$kind" == sec-lists && "$name" =~ ^$seg$ && "$name" != *..* ]]; }; then
      n=$((n + 1))
    else
      echo "The list of CrowdSec's files in this line has a line kiz does not make ($line): nothing was changed here. Print the line again on your PC (./kiz scan $CROWDSEC_AGENT_NAME)." >&2
      exit 1
    fi
  done <<< "$KIZ_CS_ITEMS"
  (( n )) || { echo "The list of CrowdSec's files in this line is empty: nothing was changed here." >&2; exit 1; }
}

# kiz_cs_here_ok: what this server must give CrowdSec and the line, checked before anything is downloaded
kiz_cs_here_ok() {
  local machine
  machine="$(uname -m)"
  case "$machine" in
    x86_64 | amd64) ;;
    *) echo "CrowdSec has no Linux build for this machine ($machine) in its release, only for x86_64: nothing was changed here." >&2; exit 1 ;;
  esac
  if [[ ! -f "$KIZ_WAZUH_CONF" ]] || ! systemctl cat wazuh-agent.service >/dev/null 2>&1; then
    echo "This server has no Wazuh agent ($KIZ_WAZUH_CONF), and CrowdSec's alerts reach kiz server only through it: nothing was changed here." >&2
    echo "On your PC, in the kiz folder, scan $CROWDSEC_AGENT_NAME and run the Wazuh agent's line it prints first, then this line again:" >&2
    echo "  ./kiz scan $CROWDSEC_AGENT_NAME" >&2
    exit 1
  fi
  kiz_cs_block_ok
  kiz_cs_user_ok
  kiz_cs_paths_ok
}

# kiz_cs_user_ok: a user kiz-crowdsec already here is the system user without a login the line makes, or the line
# stops (it would give that user every file's contents to read)
kiz_cs_user_ok() {
  local entry uid shell
  entry="$(getent passwd "$KIZ_CS_USER")" || return 0
  uid="$(cut -d: -f3 <<< "$entry")" shell="$(cut -d: -f7 <<< "$entry")"
  if [[ ! "$uid" =~ ^[0-9]+$ ]] || (( uid == 0 || uid >= 1000 )) || [[ "$shell" != */nologin && "$shell" != */false ]]; then
    echo "a user $KIZ_CS_USER is here already (uid $uid, shell $shell), and it is not the system user without a login the line makes, so nothing was changed here. CrowdSec runs as that user and may read every file. If that user is not used, remove it (sudo userdel $KIZ_CS_USER), then run this line again." >&2
    exit 1
  fi
}

# kiz_cs_paths_ok: root writes only into folders and files that are root's alone, and CrowdSec's own folders are
# kiz-crowdsec's: another account's folder (or a link) where CrowdSec's files, database or alerts go would let it
# replace CrowdSec, read the alerts, write false ones, or point root's writes at another file
kiz_cs_paths_ok() {
  local d f bad="" uid owner ok
  uid="$(id -u "$KIZ_CS_USER" 2>/dev/null || echo none)"
  # /opt and /var/lib, the folders they are in
  for d in "${KIZ_CS_OPT%/*}" "${KIZ_CS_VAR%/*}" "$KIZ_CS_VAR" "$KIZ_CS_OPT" "$KIZ_CS_OPT.old" "$KIZ_CS_LOG" "$KIZ_CS_STATE"; do
    [[ -e "$d" || -L "$d" ]] || continue
    if [[ -L "$d" || ! -d "$d" ]]; then bad="$d is not a folder (a link or a file)"; break; fi
    owner="$(stat -c '%u' "$d")" ok=0
    case "$d" in
      "$KIZ_CS_LOG" | "$KIZ_CS_STATE") [[ "$owner" == 0 || "$owner" == "$uid" ]] && ok=1 ;;
      *) [[ "$owner" == 0 ]] && ok=1 ;;
    esac
    if (( ! ok || 8#$(stat -c '%a' "$d") & 8#022 )); then
      bad="$d is $(stat -c '%U:%G %a' "$d"), not root's or $KIZ_CS_USER's alone (others may write in it)"; break
    fi
  done
  f="$KIZ_CS_UNIT"
  if [[ -z "$bad" ]] && [[ -e "$f" || -L "$f" ]]; then
    if [[ -L "$f" || ! -f "$f" ]]; then bad="$f is not a plain file (a link or a folder)"
    elif [[ "$(stat -c '%u %h' "$f")" != "0 1" ]]; then bad="$f is $(stat -c '%U' "$f")'s or has other names (links)"
    fi
  fi
  if [[ -n "$bad" ]]; then
    echo "$bad: kiz's CrowdSec keeps its programs, database and alerts there, so nothing was changed here. If no one should have made it, look at it (ls -la $(dirname "${bad%% *}")), remove it, then run this line again." >&2
    exit 1
  fi
}

# kiz_cs_put <file> <mode>: stdin into <file>, replaced whole (a new file moved over it: a link there is replaced,
# not followed; -T: a link to a folder too, which mv would otherwise move the file into)
kiz_cs_put() {
  local f="$1" mode="$2" tmp
  tmp="$(mktemp "$f.kiz.XXXXXX")"
  cat > "$tmp"
  chmod "$mode" "$tmp"
  mv -fT "$tmp" "$f" || { rm -f "$tmp"; return 1; }
}

# kiz_cs_download <file> <url> <sha256>: <file>, the pinned one or none (the line stops)
kiz_cs_download() {
  local f="$1" url="$2" want="$3" got rc=0
  curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 20 --max-time 600 --retry 3 --retry-delay 5 -o "$f" "$url" || rc=$?
  if (( rc )); then
    echo "Could not download $url (curl exit $rc), so nothing was changed here. Check that this server reaches github.com and raw.githubusercontent.com (a proxy: run the line with https_proxy=... after 'sudo env'), then run this line again." >&2
    exit 1
  fi
  got="$(sha256sum < "$f" | cut -d' ' -f1)"
  if [[ "$got" != "$want" ]]; then
    echo "The file downloaded from $url is not the one kiz pinned (sha256 $got, not $want), so nothing was changed here. Update kiz on your PC (git pull), then print the line again (./kiz scan $CROWDSEC_AGENT_NAME)." >&2
    exit 1
  fi
}

# kiz_cs_files <new folder>: CrowdSec, its file plugin, its grok patterns, and the pinned rules and data into <new>
kiz_cs_files() {
  local new="$1" w dir line sum kind path name
  w="$new/download"
  mkdir -p "$w" "$new/bin" "$new/plugins" "$new/etc/hub" "$new/etc/notifications" "$new/data"
  echo "downloading CrowdSec $CROWDSEC_VERSION and its rules"
  kiz_cs_download "$w/crowdsec.tgz" \
    "https://github.com/crowdsecurity/crowdsec/releases/download/v$CROWDSEC_VERSION/crowdsec-release.tgz" \
    "$CROWDSEC_SHA256_LINUX_X64"
  dir="crowdsec-v$CROWDSEC_VERSION"
  tar -xzf "$w/crowdsec.tgz" -C "$w" "$dir/cmd/crowdsec/crowdsec" "$dir/cmd/crowdsec-cli/cscli" \
    "$dir/cmd/notification-file/notification-file" "$dir/config/patterns"
  install -m 0755 "$w/$dir/cmd/crowdsec/crowdsec" "$new/bin/crowdsec"
  install -m 0755 "$w/$dir/cmd/crowdsec-cli/cscli" "$new/bin/cscli"
  # given to kiz-crowdsec once that user is here (CrowdSec runs a plugin only if it is the plugin's owner)
  install -m 0500 "$w/$dir/cmd/notification-file/notification-file" "$new/plugins/notification-file"
  cp -R "$w/$dir/config/patterns" "$new/etc/patterns"
  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    read -r sum kind path name <<< "$line"
    if [[ "$kind" == hub ]]; then
      mkdir -p "$new/etc/$(dirname "$path")"
      kiz_cs_download "$new/etc/$path" "https://raw.githubusercontent.com/crowdsecurity/hub/$CROWDSEC_HUB_COMMIT/$path" "$sum"
    else
      kiz_cs_download "$new/data/$name" \
        "https://raw.githubusercontent.com/crowdsecurity/sec-lists/$CROWDSEC_SECLISTS_COMMIT/$path" "$sum"
    fi
  done <<< "$KIZ_CS_ITEMS"
  # no hub: CrowdSec reads the rules above as local ones, and cscli downloads nothing
  echo '{}' > "$new/etc/hub/.index.json"
  # the one folder CrowdSec writes in its data folder (its traces), in its own folder instead
  ln -s "$KIZ_CS_STATE/trace" "$new/data/trace"
  rm -rf "$w"
  chmod -R go-w "$new"
  # what this line put here, which ./kiz scan compares with what it would put now (another version or rules: the line
  # again). Readable by all: the scan reads it as the user who logs in.
  { printf 'crowdsec %s %s %s\n' "$CROWDSEC_VERSION" "$CROWDSEC_HUB_COMMIT" "$CROWDSEC_SECLISTS_COMMIT"
    printf '%s\n' "$KIZ_CS_ITEMS" | awk 'NF'; } > "$new/kiz-stamp"
  chmod 0644 "$new/kiz-stamp"
}

# kiz_cs_config <new folder>: kiz's settings for CrowdSec
kiz_cs_config() {
  local new="$1"
  cat > "$new/etc/config.yaml" <<YAML
# Written by kiz (scripts/crowdsec-agent-setup.sh); replaced each time its line runs.
common:
  log_media: stdout
  log_level: info
config_paths:
  config_dir: $KIZ_CS_OPT/etc/
  data_dir: $KIZ_CS_OPT/data/
  simulation_path: $KIZ_CS_OPT/etc/simulation.yaml
  hub_dir: $KIZ_CS_OPT/etc/hub/
  index_path: $KIZ_CS_OPT/etc/hub/.index.json
  notification_dir: $KIZ_CS_OPT/etc/notifications/
  plugin_dir: $KIZ_CS_OPT/plugins/
crowdsec_service:
  acquisition_path: $KIZ_CS_OPT/etc/acquis.yaml
  parser_routines: 1
cscli:
  output: human
  color: never
db_config:
  log_level: info
  type: sqlite
  db_path: $KIZ_CS_STATE/crowdsec.db
  flush:
    max_items: 5000
    max_age: 7d
plugin_config:
  user: $KIZ_CS_USER
  group: $KIZ_CS_USER
# its own API on a socket in its own run folder: no port, and no central API (no online_client: docs/decisions.md 84.)
api:
  client:
    insecure_skip_verify: false
    credentials_path: $KIZ_CS_STATE/local_api_credentials.yaml
  server:
    log_level: info
    listen_socket: $KIZ_CS_SOCKET
    profiles_path: $KIZ_CS_OPT/etc/profiles.yaml
    console_path: $KIZ_CS_OPT/etc/console.yaml
prometheus:
  enabled: false
YAML
  printf 'simulation: false\nexclusions: []\n' > "$new/etc/simulation.yaml"
  printf 'share_manual_decisions: false\nshare_custom: false\nshare_tainted: false\nshare_context: false\n' \
    > "$new/etc/console.yaml"
  # SSH from the journal (sshd, or sshd-session since OpenSSH 9.8), read from its end; the web servers' logs where
  # nginx and apache write them (a folder made later is read after the line runs again)
  cat > "$new/etc/acquis.yaml" <<'YAML'
# Written by kiz (scripts/crowdsec-agent-setup.sh); replaced each time its line runs.
# SSH: the journal's lines of root's programs (_UID=0, which journald sets: another user cannot write a false sshd
# line naming any address), which the sshd parser narrows to sshd and sshd-session. Not SYSLOG_IDENTIFIER=sshd:
# CrowdSec runs journalctl --follow -n 0, and with that match the journalctl of systemd 255 (Ubuntu 24.04) printed
# only the last of the lines written together, so a burst of guesses became one line (_UID=0 printed them all).
source: journalctl
journalctl_filter:
  - _UID=0
labels:
  type: syslog
---
filenames:
  - /var/log/nginx/*.log
labels:
  type: nginx
---
filenames:
  - /var/log/apache2/*.log
  - /var/log/httpd/*_log
labels:
  type: apache2
YAML
  # every alert told, none acted on here (no bouncer reads decisions)
  cat > "$new/etc/profiles.yaml" <<'YAML'
# Written by kiz (scripts/crowdsec-agent-setup.sh); replaced each time its line runs.
name: kiz
filters:
  - Alert.GetScope() != ""
notifications:
  - kiz_file
on_success: break
YAML
  # one JSON line per alert: who attacked with which rule, never what they sent (a user name tried can be a password
  # typed in the wrong box, a path can hold a token; kiz server keeps the alerts for a year). The plugin rotates the
  # file at 100 MB and keeps a week of them.
  cat > "$new/etc/notifications/kiz.yaml" <<YAML
# Written by kiz (scripts/crowdsec-agent-setup.sh); replaced each time its line runs.
type: file
name: kiz_file
log_level: info
format: |
  {{range . -}}
  {"crowdsec": "alert", "scenario": {{.Scenario | toJson}}, "srcip": {{.Source.IP | toJson}}, "events_count": {{.EventsCount | toJson}}, "start_at": {{.StartAt | toJson}}, "stop_at": {{.StopAt | toJson}}}
  {{ end -}}
log_path: $KIZ_CS_ALERTS
rotate:
  enabled: true
  max_size: 100
  max_files: 7
  max_age: 7
  compress: true
YAML
}

# kiz_cs_block_ok: kiz-crowdsec's block in ossec.conf is one whole pair of marks, in that order, each alone on its
# line, with no other kiz block in it, or none. Taking the block out drops every line from the begin mark's to the end
# mark's (a hand edit): a begin without its end after it would drop the rest of the file, other text on a mark's line
# would go with the mark, and another line's block inside with the block. grep -c says 1 for no mark: any other
# failure (it could not read) stops the line.
kiz_cs_block_ok() {
  local b e first what
  b="$(grep -c '<!-- kiz-crowdsec: begin' "$KIZ_WAZUH_CONF")" || (( $? == 1 )) || exit 1
  e="$(grep -c '<!-- kiz-crowdsec: end -->' "$KIZ_WAZUH_CONF")" || (( $? == 1 )) || exit 1
  first="$(awk '/<!-- kiz-crowdsec: begin|<!-- kiz-crowdsec: end -->/ {
      if ($0 !~ /^[ \t]*<!-- kiz-crowdsec: (begin[^<>]*|end )-->[ \t\r]*$/) mixed = 1
      if (first == "") first = ($0 ~ /<!-- kiz-crowdsec: begin/) ? "begin" : "end"
      inside = ($0 ~ /<!-- kiz-crowdsec: begin/)
      next
    }
    inside && /<!-- kiz-[a-z-]+: (begin|end)/ {nested = 1}
    END {print (mixed ? "mixed" : nested ? "nested" : first)}' "$KIZ_WAZUH_CONF")" || exit 1
  if [[ "$b" != "$e" ]] || (( b > 1 )); then what="has $b begin and $e end marks of kiz-crowdsec's block, not one pair"
  elif [[ "$first" == mixed ]]; then what="has a line with a mark of kiz-crowdsec's block and other text on it"
  elif [[ "$first" == nested ]]; then what="has another kiz block inside kiz-crowdsec's block"
  elif [[ "$first" == end ]]; then what="has the end mark of kiz-crowdsec's block before its begin mark"
  else return 0
  fi
  echo "$KIZ_WAZUH_CONF $what: kiz does not know where its block ends, so nothing was changed here. Remove the lines from <!-- kiz-crowdsec: begin to <!-- kiz-crowdsec: end --> by hand, then run this line again." >&2
  exit 1
}

# kiz_cs_wazuh_block add|remove: the Wazuh agent reads CrowdSec's file (a block of its own in ossec.conf, replaced
# on each run), or no longer. Only that block changes: another line may have changed the rest meanwhile. A new file
# moved over ossec.conf (/var/ossec/etc is the wazuh group's too: a link put there is replaced, not followed), under
# the lock the other kiz lines that change ossec.conf take.
kiz_cs_wazuh_block() (
  set -euo pipefail
  f="$KIZ_WAZUH_CONF"
  exec 8> "$KIZ_WAZUH_CONF_LOCK"
  flock -w 120 8
  kiz_cs_block_ok
  tmp="$(mktemp "$f.kiz.XXXXXX")"
  trap 'rm -f "$tmp"' EXIT
  awk '/<!-- kiz-crowdsec: begin/ {skip = 1} !skip {print} /<!-- kiz-crowdsec: end -->/ {skip = 0}' "$f" > "$tmp"
  if [[ "$1" == add ]]; then
    if [[ -s "$tmp" && -n "$(tail -c 1 "$tmp")" ]]; then echo >> "$tmp"; fi
    cat >> "$tmp" <<XML
<!-- kiz-crowdsec: begin (written by scripts/crowdsec-agent-setup.sh; replaced on every run) -->
<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>$KIZ_CS_ALERTS</location>
  </localfile>
</ossec_config>
<!-- kiz-crowdsec: end -->
XML
  fi
  chmod --reference="$f" "$tmp"
  chown --reference="$f" "$tmp"
  mv -f "$tmp" "$f"
)

# kiz_cs_unit: CrowdSec's systemd unit (as CrowdSec's own: its settings checked before each start)
kiz_cs_unit() {
  kiz_cs_put "$KIZ_CS_UNIT" 0644 <<UNIT
# Written by kiz (scripts/crowdsec-agent-setup.sh); replaced each time its line runs.
[Unit]
Description=kiz: CrowdSec (alerts to $KIZ_CS_ALERTS, sent to kiz server by the Wazuh agent)
After=network-online.target wazuh-agent.service

[Service]
Type=notify
User=$KIZ_CS_USER
Group=$KIZ_CS_USER
Environment=LC_ALL=C LANG=C
RuntimeDirectory=kiz-crowdsec
RuntimeDirectoryMode=0700
UMask=0077
# it reads lines attackers write: every file to read (the logs, the journal), its own folders to write, no network
AmbientCapabilities=CAP_DAC_READ_SEARCH
CapabilityBoundingSet=CAP_DAC_READ_SEARCH
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=$KIZ_CS_STATE $KIZ_CS_LOG
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
RestrictAddressFamilies=AF_UNIX
IPAddressDeny=any
SystemCallArchitectures=native
ExecStartPre=$KIZ_CS_OPT/bin/crowdsec -c $KIZ_CS_OPT/etc/config.yaml -t -error
ExecStart=$KIZ_CS_OPT/bin/crowdsec -c $KIZ_CS_OPT/etc/config.yaml
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
UNIT
}

# kiz_cs_stays_up <seconds>: CrowdSec runs, and systemd did not start it again within <seconds> (a count systemd does
# not give is no "0")
kiz_cs_stays_up() {
  local n
  sleep "$1"
  n="$(systemctl show -p NRestarts --value kiz-crowdsec.service 2>/dev/null)" || return 1
  systemctl is-active --quiet kiz-crowdsec.service && [[ "$n" == 0 ]]
}

# kiz_cs_undo: on any stop after the line began changing this server, put back what was here before it: the CrowdSec
# that ran (its folder, unit, database, key to its own API and running state) and the Wazuh agent's reading of its
# file. A first run leaves no CrowdSec, no kiz-crowdsec user and no folder it made. Each step on its own (no set -e):
# one that fails is named, and the others still run.
kiz_cs_undo() {
  set +e
  local failed=()
  [[ "${KIZ_CS_DONE:-0}" == 1 ]] && return 0
  [[ -n "${KIZ_CS_NEW:-}" ]] && rm -rf "$KIZ_CS_NEW"
  if [[ "${KIZ_CS_TOUCHED:-0}" == 1 ]]; then
    systemctl stop kiz-crowdsec.service 2>/dev/null
    if [[ -d "$KIZ_CS_OPT.old" ]]; then
      { rm -rf "$KIZ_CS_OPT" && mv "$KIZ_CS_OPT.old" "$KIZ_CS_OPT"; } || failed+=("putting back $KIZ_CS_OPT")
    elif [[ "${KIZ_CS_HAD:-0}" == 0 ]]; then
      rm -rf "$KIZ_CS_OPT"
    fi
    if [[ -f "$KIZ_CS_BACK/kiz-crowdsec.service" ]]; then
      kiz_cs_put "$KIZ_CS_UNIT" 0644 < "$KIZ_CS_BACK/kiz-crowdsec.service" || failed+=("putting back $KIZ_CS_UNIT")
    else
      systemctl disable kiz-crowdsec.service >/dev/null 2>&1
      rm -f "$KIZ_CS_UNIT"
    fi
    # the whole folder: the database keeps its last writes in crowdsec.db-wal, so the key to CrowdSec's own API
    # the run changed stays there if only crowdsec.db is put back
    if [[ "${KIZ_CS_HAD_STATE:-0}" == 1 && -d "$KIZ_CS_BACK/state" && "${KIZ_CS_STATE_CHANGED:-0}" == 1 ]]; then
      { rm -rf "$KIZ_CS_STATE" && cp -a "$KIZ_CS_BACK/state" "$KIZ_CS_STATE"; } || failed+=("putting back $KIZ_CS_STATE")
    elif [[ "${KIZ_CS_HAD_STATE:-0}" == 0 ]]; then
      rm -rf "$KIZ_CS_STATE"
    elif [[ "${KIZ_CS_STATE_CHANGED:-0}" == 1 ]]; then
      failed+=("putting back $KIZ_CS_STATE (no whole copy of it was made)")
    fi
    [[ "${KIZ_CS_HAD_LOG:-0}" == 0 ]] && rm -rf "$KIZ_CS_LOG"
    [[ "${KIZ_CS_HAD_VAR:-0}" == 0 ]] && rmdir "$KIZ_CS_VAR" 2>/dev/null
    [[ "${KIZ_CS_MADE_USER:-0}" == 1 ]] && { userdel "$KIZ_CS_USER" 2>/dev/null; groupdel "$KIZ_CS_USER" 2>/dev/null; }
    # the block as it was: kept if this server's CrowdSec had it, else taken out
    if [[ "${KIZ_CS_HAD_BLOCK:-0}" == 0 ]]; then
      kiz_cs_wazuh_block remove || failed+=("taking kiz-crowdsec's block out of $KIZ_WAZUH_CONF")
    fi
    systemctl daemon-reload
    # each as it was: the Wazuh agent running or not, CrowdSec enabled or not, running or not
    if [[ "${KIZ_CS_WAZUH_WAS_ACTIVE:-}" == active ]]; then
      systemctl restart wazuh-agent.service || failed+=("starting the Wazuh agent again (sudo systemctl restart wazuh-agent)")
    else
      systemctl stop wazuh-agent.service
    fi
    if [[ -f "$KIZ_CS_UNIT" ]]; then
      if [[ "${KIZ_CS_WAS_ENABLED:-}" == enabled ]]; then systemctl enable kiz-crowdsec.service >/dev/null 2>&1
      else systemctl disable kiz-crowdsec.service >/dev/null 2>&1; fi
    fi
    if [[ "${KIZ_CS_HAD:-0}" == 1 && "${KIZ_CS_WAS_ACTIVE:-}" == active ]]; then
      systemctl restart kiz-crowdsec.service
      if kiz_cs_stays_up 10; then
        echo "kiz put back the CrowdSec that ran here before, with its settings and the Wazuh agent's settings." >&2
      else
        echo "kiz put back the CrowdSec that ran here before, but it does not start either (sudo journalctl -u kiz-crowdsec.service shows why)." >&2
      fi
    elif (( ! ${#failed[@]} )); then
      echo "kiz took away what this run set up: this server is as it was before the line." >&2
    fi
    if (( ${#failed[@]} )); then
      printf 'kiz could not finish putting this server back: %s failed. What was here before is kept in %s (until the server restarts). Run this line again; it sets CrowdSec up from the start.\n' "${failed[*]}" "$KIZ_CS_BACK" >&2
      return 0
    fi
  fi
  [[ -n "${KIZ_CS_BACK:-}" ]] && rm -rf "$KIZ_CS_BACK"
  return 0
}

kiz_cs_main() {
  [[ $EUID -eq 0 ]] || { echo "Run this line with sudo (it installs CrowdSec): nothing was changed here." >&2; exit 1; }
  # root runs only the system's programs: a PATH or a preloaded library given after 'sudo env' would run as root
  export PATH=/usr/sbin:/usr/bin:/sbin:/bin
  unset LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT TMPDIR
  kiz_cs_inputs
  kiz_on_target "${KIZ_TARGET_HOSTNAME:-}" "$CROWDSEC_AGENT_NAME"
  # one run at a time: two would move the same folders (/run is root's alone, unlike /run/lock)
  exec 9> "$KIZ_CS_LOCK"
  if ! flock -n 9; then
    echo "another run of this line is still going on this server: nothing was changed here. Wait for it to end, then run this line again." >&2
    exit 1
  fi
  kiz_cs_here_ok
  # a run stopped (killed, or the server restarted) while the old CrowdSec was moved aside: before the new one was
  # in place, the old one is this server's CrowdSec; after, the new one is, if it runs. Its half-made new folder goes.
  if [[ -d "$KIZ_CS_OPT.old" ]]; then
    if [[ ! -e "$KIZ_CS_OPT" ]] || ! systemctl is-active --quiet kiz-crowdsec.service; then
      rm -rf "$KIZ_CS_OPT"
      mv "$KIZ_CS_OPT.old" "$KIZ_CS_OPT"
    fi
    rm -rf "$KIZ_CS_OPT.old"
  fi
  rm -rf "$KIZ_CS_OPT".new.*
  KIZ_CS_DONE=0 KIZ_CS_TOUCHED=0 KIZ_CS_BACK=""
  KIZ_CS_NEW="$(mktemp -d "$KIZ_CS_OPT.new.XXXXXX")"
  trap kiz_cs_undo EXIT
  chmod 0755 "$KIZ_CS_NEW"
  kiz_cs_files "$KIZ_CS_NEW"
  kiz_cs_config "$KIZ_CS_NEW"
  # what to put back if a later step stops: in a folder only root reads (the unit, CrowdSec's database with the key
  # to its own API)
  KIZ_CS_BACK="$(mktemp -d -p /run kiz-crowdsec-back.XXXXXX)"
  [[ -f "$KIZ_CS_UNIT" ]] && cp -p "$KIZ_CS_UNIT" "$KIZ_CS_BACK/kiz-crowdsec.service"
  KIZ_CS_HAD=0 KIZ_CS_HAD_STATE=0 KIZ_CS_HAD_LOG=0 KIZ_CS_HAD_VAR=0 KIZ_CS_HAD_BLOCK=0 KIZ_CS_MADE_USER=0
  [[ -d "$KIZ_CS_OPT" ]] && KIZ_CS_HAD=1
  [[ -d "$KIZ_CS_STATE" ]] && KIZ_CS_HAD_STATE=1
  [[ -d "$KIZ_CS_LOG" ]] && KIZ_CS_HAD_LOG=1
  [[ -d "$KIZ_CS_VAR" ]] && KIZ_CS_HAD_VAR=1
  grep -q '<!-- kiz-crowdsec: begin' "$KIZ_WAZUH_CONF" && KIZ_CS_HAD_BLOCK=1
  KIZ_CS_WAS_ENABLED="$(systemctl is-enabled kiz-crowdsec.service 2>/dev/null || true)"
  KIZ_CS_WAS_ACTIVE="$(systemctl is-active kiz-crowdsec.service 2>/dev/null || true)"
  KIZ_CS_WAZUH_WAS_ACTIVE="$(systemctl is-active wazuh-agent.service 2>/dev/null || true)"
  KIZ_CS_STATE_CHANGED=0
  KIZ_CS_TOUCHED=1
  # the system user CrowdSec runs as, with no login (kept: the database and alerts are its files)
  if ! getent passwd "$KIZ_CS_USER" >/dev/null; then
    getent group "$KIZ_CS_USER" >/dev/null || groupadd --system "$KIZ_CS_USER"
    useradd --system --gid "$KIZ_CS_USER" --no-create-home --home-dir /nonexistent \
      --shell "$(command -v nologin || echo /bin/false)" "$KIZ_CS_USER"
    KIZ_CS_MADE_USER=1
  fi
  # its folders: root's parent (no one else renames what is in it), kiz-crowdsec's database and alerts. The alerts file
  # first: the Wazuh agent (root) reads it from its end, so it is reading before CrowdSec writes. It stays when the
  # line puts the old CrowdSec back: it is that CrowdSec's file too.
  install -d -m 0755 -o root -g root "$KIZ_CS_VAR"
  install -d -m 0700 -o "$KIZ_CS_USER" -g "$KIZ_CS_USER" "$KIZ_CS_LOG" "$KIZ_CS_STATE"
  setpriv --reuid="$KIZ_CS_USER" --regid="$KIZ_CS_USER" --clear-groups -- mkdir -p "$KIZ_CS_STATE/trace"
  [[ -f "$KIZ_CS_ALERTS" ]] || install -m 0600 -o "$KIZ_CS_USER" -g "$KIZ_CS_USER" /dev/null "$KIZ_CS_ALERTS"
  # stopped before its database is copied: a CrowdSec still writing would leave a copy that is not whole
  systemctl stop kiz-crowdsec.service 2>/dev/null || true
  if systemctl is-active --quiet kiz-crowdsec.service; then
    echo "The CrowdSec running here did not stop (sudo systemctl status kiz-crowdsec shows why), so kiz did not replace it." >&2
    exit 1
  fi
  # a whole copy or none: one cut short (a full disk) is not put back over the database
  cp -a "$KIZ_CS_STATE" "$KIZ_CS_BACK/state.part"
  mv "$KIZ_CS_BACK/state.part" "$KIZ_CS_BACK/state"
  [[ -e "$KIZ_CS_OPT" ]] && mv "$KIZ_CS_OPT" "$KIZ_CS_OPT.old"
  mv "$KIZ_CS_NEW" "$KIZ_CS_OPT"
  KIZ_CS_NEW=""
  chown "$KIZ_CS_USER:$KIZ_CS_USER" "$KIZ_CS_OPT/plugins/notification-file"
  # CrowdSec's key to its own API, new on each run (its database keeps the machine; --force replaces it), made as
  # kiz-crowdsec: root writes nothing in kiz-crowdsec's folders
  KIZ_CS_STATE_CHANGED=1
  setpriv --reuid="$KIZ_CS_USER" --regid="$KIZ_CS_USER" --clear-groups -- \
    "$KIZ_CS_OPT/bin/cscli" -c "$KIZ_CS_OPT/etc/config.yaml" machines add kiz --auto --force \
    -f "$KIZ_CS_STATE/local_api_credentials.yaml" --url "$KIZ_CS_SOCKET" --error >/dev/null
  kiz_cs_unit
  kiz_cs_wazuh_block add
  systemctl daemon-reload
  # the Wazuh agent first: it reads a file it newly finds from its end, so it is reading before CrowdSec writes
  systemctl restart wazuh-agent.service
  systemctl enable kiz-crowdsec.service >/dev/null 2>&1
  systemctl restart kiz-crowdsec.service || true
  if ! kiz_cs_stays_up 15; then
    if systemctl is-active --quiet kiz-crowdsec.service; then
      echo "CrowdSec did not stay running (systemd started it again within 15 seconds). Its log:" >&2
    else
      echo "CrowdSec did not start. Its log:" >&2
    fi
    journalctl -u kiz-crowdsec.service -n 30 --no-pager >&2 || true
    exit 1
  fi
  KIZ_CS_DONE=1
  trap - EXIT
  rm -rf "$KIZ_CS_OPT.old" "$KIZ_CS_BACK"
  echo "CrowdSec runs on $CROWDSEC_AGENT_NAME and writes its alerts to $KIZ_CS_ALERTS. The Wazuh agent here is set to read that file."
}

if [[ "${BASH_SOURCE[0]:-$0}" == "$0" ]]; then kiz_cs_main; fi
