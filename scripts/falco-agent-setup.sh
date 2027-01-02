#!/usr/bin/env bash
# Install (or set up again) kiz's Falco on THIS machine, a target server: what happens inside its containers and who
# reads or changes its sensitive files reach kiz server through the Wazuh agent already here (docs/decisions.md 83.).
# Runs as root; safe to re-run. ./kiz scan <ssh-host> prints the one line that runs it there:
#
#   sudo env FALCO_AGENT_NAME=app01 KIZ_TARGET_HOSTNAME=app01.example FALCO_VERSION=... bash -c "$(...)"   on app01
#
# In this order, so that nothing here changes before every check has passed:
#   1. this is the machine the line is for, it runs kiz's Wazuh agent, and its kernel gives Falco what it needs
#   2. Falco and the rules from download.falco.org, each checked against the sha256 kiz pinned
#   3. a new /opt/kiz-falco: Falco, the rules, kiz's settings (the rules kiz chose, a JSON line per event into a file
#      only root reads) and kiz's exceptions (the Wazuh agent's own programs)
#   4. the file the events go to, made before Falco starts: the Wazuh agent reads a file found later from its end
#   5. the Wazuh agent reads that file (a block of its own in ossec.conf), Falco's systemd unit, both started
# Falco opens no port; it only writes the file. kiz server's Wazuh manager turns its lines into alerts
# (compose/wazuh-manager/kiz_rules.xml), by the file's whole path.

set -euo pipefail

KIZ_FALCO_OPT=/opt/kiz-falco
# the events are not in /var/log: on Ubuntu the syslog group may write there, so it could put another folder in the
# place of kiz's and hide the events or write its own
KIZ_FALCO_STATE=/var/lib/kiz-falco
KIZ_FALCO_EVENTS=/var/lib/kiz-falco/events.json
KIZ_FALCO_OLD_LOG=/var/log/kiz-falco   # where they were
KIZ_FALCO_UNIT=/etc/systemd/system/kiz-falco.service
KIZ_FALCO_ROTATE=/etc/logrotate.d/kiz-falco
KIZ_FALCO_ROTATE_SERVICE=/etc/systemd/system/kiz-falco-rotate.service
KIZ_FALCO_ROTATE_TIMER=/etc/systemd/system/kiz-falco-rotate.timer
KIZ_FALCO_LOCK=/run/kiz-falco.lock
KIZ_FALCO_BTF=/sys/kernel/btf/vmlinux
# the files the line writes, each put back (or taken away) when a later step stops
KIZ_FALCO_FILES=("$KIZ_FALCO_UNIT" "$KIZ_FALCO_ROTATE" "$KIZ_FALCO_ROTATE_SERVICE" "$KIZ_FALCO_ROTATE_TIMER")
KIZ_WAZUH_CONF=/var/ossec/etc/ossec.conf
# the rules kiz turns on (the 2026-12-05 measurement caught each of its scenes with them; docs/decisions.md 83.)
KIZ_FALCO_RULES=(
  "User mgmt binaries"
  "Write below etc"
  "Adding ssh keys to authorized_keys"
  "Terminal shell in container"
  "Read sensitive file untrusted"
  "Launch Ingress Remote File Copy Tools in Container"
)

# what each event says: the program, its parent and grandparent, the user, the file, the container and the paths of the
# programs above it (kiz server's rules 100511-100517 look for dpkg there); never a command line
KIZ_FALCO_OUTPUT='file=%fd.name evt_type=%evt.type user=%user.name user_uid=%user.uid user_loginuid=%user.loginuid process=%proc.name proc_exepath=%proc.exepath parent=%proc.pname gparent=%proc.aname[2] terminal=%proc.tty container_id=%container.id container_name=%container.name container_image_repository=%container.image.repository ancestor1=%proc.aexepath[1] ancestor2=%proc.aexepath[2] ancestor3=%proc.aexepath[3] ancestor4=%proc.aexepath[4] ancestor5=%proc.aexepath[5] ancestor6=%proc.aexepath[6] ancestor7=%proc.aexepath[7]'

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

# kiz_falco_inputs: the line's values, each the shape kiz gives; anything else stops before a thing is done
kiz_falco_inputs() {
  local v
  [[ "$FALCO_AGENT_NAME" =~ ^[A-Za-z0-9][A-Za-z0-9._@-]*$ && ${#FALCO_AGENT_NAME} -le 128 ]] ||
    { echo "not a server name: $FALCO_AGENT_NAME" >&2; exit 1; }
  for v in "$FALCO_VERSION" "$FALCO_INCUBATING_RULES_VERSION" "$FALCO_SANDBOX_RULES_VERSION"; do
    [[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "not a version: $v" >&2; exit 1; }
  done
  for v in "$FALCO_SHA256_LINUX_X64" "$FALCO_SHA256_LINUX_ARM64" "$FALCO_INCUBATING_RULES_SHA256" \
           "$FALCO_SANDBOX_RULES_SHA256"; do
    [[ "$v" =~ ^[0-9a-f]{64}$ ]] || { echo "not a sha256: $v" >&2; exit 1; }
  done
}

# kiz_falco_here_ok: what this server must give Falco and the line, checked before anything is downloaded
kiz_falco_here_ok() {
  if [[ ! -f "$KIZ_WAZUH_CONF" ]] || ! systemctl cat wazuh-agent.service >/dev/null 2>&1; then
    echo "This server has no Wazuh agent ($KIZ_WAZUH_CONF), and Falco's events reach kiz server only through it: nothing was changed here." >&2
    echo "On your PC, in the kiz folder, scan $FALCO_AGENT_NAME and run the Wazuh agent's line it prints first, then this line again:" >&2
    echo "  ./kiz scan $FALCO_AGENT_NAME" >&2
    exit 1
  fi
  kiz_falco_block_ok
  kiz_falco_paths_ok
  # modern_ebpf (Falco's default driver, built into Falco: nothing is compiled here) needs the kernel's BTF
  if [[ ! -r "$KIZ_FALCO_BTF" ]]; then
    echo "This server's kernel ($(uname -r)) gives no BTF ($KIZ_FALCO_BTF), which Falco's modern eBPF driver needs (Linux 5.8 or later, built with BTF): nothing was changed here." >&2
    exit 1
  fi
}

# kiz_falco_paths_ok: root writes only into folders and files that are root's alone: another account's folder (or a
# link) where Falco's files or events go would let it replace Falco before it runs as root, read the events, or
# point root's writes at another file
kiz_falco_paths_ok() {
  local d f bad=""
  # /opt and /var/lib: the folders they are in
  for d in "${KIZ_FALCO_OPT%/*}" "${KIZ_FALCO_STATE%/*}" "$KIZ_FALCO_STATE" "$KIZ_FALCO_OPT" "$KIZ_FALCO_OPT.old"; do
    [[ -e "$d" || -L "$d" ]] || continue
    if [[ -L "$d" || ! -d "$d" ]]; then bad="$d is not a folder (a link or a file)"; break; fi
    if [[ "$(stat -c '%u' "$d")" != 0 ]] || (( 8#$(stat -c '%a' "$d") & 8#022 )); then
      bad="$d is $(stat -c '%U:%G %a' "$d"), not root's alone (others may write in it)"; break
    fi
  done
  if [[ -z "$bad" ]]; then
    for f in "$KIZ_FALCO_EVENTS" "${KIZ_FALCO_FILES[@]}"; do
      [[ -e "$f" || -L "$f" ]] || continue
      if [[ -L "$f" || ! -f "$f" ]]; then bad="$f is not a plain file (a link or a folder)"; break; fi
      if [[ "$(stat -c '%u %h' "$f")" != "0 1" ]]; then bad="$f is $(stat -c '%U' "$f")'s or has other names (links)"; break; fi
    done
  fi
  if [[ -n "$bad" ]]; then
    echo "$bad: kiz's Falco writes there as root, so nothing was changed here. If no one should have made it, look at it (ls -la $(dirname "${bad%% *}")), remove it, then run this line again." >&2
    exit 1
  fi
}

# kiz_falco_put <file> <mode>: stdin into <file>, replaced whole (a new file moved over it: a link there is replaced,
# not followed; -T: a link to a folder too, which mv would otherwise move the file into)
kiz_falco_put() {
  local f="$1" mode="$2" tmp
  tmp="$(mktemp "$f.kiz.XXXXXX")"
  cat > "$tmp"
  chmod "$mode" "$tmp"
  mv -fT "$tmp" "$f" || { rm -f "$tmp"; return 1; }
}

# kiz_falco_download <work> <name> <url> <sha256>: <work>/<name>, the pinned one or none (the line stops)
kiz_falco_download() {
  local w="$1" name="$2" url="$3" want="$4" got rc=0
  echo "downloading $url"
  curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 20 --max-time 600 --retry 3 --retry-delay 5 -o "$w/$name" "$url" || rc=$?
  if (( rc )); then
    echo "Could not download $url (curl exit $rc), so nothing was changed here. Check that this server reaches download.falco.org (a proxy: run the line with https_proxy=... after 'sudo env'), then run this line again." >&2
    exit 1
  fi
  got="$(sha256sum < "$w/$name" | cut -d' ' -f1)"
  if [[ "$got" != "$want" ]]; then
    echo "The file downloaded from $url is not the one kiz pinned (sha256 $got, not $want), so nothing was changed here. Update kiz on your PC (git pull), then print the line again (./kiz scan $FALCO_AGENT_NAME)." >&2
    exit 1
  fi
}

# kiz_falco_files <new folder>: Falco and the rules into <new>, unpacked from the pinned downloads
kiz_falco_files() {
  local new="$1" machine arch sum w dir
  machine="$(uname -m)"
  case "$machine" in
    x86_64 | amd64) arch=x86_64 sum="$FALCO_SHA256_LINUX_X64" ;;
    aarch64 | arm64) arch=aarch64 sum="$FALCO_SHA256_LINUX_ARM64" ;;
    *) echo "Falco has no Linux build for this machine ($machine): nothing was changed here." >&2; exit 1 ;;
  esac
  w="$new/download"
  mkdir -p "$w" "$new/rules.d"
  kiz_falco_download "$w" falco.tar.gz \
    "https://download.falco.org/packages/bin/$arch/falco-$FALCO_VERSION-$arch.tar.gz" "$sum"
  kiz_falco_download "$w" incubating.tar.gz \
    "https://download.falco.org/rules/falco-incubating-rules-$FALCO_INCUBATING_RULES_VERSION.tar.gz" \
    "$FALCO_INCUBATING_RULES_SHA256"
  kiz_falco_download "$w" sandbox.tar.gz \
    "https://download.falco.org/rules/falco-sandbox-rules-$FALCO_SANDBOX_RULES_VERSION.tar.gz" \
    "$FALCO_SANDBOX_RULES_SHA256"
  dir="falco-$FALCO_VERSION-$arch"
  tar -xzf "$w/falco.tar.gz" -C "$w" "$dir/usr/bin/falco" "$dir/usr/share/falco/plugins/libcontainer.so" \
    "$dir/etc/falco/falco_rules.yaml"
  tar -xzf "$w/incubating.tar.gz" -C "$w" falco-incubating_rules.yaml
  tar -xzf "$w/sandbox.tar.gz" -C "$w" falco-sandbox_rules.yaml
  install -D -m 0755 "$w/$dir/usr/bin/falco" "$new/bin/falco"
  install -D -m 0644 "$w/$dir/usr/share/falco/plugins/libcontainer.so" "$new/plugins/libcontainer.so"
  # in the order Falco loads them: the stable rules first, the others append to them, kiz's exceptions last
  install -m 0644 "$w/$dir/etc/falco/falco_rules.yaml" "$new/rules.d/10-falco_rules.yaml"
  install -m 0644 "$w/falco-incubating_rules.yaml" "$new/rules.d/20-falco-incubating_rules.yaml"
  install -m 0644 "$w/falco-sandbox_rules.yaml" "$new/rules.d/30-falco-sandbox_rules.yaml"
  rm -rf "$w"
}

# kiz_falco_config <new folder>: kiz's settings for Falco and kiz's exceptions to the rules
kiz_falco_config() {
  local new="$1" r
  {
    cat <<YAML
# Written by kiz (scripts/falco-agent-setup.sh); replaced each time its line runs.
# One JSON line per event into $KIZ_FALCO_EVENTS, which this server's Wazuh agent sends to kiz server.
engine:
  kind: modern_ebpf
rules_files:
  - $KIZ_FALCO_OPT/rules.d
load_plugins: [container]
plugins:
  - name: container
    library_path: $KIZ_FALCO_OPT/plugins/libcontainer.so
    init_config:
      label_max_len: 100
      with_size: false
priority: debug
json_output: true
json_include_output_property: true
json_include_tags_property: true
# opened for each event: with the file kept open, Falco buffered the events after a reopen (SIGUSR1) in 4 KB blocks,
# so an event reached the Wazuh agent only after a few more (measured 2026-12-17, Falco 0.45.2)
file_output:
  enabled: true
  keep_alive: false
  filename: $KIZ_FALCO_EVENTS
stdout_output:
  enabled: false
syslog_output:
  enabled: false
http_output:
  enabled: false
program_output:
  enabled: false
grpc_output:
  enabled: false
webserver:
  enabled: false
log_stderr: true
log_syslog: false
watch_config_files: false
rules:
  - disable:
      rule: "*"
YAML
    for r in "${KIZ_FALCO_RULES[@]}"; do
      printf '  - enable:\n      rule: "%s"\n' "$r"
    done
  } > "$new/falco.yaml"
  # the Wazuh agent's own programs read /etc/shadow and the PAM files at each start, and write below /etc: about
  # 90 events each time (measured 2026-12-16), none of them a person. On the host only: a container's program at
  # the same path is no Wazuh agent.
  {
    cat <<'YAML'
# Written by kiz (scripts/falco-agent-setup.sh); replaced each time its line runs.
- macro: user_known_read_sensitive_files_activities
  condition: (proc.exepath startswith /var/ossec/bin/ and container.id = host)
  override:
    condition: replace
- macro: user_known_write_below_etc_activities
  condition: (proc.exepath startswith /var/ossec/bin/ and container.id = host)
  override:
    condition: replace
YAML
    # each rule's output without the command lines (proc.cmdline, proc.pcmdline): their arguments can hold a secret
    # (curl -H 'Authorization: Bearer ...'), and kiz server keeps the alerts for a year
    for r in "${KIZ_FALCO_RULES[@]}"; do
      printf -- '- rule: "%s"\n  output: >-\n    %s | %s\n  override:\n    output: replace\n' "$r" "$r" "$KIZ_FALCO_OUTPUT"
    done
  } > "$new/rules.d/90-kiz_exceptions.yaml"
  # ./kiz scan reads them as the ssh user (they hold no secret); a strict umask closed them
  chmod 0755 "$new/rules.d"
  chmod 0644 "$new/falco.yaml" "$new/rules.d/90-kiz_exceptions.yaml"
}

# kiz_falco_block_ok: kiz-falco's block in ossec.conf is one whole pair of marks, in that order, each alone on its
# line, with no other kiz block in it, or none. Taking the block out drops every line from the begin mark's to the end
# mark's (a hand edit): a begin without its end after it would drop the rest of the file, other text on a mark's line
# would go with the mark, and another line's block inside with the block. grep -c says 1 for no mark: any other
# failure (it could not read) stops the line.
kiz_falco_block_ok() {
  local b e first what
  b="$(grep -c '<!-- kiz-falco: begin' "$KIZ_WAZUH_CONF")" || (( $? == 1 )) || exit 1
  e="$(grep -c '<!-- kiz-falco: end -->' "$KIZ_WAZUH_CONF")" || (( $? == 1 )) || exit 1
  first="$(awk '/<!-- kiz-falco: begin|<!-- kiz-falco: end -->/ {
      if ($0 !~ /^[ \t]*<!-- kiz-falco: (begin[^<>]*|end )-->[ \t\r]*$/) mixed = 1
      if (first == "") first = ($0 ~ /<!-- kiz-falco: begin/) ? "begin" : "end"
      inside = ($0 ~ /<!-- kiz-falco: begin/)
      next
    }
    inside && /<!-- kiz-[a-z-]+: (begin|end)/ {nested = 1}
    END {print (mixed ? "mixed" : nested ? "nested" : first)}' "$KIZ_WAZUH_CONF")" || exit 1
  if [[ "$b" != "$e" ]] || (( b > 1 )); then what="has $b begin and $e end marks of kiz-falco's block, not one pair"
  elif [[ "$first" == mixed ]]; then what="has a line with a mark of kiz-falco's block and other text on it"
  elif [[ "$first" == nested ]]; then what="has another kiz block inside kiz-falco's block"
  elif [[ "$first" == end ]]; then what="has the end mark of kiz-falco's block before its begin mark"
  else return 0
  fi
  echo "$KIZ_WAZUH_CONF $what: kiz does not know where its block ends, so nothing was changed here. Remove the lines from <!-- kiz-falco: begin to <!-- kiz-falco: end --> by hand, then run this line again." >&2
  exit 1
}

# kiz_falco_wazuh_block: the Wazuh agent reads Falco's file (a block of its own in ossec.conf, replaced on each run)
kiz_falco_wazuh_block() (
  set -euo pipefail
  f="$KIZ_WAZUH_CONF"
  kiz_falco_block_ok
  tmp="$(mktemp "$f.kiz.XXXXXX")"
  trap 'rm -f "$tmp"' EXIT
  awk '/<!-- kiz-falco: begin/ {skip = 1} !skip {print} /<!-- kiz-falco: end -->/ {skip = 0}' "$f" > "$tmp"
  if [[ -s "$tmp" && -n "$(tail -c 1 "$tmp")" ]]; then echo >> "$tmp"; fi
  cat >> "$tmp" <<XML
<!-- kiz-falco: begin (written by scripts/falco-agent-setup.sh; replaced on every run) -->
<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>$KIZ_FALCO_EVENTS</location>
  </localfile>
</ossec_config>
<!-- kiz-falco: end -->
XML
  chmod --reference="$f" "$tmp"
  chown --reference="$f" "$tmp"
  mv -f "$tmp" "$f"
)

# kiz_falco_unit: Falco's systemd unit
kiz_falco_unit() {
  kiz_falco_put "$KIZ_FALCO_UNIT" 0644 <<UNIT
# Written by kiz (scripts/falco-agent-setup.sh); replaced each time its line runs.
[Unit]
Description=kiz: Falco (events to $KIZ_FALCO_EVENTS, sent to kiz server by the Wazuh agent)
After=network-online.target wazuh-agent.service

[Service]
ExecStart=$KIZ_FALCO_OPT/bin/falco -c $KIZ_FALCO_OPT/falco.yaml
UMask=0077
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
UNIT
}

# kiz_falco_rotate: the events file is rotated every day and at 100 MB, a week kept; Falco opens the file for each
# event, so it writes into the new one at once. The Wazuh agent follows the new file by itself. No logrotate: the file grows, said once.
kiz_falco_rotate() {
  kiz_falco_put "$KIZ_FALCO_ROTATE" 0644 <<ROT
# Written by kiz (scripts/falco-agent-setup.sh); replaced each time its line runs.
$KIZ_FALCO_EVENTS {
  daily
  maxsize 100M
  rotate 7
  compress
  delaycompress
  missingok
  notifempty
  create 0600 root root
}
ROT
  # every 10 minutes too, so that a burst of events (someone running a watched program in a loop) stops at about
  # 100 MB a file, not at the next day's rotation
  kiz_falco_put "$KIZ_FALCO_ROTATE_SERVICE" 0644 <<UNIT
# Written by kiz (scripts/falco-agent-setup.sh); replaced each time its line runs.
[Unit]
Description=kiz: rotate Falco's events ($KIZ_FALCO_EVENTS) past 100 MB
ConditionPathExists=$KIZ_FALCO_ROTATE

[Service]
Type=oneshot
ExecStart=/usr/sbin/logrotate --state $KIZ_FALCO_STATE/logrotate.status $KIZ_FALCO_ROTATE
UNIT
  kiz_falco_put "$KIZ_FALCO_ROTATE_TIMER" 0644 <<UNIT
# Written by kiz (scripts/falco-agent-setup.sh); replaced each time its line runs.
[Unit]
Description=kiz: rotate Falco's events past 100 MB, every 10 minutes

[Timer]
OnBootSec=10min
OnUnitActiveSec=10min

[Install]
WantedBy=timers.target
UNIT
  if [[ ! -x /usr/sbin/logrotate ]]; then
    echo "This server has no logrotate (/usr/sbin/logrotate), so $KIZ_FALCO_EVENTS is not rotated and grows. Install it (sudo apt-get install logrotate, or sudo dnf install logrotate): kiz's settings for it are already in $KIZ_FALCO_ROTATE." >&2
  fi
}

# kiz_falco_undo: on any stop after the line began changing this server, put back what was here before it: the
# Falco that ran (its folder, unit and running state) and the Wazuh agent's settings. A first run leaves no Falco.
kiz_falco_undo() {
  local f b
  [[ "${KIZ_FALCO_DONE:-0}" == 1 ]] && return 0
  [[ -n "${KIZ_FALCO_NEW:-}" ]] && rm -rf "$KIZ_FALCO_NEW"
  if [[ "${KIZ_FALCO_TOUCHED:-0}" == 1 ]]; then
    systemctl stop kiz-falco.service kiz-falco-rotate.timer 2>/dev/null || true
    if [[ -d "$KIZ_FALCO_OPT.old" ]]; then
      rm -rf "$KIZ_FALCO_OPT"
      mv "$KIZ_FALCO_OPT.old" "$KIZ_FALCO_OPT"
    elif [[ "${KIZ_FALCO_HAD:-0}" == 0 ]]; then
      rm -rf "$KIZ_FALCO_OPT"
    fi
    [[ -f "$KIZ_FALCO_UNIT" && ! -f "$KIZ_FALCO_BACK/kiz-falco.service" ]] && systemctl disable kiz-falco.service >/dev/null 2>&1
    [[ -f "$KIZ_FALCO_ROTATE_TIMER" && ! -f "$KIZ_FALCO_BACK/kiz-falco-rotate.timer" ]] &&
      systemctl disable kiz-falco-rotate.timer >/dev/null 2>&1
    for f in "${KIZ_FALCO_FILES[@]}"; do
      b="$KIZ_FALCO_BACK/$(basename "$f")"
      if [[ -f "$b" ]]; then cp -p "$b" "$f"; else rm -f "$f"; fi
    done
    [[ -f "$KIZ_FALCO_BACK/ossec.conf" ]] && cp -p "$KIZ_FALCO_BACK/ossec.conf" "$KIZ_WAZUH_CONF"
    systemctl daemon-reload || true
    systemctl restart wazuh-agent.service || true
    [[ -f "$KIZ_FALCO_ROTATE_TIMER" ]] && { systemctl restart kiz-falco-rotate.timer || true; }
    if [[ "${KIZ_FALCO_HAD:-0}" == 1 && ( "${KIZ_FALCO_WAS_ACTIVE:-}" == active || "${KIZ_FALCO_WAS_ENABLED:-}" == enabled ) ]]; then
      systemctl restart kiz-falco.service || true
      sleep 15   # Falco is active before its driver sees the kernel: give it the time the new one had
      if systemctl is-active --quiet kiz-falco.service; then
        echo "kiz put back the Falco that ran here before, with its settings and the Wazuh agent's settings." >&2
        if grep -F "$KIZ_FALCO_OLD_LOG/" "$KIZ_WAZUH_CONF" >/dev/null; then
          echo "It writes its events to $KIZ_FALCO_OLD_LOG, where kiz server no longer takes them from: nothing Falco sees here is told until this line ends well." >&2
        fi
      else
        echo "kiz put back the Falco that ran here before, but it does not start either (sudo journalctl -u kiz-falco.service shows why)." >&2
      fi
    else
      echo "kiz took away what this run set up: this server is as it was before the line." >&2
    fi
  fi
  [[ -n "${KIZ_FALCO_BACK:-}" ]] && rm -rf "$KIZ_FALCO_BACK"
  return 0
}

kiz_falco_main() {
  local f n
  [[ $EUID -eq 0 ]] || { echo "Run this line with sudo (it installs Falco): nothing was changed here." >&2; exit 1; }
  # root runs only the system's programs: a PATH or a preloaded library given after 'sudo env' would run as root
  export PATH=/usr/sbin:/usr/bin:/sbin:/bin
  unset LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT
  kiz_falco_inputs
  kiz_on_target "${KIZ_TARGET_HOSTNAME:-}" "$FALCO_AGENT_NAME"
  # one run at a time: two would move the same folders (/run is root's alone, unlike /run/lock)
  exec 9> "$KIZ_FALCO_LOCK"
  if ! flock -n 9; then
    echo "another run of this line is still going on this server: nothing was changed here. Wait for it to end, then run this line again." >&2
    exit 1
  fi
  kiz_falco_here_ok
  # a run stopped (killed, or the server restarted) while the old Falco was moved aside: before the new one was in
  # place, the old one is this server's Falco; after, the new one is, if it runs
  if [[ -d "$KIZ_FALCO_OPT.old" ]]; then
    if [[ ! -e "$KIZ_FALCO_OPT" ]] || ! systemctl is-active --quiet kiz-falco.service; then
      rm -rf "$KIZ_FALCO_OPT"
      mv "$KIZ_FALCO_OPT.old" "$KIZ_FALCO_OPT"
    fi
    rm -rf "$KIZ_FALCO_OPT.old"
  fi
  KIZ_FALCO_DONE=0 KIZ_FALCO_TOUCHED=0 KIZ_FALCO_BACK=""
  KIZ_FALCO_NEW="$(mktemp -d "$KIZ_FALCO_OPT.new.XXXXXX")"
  trap kiz_falco_undo EXIT
  chmod 0755 "$KIZ_FALCO_NEW"
  kiz_falco_files "$KIZ_FALCO_NEW"
  kiz_falco_config "$KIZ_FALCO_NEW"
  # what to put back if a later step stops: in a folder only root reads (ossec.conf holds the manager's address)
  KIZ_FALCO_BACK="$(mktemp -d)"
  cp -p "$KIZ_WAZUH_CONF" "$KIZ_FALCO_BACK/ossec.conf"
  for f in "${KIZ_FALCO_FILES[@]}"; do [[ -f "$f" ]] && cp -p "$f" "$KIZ_FALCO_BACK/$(basename "$f")"; done
  KIZ_FALCO_HAD=0
  [[ -d "$KIZ_FALCO_OPT" ]] && KIZ_FALCO_HAD=1
  KIZ_FALCO_WAS_ENABLED="$(systemctl is-enabled kiz-falco.service 2>/dev/null || true)"
  KIZ_FALCO_WAS_ACTIVE="$(systemctl is-active kiz-falco.service 2>/dev/null || true)"
  # the events file first, root's alone: the Wazuh agent (root) reads it; it holds what people did. It stays when
  # the line puts the old Falco back: it is that Falco's file too.
  install -d -m 0700 -o root -g root "$KIZ_FALCO_STATE"
  [[ -f "$KIZ_FALCO_EVENTS" ]] || install -m 0600 -o root -g root /dev/null "$KIZ_FALCO_EVENTS"
  chmod 0600 "$KIZ_FALCO_EVENTS"
  KIZ_FALCO_TOUCHED=1
  systemctl stop kiz-falco.service 2>/dev/null || true
  [[ -e "$KIZ_FALCO_OPT" ]] && mv "$KIZ_FALCO_OPT" "$KIZ_FALCO_OPT.old"
  mv "$KIZ_FALCO_NEW" "$KIZ_FALCO_OPT"
  KIZ_FALCO_NEW=""
  kiz_falco_unit
  kiz_falco_rotate
  kiz_falco_wazuh_block
  systemctl daemon-reload
  # the Wazuh agent first: it reads a file it newly finds from its end, so it is reading before Falco writes
  systemctl restart wazuh-agent.service
  systemctl enable kiz-falco.service kiz-falco-rotate.timer >/dev/null 2>&1
  systemctl restart kiz-falco-rotate.timer
  systemctl restart kiz-falco.service || true
  sleep 15
  n="$(systemctl show -p NRestarts --value kiz-falco.service 2>/dev/null || echo 0)"
  if ! systemctl is-active --quiet kiz-falco.service || [[ "${n:-0}" != 0 ]]; then
    if systemctl is-active --quiet kiz-falco.service; then
      echo "Falco did not stay running (systemd started it again $n times in 15 seconds). Its log:" >&2
    else
      echo "Falco did not start. Its log:" >&2
    fi
    journalctl -u kiz-falco.service -n 30 --no-pager >&2 || true
    exit 1
  fi
  KIZ_FALCO_DONE=1
  trap - EXIT
  rm -rf "$KIZ_FALCO_OPT.old" "$KIZ_FALCO_BACK"
  echo "Falco runs on $FALCO_AGENT_NAME and writes its events to $KIZ_FALCO_EVENTS, which the Wazuh agent here reads and sends to its manager (kiz server shows them as Wazuh alerts)."
  # not removed here: whoever may write in /var/log could put another folder there for root to remove
  if [[ -e "$KIZ_FALCO_OLD_LOG" ]]; then
    echo "Its events up to now stay in $KIZ_FALCO_OLD_LOG, which nothing reads any more. Look at it, then remove it when you like: sudo rm -r $KIZ_FALCO_OLD_LOG"
  fi
}

if [[ "${BASH_SOURCE[0]:-$0}" == "$0" ]]; then kiz_falco_main; fi
