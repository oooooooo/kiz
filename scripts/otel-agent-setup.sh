#!/usr/bin/env bash
# Install (or set up again) kiz's OpenTelemetry Collector on THIS machine, a target server: its memory and disks
# reach kiz server over OTLP, sent with this server's own certificate from kiz's CA (docs/decisions.md 86.).
# Runs as root; safe to re-run. ./kiz scan <ssh-host> prints the one line that runs it there, then the key:
#
#   sudo env OTEL_HOSTNAME=app01 KIZ_SERVER=10.0.0.5 KIZ_TARGET_HOSTNAME=app01.example KIZ_CA_PORT=9000 \
#     KIZ_OTLP_PORT=4318 OTELCOL_VERSION=... STEP_VERSION=... bash -c "$(...)"   on app01: stops at "OTel key:"
#   ./kiz agent-key --copy otel app01      then on your PC: a 15-minute, one-time key for app01 onto its clipboard
#                                          (never shown); paste it on app01 (it is not shown)
#
# In this order, so that nothing here changes before the key is taken and checked:
#   1. this is the machine the line is for, and kiz server's CA and gateway answer from here
#   2. the Collector (the Core distribution) and step from their GitHub releases, checked against the pinned sha256
#   3. the key, pasted (hidden): it must name this server. step gets it in its environment, never as an argument
#      (the process list and audit logs show arguments)
#   4. the private key made here and the certificate from kiz's CA, in a folder of their own first
#   5. the files put in place, the system user kiz-otel, and the systemd units: the Collector, and the renewal
#      (each hour; it takes a new certificate when fewer than 5 of its 7 days are left) with its timer
# The Collector only sends: it opens no port. kiz server stores its values under its certificate's name.
# step reaches kiz's CA by the name on the CA's certificate (kiz-ca), which only step sees as kiz server's address:
# the first time through a mount namespace of its own, the renewal through systemd (BindReadOnlyPaths). This
# server's own /etc/hosts is not changed.
set -euo pipefail

KIZ_OTEL_OPT=/opt/kiz-otel
KIZ_OTEL_ETC=/etc/kiz-otel
KIZ_OTEL_UNITS=/etc/systemd/system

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

# kiz_otel_inputs: the line's values, each the shape kiz gives; anything else stops before a thing is done
kiz_otel_inputs() {
  local v
  [[ "$OTEL_HOSTNAME" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && ${#OTEL_HOSTNAME} -ge 2 && ${#OTEL_HOSTNAME} -le 128 ]] || {
    echo "kiz gives no OTel key to a server named \"$OTEL_HOSTNAME\" (letters, digits and . _ - only, 2 to 128 of them): nothing was changed here." >&2
    exit 1
  }
  case "$(printf '%s' "$OTEL_HOSTNAME" | tr '[:upper:]' '[:lower:]')" in
    kiz-server | kiz-otlp | kiz-ca | localhost)
      echo "$OTEL_HOSTNAME is a name kiz keeps for itself (kiz server's values, its gateway, its CA): nothing was changed here." >&2
      echo "Give this server another name in ~/.ssh/config on your PC (Host <name>, with HostName and User), then scan it again: ./kiz scan <name>" >&2
      exit 1 ;;
  esac
  [[ "$KIZ_SERVER" =~ ^[A-Za-z0-9][A-Za-z0-9.:-]*$ ]] || { echo "not a kiz server address: $KIZ_SERVER" >&2; exit 1; }
  for v in "$KIZ_CA_PORT" "$KIZ_OTLP_PORT"; do
    # 10#: a leading zero (09000 in .env) is a decimal port, not an octal number bash cannot read
    if [[ ! "$v" =~ ^[0-9]{1,5}$ ]] || (( 10#$v < 1 || 10#$v > 65535 )); then echo "not a port: $v" >&2; exit 1; fi
  done
  [[ "$OTELCOL_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$STEP_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
    { echo "not a version: $OTELCOL_VERSION, $STEP_VERSION" >&2; exit 1; }
  for v in "$OTELCOL_SHA256_LINUX_X64" "$OTELCOL_SHA256_LINUX_ARM64" "$STEP_SHA256_LINUX_X64" "$STEP_SHA256_LINUX_ARM64"; do
    [[ "$v" =~ ^[0-9a-f]{64}$ ]] || { echo "not a sha256: $v" >&2; exit 1; }
  done
}

# kiz_otel_address <kiz server>: the address step and the Collector connect to (a name is looked up once, here: the
# renewal sees kiz-ca as this address). Prints nothing when the name is not known.
kiz_otel_address() {
  if [[ "$1" =~ ^[0-9.]+$ || "$1" == *:* ]]; then printf '%s' "$1"; return 0; fi
  # kiz server publishes 9000 and 4318 on IPv4 (compose.yaml): its IPv4 addresses first, then any other, the first
  # one kiz's CA answers on (a name may list one that no longer serves); none answers: the first, for the message
  local a first=""
  while read -r a; do
    [[ -n "$first" ]] || first="$a"
    if timeout 5 bash -c "</dev/tcp/$a/$KIZ_CA_PORT" 2>/dev/null; then printf '%s' "$a"; return 0; fi
  done < <({ getent ahostsv4 "$1" 2>/dev/null || getent ahosts "$1" 2>/dev/null || true; } | awk '!seen[$1]++ {print $1}')
  printf '%s' "$first"
}

# kiz_otel_reach <address> <port...>: each port of kiz server opens from here, or the line stops and says how to open it
kiz_otel_reach() {
  local addr="$1" port shut=()
  shift
  for port in "$@"; do
    timeout 8 bash -c "</dev/tcp/$addr/$port" 2>/dev/null || shut+=("$port")
  done
  (( ${#shut[@]} == 0 )) && return 0
  echo "This server cannot reach kiz server ($addr) on ${shut[*]} (tcp), so nothing was changed here. kiz's CA (port $KIZ_CA_PORT) and its gateway (port $KIZ_OTLP_PORT) listen only on kiz server itself until you open them:" >&2
  echo "  1. On kiz server, in the kiz folder: set KIZ_OTLP_LISTEN=0.0.0.0 in .env, then run:" >&2
  echo "       ./kiz update" >&2
  echo "  2. Let this server in on those ports in any firewall between it and kiz server (on AWS or Lightsail: the security group or firewall of kiz server, from this server's IP)." >&2
  echo "  3. Run this line again." >&2
  exit 1
}

# kiz_otel_here_ok: what this server must give the line, checked before anything is downloaded or asked: a terminal
# to paste the key into, a kiz-otel user (if there is one) that is a system user and cannot log in, a /opt/kiz-otel
# (if there is one) that only root changes (root runs what is in it), and a mount namespace of step's own
kiz_otel_here_ok() {
  local tty="${KIZ_TTY:-/dev/tty}" entry uid shell owner
  if ! { : < "$tty"; } 2>/dev/null; then
    echo "This line asks for a key, but it has no terminal to read it from ($tty), so nothing was changed here. Log in to this server with a terminal (ssh -t $OTEL_HOSTNAME, or ssh $OTEL_HOSTNAME and then run the line), and run the line there." >&2
    exit 1
  fi
  if entry="$(getent passwd kiz-otel)"; then
    uid="$(cut -d: -f3 <<< "$entry")" shell="$(cut -d: -f7 <<< "$entry")"
    if [[ ! "$uid" =~ ^[0-9]+$ ]] || (( uid >= 1000 )) || [[ "$shell" != */nologin && "$shell" != */false ]]; then
      echo "a user kiz-otel is here already (uid $uid, shell $shell), and it is not the system user without a login the line makes, so nothing was changed here. kiz would give it this server's private key. If that user is not used, remove it (sudo userdel kiz-otel), then run this line again." >&2
      exit 1
    fi
  fi
  if [[ -e "$KIZ_OTEL_OPT" || -L "$KIZ_OTEL_OPT" ]]; then
    owner="$(stat -c '%u %a' "$KIZ_OTEL_OPT" 2>/dev/null || true)"
    if [[ -L "$KIZ_OTEL_OPT" || ! -d "$KIZ_OTEL_OPT" || "${owner%% *}" != 0 ]] || (( 8#${owner##* } & 8#022 )); then
      echo "$KIZ_OTEL_OPT is not root's alone (a link, or another user may change it), and root runs what is in it, so nothing was changed here. Check what it is (ls -ld $KIZ_OTEL_OPT); if nothing of yours is in it, remove it (sudo rm -rf $KIZ_OTEL_OPT), then run this line again." >&2
      exit 1
    fi
  fi
  if ! unshare -m --propagation private mount --bind /etc/hosts /etc/hosts 2>/dev/null; then
    echo "This server cannot give step a view of /etc/hosts of its own (unshare -m and mount --bind did not work: a container without CAP_SYS_ADMIN?), so nothing was changed here. step finds kiz's CA by that name (kiz-ca); run the line on a server or VM where root can mount." >&2
    exit 1
  fi
}

# kiz_otel_download <work> <what> <url> <sha256>: <work>/<what>.tar.gz, the pinned one or none (the line stops).
# The archive kept from the last run is copied in first (into this root-only folder, then checked here): a kept one
# that is not the pinned one is downloaded again. Nothing in place is trusted for being there.
kiz_otel_download() {
  local w="$1" what="$2" url="$3" want="$4" got rc=0
  local kept="$KIZ_OTEL_OPT/bin/dist/$what.tar.gz"
  if [[ ! -L "$KIZ_OTEL_OPT/bin" && ! -L "$KIZ_OTEL_OPT/bin/dist" && -f "$kept" && ! -L "$kept" ]] &&
     (( $(stat -c %s "$kept" 2>/dev/null || echo 0) < 200000000 )) &&
     cp "$kept" "$w/$what.tar.gz" 2>/dev/null &&
     [[ "$(sha256sum < "$w/$what.tar.gz" | cut -d' ' -f1)" == "$want" ]]; then
    echo "$what: the pinned download kept here (its sha256 matches)"
    return 0
  fi
  rm -f "$w/$what.tar.gz"
  echo "downloading $what: $url"
  curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 20 --max-time 600 -o "$w/$what.tar.gz" "$url" || rc=$?
  if (( rc )); then
    echo "Could not download $what from $url (curl exit $rc), so nothing was changed here. Check that this server reaches github.com (a proxy: run the line with https_proxy=... after 'sudo env'), then run this line again." >&2
    exit 1
  fi
  got="$(sha256sum < "$w/$what.tar.gz" | cut -d' ' -f1)"
  if [[ "$got" != "$want" ]]; then
    echo "The $what downloaded from $url is not the one kiz pinned (sha256 $got, not $want), so nothing was changed here. Update kiz on your PC (git pull), then print the line again (./kiz scan $OTEL_HOSTNAME)." >&2
    exit 1
  fi
}

# kiz_otel_programs <new folder>: otelcol and step into <new>/bin, unpacked from the pinned releases (each checked by
# its sha256 on every run); the archives are kept in bin/dist for the next run
kiz_otel_programs() {
  local new="$1" machine arch otel_sum step_sum w
  machine="$(uname -m)"
  case "$machine" in
    x86_64 | amd64) arch=amd64 otel_sum="$OTELCOL_SHA256_LINUX_X64" step_sum="$STEP_SHA256_LINUX_X64" ;;
    aarch64 | arm64) arch=arm64 otel_sum="$OTELCOL_SHA256_LINUX_ARM64" step_sum="$STEP_SHA256_LINUX_ARM64" ;;
    *) echo "The Collector and step have no Linux build for this machine ($machine): nothing was changed here." >&2; exit 1 ;;
  esac
  mkdir -p "$new/bin/dist"
  w="$new/download"
  mkdir "$w"
  kiz_otel_download "$w" otelcol \
    "https://github.com/open-telemetry/opentelemetry-collector-releases/releases/download/v$OTELCOL_VERSION/otelcol_${OTELCOL_VERSION}_linux_$arch.tar.gz" "$otel_sum"
  kiz_otel_download "$w" step \
    "https://github.com/smallstep/cli/releases/download/v$STEP_VERSION/step_linux_${STEP_VERSION}_$arch.tar.gz" "$step_sum"
  tar -xzf "$w/otelcol.tar.gz" -C "$w" otelcol
  tar -xzf "$w/step.tar.gz" -C "$w" "step_$STEP_VERSION/bin/step"
  install -m 0755 "$w/otelcol" "$new/bin/otelcol"
  install -m 0755 "$w/step_$STEP_VERSION/bin/step" "$new/bin/step"
  install -m 0644 "$w/otelcol.tar.gz" "$w/step.tar.gz" "$new/bin/dist/"
  rm -rf "$w"
}

# kiz_read_key <tty> <question> <check>: a key pasted on that terminal, hidden, on stdout for the caller. The screen says so at
# the first character: a hidden paste that changed nothing on the screen looked lost (2027-01-01). Enter ends it, or
# a second with nothing more once <check> <key> says the key is whole: a slow connection may stop in the middle of a
# paste. The same code in each line that asks for a key (tests/test_key_paste.py).
kiz_read_key() (
  key="" c="" saved="" got="" said="" rc=0
  exec 7< "$1" || exit 0
  trap 'if [[ -n "$saved" ]]; then stty "$saved" <&7 2>/dev/null; fi' EXIT
  trap 'exit 130' INT TERM HUP
  # before the question, so that nothing typed after it shows; -icanon: characters come before Enter
  if [[ -t 7 ]] && ! { saved="$(stty -g <&7)" && stty -echo -icanon min 1 time 0 <&7; }; then
    echo "This terminal cannot hide what is pasted (stty, above), so the key was not asked for and nothing was changed." >&2
    exit 1
  fi
  printf '%s' "$2" >&2
  while :; do
    rc=0
    # a second at a time, before the paste too: bash leaves a Ctrl-C that comes just before read waits until read ends
    IFS= read -r -s -n 1 -t 1 c <&7 || rc=$?
    if (( rc > 128 )) && [[ -z "$got" ]]; then continue; fi
    if (( rc > 128 )); then   # a second with nothing more
      if "$3" "${key//[[:space:]]/}"; then break; fi
      if [[ -z "$said" ]]; then
        said=1
        printf ' (only part of a key so far: paste the rest, or press Enter to stop)' >&2
      fi
      continue
    fi
    if (( rc != 0 )) || [[ -z "$c" ]]; then break; fi
    if [[ -z "$got" && "$c" != [[:space:]] ]]; then
      got=1
      printf 'received. Working on it: this can take a minute or two' >&2
    fi
    key+="$c"
  done
  echo >&2
  printf '%s' "$key"
)

# kiz_otel_key_whole <key>: three parts, the last a whole ES256 signature (64 bytes)
kiz_otel_key_whole() { [[ "$1" =~ ^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{86}$ ]]; }

# kiz_otel_ask_key: the key, pasted here (hidden), on stdout for the caller (never on the screen)
kiz_otel_ask_key() (
  set -euo pipefail
  tty="${KIZ_TTY:-/dev/tty}"
  here="$(hostname 2>/dev/null)" || here=""
  echo "On your PC (not here on ${here:-this server}), in the kiz folder, put $OTEL_HOSTNAME's own OTel key on the clipboard (it holds for 15 minutes, once):" >&2
  echo "  ./kiz agent-key --copy otel $OTEL_HOSTNAME" >&2
  echo "Then paste it here (it is not shown)." >&2
  key="$(kiz_read_key "$tty" 'OTel key: ' kiz_otel_key_whole)"
  key="$(printf '%s' "$key" | tr -d '[:space:]')"   # a paste may bring a space or a line end with it
  printf '%s' "$key"
)

# kiz_otel_key_claims <step> <key>: the key's name (sub) and kiz's root fingerprint (sha), "<name> <sha>", read
# without checking its signature (kiz's CA checks it); nothing when the text is not such a key
kiz_otel_key_claims() {
  local step="$1" key="$2" payload sub sha
  [[ "$key" =~ ^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$ ]] || return 0
  payload="$(printf '%s' "$key" | "$step" crypto jwt inspect --insecure 2>/dev/null | tr -d ' \n')" || return 0
  sub="$(printf '%s' "$payload" | grep -o '"sub":"[^"]*"' | head -n 1 | cut -d'"' -f4)" || true
  sha="$(printf '%s' "$payload" | grep -o '"sha":"[0-9a-f]\{64\}"' | head -n 1 | cut -d'"' -f4)" || true
  if [[ -n "$sub" && -n "$sha" ]]; then printf '%s %s' "$sub" "$sha"; fi
}

# kiz_otel_as_kiz_ca <hosts file> <command...>: the command sees <hosts file> as /etc/hosts (kiz-ca: kiz server),
# in a mount namespace of its own; this server's /etc/hosts stays as it is
kiz_otel_as_kiz_ca() {
  local hosts="$1"
  shift
  # shellcheck disable=SC2016  # $1 and $@ are the inner bash's: the hosts file, then the command
  unshare -m --propagation private bash -c 'mount --bind "$1" /etc/hosts && shift && exec "$@"' - "$hosts" "$@"
}

# kiz_otel_certificate <new folder> <step> <key> <root fingerprint>: kiz's root, then this server's private key
# (made here) and its certificate, into <new>/etc. The key goes to step in its environment only.
kiz_otel_certificate() {
  local new="$1" step="$2" key="$3" sha="$4" url="https://kiz-ca:$KIZ_CA_PORT" err rc=0
  err="$new/step.err"
  STEPPATH="$new/etc/step" kiz_otel_as_kiz_ca "$new/etc/hosts" "$step" ca bootstrap --ca-url "$url" --fingerprint "$sha" \
    >/dev/null 2>"$err" || rc=$?
  if (( rc )); then
    echo "kiz's CA at $KIZ_SERVER:$KIZ_CA_PORT did not give its root with the fingerprint the OTel key names, so nothing was changed here: $(tr -s '\n' ' ' < "$err" | cut -c1-300)" >&2
    echo "If kiz's CA was made again on kiz server, a key copied before that names the old one: on your PC, copy a new key (./kiz agent-key --copy otel $OTEL_HOSTNAME) and run this line again." >&2
    exit 1
  fi
  STEP_TOKEN="$key" STEPPATH="$new/etc/step" kiz_otel_as_kiz_ca "$new/etc/hosts" "$step" ca certificate "$OTEL_HOSTNAME" \
    "$new/etc/tls/kiz.crt" "$new/etc/tls/kiz.key" --kty EC --curve P-256 --ca-url "$url" \
    --root "$new/etc/step/certs/root_ca.crt" >/dev/null 2>"$err" || rc=$?
  if (( rc )) || [[ ! -s "$new/etc/tls/kiz.crt" || ! -s "$new/etc/tls/kiz.key" ]]; then
    echo "kiz's CA refused the OTel key, so nothing was changed here: $(tr -s '\n' ' ' < "$err" | cut -c1-300)" >&2
    echo "A key holds for 15 minutes and is taken once. If you did not use this one before, another machine may have used it first: tell whoever runs kiz server. Then, on your PC, copy a new one and run this line again:" >&2
    echo "  ./kiz agent-key --copy otel $OTEL_HOSTNAME" >&2
    exit 1
  fi
}

# kiz_otel_config <new folder> <address> <machine>: the Collector's settings: the host's memory and disks, sent to
# kiz server's gateway with this server's certificate, the gateway known by its certificate's name (kiz-otlp)
kiz_otel_config() {
  local new="$1" addr="$2" machine="$3" host="$2" headers=""
  [[ "$host" != *:* ]] || host="[$host]"   # an IPv6 address in a URL
  if [[ -n "$machine" ]]; then printf -v headers '    headers:\n      X-Kiz-Machine: %s\n' "$machine"; fi
  cat > "$new/etc/collector.yaml" <<CONF
# Written by kiz (scripts/otel-agent-setup.sh); replaced each time its line runs.
# This server's memory and disks, sent to kiz server's gateway with this server's own certificate from kiz's CA.
# The Collector opens no port: no receiver listens, and its own metrics are off.
receivers:
  host_metrics:
    collection_interval: 60s
    scrapers:
      memory:
        metrics:
          system.memory.limit: {enabled: true}
          system.linux.memory.available: {enabled: true}
      filesystem:
        exclude_fs_types:
          fs_types: [autofs, binfmt_misc, bpf, cgroup, cgroup2, configfs, debugfs, devpts, devtmpfs, fusectl,
                     hugetlbfs, mqueue, nsfs, overlay, proc, procfs, pstore, rpc_pipefs, securityfs, squashfs,
                     sysfs, tmpfs, tracefs, ramfs]
          match_type: strict
        exclude_mount_points:
          mount_points: ["/var/lib/docker/.*", "/run/.*", "/snap/.*"]
          match_type: regexp
processors:
  batch: {}
exporters:
  otlp_http/kiz:
    metrics_endpoint: https://$host:$KIZ_OTLP_PORT/v1/metrics
    compression: gzip
${headers}    tls:
      ca_file: $KIZ_OTEL_ETC/step/certs/root_ca.crt
      cert_file: $KIZ_OTEL_ETC/tls/kiz.crt
      key_file: $KIZ_OTEL_ETC/tls/kiz.key
      server_name_override: kiz-otlp
      reload_interval: 10m
service:
  telemetry:
    metrics:
      level: none
  pipelines:
    metrics:
      receivers: [host_metrics]
      processors: [batch]
      exporters: [otlp_http/kiz]
CONF
}

# kiz_otel_units <new folder>: the systemd units and the renewal's program
kiz_otel_units() {
  local new="$1"
  mkdir -p "$new/units"
  cat > "$new/units/kiz-otel-collector.service" <<UNIT
# Written by kiz (scripts/otel-agent-setup.sh): this server's memory and disks to kiz server
[Unit]
Description=kiz: OpenTelemetry Collector (sends this server's memory and disks to kiz server)
After=network-online.target
Wants=network-online.target

[Service]
User=kiz-otel
Group=kiz-otel
ExecStart=$KIZ_OTEL_OPT/bin/otelcol --config $KIZ_OTEL_ETC/collector.yaml
Restart=always
RestartSec=10
NoNewPrivileges=true
LockPersonality=true
RestrictRealtime=true
RestrictSUIDSGID=true
ProtectControlGroups=true
ProtectKernelModules=true
ProtectKernelTunables=true
ProtectHostname=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
UNIT
  cat > "$new/units/kiz-otel-renew.service" <<UNIT
# Written by kiz (scripts/otel-agent-setup.sh): this server's certificate from kiz's CA, renewed before its end
[Unit]
Description=kiz: renew this server's certificate for kiz server (step)
After=network-online.target kiz-otel-hosts.service
Wants=network-online.target kiz-otel-hosts.service

[Service]
Type=oneshot
User=kiz-otel
Group=kiz-otel
Environment=STEPPATH=$KIZ_OTEL_ETC/step
# step reaches kiz's CA by its certificate's name, kiz-ca: only this service sees it as kiz server's address,
# looked up again before each run by kiz-otel-hosts.service (outside this service's view of /etc/hosts)
BindReadOnlyPaths=$KIZ_OTEL_ETC/hosts:/etc/hosts
ExecStart=$KIZ_OTEL_OPT/bin/kiz-otel-renew
# a new certificate: the Collector starts again with it (+: as root, the one step that needs it)
ExecStartPost=+/bin/sh -c 'if [ -e $KIZ_OTEL_ETC/tls/renewed ]; then rm -f $KIZ_OTEL_ETC/tls/renewed; systemctl try-restart kiz-otel-collector.service; fi'
NoNewPrivileges=true
PrivateTmp=true
UNIT
  cat > "$new/units/kiz-otel-hosts.service" <<UNIT
# Written by kiz (scripts/otel-agent-setup.sh): kiz server's address for the renewal, looked up again each time
[Unit]
Description=kiz: look up kiz server's address for the certificate's renewal
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=$KIZ_OTEL_OPT/bin/kiz-otel-hosts
UNIT
  cat > "$new/units/kiz-otel-renew.timer" <<UNIT
# Written by kiz (scripts/otel-agent-setup.sh)
[Unit]
Description=kiz: renew this server's certificate for kiz server, each hour

[Timer]
OnCalendar=hourly
RandomizedDelaySec=15m
Persistent=true

[Install]
WantedBy=timers.target
UNIT
  # a new certificate when fewer than 5 of its 7 days are left, written beside the old one and then renamed over
  # it (step renew in place rewrites the file the Collector reads); "renewed" has the service start the Collector
  # again (the Collector also reads its files again every 10 minutes)
  cat > "$new/bin/kiz-otel-renew" <<'RENEW'
#!/bin/sh
# Written by kiz (scripts/otel-agent-setup.sh): run by kiz-otel-renew.service each hour
set -eu
d=/etc/kiz-otel/tls
# due: fewer than 5 days left (step ca renew --expires-in refuses a certificate shorter than that; this does not)
rc=0
/opt/kiz-otel/bin/step certificate needs-renewal --expires-in 120h "$d/kiz.crt" || rc=$?
case "$rc" in
  0) ;;
  1) echo "not renewed: more than 5 days are left"; exit 0 ;;
  *) echo "could not read the certificate $d/kiz.crt: run the line ./kiz scan prints for this server again" >&2; exit 1 ;;
esac
rm -f "$d/kiz.crt.new"
/opt/kiz-otel/bin/step ca renew --force --out "$d/kiz.crt.new" "$d/kiz.crt" "$d/kiz.key"
mv -f "$d/kiz.crt.new" "$d/kiz.crt"
: > "$d/renewed"
RENEW
  chmod 0755 "$new/bin/kiz-otel-renew"
  # kiz server's name looked up again for the renewal (its address may have changed since the line ran); a name that
  # is not found keeps the address there
  cat > "$new/bin/kiz-otel-hosts" <<'HOSTS'
#!/bin/sh
# Written by kiz (scripts/otel-agent-setup.sh): run as root by kiz-otel-hosts.service before each renewal
set -eu
e=/etc/kiz-otel
name="$(cat "$e/server")"
case "$name" in
  *:* | *[!0-9.]*) ;;
  *) addr="$name" ;;
esac
case "$name" in *:*) addr="$name" ;; esac
if [ -z "${addr:-}" ]; then
  # kiz server publishes its ports on IPv4: an IPv4 address first (a name may list an IPv6 one first)
  addr="$({ getent ahostsv4 "$name" 2>/dev/null || getent ahosts "$name" 2>/dev/null; } | awk 'NR == 1 {print $1}')" || addr=""
fi
if [ -z "$addr" ]; then
  echo "kiz server's name $name is not found now: the renewal uses the address found before" >&2
  exit 0
fi
if [ "$(cat "$e/hosts" 2>/dev/null)" = "$addr kiz-ca" ]; then exit 0; fi   # the same address: no write below /etc, which Falco tells
printf '%s kiz-ca\n' "$addr" > "$e/hosts.new"
chmod 0644 "$e/hosts.new"
mv -f "$e/hosts.new" "$e/hosts"
HOSTS
  chmod 0755 "$new/bin/kiz-otel-hosts"
}

# kiz_otel_user: the system user the Collector and the renewal run as (made once, with no login)
kiz_otel_user() {
  getent group kiz-otel >/dev/null || groupadd --system kiz-otel
  getent passwd kiz-otel >/dev/null ||
    useradd --system --gid kiz-otel --no-create-home --home-dir /nonexistent \
      --shell "$(command -v nologin || echo /bin/false)" kiz-otel
}

# kiz_otel_put <new folder>: the new programs, settings and units in place of the old (each folder renamed whole)
kiz_otel_put() {
  local new="$1" u
  # step wrote the paths of this new folder into its settings: they name where the files will be
  sed -i "s#$new/etc/#$KIZ_OTEL_ETC/#g" "$new/etc/step/config/defaults.json"
  chown -R root:root "$new/bin" "$new/etc" "$new/units"
  chmod -R go-w "$new/etc"
  chown -R root:kiz-otel "$new/etc" # kiz-otel reads the settings, kiz's root and step's settings; only root writes them
  chmod 0750 "$new/etc"
  find "$new/etc/step" -type d -exec chmod 0750 {} +
  find "$new/etc/step" -type f -exec chmod 0640 {} +
  chown -R kiz-otel:kiz-otel "$new/etc/tls"
  chmod 0700 "$new/etc/tls"
  chmod 0600 "$new/etc/tls/kiz.key" "$new/etc/tls/kiz.crt"
  rm -f "$new/step.err"
  # a renewal running now would write a certificate for the old key into the new folder; a stop of this line from
  # here on starts the timer again (kiz_otel_cleanup), or the certificate would end in 7 days
  if systemctl is-active --quiet kiz-otel-renew.timer 2>/dev/null; then kiz_otel_renewing=1; fi
  if ! systemctl stop kiz-otel-renew.timer kiz-otel-renew.service >/dev/null 2>&1 &&
     systemctl is-active --quiet kiz-otel-renew.service 2>/dev/null; then
    echo "could not stop the certificate's renewal that runs now (systemctl stop kiz-otel-renew.service), so nothing was changed here: run this line again in a minute." >&2
    exit 1
  fi
  mkdir -p "$KIZ_OTEL_OPT"
  chmod 0755 "$KIZ_OTEL_OPT"
  # .old left by a run that was killed (kill -9, power) are not this run's: what runs now is kept
  rm -rf "$KIZ_OTEL_OPT/bin.old" "$KIZ_OTEL_ETC.old"
  kiz_otel_swapping=1   # from here, a stop puts the old folders back (kiz_otel_cleanup)
  if [[ -d "$KIZ_OTEL_OPT/bin" ]]; then mv "$KIZ_OTEL_OPT/bin" "$KIZ_OTEL_OPT/bin.old"; fi
  mv "$new/bin" "$KIZ_OTEL_OPT/bin"
  if [[ -d "$KIZ_OTEL_ETC" ]]; then mv "$KIZ_OTEL_ETC" "$KIZ_OTEL_ETC.old"; fi
  mv "$new/etc" "$KIZ_OTEL_ETC"
  for u in kiz-otel-collector.service kiz-otel-hosts.service kiz-otel-renew.service kiz-otel-renew.timer; do
    install -m 0644 "$new/units/$u" "$KIZ_OTEL_UNITS/$u"
  done
  # SELinux: the files take the labels of where they are now (they were made in another folder)
  if command -v restorecon >/dev/null 2>&1; then
    restorecon -R "$KIZ_OTEL_OPT" "$KIZ_OTEL_ETC" "$KIZ_OTEL_UNITS"/kiz-otel-* >/dev/null 2>&1 || true
  fi
}

(return 0 2>/dev/null) && return 0   # sourced (tests): define the functions only

: "${OTEL_HOSTNAME:?}" "${KIZ_SERVER:?}" "${OTELCOL_VERSION:?}" "${STEP_VERSION:?}"
: "${OTELCOL_SHA256_LINUX_X64:?}" "${OTELCOL_SHA256_LINUX_ARM64:?}" "${STEP_SHA256_LINUX_X64:?}" "${STEP_SHA256_LINUX_ARM64:?}"
KIZ_CA_PORT="${KIZ_CA_PORT:-9000}" KIZ_OTLP_PORT="${KIZ_OTLP_PORT:-4318}"
[[ $EUID -eq 0 ]] || { echo "run as root (sudo)" >&2; exit 1; }
# root: the commands from the system's folders, not from the caller's PATH
PATH=/usr/sbin:/usr/bin:/sbin:/bin
kiz_otel_inputs
kiz_on_target "${KIZ_TARGET_HOSTNAME:-}" "$OTEL_HOSTNAME"
for tool in curl tar gzip sha256sum unshare mount systemctl getent install useradd groupadd timeout; do
  command -v "$tool" >/dev/null || { echo "the command $tool is missing on this server, so nothing was changed here (sudo apt-get install -y $tool, or sudo dnf install -y $tool)" >&2; exit 1; }
done
addr="$(kiz_otel_address "$KIZ_SERVER")"
[[ -n "$addr" ]] || { echo "This server cannot find kiz server's address ($KIZ_SERVER), so nothing was changed here." >&2; exit 1; }
kiz_otel_reach "$addr" "$KIZ_CA_PORT" "$KIZ_OTLP_PORT"
kiz_otel_here_ok

# everything new goes into one folder next to the programs' first: a stop halfway leaves what runs as it was
mkdir -p "$KIZ_OTEL_OPT"
new="$(mktemp -d "$KIZ_OTEL_OPT/.new.XXXXXX")"
kiz_otel_cleanup() {   # a stop halfway (Ctrl-C too): what ran before is put back; a first run leaves no folder
  rm -rf "$new"
  # the old folders stay until the new Collector is seen to send (the end of this line): a stop after this run
  # moved them puts them back whole, and the Collector runs them again
  if [[ -n "${kiz_otel_swapping:-}" ]]; then
    if [[ -d "$KIZ_OTEL_ETC.old" ]]; then rm -rf "${KIZ_OTEL_ETC:?}"; mv "$KIZ_OTEL_ETC.old" "$KIZ_OTEL_ETC"; fi
    if [[ -d "$KIZ_OTEL_OPT/bin.old" ]]; then rm -rf "${KIZ_OTEL_OPT:?}/bin"; mv "$KIZ_OTEL_OPT/bin.old" "$KIZ_OTEL_OPT/bin"; fi
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl try-restart kiz-otel-collector.service >/dev/null 2>&1 || true
  fi
  if [[ -n "${kiz_otel_renewing:-}" ]] && ! systemctl start kiz-otel-renew.timer >/dev/null 2>&1; then
    echo "could not start the certificate's renewal again: run sudo systemctl start kiz-otel-renew.timer here, or the certificate ends in 7 days" >&2
  fi
  rmdir "$KIZ_OTEL_OPT" 2>/dev/null || true
}
trap kiz_otel_cleanup EXIT
chmod 0700 "$new"
kiz_otel_programs "$new"

key="$(kiz_otel_ask_key)"
claims="$(kiz_otel_key_claims "$new/bin/step" "$key")"
if [[ -z "$claims" ]]; then
  echo "That was not $OTEL_HOSTNAME's OTel key, so nothing was changed here. On your PC, copy it again (./kiz agent-key --copy otel $OTEL_HOSTNAME), then run this line again." >&2
  exit 1
fi
if [[ "${claims%% *}" != "$OTEL_HOSTNAME" ]]; then
  echo "That OTel key is for ${claims%% *}, not $OTEL_HOSTNAME, so nothing was changed here. On your PC, copy this server's own key (./kiz agent-key --copy otel $OTEL_HOSTNAME), then run this line again." >&2
  exit 1
fi

mkdir -p "$new/etc/step" "$new/etc/tls"
printf '%s kiz-ca\n' "$addr" > "$new/etc/hosts"
printf '%s\n' "$KIZ_SERVER" > "$new/etc/server"
chmod 0644 "$new/etc/hosts" "$new/etc/server"
kiz_otel_certificate "$new" "$new/bin/step" "$key" "${claims#* }"
key=""
# which machine sent, for kiz server: a hash of this machine's id, not the id itself
# (none without a machine-id: every such machine would send the same value)
machine_id="$(tr -d '[:space:]' < /etc/machine-id 2>/dev/null || true)" machine=""
if [[ -n "$machine_id" ]]; then machine="$(printf 'kiz-otel:%s' "$machine_id" | sha256sum | cut -c1-16)"; fi
kiz_otel_config "$new" "$KIZ_SERVER" "$machine"   # by name: kiz server's address may change
kiz_otel_units "$new"
kiz_otel_user
kiz_otel_put "$new"

systemctl daemon-reload
systemctl enable kiz-otel-renew.timer >/dev/null 2>&1 && systemctl restart kiz-otel-renew.timer || true
if ! systemctl enable kiz-otel-collector.service kiz-otel-renew.timer >/dev/null ||
   ! systemctl restart kiz-otel-collector.service || ! systemctl is-active --quiet kiz-otel-renew.timer; then
  echo "could not start the Collector with systemctl (the reason is above). Its settings are in place: $KIZ_OTEL_ETC/collector.yaml" >&2
  exit 1
fi
sleep 12   # longer than RestartSec: a Collector that stops at once has been started again by then
started="$(systemctl show -p ActiveEnterTimestamp --value kiz-otel-collector.service)"
if ! systemctl is-active --quiet kiz-otel-collector.service ||
   [[ "$(systemctl show -p NRestarts --value kiz-otel-collector.service)" != 0 ]]; then
  echo "the Collector did not start; the last lines of its log:" >&2
  journalctl -u kiz-otel-collector --no-pager -n 20 >&2 || true
  exit 1
fi
# its first values go out at once (then each minute), and one request waits at most 30 s: an error in its log by
# then is kiz server not taking them
[[ "${KIZ_OTEL_SEND_WAIT:-30}" =~ ^[0-9]{1,3}$ ]] || KIZ_OTEL_SEND_WAIT=30
sleep "${KIZ_OTEL_SEND_WAIT:-30}"   # (the tests wait less: they check the timing once)
if ! log="$(journalctl -u kiz-otel-collector --since "$started" --no-pager 2>&1)"; then
  echo "the Collector runs, but its log could not be read to see whether kiz server takes its values: $log" >&2
  echo "On your PC, in the kiz folder, see whether kiz server has them: ./kiz scan $OTEL_HOSTNAME" >&2
  exit 1
fi
if [[ "$log" == *'Exporting failed'* ]]; then
  echo "the Collector runs, but could not send its values to kiz server ($KIZ_SERVER:$KIZ_OTLP_PORT); the lines of its log about it:" >&2
  printf '%s\n' "$log" | grep -i -E 'export|error' | tail -5 >&2 || true
  echo "On kiz server, in the kiz folder, the gateway says why it did not take them: ./kiz logs --tail 50 otlp-gateway" >&2
  exit 1
fi
rm -rf "$KIZ_OTEL_OPT/bin.old" "$KIZ_OTEL_ETC.old"
kiz_otel_swapping=""
echo "the Collector runs and sends to $KIZ_SERVER:$KIZ_OTLP_PORT as $OTEL_HOSTNAME (no error on its first values in 30 s; its certificate is renewed each hour as needed)"
echo "To see that kiz server has its values, on your PC in the kiz folder: ./kiz scan $OTEL_HOSTNAME"
