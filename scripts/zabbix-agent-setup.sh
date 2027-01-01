#!/usr/bin/env bash
# Install (or re-point) the Zabbix agent on THIS machine, a target server: up/down and load reach kiz server.
# Runs as root; safe to re-run. ./kiz scan <ssh-host> prints the one line that runs it there, then the key:
#
#   sudo env ZABBIX_VERSION=8.0.0 ZABBIX_SERVER=10.0.0.5 ZABBIX_HOSTNAME=app01 KIZ_TARGET_HOSTNAME=app01.example \
#     bash -c "$(...)"                         on app01: stops at "Agent key:"
#   ./kiz agent-key --copy zabbix app01        then on your PC: app01's own key onto its clipboard (never shown);
#                                              paste it on app01 (it is not shown)
#
# Not the key first: copying the line from the screen afterwards took the key off the clipboard (2026-11-15).
#
# Nothing is written to the target from the PC: what changes here is what this line does, run here by the user
# (AGENTS.md). The line stops on any other machine (KIZ_TARGET_HOSTNAME, read by the scan). The agent only sends
# (active checks): it opens no port. It sends with this server's own key (PSK), made on kiz server with its Zabbix
# host (kiz_core/zabbix/hostkey.py; no autoregistration); the key goes to a file only root and the agent read. The
# version is pinned and held (apt-mark hold / dnf exclude): never newer than kiz server's Zabbix.
set -euo pipefail

# kiz_is_key <text>: a key Zabbix takes: hex, whole bytes, 16 to 256 of them (32 to 512 digits). Two checks, not
# ^[0-9a-f]{32,512}$: macOS's regex counts at most 255 repeats, and that would also take an odd number of digits.
kiz_is_key() { [[ "$1" =~ ^[0-9a-f]+$ ]] && (( ${#1} >= 32 && ${#1} <= 512 && ${#1} % 2 == 0 )); }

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

# kiz_zabbix_names <kiz server> <host name>: Zabbix's host names are letters, digits, . _ - (no @: a user@host ssh
# name never registers); the address goes into the agent's settings.
kiz_zabbix_names() (
  set -euo pipefail
  server="$1" name="$2"
  [[ "$server" =~ ^[A-Za-z0-9][A-Za-z0-9.:-]*$ ]] || { echo "not a kiz server address: $server" >&2; exit 1; }
  [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || { echo "Zabbix cannot take this host name: $name" >&2; exit 1; }
)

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

# kiz_zabbix_key_whole <key>: as long as the keys kiz makes (kiz_is_key takes shorter ones, which a cut key may be)
kiz_zabbix_key_whole() { [[ "$1" =~ ^[0-9a-f]{64}$ ]]; }

# kiz_zabbix_ask_key <key file> <host name>: this server's own key, pasted here (hidden) on every run, printed on stdout for the
# caller (never on the screen). Asked even when <key file> has one: kiz server's key changes when it moves or is
# installed again, and a kept old key left the agent unregistered while this line said it runs. Asked before
# anything is installed: a forgotten key would leave the package's defaults running (port 10050 open).
kiz_zabbix_ask_key() (
  set -euo pipefail
  tty="${KIZ_TTY:-/dev/tty}"
  # shown on the target: "your PC" alone read as "run it here" (2026-11-15), so it names this machine
  local here
  here="$(hostname 2>/dev/null)" || here=""
  local name="$2"
  echo "On your PC (not here on ${here:-this server}), in the kiz folder, put $name's own Zabbix key on the clipboard:" >&2
  echo "  ./kiz agent-key --copy zabbix $name" >&2
  echo "Then paste it here (it is not shown)." >&2
  # the place to paste comes last: after the explanation, it was not seen (2026-11-15)
  key="$(kiz_read_key "$tty" 'Agent key: ' kiz_zabbix_key_whole)"
  if ! kiz_is_key "$key"; then
    echo "That was not $name's Zabbix key (one line of hex), so nothing was changed. Copy it again with ./kiz agent-key --copy zabbix $name on your PC, then run this line again." >&2
    exit 1
  fi
  printf '%s' "$key"
)

# kiz_zabbix_key_write <key> <key file>: readable by root and the agent only, written whole or not at all
kiz_zabbix_key_write() (
  set -euo pipefail
  key="$1" to="$2"
  kiz_is_key "$key" || { echo "not the agents' key" >&2; exit 1; }
  tmp="$(mktemp "$to.kiz.XXXXXX")"
  trap 'rm -f "$tmp"' EXIT
  printf '%s\n' "$key" > "$tmp"
  chmod 640 "$tmp"
  if [[ $EUID -eq 0 ]]; then chown root:zabbix "$tmp"; fi
  mv -f "$tmp" "$to"
)

# kiz_zabbix_other <main conf> <include folder> <kiz server>: the Zabbix server an agent already reports to that is
# not kiz's (the package's own 127.0.0.1 and kiz's kiz.conf do not count). Taking it over would stop that monitoring.
kiz_zabbix_other() (
  set -euo pipefail
  main="$1" dir="$2" server="$3"
  for f in "$main" "$dir"/*.conf "$dir"/plugins.d/*.conf; do
    [[ -f "$f" && "$f" != "$dir/kiz.conf" ]] || continue
    sed -n -E 's/^[[:space:]]*(Server|ServerActive)[[:space:]]*=//p' "$f"   # the agent reads "Key = value" too
  done | tr ',' '\n' | sed 's/:[0-9]*$//; s/^[[:space:]]*//; s/[[:space:]]*$//' |
    awk -v s="$server" '$0 != "" && $0 != "127.0.0.1" && $0 != "::1" && $0 != "localhost" && $0 != s && !p {print; p = 1}'
)

# kiz_zabbix_includes <main conf> <include folder>: stop unless the agent reads kiz.conf (the main conf includes
# <folder>/*.conf; without it the agent runs on the package's defaults: port 10050 open, "Zabbix server"), and unless
# it includes nothing else but the package's <folder>/plugins.d/*.conf: kiz reads only those two (kiz_zabbix_other,
# kiz_zabbix_conf), and another Zabbix server or a second Hostname could hide anywhere else.
kiz_zabbix_includes() (
  set -euo pipefail
  main="$1" dir="$2" found=false
  while IFS= read -r inc; do
    case "$inc" in ./*) inc="${main%/*}/${inc#./}" ;; esac   # relative to the main conf's folder
    case "$inc" in
      "$dir/*.conf") found=true ;;
      "$dir/plugins.d/*.conf") ;;                              # the package's own: read below too
      *) echo "$main includes $inc, a folder kiz does not check for another Zabbix server: nothing was changed here." >&2
         echo "Move its settings into $dir/, or remove that Include line, then run this line again." >&2
         exit 1 ;;
    esac
  done < <(sed -n -E 's/^[[:space:]]*Include[[:space:]]*=[[:space:]]*//p' "$main" | sed 's/[[:space:]]*$//')
  $found && exit 0
  echo "$main does not include $dir/, so the agent would never read kiz's settings: nothing was changed here." >&2
  echo "Add this line to $main (the package's own file has it), then run this line again:" >&2
  echo "  Include=$dir/*.conf" >&2
  exit 1
)

# kiz_zabbix_exclude <repo file>: dnf never makes the agent newer than kiz server's Zabbix: zabbix-agent2 in the
# exclude of Zabbix's own [zabbix] section (other sections follow it; a line at the end would land in the last
# one). kiz's package joins each exclude line there (exclude= or excludepkgs=, spaces around = too): dnf keeps the
# last of the same key, and a second line of kiz's own would replace the one there. kiz_zabbix_rpm_agent installs
# past it for its one command.
kiz_zabbix_exclude() (
  set -euo pipefail
  repo="$1"
  if [[ ! -f "$repo" ]]; then   # no Zabbix repository here (removed, or a mirror's file): dnf has nowhere to take it from
    echo "$repo is not here, so there is no exclude to set: dnf takes zabbix-agent2 from Zabbix's repository only." >&2
    exit 0
  fi
  tmp="$(mktemp "$repo.kiz.XXXXXX")"
  trap 'rm -f "$tmp"' EXIT
  awk '
    function rebuild(line, add,   v, n, p, i, out, sep) {
      v = line; sub(/^[^=]*=[ \t]*/, "", v)
      n = split(v, p, /[ ,\t]+/); out = ""; sep = ""
      for (i = 1; i <= n; i++) if (p[i] != "" && p[i] != "zabbix-agent2") { out = out sep p[i]; sep = " " }
      if (add) out = out sep "zabbix-agent2"
      return out
    }
    function flush() { if (inz && !done) print "exclude=zabbix-agent2"; done = 1 }
    /^\[/ { if (inz) flush(); inz = ($0 == "[zabbix]"); done = 0; print; next }
    inz && /^(exclude|excludepkgs)[ \t]*=/ {
      key = $0; sub(/[ \t]*=.*/, "", key)
      v = rebuild($0, 1); done = 1
      if (v != "") print key "=" v
      next
    }
    { print }
    END { if (inz) flush() }' "$repo" > "$tmp"
  chmod --reference="$repo" "$tmp"
  mv -f "$tmp" "$repo"
)

# kiz_zabbix_rpm_agent <dnf|yum> <version> <major> <el> [repo file]: zabbix-agent2 at exactly <version>, from
# Zabbix's repository of that series. kiz's exclude stays in place (--disableexcludes for this one command): taken
# out and not put back after a failed install, dnf would upgrade the agent past kiz server's Zabbix.
kiz_zabbix_rpm_agent() (
  set -euo pipefail
  pm="$1" version="$2" major="$3" el="$4" repo="${5:-/etc/yum.repos.d/zabbix.repo}" fpr="${6:-}" installed="" release=""
  if rpm -q zabbix-agent2 >/dev/null 2>&1; then installed="$(rpm -q --qf '%{VERSION}' zabbix-agent2)"; fi
  [[ "$installed" != "$version" ]] || exit 0
  echo "installing zabbix-agent2 $version (was: ${installed:-none})"
  stop() {
    echo "$1: nothing else was changed here." >&2
    echo "Check that Zabbix's repository for $major is reachable from here, then run this line again." >&2
    exit 1
  }
  if rpm -q zabbix-release >/dev/null 2>&1; then release="$(rpm -q --qf '%{VERSION}' zabbix-release)"; fi
  if [[ "$release" != "$major" ]]; then   # none, or another series' (7.0 has no 8.0 agent; 8.2's is newer)
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    kiz_zabbix_rpm_release "$work" "https://repo.zabbix.com/zabbix/${major}/release/rhel/${el}/noarch/zabbix-release-latest-${major}.el${el}.noarch.rpm" "$fpr" "$major" "$el"
    rpm -Uvh --oldpackage "$work/release.rpm" || stop "could not switch Zabbix's repository to $major"
    # kiz's exclude made the old file "changed": rpm kept it (the old series) and put the new one beside it.
    # The old one is kept (it may hold settings of the user's: a mirror, a proxy), and kiz's exclude goes into
    # the new one at once: a failed install below must not leave dnf free to upgrade the agent.
    if [[ -f "$repo.rpmnew" ]]; then
      cp -p "$repo" "$repo.kiz-old"
      mv -f "$repo.rpmnew" "$repo"
      kiz_zabbix_exclude "$repo"
      echo "Zabbix's repository is now $major's: $repo (the one before is $repo.kiz-old; copy any settings of yours, such as a mirror or a proxy, from it)."
    fi
  fi
  # from the versions, not by trying: dnf downgrade to a newer version succeeds and changes nothing
  op=install
  if [[ -n "$installed" && "$(printf '%s\n' "$installed" "$version" | sort -V | tail -n 1)" == "$installed" ]]; then
    op=downgrade
  fi
  now=""
  if "$pm" "$op" -y -q --disableexcludes=zabbix "zabbix-agent2-$version" && rpm -q zabbix-agent2 >/dev/null 2>&1; then
    now="$(rpm -q --qf '%{VERSION}' zabbix-agent2)"
  fi
  [[ "$now" == "$version" ]] || stop "zabbix-agent2 is ${now:-not installed}, not $version, after $pm $op"
)

# kiz_zabbix_conf <main conf> <include folder> <kiz server> <host name> <key file>: kiz's settings in a file of
# their own (kiz.conf); the same names in the main file and the other include files are commented out (the agent
# stops on a name set twice).
kiz_zabbix_conf() (
  set -euo pipefail
  main="$1" dir="$2" server="$3" name="$4" keyfile="$5"
  [[ "$server" =~ ^[A-Za-z0-9][A-Za-z0-9.:-]*$ ]] || { echo "not a kiz server address: $server" >&2; exit 1; }
  [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || { echo "not a host name: $name" >&2; exit 1; }
  kiz_zabbix_includes "$main" "$dir"   # again after the install: the package's file was not there before
  # the key's name follows the key, as kiz server names it (bootstrap.agent_psk_identity): sent in clear text,
  # so a hash of the key, not a piece of it
  key="$(head -n 1 "$keyfile")"
  kiz_is_key "$key" || { echo "$keyfile holds no key" >&2; exit 1; }
  identity="kiz-$(printf '%s' "$key" | sha256sum | cut -c1-16)"
  conf="" tmps=()
  trap 'rm -f "$conf" ${tmps[@]+"${tmps[@]}"}' EXIT
  names='^[[:space:]]*(Server|ServerActive|Hostname|HostnameItem|HostMetadata|HostMetadataItem|TLS[A-Za-z]+)[[:space:]]*='
  files=()
  for f in "$main" "$dir"/*.conf "$dir"/plugins.d/*.conf; do
    [[ -f "$f" && "$f" != "$dir/kiz.conf" ]] && grep -Eq "$names" "$f" && files+=("$f")
  done
  for f in ${files[@]+"${files[@]}"}; do   # each one written next to itself first: a failure changes none of them
    tmp="$(mktemp "$f.kiz.XXXXXX")"
    tmps+=("$tmp")
    sed -E "s/$names/# kiz.conf sets this: &/" "$f" > "$tmp"
    chmod --reference="$f" "$tmp"
    if [[ $EUID -eq 0 ]]; then chown --reference="$f" "$tmp"; fi
  done
  conf="$(mktemp "$dir/kiz.conf.XXXXXX")"
  cat > "$conf" <<CONF
# Written by kiz (scripts/zabbix-agent-setup.sh); replaced on every run.
# Active checks only: the agent sends to kiz server and opens no port.
Server=
ServerActive=$server
Hostname=$name
HostMetadata=kiz
TLSConnect=psk
TLSAccept=psk
TLSPSKIdentity=$identity
TLSPSKFile=$keyfile
CONF
  chmod 644 "$conf"
  mv -f "$conf" "$dir/kiz.conf"
  conf=""
  i=0
  for f in ${files[@]+"${files[@]}"}; do mv -f "${tmps[$i]}" "$f"; i=$((i + 1)); done
  tmps=()
)
# kiz_zabbix_preflight <main conf> <include folder>: before anything is installed, the right machine, the names,
# and no other Zabbix's agent taken over (ZABBIX_SERVER, ZABBIX_HOSTNAME, KIZ_TARGET_HOSTNAME, ZABBIX_TAKE_OVER)
kiz_zabbix_preflight() (
  set -euo pipefail
  kiz_on_target "${KIZ_TARGET_HOSTNAME:-}" "$ZABBIX_HOSTNAME"
  kiz_zabbix_names "$ZABBIX_SERVER" "$ZABBIX_HOSTNAME"
  if [[ -f "$1" ]]; then kiz_zabbix_includes "$1" "$2"; fi   # not there yet: the package brings it
  if [[ -f "$1" && -z "${ZABBIX_TAKE_OVER:-}" ]]; then
    other="$(kiz_zabbix_other "$1" "$2" "$ZABBIX_SERVER")"
    if [[ -n "$other" ]]; then
      echo "The Zabbix agent here already reports to $other (in $1 or ${2##*/}/)." >&2
      echo "kiz would point it at kiz server instead, and the monitoring by $other would stop. To do that anyway," >&2
      echo "run the same line with ZABBIX_TAKE_OVER=1 after 'sudo env'." >&2
      exit 1
    fi
  fi
)
# kiz_repo_refused <what>: the line stops before Zabbix's repository or agent is installed, and says why and what
# to do (a key Zabbix changed is one reason: kiz then pins the new one). It exits (the subshell of the function that
# calls it), not returns: set -e does not stop a function called on the left of || .
kiz_repo_refused() {
  echo "kiz could not verify Zabbix's repository: $1. So nothing was installed here." >&2
  echo "Try the line again later. If it says this again, Zabbix may have changed its signing key: update kiz on your PC (git pull), then print the line again (./kiz scan <this server>)." >&2
  exit 1
}
# kiz_one_key <key file> <fingerprint>: the file holds one key (one primary key), and it has that fingerprint
# (gpg --show-keys: nothing is imported). A second key would be trusted by apt and rpm as well.
kiz_one_key() {
  local fprs
  command -v gpg >/dev/null || kiz_repo_refused "this server has no gpg to check Zabbix's key with (sudo dnf install gnupg2)"
  fprs="$(gpg --batch --show-keys --with-colons "$1" 2>/dev/null |
    awk -F: '$1 == "pub" {p = 1; next} p && $1 == "fpr" {print $10; p = 0}')" || return 1
  [[ "$fprs" == "$2" ]]
}
# kiz_zabbix_apt_release <work> <repository> <codename> <release package> <fingerprint> <OS, e.g. ubuntu24.04>: downloads Zabbix's
# release package into <work>/release.deb, and checks it is one Zabbix signed: the repository's InRelease is
# signed by the key with the pinned fingerprint (gpgv; the key file may hold other keys, the signer decides),
# the package list matches the hash in it, and the package's hash is in the list. Only the signed text is read.
kiz_zabbix_apt_release() (
  set -euo pipefail
  w="$1" base="$2" suite="$3" deb="$4" fpr="$5" os="$6"
  command -v gpgv >/dev/null || kiz_repo_refused "this server has no gpgv to check signatures with (apt itself uses it: sudo apt-get install gpgv)"
  get() { curl -fsSL --max-time 120 -o "$w/$1" "$2" || kiz_repo_refused "could not download $2"; }
  get key.gpg https://repo.zabbix.com/zabbix-official-repo-apr2024.gpg
  get InRelease "$base/dists/$suite/InRelease"
  status="$(gpgv --status-fd 1 --keyring "$w/key.gpg" --output "$w/Release" "$w/InRelease" 2>/dev/null)" || status=""
  # [GNUPG:] VALIDSIG <signing key> <date> <time> <expiry> <version> <reserved> <algorithm> <hash> <class> <primary key>
  if [[ -z "$status" ]] || ! grep -qxF "$fpr" < <(awk '$2 == "VALIDSIG" {print $12}' <<< "$status"); then
    kiz_repo_refused "$base/dists/$suite/InRelease is not signed by Zabbix's key ($fpr)"
  fi
  sum="$(awk '/^SHA256:/ {s = 1; next} /^[^ ]/ {s = 0} s && $3 == "main/binary-all/Packages.gz" {print $1}' "$w/Release")"
  get Packages.gz "$base/dists/$suite/main/binary-all/Packages.gz"
  get release.deb "$base/pool/main/z/zabbix-release/$deb"
  have="$(sha256sum < "$w/release.deb" | cut -d' ' -f1)"
  if [[ ! "$sum" =~ ^[0-9a-f]{64}$ || "$(sha256sum < "$w/Packages.gz" | cut -d' ' -f1)" != "$sum" ]] ||
     ! gunzip -c "$w/Packages.gz" | awk -v h="$have" -v os="$os" '
         /^Package: / {p = ($2 == "zabbix-release"); file = ""; sum = ""}
         p && $1 == "Filename:" {file = $2} p && $1 == "SHA256:" {sum = $2}
         p && file != "" && sum == h && file ~ ("^pool/main/z/zabbix-release/zabbix-release_[^/]*\\+" os "_all\\.deb$") {f = 1}
         END {exit !f}'; then
    kiz_repo_refused "$deb is not in the package list Zabbix signed"
  fi
)
# kiz_zabbix_apt_agent <version> <series> <ID> <VERSION_ID> <VERSION_CODENAME> <work> <fingerprint>: Zabbix's own
# repository (its release package, checked first: dpkg runs its scripts as root) and this version of the agent,
# held (apt-mark hold: never newer than kiz server's Zabbix, set again each run: someone may have unheld it)
kiz_zabbix_apt_agent() (
  set -euo pipefail
  version="$1" major="$2" id="$3" vid="$4" codename="$5" w="$6" fpr="$7"
  installed="$(dpkg-query -W -f='${Version}' zabbix-agent2 2>/dev/null || true)"
  if [[ ! "$installed" =~ ^[0-9]+:${version//./\\.}- ]]; then   # 8.0's packages: epoch 2 (2:8.0.0-1+...)
    [[ "$fpr" =~ ^[0-9A-F]{40}$ ]] || kiz_repo_refused "the line has no fingerprint of Zabbix's key (ZABBIX_REPO_KEY_FPR)"
    [[ "$codename" =~ ^[a-z]+$ ]] || kiz_repo_refused "/etc/os-release names no release (VERSION_CODENAME)"
    echo "installing zabbix-agent2 ${version} (was: ${installed:-none})"
    export DEBIAN_FRONTEND=noninteractive
    kiz_zabbix_apt_release "$w" "https://repo.zabbix.com/zabbix/${major}/release/${id}" "$codename" \
      "zabbix-release_latest_${major}+${id}${vid}_all.deb" "$fpr" "${id}${vid}"
    dpkg -i "$w/release.deb" >/dev/null
    apt-get update -q >/dev/null   # the release package's source file is zabbix.list or zabbix.sources
    # Zabbix's own build of this version (Ubuntu's archive has another zabbix-agent2: "+dfsg", another epoch)
    # (awk reads to the end: exiting early would stop apt-cache with SIGPIPE, a failure under pipefail)
    pkg="$(apt-cache madison zabbix-agent2 | awk -v v=":${version}-" '$5 ~ /repo\.zabbix\.com/ && index($3, v) && !p {print $3; p = 1}')"
    [[ -n "$pkg" ]] || { echo "zabbix-agent2 ${version} is not in Zabbix's repository for ${id} ${vid}" >&2; exit 1; }
    apt-get install -y -q --allow-change-held-packages --allow-downgrades "zabbix-agent2=$pkg"
  fi
  apt-mark hold zabbix-agent2 >/dev/null
)
# kiz_zabbix_rpm_release <work> <release package URL> <fingerprint> <series> <RHEL>: downloads the release package into
# <work>/release.rpm and checks Zabbix signed it: the key file holds Zabbix's key alone (that fingerprint), rpm
# takes it, and rpm finds the package's signature good.
kiz_zabbix_rpm_release() (
  set -euo pipefail
  w="$1" url="$2" fpr="$3" major="$4" el="$5"
  [[ "$fpr" =~ ^[0-9A-F]{40}$ ]] || kiz_repo_refused "the line has no fingerprint of Zabbix's key (ZABBIX_REPO_KEY_FPR)"
  key=https://repo.zabbix.com/RPM-GPG-KEY-ZABBIX-B5333005
  curl -fsSL --max-time 120 -o "$w/key" "$key" || kiz_repo_refused "could not download $key"
  kiz_one_key "$w/key" "$fpr" || kiz_repo_refused "$key is not Zabbix's key ($fpr)"
  curl -fsSL --max-time 120 -o "$w/release.rpm" "$url" || kiz_repo_refused "could not download $url"
  # checked against Zabbix's key alone, in a key database of its own: rpm takes a signature by any key it has (the
  # OS's, a third party's), and names the key by 8 hex digits only
  mkdir "$w/rpmdb"
  rpmkeys --dbpath "$w/rpmdb" --import "$w/key"
  [[ "$(rpmkeys --dbpath "$w/rpmdb" -K "$w/release.rpm" 2>&1)" == *": digests signatures OK" ]] ||
    kiz_repo_refused "$url is not signed by Zabbix's key ($fpr)"
  # the package asked for: Zabbix's release package of this series, for this RHEL
  [[ "$(rpm -qp --qf '%{NAME} %{VERSION} %{RELEASE}' "$w/release.rpm" 2>/dev/null)" =~ ^zabbix-release\ ${major//./\\.}\ [^\ ]*\.el${el}$ ]] ||
    kiz_repo_refused "$url is not Zabbix's release package of $major for RHEL $el"
  rpmkeys --import "$w/key"   # checked: dnf then verifies the agent with it
)
(return 0 2>/dev/null) && return 0   # sourced (tests): define the functions only

: "${ZABBIX_VERSION:?}" "${ZABBIX_SERVER:?}" "${ZABBIX_HOSTNAME:?}"
[[ $EUID -eq 0 ]] || { echo "run as root (sudo)" >&2; exit 1; }
[[ "$ZABBIX_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "not a Zabbix version: $ZABBIX_VERSION" >&2; exit 1; }
# root: the commands from the system's folders, not from the caller's PATH
PATH=/usr/sbin:/usr/bin:/sbin:/bin
# before anything is installed: the right machine, the names, no other Zabbix's agent taken over, the key
kiz_zabbix_preflight /etc/zabbix/zabbix_agent2.conf /etc/zabbix/zabbix_agent2.d
key="$(kiz_zabbix_ask_key /etc/zabbix/kiz.psk "$ZABBIX_HOSTNAME")"
major="${ZABBIX_VERSION%.*}"
# shellcheck source=/dev/null  # the target's own file
. /etc/os-release

if command -v apt-get >/dev/null; then
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
  kiz_zabbix_apt_agent "$ZABBIX_VERSION" "$major" "$ID" "$VERSION_ID" "${VERSION_CODENAME:-}" "$work" "${ZABBIX_REPO_KEY_FPR:-}"
elif command -v dnf >/dev/null || command -v yum >/dev/null; then
  pm="$(command -v dnf || command -v yum)"
  kiz_zabbix_rpm_agent "$pm" "$ZABBIX_VERSION" "$major" "${VERSION_ID%%.*}" /etc/yum.repos.d/zabbix.repo "${ZABBIX_REPO_KEY_FPR:-}"
  kiz_zabbix_exclude /etc/yum.repos.d/zabbix.repo   # each run: the repo file may have been replaced
else
  echo "unsupported OS (neither apt nor dnf/yum)" >&2; exit 1
fi

kiz_zabbix_key_write "$key" /etc/zabbix/kiz.psk
kiz_zabbix_conf /etc/zabbix/zabbix_agent2.conf /etc/zabbix/zabbix_agent2.d "$ZABBIX_SERVER" "$ZABBIX_HOSTNAME" /etc/zabbix/kiz.psk
if ! systemctl enable zabbix-agent2 >/dev/null 2>&1 || ! systemctl restart zabbix-agent2; then
  echo "could not start the Zabbix agent with systemctl (this server needs systemd). Its settings are in place:" >&2
  echo "  /etc/zabbix/zabbix_agent2.d/kiz.conf; start zabbix-agent2 the way this server starts services." >&2
  exit 1
fi
sleep 3
if ! systemctl is-active --quiet zabbix-agent2; then
  echo "the Zabbix agent did not start; last lines of its log:" >&2
  tail -n 20 /var/log/zabbix/zabbix_agent2.log >&2 || true
  exit 1
fi
echo "the Zabbix agent runs and sends to ${ZABBIX_SERVER} as ${ZABBIX_HOSTNAME}"
