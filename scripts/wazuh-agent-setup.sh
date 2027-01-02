#!/usr/bin/env bash
# Install (or re-point) the Wazuh agent on THIS machine. Runs as root; safe to re-run.
# Used by scripts/install.sh (kiz server itself, manager 127.0.0.1) and, for other servers, by ./kiz scan <ssh-host>,
# which runs it there over ssh and sudo (scripts/scan-install.sh: KIZ_FROM_PC, the key on the connection).
#
#   ./kiz agent-key --print wazuh kiz-server | sudo env WAZUH_VERSION=4.14.10 WAZUH_MANAGER=127.0.0.1 \
#     WAZUH_AGENT_NAME=kiz-server KIZ_WATCH=/path/to/kiz BETTERLEAKS_VERSION=… BETTERLEAKS_SHA256_LINUX_X64=… \
#     BETTERLEAKS_SHA256_LINUX_ARM64=… KIZ_AGENT_GZ=… KIZ_BL_CONFIG_GZ=… bash scripts/wazuh-agent-setup.sh
#   (KIZ_WATCH: kiz server only; the rest: the kiz agent, below, as scripts/install-host-agent.sh writes them)
#
# The agent's own key comes from kiz server (./kiz agent-key wazuh <name>): piped in on kiz server, from the user's PC
# on a target (or pasted at "Wazuh key:", a line run by hand). The agent connects with it and never enrolls through
# port 1515 (docs/decisions.md, 3.).
#
# The version is pinned and held (apt-mark hold / yum exclude): an agent must never be newer
# than the manager. Wazuh's remote upgrade is refused: run this again with the new version. Exit 2 = installed but not connected within 60 s.
set -euo pipefail

# Turn off the manager's centralized agent config (agent.conf, Wazuh's default: on). With it on,
# whoever controls the manager can make this agent read root-only files and send them (seen on a
# dev EC2, 2026-11-08). kiz does not use agent.conf. Every other agent.remote_conf line is removed,
# so a later "=1" cannot turn it back on.
# The new file is written next to the old one and renamed over it: a failure leaves the old file
# whole, and a symlink (the folder belongs to the wazuh user) is replaced, not followed.
kiz_lock_remote_conf() (   # a subshell: the trap also runs when set -e stops it halfway
  set -euo pipefail
  f="$1"
  tmp="$(mktemp "$f.kiz.XXXXXX")"
  trap 'rm -f "$tmp"' EXIT
  if [[ -e "$f" ]]; then
    grep -v '^[[:space:]]*agent\.remote_conf[[:space:]]*=' "$f" > "$tmp" || [[ $? -eq 1 ]]
  fi
  if [[ -s "$tmp" && -n "$(tail -c 1 "$tmp")" ]]; then echo >> "$tmp"; fi
  echo 'agent.remote_conf=0' >> "$tmp"
  chmod 640 "$tmp"
  if [[ $EUID -eq 0 ]]; then chown root:wazuh "$tmp"; fi
  mv -f "$tmp" "$f"
)

# kiz server only (KIZ_WATCH=<kiz's folder>): watch kiz's own files. Whoever changes .env, the compose
# files or the scripts controls kiz, and the agent's standard settings do not look there.
#   - realtime: reported when it happens, not at the next 12-hourly check
#   - report_changes="no": never the content (.env holds every secret)
#   - the checksum, owner and mode, not the time: kiz rewrites some files with the same content
#   - the folder itself without subfolders (.env, compose.yaml, versions.env, kiz; not .git, not vendor)
# Written as a block of its own at the end of ossec.conf (Wazuh merges every <ossec_config>), replaced
# on every run. Same care as above: a new file renamed over the old one, same owner and mode.
kiz_watch_kiz() (
  set -euo pipefail
  f="$1" dir="${2%/}"
  if [[ "$dir" != /* || "$dir" == *[\<\>\&,\"\']* || "$dir" == *$'\n'* ]]; then
    echo "kiz_watch_kiz: not a folder name the agent's settings can hold: $dir" >&2
    exit 1
  fi
  tmp="$(mktemp "$f.kiz.XXXXXX")"
  trap 'rm -f "$tmp"' EXIT
  attrs='realtime="yes" check_all="no" check_sha256sum="yes" check_perm="yes" check_owner="yes" check_group="yes" report_changes="no"'
  awk '/<!-- kiz-watch: begin/ {skip = 1} !skip {print} /<!-- kiz-watch: end -->/ {skip = 0}' "$f" > "$tmp"
  if [[ -s "$tmp" && -n "$(tail -c 1 "$tmp")" ]]; then echo >> "$tmp"; fi
  cat >> "$tmp" <<XML
<!-- kiz-watch: begin (written by scripts/wazuh-agent-setup.sh; replaced on every run) -->
<ossec_config>
  <syscheck>
    <directories $attrs recursion_level="0">$dir,$dir/config</directories>
    <directories $attrs>$dir/scripts,$dir/compose,$dir/kiz-core/kiz_core</directories>
    <ignore type="sregex">/\.env\.|\.generated\.yml|__pycache__</ignore>
  </syscheck>
</ossec_config>
<!-- kiz-watch: end -->
XML
  chmod --reference="$f" "$tmp"
  if [[ $EUID -eq 0 ]]; then chown --reference="$f" "$tmp"; fi
  mv -f "$tmp" "$f"
)
# Refuse Wazuh's remote upgrade (docs/decisions.md, 64.): with -F the manager can put an OLDER, vulnerable
# version on this agent as root (seen on a dev EC2, 2026-11-14), and the agent has no setting to refuse only
# that. The version is changed by running this script again, with the new WAZUH_VERSION.
# agent.remote_conf=0 (above) keeps the manager from turning it back on. A block of its own, like kiz-watch.
kiz_refuse_remote_upgrades() (
  set -euo pipefail
  f="$1"
  tmp="$(mktemp "$f.kiz.XXXXXX")"
  trap 'rm -f "$tmp"' EXIT
  awk '/<!-- kiz-no-remote-upgrade: begin/ {skip = 1} !skip {print} /<!-- kiz-no-remote-upgrade: end -->/ {skip = 0}' "$f" > "$tmp"
  if [[ -s "$tmp" && -n "$(tail -c 1 "$tmp")" ]]; then echo >> "$tmp"; fi
  cat >> "$tmp" <<'XML'
<!-- kiz-no-remote-upgrade: begin (written by scripts/wazuh-agent-setup.sh; replaced on every run) -->
<ossec_config>
  <agent-upgrade>
    <enabled>no</enabled>
  </agent-upgrade>
</ossec_config>
<!-- kiz-no-remote-upgrade: end -->
XML
  chmod --reference="$f" "$tmp"
  if [[ $EUID -eq 0 ]]; then chown --reference="$f" "$tmp"; fi
  mv -f "$tmp" "$f"
)
# Refuse Wazuh's active response: its package leaves it on, and the manager can then run its scripts here as root (block
# an address, lock a user); kiz uses none. agent.remote_conf=0 does not stop it. At the top of the file: Wazuh's execd
# takes the first <active-response><disabled> it reads (v4.14.10, src/os_execd/config.c), and the package's says no.
kiz_refuse_remote_commands() (
  set -euo pipefail
  f="$1"
  tmp="$(mktemp "$f.kiz.XXXXXX")"
  trap 'rm -f "$tmp"' EXIT
  cat > "$tmp" <<'XML'
<!-- kiz-no-active-response: begin (written by scripts/wazuh-agent-setup.sh; replaced on every run) -->
<ossec_config>
  <active-response>
    <disabled>yes</disabled>
  </active-response>
</ossec_config>
<!-- kiz-no-active-response: end -->
XML
  awk '/<!-- kiz-no-active-response: begin/ {skip = 1} !skip {print} /<!-- kiz-no-active-response: end -->/ {skip = 0}' "$f" >> "$tmp"
  chmod --reference="$f" "$tmp"
  if [[ $EUID -eq 0 ]]; then chown --reference="$f" "$tmp"; fi
  mv -f "$tmp" "$f"
)
# The kiz agent (scripts/kiz-agent): the program the Wazuh agent runs (as root) for kiz; what it prints reaches kiz
# server as the command wodle's lines (compose/wazuh-manager/kiz_rules.xml). The line carries it and Betterleaks'
# settings (KIZ_AGENT_GZ, KIZ_BL_CONFIG_GZ: base64 of gzip) and the pinned hashes of Betterleaks' release assets
# (BETTERLEAKS_*, from versions.env); Betterleaks itself comes from github.com.
# Betterleaks' report: one line per value, read by kiz-agent (b64enc would work too, but v1.9.0 warns it is deprecated)
KIZ_REPORT_TEMPLATE=$'{{ range . }}F\t{{ .RuleID }}\t{{ .StartLine }}\t{{ base64Encode .File }}\t{{ base64Encode .Secret }}\n{{ end }}'

# kiz_agent_inputs_ok: what the line carries for the kiz agent is all there (checked before anything changes)
kiz_agent_inputs_ok() {
  local v bad=()
  [[ "${BETTERLEAKS_VERSION:-}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || bad+=(BETTERLEAKS_VERSION)
  for v in BETTERLEAKS_SHA256_LINUX_X64 BETTERLEAKS_SHA256_LINUX_ARM64; do
    [[ "${!v:-}" =~ ^[0-9a-f]{64}$ ]] || bad+=("$v")
  done
  for v in KIZ_AGENT_GZ KIZ_BL_CONFIG_GZ; do
    [[ -n "${!v:-}" ]] && printf '%s' "${!v}" | base64 -d 2>/dev/null | gunzip -t 2>/dev/null || bad+=("$v")
  done
  # the files config/kiz.toml skips: plain names (they go into Betterleaks' regular expressions and find(1))
  if [[ -n "${KIZ_SECRETS_SKIP:-}" ]]; then
    local names=() n
    IFS=, read -r -a names <<< "$KIZ_SECRETS_SKIP"
    [[ "$KIZ_SECRETS_SKIP" =~ ^[A-Za-z0-9._+-]+(,[A-Za-z0-9._+-]+)*$ && ${#names[@]} -le 100 ]] || bad+=(KIZ_SECRETS_SKIP)
    for n in "${names[@]}"; do
      if ! [[ "$n" =~ ^[A-Za-z0-9._+-]{1,128}$ && "$n" != . && "$n" != .. ]]; then bad+=(KIZ_SECRETS_SKIP); break; fi
    done
  fi
  # the place for the hashes, once (kiz_agent_install fills it in)
  if [[ " ${bad[*]} " != *" KIZ_AGENT_GZ "* ]] \
     && [[ "$(printf '%s' "$KIZ_AGENT_GZ" | base64 -d | gunzip | grep -c "^KIZ_SUMS=''")" != 1 ]]; then
    bad+=(KIZ_AGENT_GZ)
  fi
  if (( ${#bad[@]} )); then
    echo "This line lacks part of what it puts on this server for kiz (${bad[*]}: missing or damaged), so nothing was changed here. Print the line again and run the new one: on your PC, in the kiz folder, ./kiz scan ${WAZUH_AGENT_NAME:-<this server>} (kiz server's own line: ./kiz update on kiz server)." >&2
    return 1
  fi
}
# kiz_betterleaks_install <program file> <sums file> <set there>: Betterleaks from its GitHub release, checked against
# the pinned sha256 of the asset, written to the two files of the new set; prints "new". "keep": the set there (the
# folder of the kiz agent Wazuh runs, or none) has it from that asset, unchanged (betterleaks.sha256: the asset's and the
# program's sha256), and it is copied (running the line again needs no github.com). "gone": it cannot be had on a
# server whose kiz agent has no Betterleaks; the rest is installed all the same: the kiz agent then says it has no
# scanner, and kiz server shows that (decided 2026-11-18). Exit 3: it cannot be had, and the set there has a
# Betterleaks: that set stays (its agent, settings and Betterleaks belong together). Exits 1 when it could not write
# (a full disk): kiz_agent_install then changes nothing.
kiz_betterleaks_install() (
  set -euo pipefail
  old="$3" v="$BETTERLEAKS_VERSION" machine="" arch="" want="" from="" bin="" got=""
  gone() {
    if [[ -n "$old" && -f "$old/betterleaks" ]]; then
      echo "kiz could not get Betterleaks, the program the kiz agent looks for secret values with: $1. So kiz kept the kiz agent that was there (with its Betterleaks), and changed nothing on this server. Once that is solved, run this again." >&2
      exit 3
    fi
    echo "kiz could not install Betterleaks, the program the kiz agent looks for secret values with: $1. The Wazuh agent and the kiz agent are installed all the same, and kiz server shows that this server's apps were not looked at. Once that is solved, run this line again." >&2
    echo gone
    exit 0
  }
  for tool in curl tar gzip sha256sum; do
    command -v "$tool" >/dev/null || gone "the command $tool is missing on this server (sudo apt-get install -y $tool, or sudo dnf install -y $tool)"
  done
  machine="$(uname -m)"
  case "$machine" in
    x86_64 | amd64) arch=x64 want="$BETTERLEAKS_SHA256_LINUX_X64" ;;
    aarch64 | arm64) arch=arm64 want="$BETTERLEAKS_SHA256_LINUX_ARM64" ;;
    *) gone "Betterleaks has no Linux build for this machine ($machine)" ;;
  esac
  if [[ -n "$old" && -f "$old/betterleaks" && ! -L "$old/betterleaks" && -f "$old/betterleaks.sha256" ]] \
     && read -r from bin < "$old/betterleaks.sha256" && [[ "$from" == "$want" ]]; then
    got="$(sha256sum < "$old/betterleaks")"
    if [[ "${got%% *}" == "$bin" ]]; then
      cat "$old/betterleaks" > "$1"
      printf '%s %s\n' "$want" "$bin" > "$2"
      echo keep
      exit 0
    fi
  fi
  tmp="$(mktemp -d "$(dirname "$1")/.betterleaks.XXXXXX")"
  trap 'rm -rf "$tmp"' EXIT
  url="https://github.com/betterleaks/betterleaks/releases/download/v$v/betterleaks_${v}_linux_$arch.tar.gz"
  rc=0
  curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 20 --max-time 300 -o "$tmp/asset.tar.gz" "$url" || rc=$?
  # 23: curl could not write it (a full disk): exit, not "gone", so the set there stays with its agent
  if (( rc == 23 )); then exit 1; fi
  (( rc == 0 )) || gone "it could not be downloaded from github.com ($url)"
  got="$(sha256sum < "$tmp/asset.tar.gz" 2>/dev/null)" || got="nothing"   # curl may end well and write nothing
  [[ "${got%% *}" == "$want" ]] || gone "the download's sha256 is ${got%% *}, not $want that kiz pins for it ($url)"
  mkdir "$tmp/x"
  if ! tar -xzf "$tmp/asset.tar.gz" -C "$tmp/x" --no-same-owner betterleaks 2>/dev/null; then
    # the pinned asset lists it (listing writes nothing): unpacking it failed for want of room, so what is there stays
    if tar -tzf "$tmp/asset.tar.gz" 2>/dev/null | grep -x betterleaks >/dev/null; then exit 1; fi
    gone "the download ($url) has no betterleaks in it"
  fi
  [[ -f "$tmp/x/betterleaks" && ! -L "$tmp/x/betterleaks" ]] || gone "betterleaks in the download ($url) is not a program file"
  bin="$(sha256sum < "$tmp/x/betterleaks")"
  cat "$tmp/x/betterleaks" > "$1"
  printf '%s %s\n' "$want" "${bin%% *}" > "$2"
  echo new
)
# kiz_agent_check_folders <root>: the folders up to the kiz agent, and its sets' files, belong to root and nobody else
# can write them (a new set copies the Betterleaks of the one there).
# Whoever can replace one runs code as root: Wazuh checks the hash before the run, not during it. (On some Debian
# systems /usr/local is root:staff 2775: that is why the agent is under /opt.) KIZ_OWNER_UID: the tests' own user.
kiz_agent_check_folders() {
  local r="${1%/}" want="${KIZ_OWNER_UID:-0}" d owner mode
  for d in "$r/" "$r/opt" "$r/opt/kiz-agent" "$r/opt/kiz-agent/sets" "$r/opt/kiz-agent/sets/"* "$r/opt/kiz-agent/sets/"*/* "$r/var" "$r/var/lib" "$r/var/lib/kiz-agent"; do
    d="${d%/}"
    d="${d:-/}"
    if [[ -L "$d" ]]; then
      echo "$d is a link: kiz puts its agent only in a folder of its own. Nothing was changed here. Remove the link (rm $d), then run this line again." >&2
      return 1
    fi
    [[ -e "$d" ]] || continue
    owner="$(stat -c %u "$d")" mode="$(stat -c %a "$d")"
    if [[ "$owner" != "$want" ]]; then
      echo "$d belongs to the user with the ID $owner, not root: whoever owns it could run code as root through kiz's agent. Nothing was changed here. Give it to root (chown root $d), then run this line again." >&2
      return 1
    fi
    if (( 8#$mode & 8#022 )); then
      echo "$d can be written by its group or by everyone (mode $mode): they could run code as root through kiz's agent. Nothing was changed here. Take that away (chmod go-w $d), then run this line again." >&2
      return 1
    fi
  done
}
# kiz_agent_set_there <root>: the folder of the kiz agent the Wazuh agent runs (ossec.conf's kiz-agent wodle), under
# <root>; nothing when there is none
kiz_agent_set_there() {
  local r="${1%/}" c
  c="$(awk '/<!-- kiz-agent: begin/ {on = 1} on && match($0, /<command>[^<]*<\/command>/) {print substr($0, RSTART + 9, RLENGTH - 19); exit}
            /<!-- kiz-agent: end -->/ {on = 0}' "$r/var/ossec/etc/ossec.conf" 2>/dev/null)" || c=""
  case "$c" in
    /opt/kiz-agent/kiz-agent) printf '%s\n' "$r/opt/kiz-agent" ;;   # its files right in /opt/kiz-agent: kiz before the sets
    /opt/kiz-agent/sets/*/kiz-agent)
      c="${c#/opt/kiz-agent/sets/}"
      if [[ "${c%/kiz-agent}" =~ ^[A-Za-z0-9]+$ ]]; then printf '%s\n' "$r/opt/kiz-agent/sets/${c%/kiz-agent}"; fi ;;
  esac
}
# kiz_agent_install <root>: a new set of the kiz agent, <root>/opt/kiz-agent/sets/<id>/ (root 755): the agent (755)
# with Betterleaks, its settings, the report template and the files to skip; and the agent's state folder (root 700).
# Prints <id>. The agent gets the sha256 of the rest filled in: Wazuh checks the agent's own hash before each run
# (verify_sha256), and the agent checks the rest. The set Wazuh runs is not touched: kiz_agent_wodle switches
# ossec.conf to the new set, and kiz_agent_sets_clean removes the others (as Kubernetes' AtomicWriter and Capistrano's
# releases: the new one whole beside the old, one rename to switch, then the old goes).
kiz_agent_install() (
  set -euo pipefail
  r="${1%/}"
  d="$r/opt/kiz-agent"
  tmp="" said=""
  why="writing to $d failed: is the disk full? df -h $d"
  trap 'rc=$?; if [[ -n "$tmp" ]]; then rm -rf "$tmp"; fi; if (( rc )) && [[ -z "$said" ]]; then echo "kiz could not finish putting the kiz agent on this server ($why). What was there is kept. Once that is solved, run this line again." >&2; fi' EXIT
  mkdir -p "$r/var/lib"
  [[ -d "$r/opt" ]] || mkdir -m 755 "$r/opt"
  [[ -d "$d" ]] || mkdir -m 755 "$d"
  [[ -d "$d/sets" ]] || mkdir -m 755 "$d/sets"
  [[ -d "$r/var/lib/kiz-agent" ]] || mkdir -m 700 "$r/var/lib/kiz-agent"
  chmod 755 "$d" "$d/sets"
  chmod 700 "$r/var/lib/kiz-agent"
  if [[ $EUID -eq 0 ]]; then chown root:root "$d" "$d/sets" "$r/var/lib/kiz-agent"; fi
  tmp="$(mktemp -d "$d/sets/.new.XXXXXXXX")"
  chmod 755 "$tmp"
  old="$(kiz_agent_set_there "$r")"
  # not "|| rc=$?": bash would turn set -e off inside it, and a write that failed would go on
  set +e
  bl="$(kiz_betterleaks_install "$tmp/betterleaks" "$tmp/betterleaks.sha256" "$old")"
  rc=$?
  set -e
  if (( rc == 3 )); then said=1; exit 3; fi
  (( rc == 0 )) || exit "$rc"
  # the files config/kiz.toml skips: for Betterleaks, and for the agent (what it need not read is no gap)
  names=()
  if [[ -n "${KIZ_SECRETS_SKIP:-}" ]]; then IFS=, read -r -a names <<< "$KIZ_SECRETS_SKIP"; fi
  {
    printf '%s' "$KIZ_BL_CONFIG_GZ" | base64 -d | gunzip
    if (( ${#names[@]} )); then
      printf '\n# config/kiz.toml [secrets] skip\n[[allowlists]]\ndescription = "files config/kiz.toml skips"\npaths = [\n'
      for n in "${names[@]}"; do
        re="${n//./\\.}"
        re="${re//+/\\+}"
        printf "  '''(^|/)%s\$''',\n" "$re"
      done
      printf ']\n'
    fi
  } > "$tmp/betterleaks.toml"
  printf '%s' "$KIZ_REPORT_TEMPLATE" > "$tmp/report.tmpl"
  : > "$tmp/skip"
  if (( ${#names[@]} )); then printf '%s\n' "${names[@]}" > "$tmp/skip"; fi
  sums=""
  if [[ "$bl" != gone ]]; then sums="$(sha256sum < "$tmp/betterleaks" | cut -d ' ' -f 1)  betterleaks"$'\n'; fi
  sums+="$(sha256sum < "$tmp/betterleaks.toml" | cut -d ' ' -f 1)  betterleaks.toml"$'\n'
  sums+="$(sha256sum < "$tmp/report.tmpl" | cut -d ' ' -f 1)  report.tmpl"$'\n'
  sums+="$(sha256sum < "$tmp/skip" | cut -d ' ' -f 1)  skip"
  agent="$(printf '%s' "$KIZ_AGENT_GZ" | base64 -d | gunzip; printf x)"   # x: the last newline is kept
  agent="${agent%x}"
  mark=$'\n'"KIZ_SUMS=''"
  [[ "$agent" == *"$mark"* ]] || { echo "kiz_agent_install: the kiz agent has no KIZ_SUMS='' line" >&2; exit 1; }
  printf '%s' "${agent%%"$mark"*}"$'\n'"KIZ_SUMS='$sums'${agent#*"$mark"}" > "$tmp/kiz-agent"
  chmod 644 "$tmp/betterleaks.toml" "$tmp/report.tmpl" "$tmp/skip"
  chmod 755 "$tmp/kiz-agent"
  if [[ "$bl" != gone ]]; then chmod 644 "$tmp/betterleaks.sha256"; chmod 755 "$tmp/betterleaks"; fi
  if [[ $EUID -eq 0 ]]; then chown -R root:root "$tmp"; fi
  # the same as the set Wazuh runs (the line again, with nothing new): that one stays, and ossec.conf as it is
  same() ( cd "$1" && sha256sum -- * && stat -c '%a %u %g %n' -- * )
  if [[ "$old" == "$d/sets/"* && "$(same "$old")" == "$(same "$tmp")" ]]; then
    rm -rf "$tmp"
    tmp=""
    printf '%s\n' "${old##*/}"
    exit 0
  fi
  # whole: one rename puts it beside the set Wazuh runs
  id="${tmp##*/.new.}"
  why="renaming the new kiz agent's folder in $d/sets failed"
  mv -T "$tmp" "$d/sets/$id"
  tmp=""
  printf '%s\n' "$id"
)
# kiz_agent_wodle <ossec.conf> <agent name> <root> <set>: the switch to the set kiz_agent_install made: ossec.conf,
# written beside and renamed over, names its kiz agent and that agent's sha256. A block of its own, like
# kiz-no-remote-upgrade. Once a day at this server's own time between 01:00 and 04:59 (from its name: 100 servers do
# not all run at once, docs/decisions.md 14.), and at every start of the agent; at most 30 minutes.
kiz_agent_wodle() (
  set -euo pipefail
  f="$1" name="$2" r="${3%/}" set="$4"
  [[ "$set" =~ ^[A-Za-z0-9]+$ ]] || { echo "kiz_agent_wodle: not a set of the kiz agent: $set" >&2; exit 1; }
  sha="$(sha256sum < "$r/opt/kiz-agent/sets/$set/kiz-agent")"
  sha="${sha%% *}"
  n="$(printf '%s' "$name" | cksum | cut -d ' ' -f 1)"
  at="$(printf '%02d:%02d' $(( 1 + n % 240 / 60 )) $(( n % 60 )))"
  tmp="$(mktemp "$f.kiz.XXXXXX")"
  trap 'rm -f "$tmp"' EXIT
  awk '/<!-- kiz-agent: begin/ {skip = 1} !skip {print} /<!-- kiz-agent: end -->/ {skip = 0}' "$f" > "$tmp"
  if [[ -s "$tmp" && -n "$(tail -c 1 "$tmp")" ]]; then echo >> "$tmp"; fi
  cat >> "$tmp" <<XML
<!-- kiz-agent: begin (written by scripts/wazuh-agent-setup.sh; replaced on every run) -->
<ossec_config>
  <wodle name="command">
    <disabled>no</disabled>
    <tag>kiz-agent</tag>
    <command>/opt/kiz-agent/sets/$set/kiz-agent</command>
    <interval>1d</interval>
    <time>$at</time>
    <run_on_start>yes</run_on_start>
    <timeout>1800</timeout>
    <ignore_output>no</ignore_output>
    <verify_sha256>$sha</verify_sha256>
  </wodle>
</ossec_config>
<!-- kiz-agent: end -->
XML
  chmod --reference="$f" "$tmp"
  if [[ $EUID -eq 0 ]]; then chown --reference="$f" "$tmp"; fi
  mv -f "$tmp" "$f"
  # the last run's time (the stub's too): the restart that follows runs the new agent at once, not after "at most
  # once an hour"
  rm -f "$r/var/lib/kiz-agent/last"
)
# kiz_agent_sets_clean <root> <set>: once the Wazuh agent runs <set>: the other sets (and any a stopped run left), and
# the files of the kiz agent from before the sets
kiz_agent_sets_clean() {
  local r="${1%/}" set="$2" e named
  [[ "$set" =~ ^[A-Za-z0-9]+$ ]] || { echo "kiz_agent_sets_clean: not a set of the kiz agent: $set" >&2; return 1; }
  # and the one ossec.conf names now: another run may have switched to its own since
  named="$(kiz_agent_set_there "$r")"
  # only what kiz made: its sets and the ones a stopped run left (mktemp's names), its temporary files of before the sets
  for e in "$r/opt/kiz-agent/sets/"* "$r/opt/kiz-agent/sets/".new.* "$r/opt/kiz-agent/".kiz.* "$r/opt/kiz-agent/".betterleaks.*; do
    [[ "${e#"$r/opt/kiz-agent/"}" =~ ^(sets/(\.new\.)?[A-Za-z0-9]{8}|\.(kiz|betterleaks)\.[A-Za-z0-9]{6})$ ]] || continue
    if [[ -e "$e" && "$e" != "$r/opt/kiz-agent/sets/$set" && "$e" != "$named" ]]; then rm -rf -- "$e"; fi
  done
  for e in kiz-agent betterleaks betterleaks.sha256 betterleaks.toml report.tmpl skip; do rm -f -- "$r/opt/kiz-agent/$e"; done
}
# kiz_here_name: this machine's host name as the scan reads it: the full name, or the short one when the full one is
# localhost (/etc/hosts "127.0.0.1 localhost app01" makes hostname -f say localhost even after hostnamectl)
kiz_here_name() {
  local h
  h="$(hostname -f 2>/dev/null || true)"
  case "$h" in "" | localhost*) h="$(hostname 2>/dev/null || true)" ;; esac
  printf '%s' "$h"
}
# kiz_on_target <host name the scan read> <ssh name>: stop when this line runs on another machine (a target's line
# was run on the user's PC once, 2026-11-14). No host name from the scan: the line cannot tell, so it stops too.
# kiz server's own line (kiz-server with KIZ_WATCH, from ./kiz install) has none to check and does not call it.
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

# The agent's own key (docs/decisions.md, 3.): kiz server's Wazuh made it for this name (./kiz agent-key wazuh <name>).
# It is base64 of the agent's client.keys line, "<id> <name> any <64 hex>". It reaches only shell builtins and
# functions, and base64 on its stdin: the arguments of every other program are in ps for every user to read. Not
# Wazuh's manage_agents with the key after -i, for the same reason.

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

# kiz_wazuh_key_whole <key>: base64 of a line that ends with the 64 hex digits
kiz_wazuh_key_whole() { [[ "$(base64 -d <<< "$1" 2>/dev/null)" =~ ^[0-9]+\ [^\ ]+\ any\ [0-9a-f]{64}$ ]]; }

# kiz_wazuh_ask_key <name>: the key, pasted here hidden, on stdout for the caller (never on the screen). Asked on
# every run, before anything is installed: a kept old key would leave the agent rejected while this line says it runs.
kiz_wazuh_ask_key() (
  set -euo pipefail
  name="$1" tty="${KIZ_TTY:-/dev/tty}" here="" key=""
  here="$(hostname 2>/dev/null)" || here=""
  # shown on the target: "your PC" alone read as "run it here" (2026-11-15), so it names this machine
  echo "On your PC (not here on ${here:-this server}), in the kiz folder, put $name's Wazuh key on the clipboard:" >&2
  echo "  ./kiz agent-key --copy wazuh $name" >&2
  echo "Then paste it here (it is not shown)." >&2
  # the place to paste comes last: after the explanation, it was not seen (2026-11-15)
  key="$(kiz_read_key "$tty" 'Wazuh key: ' kiz_wazuh_key_whole)"
  if [[ -z "$key" ]]; then
    echo "Nothing was pasted, so nothing was changed. Copy it again with ./kiz agent-key --copy wazuh $name on your PC, then run this line again." >&2
    exit 1
  fi
  printf '%s' "$key"
)

# kiz_conf_marks <ossec.conf>: 0 when kiz's blocks in it are whole and one of this script's is there, 1 when it holds
# none of this script's, 2 when a mark is cut short, doubled, inside another block or shares its line with other text.
# kiz replaces whole lines from a begin to its end (kiz_agent_wodle and the others): a person's settings on a mark's line,
# or between two marks that do not belong together, would go.
kiz_conf_marks() {
  awk '
    /<!-- kiz-[a-z-]+: (begin|end)/ && $0 !~ /^[ \t]*<!-- kiz-[a-z-]+: (begin [^>]*|end) -->[ \t]*$/ { bad = 1 }
    match($0, /<!-- kiz-[a-z-]+: begin/) { b = substr($0, RSTART + 5, RLENGTH - 12); if (cur != "" || seen[b]) bad = 1; cur = b }
    match($0, /<!-- kiz-[a-z-]+: end -->/) { b = substr($0, RSTART + 5, RLENGTH - 14); if (cur != b) bad = 1; cur = ""; seen[b] = 1 }
    END { if (cur != "") bad = 1; exit bad ? 2 : (seen["kiz-agent"] || seen["kiz-no-remote-upgrade"]) ? 0 : 1 }' "$1"
}
# kiz_marks_bad <ossec.conf>: says why nothing was changed
kiz_marks_bad() {
  echo "$1 holds kiz's settings, but kiz's marks in it are cut short or doubled, or share a line with other settings, so kiz cannot tell what in it is kiz's: nothing was changed here. Put each <!-- kiz-…: begin … --> and its <!-- kiz-…: end --> on lines of their own, around kiz's lines only (sudo nano $1), then run this again." >&2
}
# kiz_wazuh_by_kiz <root>: 0 when kiz installed the Wazuh agent here and stopped before it wrote its settings, and
# ossec.conf is the one it left: its note (kiz_wazuh_setup) holds that ossec.conf's sha256, in a file of root's in the
# kiz agent's root-only folders
kiz_wazuh_by_kiz() {
  local r="${1%/}" f sum said=""
  f="$r/var/lib/kiz-agent/wazuh-by-kiz"
  kiz_agent_check_folders "$r" 2>/dev/null && [[ -f "$f" && ! -L "$f" && "$(stat -c %u "$f")" == "${KIZ_OWNER_UID:-0}" ]] &&
    read -r said < "$f" && sum="$(sha256sum < "$r/var/ossec/etc/ossec.conf")" && [[ "$said" == "${sum%% *}" ]]
}
# kiz_wazuh_from_pc_ok <root>: ./kiz scan on the user's PC runs this (KIZ_FROM_PC) and sends the key once it says
# kiz-ready: before that, what would keep the key from being taken safely stops it, with nothing changed. An agent kiz
# did not set up (its ossec.conf holds none of the blocks kiz writes) is left to whoever did (docs/decisions.md 5.).
# sudo's log_input records what the commands it runs read (seen 2026-12-28: the line after sudo's password, in
# /var/log/sudo-io/.../stdin), and the key comes on stdin: where sudo records it, or kiz cannot read sudo's settings
# for the user, the key is not taken (decision 75.).
kiz_wazuh_from_pc_ok() (
  set -euo pipefail
  r="${1%/}" user="${KIZ_SUDO_USER:-}" out="" rc=0
  conf="$r/var/ossec/etc/ossec.conf"
  if [[ ! -e "$conf" && -e "$r/var/ossec/etc/client.keys" ]]; then
    echo "This server has a Wazuh agent's key but no settings ($conf), so kiz cannot tell whose agent it is: nothing was changed here. For kiz to set it up, remove what is left of it first (sudo apt-get purge wazuh-agent, or sudo dnf remove wazuh-agent), then scan again." >&2
    exit 1
  fi
  if [[ -e "$conf" ]]; then
    kiz_conf_marks "$conf" || rc=$?
    if (( rc == 2 )); then
      kiz_marks_bad "$conf"
      exit 1
    elif (( rc )) && ! kiz_wazuh_by_kiz "$r"; then
      echo "The Wazuh agent on $WAZUH_AGENT_NAME was not set up by kiz ($conf holds none of kiz's settings), so kiz leaves it as it is: nothing was changed here. For kiz to set it up, remove it first (sudo apt-get purge wazuh-agent, or sudo dnf remove wazuh-agent), then scan again." >&2
      exit 1
    fi
  fi
  # sudo's and sudo-rs's list of a user's settings: "Matching Defaults entries for <user> ..." and "User <user> may run"
  if ! [[ "$user" =~ ^[A-Za-z0-9._-]+$ ]] || ! out="$(LC_ALL=C sudo -n -l -U "$user" 2>/dev/null)" ||
     ! grep -qE "^(Matching Defaults entries for|User) ${user//./\\.}( |\$)" <<< "$out"; then
    echo "kiz could not read sudo's settings for ${user:-the ssh user} here (sudo -l -U), so it cannot tell whether sudo records what the commands it runs read: it did not take the Wazuh key, and nothing was changed here." >&2
    exit 1
  fi
  if grep -Eq '(^|[[:space:],])(log_input|log_stdin)([[:space:],]|$)|(^|[^A-Z_])LOG_INPUT:' <<< "$out"; then
    echo "sudo here records what the commands it runs read (log_input, log_stdin or LOG_INPUT in its settings for $user: sudo -l -U $user), and the Wazuh key would be read by one, so kiz did not take it: nothing was changed here. For kiz to set it up, take that out for your user (sudo visudo), then scan again." >&2
    exit 1
  fi
)

# kiz_wazuh_read_key <name>: from the user's PC (./kiz scan: KIZ_FROM_PC, once kiz-ready was said: the line
# "kiz-key <this run's word> <key>"), asked on a terminal (a target's line), or read from the pipe (kiz server's own
# line: ./kiz agent-key --print wazuh kiz-server | sudo …)
kiz_wazuh_read_key() (
  set -euo pipefail
  name="$1" key=""
  if [[ -n "${KIZ_FROM_PC:-}" ]]; then
    IFS= read -r -t 300 key || true
    # anything else first (the password, if sudo did not ask for it after all) is no key, and is not shown
    if [[ "$key" != "kiz-key ${KIZ_NONCE:-} "?* ]]; then
      echo "No Wazuh key came from your PC within 300 s (or something else came first), so nothing was changed here." >&2
      exit 1
    fi
    printf '%s' "${key#kiz-key "$KIZ_NONCE" }"
    exit 0
  fi
  if [[ -t 0 ]]; then kiz_wazuh_ask_key "$name"; exit 0; fi
  IFS= read -r key || true
  if [[ -z "$key" ]]; then
    echo "No Wazuh key came through the pipe: the command on the left of | (./kiz agent-key --print wazuh $name) failed, so nothing was changed here. Its message is above; run the whole line again once it is fixed." >&2
    exit 1
  fi
  printf '%s' "$key"
)

# kiz_wazuh_key_line <key> <name>: the client.keys line the key holds, on stdout, when it is the key of <name>
kiz_wazuh_key_line() (
  set -euo pipefail
  b64="$1" name="$2" line="" parts=()
  bad() {
    echo "That was not the Wazuh key of $name ($1), so nothing was changed. Copy it again with ./kiz agent-key --copy wazuh $name on your PC (kiz server's own line: ./kiz agent-key --print wazuh $name), then run this line again." >&2
    exit 1
  }
  if ! [[ "$b64" =~ ^[A-Za-z0-9+/]+=*$ ]] || (( ${#b64} % 4 != 0 )); then bad "not base64"; fi
  line="$(base64 -d <<< "$b64" 2>/dev/null)" || bad "not base64"
  [[ "$line" != *[[:cntrl:]]* ]] || bad "more than one line"
  read -r -a parts <<< "$line"
  [[ "${parts[*]}" == "$line" ]] || bad "not one space between its parts"
  (( ${#parts[@]} == 4 )) || bad "${#parts[@]} parts, not 4"
  [[ "${parts[0]}" =~ ^[0-9]{3,8}$ ]] || bad "no agent ID"
  [[ "${parts[1]}" == "$name" ]] || bad "it is the key of another agent"
  [[ "${parts[2]}" == any ]] || bad "not made for any address"
  [[ "${parts[3]}" =~ ^[0-9a-f]{64}$ ]] || bad "not 64 hex digits"
  printf '%s' "$line"
)

# kiz_wazuh_keys_write <client.keys line> <file>: readable by root and the agent only, written whole or not at all
kiz_wazuh_keys_write() (
  set -euo pipefail
  line="$1" to="$2"
  tmp="$(mktemp "$to.kiz.XXXXXX")"
  trap 'rm -f "$tmp"' EXIT
  trap 'exit 130' INT TERM HUP   # through EXIT: the temporary copy of the key goes on Ctrl+C too
  printf '%s\n' "$line" > "$tmp"
  chmod 640 "$tmp"
  if [[ $EUID -eq 0 ]]; then chown root:wazuh "$tmp"; fi
  mv -f "$tmp" "$to"
)

# kiz_wazuh_no_enrollment <ossec.conf>: the agent never enrolls through port 1515 (kiz server takes no enrollment): with a key
# rejected, it would register again under this name. <enabled>no</enabled> goes into the <enrollment> the package
# wrote inside <client> (or a new one there), not into a <client> block of kiz's own like kiz-watch: the agent reads
# <enrollment> as part of its <client>, and Wazuh documents it there; how it merges a second <client> is not.
# A layout other than one tag per line stops it, with the file unchanged. Each line's code is the line without its XML
# comments (<!-- ... -->, over several lines too): Wazuh skips them, so a commented-out <enrollment> or </client> is not
# one the agent reads. No comment lines in the awk program: the line drops them (scan-host.sh, code_only).
kiz_wazuh_no_enrollment() (
  set -euo pipefail
  f="$1"
  tmp="$(mktemp "$f.kiz.XXXXXX")"
  trap 'rm -f "$tmp"' EXIT
  if ! awk '
    function stop(why) { print f ": " why ", so kiz cannot turn its enrollment off: nothing was changed. Put each tag of <client> and <enrollment> on a line of its own, then run this line again." > "/dev/stderr"; bad = 1; exit 1 }
    {
      code = ""; rest = $0
      while (rest != "") {
        if (incom) { i = index(rest, "-->"); if (i) { rest = substr(rest, i + 3); incom = 0 } else rest = "" }
        else { i = index(rest, "<!--"); if (i) { code = code substr(rest, 1, i - 1); rest = substr(rest, i + 4); incom = 1 } else { code = code rest; rest = "" } }
      }
    }
    code ~ /<enrollment[ \t>\/]/ || code ~ /<enrollment$/ {
      if (code !~ /^[ \t]*<enrollment>[ \t]*$/ || $0 != code) stop("its <enrollment> shares a line with other tags")
      print; ind = $0; sub(/<.*/, "", ind); print ind "  <enabled>no</enabled>"; inenr = 1; done = 1; next
    }
    inenr && code ~ /^[ \t]*<enabled>[^<]*<\/enabled>[ \t]*$/ && $0 == code { next }
    inenr && code ~ /<enabled/ { stop("its <enrollment> has an <enabled> kiz cannot read") }
    inenr && code ~ /<\/enrollment>/ { inenr = 0 }
    !done && code ~ /<\/client>/ {
      if (code !~ /^[ \t]*<\/client>[ \t]*$/ || $0 != code) stop("its </client> shares a line with other tags")
      ind = $0; sub(/<.*/, "", ind)
      print ind "  <enrollment>"; print ind "    <enabled>no</enabled>"; print ind "  </enrollment>"
      done = 1
    }
    { print }
    END { if (!bad && !done) stop("it has no <client>") }' f="$f" "$f" > "$tmp"; then
    exit 1
  fi
  chmod --reference="$f" "$tmp"
  if [[ $EUID -eq 0 ]]; then chown --reference="$f" "$tmp"; fi
  mv -f "$tmp" "$f"
)
# kiz_wazuh_key <file> <fingerprint>: Wazuh's signing key into <file>, checked: the file holds one key (one primary
# key) with the pinned fingerprint (gpg --show-keys: nothing is imported). apt and rpm would trust a second key as
# well. (zabbix-agent-setup.sh has the same check: each script goes to a target in a line of its own.)
kiz_wazuh_key() {
  local url=https://packages.wazuh.com/key/GPG-KEY-WAZUH fprs
  if ! curl -fsSL --max-time 120 -o "$1" "$url"; then
    echo "kiz could not download Wazuh's signing key ($url), so nothing was changed here. Try the line again later." >&2
    return 1
  fi
  command -v gpg >/dev/null || { echo "This server has no gpg to check Wazuh's key with, so nothing was changed here. Install it (sudo dnf install gnupg2), then run the line again." >&2; return 1; }
  fprs="$(gpg --batch --show-keys --with-colons "$1" 2>/dev/null |
    awk -F: '$1 == "pub" {p = 1; next} p && $1 == "fpr" {print $10; p = 0}')" || fprs=""
  if [[ "$fprs" != "$2" ]]; then
    echo "$url is not Wazuh's key alone ($2; it holds: ${fprs:-no key}), so nothing was changed here (but gnupg, if the line installed it to check the key)." >&2
    echo "Try the line again later. If it says this again, Wazuh may have changed its signing key: update kiz on your PC (git pull), then print the line again (./kiz scan <this server>)." >&2
    return 1
  fi
}
# kiz_wazuh_keyring_is <keyring> <fingerprint>: apt's keyring for Wazuh holds that key alone
kiz_wazuh_keyring_is() {
  command -v gpg >/dev/null && [[ "$(gpg --batch --show-keys --with-colons "$1" 2>/dev/null |
    awk -F: '$1 == "pub" {p = 1; next} p && $1 == "fpr" {print $10; p = 0}')" == "$2" ]]
}
# kiz_wazuh_repo <root> <checked key>: Wazuh's repository for apt or dnf, trusting the checked key only (for dnf a
# file, not a URL: gpgkey=https://... imports what the URL serves then), with the agent excluded from upgrades
kiz_wazuh_repo() {
  local r="$1" key="$2"
  if command -v apt-get >/dev/null; then
    gpg --batch --dearmor --yes -o "$r/usr/share/keyrings/wazuh.gpg" < "$key"
    chmod 644 "$r/usr/share/keyrings/wazuh.gpg"
    echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > "$r/etc/apt/sources.list.d/wazuh.list"
  else
    install -m 644 "$key" "$r/etc/pki/rpm-gpg/RPM-GPG-KEY-WAZUH"
    rpm --import "$r/etc/pki/rpm-gpg/RPM-GPG-KEY-WAZUH"
    # shellcheck disable=SC2016  # $releasever is for yum, not the shell
    printf '%s\n' '[wazuh]' 'gpgcheck=1' 'gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-WAZUH' 'enabled=1' \
      'name=EL-$releasever - Wazuh' 'baseurl=https://packages.wazuh.com/4.x/yum/' 'protect=1' 'exclude=wazuh-agent' \
      > "$r/etc/yum.repos.d/wazuh.repo"
  fi
}
# kiz_wazuh_installed: the Wazuh agent's package here: its version (dpkg's, or rpm's with its epoch when it has one),
# nothing when it is not installed (also dpkg's config-files: removed, its settings left), "broken" when dpkg left it
# halfway, "unknown" when dpkg-query or rpm failed (not "no such package": an error is no leave to install over it).
# The one reading of it for ./kiz scan's check on the PC (scripts/scan-install.sh sends it) and the setup.
kiz_wazuh_installed() {
  local v rc=0
  if command -v dpkg-query >/dev/null 2>&1; then
    v="$(dpkg-query -W -f='${Status} ${Version}' wazuh-agent 2>/dev/null)" || rc=$?
    # 1: no such package; 2: an error
    if (( rc > 1 )); then echo unknown; return 0; fi
    case "$v" in
      "") ;;
      *" ok installed "*) printf '%s\n' "${v##* }" ;;
      *" not-installed"* | *" config-files "*) ;;
      *) echo broken ;;
    esac
  elif command -v rpm >/dev/null 2>&1; then
    v="$(rpm -q --qf '%{EPOCH}:%{VERSION}-%{RELEASE}' wazuh-agent 2>/dev/null)" || rc=$?
    if (( rc == 0 )); then printf '%s\n' "${v#(none):}"
    elif [[ "$v" != "package wazuh-agent is not installed" ]]; then echo unknown; fi
  fi
}
# kiz_wazuh_setup <root> <client.keys line>: install or re-point the agent under <root> (/ but in the tests), with
# its key, then restart it once. A subshell: set -e stops it whole, and its traps clean up.
kiz_wazuh_setup() (
  set -euo pipefail
  r="${1%/}" keyline="$2"
  conf="$r/var/ossec/etc/ossec.conf" opts="$r/var/ossec/etc/local_internal_options.conf" keys="$r/var/ossec/etc/client.keys"
  # before anything changes: kiz rewrites its blocks below (an ossec.conf without kiz's blocks yet is fine)
  rc=0
  if [[ -e "$conf" ]]; then kiz_conf_marks "$conf" || rc=$?; fi
  if (( rc == 2 )); then kiz_marks_bad "$conf"; exit 1; fi
  if command -v apt-get >/dev/null; then
    pkg="wazuh-agent=${WAZUH_VERSION}-1"
  elif command -v dnf >/dev/null || command -v yum >/dev/null; then
    pkg="wazuh-agent-${WAZUH_VERSION}-1"
  else
    echo "unsupported OS (neither apt nor dnf/yum)" >&2; exit 1
  fi
  installed="$(kiz_wazuh_installed)"
  case "$installed" in
    broken) echo "The Wazuh agent's package here is half installed or half removed, so kiz changed nothing here. Finish it (sudo dpkg --configure -a), then run this again." >&2; exit 1 ;;
    unknown) echo "kiz could not read whether the Wazuh agent's package is installed here (dpkg-query or rpm failed), so it changed nothing here. Once sudo dpkg-query -W wazuh-agent (or sudo rpm -q wazuh-agent) answers, run this again." >&2; exit 1 ;;
  esac
  note="$r/var/lib/kiz-agent/wazuh-by-kiz" noted=""
  # an agent kiz installed, taken up from its note: this run notes again what it leaves
  if (( rc == 1 )) && [[ -n "$installed" ]] && kiz_wazuh_by_kiz "$r"; then noted=1; fi

  # Wazuh's key, checked before anything here changes (the key, enrollment and the settings below)
  work="$(mktemp -d)" set="" switched=""
  # stopped() <status>: on the way out. A new set of the kiz agent ossec.conf does not name goes (not the one Wazuh
  # runs: the same inputs again, or a switch done before a later step failed). A package this run installed (or took
  # up from kiz's note), with kiz's settings not yet in ossec.conf: the note of that ossec.conf (its sha256), by which
  # the next run takes it up as kiz's (kiz_wazuh_by_kiz) and an agent a person installs since is not.
  # shellcheck disable=SC2329  # the EXIT trap below calls it
  stopped() {
    local now m=0 sum
    rm -rf "$work"
    if [[ -n "$set" && -z "$switched" && "$r/opt/kiz-agent/sets/$set" != "$(kiz_agent_set_there "$r")" ]]; then
      rm -rf "$r/opt/kiz-agent/sets/$set"
    fi
    if (( $1 )) && [[ ( -z "$installed" || -n "$noted" ) && -f "$conf" && -d "${note%/*}" ]] &&
       now="$(kiz_wazuh_installed)" && [[ "$now" =~ ^[0-9] ]]; then
      kiz_conf_marks "$conf" || m=$?
      if (( m == 1 )) && sum="$(sha256sum < "$conf")"; then printf '%s\n' "${sum%% *}" > "$note" || true; fi
    fi
  }
  trap 'stopped $?' EXIT
  # also when the agent is the pinned version: a key or a dnf setting a line before 2026-11-25 put there unchecked
  # (gpgkey=https://... imports whatever that URL serves at dnf's next run)
  local_key=ok
  if command -v apt-get >/dev/null; then
    [[ -s "$r/usr/share/keyrings/wazuh.gpg" ]] && kiz_wazuh_keyring_is "$r/usr/share/keyrings/wazuh.gpg" "${WAZUH_REPO_KEY_FPR:-}" || local_key=redo
  elif [[ -f "$r/etc/yum.repos.d/wazuh.repo" ]] && ! grep -qx 'gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-WAZUH' "$r/etc/yum.repos.d/wazuh.repo"; then
    local_key=redo
  fi
  if [[ "$installed" != "${WAZUH_VERSION}-1" || "$local_key" == redo ]]; then
    if [[ ! "${WAZUH_REPO_KEY_FPR:-}" =~ ^[0-9A-F]{40}$ ]]; then
      echo "This line has no fingerprint of Wazuh's signing key (WAZUH_REPO_KEY_FPR), so nothing was changed here. Print the line again and run the new one: on your PC, in the kiz folder, ./kiz scan ${WAZUH_AGENT_NAME:-<this server>} (kiz server's own line: ./kiz update on kiz server)." >&2
      exit 1
    fi
    if command -v apt-get >/dev/null && ! command -v gpg >/dev/null; then
      echo "installing gnupg (from this OS's own repository), to check Wazuh's signing key"
      apt-get install -y -q gnupg >/dev/null
    fi
    kiz_wazuh_key "$work/key" "$WAZUH_REPO_KEY_FPR" || exit 1
  fi
  # the kiz agent's folders: nothing is changed on a server where they are unsafe
  kiz_agent_check_folders "$r"
  # no package: a note of a run before means nothing now
  if [[ -z "$installed" ]]; then rm -f "$note"; fi
  # the kiz agent's new set, beside the one Wazuh runs: one that cannot be made whole stops here, before Wazuh changes
  set="$(kiz_agent_install "$r")"
  # An upgrade restarts a running agent from the package scripts, before the lock at the end.
  if [[ -e "$opts" ]]; then kiz_lock_remote_conf "$opts"; fi
  # The same restart with the old key and enrollment on: rejected by kiz server, it would register again under this
  # name through port 1515. So an installed agent gets enrollment off and its new key first (the package keeps both).
  # Enrollment first: it is what can stop on settings kiz cannot read, and then the old key is still there as it was.
  if [[ -e "$conf" ]] && getent group wazuh >/dev/null; then
    kiz_wazuh_no_enrollment "$conf"
    kiz_wazuh_keys_write "$keyline" "$keys"
  fi

  if [[ "$installed" == "${WAZUH_VERSION}-1" && "$local_key" == redo ]]; then
    kiz_wazuh_repo "$r" "$work/key"
    echo "Wazuh's signing key and repository settings here are now the checked ones."
  fi
  if [[ "$installed" != "${WAZUH_VERSION}-1" ]]; then
    echo "installing wazuh-agent ${WAZUH_VERSION} (was: ${installed:-none})"
    export WAZUH_MANAGER WAZUH_AGENT_NAME
    if command -v apt-get >/dev/null; then
      export DEBIAN_FRONTEND=noninteractive
      kiz_wazuh_repo "$r" "$work/key"
      apt-get update -q -o Dir::Etc::sourcelist=sources.list.d/wazuh.list -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 >/dev/null
      apt-get install -y -q --allow-change-held-packages --allow-downgrades "$pkg"
    else
      pm="$(command -v dnf || command -v yum)"
      kiz_wazuh_repo "$r" "$work/key"
      "$pm" install -y -q --disableexcludes=wazuh "$pkg"
    fi
  fi

  # never newer than the manager; on every run: a run that stopped after the install did not hold it
  if command -v apt-get >/dev/null; then apt-mark hold wazuh-agent >/dev/null; fi

  # Manager address and agent name (kept in sync on every run; the dev EC2's IP changes on restart).
  sed -i "s#<address>[^<]*</address>#<address>${WAZUH_MANAGER}</address>#" "$conf"
  if grep -q '<agent_name>' "$conf"; then
    sed -i "s#<agent_name>[^<]*</agent_name>#<agent_name>${WAZUH_AGENT_NAME}</agent_name>#" "$conf"
  elif grep -q '<enrollment>' "$conf"; then
    sed -i "s#<enrollment>#<enrollment>\n      <agent_name>${WAZUH_AGENT_NAME}</agent_name>#" "$conf"
  fi

  # Rootcheck's trojan signatures (strings such as "bash" or "/dev/" inside ls, cat, chmod ...) match
  # every command of the Rust coreutils (uutils, the default from Ubuntu 25.10): all of them are one
  # multi-call binary. Off only there; package integrity stays checked by FIM and `dpkg -V`.
  trojans=yes
  if [[ "$(readlink -f /usr/bin/ls)" == /usr/lib/cargo/* ]]; then trojans=no; fi
  sed -i "s#<check_trojans>[^<]*</check_trojans>#<check_trojans>${trojans}</check_trojans>#" "$conf"

  kiz_wazuh_keys_write "$keyline" "$keys"
  kiz_wazuh_no_enrollment "$conf"
  kiz_lock_remote_conf "$opts"
  kiz_refuse_remote_upgrades "$conf"
  kiz_refuse_remote_commands "$conf"
  kiz_agent_wodle "$conf" "$WAZUH_AGENT_NAME" "$r" "$set"
  switched=1
  # ossec.conf holds kiz's settings now: they say whose agent it is
  rm -f "$note"
  if [[ -n "${KIZ_WATCH:-}" ]]; then kiz_watch_kiz "$conf" "$KIZ_WATCH"; fi

  systemctl daemon-reload
  systemctl enable wazuh-agent >/dev/null 2>&1
  systemctl restart wazuh-agent
  # once the agent runs the new set (a restart that fails leaves the one before)
  kiz_agent_sets_clean "$r" "$set"

)
(return 0 2>/dev/null) && return 0   # sourced (tests): define the functions only

: "${WAZUH_VERSION:?}" "${WAZUH_MANAGER:?}" "${WAZUH_AGENT_NAME:?}"
[[ $EUID -eq 0 ]] || { echo "run as root (sudo)" >&2; exit 1; }
# root: the commands from the system's folders, not from the caller's PATH
PATH=/usr/sbin:/usr/bin:/sbin:/bin
# run by ./kiz scan on the user's PC: it waits for these words, with the random value it gave, before it asks kiz
# server for the key (kiz-root: sudo let this run; kiz-ready: the checks below passed; kiz-configured: the agents are set
# up, so the exit status 2 below says "not connected", not a command that failed under set -e)
if [[ -n "${KIZ_FROM_PC:-}" ]]; then
  [[ "${KIZ_NONCE:-}" =~ ^[0-9a-f]{32}$ ]] || { echo "KIZ_NONCE is not 32 hex digits: nothing was changed here." >&2; exit 1; }
  printf 'kiz-root %s\n' "$KIZ_NONCE"
fi
# kiz server's own line (./kiz install: kiz-server, with KIZ_WATCH) has no host name to check. Not the address:
# a target reached over an ssh tunnel gets 127.0.0.1 too.
if [[ "$WAZUH_AGENT_NAME" != kiz-server || -z "${KIZ_WATCH:-}" ]]; then kiz_on_target "${KIZ_TARGET_HOSTNAME:-}" "$WAZUH_AGENT_NAME"; fi
# Wazuh's rule for agent names (2 to 128 of letters, digits, . _ -); ./kiz agent-key makes keys for no other
if ! [[ "$WAZUH_AGENT_NAME" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || (( ${#WAZUH_AGENT_NAME} < 2 || ${#WAZUH_AGENT_NAME} > 128 )); then
  echo "Wazuh cannot take $(printf '%q' "$WAZUH_AGENT_NAME") as an agent name (letters, digits and . _ - only, 2 to 128 of them; no @): nothing was changed here. Give the server such a name in ~/.ssh/config on your PC, then run ./kiz scan <that name> there for a new line." >&2
  exit 1
fi
# before anything is installed: a line without the kiz agent, or a missing or wrong key, stops it with nothing changed
kiz_agent_inputs_ok
if [[ -n "${KIZ_FROM_PC:-}" ]]; then
  kiz_wazuh_from_pc_ok ""
  printf 'kiz-ready %s\n' "$KIZ_NONCE"
fi
key="$(kiz_wazuh_read_key "$WAZUH_AGENT_NAME")"
keyline="$(kiz_wazuh_key_line "$key" "$WAZUH_AGENT_NAME")"
key=""
kiz_wazuh_setup "" "$keyline"
if [[ -n "${KIZ_FROM_PC:-}" ]]; then printf 'kiz-configured %s\n' "$KIZ_NONCE"; fi

state=/var/ossec/var/run/wazuh-agentd.state
for _ in $(seq 30); do
  if grep -q "^status='connected'" "$state" 2>/dev/null; then
    echo "connected to ${WAZUH_MANAGER} as ${WAZUH_AGENT_NAME}"; exit 0
  fi
  sleep 2
done
echo "not connected after 60 s; last lines of /var/ossec/logs/ossec.log:" >&2
tail -n 15 /var/ossec/logs/ossec.log >&2
exit 2
