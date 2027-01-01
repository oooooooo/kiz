#!/usr/bin/env bash
# The line ./kiz uninstall prints for each server (and for kiz server itself): run as root there, it removes the
# agents kiz put there (scripts/wazuh-agent-setup.sh, scripts/zabbix-agent-setup.sh) with their keys to kiz
# server, settings, package sources and signing keys:
#   sudo env KIZ_AGENT_NAME=app01 bash -c "$(echo <this script, gzip, base64> | base64 -d | gunzip)"
# Only kiz's agents: the Wazuh agent with kiz's block in ossec.conf, the Zabbix agent with zabbix_agent2.d/kiz.conf. A Wazuh agent of the user's own stays.
# It stops, changing nothing, when one of kiz's agents here has another name (another server's line).
set -euo pipefail

# kiz_agent_names <root>: "wazuh<TAB>name" and "zabbix<TAB>name" for the agents kiz set up under <root>
kiz_agent_names() (
  set -euo pipefail
  conf="$1/var/ossec/etc/ossec.conf"
  kc="$1/etc/zabbix/zabbix_agent2.d/kiz.conf"
  if [[ -f "$conf" ]] && grep -q '<!-- kiz-no-remote-upgrade: begin' "$conf"; then
    name="$(sed -n 's#.*<agent_name>\([^<]*\)</agent_name>.*#\1#p' "$conf")"
    printf 'wazuh\t%s\n' "${name%%$'\n'*}"
  fi
  if [[ -f "$kc" ]]; then
    name="$(sed -n 's/^Hostname=//p' "$kc")"
    printf 'zabbix\t%s\n' "${name%%$'\n'*}"
  fi
)

# kiz_pkg_present <package>: installed, or partly (a purge that stopped halfway, config files left)
kiz_pkg_present() {
  local st
  if command -v apt-get >/dev/null; then
    st="$(dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null || true)"
    [[ -n "$st" && "$st" != not-installed ]]
  else
    rpm -q "$1" >/dev/null 2>&1
  fi
}

# kiz_agent_remove <root> <name>: remove kiz's agents under <root> ("" on a server) when they are named <name>
kiz_agent_remove() (
  set -euo pipefail
  root="$1" want="$2" other="" what="" here=""
  pkgs=() files=() installed=() keys=() signers=()
  here="$(hostname -f 2>/dev/null || hostname 2>/dev/null || echo "this machine")"
  if [[ -f "$root/var/ossec/etc/ossec.conf" ]] && ! grep -q '^wazuh' < <(kiz_agent_names "$root"); then
    echo "The Wazuh agent here was not set up by kiz (no kiz settings in /var/ossec/etc): it stays."
  fi
  agents="$(kiz_agent_names "$root")"
  if [[ -z "$agents" ]]; then
    echo "There is no agent from kiz on this machine ($here): nothing was removed."
    echo "If this machine is not $want, run the line on $want:"
    echo "  ssh $want"
    exit 0
  fi
  while IFS=$'\t' read -r kind name; do
    [[ "$name" == "$want" ]] || other="${other:+$other, }${name:-no name} ($kind)"
    case "$kind" in
      wazuh) pkgs+=(wazuh-agent) what="${what:+$what and }the Wazuh agent" signers+=("<support@wazuh.com>")
             files+=("$root/var/ossec" "$root/etc/apt/sources.list.d/wazuh.list" "$root/usr/share/keyrings/wazuh.gpg"
                     "$root/etc/yum.repos.d/wazuh.repo"
                     "$root/opt/kiz-agent" "$root/var/lib/kiz-agent") ;;   # the kiz agent, run by kiz's Wazuh agent
      zabbix) pkgs+=(zabbix-agent2 zabbix-release) what="${what:+$what and }the Zabbix agent" signers+=("<packager@zabbix.com>")
              files+=("$root/etc/zabbix/kiz.psk" "$root/etc/zabbix/zabbix_agent2.d/kiz.conf"
                      "$root/etc/yum.repos.d/zabbix.repo.rpmsave") ;;
    esac
  done <<< "$agents"
  if [[ -n "$other" ]]; then
    echo "This line is for $want, but kiz's agents here ($here) are named $other: nothing was removed on this machine." >&2
    echo "Log in to $want and run the line there:" >&2
    echo "  ssh $want" >&2
    exit 1
  fi
  if ! command -v apt-get >/dev/null && ! command -v dnf >/dev/null && ! command -v yum >/dev/null; then
    echo "This machine has neither apt-get nor dnf/yum, which kiz's setup used: nothing was removed." >&2
    exit 1
  fi
  for p in "${pkgs[@]}"; do if kiz_pkg_present "$p"; then installed+=("$p"); fi; done
  # The packages first: when that fails, kiz's settings stay, so the next run still finds the agents.
  if (( ${#installed[@]} )); then
    if command -v apt-get >/dev/null; then
      apt-mark unhold "${installed[@]}" >/dev/null
      if ! DEBIAN_FRONTEND=noninteractive apt-get purge -y -q "${installed[@]}"; then
        apt-mark hold "${installed[@]}" >/dev/null 2>&1 || true   # as kiz's setup left them
        echo "kiz could not remove the packages (${installed[*]}; apt-get's error is above): nothing else was removed." >&2
        echo "Fix apt on this machine (e.g. sudo apt-get -f install), then run this line again on $want." >&2
        exit 1
      fi
    else
      pm="$(command -v dnf || command -v yum)"
      if ! "$pm" remove -y -q "${installed[@]}"; then
        echo "kiz could not remove the packages (${installed[*]}; ${pm##*/}'s error is above): nothing else was removed." >&2
        echo "Fix ${pm##*/} on this machine, then run this line again on $want." >&2
        exit 1
      fi
    fi
  fi
  # dnf: the signing keys the setup trusted (rpm --import, zabbix-release), of the agents removed only (another
  # agent's packages here still need theirs); apt's went with the files above
  if ! command -v apt-get >/dev/null; then
    while IFS=$'\t' read -r key summary; do
      for signer in "${signers[@]}"; do
        if [[ "$summary" == *"$signer"* ]]; then keys+=("$key"); fi
      done
    done < <(rpm -q gpg-pubkey --qf '%{NAME}-%{VERSION}-%{RELEASE}\t%{SUMMARY}\n' 2>/dev/null || true)
    if (( ${#keys[@]} )) && ! rpm -e "${keys[@]}"; then
      echo "kiz could not remove the signing keys of $what's packages (rpm's error is above). On this machine, run:" >&2
      echo "  sudo rpm -e ${keys[*]}" >&2
    fi
  fi
  rm -rf -- "${files[@]}"
  echo "Removed $what from this machine ($want), with their key to kiz server, settings and package sources."
)
(return 0 2>/dev/null) && return 0   # sourced (tests): define the functions only

if [[ -z "${KIZ_AGENT_NAME:-}" ]]; then
  echo "KIZ_AGENT_NAME is not set, so kiz does not know which server this line is for: nothing was removed." >&2
  echo "Use the line ./kiz uninstall printed for this server (it starts with sudo env KIZ_AGENT_NAME=…)." >&2
  exit 1
fi
[[ $EUID -eq 0 ]] || { echo "run it as root (sudo): nothing was removed" >&2; exit 1; }
# root: the commands from the system's folders, not from the caller's PATH
PATH=/usr/sbin:/usr/bin:/sbin:/bin
kiz_agent_remove "" "$KIZ_AGENT_NAME"
