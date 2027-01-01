#!/usr/bin/env bash
# ./kiz uninstall [--yes] — remove kiz from kiz server: its containers, their data (Zabbix, Wazuh, scan
# results), the images it uses and the files ./kiz install made. Only kiz's own things: Docker objects with
# kiz's label and the images versions.env names; nothing is pruned, so other projects' Docker data stays.
# Kept: .env (passwords, notification URLs, the agents' key) and config/kiz.toml (your settings), with what the PC
# side of kiz uses (.kiz-server, the cost cache). Printed: the commands that
# remove them, the line that removes kiz's agents from each server that sends here and from this server (needs
# sudo, which kiz never runs: scripts/agent-remove.sh), and the command that removes this folder.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/lib/ui.sh
source scripts/lib/ui.sh

yes=false
[[ "${1:-}" != --yes ]] || yes=true
here="$(pwd -P)"
label=label=com.docker.compose.project=kiz
agent_dir="${KIZ_WAZUH_AGENT_DIR:-/var/ossec}"
sysctl_conf="${KIZ_SYSCTL_CONF:-/etc/sysctl.d/99-kiz.conf}"   # the file ./kiz install asked for (preflight.sh)
cache="${XDG_CACHE_HOME:-$HOME/.cache}/kiz"                     # ./kiz scan --aws's cost cache (scan-aws.sh)

version() { sed -n "s/^$1=//p" versions.env 2>/dev/null | tail -n 1; }
mapfile -t containers < <(docker ps -aq --filter "$label")
mapfile -t images < <(docker ps -a --filter "$label" --format '{{.Image}}' | sort -u)
images+=("kiz/kiz-core:local" "wazuh/wazuh-certs-generator:0.0.4")
t="$(version TRIVY_IMAGE)"   # pulled by digest (repo@digest), and by its tag before 2026-11-21
[[ -z "$t" ]] || images+=("${t%%:*}@${t#*@}" "${t%@*}")
# kiz server's parts: pulled by digest (repo@digest), and by their tags before 2026-11-21
# (every *_IMAGE key of versions.env: no list here to keep in step with it)
mapfile -t keys < <(sed -n 's/^\([A-Z][A-Z0-9_]*_IMAGE\)=.*/\1/p' versions.env 2>/dev/null | sort -u)
for key in ${keys[@]+"${keys[@]}"}; do
  v="$(version "$key")"
  [[ "$v" == *@sha256:* ]] || continue
  ref="${v%@*}"
  images+=("${ref%:*}@${v#*@}" "$ref")
done
images+=("ghcr.io/gitleaks/gitleaks:v8.30.1")   # pulled by kiz before the secret scan moved to Betterleaks
[[ -z "$(version BETTERLEAKS_VERSION)" ]] || images+=("ghcr.io/betterleaks/betterleaks:v$(version BETTERLEAKS_VERSION)")
[[ -z "$(version PYTHON_IMAGE)" ]] || images+=("$(version PYTHON_IMAGE)")
[[ -z "$(version DISTROLESS_IMAGE)" ]] || images+=("$(version DISTROLESS_IMAGE)")
# the certificate generator, pulled by digest since 2026-11-21 (repo@digest: no tag of its own); :0.0.4 above
# is what an older install pulled
g="$(version WAZUH_CERTS_GENERATOR_IMAGE)"
[[ -z "$g" ]] || images+=("${g%%:*}@${g#*@}")
mapfile -t images < <(printf '%s\n' "${images[@]}" | awk 'NF && !seen[$0]++')
mapfile -t volumes < <(docker volume ls -q --filter "$label")
if docker volume inspect kiz_trivy-cache >/dev/null 2>&1; then volumes+=(kiz_trivy-cache); fi   # made by scans, unlabelled
mapfile -t networks < <(docker network ls -q --filter "$label")
files=()
for f in vendor compose/notify.generated.yml compose/wazuh-dashboard.generated.yml .scan.* .selfscan.*; do
  [[ -e "$f" ]] && files+=("$f")
done

# The servers whose agents send here, asked while kiz server still runs: they keep this server's key and its
# address after it is gone. Names go into commands quoted (printf %q): Zabbix and Wazuh accept more than host names.
targets=() listed=true
if agents="$(./kiz exec -T wazuh.manager /var/ossec/bin/agent_control -l 2>/dev/null)" &&
   hosts="$(./kiz core zabbix-hosts 2>/dev/null)" && grep -q '^zabbix-hosts: complete' <<< "$hosts"; then
  names="$( { sed -n 's/^ *ID: \([0-9]*\), Name: \(.*\), IP: .*/\1\t\2/p' <<< "$agents" | awk -F '\t' '$1 != "000" {print $2}'
              sed -n 's/^zabbix\t\([^\t]*\)\t.*/\1/p' <<< "$hosts"; } | awk '$0 != "kiz-server" && !seen[$0]++')"
  while IFS= read -r n; do
    [[ -n "$n" ]] && targets+=("$n")
  done <<< "$names"
else
  listed=false
fi
q() { if [[ "$1" == "<server>" ]]; then printf '%s' "$1"; else printf '%q' "$1"; fi; }   # <server>: to fill in
remove_line() {   # remove_line <agent name>: the line that runs scripts/agent-remove.sh as root on that server
  local b64
  b64="$(gzip -9nc scripts/agent-remove.sh | base64 | tr -d '\n')"
  # shellcheck disable=SC2016  # $(...) runs on that server, in the user's shell there
  printf 'sudo env KIZ_AGENT_NAME=%s bash -c "$(echo %s | base64 -d | gunzip)"' "$(q "$1")" "$b64"
}

say "$(bold "./kiz uninstall removes kiz from this server:")"
echo "  containers: ${#containers[@]}"
echo "  data (volumes): ${volumes[*]:-none}"
echo "  images: ${images[*]}"
echo "  files: ${files[*]:-none}"
echo "  $(yellow "kept: .env and config/kiz.toml")"
if ! $listed; then
  warn "could not list the servers whose agents send to this kiz server: kiz server is not running (./kiz exec and ./kiz core zabbix-hosts got no answer). To see them before they are forgotten, answer no, then on this machine run:"
  cmd_err "./kiz start"
  cmd_err "./kiz uninstall"
elif (( ${#targets[@]} )); then
  echo "  $(yellow "servers whose agents send here (removed from them by a line shown at the end): ${targets[*]}")"
fi
warn "the data (monitoring history, alerts, scan results) cannot be recovered"
if ! $yes; then
  [[ -t 0 ]] || die_cmd "nothing was removed: type the answer in a terminal, or run:" "./kiz uninstall --yes"
  read -r -p 'Type "uninstall" to remove them: ' answer || true
  [[ "$answer" == uninstall ]] || { say "nothing was removed"; exit 1; }
fi

# vendor/ holds the Wazuh certificates, which the certificate generator made as root: remove them as root
# in a container (kiz does not run sudo), while the kiz-core image is still here. It has no shell and no
# rm (distroless): Python removes them.
if [[ -d vendor ]] && docker image inspect kiz/kiz-core:local >/dev/null 2>&1; then
  docker run --rm --user 0 --entrypoint python -v "$here/vendor:/v" kiz/kiz-core:local -I -c \
    'import shutil; shutil.rmtree("/v/wazuh-docker", ignore_errors=True)' >/dev/null 2>&1 || true
fi
if (( ${#containers[@]} )); then docker rm -f "${containers[@]}" >/dev/null; fi
if (( ${#networks[@]} )); then docker network rm "${networks[@]}" >/dev/null || true; fi
if (( ${#volumes[@]} )); then docker volume rm "${volumes[@]}" >/dev/null; fi
for image in "${images[@]}"; do docker image rm "$image" >/dev/null 2>&1 || true; done   # not pulled: nothing to do
leftover=()
for f in "${files[@]}"; do rm -rf -- "$f" 2>/dev/null || leftover+=("$f"); done

say "$(green "kiz was removed from this server.")"
if (( ${#leftover[@]} )); then
  warn "could not remove (owned by root): ${leftover[*]}"
  echo "  $(cyan "sudo rm -rf $(printf '%q/' "$here")${leftover[0]}")"
fi
echo
if $listed && (( ${#targets[@]} )); then
  echo
  echo "$(yellow "${#targets[@]} servers still have kiz's agents:") they keep this kiz server's key and keep sending to its address."
  echo "On each, run this line once (it asks for your sudo password). It removes the agents, their key and settings:"
  for t in "${targets[@]}"; do
    echo "  On $t (log in with: ssh $(q "$t")):"
    echo "    $(cyan "$(remove_line "$t")")"
  done
  echo "To watch them from a new kiz server, on your PC run ./kiz scan <server> once it is installed, e.g. ./kiz scan $(q "${targets[0]}")"
elif ! $listed; then
  echo
  echo "$(yellow "The servers whose agents sent here were not listed:") on each, run this line once (it asks for your sudo password):"
  echo "  $(cyan "$(remove_line '<server>')")"
  fill_out "<server>" "the ssh name of each server (the name in ./kiz scan <server>)"
fi
if [[ -d "$agent_dir" ]]; then
  echo "kiz's agents on this server (./kiz install showed how to add them) stay. To remove them, run this once on this machine:"
  echo "  $(cyan "$(remove_line kiz-server)")"
fi
if [[ -e "$sysctl_conf" ]]; then
  echo "The kernel setting ./kiz install asked for (vm.max_map_count, for Wazuh's search engine) stays. To remove it:"
  echo "  $(cyan "sudo rm -f $(printf '%q' "$sysctl_conf")")"
fi

echo
kept=() pc=()
for f in .env .env.* config/kiz.toml; do [[ -e "$f" ]] && kept+=("$here/$f"); done
if [[ -e .kiz-server ]]; then pc+=("$here/.kiz-server"); fi
[[ -e "$cache" ]] && pc+=("$cache")
echo "$(yellow "Kept:") .env (passwords, notification URLs, the agents' key) and config/kiz.toml (your settings)."
if (( ${#pc[@]} )); then
  echo "$(yellow "Kept for ./kiz scan from this PC:") the name of kiz server, the AWS cost cache."
fi
if (( ${#kept[@]} + ${#pc[@]} )); then
  echo "To remove them too:"
  echo "  $(cyan "rm -rf$(printf ' %q' "${kept[@]}" ${pc[@]+"${pc[@]}"})")"
fi
echo "To remove kiz's folder as well:"
echo "  $(cyan "cd && rm -rf $(printf '%q' "$here")")"
