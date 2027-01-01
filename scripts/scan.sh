#!/usr/bin/env bash
# ./kiz scan — every server and AWS account on one line, and the command that fixes what is missing.
# The stored results are kiz-core's; the agents are what kiz server's Wazuh has registered. Both are
# asked on kiz server (scripts/on-server.sh: .kiz-server, else the dev EC2, else this machine).
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/lib/ui.sh
source scripts/lib/ui.sh

flags=()
if (( _KIZ_C1 )); then flags+=(--color); fi
if [[ "$(status_cmd)" == "./kiz server status" ]]; then flags+=(--from-pc); fi
# Wazuh did not answer: the list says so, rather than every server "has no agent"
if listed="$(scripts/on-server.sh ./kiz exec -T wazuh.manager /var/ossec/bin/agent_control -l 2>/dev/null)"; then
  # the agents that do not run kiz server's Wazuh version: each is changed on its server (docs/decisions.md,
  # 64.). No list (an error, or no answer): scan-status says the versions could not be checked
  outdated="$(scripts/on-server.sh ./kiz exec -T wazuh.manager /var/ossec/bin/agent_upgrade -l 2>/dev/null)" || outdated=""
  # the servers whose Zabbix agent sends to kiz server. No list: scan-status says it could not be checked
  zabbix="$(scripts/on-server.sh ./kiz core zabbix-hosts 2>/dev/null)" || zabbix=""
  # kiz's filter in the manager's Filebeat settings (compose/wazuh-manager/kiz-filebeat-drop.sh): without it the kiz
  # agents' lines reach Wazuh's search database too
  # grep's own answer, printed: docker exec also exits 1 when the manager does not run (checked 2026-11-17)
  said="$(scripts/on-server.sh ./kiz exec -T wazuh.manager sh -c \
    "grep -qF \"kiz: the kiz agent's lines stay out of the indexer\" /etc/filebeat/filebeat.yml; echo kiz-grep=\$?" 2>/dev/null)" || said=""
  case "$said" in kiz-grep=0) filebeat=ok ;; kiz-grep=1) filebeat=missing ;; *) filebeat=unknown ;; esac
  printf '%s\n%s\n%s\nkiz-filebeat: %s\n' "$listed" "$outdated" "$zabbix" "$filebeat" |
    scripts/on-server.sh ./kiz core scan-status ${flags[@]+"${flags[@]}"}
else
  scripts/on-server.sh ./kiz core scan-status --no-agents ${flags[@]+"${flags[@]}"} < /dev/null
fi
