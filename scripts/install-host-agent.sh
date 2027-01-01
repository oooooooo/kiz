#!/usr/bin/env bash
# ./kiz install, last step: the Wazuh agent on kiz server itself. Recommended.
# The Wazuh manager runs in a container and only sees the container. The agent on the host sees
# SSH logins, sudo and changes to /etc and the kiz folder (.env).
# Installing it needs root, and kiz never runs sudo: this prints why it is recommended and the
# command for the user to run.
#   scripts/install-host-agent.sh --line   the command alone
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/lib/ui.sh
source scripts/lib/ui.sh

: "${WAZUH_VERSION:?WAZUH_VERSION is not set (from versions.env)}"

# its key goes through the pipe, not an argument or the screen: ./kiz agent-key refuses a terminal, and the
# setup reads a pipe instead of asking (scripts/wazuh-agent-setup.sh)
# The kiz agent and Betterleaks' settings are read in the kiz folder when the line runs (the line on a target
# carries them); Betterleaks' pinned hashes come from versions.env.
pins=""
for v in WAZUH_REPO_KEY_FPR BETTERLEAKS_VERSION BETTERLEAKS_SHA256_LINUX_X64 BETTERLEAKS_SHA256_LINUX_ARM64; do
  val="$(sed -n "s/^$v=//p" versions.env)"
  [[ -n "$val" ]] || { echo "$v is missing from versions.env, so kiz cannot make the line that sets up kiz server's own agents." >&2; exit 1; }
  # what scripts/wazuh-agent-setup.sh takes (kiz_agent_inputs_ok): any other value, and the line would be refused there
  want='^[0-9a-f]{64}$'
  [[ "$v" == BETTERLEAKS_VERSION ]] && want='^[0-9]+\.[0-9]+\.[0-9]+$'
  [[ "$v" == WAZUH_REPO_KEY_FPR ]] && want='^[0-9A-F]{40}$'
  [[ "$val" =~ $want ]] || { echo "$v in versions.env is $val, not a version (1.9.0), a sha256 (64 hex) or a key's fingerprint (40 hex, upper case), so kiz cannot make the line that sets up kiz server's own agents." >&2; exit 1; }
  pins+=" $v=$val"
done
# the files config/kiz.toml skips (kiz-core reads it); without them the line still works: it skips .env only
# shellcheck source=scripts/lib/secrets-skip.sh
source scripts/lib/secrets-skip.sh
if ! answer="$(./kiz core secrets-skip 2>/dev/null)" || ! skip="$(secrets_skip_list "$answer")"; then
  skip=""
  echo "kiz could not get the files to skip from kiz-core (config/kiz.toml [secrets] skip), so the line below has kiz server skip only .env. (kiz-core does not run, or runs a kiz older than this folder: ./kiz update, which shows the line with them)" >&2
fi
pins+=" KIZ_SECRETS_SKIP=$skip"
# shellcheck disable=SC2016  # $(...) runs when the user runs the line
files=' KIZ_AGENT_GZ="$(gzip -9nc scripts/kiz-agent | base64 -w0)" KIZ_BL_CONFIG_GZ="$(gzip -9nc config/betterleaks.toml | base64 -w0)"'
setup="cd $(printf '%q' "$PWD") && ./kiz agent-key --print wazuh kiz-server | sudo env WAZUH_VERSION=$WAZUH_VERSION WAZUH_MANAGER=127.0.0.1 WAZUH_AGENT_NAME=kiz-server KIZ_WATCH=$(printf '%q' "$PWD")$pins$files bash scripts/wazuh-agent-setup.sh"
# --line: the command alone (./kiz update, when kiz server's own agent needs it again)
if [[ "${1:-}" == --line ]]; then printf '%s\n' "$setup"; exit 0; fi

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "    skipped (not Linux: a development machine)"
  exit 0
fi
cat <<EOF
    $(yellow "Recommended:") watch this server for intrusions too $(dim "(it holds what reaches every server kiz watches)").
    Run on kiz server: $(cyan "$setup")
EOF
