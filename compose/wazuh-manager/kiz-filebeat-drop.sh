#!/usr/bin/env bash
# kiz: run as root by the Wazuh manager's own start-up (the /entrypoint-scripts hook of 2-manager) on every start,
# after it has rewritten filebeat.yml from the image and before Filebeat starts.
#
# The kiz agent's lines (rule 100500, compose/wazuh-manager/kiz_rules.xml) stay in alerts.json, where wazuh-forward
# reads them, and out of the indexer (docs/decisions.md, 13.). Filebeat's message is the alert as alerts.json has it.
# Matched at its start, which Wazuh writes (timestamp, then the rule): what a target sends is under data, later, and
# could hold "groups":["kiz_agent"] itself, which would hide a forged line (rule 100501) from the indexer.
#
# Settings of another shape (a new Wazuh version) are left as they are and the manager starts: Wazuh's intrusion
# detection matters more than the indexer's size. ./kiz update and ./kiz scan then say the lines reach the indexer.
set -uo pipefail
r="${KIZ_HOOK_ROOT:-}"   # tests run this against a stand-in file tree
yml="$r/etc/filebeat/filebeat.yml"

if ! grep -qx '  - module: wazuh' "$yml" 2>/dev/null || grep -q '^processors:' "$yml"; then
  echo "kiz: $yml is not of the shape kiz knows (no wazuh module, or processors of its own): it was left as it is, and the kiz agent's lines reach the indexer" >&2
  exit 0
fi
# the whole new file beside the old one, then renamed over it: a full disk halfway leaves the old one whole
tmp="$yml.kiz.$$"
if { cat "$yml" && cat <<'YML'

# kiz: the kiz agent's lines stay out of the indexer (compose/wazuh-manager/kiz-filebeat-drop.sh)
processors:
  - drop_event:
      when:
        regexp:
          message: '^\{"timestamp":"[^"]*","rule":\{"level":3,"description":"kiz: a line from the kiz agent","id":"100500",'
YML
} > "$tmp" && chmod --reference="$yml" "$tmp" && { chown --reference="$yml" "$tmp" 2>/dev/null || true; } &&
   mv -f "$tmp" "$yml"; then
  exit 0
fi
rm -f "$tmp"
echo "kiz: could not add kiz's filter to $yml (it was left as it was): the kiz agent's lines reach the indexer" >&2
exit 0
