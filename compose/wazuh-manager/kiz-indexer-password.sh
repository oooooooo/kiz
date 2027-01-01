#!/usr/bin/env bash
# kiz: run as root by the Wazuh manager's own start-up (the /entrypoint-scripts hook of 2-manager) on
# every start, after it has rewritten filebeat.yml from the image and before Wazuh and Filebeat start.
#
# The manager logs in to the indexer as admin (Filebeat, and Wazuh's indexer connector). kiz leaves
# INDEXER_PASSWORD empty, because the official start-up would put it in a sed argument (seen by ps) and in
# filebeat.yml in plain text. The value comes as a Compose secret instead (/run/secrets, root only, not
# in docker inspect) and goes into both keystores on stdin; filebeat.yml only refers to it.
set -euo pipefail
r="${KIZ_HOOK_ROOT:-}"   # tests run this against a stand-in file tree
secret="$r/run/secrets/kiz_wazuh_indexer_password"
yml="$r/etc/filebeat/filebeat.yml"
filebeat="$r/usr/share/filebeat/bin/filebeat"
paths=(-c /etc/filebeat/filebeat.yml -path.home /usr/share/filebeat -path.config /etc/filebeat -path.data /var/lib/filebeat)
keystore="$r/var/ossec/bin/wazuh-keystore"

[[ -s "$secret" ]] || { echo "kiz: the secret kiz_wazuh_indexer_password is missing: Filebeat cannot reach the indexer (run ./kiz update)" >&2; exit 1; }

[[ -e "$r/var/lib/filebeat/filebeat.keystore" ]] || "$filebeat" keystore create "${paths[@]}" < /dev/null
"$filebeat" keystore add KIZ_INDEXER_PASSWORD --stdin --force "${paths[@]}" < "$secret"

# shellcheck disable=SC2016  # ${KIZ_INDEXER_PASSWORD} is for Filebeat (it reads its keystore)
sed -i -e 's|^  #\{0,1\}password:.*|  password: '"'"'${KIZ_INDEXER_PASSWORD}'"'"'|' "$yml"
# shellcheck disable=SC2016
grep -qxF '  password: '"'"'${KIZ_INDEXER_PASSWORD}'"'"'' "$yml" ||
  { echo "kiz: $yml has no password line to point at the keystore: Filebeat cannot reach the indexer" >&2; exit 1; }

# The same way as the official start-up does it (echo: one line each), only with the value from the secret
echo admin | "$keystore" -f indexer -k username
{ cat "$secret"; echo; } | "$keystore" -f indexer -k password
echo "kiz: the indexer password is in Filebeat's and Wazuh's keystores" >&2
