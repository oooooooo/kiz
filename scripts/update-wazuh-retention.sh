#!/usr/bin/env bash
# Part of ./kiz install and ./kiz update: the Wazuh indexer keeps Wazuh's dated indices (alerts,
# archives, monitoring, statistics) searchable for KIZ_WAZUH_SEARCH_DAYS (.env, default 90) days, then
# deletes them (an ISM policy). The compressed daily alert files are kept a year by the wazuh-retention
# service (docs/decisions.md, 13.).
#
# The indexer is asked from inside its own container with its admin certificate, which never leaves it.
# A policy with kiz's name that kiz did not make (no "Managed by kiz") is left alone.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/lib/ui.sh
. scripts/lib/ui.sh
# shellcheck source=scripts/lib/env.sh
. scripts/lib/env.sh

POLICY=kiz-wazuh-retention
PATTERNS="wazuh-alerts-*,wazuh-archives-*,wazuh-monitoring-*,wazuh-statistics-*"
CERTS=/usr/share/wazuh-indexer/config/certs
MARK="Managed by kiz"

days="$(env_get KIZ_WAZUH_SEARCH_DAYS 90)"
[[ "$days" =~ ^[1-9][0-9]*$ ]] || die "KIZ_WAZUH_SEARCH_DAYS in .env must be a whole number of days (1 or more), not '$days'"

# indexer METHOD PATH [BODY]: sets $status and $body. The certificate names the host wazuh.indexer.
status="" body=""
indexer() {
  local out
  out="$(printf '%s' "${3:-}" | ./kiz exec -T wazuh.indexer curl -sS --max-time 10 --resolve wazuh.indexer:9200:127.0.0.1 \
    --cacert "$CERTS/root-ca.pem" --cert "$CERTS/admin.pem" --key "$CERTS/admin-key.pem" \
    -H 'Content-Type: application/json' -X "$1" --data-binary @- -w '\n%{http_code}' \
    "https://wazuh.indexer:9200$2")" || { status=000; body="$out"; return 0; }
  status="${out##*$'\n'}"
  body="${out%$'\n'*}"
}
need() {  # need <what> <status...>: stop unless the last answer had one of the statuses
  local what="$1" s; shift
  for s in "$@"; do [[ "$status" == "$s" ]] && return 0; done
  die "Wazuh indexer: $what failed (HTTP $status): $(printf '%s' "$body" | head -c 300)"
}
json() { python3 -c "import json, sys; d = json.load(sys.stdin); $1" <<< "$body"; }
# ISM answers HTTP 200 even when some indices failed: stop unless every failure's reason has $1 in it
no_failures() {
  local bad
  bad="$(python3 -c '
import json, sys
d, allowed = json.load(sys.stdin), sys.argv[1]
bad = ["%s: %s" % (f.get("index_name"), f.get("reason")) for f in d.get("failed_indices") or []
       if not (allowed and allowed in (f.get("reason") or ""))]
print("; ".join(bad))' "${2:-}" <<< "$body")"
  [[ -z "$bad" ]] || die "Wazuh indexer: $1 failed for some indices: $bad"
}

# The indexer takes a while after a (re)start
waited=0
until indexer GET / && [[ "$status" == 200 ]]; do
  (( waited < ${KIZ_WAIT_SECONDS:-180} )) ||
    die_cmd "Wazuh indexer did not answer for ${KIZ_WAIT_SECONDS:-180} seconds (HTTP $status). Look at its log:" "./kiz logs wazuh.indexer"
  sleep 5; waited=$((waited + 5))
done

policy="$(python3 - "$days" "$PATTERNS" "$MARK" <<'EOF'
import json, sys
days, patterns, mark = sys.argv[1], sys.argv[2].split(","), sys.argv[3]
print(json.dumps({"policy": {
    "description": f"{mark}: Wazuh's dated indices are searchable for {days} days, then deleted (./kiz update)",
    "default_state": "search",
    "states": [
        {"name": "search", "actions": [],
         "transitions": [{"state_name": "delete", "conditions": {"min_index_age": f"{days}d"}}]},
        {"name": "delete", "actions": [{"delete": {}}], "transitions": []},
    ],
    "ism_template": [{"index_patterns": patterns, "priority": 100}],
}}))
EOF
)"

indexer GET "/_plugins/_ism/policies/$POLICY"
if [[ "$status" == 404 ]]; then
  indexer PUT "/_plugins/_ism/policies/$POLICY" "$policy"
  need "creating the $days-day policy" 200 201
else
  need "reading the policy $POLICY" 200
  if [[ "$(json 'print(d["policy"].get("description", ""))')" != *"$MARK"* ]]; then
    warn "Wazuh indexer: a policy named $POLICY that was not made by kiz exists; it is left as it is (alerts are not deleted after $days days)"
    exit 0
  fi
  now="$(json 'print(d["policy"]["states"][0]["transitions"][0]["conditions"]["min_index_age"])')"
  if [[ "$now" != "${days}d" ]]; then
    seq="$(json 'print(d["_seq_no"])')" term="$(json 'print(d["_primary_term"])')"
    indexer PUT "/_plugins/_ism/policies/$POLICY?if_seq_no=$seq&if_primary_term=$term" "$policy"
    need "changing the policy to $days days" 200 201
  fi
fi

# Indices under an older version of kiz's policy keep using it until they are moved to the current one.
# Checked on every run, so a run that stopped half way (policy changed, indices not moved) is finished.
indexer GET "/_plugins/_ism/policies/$POLICY"
need "reading the policy $POLICY" 200
seq="$(json 'print(d["_seq_no"])')"
indexer GET "/_plugins/_ism/explain/$PATTERNS"
# no Wazuh index yet (a new kiz server): the indexer answers 400 "no documents to get", not an empty list
if [[ "$status" == 400 && "$body" == *"no documents to get"* ]]; then status=200 body='{}'; fi
need "listing the indices under $POLICY" 200
# comma-separated names, in pieces short enough for a request line (OpenSearch refuses lines over 4 KB)
stale="$(python3 -c '
import json, sys
d, policy, seq = json.load(sys.stdin), sys.argv[1], int(sys.argv[2])
names = sorted(k for k, v in d.items() if isinstance(v, dict) and v.get("policy_id", v.get(
    "index.plugins.index_state_management.policy_id")) == policy and v.get("policy_seq_no", seq) != seq)
piece = []
for n in names:
    if piece and len(",".join(piece + [n])) > 3000:
        print(",".join(piece)); piece = []
    piece.append(n)
if piece:
    print(",".join(piece))' "$POLICY" "$seq" <<< "$body")"
while IFS= read -r names; do
  [[ -n "$names" ]] || continue
  indexer POST "/_plugins/_ism/change_policy/$names" "{\"policy_id\": \"$POLICY\"}"
  need "moving indices to the current policy" 200
  no_failures "moving indices to the current policy"
done <<< "$stale"

# Indices made before the policy (new ones get it from ism_template). Indices under another policy
# are left as they are (the answer lists them as failures; that is expected).
indexer POST "/_plugins/_ism/add/$PATTERNS" "{\"policy_id\": \"$POLICY\"}"
need "applying the policy to the existing indices" 200
no_failures "applying the policy to the existing indices" "already has a policy"
say "Wazuh alerts stay searchable for $days days (the daily files are kept for a year)"
