#!/usr/bin/env bash
# ./kiz update --dry-run (scripts/update.sh): compare versions.env with the newest stable releases of every part.
#   exit 10 when newer releases exist or a pinned tag points to another image now, 1 when one could not be checked
#   (the others are still reported); --notify also sends the report to channels routed for "maintenance" (of the
#   moved tags, Trivy's only: official images are often built again under one tag, and a daily notice of each would
#   be noise nobody acts on);
#   --dev (./dev outdated) also checks the developers' tools (zizmor, Bandit), which kiz server does not use.
# Only stable releases are suggested (no rc / beta / alpha). Every entry of versions.env must be checked here:
# one that is not is named as "could not check", so a new entry cannot be left out without anyone noticing.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=SCRIPTDIR/../versions.env
source versions.env
# shellcheck source=scripts/lib/docker-hub.sh
source scripts/lib/docker-hub.sh
# shellcheck source=scripts/lib/wazuh-docker.sh
source scripts/lib/wazuh-docker.sh

notify=false dev=false
for arg in "$@"; do
  case "$arg" in
    --notify) notify=true ;;
    --dev) dev=true ;;
    *) echo "usage: update-dry-run.sh [--notify] [--dev]" >&2; exit 2 ;;
  esac
done

# newest <regex with one capture group for the version>: the highest version among the names on stdin (one per line)
newest() {
  python3 -I -c '
import re, sys
pat = re.compile(sys.argv[1])
vers = [m.group(1) for line in sys.stdin if (m := pat.fullmatch(line.strip()))]
key = lambda v: tuple(int(x) for x in v.split("."))
print(max(vers, key=key) if vers else "")
' "$1"
}

hub() {  # hub <repo> <regex> [name filter]: Docker Hub
  # name=: only tags containing it. Without it a repository with many tags (python) can push the wanted
  # ones out of the 100 newest, and the check would fail (or miss a version).
  # Not following "next": trivy, zabbix, python, caddy and cloudflared always have one, so stopping there
  # would leave them never checked, and Docker Hub refuses pages after the 10th (403). Sorted by last_updated,
  # the newest release is on the first page unless 100 older matching tags are pushed again after it.
  local json
  json="$(curl -fsSL --max-time 20 "https://hub.docker.com/v2/repositories/$1/tags?page_size=100&ordering=last_updated${3:+&name=$3}")" || return 0
  python3 -I -c 'import json, sys; print("\n".join(t["name"] for t in json.load(sys.stdin)["results"]))' <<<"$json" | newest "$2"
}

ghcr() {  # ghcr <repo> <regex>: GitHub's registry (an anonymous token is enough for public images)
  local token json
  token="$(curl -fsSL --max-time 20 "https://ghcr.io/token?scope=repository:$1:pull" |
    python3 -I -c 'import json, sys; print(json.load(sys.stdin)["token"])')" || return 0
  # --suppress-connect-headers: behind https_proxy, -i also prints the proxy's answer to CONNECT first
  json="$(curl -fsSi --suppress-connect-headers --max-time 20 -H "Authorization: Bearer $token" "https://ghcr.io/v2/$1/tags/list?n=10000")" || return 0
  # A "Link" header means more pages: the tags are in name order, so the newest may be on one not read (not checked)
  python3 -I -c '
import json, re, sys
head, _, body = sys.stdin.read().replace("\r\n", "\n").partition("\n\n")
if re.search(r"^link:", head, re.I | re.M):
    sys.exit("ghcr.io: more tags than one page")
print("\n".join(json.loads(body)["tags"]))' <<<"$json" | newest "$2"
}

pypi() {  # pypi <package>: the newest release that is not yanked
  local json
  json="$(curl -fsSL --max-time 20 "https://pypi.org/pypi/$1/json")" || return 0
  python3 -I -c '
import json, sys
print("\n".join(v for v, files in json.load(sys.stdin)["releases"].items() if files and not all(f.get("yanked") for f in files)))
' <<<"$json" | newest '([0-9]+\.[0-9]+\.[0-9]+)'
}

digest() {  # digest <registry host> <repo> <tag>: the digest the tag points to now (anonymous, read only)
  curl -fsSIL --max-time 20 \
    -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json' \
    "https://$1/v2/$2/manifests/$3" | tr -d '\r' | sed -n 's/^[Dd]ocker-[Cc]ontent-[Dd]igest: *\(sha256:[0-9a-f]\{64\}\)$/\1/p' | tail -n1
}

report=()
moved=()   # pinned tags that point to another image now: not a newer release, said apart
failed=()
checked=()
check() {  # check <versions.env key> <current> <latest> [what else changes with it]
  checked+=("$1")
  if [[ -z "$2" || -z "$3" ]]; then   # no current one: the key is missing from versions.env
    failed+=("$1")
    return
  fi
  if [[ "$3" != "$2" && "$(printf '%s\n%s\n' "$2" "$3" | sort -V | tail -n1)" == "$3" ]]; then
    report+=("$1: $2 -> $3${4:+ ($4)}")
  fi
}
check_digest() {  # check_digest <versions.env key> <pinned digest> <digest of the tag now> <tag>
  checked+=("$1")
  if [[ -z "$3" ]]; then
    failed+=("$1")
    return
  fi
  if [[ "$3" != "$2" ]]; then
    report+=("$1: ${2:0:19} -> ${3:0:19} (\"$4\" now; pick a digest at least two weeks old)")
  fi
}

# moved <versions.env key>: report when the tag the key pins now points to another image (pushed again, or tampered
# with: a tampered Trivy 0.69.4-0.69.6 came this way). A lookup that fails is named once.
moved() {
  local key="$1" value="${!1:-}" ref now
  ref="${value%@*}"
  now="$(docker_hub_digest "$ref")"
  if [[ -z "$now" ]]; then
    [[ " ${failed[*]-} " == *" $key "* ]] || failed+=("$key")
  elif [[ "$now" != "${value#*@}" ]]; then
    moved+=("$key: tag ${ref##*:} now points to another image (${value#*@} -> ${now:0:19}…): keep the pinned digest. Official images are often built again under the same tag; take a new digest only with the next version, at least two weeks old (a tampered Trivy 0.69.4-0.69.6 came by a moved tag)")
  fi
  [[ " ${checked[*]-} " == *" $key "* ]] || checked+=("$key")
}
tag_of() { local v="${!1:-}"; v="${v%@*}"; [[ "$v" != *:* ]] || printf '%s' "${v##*:}"; }   # none when the key is missing

# ./kiz starts nothing when a Zabbix or Wazuh image's tag is not its version: they change together
check WAZUH_VERSION       "$WAZUH_VERSION"       "$(hub wazuh/wazuh-manager '([0-9]+\.[0-9]+\.[0-9]+)')" \
  "and WAZUH_MANAGER_IMAGE, WAZUH_INDEXER_IMAGE, WAZUH_DASHBOARD_IMAGE: the new tag and its digest; WAZUH_DOCKER_COMMIT: wazuh-docker's commit of the new tag"
checked+=(WAZUH_DOCKER_COMMIT)   # it follows WAZUH_VERSION: ./kiz update checks the tag against it
check ZABBIX_VERSION      "$ZABBIX_VERSION"      "$(hub zabbix/zabbix-server-pgsql 'ubuntu-([0-9]+\.[0-9]+\.[0-9]+)' ubuntu-)" \
  "and ZABBIX_SERVER_IMAGE, ZABBIX_WEB_IMAGE, ZABBIX_AGENT_IMAGE: the new tag and its digest"
# their images follow WAZUH_VERSION and ZABBIX_VERSION (./kiz checks that): only whether each tag moved
for key in WAZUH_MANAGER_IMAGE WAZUH_INDEXER_IMAGE WAZUH_DASHBOARD_IMAGE ZABBIX_SERVER_IMAGE ZABBIX_WEB_IMAGE ZABBIX_AGENT_IMAGE; do
  moved "$key"
done
check POSTGRES_IMAGE      "$(tag_of POSTGRES_IMAGE)" "$(hub library/postgres '(18\.[0-9]+)' 18.)" "the new tag and its digest"
moved POSTGRES_IMAGE
py_tag="$(tag_of PYTHON_IMAGE)"
check PYTHON_IMAGE        "${py_tag%-slim-trixie}" "$(hub library/python '(3\.14\.[0-9]+)-slim-trixie' 3.14.)" "the new tag and its digest"
moved PYTHON_IMAGE
trivy_tag="${TRIVY_IMAGE%@*}"
check TRIVY_IMAGE         "${trivy_tag#*:}"      "$(hub aquasec/trivy '([0-9]+\.[0-9]+\.[0-9]+)')"
moved TRIVY_IMAGE
caddy_tag="$(tag_of CADDY_IMAGE)"
check CADDY_IMAGE         "${caddy_tag%-alpine}" "$(hub library/caddy '([0-9]+\.[0-9]+\.[0-9]+)-alpine' -alpine)" "the new tag and its digest"
moved CADDY_IMAGE
check CLOUDFLARED_IMAGE   "$(tag_of CLOUDFLARED_IMAGE)" "$(hub cloudflare/cloudflared '([0-9]{4}\.[0-9]+\.[0-9]+)')" "the new tag and its digest"
moved CLOUDFLARED_IMAGE
# the new monitoring: VictoriaMetrics and vmalert are released together under one version (./kiz checks their tags
# against it), and so is vmalert-tool, which tests the rules (./dev test)
vm_now="$(hub victoriametrics/victoria-metrics 'v([0-9]+\.[0-9]+\.[0-9]+)')"
check VICTORIAMETRICS_VERSION "$VICTORIAMETRICS_VERSION" "${vm_now:+v$vm_now}" \
  "and VICTORIAMETRICS_IMAGE, VMALERT_IMAGE, VMALERT_TOOL_IMAGE: the new tag and its digest; run ./dev test (the rules' tests)"
for key in VICTORIAMETRICS_IMAGE VMALERT_IMAGE VMALERT_TOOL_IMAGE; do
  moved "$key"
done
check ALERTMANAGER_IMAGE  "$(tag_of ALERTMANAGER_IMAGE)" "$(am=$(hub prom/alertmanager 'v([0-9]+\.[0-9]+\.[0-9]+)'); echo "${am:+v$am}")" "the new tag and its digest"
moved ALERTMANAGER_IMAGE
check OTELCOL_IMAGE       "$(tag_of OTELCOL_IMAGE)" "$(hub otel/opentelemetry-collector '([0-9]+\.[0-9]+\.[0-9]+)')" "the new tag and its digest"
moved OTELCOL_IMAGE
# kiz's CA for the targets' certificates, and the step CLI that stands in for a target in ./dev test
check STEP_CA_IMAGE       "$(tag_of STEP_CA_IMAGE)" "$(hub smallstep/step-ca '([0-9]+\.[0-9]+\.[0-9]+)')" "the new tag and its digest"
moved STEP_CA_IMAGE
check STEP_CLI_IMAGE      "$(tag_of STEP_CLI_IMAGE)" "$(hub smallstep/step-cli '([0-9]+\.[0-9]+\.[0-9]+)')" "the new tag and its digest"
moved STEP_CLI_IMAGE
check BETTERLEAKS_VERSION "$BETTERLEAKS_VERSION" "$(ghcr betterleaks/betterleaks 'v([0-9]+\.[0-9]+\.[0-9]+)')" \
  "and BETTERLEAKS_IMAGE: the new tag and its digest; BETTERLEAKS_SHA256_*: the new release's hashes"
# BETTERLEAKS_IMAGE: its tag is BETTERLEAKS_VERSION's, checked above; a moved tag on ghcr.io is not looked up (TODO.md).
# A value the scans refuse (no digest, another tag) is named as not checked.
bl_digest="${BETTERLEAKS_IMAGE:-}"; bl_digest="${bl_digest#ghcr.io/betterleaks/betterleaks:v"${BETTERLEAKS_VERSION:-}"@sha256:}"
if [[ -n "${BETTERLEAKS_VERSION:-}" && "$bl_digest" =~ ^[0-9a-f]{64}$ ]]; then checked+=(BETTERLEAKS_IMAGE); else failed+=(BETTERLEAKS_IMAGE); fi
# distroless has no version tags: versions.env pins a digest of "latest"
check_digest DISTROLESS_IMAGE "${DISTROLESS_IMAGE#*@}" "$(digest gcr.io distroless/cc-debian13 latest)" latest
# Wazuh's certificate generator, pinned by digest: the digest its tag points to now (Docker Hub)
gen_pin="$(wazuh_certs_generator_pin versions.env)"   # as ./kiz install reads it; none: named as not checked
gen_tag="${gen_pin%@*}"
check_digest WAZUH_CERTS_GENERATOR_IMAGE "${gen_pin#*@}" "$(docker_hub_digest "$gen_tag")" "${gen_tag##*:}"
# Wazuh's certificate tool: Wazuh replaces it in place, and ./kiz install runs no other than the one pinned
certs_tool_url="https://packages.wazuh.com/${WAZUH_VERSION%.*}/wazuh-certs-tool.sh"
checked+=(WAZUH_CERTS_TOOL_SHA256)
# the bytes as served (a $(curl) would drop its last newlines); pipefail: a failed download is no hash
certs_tool_now="$(set -o pipefail; curl -fsSL --proto =https --max-time 60 "$certs_tool_url" |
  { sha256sum 2>/dev/null || shasum -a 256; } | cut -c1-64)" || certs_tool_now=""
if [[ ! "$certs_tool_now" =~ ^[0-9a-f]{64}$ ]]; then
  failed+=(WAZUH_CERTS_TOOL_SHA256)
elif [[ "$certs_tool_now" != "$WAZUH_CERTS_TOOL_SHA256" ]]; then
  report+=("WAZUH_CERTS_TOOL_SHA256: ${WAZUH_CERTS_TOOL_SHA256:0:12} -> ${certs_tool_now:0:12} ($certs_tool_url changed: read what changed before pinning it; a new install stops until then)")
fi
if $dev; then
  check ZIZMOR_VERSION    "$ZIZMOR_VERSION"      "$(pypi zizmor)"
  check BANDIT_VERSION    "$BANDIT_VERSION"      "$(pypi bandit)"
  check GIT_FILTER_REPO_VERSION "$GIT_FILTER_REPO_VERSION" "$(pypi git-filter-repo)"
else
  checked+=(ZIZMOR_VERSION BANDIT_VERSION GIT_FILTER_REPO_VERSION)   # the developers' tools: ./dev outdated
fi

# An entry of versions.env that nothing above checks
keys="$(sed -n 's/^\([A-Z_][A-Z0-9_]*\)=.*/\1/p' versions.env)"
for key in $keys; do
  [[ " ${checked[*]} " == *" $key "* ]] || failed+=("$key")
done

# What could be checked is reported even when another part could not be (one bad lookup hides nothing).
if (( ${#report[@]} == 0 && ${#moved[@]} == 0 && ${#failed[@]} == 0 )); then
  echo "  none: kiz uses the newest stable releases"
  exit 0
fi
if (( ${#report[@]} > 0 )); then printf '  %s\n' "${report[@]}"; fi
if (( ${#moved[@]} > 0 )); then
  echo "Pinned tags that now point to another image (kiz server keeps running the pinned one):"
  printf '  %s\n' "${moved[@]}"
fi
if (( ${#failed[@]} > 0 )); then
  echo "Could not check: ${failed[*]} (registry unreachable, tag format changed, or not checked by scripts/update-dry-run.sh)" >&2
fi
notice=(${report[@]+"${report[@]}"})
for line in ${moved[@]+"${moved[@]}"}; do [[ "$line" != TRIVY_IMAGE:* ]] || notice+=("$line"); done
if $notify && (( ${#notice[@]} > 0 )); then
  ./kiz core send --severity info --category maintenance \
    --title "kiz: newer releases than kiz uses, or Trivy's pinned tag moved" \
    --message "$(printf '%s\n' "${notice[@]}")" || true
fi
if (( ${#failed[@]} > 0 )); then exit 1; fi
exit 10
