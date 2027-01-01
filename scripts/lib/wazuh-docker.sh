# shellcheck shell=bash
# Wazuh's official Docker files (vendor/wazuh-docker, fetched by ./kiz install) at the version versions.env pins.
# Sourced by scripts/update.sh after scripts/lib/ui.sh, and by scripts/install-certs.sh.
#
# vendor/wazuh-docker/.kiz-version is the version kiz last started (written just before the start). A new
# WAZUH_VERSION is checked out in place: git leaves the files it does not track as they are, among them the
# certificates (some owned by Wazuh's uid 999, mode 400: kiz server's user cannot even read them to copy them).
# Only the commit versions.env pins (WAZUH_DOCKER_COMMIT) is taken: Wazuh's compose file runs as it is (its mounts,
# its privileges), so a tag moved to another commit must not reach kiz server.

WAZUH_DOCKER=vendor/wazuh-docker
WAZUH_DOCKER_URL=https://github.com/wazuh/wazuh-docker

# version_older <a> <b>: a is an older version than b (4.9.0 is older than 4.14.9)
version_older() {
  [[ "$1" != "$2" && "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n 1)" == "$1" ]]
}

# The services and volumes a compose file names ("services wazuh.manager", "volumes wazuh_etc")
wazuh_compose_names() {
  awk '/^[^[:space:]#]/ { sec = $1 }
       (sec == "services:" || sec == "volumes:") && /^  [^[:space:]#][^:]*:/ {
         name = $1; sub(/:$/, "", name); s = sec; sub(/:$/, "", s); print s " " name }' | sort -u
}

# wazuh_docker_names <rev>: the names of that version's compose file; fails when there are none to read
wazuh_docker_names() {
  local text names
  text="$(git -C "$WAZUH_DOCKER" show "$1:single-node/docker-compose.yml")" || return 1
  names="$(wazuh_compose_names <<< "$text")"
  [[ "$names" == *"services "* ]] || return 1
  printf '%s\n' "$names"
}

# wazuh_docker_changes: Wazuh's own files changed on this machine, staged or not ("  <path>" lines, quoted to paste)
wazuh_docker_changes() {
  local entry status path out="" list
  list="$(git -C "$WAZUH_DOCKER" status --porcelain -z --untracked-files=no | tr '\0' '\n')" || return 1
  local renamed=""
  while IFS= read -r entry; do
    [[ -n "$entry" ]] || continue
    if [[ -n "$renamed" ]]; then out+="  $(printf '%q' "$entry")"$'\n'; renamed=""; continue; fi   # its old name
    status="${entry:0:2}" path="${entry:3}"
    out+="  $(printf '%q' "$path")"$'\n'
    [[ "$status" != R* && "$status" != C* ]] || renamed=1
  done <<< "$list"
  printf '%s' "$out"
}

wazuh_docker_fix() {
  echo "If versions.env was changed on this machine, put kiz's back (git checkout -- versions.env); a kiz of a newer Wazuh comes with ./kiz update."
}

# wazuh_docker_take <version>: make vendor/wazuh-docker hold Wazuh's files of <version>. Sets WAZUH_DOCKER_CHANGED=1
# when kiz has not started that version yet (the certificates step then runs: a new version may need more of them).
wazuh_docker_take() {
  local want="$1" wd="$WAZUH_DOCKER" started head mark changes commit got gone old new clash
  # shellcheck disable=SC2034  # read by update.sh
  WAZUH_DOCKER_CHANGED=""
  [[ "$want" =~ ^[0-9]+(\.[0-9]+)+$ ]] ||
    die "WAZUH_VERSION in versions.env is '${want}', not a version such as 4.14.10, so kiz started nothing. $(wazuh_docker_fix)"
  started="$(cat "$wd/.kiz-version" 2>/dev/null || true)"
  head="$(git -C "$wd" describe --tags --exact-match 2>/dev/null || true)"
  mark="$(cat "$wd/.kiz-upgrading" 2>/dev/null || true)"
  if [[ -z "$started" && "$head" == v* ]] &&
     changes="$(git -C "$wd" status --porcelain --untracked-files=no 2>/dev/null)" && [[ -z "$changes" ]]; then
    started="${head#v}"   # an install from before .kiz-version, or whose write failed: its clean tag says
  fi
  [[ -n "$started" ]] ||
    die "kiz cannot tell which version of Wazuh's files vendor/wazuh-docker holds (no .kiz-version, and not a clean checkout of a tag), so kiz started nothing. Put Wazuh's own files back (git -C vendor/wazuh-docker status names them), then run ./kiz update again."
  if version_older "$want" "$started"; then
    die "versions.env pins Wazuh $want, which is older than $started, the version kiz server already ran. Wazuh's indexer cannot read the data a newer version wrote, so kiz started nothing. $(wazuh_docker_fix)"
  fi
  # shellcheck disable=SC2034  # read by update.sh
  [[ "$started" == "$want" ]] || WAZUH_DOCKER_CHANGED=1   # also when an earlier run checked it out and stopped
  [[ "$mark" == "$want" ]] || mark=""   # a mark of another version is not this checkout's: it forces nothing
  if [[ -z "$mark" ]] && { [[ "$head" == "v$want" ]] || { [[ ! -d "$wd/.git" ]] && [[ "$started" == "$want" ]]; }; }; then
    return 0   # these files already
  fi
  [[ -d "$wd/.git" ]] || die "vendor/wazuh-docker is not Wazuh's git checkout, so kiz cannot take Wazuh $want's files into it."
  if [[ -z "$mark" ]]; then   # a checkout kiz did not start: only Wazuh's own files, as fetched
    changes="$(wazuh_docker_changes)" ||
      die "git could not read vendor/wazuh-docker (see above), so kiz cannot take Wazuh $want's files."
    if [[ -n "$changes" ]]; then
      die "Wazuh's own files in vendor/wazuh-docker were changed on this machine, so kiz cannot take Wazuh $want's files (it would overwrite them):
$changes
To put Wazuh's own files back (what was changed in them is lost; the certificates and the files git does not track stay), run this on kiz server, then run ./kiz update again:
  git -C vendor/wazuh-docker reset --hard HEAD"
    fi
  fi
  commit="$(sed -n 's/^WAZUH_DOCKER_COMMIT=//p' versions.env | tail -n 1)"
  [[ "$commit" =~ ^[0-9a-f]{40}$ ]] ||
    die "WAZUH_DOCKER_COMMIT in versions.env is '${commit}', not the 40-letter commit of wazuh-docker's v$want, so kiz started nothing. $(wazuh_docker_fix)"
  say "Wazuh $started -> $want: taking Wazuh's own files of $want"
  if ! git -C "$wd" fetch --quiet --depth 1 --no-tags "$WAZUH_DOCKER_URL" "+refs/tags/v$want:refs/tags/v$want"; then
    die_cmd "could not fetch wazuh-docker v$want (see above); nothing was changed. When it can be reached, run again:" "./kiz update"
  fi
  got="$(git -C "$wd" rev-parse --verify --quiet "refs/tags/v$want^{commit}")" || got=""
  if [[ "$got" != "$commit" ]]; then
    die "wazuh-docker's tag v$want is on commit ${got:-?}, not on $commit (WAZUH_DOCKER_COMMIT in versions.env): the tag was moved, or versions.env is wrong. kiz takes only the commit it pinned, so it changed nothing. This is for kiz's developers: check which commit Wazuh released."
  fi
  # --remove-orphans would drop a container whose service is gone, and a renamed volume starts empty
  if ! old="$(wazuh_docker_names HEAD)" || ! new="$(wazuh_docker_names "$commit")"; then
    die "kiz could not read the services and volumes of Wazuh's compose file (of $started or of $want), so it changed nothing. This is for kiz's developers: kiz does not know this layout of Wazuh's file."
  fi
  gone="$(comm -23 <(printf '%s\n' "$old") <(printf '%s\n' "$new"))"
  if [[ -n "$gone" ]]; then
    die "Wazuh $want's compose file no longer has $(tr '\n' ',' <<< "$gone" | sed 's/,$//; s/,/, /g'), which Wazuh $started's has: kiz would start Wazuh without that data, so it started nothing and changed nothing. This is for kiz's developers: Wazuh's upgrade notes say how that data moves."
  fi
  if [[ -n "$mark" ]]; then
    # a checkout of kiz's cut off halfway: forced, but never over a file git does not track (a user's)
    clash="$(comm -12 <(git -C "$wd" ls-tree -r --name-only "$commit" | sort) \
                      <(git -C "$wd" ls-files --others --exclude-standard | sort))"
    [[ -z "$clash" ]] ||
      die "Wazuh $want has its own file where vendor/wazuh-docker has one git does not track: $(tr '\n' ' ' <<< "$clash")So kiz did not overwrite it. Move it out of vendor/wazuh-docker, then run ./kiz update again."
  fi
  printf '%s\n' "$want" > "$wd/.kiz-upgrading"   # a checkout cut off halfway is kiz's: the next run forces it
  local force=()
  [[ -z "$mark" ]] || force=(-f)
  if ! git -C "$wd" -c advice.detachedHead=false checkout -q "${force[@]}" "$commit"; then
    rm -f "$wd/.kiz-upgrading"   # git refused before writing anything (a file of the user's in the way)
    die "git did not check Wazuh $want's files out (it says why above), and changed nothing. Move what it names out of vendor/wazuh-docker, then run ./kiz update again."
  fi
  rm -f "$wd/.kiz-upgrading"
}

# wazuh_docker_started <version>: kiz starts Wazuh from these files now (a version older than this is refused)
wazuh_docker_started() {
  printf '%s\n' "$1" > "$WAZUH_DOCKER/.kiz-version"
}

# wazuh_certs_generator <generate-indexer-certs.yml>: the image its service "generator" names, as Docker Compose reads
# the file under the project name the generator runs as (the reader that runs it: a YAML rule of kiz's own read
# multi-line strings and nested keys otherwise); nothing when Compose reads no such image or one with a space or line
# end ($(...) would drop a last newline), or the file is not a regular one (a FIFO would hang the reading).
wazuh_certs_generator() {
  local image
  [[ -f "$1" && -r "$1" ]] || return 0
  image="$(set -o pipefail
    docker compose -p kiz-certs -f "$1" config --format json 2>/dev/null |
      python3 -I -c 'import json, re, sys
image = json.load(sys.stdin).get("services", {}).get("generator", {}).get("image")
print(image if isinstance(image, str) and re.fullmatch(r"\S+", image) else "")' 2>/dev/null)" || return 0
  printf '%s\n' "$image"
}

# wazuh_certs_generator_pin <versions.env>: WAZUH_CERTS_GENERATOR_IMAGE when it is there once and is a digest pin of
# Wazuh's generator (wazuh/wazuh-certs-generator:<version>@sha256:<digest>); nothing otherwise
wazuh_certs_generator_pin() {
  local pins=()
  mapfile -t pins < <(sed -n 's/^WAZUH_CERTS_GENERATOR_IMAGE=//p' "$1" 2>/dev/null)
  (( ${#pins[@]} == 1 )) && [[ "${pins[0]}" =~ ^wazuh/wazuh-certs-generator:[0-9][0-9.]*@sha256:[0-9a-f]{64}$ ]] || return 0
  printf '%s\n' "${pins[0]}"
}
