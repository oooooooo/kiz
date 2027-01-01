#!/usr/bin/env bash
# ./kiz install and ./kiz update, first step: check what kiz server needs. When something is missing,
# list everything at once with the commands to install it for this OS, and stop (exit 1).
#   scripts/preflight.sh [install|update]   the command to run again once it is fixed (default install)
# Nothing is installed here and sudo is never run: the user runs the printed commands.
#   [ok] ready   [x] must be fixed before installing   [!] works, but may be slow or fill up
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/lib/ui.sh
source scripts/lib/ui.sh
# shellcheck source=scripts/lib/env.sh
source scripts/lib/env.sh
again="./kiz ${1:-install}"

MIN_COMPOSE=2.24.4
MIN_BUILDX=0.17.0      # Compose 5 refuses to build with an older buildx
MIN_MEM_GB=8
# Wazuh's vulnerability detection keeps a 10 GB database and unpacks about 9 GB more at each start: a 40 GB disk
# filled up (dev EC2, 2026-11-27); on 64 GB it peaked at 38 GB used, 30 GB after
MIN_DISK_GB=57           # a 64 GB disk as its filesystem shows it, in GiB (EC2's: 61; a maker's 64 * 10^9 bytes: 59.6, less formatted)
MIN_FREE_INSTALL_GB=40   # kiz's images and data (about 30 GB) and the unpacking
MIN_FREE_UPDATE_GB=10    # the unpacking at the next start
MIN_MAP_COUNT=262144
proc="${KIZ_PREFLIGHT_PROC:-/proc}"   # tests point these at fake files
etc="${KIZ_PREFLIGHT_ETC:-/etc}"

version_ge() { [[ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" == "$2" ]]; }

failed=0
row() { printf '  %s%*s %-17s %s\n' "$1" $(( 5 - $2 )) "" "$3" "$4"; }   # pad by the visible width
# ./kiz update runs this every time: there only the problems are listed
ok()   { [[ "$again" == "./kiz update" ]] || row "$(green '[ok]')" 4 "$1" "$2"; }
bad()  { row "$(red '[x]')" 3 "$1" "$2"; failed=1; }
soft() { row "$(yellow '[!]')" 3 "$1" "$2"; }
cmd()  { printf '  %s\n' "$(cyan "$*")"; }        # a command for the user to run
note() { printf '  %s\n' "$(dim "# $*")"; }

missing_pkgs=()          # tools for the package manager line (git, openssl, curl)
need_docker=0 need_group=0 need_start=0 need_map=0
need_compose=0 need_buildx=0   # Docker is there, only the plugin is missing or too old
busy_ports=()

# --- tools ---------------------------------------------------------------
if ! command -v docker >/dev/null; then
  bad "Docker Engine" "not installed"
  bad "Docker Compose" "not installed"
  need_docker=1 need_group=1
else
  if err="$(docker info 2>&1 >/dev/null)"; then
    ok "Docker Engine" "running"
  elif [[ "$err" == *"permission denied"* ]]; then
    bad "Docker Engine" "this user ($USER) may not use Docker"
    need_group=1
  else
    bad "Docker Engine" "not running"
    need_start=1
  fi
  compose="$(docker compose version --short 2>/dev/null | sed 's/^v//' || true)"
  if [[ -z "$compose" ]]; then
    bad "Docker Compose" "not installed"
    need_compose=1
  elif version_ge "$compose" "$MIN_COMPOSE"; then
    ok "Docker Compose" "$compose"
  else
    bad "Docker Compose" "$compose (needs $MIN_COMPOSE or newer)"
    need_compose=1
  fi
  if [[ -n "$compose" ]] && version_ge "$compose" 5; then
    buildx="$(docker buildx version 2>/dev/null | awk '{sub(/^v/, "", $2); print $2}' || true)"
    if [[ -z "$buildx" ]]; then
      bad "Docker Buildx" "not installed"
      need_buildx=1
    elif version_ge "$buildx" "$MIN_BUILDX"; then
      ok "Docker Buildx" "$buildx"
    else
      bad "Docker Buildx" "$buildx (needs $MIN_BUILDX or newer)"
      need_buildx=1
    fi
  fi
fi
for tool in git openssl curl; do
  if command -v "$tool" >/dev/null; then ok "$tool" "installed"; else bad "$tool" "not installed"; missing_pkgs+=("$tool"); fi
done

# --- this machine --------------------------------------------------------
mem_kb="$(awk '/^MemTotal:/ {print $2}' "$proc/meminfo" 2>/dev/null || echo 0)"
mem_gb=$(( (mem_kb + 512 * 1024) / 1024 / 1024 ))
if (( mem_gb >= MIN_MEM_GB )); then ok "Memory" "$mem_gb GB"; else soft "Memory" "$mem_gb GB (kiz needs $MIN_MEM_GB GB: it may be slow or stop)"; fi

# The disk that fills up is Docker's (its images and volumes: Wazuh's database), not the kiz folder's. Docker 29 keeps
# the images in containerd's store, which may be on a disk of its own: the one with less room is the one shown.
where="$(docker info --format '{{.DockerRootDir}}' 2>/dev/null)" || where=""
[[ "$where" == /* ]] || where=.
containerd="${KIZ_PREFLIGHT_CONTAINERD:-/var/lib/containerd}"
places=("$where")
[[ ! -d "$containerd" ]] || places+=("$containerd")
size_kb="" free_kb=""
for place in "${places[@]}"; do
  # df -P: one line each; the source and the mount may hold spaces (and a %): the usage is the field ending in %
  # that follows three numbers
  disk="$(df -Pk -- "$place" 2>/dev/null | awk 'NR == 2 {
    for (i = 5; i <= NF; i++) if ($i ~ /^[0-9]+%$/ && $(i-1) ~ /^[0-9]+$/ && $(i-2) ~ /^[0-9]+$/ && $(i-3) ~ /^[0-9]+$/) {
      print $(i-3), $(i-1); exit } }')" || disk=""
  read -r s_kb f_kb <<< "$disk"
  if [[ ! "$s_kb" =~ ^[0-9]+$ || ! "$f_kb" =~ ^[0-9]+$ ]]; then size_kb="" free_kb="" where="$place"; break; fi
  if [[ -z "$free_kb" ]] || (( f_kb < free_kb )); then size_kb=$s_kb free_kb=$f_kb where="$place"; fi
done
min_free=$MIN_FREE_INSTALL_GB
# installed already (an update, or install run again): kiz's images and data have taken their room
if [[ "$again" == "./kiz update" || -n "$(docker ps -aq --filter label=com.docker.compose.project=kiz 2>/dev/null)" ]]; then
  min_free=$MIN_FREE_UPDATE_GB
fi
if [[ ! "$size_kb" =~ ^[0-9]+$ || ! "$free_kb" =~ ^[0-9]+$ ]]; then
  soft "Disk" "could not read the size of the disk of $where (df -Pk -- $where): kiz needs a 64 GB disk with $min_free GB free"
else
  size_gb=$(( size_kb / 1024 / 1024 )) free_gb=$(( free_kb / 1024 / 1024 ))
  short=()
  (( size_gb >= MIN_DISK_GB )) || short+=("a 64 GB disk")
  (( free_gb >= min_free )) || short+=("$min_free GB free")
  if (( ${#short[@]} )); then
    why="Wazuh's vulnerability database takes 10 GB, and about 9 GB more while it unpacks at each start"
    [[ "$min_free" != "$MIN_FREE_INSTALL_GB" ]] || why+=", beside kiz's images and data (about 30 GB) to come"
    need="${short[0]}"
    (( ${#short[@]} < 2 )) || need+=" and ${short[1]}"
    soft "Disk" "$size_gb GB, $free_gb GB free (kiz needs $need: $why; measured at $where)"
  else
    ok "Disk" "$size_gb GB, $free_gb GB free"
  fi
fi

map_count="$(cat "$proc/sys/vm/max_map_count" 2>/dev/null || echo 0)"
if (( map_count >= MIN_MAP_COUNT )); then
  ok "vm.max_map_count" "$map_count"
else
  bad "vm.max_map_count" "$map_count (needs $MIN_MAP_COUNT)"
  need_map=1
fi

# --- ports: another program on one of them stops step 6 ("port is already allocated") ---
# The screens' ports can be moved in .env; the agent ports are fixed. Ports that kiz's own
# containers already publish (a re-run) are fine.
if command -v ss >/dev/null; then
  # port and the address kiz listens on there: the screens on 127.0.0.1, the agent ports on KIZ_AGENT_LISTEN
  agents="$(env_get KIZ_AGENT_LISTEN "$([[ "$(uname -s)" == Linux ]] && echo 0.0.0.0 || echo 127.0.0.1)")"
  # kiz's CA (the targets' certificates) and the targets' values: on KIZ_OTLP_LISTEN, 127.0.0.1 until a target uses
  # them, and their ports move in .env (compose.yaml)
  otlp="$(env_get KIZ_OTLP_LISTEN 127.0.0.1)"
  ca_port="$(env_get KIZ_CA_PORT 9000)" otlp_port="$(env_get KIZ_OTLP_PORT 4318)"
  wanted=("$(env_get KIZ_ZABBIX_WEB_PORT 5491)" "$(env_get KIZ_DASHBOARD_PORT 5490)" "$(env_get KIZ_WAZUH_WEB_PORT 5492)"
          10051 1514 "$ca_port" "$otlp_port" 55000)
  bind_of() {
    case "$1" in
      10051 | 1514) echo "$agents" ;;
      "$ca_port" | "$otlp_port") echo "$otlp" ;;
      *) echo 127.0.0.1 ;;
    esac
  }
  # "address port" of every listening socket: [::]:8080 -> :: 8080, *:8080 -> * 8080, a%lo:53 -> a 53
  listening="$(ss -ltnH 2>/dev/null | awk '{a = $4; n = split(a, p, ":"); port = p[n]; sub(/:[^:]*$/, "", a)
                gsub(/[][]/, "", a); sub(/%.*/, "", a); print a, port}' || true)"
  # An address as Compose and ss write it -> plain: "127.0.0.1" -> 127.0.0.1, [::1] -> ::1, a%lo -> a
  norm() { local a="${1//[\"\']/}"; a="${a#[}"; a="${a%]}"; echo "${a%%%*}"; }
  # Two sockets on one port collide when they share an address, or one is "all addresses" of the
  # other's family: 0.0.0.0 is all IPv4, :: (and ss's *) all IPv4 and IPv6 (dual-stack on Linux).
  collides() {  # collides <port> <kiz's address>
    local addr port ours; ours="$(norm "$2")"
    while read -r addr port; do
      [[ "$port" == "$1" ]] || continue
      addr="$(norm "$addr")"
      if [[ "$addr" == "*" || "$addr" == "::" || "$ours" == "::" || "$addr" == "$ours" ]]; then return 0; fi
      if [[ "$ours" == 0.0.0.0 && "$addr" != *:* ]] || [[ "$addr" == 0.0.0.0 && "$ours" != *:* ]]; then return 0; fi
    done <<< "$listening"
    return 1
  }
  # "0.0.0.0:10051->10051/tcp, 0.0.0.0:1514-1515->1514-1515/tcp": host ports, ranges spelled out
  ours=" $(docker ps --filter label=com.docker.compose.project=kiz --format '{{.Ports}}' 2>/dev/null |
           grep -oE ':[0-9]+(-[0-9]+)?->' | tr -d ':>' | sed 's/-$//' |
           awk -F- '{for (p = $1; p <= ($2 ? $2 : $1); p++) print p}' | sort -u | tr '\n' ' ' || true) "   # none yet: first install
  for p in "${wanted[@]}"; do
    if [[ "$ours" != *" $p "* ]] && collides "$p" "$(bind_of "$p")"; then
      bad "Port $p" "in use by another program"
      busy_ports+=("$p")
    fi
  done
  (( ${#busy_ports[@]} )) || ok "Ports" "free (${wanted[*]})"
fi

if (( ! failed )); then
  exit 0
fi

# --- what to run ---------------------------------------------------------
os_id="" os_like="" os_name="this server"
if [[ -f "$etc/os-release" ]]; then
  os_id="$(sed -n 's/^ID=//p' "$etc/os-release" | tr -d '"')"
  os_like="$(sed -n 's/^ID_LIKE=//p' "$etc/os-release" | tr -d '"')"
  os_name="$(sed -n 's/^PRETTY_NAME=//p' "$etc/os-release" | tr -d '"')"
fi
family=other
case "$os_id" in
  ubuntu) family=ubuntu ;;
  debian) family=debian ;;
  rhel) family=rhel ;;
  rocky|almalinux|centos) family=centos ;;
  *) [[ " $os_like " == *" rhel "* ]] && family=centos ;;
esac

echo
echo "$(bold "${again#./}: some things are missing.") On this server ($os_name), run:"
printed=0
gap() { if (( printed )); then echo; fi; printed=1; }   # one blank line between blocks
pkgs() { local p; for p in "${missing_pkgs[@]}"; do printf ' %s' "$p"; done; }

# Only a plugin is missing: add it from where Docker came from (mixing Ubuntu's docker.io with
# Docker's docker-ce packages conflicts).
if (( need_compose || need_buildx )); then
  from_docker=0
  if [[ $family == rhel || $family == centos ]] ||
     [[ "$(dpkg-query -W -f='${Status}' docker-ce 2>/dev/null)" == "install ok installed" ]]; then
    from_docker=1
  fi
  if (( from_docker )); then
    (( need_compose )) && missing_pkgs=(docker-compose-plugin "${missing_pkgs[@]}")
    (( need_buildx )) && missing_pkgs=(docker-buildx-plugin "${missing_pkgs[@]}")
  elif [[ $family == ubuntu || $family == debian ]]; then
    (( need_compose )) && missing_pkgs=("$([[ $family == ubuntu ]] && echo docker-compose-v2 || echo docker-compose)" "${missing_pkgs[@]}")
    (( need_buildx )) && missing_pkgs=(docker-buildx "${missing_pkgs[@]}")
  fi
fi

echo
if (( need_docker )); then
  printed=1
  case "$family" in
    ubuntu)
      cmd "sudo apt-get update"
      cmd "sudo apt-get install -y docker.io docker-compose-v2$(pkgs)"
      missing_pkgs=() ;;
    debian)
      note "Docker from Docker's own repository (https://docs.docker.com/engine/install/debian/)"
      cmd "sudo apt-get update"
      cmd "sudo apt-get install -y ca-certificates curl"
      cmd "sudo install -m 0755 -d /etc/apt/keyrings"
      cmd "sudo curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc"
      # shellcheck disable=SC2016  # printed for the user to run
      cmd 'echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | sudo tee /etc/apt/sources.list.d/docker.list'
      cmd "sudo apt-get update"
      cmd "sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin$(pkgs)"
      missing_pkgs=() ;;
    rhel|centos)
      note "Docker from Docker's own repository (https://docs.docker.com/engine/install/$family/)"
      cmd "sudo dnf -y install dnf-plugins-core"
      cmd "sudo dnf config-manager --add-repo https://download.docker.com/linux/$family/docker-ce.repo"
      cmd "sudo dnf install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin$(pkgs)"
      missing_pkgs=()
      need_start=1 ;;
    *)
      note "Install Docker Engine with the Compose and Buildx plugins: https://docs.docker.com/engine/install/" ;;
  esac
fi
if (( ${#missing_pkgs[@]} )); then
  printed=1
  case "$family" in
    ubuntu|debian) cmd "sudo apt-get install -y$(pkgs)" ;;
    rhel|centos) cmd "sudo dnf install -y$(pkgs)" ;;
    *) note "Install with your package manager:$(pkgs)" ;;
  esac
fi
if (( (need_compose || need_buildx) && ! need_docker )) && [[ $family == other ]]; then
  printed=1
  note "Install or update the Docker Compose / Buildx plugins: https://docs.docker.com/compose/install/linux/"
fi
if (( need_start )); then
  printed=1
  cmd "sudo systemctl enable --now docker"
fi
if (( need_map )); then
  gap
  note "vm.max_map_count: a Linux limit on how many memory areas one program may use."
  note "Wazuh's search engine (it stores the security events) does not start below $MIN_MAP_COUNT."
  note "Raising it does not use more memory. The second line keeps it after a restart."
  cmd "sudo sysctl -w vm.max_map_count=$MIN_MAP_COUNT"
  cmd "echo 'vm.max_map_count=$MIN_MAP_COUNT' | sudo tee /etc/sysctl.d/99-kiz.conf"
fi
for p in "${busy_ports[@]}"; do
  gap
  note "Port $p is used by another program. See which one (then stop it, or move it):"
  cmd "sudo ss -ltnp 'sport = :$p'"
  case "$p" in
    "$(env_get KIZ_ZABBIX_WEB_PORT 5491)") var=KIZ_ZABBIX_WEB_PORT ;;
    "$(env_get KIZ_DASHBOARD_PORT 5490)") var=KIZ_DASHBOARD_PORT ;;
    "$(env_get KIZ_WAZUH_WEB_PORT 5492)") var=KIZ_WAZUH_WEB_PORT ;;
    "$(env_get KIZ_CA_PORT 9000)") var=KIZ_CA_PORT ;;
    "$(env_get KIZ_OTLP_PORT 4318)") var=KIZ_OTLP_PORT ;;
    *) var="" ;;
  esac
  case "$var" in
    "") ;;
    KIZ_CA_PORT | KIZ_OTLP_PORT) note "Or give kiz another port: add $var=<free port> to .env (the targets then use it)" ;;
    *) note "Or give kiz another port: add $var=<free port> to .env (the SSH tunnel then uses it too)" ;;
  esac
done
if (( need_group )); then
  gap
  note "Let this user use Docker, then log out and log in again (the group applies to new logins)"
  # shellcheck disable=SC2016  # printed for the user to run
  cmd 'sudo usermod -aG docker "$USER"'
fi
echo
echo "Then run again:  $(cyan "$again")"
exit 1
