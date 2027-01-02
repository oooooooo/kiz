#!/usr/bin/env bash
# Collect what a vulnerability / EoL scan needs from a server over SSH (read-only),
# then let kiz server scan it with Trivy. A scan of folders writes nothing on the target and needs ssh access as a
# normal user only; a scan of the server itself also sets up its Wazuh agent and kiz agent (below).
#
#   ./kiz scan <ssh-host> [folder ...]
#   ./kiz scan app01 /srv/myapp
#   ./kiz scan app01 /srv                    # every app (a folder with a lock file) under /srv
#   ./kiz scan app01                         # the OS only; the apps checked before stay as they were
#
# kiz server replaces only the apps under the folders scanned (findings.merge_host), so any PC can scan any
# folder of a server without dropping the apps another one added. ./kiz remove <ssh-host> <folder> drops them.
#
# ./kiz scan <ssh-host> without folders installs or upgrades the Wazuh agent (intrusion detection, OS configuration
# checks) and the kiz agent there with the target's sudo (scripts/scan-install.sh, docs/decisions.md 75.), and prints
# the line to run there for each other agent that does not report to this kiz server.
#
# Collected: /etc/os-release (and lsb-release, debian_version, system-release when there), the package
# database (dpkg status or rpm db), running and installed kernel versions, uptime, and in each app dir only
# lock / version files and the git remote URL. Never the apps' code or .env: --secrets is only warned about (it sent those to kiz server, so the
# secret values left the target; the secret scan moves onto the target with the kiz agent).
#
#   ./kiz scan kiz-server [folder ...]       # kiz server itself: the apps under these folders, read in
#                                            # place (no SSH); ./kiz runs this as: --local "kiz server" <folder ...>
set -euo pipefail
start_pwd="$PWD"
cd "$(dirname "$0")/.."
# shellcheck source=scripts/lib/ui.sh
source scripts/lib/ui.sh
# shellcheck source=scripts/lib/secrets-skip.sh
source scripts/lib/secrets-skip.sh
# shellcheck source=scripts/lib/betterleaks-image.sh
source scripts/lib/betterleaks-image.sh
# shellcheck source=scripts/lib/crowdsec.sh
source scripts/lib/crowdsec.sh
# shellcheck source=scripts/lib/setup-line.sh
source scripts/lib/setup-line.sh
# shellcheck source=scripts/lib/target-ssh.sh
source scripts/lib/target-ssh.sh
# shellcheck source=scripts/lib/remote-quote.sh
source scripts/lib/remote-quote.sh
# shellcheck source=scripts/lib/kiz-server.sh
source scripts/lib/kiz-server.sh

local_scan=false
if [[ "${1:-}" == --local ]]; then local_scan=true; shift; fi
host="${1:?usage: ./kiz scan <ssh-host> [folder ...]}"
shift
# the name goes into ssh, into a file name and into the line run as root on it: a plain ssh name only
if ! $local_scan && ! [[ "$host" =~ ^[A-Za-z0-9][A-Za-z0-9._@-]*$ ]]; then
  die "not an ssh name: $host (letters, digits and . _ @ - only)"
fi
local_usage() { echo "usage: ./kiz scan kiz-server <folder ...>  (the folders that hold your apps, e.g. ~/src ~/apps)${1:+: $1}" >&2; exit 2; }
if $local_scan; then   # check the folders before reading anything
  roots=()
  for root in "$@"; do
    [[ "$root" != -* ]] || local_usage "only folders, not $root"
    [[ "$root" != *$'\n'* ]] || local_usage "a folder name with a line break cannot be scanned"
    # ./kiz has moved to its own folder: a relative folder is relative to where the user ran ./kiz
    [[ "$root" == /* ]] || root="${KIZ_CALLER_PWD:-$start_pwd}/$root"
    [[ -d "$root" ]] || local_usage "$root is not a folder"
    roots+=("$root")
  done
  set -- ${roots[@]+"${roots[@]}"}
fi
if $local_scan; then
  # secrets in the apps' code: Betterleaks, on this kiz server, offline (the image is pinned in versions.env)
  bl_image="$(betterleaks_image "kiz scan kiz-server")" || exit 1
  [[ -f config/betterleaks.toml ]] || { echo "kiz scan kiz-server: config/betterleaks.toml is missing" >&2; exit 1; }
fi
sample="${KIZ_SCAN_SAMPLE_SECONDS:-5}"   # CPU usage is sampled over this many seconds
[[ "$sample" =~ ^[0-9]+$ ]] || sample=5
work="$(mktemp -d "${TMPDIR:-/tmp}/kiz-scan.XXXXXX")"
trap 'rm -rf "$work"' EXIT
bl_skip="" bl_skipd=""   # find(1) tests for the file names config/kiz.toml skips (kiz server's own scan)
if $local_scan; then
  # Betterleaks' settings with the files config/kiz.toml skips: a scan without them would read what the user
  # chose to skip, and stop on such a file it cannot read
  if ! answer="$(./kiz core secrets-skip 2>/dev/null)" || ! skip="$(secrets_skip_list "$answer")"; then
    echo "kiz scan kiz-server: could not get the files to skip from kiz-core (config/kiz.toml [secrets] skip), so nothing was scanned (kiz-core does not run, or runs a kiz older than this folder: ./kiz update on kiz server)" >&2
    exit 1
  fi
  { cat config/betterleaks.toml; secrets_skip_toml "$skip"; } > "$work/betterleaks.toml"
  if [[ -n "$skip" ]]; then
    IFS=, read -r -a skip_names <<< "$skip"
    for n in "${skip_names[@]}"; do
      bl_skip+="! -name $(printf '%q' "$n") "
      bl_skipd+="-o -name $(printf '%q' "$n") "
    done
  fi
fi
args=() secrets=false roots=() skips=()
if $local_scan; then roots=("$@"); set --; fi
while [[ $# -gt 0 ]]; do
  case "$1" in
    --secrets) secrets=true; shift ;;
    --skip)   # a folder not to look into (a container's data the SSH user cannot read); give it each time
      skip="${2:-}"
      [[ "$skip" == /?* && "$skip" != *$'\n'* ]] || die "--skip needs a full folder name below / (starting with /, one line): ${skip:-nothing given}"
      skips+=("${skip%/}"); shift 2 ;;
    -*) die "not a folder, and not an option of ./kiz scan: $1 (folders start with /)" ;;
    *) [[ "$1" != *$'\n'* ]] || die "a folder name with a line break cannot be scanned"
       roots+=("$1"); shift ;;
  esac
done
if $secrets; then
  # not an error: a cron that runs with --secrets keeps checking everything else
  warn "--secrets no longer sends the apps' files from $host: the secret scan moves onto $host itself (kiz agent, not there yet). This scan checks everything else; the secrets found before are kept."
fi
r() {  # run a read-only command on the scanned server: over kiz's ssh connection, or right here for kiz server itself
  # (here a failed command in a pipe fails the whole: a folder that cannot be read is not "nothing there")
  if $local_scan; then bash -o pipefail -c "$*"; else kiz_ssh "$ssh_sock" "$host" "$@"; fi
}
# unpack <folder> app <app name> | unpack <folder> rpm: the tar on stdin, as the target sent it, into <folder>.
# The target may be broken into: only plain files with the names the find above asks for, inside <folder>, are
# written, each as a new file that follows no link (a link sent, then written through by .kiz-root, overwrote a
# file of the PC's user: 2026-11-17). Refused: said, and $work/refused made; any other failure: the tar could not be read.
# Python, not tar: GNU and BSD tar have no option that refuses links and odd names on both macOS and Linux.
# shellcheck disable=SC2016  # Python, not shell
unpack_py='
import fnmatch, os, sys, tarfile
dest, kind, host, app, refused = sys.argv[1:6]
TOP = {"Gemfile.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "go.mod", "go.sum", "poetry.lock",
       "Pipfile.lock", "uv.lock", "composer.lock", "Cargo.lock", ".ruby-version", ".node-version", ".nvmrc",
       ".python-version", ".tool-versions"}
DOCKER = ("dockerfile*", "*.dockerfile", "containerfile*", "docker-compose*.yml", "docker-compose*.yaml",
          "compose*.yml", "compose*.yaml")
if kind == "rpm":
    max_files, max_bytes, of, takes = 2, 1 << 30, "the rpm database", "only plain Packages and rpmdb.sqlite files"
else:
    max_files, max_bytes, of, takes = 2000, 256 << 20, "app " + app, "only plain lock, version and Docker files"

def show(name):   # the target chose it: no control characters on the PC screen
    return "".join(c for c in name.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
                   if c.isprintable()) or "(no name)"

def refuse(why, name, limit=False):
    open(refused, "w").close()   # not the exit status: ssh in the same pipe has its own
    if limit:
        then = (f"If {host} really holds that much, scan smaller folders of it (./kiz scan {host} <folder>); "
                "if it should not, ")
    else:
        then = "Run the scan again; if this comes again, "
    print(f"kiz scan: {host} sent {why} for {of}: {show(name)}. kiz takes {takes}, so this scan sends nothing "
          f"to kiz server, and its earlier results are kept. {then}the files on {host} may have been changed "
          f"to attack this machine: look for intrusion alerts of {host} on the dashboard.", file=sys.stderr)
    sys.exit(1)

def wanted(parts):
    if kind == "rpm":
        return len(parts) == 1 and parts[0] in ("Packages", "rpmdb.sqlite")
    base = parts[-1]
    if len(parts) == 1 and (base in TOP or fnmatch.fnmatchcase(base, "requirements*.txt")):
        return True
    return len(parts) <= 3 and any(fnmatch.fnmatchcase(base.lower(), p) for p in DOCKER)

if not sys.stdin.buffer.peek(1):   # even an empty list comes as a tar (10240 bytes)
    print(f"kiz scan: {host} sent nothing for {of}", file=sys.stderr)
    sys.exit(1)
def unpack():
    count = total = 0
    seen = set()
    with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as tar:
        for m in tar:
            name = m.name
            while name.startswith("./"):
                name = name[2:]
            parts = name.split("/")
            if m.name.startswith("/") or any(p in ("", ".", "..") for p in parts):
                refuse("a path outside the folder", m.name)
            if m.issym() or m.islnk():
                refuse("a link", m.name)
            if not m.isreg():
                refuse("a folder, a device or a FIFO" if m.isdir() or m.isdev() else "something not a file", m.name)
            if not wanted(parts):
                refuse("a file kiz does not ask for", m.name)
            count, total = count + 1, total + m.size
            if count > max_files:
                refuse(f"over {max_files} files", m.name, limit=True)
            if total > max_bytes:
                refuse(f"over {max_bytes >> 20} MB", m.name, limit=True)
            if name in seen:
                refuse("a file twice", m.name)
            seen.add(name)
            path = os.path.join(dest, *parts)
            try:
                os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
            except OSError:
                refuse("a file where a folder is", m.name)
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            except FileExistsError:
                # names apart on the target, one here: macOS folds case (Dockerfile, dockerfile) and Unicode forms
                print(f"WARN: {show(m.name)} of {of} on {host} is not checked: this machine takes it for another "
                      "file of the same name with other letters (case). Scan from a Linux machine to check both.",
                      file=sys.stderr)
                continue
            src = tar.extractfile(m)
            with os.fdopen(fd, "wb") as out:
                while chunk := src.read(1 << 20):
                    out.write(chunk)

try:
    unpack()
except (tarfile.TarError, EOFError) as e:   # the connection dropped, or the target sent no tar
    print(f"kiz scan: what {host} sent for {of} is cut short or not a tar ({e})", file=sys.stderr)
    sys.exit(1)
'
unpack() { python3 -I -c "$unpack_py" "$1" "$2" "$host" "${3:-}" "$work/refused"; }

if ! $local_scan; then
  # kiz's own connection, for every read below and for setting up the agents (scripts/lib/target-ssh.sh)
  # the kiz server named now is the one every step below asks (scripts/on-server.sh, scripts/scan-install.sh):
  # .kiz-server may change while the user types a sudo password
  if ! server_named="$(kiz_server_name)"; then exit 1; fi
  if [[ -n "$server_named" ]]; then export KIZ_SERVER="$server_named"; fi
  # its socket in a folder of its own: $work is what is sent to kiz server
  ssh_dir="$(mktemp -d "${TMPDIR:-/tmp}/kiz-ssh.XXXXXX")"
  ssh_sock="$ssh_dir/c"
  trap 'kiz_ssh_close "$ssh_sock" "$host"; rm -rf "$work" "$ssh_dir"' EXIT
  # nothing typed here goes to a command on $host (a sudo password typed before kiz asks for it, on the terminal)
  exec < /dev/null
  open_rc=0
  kiz_ssh_open "$host" "$ssh_sock" 2> "$ssh_dir/open.err" || open_rc=$?
  cat "$ssh_dir/open.err" >&2
  if (( open_rc )); then
    # kiz takes no host key it cannot check (scripts/lib/target-ssh.sh); with known_hosts /dev/null ssh records none,
    # so logging in once records nothing (seen 2026-12-29). Only for ssh's own "Host key verification failed": a
    # global known_hosts may hold the key, and then the failure is another
    # every file ssh would record it in is /dev/null (awk reads to the end: no SIGPIPE for ssh)
    known="$(ssh -G -- "$host" 2>/dev/null | awk '$1 == "userknownhostsfile" && !d {d = 1; n = 0; for (i = 2; i <= NF; i++) if ($i != "/dev/null") n++; print (n ? "kept" : "none")}')" || known=""
    if [[ "$known" == none ]] && grep -q '^Host key verification failed' "$ssh_dir/open.err"; then
      # the same scan again (a scan of folders sets nothing up, nor must its retry); Host matches the name after user@
      again="./kiz scan $(printf '%q' "$host")"
      for f in ${roots[@]+"${roots[@]}"}; do again+=" $(printf '%q' "$f")"; done
      for f in ${skips[@]+"${skips[@]}"}; do again+=" --skip $(printf '%q' "$f")"; done
      printf '%s %s\n' "$(paint_err '1;31' 'ERROR:')" "could not log in to $host over ssh: your ~/.ssh/config gives it UserKnownHostsFile /dev/null, so ssh never records its host key, and kiz logs in only to a server whose host key is recorded. Nothing was read or changed there. In ~/.ssh/config on this PC, put this block before any Host * block that sets UserKnownHostsFile or StrictHostKeyChecking (ssh takes the first value it reads):" >&2
      # accept-new (the user's choice, 2026-12-29): the first key is taken, a changed one stops ssh (a yes/no would
      # be answered yes unread)
      printf '      Host %s\n        StrictHostKeyChecking accept-new\n        UserKnownHostsFile ~/.ssh/known_hosts\n' "${host##*@}" >&2
      echo "    Then, on this PC, log in once from a network you trust, which records its host key (from then on, ssh stops if the key changes). Then scan again:" >&2
      cmd_err "ssh $host true"
      cmd_err "$again"
      exit 1
    fi
    printf '%s %s\n' "$(paint_err '1;31' 'ERROR:')" "could not log in to $host over ssh (ssh's message is above), so nothing was read or changed there. If it says $host's host key is not known or has changed, check its fingerprint with $host's administrator, then log in once yourself, which records it:" >&2
    cmd_err "ssh $host"
    exit 1
  fi
fi
echo "==> $host: OS" >&2
mkdir -p "$work/rootfs/etc" "$work/apps"
# release_file <name> <other folder or ""> > <file>: the target's /etc/<name> (else <other folder>/<name>) when it has
# one, at most what the kiz agent sends of it (64 KiB); nothing when it has none. Trivy tells the OS by these files
# (os-release; Ubuntu's lsb-release, Debian's debian_version, Amazon Linux's system-release, which 2023 keeps in
# /usr/lib): without them it shows no OS vulnerability. One there but unreadable, a link to nothing or no plain file (a
# FIFO would hang head) is no "none there", and a link to a file that is no release file would send that file (a
# password, a key): the scan stops.
release_file() {
  local alt=""
  [[ -z "$2" ]] || alt="p=$2/$1; "
  # shellcheck disable=SC2016  # $p and $t are the target's
  r 'p=/etc/'"$1"'; [ -e "$p" ] || [ -L "$p" ] || { '"$alt"':; }; [ -e "$p" ] || [ -L "$p" ] || exit 0
     t="$(readlink -f "$p")" && case "${t##*/}" in *-release|*_version) [ -f "$t" ] && head -c 65536 "$t" ;; *) exit 1 ;; esac' ||
    die "could not read /etc/$1 of $host as a release file (Trivy tells its OS by it), so nothing was sent; its earlier results are kept"
}
# has <test> <what>: whether the target answers yes (0) or no (1); anything else (the connection dropped) is no "no",
# which would drop the server's OS vulnerability cards: the scan stops
has() {
  local rc=0
  r "$1" || rc=$?
  (( rc <= 1 )) || die "could not ask $host whether it has $2 (exit $rc), so nothing was sent; its earlier results are kept"
  return "$rc"
}
release_file os-release /usr/lib > "$work/os-release"
[[ -s "$work/os-release" ]] || die "$host has no /etc/os-release, so kiz cannot tell its OS; nothing was sent"
cp "$work/os-release" "$work/rootfs/etc/os-release"
for f in lsb-release debian_version system-release; do
  [[ "$f" == system-release ]] && other=/usr/lib || other=""
  release_file "$f" "$other" > "$work/rootfs/etc/$f"
  [[ -s "$work/rootfs/etc/$f" ]] || rm -f "$work/rootfs/etc/$f"
done
os_packages=1   # the NOTE of a host without sudo says what was checked
if has 'test -r /var/lib/dpkg/status' 'a dpkg database'; then
  mkdir -p "$work/rootfs/var/lib/dpkg"
  r 'cat /var/lib/dpkg/status' > "$work/rootfs/var/lib/dpkg/status"
  # no kernel package (WSL2, containers): dpkg-query exits 1, which is not a failed scan
  kernels="$(r "dpkg-query -W -f='\${Package} \${Status}\n' 'linux-image-[0-9]*' 2>/dev/null || true" |
    awk '/install ok installed/ {sub(/^linux-image-/, "", $1); sub(/-(generic|aws|lowlatency|kvm)$/, "", $1); print $1}')"
elif has 'test -r /var/lib/rpm/Packages || test -r /var/lib/rpm/rpmdb.sqlite' 'an rpm database'; then
  mkdir -p "$work/rootfs/var/lib/rpm"
  status=0
  # the files it can read only: a failed read is no empty database (that would show no OS vulnerability)
  # shellcheck disable=SC2016  # $@ and $f are the target's
  r 'cd /var/lib/rpm && set -- && for f in Packages rpmdb.sqlite; do [ -r "$f" ] && set -- "$@" "$f"; done; tar --hard-dereference -cf - "$@"' |
    unpack "$work/rootfs/var/lib/rpm" rpm || status=$?
  [[ ! -e "$work/refused" ]] || exit 1
  (( status == 0 )) || die "could not read the rpm database of $host, so nothing was sent; its earlier results are kept"
  kernels="$(r "rpm -q kernel --qf '%{VERSION}-%{RELEASE}\n' 2>/dev/null" || true)"
# there but not for the ssh user (or in a folder it cannot enter): read as "no database", the OS cards would be dropped
elif has 'test -e /var/lib/dpkg/status || { test -d /var/lib/dpkg && ! test -x /var/lib/dpkg; }' 'an unreadable dpkg database'; then
  die "could not read the package database of $host (/var/lib/dpkg), so nothing was sent; its earlier results are kept"
elif has 'test -e /var/lib/rpm/Packages || test -e /var/lib/rpm/rpmdb.sqlite || { test -d /var/lib/rpm && ! test -x /var/lib/rpm; }' \
    'an unreadable rpm database'; then
  die "could not read the package database of $host (/var/lib/rpm), so nothing was sent; its earlier results are kept"
else
  echo "WARN: no dpkg/rpm database on $host; OS packages are skipped" >&2
  kernels="" os_packages=""
fi
kernel="$(r 'uname -r')"
uptime_s="$(r 'cut -d. -f1 /proc/uptime')"
reboot_required="$(r 'test -e /var/run/reboot-required && echo true || echo false')"
# Usage snapshot for the 傾向 tab (agentless; the history builds up one point per scan).
# CPU is sampled over 5 seconds; disk = local filesystems only.
# shellcheck disable=SC2016  # runs on the remote host
metrics="$(r 'read -r _ a b c d e f g h _ < /proc/stat; sleep '"$sample"'; read -r _ A B C D E F G H _ < /proc/stat
  busy=$(( (A+B+C+F+G+H) - (a+b+c+f+g+h) )); total=$(( busy + (D+E) - (d+e) ))
  echo "cpu $(( total > 0 ? busy * 1000 / total : 0 ))"
  awk "/^MemTotal:/{t=\$2} /^MemAvailable:/{a=\$2} END{printf \"mem %d\n\", (t-a)*1000/t}" /proc/meminfo
  df -P -l -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null | awk "NR>1 {sub(/%/,\"\",\$5); print \"disk\", \$6, \$5*10}"' || true)"

# Server facts for the 台帳 tab (read-only; no sudo, so ports of other users' processes have no name).
# shellcheck disable=SC2016  # runs on the remote host
facts="$(r 'h="$(hostname -f 2>/dev/null)"; case "$h" in "" | localhost*) h="$(hostname 2>/dev/null)" ;; esac; echo "hostname=$h"
  echo "ips=$(hostname -I 2>/dev/null || true)"
  echo "cpus=$(nproc 2>/dev/null || true)"
  echo "mem_mb=$(awk "/^MemTotal:/{print int(\$2/1024)}" /proc/meminfo)"
  echo "arch=$(uname -m)"
  # running containers (only if this user may use Docker; read-only)
  docker ps --format "container={{.Names}} {{.Image}}" 2>/dev/null || true
  ss -tlnpH 2>/dev/null | awk "{p=\"\"; if (match(\$0, /users:\(\(\"[^\"]+/)) p=substr(\$0, RSTART+9, RLENGTH-9); print \"port=\" \$4 \" \" p}"' || true)"
# the OS's name from the os-release read for Trivy (/etc's or /usr/lib's), not by running that file there
os_name="$(awk -v q="'" 'sub(/^PRETTY_NAME=/, "") { gsub("^[\"" q "]|[\"" q "]$", ""); print; exit }' "$work/os-release")"
facts="os=$os_name"$'\n'"$facts"
# the target's host name, as read above: the lines run there stop on any other machine (KIZ_TARGET_HOSTNAME)
# None, or localhost (which every machine is, the PC too; the full name localhost falls back to the short name
# there, as kiz_here_name in the setup scripts does): no line is given (add_agents says how to set one)
facts="$(no_control "$facts")"
target_hostname_read="$(awk '/^hostname=/ && !d {sub(/^hostname=/, ""); print; d = 1}' <<< "$facts")"
target_hostname="$target_hostname_read"
if [[ ! "$target_hostname" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ || "$target_hostname" == localhost* ]]; then
  target_hostname=""
fi

# The name and the place shown on the dashboard must be valid UTF-8 (JSON); reading uses the real bytes.
utf8() { printf '%s' "$1" | python3 -c 'import sys; sys.stdout.write(sys.stdin.buffer.read().decode("utf-8", "replace"))'; }
# the same for the screen: what a terminal would act on, or a character that reorders the text shown (the target's
# users choose the names), is a _. Not every invisible one: an emoji in a folder's name may hold a joiner
shown_name() { printf '%s' "$1" | python3 -c 'import sys, unicodedata
sys.stdout.write("".join("_" if unicodedata.category(c) == "Cc" or unicodedata.bidirectional(c) in ("LRE", "RLE", "PDF", "LRO", "RLO", "LRI", "RLI", "FSI", "PDI") else c for c in sys.stdin.buffer.read().decode("utf-8", "replace")))'; }

# The apps: under each folder given, every folder with a lock file within 6 levels is an app of its own, sub-projects too (merged
# into the outer app, their version files and the folders the outer app skips would be lost). A folder of
# several apps (scripts/ with shop/, blog/) becomes one app each, like separate repositories.
# A folder that cannot be read stops the scan: "no apps there" would drop their problems unchecked.
if (( ${#skips[@]} && ! ${#roots[@]} )); then   # a skip is a folder inside the folders scanned
  die_cmd "--skip names a folder inside the folders to scan, and there are none for $host. Give them too:" \
    "./kiz scan $(printf '%q' "$host") <folder> --skip $(printf '%q' "${skips[0]}")" "<folder>" "the folder on $host that holds your programs"
fi
if (( ${#roots[@]} )); then
  # Each folder as $host itself names it (a symlink, .. and a trailing / resolved): find prints the apps under
  # that name, and kiz server replaces only the apps under the folders sent, so both must use the same name.
  # A folder the SSH user cannot open stays as given: find says so below.
  resolve() {   # resolve <folder>...: one line each
    local cmd="" f
    for f in "$@"; do cmd+="(cd -- $(kiz_remote_quote "$f") 2>/dev/null && pwd -P) || printf '%s\\n' $(kiz_remote_quote "$f"); "; done
    r "$cmd"
  }
  resolve "${roots[@]}" > "$work/roots" || die "could not read the folders on $host"
  typed=("${roots[@]}") roots=()
  while IFS= LC_ALL=C read -r root; do roots+=("$root"); done < "$work/roots"
  (( ${#roots[@]} == ${#typed[@]} )) || die "could not read the folders on $host"
  for i in "${!typed[@]}"; do
    t="${typed[$i]%/}"   # a trailing / names the same folder ("/" itself stays "/")
    [[ "${t:-/}" == "${roots[$i]}" ]] || echo "    $(shown_name "${typed[$i]}") is $(shown_name "${roots[$i]}") on $host" >&2
  done
  if (( ${#skips[@]} )); then
    resolve "${skips[@]}" > "$work/skips" || die "could not read the folders on $host"
    skips=()
    while IFS= LC_ALL=C read -r folder; do skips+=("${folder%/}"); done < "$work/skips"
  fi
  for folder in ${skips[@]+"${skips[@]}"}; do   # skipping what was asked for would hide all of it
    for root in "${roots[@]}"; do
      [[ "${root%/}/" != "$folder/"* ]] || die "--skip $(shown_name "$folder") would skip all of $(shown_name "$root"), the folder to scan. Name a folder inside it."
    done
  done
  # runs on $host (or here for kiz server itself); the folders are quoted, the rest is fixed text.
  # -path takes a pattern: \ * ? [ in a skipped folder's name are escaped, so it skips that folder only.
  skip_expr=""   # the folders the user skipped (--skip): not looked into
  for folder in ${skips[@]+"${skips[@]}"}; do
    skip_expr+="${skip_expr:+ -o} -path $(kiz_remote_quote "$(printf '%s' "$folder" | sed 's/[][*?\\]/\\&/g')")"
  done
  [[ -z "$skip_expr" ]] || skip_expr="\\($skip_expr \\) -prune -o"
  # A: a folder with a lock file (an app). D: a folder the SSH user cannot open (owner, group, mode, folder),
  # pruned so find itself names it, NUL-separated: no error text to parse, any name kept exactly.
  find_cmd="LC_ALL=C find $(kiz_remote_quote "${roots[@]}") -maxdepth 6 $skip_expr \( -type d \( ! -readable -o ! -executable \) \
    -printf 'D%u\\t%g\\t%m\\t%p\\0' -prune \) -o \( -name node_modules -o -name vendor -o -name .git \
    -o -name .venv -o -name venv -o -name site-packages -o -name target -o -name .cache -o -name dist -o -name build \
    -o -name __pycache__ \) -prune -o -type f \( -name Gemfile.lock -o -name package-lock.json -o -name yarn.lock \
    -o -name pnpm-lock.yaml -o -name go.sum -o -name 'requirements*.txt' -o -name poetry.lock -o -name Pipfile.lock \
    -o -name uv.lock -o -name composer.lock -o -name Cargo.lock \) -printf 'A%h\\0'"
  # a server: folders the SSH user may not read (other users' data, a container's data folder) are skipped
  # and named; anything else (a folder that does not exist) stops the scan. kiz server itself stops on both: it is
  # this machine, and "no apps there" would drop their problems unchecked.
  if ! r "$find_cmd" > "$work/found" 2> "$work/find.err" &&
     { $local_scan || grep -qv "Permission denied$" "$work/find.err"; }; then
    echo "kiz scan: some folders on $host could not be read, so nothing was scanned:" >&2
    no_control "$(cat "$work/find.err")" | sed 's/^/  /' >&2
    if $local_scan; then
      echo "Make them readable for $(id -un), or scan the folders around them instead, then run again." >&2
    else
      echo "Check the folders given, then run again." >&2
    fi
    exit 1
  fi
  # The apps (A) and the folders the SSH user cannot open (D: owner, group, mode, folder) from find's NUL-separated
  # output. Each app once (one scanned folder may be inside another); a server's folder given with no lock file
  # stays one app, so the scan says what it cannot check. Names are bytes (not always UTF-8) and stay bytes.
  # The folders not checked are said with what, why (from the mode bits: the SSH user is not asked anything
  # more over SSH), and the --skip to stop checking them: their parent folder when that holds no app and is
  # not a folder that was asked for, else each folder.
  ssh_user=""
  $local_scan || ssh_user="$(ssh -G -- "$host" 2>/dev/null | awk '$1 == "user" {u = $2} END {print u}')" || ssh_user=""
  if ! python3 - "$work/found" "$work/apps.list" "$work/denied.txt" "$work/unread.list" "$host" "$ssh_user" \
      "$($local_scan && echo local || echo host)" "${roots[@]}" -- ${skips[@]+"${skips[@]}"} <<'PY'
import os, re, shlex, sys, unicodedata
found_f, apps_f, denied_f, unread_f, host, user, kind, *rest = sys.argv[1:]
cut = rest.index("--")   # no folder is "--": ./kiz scan refuses names starting with -
roots, given_skips = rest[:cut], rest[cut + 1:]
again = " ".join(shlex.quote(r) for r in roots)   # the same folders, and the folders skipped already
again += "".join(f" --skip {shlex.quote(x)}" for x in given_skips)
roots = [os.fsencode(r).rstrip(b"/") or b"/" for r in roots]
def inside(path, folder):   # path is folder or inside it; / holds every path (folder + "/" would be "//")
    return folder == b"/" or path == folder or path.startswith(folder + b"/")
apps, denied = set(), []
for rec in open(found_f, "rb").read().split(b"\0"):
    if rec[:1] == b"A" and rec[1:]:
        apps.add(rec[1:])
    elif rec[:1] == b"D" and rec.count(b"\t") >= 3:
        owner, group, mode, path = rec[1:].split(b"\t", 3)
        denied.append((owner.decode("ascii", "replace"), group.decode("ascii", "replace"), mode.decode("ascii", "replace"), path))
if kind == "host":   # a folder given with no lock file stays one app, so the scan says what it cannot check
    apps |= {r for r in roots if not any(inside(a, r) for a in apps)}
# never / itself (a lock file right in /, or / given): the OS is the host's part, and as an app the secret scan
# would pack the whole machine
apps.discard(b"/")
open(apps_f, "wb").write(b"".join(a + b"\0" for a in sorted(apps)))

BIDI = ("LRE", "RLE", "PDF", "LRO", "RLO", "LRI", "RLI", "FSI", "PDI")
def show(b):  # for the screen: what shown_name replaces (the same rule), and UTF-8 (a broken name is no error)
    return "".join("?" if unicodedata.category(c) == "Cc" or unicodedata.bidirectional(c) in BIDI else c
                   for c in b.decode("utf-8", "replace"))
def ok_name(x):
    return x if re.fullmatch(r"[A-Za-z0-9._-]{1,32}", x) else "?"
lines = []
if kind == "local" and denied:   # kiz server itself: this machine; "no apps there" would drop their problems
    lines.append("E\t" + "; ".join(f"{show(d[3])} ({ok_name(d[0])}:{ok_name(d[1])}, mode {ok_name(d[2])})" for d in denied))
denied = [d for d in denied if kind == "host"]
# not read: kiz server keeps the apps it has under them (findings.merge_host)
open(unread_f, "wb").write(b"".join((d[3].rstrip(b"/") or b"/") + b"\0" for d in denied))   # / stays /
for d in [d for d in denied if (d[3].rstrip(b"/") or b"/") in roots]:
    lines.append(f"W\t{show(d[3])} itself was not checked: it is {ok_name(d[0])}:{ok_name(d[1])}, mode {ok_name(d[2]).zfill(3)}, and "
                 f"{user or 'the SSH user'} (the SSH user) cannot open it. Give a folder that user can open, or let it "
                 f"open this one, then scan again:")
    lines.append(f"C\t./kiz scan {shlex.quote(host)} <folder>")
denied = [d for d in denied if (d[3].rstrip(b"/") or b"/") not in roots]
parents = sorted({d[3].rsplit(b"/", 1)[0] for d in denied})
tops = []
for par in parents:   # a parent inside another one counts for the outer one (data/users/alice -> data)
    if not any(par == t or par.startswith(t + b"/") for t in tops):
        tops.append(par)
who = user or "the SSH user"
for top in tops:
    group_d = [d for d in denied if d[3].startswith(top + b"/")]
    owner, group, mode, first = group_d[0]
    owner, group = ok_name(owner), ok_name(group)
    m = int(mode, 8) if re.fullmatch(r"[0-7]{1,4}", mode) else None
    if m is None:
        why = "kiz could not read its mode"
    elif user and owner == user:
        why = f"its mode does not let even its owner {owner} open it"
    elif m & 0o050 == 0o050:
        why = f"{who} (the SSH user) is neither {owner} nor in the group {group}"
    elif m & 0o500 == 0o500:
        why = f"its mode lets only its owner {owner} open it"
    else:
        why = "its mode lets no one but root open it"
    n = len(group_d)
    # the parent, when it is inside a folder asked for and neither is nor holds an app; else each folder
    whole = any(top != r and inside(top, r) for r in roots) and not any(inside(a, top) for a in apps)
    skips = [top] if whole else [d[3] for d in group_d]
    cmd = "" if any(show(x) != x.decode("utf-8", "replace") for x in [*skips, *roots, *map(os.fsencode, given_skips)]) else \
        f"./kiz scan {shlex.quote(host)} {again} " + " ".join(f"--skip {shlex.quote(os.fsdecode(x))}" for x in skips)
    try:
        cmd.encode()
    except UnicodeEncodeError:   # a name that is not UTF-8 (the scanned folder's, or one to skip): no command to copy
        cmd = ""
    them = "it" if len(skips) == 1 else "them"
    how = (":" if cmd else f" by giving ./kiz scan {shlex.quote(host)} the same folders with --skip and {them} "
           "(the names cannot be printed as a command to copy: a line break or another control character, or not UTF-8).")
    lines.append(f"W\t{n} folder{'s' if n > 1 else ''} under {show(top)} {'were' if n > 1 else 'was'} not checked: "
                 f"{show(first)} is {owner}:{group}, mode {mode.zfill(3) if m is not None else '?'}, and {why}. If an app "
                 f"(a lock file) is in there, let {who} open it. If it holds only data (a container's, for example), "
                 f"stop checking {them}{how}")
    if cmd:
        lines.append("C\t" + cmd)
open(denied_f, "w").write("\n".join(lines) + ("\n" if lines else ""))
PY
  then
    echo "kiz scan: could not list the apps, so nothing was scanned" >&2
    exit 1
  fi
  while IFS=$'\t' read -r kind text; do
    case "$kind" in
      W) warn "$text" ;;
      C) cmd_err "$text" ;;
      E) die "some folders on kiz server could not be opened by $(id -un), so nothing was scanned: $text. Make them readable for $(id -un), or scan the folders around them instead, then run again." ;;
    esac
  done < "$work/denied.txt"
  # LC_ALL=C: read bytes; in a UTF-8 locale read swallows the separator after a broken character
  while IFS= LC_ALL=C read -r -d '' d; do [[ -n "$d" ]] && args+=("$d"); done < "$work/apps.list"
fi
# the folder given that holds an app (the deepest one): without a repository, the name starts there
root_of() {
  local d="$1" r best=""
  for r in "${roots[@]}"; do
    r="${r%/}"
    # / holds every folder ("" would match none, and "$r"/* would be "//*")
    if [[ "$d" == "${r:-/}" || "$d" == "$r"/* ]] && (( ${#r} >= ${#best} )); then best="${r:-/}"; fi
  done
  printf '%s' "$best"
}
echo "==> $host: ${#args[@]} app folder(s)" >&2
if (( ${#args[@]} == 0 )) && ! $local_scan; then
  # nothing else says it: the dashboard shows no problem for apps that were never looked at
  echo "    Only the OS was checked (the apps checked before stay as they were). To check the libraries of your programs too, give the folder that holds them:" >&2
  cmd_err "./kiz scan $host <folder>"
  fill_err "<folder>" "a folder on $host that holds your programs, e.g. /home/webuser/scripts (every app under it is found)"
fi

# app_skips <app folder>: the folders given with --skip inside it, as a find expression that prunes them, for a find
# run in that folder (cd <app folder> && find .): its paths start with ./ there. Fixed text and quoted names only.
app_skips() {
  local expr="" folder
  for folder in ${skips[@]+"${skips[@]}"}; do
    [[ "$folder" == "$1"/* ]] || continue
    expr+="${expr:+ -o} -path $(kiz_remote_quote "./$(printf '%s' "${folder#"$1"/}" | sed 's/[][*?\\]/\\&/g')")"
  done
  [[ -z "$expr" ]] || printf '\\(%s \\) -prune -o ' "$expr"
}

apps_json="{}" used=$'\n'
for dir in "${args[@]}"; do
  dir_shown="$(shown_name "$dir")"
  # one name per app: two repos called "kiz" (different owners) get their parent's name in front
  name="$(shown_name "$(basename "$dir")")"
  name="${name#"${name%%[!.]*}"}"   # no leading dots: apps/*/ would skip it (.site -> site)
  name="${name:-app}"
  [[ "$used" != *$'\n'"$name"$'\n'* ]] || name="$(shown_name "$(basename "$(dirname "$dir")")")-$name"
  base="$name" n=2
  while [[ "$used" == *$'\n'"$name"$'\n'* ]]; do name="$base-$n"; n=$((n + 1)); done
  used+="$name"$'\n'
  echo "==> $host: app $name ($dir_shown)" >&2
  mkdir -p "$work/apps/$name"
  # Only lock / version files and Docker build files (Dockerfile, compose), never source code.
  # Each sub-project is an app of its own, so an app's lock and version files are its top folder's only
  # (each collected once); Docker files may sit in a subfolder (docker/Dockerfile).
  # the folders the Docker files search and its listing below skip (dependencies, logs): one list, so what the
  # search skips unread is listed. Not data/ and the like: a monorepo may call a service so (services/storage/).
  docker_skip="\\( -name node_modules -o -name vendor -o -name .git -o -name tmp -o -name log -o -name .venv -o -name venv \
    -o -name site-packages -o -name __pycache__ \\) -prune"
  collect="cd $(kiz_remote_quote "$dir") && { find . -maxdepth 1 -type f \\( \
    -name Gemfile.lock -o -name package-lock.json -o -name yarn.lock -o -name pnpm-lock.yaml -o -name go.mod -o -name go.sum \
    -o -name 'requirements*.txt' -o -name poetry.lock -o -name Pipfile.lock -o -name uv.lock -o -name composer.lock -o -name Cargo.lock \
    -o -name .ruby-version -o -name .node-version -o -name .nvmrc -o -name .python-version -o -name .tool-versions \\) -print0; \
    find . -maxdepth 3 $(app_skips "$dir")\\( \\( ! -readable -o -type d ! -executable \\) -prune \\) -o $docker_skip -o -type f -size -1024k \\( \
    -iname 'Dockerfile*' -o -iname '*.dockerfile' -o -iname 'Containerfile*' -o -iname 'docker-compose*.yml' -o -iname 'docker-compose*.yaml' \
    -o -iname 'compose*.yml' -o -iname 'compose*.yaml' \\) -print0; } |
    tar --hard-dereference --null -cf - -T -"
  if $local_scan; then
    # kiz server is this machine, and the secret scan reads the app here. What Betterleaks (v1.9.0, seen
    # 2026-11-15) would fail on or skip without a word stops the scan, so no result is dropped unchecked:
    # a folder it cannot open fails it, also one it skips (config/betterleaks.toml) but node_modules and .git,
    # which it never opens; a file it cannot read is skipped unsaid, but for those it skips anyway (by name, or
    # over 1,000,000 bytes). It never looks inside a folder it skips. Discovery stops at 6 levels: this is the whole app.
    if found="$(r "cd $(kiz_remote_quote "$dir") && LC_ALL=C find . $(app_skips "$dir")\( -name node_modules -o -name .git \) -prune \
      -o -type d \( ! -readable -o ! -executable \) -print0 -quit \
      -o -type d \( -name vendor -o -name .venv -o -name venv -o -name site-packages -o -name target -o -name dist \
      -o -name build -o -name __pycache__ -o -name .cache -o -name cache -o -name coverage -o -name .bundle \
      -o -name .pnpm-store -o -name .yarn -o -name out -o -name tmp -o -name log -o -name logs -o -name upload \
      -o -name uploads -o -name storage -o -name data -o -name backup -o -name backups -o -name files -o -name public \
      \) -prune \
      -o -type f -size -1000001c ! -readable ! -name .env $bl_skip-regextype posix-extended \
      ! -iregex '.*\\.(jsonl|ndjson|log|csv|tsv|dat|sql|dump|sqlite|sqlite3|db|xls|xlsx|parquet|pdf|png|jpe?g|gif|zip|gz|tar|wav|mp3|mp4)' \
      -print0 -quit" | tr -d '\0')"; then
      blocked=""
      [[ -z "$found" ]] || blocked="${dir%/}/${found#./}"
    else
      blocked="$dir"   # the check itself failed: nothing is known to be readable
    fi
    if [[ -n "$blocked" ]]; then
      echo "kiz scan: $(id -un) cannot open $(LC_ALL=C printf '%q' "$blocked") in app $name, so nothing was scanned (kiz server is this machine: what is not read would lose its results)." >&2
      echo "Let $(id -un) open it, or move it out of the app, then scan again:" >&2
      cmd_err "./kiz scan kiz-server $(printf '%q ' "${roots[@]}")"
      exit 1
    fi
    # folders Betterleaks does not look into for their name (.env, a name config/kiz.toml skips): sent as not read
    # by the secret scan only (their lock and Docker files are read), so kiz server keeps the secret values found
    # in them before (the kiz agent says the same of them)
    r "cd $(kiz_remote_quote "$dir") && LC_ALL=C find . $(app_skips "$dir")\( -name node_modules -o -name .git \) -prune \
      -o -type d \( -name .env $bl_skipd\) -printf '%p\\0' -prune -o -type d \( ! -readable -o ! -executable \) -prune" \
      > "$work/skipped-named" ||
      die "could not list the folders of app $name ($dir_shown) that the secret scan skips for their name, so nothing was sent; its earlier results are kept"
    while IFS= LC_ALL=C read -r -d '' f; do printf '%s\0' "${dir%/}/${f#./}" >> "$work/unread-secrets.list"; done < "$work/skipped-named"
  fi
  status=0
  r "$collect" | unpack "$work/apps/$name" app "$name" || status=$?
  [[ ! -e "$work/refused" ]] || exit 1
  if (( status )); then
    echo "kiz scan: could not read every file of app $name ($dir_shown), so nothing was sent; its earlier results are kept" >&2
    exit 1
  fi
  # what the Docker files search could not open (deeper than discovery reaches; a compose file root keeps 0600):
  # D<folder>, F<file>. A server's are sent as not read, so kiz server keeps the Docker settings found there before;
  # kiz server itself stops on D and F (it is this machine: nothing is left unread); a data folder (Q) is sent as
  # not read there too, as the check before the reads lets it be (the secret scan never opens it)
  # (a folder at the 3rd level is never opened by the search)
  r "cd $(kiz_remote_quote "$dir") && find . -maxdepth 3 $(app_skips "$dir")$docker_skip \
    -o -type d -path './*/*/*' -prune \
    -o -type d \( -path '*/upload' -o -path '*/upload/*' -o -path '*/uploads' -o -path '*/uploads/*' -o -path '*/storage' -o -path '*/storage/*' -o -path '*/data' -o -path '*/data/*' -o -path '*/backup' -o -path '*/backup/*' -o -path '*/backups' -o -path '*/backups/*' -o -path '*/files' -o -path '*/files/*' -o -path '*/public' -o -path '*/public/*' \) \
    \( ! -readable -o ! -executable \) -printf 'Q%p\\0' -prune \
    -o -type d \( ! -readable -o ! -executable \) -printf 'D%p\\0' -prune \
    -o -type f -size -1024k \( -iname 'Dockerfile*' -o -iname '*.dockerfile' -o -iname 'Containerfile*' -o -iname 'docker-compose*.yml' \
    -o -iname 'docker-compose*.yaml' -o -iname 'compose*.yml' -o -iname 'compose*.yaml' \) ! -readable -printf 'F%p\\0'" \
    > "$work/unreadable-docker" ||
    die "could not list the folders of app $name ($dir_shown) that the Docker files search could not open, so nothing was sent; its earlier results are kept"
  n_docker=0 first=""
  while IFS= LC_ALL=C read -r -d '' f; do
    kind="${f:0:1}" f="${dir%/}/${f:3}"   # D./x -> <dir>/x
    printf '%s\0' "$f" >> "$work/unread.list"
    # Q: a data folder (a database's, 0700): not read, but no WARN; discovery names it with the --skip to use
    [[ "$kind" != Q ]] || continue
    n_docker=$((n_docker + 1)); [[ -n "$first" ]] || first="$(LC_ALL=C printf '%q' "$f")"
  done < "$work/unreadable-docker"
  if (( n_docker )) && $local_scan; then
    echo "kiz scan: $(id -un) cannot open $first in app $name, so nothing was scanned (kiz server is this machine: what is not read would lose its results)." >&2
    echo "Let $(id -un) open it, then scan again:" >&2
    cmd_err "./kiz scan kiz-server $(printf '%q ' "${roots[@]}")"
    exit 1
  elif (( n_docker )); then
    warn "$n_docker folder(s) or file(s) of app $name were not searched for Docker files: ${ssh_user:-the SSH user} cannot open them (first: $first). Let ${ssh_user:-it} open them, then scan again."
  fi
  # Libraries are read from lock files only (never the code): say so when the folder has none, with what to do
  if [[ -z "$(find "$work/apps/$name" -maxdepth 4 -type f \( -name Gemfile.lock -o -name package-lock.json -o -name yarn.lock \
       -o -name pnpm-lock.yaml -o -name go.sum -o -name 'requirements*.txt' -o -name poetry.lock -o -name Pipfile.lock \
       -o -name uv.lock -o -name composer.lock -o -name Cargo.lock \) -print -quit)" ]]; then
    warn "app $name ($dir_shown): no lock file, so its libraries are not checked (kiz reads lock files, never the code)"
    echo "    kiz reads: requirements*.txt, Gemfile.lock, package-lock.json, yarn.lock, pnpm-lock.yaml, go.sum, composer.lock," >&2
    echo "               poetry.lock, Pipfile.lock, uv.lock, Cargo.lock (none found within 6 folders down)" >&2
    echo "    Python programs whose libraries were installed with pip: on $host, run this, then scan again:" >&2
    if [[ "$(utf8 "$dir")" != "$dir_shown" ]]; then   # cannot be copied from a terminal
      cmd_err "pip freeze > requirements.txt"
      echo "    Run it inside that app's folder (cd there first): the folder's name holds a control character, so kiz does not put it in the command" >&2
    else
      cmd_err "pip freeze > $(kiz_remote_quote "$dir")/requirements.txt"
    fi
    echo "    Shell scripts: the commands they run are OS packages, already checked" >&2
  fi
  if $local_scan; then
    # The code is read in place and never copied: the app folder is mounted read-only into a container
    # with no network (validation, which would send what it finds to the providers, stays off too).
    # Only the place and the rule are kept (--redact). A failed scan stops everything: storing "none
    # found" would drop the secrets found before.
    if [[ "$dir" == *[,\"]* ]]; then
      echo "kiz scan kiz-server: WARN: secrets in $name not checked (a , or \" in its folder name: $dir_shown)" >&2
    else
      mkdir -p "$work/secrets"
      # --oom-score-adj: when memory runs out, the kernel stops this scan first, not kiz itself
      if ! docker run --rm --oom-score-adj 1000 --network none --user "$(id -u):$(id -g)" \
          --mount "type=bind,src=$dir,dst=/scan/src/app,readonly" \
          --mount "type=bind,src=$work/betterleaks.toml,dst=/kiz/betterleaks.toml,readonly" \
          --mount "type=bind,src=$work/secrets,dst=/out" \
          "$bl_image" dir /scan/src/app --config /kiz/betterleaks.toml \
          --redact --no-banner --no-color --max-target-megabytes 1 --exit-code 0 --ignore-gitleaks-allow --report-format json \
          --report-path "/out/app-$name.json" \
          > "$work/betterleaks.log" 2>&1; then
        echo "kiz scan kiz-server: the secret scan of $name ($dir_shown) failed, so nothing was sent; its earlier results are kept:" >&2
        tail -5 "$work/betterleaks.log" >&2
        exit 1
      fi
    fi
  fi
  apps_json="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); d[sys.argv[2]]=sys.argv[3]; print(json.dumps(d))' "$apps_json" "$name" "$(utf8 "$dir")")"
  # The repository the app sits in (the nearest folder above with .git; a worktree's .git is a file):
  # the dashboard names a sub-project with it ("mono/front"), since "front" alone says little.
  # At most 3 folders up, and never the home folder or above: a dotfiles repository in the home folder
  # (or a stray /tmp/.git) is not the app's. Only the name is lost when it cannot be read.
  # A .git counts when it is a file (a worktree) or a folder with HEAD: an empty .git folder is no repository.
  repo="$(r "d=$(kiz_remote_quote "$dir"); n=0; while [ \"\$d\" != / ] && [ \"\$d\" != \"\$HOME\" ] && [ \$n -le 3 ] \\
    && [ ! -f \"\$d/.git\" ] && [ ! -f \"\$d/.git/HEAD\" ]; do d=\$(dirname \"\$d\"); n=\$((n + 1)); done; \\
    if [ \$n -le 3 ] && [ \"\$d\" != \"\$HOME\" ] && { [ -f \"\$d/.git\" ] || [ -f \"\$d/.git/HEAD\" ]; }; then printf '%s' \"\$d\"; fi" 2>/dev/null)" || repo=""
  if [[ -n "$repo" ]]; then utf8 "$repo" > "$work/apps/$name/.kiz-repo"; fi
  # without a repository, the dashboard names the app from the folder that was scanned ("blog/front")
  app_root="$(root_of "$dir")"
  if [[ -n "$app_root" ]]; then utf8 "$app_root" > "$work/apps/$name/.kiz-root"; fi
  # git remote: read the repository's .git/config (git itself is not needed). Credentials in the URL are dropped.
  # From the repository found above, not the app's folder: a sub-project (mono/web) has no .git of its own.
  # A worktree's .git is a file naming its folder inside the main .git (HEAD there, config in commondir).
  gitinfo=""
  if [[ -n "$repo" ]]; then
    # A .git file without a gitdir line is no repository (the app's own config and HEAD are not git's), and at
    # most 64 KB of each file is read: the target may be hostile (a huge file, a FIFO).
    gitinfo="$(r "cd $(kiz_remote_quote "$repo") && g=.git && c=.git; \
      if [ -f .git ]; then g=\$(head -c 4096 .git | sed -n 's/^gitdir: //p' | tr -d '\\r'); [ -n \"\$g\" ] || exit 0; \
        case \"\$g\" in /*) ;; *) g=\"\$PWD/\$g\" ;; esac; c=\"\$g\"; \
        if [ -f \"\$g/commondir\" ]; then m=\$(head -c 4096 \"\$g/commondir\" | tr -d '\\r\\n'); \
          case \"\$m\" in /*) c=\"\$m\" ;; *) c=\"\$g/\$m\" ;; esac; fi; fi; \
      [ -f \"\$c/config\" ] && head -c 65536 \"\$c/config\"; echo '@@HEAD@@'; [ -f \"\$g/HEAD\" ] && head -c 4096 \"\$g/HEAD\"; true" || true)"
  fi
  head_ref="${gitinfo##*@@HEAD@@}"
  head_ref="${head_ref//$'\n'/}"
  [[ "$head_ref" == "ref: refs/heads/"* ]] && printf '%s' "${head_ref#ref: refs/heads/}" > "$work/apps/$name/.kiz-branch"
  printf '%s' "${gitinfo%%@@HEAD@@*}" | python3 -c '
import configparser, re, sys
c = configparser.ConfigParser(strict=False, interpolation=None)
try:
    c.read_string(sys.stdin.read())
    u = c.get("remote \"origin\"", "url", fallback="").strip()
except configparser.Error:
    u = ""
m = re.match(r"^(?:ssh://)?git@([^:/]+)[:/](.+?)(?:\.git)?/?$", u) or re.match(r"^https?://(?:[^@/]+@)?([^/]+)/(.+?)(?:\.git)?/?$", u)
print(f"{m[1]} {m[2]}" if m and re.fullmatch(r"[A-Za-z0-9._-]+", m[1]) and re.fullmatch(r"[A-Za-z0-9._/-]+", m[2]) else "", end="")' > "$work/remote"
  read -r rhost rpath < "$work/remote" || true
  if [[ -n "${rhost:-}" && "$rhost" != *.* ]]; then
    # an SSH host alias (e.g. one deploy key per repo): `ssh -G` prints the real HostName without connecting
    # (awk reads to the end: exiting at the first match would stop ssh with SIGPIPE, a failure under pipefail)
    real="$(r "ssh -G $(kiz_remote_quote "$rhost") 2>/dev/null | awk '\$1 == \"hostname\" && !h {h = \$2} END {print h}'" || true)"
    if [[ "$real" == *.* ]]; then rhost="$real"; else rhost="github.com"; fi   # unresolved alias: GitHub is the usual case
  fi
  [[ -n "${rhost:-}" && -n "${rpath:-}" ]] && printf 'https://%s/%s' "$rhost" "$rpath" > "$work/apps/$name/.kiz-remote"
  rm -f "$work/remote"; rhost="" rpath=""
done

secrets_by=""
if $local_scan; then secrets_by='{"rescan": "./kiz scan kiz-server"}'; fi
# what was read, for kiz server to replace only that: the folders scanned, and under them the folders nobody read
# (the SSH user could not open them, or --skip). Names are bytes on the target: shown as UTF-8 like the apps.
[[ -f "$work/unread.list" ]] || : > "$work/unread.list"
[[ -f "$work/unread-secrets.list" ]] || : > "$work/unread-secrets.list"
if (( ${#skips[@]} )); then printf '%s\0' "${skips[@]}" >> "$work/unread.list"; fi
python3 - "$work/meta.json" "$host" "$kernel" "$uptime_s" "$reboot_required" "$apps_json" "${KIZ_SCAN_GROUP:-サーバ}" "$kernels" "$metrics" "$facts" "$secrets_by" "$work/unread.list" "$work/unread-secrets.list" ${roots[@]+"${roots[@]}"} <<'PY'
import json, os, sys, datetime, time
path, host, kernel, up, reboot, apps, group, kernels, metrics, facts, secrets_by, unread_f, unread_secrets_f = sys.argv[1:14]
utf8 = lambda b: b.decode("utf-8", "replace")
roots = [utf8(os.fsencode(r)) for r in sys.argv[14:]]
unread = sorted({utf8(u) for u in open(unread_f, "rb").read().split(b"\0") if u})
unread_secrets = sorted({utf8(u) for u in open(unread_secrets_f, "rb").read().split(b"\0") if u})
info, ports = {}, []
for line in facts.splitlines():
    k, _, v = line.partition("=")
    if k == "port":
        addr, _, proc = v.partition(" ")
        ports.append({"addr": addr, "proc": proc.strip()})
    elif k == "container":
        cname, _, image = v.partition(" ")
        info.setdefault("containers", []).append({"name": cname, "image": image.strip()})
    elif k:
        info[k] = v.strip()
info["ips"] = info.get("ips", "").split()
info["ports"] = sorted({(p["addr"], p["proc"]) for p in ports}, key=lambda x: (int(x[0].rsplit(":", 1)[-1]) if x[0].rsplit(":", 1)[-1].isdigit() else 0, x[0]))
info["ports"] = [{"addr": a, "proc": p} for a, p in info["ports"]]
kernels = [k for k in kernels.split() if k]
usage = {}
for line in metrics.splitlines():
    parts = line.split()
    if parts[:1] == ["cpu"] and len(parts) == 2:
        usage["CPU"] = int(parts[1]) / 10
    elif parts[:1] == ["mem"] and len(parts) == 2:
        usage["メモリ"] = int(parts[1]) / 10
    elif parts[:1] == ["disk"] and len(parts) == 3:
        usage[f"ディスク {parts[1]}"] = float(parts[2]) / 10
json.dump({"source": host, "group": group, "kernel": kernel, "kernels_installed": kernels,
           "uptime_days": int(up) // 86400 if up.isdigit() else None, "reboot_required": reboot == "true",
           "apps": json.loads(apps), "collected": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
           "usage": {"at": int(time.time()), "values": usage}, "info": info, "roots": roots, "unread": unread, "unread_secrets": unread_secrets,
           **({"secrets": json.loads(secrets_by)} if secrets_by else {})},
          open(path, "w"), ensure_ascii=False)
PY

# Intrusion detection and the OS configuration checks come from the Wazuh agent, not from this scan.
# When that agent does not report to this kiz server, scripts/scan-install.sh sets it up (below). Asked, read-only:
#   - kiz server's Wazuh: is $host registered, and connected? (agent_control -l, run on kiz server)
#   - $host: does the agent run at all (systemctl is-active), and does it reach kiz server's 1514? (1515, where
#     agents enroll, is not needed: each agent's key comes from ./kiz agent-key wazuh <name>)
# An agent can run and still report nowhere (seen 2026-11-14: towards a manager that was gone).
reaches() {   # reaches <address> <port...>: $host can open these ports of kiz server
  local addr="$1" port; shift
  for port in "$@"; do
    r "timeout 8 bash -c $(kiz_remote_quote "</dev/tcp/$addr/$port")" > /dev/null 2>&1 || return 1
  done
}
setup_line() {   # setup_line <script> <VAR=value...>: one line that runs a setup script as root on $host
  local script="$1" b64; shift
  # the script goes in as an argument: no temporary file another user could swap before sudo runs it
  b64="$(code_only "scripts/$script" | gzip -9nc | base64 | tr -d '\n')"
  # shellcheck disable=SC2016  # $(...) runs on $host, in the user's shell there
  printf 'sudo env %s bash -c "$(echo %s | base64 -d | gunzip)"' "$*" "$b64"
}
cannot_look() {   # cannot_look <status>: why a kiz agent looked at nothing (scan_status.CANNOT_LOOK)
  case "$1" in
    no_scanner) echo "Betterleaks is not installed (the line could not download it from github.com)" ;;
    bad_hash) echo "its files changed after the line put them there" ;;
    no_isolation) echo "this server cannot run Betterleaks without network and as each app's owner (unshare and setpriv)" ;;
    no_key | no_state) echo "it could not write /var/lib/kiz-agent" ;;
    *) echo "$1" ;;
  esac
}
zabbix_line() {   # zabbix_line <kiz server address>: install or re-point the Zabbix agent (with its own key)
  local server="$1"
  [[ "$server" == "<"* ]] || server="$(printf '%q' "$server")"
  local fpr
  fpr="$(version_of ZABBIX_REPO_KEY_FPR)" || exit 1
  [[ "$fpr" =~ ^[0-9A-F]{40}$ ]] || die "ZABBIX_REPO_KEY_FPR in versions.env is $fpr, not a key's fingerprint (40 hex, upper case)"
  setup_line zabbix-agent-setup.sh "ZABBIX_VERSION=$(version_of ZABBIX_VERSION)" "ZABBIX_SERVER=$server" \
    "ZABBIX_HOSTNAME=$(printf '%q' "$host")" "KIZ_TARGET_HOSTNAME=$(printf '%q' "$target_hostname")" \
    "ZABBIX_REPO_KEY_FPR=$fpr"
}
otel_line() {   # otel_line <kiz server address>: install or set up again the Collector (its own certificate)
  local server="$1" vars=() v
  [[ "$server" == "<"* ]] || server="$(printf '%q' "$server")"
  for v in OTELCOL_VERSION OTELCOL_SHA256_LINUX_X64 OTELCOL_SHA256_LINUX_ARM64 STEP_VERSION STEP_SHA256_LINUX_X64 STEP_SHA256_LINUX_ARM64; do
    vars+=("$v=$(version_of "$v")") || exit 1
  done
  # what scripts/otel-agent-setup.sh takes (kiz_otel_inputs): any other value, and the line would be refused there
  for v in "${vars[@]}"; do
    case "$v" in
      *_VERSION=*) [[ "${v#*=}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] ;;
      *) [[ "${v#*=}" =~ ^[0-9a-f]{64}$ ]] ;;
    esac || die "${v%%=*} in versions.env is ${v#*=}, not a version (0.166.0) or a sha256 (64 hex)"
  done
  setup_line otel-agent-setup.sh "OTEL_HOSTNAME=$(printf '%q' "$host")" "KIZ_SERVER=$server" \
    "KIZ_TARGET_HOSTNAME=$(printf '%q' "$target_hostname")" "KIZ_CA_PORT=$otel_ca_port" "KIZ_OTLP_PORT=$otel_otlp_port" "${vars[@]}"
}
falco_line() {   # falco_line: install or set up again Falco, whose events the Wazuh agent sends (docs/decisions.md 83.)
  local vars=() v
  for v in FALCO_VERSION FALCO_SHA256_LINUX_X64 FALCO_SHA256_LINUX_ARM64 FALCO_INCUBATING_RULES_VERSION \
           FALCO_INCUBATING_RULES_SHA256 FALCO_SANDBOX_RULES_VERSION FALCO_SANDBOX_RULES_SHA256; do
    vars+=("$v=$(version_of "$v")") || exit 1
  done
  # what scripts/falco-agent-setup.sh takes (kiz_falco_inputs): any other value, and the line would be refused there
  for v in "${vars[@]}"; do
    case "$v" in
      *_VERSION=*) [[ "${v#*=}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] ;;
      *) [[ "${v#*=}" =~ ^[0-9a-f]{64}$ ]] ;;
    esac || die "${v%%=*} in versions.env is ${v#*=}, not a version (0.45.2) or a sha256 (64 hex)"
  done
  setup_line falco-agent-setup.sh "FALCO_AGENT_NAME=$(printf '%q' "$host")" \
    "KIZ_TARGET_HOSTNAME=$(printf '%q' "$target_hostname")" "${vars[@]}"
}
crowdsec_line() {   # crowdsec_line: install or set up again CrowdSec, whose alerts the Wazuh agent sends (docs/decisions.md 83.)
  local vars=() v items
  for v in CROWDSEC_VERSION CROWDSEC_SHA256_LINUX_X64 CROWDSEC_HUB_COMMIT CROWDSEC_SECLISTS_COMMIT; do
    vars+=("$v=$(version_of "$v")") || exit 1
  done
  # what scripts/crowdsec-agent-setup.sh takes (kiz_cs_inputs): any other value, and the line would be refused there
  for v in "${vars[@]}"; do
    crowdsec_pin_ok "${v%%=*}" "${v#*=}" ||
      die "${v%%=*} in versions.env is ${v#*=}, not a version (1.8.2), a commit (40 hex) or a sha256 (64 hex)"
  done
  # the rule and data files to fetch, with their sha256 (scripts/crowdsec-items.txt without its comments)
  items="$(awk 'NF && !/^#/' scripts/crowdsec-items.txt | gzip -9nc | base64 | tr -d '\n')" \
    || die "could not read scripts/crowdsec-items.txt (the files CrowdSec's line fetches); get the kiz folder again"
  setup_line crowdsec-agent-setup.sh "CROWDSEC_AGENT_NAME=$(printf '%q' "$host")" \
    "KIZ_TARGET_HOSTNAME=$(printf '%q' "$target_hostname")" "${vars[@]}" "KIZ_CROWDSEC_ITEMS_GZ=$items"
}
# the ports the targets reach kiz's CA and gateway on: kiz server's KIZ_CA_PORT and KIZ_OTLP_PORT (otel-hosts says them)
otel_ca_port=9000 otel_otlp_port=4318
add_agents() {   # add_agents wazuh|zabbix|otel|falco|crowdsec ...: the steps for the agents $host lacks
  # where kiz server is, as $host sees it: the same order as scripts/on-server.sh
  local server="${KIZ_SERVER:-}" manager="" here="" dev="" ports=() want n=1 sock="-o ControlPath=~/.ssh/kiz-tunnel-%C"
  for want in "$@"; do
    case "$want" in wazuh) ports+=(1514) ;; zabbix) ports+=(10051) ;; otel) ports+=("$otel_ca_port" "$otel_otlp_port") ;; esac
  done
  if [[ -z "$server" && -f .kiz-server ]]; then server="$(kiz_server_name 2> /dev/null)" || server=""; fi
  if [[ -n "$server" && "$server" != -* ]]; then
    # (awk reads to the end: exiting at the first match would stop ssh with SIGPIPE, a failure under pipefail)
    manager="$(ssh -G -- "$server" 2>/dev/null | awk '$1 == "hostname" && !h {h = $2} END {print h}')" || manager=""
  elif [[ -z "${KIZ_LOCAL:-}" ]] && command -v aws > /dev/null && [[ -x scripts/dev-ec2.sh ]] &&
       [[ "$(scripts/dev-ec2.sh status 2>/dev/null)" == *running* ]]; then
    dev=1   # the development EC2: its security group lets in only the IPs a developer allowed (./dev ec2 allow-agent)
    manager="$(scripts/dev-ec2.sh ip 2>/dev/null)" || manager=""
  elif grep -qx kiz-wazuh.manager-1 < <(docker ps --format '{{.Names}}' 2>/dev/null); then
    here=1   # kiz server is this machine: the address $host sees it at is the client end of this ssh
    # shellcheck disable=SC2016  # expanded on $host
    manager="$(r 'printf "%s" "${SSH_CLIENT%% *}"' 2>/dev/null)" || manager=""
  fi
  [[ "$manager" =~ ^[A-Za-z0-9][A-Za-z0-9.:-]*$ ]] || manager=""
  local address="$manager" tunnel="" let_in=""
  if [[ -z "$manager" ]]; then
    address="<address>"
  elif ! reaches "$manager" "${ports[@]}"; then
    if [[ -n "$here" ]]; then
      tunnel=1 address=127.0.0.1   # a PC, or WSL behind NAT, is not reachable from a server: the user's ssh connects them
    elif [[ -n "$dev" ]]; then
      let_in=1
      echo "    $host cannot reach the development EC2 ($manager) on ${ports[*]} (tcp): its security group lets in only the servers a developer allowed." >&2
    else
      local listen=()
      [[ " $* " != *" wazuh "* && " $* " != *" zabbix "* ]] || listen+=("KIZ_AGENT_LISTEN=0.0.0.0")
      [[ " $* " != *" otel "* ]] || listen+=("KIZ_OTLP_LISTEN=0.0.0.0")
      echo "    $host cannot reach kiz server ($manager) on ${ports[*]} (tcp). Open them on kiz server" >&2
      echo "    (${listen[*]} in its .env, then ./kiz update) and in any firewall between." >&2
    fi
  fi
  # each step names the machine it runs on: the target's line was once run on the PC (2026-11-14)
  local here_name
  here_name="$(hostname 2>/dev/null || echo "this machine")"
  if [[ -z "$target_hostname" ]]; then
    # the line stops on any machine whose host name is not $host's: without one it could run on the PC too
    echo "    To add them: $host's host name is ${target_hostname_read:-(empty)} (hostname -f there), so the line to run on $host could not tell it from another machine, and kiz gives none." >&2
    echo "    1. On $host (log in with: ssh $host): give it a host name of its own:" >&2
    cmd_err "sudo hostnamectl set-hostname <name>"
    fill_err "<name>" "a name for $host, e.g. $host"
    echo "    2. On this machine ($here_name), in the kiz folder: scan it again for the line:" >&2
    cmd_err "./kiz scan $host"
    return 0
  fi
  echo "    To add them:" >&2
  if [[ -n "$let_in" ]]; then
    # the address the EC2 sees is $host's way out to the internet, which this machine cannot see (a jump host, NAT)
    echo "    $n. On $host (log in with: ssh $host): print the address it goes out to the internet from:" >&2
    cmd_err "curl -s https://checkip.amazonaws.com"
    n=$((n + 1))
    echo "    $n. On this machine ($here_name), in the kiz folder: let that address in on the development EC2 (the agents' ports, that address only):" >&2
    cmd_err "./dev ec2 allow-agent <ip> $(printf '%q' "$host")"
    fill_err "<ip>" "the address step $((n - 1)) printed"
    n=$((n + 1))
  fi
  if [[ -n "$tunnel" ]]; then
    echo "    $n. On this machine ($here_name): connect $host to it over ssh, since $host cannot reach it on ${ports[*]}" >&2
    echo "       (the connection stays in the background and ends when this machine sleeps or restarts):" >&2
    local forwards="" port
    for port in "${ports[@]}"; do forwards+=" -R $port:127.0.0.1:$port"; done
    # -f: in the background once connected; the control socket stops it by name (no process id to find)
    cmd_err "ssh -f -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -o ControlMaster=yes $sock$forwards $host"
    n=$((n + 1))
  fi
  # each line, then its key: after the line, not before, since copying the line from this screen would take the key
  # off the clipboard (2026-11-15)
  local line filled=""
  for want in "$@"; do
    case "$want" in
      zabbix)
        line="$(zabbix_line "$address")"
        echo "    $n. On $host (log in with: ssh $host): run this once. It asks for your sudo password, then stops at Agent key:" >&2
        cmd_err "$line"
        if [[ "$address" == "<address>" && -z "$filled" ]]; then filled=1; fill_err "<address>" "the IP address or name $host reaches kiz server at"; fi
        n=$((n + 1))
        echo "    $n. When it stops at Agent key:, on this machine ($here_name), in the kiz folder: put $host's own Zabbix key on its clipboard (it is not shown; kiz server makes $host's Zabbix host with it), then paste it there:" >&2
        cmd_err "./kiz agent-key --copy zabbix $(printf '%q' "$host")"
        n=$((n + 1)) ;;
      otel)
        line="$(otel_line "$address")"
        echo "    $n. On $host (log in with: ssh $host): run this once. It asks for your sudo password, then stops at OTel key:" >&2
        cmd_err "$line"
        if [[ "$address" == "<address>" && -z "$filled" ]]; then filled=1; fill_err "<address>" "the IP address or name $host reaches kiz server at"; fi
        n=$((n + 1))
        echo "    $n. When it stops at OTel key:, on this machine ($here_name), in the kiz folder: put a key for $host on its clipboard (it is not shown; it holds for 15 minutes, once), then paste it there:" >&2
        cmd_err "./kiz agent-key --copy otel $(printf '%q' "$host")"
        n=$((n + 1)) ;;
      falco)   # no port of its own: its events go with the Wazuh agent's
        line="$(falco_line)"
        echo "    $n. On $host (log in with: ssh $host): run this once, after the Wazuh agent is set up. It asks for your sudo password:" >&2
        cmd_err "$line"
        n=$((n + 1)) ;;
      crowdsec)   # no port of its own either: its alerts go with the Wazuh agent's
        line="$(crowdsec_line)"
        echo "    $n. On $host (log in with: ssh $host): run this once, after the Wazuh agent is set up. It asks for your sudo password:" >&2
        cmd_err "$line"
        n=$((n + 1)) ;;
    esac
  done
  if [[ -n "$tunnel" ]]; then
    echo "    The agents report only while that ssh runs. To stop it, on this machine ($here_name):" >&2
    cmd_err "ssh $sock -O exit $host"
    echo "    For lasting use, kiz server must be a machine $host can reach." >&2
  fi
}
# What kiz server receives from $host: the Wazuh agent (intrusion detection, OS configuration checks) and the
# Zabbix agent (up/down, load). Stored with the scan (monitoring.json) for the dashboard's "監視" lines.
wazuh_state=unknown zabbix_state=unknown otel_state=unknown install_failed=""
# id_field <id>: the agent's id on kiz server's Wazuh as a JSON field (the dashboard links to its page), digits only
id_field() { if [[ "$1" =~ ^[0-9]{1,8}$ ]]; then printf ', "wazuhId": "%s"' "$1"; fi; }
# Whether $host has the sudo command at all (a shared host has none): without it none of kiz's
# agents can go there, so the scan says what that leaves unwatched instead of each missing agent, the setup and lines
# that cannot run there (decided 2026-12-29, 1-A). A sudo that refuses or asks is scripts/scan-install.sh's to say.
# Nothing is kept: each scan asks again, so the scan after sudo comes sets up the agents. "" (ssh failed): as before.
sudo_there=""
if ! $local_scan; then
  sudo_there="$(r 'if command -v sudo >/dev/null 2>&1; then echo yes; else echo no; fi' 2>/dev/null)" || sudo_there=""
  # kiz logs in as root (the user ssh -G names): installing sudo is up to the user
  if [[ "$sudo_there" == no && "$(ssh -G -- "$host" 2>/dev/null | awk '$1 == "user" {u = $2} END {print u}')" == root ]]; then
    sudo_there=root
  fi
fi
if [[ "$sudo_there" == no || "$sudo_there" == root ]]; then
  # what a scan over SSH reads (above): the OS packages, the kernels and reboot-required (without a package database,
  # neither), the folders given
  printf '%s %s\n' "$(paint_err '1;36' 'NOTE:')" "$host has no sudo, so kiz cannot put its agents there. On $host:" >&2
  if [[ -n "$os_packages" ]]; then
    printf '  checked:     its OS packages (vulnerabilities, end of life) and whether it needs a restart, on every\n               ./kiz scan %s; the apps in a folder, when you give it: ./kiz scan %s <folder>\n' "$host" "$host" >&2
  else
    printf '  checked:     the apps in a folder (vulnerabilities, end of life), when you give it:\n               ./kiz scan %s <folder>\n' "$host" >&2
  fi
  cat >&2 <<NOTE
  not watched: whether it is up; its CPU, memory and disk; break-ins (changed system files, suspicious
               logins, weak OS settings); SSH password guessing and probes of its web servers;
               secret values (keys, passwords) left in its apps' files
NOTE
  if [[ "$sudo_there" == root ]]; then
    echo "  To have it watched, install sudo there (on $host, as root: apt-get install -y sudo, or dnf install -y sudo), then scan it again." >&2
  else
    echo "  To have it watched, use a server where your user can run sudo (a VPS), or ask the hosting company for sudo." >&2
  fi
  # not asked (an agent set up before sudo went would still report)
  printf '{"wazuh": "unknown", "zabbix": "unknown", "otel": "unknown"}\n' > "$work/monitoring.json"
elif ! $local_scan; then
  running=false
  if [[ "$(r 'systemctl is-active wazuh-agent 2>/dev/null' || true)" == active ]]; then running=true; fi
  state="" wazuh_id=""
  if listed="$(scripts/on-server.sh ./kiz exec -T wazuh.manager /var/ossec/bin/agent_control -l 2>/dev/null)"; then
    state="$(awk -v h="$host" -F', ' '$2 == ("Name: " h) {print $NF; exit}' <<< "$listed")"
    wazuh_id="$(awk -v h="$host" -F', ' '$2 == ("Name: " h) {sub(/^ *ID: /, "", $1); print $1; exit}' <<< "$listed")"
    [[ -n "$state" ]] || state=none
  fi
  older="" versions=unknown
  if [[ "$state" == Active ]] &&
     outdated="$(scripts/on-server.sh ./kiz exec -T wazuh.manager /var/ossec/bin/agent_upgrade -l 2>/dev/null)" &&
     grep -qE '^(All agents are updated\.|Total outdated agents: [0-9]+)' <<< "$outdated"; then
    # agent_upgrade prints its errors on stdout with exit 0: only its last line says the list is whole
    versions=known
    older="$(awk -v h="$host" '$1 ~ /^[0-9]+$/ && $2 == h && $3 == "Wazuh" {print $4; exit}' <<< "$outdated")"
  fi
  lacking=()
  if [[ "$state" == Active && "$versions" == unknown ]]; then
    wazuh_state=active
    warn_cmd "could not check whether the Wazuh agent of $host runs kiz server's version (kiz server's Wazuh did not answer). Whether kiz server's parts run:" "$(status_cmd)"
  elif [[ "$state" == Active && -n "$older" ]]; then
    # the agents refuse Wazuh's remote upgrade (docs/decisions.md, 64.): the same line changes the version
    wazuh_state=active
    warn "the Wazuh agent of $host runs $older, not kiz server's version."
    lacking+=(wazuh)
  elif [[ "$state" == Active ]]; then
    wazuh_state=active
    # registered through port 1515 before kiz closed it, or added by a person, without a key from kiz (docs/decisions.md, 3.):
    # whoever registered it holds that key, so its reports may not be $host's. The line again gives it its own.
    keyed="$(scripts/on-server.sh ./kiz agent-key keyed wazuh "$host" 2>/dev/null)" || keyed=""
    case "$keyed" in
      kiz)
        # its kiz agent: the line from before the kiz agent had none, or the agent stopped running it (the same rule
        # as ./kiz scan's list). Its printed answer: docker exec exits 1 for a stopped kiz-core too
        said="$(printf '%s\n' "$listed" | scripts/on-server.sh ./kiz core kiz-agent-reported "$host" 2>/dev/null)" || said=""
        case "$said" in
          kiz-reported=ok|kiz-reported=not-connected) ;;
          kiz-reported=never)
            warn "no report from the kiz agent of $host yet (it was set up before kiz added the kiz agent, or the kiz agent does not run). ./kiz scan $host sets it up again."
            lacking+=(wazuh) ;;
          kiz-reported=cannot:no_scanner|kiz-reported=cannot:bad_hash)
            warn "the kiz agent of $host could not look for secret values: $(cannot_look "${said#kiz-reported=cannot:}"). ./kiz scan $host sets it up again."
            lacking+=(wazuh) ;;
          kiz-reported=cannot:*)
            warn "the kiz agent of $host could not look for secret values: $(cannot_look "${said#kiz-reported=cannot:}")." ;;
          kiz-reported=skip)
            warn "the kiz agent of $host uses an older list of files to skip (config/kiz.toml [secrets] skip). ./kiz scan $host sets it up again."
            lacking+=(wazuh) ;;
          kiz-reported=old)
            warn "the kiz agent of $host is an older version that does not look for secret values. ./kiz scan $host sets it up again."
            lacking+=(wazuh) ;;
          kiz-reported=older)
            warn "the kiz agent of $host is an older version that does not send whether the server needs a restart, nor its containers. ./kiz scan $host sets it up again."
            lacking+=(wazuh) ;;
          kiz-reported=nofiles)
            warn "the kiz agent of $host is an older version whose apps' lock files kiz server does not check. ./kiz scan $host sets it up again."
            lacking+=(wazuh) ;;
          kiz-reported=noos)
            warn "the kiz agent of $host is an older version that does not send the OS package list. ./kiz scan $host sets it up again."
            lacking+=(wazuh) ;;
          kiz-reported=settings)
            warn "the agents of $host were set up by an older kiz, without this one's security settings. ./kiz scan $host sets them up again."
            lacking+=(wazuh) ;;
          kiz-reported=stale:*)
            warn "no report from the kiz agent of $host for ${said#kiz-reported=stale:} hours (it runs once a day). ./kiz scan $host sets it up again."
            lacking+=(wazuh) ;;
          kiz-reported=unknown)
            warn_cmd "could not check whether the kiz agent of $host reports (kiz server could not read the kiz agents' reports). Whether kiz server's parts run:" "$(status_cmd)" ;;
          *) warn_cmd "could not check whether the kiz agent of $host reports to kiz server (kiz server did not answer, or runs an older kiz: then ./kiz update on kiz server). Whether kiz server's parts run:" "$(status_cmd)" ;;
        esac ;;
      busy)
        warn_cmd "another ./kiz agent-key or ./kiz update is changing kiz server's Wazuh agents, so kiz did not check $host's Wazuh registration now. Run this again in a minute:" "./kiz scan $(printf '%q' "$host")" ;;
      other|none)
        warn "kiz server's Wazuh has a registration of $host whose key kiz did not make (registered through port 1515 before kiz closed it, or added by a person), so what it reports as $host may not come from $host."
        lacking+=(wazuh) ;;
      *) warn_cmd "could not check whether kiz made the key of $host's Wazuh registration (kiz server did not answer, or runs an older kiz: then ./kiz update on kiz server). Whether kiz server's parts run:" "$(status_cmd)" ;;
    esac
  elif [[ -z "$state" && "$running" == true ]]; then
    warn_cmd "could not check whether the Wazuh agent of $host reports to kiz server (kiz server's Wazuh did not answer). Whether kiz server's parts run:" "$(status_cmd)"
  elif [[ "$state" == none && "$running" == true ]]; then
    wazuh_state=none
    warn "the Wazuh agent runs on $host but does not report to this kiz server: no intrusion detection or OS configuration checks reach kiz."
    lacking+=(wazuh)
  elif [[ -n "$state" && "$state" != none ]]; then
    wazuh_state=stopped
    warn "the Wazuh agent of $host is registered on this kiz server but $state."
    lacking+=(wazuh)
  elif [[ "$running" != true ]]; then
    wazuh_state=none
    warn "no intrusion detection or OS configuration checks on $host (no Wazuh agent)."
    lacking+=(wazuh)
  fi
  # the Zabbix agent: the hosts registered on kiz server's Zabbix (a list without its end line is not known)
  zerr="$work/zabbix-hosts.err"
  if zlist="$(scripts/on-server.sh ./kiz core zabbix-hosts 2>"$zerr")" && grep -q '^zabbix-hosts: complete' <<< "$zlist"; then
    zabbix_state="$(awk -F'\t' -v h="$host" '$1 == "zabbix" && $2 == h {print $3; exit}' <<< "$zlist")"
    case "$zabbix_state" in
      available) ;;
      # registered, no data yet: just set up, or sending to kiz server's old address (the dev EC2 moved,
      # 2026-11-15). Zabbix cannot tell them apart; the line again re-points it and changes nothing else.
      unknown) zabbix_state=pending
        # its host is made at ./kiz agent-key --copy zabbix, before the key is pasted on $host
        warn "the Zabbix agent of $host is registered on this kiz server but no data has arrived yet: just set up, wait a minute or two (and paste the key where its line waits at Agent key:); set up earlier, run its line again (below)."
        lacking+=(zabbix) ;;
      unavailable) zabbix_state=stopped
        warn "the Zabbix agent of $host is registered on this kiz server but sends no data."; lacking+=(zabbix) ;;
      *) zabbix_state=none
        if [[ "$host" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
          warn "no up/down or load monitoring of $host (no Zabbix agent)."; lacking+=(zabbix)
        else   # Zabbix's host names have no @: the agent would never register, and these steps would repeat
          warn_cmd "no up/down or load monitoring of $host (no Zabbix agent), and Zabbix cannot take \"$host\" as a host name (no @). Give it a name in ~/.ssh/config (Host <name>, with HostName and User), then:" "./kiz scan <name>"
          fill_err "<name>" "the name you gave it in ~/.ssh/config"
        fi ;;
    esac
    # registered before 2026-11-21 with the key every server shared: another server holding it could send as $host
    if awk -F'\t' -v h="$host" '$1 == "zabbix-shared" && $2 == h {f = 1} END {exit !f}' <<< "$zlist"; then
      warn "the Zabbix agent of $host sends with the key every server shares, so another server could send as $host. Its line again gives it its own key (below); until then it keeps sending as it is."
      [[ " ${lacking[*]-} " == *" zabbix "* ]] || lacking+=(zabbix)
    fi
  else
    warn_cmd "could not check whether $host's Zabbix agent reports to kiz server (kiz server's Zabbix did not answer). Whether kiz server's parts run:" "$(status_cmd)"
  fi
  # the Collector (disk and memory over OTLP, docs/decisions.md 86.): what kiz server's gateway saw of $host
  if olist="$(scripts/on-server.sh ./kiz core otel-hosts 2>/dev/null)" && grep -q '^otel-hosts: complete' <<< "$olist"; then
    read -r otel_ca_port otel_otlp_port < <(awk -F'\t' '$1 == "otel-ports" && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ {p = $2 " " $3} END {print (p == "" ? "9000 4318" : p)}' <<< "$olist")
    ostate="$(awk -F'\t' -v h="$host" '$1 == "otel" && $2 == h {print $3; exit}' <<< "$olist")"
    case "$ostate" in
      ok) otel_state=active
        # set up before 2027-01-02: its hourly look-up of kiz server's address writes the file even when it is the same
        look_up="$(r 'cat /opt/kiz-otel/bin/kiz-otel-hosts 2>/dev/null' || true)"
        if [[ -n "$look_up" && "$look_up" != *"the same address"* ]]; then
          warn "The Collector of $host works, but writes below /etc each hour, which Falco tells as a High alert. Its line again stops that (below)."
          lacking+=(otel)
        fi ;;
      expired) otel_state=stopped
        warn "the certificate the Collector of $host sends with has ended (it was not renewed for 5 days or more: $host was off, or could not reach kiz's CA), so kiz server takes no values from it. Its line again gives it a new one, with a new key (below)."
        lacking+=(otel) ;;
      silent:*) otel_state=stopped
        warn "no values from the Collector of $host for ${ostate#silent:} minutes ($host is off, its Collector stopped, or it cannot reach kiz server). Run its line again (below)."
        lacking+=(otel) ;;
      *) otel_state=none
        warn "no disk or memory values from $host yet (no Collector sends them to kiz server; if you ran its line a minute ago, scan again in a minute)."
        lacking+=(otel) ;;
    esac
    machines="$(awk -F'\t' -v h="$host" '$1 == "otel-machines" && $2 == h && $3 ~ /^[0-9]+$/ {print $3; exit}' <<< "$olist")"
    if [[ -n "$machines" ]]; then
      warn "$machines machines have sent values as $host: a copy of $host (a cloned server or image), or a machine that used $host's key before $host did. On each machine that should not be $host, stop it: sudo systemctl disable --now kiz-otel-collector kiz-otel-renew.timer"
    fi
  else
    warn_cmd "could not check whether the Collector of $host sends to kiz server (kiz server did not answer, or runs an older kiz: then ./kiz update on kiz server). Whether kiz server's parts run:" "$(status_cmd)"
  fi
  # Falco (docs/decisions.md 83.): its events reach kiz server only through the Wazuh agent, so its line comes after
  # the Wazuh agent's (lacking lists wazuh first)
  if [[ "$(r 'systemctl is-active kiz-falco 2>/dev/null' || true)" != active ]]; then
    warn "no Falco on $host: what happens inside its containers and who reads its sensitive files (/etc/shadow) are not told."
    lacking+=(falco)
  elif r 'cat /etc/systemd/system/kiz-falco.service 2>/dev/null' | grep '/var/log/kiz-falco/' >/dev/null; then
    warn "Falco on $host writes its events to /var/log/kiz-falco, where kiz server no longer takes them from (on Ubuntu, other accounts than root may change that folder): run its line again."
    lacking+=(falco)
  else   # a Falco from before 2027-01-02 does not say what ran a program (docs/decisions.md 91.)
    rc=0
    falco_rules="$(r 'cat /opt/kiz-falco/rules.d/90-kiz_exceptions.yaml 2>/dev/null')" || rc=$?
    if (( rc == 255 )); then   # what came before the connection dropped says nothing
      warn "could not check how Falco on $host is set up (ssh failed). Falco runs there."
    elif (( rc != 0 )); then
      warn "the settings of Falco on $host are missing, or your user there cannot read them (/opt/kiz-falco/rules.d/90-kiz_exceptions.yaml): run its line again, which writes them so that kiz can check them."
      lacking+=(falco)
    elif [[ "$falco_rules" != *'proc.aexepath[7]'* ]]; then
      warn "Falco on $host is set up by an older kiz: kiz server cannot tell what apt and dpkg write there from what a person writes, and tells both. Run its line again."
      lacking+=(falco)
    fi
  fi
  # CrowdSec (docs/decisions.md 83. and 84.): the same, after the Wazuh agent's line. CrowdSec's own Linux build is
  # for x86_64 only, so no line for another CPU type
  # (running, but set up from other versions or rules than this kiz's: the line again)
  if [[ "$(r 'systemctl is-active kiz-crowdsec 2>/dev/null' || true)" == active ]] &&
     ! crowdsec_stamp_is_this_kizs "$(r 'cat /opt/kiz-crowdsec/kiz-stamp 2>/dev/null' || true)"; then
    warn "CrowdSec on $host was set up from other versions or rules than this kiz's (/opt/kiz-crowdsec/kiz-stamp): run its line again."
    lacking+=(crowdsec)
  elif [[ "$(r 'systemctl is-active kiz-crowdsec 2>/dev/null' || true)" != active ]]; then
    target_arch="$(awk '/^arch=/ && !d {sub(/^arch=/, ""); print; d = 1}' <<< "$facts")"
    if [[ "$target_arch" == x86_64 ]]; then
      warn "no CrowdSec on $host: SSH password guessing and probes of its web servers (nginx, Apache) are not told."
      lacking+=(crowdsec)
    else
      warn "no CrowdSec on $host: kiz puts CrowdSec only on x86_64 servers, and $host is ${target_arch:-of a CPU type kiz could not read}, so SSH password guessing and probes of its web servers are not told."
    fi
  fi
  # the names kiz's CA gives no certificate for (scripts/agent-key.sh, compose/step-ca/token.sh)
  if [[ " ${lacking[*]-} " == *" otel "* ]]; then
    case "$(printf '%s' "$host" | tr '[:upper:]' '[:lower:]')" in
      kiz-server | kiz-otlp | kiz-ca | localhost) otel_refused="is a name of kiz server's own" ;;
      *) otel_refused=""
         if [[ ! "$host" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || (( ${#host} < 2 || ${#host} > 128 )); then
           otel_refused="has characters a certificate's name cannot (letters, digits and . _ - only)"
         elif [[ "$host" =~ ^[0-9.]+$ ]]; then
           otel_refused="is an IP address, not a name"
         fi ;;
    esac
    if [[ -n "$otel_refused" ]]; then
      rest=()
      for want in "${lacking[@]}"; do [[ "$want" == otel ]] || rest+=("$want"); done
      lacking=(${rest[@]+"${rest[@]}"})
      warn_cmd "kiz's CA gives no certificate to \"$host\": it $otel_refused. Give it a name in ~/.ssh/config (Host <name>, with HostName and User), then:" "./kiz scan <name>"
      fill_err "<name>" "the name you gave it in ~/.ssh/config"
    fi
  fi
  # Wazuh's agent names: letters, digits and . _ -, 2 to 128 (./kiz agent-key makes keys for no other): the steps
  # for a user@host ssh name would end in a refusal, and come back on every scan
  if [[ ! "$host" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || (( ${#host} < 2 || ${#host} > 128 )); then
    rest=()
    for want in ${lacking[@]+"${lacking[@]}"}; do
      if [[ "$want" == falco || "$want" == crowdsec ]]; then
        :   # their alerts need the Wazuh agent, which this name cannot have
      elif [[ "$want" == wazuh ]]; then
        warn_cmd "Wazuh cannot take \"$host\" as an agent name (no @; letters, digits and . _ - only, 2 to 128 of them). Give it a name in ~/.ssh/config (Host <name>, with HostName and User), then:" "./kiz scan <name>"
        fill_err "<name>" "the name you gave it in ~/.ssh/config"
      else
        rest+=("$want")
      fi
    done
    lacking=(${rest[@]+"${rest[@]}"})
  fi
  # The Wazuh agent and the kiz agent: set up here, over kiz's ssh connection and $host's sudo (scripts/scan-install.sh),
  # when this is a scan of $host itself (a scan of folders only reads them, docs/decisions.md 75.), kiz server's list
  # of agents was read (else "missing" is not known) and $host has a host name of its own (the setup stops on any other
  # machine: add_agents says how to give it one)
  if [[ " ${lacking[*]-} " == *" wazuh "* && -n "$target_hostname" ]]; then
    rest=()
    for want in "${lacking[@]}"; do [[ "$want" == wazuh ]] || rest+=("$want"); done
    lacking=(${rest[@]+"${rest[@]}"})
    if (( ${#roots[@]} )); then
      warn_cmd "a scan of folders only reads them, so kiz did not set up the Wazuh agent and the kiz agent of $host. To set them up (sudo on $host; kiz asks for your password there if sudo asks for one):" "./kiz scan $(printf '%q' "$host")"
    elif [[ -z "$state" ]]; then
      warn_cmd "kiz server's Wazuh did not say whether $host is registered, so kiz did not set up its Wazuh agent and kiz agent. Whether kiz server's parts run, then scan again:" "$(status_cmd)"
    else
      echo "==> $host: setting up the Wazuh agent and the kiz agent (over ssh, with sudo there)" >&2
      if scripts/scan-install.sh "$host" "$target_hostname" "$ssh_sock"; then
        # what kiz server's Wazuh has now (stored with the scan)
        if listed="$(scripts/on-server.sh ./kiz exec -T wazuh.manager /var/ossec/bin/agent_control -l 2>/dev/null)"; then
          state="$(awk -v h="$host" -F', ' '$2 == ("Name: " h) {print $NF; exit}' <<< "$listed")"
          wazuh_id="$(awk -v h="$host" -F', ' '$2 == ("Name: " h) {sub(/^ *ID: /, "", $1); print $1; exit}' <<< "$listed")"
          # Pending: connected, until the manager has its first keep-alive
          case "$state" in Active) wazuh_state=active ;; Pending) wazuh_state=pending ;; "") wazuh_state=none ;; *) wazuh_state=stopped ;; esac
        fi
      else
        install_failed=1
      fi
    fi
  fi
  if (( ${#lacking[@]} )); then
    add_agents "${lacking[@]}"
  fi
  printf '{"wazuh": "%s", "zabbix": "%s", "otel": "%s"%s}\n' "$wazuh_state" "$zabbix_state" "$otel_state" "$(id_field "$wazuh_id")" > "$work/monitoring.json"
else
  # kiz server itself: its agents are ./kiz install's (step 8 prints the Wazuh line; Zabbix's runs in a container)
  wazuh_id=""
  if listed="$(./kiz exec -T wazuh.manager /var/ossec/bin/agent_control -l 2>/dev/null)"; then
    state="$(awk -F', ' '$2 == "Name: kiz-server" {print $NF; exit}' <<< "$listed")"
    wazuh_id="$(awk -F', ' '$2 == "Name: kiz-server" {sub(/^ *ID: /, "", $1); print $1; exit}' <<< "$listed")"
    case "$state" in Active) wazuh_state=active ;; "") wazuh_state=none ;; *) wazuh_state=stopped ;; esac
  fi
  if zlist="$(./kiz core zabbix-hosts 2>/dev/null)" && grep -q '^zabbix-hosts: complete' <<< "$zlist"; then
    zabbix_state="$(awk -F'\t' '$1 == "zabbix" && $2 == "kiz-server" {print $3; exit}' <<< "$zlist")"
    case "$zabbix_state" in available) ;; unknown) zabbix_state=pending ;; unavailable) zabbix_state=stopped ;; *) zabbix_state=none ;; esac
  fi
  printf '{"wazuh": "%s", "zabbix": "%s"%s}\n' "$wazuh_state" "$zabbix_state" "$(id_field "$wazuh_id")" > "$work/monitoring.json"
fi

if $local_scan; then
  echo "==> scanning on this kiz server" >&2
  tar -cf - -C "$work" . | ./kiz scan-ingest "$host"
else
  echo "==> sending to kiz server for scanning" >&2
  COPYFILE_DISABLE=1 tar --no-xattrs -cf - -C "$work" . | scripts/on-server.sh ./kiz scan-ingest "$host"
fi
# the OS was read and sent all the same; the agents' setup failed (scripts/scan-install.sh said why and what to run)
[[ -z "$install_failed" ]] || exit 1
