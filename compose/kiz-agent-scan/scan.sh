#!/bin/sh
# kiz-agent-scan (compose.yaml): Trivy on the lock and version files of the kiz agents' apps, as kiz-core writes them
# (kiz_core/agent_apps.py): in/<agent id>/<run>/, read-only here. Each run is scanned once, one at a time (Trivy takes
# about 1 GB of memory), and its report written to out/<agent id>/<run>.json, or <run>.failed (tried again after
# KIZ_AGENT_SCAN_RETRY_MINUTES). The official Trivy image as it is: POSIX sh, no bash.
set -u
dir="${KIZ_AGENT_SCAN_DIR:-/var/lib/kiz-agent-scan}"
every="${KIZ_AGENT_SCAN_EVERY:-60}"
retry="${KIZ_AGENT_SCAN_RETRY_MINUTES:-60}"

# kiz_scan_name <agent id> <run>: kiz-core's names only (agent_files.write's <run>.new is still being written)
kiz_scan_name() {
  case "$1" in '' | *[!0-9]*) return 1 ;; esac
  case "$2" in '' | *[!0-9a-f]*) return 1 ;; esac
  [ "${#1}" -ge 3 ] && [ "${#1}" -le 8 ] && [ "${#2}" -eq 16 ]
}

# kiz_scan_due <out> <name>: no report yet, and no failure within the last KIZ_AGENT_SCAN_RETRY_MINUTES
kiz_scan_due() {
  [ -f "$1/$2.json" ] && return 1
  if [ -f "$1/$2.failed" ] && [ -n "$(find "$1/$2.failed" -mmin "-$retry")" ]; then
    return 1
  fi
  return 0
}

# kiz_trivy <out> <name> <what> <command> <arguments...>: the report to <out>/<name>.json, or <name>.failed
kiz_trivy() {
  t_out="$1" t_name="$2" t_what="$3"
  shift 3
  t_command="$1"
  shift
  t_agent="${t_out##*/}"
  if trivy "$t_command" --quiet --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --offline-scan --skip-version-check \
    --disable-telemetry --cache-dir "$dir/out/.cache" --timeout 15m --format json -o "$t_out/.$t_name.tmp" "$@"; then
    mv -f "$t_out/.$t_name.tmp" "$t_out/$t_name.json" && rm -f "$t_out/$t_name.failed"
  else
    echo "kiz-agent-scan: Trivy failed on $t_what of agent $t_agent (run ${t_name%.os}); tried again in $retry minutes" >&2
    rm -f "$t_out/.$t_name.tmp"
    : > "$t_out/$t_name.failed"
  fi
}

kiz_scan_all() {
  for run_dir in "$dir"/in/*/*; do
    [ -d "$run_dir" ] && [ ! -L "$run_dir" ] && [ ! -L "${run_dir%/*}" ] || continue
    run="${run_dir##*/}"
    agent="${run_dir%/*}"
    agent="${agent##*/}"
    kiz_scan_name "$agent" "$run" || continue
    out="$dir/out/$agent"
    mkdir -p "$out" || continue
    if kiz_scan_due "$out" "$run"; then
      echo "kiz-agent-scan: scanning the apps of agent $agent (run $run)"
      # --offline-scan: Trivy asks no registry about the packages (a jar's name, for one): only its database is fetched.
      # --disable-telemetry, --skip-version-check: nothing of kiz server goes to Aqua. The OS list is not an app's.
      kiz_trivy "$out" "$run" "the apps" fs --skip-dirs "$run_dir/os" "$run_dir"
    fi
    # the OS package list (docs/decisions.md 78.): Trivy's rootfs scan, as of a server's own files
    if [ -d "$run_dir/os" ] && [ ! -L "$run_dir/os" ] && kiz_scan_due "$out" "$run.os"; then
      echo "kiz-agent-scan: scanning the OS packages of agent $agent (run $run)"
      kiz_trivy "$out" "$run.os" "the OS packages" rootfs --list-all-pkgs "$run_dir/os"
    fi
  done
  # the reports of runs kiz-core no longer has (a newer run, a server gone)
  for report in "$dir"/out/*/* "$dir"/out/*/.*.tmp; do
    [ -f "$report" ] || [ -L "$report" ] || continue
    agent="${report%/*}"
    agent="${agent##*/}"
    run="${report##*/}"
    run="${run#.}"
    run="${run%%.*}"
    [ -d "$dir/in/$agent/$run" ] || rm -f "$report"
  done
  for agent_dir in "$dir"/out/*/; do
    agent="${agent_dir%/}"
    agent="${agent##*/}"
    [ -d "$dir/in/$agent" ] || rmdir "$agent_dir" 2>/dev/null || true
  done
}

while :; do
  kiz_scan_all
  [ -z "${KIZ_AGENT_SCAN_ONCE:-}" ] || exit 0
  sleep "$every"
done
