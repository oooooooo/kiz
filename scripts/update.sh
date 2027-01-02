#!/usr/bin/env bash
# ./kiz update — after editing .env or config/kiz.toml, or to take a new version of kiz.
# Gets the new code (git), rebuilds kiz-core, checks the config, starts the stack and applies the
# config to Zabbix. Unlike ./kiz install it asks nothing, needs no sudo and sends no test message.
#   ./kiz update --dry-run [--notify]   what ./kiz update would change, and newer releases kiz does not
#                                       use yet; changes nothing (--notify: also send it, e.g. from cron)
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/lib/ui.sh
source scripts/lib/ui.sh

if [[ "${1:-}" == --dry-run ]]; then
  shift
  # git fetch only updates what this checkout knows about the remote: the running kiz stays as it is
  if [[ "$(git rev-parse --show-toplevel 2>/dev/null)" == "$(pwd -P)" ]] && git rev-parse -q --verify '@{u}' >/dev/null 2>&1; then
    git fetch -q || warn "git fetch failed: the changes below may be out of date"
    changes="$(git log --format='  %h %s' 'HEAD..@{u}')"
    if [[ -z "$changes" ]]; then
      say "code: up to date (./kiz update would take no new changes)"
    else
      say "./kiz update would take these changes of kiz:"
      printf '%s\n' "$changes"
      # --no-ext-diff: a diff tool set in the user's git config (difftastic, ...) prints another format
      versions="$(git diff --no-ext-diff --no-color HEAD '@{u}' -- versions.env | sed -n 's/^+\([A-Z_][A-Z0-9_]*=\)/  \1/p')"
      if [[ -n "$versions" ]]; then say "with these versions:"; printf '%s\n' "$versions"; fi
    fi
    [[ -z "$(git status --porcelain --untracked-files=no)" ]] ||
      warn "local changes in this folder: ./kiz update will not take new code until they are committed or stashed"
  else
    say "code: not a git checkout that tracks a branch, so new changes of kiz are not checked"
  fi
  say "newer releases that kiz does not use yet (they come with a later version of kiz):"
  rc=0
  scripts/update-dry-run.sh "$@" || rc=$?
  [[ $rc -eq 0 || $rc -eq 10 ]] || exit 1   # 10: newer releases exist, which is not an error here
  # on kiz server: the Wazuh registrations from before enrollment was closed, which ./kiz update removes once
  if [[ -f .env ]]; then
    checked=true
    gone="$(scripts/agent-key.sh prune wazuh --dry-run)" || checked=false
    if [[ -n "$gone" ]]; then
      say "./kiz update would close Wazuh's enrollment (port 1515) and remove these registrations kiz did not key (each server then needs its line again, which ./kiz update names):"
      printf '%s\n' "$gone"
    fi
    $checked || warn "could not check all of the Wazuh registrations ./kiz update would remove (see above)."
  fi
  exit 0
fi

[[ -f .env ]] || die_cmd ".env not found: kiz is not installed here yet. Install it:" "./kiz install"

# 1. New code, when this is a git checkout that tracks a branch and has no local changes.
#    After a pull the NEW update.sh does the rest: bash keeps reading the old file it opened, so
#    steps a new version adds would otherwise be skipped until the next update.
if [[ -z "${KIZ_UPDATE_PULLED:-}" ]] &&
   [[ "$(git rev-parse --show-toplevel 2>/dev/null)" == "$(pwd -P)" ]] && git rev-parse -q --verify '@{u}' >/dev/null 2>&1; then
  if [[ -n "$(git status --porcelain --untracked-files=no)" ]]; then
    warn "local changes in this folder: not pulling (commit or stash them to update the code)"
  else
    before="$(git rev-parse --short HEAD)"
    if git pull --ff-only -q; then
      after="$(git rev-parse --short HEAD)"
      if [[ "$before" == "$after" ]]; then
        say "code: up to date ($after)"
      else
        say "code: $before -> $after"
        KIZ_UPDATE_PULLED=1 exec scripts/update.sh
      fi
    else
      warn "git pull failed (see above): updating with the code as it is"
    fi
  fi
fi

# 2. What this version needs (a new version may need a newer Docker Compose, for example)
scripts/preflight.sh update || exit 1

# 3. Wazuh's official files of the version versions.env pins (read again: the pull may have changed it)
wazuh="$(sed -n 's/^WAZUH_VERSION=//p' versions.env | tail -n 1)"
# shellcheck source=scripts/lib/wazuh-docker.sh
source scripts/lib/wazuh-docker.sh
wazuh_docker_take "$wazuh"

# 4. Rebuild, check, start (images whose version changed are pulled), apply to Zabbix.
#    A step that fails (not only die) says where it stopped and what to run next.
step=""
step() { step="$1"; say "$1"; }
on_exit() {
  if (( $? != 0 )) && [[ -n "$step" ]]; then
    printf '\n%s (see the message above).\n' "$(paint_err '1;31' "kiz update stopped at: $step")" >&2
    printf 'Fix what it says, then run again: %s\n' "$(paint_err 36 ./kiz update)" >&2
  fi
}
trap on_exit EXIT
step="Wazuh passwords in .env"   # quiet: it says something only when it makes a password
scripts/install-wazuh-passwords.sh env   # before anything reads the compose files (they need them)
scripts/agent-key.sh env   # the Zabbix agents' keys (the bootstrap requires them) and the CA's password (step-ca)
step "building kiz-core and checking config/kiz.toml"
./kiz build --no-cache kiz-core   # also where compose's bake reads no build.no_cache
./kiz run --rm --no-deps kiz-core check-config >/dev/null || die "config/kiz.toml is invalid (see message above)"
step "starting"
# a new Wazuh may need more certificates than the set made for the old one (a complete set is kept as it is)
[[ -z "$WAZUH_DOCKER_CHANGED" ]] || scripts/install-certs.sh
wazuh_docker_started "$wazuh"   # the indexer may run this version from here: an older one is refused after
scripts/install-wazuh-passwords.sh apply   # the indexer first, then the rest with the same passwords
./kiz up -d --remove-orphans
# compose does not compare what a bind mount holds: kiz-agent-scan reads a new scan.sh only when it starts again
./kiz restart kiz-agent-scan
# the same for the new monitoring's rules and settings (compose/vmalert, compose/alertmanager, compose/kiz-collector)
# and kiz's CA's script (compose/step-ca)
./kiz restart vmalert alertmanager kiz-collector step-ca
# kiz's CA answers again: a KIZ_CA_PASSWORD in .env other than the one it was set up with stops it (its log says so).
# Said, not stopped on: the rest of kiz runs without it, and only the targets' certificates wait for it.
ca_ok=false
ca_wait="${KIZ_CA_WAIT_SECONDS:-60}"
[[ "$ca_wait" =~ ^[0-9]+$ ]] || ca_wait=60
for ((i = 0; i <= ca_wait; i += 2)); do
  if ./kiz exec -T step-ca step ca health --ca-url https://localhost:9000 --root /home/step/certs/root_ca.crt \
       </dev/null >/dev/null 2>&1; then ca_ok=true; break; fi
  (( i + 2 > ca_wait )) || sleep 2
done
$ca_ok || warn_cmd "kiz's CA (the target servers' certificates) did not answer after the update. What it says, on kiz server, in the kiz folder:" "./kiz logs step-ca"
scripts/install-wazuh-passwords.sh screen   # a changed API password reaches the Wazuh screen too
scripts/update-old-images.sh   # once the new ones run: an older Wazuh's images would fill the disk
step="keeping Wazuh alerts searchable"   # quiet: the script prints the days itself
scripts/update-wazuh-retention.sh
step "applying the config to Zabbix"
./kiz core bootstrap >/dev/null   # what it applied (JSON) is the same every time
step=""

# The agents that do not run kiz server's Wazuh version refuse its remote upgrade (docs/decisions.md, 64.):
# each is named with the command that says how to change it on its server. The manager may still be
# starting, and agent_upgrade prints its errors on stdout with exit 0: kiz-core says whether it is a list.
color=()
if (( _KIZ_C1 )); then color=(--color); fi
asked=false waited=0 said=""
while :; do
  if outdated="$(./kiz exec -T wazuh.manager /var/ossec/bin/agent_upgrade -l 2>/dev/null)" &&
     said="$(printf '%s\n' "$outdated" | ./kiz core outdated-agents ${color[@]+"${color[@]}"})"; then
    asked=true; break
  fi
  if (( waited >= ${KIZ_WAIT_SECONDS:-60} )); then break; fi
  sleep 5; waited=$((waited + 5))
done
if $asked; then
  if [[ -n "$said" ]]; then printf '%s\n' "$said"; fi
else
  warn_cmd "could not ask kiz server's Wazuh which agents run another version than it. Whether kiz server's parts run:" "./kiz status"
fi

# Enrollment through port 1515 is closed now (the manager runs compose/wazuh-manager.generated.conf): the
# registrations made through it before, without a key from kiz, are removed once, each named with what gives it a
# key of its own (docs/decisions.md, 3.).
if ! scripts/agent-key.sh prune wazuh; then
  warn_cmd "kiz did not finish removing the Wazuh registrations it did not key (the reason is above). Run it again:" "./kiz update"
fi

# The kiz agents' lines (compose/wazuh-manager): the manager's start-up adds kiz's filter to Filebeat's settings, or
# leaves settings of a shape it does not know as they are and starts anyway (compose/wazuh-manager/kiz-filebeat-drop.sh)
# grep's own answer, printed: docker exec also exits 1 when the manager does not run (checked 2026-11-17)
said="$(./kiz exec -T wazuh.manager sh -c "grep -qF \"kiz: the kiz agent's lines stay out of the indexer\" /etc/filebeat/filebeat.yml; echo kiz-grep=\$?" 2>/dev/null)" || said=""
case "$said" in kiz-grep=0) rc=0 ;; kiz-grep=1) rc=1 ;; *) rc=2 ;; esac
if (( rc == 1 )); then
  warn "kiz's filter is not in the Filebeat settings of kiz server's Wazuh (a Wazuh version whose settings kiz does not know): the kiz agents' lines reach Wazuh's search database too. They hold no secret values. Wazuh's intrusion detection runs as before."
elif (( rc != 0 )); then
  warn_cmd "kiz could not check whether kiz's filter is in the Filebeat settings of kiz server's Wazuh (its Wazuh did not answer). Whether kiz server's parts run:" "./kiz status"
fi
# Wazuh keeps the first rule of an ID it reads (and only warns): a rule of the user's with kiz's IDs is lost, or kiz's
taken="$(./kiz exec -T wazuh.manager sh -c "grep -lE 'id[[:space:]]*=[[:space:]]*[^0-9](10050[01]|10051[0-8]|100520)[^0-9]' /var/ossec/etc/rules/*.xml | grep -vx /var/ossec/etc/rules/kiz_rules.xml || true" 2>/dev/null)" || taken=""
if [[ -n "$taken" ]]; then
  warn "These rule files on kiz server's Wazuh use the rule IDs 100500, 100501, 100510 to 100518 or 100520, which kiz's rules use (Wazuh keeps only the first rule of an ID it reads): ${taken//$'\n'/ } Give those rules other IDs (Wazuh's IDs for your own rules: 100000 to 120000)."
fi
# kiz server's own kiz agent: its Wazuh agent was set up by a line from before the kiz agent
# (kiz-agent-reported prints its answer: docker exec exits 1 for a stopped kiz-core too. unknown, or no answer:
# ./kiz scan says so)
said=""
if listed="$(./kiz exec -T wazuh.manager /var/ossec/bin/agent_control -l 2>/dev/null)"; then
  said="$(printf '%s\n' "$listed" | ./kiz core kiz-agent-reported kiz-server 2>/dev/null)" || said=""
fi
case "$said" in
  kiz-reported=never) said="has not reported yet" ;;
  kiz-reported=stale:*) said="has not reported for ${said#kiz-reported=stale:} hours" ;;
  kiz-reported=skip) said="uses an older list of files to skip (config/kiz.toml [secrets] skip)" ;;
  kiz-reported=old) said="is an older version that does not look for secret values" ;;
  kiz-reported=older) said="is an older version that does not send whether the server needs a restart, nor its containers" ;;
  kiz-reported=nofiles) said="is an older version whose apps' lock files kiz server does not check" ;;
  kiz-reported=settings) said="was set up by an older kiz, without this one's security settings" ;;
  kiz-reported=noos) said="is an older version that does not send the OS package list" ;;
  kiz-reported=cannot:no_scanner) said="could not look for secret values: Betterleaks is not installed (the line could not download it from github.com)" ;;
  kiz-reported=cannot:bad_hash) said="could not look for secret values: its files changed after the line put them there" ;;
  kiz-reported=cannot:no_isolation)
    warn "kiz server's own kiz agent could not look for secret values: this server cannot run Betterleaks without network and as each app's owner (unshare and setpriv)."
    said="" ;;
  kiz-reported=cannot:*)
    warn "kiz server's own kiz agent could not look for secret values: it could not write /var/lib/kiz-agent."
    said="" ;;
  *) said="" ;;
esac
if [[ -n "$said" ]]; then
  if line="$(WAZUH_VERSION="$wazuh" scripts/install-host-agent.sh --line)" && [[ -n "$line" ]]; then
    warn_cmd "kiz server's own kiz agent $said. Run this line on kiz server (it puts the current kiz agent there; its first report comes within a minute):" "$line"
  else
    warn "kiz server's own kiz agent $said, and kiz could not make the line that adds it (scripts/install-host-agent.sh, above). ./kiz update shows it again."
  fi
fi

# 5. What to look at next: the dashboard, and how to reach it from where the user is (checked)
echo
echo "  $(green "kiz is up to date.")"
scripts/access-hint.sh
