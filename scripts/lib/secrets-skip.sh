# shellcheck shell=bash
# The file names config/kiz.toml [secrets] skip in the secret scan (kiz-core: kiz core secrets-skip).

# secrets_skip_list <answer of kiz core secrets-skip>: the names, comma separated, on stdout. 1 when the answer is cut
# short or holds a name kiz does not take (kiz_core.config checks the same).
secrets_skip_list() {
  local line names="" whole=false n=0
  while IFS= read -r line; do
    if [[ "$line" == "secrets-skip: complete" ]]; then whole=true; break; fi
    [[ "$line" =~ ^[A-Za-z0-9._+-]{1,128}$ && "$line" != . && "$line" != .. ]] || return 1
    n=$((n + 1))
    (( n <= 100 )) || return 1
    names+="${names:+,}$line"
  done <<< "$1"
  $whole || return 1
  printf '%s' "$names"
}

# secrets_skip_toml <names, comma separated>: Betterleaks' settings for them, to add after config/betterleaks.toml
# (scripts/wazuh-agent-setup.sh writes the same on each server)
secrets_skip_toml() {
  local n re names=()
  [[ -n "$1" ]] || return 0
  IFS=, read -r -a names <<< "$1"
  printf '\n# config/kiz.toml [secrets] skip\n[[allowlists]]\ndescription = "files config/kiz.toml skips"\npaths = [\n'
  for n in "${names[@]}"; do
    re="${n//./\\.}"
    re="${re//+/\\+}"
    printf "  '''(^|/)%s\$''',\n" "$re"
  done
  printf ']\n'
}
