# shellcheck shell=bash
# The one way kiz scripts change .env: source it, do not run it.
#   source scripts/lib/env.sh
#   env_set TEAMS_SEC_URL "$url"
#
# Every value in .env is a secret, so the new file is written next to it (0600), moved over it in
# one step, and the temporary copy is removed whatever happens (EXIT trap; .gitignore has .env.*).
# A last line without a newline (an editor) gets one first, so a new line never joins an old value.

_kiz_env_tmp=""
_kiz_env_cleanup() { if [[ -n "$_kiz_env_tmp" ]]; then rm -f "$_kiz_env_tmp"; fi; }
trap _kiz_env_cleanup EXIT

# env_get NAME DEFAULT: the last NAME=... in .env without one pair of surrounding quotes, or DEFAULT.
# The quotes come off because Compose (--env-file) takes 'x' and "x" as x: a value quoted by hand
# would otherwise mean one thing to the containers and another to kiz. Callers keep a secret in a
# variable; never echo it. Not handled as Compose does (kiz never writes them): a `# comment` after the
# value, and escapes or $VAR inside double quotes.
env_get() {
  local v=""
  [[ -f .env ]] && v="$(awk -v k="$1=" 'index($0, k) == 1 {v = substr($0, length(k) + 1)} END {print v}' .env)"
  if [[ ${#v} -ge 2 && ( ( "$v" == \'*\' ) || ( "$v" == \"*\" ) ) ]]; then v="${v:1:${#v}-2}"; fi
  echo "${v:-$2}"
}

env_set() {  # env_set NAME VALUE: replace NAME=... in place, or add it at the end
  local name="$1" value="$2" line
  [[ "$name" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || { echo "env_set: invalid variable name: $name" >&2; return 1; }
  [[ "$value" != *$'\n'* ]] || { echo "env_set: $name: the value must be one line" >&2; return 1; }
  [[ -f .env ]] || { echo "env_set: .env not found (run ./kiz install first)" >&2; return 1; }
  # mv would replace a link with a plain file, leaving the secrets in two places that drift apart
  [[ ! -L .env ]] || { echo "env_set: .env is a link; make it a plain file (kiz keeps the secrets in .env itself)" >&2; return 1; }
  _kiz_env_tmp="$(umask 077 && mktemp .env.XXXXXX)"
  if grep -q "^${name}=" .env; then
    while IFS= read -r line || [[ -n "$line" ]]; do
      if [[ "$line" == "${name}="* ]]; then printf '%s=%s\n' "$name" "$value"; else printf '%s\n' "$line"; fi
    done < .env > "$_kiz_env_tmp"
  else
    { cat .env; [[ -s .env && "$(tail -c1 .env)" != "" ]] && echo; printf '%s=%s\n' "$name" "$value"; } > "$_kiz_env_tmp"
  fi
  chmod 600 "$_kiz_env_tmp"
  mv "$_kiz_env_tmp" .env || return 1
  _kiz_env_tmp=""
}
