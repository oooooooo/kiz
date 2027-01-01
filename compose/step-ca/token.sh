#!/bin/bash
# token.sh <name>: a one-time token for one target server's certificate, for 15 minutes (docs/decisions.md 86.).
# Asked by ./kiz agent-key --copy otel <name> (scripts/agent-key.sh), which puts it on the user's clipboard; the line
# on the target asks for it and gets the certificate with it. The token holds that name only, and the CA takes it once.
# Only the token goes to stdout.
set -euo pipefail
name="${1:-}"
# the names ./kiz agent-key gives (kiz_wazuh_name there): letters, digits and . _ -, 2 to 128, not starting with . _ -
if [[ $# -ne 1 || ! "$name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ || ${#name} -lt 2 || ${#name} -gt 128 ]]; then
  echo "kiz: no token for \"$name\": a server's name has letters, digits and . _ - only, 2 to 128 of them, starting with a letter or a digit" >&2
  exit 2
fi
if [[ "$name" =~ ^[0-9.]+$ ]]; then
  echo "kiz: no token for $name: it is an IP address, and the certificate would name an address, not a server (the gateway takes names only). Give the server a name in ~/.ssh/config (Host <name>, with HostName $name), then use that name" >&2
  exit 2
fi
case "$(printf '%s' "$name" | tr '[:upper:]' '[:lower:]')" in   # the gateway refuses them in any case too
  kiz-server | kiz-otlp | kiz-ca | localhost)
    echo "kiz: no token for $name: it is a name of kiz server's own (its values, its gateway, its CA)" >&2
    exit 2 ;;
esac
cd /home/step
# step's own reason when it gives none (it names files and the CA's answer, never the password or a token)
err="$(mktemp /tmp/kiz-token-error.XXXXXX)"   # one per request: two at once do not mix their reasons
trap 'rm -f "$err"' EXIT
if ! token="$(step ca token "$name" --provisioner kiz --password-file /tmp/kiz-ca-password \
  --ca-url https://localhost:9000 --root certs/root_ca.crt --not-after 15m 2> "$err")" || [[ -z "$token" ]]; then
  echo "kiz: kiz's CA gave no token for $name: $(tr -s '\n' ' ' < "$err" | cut -c1-500)" >&2
  exit 1
fi
printf '%s\n' "$token"
