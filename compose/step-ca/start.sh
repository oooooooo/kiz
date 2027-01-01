#!/bin/bash
# kiz's CA for the target servers' Collectors (docs/decisions.md 86.), run by compose.yaml in the official step-ca
# image instead of its own entrypoint: that one prints the CA's password to the container's log when it sets up.
#   - set up once: the CA's keys are locked with KIZ_CA_PASSWORD from .env (scripts/agent-key.sh env makes it;
#     in the environment, as kiz's other parts get theirs: compose gives no secret file to a read-only container);
#     each server's certificate lasts 7 days (it renews it itself, scripts/otel-agent-setup.sh), and is given only
#     with a one-time token for its name (token.sh)
#   - the CA answers as kiz-ca (the targets reach it by that name) and localhost (token.sh, inside this container)
#   - the gateway's own certificate (kiz-otlp, kiz_core/otlp_gateway.py) is written to kiz-otlp-tls in this volume,
#     with the root the Collectors trust (the gateway mounts the volume read-only and reads only that folder, through
#     the group: the CA's keys are its user's alone): made again when missing, within 30 days of its end, or not from this CA's root
set -euo pipefail
umask 077
if [[ -z "${KIZ_CA_PASSWORD:-}" ]]; then
  echo "kiz: KIZ_CA_PASSWORD is not set in kiz server's .env, so kiz's CA does not start. On kiz server, in the kiz folder: ./kiz update (it adds a password when .env has none; never change one the CA was set up with)" >&2
  exit 1
fi
export STEPPATH=/home/step
pw=/tmp/kiz-ca-password   # tmpfs (compose.yaml), one line: token.sh reads it too
printf '%s\n' "$KIZ_CA_PASSWORD" > "$pw"
unset KIZ_CA_PASSWORD
cd "$STEPPATH"
# The first setup is made in a folder of its own (.setup), then its folders are moved in, config last: config/ca.json
# says the CA is set up. ./kiz update starts the CA and restarts it a few seconds later, so a setup can be stopped
# halfway: one stopped before it was done is made again; one done but not all moved in is moved in at the next start.
setup=.setup
if [[ ! -f config/ca.json ]]; then
  if [[ ! -f "$setup/done" ]]; then
    for d in certs secrets config; do   # a CA's own files without its settings: never set up a new one over them
      if [[ -n "$(ls -A "$d" 2>/dev/null)" ]]; then
        echo "kiz: kiz's volume (kiz_kiz-ca) holds the CA's $d but not its settings file config/ca.json, so the CA is not set up again (a new CA would need every target's line run again). Put the volume back from a backup. If no target got a certificate from it yet (its setup stopped halfway), make it anew instead, on kiz server in the kiz folder: ./kiz rm -sf step-ca otlp-gateway && docker volume rm kiz_kiz-ca && ./kiz update" >&2
        exit 1
      fi
    done
    rm -rf "$setup"
    mkdir "$setup"
    STEPPATH="$PWD/$setup" step ca init --name kiz --dns kiz-ca --dns localhost --address :9000 --provisioner kiz \
      --password-file "$pw" --provisioner-password-file "$pw" --deployment-type standalone > /dev/null
    # its files name the setup's folder: name where they are moved to
    sed -i "s#$PWD/$setup/#$PWD/#g" "$setup/config/ca.json" "$setup/config/defaults.json"
    rm -f "$setup/secrets/root_ca_key"   # the CA signs with its intermediate only (below)
    touch "$setup/done"
  fi
  for d in certs secrets templates config; do
    if [[ -e "$setup/$d" ]]; then
      mv -T "$setup/$d" "$d"
    fi
  done
  rm -rf "$setup"
  echo "kiz: set up kiz's CA (root fingerprint $(step certificate fingerprint certs/root_ca.crt))"
fi
for f in certs/root_ca.crt certs/intermediate_ca.crt secrets/intermediate_ca_key; do
  if [[ ! -s "$f" ]]; then
    echo "kiz: kiz's CA is set up (config/ca.json) but $f is missing from its volume (kiz_kiz-ca), so it does not start. Put the volume back from a backup; a CA set up again would need every target's line run again" >&2
    exit 1
  fi
done
# each server's certificate lasts 7 days: set at every start, so a setup stopped halfway (or a change by hand)
# does not stay. Changed in a copy, then put in place in one step: step writes its file in place, and a stop
# halfway would leave the CA's settings broken.
# The CA itself refuses kiz's own names (kiz server's values, the gateway, the CA, its TLS name localhost), in any
# case, and every IP address (the gateway takes DNS names only): token.sh gives no token for them, but whoever has
# the CA's password makes tokens without it. A policy of the whole CA: one of the provisioner's is not read by a
# standalone step-ca (tried 2026-12-13, docs/decision-reasons.md 86.).
cfg=config/ca.json
cp "$cfg" "$cfg.new"
step ca provisioner update kiz --ca-config "$cfg.new" \
  --x509-min-dur 5m --x509-default-dur 168h --x509-max-dur 168h > /dev/null
jq '.authority.policy = {x509: {deny: {dns: ["kiz-otlp", "kiz-ca", "kiz-server", "localhost"],
                                       ip: ["0.0.0.0/0", "::/0"]}}}' "$cfg.new" > "$cfg.policy"
mv -f "$cfg.policy" "$cfg.new"
mv -f "$cfg.new" "$cfg"
# the CA's keys open with this password, or nothing starts (and nothing of the CA is made again)
if ! step crypto key public secrets/intermediate_ca_key --password-file "$pw" > /dev/null 2>&1; then
  echo "kiz: KIZ_CA_PASSWORD in kiz server's .env is not the password kiz's CA was set up with, so the CA does not start. Put the one it was set up with back in .env, then on kiz server, in the kiz folder: ./kiz update (a CA set up again would need every target's line run again)" >&2
  exit 1
fi
# The root's key does not stay with the running CA: with it, whoever took the CA (and its password, in the same
# place) could make a new intermediate every target trusts. kiz's first CA (3a16a47) kept it. The intermediate
# lasts 10 years; a new one means a new CA, and every target's line run again.
rm -f secrets/root_ca_key

out="$STEPPATH/kiz-otlp-tls"
mkdir -p "$out"
chmod 750 "$out"
fresh() {   # the gateway's certificate is there, from this root, holds for more than 30 days, and its key is this one
  local key cert
  [[ -s "$out/crt" && -s "$out/key" ]] &&
    step certificate verify "$out/crt" --roots certs/root_ca.crt --host kiz-otlp > /dev/null 2>&1 &&
    ! step certificate needs-renewal "$out/crt" --expires-in 720h > /dev/null 2>&1 &&
    key="$(step crypto key public "$out/key" 2>/dev/null)" && cert="$(step certificate key "$out/crt" 2>/dev/null)" &&
    [[ -n "$key" && "$key" == "$cert" ]]
}
if ! fresh; then
  rm -f "$out/crt.new" "$out/key.new"
  step certificate create kiz-otlp "$out/crt.new" "$out/key.new" --profile leaf --bundle \
    --ca certs/intermediate_ca.crt --ca-key secrets/intermediate_ca_key --ca-password-file "$pw" \
    --san kiz-otlp --not-after 8760h --no-password --insecure > /dev/null
  chmod 640 "$out/key.new"   # the gateway reads it through the group (compose.yaml group_add)
  chmod 644 "$out/crt.new"
  mv -f "$out/key.new" "$out/key"
  mv -f "$out/crt.new" "$out/crt"
  echo "kiz: made the gateway's certificate (kiz-otlp, one year)"
fi
cp certs/root_ca.crt "$out/root_ca.crt.new"
chmod 644 "$out/root_ca.crt.new"
mv -f "$out/root_ca.crt.new" "$out/root_ca.crt"
# step-ca logs the one-time token of a refused request (its "ott" field): one refused for its use, not yet taken,
# could still be used by whoever reads the log. The tokens (JWTs) are cut out of everything it prints.
# Line by line, at once (the image's sed has no -u, and a buffered log would show nothing until it fills).
hide_tokens() {
  local line re='eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+'
  while IFS= read -r line || [[ -n "$line" ]]; do
    while [[ "$line" =~ $re ]]; do line="${line//"${BASH_REMATCH[0]}"/[token]}"; done
    printf '%s\n' "$line"
  done
}
exec step-ca --password-file "$pw" config/ca.json > >(hide_tokens) 2> >(hide_tokens >&2)
