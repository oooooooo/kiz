#!/usr/bin/env bash
# ./kiz install, step "Wazuh certificates": made once with Wazuh's official generator, then kept.
#
# The generator makes the folder read-only (chmod 500) for its owner. When the folder does not
# exist yet, Docker creates it as root, and then the user can no longer even see the files.
# So the folder is made here first (owned by the user), and a folder left root-owned by an
# earlier install is given back to the user with the generator's own image (no sudo).
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/lib/ui.sh
source scripts/lib/ui.sh
# shellcheck source=scripts/lib/wazuh-docker.sh
source scripts/lib/wazuh-docker.sh


single=vendor/wazuh-docker/single-node
certs="$single/config/wazuh_indexer_ssl_certs"
# the generator from the image kiz pinned (compose/wazuh-certs/image.yml), and only when wazuh-docker still names
# that one: another generator may make the keys in another way
pin_generator() {
  image="$(wazuh_certs_generator_pin versions.env)"
  [[ -n "$image" ]] ||
    die "WAZUH_CERTS_GENERATOR_IMAGE in versions.env is missing, written twice, or not wazuh/wazuh-certs-generator:<version>@sha256:<digest>, so no certificates were made. Update kiz (git pull), then: ./kiz install"
  local yml="$single/generate-indexer-certs.yml"
  [[ -f "$yml" && -r "$yml" ]] ||
    die "$yml (wazuh-docker's certificate generator) is missing or not a readable file, so no certificates were made. Update kiz (git pull), then: ./kiz install"
  official="$(wazuh_certs_generator "$yml")"
  [[ -n "$official" ]] ||
    die "Docker Compose reads no image for the service generator in $yml (not wazuh-docker's file, or Compose cannot read it: see why, in the kiz folder: docker compose -p kiz-certs -f $yml config), so no certificates were made. Update kiz (git pull), then: ./kiz install"
  [[ "$official" == "${image%@*}" ]] ||
    die "wazuh-docker's certificate generator is $official (in $yml), but kiz checked ${image%@*} (WAZUH_CERTS_GENERATOR_IMAGE in versions.env), so no certificates were made. Update kiz (git pull), then: ./kiz install"
  export KIZ_CERTS_IMAGE="$image"
}
generator=(docker compose -p kiz-certs -f generate-indexer-certs.yml -f "$PWD/compose/wazuh-certs/image.yml")

if [[ -d $certs && ! ( -r $certs && -x $certs ) ]]; then
  pin_generator
  echo "    $certs belongs to root (an earlier install): giving it back to $(id -un)"
  (cd "$single" && "${generator[@]}" run --rm --no-deps --entrypoint chown generator \
    "$(id -u):$(id -g)" /certificates >/dev/null && "${generator[@]}" down 2>/dev/null)
  [[ -r $certs && -x $certs ]] || die "$certs is still not readable"
fi

# What the generator makes (root-ca-manager.* is a copy, repaired below). Kept only when ALL are
# there: a run stopped halfway leaves some, and the set is then made again (nothing uses it yet).
made=(root-ca.pem root-ca.key admin.pem admin-key.pem wazuh.indexer.pem wazuh.indexer-key.pem
      wazuh.manager.pem wazuh.manager-key.pem wazuh.dashboard.pem wazuh.dashboard-key.pem)
complete=true
for f in "${made[@]}"; do [[ -s $certs/$f ]] || complete=false; done   # -s: an interrupted copy leaves empty files
if $complete; then
  echo "    already present, kept"
else
  pin_generator
  # The generator's start-up downloads Wazuh's certificate tool and runs it as root, unchecked, to make the CA
  # and admin keys: kiz downloads it here, checks it, and hands it over to a generator without network
  # (compose/wazuh-certs/override.yml). A changed tool makes no keys.
  version="$(sed -n 's/^WAZUH_VERSION=//p' versions.env)"
  pinned="$(sed -n 's/^WAZUH_CERTS_TOOL_SHA256=//p' versions.env)"
  [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "WAZUH_VERSION in versions.env is ${version:-missing}, not a version like 4.14.9"
  tool_url="https://packages.wazuh.com/${version%.*}/wazuh-certs-tool.sh"
  [[ "$pinned" =~ ^[0-9a-f]{64}$ ]] ||
    die "WAZUH_CERTS_TOOL_SHA256 in versions.env is ${pinned:-missing}, not the sha256 (64 hex digits) of $tool_url, so no certificates were made. Update kiz (git pull), then: ./kiz install"
  mkdir -p "$certs"
  tmp="$(mktemp -d "$PWD/.kiz-certs.XXXXXX")"   # 0700, in the kiz folder: Docker on snap shares no /tmp
  trap '(cd "$single" && "${generator[@]}" down >/dev/null 2>&1) || true; rm -rf "$tmp"' EXIT   # also when it fails
  curl -fsSL --proto =https --max-time 120 "$tool_url" -o "$tmp/wazuh-certs-tool.sh" ||
    die "could not download $tool_url (Wazuh's certificate tool), so no certificates were made. Check that this machine reaches packages.wazuh.com, then: ./kiz install"
  # sha256sum on Linux, shasum on macOS
  got="$({ sha256sum < "$tmp/wazuh-certs-tool.sh" 2>/dev/null || shasum -a 256 < "$tmp/wazuh-certs-tool.sh"; } | cut -c1-64)" || got=""
  if [[ "$got" != "$pinned" ]]; then
    die "the file at $tool_url is not the one kiz checked (its sha256 is ${got:-unknown}, WAZUH_CERTS_TOOL_SHA256 in versions.env is $pinned), so no certificates were made: it would run as root and make the keys. Update kiz (git pull), then: ./kiz install. If kiz is up to date, Wazuh changed the file after kiz checked it: wait for a kiz that has checked the new one."
  fi
  kiz_dir="$PWD"
  (cd "$single" && KIZ_CERTS_TOOL="$tmp/wazuh-certs-tool.sh" KIZ_CERTS_CURL="$kiz_dir/compose/wazuh-certs/curl" \
    "${generator[@]}" -f "$kiz_dir/compose/wazuh-certs/override.yml" run --rm generator) ||
    die "Wazuh's certificate generator made no certificates (its messages are above). It runs without network and gets only the tool kiz checked, so a generator that downloads in another way stops here. Run again: ./kiz install. If it stops the same way, the generator in vendor/ changed: update kiz (git pull)."
fi

# On macOS bind mounts the generator's last step (copying root-ca.pem to
# root-ca-manager.pem after making the directory read-only) fails silently.
if [[ -s $certs/root-ca.pem && ! -s $certs/root-ca-manager.pem ]]; then   # missing, or empty from an interrupted copy
  chmod u+w "$certs"
  cp -p "$certs/root-ca.pem" "$certs/root-ca-manager.pem"
  [[ -f $certs/root-ca.key ]] && cp -p "$certs/root-ca.key" "$certs/root-ca-manager.key"
  chmod u-w "$certs"
  echo "    added root-ca-manager.pem (missing after generation)"
fi
for f in root-ca.pem root-ca-manager.pem admin.pem admin-key.pem \
  wazuh.indexer.pem wazuh.indexer-key.pem wazuh.manager.pem wazuh.manager-key.pem \
  wazuh.dashboard.pem wazuh.dashboard-key.pem; do
  [[ -s $certs/$f ]] || die "Wazuh certificate missing or empty: $certs/$f"
done
