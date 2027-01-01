#!/usr/bin/env bash
# ./kiz scan kiz-server [folder ...] — the apps on kiz server itself, read in place (no SSH).
# The collecting is shared with ./kiz scan <ssh-host>: see scripts/scan-host.sh (its --local mode).
exec "$(dirname "$0")/scan-host.sh" --local "kiz server" "$@"
