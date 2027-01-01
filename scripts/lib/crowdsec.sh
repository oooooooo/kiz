# shellcheck shell=bash
# The scan's checks of kiz's CrowdSec (scripts/scan-host.sh; scripts/crowdsec-agent-setup.sh is the line itself).
# Sourced from the kiz folder.

# crowdsec_pin_ok NAME VALUE: VALUE, from versions.env, is the shape the CrowdSec line takes for NAME
# (kiz_cs_inputs): any other value would put more than a version, a commit or a sha256 into the line
crowdsec_pin_ok() {
  case "$1" in
    CROWDSEC_VERSION) [[ "$2" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] ;;
    CROWDSEC_HUB_COMMIT | CROWDSEC_SECLISTS_COMMIT) [[ "$2" =~ ^[0-9a-f]{40}$ ]] ;;
    CROWDSEC_SHA256_LINUX_X64) [[ "$2" =~ ^[0-9a-f]{64}$ ]] ;;
    *) return 1 ;;
  esac
}

# crowdsec_stamp_is_this_kizs TEXT: TEXT, a target's /opt/kiz-crowdsec/kiz-stamp, is what this kiz's line writes
# there (its version, commits and list of files, from versions.env and scripts/crowdsec-items.txt here)
crowdsec_stamp_is_this_kizs() {
  local want
  want="crowdsec $(sed -n 's/^CROWDSEC_VERSION=//p' versions.env) $(sed -n 's/^CROWDSEC_HUB_COMMIT=//p' versions.env) $(sed -n 's/^CROWDSEC_SECLISTS_COMMIT=//p' versions.env)"$'\n'"$(awk 'NF && !/^#/' scripts/crowdsec-items.txt)"
  [[ "$1" == "$want" ]]
}
