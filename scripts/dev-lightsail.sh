#!/usr/bin/env bash
# The production kiz server on Lightsail, through CDK (infra/). Developers only: run it as ./dev lightsail.
#
#   deploy [--size 8|16|32] [--snapshots on|off]   create it (8 GB, daily snapshots unless told), or apply infra/
#   allow-ip list                          the IPs that may SSH in, and the servers whose agents may send
#   allow-ip add|remove ssh|agent <ip|me>  change them (me = this PC's public IP)
#
# Every change shows the account, the region, the price and the CloudFormation diff, then asks.
# A change that would replace the instance (and lose its data) is refused.
# Environment: AWS_PROFILE (default "default"), KIZ_PROD_REGION (default ap-northeast-1),
#              KIZ_PUBLIC_KEY_FILE (default ~/.ssh/id_ed25519.pub; only used when creating),
#              KIZ_BACKUP_KEY_FILE (default ~/.ssh/kiz-backup.pub: the spare key, its private key kept off this PC;
#              only used when creating).
set -euo pipefail
cd "$(dirname "$0")/.."

export AWS_PROFILE="${AWS_PROFILE:-default}"
export CDK_DISABLE_CLI_TELEMETRY=true   # nothing about this account or machine goes to the CDK team
REGION="${KIZ_PROD_REGION:-ap-northeast-1}"
STACK=kiz-lightsail
KEY_FILE="${KIZ_PUBLIC_KEY_FILE:-$HOME/.ssh/id_ed25519.pub}"
BACKUP_FILE="${KIZ_BACKUP_KEY_FILE:-$HOME/.ssh/kiz-backup.pub}"
# the same pattern as PUBLIC_KEY_PATTERN in infra/lib/lightsail-stack.ts
KEY_PATTERN='^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa) [A-Za-z0-9+/]+={0,3}$'

say() { printf '\033[1;34m==>\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }
usage() { echo "usage: ./dev lightsail $1" >&2; exit 2; }
aws_() { aws --region "$REGION" "$@"; }

# Tokyo prices of the general-purpose plans (aws lightsail get-bundles, 2026-11-11)
bundle_of() { case "$1" in 8) echo large_3_0 ;; 16) echo xlarge_3_0 ;; 32) echo 2xlarge_3_0 ;; *) return 1 ;; esac; }
price_of() {
  case "$1" in large_3_0) echo "44 USD a month (2 vCPU, 8 GB)" ;; xlarge_3_0) echo "84 USD a month (4 vCPU, 16 GB)" ;;
    2xlarge_3_0) echo "164 USD a month (8 vCPU, 32 GB)" ;; *) echo "unknown plan $1" ;; esac
}

# The stack's state, or nothing when it does not exist. Any other AWS error stops here.
stack_status() {
  local out
  if out="$(aws_ cloudformation describe-stacks --stack-name "$STACK" --query 'Stacks[0].StackStatus' --output text 2>&1)"; then
    echo "$out"
  elif [[ "$out" == *"does not exist"* ]]; then
    echo ""
  else
    die "could not read the stack $STACK: $out"
  fi
}
param() {
  aws_ cloudformation describe-stacks --stack-name "$STACK" --output text \
    --query "Stacks[0].Parameters[?ParameterKey=='$1'].ParameterValue"
}
need_stack() {
  local st
  st="$(stack_status)" || exit 1   # die inside $(…) only leaves the subshell
  [[ -n "$st" ]] || die "$STACK does not exist yet: ./dev lightsail deploy"
}

# a stack from before the spare key (docs/decisions.md 48.): CloudFormation would stop its deploy after the yes
# (BackupPublicKey has no value), and its server has no spare key, which the lost-key advice relies on
need_spare_key() {
  local spare
  spare="$(param BackupPublicKey)" || die "could not read $STACK's spare key from AWS (see the error above)"
  [[ -n "$spare" ]] ||
    die "$STACK was created before the spare key (docs/decisions.md 48.): this ./dev cannot change it, and its server has no spare key. Make kiz server again (moving it from a snapshot is not built yet: TODO.md 4.)."
}

# the type and key of a public key file that holds one key and nothing else (blank lines and Windows line ends
# are fine). ssh-keygen -l reads what goes to kiz server, not the file: a key cut short matches the pattern,
# and sshd would ignore its line
one_key() {
  local key
  key="$(tr -d '\r' < "$1" | awk 'NF {n++; k = $1 " " $2} END {if (n == 1) print k}')"
  [[ "$key" =~ $KEY_PATTERN ]] && ssh-keygen -l -f /dev/stdin <<< "$key" >/dev/null 2>&1 && printf '%s\n' "$key"
}

my_ip() { curl -fsS --max-time 10 https://checkip.amazonaws.com | tr -d '[:space:]'; }

# a.b.c.d or a.b.c.d/32 -> a.b.c.d/32; anything else is refused (no ranges, no 0.0.0.0)
cidr_of() {
  local ip="${1%/32}" o
  [[ "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
  for o in "${BASH_REMATCH[@]:1}"; do (( 10#$o <= 255 )) || return 1; done
  [[ "$ip" != 0.0.0.0 ]] || return 1
  echo "$ip/32"
}

# deploy [Name=value ...]: diff, show, ask, deploy. Parameters not given keep their previous values.
deploy() {
  [[ -d infra/node_modules ]] || (cd infra && pnpm install --frozen-lockfile)
  local account
  account="$(aws_ sts get-caller-identity --query Account --output text)" || die "AWS credentials for profile $AWS_PROFILE do not work"
  export AWS_REGION="$REGION" CDK_DEFAULT_REGION="$REGION" CDK_DEFAULT_ACCOUNT="$account"
  local args=() p
  for p in "$@"; do args+=(--parameters "$p"); done
  # Template only (--no-change-set): a change set would already be a write to AWS before the yes.
  # The plan and the key are parameters, so their changes do not show here: cmd_deploy refuses those.
  say "Comparing infra/ with what runs in AWS (cdk diff)"
  local diff
  diff="$(cd infra && pnpm exec cdk diff "$STACK" --no-change-set 2>&1)" || { echo "$diff" >&2; die "cdk diff failed"; }
  echo "$diff"
  # cdk diff marks a replaced resource "(requires replacement)" / "(may cause replacement)" or ends its
  # line with "replace"; "[-] AWS::Lightsail::…" takes the instance or its IP out of the stack.
  if grep -qE '\((requires|may cause) replacement\)|^\[.\] AWS::[^ ]+ .* replace$|^\[-\] AWS::Lightsail::' <<< "$diff"; then
    die "this change would replace kiz server or take it out of the stack, and its data could be lost (see above). Not deployed."
  fi
  echo
  echo "  Account  $account   (AWS_PROFILE=$AWS_PROFILE)"
  echo "  Region   $REGION"
  echo "  Plan     $(price_of "$BUNDLE")"
  if [[ "$SNAPSHOTS" == on ]]; then
    echo "  Snapshot every day at 03:00 JST, the latest 7 kept: 0.05 USD per GB-month of what they store"
    echo "           (Lightsail's price; about 1-3 USD a month for a new kiz server, more as its data grows)"
  fi
  for p in "$@"; do [[ "$p" == PublicKey=* || "$p" == BackupPublicKey=* ]] || echo "  Set      $p"; done
  printf 'Apply this to %s? Type yes: ' "$STACK"
  local answer=""
  read -r answer || true
  [[ "$answer" == yes ]] || die "not applied"
  (cd infra && pnpm exec cdk deploy "$STACK" --require-approval never ${args[@]+"${args[@]}"})
}

next_steps() {
  local ip
  ip="$(aws_ cloudformation describe-stacks --stack-name "$STACK" --output text \
    --query "Stacks[0].Outputs[?OutputKey=='StaticIpAddress'].OutputValue")"
  cat <<EOF

kiz server: $ip   Next, on this PC: add to ~/.ssh/config (once)

Host kiz
  HostName $ip
  User ubuntu
  ExitOnForwardFailure yes
  LocalForward 127.0.0.1:5490 127.0.0.1:5490
  LocalForward 127.0.0.1:5491 127.0.0.1:5491
  LocalForward 127.0.0.1:5492 127.0.0.1:5492

Then: ssh kiz   (a new server takes 1-2 minutes to add your key)
If this PC's key is lost: put the spare private key back with
  (mkdir -p ~/.ssh && chmod 700 ~/.ssh && rm -f ~/.ssh/kiz-restore && umask 077 && trap 'rm -f ~/.ssh/kiz-restore' INT HUP TERM && cat > ~/.ssh/kiz-restore)
  (paste it, Enter, Ctrl-D), then, from an allowed IP (rm ~/.ssh/kiz-restore after):
  ssh -F none -o IdentityAgent=none -o PreferredAuthentications=publickey -i ~/.ssh/kiz-restore ubuntu@$ip
On kiz server: git clone https://github.com/oooooooo/kiz.git && cd kiz && ./kiz install
EOF
}

cmd_deploy() {
  local size="" snapshots="" u="deploy [--size 8|16|32] [--snapshots on|off]"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --size) size="${2:-}"; shift 2 || usage "$u" ;;
      --snapshots) snapshots="${2:-}"; shift 2 || usage "$u"; [[ "$snapshots" == on || "$snapshots" == off ]] || usage "$u" ;;
      *) usage "$u" ;;
    esac
  done
  if [[ -n "$size" ]]; then BUNDLE="$(bundle_of "$size")" || usage "deploy [--size 8|16|32]   (8, 16 or 32 GB)"; fi

  local st
  st="$(stack_status)" || exit 1
  if [[ -n "$st" ]]; then
    # The plan and the key are fixed when the instance is created: changing them replaces it.
    need_spare_key
    local now; now="$(param Bundle)"
    if [[ -n "$size" && "$BUNDLE" != "$now" ]]; then
      die "the size of kiz server is chosen when it is created ($now now). A bigger plan needs a move from a snapshot (not built yet)."
    fi
    BUNDLE="$now"
    SNAPSHOTS="${snapshots:-$(param Snapshots)}"
    if [[ -n "$snapshots" ]]; then deploy "Snapshots=$snapshots"; else deploy; fi
  else
    BUNDLE="${BUNDLE:-large_3_0}"
    [[ -f "$KEY_FILE" ]] || die "no public key at $KEY_FILE (ssh-keygen -t ed25519, or set KIZ_PUBLIC_KEY_FILE)"
    # the spare key: Lightsail's browser SSH and default key are no way in (docs/decisions.md 47., 48.)
    [[ "$BACKUP_FILE" == *.pub ]] || die "KIZ_BACKUP_KEY_FILE ($BACKUP_FILE) must end in .pub: it is the spare public key"
    [[ -f "$BACKUP_FILE" ]] || die "no spare public key at $BACKUP_FILE. kiz server takes only your key and a spare one, so a lost key would lock it. Make one, then move its private key off this PC (a USB drive, a password manager): ssh-keygen -t ed25519 -f $(printf '%q' "${BACKUP_FILE%.pub}")   (or set KIZ_BACKUP_KEY_FILE)"
    # one stolen PC must not hold both keys
    [[ ! -e "${BACKUP_FILE%.pub}" ]] || die "${BACKUP_FILE%.pub} is still on this PC: move the spare private key off it (a USB drive, a password manager), then run this again"
    # the copy docs/guide.md's lost-key steps put back, if it was not removed after
    [[ ! -e "$HOME/.ssh/kiz-restore" ]] || die "$HOME/.ssh/kiz-restore is still on this PC: it is the spare private key put back after a lost key. Remove it (rm ~/.ssh/kiz-restore), then run this again"
    local key backup ip
    key="$(one_key "$KEY_FILE")" || die "$KEY_FILE does not look like one SSH public key (ssh-ed25519, ecdsa-sha2-nistp*, ssh-rsa)"
    backup="$(one_key "$BACKUP_FILE")" || die "$BACKUP_FILE does not look like one SSH public key (ssh-ed25519, ecdsa-sha2-nistp*, ssh-rsa)"
    [[ "$backup" != "$key" ]] || die "$BACKUP_FILE is the same key as $KEY_FILE: the spare one must be another key"
    ip="$(my_ip)" || die "could not find this PC's public IP (https://checkip.amazonaws.com)"
    ip="$(cidr_of "$ip")" || die "https://checkip.amazonaws.com did not answer with an IPv4 address"
    say "Creating kiz server: SSH only from this PC ($ip), with $KEY_FILE's key and the spare one"
    SNAPSHOTS="${snapshots:-on}"
    deploy "Bundle=$BUNDLE" "SshCidrs=$ip" "PublicKey=$key" "BackupPublicKey=$backup" "Snapshots=$SNAPSHOTS"
  fi
  next_steps
}

cmd_allow-ip() {
  local u="allow-ip list | allow-ip add|remove ssh|agent <ip|me>"
  local action="${1:-}" kind="${2:-}" ip="${3:-}" name
  case "$action" in
    list)
      need_stack
      local ssh agents spare
      ssh="$(param SshCidrs)"
      agents="$(param AgentCidrs)"
      spare="$(param BackupPublicKey)"   # an AWS error stops here, not read as "no spare key"
      if [[ -n "$spare" ]]; then
        echo "SSH     $ssh   (only these, with the keys ./dev lightsail deploy put there)"
      else   # made before docs/decisions.md 47., 48.: its port 22 still takes the console's browser SSH
        echo "SSH     $ssh   and maybe the Lightsail console's browser SSH (made before the spare key: make kiz server again)"
      fi
      echo "Agents  ${agents:-none}"
      return ;;
    add | remove) ;;
    *) usage "$u" ;;
  esac
  case "$kind" in ssh) name=SshCidrs ;; agent) name=AgentCidrs ;; *) usage "$u" ;; esac
  [[ -n "$ip" ]] || usage "$u"
  if [[ "$ip" == me ]]; then ip="$(my_ip)" || die "could not find this PC's public IP"; fi
  local cidr; cidr="$(cidr_of "$ip")" || usage "$u   (one IPv4 address, e.g. 203.0.113.7)"
  need_stack
  need_spare_key
  local old new="" c
  old="$(param "$name")"
  for c in ${old//,/ }; do [[ "$c" == "$cidr" ]] || new="${new:+$new,}$c"; done
  if [[ "$action" == add ]]; then
    [[ ",$old," != *",$cidr,"* ]] || { say "$cidr is already allowed ($kind)"; return; }
    new="${new:+$new,}$cidr"
  else
    [[ ",$old," == *",$cidr,"* ]] || die "$cidr is not in the $kind list: $old"
    [[ -n "$new" || "$kind" == agent ]] || die "$cidr is the last IP that may SSH in: add the new one first"
  fi
  BUNDLE="$(param Bundle)"
  deploy "$name=$new"
}

BUNDLE="" SNAPSHOTS=""
case "${1:-}" in
  deploy | allow-ip) cmd="$1"; shift; "cmd_$cmd" "$@" ;;
  *) usage "deploy [--size 8|16|32] | allow-ip …" ;;
esac
