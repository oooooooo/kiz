#!/usr/bin/env bash
# Development EC2 for kiz — start it only while developing.
#
#   scripts/dev-ec2.sh start     start (and refresh SSH access to your current IP); with none yet, it says what it
#                                would create and creates it when you type yes
#   scripts/dev-ec2.sh stop      stop (only the disk is billed while stopped)
#   scripts/dev-ec2.sh status    state, public IP, type
#   scripts/dev-ec2.sh ssh       open a shell
#   scripts/dev-ec2.sh tunnel    SSH with the dashboard, Zabbix and Wazuh on localhost:15490 / 15491 / 15492
#   scripts/dev-ec2.sh update    copy this checkout to ~/kiz (secrets and vendor/ are NOT copied), then run
#                                ./kiz update there
#   scripts/dev-ec2.sh ip        public IP (changes on every start)
#   scripts/dev-ec2.sh allow-agent <ip> <name>   let one server's agents in (1514, 10051, 9000 and 4318/tcp from <ip>/32)
#
# Environment: AWS_PROFILE (default "default"), KIZ_DEV_REGION (default ap-northeast-1),
#              KIZ_DEV_TYPE (default t3.xlarge).
# Safety: the instance stops itself every night at 21:00 JST (cron inside the instance).
set -euo pipefail
cd "$(dirname "$0")/.."

export AWS_PROFILE="${AWS_PROFILE:-default}"
REGION="${KIZ_DEV_REGION:-ap-northeast-1}"
TYPE="${KIZ_DEV_TYPE:-t3.xlarge}"
NAME=kiz-dev
KEY_FILE="$HOME/.ssh/$NAME.pem"
SSH_USER=ubuntu
DISK_GB=64   # Wazuh's vulnerability detection: an 11 GB database, and 9.5 GB more while it unpacks at each start
UBUNTU_AMI_PARAM=/aws/service/canonical/ubuntu/server/26.04/stable/current/amd64/hvm/ebs-gp3/ami-id

aws_() { aws --region "$REGION" "$@"; }
say() { printf '\033[1;34m==>\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }
warn() { printf '\033[1;33mWARN:\033[0m %s\n' "$*" >&2; }
# managed-by=kiz: what kiz creates on AWS is marked as kiz's (AGENTS.md)
tags() { echo "ResourceType=$1,Tags=[{Key=Name,Value=$NAME},{Key=Project,Value=kiz},{Key=Purpose,Value=development},{Key=managed-by,Value=kiz}]"; }

# Only kiz's resources: its tags (tags()) in the default VPC, where kiz makes them, not the name alone. Anyone who can
# make an instance in this account could name it kiz-dev, and be given kiz's fixed IP (the agents send there) and
# SSH from this PC. The lookups below run in $(...) and stop with a message when AWS cannot be asked: a failed
# lookup must not read as "none" and make another. Call them as `x="$(lookup)" || exit 1`.

default_vpc() {
  local vpc
  vpc="$(aws_ ec2 describe-vpcs --filters Name=is-default,Values=true --query 'Vpcs[0].VpcId' --output text)" ||
    die "could not look up the default VPC of $REGION (the aws error is above): the AWS user needs ec2:DescribeVpcs"
  [[ "$vpc" == vpc-* ]] || die "no default VPC in $REGION: kiz makes the dev EC2 there and changes nothing elsewhere"
  echo "$vpc"
}

# 1 when the resource carries managed-by=kiz, else 0: AWS answers with a number, not the tag's value, which anyone
# who can tag could fill with a tab or a newline to make a row of its own.
# shellcheck disable=SC2016  # backticks are JMESPath literals, not shell
KIZ_MARKED='length(Tags[?Key==`managed-by` && Value==`kiz`] || `[]`)'
# row_ok <prefix> <id> <vpc> <0|1>: one row of a lookup, in the form AWS gives
row_ok() { [[ "$2" =~ ^$1-[0-9a-f]+$ && "$3" =~ ^vpc-[0-9a-f]+$ && "$4" =~ ^[01]$ ]]; }

# instance_id <vpc>: kiz's dev EC2 (not terminated), empty when there is none
instance_id() {
  local vpc="$1" found id v marked mine=""
  found="$(aws_ ec2 describe-instances \
    --filters "Name=tag:Name,Values=$NAME" "Name=instance-state-name,Values=pending,running,stopping,stopped" \
    --query "Reservations[].Instances[].[InstanceId,VpcId,$KIZ_MARKED]" --output text)" ||
    die "could not look up the instance $NAME (the aws error is above): the AWS user needs ec2:DescribeInstances"
  while IFS=$'\t' read -r id v marked; do
    [[ -n "$id" ]] || continue
    row_ok i "$id" "$v" "$marked" || die "AWS answered the lookup of the instance $NAME in an unexpected form: $id $v $marked. Nothing was changed."
    if [[ "$marked" == 1 && "$v" == "$vpc" ]]; then
      mine="${mine:+$mine }$id"
    else
      warn "instance $id is named $NAME but is not kiz's (it lacks managed-by=kiz or is outside the default VPC $vpc): kiz leaves it alone. See who made it: aws ec2 describe-instances --region $REGION --instance-ids $id"
    fi
  done <<< "$found"
  [[ "$mine" != *" "* ]] ||
    die "instances $mine all carry kiz's tags (Name=$NAME, managed-by=kiz) in $vpc, and kiz cannot tell which is the dev EC2: nothing was changed. Look at them: aws ec2 describe-instances --region $REGION --instance-ids $mine. Terminate the one that is not the dev EC2, then run the command again."
  echo "$mine"
}

# kiz_sg <vpc>: kiz's security group of the dev EC2, empty when there is none. A group of that name in another VPC
# is not the dev EC2's; one without kiz's tag in <vpc> stops: kiz cannot make its own there under the same name.
kiz_sg() {
  local vpc="$1" found id v marked mine=""
  found="$(aws_ ec2 describe-security-groups --filters "Name=group-name,Values=$NAME" \
    --query "SecurityGroups[].[GroupId,VpcId,$KIZ_MARKED]" --output text)" ||
    die "could not look up the security group $NAME (the aws error is above): the AWS user needs ec2:DescribeSecurityGroups"
  while IFS=$'\t' read -r id v marked; do
    [[ -n "$id" ]] || continue
    row_ok sg "$id" "$v" "$marked" || die "AWS answered the lookup of the security group $NAME in an unexpected form: $id $v $marked. Nothing was changed."
    [[ "$v" == "$vpc" ]] || continue
    [[ "$marked" == 1 ]] ||
      die "security group $id in $vpc is named $NAME but lacks kiz's tag managed-by=kiz: kiz does not change it, and nothing was changed. See who made it: aws ec2 describe-security-groups --region $REGION --group-ids $id"
    mine="${mine:+$mine }$id"
  done <<< "$found"
  [[ "$mine" != *" "* ]] ||
    die "security groups $mine all carry kiz's tags in $vpc, and kiz cannot tell which is the dev EC2's: nothing was changed. Look at them: aws ec2 describe-security-groups --region $REGION --group-ids $mine"
  echo "$mine"
}

public_ip() {
  aws_ ec2 describe-instances --instance-ids "$1" \
    --query 'Reservations[0].Instances[0].PublicIpAddress' --output text
}
# is_ipv4 <text>: each part 0-255, no leading 0. Checked before any rule changes: AWS refuses another address only
# after the old rule was revoked.
is_ipv4() {
  local part
  [[ "$1" =~ ^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$ ]] || return 1
  for part in ${1//./ }; do (( part <= 255 )) || return 1; done
}
my_ip() {
  local ip
  ip="$(curl -fsS --max-time 10 https://checkip.amazonaws.com | tr -d '[:space:]')" || ip=""
  # IPv4 only: the SSH rule below takes an IPv4 range
  is_ipv4 "$ip" ||
    die "could not determine your public IP from https://checkip.amazonaws.com (got \"$ip\"): nothing was changed. Check this PC's connection, then run the command again."
  echo "$ip"
}

allow_my_ip() {  # allow_my_ip <sg> <ip>: replace the SSH rule with the current public IP of this machine
  local sg="$1" ip="$2"
  local old
  # shellcheck disable=SC2016  # backticks are JMESPath literals, not shell
  old="$(aws_ ec2 describe-security-groups --group-ids "$sg" \
    --query 'SecurityGroups[0].IpPermissions[?FromPort==`22`].IpRanges[].CidrIp' --output text)"
  for cidr in $old; do
    [[ "$cidr" == "$ip/32" ]] && return 0
    aws_ ec2 revoke-security-group-ingress --group-id "$sg" --protocol tcp --port 22 --cidr "$cidr" >/dev/null
  done
  aws_ ec2 authorize-security-group-ingress --group-id "$sg" --tag-specifications "$(tags security-group-rule)" \
    --ip-permissions "IpProtocol=tcp,FromPort=22,ToPort=22,IpRanges=[{CidrIp=$ip/32,Description=dev-ssh}]" >/dev/null
  say "SSH allowed from $ip/32 only"
}

user_data() {
  cat <<'EOF'
#!/bin/bash
set -eux
# Never forget to stop: shut down (= EC2 "stop", not terminate) every night at 21:00 JST. First, so that a
# failed step below does not leave the instance running (and billed) all night.
timedatectl set-timezone Asia/Tokyo
echo '0 21 * * * root /sbin/shutdown -h now "kiz dev: nightly auto-stop"' > /etc/cron.d/kiz-autostop
# Docker from Ubuntu's signed packages only: Docker's install script would run here as root, unsigned and unpinned.
# On first boot the daily apt job often holds the dpkg lock: wait for it rather than fail.
export DEBIAN_FRONTEND=noninteractive
apt-get -o DPkg::Lock::Timeout=600 update
apt-get -o DPkg::Lock::Timeout=600 install -y docker.io docker-compose-v2 rsync
usermod -aG docker ubuntu
# only ./dev test on the instance needs it
apt-get -o DPkg::Lock::Timeout=600 install -y shellcheck || true
touch /var/lib/kiz-provisioned
EOF
}

# confirm_create: where and what start creates when there is no development EC2, created only on "yes": a wrong
# AWS_PROFILE or KIZ_DEV_REGION would otherwise make a second instance without a word
confirm_create() {
  local account answer=""
  account="$(aws_ sts get-caller-identity --query Account --output text)" || die "AWS credentials for profile $AWS_PROFILE do not work"
  echo "No development EC2 of kiz's (tags Name=$NAME and managed-by=kiz, in the default VPC) in account $account (AWS_PROFILE=$AWS_PROFILE), region $REGION."
  echo "Create one: $TYPE, ${DISK_GB} GB disk, a fixed public IP, SSH from this PC's IP only. It is billed while it runs"
  echo "and stops itself at 21:00 JST; the fixed IP is billed while it is stopped too (0.005 USD an hour)."
  printf 'Type "yes" to create it: '
  read -r answer || true
  [[ "$answer" == yes ]] || die "nothing was created"
}

# create_instance <vpc> <kiz's security group|""> <this PC's IP> <own_ip's line>: cmd_start looked them all up
# (none of kiz's instances there); the address is made before the instance, never after
create_instance() {
  local vpc="$1" sg="$2" my="$3" ip_info="$4"

  # an empty key (left by an older ./dev ec2 create that failed) cannot log in: do not launch with it
  [[ ! -f "$KEY_FILE" || -s "$KEY_FILE" ]] || die "$KEY_FILE is empty. Remove it, then run again: rm $(printf '%q' "$KEY_FILE")"
  if [[ ! -f "$KEY_FILE" ]]; then
    say "Creating key pair $NAME -> $KEY_FILE"
    # written to a temporary file first (removed however the script ends): a failed or interrupted call must
    # not leave a key file behind
    key_tmp="$(mktemp "$KEY_FILE.XXXXXX")"   # mktemp makes it 0600
    trap 'rm -f "$key_tmp"' EXIT
    if ! aws_ ec2 create-key-pair --key-name "$NAME" --key-type ed25519 \
      --tag-specifications "$(tags key-pair)" --query KeyMaterial --output text > "$key_tmp"; then
      die "could not create the key pair $NAME (the aws error is above). If AWS has it but this PC has no key, delete it there, then run again: aws ec2 delete-key-pair --region $REGION --key-name $NAME"
    fi
    mv "$key_tmp" "$KEY_FILE"
  fi

  local subnet ami
  if [[ -z "$sg" ]]; then
    say "Creating security group $NAME (no inbound except SSH from your IP)"
    sg="$(aws_ ec2 create-security-group --group-name "$NAME" --vpc-id "$vpc" \
      --description "kiz development: SSH from developer IP only" \
      --tag-specifications "$(tags security-group)" --query GroupId --output text)"
  fi
  allow_my_ip "$sg" "$my"

  subnet="$(aws_ ec2 describe-subnets --filters "Name=vpc-id,Values=$vpc" Name=default-for-az,Values=true \
    --query 'Subnets[0].SubnetId' --output text)"
  ami="$(aws_ ssm get-parameter --name "$UBUNTU_AMI_PARAM" --query Parameter.Value --output text)"

  say "Launching $TYPE (Ubuntu 26.04 $ami, ${DISK_GB} GB encrypted gp3)"
  local id
  id="$(aws_ ec2 run-instances --image-id "$ami" --instance-type "$TYPE" --key-name "$NAME" \
    --network-interfaces "DeviceIndex=0,SubnetId=$subnet,Groups=$sg,AssociatePublicIpAddress=true" \
    --block-device-mappings "DeviceName=/dev/sda1,Ebs={VolumeSize=$DISK_GB,VolumeType=gp3,Encrypted=true,DeleteOnTermination=true}" \
    --metadata-options HttpTokens=required,HttpEndpoint=enabled \
    --credit-specification CpuCredits=standard \
    --instance-initiated-shutdown-behavior stop \
    --tag-specifications "$(tags instance)" "$(tags volume)" "$(tags network-interface)" \
    --user-data "$(user_data)" \
    --query 'Instances[0].InstanceId' --output text)"
  say "Instance $id — waiting until it is running"
  aws_ ec2 wait instance-running --instance-ids "$id"
  # shellcheck disable=SC2086  # "<allocation id> <instance id>": two words
  attach_ip "$id" $ip_info
  say "Running at $(public_ip "$id"). Docker is being installed (2-3 min); then: ./dev ec2 update"
}

# own_ip <dev EC2's instance id|"">: the Elastic IP kiz made for the dev EC2, made when missing; prints
# "<allocation id> <instance id|None>". One address, kept: the agents keep the address they were set up with, and a
# new public IP on every start cut them off until each target ran its line again (2026-11-15). Only kiz's (both
# tags, AGENTS.md): an address someone else named kiz-dev is not taken. Checked before it is made: on another
# instance or network interface, the agents' data already goes there, and kiz does not move it without a word.
# Run in $(...): call as `info="$(own_ip "$id")" || exit 1`.
own_ip() {
  local id="$1" found a i s alloc="" attached=None assoc=None all=""
  # read whole first: a failed lookup must stop here, not read as "none" and allocate one more on every start
  found="$(aws_ ec2 describe-addresses --filters "Name=tag:Name,Values=$NAME" Name=tag:managed-by,Values=kiz \
    --query 'Addresses[].[AllocationId,InstanceId,AssociationId]' --output text)" ||
    die "could not look up the fixed IP of $NAME (the aws error is above): the AWS user needs ec2:DescribeAddresses"
  while IFS=$'\t' read -r a i s; do
    [[ -n "$a" && "$a" != None ]] || continue
    all="${all:+$all }$a" alloc="$a" attached="${i:-None}" assoc="${s:-None}"
  done <<< "$found"
  [[ "$all" != *" "* ]] ||
    die "fixed IPs $all all carry kiz's tags (Name=$NAME, managed-by=kiz), and kiz cannot tell which one the agents send to: nothing was changed. Look at them: aws ec2 describe-addresses --region $REGION --allocation-ids $all. The agents send to the one they were set up with; release the other (aws ec2 release-address --region $REGION --allocation-id <id>), then run ./dev ec2 start again."
  local on_dev=false free=false
  [[ -n "$id" && "$attached" == "$id" ]] && on_dev=true
  [[ "$attached" == None && "$assoc" == None ]] && free=true
  if [[ -n "$alloc" ]] && ! $on_dev && ! $free; then
    local where="instance $attached"
    [[ "$attached" != None ]] || where="a network interface of no instance"
    die "kiz's fixed IP $alloc is attached to $where, not to the dev EC2${id:+ $id}: the agents' data goes there. Nothing was changed. See what it is: aws ec2 describe-addresses --region $REGION --allocation-ids $alloc. If it is not yours, detach it: aws ec2 disassociate-address --region $REGION --association-id $assoc, then run ./dev ec2 start again."
  fi
  if [[ -z "$alloc" ]]; then
    alloc="$(aws_ ec2 allocate-address --domain vpc --tag-specifications "$(tags elastic-ip)" \
      --query AllocationId --output text)" ||
      die "could not allocate a fixed IP for $NAME (the aws error is above). An account has 5 Elastic IPs per region: release one you do not use (aws ec2 release-address --region $REGION --allocation-id <id>). The AWS user needs ec2:AllocateAddress and ec2:CreateTags."
    say "Allocated a fixed public IP for $NAME (billed while the instance is stopped too: 0.005 USD an hour). It stays if a step below fails; the next ./dev ec2 start uses it again."
    attached=None
  fi
  echo "$alloc ${attached:-None}"
}

# attach_ip <instance id> <allocation id> <instance it is on|None>
attach_ip() {
  [[ "$3" == "$1" ]] && return 0
  # --no-allow-reassociation: taken by another instance after own_ip looked, it stays there and this stops
  aws_ ec2 associate-address --no-allow-reassociation --instance-id "$1" --allocation-id "$2" >/dev/null ||
    die "could not attach the fixed IP $2 to $1 (the aws error is above): it may be attached to another instance, or the AWS user lacks ec2:AssociateAddress. The address stays allocated (billed while unattached); the next ./dev ec2 start uses it again. If $1 runs, it runs without the fixed IP until 21:00 JST: ./dev ec2 stop stops it now."
}

need_id() {
  local vpc id
  vpc="$(default_vpc)" || exit 1
  id="$(instance_id "$vpc")" || exit 1
  [[ -n "$id" ]] || die "$NAME does not exist; run: ./dev ec2 start"
  echo "$id"
}

# root_disk <instance>: "<volume id> <size in GB> <instance state>" of the disk the instance boots from. Only kiz's:
# the disk named by RootDeviceName, attached to this instance and tagged managed-by=kiz (create_instance tags it).
root_disk() {
  local row root state vol size at ours
  # shellcheck disable=SC2016  # JMESPath's backquotes, not the shell's
  row="$(aws_ ec2 describe-instances --instance-ids "$1" --output text \
    --query 'Reservations[].Instances[].[RootDeviceName, State.Name]')" ||
    die "could not look up the disk of $1 (the aws error is above): nothing was changed"
  read -r root state <<< "$row"
  [[ "$row" != *$'\n'* && "$root" =~ ^/dev/[a-z0-9]+$ && "$state" =~ ^[a-z-]+$ ]] ||
    die "the disk of $1 came back in an unexpected form (${row:-nothing}): nothing was changed"
  # shellcheck disable=SC2016
  vol="$(aws_ ec2 describe-instances --instance-ids "$1" --output text \
    --query "Reservations[].Instances[].BlockDeviceMappings[?DeviceName=='$root'].Ebs.VolumeId[]")" ||
    die "could not look up the disk of $1 (the aws error is above): nothing was changed"
  [[ "$vol" =~ ^vol-[0-9a-f]+$ ]] || die "the disk of $1 came back in an unexpected form (${vol:-nothing}): nothing was changed"
  # shellcheck disable=SC2016
  row="$(aws_ ec2 describe-volumes --volume-ids "$vol" --output text \
    --query 'Volumes[].[Size, Attachments[0].InstanceId, length(Tags[?Key==`managed-by` && Value==`kiz`] || `[]`)]')" ||
    die "could not look up the size of $vol (the aws error is above): nothing was changed"
  read -r size at ours <<< "$row"
  [[ "$row" != *$'\n'* && "$size" =~ ^[1-9][0-9]*$ && "$at" == "$1" && "$ours" == 1 ]] ||
    die "the disk $vol of $1 came back in an unexpected form, or is not kiz's (${row:-nothing}): nothing was changed"
  echo "$vol $size $state"
}

# grow_disk <volume> <size> <instance state>: to DISK_GB, never smaller. Wazuh's vulnerability detection unpacks its
# 9.5 GB database at every start, beside the 11 GB one, which filled the 40 GB disk (2026-11-27). AWS gives the new
# size once the change to it is "optimizing"; Ubuntu (cloud-init) grows the partition and the filesystem at boot.
grow_disk() {
  local vol="$1" size="$2" state="$3" asked=true row now target end
  (( size < DISK_GB )) || return 0
  # refused: a change to it accepted earlier (a start stopped before it ended) is still waited for below
  aws_ ec2 modify-volume --volume-id "$vol" --size "$DISK_GB" >/dev/null || asked=false
  end=$(( SECONDS + ${KIZ_DEV_DISK_WAIT:-300} ))
  while :; do
    row="$(aws_ ec2 describe-volumes-modifications --volume-ids "$vol" --output text \
      --query 'VolumesModifications[0].[ModificationState, TargetSize]')" || row=""
    read -r now target <<< "$row"
    [[ "$target" == "$DISK_GB" ]] || now=""   # another change's state (an earlier one, of IOPS): not this one
    case "$now" in optimizing|completed|failed) break ;; esac
    if ! $asked && [[ -z "$now" ]]; then
      warn "AWS did not grow the disk $vol (the aws error is above; AWS takes a new change only after the last one ended, a few a day): it stays $size GB for this start. Run ./dev ec2 stop and ./dev ec2 start again later."
      return 0
    fi
    (( SECONDS < end )) || break
    sleep "${KIZ_DEV_DISK_SLEEP:-5}"
  done
  case "$now" in
    failed) warn "AWS could not grow the disk $vol: it stays $size GB. Run ./dev ec2 stop and ./dev ec2 start again later." ;;
    optimizing|completed)
      if [[ "$state" == running ]]; then
        say "Grew the disk from $size GB to $DISK_GB GB (0.096 USD per GB-month in Tokyo). The running instance takes it at its next boot: ./dev ec2 stop, then ./dev ec2 start"
      else
        say "Grew the disk from $size GB to $DISK_GB GB (0.096 USD per GB-month in Tokyo; Ubuntu takes it at this boot)"
      fi ;;
    *) warn "AWS has not grown the disk $vol yet (${row:-no answer}): this boot may still see $size GB. If it does, run ./dev ec2 stop and ./dev ec2 start again." ;;
  esac
}

cmd_start() {
  # all looked up and checked before anything changes: a check failing after the fixed IP moved or SSH opened would
  # leave them on what is not kiz's
  local vpc id sg my ip_info disk
  vpc="$(default_vpc)" || exit 1
  id="$(instance_id "$vpc")" || exit 1
  sg="$(kiz_sg "$vpc")" || exit 1
  if [[ -z "$id" ]]; then
    confirm_create
    # before the address: a stop below would leave it allocated, billed
    [[ ! -f "$KEY_FILE" || -s "$KEY_FILE" ]] || die "$KEY_FILE is empty. Remove it, then run again: rm $(printf '%q' "$KEY_FILE")"
    my="$(my_ip)" || exit 1
    ip_info="$(own_ip "")" || exit 1
    create_instance "$vpc" "$sg" "$my" "$ip_info"
    return
  fi
  [[ -n "$sg" ]] ||
    die "the dev EC2 $id is there, but kiz's security group $NAME (managed-by=kiz) is not in $vpc: nothing was changed. Look for it: aws ec2 describe-security-groups --region $REGION --filters Name=group-name,Values=$NAME"
  disk="$(root_disk "$id")" || exit 1   # before own_ip: it may allocate an address, billed
  my="$(my_ip)" || exit 1
  ip_info="$(own_ip "$id")" || exit 1
  # shellcheck disable=SC2086  # "<allocation id> <instance id>": two words
  attach_ip "$id" $ip_info
  allow_my_ip "$sg" "$my"
  # last before the start: a lookup above that fails leaves the disk as it was
  # shellcheck disable=SC2086  # "<volume id> <size> <state>": three words
  grow_disk $disk
  aws_ ec2 start-instances --instance-ids "$id" >/dev/null
  aws_ ec2 wait instance-running --instance-ids "$id"
  say "Running at $(public_ip "$id") (auto-stop at 21:00 JST)"
}

cmd_stop() {
  local id; id="$(need_id)"
  aws_ ec2 stop-instances --instance-ids "$id" >/dev/null
  say "Stopping $id (only its disk is billed while stopped: 0.096 USD per GB-month in Tokyo)"
}

cmd_status() {
  local id; id="$(need_id)"
  aws_ ec2 describe-instances --instance-ids "$id" \
    --query 'Reservations[0].Instances[0].{id:InstanceId,state:State.Name,type:InstanceType,ip:PublicIpAddress,launched:LaunchTime}' \
    --output table
}

# ssh_args: run in $(...), where set -e does not stop it: call as `args="$(ssh_args)" || exit 1`
ssh_args() {
  local id ip
  id="$(need_id)" || exit 1
  ip="$(public_ip "$id")" || exit 1
  [[ -n "$ip" && "$ip" != None ]] || die "instance is not running; run: ./dev ec2 start"
  echo "-i $KEY_FILE -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=$HOME/.ssh/known_hosts.$NAME $SSH_USER@$ip"
}

cmd_ssh() {
  local args; args="$(ssh_args)" || exit 1
  # shellcheck disable=SC2086  # ssh_args is a word list
  exec ssh $args "$@"
}

cmd_tunnel() {
  local args; args="$(ssh_args)" || exit 1
  # 1549x, not 549x: `ssh kiz` (production, ~/.ssh/config) takes 5490 / 5491 / 5492 on this PC
  say "Dashboard: http://localhost:15490   Zabbix: http://localhost:15491   Wazuh: http://localhost:15492   (Ctrl+C to close)"
  # Open the dashboard in the browser once the tunnel answers (KIZ_NO_BROWSER=1 to skip).
  if [[ -z "${KIZ_NO_BROWSER:-}" ]] && command -v open >/dev/null; then
    (for _ in $(seq 30); do
      if curl -s -o /dev/null --max-time 1 http://localhost:15490/healthz; then open http://localhost:15490/; break; fi
      sleep 1
    done) &
  fi
  # shellcheck disable=SC2086  # ssh_args is a word list
  exec ssh -N -L 127.0.0.1:15490:127.0.0.1:5490 -L 127.0.0.1:15491:127.0.0.1:5491 -L 127.0.0.1:15492:127.0.0.1:5492 $args
}

cmd_ip() {
  local id ip; id="$(need_id)"; ip="$(public_ip "$id")"
  [[ -n "$ip" && "$ip" != None ]] || die "instance is not running; run: ./dev ec2 start"
  echo "$ip"
}

# rules_of <sg>: "<rule id>\t<from>\t<to>\t<cidr>\t<description>\t<protocol>" of each inbound rule. Rule IDs, not the
# group's permissions: a rule is revoked or changed by its ID, whatever its ports were.
rules_of() {
  # shellcheck disable=SC2016  # backticks are JMESPath literals, not shell
  aws_ ec2 describe-security-group-rules --filters "Name=group-id,Values=$1" \
    --query 'SecurityGroupRules[?IsEgress==`false`].[SecurityGroupRuleId,FromPort,ToPort,CidrIpv4,Description,IpProtocol]' --output text
}
# set_ports <sg> <rule id> <from> <to> <cidr> <description>: one rule's ports, changed in place (the same ID: no
# moment without the rule)
set_ports() {
  aws_ ec2 modify-security-group-rules --group-id "$1" --security-group-rules \
    "SecurityGroupRuleId=$2,SecurityGroupRule={IpProtocol=tcp,FromPort=$3,ToPort=$4,CidrIpv4=$5,Description=$6}" >/dev/null
}

# allow_ports <sg> <ip> <from> <to> <description>: one server's rule for these ports, from <ip>/32 only.
# The rule with the same description is replaced when the server's IP changed (the new one first), and narrowed
# in place when its ports changed (1514-1515 before kiz server stopped taking enrollment).
allow_ports() {
  local sg="$1" ip="$2" from="$3" to="$4" desc="$5" rules id f t cidr d proto open=false old=()
  rules="$(rules_of "$sg")"
  while IFS=$'\t' read -r id f t cidr d proto; do
    [[ "$d" == "$desc" && "$f" == "$from" && "$proto" == tcp ]] || continue
    if [[ "$cidr" == "$ip/32" ]] && ! $open; then
      [[ "$t" == "$to" ]] || set_ports "$sg" "$id" "$from" "$to" "$cidr" "$desc"
      open=true
    else
      old+=("$id")
    fi
  done <<< "$rules"
  $open || aws_ ec2 authorize-security-group-ingress --group-id "$sg" --tag-specifications "$(tags security-group-rule)" \
    --ip-permissions "IpProtocol=tcp,FromPort=$from,ToPort=$to,IpRanges=[{CidrIp=$ip/32,Description=$desc}]" >/dev/null
  for id in "${old[@]+"${old[@]}"}"; do
    aws_ ec2 revoke-security-group-ingress --group-id "$sg" --security-group-rule-ids "$id" >/dev/null
  done
}

# close_enrollment: the Wazuh rules let in before kiz server stopped taking enrollment (port 1515) lose that port.
# kiz server's Wazuh no longer listens there: this is a second guard, so a rule that cannot be changed is said and
# the update goes on. Which group is kiz's is known first (kiz_sg stops the update): another's is never changed.
close_enrollment() {
  local vpc sg rules id f t cidr d proto
  vpc="$(default_vpc)" || exit 1
  sg="$(kiz_sg "$vpc")" || exit 1
  [[ -n "$sg" ]] || return 0
  rules="$(rules_of "$sg")" || { warn "could not read the security group's rules: port 1515 may still be open to the servers let in before. Run ./dev ec2 update again."; return 0; }
  while IFS=$'\t' read -r id f t cidr d proto; do
    # AWS text, not trusted as arithmetic; -1: all ports (all traffic)
    [[ "$f" =~ ^-?[0-9]+$ && "$t" =~ ^-?[0-9]+$ ]] || continue
    [[ "$f" == -1 ]] || (( f <= 1515 && t >= 1515 )) || continue
    # kiz's own rules only (tcp, its description): set_ports writes tcp
    if [[ "$d" =~ ^wazuh-agent\ [A-Za-z0-9._@-]+$ && "$f" == 1514 && "$t" == 1515 && "$proto" == tcp ]]; then
      set_ports "$sg" "$id" 1514 1514 "$cidr" "$d" ||
        warn "could not close port 1515 in rule $id ($d, $cidr): it is still open to that address. Run ./dev ec2 update again."
    else
      warn "rule $id ($d, $cidr, $proto ports $f-$t) still opens port 1515, and kiz did not make it: kiz leaves it. kiz server's Wazuh no longer listens there."
    fi
  done <<< "$rules"
}

# The agent ports for one server, as production opens them (infra/lib/lightsail-stack.ts): Wazuh and Zabbix
cmd_allow-agent() {
  local ip="${1:?usage: scripts/dev-ec2.sh allow-agent <ip> <name>}" name="${2:?usage: scripts/dev-ec2.sh allow-agent <ip> <name>}"
  is_ipv4 "$ip" || die "not an IPv4 address: $ip"
  # Checked before any rule is revoked: a ' or , in the name would break the AWS calls halfway through.
  # @ is taken: ./kiz scan takes user@host ssh names and prints this command with them.
  [[ "$name" =~ ^[A-Za-z0-9._@-]+$ ]] || die "the name may hold only letters, digits, . _ @ and -: $name"
  local vpc sg
  vpc="$(default_vpc)" || exit 1
  sg="$(kiz_sg "$vpc")" || exit 1
  [[ -n "$sg" ]] || die "kiz's security group $NAME (managed-by=kiz) is not in $vpc: no port was opened. ./dev ec2 start makes it with the dev EC2."
  allow_ports "$sg" "$ip" 1514 1514 "wazuh-agent $name"
  allow_ports "$sg" "$ip" 10051 10051 "zabbix-agent $name"
  # the Collector's (docs/decisions.md 86.): kiz's CA (its certificate and its renewal) and the gateway (its values)
  allow_ports "$sg" "$ip" 9000 9000 "otel-ca $name"
  allow_ports "$sg" "$ip" 4318 4318 "otel-agent $name"
  say "agent ports open for $name ($ip/32 only): Wazuh 1514/tcp, Zabbix 10051/tcp, kiz's CA 9000/tcp, the Collector's gateway 4318/tcp"
}

sync_code() {
  local args="$1" target="${1##* }"
  say "Copying this checkout -> $target:kiz (excluding .env and its temporary copies, scan work folders, config/kiz.toml, vendor/, .git)"
  rsync -az --delete \
    --exclude .git --exclude .env --exclude '.env.*' --exclude '.scan.*' --exclude '.selfscan.*' --exclude config/kiz.toml --exclude 'config/scan-local.txt*' --exclude config/.scan-local.lock --exclude config/.wazuh-agents.lock --exclude 'compose/*.generated.*' --exclude config/scan-hosts/ --exclude config/scan-aws/ \
    --exclude vendor/ --exclude '__pycache__/' --exclude .DS_Store --exclude node_modules/ --exclude cdk.out/ \
    -e "ssh ${args% *}" ./ "$target:kiz/"
}

cmd_update() {
  local args rc=0; args="$(ssh_args)" || exit 1
  close_enrollment
  sync_code "$args"
  # shellcheck disable=SC2086  # ssh_args is a word list
  ssh $args test -f kiz/.env || rc=$?
  case "$rc" in
    0) ;;
    # ./kiz install asks for the Teams URL and runs sudo: it is not run from here
    1) say "Copied. kiz server is not installed there yet: ./dev ec2 ssh, then: cd ~/kiz && ./kiz install"; return ;;
    *) die "could not reach the dev EC2 over ssh (exit $rc, the ssh error is above): kiz update was not run" ;;
  esac
  # -t: colors and Ctrl+C reach ./kiz update; exec: its exit status is this command's
  # shellcheck disable=SC2086
  exec ssh -t $args 'cd ~/kiz && ./kiz update'
}

case "${1:-}" in
  start | stop | status | ssh | tunnel | update | ip | allow-agent) cmd="$1"; shift; "cmd_$cmd" "$@" ;;
  *) sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
