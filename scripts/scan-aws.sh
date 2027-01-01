#!/usr/bin/env bash
# Inventory an AWS account for EoL checks (read-only API calls only), then store the
# findings on kiz server.
#
#   ./kiz scan --aws <aws-profile> [region ...]     (without any: the profile's region)
#   ./kiz scan --aws prod ap-northeast-1 us-east-1
#
# kiz server replaces only the regions scanned (findings.merge_aws); ./kiz remove --aws <profile> <region>
# drops a region.
#
# Reads: Lambda runtimes, RDS engine versions, EC2 instances and their AMI names,
#        and daily cost by service for 90 days (Cost Explorer, USD 0.01 per run).
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/lib/ui.sh
source scripts/lib/ui.sh

profile="${1:?usage: ./kiz scan --aws <aws-profile> [region ...]}"
shift
# it goes to the aws command and names the results on kiz server
[[ "$profile" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "not an AWS profile name: $profile"
region_re='^[a-z0-9][a-z0-9-]*$'   # not an option: it goes to --region
regions=()
for region in "$@"; do
  [[ "$region" =~ $region_re ]] || die "not an AWS region: $region"
  regions+=("$region")
done
work="$(mktemp -d "${TMPDIR:-/tmp}/kiz-aws.XXXXXX")"
trap 'rm -rf "$work"' EXIT
if [[ ${#regions[@]} -eq 0 ]]; then
  region="$(aws configure get region --profile "$profile" 2> /dev/null || true)"
  [[ "$region" =~ $region_re ]] || die_cmd "the AWS profile $profile has no region. Name the regions to scan:" \
    "./kiz scan --aws $profile <region>" "<region>" "an AWS region your resources are in, e.g. ap-northeast-1 (several: separated by spaces)"
  regions=("$region")
fi
sorted=()   # each region once (no mapfile: macOS has Bash 3.2)
while IFS= read -r region; do sorted+=("$region"); done < <(printf '%s\n' "${regions[@]}" | sort -u)
regions=("${sorted[@]}")

# Account ID (shown in the 台帳 and searchable). sts:GetCallerIdentity needs no permission.
aws sts get-caller-identity --profile "$profile" --output text --query Account > "$work/account.txt" 2>/dev/null || : > "$work/account.txt"

for region in "${regions[@]}"; do
  echo "==> $profile / $region" >&2
  a() {
    aws --profile "$profile" --region "$region" --output json "$@" || die_cmd \
      "could not read $region of $profile (the aws error is above), so nothing was stored. Scan the other regions, and if $profile no longer uses $region, drop its results on kiz server:" \
      "./kiz remove --aws $profile $region"
  }
  a lambda list-functions --query 'Functions[].{name:FunctionName,runtime:Runtime,memory:MemorySize,arch:Architectures[0],modified:LastModified,package:PackageType}' > "$work/lambda-$region.json"
  a rds describe-db-instances --query 'DBInstances[].{name:DBInstanceIdentifier,engine:Engine,version:EngineVersion,class:DBInstanceClass,host:Endpoint.Address,port:Endpoint.Port,multi_az:MultiAZ,public:PubliclyAccessible,encrypted:StorageEncrypted}' > "$work/rds-$region.json"
  # shellcheck disable=SC2016  # backticks are JMESPath literals, not shell
  a ec2 describe-instances --filters Name=instance-state-name,Values=running,stopped \
    --query 'Reservations[].Instances[].{id:InstanceId,ami:ImageId,name:Tags[?Key==`Name`]|[0].Value,type:InstanceType,state:State.Name,private_ip:PrivateIpAddress,public_ip:PublicIpAddress,platform:PlatformDetails,launched:LaunchTime,sg:SecurityGroups[].GroupName}' > "$work/ec2-$region.json"
  amis="$(python3 -c 'import json,sys; print(" ".join(sorted({i["ami"] for i in json.load(open(sys.argv[1]))})))' "$work/ec2-$region.json")"
  if [[ -n "$amis" ]]; then
    # shellcheck disable=SC2086  # word splitting of AMI ids is intended
    # a removed AMI is not found: its name is only shown, so the scan goes on without it
    aws --profile "$profile" --region "$region" --output json ec2 describe-images --image-ids $amis \
      --query 'Images[].{id:ImageId,name:Name}' > "$work/ami-$region.json" || echo '[]' > "$work/ami-$region.json"
  else
    echo '[]' > "$work/ami-$region.json"
  fi
done

# Cost: one Cost Explorer request (USD 0.01) for 90 days of daily cost by service.
# Skipped quietly when the profile has no ce:GetCostAndUsage permission.
# Cached for 12 hours on this PC, so repeated scans do not call Cost Explorer again.
cache="${XDG_CACHE_HOME:-$HOME/.cache}/kiz/cost-$profile.json"
mkdir -p "$(dirname "$cache")"
if [[ -s "$cache" ]] && [[ -n "$(find "$cache" -mmin -720 2>/dev/null)" ]]; then
  echo "==> $profile / cost (cached, < 12 h old)" >&2
  cp "$cache" "$work/cost.json"
else
  echo "==> $profile / cost (Cost Explorer)" >&2
  start="$(python3 -c 'import datetime as d; print(d.date.today() - d.timedelta(days=90))')"
  today="$(python3 -c 'import datetime as d; print(d.date.today())')"
  if aws ce get-cost-and-usage --profile "$profile" --region us-east-1 --output json \
      --time-period "Start=$start,End=$today" --granularity DAILY --metrics UnblendedCost \
      --group-by Type=DIMENSION,Key=SERVICE > "$work/cost.json" 2>/dev/null; then
    cp "$work/cost.json" "$cache"
  else
    echo '{}' > "$work/cost.json"
  fi
fi

python3 - "$work" "${regions[@]}" > "$work/inventory.json" <<'PY'
import json, sys, datetime
work, regions = sys.argv[1], sys.argv[2:]
inv = {"lambda": [], "rds": [], "ec2": [], "regions": regions,
       "collected": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
       "account": open(f"{work}/account.txt").read().strip()}
for r in regions:
    load = lambda k: json.load(open(f"{work}/{k}-{r}.json")) or []
    inv["lambda"] += [dict(f, region=r) for f in load("lambda")]
    inv["rds"] += [dict(d, region=r) for d in load("rds")]
    amis = {i["id"]: i["name"] for i in load("ami")}
    inv["ec2"] += [dict(e, region=r, ami_name=amis.get(e["ami"], "")) for e in load("ec2")]
cost = json.load(open(f"{work}/cost.json"))
if cost.get("ResultsByTime"):
    daily, services = [], {}
    for day in cost["ResultsByTime"]:
        total = 0.0
        for g in day.get("Groups", []):
            amt = float(g["Metrics"]["UnblendedCost"]["Amount"])
            total += amt
            services.setdefault(g["Keys"][0], []).append([day["TimePeriod"]["Start"], amt])
        daily.append([day["TimePeriod"]["Start"], round(total, 4)])
    inv["cost"] = {"unit": "USD", "daily": daily, "services": services}
print(json.dumps(inv))
PY
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("==> found", len(d["lambda"]), "Lambda,", len(d["rds"]), "RDS,", len(d["ec2"]), "EC2", file=sys.stderr)' "$work/inventory.json"
scripts/on-server.sh ./kiz aws-ingest "$profile" < "$work/inventory.json"
