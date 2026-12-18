#!/usr/bin/env bash
set -euo pipefail
# Status: instance states + on-host health for the BLEEP testnet.
REGION="${AWS_REGION:-eu-west-1}"
PROJECT="${BLEEP_PROJECT:-bleep-testnet}"
AWS=(aws --region "$REGION")

IDS=$("${AWS[@]}" ec2 describe-instances \
  --filters "Name=tag:Project,Values=$PROJECT" \
            "Name=instance-state-name,Values=pending,running,stopped,stopping" \
  --query 'Reservations[].Instances[].InstanceId' --output text)
[[ -n "$IDS" && "$IDS" != "None" ]] || { echo "No $PROJECT instances found"; exit 0; }

echo "Instance states:"
# shellcheck disable=SC2086
"${AWS[@]}" ec2 describe-instances --instance-ids $IDS \
  --query 'Reservations[].Instances[].[InstanceId,Tags[?Key==`Role`].Value|[0],PrivateIpAddress,State.Name]' \
  --output table

HEALTH=$(mktemp)
trap 'rm -f "$HEALTH"' EXIT
for id in $IDS; do
  CID=$("${AWS[@]}" ssm send-command \
    --document-name AWS-RunShellScript \
    --parameters "commands=[\"curl -fsS --max-time3 http://127.0.0.1:8545/rpc/health || echo DOWN\"]" \
    --instance-ids "$id" --query 'Command.CommandId' --output text)
  echo "$id $CID" >> "$HEALTH"
done

echo
echo "Node health (via SSM):"
while read -r id cid; do
  for _ in $(seq 12); do
    st=$("${AWS[@]}" ssm get-command-invocation --command-id "$cid" --instance-id "$id" \
      --query 'Status' --output text 2>/dev/null || echo Pending)
    case "$st" in
      Success)
        out=$("${AWS[@]}" ssm get-command-invocation --command-id "$cid" --instance-id "$id" \
          --query 'StandardOutputContent' --output text)
        echo "$id: $out"; break ;;
      Failed|TimedOut|Cancelled) echo "$id: health command $st"; break ;;
    esac
    sleep 3
  done
done < "$HEALTH"
