#!/usr/bin/env bash
set -euo pipefail
# Tear down everything deploy/aws/create.sh created (all resources are tagged
# or named Project=$BLEEP_PROJECT, default bleep-testnet).
# Default VPC/subnets are left untouched.

REGION="${AWS_REGION:-eu-west-1}"
PROJECT="${BLEEP_PROJECT:-bleep-testnet}"
KEY_NAME="$PROJECT-key"
SG_NAME="$PROJECT-sg"
ROLE_NAME="$PROJECT-ssm-role"
PROFILE_NAME="$PROJECT-ssm-profile"
PARAM_NAME="/$PROJECT/ssh-private-key"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$ROOT/deploy/aws/.keys"
AWS=(aws --region "$REGION")
log() { printf '\n==> %s\n' "$*"; }

log "Terminating $PROJECT instances"
IDS=$("${AWS[@]}" ec2 describe-instances \
  --filters "Name=tag:Project,Values=$PROJECT" \
            "Name=instance-state-name,Values=pending,running,stopped,stopping" \
  --query 'Reservations[].Instances[].InstanceId' --output text)
if [[ -n "$IDS" && "$IDS" != "None" ]]; then
  # shellcheck disable=SC2086
  "${AWS[@]}" ec2 terminate-instances --instance-ids $IDS >/dev/null
  "${AWS[@]}" ec2 wait instance-terminated --instance-ids $IDS
  log "Terminated: $IDS"
else
  log "No instances found"
fi

SG_ID=$("${AWS[@]}" ec2 describe-security-groups \
  --filters "Name=group-name,Values=$SG_NAME" \
  --query 'SecurityGroups[0].GroupId' --output text 2>/dev/null || echo None)
if [[ -n "$SG_ID" && "$SG_ID" != "None" ]]; then
  log "Deleting security group $SG_ID"
  "${AWS[@]}" ec2 delete-security-group --group-id "$SG_ID" || log "SG delete failed (still in use?)"
fi

if "${AWS[@]}" ec2 describe-key-pairs --key-names "$KEY_NAME" >/dev/null 2>&1; then
  log "Deleting key pair $KEY_NAME"
  "${AWS[@]}" ec2 delete-key-pair --key-name "$KEY_NAME" || true
fi

if "${AWS[@]}" ssm get-parameter --name "$PARAM_NAME" >/dev/null 2>&1; then
  log "Deleting SSM parameter $PARAM_NAME"
  "${AWS[@]}" ssm delete-parameter --name "$PARAM_NAME" || true
fi

if "${AWS[@]}" iam get-instance-profile --instance-profile-name "$PROFILE_NAME" >/dev/null 2>&1; then
  log "Removing instance profile / role"
  for r in $("${AWS[@]}" iam get-instance-profile --instance-profile-name "$PROFILE_NAME" \
      --query 'InstanceProfile.Roles[].RoleName' --output text); do
    "${AWS[@]}" iam remove-role-from-instance-profile \
      --instance-profile-name "$PROFILE_NAME" --role-name "$r" || true
    "${AWS[@]}" iam detach-role-policy --role-name "$r" \
      --policy-arn arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore || true
    "${AWS[@]}" iam delete-role --role-name "$r" || true
  done
  "${AWS[@]}" iam delete-instance-profile --instance-profile-name "$PROFILE_NAME" || true
fi

rm -rf "$WORK"
log "Teardown complete (default VPC untouched)."
