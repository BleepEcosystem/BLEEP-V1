#!/usr/bin/env bash
set -euo pipefail
#
# Deploy a4-validator BLEEP private testnet on AWS.
#
# Architecture (docs/DEPLOYMENT.md "Private multi-validator setup"):
#   -4 EC2 instances, each runs the `bleep` node under systemd
#   - each instance generates its OWN validator keys locally (never leave the host)
#   - the orchestrator pulls only the three public/verification key files per
#     validator over SSM, builds the registry snapshot with
#     `bleep-validator-keygen local-registry`, and pushes the snapshot + SHA-256
#     pin back to every node (BLEEP_VALIDATOR_REGISTRY_SNAPSHOT/_SHA256)
#   - RPC stays on127.0.0.1:8545 (never exposed); P2P7700 between nodes;
#     admin access via SSM Session Manager (SSH key pair also stored in SSM)
#
# Runs anywhere with: aws v2 (configured), git, python3, openssl.
# Primary executor: .github/workflows/deploy-testnet-aws.yml
#
# Env overrides:
#   AWS_REGION            (default eu-west-1)
#   BLEEP_INSTANCE_TYPE   (default t3.micro — free-tier eligible,1 GiB RAM;
#                          use t3.small+ if the node OOMs under load)
#   BLEEP_USE_SPOT        (true/false, default false)
#   SSH_INGRESS_CIDR      (default0.0.0.0/0 — key-only auth; restrict to your /32)
#   P2P_INGRESS_CIDR      (default0.0.0.0/0)

REGION="${AWS_REGION:-eu-west-1}"
PROJECT="${BLEEP_PROJECT:-bleep-testnet}"
INSTANCE_TYPE="${BLEEP_INSTANCE_TYPE:-t3.micro}"
USE_SPOT="${BLEEP_USE_SPOT:-false}"
SSH_CIDR="${SSH_INGRESS_CIDR:-0.0.0.0/0}"
P2P_CIDR="${P2P_INGRESS_CIDR:-0.0.0.0/0}"
REPO="${BLEEP_REPO:-darulfikr62-droid/BLEEP-v1}"
COUNT=4
KEY_NAME="$PROJECT-key"
SG_NAME="$PROJECT-sg"
ROLE_NAME="$PROJECT-ssm-role"
PROFILE_NAME="$PROJECT-ssm-profile"
PARAM_NAME="/$PROJECT/ssh-private-key"
TAG="Project=$PROJECT"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$ROOT/deploy/aws/.keys"
mkdir -p "$WORK"

AWS=(aws --region "$REGION")
log()  { printf '\n==> %s\n' "$*"; }
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || fail "required tool missing: $1"; }

need aws; need git; need python3; need openssl
"${AWS[@]}" sts get-caller-identity >/dev/null || fail "AWS credentials invalid or expired"

# Run a script on an instance via SSM and print stdout (polls to completion).
ssm_run() { # ssm_run <instance-id> <script-file> [timeout-s]
  local id="$1" script="$2" timeout="${3:-300}"
  python3 - "$id" "$script" "$WORK/cmd.json" "$timeout" <<'PYEOF'
import json, sys, pathlib
iid, path, out = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
cmds = pathlib.Path(path).read_text().splitlines_keepends()
json.dump({"InstanceIds": [iid], "DocumentName": "AWS-RunShellScript",
           "Parameters": {"Commands": ["".join(cmds)]}, "TimeoutSeconds": out},
          open(out, "w"))
PYEOF
  local cid
  cid=$("${AWS[@]}" ssm send-command --cli-input-json "file://$WORK/cmd.json" \
        --query 'Command.CommandId' --output text)
  local i=0 status=""
  while (( i < timeout/5 )); do
    status=$("${AWS[@]}" ssm get-command-invocation --command-id "$cid" \
             --instance-id "$id" --query 'Status' --output text 2>/dev/null || echo Pending)
    case "$status" in
      Success)
        "${AWS[@]}" ssm get-command-invocation --command-id "$cid" \
          --instance-id "$id" --query 'StandardOutputContent' --output text
        return 0 ;;
      Failed|Cancelled|TimedOut)
        "${AWS[@]}" ssm get-command-invocation --command-id "$cid" \
          --instance-id "$id" --query 'StandardErrorContent' --output text >&2 || true
        fail "SSM command $status on $id" ;;
    esac
    sleep 5; i=$((i+1))
  done
  fail "SSM command timed out on $id"
}

# ──1. Prebuilt binaries on the orchestrator (for local-registry only) ────────
KEYGEN="$WORK/bin/bleep-validator-keygen"
if [[ ! -x "$KEYGEN" ]]; then
  log "Fetching bleep-validator-keygen from bin-artifacts"
  rm -rf "$WORK/fetch" && mkdir -p "$WORK/fetch" "$WORK/bin"
  git clone --quiet --depth1 --branch bin-artifacts \
    "https://github.com/$REPO.git" "$WORK/fetch"
  ( cd "$WORK/fetch" && cat chunk_* > bleep-binaries.tar.gz && sha256sum -c SHA256SUMS
    tar xzf bleep-binaries.tar.gz )
  install -m755 "$WORK/fetch/bleep-validator-keygen" "$KEYGEN"
  rm -rf "$WORK/fetch"
fi

# ──2. Network plumbing: key pair, security group, SSM instance role ─────────
if "${AWS[@]}" ec2 describe-key-pairs --key-names "$KEY_NAME" >/dev/null 2>&1 \
   && [[ ! -s "$WORK/$KEY_NAME.pem" ]]; then
  log "Key pair exists but local private key is missing — recreating $KEY_NAME"
  "${AWS[@]}" ec2 delete-key-pair --key-name "$KEY_NAME" >/dev/null
fi
if ! "${AWS[@]}" ec2 describe-key-pairs --key-names "$KEY_NAME" >/dev/null 2>&1; then
  log "Creating EC2 key pair $KEY_NAME (private key -> SSM SecureString + .keys/)"
  "${AWS[@]}" ec2 create-key-pair --key-name "$KEY_NAME" \
    --query 'KeyMaterial' --output text > "$WORK/$KEY_NAME.pem"
  chmod 600 "$WORK/$KEY_NAME.pem"
fi
"${AWS[@]}" ssm put-parameter --name "$PARAM_NAME" --type SecureString \
  --value "$(cat "$WORK/$KEY_NAME.pem")" --overwrite >/dev/null

VPC_ID=$("${AWS[@]}" ec2 describe-vpcs \
  --filters Name=is-default,Values=true --query 'Vpcs[0].VpcId' --output text)
[[ "$VPC_ID" != "None" && -n "$VPC_ID" ]] || fail "account has no default VPC in $REGION"
SUBNET_ID=$("${AWS[@]}" ec2 describe-subnets \
  --filters "Name=vpc-id,Values=$VPC_ID" --query 'Subnets[0].SubnetId' --output text)

SG_ID=$("${AWS[@]}" ec2 describe-security-groups \
  --filters "Name=group-name,Values=$SG_NAME" \
  --query 'SecurityGroups[0].GroupId' --output text2>/dev/null || echo None)
if [[ "$SG_ID" == "None" || -z "$SG_ID" ]]; then
  log "Creating security group $SG_NAME (P2P $P2P_CIDR, SSH $SSH_CIDR, RPC closed)"
  SG_ID=$("${AWS[@]}" ec2 create-security-group --group-name "$SG_NAME" \
    --description "BLEEP testnet: P2P + SSH; RPC stays loopback" \
    --vpc-id "$VPC_ID" --query 'GroupId' --output text)
  "${AWS[@]}" ec2 authorize-security-group-ingress --group-id "$SG_ID" \
    --ip-permissions \
    "IpProtocol=tcp,FromPort=7700,ToPort=7700,IpRanges=CidrIp=$P2P_CIDR" \
    "IpProtocol=tcp,FromPort=22,ToPort=22,IpRanges=CidrIp=$SSH_CIDR"
fi

if ! "${AWS[@]}" iam get-instance-profile --instance-profile-name "$PROFILE_NAME" >/dev/null 2>&1; then
  log "Creating SSM instance role/profile"
  "${AWS[@]}" iam create-role --role-name "$ROLE_NAME" \
    --assume-role-policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}' >/dev/null
  "${AWS[@]}" iam attach-role-policy --role-name "$ROLE_NAME" \
    --policy-arn arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore >/dev/null
  "${AWS[@]}" iam create-instance-profile --instance-profile-name "$PROFILE_NAME" >/dev/null
  "${AWS[@]}" iam add-role-to-instance-profile \
    --instance-profile-name "$PROFILE_NAME" --role-name "$ROLE_NAME" >/dev/null
  sleep 10   # IAM eventual consistency before RunInstances accepts the profile
fi

# ──3. Launch the validators ──────────────────────────────────────────────────
AMI=$("${AWS[@]}" ssm get-parameter \
  --name /aws/service/canonical/ubuntu/server/22.04/stable/current/amd64/hvm/ebs-gp2/ami-id \
  --query 'Parameter.Value' --output text)

MARKET_ARGS=()
[[ "$USE_SPOT" == "true" ]] && MARKET_ARGS=(--instance-market-options 'MarketType=spot')

IDS=()
for n in $(seq 1 "$COUNT"); do
  EXISTING=$("${AWS[@]}" ec2 describe-instances \
    --filters "Name=tag:Project,Values=$PROJECT" "Name=tag:Role,Values=validator-$n" \
              "Name=instance-state-name,Values=pending,running" \
    --query 'Reservations[].Instances[].InstanceId' --output text)
  if [[ -n "$EXISTING" && "$EXISTING" != "None" ]]; then
    IDS+=("$EXISTING"); continue
  fi
  log "Launching validator-$n ($INSTANCE_TYPE${USE_SPOT:+ [spot]})"
  ID=$("${AWS[@]}" ec2 run-instances \
    --image-id "$AMI" --instance-type "$INSTANCE_TYPE" \
    --key-name "$KEY_NAME" --subnet-id "$SUBNET_ID" \
    --security-group-ids "$SG_ID" --associate-public-ip-address \
    --iam-instance-profile Name="$PROFILE_NAME" \
    "${MARKET_ARGS[@]}" \
    --tag-specifications "ResourceType=instance,Tags=[{Key=Project,Value=$PROJECT},{Key=Role,Value=validator-$n},{Key=Name,Value=$PROJECT-validator-$n}]" \
    --min-count1 --max-count1 \
    --query 'Instances[0].InstanceId' --output text)
  IDS+=("$ID")
done
echo "${IDS[@]}" > "$WORK/instance-ids.txt"
log "Instance IDs: ${IDS[*]}"

log "Waiting for SSM to come online on all instances"
for _ in $(seq 160); do
  ONLINE=$("${AWS[@]}" ssm describe-instance-information \
    --filters "Key=InstanceIds,Values=$(IFS=,; echo "${IDS[*]}")" \
    --query 'length(InstanceInformationList[])' --output text)
  [[ "$ONLINE" == "$COUNT" ]] && break
  sleep 5
done
[[ "${ONLINE:-0}" == "$COUNT" ]] || fail "only $ONLINE/$COUNT instances reachable via SSM"

mapfile -t PRIVATE_IPS < <(for id in "${IDS[@]}"; do
  "${AWS[@]}" ec2 describe-instances --instance-ids "$id" \
    --query 'Reservations[0].Instances[0].PrivateIpAddress' --output text
done)
SEED="${PRIVATE_IPS[0]}:7700"
log "Seed peer: $SEED"

# ──4. Per instance: fetch binaries + generate local validator keys ───────────
cat > "$WORK/fetch-keys.sh" <<'EOS'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
command -v git >/dev/null || { apt-get update -qq && apt-get install -y -qq git curl; }
mkdir -p /opt/bleep/bin /opt/bleep/src
if [[ ! -x /opt/bleep/bin/bleep-validator-keygen ]]; then
  rm -rf /opt/bleep/src/* && cd /opt/bleep/src
  git clone --quiet --depth1 --branch bin-artifacts \
    https://github.com/darulfikr62-droid/BLEEP-v1.git repo
  cd repo && cat chunk_* > bleep-binaries.tar.gz
  sha256sum -c SHA256SUMS
  tar xzf bleep-binaries.tar.gz -C /opt/bleep/bin
  chmod +x /opt/bleep/bin/*
  rm -rf /opt/bleep/src
fi
install -d -m700 /opt/bleep/state
if [[ ! -f /opt/bleep/state/keys/sphincs.secret ]]; then
  /opt/bleep/bin/bleep-validator-keygen /opt/bleep/state >/dev/null
fi
echo "keys-ready $(cat /opt/bleep/state/keys/sphincs.public | head -c16)..."
EOS

for id in "${IDS[@]}"; do
  log "Fetching binaries + generating keys on $id"
  ssm_run "$id" "$WORK/fetch-keys.sh" 600 >/dev/null
done

# ──5. Pull verification keys, build the4-validator registry snapshot ────────
rm -rf "$WORK/regs" && mkdir -p "$WORK/regs"
cat > "$WORK/pull-keys.sh" <<'EOS'
cat /opt/bleep/state/keys/sphincs.public /opt/bleep/state/keys/sphincs.secret /opt/bleep/state/keys/kyber.public
EOS
i=0
for id in "${IDS[@]}"; do
  i=$((i+1)); d="$WORK/regs/validator-$i/keys"; mkdir -p "$d"
  log "Pulling validator-$i public/verification keys from $id"
  ssm_run "$id" "$WORK/pull-keys.sh" 120 > "$WORK/raw.txt"
  python3 - "$WORK/raw.txt" "$d" <<'PY'
import sys, pathlib
raw = pathlib.Path(sys.argv[1]).read_text()
# three concatenated hex files, each on its own line(s): sphincs.public(128 hex),
# sphincs.secret(256 hex), kyber.public(3136 hex)
blobs = [l.strip() for l in raw.splitlines() if l.strip()]
assert len(blobs) >=3, f"expected3 key blobs, got{len(blobs)}"
# cat prints file1\n file2\n file3\n — but ssm may wrap; use known lengths
pub, sec, kyber = blobs[0], blobs[1], blobs[2]
out = pathlib.Path(sys.argv[2])
assert len(pub) ==128 and len(sec) ==256 and len(kyber) ==3136, \
 f"unexpected lengths pub={len(pub)} sec={len(sec)} kyber={len(kyber)}"
(out/"sphincs.public").write_text(pub+"\n")
(out/"sphincs.secret").write_text(sec+"\n")
(out/"kyber.public").write_text(kyber+"\n")
PY
done

REG_OUT="$WORK/registry.json"
rm -f "$REG_OUT"
log "Building4-validator registry snapshot"
REG_PRINT=$("$KEYGEN" local-registry "$REG_OUT" \
  "$WORK/regs/validator-1" "$WORK/regs/validator-2" \
  "$WORK/regs/validator-3" "$WORK/regs/validator-4")
echo "$REG_PRINT"
REG_SHA=$(echo "$REG_PRINT" | sed -n 's/^BLEEP_VALIDATOR_REGISTRY_SHA256=//p')
[[ -n "$REG_SHA" && -f "$REG_OUT" ]] || fail "registry generation failed"

# ──6. Push registry + pin, write node.env (unique JWT), start systemd ───────
REG_B64=$(base64 -w0 "$REG_OUT")
i=0
for id in "${IDS[@]}"; do
  i=$((i+1))
  if [[ $i -eq 1 ]]; then SEED_IP=""; else SEED_IP="$SEED"; fi
  log "Configuring and starting validator-$i ($id)"
  cat > "$WORK/configure.sh" <<EOS
set -euo pipefail
install -d -m700 /opt/bleep/state /opt/bleep/data
printf '%s' "$REG_B64" | base64 -d > /opt/bleep/registry.json
JWT=\$(openssl rand -base6448)
umask 077
{
  echo "BLEEP_NETWORK_MODE=test"
  echo "BLEEP_SINGLE_NODE_DEV_MODE=false"
  echo "BLEEP_VALIDATOR_REGISTRY_SNAPSHOT=/opt/bleep/registry.json"
  echo "BLEEP_VALIDATOR_REGISTRY_SHA256=$REG_SHA"
  echo "BLEEP_STATE_DIR=/opt/bleep/state"
  echo "BLEEP_DATA_DIR=/opt/bleep/data"
  echo "BLEEP_JWT_SECRET=\$JWT"
  echo "BLEEP_P2P_LISTEN_ADDR=0.0.0.0:7700"
  echo "BLEEP_RPC_LISTEN_ADDR=127.0.0.1:8545"
  if [[ -n "$SEED_IP" ]]; then echo "BLEEP_P2P_SEEDS=$SEED_IP"; fi
} > /opt/bleep/etc-node.env
chmod 600 /opt/bleep/etc-node.env
cat > /etc/systemd/system/bleep.service <<'UNIT'
[Unit]
Description=BLEEP validator node
After=network-online.target
Wants=network-online.target
[Service]
EnvironmentFile=/opt/bleep/etc-node.env
ExecStart=/opt/bleep/bin/bleep
Restart=on-failure
RestartSec=5
LimitNOFILE=65536
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now bleep
sleep 3
systemctl is-active bleep
EOS
  ssm_run "$id" "$WORK/configure.sh" 180
done

cat > "$WORK/health.sh" <<'EOS'
curl -fsS --max-time3 http://127.0.0.1:8545/rpc/health || true
EOS

# ──7. Wait for health + block production on all four ─────────────────────────
log "Waiting for /rpc/health + height>0 on all validators (up to5 min)"
declare -A OK
deadline=$(( $(date +%s) +300 ))
while (( $(date +%s) < deadline )); do
  pending=0
  i=0
  for id in "${IDS[@]}"; do
    i=$((i+1))
    [[ "${OK[$id]:-}" == "1" ]] && continue
    h=$(ssm_run "$id" "$WORK/health.sh" 60 || true)
    height=$(echo "$h" | python3 -c 'import json,sys;
try:
 d=json.load(sys.stdin); print(d.get("height",0) if d.get("status")=="ok" else 0)
except Exception: print(0)'2>/dev/null || echo0)
    if [[ "${height:-0}" =~ ^[0-9]+$ ]] && (( height >0 )); then
      OK[$id]=1; log "validator-$i healthy (height=$height)"
    else
      pending=$((pending+1))
    fi
  done
  (( pending ==0 )) && break
  sleep 10
done
[[ ${#OK[@]} -eq $COUNT ]] || fail "${#OK[@]}/$COUNT validators healthy — check: aws ssm start-session (see README)"

# ──8. Summary ────────────────────────────────────────────────────────────────
SUMMARY=$(python3 - "$REGION" "$PROJECT" "$INSTANCE_TYPE" "$USE_SPOT" "${IDS[@]}" <<'PY'
import sys
region, project, itype, spot = sys.argv[1:5]
ids = sys.argv[5:]
rows = "\n".join(f"| validator-{i+1} | `{i_}` |" for i, i_ in enumerate(ids))
print(f"""## BLEEP testnet deployed ({region})
| Role | Instance |
|---|---|
{rows}
- Instance type: {itype}{' (spot)' if spot=='true' else ''}
- RPC: loopback only — use SSM: `aws ssm start-session --region {region} --target <id>`
- SSH key: SSM parameter `/{project}/ssh-private-key` (SecureString)
- Tear down: `BLEEP_PROJECT={project} bash deploy/aws/destroy.sh`""")
PY
)
echo "$SUMMARY"
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then echo "$SUMMARY" >> "$GITHUB_STEP_SUMMARY"; fi
log "Done."
