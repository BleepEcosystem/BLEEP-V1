# BLEEP4-validator testnet on AWS

Turnkey provisioning of a **private4-validator BLEEP consensus network** on AWS,
following `docs/DEPLOYMENT.md` → *Private multi-validator setup* (registry
snapshot + SHA-256 pin admission — no admin session, no faucet, no genesis
ceremony needed).

```
create.sh   → key pair, security group, SSM role,4×EC2, per-node keys,
              registry snapshot, systemd services, health gate
status.sh   → instance states + /rpc/health of every validator (via SSM)
destroy.sh  → removes everything this directory created (default VPC kept)
```

Design properties:

- **RPC is never exposed** — each node binds `127.0.0.1:8545`; only P2P `7700`
  (and SSH `22`, restrictable) are open. Admin access = SSM Session Manager.
- **Validator keys never leave their instance** — each node generates its own
  ML-KEM/SPHINCS+ keys locally; the orchestrator pulls only the three
  verification key files (via SSM) to build the shared registry snapshot, then
  distributes the snapshot + pin. Private keys are never in logs, chat, or CI.
- **No cloud state to lose** — resources are found by the `Project=bleep-testnet`
  tag, so destroy needs no state file.

## One-time setup (you)

###1. IAM user for the deployer

Create an IAM user (console → IAM → Users → Create → Programmatic access) and
attach this inline policy (scoped to what the scripts use):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "ec2:Describe*", "ec2:RunInstances", "ec2:TerminateInstances",
        "ec2:CreateSecurityGroup", "ec2:DeleteSecurityGroup",
        "ec2:AuthorizeSecurityGroupIngress", "ec2:RevokeSecurityGroupIngress",
        "ec2:CreateKeyPair", "ec2:DeleteKeyPair", "ec2:CreateTags", "ec2:DeleteTags"
      ],
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": [
        "ssm:SendCommand", "ssm:GetCommandInvocation", "ssm:ListCommands",
        "ssm:DescribeInstanceInformation", "ssm:GetParameter",
        "ssm:PutParameter", "ssm:DeleteParameter",
        "ssm:StartSession", "ssm:ResumeSession", "ssm:TerminateSession"
      ],
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": [
        "iam:CreateRole", "iam:DeleteRole", "iam:GetRole", "iam:PassRole",
        "iam:AttachRolePolicy", "iam:DetachRolePolicy",
        "iam:CreateInstanceProfile", "iam:DeleteInstanceProfile",
        "iam:GetInstanceProfile", "iam:AddRoleToInstanceProfile",
        "iam:RemoveRoleFromInstanceProfile"
      ],
      "Resource": "*"
    },
    { "Effect": "Allow", "Action": ["kms:Encrypt", "kms:Decrypt", "kms:DescribeKey"], "Resource": "*" },
    { "Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*" }
  ]
}
```

###2. GitHub repository secrets

Repo → Settings → Secrets and variables → Actions → New:

| Secret | Value |
|---|---|
| `AWS_ACCESS_KEY_ID` | the IAM user's access key |
| `AWS_SECRET_ACCESS_KEY` | its secret |

(These stay in GitHub — they are never printed by the workflow or scripts.)

## Run it

Via GitHub Actions (recommended):

```bash
gh workflow run deploy-testnet-aws.yml -f action=deploy
gh workflow run deploy-testnet-aws.yml -f action=status
gh workflow run deploy-testnet-aws.yml -f action=destroy
```

Inputs: `region` (default `eu-west-1`), `instance_type` (default `t3.micro`),
`use_spot` (default `false`).

Or locally with AWS CLI v2 configured:

```bash
bash deploy/aws/create.sh     # deploy
bash deploy/aws/status.sh     # health of all four
bash deploy/aws/destroy.sh    # teardown
```

`create.sh` takes ~6–10 minutes (binary fetch + first block). It gates on
`/rpc/health` reporting `status: ok` **and** `height > 0` on all four nodes
before succeeding.

## Accessing the nodes

```bash
# interactive shell (no inbound port needed):
aws ssm start-session --region eu-west-1 --target <instance-id>

# SSH (key created by create.sh):
aws ssm get-parameter --name /bleep-testnet/ssh-private-key \
  --with-decryption --query Parameter.Value --output text > bleep.pem
chmod 600 bleep.pem && ssh -i bleep.pem ubuntu@<public-ip>

# RPC (stays on loopback — tunnel it):
aws ssm start-session --region eu-west-1 --target <instance-id> \
  --document-name AWS-StartPortForwardingSession --parameters portNumber=8545,localPortNumber=8545
curl http://127.0.0.1:8545/rpc/health
```

On a node: `systemctl status bleep`, `journalctl -u bleep -f`,
state at `/opt/bleep/state` (**back up `keys/` — losing a key loses the
validator identity and its stake**).

## Cost (the "free version" math)

| Shape | Approx. cost |
|---|---|
| `t3.micro` ×4 on-demand, free tier (750 h/mo covers ~1 node) | ~$25/mo |
| `t3.micro` ×4 **spot** (`-f use_spot=true`) | ~$10–12/mo |
| `t3.micro` ×4, **stopped** except during test sessions | ~$3–5/mo (EBS only) |
| Default VPC + our SG + SSM | $0 (no NAT/VPC endpoints used) |

`t3.micro` =2 vCPU / **1 GiB RAM** — fine for an idle/quorum-empty chain; if a
node OOMs under transaction load, redeploy with `instance_type=t3.small`
(+~$18/mo on-demand). Free tier applies to new AWS accounts for12 months.

## Safety notes

- RPC listens on loopback only — never open `8545` to the internet (the node's
  RPC is plain HTTP; `docs/DEPLOYMENT.md` requires a TLS reverse proxy before
  any public exposure).
- `SSH_INGRESS_CIDR` / `P2P_INGRESS_CIDR` default to `0.0.0.0/0`; export them
  before `create.sh` to restrict (e.g. `SSH_INGRESS_CIDR=1.2.3.4/32`).
- Binaries come from this repo's public `bin-artifacts` branch (sha256-verified
  on every instance). Refresh them any time with
  `gh workflow run bleep-devnet-build.yml --ref main`.
- All four nodes must run the same binary + registry pin (enforced: they are
  configured in one `create.sh` run from one snapshot).
