# BLEEP Devnet Operations

Operational runbook for running a single-node BLEEP devnet: genesis funding,
authenticated transactions, and the explorer endpoints. All commands below were
validated end-to-end against a live node.

## Start a devnet node

```bash
export BLEEP_JWT_SECRET="$(openssl rand -base64 48)"   # >= 32 bytes, standard base64
export BLEEP_GENESIS_ADMIN_PUBKEY="<128 hex chars>"     # 64-byte SPHINCS+ public key (optional, see below)

exec env \
  BLEEP_NETWORK_MODE=dev \
  BLEEP_SINGLE_NODE_DEV_MODE=true \
  BLEEP_JWT_SECRET="$BLEEP_JWT_SECRET" \
  BLEEP_P2P_LISTEN_ADDR=127.0.0.1:7700 \
  BLEEP_RPC_LISTEN_ADDR=0.0.0.0:8545 \
  BLEEP_STATE_DIR="$HOME/.bleep/dev-state" \
  BLEEP_GENESIS_PREFUND_FILE="$HOME/.bleep/genesis-prefund.json" \
  BLEEP_FAUCET_ENABLED=true \
  bleep
```

Notes:

- Never reuse a JWT secret from a previous deployment.
- `BLEEP_CHAIN_ID` overrides the embedded config's chain id. When set, it must
  match the `chain_id` inside the prefund file **and** the value passed to
  `bleep-cli` (see below). When unset, the embedded testnet config applies
  (`BLEEP-Testnet`).

## Genesis prefund

Direct faucet credits are disabled while consensus is running (`HTTP 409`), so
funded balances must be declared at genesis via `BLEEP_GENESIS_PREFUND_FILE`.
Requires a **fresh state directory** (first startup only).

```json
{
  "chain_id": "BLEEP-Testnet",
  "accounts": [
    { "address": "BLEEP…40-hex-chars…", "balance_micro": "10000000000000" }
  ]
}
```

Rules enforced at startup: chain id must match the configured network, balances
are positive `u128` strings, addresses unique and non-reserved, and
`initial supply + prefund total <= 200M BLP` cap. Dev/test modes only.

## Genesis-admin authentication

Transaction submission requires a server-issued session token. On a devnet the
fastest path is the genesis-admin challenge flow:

1. Start the node with `BLEEP_GENESIS_ADMIN_PUBKEY=<64-byte hex>` — the banner
   shows `✅ Genesis administrator configured`.
2. Generate a keypair (once): `bleep-validator-keygen ~/.bleep/admin-keys`
   and use `keys/sphincs.public` as the env var above.
3. Request a challenge:

   ```bash
   curl -sS -X POST -H 'Content-Type: application/json' \
     -d '{"public_key_hex":"<pk>"}' \
     http://127.0.0.1:8545/rpc/auth/admin/challenge
   # -> { "challenge": "…", "signing_payload_hex": "…" }
   ```

4. Sign and log in:

   ```bash
   SIG=$(bleep-admin-sign ~/.bleep/admin-keys <signing_payload_hex>)
   curl -sS -X POST -H 'Content-Type: application/json' \
     -d "{\"public_key_hex\":\"<pk>\",\"challenge\":\"<challenge>\",\"signature_hex\":\"$SIG\"}" \
     http://127.0.0.1:8545/rpc/auth/login
   # -> { "token": "…", "jti": "…", "expires_at": … }   (8 h TTL)
   ```

## Send a transaction

```bash
export BLEEP_JWT_TOKEN="<token from /rpc/auth/login>"
export BLEEP_WALLET_PASSWORD="$(cat ~/.bleep/wallet-password)"
export BLEEP_CHAIN_ID="BLEEP-Testnet"          # must match the node

bleep-cli tx send <BLEEP…recipient…> <amount-in-base-units>
```

A successful submission returns `status: accepted_durable` (HTTP 202) and is
included in the next block. Older CLI versions misreported this as
`Transaction was rejected by RPC: accepted_durable`; current versions print the
transaction id.

## Faucet

- `POST /faucet/{address}` — requires `BLEEP_FAUCET_ENABLED=true` (dev/test
  only, otherwise `403`).
- Returns `409` whenever a blockchain instance is active: credits must be
  committed through the chain, not applied out-of-band. Use genesis prefund.
- `GET /faucet/status` — treasury/drip/cooldown info.

## Explorer endpoints

The node serves a built-in explorer UI at `GET /explorer`, backed by:

| Endpoint | Purpose |
|---|---|
| `GET /rpc/explorer/blocks?before=<h>&limit=<n>` | Block listing (paginated) |
| `GET /rpc/explorer/transactions` | Recent transactions |
| `GET /rpc/explorer/transaction/<hash>` | Transaction detail |
| `GET /rpc/explorer/address/<addr>` | Account balance/nonce |
| `GET /rpc/explorer/validators` | Validator set |
| `GET /rpc/health` | Liveness, height, tip hash, mempool |
| `GET /rpc/state/<addr>` | Raw account state |
| `GET /rpc/economics/supply` | Circulating/minted/burned supply |

## Bleep Connect relay (Sepolia)

The node reads `SEPOLIA_BLEEP_FULFILL_ADDR` (a `0x…` Ethereum address) at
startup; without it the banner shows `Sepolia: relay contract at
<not-configured>`. Deploy the relay with Foundry from a machine with Sepolia
access:

```bash
export SEPOLIA_RPC_URL="https://…"      # Sepolia JSON-RPC endpoint
export SEPOLIA_PRIVATE_KEY="0x…"        # funded with Sepolia ETH
./scripts/deploy_testnet.sh             # prints "BleepFulfill deployed to: 0x…"
# restart the node with SEPOLIA_BLEEP_FULFILL_ADDR=<printed address>
```

The production `BleepFulfill` constructor enforces `block.chainid == 11155111`
(Sepolia). For local plumbing tests use `BleepFulfillTest` (deploys on any
chain): `cast send --rpc-url <rpc> --private-key <key> --create <bytecode>`
with the prebuilt artifact from `crates/bleep-interop/contracts/out/`.

## Verification checklist

```bash
curl -s localhost:8545/rpc/health            # status ok, height increasing
curl -s localhost:8545/rpc/economics/supply  # circulating matches expectations
curl -s localhost:8545/rpc/state/<addr>      # balance/nonce after each tx
curl -s localhost:8545/rpc/explorer/transactions  # tx appears with hash+block
```
