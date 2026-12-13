# BLEEP Deployment Guide

## Readiness

BLEEP is **not ready for a public testnet or production deployment**. The
multi-validator path still requires sustained-load, timeout-recovery, and
network-partition testing. An independent third-party audit, a published
bug-bounty programme, and a public validator admission process are not in
place. Do not expose a validator or RPC endpoint as a public network service
until the blocked gates in [`ROADMAP.md`](../ROADMAP.md) are cleared.

The repository does not contain the Docker Compose devnet, Kubernetes
manifests, Helm chart, `bleep-block` binary, or generic JSON node configuration
files described by older deployment instructions. Use the Cargo targets and
scripts that are present in this repository.

## Build

On Linux, build the node and key generator from the repository root:

```bash
cargo build --release --bin bleep --bin bleep-validator-keygen
```

See [`BUILDING.md`](../BUILDING.md) for toolchain and system-library
requirements. `bleep` is the node binary. The RPC server is embedded in the
node; it is not a separate `bleep-rpc` executable.

## Isolated single-node development

The node's explicit single-node development mode is for local work only. It
requires loopback P2P and is rejected if seed peers are configured:

```bash
BLEEP_NETWORK_MODE=dev \
BLEEP_SINGLE_NODE_DEV_MODE=true \
BLEEP_JWT_SECRET="$(openssl rand -base64 32)" \
BLEEP_P2P_LISTEN_ADDR=127.0.0.1:7700 \
BLEEP_RPC_LISTEN_ADDR=127.0.0.1:8545 \
BLEEP_STATE_DIR="$HOME/.bleep/dev-state" \
./target/release/bleep
```

The node defaults to P2P `0.0.0.0:7700` and RPC `0.0.0.0:8545`; bind RPC to
loopback for local-only use. The RPC interface is plain HTTP. Put an
authenticated TLS reverse proxy in front of it before exposing it beyond a
trusted host network.

The current block producer is capped at 27 transactions per block and targets
one-second slots; the cap leaves room for maximum-sized transactions, block
signatures, proofs, and PBFT framing within the P2P frame limit. PBFT proposals
use binary encoding with a reserved frame-size margin. All validators in a
private network must run the same PBFT wire-protocol version.

Each node persists its local PBFT prepare-vote locks in
`$BLEEP_STATE_DIR/pbft-prepare-locks.jsonl` and the latest prepared block in
`$BLEEP_STATE_DIR/pbft-prepare-locks.proposal.json`. Preserve both files with
the node's state during backup and restart; startup fails on malformed or
conflicting persisted data. A validator will not abandon a proposal after
preparing it, including after a timeout or restart. The prepared block is
replayed from canonical state after restart so the same proposal can resume.
Automatic PBFT view change is not implemented: if the selected proposer fails
before finality, the same proposal must resume for progress. Do not delete or
edit either file to force a new proposal.

For the Protocol V2 PBFT tag `BLEEP_PBFT_V2`, perform a coordinated halt and
binary upgrade for every validator. Do not mix Protocol V1 and V2 validators
on the same chain. Capture and verify the chain data directory, validator
registry, and genesis configuration before the upgrade, then restart validators
from the same final height.

Check the node with:

```bash
curl --fail http://127.0.0.1:8545/rpc/health
curl --fail http://127.0.0.1:8545/metrics
```

## Private multi-validator setup

Shared/private networks must pin the same trusted active-validator registry
snapshot and digest on every node. The supported key generator can create
validator keys and a private registry snapshot:

```bash
cargo run --release --bin bleep-validator-keygen -- \
  "$HOME/.bleep/private/validator-1"
cargo run --release --bin bleep-validator-keygen -- \
  "$HOME/.bleep/private/validator-2"
cargo run --release --bin bleep-validator-keygen -- \
  "$HOME/.bleep/private/validator-3"
cargo run --release --bin bleep-validator-keygen -- \
  local-registry "$HOME/.bleep/private/registry.json" \
  "$HOME/.bleep/private/validator-1" \
  "$HOME/.bleep/private/validator-2" \
  "$HOME/.bleep/private/validator-3"
```

The command prints the registry snapshot path and SHA-256 pin. Distribute that
snapshot and pin through an authenticated operator channel, then configure
each node before first startup:

```bash
export BLEEP_VALIDATOR_REGISTRY_SNAPSHOT="$HOME/.bleep/private/registry.json"
export BLEEP_VALIDATOR_REGISTRY_SHA256="<trusted-64-hex-character-digest>"
export BLEEP_NETWORK_MODE=test
export BLEEP_SINGLE_NODE_DEV_MODE=false
export BLEEP_STATE_DIR="$HOME/.bleep/private/validator-1"
export BLEEP_DATA_DIR="$HOME/.bleep/private/p2p-identity-1"
export BLEEP_JWT_SECRET="<unique-base64-encoded-random-secret>"
export BLEEP_P2P_LISTEN_ADDR="0.0.0.0:7700"
export BLEEP_RPC_LISTEN_ADDR="127.0.0.1:8545"
export BLEEP_P2P_SEEDS="<seed-ip>:7700"
./target/release/bleep
```

Set `BLEEP_STATE_DIR` to the same validator directory passed to the key
generator (for example, `validator-1` above). The node loads its registered
signing identity from that directory's `keys/` subdirectory; pointing it at a
fresh state directory makes it generate an unregistered identity. Replace the
validator directory, P2P data directory, seed, and ports for each node. For a
local multi-node network in `dev`, `development`, or `test` mode, seed peers
disable the single-node default; `BLEEP_SINGLE_NODE_DEV_MODE=false` is shown
explicitly to make the intended mode clear. The local registry generator is
for private testing only; it is not public validator admission or a public
genesis ceremony. For key registration and launcher details, see
[`VALIDATOR_GUIDE.md`](VALIDATOR_GUIDE.md). Keep validator secrets and state
directories private, and never distribute them with the registry snapshot.

### Node clock gate

Outside explicit single-node development mode, the Linux node checks the
kernel NTP synchronization state and measured offset at startup. It refuses
to start if the clock is unsynchronized or offset exceeds 500 ms, then checks
again every 10 seconds and stops the node if the gate fails. Configure
and monitor host NTP before starting validators; the check uses Linux
`adjtimex` and cannot be bypassed for shared networks.

## Mempool limits and transaction replay window

Each of the ingress mempool and durable transaction pool has an independent
1 GiB accounted-transaction-bytes ceiling. This is not a total process-RSS
limit: hash maps, vectors, RocksDB, and allocator overhead require additional
memory. The ingress pool also caps pending entries at 100,000; the durable
pool has its own entry limit. Each sender may hold up to 65 pending
transactions within a 64-nonce gap, leaving a slot for a missing lower nonce.
Compact P2P transaction payloads are limited to 60 KiB, and proposals are
bounded by both a 24-transaction cap and a byte budget that reserves 320 KiB
for block metadata, signatures, proofs, and message framing. Transactions and
blocks use compact bincode encoding on P2P; RPC request/response JSON remains
unchanged. All validators must use the same compatible wire-format version.
When a pool is full, new submissions are rejected rather than evicting an
already accepted transaction.

Transaction timestamps are checked against the node's replay window. The
default is 30 seconds; `BLEEP_TX_REPLAY_WINDOW_SECS` must be a positive value
and must match across validators. A transaction that remains pending past its
timestamp window cannot be included and may later be pruned. After receiving
`accepted_durable`, clients should poll `GET /rpc/tx/status/{tx_id}`: `pending`
means it remains queued, `finalized` includes its block height, and `not_found`
means it is neither pending nor finalized on that node. In the last case, the
response instructs the sender to resubmit with the current account nonce and
timestamp. Do not increase the window on a shared network without assessing
replay exposure and the impact on delayed transactions.

For isolated load tests only, configure the same replay-window value on every
validator and in the generator. `BLEEP_TPS_REPLAY_WINDOW_SECS` must cover
pre-signing plus the offered-load schedule. The benchmark documentation
describes the exact command and key handling; benchmark figures must be
derived from finalized chain blocks, not HTTP acceptance counts.

The load generator takes the canonical `tx_id` returned by `/rpc/tx` as its
inclusion key, then reconciles it with the explorer block schema
`transactions[].hash` and `transactions[].block_height`. A malformed explorer
response is an error, not a zero-inclusion result.

## Validator admission

There is no public self-service validator admission endpoint. Validator
operator creation is administrator-gated and staking requires an authenticated
operator. The local registry command creates a fixed private-test committee;
neither workflow is an open public admission path. A public network remains
blocked until an operator-approved, rate-limited pre-registration process or
public admission mechanism is published and tested.

## Release gates

Before any public testnet announcement, complete and publish the remaining
gates in [`ROADMAP.md`](../ROADMAP.md): consensus and mempool recovery tests,
load-generator/explorer reconciliation, memory and replay-window
documentation, public admission, a third-party audit with findings resolved,
a funded bounty programme, and a sustained multi-validator run with
chain-derived measurements.
