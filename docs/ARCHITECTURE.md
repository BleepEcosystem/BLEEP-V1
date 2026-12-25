# BLEEP Connect — Architecture Map

How the seven protocol layers (Specification §2) map to this
workspace. Security/trust semantics for every component are in
[`SECURITY.md`](SECURITY.md).

## Layers → crates

| Spec layer | Crate(s) | Contents |
|---|---|---|
| §2/§5 Types | `bleep-connect-types` | `ChainId`, `InstantIntent`, generalized `ConnectMessage`/`MessageAck` (canonical encodings, domain-separated IDs), formal state machines (`state.rs`: message + transfer transitions, refund rule), canonical assets + checked decimal conversion (`asset.rs`), generalized intents (`intent.rs`), all protocol errors |
| 1 Chain Connectivity | `bleep-connect-adapters` | `ChainAdapter` trait + registry, Ethereum adapter + ABI encoding, canonical RLP (`rlp.rs`), Merkle-Patricia inclusion verifier (`mpt.rs`), EVM tx signing EIP-155/1559 (`evm_tx.rs`), per-network **verification framework** (`verification.rs`: header chains, finality depths, MPT inclusion, `IntentFulfilled` events, BLEEP finality certs), real destination execution (`execution.rs`: `EvmDestinationExecutor`, signer abstraction, fee-bumped replacements) |
| 2 Intent & Messaging | `bleep-connect-core::messaging`, `bleep-connect-layer4-instant` | `MessageEngine` (submit→authenticate→verify→queue→claim→execute→ack, persistent, replay/nonce suppression, reorg rollback, expiry sweeps); Layer-4 instant intents with auction engine, executor registry, settlement gates |
| 3 Verification & Proof | `bleep-connect-core::verification`, `bleep-connect-layer2-fullnode`, `bleep-connect-layer3-zkproof` | `VerificationEngine` dispatch (real EVM verifiers; BLEEP verifier once committee pinned; explicit fail-closed elsewhere); Layer-2 full-node attestations (registered-set denominator); Layer-3 PQ **attestations** anchoring to the commitment chain (not validity proofs — see SECURITY.md) |
| 4 Relayer/Executor network | `bleep-connect-core::relayers`, `bleep-connect-executor`, `src/bin/executor.rs` | `RelayerRegistry` (bonds, durable single-winner claims, heartbeats, reputation, provable-fault disputes with appeal windows); `ExecutorNode` (bid construction, real execution, signed proofs); standalone executor binary talking to the node over RPC |
| 5 Settlement & Assets | `bleep-connect-core::assets` | `AssetLedger`: lock/mint/burn/release/refund accounting per canonical asset, solvency invariant + reconciliation reports, treasury fees, checked decimal conversion, duplicate-settlement guard |
| 6 Security | `bleep-connect-core::explorer` (`SecurityMonitor`), state machines, nullifiers | Append-only persisted security-event log; atomic nullifier sets; domain-separated IDs everywhere; pause enforcement |
| 7 Governance | `bleep-connect-core::governance` | Timelocked proposals, weighted votes, durable audit log, emergency-pause fast path (pause only) |
| Commitment anchoring | `bleep-connect-commitment-chain` | BFT micro-chain; blocks stored only at >2/3 stake quorum (signatures attachable via `add_validator_signature`) |
| Explorer | `bleep-connect-core::explorer` + RPC | `BleepScan` read model over live engine state (§13) |
| Contracts | `crates/bleep-interop/contracts` | `BleepFulfill` v2 Sepolia fulfilment rail (executor registry, replay nullifiers, accountability counters) |

## Message lifecycle (§3)

```text
submit ──► Authenticated ──► Verified ──► Queued ──► Executing ──► Executed ──► Acknowledged
              │                  │            │           │             │
              └──────────────────┴────────────┴───────────┴──► Failed / Expired / Cancelled
```

- `Verified` is reachable **only** via `verify_message_source`
  (verification engine evidence). Reorgs roll verified-but-not-executed
  messages back to `Authenticated` for re-verification.
- `Executing` requires a single-winner relayer claim.
- `Executed` requires a real `DestinationExecutor` outcome (RPC hash
  verified against signed bytes). There is no simulation path.

## Intent lifecycle (Layer 4)

`submit_intent` (escrow-verified, fail-closed without a verifier) →
auction open → bids (only while open) → close (winner bonded,
`ExecutionStarted`) → executor broadcasts on destination chain →
`submit_execution_proof` gates: signature → amount/timeout → atomic
state claim → atomic nullifier → `Settled` (record + status history
retained). Refunds are authorized only pre-`BidAccepted` and after
expiry — never while a destination settlement can still land.

## Persistence (§9)

All engines write through to a `ConnectStore` (RocksDB, sync writes,
`<data_directory>/connect_store`) before acknowledging mutations:
messages, nonces, checkpoints, asset positions, treasury, relayers,
claims, faults, governance proposals + audit, security events.
Storage errors propagate (§19.9) — no silent fallbacks.

## RPC surface

Existing: `/rpc/connect/intents/pending`, `/rpc/connect/intent`,
`/rpc/connect/intent/<id>`, `/rpc/connect/intent/<id>/relay_tx`.
New: `/rpc/connect/message` (+`/queue`,`/claim`,`/ack`),
`/rpc/connect/relayer/register|heartbeat`,
`/rpc/connect/executor/register`, `/rpc/connect/bid`,
`/rpc/connect/execution-proof`, `/rpc/connect/governance/*`,
`/rpc/blescan/*` (dashboard, messages, intents, relayers,
reconciliation, security-events).

## SDKs (§14)

- Rust: `bleep-connect-core` is the SDK surface; see
  `examples/submit_intent.rs` and `examples/blescan_query.rs`.
- TypeScript: `sdks/typescript/` (`@bleep/connect-sdk`).
- Third parties integrate via RPC + SDKs without modifying BLEEP Core.
