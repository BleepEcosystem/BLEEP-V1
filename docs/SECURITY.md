# BLEEP Connect — Security Model & Trust Assumptions

This document states, for every component of the protocol, **what is
proven, what is assumed, and what is explicitly not claimed**
(Specification §5, §10, §16 Phase 0, §19.10). It is part of the
deliverable: capabilities whose assumptions are not written down here
must not be relied upon.

> **Status:** engineering implementation, not yet independently
> audited. No production deployment should occur before an independent
> security review (Specification §16 Phase 7, §18). Nothing in this
> document is a certification.

## 1. What proves what

| Claim | Mechanism | Trust assumption |
|---|---|---|
| A message was sent by its claimed sender | Domain-separated canonical encoding (`BLEEP-CONNECT-MESSAGE-V1:`) + signature checked by the node (SPHINCS+ keys registered per signer, or secp256k1 recovery for EVM signers) | Signer's private key uncompromised; public key correctly registered out-of-band |
| A source-chain transaction exists and is final | Verification engine (§5): per-chain verifiers. EVM: header-chain continuity + MPT inclusion against the header's `transactions_root`/`receipts_root` + per-network finality depth. BLEEP: recomputed `canonical_hash`, pinned committee hash for the epoch, >2/3 *floor-quorum* SPHINCS+ finality certificate, Merkle inclusion against the certified header | EVM: honest majority + finality depths (Ethereum/Sepolia 12 confs; Polygon 128; L2s 1 = sequencer confirmation — a weaker, documented assumption). **Header-chain continuity alone is never sufficient**; finality depth is separately required. BLEEP: correct committee snapshot pinned for the epoch |
| A destination transfer happened | Signed on-chain transaction broadcast by `EvmDestinationExecutor`; reported hash is the RPC-accepted hash **verified equal to `keccak256(signedBytes)`**; receipt + `IntentFulfilled` event cross-checked by the verification framework | Destination RPC is live; executor's EVM key uncompromised; BleepFulfill contract deployed at the configured address |
| Delivery was acknowledged | Destination-side signed ack bound to the message ID, signer must be the message recipient or the destination app | Recipient/app key uncompromised |
| A transfer settled exactly once | Layer-4 gates in order: signature (where key registered / strict mode), amount + timeout, atomic single-winner state claim, atomic settlement nullifier (`BLEEP-CONNECT-SETTLE-V1:`). Plus ledger duplicate-settlement guard | Single node process (or RocksDB-backed) owns the nullifier set; cross-process deployments must ensure the same nullifier backend is shared |
| Escrow backs minted supply | Asset ledger solvency invariant `escrow_held == outstanding_supply`, checked by reconciliation; divergences raise security events | Escrow verifier on the node is correct (see §3) |
| Layer-3 "ZK proofs" | **PQ attestations, not validity proofs.** SPHINCS+ signatures over domain-separated transcripts binding 8 public inputs. They prove *the attestation key signed these inputs* — nothing more | Attestation key holder is trusted to bind truthful inputs. Source truth comes only from the verification engine above |

## 2. Chains without a verifier fail closed

Chains with no implemented native verifier (e.g. Solana, Bitcoin,
Cosmos today) are registered as explicit fail-closed verifiers:
every source-evidence check rejects. There is no path that treats a
relayer's assertion, a locally generated ID, or an RPC response as
source truth without inclusion + finality evidence.

## 3. Escrow verification (Layer 4)

`Layer4Instant` requires an `EscrowVerifier` (fail-closed default:
no verifier ⇒ no submissions). The verifier is supplied by the node
operator and must check the escrow against source-chain evidence.
The test/verifier fixtures in this repo are **not** production
verifiers.

## 4. Executor & relayer economics — no unfair slashing

Relayers/executors are never slashed for being slow or offline.
Bond slashing exists only for objectively provable faults
(invalid proof submitted, double-execution claim, forged receipt),
each requiring an evidence hash, a dispute/appeal window
(`DEFAULT_DISPUTE_WINDOW_SECS`), and an explicit uphold step.
Availability problems are handled by claim leases and reputation
scores only.

## 5. Governance & emergency powers

- All parameter changes (fees, finality depths, verifier
  replacements, bonds, pause/resume) go through timelocked proposals
  (default 48h) with weighted approval and a durable, append-only
  audit log. There is no single-admin-key path that changes the
  security model silently.
- The single fast path is **pausing** (fail-closed direction),
  executable immediately by emergency-council members — still via a
  proposal record, still audited, never applicable to *resuming* or
  to acquiring power.
- Verifier upgrades must record a fingerprint of the incoming
  verifier's documented trust assumptions before the timelock.

## 6. BleepFulfill contract (Sepolia)

A payment rail, not a verifier (see contract NatSpec):
multi-executor registry (individually revocable), per-intent replay
nullifier, deadline + minimum enforcement, atomic
`msg.value` forwarding (the contract custodies no executor funds),
per-executor fulfilment counters, and `IntentFulfilled` events that
the off-chain verification framework cross-checks. Executor keys are
trusted to pay their own fulfilments; a compromised executor key can
only spend that executor's ETH.

## 7. Key management

- Executor EVM private keys are loaded from environment
  (`BLEEP_EXECUTOR_PRIVATE_KEY`) by the executor binary; production
  deployments should use an HSM/KMS-backed `SecureSigner` instead.
- SPHINCS+ keys: `BLEEP_EXECUTOR_KEY` bundle for the executor binary;
  node validator keys via the orchestrator constructor (operator
  responsibility: HSM/encrypted storage).
- No key material is ever logged. Public keys may be logged.

## 8. Monitoring

`SecurityMonitor` records invalid-proof attempts, verification
failures, replay attempts, reconciliation divergences, emergency
pauses, double-execution attempts, rate-limit events and governance
actions; all are surfaced by BleepScan (`/rpc/blescan/security-events`)
and persisted across restarts.

## 9. Known limitations (honest list)

1. Verified in GitHub Actions (`.github/workflows/verify-connect.yml`,
   pinned toolchain 1.98.1): `cargo check` of the touched crates,
   the executor binary, and `cargo test` for bleep-connect-types,
   -adapters, -layer3-zkproof, -layer4-instant, -executor, -core,
   -commitment-chain, -layer2-fullnode and bleep-interop all pass.
   The local sandbox cannot install Rust, so CI is the compiler of
   record. Workspace-wide tests outside these crates are not run.
2. BleepFulfill v2 requires compilation and Sepolia testnet
   verification with Foundry before deployment.
3. Non-EVM source verification (Solana/Bitcoin/Cosmos/…) is
   fail-closed placeholder, not implemented light clients.
4. Layer-3 batch `aggregated_proof` field is unused; batches anchor
   via the commitment chain.
5. Cross-process deployments must share the nullifier/settlement
   backend; the in-memory defaults are single-process.
6. Independent security audit outstanding (required before production).
7. BLEEP block Merkle inclusion (`verify_bleep_tx_inclusion`) checks
   path depth against `tx_count` but does not bind `tx_count` to the
   root. Callers must source `tx_count` from a committed header field;
   a prover-supplied count can alias duplicate-padded leaves (5 vs 6
   leaves share depth 3). Tracked as a required follow-up.
