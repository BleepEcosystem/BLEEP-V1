# BLEEP Roadmap

**Protocol Version 6 · Last updated: December 2026**

This document describes the development trajectory for the BLEEP Quantum Trust Network. Completed phases are marked with verified deliverables. Active and planned phases include concrete gates that must be passed before progression.

> Protocol-level changes after mainnet launch are proposed and adopted through BLEEP's on-chain governance system. The roadmap is a signal of intent, not a guarantee. Dates are targets, not commitments.

---

## Status Key

| Symbol | Meaning |
|---|---|
| ✅ | Complete and verifiable in codebase |
| 🔄 | In progress — actively being worked |
| 🔲 | Planned — not yet started |
| 🔵 | Governance-gated — requires on-chain vote to activate |
| 🚩 | Mainnet gate — required before mainnet launch |
| ⛔ | Blocked — a required release gate is unmet |

---

## Phase 1 — Foundation (Sprints 1–2) ✅

**Goal:** Establish the workspace, post-quantum cryptographic primitives, and core data structures.

**Delivered:**
- ✅ 31-member Cargo workspace with acyclic dependency graph
- ✅ `bleep-crypto`: SPHINCS+-SHAKE-256f-simple and ML-KEM-1024 (FIPS implementation conformance not claimed), AES-256-GCM, SHA3-256, BLAKE3
- ✅ `bleep-core`: Block, ZKTransaction, mempool, networking stubs
- ✅ Embedded network parameters (`config/mainnet_config.json`, `config/testnet_config.json`); public testnet genesis remains a release gate
- ✅ Constitutional parameters as Rust `const_assert!` — MAX_SUPPLY, MAX_INFLATION_RATE_BPS, FEE_BURN_BPS
- ✅ Project documentation: README, BUILDING, CONTRIBUTING, SECURITY, CODE-OF-CONDUCT, NOTICE, LICENSE

---

## Phase 2 — Consensus & State (Sprints 3–4) ✅

**Goal:** Deliver a working multi-mode BFT consensus engine and Sparse Merkle Trie state layer.

**Delivered:**
- ✅ `bleep-consensus`: PoS-BFT (primary), PBFT (emergency), PoW (fallback); epoch management; validator identity; slashing engine
- ✅ `bleep-consensus`: deterministic adaptive mode selection (recency-weighted reliability predictor); `ConsensusOrchestrator`
- ✅ `bleep-state`: 256-level Sparse Merkle Trie; `StateManager`; RocksDB persistence with `sync=true`
- ✅ `bleep-state`: Shard manager and registry (10 shards); protocol versioning
- ✅ `bleep-governance` Phase 2: on-chain governance core; deterministic executor
- ✅ `bleep-crypto`: ZKP module — Groth16, Bulletproofs, key revocation
- ✅ `bleep-ai` Phase 3: deterministic inference, attestation, AIConstraintValidator, consensus integration

---

## Phase 3 — VM & Interoperability (Sprints 5–6) ✅

**Goal:** Deploy the multi-engine VM, PAT intent engine, P2P stack, and economics layer.

**Delivered:**
- ✅ `bleep-vm` v0.5: 7-tier intent-driven VM (Native / Router / EVM / WASM / STARK / AI-Advised / Cross-Chain); unified gas model; deterministic sandbox; `StateDiff`
- ✅ `bleep-pat` v2: 6-layer intent-driven PAT engine; `PATRegistry`; `PATGasModel`
- ✅ `bleep-interop`: All 10 BLEEP Connect sub-crates; Tier 4 instant intent pool; executor node
- ✅ `bleep-p2p`: Kademlia DHT (k=20), Plumtree gossip (fanout=8), onion routing, ML-KEM session crypto
- ✅ `bleep-economics` Phase 1–4: tokenomics, EIP-1559-style fee market, validator incentives, distribution
- ✅ `bleep-auth`: credentials, JWT sessions, RBAC, validator binding, tamper-evident audit log, rate limiter
- ✅ `bleep-scheduler`: 14 built-in protocol maintenance tasks
- ✅ `bleep-telemetry`: Prometheus-compatible metrics; load balancer
- ✅ `bleep-indexer`: Block, Tx, Account, Governance, Validator, Shard indexes
- ✅ `bleep-wallet-core`: Falcon & SPHINCS+ keys; BIP-39 wallets
- ✅ `bleep-cli` Sprint 6: validator staking, governance, AI, ZKP, faucet commands
- ✅ `bleep-governance` Phase 4: constitution, ZK voting, proposal lifecycle, forkless upgrades

---

## Phase 4 — Self-Healing & AI Advisory (Sprints 7–8) ✅

**Goal:** Cross-shard atomicity, self-healing orchestration, Winterfell STARK circuit, and Phase 4 AI advisory system.

**Delivered:**
- ✅ `bleep-state`: Cross-shard 2PC (`TwoPhaseCommitCoordinator`); locking; recovery; safety invariants
- ✅ `bleep-state`: Advanced fault detector; self-healing orchestrator (Healthy → Degraded → Critical → Recovering); rollback engine; snapshot engine
- ✅ `bleep-state`: Shard lifecycle (create, activate, deactivate); epoch binding; checkpoint; healing
- ✅ `bleep-zkp`: Winterfell 48-column bounded metadata AIR; legacy `STARK_V1` block-validity prover/verifier disabled because its AIR does not constrain validity
- ✅ `bleep-ai` Phase 4: feature extractor; AI decision module; governance integration; `DeterministicInferenceEngine` (ONNX, 6 invariants, SHA3-256 model hash)
- ✅ `bleep-governance` Phase 5: Autonomous Protocol Improvement Proposals (APAIPs); safety constraints; deterministic activation
- ✅ `bleep-economics` Phase 5: oracle bridge; game-theoretic safety proofs (`SafetyVerifier`)
- ✅ Testnet faucet: 10 BLEEP per address per 24 hours; auto-credit on wallet creation
- ✅ `bleep-scheduler`: expanded to 20 built-in tasks across 7 categories

---

## Phase 5 — Hardening & Internal Audit (Sprint 9) ✅

**Goal:** Security audit preparation, chaos testing, fuzz testing, documentation completeness.

**Delivered:**
- ✅ `bleep-consensus`: `ChaosEngine` with configurable scenarios (network partition, validator crash, Byzantine vote, clock skew); `ContinuousChaosHarness`
- ✅ `bleep-consensus`: `PerformanceBenchmark`; `security_audit.rs` on-demand audit report generation
- ✅ `bleep-state` fuzz targets: `fuzz_merkle_insert`, `fuzz_state_apply_tx` (cargo-fuzz, CI-integrated)
- ✅ `bleep-crypto` fuzz targets: transaction signing, Merkle commitment
- ✅ `bleep-state`: property-based supply-invariant tests (`state_manager.rs`)
- ✅ `tests/sprint9_integration.rs`: end-to-end suite — validator lifecycle, cross-shard 2PC, governance, RPC
- ✅ Internal engineering audit completed — independent third-party audit pending
- ✅ `docs/THREAT_MODEL.md`, `docs/CHAOS_TESTING.md`
- ✅ `docs/specs/rpc_api_spec.md`, `docs/specs/state_transition.md`
- ✅ `docs/tutorials/build_node.md`, `docs/tutorials/write_contract.md`
- ✅ `docs/glossary.md`
- ✅ Per-crate `README.md` for all 19 workspace crates
- ✅ `CHANGELOG.md`, `ROADMAP.md`, `WHITEPAPER.md` (Protocol v5)

---

## Phase 6 — External Audit & Public Testnet ⛔

**Status:** BLEEP is not ready for a public testnet. Protocol V4 failover is
implemented and has passed focused and isolated multi-validator checks, but
transaction throughput, independent-host recovery, public admission, and
sustained stability are not established. Do not admit public validators until
the remaining gates below are independently verified.

**Required gates:**

- ✅ Bound PBFT proposal encoding below the P2P frame budget at the supported
  transaction-count limit; the maximum-count serialization test is in
  `pbft_engine.rs`.
- ✅ Implement quorum-certified PBFT V4 view changes and no-repeat fallback
  proposer rotation. Unit tests pass; an isolated three-validator run finalized
  height 1 with matching tip hashes while the selected primary proposer was
  offline. This was an empty-block failover test, not a transaction/load test.
- ✅ Make pending nonce gaps admissible and evict lower-priority pending
  transactions at capacity instead of silently rejecting admission.
- ✅ Validate load-generator acceptance IDs and explorer transaction
  `hash`/`block_height` fields; malformed responses fail explicitly. The
  `bleep-loadgen` unit tests cover canonical ID and explorer reconciliation.
- ✅ Document the per-pool 1 GiB accounted-byte limit, replacement behavior,
  and transaction replay-window interaction in `docs/DEPLOYMENT.md`.
- ✅ Enforce the Linux NTP offset gate in the node at startup and monitor it
  during runtime; unit tests cover synchronization and the 500 ms boundary.
- ⛔ Finalize a reproducible public-testnet genesis: collect and verify at least
  four independent operators' public validator identities, publish the
  canonical registry snapshot and SHA-256 pin, and set genesis time at the
  launch ceremony. No public validator snapshot or genesis time is currently
  available.
- 🚩 Publish and operate an operator-managed, rate-limited validator
  pre-registration process. Deployment guidance defines safeguards, but no
  public intake channel or admission operator is configured.
- 🚩 Commission an independent audit of `bleep-crypto`, `bleep-consensus`,
  `bleep-state`, and `bleep-interop`; publish the report and resolve Critical
  and High findings.
- 🚩 Establish and fund a public bug-bounty programme before inviting external
  participants. No programme or reward pool is currently claimed as active.
- 🔲 Complete a 30-day sustained multi-validator testnet run on independent
  hosts, publish
  chain-derived inclusion/rejection/TPS/finality measurements, and exercise
  restarts, partitions, clock skew, and load recovery.
- 🔲 Developer documentation site (`docs.bleepecosystem.com`)
- 🔲 Public block explorer — block, transaction, governance browsing

The public-testnet and mainnet gates remain blocked even after code fixes until
the genesis ceremony, independent audit, bounty, sustained run, and validator
admission requirements are completed and evidenced.

---

## Phase 7 — Mainnet Candidate ⛔

**Status:** Blocked on every Phase 6 release gate. No mainnet launch date is
set.

**Completion gates — all required before mainnet launch:**

- 🚩 Third-party audit complete with all Critical and High findings resolved
- 🚩 Clear every fixable RustSec advisory currently triaged in
  `.cargo/audit.toml` / `deny.toml` (actix-http request-smuggling line,
  serde_json, rustix, h2, quinn-proto) by regenerating `Cargo.lock` against
  crates.io; only no-fix-upstream PQClean findings may remain, each with a
  written reason
- 🚩 30-day sustained public testnet with ≥21 independent validators
- 🚩 Governance active from block 1
- 🚩 BLEEP Connect Tier 1–4 operational on Ethereum mainnet
- 🚩 NTP drift guard active
- 🚩 `GenesisAllocation` vesting contracts deployed and verified
- 🔲 Mainnet genesis ceremony — validator set selection via governance
- 🔲 BLEEP Token Generation Event (TGE)
- 🔲 Activate `bleep-economics` mainnet emission schedule
- 🔲 Rust SDK v1.0 release
- 🔲 TypeScript / Python SDK release
- 🔲 BLEEP Wallet (iOS + Android)
- 🔲 EVM Solidity developer documentation and contract templates

---

## Phase 8 — Ecosystem Expansion (2027) 🔲

**Goal:** Expand cross-chain integrations, activate remaining bridge tiers, and grow the developer ecosystem.

- 🔲 BLEEP Connect Tier 3 (STARK proof relay): Ethereum, Polkadot, Cosmos
- 🔲 BLEEP Connect Tier 2 (full-node verification): high-value transfer path (target: $100M+)
- 🔲 BLEEP Connect Tier 1 (social governance): catastrophic failure recovery path
- 🔵 Governance vote: activate additional supported chains (BSC, Solana, Avalanche)
- 🔲 `bleep-vm`: Move language execution engine (alongside EVM and WASM)
- 🔲 Sub-second block times (target: 200ms) via pipelined PBFT with optimised signing
- 🔲 zkEVM compatibility mode for Ethereum dApp portability
- 🔲 AI model governance: community-submitted model proposals via APAIPs
- ✅ Signature Availability Layer — gossip bandwidth reduced from ~24 MB to ~320 KB per block (Sprint 10)
- 🔲 `bleep-vm` BSL-1.1 → Apache-2.0 Change Date: **2028-07-13** (automatic)

---

## Phase 9 — Quantum-Safe Mainnet (2028+) 🔲

**Goal:** Full post-quantum enforcement across all network paths. Ed25519 sunset. BSL → Apache-2.0 conversion.

- 🔲 Mandatory SPHINCS+ signatures enforced for all transaction types
- 🔲 Ed25519 sunset — removed from all code paths
- 🔲 ML-KEM-1024 mandatory for all session key establishment (no classical KEM fallback)
- 🔲 `bleep-vm` licence converts from BSL-1.1 to Apache-2.0 (2028-07-13 — automatic per licence terms)
- 🔵 Governance vote: post-quantum cryptography enforcement across all BLEEP Connect bridge tiers
- 🔲 Quantum-safe ZK voting enforced for all governance proposals
- 🔲 Long-range quantum attack mitigation research publication
- 🔲 Alignment verification with EU Critical Infrastructure PQC mandate (2030 deadline)

---

## Governance and Community Contributions

The BLEEP roadmap is not fixed. Any community member may propose changes to priorities, timelines, or scope via the on-chain governance system after mainnet launch:

```bash
bleep-cli governance propose ./my_proposal.json
```

High-priority items identified by the community can be fast-tracked via the `ProtocolUpgrade` proposal type.

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for how to get involved before mainnet.

---

## Integration Wiring — December 2026 ✅

Full wiring pass making every subsystem functional end-to-end without
compromising the whitepaper pillars (SPHINCS+/ML-KEM/STARK, intent VM,
cross-shard2PC atomicity).

- **Onion / dark / multi-hop routing (P2P):** session-based onion relay
  replacing the broken ephemeral-KEM design. Hop keys derive from shared
  session material (`hop_key(session_key, relay_id, hop_index)`); origins
  select only session-established routes; relays trial-decrypt and peel
  layers; the innermost payload re-enters normal dispatch at the final
  hop. Wired through `OnionRelay` dispatch and `POST /rpc/tx/anonymous`
  (transaction admission with anonymous propagation). Covered by the
  p2p session/onion/multi-hop test suite.
- **Sharding (hot path):** deterministic10-shard keyspace registry
  (`build_shard_registry`, hex first-byte ranges `0x30..0x3a` and
  `0x61..0x67`, FNV-1a fallback) + `ShardLayer` on the `BlockProducer`:
  cross-shard transfers (home ≠ receiver) must complete the full2PC
  lifecycle — register, SPHINCS+-signed prepare votes per shard, commit,
  receipt finalization — before entering a block. `block.shard_state_root`
  remains the global state root (validation-compatible); per-shard roots
  are derived from live account data via `GET /rpc/shards/{id}`.
  `BLEEPShardingModule` is intentionally **not** instantiated: its
  per-shard `BlockchainState` queues consume `state::transaction::Transaction`
  (not `ZKTransaction`) and have no downstream consumer — wiring it would
  be theater. Routes: `GET /rpc/shards`, `/rpc/shards/{id}`,
  `/rpc/shards/2pc/{txid}`.
- **AI advisory:** `FeatureExtractor → AIDecisionModule` pipeline wired
  into transaction admission as **advisory by default** — it observes,
  records (`last_advice`), and can never execute changes. Setting
  `BLEEP_AI_ENFORCE=1` upgrades sufficiently-confident Reject verdicts to
  admission failures (fail-open on AI errors). Routes: `GET /rpc/ai/status`,
  `GET /rpc/ai/assess`.
- **Indexer:** `IndexerService` started at boot; every finalized block
  from the producer's commit stream is ingested into the queryable
  block/tx indexes. Routes: `GET /rpc/index/status`,
  `/rpc/index/block/{height}`, `/rpc/index/tx/{hash}`,
  `/rpc/index/address/{addr}`.

Testing: targeted suites per wiring phase (p2p onion, shard layer,
registry layout, AI advisory, indexer routes) plus the full two-wave
workspace suite and the10/10 smoke test.

## Known Limitations and Open Research Problems

These are honest gaps documented for contributors and researchers. See [`WHITEPAPER.md`](WHITEPAPER.md) Section 17 for full discussion.

| Limitation | Impact | Mitigation Path |
|---|---|---|
| SPHINCS+ signatures are 49,856 bytes — no native aggregation | SAL proposes compact gossip, but the STARK does not prove signature validity or commitment-root derivation | Full signature-fetch and conventional validation path required |
| Projected TPS figures are simulated, not measured network capacity | Projections show 10,921 average TPS; local single-node CLI benchmark measured 6.43 sequential / 26.33 concurrent TPS | Multi-validator and public-testnet throughput measurement remains outstanding |
| Ed25519 still present in Cargo.toml | Contradicts "no classical fallback" until Phase 9 sunset | Explicit sunset in Phase 9; quantum feature flag enforces PQ on sensitive paths now |
| STARK proof size larger than SNARKs | ~100 KB per proof vs SNARKs; offset by no trusted setup requirement | Accepted design trade-off; documented in whitepaper |

---

*BLEEP · Quantum Trust Network · Protocol Version 6*
*© 2026 Muhammad Attahir — Apache 2.0 Licence*
*Website: [bleepecosystem.com](https://www.bleepecosystem.com) · GitHub: [BleepEcosystem/BLEEP-v1](https://github.com/BleepEcosystem/BLEEP-v1)*
