//! # bleep-connect-layer4-instant
//!
//! Optimistic intent-based execution layer. Users submit transfer intents;
//! competitive executors race to fill them fastest. 99.9% of transfers complete here
//! in 200ms–1000ms with economic security (executor bonds > transfer value).

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use dashmap::DashMap;
use tokio::time::sleep;
use tracing::{info, warn};

use bleep_connect_commitment_chain::CommitmentChain;
use bleep_connect_crypto::{sha256, ClassicalKeyPair};
use bleep_connect_types::{
    constants::{
        EXECUTION_TIMEOUT, EXECUTOR_AUCTION_DURATION, INTENT_DEFAULT_EXPIRY, PROTOCOL_FEE_BPS,
        SLASH_PENALTY_BPS,
    },
    transfer_status_name, BleepConnectError, BleepConnectResult, CommitmentType, ExecutorProfile,
    ExecutorTier, FailureReason, InstantIntent, StateCommitment, TransferStatus, UniversalAddress,
};

// ─────────────────────────────────────────────────────────────────────────────
// NULLIFIER SET (§9 duplicate suppression, §10 atomic nullifier management)
// ─────────────────────────────────────────────────────────────────────────────

/// Domain-separated settlement nullifier for an intent: exactly one
/// successful settlement can ever spend it, across any number of
/// competing relayers/executors and restarts (when backed by the
/// persistent `GlobalNullifierSet` in `bleep-interop`).
pub fn settlement_nullifier(intent_id: &[u8; 32]) -> [u8; 32] {
    let mut data = b"BLEEP-CONNECT-SETTLE-V1:".to_vec();
    data.extend_from_slice(intent_id);
    sha256(&data)
}

/// Atomic check-and-spend nullifier store. Implementations MUST make
/// `try_spend` atomic (single-winner under concurrency): the in-memory
/// implementation below uses a mutex; the production implementation in
/// `bleep-interop` wraps RocksDB `WriteBatch` with `sync=true`.
pub trait NullifierSet: Send + Sync {
    /// Returns `true` iff this call spent the nullifier (first spender).
    fn try_spend(&self, nullifier: [u8; 32]) -> bool;
    fn is_spent(&self, nullifier: &[u8; 32]) -> bool;
}

/// Process-local nullifier set (tests, devnets, single-node deployments).
/// Production orchestrators should inject the RocksDB-backed set from
/// `bleep-interop::GlobalNullifierSet` via the builder.
#[derive(Default)]
pub struct InMemoryNullifierSet {
    spent: Mutex<HashSet<[u8; 32]>>,
}

impl InMemoryNullifierSet {
    pub fn new() -> Self {
        Self::default()
    }
}

impl NullifierSet for InMemoryNullifierSet {
    fn try_spend(&self, nullifier: [u8; 32]) -> bool {
        let mut guard = match self.spent.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.insert(nullifier)
    }

    fn is_spent(&self, nullifier: &[u8; 32]) -> bool {
        match self.spent.lock() {
            Ok(g) => g.contains(nullifier),
            Err(poisoned) => poisoned.into_inner().contains(nullifier),
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// INTENT POOL
// ─────────────────────────────────────────────────────────────────────────────

/// Thread-safe in-memory store for pending intents.
///
/// Terminal records are RETAINED (settled/failed/expired/refunded) with a
/// full status history — §9 requires persistent state for recovery,
/// dispute handling and explorer queries; deleting completed intents
/// (the previous behaviour) made double-settlement attempts invisible
/// and broke post-completion intent lookups.
pub struct IntentPool {
    intents: DashMap<[u8; 32], InstantIntent>,
    statuses: DashMap<[u8; 32], TransferStatus>,
    history: DashMap<[u8; 32], Vec<TransferStatus>>,
}

impl IntentPool {
    pub fn new() -> Self {
        Self {
            intents: DashMap::new(),
            statuses: DashMap::new(),
            history: DashMap::new(),
        }
    }

    pub fn add(&self, intent: InstantIntent) -> BleepConnectResult<[u8; 32]> {
        let id = intent.calculate_id();
        let ts = now();
        if intent.is_expired(ts) {
            return Err(BleepConnectError::IntentExpired(intent.expires_at));
        }
        self.intents.insert(id, intent);
        let created = TransferStatus::Created { created_at: ts };
        self.statuses.insert(id, created.clone());
        self.history.insert(id, vec![created]);
        Ok(id)
    }

    pub fn get(&self, id: &[u8; 32]) -> Option<InstantIntent> {
        self.intents.get(id).map(|e| e.value().clone())
    }

    pub fn get_status(&self, id: &[u8; 32]) -> Option<TransferStatus> {
        self.statuses.get(id).map(|e| e.value().clone())
    }

    pub fn update_status(&self, id: [u8; 32], status: TransferStatus) {
        self.statuses.insert(id, status.clone());
        self.history.entry(id).or_default().push(status);
    }

    /// Full ordered status history for an intent (empty if unknown).
    pub fn get_status_history(&self, id: &[u8; 32]) -> Vec<TransferStatus> {
        self.history
            .get(id)
            .map(|e| e.value().clone())
            .unwrap_or_default()
    }

    /// Atomically transition `id` to `to` iff the current status name is
    /// one of `allowed_from`. Single-winner under concurrency: the
    /// DashMap `RefMut` holds the shard lock across check-and-set, so
    /// exactly one competing caller can win a given transition. The
    /// transition is appended to the status history. Returns `true`
    /// iff this call performed the transition.
    pub fn transition_if(
        &self,
        id: &[u8; 32],
        allowed_from: &[&str],
        to: TransferStatus,
    ) -> bool {
        let Some(mut entry) = self.statuses.get_mut(id) else {
            return false;
        };
        if !allowed_from.contains(&transfer_status_name(&entry)) {
            return false;
        }
        *entry = to.clone();
        drop(entry);
        self.history.entry(*id).or_default().push(to);
        true
    }

    pub fn remove(&self, id: &[u8; 32]) -> Option<InstantIntent> {
        self.intents.remove(id).map(|(_, v)| v)
    }

    /// Return all intents whose auction window has ended (created > 15s ago).
    pub fn expired_auctions(&self) -> Vec<[u8; 32]> {
        let ts = now();
        self.intents
            .iter()
            .filter(|e| {
                let _intent = e.value();
                matches!(
                    self.statuses.get(e.key()).map(|s| s.value().clone()),
                    Some(TransferStatus::AuctionOpen { opened_at, .. })
                    if ts >= opened_at + EXECUTOR_AUCTION_DURATION.as_secs()
                )
            })
            .map(|e| *e.key())
            .collect()
    }

    pub fn all_pending_ids(&self) -> Vec<[u8; 32]> {
        self.intents.iter().map(|e| *e.key()).collect()
    }
}

impl Default for IntentPool {
    fn default() -> Self {
        Self::new()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// EXECUTOR BID
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct ExecutorBid {
    pub intent_id: [u8; 32],
    pub executor_address: UniversalAddress,
    pub executor_tier: ExecutorTier,
    pub bid_reward_bps: u16, // Lower = more competitive
    pub estimated_time_ms: u64,
    pub placed_at: u64,
    pub signature: Vec<u8>,
}

// ─────────────────────────────────────────────────────────────────────────────
// EXECUTOR REGISTRY
// ─────────────────────────────────────────────────────────────────────────────

pub struct ExecutorRegistry {
    profiles: DashMap<String, ExecutorProfile>,
    bonds: DashMap<String, u128>, // executor key → bonded amount
    /// Registered SPHINCS+ public keys per executor, used to verify
    /// execution-proof signatures (§10 secure signing). Executors must
    /// register their key (`register_key`) before submitting proofs in
    /// strict mode.
    signing_keys: DashMap<String, Vec<u8>>,
}

impl ExecutorRegistry {
    pub fn new() -> Self {
        Self {
            profiles: DashMap::new(),
            bonds: DashMap::new(),
            signing_keys: DashMap::new(),
        }
    }

    pub fn register(&self, profile: ExecutorProfile) {
        let key = profile.address.to_string();
        self.profiles.insert(key, profile);
    }

    pub fn get_profile(&self, address: &UniversalAddress) -> Option<ExecutorProfile> {
        self.profiles
            .get(&address.to_string())
            .map(|e| e.value().clone())
    }

    /// Register (or replace) an executor's signing public key, used to
    /// verify execution-proof signatures. Keyed by `address.to_string()`,
    /// matching `register`/`get_profile`.
    pub fn register_key(&self, address: &UniversalAddress, public_key: Vec<u8>) {
        self.signing_keys.insert(address.to_string(), public_key);
    }

    /// Registered signing key for an executor, if any.
    pub fn get_key(&self, address: &UniversalAddress) -> Option<Vec<u8>> {
        self.signing_keys
            .get(&address.to_string())
            .map(|e| e.value().clone())
    }

    pub fn lock_bond(&self, executor: &str, amount: u128) -> BleepConnectResult<()> {
        let mut entry = self.bonds.entry(executor.to_string()).or_insert(0);
        *entry += amount;
        Ok(())
    }

    pub fn release_bond(&self, executor: &str, amount: u128) {
        if let Some(mut entry) = self.bonds.get_mut(executor) {
            *entry = entry.saturating_sub(amount);
        }
    }

    pub fn slash_bond(&self, executor: &str, transfer_amount: u128) -> u128 {
        let slash = (transfer_amount * SLASH_PENALTY_BPS as u128) / 10_000;
        self.release_bond(executor, slash);
        slash
    }

    pub fn record_success(&self, executor_addr: &UniversalAddress, volume: u128, time_ms: u64) {
        if let Some(mut p) = self.profiles.get_mut(&executor_addr.to_string()) {
            p.total_executions += 1;
            p.successful_executions += 1;
            p.total_volume += volume;
            // Exponential moving average of execution time
            p.average_execution_time_ms = (p.average_execution_time_ms * 9 + time_ms) / 10;
            p.last_execution_at = now();
        }
    }

    pub fn record_failure(&self, executor_addr: &UniversalAddress) {
        if let Some(mut p) = self.profiles.get_mut(&executor_addr.to_string()) {
            p.total_executions += 1;
            p.failed_executions += 1;
            p.last_execution_at = now();
        }
    }

    /// Check if executor is eligible to bid on a transfer of given value.
    pub fn can_execute(&self, executor_addr: &UniversalAddress, transfer_value: u128) -> bool {
        match self.get_profile(executor_addr) {
            Some(p) => {
                p.available_liquidity >= transfer_value
                    && transfer_value <= p.tier.max_transfer_value()
                    && p.failure_rate_bps() <= p.tier.max_failure_rate_bps()
            }
            None => false,
        }
    }
}

impl Default for ExecutorRegistry {
    fn default() -> Self {
        Self::new()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// AUCTION ENGINE
// ─────────────────────────────────────────────────────────────────────────────

pub struct AuctionEngine {
    bids: DashMap<[u8; 32], Vec<ExecutorBid>>, // intent_id → bids
}

impl AuctionEngine {
    pub fn new() -> Self {
        Self {
            bids: DashMap::new(),
        }
    }

    pub fn place_bid(&self, bid: ExecutorBid) -> BleepConnectResult<()> {
        self.bids.entry(bid.intent_id).or_default().push(bid);
        Ok(())
    }

    /// Select the best bid: lowest reward bps, then fastest estimated time.
    pub fn select_winner(&self, intent_id: &[u8; 32]) -> Option<ExecutorBid> {
        let bids = self.bids.get(intent_id)?;
        bids.iter()
            .min_by(|a, b| {
                a.bid_reward_bps
                    .cmp(&b.bid_reward_bps)
                    .then(a.estimated_time_ms.cmp(&b.estimated_time_ms))
            })
            .cloned()
    }

    pub fn clear(&self, intent_id: &[u8; 32]) {
        self.bids.remove(intent_id);
    }
}

impl Default for AuctionEngine {
    fn default() -> Self {
        Self::new()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// EXECUTION PROOF
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct ExecutionProof {
    pub intent_id: [u8; 32],
    pub executor: UniversalAddress,
    pub dest_tx_hash: String,
    pub dest_amount_delivered: u128,
    pub completed_at: u64,
    pub execution_time_ms: u64,
    pub executor_signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEscrow {
    pub amount: u128,
    pub recipient: String,
}

/// Verifies a finalized source-chain escrow against the complete transfer intent.
#[async_trait]
pub trait EscrowVerifier: Send + Sync {
    async fn verify_escrow(&self, intent: &InstantIntent) -> Result<VerifiedEscrow, String>;
}

impl ExecutionProof {
    pub fn verify_signature(&self, executor_pk: &[u8]) -> bool {
        let mut data = self.intent_id.to_vec();
        data.extend_from_slice(self.dest_tx_hash.as_bytes());
        data.extend_from_slice(&self.dest_amount_delivered.to_be_bytes());
        ClassicalKeyPair::verify(executor_pk, &sha256(&data), &self.executor_signature)
            .unwrap_or(false)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// LAYER 4: MAIN COORDINATOR
// ─────────────────────────────────────────────────────────────────────────────

pub struct Layer4Instant {
    intent_pool: Arc<IntentPool>,
    executor_registry: Arc<ExecutorRegistry>,
    auction_engine: Arc<AuctionEngine>,
    commitment_chain: Arc<CommitmentChain>,
    escrow_verifier: Option<Arc<dyn EscrowVerifier>>,
    // Tracks start time of each execution for timeout enforcement
    execution_starts: Arc<DashMap<[u8; 32], u64>>,
    /// Atomic settlement nullifiers (§9/§10). Defaults to the in-memory
    /// set; production injects the RocksDB-backed set.
    nullifiers: Arc<dyn NullifierSet>,
    /// When true, execution proofs are accepted only from executors with
    /// a registered signing key and a valid signature. Defaults to
    /// `false` for direct legacy construction; the orchestrator enables
    /// it. (Proofs from executors WITH a registered key are always
    /// signature-checked regardless of this flag.)
    require_execution_signatures: std::sync::atomic::AtomicBool,
}

impl Layer4Instant {
    pub fn new(commitment_chain: Arc<CommitmentChain>) -> Self {
        Self::new_with_escrow_verifier(commitment_chain, None)
    }

    pub fn new_with_escrow_verifier(
        commitment_chain: Arc<CommitmentChain>,
        escrow_verifier: Option<Arc<dyn EscrowVerifier>>,
    ) -> Self {
        Self::new_with_verifier_and_nullifiers(commitment_chain, escrow_verifier, None)
    }

    /// Full constructor with an injectable nullifier set.
    pub fn new_with_verifier_and_nullifiers(
        commitment_chain: Arc<CommitmentChain>,
        escrow_verifier: Option<Arc<dyn EscrowVerifier>>,
        nullifiers: Option<Arc<dyn NullifierSet>>,
    ) -> Self {
        Self {
            intent_pool: Arc::new(IntentPool::new()),
            executor_registry: Arc::new(ExecutorRegistry::new()),
            auction_engine: Arc::new(AuctionEngine::new()),
            commitment_chain,
            escrow_verifier,
            execution_starts: Arc::new(DashMap::new()),
            nullifiers: nullifiers.unwrap_or_else(|| Arc::new(InMemoryNullifierSet::new())),
            require_execution_signatures: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Enable/disable strict execution-proof signature enforcement.
    pub fn set_require_execution_signatures(&self, required: bool) {
        self.require_execution_signatures
            .store(required, std::sync::atomic::Ordering::SeqCst);
    }

    /// Register an executor's SPHINCS+ public key for proof verification.
    pub fn register_executor_key(&self, address: &UniversalAddress, public_key: Vec<u8>) {
        self.executor_registry.register_key(address, public_key);
    }

    /// Full status transition history for an intent (§9 checkpoints).
    pub fn get_status_history(&self, id: &[u8; 32]) -> Vec<TransferStatus> {
        self.intent_pool.get_status_history(id)
    }

    /// Submit a new cross-chain intent. Returns the 32-byte transfer ID.
    pub async fn submit_intent(&self, mut intent: InstantIntent) -> BleepConnectResult<[u8; 32]> {
        // Set expiry if not set
        if intent.expires_at == 0 {
            intent.expires_at = now() + INTENT_DEFAULT_EXPIRY.as_secs();
        }

        if intent.escrow_tx_hash.trim().is_empty() || intent.escrow_proof.is_empty() {
            return Err(BleepConnectError::InternalError(
                "Missing escrow transaction hash or proof".into(),
            ));
        }

        let verifier = self.escrow_verifier.as_ref().ok_or_else(|| {
            BleepConnectError::InternalError("Escrow verification is not configured".into())
        })?;
        let escrow = verifier.verify_escrow(&intent).await.map_err(|e| {
            BleepConnectError::InternalError(format!("Escrow verification failed: {e}"))
        })?;
        if escrow.amount < intent.source_amount || escrow.recipient != intent.recipient.address {
            return Err(BleepConnectError::InternalError(
                "Escrow does not cover the intent amount or recipient".into(),
            ));
        }

        let id = self.intent_pool.add(intent.clone())?;

        // Transition to EscrowLocked
        self.intent_pool.update_status(
            id,
            TransferStatus::EscrowLocked {
                escrow_tx: intent.escrow_tx_hash.clone(),
                locked_at: now(),
            },
        );

        // Open auction
        self.intent_pool.update_status(
            id,
            TransferStatus::AuctionOpen {
                opened_at: now(),
                bids_received: 0,
            },
        );

        info!("Intent {} submitted, auction open", hex::encode(id));

        // Anchor to commitment chain
        let commitment = StateCommitment {
            commitment_id: sha256(&[&b"L4-INTENT"[..], &id].concat()),
            commitment_type: CommitmentType::InstantTransfer,
            data_hash: sha256(&id),
            layer: 4,
            created_at: now(),
        };
        self.commitment_chain.submit_commitment(commitment).await?;

        Ok(id)
    }

    /// An executor places a bid on an open intent.
    pub fn place_bid(&self, bid: ExecutorBid) -> BleepConnectResult<()> {
        // Validate bid reward does not exceed user's maximum
        let intent = self
            .intent_pool
            .get(&bid.intent_id)
            .ok_or_else(|| BleepConnectError::InternalError("Intent not found".into()))?;

        // Bids are only accepted while the auction is open (§9 state
        // machine): bids on settled/expired/failed intents are rejected
        // rather than silently recorded.
        match self.intent_pool.get_status(&bid.intent_id) {
            Some(TransferStatus::AuctionOpen { .. }) => {}
            Some(other) => {
                return Err(BleepConnectError::InvalidStateTransition {
                    from: transfer_status_name(&other).to_string(),
                    to: "auction_open".to_string(),
                })
            }
            None => {
                return Err(BleepConnectError::InternalError(
                    "Intent has no recorded status".into(),
                ))
            }
        }

        if bid.bid_reward_bps > intent.max_solver_reward_bps {
            return Err(BleepConnectError::InternalError(
                "Bid reward exceeds user maximum".into(),
            ));
        }

        if !self
            .executor_registry
            .can_execute(&bid.executor_address, intent.source_amount)
        {
            return Err(BleepConnectError::ExecutorNotQualified(
                "Insufficient liquidity or tier for this transfer".into(),
            ));
        }

        self.auction_engine.place_bid(bid)?;
        // Update bid count in status
        if let Some(TransferStatus::AuctionOpen {
            opened_at,
            bids_received,
        }) = self.intent_pool.get_status(&intent.calculate_id())
        {
            self.intent_pool.update_status(
                intent.calculate_id(),
                TransferStatus::AuctionOpen {
                    opened_at,
                    bids_received: bids_received + 1,
                },
            );
        }
        Ok(())
    }

    /// Close the auction for an intent and commit to the winning executor.
    pub async fn close_auction(&self, intent_id: [u8; 32]) -> BleepConnectResult<()> {
        let intent = self
            .intent_pool
            .get(&intent_id)
            .ok_or_else(|| BleepConnectError::InternalError("Intent not found".into()))?;

        let winner = self
            .auction_engine
            .select_winner(&intent_id)
            .ok_or_else(|| {
                warn!(
                    "No bids for intent {}, marking failed",
                    hex::encode(intent_id)
                );
                BleepConnectError::InternalError("No bids received in auction window".into())
            })?;

        // Lock executor bond
        let bond = intent.calculate_min_executor_bond(winner.executor_tier);
        self.executor_registry
            .lock_bond(&winner.executor_address.to_string(), bond)?;

        self.intent_pool.update_status(
            intent_id,
            TransferStatus::BidAccepted {
                executor: winner.executor_address.clone(),
                // Honest local reference: the bond is locked in the
                // in-process ExecutorRegistry above; no chain
                // transaction exists for it. (Previously this field
                // carried a fabricated-looking `bond-<intent>` string
                // that could be mistaken for a real tx hash.)
                bond_tx: format!(
                    "local-bond:{}:{}",
                    winner.executor_address,
                    hex::encode(intent_id)
                ),
                accepted_at: now(),
            },
        );

        self.intent_pool.update_status(
            intent_id,
            TransferStatus::ExecutionStarted {
                executor: winner.executor_address.clone(),
                started_at: now(),
            },
        );
        self.execution_starts.insert(intent_id, now());
        self.auction_engine.clear(&intent_id);
        info!(
            "Auction closed for {}; winner: {}",
            hex::encode(intent_id),
            winner.executor_address
        );
        Ok(())
    }

    /// An executor submits proof of completed execution.
    ///
    /// Settlement gates, in order (§4/§9/§10):
    /// 1. Executor signature — always verified when the executor has a
    ///    registered key; required from every executor in strict mode.
    /// 2. Delivered amount ≥ intent minimum; execution not timed out.
    /// 3. **Atomic state claim**: exactly one concurrent proof can move
    ///    the intent `ExecutionStarted → ExecutionCompleted`.
    /// 4. **Atomic nullifier spend**: the domain-separated settlement
    ///    nullifier can be spent only once, ever.
    /// 5. Transition to `Settled`; the intent record and its full status
    ///    history are RETAINED for recovery/audit/explorer (§9).
    ///    (The previous behaviour deleted the record here, which made
    ///    double-settlement attempts undetectable and broke
    ///    post-completion lookups.)
    pub async fn submit_execution_proof(&self, proof: ExecutionProof) -> BleepConnectResult<()> {
        let intent_id = proof.intent_id;
        let intent = self
            .intent_pool
            .get(&intent_id)
            .ok_or_else(|| BleepConnectError::InternalError("Intent not found".into()))?;

        // ── Gate 1: executor signature ──
        let registered_key = self.executor_registry.get_key(&proof.executor);
        let strict = self
            .require_execution_signatures
            .load(std::sync::atomic::Ordering::SeqCst);
        match &registered_key {
            Some(pk) => {
                if !proof.verify_signature(pk) {
                    return Err(BleepConnectError::SignatureVerificationFailed);
                }
            }
            None => {
                if strict {
                    return Err(BleepConnectError::ExecutorNotQualified(
                        "executor has no registered signing key".into(),
                    ));
                }
                warn!(
                    "Accepting execution proof from {} without a registered key (legacy mode)",
                    proof.executor
                );
            }
        }

        // A destination tx reference must at least be present; real-chain
        // executors supply the RPC-verified hash (§8). Locally invented
        // identifiers are rejected by the executor layer, and the
        // commitment-chain anchor below binds whatever hash was reported.
        if proof.dest_tx_hash.trim().is_empty() {
            return Err(BleepConnectError::InternalError(
                "dest_tx_hash must not be empty".into(),
            ));
        }

        // ── Gate 2: amount + timeout ──
        if proof.dest_amount_delivered < intent.min_dest_amount {
            return Err(BleepConnectError::InternalError(format!(
                "Delivered {} < minimum {}",
                proof.dest_amount_delivered, intent.min_dest_amount
            )));
        }
        // No open execution window means the intent is not in
        // ExecutionStarted (already settled, failed, or never auctioned).
        // Reject without touching bonds or status: treating a missing start
        // as time 0 previously made every replay look like a timeout and
        // could slash an executor and overwrite a Settled record.
        let Some(start) = self.execution_starts.get(&intent_id).map(|e| *e.value()) else {
            let current = self.intent_pool.get_status(&intent_id);
            let name = current.as_ref().map(transfer_status_name).unwrap_or("unknown");
            return Err(BleepConnectError::InvalidStateTransition {
                from: name.to_string(),
                to: "execution_completed".to_string(),
            });
        };
        if now() > start + EXECUTION_TIMEOUT.as_secs() {
            // Slash the executor
            self.executor_registry
                .slash_bond(&proof.executor.to_string(), intent.source_amount);
            self.executor_registry.record_failure(&proof.executor);
            self.intent_pool.update_status(
                intent_id,
                TransferStatus::Failed {
                    reason: FailureReason::ExecutorTimeout,
                    failed_at: now(),
                },
            );
            return Err(BleepConnectError::InternalError(
                "Execution timeout — executor slashed".into(),
            ));
        }

        // ── Gate 3: atomic state claim (single winner under concurrency) ──
        let claimed = self.intent_pool.transition_if(
            &intent_id,
            &["execution_started"],
            TransferStatus::ExecutionCompleted {
                executor: proof.executor.clone(),
                dest_tx: proof.dest_tx_hash.clone(),
                completed_at: proof.completed_at,
            },
        );
        if !claimed {
            let current = self.intent_pool.get_status(&intent_id);
            let name = current
                .as_ref()
                .map(transfer_status_name)
                .unwrap_or("unknown");
            return Err(BleepConnectError::InvalidStateTransition {
                from: name.to_string(),
                to: "execution_completed".to_string(),
            });
        }

        // ── Gate 4: atomic nullifier spend ──
        let nullifier = settlement_nullifier(&intent_id);
        if !self.nullifiers.try_spend(nullifier) {
            // Status stays ExecutionCompleted (not Settled): the spent
            // nullifier proves a settlement was already authorised for
            // this intent; resolving the discrepancy is a dispute-path
            // action, not a silent overwrite.
            return Err(BleepConnectError::ReplayDetected(format!(
                "settlement nullifier already spent for intent {}",
                hex::encode(intent_id)
            )));
        }

        // ── Settle ──
        self.intent_pool.update_status(
            intent_id,
            TransferStatus::Settled {
                executor: proof.executor.clone(),
                settlement_tx: proof.dest_tx_hash.clone(),
                settled_at: now(),
            },
        );

        // Compute protocol fee and executor reward (reward is taken from source escrow by protocol)
        let _protocol_fee = (intent.source_amount * PROTOCOL_FEE_BPS as u128) / 10_000;
        // Executor reward: half of user's max solver reward (competitive bids drive this lower)
        let _executor_reward =
            (intent.source_amount * (intent.max_solver_reward_bps as u128 / 2)) / 10_000;

        // Release bond and record success
        let bond = intent.calculate_min_executor_bond(
            self.executor_registry
                .get_profile(&proof.executor)
                .map(|p| p.tier)
                .unwrap_or(ExecutorTier::Standard),
        );
        self.executor_registry
            .release_bond(&proof.executor.to_string(), bond);
        self.executor_registry.record_success(
            &proof.executor,
            intent.source_amount,
            proof.execution_time_ms,
        );

        // Anchor execution proof to commitment chain
        let data = [&intent_id[..], proof.dest_tx_hash.as_bytes()].concat();
        let commitment = StateCommitment {
            commitment_id: sha256(&[&b"L4-EXEC"[..], &intent_id].concat()),
            commitment_type: CommitmentType::InstantTransfer,
            data_hash: sha256(&data),
            layer: 4,
            created_at: now(),
        };
        self.commitment_chain.submit_commitment(commitment).await?;

        info!(
            "Transfer {} settled by {} in {}ms; dest_tx={}",
            hex::encode(intent_id),
            proof.executor,
            proof.execution_time_ms,
            proof.dest_tx_hash
        );
        // NOTE: the intent record is intentionally retained in Settled
        // state with full history (recovery, disputes, BleepScan).
        self.execution_starts.remove(&intent_id);
        Ok(())
    }

    pub fn get_status(&self, id: &[u8; 32]) -> Option<TransferStatus> {
        self.intent_pool.get_status(id)
    }

    /// Return all intent IDs currently in the pool (for executor polling).
    pub fn intent_pool_ids(&self) -> Vec<[u8; 32]> {
        self.intent_pool.all_pending_ids()
    }

    /// Return a specific intent from the pool.
    pub fn get_intent(&self, id: &[u8; 32]) -> Option<bleep_connect_types::InstantIntent> {
        self.intent_pool.get(id)
    }

    pub fn register_executor(&self, profile: ExecutorProfile) {
        self.executor_registry.register(profile);
    }

    /// Background task: sweep expired auctions and mark them failed.
    pub async fn run_auction_sweeper(self: Arc<Self>) {
        loop {
            sleep(Duration::from_secs(5)).await;
            let expired = self.intent_pool.expired_auctions();
            for id in expired {
                warn!("Auction expired for {}, attempting close", hex::encode(id));
                if let Err(e) = self.close_auction(id).await {
                    warn!("Could not close auction {}: {}", hex::encode(id), e);
                    self.intent_pool.update_status(
                        id,
                        TransferStatus::Failed {
                            reason: FailureReason::Other("No executors available".into()),
                            failed_at: now(),
                        },
                    );
                }
            }

            // Check execution timeouts
            let ts = now();
            let timeout_secs = EXECUTION_TIMEOUT.as_secs();
            let timed_out: Vec<[u8; 32]> = self
                .execution_starts
                .iter()
                .filter(|e| ts > *e.value() + timeout_secs)
                .map(|e| *e.key())
                .collect();
            for id in timed_out {
                if let Some(_intent) = self.intent_pool.get(&id) {
                    warn!("Execution timeout for {}", hex::encode(id));
                    self.intent_pool.update_status(
                        id,
                        TransferStatus::Failed {
                            reason: FailureReason::ExecutorTimeout,
                            failed_at: ts,
                        },
                    );
                    self.execution_starts.remove(&id);
                }
            }
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use bleep_connect_commitment_chain::{CommitmentChain, Validator};
    use bleep_connect_crypto::ClassicalKeyPair;
    use bleep_connect_types::{AssetId, ChainId};
    use tempfile::tempdir;

    #[derive(Default)]
    struct TestEscrowVerifier {
        amount: Option<u128>,
        recipient: Option<String>,
    }

    #[async_trait]
    impl EscrowVerifier for TestEscrowVerifier {
        async fn verify_escrow(&self, intent: &InstantIntent) -> Result<VerifiedEscrow, String> {
            if intent.escrow_tx_hash != "0xescrowtx" || intent.escrow_proof != [0xA5, 0x5A] {
                return Err("unrecognized escrow fixture".into());
            }
            Ok(VerifiedEscrow {
                amount: self.amount.unwrap_or(intent.source_amount),
                recipient: self
                    .recipient
                    .clone()
                    .unwrap_or_else(|| intent.recipient.address.clone()),
            })
        }
    }

    async fn make_chain() -> Arc<CommitmentChain> {
        let dir = tempdir().unwrap();
        let kp = ClassicalKeyPair::generate();
        let pk = kp.public_key_bytes();
        let v = Validator::new(pk, 1_000_000);
        Arc::new(CommitmentChain::new(dir.path(), kp, vec![v]).unwrap())
    }

    fn make_intent(_chain: &Arc<CommitmentChain>) -> InstantIntent {
        use bleep_connect_types::UniversalAddress;
        InstantIntent {
            intent_id: [0u8; 32],
            created_at: now(),
            expires_at: now() + 300,
            source_chain: ChainId::BLEEP,
            dest_chain: ChainId::Ethereum,
            source_asset: AssetId::native(ChainId::BLEEP),
            dest_asset: AssetId::native(ChainId::Ethereum),
            source_amount: 1_000_000_000,
            min_dest_amount: 950_000_000,
            sender: UniversalAddress::new(ChainId::BLEEP, "bleep1abc".into()),
            recipient: UniversalAddress::ethereum("0xdeadbeef"),
            max_solver_reward_bps: 50,
            slippage_tolerance_bps: 100,
            nonce: 1,
            signature: vec![1],
            escrow_tx_hash: "0xescrowtx".into(),
            escrow_proof: vec![0xA5, 0x5A],
        }
    }

    #[tokio::test]
    async fn test_submit_and_status() {
        let chain = make_chain().await;
        let layer4 = Layer4Instant::new_with_escrow_verifier(
            chain,
            Some(Arc::new(TestEscrowVerifier::default())),
        );
        let intent = make_intent(&make_chain().await);
        let id = layer4.submit_intent(intent).await.unwrap();
        let status = layer4.get_status(&id);
        assert!(matches!(status, Some(TransferStatus::AuctionOpen { .. })));
    }

    #[tokio::test]
    async fn test_missing_escrow_fails() {
        let chain = make_chain().await;
        let layer4 = Layer4Instant::new_with_escrow_verifier(
            chain,
            Some(Arc::new(TestEscrowVerifier::default())),
        );
        let mut intent = make_intent(&make_chain().await);
        intent.escrow_proof = vec![]; // no proof
        let result = layer4.submit_intent(intent).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_escrow_without_configured_verifier_fails_closed() {
        let layer4 = Layer4Instant::new(make_chain().await);
        let result = layer4.submit_intent(make_intent(&make_chain().await)).await;
        assert!(result.is_err());
        assert!(layer4.intent_pool_ids().is_empty());
    }

    #[tokio::test]
    async fn test_unmatched_escrow_is_not_submitted() {
        let layer4 = Layer4Instant::new_with_escrow_verifier(
            make_chain().await,
            Some(Arc::new(TestEscrowVerifier::default())),
        );
        let mut intent = make_intent(&make_chain().await);
        intent.escrow_proof = vec![0x01];
        assert!(layer4.submit_intent(intent).await.is_err());
        assert!(layer4.intent_pool_ids().is_empty());
    }

    #[tokio::test]
    async fn test_underfunded_escrow_is_not_submitted() {
        let verifier = TestEscrowVerifier {
            amount: Some(0),
            recipient: None,
        };
        let layer4 =
            Layer4Instant::new_with_escrow_verifier(make_chain().await, Some(Arc::new(verifier)));
        assert!(layer4
            .submit_intent(make_intent(&make_chain().await))
            .await
            .is_err());
        assert!(layer4.intent_pool_ids().is_empty());
    }

    #[tokio::test]
    async fn test_wrong_escrow_recipient_is_not_submitted() {
        let verifier = TestEscrowVerifier {
            amount: None,
            recipient: Some("wrong-recipient".into()),
        };
        let layer4 =
            Layer4Instant::new_with_escrow_verifier(make_chain().await, Some(Arc::new(verifier)));
        assert!(layer4
            .submit_intent(make_intent(&make_chain().await))
            .await
            .is_err());
        assert!(layer4.intent_pool_ids().is_empty());
    }

    // ── Settlement hardening tests (§9/§10/§15 adversarial) ──────────────

    fn executor_fixture(kp: &ClassicalKeyPair) -> (UniversalAddress, ExecutorProfile) {
        let addr = UniversalAddress::new(ChainId::BLEEP, "bleep1executor".into());
        let _ = kp;
        (
            addr.clone(),
            ExecutorProfile {
                address: addr,
                tier: ExecutorTier::Standard,
                reputation_score: 1.0,
                total_executions: 100,
                successful_executions: 100,
                failed_executions: 0,
                total_volume: 50_000_000_000,
                average_execution_time_ms: 300,
                uptime_percentage: 99.9,
                total_staked: 10_000_000_000,
                available_liquidity: 100_000_000_000,
                registered_at: now(),
                last_execution_at: now(),
            },
        )
    }

    async fn drive_to_execution_started(layer4: &Arc<Layer4Instant>) -> [u8; 32] {
        let intent = make_intent(&make_chain().await);
        let id = layer4.submit_intent(intent.clone()).await.unwrap();
        let (addr, profile) = executor_fixture(&ClassicalKeyPair::generate());
        layer4.register_executor(profile);
        layer4
            .place_bid(ExecutorBid {
                intent_id: id,
                executor_address: addr,
                executor_tier: ExecutorTier::Standard,
                bid_reward_bps: 10,
                estimated_time_ms: 300,
                placed_at: now(),
                signature: vec![],
            })
            .unwrap();
        layer4.close_auction(id).await.unwrap();
        id
    }

    fn signed_proof(
        kp: &ClassicalKeyPair,
        intent: &InstantIntent,
        executor: UniversalAddress,
        dest_tx: &str,
    ) -> ExecutionProof {
        let intent_id = intent.calculate_id();
        let mut data = intent_id.to_vec();
        data.extend_from_slice(dest_tx.as_bytes());
        data.extend_from_slice(&intent.min_dest_amount.to_be_bytes());
        ExecutionProof {
            intent_id,
            executor,
            dest_tx_hash: dest_tx.to_string(),
            dest_amount_delivered: intent.min_dest_amount,
            completed_at: now(),
            execution_time_ms: 250,
            executor_signature: kp.sign(&sha256(&data)),
        }
    }

    #[test]
    fn nullifier_set_is_single_spend() {
        let set = InMemoryNullifierSet::new();
        let n = settlement_nullifier(&[7u8; 32]);
        assert!(set.try_spend(n));
        assert!(!set.try_spend(n));
        assert!(set.is_spent(&n));
        assert!(!set.is_spent(&settlement_nullifier(&[8u8; 32])));
        // Domain separation: different intent -> different nullifier.
        assert_ne!(
            settlement_nullifier(&[7u8; 32]),
            settlement_nullifier(&[8u8; 32])
        );
    }

    #[tokio::test]
    async fn test_settlement_retains_record_and_history() {
        let layer4 = Arc::new(Layer4Instant::new_with_escrow_verifier(
            make_chain().await,
            Some(Arc::new(TestEscrowVerifier::default())),
        ));
        let kp = ClassicalKeyPair::generate();
        let (addr, _) = executor_fixture(&kp);
        let id = drive_to_execution_started(&layer4).await;
        layer4.register_executor_key(&addr, kp.public_key_bytes());
        let intent = layer4.get_intent(&id).unwrap();
        let proof = signed_proof(&kp, &intent, addr.clone(), "0xrealtxhash");
        layer4.submit_execution_proof(proof).await.unwrap();

        // Record retained in Settled state (previously deleted).
        assert!(matches!(
            layer4.get_status(&id),
            Some(TransferStatus::Settled { .. })
        ));
        assert!(layer4.get_intent(&id).is_some());
        let history = layer4.get_status_history(&id);
        let names: Vec<&str> = history.iter().map(transfer_status_name).collect();
        assert_eq!(
            names,
            vec![
                "created",
                "escrow_locked",
                "auction_open",
                // place_bid re-records AuctionOpen with the incremented
                // bid counter.
                "auction_open",
                "bid_accepted",
                "execution_started",
                "execution_completed",
                "settled"
            ]
        );
    }

    #[tokio::test]
    async fn test_double_settlement_is_rejected() {
        let layer4 = Arc::new(Layer4Instant::new_with_escrow_verifier(
            make_chain().await,
            Some(Arc::new(TestEscrowVerifier::default())),
        ));
        let kp = ClassicalKeyPair::generate();
        let (addr, _) = executor_fixture(&kp);
        let id = drive_to_execution_started(&layer4).await;
        layer4.register_executor_key(&addr, kp.public_key_bytes());
        let intent = layer4.get_intent(&id).unwrap();
        let proof = signed_proof(&kp, &intent, addr.clone(), "0xrealtxhash");
        layer4
            .submit_execution_proof(proof.clone())
            .await
            .unwrap();
        // Second settlement attempt with the same (validly signed) proof
        // must fail: the atomic state claim no longer sees
        // ExecutionStarted.
        let err = layer4.submit_execution_proof(proof).await.unwrap_err();
        assert!(
            matches!(err, BleepConnectError::InvalidStateTransition { .. }),
            "expected InvalidStateTransition, got {err:?}"
        );
        assert!(matches!(
            layer4.get_status(&id),
            Some(TransferStatus::Settled { .. })
        ));
    }

    #[tokio::test]
    async fn test_concurrent_proofs_have_single_winner() {
        let layer4 = Arc::new(Layer4Instant::new_with_escrow_verifier(
            make_chain().await,
            Some(Arc::new(TestEscrowVerifier::default())),
        ));
        let kp = ClassicalKeyPair::generate();
        let (addr, _) = executor_fixture(&kp);
        let id = drive_to_execution_started(&layer4).await;
        layer4.register_executor_key(&addr, kp.public_key_bytes());
        let intent = layer4.get_intent(&id).unwrap();
        let proof = signed_proof(&kp, &intent, addr.clone(), "0xrealtxhash");
        let a = {
            let l4 = layer4.clone();
            let p = proof.clone();
            tokio::spawn(async move { l4.submit_execution_proof(p).await })
        };
        let b = {
            let l4 = layer4.clone();
            tokio::spawn(async move { l4.submit_execution_proof(proof).await })
        };
        let ra = a.await.unwrap();
        let rb = b.await.unwrap();
        let successes = [ra, rb].iter().filter(|r| r.is_ok()).count();
        assert_eq!(successes, 1, "exactly one concurrent proof may settle");
        assert!(matches!(
            layer4.get_status(&id),
            Some(TransferStatus::Settled { .. })
        ));
    }

    #[tokio::test]
    async fn test_bad_executor_signature_rejected_when_key_registered() {
        let layer4 = Arc::new(Layer4Instant::new_with_escrow_verifier(
            make_chain().await,
            Some(Arc::new(TestEscrowVerifier::default())),
        ));
        let kp = ClassicalKeyPair::generate();
        let (addr, _) = executor_fixture(&kp);
        let id = drive_to_execution_started(&layer4).await;
        layer4.register_executor_key(&addr, kp.public_key_bytes());
        let intent = layer4.get_intent(&id).unwrap();
        let mut proof = signed_proof(&kp, &intent, addr.clone(), "0xrealtxhash");
        proof.executor_signature = vec![1, 2, 3]; // forged
        let err = layer4.submit_execution_proof(proof).await.unwrap_err();
        assert!(
            matches!(err, BleepConnectError::SignatureVerificationFailed),
            "got {err:?}"
        );
        // Intent was not settled and remains executable by the real executor.
        assert!(matches!(
            layer4.get_status(&id),
            Some(TransferStatus::ExecutionStarted { .. })
        ));
    }

    #[tokio::test]
    async fn test_strict_mode_requires_registered_key() {
        let layer4 = Arc::new(Layer4Instant::new_with_escrow_verifier(
            make_chain().await,
            Some(Arc::new(TestEscrowVerifier::default())),
        ));
        layer4.set_require_execution_signatures(true);
        let kp = ClassicalKeyPair::generate();
        let (addr, _) = executor_fixture(&kp);
        let id = drive_to_execution_started(&layer4).await;
        let intent = layer4.get_intent(&id).unwrap();
        let proof = signed_proof(&kp, &intent, addr.clone(), "0xrealtxhash");
        // No key registered -> strict mode rejects.
        assert!(layer4.submit_execution_proof(proof.clone()).await.is_err());
        // Register the key -> same proof now verifies and settles.
        layer4.register_executor_key(&addr, kp.public_key_bytes());
        layer4.submit_execution_proof(proof).await.unwrap();
        assert!(matches!(
            layer4.get_status(&id),
            Some(TransferStatus::Settled { .. })
        ));
    }

    #[tokio::test]
    async fn test_bid_on_settled_intent_is_rejected() {
        let layer4 = Arc::new(Layer4Instant::new_with_escrow_verifier(
            make_chain().await,
            Some(Arc::new(TestEscrowVerifier::default())),
        ));
        let kp = ClassicalKeyPair::generate();
        let (addr, _) = executor_fixture(&kp);
        let id = drive_to_execution_started(&layer4).await;
        layer4.register_executor_key(&addr, kp.public_key_bytes());
        let intent = layer4.get_intent(&id).unwrap();
        let proof = signed_proof(&kp, &intent, addr.clone(), "0xrealtxhash");
        layer4.submit_execution_proof(proof).await.unwrap();
        let late_bid = ExecutorBid {
            intent_id: id,
            executor_address: addr,
            executor_tier: ExecutorTier::Standard,
            bid_reward_bps: 10,
            estimated_time_ms: 300,
            placed_at: now(),
            signature: vec![],
        };
        assert!(layer4.place_bid(late_bid).is_err());
    }
}
