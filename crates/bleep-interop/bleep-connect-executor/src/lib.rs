//! # bleep-connect-executor
//!
//! Executor node implementation: monitors the intent pool, evaluates bids,
//! executes transfers on destination chains, and manages capital.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use dashmap::DashMap;
use tokio::sync::RwLock;
use tracing::{debug, info};

use bleep_connect_adapters::{
    get_sepolia_fulfill_address, AdapterRegistry, DestinationExecutor, ExecutionRequest,
};
use bleep_connect_crypto::{sha256, ClassicalKeyPair};
use bleep_connect_layer4_instant::{ExecutionProof, ExecutorBid, Layer4Instant};
use bleep_connect_types::{
    BleepConnectError, BleepConnectResult, ChainId, ExecutorProfile, ExecutorTier, InstantIntent,
    UniversalAddress,
};

// ─────────────────────────────────────────────────────────────────────────────
// RISK ENGINE
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy)]
pub enum RiskTolerance {
    Conservative, // Only bid on transfers up to 50% of liquidity
    Medium,       // Up to 80% of liquidity
    Aggressive,   // Up to 100% of liquidity
}

pub struct RiskEngine {
    tolerance: RiskTolerance,
    max_concurrent_executions: usize,
    active_executions: Arc<DashMap<[u8; 32], u128>>, // intent_id → committed amount
}

impl RiskEngine {
    pub fn new(tolerance: RiskTolerance, max_concurrent: usize) -> Self {
        Self {
            tolerance,
            max_concurrent_executions: max_concurrent,
            active_executions: Arc::new(DashMap::new()),
        }
    }

    /// Calculate the maximum transfer value this executor should accept given current exposure.
    pub fn max_acceptable_value(&self, total_liquidity: u128) -> u128 {
        let committed: u128 = self.active_executions.iter().map(|e| *e.value()).sum();
        let available = total_liquidity.saturating_sub(committed);
        let fraction = match self.tolerance {
            RiskTolerance::Conservative => 50,
            RiskTolerance::Medium => 80,
            RiskTolerance::Aggressive => 100,
        };
        available * fraction / 100
    }

    /// Decide whether to bid on an intent.
    pub fn should_bid(&self, intent: &InstantIntent, total_liquidity: u128) -> bool {
        if self.active_executions.len() >= self.max_concurrent_executions {
            debug!("Max concurrent executions reached, skipping bid");
            return false;
        }
        let max = self.max_acceptable_value(total_liquidity);
        if intent.source_amount > max {
            debug!(
                "Transfer {} exceeds risk limit {}",
                intent.source_amount, max
            );
            return false;
        }
        true
    }

    pub fn commit(&self, intent_id: [u8; 32], amount: u128) {
        self.active_executions.insert(intent_id, amount);
    }

    pub fn release(&self, intent_id: &[u8; 32]) {
        self.active_executions.remove(intent_id);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// CAPITAL MANAGER
// ─────────────────────────────────────────────────────────────────────────────

pub struct CapitalManager {
    /// Per-chain liquidity (in chain's native smallest unit)
    liquidity: Arc<RwLock<HashMap<u32, u128>>>,
    /// Total liquidity across all chains (in base units)
    total_liquidity: Arc<RwLock<u128>>,
}

impl Default for CapitalManager {
    fn default() -> Self {
        Self::new()
    }
}

impl CapitalManager {
    pub fn new() -> Self {
        Self {
            liquidity: Arc::new(RwLock::new(HashMap::new())),
            total_liquidity: Arc::new(RwLock::new(0)),
        }
    }

    pub async fn deposit(&self, chain: ChainId, amount: u128) {
        let mut liq = self.liquidity.write().await;
        *liq.entry(chain.to_u32()).or_insert(0) += amount;
        *self.total_liquidity.write().await += amount;
        info!(
            "Deposited {} on {:?}; total: {}",
            amount,
            chain,
            *self.total_liquidity.read().await
        );
    }

    pub async fn total(&self) -> u128 {
        *self.total_liquidity.read().await
    }

    pub async fn reserve(&self, chain: ChainId, amount: u128) -> BleepConnectResult<()> {
        let mut liq = self.liquidity.write().await;
        let entry = liq.entry(chain.to_u32()).or_insert(0);
        if *entry < amount {
            return Err(BleepConnectError::InternalError(format!(
                "Insufficient liquidity on {:?}: have {}, need {}",
                chain, *entry, amount
            )));
        }
        *entry -= amount;
        *self.total_liquidity.write().await -= amount;
        Ok(())
    }

    pub async fn release(&self, chain: ChainId, amount: u128) {
        let mut liq = self.liquidity.write().await;
        *liq.entry(chain.to_u32()).or_insert(0) += amount;
        *self.total_liquidity.write().await += amount;
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// EXECUTION STRATEGY
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy)]
pub enum ExecutionStrategy {
    /// Bid competitively (lowest reward the executor can afford given costs)
    Competitive,
    /// Always bid at the user's maximum allowed reward
    MaxReward,
    /// Bid at a fixed percentage below the user maximum
    FixedDiscount { bps: u16 },
}

impl ExecutionStrategy {
    pub fn compute_bid_bps(&self, intent: &InstantIntent) -> u16 {
        let max = intent.max_solver_reward_bps;
        match self {
            Self::Competitive => (max as f64 * 0.7) as u16, // 70% of max
            Self::MaxReward => max,
            Self::FixedDiscount { bps } => max.saturating_sub(*bps),
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// EXECUTOR NODE
// ─────────────────────────────────────────────────────────────────────────────

pub struct ExecutorNode {
    pub profile: ExecutorProfile,
    signing_key: ClassicalKeyPair,
    capital: Arc<CapitalManager>,
    risk: Arc<RiskEngine>,
    strategy: ExecutionStrategy,
    adapters: Arc<AdapterRegistry>,
    /// Real destination-chain execution backend (§8). When `None`,
    /// `execute`/`execute_remote` fail closed before touching capital.
    destination_executor: Option<Arc<dyn DestinationExecutor>>,
}

impl ExecutorNode {
    pub fn new(
        address: UniversalAddress,
        tier: ExecutorTier,
        signing_key: ClassicalKeyPair,
        strategy: ExecutionStrategy,
        risk_tolerance: RiskTolerance,
    ) -> Self {
        let profile = ExecutorProfile {
            address,
            tier,
            reputation_score: 1.0,
            total_executions: 0,
            successful_executions: 0,
            failed_executions: 0,
            total_volume: 0,
            average_execution_time_ms: 0,
            uptime_percentage: 100.0,
            total_staked: 0,
            available_liquidity: 0,
            registered_at: now(),
            last_execution_at: 0,
        };
        Self {
            profile,
            signing_key,
            capital: Arc::new(CapitalManager::new()),
            risk: Arc::new(RiskEngine::new(risk_tolerance, 20)),
            strategy,
            adapters: Arc::new(AdapterRegistry::new()),
            destination_executor: None,
        }
    }

    /// Attach a real destination executor (e.g. `EvmDestinationExecutor`
    /// for Sepolia). Builder style for construction sites.
    pub fn with_destination_executor(mut self, executor: Arc<dyn DestinationExecutor>) -> Self {
        self.destination_executor = Some(executor);
        self
    }

    /// Attach (or replace) the destination executor on a live node.
    pub fn set_destination_executor(&mut self, executor: Arc<dyn DestinationExecutor>) {
        self.destination_executor = Some(executor);
    }

    pub fn has_destination_executor(&self) -> bool {
        self.destination_executor.is_some()
    }

    /// This executor's SPHINCS+ public key bytes (for Layer-4
    /// settlement signature registration).
    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.signing_key.public_key_bytes()
    }

    /// Register this executor's profile and signing key with a
    /// Layer-4 instance, enabling settlement-time proof signature
    /// verification for this executor.
    pub fn register_with_layer4(&self, layer4: &Layer4Instant) {
        layer4.register_executor(self.profile.clone());
        layer4.register_executor_key(&self.profile.address, self.signing_key.public_key_bytes());
    }

    pub async fn deposit_capital(&self, chain: ChainId, amount: u128) {
        self.capital.deposit(chain, amount).await;
    }

    /// Return total capital across all chains (for monitoring).
    pub async fn total_capital(&self) -> u128 {
        self.capital.total().await
    }

    /// Evaluate an intent and place a bid if conditions are met.
    pub async fn evaluate_and_bid(
        &self,
        intent: &InstantIntent,
        layer4: &Arc<Layer4Instant>,
    ) -> BleepConnectResult<bool> {
        match self.build_bid(intent).await? {
            Some(bid) => {
                let intent_id = bid.intent_id;
                let bid_bps = bid.bid_reward_bps;
                layer4.place_bid(bid)?;
                info!(
                    "Placed bid on {} at {} bps",
                    hex::encode(intent_id),
                    bid_bps
                );
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Pure bid construction (risk/capital/adapter checks + signed
    /// bid) with no pool interaction — for remote executor binaries
    /// that POST bids to the node's auction (`POST /rpc/connect/bid`),
    /// where the authoritative pool and gates live.
    pub async fn build_bid(
        &self,
        intent: &InstantIntent,
    ) -> BleepConnectResult<Option<ExecutorBid>> {
        let total = self.capital.total().await;
        if !self.risk.should_bid(intent, total) {
            return Ok(None);
        }

        // Verify we have the adapter for the destination chain
        if self.adapters.get(intent.dest_chain).is_none() {
            debug!("No adapter for {:?}", intent.dest_chain);
            return Ok(None);
        }

        let bid_bps = self.strategy.compute_bid_bps(intent);
        let intent_id = intent.calculate_id();

        // Build bid signature: sign(intent_id || bid_bps || timestamp)
        let ts = now();
        let mut bid_data = intent_id.to_vec();
        bid_data.extend_from_slice(&bid_bps.to_be_bytes());
        bid_data.extend_from_slice(&ts.to_be_bytes());
        let sig = self.signing_key.sign(&sha256(&bid_data));

        Ok(Some(ExecutorBid {
            intent_id,
            executor_address: self.profile.address.clone(),
            executor_tier: self.profile.tier,
            bid_reward_bps: bid_bps,
            estimated_time_ms: 300,
            placed_at: ts,
            signature: sig,
        }))
    }

    /// Execute a won intent on the destination chain and submit proof.
    ///
    /// §8/§19 compliance: execution goes through the configured
    /// [`DestinationExecutor`] — a real signed, broadcast, receipt-
    /// monitored transaction whose hash is verified against the signed
    /// bytes by the executor itself. The previous implementation hashed
    /// the calldata locally and reported it as a transaction hash; that
    /// fabricated evidence has been removed. With no executor configured
    /// this method fails closed **before** reserving capital.
    pub async fn execute(
        &self,
        intent: &InstantIntent,
        layer4: &Arc<Layer4Instant>,
    ) -> BleepConnectResult<ExecutionProof> {
        let proof = self.perform_execution(intent).await?;
        let intent_id = proof.intent_id;
        let submitted = layer4.submit_execution_proof(proof.clone()).await;
        // Release the reservation either way so a rejected proof
        // cannot leak capital.
        self.capital
            .release(intent.dest_chain, intent.min_dest_amount)
            .await;
        self.risk.release(&intent_id);
        submitted?;
        Ok(proof)
    }

    /// Execute a won intent and return the signed proof WITHOUT
    /// submitting it to a local in-process pool — for standalone
    /// executor binaries that POST the proof to the node's settlement
    /// endpoint (`POST /rpc/connect/execution-proof`), where the
    /// authoritative settlement gates run.
    pub async fn execute_remote(
        &self,
        intent: &InstantIntent,
    ) -> BleepConnectResult<ExecutionProof> {
        let proof = self.perform_execution(intent).await?;
        self.capital
            .release(intent.dest_chain, intent.min_dest_amount)
            .await;
        self.risk.release(&proof.intent_id);
        Ok(proof)
    }

    /// Reserve capital, broadcast on the destination chain through the
    /// configured [`DestinationExecutor`], and build the signed
    /// [`ExecutionProof`]. On failure the capital reservation is
    /// released and the error returned; on success the caller owns
    /// releasing the reservation after (local or remote) submission.
    async fn perform_execution(
        &self,
        intent: &InstantIntent,
    ) -> BleepConnectResult<ExecutionProof> {
        let intent_id = intent.calculate_id();

        // Fail closed before touching capital when no real execution
        // backend is configured.
        let destination_executor = self.destination_executor.clone().ok_or_else(|| {
            BleepConnectError::InternalError(
                "No DestinationExecutor configured; refusing to simulate execution. \
                 Attach one via with_destination_executor (e.g. EvmDestinationExecutor)."
                    .into(),
            )
        })?;

        let start_ms = now_ms();

        // Reserve capital
        self.capital
            .reserve(intent.dest_chain, intent.min_dest_amount)
            .await?;
        self.risk.commit(intent_id, intent.min_dest_amount);

        // Encode + broadcast on the destination chain. Any failure
        // releases the reservation so capital is never leaked.
        let result: BleepConnectResult<(String, u128)> = async {
            let adapter = self
                .adapters
                .get(intent.dest_chain)
                .ok_or_else(|| BleepConnectError::InternalError("No adapter".into()))?;
            let calldata = adapter.encode_transfer(intent)?;
            if !adapter.verify_execution(intent, &calldata)? {
                return Err(BleepConnectError::InternalError(
                    "calldata encoding self-check failed".into(),
                ));
            }
            let to = destination_contract_for(intent)?;
            let request = ExecutionRequest {
                intent_id,
                to,
                calldata,
                value: intent.min_dest_amount,
                min_amount: intent.min_dest_amount,
                deadline: intent.expires_at,
            };
            let outcome =
                tokio::task::spawn_blocking(move || destination_executor.execute(&request))
                    .await
                    .map_err(|e| {
                        BleepConnectError::InternalError(format!("executor task panicked: {e}"))
                    })?
                    .map_err(|e| {
                        BleepConnectError::NetworkError(format!(
                            "destination execution failed: {e}"
                        ))
                    })?;
            if outcome.delivered_amount < intent.min_dest_amount {
                return Err(BleepConnectError::InternalError(format!(
                    "delivered {} below minimum {}",
                    outcome.delivered_amount, intent.min_dest_amount
                )));
            }
            Ok((outcome.tx_hash, outcome.delivered_amount))
        }
        .await;

        let (dest_tx_hash, delivered_amount) = match result {
            Ok(v) => v,
            Err(e) => {
                self.capital
                    .release(intent.dest_chain, intent.min_dest_amount)
                    .await;
                self.risk.release(&intent_id);
                return Err(e);
            }
        };
        let execution_time_ms = now_ms() - start_ms;

        // Signed exactly as ExecutionProof::verify_signature expects:
        // sign(sha256(intent_id || dest_tx_hash || delivered_be)).
        // (The previous code omitted the amount, so its signatures could
        // never have verified — a latent bug fixed here.)
        let ts = now();
        let mut proof_data = intent_id.to_vec();
        proof_data.extend_from_slice(dest_tx_hash.as_bytes());
        proof_data.extend_from_slice(&delivered_amount.to_be_bytes());
        let sig = self.signing_key.sign(&sha256(&proof_data));

        let proof = ExecutionProof {
            intent_id,
            executor: self.profile.address.clone(),
            dest_tx_hash: dest_tx_hash.clone(),
            dest_amount_delivered: delivered_amount,
            completed_at: ts,
            execution_time_ms,
            executor_signature: sig,
        };

        info!(
            "Executed intent {} in {}ms; dest_tx={}",
            hex::encode(intent_id),
            execution_time_ms,
            dest_tx_hash
        );
        Ok(proof)
    }
}

/// Resolve the destination contract for direct execution. Currently the
/// EVM executor path targets the deployed BleepFulfill contract on
/// Ethereum/Sepolia (address from `SEPOLIA_BLEEP_FULFILL_ADDR`); other
/// chains are served by generalized messaging until a native executor
/// is registered for them — failing loudly beats guessing a target.
fn destination_contract_for(intent: &InstantIntent) -> BleepConnectResult<[u8; 20]> {
    match intent.dest_chain {
        ChainId::Ethereum => {
            let addr = get_sepolia_fulfill_address()?;
            let cleaned = addr.trim().strip_prefix("0x").unwrap_or(addr.trim());
            let bytes = hex::decode(cleaned).map_err(|_| {
                BleepConnectError::InvalidAddress(format!(
                    "invalid destination contract address: {addr}"
                ))
            })?;
            if bytes.len() != 20 {
                return Err(BleepConnectError::InvalidAddress(format!(
                    "destination contract address must be 20 bytes: {addr}"
                )));
            }
            let mut out = [0u8; 20];
            out.copy_from_slice(&bytes);
            Ok(out)
        }
        other => Err(BleepConnectError::InternalError(format!(
            "direct destination execution for {other:?} is not configured; \
             register a DestinationExecutor for this chain or use generalized messaging"
        ))),
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use bleep_connect_adapters::{ExecutionError, ExecutionOutcome};
    use bleep_connect_commitment_chain::{CommitmentChain, Validator};
    use tempfile::tempdir;

    async fn make_executor() -> (ExecutorNode, Arc<Layer4Instant>) {
        let dir = tempdir().unwrap();
        let kp = ClassicalKeyPair::generate();
        let v = Validator::new(kp.public_key_bytes(), 1_000_000);
        let chain = Arc::new(CommitmentChain::new(dir.path(), kp, vec![v]).unwrap());

        let exec_kp = ClassicalKeyPair::generate();
        let addr = UniversalAddress::new(ChainId::BLEEP, "executor1".into());
        let exec = ExecutorNode::new(
            addr.clone(),
            ExecutorTier::Standard,
            exec_kp,
            ExecutionStrategy::Competitive,
            RiskTolerance::Medium,
        );
        exec.deposit_capital(ChainId::Ethereum, 100_000_000_000)
            .await;

        let layer4 = Arc::new(Layer4Instant::new_with_escrow_verifier(
            chain,
            Some(Arc::new(TestEscrowVerifier)),
        ));
        layer4.register_executor(ExecutorProfile {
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
        });

        (exec, layer4)
    }

    fn make_intent() -> InstantIntent {
        use bleep_connect_types::AssetId;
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
            sender: UniversalAddress::new(ChainId::BLEEP, "bleep1sender".into()),
            recipient: UniversalAddress::new(
                ChainId::Ethereum,
                "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef".into(),
            ),
            max_solver_reward_bps: 50,
            slippage_tolerance_bps: 100,
            nonce: 1,
            signature: vec![1],
            escrow_tx_hash: "0xescrow".into(),
            escrow_proof: vec![1, 2, 3],
        }
    }

    struct TestEscrowVerifier;

    #[async_trait::async_trait]
    impl bleep_connect_layer4_instant::EscrowVerifier for TestEscrowVerifier {
        async fn verify_escrow(
            &self,
            intent: &InstantIntent,
        ) -> Result<bleep_connect_layer4_instant::VerifiedEscrow, String> {
            Ok(bleep_connect_layer4_instant::VerifiedEscrow {
                amount: intent.source_amount,
                recipient: intent.recipient.address.clone(),
            })
        }
    }

    #[tokio::test]
    async fn test_bid_placement() {
        let (exec, layer4) = make_executor().await;
        let intent = make_intent();
        layer4.submit_intent(intent.clone()).await.unwrap();
        let bid_placed = exec.evaluate_and_bid(&intent, &layer4).await.unwrap();
        assert!(bid_placed);
    }

    /// Test-only stub standing in for a real `DestinationExecutor`.
    /// NEVER wired into production binaries (see `src/bin/executor.rs`,
    /// which constructs a real `EvmDestinationExecutor`).
    struct StubDestinationExecutor {
        deliver: u128,
    }

    impl DestinationExecutor for StubDestinationExecutor {
        fn chain_id(&self) -> ChainId {
            ChainId::Ethereum
        }
        fn execute(&self, _request: &ExecutionRequest) -> Result<ExecutionOutcome, ExecutionError> {
            Ok(ExecutionOutcome {
                tx_hash: format!("0x{}", "ab".repeat(32)),
                block_number: 1,
                confirmations: 12,
                delivered_amount: self.deliver,
                receipt: None,
            })
        }
    }

    #[tokio::test]
    async fn test_execute_without_destination_executor_fails_closed() {
        let (exec, _layer4) = make_executor().await;
        let intent = make_intent();
        let cap_before = exec.total_capital().await;
        let err = exec.execute_remote(&intent).await.unwrap_err();
        assert!(
            err.to_string().contains("No DestinationExecutor"),
            "unexpected error: {err}"
        );
        // Fails before reserving capital (§8): balance untouched, and
        // no fabricated dest_tx hash is produced.
        assert_eq!(exec.total_capital().await, cap_before);
    }

    #[tokio::test]
    async fn test_execute_remote_with_executor_returns_signed_proof() {
        std::env::set_var(
            "SEPOLIA_BLEEP_FULFILL_ADDR",
            "0x1111111111111111111111111111111111111111",
        );
        let (exec, _layer4) = make_executor().await;
        let exec = exec.with_destination_executor(Arc::new(StubDestinationExecutor {
            deliver: 1_000_000_000,
        }));
        let intent = make_intent();
        let proof = exec.execute_remote(&intent).await.unwrap();
        assert_eq!(proof.intent_id, intent.calculate_id());
        assert!(proof.dest_tx_hash.starts_with("0xabab"));
        assert!(proof.dest_amount_delivered >= intent.min_dest_amount);
        assert!(!proof.executor_signature.is_empty());
        // Signature matches the Layer-4 settlement transcript.
        assert!(proof.verify_signature(&exec.public_key_bytes()));
    }

    #[tokio::test]
    async fn test_execute_remote_releases_capital_on_underdelivery() {
        std::env::set_var(
            "SEPOLIA_BLEEP_FULFILL_ADDR",
            "0x1111111111111111111111111111111111111111",
        );
        let (exec, _layer4) = make_executor().await;
        let exec = exec.with_destination_executor(Arc::new(StubDestinationExecutor { deliver: 1 }));
        let cap_before = exec.total_capital().await;
        assert!(exec.execute_remote(&make_intent()).await.is_err());
        assert_eq!(exec.total_capital().await, cap_before);
    }

    #[tokio::test]
    async fn test_risk_engine() {
        let risk = RiskEngine::new(RiskTolerance::Medium, 2);
        assert!(risk.should_bid(
            &InstantIntent {
                source_amount: 1_000,
                ..make_intent()
            },
            1_000_000
        ));
        // Over-capacity
        assert!(!risk.should_bid(
            &InstantIntent {
                source_amount: 900_000,
                ..make_intent()
            },
            1_000_000
        ));
    }
}
