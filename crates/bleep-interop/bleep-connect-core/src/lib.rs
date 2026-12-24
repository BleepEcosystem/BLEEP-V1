//! # bleep-connect-core
//!
//! Production orchestrator that wires the BLEEP Connect protocol
//! together and exposes the integration surface for the BLEEP node.
//!
//! ## Architecture (Full Protocol Specification)
//!
//! * **Layer 1 (Connectivity)** — chain adapters in
//!   `bleep-connect-adapters` (`ChainAdapter`, `AdapterRegistry`,
//!   `EvmDestinationExecutor`); real signed broadcast + receipt/finality
//!   monitoring, never simulated (§8).
//! * **Layer 2 (Messaging/Intents)** — [`MessageEngine`] generalized
//!   messages (authenticated, replay-suppressed, persisted) plus the
//!   Layer-4 instant-intent auction engine.
//! * **Layer 3 (Verification)** — [`VerificationEngine`] dispatching to
//!   per-chain source verifiers (header chains, MPT inclusion, BLEEP
//!   finality certificates; fail-closed where unimplemented) (§5).
//!   Layer-3 PQ attestations bind completed transfers but never
//!   substitute for §5 verification (see `bleep-connect-layer3-zkproof`).
//! * **Layer 4 (Relayers/Executors)** — [`RelayerRegistry`] (bonded,
//!   claim-disciplined, fault/dispute model, §6) and the executor node
//!   crate for destination execution.
//! * **Settlement (§7)** — [`AssetLedger`] lock/mint/burn/release
//!   accounting with supply reconciliation.
//! * **Security (§10/§13)** — [`SecurityMonitor`] event log + BleepScan
//!   read views (`blescan()`).
//! * **Governance (§12)** — [`Governance`] timelocked proposals with a
//!   durable audit log; emergency pause is the only fast path and it
//!   cannot accumulate power.
//!
//! ## BLEEP Integration Points
//!
//! 1. **Block validation**: `build_block_commitment` from consensus.
//! 2. **Transaction routing**: `route_transaction` from the mempool.
//! 3. **RPC endpoints**: `submit_intent`, `get_transfer_status`,
//!    `submit_message`, `blescan()`, `/rpc/connect/*` handlers.
//! 4. **Node startup**: `BleepConnectOrchestrator::new(...).await`, then `start()`.
//!
//! ## Honest-state guarantees
//!
//! * No simulated execution on any production path: without a real
//!   `DestinationExecutor`, execution fails closed.
//! * No fabricated transaction hashes: reported hashes come from RPC
//!   responses verified against the signed payload.
//! * Durable state: messages, relayers, assets, governance and security
//!   events persist in RocksDB (`<data_directory>/connect_store`) with
//!   sync writes; storage failures propagate (§9, §19.9).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use tracing::{info, warn};

use bleep_connect_adapters::verification::TxInclusionProof;
use bleep_connect_adapters::AdapterRegistry;
use bleep_connect_commitment_chain::{CommitmentChain, Validator};
use bleep_connect_crypto::ClassicalKeyPair;
use bleep_connect_layer1_social::{Layer1Social, RegisteredVoter};
use bleep_connect_layer2_fullnode::Layer2FullNode;
use bleep_connect_layer3_zkproof::{Layer3ZKProof, ProofInput};
use bleep_connect_layer4_instant::Layer4Instant;
pub use bleep_connect_layer4_instant::{EscrowVerifier, VerifiedEscrow};
use bleep_connect_types::{
    AssetId, AssetRegistry, AssetRepresentation, BackingModel, BleepConnectError,
    BleepConnectResult, CanonicalAsset, ChainId, ConnectMessage, ExecutorProfile, InstantIntent,
    MessageAck, TransferStatus, UniversalAddress,
};

pub mod assets;
pub mod explorer;
pub mod governance;
pub mod messaging;
pub mod relayers;
pub mod store;
pub mod verification;

pub use assets::{AssetLedger, AssetPosition, ReconciliationReport, TreasuryState};
pub use explorer::{
    BleepScan, DashboardView, IntentView, MessageView, Page, RelayerView, SecurityEvent,
    SecurityEventKind, SecurityMonitor,
};
pub use governance::{Governance, GovernanceAction, Proposal, ProposalStatus};
pub use messaging::{
    DefaultMessageAuthVerifier, MessageAuthVerifier, MessageEngine, MessageRecord,
};
pub use relayers::{
    DisputeStatus, FaultReport, ProvableFault, RelayerProfile, RelayerRegistry, RelayerStatus,
};
pub use store::{ConnectStore, InMemoryConnectStore, RocksDbConnectStore};
pub use verification::VerificationEngine;

// ─────────────────────────────────────────────────────────────────────────────
// CONFIGURATION
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BleepConnectConfig {
    pub chain_id: ChainId,
    pub enable_layer4: bool,
    pub enable_layer3: bool,
    pub enable_layer2: bool,
    pub enable_layer1: bool,
    /// Directory for commitment chain RocksDB storage
    pub data_directory: PathBuf,
    /// Seconds between commitment chain blocks
    pub commitment_chain_block_interval_secs: u64,
    /// Maximum transfer value (in base units) before Layer 2 verification is required
    pub layer2_threshold: u128,
}

impl Default for BleepConnectConfig {
    fn default() -> Self {
        Self {
            chain_id: ChainId::BLEEP,
            enable_layer4: true,
            enable_layer3: true,
            enable_layer2: false,
            enable_layer1: true,
            data_directory: PathBuf::from("/var/lib/bleep/bleep-connect"),
            commitment_chain_block_interval_secs: 6,
            layer2_threshold: 100_000_000_000_000, // $100M equivalent
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// METRICS
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BleepConnectMetrics {
    pub total_intents_submitted: u64,
    pub total_intents_executed: u64,
    pub total_intents_failed: u64,
    pub total_volume: u128,
    pub total_zk_proofs_generated: u64,
    pub total_batches_anchored: u64,
    pub total_layer2_verifications: u64,
    pub total_governance_proposals: u64,
}

// ─────────────────────────────────────────────────────────────────────────────
// BLEEP BLOCK COMMITMENT (embedded in BLEEP block headers)
// ─────────────────────────────────────────────────────────────────────────────

/// Included in every BLEEP block header to anchor cross-chain state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BleepConnectCommitment {
    /// Latest BLEEP Connect commitment chain block number
    pub bleep_connect_block_number: u64,
    /// Root hash of the commitment chain block
    pub bleep_connect_block_root: [u8; 32],
    /// Number of pending proofs awaiting batching
    pub pending_proofs: u32,
    pub embedded_at: u64,
}

// ─────────────────────────────────────────────────────────────────────────────
// CROSS-CHAIN TRANSACTION ROUTING RESULT
// ─────────────────────────────────────────────────────────────────────────────

/// Result of routing a BLEEP transaction through BLEEP Connect.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RoutingResult {
    /// Transaction was routed to BLEEP Connect as a cross-chain intent
    CrossChain { transfer_id: [u8; 32] },
    /// Transaction is a regular BLEEP transaction, not cross-chain
    NotCrossChain,
}

// ─────────────────────────────────────────────────────────────────────────────
// CANONICAL ASSET HELPERS
// ─────────────────────────────────────────────────────────────────────────────

/// Native-asset canonical identifiers used by the ledger. Operators may
/// register additional representations; the native symbol is the
/// protocol convention for chain-native assets.
pub fn native_symbol(chain: ChainId) -> Option<&'static str> {
    Some(match chain {
        ChainId::BLEEP => "BLEEP",
        ChainId::Ethereum => "ETH",
        ChainId::Bitcoin => "BTC",
        ChainId::Solana => "SOL",
        ChainId::Polygon => "POL",
        ChainId::Arbitrum => "ETH",
        ChainId::Optimism => "ETH",
        ChainId::Base => "ETH",
        ChainId::Avalanche => "AVAX",
        ChainId::BSC => "BNB",
        ChainId::Cosmos => "ATOM",
        ChainId::Near => "NEAR",
        ChainId::Polkadot => "DOT",
        ChainId::ZkSync => "ETH",
        ChainId::StarkNet => "ETH",
        ChainId::Filecoin => "FIL",
        ChainId::Celestia => "TIA",
        ChainId::Sui => "SUI",
        ChainId::Aptos => "APT",
        ChainId::Custom(_) => return None,
    })
}

/// Map a legacy `AssetId` to its canonical asset identifier.
pub fn canonical_asset_id_for(asset: &AssetId) -> String {
    if let Some(contract) = &asset.contract_address {
        return contract.clone();
    }
    if let Some(token_id) = &asset.token_id {
        return format!("{}:{}", asset.chain, token_id);
    }
    native_symbol(asset.chain)
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("{:?}", asset.chain))
}

/// Default canonical asset registry: BLEEP (LockAndMint from BLEEP,
/// 18→18) and ETH on Ethereum-family chains.
fn default_asset_registry() -> AssetRegistry {
    let mut reg = AssetRegistry::new();
    reg.register(CanonicalAsset {
        canonical_id: "BLEEP".into(),
        symbol: "BLEEP".into(),
        backing: BackingModel::LockAndMint,
        origin_chain: ChainId::BLEEP,
        representations: vec![
            AssetRepresentation {
                chain: ChainId::BLEEP,
                contract_address: None,
                decimals: 18,
            },
            AssetRepresentation {
                chain: ChainId::Ethereum,
                contract_address: None,
                decimals: 18,
            },
        ],
    })
    .expect("default BLEEP asset definition is valid");
    reg.register(CanonicalAsset {
        canonical_id: "ETH".into(),
        symbol: "ETH".into(),
        backing: BackingModel::LockAndMint,
        origin_chain: ChainId::Ethereum,
        representations: [
            ChainId::Ethereum,
            ChainId::Polygon,
            ChainId::Arbitrum,
            ChainId::Optimism,
            ChainId::Base,
            ChainId::BSC,
        ]
        .iter()
        .map(|c| AssetRepresentation {
            chain: *c,
            contract_address: None,
            decimals: 18,
        })
        .collect(),
    })
    .expect("default ETH asset definition is valid");
    reg
}

// ─────────────────────────────────────────────────────────────────────────────
// ORCHESTRATOR
// ─────────────────────────────────────────────────────────────────────────────

pub struct BleepConnectOrchestrator {
    pub config: BleepConnectConfig,
    pub layer4: Arc<Layer4Instant>,
    pub layer3: Arc<Layer3ZKProof>,
    pub layer2: Option<Arc<Layer2FullNode>>,
    pub layer1: Arc<Layer1Social>,
    pub commitment_chain: Arc<CommitmentChain>,
    pub adapters: Arc<AdapterRegistry>,
    // ── Full-protocol engines (§2–§7, §10–§13) ─────────────────────────
    /// Generalized messaging engine (persistent, §3/§9).
    pub messages: Arc<MessageEngine>,
    /// Per-chain verification dispatch (§5).
    pub verification: Arc<VerificationEngine>,
    /// Settlement ledger + reconciliation (§7).
    pub assets: Arc<AssetLedger>,
    /// Relayer registry with bonds/disputes (§6).
    pub relayers: Arc<RelayerRegistry>,
    /// Timelocked governance with audit log (§12).
    pub governance: Arc<Governance>,
    /// Security event monitor (§10/§13).
    pub monitor: Arc<SecurityMonitor>,
    /// Message signature verifier (register signer keys here).
    pub message_auth: Arc<DefaultMessageAuthVerifier>,
    metrics: Arc<RwLock<BleepConnectMetrics>>,
    /// Applied protocol fee (governance `SetProtocolFeeBps`).
    protocol_fee_bps: RwLock<u32>,
    /// Governance-applied finality overrides (chain → confirmations).
    finality_overrides: RwLock<HashMap<ChainId, u32>>,
}

impl BleepConnectOrchestrator {
    /// Create and initialize the BLEEP Connect orchestrator.
    ///
    /// In production, `validator_keypair` should be loaded from a secure keystore
    /// (e.g., HSM, encrypted file, or environment-based secret manager).
    pub async fn new(
        config: BleepConnectConfig,
        validator_keypair: ClassicalKeyPair,
    ) -> BleepConnectResult<Self> {
        Self::new_with_escrow_verifier(config, validator_keypair, None).await
    }

    /// Create the orchestrator with an optional source-chain escrow verifier.
    ///
    /// Without a verifier, Layer 4 rejects all transfer submissions.
    pub async fn new_with_escrow_verifier(
        config: BleepConnectConfig,
        validator_keypair: ClassicalKeyPair,
        escrow_verifier: Option<Arc<dyn EscrowVerifier>>,
    ) -> BleepConnectResult<Self> {
        Self::new_inner(config, validator_keypair, escrow_verifier, None, None).await
    }

    /// Extended constructor: explicit persistent store and message
    /// authenticator (tests/devnets may inject `InMemoryConnectStore`).
    pub async fn new_with_store(
        config: BleepConnectConfig,
        validator_keypair: ClassicalKeyPair,
        escrow_verifier: Option<Arc<dyn EscrowVerifier>>,
        store: Arc<dyn ConnectStore>,
        message_auth: Arc<DefaultMessageAuthVerifier>,
    ) -> BleepConnectResult<Self> {
        Self::new_inner(
            config,
            validator_keypair,
            escrow_verifier,
            Some(store),
            Some(message_auth),
        )
        .await
    }

    async fn new_inner(
        config: BleepConnectConfig,
        validator_keypair: ClassicalKeyPair,
        escrow_verifier: Option<Arc<dyn EscrowVerifier>>,
        store_override: Option<Arc<dyn ConnectStore>>,
        auth_override: Option<Arc<DefaultMessageAuthVerifier>>,
    ) -> BleepConnectResult<Self> {
        std::fs::create_dir_all(&config.data_directory)
            .map_err(|e| BleepConnectError::DatabaseError(e.to_string()))?;

        let chain_path = config.data_directory.join("commitment_chain");
        let validator_pk = validator_keypair.public_key_bytes();
        let initial_validators = vec![Validator::new(validator_pk, 1_000_000_000)];

        let commitment_chain = Arc::new(CommitmentChain::new(
            &chain_path,
            validator_keypair,
            initial_validators,
        )?);

        let layer4 = Arc::new(Layer4Instant::new_with_escrow_verifier(
            commitment_chain.clone(),
            escrow_verifier,
        ));
        let layer3 = Arc::new(Layer3ZKProof::new(commitment_chain.clone())?);
        let layer2 = if config.enable_layer2 {
            Some(Arc::new(Layer2FullNode::new(commitment_chain.clone())))
        } else {
            None
        };
        let layer1 = Arc::new(Layer1Social::new(commitment_chain.clone()));
        let adapters = Arc::new(AdapterRegistry::new());

        // ── Persistent engines ─────────────────────────────────────────
        // Default: RocksDB under the data directory with sync writes.
        // Storage failures abort startup (§19.9) — never silently fall
        // back to volatile state in "production" configuration.
        let store: Arc<dyn ConnectStore> = match store_override {
            Some(s) => s,
            None => Arc::new(RocksDbConnectStore::open(
                &config.data_directory.join("connect_store"),
            )?),
        };
        let message_auth =
            auth_override.unwrap_or_else(|| Arc::new(DefaultMessageAuthVerifier::new()));

        let monitor = Arc::new(SecurityMonitor::with_store(store.clone()));
        let messages = Arc::new(MessageEngine::new(
            store.clone(),
            message_auth.clone() as Arc<dyn MessageAuthVerifier>,
        ));
        let verification = Arc::new(VerificationEngine::with_defaults(monitor.clone()));
        let assets = Arc::new(
            AssetLedger::new(store.clone(), default_asset_registry()).with_monitor(monitor.clone()),
        );
        assets.load_persisted()?;
        let relayers = Arc::new(RelayerRegistry::new(store.clone()));
        relayers.load_persisted()?;
        let governance = Arc::new(Governance::new(store.clone()).with_monitor(monitor.clone()));
        governance.load_persisted()?;

        info!(
            "BleepConnectOrchestrator initialized for {:?}: L4={} L3={} L2={} L1={}",
            config.chain_id,
            config.enable_layer4,
            config.enable_layer3,
            config.enable_layer2,
            config.enable_layer1,
        );

        Ok(Self {
            config,
            layer4,
            layer3,
            layer2,
            layer1,
            commitment_chain,
            adapters,
            messages,
            verification,
            assets,
            relayers,
            governance,
            monitor,
            message_auth,
            metrics: Arc::new(RwLock::new(BleepConnectMetrics::default())),
            protocol_fee_bps: RwLock::new(10),
            finality_overrides: RwLock::new(HashMap::new()),
        })
    }

    /// Start all background service tasks.  Call this after `new()`.
    pub async fn start(self: &Arc<Self>) {
        info!("Starting BLEEP Connect background services");

        // Layer 4: auction sweeper + timeout enforcer
        if self.config.enable_layer4 {
            let l4 = self.layer4.clone();
            tokio::spawn(async move { l4.run_auction_sweeper().await });
        }

        // Layer 3: batch flush loop
        if self.config.enable_layer3 {
            let l3 = self.layer3.clone();
            tokio::spawn(async move { l3.run_batch_loop().await });
        }

        // Generalized message expiry sweeper (§9).
        {
            let messages = self.messages.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                    let now = now();
                    if let Err(e) = messages.expire_sweep(now) {
                        warn!("message expiry sweep failed: {e}");
                    }
                }
            });
        }

        // Commitment chain block producer
        let cc = self.commitment_chain.clone();
        let interval = self.config.commitment_chain_block_interval_secs;
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(interval)).await;
                match cc.produce_block().await {
                    Ok(block) => info!("Commitment block #{} produced", block.block_number),
                    Err(BleepConnectError::InternalError(msg))
                        if msg.contains("No commitments") =>
                    {
                        // Normal: nothing to commit this interval
                    }
                    Err(e) => warn!("Block production error: {e}"),
                }
            }
        });

        info!("All BLEEP Connect background services started");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // PRIMARY API — INTENTS (Layer 4 instant transfers)
    // ─────────────────────────────────────────────────────────────────────────

    /// Submit a cross-chain transfer intent.  Returns the 32-byte transfer ID.
    ///
    /// Called from BLEEP's RPC handler for `bleep_crossChainTransfer`.
    /// On acceptance the escrow lock is recorded in the settlement
    /// ledger (best-effort accounting overlay: Layer-4 escrow
    /// verification is the authoritative gate).
    pub async fn submit_intent(&self, intent: InstantIntent) -> BleepConnectResult<[u8; 32]> {
        if self.is_paused().await {
            return Err(BleepConnectError::InternalError(
                "Protocol is paused by governance".into(),
            ));
        }

        let requires_l2 = intent.source_amount >= self.config.layer2_threshold;
        if requires_l2 && self.layer2.is_none() {
            return Err(BleepConnectError::InternalError(
                "Transfer exceeds L2 threshold but Layer 2 is not enabled".into(),
            ));
        }

        let asset_id = canonical_asset_id_for(&intent.source_asset);
        let (source_chain, source_amount, intent_ref) = (
            intent.source_chain,
            intent.source_amount,
            hex::encode(intent.calculate_id()),
        );
        let id = self.layer4.submit_intent(intent).await?;

        // Record the verified escrow lock in the ledger (§7). If the
        // asset is not registered in the canonical registry, log loudly
        // and continue — settlement accounting must not veto an
        // escrow-verified transfer, but the gap must be visible.
        match self
            .assets
            .to_canonical(&asset_id, source_chain, source_amount)
        {
            Ok(canonical) => {
                if let Err(e) = self
                    .assets
                    .record_lock(&asset_id, &intent_ref, canonical, now())
                {
                    warn!("ledger lock recording failed for {asset_id}: {e}");
                }
            }
            Err(e) => {
                warn!("ledger lock skipped for intent {intent_ref}: {e}");
            }
        }

        let mut m = self.metrics.write().await;
        m.total_intents_submitted += 1;

        info!("Intent submitted: {}", hex::encode(id));
        Ok(id)
    }

    /// Get the current status of a transfer by its ID.
    pub fn get_transfer_status(&self, id: [u8; 32]) -> Option<TransferStatus> {
        self.layer4.get_status(&id)
    }

    // ── Pending intent list for executor polling ──────────────────────────

    /// Return all intent IDs currently in the pool.
    ///
    /// Backed by the live `Layer4Instant` intent pool.  Used by
    /// `GET /rpc/connect/intents/pending` and the executor binary's poll loop.
    pub fn pending_intent_ids(&self) -> Vec<[u8; 32]> {
        self.layer4.intent_pool_ids()
    }

    /// Return a pending intent by its ID.  `None` if not found or already completed.
    pub fn get_pending_intent(&self, id: &[u8; 32]) -> Option<bleep_connect_types::InstantIntent> {
        self.layer4.get_intent(id)
    }

    // ── Sepolia relay helpers ─────────────────────────────────────────────

    /// Build an Ethereum Sepolia relay transaction for a submitted intent.
    ///
    /// Returns `Ok(None)` if the intent is not found or is not an Ethereum transfer.
    ///
    /// NOTE: this builds *calldata* for dry-run/inspection only. Real
    /// production execution goes through `EvmDestinationExecutor`
    /// (§8) via the executor node / message engine — never through a
    /// locally simulated relay presented as executed.
    pub fn build_sepolia_relay_tx(
        &self,
        intent_id: &[u8; 32],
    ) -> bleep_connect_types::BleepConnectResult<Option<bleep_connect_adapters::SepoliaRelayTx>>
    {
        use bleep_connect_types::ChainId;
        let intent = match self.layer4.get_intent(intent_id) {
            Some(intent) => intent,
            None => return Ok(None),
        };
        if intent.dest_chain != ChainId::Ethereum {
            return Ok(None);
        }
        let relay = bleep_connect_adapters::SepoliaRelay::new()?;
        Ok(Some(relay.build_relay_tx(&intent)?))
    }

    /// Submit an execution proof from an executor.
    ///
    /// Layer 4 runs the settlement gates (executor signature where a
    /// key is registered / required, amount + timeout checks, atomic
    /// single-winner state claim, atomic settlement nullifier) before
    /// this returns `Ok`. The ledger then records the destination mint,
    /// and a Layer-3 PQ attestation is generated asynchronously.
    ///
    /// Layer-3 input honesty: the attestation binds the intent, the
    /// *real* destination tx hash from the proof, delivered/minimum
    /// amounts, and the escrow tx hash. `source_state_root` is the
    /// escrow commitment root `sha256(domain ‖ escrow_tx_hash ‖
    /// intent_id)` — NOT a source-chain state root. Source-chain truth
    /// is established exclusively by the verification engine (§5);
    /// Layer-3 attestations never claim otherwise (see module docs in
    /// `bleep-connect-layer3-zkproof`). Callers needing a verified
    /// source root should run `verify_message_source` first and use the
    /// recorded checkpoint hash.
    pub async fn submit_execution_proof(
        &self,
        proof: bleep_connect_layer4_instant::ExecutionProof,
    ) -> BleepConnectResult<()> {
        let intent_id = proof.intent_id;
        // Capture fields needed for L3 proof construction + ledger before move.
        // Fetch the intent BEFORE settlement (records are retained, but
        // fetching first is robust regardless of pool policy).
        let intent_opt = self.layer4.get_intent(&intent_id);
        let dest_tx_hash_str = proof.dest_tx_hash.clone();
        let dest_amount = proof.dest_amount_delivered;
        let executor_sig = proof.executor_signature.clone();
        let completed_at = proof.completed_at;

        self.layer4.submit_execution_proof(proof).await?;

        // Ledger: record the destination mint against locked escrow (§7).
        if let Some(intent) = &intent_opt {
            let asset_id = canonical_asset_id_for(&intent.source_asset);
            let intent_ref = hex::encode(intent.calculate_id());
            match self
                .assets
                .to_canonical(&asset_id, intent.dest_chain, dest_amount)
            {
                Ok(canonical) => {
                    if let Err(e) =
                        self.assets
                            .record_mint(&asset_id, &intent_ref, canonical, now())
                    {
                        warn!("ledger mint recording failed for {asset_id}: {e}");
                    }
                }
                Err(e) => warn!("ledger mint skipped for intent {intent_ref}: {e}"),
            }
        }

        // Trigger Layer 3 proof generation asynchronously.
        if self.config.enable_layer3 {
            let l3 = self.layer3.clone();
            tokio::spawn(async move {
                let (min_dest, escrow_hash_str) = intent_opt
                    .as_ref()
                    .map(|i| (i.min_dest_amount, i.escrow_tx_hash.clone()))
                    .unwrap_or((0, String::new()));

                // Escrow commitment root (documented above — not a
                // source-chain state root).
                let source_root = {
                    let mut data = Vec::with_capacity(64 + escrow_hash_str.len());
                    data.extend_from_slice(b"BLEEP-CONNECT-ESCROW-ROOT-V1:");
                    data.extend_from_slice(escrow_hash_str.as_bytes());
                    data.extend_from_slice(&intent_id);
                    bleep_connect_crypto::sha256(&data)
                };
                let escrow_preimage = {
                    let mut data = Vec::with_capacity(96);
                    data.extend_from_slice(b"BLEEP-CONNECT-L3-PREIMAGE-V1:");
                    data.extend_from_slice(&intent_id);
                    data.extend_from_slice(&dest_amount.to_be_bytes());
                    data.extend_from_slice(dest_tx_hash_str.as_bytes());
                    bleep_connect_crypto::sha256(&data)
                };
                let dest_tx_bytes = bleep_connect_crypto::sha256(dest_tx_hash_str.as_bytes());

                let input = ProofInput {
                    intent_id,
                    proof_type: bleep_connect_types::ProofType::ExecutionCompleted,
                    source_state_root: source_root,
                    dest_tx_hash: dest_tx_bytes,
                    min_dest_amount: min_dest,
                    dest_amount_delivered: dest_amount,
                    executor_bytes: executor_sig,
                    escrow_preimage,
                    executor_nonce: completed_at,
                };
                match l3.prove_transfer(input).await {
                    Ok(p) => info!("ZK proof generated: {}", hex::encode(p.proof_id)),
                    Err(e) => warn!(
                        "ZK proof generation failed for {}: {e}",
                        hex::encode(intent_id)
                    ),
                }
            });
        }

        let mut m = self.metrics.write().await;
        m.total_intents_executed += 1;
        Ok(())
    }

    /// Register an executor with the protocol.
    pub fn register_executor(&self, profile: ExecutorProfile) {
        self.layer4.register_executor(profile);
    }

    /// Start any background tasks not already launched in `new()`.
    /// Currently a no-op — the auction sweeper is spawned inside `new()`.
    pub async fn start_background_tasks(self: Arc<Self>) {
        // Auction sweeper is already running (spawned in BleepConnectOrchestrator::new).
        // This method is here for the node startup sequence.
    }

    // ─────────────────────────────────────────────────────────────────────────
    // GENERALIZED MESSAGING API (§3)
    // ─────────────────────────────────────────────────────────────────────────

    /// Register an SPHINCS+ public key for a message signer identity.
    pub fn register_message_signer(&self, signer: UniversalAddress, public_key: Vec<u8>) {
        self.message_auth.register_signer_key(signer, public_key);
    }

    /// Submit a generalized cross-chain message (authenticated +
    /// persisted). Afterwards the caller must run source verification
    /// (`verify_message_source`) before the message can be queued and
    /// executed — submission alone never implies source truth.
    pub async fn submit_message(&self, message: ConnectMessage) -> BleepConnectResult<[u8; 32]> {
        if self.is_paused().await {
            return Err(BleepConnectError::InternalError(
                "Protocol is paused by governance".into(),
            ));
        }
        let id = self.messages.submit(message, now())?;
        info!("Message submitted: {}", hex::encode(id));
        Ok(id)
    }

    /// Verify a message's source evidence (§5) and advance it to
    /// `Verified`. `proof` must be inclusion evidence against the
    /// message's source chain; header-chain continuity and finality
    /// depth are checked by the caller via `check_finality_depth` /
    /// `verification.verify_header_chain` before execution.
    pub async fn verify_message_source(
        &self,
        message_id: &[u8; 32],
        proof: &TxInclusionProof,
    ) -> BleepConnectResult<()> {
        let record = self
            .messages
            .get(message_id)
            .ok_or_else(|| BleepConnectError::InternalError("unknown message id".into()))?;
        self.verification
            .verify_tx_inclusion(record.message.source_chain, proof, now())?;
        self.messages.mark_verified(message_id, now())
    }

    /// Finality-depth check honouring governance overrides (§12).
    pub fn check_finality_depth(
        &self,
        chain: ChainId,
        block_number: u64,
        head_number: u64,
    ) -> BleepConnectResult<()> {
        if let Ok(overrides) = self.finality_overrides.try_read() {
            if let Some(required) = overrides.get(&chain) {
                let satisfied =
                    head_number >= block_number && head_number - block_number >= *required as u64;
                return if satisfied {
                    Ok(())
                } else {
                    Err(BleepConnectError::ProofVerificationFailed(format!(
                        "finality override for {chain:?} not met: need {required} confirmations"
                    )))
                };
            }
        }
        self.verification
            .verify_finality(chain, block_number, head_number, now())
    }

    /// Acknowledge an executed message from the destination side.
    pub async fn acknowledge_message(
        &self,
        message_id: &[u8; 32],
        ack: MessageAck,
    ) -> BleepConnectResult<()> {
        self.messages.acknowledge(message_id, ack, now())
    }

    /// Sweep messages past their expiry (§9). Returns count expired.
    pub fn sweep_expired_messages(&self) -> BleepConnectResult<u64> {
        self.messages.expire_sweep(now())
    }

    /// Record ledger refunds for intents whose transfer status permits
    /// refund (`refund_authorized` — never for BidAccepted onwards,
    /// §9) and whose deadline has passed. Idempotent: the ledger's
    /// duplicate-settlement guard makes repeat calls safe no-ops.
    /// Returns the number of refunds newly recorded.
    pub fn sweep_intent_refunds(&self) -> BleepConnectResult<u64> {
        let now_ts = now();
        let mut recorded = 0u64;
        for id in self.layer4.intent_pool_ids() {
            let Some(intent) = self.layer4.get_intent(&id) else {
                continue;
            };
            let Some(status) = self.layer4.get_status(&id) else {
                continue;
            };
            if !bleep_connect_types::refund_authorized(&status, intent.expires_at, now_ts) {
                continue;
            }
            let asset_id = canonical_asset_id_for(&intent.source_asset);
            let intent_ref = hex::encode(intent.calculate_id());
            match self
                .assets
                .to_canonical(&asset_id, intent.source_chain, intent.source_amount)
            {
                Ok(canonical) => {
                    match self
                        .assets
                        .record_refund(&asset_id, &intent_ref, canonical, now_ts)
                    {
                        Ok(()) => recorded += 1,
                        Err(BleepConnectError::ReplayDetected(_)) => {
                            // Already recorded by an earlier sweep.
                        }
                        Err(e) => warn!("refund recording failed for {intent_ref}: {e}"),
                    }
                }
                Err(e) => warn!("refund skipped for intent {intent_ref}: {e}"),
            }
        }
        Ok(recorded)
    }

    /// Current applied protocol fee (bps).
    pub async fn protocol_fee_bps(&self) -> u32 {
        *self.protocol_fee_bps.read().await
    }

    // ─────────────────────────────────────────────────────────────────────────
    // GOVERNANCE API (§12)
    // ─────────────────────────────────────────────────────────────────────────

    /// Add a governance member with voting weight.
    pub fn governance_add_member(&self, member: &str, weight: u64) -> BleepConnectResult<()> {
        self.governance.add_member(member, weight)
    }

    /// Add an emergency-council member (pause fast path only).
    pub fn governance_add_emergency_member(&self, member: &str) -> BleepConnectResult<()> {
        self.governance.add_emergency_member(member)
    }

    /// Create a governance proposal (timelock starts now).
    pub fn governance_propose(
        &self,
        title: &str,
        description: &str,
        action: GovernanceAction,
        proposer: &str,
    ) -> BleepConnectResult<[u8; 32]> {
        let id = self
            .governance
            .propose(title, description, action, proposer, now())?;
        Ok(id)
    }

    /// Vote on a proposal.
    pub fn governance_vote(
        &self,
        id: &[u8; 32],
        voter: &str,
        support: bool,
    ) -> BleepConnectResult<()> {
        self.governance.vote(id, voter, support, now())
    }

    /// Execute an approved, timelock-expired proposal and apply its
    /// effect to the live engines. Verifier replacements and asset
    /// registrations are recorded but require operator-supplied
    /// implementations/definitions (see `register_verifier` on the
    /// verification engine and `register_canonical_asset` below) —
    /// governance authorises; it does not conjure code.
    pub fn governance_execute(
        &self,
        id: &[u8; 32],
        executor: &str,
    ) -> BleepConnectResult<GovernanceAction> {
        let action = self.governance.execute(id, executor, now())?;
        self.apply_governance_action(&action, executor)?;
        Ok(action)
    }

    fn apply_governance_action(
        &self,
        action: &GovernanceAction,
        executor: &str,
    ) -> BleepConnectResult<()> {
        match action {
            GovernanceAction::SetProtocolFeeBps { fee_bps } => {
                if *fee_bps > 10_000 {
                    warn!("governance set absurd protocol fee {fee_bps} bps; ignoring");
                } else {
                    // Blocking write on a tokio RwLock from sync context:
                    // use try_write, retrying briefly is unnecessary in
                    // practice (contention is negligible at this site).
                    if let Ok(mut slot) = self.protocol_fee_bps.try_write() {
                        *slot = *fee_bps;
                    } else {
                        warn!("could not apply protocol fee update (lock contended)");
                    }
                }
            }
            GovernanceAction::SetMinRelayerBond { amount } => {
                self.relayers.set_min_bond(*amount)?;
            }
            GovernanceAction::SetChainFinality {
                chain,
                confirmations,
            } => {
                if let Ok(mut map) = self.finality_overrides.try_write() {
                    map.insert(*chain, *confirmations);
                }
            }
            GovernanceAction::RegisterVerifier { chain, fingerprint } => {
                warn!(
                    "verifier registration for {chain:?} (fingerprint {}) authorised by {executor}: \
                     operator must supply the implementation via VerificationEngine::register_verifier",
                    hex::encode(fingerprint)
                );
            }
            GovernanceAction::RegisterAsset { asset_id } => {
                warn!(
                    "asset registration for {asset_id} authorised by {executor}: \
                     operator must supply the CanonicalAsset definition via register_canonical_asset"
                );
            }
            GovernanceAction::PauseProtocol { .. } | GovernanceAction::ResumeProtocol => {
                // Pause state lives inside Governance itself.
            }
        }
        Ok(())
    }

    /// Register a canonical asset definition in the ledger registry.
    /// (Authorisation via governance is the operator's procedural duty;
    /// this API is the mechanical step.)
    pub fn register_canonical_asset(&self, asset: CanonicalAsset) -> BleepConnectResult<()> {
        // AssetLedger.registry is immutable after construction by
        // design; registrations go through the registry handle below.
        self.assets.register_asset(asset)
    }

    // ─────────────────────────────────────────────────────────────────────────
    // BLEEP CONSENSUS INTEGRATION
    // ─────────────────────────────────────────────────────────────────────────

    /// Build the BLEEP Connect commitment to embed in the next BLEEP block header.
    /// Call this from your block producer before sealing the block.
    pub fn build_block_commitment(&self) -> BleepConnectResult<Option<BleepConnectCommitment>> {
        match self.commitment_chain.get_latest_block()? {
            None => Ok(None),
            Some(block) => {
                let root = block.calculate_hash();
                Ok(Some(BleepConnectCommitment {
                    bleep_connect_block_number: block.block_number,
                    bleep_connect_block_root: root,
                    pending_proofs: 0, // updated by background task
                    embedded_at: now(),
                }))
            }
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // BLEEP MEMPOOL INTEGRATION
    // ─────────────────────────────────────────────────────────────────────────

    /// Route a BLEEP transaction that may be a cross-chain transfer.
    /// Call this from your transaction pool's `add_transaction` method.
    ///
    /// If `tx_is_cross_chain` is true, the bytes are decoded as an `InstantIntent`
    /// and routed to BLEEP Connect.  Otherwise, `NotCrossChain` is returned and the
    /// caller should handle it as a regular BLEEP transaction.
    pub async fn route_transaction(
        &self,
        tx_bytes: &[u8],
        is_cross_chain: bool,
    ) -> BleepConnectResult<RoutingResult> {
        if !is_cross_chain {
            return Ok(RoutingResult::NotCrossChain);
        }

        let intent: InstantIntent = bincode::serde::decode_from_slice::<InstantIntent, _>(
            tx_bytes,
            bincode::config::standard().with_limit::<{ 64 * 1024 * 1024 }>(),
        )
        .map(|(v, _)| v)
        .map_err(|e| BleepConnectError::SerializationError(e.to_string()))?;

        let id = self.submit_intent(intent).await?;
        Ok(RoutingResult::CrossChain { transfer_id: id })
    }

    // ─────────────────────────────────────────────────────────────────────────
    // EXPLORER (BleepScan, §13)
    // ─────────────────────────────────────────────────────────────────────────

    /// Build a BleepScan read view over live engine state (§13). All
    /// data derives from persisted protocol state — nothing synthetic.
    pub async fn blescan(&self) -> BleepScan<'_> {
        let intents: Vec<IntentView> = self
            .layer4
            .intent_pool_ids()
            .iter()
            .filter_map(|id| {
                let intent = self.layer4.get_intent(id)?;
                let status = self.layer4.get_status(id)?;
                Some(explorer::intent_view_from(
                    *id,
                    status,
                    intent.source_chain,
                    intent.dest_chain,
                    &canonical_asset_id_for(&intent.source_asset),
                    intent.source_amount,
                    &intent.recipient.to_string(),
                    intent.expires_at,
                ))
            })
            .collect();
        let scan = BleepScan::new(&self.messages, &self.assets, &self.relayers, &self.monitor)
            .with_runtime_flags(
                self.governance.is_paused() || self.layer1.is_paused().await,
                self.verification.supported_chains(),
                self.verification.verifiable_chains(),
            );
        scan.set_intents(intents);
        scan
    }

    /// Supply-chain reconciliation snapshot (§7.5) for dashboards/alerts.
    pub fn reconcile_assets(&self) -> Vec<ReconciliationReport> {
        self.assets.reconcile(now())
    }

    // ─────────────────────────────────────────────────────────────────────────
    // GOVERNANCE API (Layer-1 social, legacy)
    // ─────────────────────────────────────────────────────────────────────────

    pub async fn register_voter(&self, voter: RegisteredVoter) {
        self.layer1.register_voter(voter).await;
    }

    // ─────────────────────────────────────────────────────────────────────────
    // METRICS
    // ─────────────────────────────────────────────────────────────────────────

    pub async fn metrics(&self) -> BleepConnectMetrics {
        self.metrics.read().await.clone()
    }

    /// Check if the protocol is paused by governance (Layer-1 social
    /// consensus pause OR the §12 governance pause).
    pub async fn is_paused(&self) -> bool {
        self.layer1.is_paused().await || self.governance.is_paused()
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

// ─────────────────────────────────────────────────────────────────────────────
// INTEGRATION HELPERS FOR BLEEP
// ─────────────────────────────────────────────────────────────────────────────

/// Convenience builder for creating an orchestrator with sensible defaults.
pub struct BleepConnectBuilder {
    config: BleepConnectConfig,
    escrow_verifier: Option<Arc<dyn EscrowVerifier>>,
    store: Option<Arc<dyn ConnectStore>>,
    message_auth: Option<Arc<DefaultMessageAuthVerifier>>,
}

impl BleepConnectBuilder {
    pub fn new() -> Self {
        Self {
            config: BleepConnectConfig::default(),
            escrow_verifier: None,
            store: None,
            message_auth: None,
        }
    }

    /// Create builder with a custom config.
    pub fn with_config(config: BleepConnectConfig) -> Self {
        Self {
            config,
            escrow_verifier: None,
            store: None,
            message_auth: None,
        }
    }

    pub fn data_directory(mut self, path: PathBuf) -> Self {
        self.config.data_directory = path;
        self
    }

    pub fn layer2_threshold(mut self, threshold: u128) -> Self {
        self.config.layer2_threshold = threshold;
        self
    }

    pub fn block_interval(mut self, secs: u64) -> Self {
        self.config.commitment_chain_block_interval_secs = secs;
        self
    }

    /// Inject a custom persistent store (tests/devnets/in-memory).
    pub fn with_store(mut self, store: Arc<dyn ConnectStore>) -> Self {
        self.store = Some(store);
        self
    }

    /// Inject a custom message authenticator.
    pub fn with_message_auth(mut self, auth: Arc<DefaultMessageAuthVerifier>) -> Self {
        self.message_auth = Some(auth);
        self
    }

    pub async fn build(
        self,
        keypair: ClassicalKeyPair,
    ) -> BleepConnectResult<Arc<BleepConnectOrchestrator>> {
        let orchestrator = BleepConnectOrchestrator::new_inner(
            self.config,
            keypair,
            self.escrow_verifier,
            self.store,
            self.message_auth,
        )
        .await?;
        Ok(Arc::new(orchestrator))
    }
}

impl Default for BleepConnectBuilder {
    fn default() -> Self {
        Self::new()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// TESTS
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use bleep_connect_types::{AssetId, ChainId, UniversalAddress};
    use tempfile::tempdir;

    struct TestEscrowVerifier;

    #[async_trait]
    impl EscrowVerifier for TestEscrowVerifier {
        async fn verify_escrow(&self, intent: &InstantIntent) -> Result<VerifiedEscrow, String> {
            if intent.escrow_tx_hash != "0xescrow" || intent.escrow_proof != [0xA5, 0x5A] {
                return Err("unrecognized escrow fixture".into());
            }
            Ok(VerifiedEscrow {
                amount: intent.source_amount,
                recipient: intent.recipient.address.clone(),
            })
        }
    }

    async fn make_orchestrator_with_verifier(
        escrow_verifier: Option<Arc<dyn EscrowVerifier>>,
    ) -> Arc<BleepConnectOrchestrator> {
        let dir = tempdir().unwrap();
        let kp = ClassicalKeyPair::generate();
        let config = BleepConnectConfig {
            data_directory: dir.path().to_path_buf(),
            commitment_chain_block_interval_secs: 999, // Don't auto-produce in tests
            ..BleepConnectConfig::default()
        };

        Arc::new(
            BleepConnectOrchestrator::new_with_escrow_verifier(config, kp, escrow_verifier)
                .await
                .unwrap(),
        )
    }

    async fn make_orchestrator() -> Arc<BleepConnectOrchestrator> {
        make_orchestrator_with_verifier(Some(Arc::new(TestEscrowVerifier))).await
    }

    fn make_intent() -> InstantIntent {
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
            sender: UniversalAddress::new(ChainId::BLEEP, "bleep1test".into()),
            recipient: UniversalAddress::ethereum("0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"),
            max_solver_reward_bps: 50,
            slippage_tolerance_bps: 100,
            nonce: 1,
            signature: vec![1],
            escrow_tx_hash: "0xescrow".into(),
            escrow_proof: vec![0xA5, 0x5A],
        }
    }

    #[tokio::test]
    async fn test_submit_and_track() {
        let orc = make_orchestrator().await;
        let intent = make_intent();
        let id = orc.submit_intent(intent).await.unwrap();
        let status = orc.get_transfer_status(id);
        assert!(matches!(status, Some(TransferStatus::AuctionOpen { .. })));
    }

    #[tokio::test]
    async fn test_submit_without_escrow_verifier_fails_closed() {
        let orc = make_orchestrator_with_verifier(None).await;
        assert!(orc.submit_intent(make_intent()).await.is_err());
        assert!(orc.pending_intent_ids().is_empty());
    }

    #[tokio::test]
    async fn test_governance_pause() {
        let orc = make_orchestrator().await;
        assert!(!orc.is_paused().await);

        // Manually pause via emergency controller
        orc.layer1.pause("test".into()).await;
        assert!(orc.is_paused().await);

        // Submitting an intent while paused must fail
        let err = orc.submit_intent(make_intent()).await;
        assert!(err.is_err());

        orc.layer1.resume().await;
        assert!(!orc.is_paused().await);
    }

    #[tokio::test]
    async fn test_block_commitment_integration() {
        let orc = make_orchestrator().await;

        // No blocks yet
        let commitment = orc.build_block_commitment().unwrap();
        assert!(commitment.is_none());

        // Submit an intent to create a commitment in the chain
        orc.submit_intent(make_intent()).await.unwrap();
        orc.commitment_chain.produce_block().await.unwrap();

        let commitment = orc.build_block_commitment().unwrap();
        assert!(commitment.is_some());
        let c = commitment.unwrap();
        assert_eq!(c.bleep_connect_block_number, 1);
        assert_ne!(c.bleep_connect_block_root, [0u8; 32]);
    }

    #[tokio::test]
    async fn test_builder() {
        let dir = tempdir().unwrap();
        let kp = ClassicalKeyPair::generate();
        let orc = BleepConnectBuilder::new()
            .data_directory(dir.path().to_path_buf())
            .block_interval(999)
            .build(kp)
            .await
            .unwrap();

        let metrics = orc.metrics().await;
        assert_eq!(metrics.total_intents_submitted, 0);
    }

    // ── New full-protocol engine tests ───────────────────────────────────

    #[tokio::test]
    async fn test_section12_governance_pause_blocks_submission() {
        let orc = make_orchestrator().await;
        orc.governance_add_member("alice", 1).unwrap();
        orc.governance_add_emergency_member("warden").unwrap();

        let id = orc
            .governance_propose(
                "pause",
                "incident response",
                GovernanceAction::PauseProtocol {
                    reason: "test".into(),
                },
                "alice",
            )
            .unwrap();
        orc.governance_execute(&id, "warden").unwrap();
        assert!(orc.is_paused().await);
        assert!(orc.submit_intent(make_intent()).await.is_err());

        // Audit log recorded the pause.
        let audit = orc.governance.audit_log();
        assert!(audit.iter().any(|e| e.event == "proposal_executed"));
    }

    #[tokio::test]
    async fn test_section12_fee_change_applies_after_timelock() {
        let orc = make_orchestrator().await;
        orc.governance.set_timelock_secs(0); // test-only fast-forward
        orc.governance_add_member("alice", 1).unwrap();
        orc.governance_add_member("bob", 1).unwrap();
        orc.governance_add_member("carol", 1).unwrap();

        assert_eq!(orc.protocol_fee_bps().await, 10);
        let id = orc
            .governance_propose(
                "fee",
                "raise fee",
                GovernanceAction::SetProtocolFeeBps { fee_bps: 25 },
                "alice",
            )
            .unwrap();
        orc.governance_vote(&id, "alice", true).unwrap();
        orc.governance_vote(&id, "bob", true).unwrap();
        let action = orc.governance_execute(&id, "alice").unwrap();
        assert_eq!(action, GovernanceAction::SetProtocolFeeBps { fee_bps: 25 });
        assert_eq!(orc.protocol_fee_bps().await, 25);
    }

    #[tokio::test]
    async fn test_generalized_message_flow_and_pause_gate() {
        use bleep_connect_types::{MessageAuth, SignatureAlgorithm};
        let orc = make_orchestrator().await;

        let kp = ClassicalKeyPair::generate();
        let sender = UniversalAddress::new(ChainId::BLEEP, "bleep1alice".into());
        orc.register_message_signer(sender.clone(), kp.public_key_bytes());

        let mut msg = ConnectMessage {
            protocol_version: bleep_connect_types::MESSAGE_PROTOCOL_VERSION,
            source_app: "bleep-vault".into(),
            dest_app: "fulfill".into(),
            source_chain: ChainId::BLEEP,
            dest_chain: ChainId::Ethereum,
            source_tx_ref: "0xsource".into(),
            sender: sender.clone(),
            recipient: UniversalAddress::ethereum("0x00000000000000000000000000000000000000aa"),
            payload: b"hello".to_vec(),
            nonce: 77,
            expires_at: now() + 3600,
            conditions: vec![],
            auth: None,
        };
        // canonical_bytes commits to the auth header, so attach it (empty
        // signature) before signing; the signature is excluded from the preimage.
        msg.auth = Some(MessageAuth {
            signer: sender,
            algorithm: SignatureAlgorithm::SphincsPlusShake256f,
            signature: vec![],
        });
        let sig = kp.sign(&msg.signing_bytes());
        msg.auth.as_mut().unwrap().signature = sig;

        let id = orc.submit_message(msg).await.unwrap();
        let record = orc.messages.get(&id).unwrap();
        assert_eq!(record.status.name(), "authenticated");

        // Replay of the same nonce is rejected (re-sign with same nonce).
        let mut replay = record.message.clone();
        replay.auth = Some(MessageAuth {
            signer: kp_signer(&replay),
            algorithm: SignatureAlgorithm::SphincsPlusShake256f,
            signature: kp.sign(&replay.signing_bytes()),
        });
        assert!(orc.submit_message(replay).await.is_err());
    }

    fn kp_signer(msg: &ConnectMessage) -> UniversalAddress {
        msg.sender.clone()
    }

    #[test]
    fn section7_default_registry_covers_bleep_and_eth() {
        let reg = default_asset_registry();
        assert!(reg.get("BLEEP").is_some());
        assert!(reg.get("ETH").is_some());
        assert_eq!(
            canonical_asset_id_for(&AssetId::native(ChainId::BLEEP)),
            "BLEEP"
        );
        assert_eq!(
            canonical_asset_id_for(&AssetId::native(ChainId::Ethereum)),
            "ETH"
        );
    }

    #[tokio::test]
    async fn test_blescan_reflects_live_state() {
        let orc = make_orchestrator().await;
        let dash0 = orc.blescan().await.dashboard(now());
        assert_eq!(dash0.total_messages, 0);
        assert!(dash0.verifiable_chains.contains(&"Ethereum".to_string()));

        orc.submit_intent(make_intent()).await.unwrap();
        let scan = orc.blescan().await;
        let intents = scan.list_intents(None, 10);
        assert_eq!(intents.items.len(), 1);
        assert_eq!(intents.items[0].asset_id, "BLEEP");
        // Ledger recorded the escrow lock.
        let reports = orc.reconcile_assets();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].locked_total, 1_000_000_000);
    }
}
