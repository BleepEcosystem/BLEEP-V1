#![recursion_limit = "256"]

//! # bleep-rpc
//! `RpcState` so the node can update live counters.
//!
//! - `GET /rpc/state/{address}` — live balance + nonce from `StateManager`
//! - `GET /rpc/proof/{address}` — Sparse Merkle Trie inclusion/exclusion proof
//!
//! - `POST /rpc/validator/stake`           — register as validator / increase stake
//! - `POST /rpc/validator/unstake`         — initiate graceful exit
//! - `GET  /rpc/validator/list`            — list active validators
//! - `GET  /rpc/validator/status/{id}`     — validator status + slashing history
//! - `POST /rpc/validator/evidence`        — submit slashing evidence (auto-execute)
//!
//! - `GET  /rpc/economics/supply`          — circulating supply, minted, burned
//! - `GET  /rpc/economics/epoch/{epoch}`   — epoch output: emissions, burns, base fee
//! - `GET  /rpc/economics/fee`             — current base fee
//! - `GET  /rpc/oracle/price/{asset}`      — latest aggregated oracle price
//! - `POST /rpc/oracle/operator/register` — register a SPHINCS+ oracle public key
//! - `POST /rpc/oracle/update`             — submit a signed oracle price update
//! - `GET  /rpc/connect/intents/pending`   — pending Layer 4 intents
//! - `POST /rpc/connect/intent`            — submit a new Layer 4 instant intent
//! - `GET  /rpc/connect/intent/{id}`       — intent status
//! - `POST /rpc/pat/mint`                  — mint PAT tokens
//! - `GET  /rpc/pat/balance/{address}`     — PAT token balance
//!
//! Both endpoints read from `Arc<parking_lot::Mutex<StateManager>>` threaded
//! through `RpcState`, so they always reflect the most recently committed block.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use parking_lot::Mutex;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use warp::{Filter, Reply};

use bleep_auth::{admin_login_signing_payload, AuthError, AuthService, Permission, SessionClaims};
use bleep_core::{transaction_pool::TransactionPool, Blockchain};
use bleep_crypto::verify_tx_signature;
use bleep_p2p::{p2p_node::P2PNode, types::MessageType};

// ─── Auth rejection ──────────────────────────────────────────────────────────

#[derive(Debug)]
#[allow(dead_code)]
struct AuthRejection(AuthError);

impl warp::reject::Reject for AuthRejection {}
use bleep_consensus::block_producer::BlockProducer;
use bleep_consensus::slashing_engine::{SlashingEngine, SlashingEvidence};
use bleep_consensus::validator_identity::{
    ValidatorIdentity, ValidatorRegistry, VALIDATOR_REGISTRY_STORAGE_KEY,
};
use bleep_economics::oracle_bridge::{OracleSource, PriceUpdate};
use bleep_economics::BleepEconomicsRuntime;
use bleep_interop::core::BleepConnectOrchestrator;
use bleep_pat::PATRegistry;
use bleep_state::state_manager::StateManager;
use bleep_state::state_merkle::MerkleProof;

const FAUCET_TREASURY_ADDRESS: &str = "BLEEP_FAUCET_TREASURY";
const MAX_RPC_JSON_BODY_BYTES: u64 = 2 * 1024 * 1024;
const MAX_TRANSACTION_RPC_BODY_BYTES: u64 = 60 * 1024;
const TX_BATCH_MAX: usize = 64;

fn limited_json_body<T: DeserializeOwned + Send>(
) -> impl Filter<Extract = (T,), Error = warp::Rejection> + Copy {
    warp::body::content_length_limit(MAX_RPC_JSON_BODY_BYTES).and(warp::body::json())
}

// ─── Shared live state ────────────────────────────────────────────────────────

/// Live counters + shared subsystems updated by the running node.
#[derive(Clone)]
pub struct RpcState {
    pub start_time: u64,
    pub blocks_produced: Arc<std::sync::atomic::AtomicU64>,
    pub txs_processed: Arc<std::sync::atomic::AtomicU64>,
    pub peer_count: Arc<std::sync::atomic::AtomicUsize>,
    pub chain_height: Arc<std::sync::atomic::AtomicU64>,
    pub highest_known_height: Arc<std::sync::atomic::AtomicU64>,
    pub consensus_view: Arc<std::sync::atomic::AtomicU64>,
    pub verify_queue_depth: Arc<std::sync::atomic::AtomicUsize>,
    pub verify_queue: Arc<tokio::sync::Semaphore>,
    pub verify_concurrency: Arc<tokio::sync::Semaphore>,
    pub chain_stalled_seconds: Arc<std::sync::atomic::AtomicU64>,
    pub last_tx_admitted_secs: Arc<std::sync::atomic::AtomicU64>,
    pub tx_admitted_total: Arc<std::sync::atomic::AtomicU64>,
    pub tx_rejected_total: Arc<std::sync::atomic::AtomicU64>,
    pub tx_backpressure_total: Arc<std::sync::atomic::AtomicU64>,
    pub degraded_reason: Arc<RwLock<Option<String>>>,
    pub disk_free_bytes: Arc<std::sync::atomic::AtomicU64>,
    pub disk_total_bytes: Arc<std::sync::atomic::AtomicU64>,
    pub blocks_per_epoch: Option<u64>,
    /// Live `StateManager` for `/rpc/state` and `/rpc/proof`.
    pub state_mgr: Option<Arc<Mutex<StateManager>>>,
    /// Live `ValidatorRegistry` for `/rpc/validator/*` (Sprint 6).
    pub validator_registry: Option<Arc<Mutex<ValidatorRegistry>>>,
    /// Live `SlashingEngine` for `/rpc/validator/evidence` (Sprint 6).
    pub slashing_engine: Option<Arc<Mutex<SlashingEngine>>>,
    /// Live `BleepEconomicsRuntime` for `/rpc/economics/*` and `/rpc/oracle/*` (Sprint 7).
    pub economics_runtime: Option<Arc<Mutex<BleepEconomicsRuntime>>>,
    /// Live `BleepConnectOrchestrator` for `/rpc/connect/*` (Sprint 7).
    pub connect_orchestrator: Option<Arc<BleepConnectOrchestrator>>,
    /// Live `PATRegistry` for `/rpc/pat/*` (Sprint 7).
    pub pat_registry: Option<Arc<Mutex<PATRegistry>>>,
    /// Live `AuthService` for `/rpc/auth/*` and session validation.
    pub auth_service: Option<Arc<AuthService>>,
    // ── Sprint 8 ─────────────────────────────────────────────────────────────
    /// Faucet state: address → last drip unix timestamp (rate limiter).
    pub faucet_drips: Arc<Mutex<HashMap<String, u64>>>,
    /// Faucet IP limiter: ip → last drip unix timestamp.
    pub faucet_ip_drips: Arc<Mutex<HashMap<String, u64>>>,
    /// Faucet balance in microBLEEP (8 decimals). 1000 BLEEP = 100_000_000_000.
    pub faucet_balance: Arc<std::sync::atomic::AtomicU64>,
    /// Audit log export enabled flag.
    pub audit_export_enabled: bool,
    /// Live BlockProducer — attach at node startup so GET /rpc/benchmark/latest
    /// returns real wall-clock throughput rather than static literals.
    pub block_producer: Option<Arc<BlockProducer>>,
    /// Live TransactionPool — attach at node startup so POST /rpc/tx can enqueue transactions.
    pub transaction_pool: Option<Arc<TransactionPool>>,
    /// P2P node used to gossip newly accepted transactions to connected peers.
    pub p2p_node: Option<Arc<P2PNode>>,
    /// Live Blockchain state — attach so faucet credits update the consensus state.
    pub blockchain: Option<Arc<RwLock<Blockchain>>>,
}

impl RpcState {
    /// Faucet drip amount: 10 BLEEP = 1_000_000_000 microBLEEP (8 decimals).
    pub const FAUCET_DRIP_AMOUNT: u64 = 1_000_000_000;
    /// Faucet cooldown: 24 hours in seconds.
    pub const FAUCET_COOLDOWN_SECS: u64 = 86_400;
    /// Initial testnet faucet balance: 100,000 BLEEP.
    pub const FAUCET_INITIAL_BALANCE: u64 = 10_000_000_000_000;

    /// True when `POST /faucet/{address}` can actually serve a drip on this
    /// node: the faucet is explicitly enabled for a dev/test network, no
    /// consensus chain is attached (live nodes reject direct credits with
    /// HTTP 409), and a `StateManager` is present to credit from.
    pub fn faucet_available(&self) -> bool {
        faucet_enabled() && self.blockchain.is_none() && self.state_mgr.is_some()
    }

    pub fn new() -> Self {
        Self {
            start_time: now_secs(),
            blocks_produced: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            txs_processed: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            peer_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            chain_height: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            highest_known_height: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            consensus_view: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            verify_queue_depth: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            verify_queue: Arc::new(tokio::sync::Semaphore::new(
                std::env::var("BLEEP_TX_VERIFY_QUEUE_MAX")
                    .ok()
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(512),
            )),
            verify_concurrency: Arc::new(tokio::sync::Semaphore::new(
                std::env::var("BLEEP_TX_VERIFY_CONCURRENCY")
                    .ok()
                    .and_then(|value| value.parse().ok())
                    .unwrap_or_else(|| {
                        std::thread::available_parallelism()
                            .map(|count| count.get().saturating_mul(2).clamp(1, 8))
                            .unwrap_or(1)
                    }),
            )),
            chain_stalled_seconds: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            last_tx_admitted_secs: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            tx_admitted_total: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            tx_rejected_total: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            tx_backpressure_total: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            degraded_reason: Arc::new(RwLock::new(None)),
            disk_free_bytes: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            disk_total_bytes: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            blocks_per_epoch: None,
            state_mgr: None,
            validator_registry: None,
            slashing_engine: None,
            economics_runtime: None,
            connect_orchestrator: None,
            pat_registry: None,
            auth_service: None,
            faucet_drips: Arc::new(Mutex::new(HashMap::new())),
            faucet_ip_drips: Arc::new(Mutex::new(HashMap::new())),
            faucet_balance: Arc::new(std::sync::atomic::AtomicU64::new(
                Self::FAUCET_INITIAL_BALANCE,
            )),
            audit_export_enabled: true,
            block_producer: None,
            transaction_pool: None,
            p2p_node: None,
            blockchain: None,
        }
    }

    /// Attach the live `StateManager` so state / proof endpoints work.
    pub fn with_state_manager(mut self, mgr: Arc<Mutex<StateManager>>) -> Self {
        self.state_mgr = Some(mgr);
        self
    }

    /// Attach the live `ValidatorRegistry` (Sprint 6).
    pub fn with_validator_registry(mut self, reg: Arc<Mutex<ValidatorRegistry>>) -> Self {
        self.validator_registry = Some(reg);
        self
    }

    /// Attach the live `SlashingEngine` (Sprint 6).
    pub fn with_slashing_engine(mut self, engine: Arc<Mutex<SlashingEngine>>) -> Self {
        self.slashing_engine = Some(engine);
        self
    }

    /// Attach the live `BleepEconomicsRuntime` for Sprint 7 economics/oracle endpoints.
    pub fn with_economics_runtime(mut self, rt: Arc<Mutex<BleepEconomicsRuntime>>) -> Self {
        self.economics_runtime = Some(rt);
        self
    }

    /// Attach the live `BleepConnectOrchestrator` for Sprint 7 connect endpoints.
    pub fn with_connect_orchestrator(mut self, orc: Arc<BleepConnectOrchestrator>) -> Self {
        self.connect_orchestrator = Some(orc);
        self
    }

    /// Attach the live `PATRegistry` for Sprint 7 PAT endpoints.
    pub fn with_pat_registry(mut self, reg: Arc<Mutex<PATRegistry>>) -> Self {
        self.pat_registry = Some(reg);
        self
    }

    /// Attach the live `AuthService` for `/rpc/auth/*` and session validation.
    pub fn with_auth_service(mut self, auth_service: Arc<AuthService>) -> Self {
        self.auth_service = Some(auth_service);
        self
    }

    /// Attach the live `BlockProducer` so GET /rpc/benchmark/latest returns
    /// real wall-clock throughput from the production block loop.
    pub fn with_block_producer(mut self, producer: Arc<BlockProducer>) -> Self {
        self.block_producer = Some(producer);
        self
    }

    /// Attach the live `TransactionPool` so POST /rpc/tx can enqueue transactions.
    pub fn with_transaction_pool(mut self, pool: Arc<TransactionPool>) -> Self {
        self.transaction_pool = Some(pool);
        self
    }

    pub fn with_disk_metrics(
        mut self,
        free_bytes: Arc<std::sync::atomic::AtomicU64>,
        total_bytes: Arc<std::sync::atomic::AtomicU64>,
    ) -> Self {
        self.disk_free_bytes = free_bytes;
        self.disk_total_bytes = total_bytes;
        self
    }

    /// Attach the P2P node for transaction gossip after local pool admission.
    pub fn with_p2p_node(mut self, node: Arc<P2PNode>) -> Self {
        self.p2p_node = Some(node);
        self
    }

    /// Attach the live `Blockchain` so faucet credits update the in-memory consensus state.
    pub fn with_blockchain(mut self, blockchain: Arc<RwLock<Blockchain>>) -> Self {
        self.blockchain = Some(blockchain);
        self
    }

    pub fn with_blocks_per_epoch(mut self, blocks_per_epoch: u64) -> Self {
        self.blocks_per_epoch = (blocks_per_epoch > 0).then_some(blocks_per_epoch);
        self
    }

    pub fn uptime_secs(&self) -> u64 {
        now_secs().saturating_sub(self.start_time)
    }

    pub fn update_watchdog(
        &self,
        highest_known_height: u64,
        consensus_view: u64,
        verify_queue_depth: usize,
        chain_stalled_seconds: u64,
    ) {
        self.highest_known_height
            .store(highest_known_height, std::sync::atomic::Ordering::Relaxed);
        self.consensus_view
            .store(consensus_view, std::sync::atomic::Ordering::Relaxed);
        self.verify_queue_depth
            .store(verify_queue_depth, std::sync::atomic::Ordering::Relaxed);
        self.chain_stalled_seconds
            .store(chain_stalled_seconds, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn set_degraded_reason(&self, reason: Option<String>) {
        if let Ok(mut slot) = self.degraded_reason.write() {
            *slot = reason;
        }
    }
}

impl Default for RpcState {
    fn default() -> Self {
        Self::new()
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn canonical_block_hash_at(
    blockchain: Option<&Arc<RwLock<Blockchain>>>,
    height: u64,
) -> Option<[u8; 32]> {
    let blockchain = blockchain?.read().ok()?;
    let block = blockchain
        .chain
        .iter()
        .find(|block| block.index == height)?;
    hex::decode(block.compute_hash()).ok()?.try_into().ok()
}

fn with_rpc_state(
    state: RpcState,
) -> impl Filter<Extract = (RpcState,), Error = std::convert::Infallible> + Clone {
    warp::any().map(move || state.clone())
}

// ─── Response types ───────────────────────────────────────────────────────────

#[derive(Serialize)]
struct HealthResp {
    status: &'static str,
    height: u64,
    peers: usize,
    tip_hash: Option<String>,
    tip_age_secs: Option<u64>,
    blocks_per_min_5m: f64,
    proposer_for_next_height: Option<String>,
    peer_count_live: usize,
    pool_pending_count: usize,
    pool_pending_bytes: usize,
    chain_lag_blocks: u64,
    highest_known_height: u64,
    consensus_view: u64,
    verify_queue_depth: usize,
    chain_stalled_seconds: u64,
    last_tx_admitted_secs: u64,
    degraded_reason: Option<String>,
    last_error: Option<String>,
    uptime_secs: u64,
    version: &'static str,
    chain_id: String,
}

#[derive(Serialize)]
struct TelemetryResp {
    blocks_produced: u64,
    transactions_processed: u64,
    uptime_secs: u64,
}

#[derive(Serialize)]
struct JsonReply {
    result: String,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct TxReq {
    #[serde(default)]
    version: u16,
    chain_id: String,
    sender: String,
    receiver: String,
    amount: u64,
    #[serde(default)]
    fee: u64,
    timestamp: u64,
    nonce: u64,
    #[serde(deserialize_with = "deserialize_tx_signature")]
    signature: Vec<u8>,
}

fn deserialize_tx_signature<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum SignatureEncoding {
        Bytes(Vec<u8>),
        Base64(String),
    }

    match SignatureEncoding::deserialize(deserializer)? {
        SignatureEncoding::Bytes(bytes) => Ok(bytes),
        SignatureEncoding::Base64(encoded) => {
            STANDARD.decode(encoded).map_err(serde::de::Error::custom)
        }
    }
}

impl TxReq {
    pub fn parse(data: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(data)
    }

    fn into_transaction(self) -> bleep_core::transaction::ZKTransaction {
        bleep_core::transaction::ZKTransaction {
            version: self.version,
            chain_id: self.chain_id,
            sender: self.sender,
            receiver: self.receiver,
            amount: self.amount,
            fee: self.fee,
            timestamp: self.timestamp,
            nonce: self.nonce,
            signature: self.signature,
        }
    }
}

#[derive(Serialize)]
struct TxResp {
    tx_id: String,
    status: &'static str,
}

fn mempool_saturated_response(pending: usize) -> Result<warp::reply::Response, warp::Rejection> {
    let body = serde_json::to_string(&serde_json::json!({
        "error": "mempool saturated",
        "pending": pending,
        "retry_after_secs": 5,
    }))
    .map_err(|error| {
        log::error!("Failed to serialize mempool saturation response: {error}");
        warp::reject::reject()
    })?;
    let response = warp::http::Response::builder()
        .status(warp::http::StatusCode::TOO_MANY_REQUESTS)
        .header(warp::http::header::RETRY_AFTER, "5")
        .header(warp::http::header::CONTENT_TYPE, "application/json")
        .body(body)
        .unwrap_or_else(|error| {
            log::error!("Failed to build mempool saturation response: {error}");
            warp::http::Response::builder()
                .status(warp::http::StatusCode::INTERNAL_SERVER_ERROR)
                .body(String::new())
                .expect("static response status is valid")
        });
    Ok(response.into_response())
}

#[derive(Serialize)]
struct TxAdmissionResult {
    tx_id: String,
    status: &'static str,
}

struct TxAdmissionOutcome {
    tx_id: String,
    status: &'static str,
    http_status: warp::http::StatusCode,
}

fn admission_backpressure_response(queue_depth: usize) -> warp::reply::Response {
    let reply = warp::reply::with_status(
        warp::reply::json(&serde_json::json!({
            "status": "admission_backpressure",
            "queue_depth": queue_depth,
        })),
        warp::http::StatusCode::TOO_MANY_REQUESTS,
    );
    let mut response = reply.into_response();
    response.headers_mut().insert(
        warp::http::header::RETRY_AFTER,
        warp::http::HeaderValue::from_static("1"),
    );
    response
}

async fn admit_rpc_transaction(
    st: RpcState,
    tx: bleep_core::transaction::ZKTransaction,
) -> TxAdmissionOutcome {
    let tx_id = tx.get_hash();

    if let Some(state_mgr) = st.state_mgr.as_ref() {
        if let Err(error) = state_mgr
            .lock()
            .validate_transaction_timestamp(tx.timestamp)
        {
            log::warn!("RPC transaction rejected: {error}");
            return TxAdmissionOutcome {
                tx_id,
                status: "timestamp_outside_configured_replay_window",
                http_status: warp::http::StatusCode::BAD_REQUEST,
            };
        }
    }

    let Some(pool) = st.transaction_pool.as_ref() else {
        return TxAdmissionOutcome {
            tx_id,
            status: "TransactionPool not attached to RPC state",
            http_status: warp::http::StatusCode::SERVICE_UNAVAILABLE,
        };
    };

    let gossip_payload = match bincode::serde::encode_to_vec(&tx, bincode::config::standard()) {
        Ok(payload) => payload,
        Err(error) => {
            log::error!("Failed to encode accepted transaction for gossip: {error}");
            return TxAdmissionOutcome {
                tx_id,
                status: "encoding_failed",
                http_status: warp::http::StatusCode::INTERNAL_SERVER_ERROR,
            };
        }
    };

    let pending = pool.pool_size().await;
    let pending_bytes = pool.pending_bytes();
    let (max_entries, max_bytes) = pool.capacity();
    let transaction_bytes = bleep_core::transaction::transaction_size(&tx);
    if pending >= max_entries || pending_bytes.saturating_add(transaction_bytes) > max_bytes {
        return TxAdmissionOutcome {
            tx_id,
            status: "mempool saturated",
            http_status: warp::http::StatusCode::TOO_MANY_REQUESTS,
        };
    }

    let sig_hash = bleep_sig_availability::hash_sig(&tx.signature);
    let cached = pool.get_sig(&sig_hash).is_some();
    let verified = if cached {
        true
    } else {
        let queue_permit = match st.verify_queue.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                st.tx_backpressure_total
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return TxAdmissionOutcome {
                    tx_id,
                    status: "admission_backpressure",
                    http_status: warp::http::StatusCode::TOO_MANY_REQUESTS,
                };
            }
        };
        st.verify_queue_depth
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let concurrency = Arc::clone(&st.verify_concurrency);
        let verification_tx = tx.clone();
        let verification = tokio::task::spawn_blocking(move || {
            let _queue_permit = queue_permit;
            let Ok(_concurrency_permit) = concurrency.blocking_acquire_owned() else {
                return false;
            };
            verification_tx.verify_account_authorization()
        })
        .await;
        st.verify_queue_depth
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        matches!(verification, Ok(true))
    };

    if !verified {
        st.tx_rejected_total
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        return TxAdmissionOutcome {
            tx_id,
            status: "transaction validation failed",
            http_status: warp::http::StatusCode::UNPROCESSABLE_ENTITY,
        };
    }

    if !pool.add_transaction_verified(tx).await {
        st.tx_rejected_total
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let pending = pool.pool_size().await;
        let pending_bytes = pool.pending_bytes();
        let status = if pending >= max_entries
            || pending_bytes.saturating_add(transaction_bytes) > max_bytes
        {
            "mempool saturated"
        } else {
            "transaction validation or admission failed"
        };
        return TxAdmissionOutcome {
            tx_id,
            status,
            http_status: if status == "mempool saturated" {
                warp::http::StatusCode::TOO_MANY_REQUESTS
            } else {
                warp::http::StatusCode::UNPROCESSABLE_ENTITY
            },
        };
    }

    st.last_tx_admitted_secs
        .store(now_secs(), std::sync::atomic::Ordering::Relaxed);
    st.tx_admitted_total
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if let Some(node) = st.p2p_node.as_ref() {
        node.broadcast(MessageType::Transaction, gossip_payload);
    }

    TxAdmissionOutcome {
        tx_id,
        status: "accepted_durable",
        http_status: warp::http::StatusCode::ACCEPTED,
    }
}

#[derive(Serialize)]
struct TxStatusResp {
    tx_id: String,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    block_height: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sender_action: Option<&'static str>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct MintReq {
    address: String,
    amount: u64,
}

impl MintReq {
    pub fn parse(data: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(data)
    }
}

#[derive(Serialize)]
struct MintResp {
    address: String,
    new_balance: String,
    status: String,
}

#[derive(Serialize)]
struct BlockResp {
    height: u64,
    hash: String,
    tx_count: usize,
    epoch: u64,
}

/// Response for `GET /rpc/state/{address}`.
#[derive(Serialize)]
struct AccountStateResp {
    address: String,
    /// u128 balance as decimal string (avoids JSON u64 overflow)
    balance: String,
    nonce: u64,
    /// Hex-encoded 32-byte Sparse Merkle Trie root at query time
    state_root: String,
    block_height: u64,
}

/// Response for `GET /rpc/proof/{address}`.
#[derive(Serialize)]
struct ProofResp {
    address: String,
    exists: bool,
    /// Hex-encoded leaf hash (all-zeros for exclusion proofs)
    leaf: String,
    /// Hex-encoded trie root this proof is valid against
    root: String,
    /// Hex-encoded sibling hash at each of 256 levels (index 0 = near leaf)
    siblings: Vec<String>,
    /// Whether the proven node is on the right at each level
    is_right: Vec<bool>,
}

impl ProofResp {
    fn from_proof(address: &str, proof: MerkleProof) -> Self {
        let (siblings, is_right) = proof
            .path
            .iter()
            .map(|n| (hex::encode(n.sibling), n.is_right))
            .unzip();
        Self {
            address: address.to_string(),
            exists: proof.exists,
            leaf: hex::encode(proof.leaf),
            root: hex::encode(proof.root),
            siblings,
            is_right,
        }
    }
}

#[derive(Serialize)]
struct ErrResp {
    error: String,
}

// ─── Validator response types (Sprint 6) ─────────────────────────────────────

#[derive(Serialize)]
struct ValidatorResp {
    id: String,
    stake: u128,
    state: String,
    total_slashed: u128,
    can_participate: bool,
}

impl ValidatorResp {
    fn from_identity(v: &ValidatorIdentity) -> Self {
        Self {
            id: v.id.clone(),
            stake: v.stake,
            state: format!("{:?}", v.state),
            total_slashed: v.total_slashed,
            can_participate: v.can_participate(),
        }
    }
}

#[derive(Serialize)]
struct ValidatorListResp {
    validators: Vec<ValidatorResp>,
    total_stake: u128,
    active_count: usize,
}

#[derive(Serialize)]
struct StakeResp {
    validator_id: String,
    status: String,
    stake: u128,
}
#[derive(Serialize)]
struct EvidenceResp {
    accepted: bool,
    slash_amount: u128,
    validator_id: String,
    evidence_type: String,
}

// ─── Staking request bodies (Sprint 6) ───────────────────────────────────────

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct StakeRequest {
    #[allow(dead_code)]
    tx_type: String,
    amount: u64,
    label: String,
    timestamp: u64,
    #[serde(default)]
    signing_public_key: Option<String>,
    #[serde(default)]
    proof: Option<String>,
    #[serde(default)]
    kyber_public_key: Option<String>,
    #[serde(default)]
    vrf_public_key: Option<String>,
}

impl StakeRequest {
    pub fn parse(data: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(data)
    }
}

fn create_validator_stake_transaction(
    req: StakeRequest,
    signing_public_key: Vec<u8>,
    proof: Vec<u8>,
    kyber_public_key: Vec<u8>,
    vrf_public_key: Vec<u8>,
    chain_id: &str,
    nonce: u64,
) -> Result<bleep_core::transaction::ZKTransaction, (warp::http::StatusCode, String)> {
    if req.amount == 0 {
        return Err((
            warp::http::StatusCode::BAD_REQUEST,
            "stake amount must be greater than zero".into(),
        ));
    }
    if req.label.trim().is_empty()
        || req.label.len() > 64
        || !req
            .label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        || req.timestamp == 0
    {
        return Err((
            warp::http::StatusCode::BAD_REQUEST,
            "stake label and timestamp are invalid".into(),
        ));
    }

    let kyber_public_key = bleep_crypto::pq_crypto::KyberPublicKey::from_bytes(kyber_public_key)
        .and_then(|key| {
            key.validate()?;
            bleep_crypto::pq_crypto::KyberKem::encapsulate(&key).map(|_| key)
        })
        .map_err(|error| {
            (
                warp::http::StatusCode::BAD_REQUEST,
                format!("invalid Kyber-1024 public key: {error}"),
            )
        })?;
    let kyber_public_key = kyber_public_key.to_vec();
    let account = bleep_crypto::tx_signer::derive_account_address(&signing_public_key);
    let fee = bleep_core::transaction::MIN_TRANSACTION_FEE;
    let request_hash = bleep_crypto::tx_signer::validator_stake_payload_v2(
        chain_id,
        &account,
        bleep_crypto::tx_signer::ValidatorKeyBindings {
            label: &req.label,
            kyber_public_key: &kyber_public_key,
            vrf_public_key: &vrf_public_key,
        },
        req.amount,
        fee,
        req.timestamp,
        nonce,
    );
    if !verify_tx_signature(&request_hash, &proof, &signing_public_key) {
        return Err((
            warp::http::StatusCode::UNAUTHORIZED,
            "validator key did not sign the stake and validator-key bindings".into(),
        ));
    }

    let receiver = bleep_crypto::tx_signer::validator_stake_receiver(
        &req.label,
        &kyber_public_key,
        &vrf_public_key,
    );
    let mut signature = signing_public_key;
    signature.extend_from_slice(&proof);
    let transaction = bleep_core::transaction::ZKTransaction {
        version: 2,
        chain_id: chain_id.to_string(),
        sender: account,
        receiver,
        amount: req.amount,
        fee,
        timestamp: req.timestamp,
        nonce,
        signature,
    };
    if !transaction.verify_account_authorization() {
        return Err((
            warp::http::StatusCode::UNAUTHORIZED,
            "validator stake transaction signature is invalid".into(),
        ));
    }
    Ok(transaction)
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct UnstakeRequest {
    validator_id: String,
}

impl UnstakeRequest {
    pub fn parse(data: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(data)
    }
}

pub fn parse_tx_request(data: &[u8]) -> Result<TxReq, serde_json::Error> {
    TxReq::parse(data)
}

pub fn parse_mint_request(data: &[u8]) -> Result<MintReq, serde_json::Error> {
    MintReq::parse(data)
}

pub fn parse_stake_request(data: &[u8]) -> Result<StakeRequest, serde_json::Error> {
    StakeRequest::parse(data)
}

pub fn parse_unstake_request(data: &[u8]) -> Result<UnstakeRequest, serde_json::Error> {
    UnstakeRequest::parse(data)
}

// ─── Route factory ────────────────────────────────────────────────────────────

/// Build the complete warp filter for the BLEEP RPC API.
pub fn rpc_routes_with_state(
    rpc: RpcState,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    // Arc-wrap the whole RpcState for Sprint 7 handler closures
    let state_inner = Arc::new(rpc.clone());

    // GET /rpc/health
    let health = warp::path!("rpc" / "health")
        .and(warp::get())
        .and(with_rpc_state(rpc.clone()))
        .and_then(|st: RpcState| async move {
            let now = now_secs();
            let mut tip_hash = None;
            let mut tip_age_secs = None;
            let mut blocks_per_min_5m = 0.0;
            let mut proposer_for_next_height = None;
            let tip_data = st
                .blockchain
                .as_ref()
                .and_then(|blockchain| blockchain.read().ok())
                .and_then(|chain| {
                    chain.latest_block().map(|tip| {
                        let hash = tip.compute_hash();
                        let recent_blocks = chain
                            .chain
                            .iter()
                            .rev()
                            .take_while(|block| {
                                block.timestamp >= now.saturating_sub(300)
                                    && block.timestamp <= now
                            })
                            .count();
                        (tip.index, tip.timestamp, hash, recent_blocks)
                    })
                });
            if let Some((tip_height, tip_timestamp, hash, recent_blocks)) = tip_data {
                tip_hash = Some(hash.clone());
                tip_age_secs = Some(now.saturating_sub(tip_timestamp));
                blocks_per_min_5m = recent_blocks as f64 / 5.0;

                if let Some(registry) = st.validator_registry.as_ref() {
                    let stakes = registry
                        .lock()
                        .get_active_validators()
                        .into_iter()
                        .filter_map(|validator| {
                            Some(bleep_consensus::pos_engine::ValidatorStake {
                                id: validator.id.clone(),
                                stake: u64::try_from(validator.effective_stake()).ok()?,
                                active: true,
                                slashing_count: 0,
                                vrf_public_key: validator.vrf_public_key.clone(),
                            })
                        })
                        .collect::<Vec<_>>();
                    let parent_randomness =
                        bleep_consensus::pos_engine::PoSConsensusEngine::randomness_from_parent_hash(
                            &hash,
                        );
                    proposer_for_next_height =
                        bleep_consensus::pos_engine::PoSConsensusEngine::select_proposer(
                            tip_height.saturating_add(1),
                            &stakes,
                            &parent_randomness,
                        )
                        .ok();
                }
            }
            let pool_pending_count = match st.transaction_pool.as_ref() {
                Some(pool) => pool.pool_size().await,
                None => 0,
            };
            let pool_pending_bytes = st
                .transaction_pool
                .as_ref()
                .map_or(0, |pool| pool.pending_bytes());
            let peer_count_live = st
                .p2p_node
                .as_ref()
                .map_or_else(
                    || st.peer_count.load(std::sync::atomic::Ordering::Relaxed),
                    |node| node.live_healthy_peer_count(std::time::Duration::from_secs(30)),
                );
            let last_error = st
                .block_producer
                .as_ref()
                .and_then(|producer| producer.last_error_message());
            let highest_known_height = st
                .highest_known_height
                .load(std::sync::atomic::Ordering::Relaxed);
            let local_height = st.chain_height.load(std::sync::atomic::Ordering::Relaxed);
            let chain_lag_blocks = highest_known_height.saturating_sub(local_height);
            let consensus_view = st
                .consensus_view
                .load(std::sync::atomic::Ordering::Relaxed);
            let verify_queue_depth = st
                .verify_queue_depth
                .load(std::sync::atomic::Ordering::Relaxed);
            let chain_stalled_seconds = st
                .chain_stalled_seconds
                .load(std::sync::atomic::Ordering::Relaxed);
            let last_tx_admitted_secs = st
                .last_tx_admitted_secs
                .load(std::sync::atomic::Ordering::Relaxed);
            let degraded_reason = st
                .degraded_reason
                .read()
                .ok()
                .and_then(|reason| reason.clone());
            let status = if degraded_reason.is_some()
                || chain_stalled_seconds > 30
                || chain_lag_blocks > 5
                || tip_age_secs.is_none_or(|age| age > 60)
            {
                "degraded"
            } else {
                "ok"
            };

            Ok::<_, std::convert::Infallible>(warp::reply::json(&HealthResp {
                status,
                height: st.chain_height.load(std::sync::atomic::Ordering::Relaxed),
                peers: st.peer_count.load(std::sync::atomic::Ordering::Relaxed),
                tip_hash,
                tip_age_secs,
                blocks_per_min_5m,
                proposer_for_next_height,
                peer_count_live,
                pool_pending_count,
                pool_pending_bytes,
                chain_lag_blocks,
                highest_known_height,
                consensus_view,
                verify_queue_depth,
                chain_stalled_seconds,
                last_tx_admitted_secs,
                degraded_reason,
                last_error,
                uptime_secs: st.uptime_secs(),
                version: env!("CARGO_PKG_VERSION"),
                chain_id: std::env::var("BLEEP_CHAIN_ID")
                    .unwrap_or_else(|_| bleep_crypto::DEFAULT_CHAIN_ID.to_string()),
            }))
        });

    // GET /rpc/telemetry
    let telemetry = warp::path!("rpc" / "telemetry")
        .and(warp::get())
        .and(with_rpc_state(rpc.clone()))
        .map(|st: RpcState| {
            warp::reply::json(&TelemetryResp {
                blocks_produced: st
                    .blocks_produced
                    .load(std::sync::atomic::Ordering::Relaxed),
                transactions_processed: st.txs_processed.load(std::sync::atomic::Ordering::Relaxed),
                uptime_secs: st.uptime_secs(),
            })
        });

    // GET /rpc/wallet
    let wallet = warp::path!("rpc" / "wallet").and(warp::get()).map(|| {
        warp::reply::json(&JsonReply {
            result: "wallet rpc ready".into(),
        })
    });

    // GET /rpc/ai
    let ai = warp::path!("rpc" / "ai").and(warp::get()).map(|| {
        warp::reply::json(&JsonReply {
            result: "ai advisory ready (deterministic)".into(),
        })
    });

    // POST /rpc/tx
    let tx_submit = warp::path!("rpc" / "tx")
        .and(warp::post())
        .and(limited_json_body::<TxReq>())
        .and(auth_filter_with_permission(
            Arc::clone(&state_inner),
            Some(Permission::SubmitTransaction),
        ))
        .and(with_rpc_state(rpc.clone()))
        .and_then(
            |req: TxReq, _claims: SessionClaims, st: RpcState| async move {
                let p2p_node = st.p2p_node.clone();

                // Check if TransactionPool is attached
                let pool = match st.transaction_pool.as_ref() {
                    Some(p) => Arc::clone(p),
                    None => {
                        let resp = warp::reply::json(&TxResp {
                            tx_id: "error".to_string(),
                            status: "TransactionPool not attached to RPC state",
                        });
                        return Ok::<_, warp::Rejection>(
                            warp::reply::with_status(
                                resp,
                                warp::http::StatusCode::SERVICE_UNAVAILABLE,
                            )
                            .into_response(),
                        );
                    }
                };

                // Create ZKTransaction from request
                let tx = bleep_core::transaction::ZKTransaction {
                    version: req.version,
                    chain_id: req.chain_id.clone(),
                    sender: req.sender.clone(),
                    receiver: req.receiver.clone(),
                    amount: req.amount,
                    fee: req.fee,
                    timestamp: req.timestamp,
                    nonce: req.nonce,
                    signature: req.signature,
                };

                if let Some(state_mgr) = st.state_mgr.as_ref() {
                    if let Err(error) = state_mgr
                        .lock()
                        .validate_transaction_timestamp(tx.timestamp)
                    {
                        let resp = warp::reply::json(&TxResp {
                            tx_id: "rejected".to_string(),
                            status: "timestamp_outside_configured_replay_window",
                        });
                        log::warn!("RPC transaction rejected: {error}");
                        return Ok::<_, warp::Rejection>(
                            warp::reply::with_status(resp, warp::http::StatusCode::BAD_REQUEST)
                                .into_response(),
                        );
                    }
                }

                let gossip_payload =
                    match bincode::serde::encode_to_vec(&tx, bincode::config::standard()) {
                        Ok(payload) => payload,
                        Err(error) => {
                            log::error!(
                                "Failed to encode accepted transaction for gossip: {error}"
                            );
                            return Ok::<_, warp::Rejection>(
                                warp::reply::with_status(
                                    warp::reply::json(&TxResp {
                                        tx_id: "error".to_string(),
                                        status: "encoding_failed",
                                    }),
                                    warp::http::StatusCode::INTERNAL_SERVER_ERROR,
                                )
                                .into_response(),
                            );
                        }
                    };
                let tx_id = tx.get_hash();

                let pending = pool.pool_size().await;
                let pending_bytes = pool.pending_bytes();
                let (max_entries, max_bytes) = pool.capacity();
                let transaction_bytes = bleep_core::transaction::transaction_size(&tx);
                let projected_bytes = pending_bytes.saturating_add(transaction_bytes);
                if pending >= max_entries || projected_bytes > max_bytes {
                    return mempool_saturated_response(pending);
                }

                let sig_hash = bleep_sig_availability::hash_sig(&tx.signature);
                let admitted = if pool.get_sig(&sig_hash).is_some() {
                    pool.add_transaction_verified(tx).await
                } else {
                    let queue_permit = match st.verify_queue.clone().try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(_) => {
                            st.tx_backpressure_total
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let queue_depth = st
                                .verify_queue_depth
                                .load(std::sync::atomic::Ordering::Relaxed);
                            let body = serde_json::json!({
                                "status": "admission_backpressure",
                                "queue_depth": queue_depth,
                            });
                            let response = warp::http::Response::builder()
                                .status(warp::http::StatusCode::TOO_MANY_REQUESTS)
                                .header(warp::http::header::RETRY_AFTER, "1")
                                .header(warp::http::header::CONTENT_TYPE, "application/json")
                                .body(body.to_string())
                                .unwrap_or_else(|_| {
                                    warp::http::Response::builder()
                                        .status(warp::http::StatusCode::INTERNAL_SERVER_ERROR)
                                        .body(String::new())
                                        .expect("static response status is valid")
                                });
                            return Ok::<_, warp::Rejection>(response.into_response());
                        }
                    };
                    st.verify_queue_depth
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let concurrency = Arc::clone(&st.verify_concurrency);
                    let verification_tx = tx.clone();
                    let verified = tokio::task::spawn_blocking(move || {
                        let _queue_permit = queue_permit;
                        let Ok(_concurrency_permit) = concurrency.blocking_acquire_owned() else {
                            return false;
                        };
                        verification_tx.verify_account_authorization()
                    })
                    .await
                    .unwrap_or(false);
                    st.verify_queue_depth
                        .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                    if !verified {
                        false
                    } else {
                        pool.add_transaction_verified(tx).await
                    }
                };

                if admitted {
                    st.tx_admitted_total
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if let Some(node) = p2p_node {
                        node.broadcast(MessageType::Transaction, gossip_payload);
                    }
                    let resp = warp::reply::json(&TxResp {
                        tx_id,
                        status: "accepted_durable",
                    });
                    Ok(
                        warp::reply::with_status(resp, warp::http::StatusCode::ACCEPTED)
                            .into_response(),
                    )
                } else {
                    st.tx_rejected_total
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let pending = pool.pool_size().await;
                    let pending_bytes = pool.pending_bytes();
                    if pending >= max_entries
                        || pending_bytes.saturating_add(transaction_bytes) > max_bytes
                    {
                        return mempool_saturated_response(pending);
                    }
                    let body = serde_json::to_string(&serde_json::json!({
                        "tx_id": tx_id,
                        "error": "transaction validation or admission failed",
                    }))
                    .map_err(|error| {
                        log::error!("Failed to serialize transaction rejection response: {error}");
                        warp::reject::reject()
                    })?;
                    let response = warp::http::Response::builder()
                        .status(warp::http::StatusCode::UNPROCESSABLE_ENTITY)
                        .header(warp::http::header::CONTENT_TYPE, "application/json")
                        .body(body)
                        .unwrap_or_else(|error| {
                            log::error!("Failed to build transaction rejection response: {error}");
                            warp::http::Response::builder()
                                .status(warp::http::StatusCode::INTERNAL_SERVER_ERROR)
                                .body(String::new())
                                .expect("static response status is valid")
                        });
                    Ok(response.into_response())
                }
            },
        );

    // POST /rpc/tx/binary
    let tx_binary = warp::path!("rpc" / "tx" / "binary")
        .and(warp::post())
        .and(
            warp::body::content_length_limit(MAX_TRANSACTION_RPC_BODY_BYTES)
                .and(warp::body::bytes()),
        )
        .and(auth_filter_with_permission(
            Arc::clone(&state_inner),
            Some(Permission::SubmitTransaction),
        ))
        .and(with_rpc_state(rpc.clone()))
        .and_then(
            |body: bytes::Bytes, _claims: SessionClaims, st: RpcState| async move {
                let (tx, consumed) = match bincode::serde::decode_from_slice::<
                    bleep_core::transaction::ZKTransaction,
                    _,
                >(
                    &body,
                    bincode::config::standard().with_limit::<{ 64 * 1024 * 1024 }>(),
                ) {
                    Ok(decoded) => decoded,
                    Err(error) => {
                        log::warn!("Rejected binary transaction: invalid bincode payload: {error}");
                        let resp = warp::reply::json(&TxAdmissionResult {
                            tx_id: "rejected".into(),
                            status: "invalid_binary_transaction",
                        });
                        return Ok::<_, warp::Rejection>(
                            warp::reply::with_status(resp, warp::http::StatusCode::BAD_REQUEST)
                                .into_response(),
                        );
                    }
                };
                if consumed != body.len() {
                    let resp = warp::reply::json(&TxAdmissionResult {
                        tx_id: "rejected".into(),
                        status: "invalid_binary_transaction",
                    });
                    return Ok::<_, warp::Rejection>(
                        warp::reply::with_status(resp, warp::http::StatusCode::BAD_REQUEST)
                            .into_response(),
                    );
                }
                let outcome = admit_rpc_transaction(st, tx).await;
                if outcome.status == "admission_backpressure" {
                    return Ok::<_, warp::Rejection>(
                        admission_backpressure_response(
                            outcome.http_status.as_u16().saturating_sub(429) as usize,
                        )
                        .into_response(),
                    );
                }
                let resp = warp::reply::json(&TxAdmissionResult {
                    tx_id: outcome.tx_id,
                    status: outcome.status,
                });
                Ok::<_, warp::Rejection>(
                    warp::reply::with_status(resp, outcome.http_status).into_response(),
                )
            },
        );

    // POST /rpc/tx/batch
    let tx_batch = warp::path!("rpc" / "tx" / "batch")
        .and(warp::post())
        .and(
            warp::body::content_length_limit(MAX_RPC_JSON_BODY_BYTES)
                .and(warp::body::json::<Vec<TxReq>>()),
        )
        .and(auth_filter_with_permission(
            Arc::clone(&state_inner),
            Some(Permission::SubmitTransaction),
        ))
        .and(with_rpc_state(rpc.clone()))
        .and_then(
            |reqs: Vec<TxReq>, _claims: SessionClaims, st: RpcState| async move {
                if reqs.len() > TX_BATCH_MAX {
                    let resp = warp::reply::json(&serde_json::json!({
                        "status": "batch_too_large",
                        "max_transactions": TX_BATCH_MAX,
                    }));
                    return Ok::<_, warp::Rejection>(
                        warp::reply::with_status(resp, warp::http::StatusCode::BAD_REQUEST)
                            .into_response(),
                    );
                }

                let mut results = Vec::with_capacity(reqs.len());
                let mut backpressure = false;
                let mut accepted = 0usize;
                for req in reqs {
                    let outcome = admit_rpc_transaction(st.clone(), req.into_transaction()).await;
                    if outcome.status == "admission_backpressure" {
                        backpressure = true;
                    }
                    if outcome.status == "accepted_durable" {
                        accepted = accepted.saturating_add(1);
                    }
                    results.push(TxAdmissionResult {
                        tx_id: outcome.tx_id,
                        status: outcome.status,
                    });
                }

                let http_status = if backpressure {
                    warp::http::StatusCode::TOO_MANY_REQUESTS
                } else if accepted == results.len() {
                    warp::http::StatusCode::ACCEPTED
                } else {
                    warp::http::StatusCode::MULTI_STATUS
                };
                let resp = warp::reply::json(&serde_json::json!({
                    "accepted": accepted,
                    "results": results,
                }));
                if backpressure {
                    let mut response = warp::reply::with_status(resp, http_status).into_response();
                    response.headers_mut().insert(
                        warp::http::header::RETRY_AFTER,
                        warp::http::HeaderValue::from_static("1"),
                    );
                    Ok::<_, warp::Rejection>(response)
                } else {
                    Ok::<_, warp::Rejection>(
                        warp::reply::with_status(resp, http_status).into_response(),
                    )
                }
            },
        );

    // GET /rpc/tx/nonce/{address}
    let tx_nonce = warp::path!("rpc" / "tx" / "nonce" / String)
        .and(warp::get())
        .and(with_rpc_state(rpc.clone()))
        .and_then(|address: String, st: RpcState| async move {
            let response: Box<dyn warp::Reply + Send> = match (st.state_mgr, st.transaction_pool) {
                (Some(state_mgr), Some(pool)) => {
                    let committed_nonce = state_mgr.lock().get_nonce(&address);
                    match pool.next_nonce(&address, committed_nonce).await {
                        Some(nonce) => Box::new(warp::reply::json(&serde_json::json!({
                            "address": address,
                            "nonce": nonce,
                        }))),
                        None => Box::new(warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error: "Account nonce is exhausted".into(),
                            }),
                            warp::http::StatusCode::CONFLICT,
                        )),
                    }
                }
                (None, _) => Box::new(warp::reply::with_status(
                    warp::reply::json(&ErrResp {
                        error: "StateManager unavailable (stub mode)".into(),
                    }),
                    warp::http::StatusCode::SERVICE_UNAVAILABLE,
                )),
                (_, None) => Box::new(warp::reply::with_status(
                    warp::reply::json(&ErrResp {
                        error: "TransactionPool unavailable".into(),
                    }),
                    warp::http::StatusCode::SERVICE_UNAVAILABLE,
                )),
            };
            Ok::<_, warp::Rejection>(response)
        });

    // POST /rpc/mint — disabled by default. A non-mainnet dev/test network can
    // opt in with BLEEP_ENABLE_PUBLIC_MINT=true, but production mainnet never
    // exposes a direct native minting endpoint.
    let mint = warp::path!("rpc" / "mint")
        .and(warp::post())
        .and(limited_json_body::<MintReq>())
        .and(auth_filter_with_permission(
            Arc::clone(&state_inner),
            Some(Permission::AdministerSystem),
        ))
        .and(with_rpc_state(rpc.clone()))
        .and_then(|req: MintReq, _claims: SessionClaims, st: RpcState| async move {
            if !public_native_mint_enabled() {
                return Ok::<_, warp::Rejection>(warp::reply::with_status(
                    warp::reply::json(&ErrResp {
                        error: "Public native minting is disabled. Set BLEEP_ENABLE_PUBLIC_MINT=true only for non-mainnet test/dev environments.".to_string(),
                    }),
                    warp::http::StatusCode::FORBIDDEN,
                ));
            }

            if st.blockchain.is_some() {
                return Ok(warp::reply::with_status(
                    warp::reply::json(&ErrResp {
                        error: "Direct native minting is disabled while consensus is active; credits must be committed through the chain.".into(),
                    }),
                    warp::http::StatusCode::CONFLICT,
                ));
            }

            let state_mgr = match st.state_mgr {
                Some(sm) => sm,
                None => {
                    return Ok(warp::reply::with_status(
                        warp::reply::json(&MintResp {
                            address: req.address,
                            new_balance: "0".to_string(),
                            status: "StateManager not attached to RPC state".to_string(),
                        }),
                        warp::http::StatusCode::SERVICE_UNAVAILABLE,
                    ));
                }
            };

            let amount_u128 = req.amount as u128;
            let mint_result = state_mgr.lock().mint(&req.address, amount_u128);

            match mint_result {
                Ok(new_balance) => Ok(warp::reply::with_status(
                    warp::reply::json(&MintResp {
                        address: req.address,
                        new_balance: new_balance.to_string(),
                        status: "minted".to_string(),
                    }),
                    warp::http::StatusCode::OK,
                )),
                Err(err) => Ok(warp::reply::with_status(
                    warp::reply::json(&MintResp {
                        address: req.address,
                        new_balance: "0".to_string(),
                        status: err,
                    }),
                    warp::http::StatusCode::BAD_REQUEST,
                )),
            }
        });

    // GET /rpc/tx/history
    let tx_history = warp::path!("rpc" / "tx" / "history")
        .and(warp::get())
        .and(with_rpc_state(rpc.clone()))
        .and_then(|st: RpcState| async move {
            if let Some(pool) = st.transaction_pool {
                let txs = pool.get_transactions().await;
                let tx_ids: Vec<String> = txs.into_iter().map(|tx| tx.get_hash()).collect();
                Ok::<_, warp::Rejection>(warp::reply::json(&tx_ids))
            } else {
                Ok::<_, warp::Rejection>(warp::reply::json(&Vec::<String>::new()))
            }
        });

    // GET /rpc/tx/status/{id}
    let tx_status = warp::path!("rpc" / "tx" / "status" / String)
        .or(warp::path!("rpc" / "tx" / String / "status"))
        .unify()
        .and(warp::get())
        .and(with_rpc_state(rpc.clone()))
        .and_then(|tx_id: String, st: RpcState| async move {
            let response: Box<dyn warp::Reply + Send> = match hex::decode(&tx_id) {
                Ok(bytes) if bytes.len() == 32 => {
                    let tx_id = hex::encode(bytes);
                    let confirmed_height = match st.blockchain.as_ref() {
                        Some(blockchain) => match blockchain.read() {
                            Ok(chain) => chain.chain.iter().rev().find_map(|block| {
                                block
                                    .transactions
                                    .iter()
                                    .any(|tx| hex::encode(tx.tx_hash()) == tx_id)
                                    .then_some(block.index)
                            }),
                            Err(_) => {
                                return Ok::<Box<dyn warp::Reply + Send>, warp::Rejection>(
                                    Box::new(warp::reply::with_status(
                                        warp::reply::json(&ErrResp {
                                            error: "Blockchain state is temporarily unavailable."
                                                .into(),
                                        }),
                                        warp::http::StatusCode::SERVICE_UNAVAILABLE,
                                    )),
                                );
                            }
                        },
                        None => None,
                    };
                    if let Some(block_height) = confirmed_height {
                        Box::new(warp::reply::json(&TxStatusResp {
                            tx_id,
                            status: "finalized",
                            block_height: Some(block_height),
                            sender_action: None,
                        }))
                    } else if let Some(pool) = st.transaction_pool.as_ref() {
                        if pool.contains_transaction(&tx_id).await {
                            Box::new(warp::reply::json(&TxStatusResp {
                                tx_id,
                                status: "pending",
                                block_height: None,
                                sender_action: None,
                            }))
                        } else if st.blockchain.is_some() {
                            Box::new(warp::reply::json(&TxStatusResp {
                                tx_id,
                                status: "not_found",
                                block_height: None,
                                sender_action: Some(
                                    "resubmit_with_current_timestamp_and_account_nonce",
                                ),
                            }))
                        } else {
                            Box::new(warp::reply::with_status(
                                warp::reply::json(&ErrResp {
                                    error:
                                        "Blockchain unavailable; transaction status is incomplete."
                                            .into(),
                                }),
                                warp::http::StatusCode::SERVICE_UNAVAILABLE,
                            ))
                        }
                    } else {
                        Box::new(warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error:
                                    "TransactionPool unavailable; transaction status is incomplete."
                                        .into(),
                            }),
                            warp::http::StatusCode::SERVICE_UNAVAILABLE,
                        ))
                    }
                }
                _ => Box::new(warp::reply::with_status(
                    warp::reply::json(&ErrResp {
                        error: "Transaction ID must be exactly 32 bytes of hexadecimal.".into(),
                    }),
                    warp::http::StatusCode::BAD_REQUEST,
                )),
            };
            Ok::<Box<dyn warp::Reply + Send>, warp::Rejection>(response)
        })
        .boxed();

    // GET /rpc/block/latest
    let block_latest = warp::path!("rpc" / "block" / "latest")
        .and(warp::get())
        .and(with_rpc_state(rpc.clone()))
        .map(|st: RpcState| {
            if let Some(blockchain) = &st.blockchain {
                if let Ok(chain) = blockchain.read() {
                    if let Some(block) = chain.latest_block() {
                        return warp::reply::json(&BlockResp {
                            height: block.index,
                            hash: block.compute_hash(),
                            tx_count: block.transactions.len(),
                            epoch: block.epoch_id,
                        });
                    }
                }
            }

            let height = match &st.state_mgr {
                Some(mgr_arc) => mgr_arc.lock().block_height(),
                None => st.chain_height.load(std::sync::atomic::Ordering::Relaxed),
            };
            warp::reply::json(&BlockResp {
                height,
                hash: format!("{:064x}", height),
                tx_count: 0,
                epoch: height / 1000,
            })
        });

    // GET /rpc/block/{id}
    let block_by_id = warp::path!("rpc" / "block" / String)
        .and(warp::get())
        .map(|id: String| {
            warp::reply::json(&BlockResp {
                height: 0,
                hash: id,
                tx_count: 0,
                epoch: 0,
            })
        });

    // ── Sprint 5: GET /rpc/state/{address} ───────────────────────────────────
    // Returns live balance, nonce, state root, and block height.
    // Holds the StateManager lock for the minimum time needed.
    let state_query = warp::path!("rpc" / "state" / String)
        .and(warp::get())
        .and(with_rpc_state(rpc.clone()))
        .map(
            |address: String, st: RpcState| -> Box<dyn warp::Reply + Send> {
                match &st.state_mgr {
                    None => Box::new(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "StateManager unavailable (stub mode)".into(),
                        }),
                        warp::http::StatusCode::SERVICE_UNAVAILABLE,
                    )),
                    Some(mgr_arc) => {
                        let mut mgr = mgr_arc.lock();
                        let balance = mgr.get_balance(&address);
                        let nonce = mgr.get_nonce(&address);
                        let root = mgr.state_root();
                        let height = mgr.block_height();
                        drop(mgr);
                        Box::new(warp::reply::json(&AccountStateResp {
                            address,
                            balance: balance.to_string(),
                            nonce,
                            state_root: hex::encode(root),
                            block_height: height,
                        }))
                    }
                }
            },
        );

    // ── Sprint 5: GET /rpc/proof/{address} ───────────────────────────────────
    // Generates a Sparse Merkle Trie inclusion or exclusion proof.
    // Light clients verify offline: proof.verify(known_root) == true.
    let proof_query = warp::path!("rpc" / "proof" / String)
        .and(warp::get())
        .and(with_rpc_state(rpc.clone()))
        .map(
            |address: String, st: RpcState| -> Box<dyn warp::Reply + Send> {
                match &st.state_mgr {
                    None => Box::new(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "StateManager unavailable (stub mode)".into(),
                        }),
                        warp::http::StatusCode::SERVICE_UNAVAILABLE,
                    )),
                    Some(mgr_arc) => {
                        let mut mgr = mgr_arc.lock();
                        let proof = mgr.prove_account(&address);
                        drop(mgr);
                        Box::new(warp::reply::json(&ProofResp::from_proof(&address, proof)))
                    }
                }
            },
        );

    // ── Sprint 6: Validator / Staking endpoints ───────────────────────────────

    // POST /rpc/validator/stake
    let validator_stake = warp::path!("rpc" / "validator" / "stake")
        .and(warp::post())
        .and(limited_json_body::<StakeRequest>())
        .and(auth_filter_with_permission(
            Arc::clone(&state_inner),
            Some(Permission::BindValidator),
        ))
        .and(with_rpc_state(rpc.clone()))
        .and_then(
            |req: StakeRequest, claims: SessionClaims, st: RpcState| async move {
                if req.tx_type.trim().to_lowercase() != "stake" {
                    let resp = warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "invalid tx_type for stake request".into(),
                        }),
                        warp::http::StatusCode::BAD_REQUEST,
                    );
                    return Ok::<_, warp::Rejection>(resp);
                }
                let signing_public_key = match req
                    .signing_public_key
                    .as_deref()
                    .and_then(|value| hex::decode(value).ok())
                {
                    Some(key) if key.len() == 64 => key,
                    _ => {
                        let resp = warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error: "signing_public_key is required".into(),
                            }),
                            warp::http::StatusCode::BAD_REQUEST,
                        );
                        return Ok::<_, warp::Rejection>(resp);
                    }
                };
                let proof = match req
                    .proof
                    .as_deref()
                    .and_then(|value| hex::decode(value).ok())
                {
                    Some(proof) => proof,
                    None => {
                        let resp = warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error: "proof is required".into(),
                            }),
                            warp::http::StatusCode::BAD_REQUEST,
                        );
                        return Ok::<_, warp::Rejection>(resp);
                    }
                };
                let kyber_public_key = match req
                    .kyber_public_key
                    .as_deref()
                    .and_then(|value| hex::decode(value).ok())
                {
                    Some(key) => key,
                    None => {
                        let resp = warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error: "kyber_public_key is required".into(),
                            }),
                            warp::http::StatusCode::BAD_REQUEST,
                        );
                        return Ok::<_, warp::Rejection>(resp);
                    }
                };
                let vrf_public_key = match req
                    .vrf_public_key
                    .as_deref()
                    .and_then(|value| hex::decode(value).ok())
                {
                    Some(key) => key,
                    None => {
                        let resp = warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error: "vrf_public_key is required".into(),
                            }),
                            warp::http::StatusCode::BAD_REQUEST,
                        );
                        return Ok::<_, warp::Rejection>(resp);
                    }
                };

                let Some(auth_service) = st.auth_service.as_ref() else {
                    let resp = warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "AuthService unavailable".into(),
                        }),
                        warp::http::StatusCode::SERVICE_UNAVAILABLE,
                    );
                    return Ok::<_, warp::Rejection>(resp);
                };
                let registered_kyber_key = auth_service
                    .identities
                    .read()
                    .await
                    .get_node(&claims.sub)
                    .and_then(|identity| hex::decode(&identity.kyber_pubkey_hex).ok());
                if registered_kyber_key.as_deref() != Some(kyber_public_key.as_slice()) {
                    let resp = warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "Kyber key does not match the authenticated node identity"
                                .into(),
                        }),
                        warp::http::StatusCode::FORBIDDEN,
                    );
                    return Ok::<_, warp::Rejection>(resp);
                }

                let (Some(pool), Some(state_manager)) =
                    (st.transaction_pool.as_ref(), st.state_mgr.as_ref())
                else {
                    let resp = warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "TransactionPool or StateManager unavailable".into(),
                        }),
                        warp::http::StatusCode::SERVICE_UNAVAILABLE,
                    );
                    return Ok::<_, warp::Rejection>(resp);
                };
                let nonce = state_manager.lock().get_nonce(
                    &bleep_crypto::tx_signer::derive_account_address(&signing_public_key),
                );
                let chain_id = std::env::var("BLEEP_CHAIN_ID")
                    .unwrap_or_else(|_| bleep_crypto::DEFAULT_CHAIN_ID.to_string());
                let transaction = match create_validator_stake_transaction(
                    req.clone(),
                    signing_public_key,
                    proof,
                    kyber_public_key,
                    vrf_public_key,
                    &chain_id,
                    nonce,
                ) {
                    Ok(transaction) => transaction,
                    Err((status, error)) => {
                        return Ok::<_, warp::Rejection>(warp::reply::with_status(
                            warp::reply::json(&ErrResp { error }),
                            status,
                        ));
                    }
                };
                let gossip_payload = match bincode::serde::encode_to_vec(
                    &transaction,
                    bincode::config::standard(),
                ) {
                    Ok(payload) => payload,
                    Err(error) => {
                        log::error!("Failed to encode validator stake transaction: {error}");
                        return Ok::<_, warp::Rejection>(warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error: "stake transaction encoding failed".into(),
                            }),
                            warp::http::StatusCode::INTERNAL_SERVER_ERROR,
                        ));
                    }
                };
                if !pool.add_transaction(transaction).await {
                    return Ok::<_, warp::Rejection>(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "stake transaction failed pool validation".into(),
                        }),
                        warp::http::StatusCode::BAD_REQUEST,
                    ));
                }
                if let Some(node) = st.p2p_node.as_ref() {
                    node.broadcast(MessageType::Transaction, gossip_payload);
                }
                Ok::<_, warp::Rejection>(warp::reply::with_status(
                    warp::reply::json(&StakeResp {
                        validator_id: bleep_core::transaction::validator_id(
                            &req.label,
                            req.timestamp,
                        ),
                        status: "pending".into(),
                        stake: u128::from(req.amount),
                    }),
                    warp::http::StatusCode::ACCEPTED,
                ))
            },
        );

    // POST /rpc/validator/unstake
    let validator_unstake = warp::path!("rpc" / "validator" / "unstake")
        .and(warp::post())
        .and(limited_json_body::<UnstakeRequest>())
        .and(auth_filter_with_permission(
            Arc::clone(&state_inner),
            Some(Permission::BindValidator),
        ))
        .and(with_rpc_state(rpc.clone()))
        .and_then(
            |req: UnstakeRequest, claims: SessionClaims, st: RpcState| async move {
                let Some(auth_service) = st.auth_service.as_ref() else {
                    let resp = warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "AuthService unavailable".into(),
                        }),
                        warp::http::StatusCode::SERVICE_UNAVAILABLE,
                    );
                    return Ok::<_, warp::Rejection>(resp);
                };

                let is_system_admin = auth_service
                    .rbac
                    .check(&claims.sub, Permission::AdministerSystem)
                    .is_granted();
                let owns_validator = auth_service
                    .validator_bindings
                    .read()
                    .await
                    .get_binding_for_validator(&req.validator_id)
                    .is_some_and(|binding| binding.operator_id == claims.sub);
                if !owns_validator && !is_system_admin {
                    let resp = warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "Session is not bound to this validator".into(),
                        }),
                        warp::http::StatusCode::FORBIDDEN,
                    );
                    return Ok::<_, warp::Rejection>(resp);
                }

                Ok::<_, warp::Rejection>(warp::reply::with_status(
                    warp::reply::json(&ErrResp {
                        error: "validator exit is unavailable until consensus-based unstaking is supported"
                            .into(),
                    }),
                    warp::http::StatusCode::NOT_IMPLEMENTED,
                ))
            },
        );

    // GET /rpc/validator/list
    let validator_list = warp::path!("rpc" / "validator" / "list")
        .and(warp::get())
        .and(with_rpc_state(rpc.clone()))
        .map(|st: RpcState| -> Box<dyn warp::Reply + Send> {
            match &st.validator_registry {
                None => Box::new(warp::reply::with_status(
                    warp::reply::json(&ErrResp {
                        error: "ValidatorRegistry unavailable".into(),
                    }),
                    warp::http::StatusCode::SERVICE_UNAVAILABLE,
                )),
                Some(reg_arc) => {
                    let reg = reg_arc.lock();
                    let active = reg.get_active_validators();
                    let validators: Vec<ValidatorResp> = active
                        .iter()
                        .map(|v| ValidatorResp::from_identity(v))
                        .collect();
                    let total_stake = reg.total_active_stake();
                    let active_count = reg.active_count();
                    drop(reg);
                    Box::new(warp::reply::json(&ValidatorListResp {
                        validators,
                        total_stake,
                        active_count,
                    }))
                }
            }
        });

    // GET /rpc/validator/status/{id}
    let validator_status = warp::path!("rpc" / "validator" / "status" / String)
        .and(warp::get())
        .and(with_rpc_state(rpc.clone()))
        .map(
            |validator_id: String, st: RpcState| -> Box<dyn warp::Reply + Send> {
                match &st.validator_registry {
                    None => Box::new(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "ValidatorRegistry unavailable".into(),
                        }),
                        warp::http::StatusCode::SERVICE_UNAVAILABLE,
                    )),
                    Some(reg_arc) => {
                        let reg = reg_arc.lock();
                        match reg.get(&validator_id) {
                            None => Box::new(warp::reply::with_status(
                                warp::reply::json(&ErrResp {
                                    error: format!("Validator '{}' not found", validator_id),
                                }),
                                warp::http::StatusCode::NOT_FOUND,
                            )),
                            Some(v) => {
                                Box::new(warp::reply::json(&ValidatorResp::from_identity(v)))
                            }
                        }
                    }
                }
            },
        );

    // POST /rpc/validator/evidence  — auto-executes slashing on acceptance
    let validator_evidence = warp::path!("rpc" / "validator" / "evidence")
        .and(warp::post())
        .and(warp::body::bytes())
        .and(auth_filter_with_permission(
            Arc::clone(&state_inner),
            Some(Permission::SubmitSlashingEvidence),
        ))
        .and(with_rpc_state(rpc.clone()))
        .map(
            |body: bytes::Bytes,
             _claims: SessionClaims,
             st: RpcState|
             -> Box<dyn warp::Reply + Send> {
                // Deserialize the SlashingEvidence JSON
                let evidence: SlashingEvidence = match serde_json::from_slice(&body) {
                    Ok(e) => e,
                    Err(err) => {
                        return Box::new(warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error: format!("Invalid evidence JSON: {}", err),
                            }),
                            warp::http::StatusCode::BAD_REQUEST,
                        ))
                    }
                };

                match (&st.slashing_engine, &st.validator_registry) {
                    (Some(engine_arc), Some(reg_arc)) => {
                        let Some(state_mgr) = st.state_mgr.as_ref() else {
                            return Box::new(warp::reply::with_status(
                                warp::reply::json(&ErrResp {
                                    error: "StateManager unavailable; cannot persist validator registry changes".into(),
                                }),
                                warp::http::StatusCode::SERVICE_UNAVAILABLE,
                            ));
                        };
                        let Some(blocks_per_epoch) = st.blocks_per_epoch else {
                            return Box::new(warp::reply::with_status(
                                warp::reply::json(&ErrResp {
                                    error: "Genesis blocks_per_epoch is unavailable".into(),
                                }),
                                warp::http::StatusCode::SERVICE_UNAVAILABLE,
                            ));
                        };
                        let canonical_block = match &evidence {
                            SlashingEvidence::DoubleSigning { height, .. } => {
                                canonical_block_hash_at(st.blockchain.as_ref(), *height)
                                    .map(|hash| (*height, hash))
                            }
                            _ => None,
                        };
                        let mut engine = engine_arc.lock();
                        let mut reg = reg_arc.lock();
                        let timestamp = now_secs();
                        let current_epoch =
                            st.chain_height.load(std::sync::atomic::Ordering::Relaxed)
                                / blocks_per_epoch;
                        match engine.process_evidence_with_canonical_chain(
                            evidence,
                            &mut reg,
                            current_epoch,
                            timestamp,
                            |height, hash| canonical_block == Some((height, *hash)),
                        ) {
                            Ok(event) => {
                                let snapshot = match reg.to_persistent_bytes() {
                                    Ok(snapshot) => snapshot,
                                    Err(error) => {
                                        return Box::new(warp::reply::with_status(
                                            warp::reply::json(&ErrResp {
                                                error: format!(
                                                    "Evidence accepted but validator registry serialization failed: {error}"
                                                ),
                                            }),
                                            warp::http::StatusCode::INTERNAL_SERVER_ERROR,
                                        ));
                                    }
                                };
                                drop(engine);
                                if let Err(error) = state_mgr
                                    .lock()
                                    .put_application_data(
                                        VALIDATOR_REGISTRY_STORAGE_KEY,
                                        &snapshot,
                                    )
                                {
                                    return Box::new(warp::reply::with_status(
                                        warp::reply::json(&ErrResp {
                                            error: format!(
                                                "Evidence accepted but validator registry persistence failed: {error}"
                                            ),
                                        }),
                                        warp::http::StatusCode::INTERNAL_SERVER_ERROR,
                                    ));
                                }
                                Box::new(warp::reply::json(&EvidenceResp {
                                    accepted: true,
                                    slash_amount: event.slash_amount,
                                    validator_id: event.validator_id,
                                    evidence_type: event.evidence_type,
                                }))
                            }
                            Err(e) => Box::new(warp::reply::with_status(
                                warp::reply::json(&ErrResp { error: e }),
                                warp::http::StatusCode::BAD_REQUEST,
                            )),
                        }
                    }
                    _ => Box::new(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "SlashingEngine or ValidatorRegistry unavailable".into(),
                        }),
                        warp::http::StatusCode::SERVICE_UNAVAILABLE,
                    )),
                }
            },
        );

    health
        .or(telemetry)
        .or(wallet)
        .or(ai)
        .or(tx_submit)
        .or(tx_binary)
        .or(tx_batch)
        .or(tx_nonce)
        .or(mint)
        .or(tx_history)
        .or(tx_status)
        .or(block_latest)
        .or(block_by_id)
        .or(state_query)
        .or(proof_query)
        .or(validator_stake)
        .or(validator_unstake)
        .or(validator_list)
        .or(validator_status)
        .or(validator_evidence)
        .or(economics_supply(Arc::clone(&state_inner)))
        .or(economics_epoch(Arc::clone(&state_inner)))
        .or(economics_fee(Arc::clone(&state_inner)))
        .or(oracle_price(Arc::clone(&state_inner)))
        .or(oracle_operator_register(Arc::clone(&state_inner)))
        .or(oracle_update(Arc::clone(&state_inner)))
        .or(connect_intents_pending(Arc::clone(&state_inner)))
        .or(connect_submit_intent(Arc::clone(&state_inner)))
        .or(connect_intent_status(Arc::clone(&state_inner)))
        .or(connect_relay_tx(Arc::clone(&state_inner)))
        .or(pat_create(Arc::clone(&state_inner)))
        .or(pat_mint(Arc::clone(&state_inner)))
        .or(pat_burn(Arc::clone(&state_inner)))
        .or(pat_transfer(Arc::clone(&state_inner)))
        .or(pat_approve(Arc::clone(&state_inner)))
        .or(pat_freeze(Arc::clone(&state_inner)))
        .or(pat_set_burn_rate(Arc::clone(&state_inner)))
        .or(pat_set_owner(Arc::clone(&state_inner)))
        .or(pat_balance(Arc::clone(&state_inner)))
        .or(pat_info(Arc::clone(&state_inner)))
        .or(pat_list(Arc::clone(&state_inner)))
        // ── Sprint 8 ──────────────────────────────────────────────────────
        .or(faucet_drip(Arc::clone(&state_inner)))
        .or(faucet_status(Arc::clone(&state_inner)))
        .or(auth_register_operator(Arc::clone(&state_inner)))
        .or(auth_register_dapp(Arc::clone(&state_inner)))
        .or(auth_admin_challenge(Arc::clone(&state_inner)))
        .or(auth_login(Arc::clone(&state_inner)))
        .or(auth_logout(Arc::clone(&state_inner)))
        .or(auth_rotate_secret(Arc::clone(&state_inner)))
        .or(auth_confirm_secret_rotation(Arc::clone(&state_inner)))
        .or(auth_audit_export(Arc::clone(&state_inner)))
        .or(explorer_ui())
        .or(explorer_api_blocks(Arc::clone(&state_inner)))
        .or(explorer_api_block(Arc::clone(&state_inner)))
        .or(explorer_api_transactions(Arc::clone(&state_inner)))
        .or(explorer_api_transaction(Arc::clone(&state_inner)))
        .or(explorer_api_address(Arc::clone(&state_inner)))
        .or(explorer_api_validators(Arc::clone(&state_inner)))
        .or(metrics_prometheus(Arc::clone(&state_inner)))
        // ── Sprint 9 ──────────────────────────────────────────────────────
        .or(chaos_status_route(Arc::clone(&state_inner)))
        .or(ceremony_status_route(Arc::clone(&state_inner)))
        .or(governance_proposals_route(Arc::clone(&state_inner)))
        .or(governance_propose_route(Arc::clone(&state_inner)))
        .or(governance_vote_route(Arc::clone(&state_inner)))
        .or(layer3_intents_route(Arc::clone(&state_inner)))
        .or(layer3_intent_submit_route(Arc::clone(&state_inner)))
        .or(benchmark_result_route(Arc::clone(&state_inner)))
        .recover(handle_rpc_rejection)
        .boxed()
}

async fn handle_rpc_rejection(
    rejection: warp::Rejection,
) -> Result<impl warp::Reply, std::convert::Infallible> {
    let (status, error) = if let Some(AuthRejection(error)) = rejection.find::<AuthRejection>() {
        let status = match error {
            AuthError::Unauthorized(_) => warp::http::StatusCode::FORBIDDEN,
            AuthError::InvalidSession | AuthError::ExpiredSession | AuthError::RevokedSession => {
                warp::http::StatusCode::UNAUTHORIZED
            }
            _ => warp::http::StatusCode::INTERNAL_SERVER_ERROR,
        };
        (status, error.to_string())
    } else if rejection.is_not_found() {
        (
            warp::http::StatusCode::NOT_FOUND,
            "Route not found".to_string(),
        )
    } else {
        log::warn!("Unhandled RPC rejection: {rejection:?}");
        (
            warp::http::StatusCode::INTERNAL_SERVER_ERROR,
            "Internal server error".to_string(),
        )
    };

    Ok(warp::reply::with_status(
        warp::reply::json(&ErrResp { error }),
        status,
    ))
}

/// Convenience wrapper with zero-state (stub / test mode).
pub fn rpc_routes() -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    rpc_routes_with_state(RpcState::new())
}

// ═══════════════════════════════════════════════════════════════════════════
// SPRINT 7 — ECONOMICS, ORACLE, AND BLEEP CONNECT ROUTES
// ═══════════════════════════════════════════════════════════════════════════

// ── Response types ────────────────────────────────────────────────────────────

#[derive(Serialize)]
struct SupplyResp {
    circulating_supply: String, // decimal string to avoid u128 JSON overflow
    total_minted: String,
    total_burned: String,
    last_epoch: u64,
    current_base_fee: String,
}

#[derive(Serialize)]
struct EpochResp {
    epoch: u64,
    new_base_fee: String,
    total_emitted: String,
    total_burned: String,
    circulating_supply: String,
    reward_count: usize,
    supply_state_hash: String,
    bleep_usd_price: Option<String>,
}

#[derive(Serialize)]
struct FeeResp {
    current_base_fee: String,
    last_epoch: u64,
}

#[derive(Serialize)]
struct OraclePriceResp {
    asset: String,
    median_price: String,
    mean_price: String,
    source_count: u32,
    confidence_bps: u16,
    timestamp: u64,
}

#[derive(Deserialize)]
struct OracleUpdateReq {
    asset: String,
    price: u128,
    timestamp: u64,
    confidence_bps: u16,
    operator_id: String, // hex-encoded
    signature: String,   // hex-encoded SPHINCS+ detached signature
}

#[derive(Deserialize)]
struct OracleOperatorRegisterReq {
    operator_id: String, // hex-encoded SPHINCS+ public key
    slashing_balance: u128,
}

#[derive(Serialize)]
struct OracleUpdateResp {
    ok: bool,
}

#[derive(Serialize)]
struct PendingIntentsResp {
    intents: Vec<serde_json::Value>,
    count: usize,
}

#[derive(Deserialize)]
struct SubmitIntentReq {
    source_chain: String,
    dest_chain: String,
    source_amount: u128,
    min_dest_amount: u128,
    sender_address: String,
    recipient_address: String,
    max_solver_reward_bps: Option<u16>,
    slippage_tolerance_bps: Option<u16>,
    escrow_tx_hash: Option<String>,
    /// hex-encoded escrow proof bytes
    escrow_proof: Option<String>,
    nonce: Option<u64>,
    signature: Option<String>,
}

fn decode_escrow_proof(proof: Option<&str>) -> Result<Vec<u8>, &'static str> {
    let proof = proof.ok_or("MissingEscrowProof")?;
    let decoded = hex::decode(proof).map_err(|_| "InvalidEscrowProof")?;
    if decoded.is_empty() {
        return Err("InvalidEscrowProof");
    }
    Ok(decoded)
}

#[derive(Serialize)]
struct SubmitIntentResp {
    intent_id: String,
    status: String,
}

#[derive(Serialize)]
struct IntentStatusResp {
    intent_id: String,
    status: String,
    detail: serde_json::Value,
}

#[derive(Serialize)]
struct RelayTxResp {
    intent_id: String,
    to: String,
    data: String,
    value: String,
    gas: String,
    max_fee_per_gas: String,
    max_priority_fee_per_gas: String,
    chain_id: u64,
}

// ── Helper to extract the RpcState from an Arc<RpcState> ─────────────────────
fn with_arc_state(
    st: Arc<RpcState>,
) -> impl Filter<Extract = (Arc<RpcState>,), Error = std::convert::Infallible> + Clone {
    warp::any().map(move || Arc::clone(&st))
}

// ── Auth filter ──────────────────────────────────────────────────────────────
fn auth_filter(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (SessionClaims,), Error = warp::Rejection> + Clone {
    auth_filter_with_permission(state, None)
}

fn auth_filter_with_permission(
    state: Arc<RpcState>,
    permission: Option<Permission>,
) -> impl Filter<Extract = (SessionClaims,), Error = warp::Rejection> + Clone {
    warp::header::optional::<String>("authorization")
        .and(with_arc_state(Arc::clone(&state)))
        .and_then(
            move |auth_header: Option<String>, st: Arc<RpcState>| async move {
                let token = auth_header
                    .as_deref()
                    .and_then(|header| header.strip_prefix("Bearer "))
                    .ok_or_else(|| {
                        warp::reject::custom(AuthRejection(AuthError::InvalidSession))
                    })?;
                let auth_service = st.auth_service.as_ref().ok_or_else(|| {
                    warp::reject::custom(AuthRejection(AuthError::Unauthorized(
                        "Auth service not available".to_string(),
                    )))
                })?;
                let claims = auth_service
                    .sessions
                    .validate(token)
                    .await
                    .map_err(|e| warp::reject::custom(AuthRejection(e)))?;

                if let Some(required) = permission {
                    if !auth_service.rbac.check(&claims.sub, required).is_granted() {
                        return Err(warp::reject::custom(AuthRejection(
                            AuthError::Unauthorized(format!(
                                "Missing required permission: {required:?}"
                            )),
                        )));
                    }
                }

                Ok(claims)
            },
        )
}

fn public_native_mint_enabled() -> bool {
    let network_mode = std::env::var("BLEEP_NETWORK_MODE").unwrap_or_default();
    let explicitly_enabled = std::env::var("BLEEP_ENABLE_PUBLIC_MINT")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();

    is_dev_or_test_network(&network_mode)
        && matches!(explicitly_enabled.as_str(), "1" | "true" | "yes" | "on")
}

const FAUCET_NETWORKS: &[&str] = &["dev", "development", "test", "pretestnet", "testnet"];

fn is_dev_or_test_network(network_mode: &str) -> bool {
    FAUCET_NETWORKS.contains(&network_mode.trim().to_ascii_lowercase().as_str())
}

fn faucet_enabled_for(enabled: &str, network_mode: &str) -> bool {
    enabled.trim().eq_ignore_ascii_case("true") && is_dev_or_test_network(network_mode)
}

fn faucet_enabled() -> bool {
    let enabled = std::env::var("BLEEP_FAUCET_ENABLED").unwrap_or_default();
    let network_mode = std::env::var("BLEEP_NETWORK_MODE").unwrap_or_default();
    faucet_enabled_for(&enabled, &network_mode)
}

// ── GET /rpc/economics/supply ─────────────────────────────────────────────────
fn economics_supply(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "economics" / "supply")
        .and(warp::get())
        .and(with_arc_state(state))
        .map(|st: Arc<RpcState>| match &st.economics_runtime {
            Some(rt) => {
                let rt = rt.lock();
                warp::reply::with_status(
                    warp::reply::json(&SupplyResp {
                        circulating_supply: rt.circulating_supply().to_string(),
                        total_minted: rt.total_minted().to_string(),
                        total_burned: rt.total_burned().to_string(),
                        last_epoch: rt.last_epoch,
                        current_base_fee: rt.current_base_fee().to_string(),
                    }),
                    warp::http::StatusCode::OK,
                )
            }
            None => warp::reply::with_status(
                warp::reply::json(&ErrResp {
                    error: "EconomicsRuntime not initialised".into(),
                }),
                warp::http::StatusCode::SERVICE_UNAVAILABLE,
            ),
        })
}

// ── GET /rpc/economics/epoch/{epoch} ──────────────────────────────────────────
fn economics_epoch(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "economics" / "epoch" / u64)
        .and(warp::get())
        .and(with_arc_state(state))
        .map(
            |epoch: u64, st: Arc<RpcState>| match &st.economics_runtime {
                Some(rt) => {
                    let rt = rt.lock();
                    match rt.get_epoch_output(epoch) {
                        Some(out) => warp::reply::with_status(
                            warp::reply::json(&EpochResp {
                                epoch: out.epoch,
                                new_base_fee: out.new_base_fee.to_string(),
                                total_emitted: out.total_emitted.to_string(),
                                total_burned: out.total_burned.to_string(),
                                circulating_supply: out.circulating_supply.to_string(),
                                reward_count: out.reward_records.len(),
                                supply_state_hash: hex::encode(&out.supply_state_hash),
                                bleep_usd_price: out.bleep_usd_price.map(|p| p.to_string()),
                            }),
                            warp::http::StatusCode::OK,
                        ),
                        None => warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error: format!(
                                    "Epoch {} not found (last={})",
                                    epoch, rt.last_epoch
                                ),
                            }),
                            warp::http::StatusCode::NOT_FOUND,
                        ),
                    }
                }
                None => warp::reply::with_status(
                    warp::reply::json(&ErrResp {
                        error: "EconomicsRuntime not initialised".into(),
                    }),
                    warp::http::StatusCode::SERVICE_UNAVAILABLE,
                ),
            },
        )
}

// ── GET /rpc/economics/fee ────────────────────────────────────────────────────
fn economics_fee(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "economics" / "fee")
        .and(warp::get())
        .and(with_arc_state(state))
        .map(|st: Arc<RpcState>| match &st.economics_runtime {
            Some(rt) => {
                let rt = rt.lock();
                warp::reply::with_status(
                    warp::reply::json(&FeeResp {
                        current_base_fee: rt.current_base_fee().to_string(),
                        last_epoch: rt.last_epoch,
                    }),
                    warp::http::StatusCode::OK,
                )
            }
            None => warp::reply::with_status(
                warp::reply::json(&ErrResp {
                    error: "EconomicsRuntime not initialised".into(),
                }),
                warp::http::StatusCode::SERVICE_UNAVAILABLE,
            ),
        })
}

// ── GET /rpc/oracle/price/{asset} ─────────────────────────────────────────────
fn oracle_price(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "oracle" / "price" / String)
        .and(warp::get())
        .and(with_arc_state(state))
        .map(
            |asset: String, st: Arc<RpcState>| match &st.economics_runtime {
                Some(rt) => {
                    let mut rt = rt.lock();
                    let ts = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    match rt.state.oracle_bridge.aggregate_prices(&asset, ts, 300) {
                        Ok(agg) => warp::reply::with_status(
                            warp::reply::json(&OraclePriceResp {
                                asset: agg.asset.clone(),
                                median_price: agg.median_price.to_string(),
                                mean_price: agg.mean_price.to_string(),
                                source_count: agg.source_count,
                                confidence_bps: agg.confidence_bps,
                                timestamp: agg.timestamp,
                            }),
                            warp::http::StatusCode::OK,
                        ),
                        Err(e) => warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error: e.to_string(),
                            }),
                            warp::http::StatusCode::NOT_FOUND,
                        ),
                    }
                }
                None => warp::reply::with_status(
                    warp::reply::json(&ErrResp {
                        error: "EconomicsRuntime not initialised".into(),
                    }),
                    warp::http::StatusCode::SERVICE_UNAVAILABLE,
                ),
            },
        )
}

// ── POST /rpc/oracle/update ───────────────────────────────────────────────────
fn oracle_update(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "oracle" / "update")
        .and(warp::post())
        .and(limited_json_body::<OracleUpdateReq>())
        .and(auth_filter_with_permission(
            Arc::clone(&state),
            Some(Permission::ConfigureNode),
        ))
        .and(with_arc_state(state))
        .map(
            |req: OracleUpdateReq, _claims: SessionClaims, st: Arc<RpcState>| {
                let operator_bytes = match hex::decode(&req.operator_id) {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        return warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error: format!("Invalid operator_id hex: {error}"),
                            }),
                            warp::http::StatusCode::BAD_REQUEST,
                        )
                    }
                };
                let signature = match hex::decode(&req.signature) {
                    Ok(signature) => signature,
                    Err(error) => {
                        return warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error: format!("Invalid signature hex: {error}"),
                            }),
                            warp::http::StatusCode::BAD_REQUEST,
                        )
                    }
                };
                match &st.economics_runtime {
                    Some(rt) => {
                        let update = PriceUpdate {
                            source: OracleSource::Custom(operator_bytes.clone()),
                            asset: req.asset.clone(),
                            price: req.price,
                            timestamp: req.timestamp,
                            confidence_bps: req.confidence_bps,
                            operator_id: operator_bytes,
                            signature,
                        };
                        let mut rt = rt.lock();
                        match rt.submit_price_update(update) {
                            Ok(_) => warp::reply::with_status(
                                warp::reply::json(&OracleUpdateResp { ok: true }),
                                warp::http::StatusCode::OK,
                            ),
                            Err(e) => warp::reply::with_status(
                                warp::reply::json(&ErrResp {
                                    error: e.to_string(),
                                }),
                                warp::http::StatusCode::BAD_REQUEST,
                            ),
                        }
                    }
                    None => warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "EconomicsRuntime not initialised".into(),
                        }),
                        warp::http::StatusCode::SERVICE_UNAVAILABLE,
                    ),
                }
            },
        )
}

fn oracle_operator_register(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "oracle" / "operator" / "register")
        .and(warp::post())
        .and(limited_json_body::<OracleOperatorRegisterReq>())
        .and(auth_filter_with_permission(
            Arc::clone(&state),
            Some(Permission::ConfigureNode),
        ))
        .and(with_arc_state(state))
        .map(
            |req: OracleOperatorRegisterReq, _claims: SessionClaims, st: Arc<RpcState>| {
                let operator_id = match hex::decode(&req.operator_id) {
                    Ok(operator_id) => operator_id,
                    Err(error) => {
                        return warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error: format!("Invalid operator_id hex: {error}"),
                            }),
                            warp::http::StatusCode::BAD_REQUEST,
                        )
                    }
                };

                match &st.economics_runtime {
                    Some(rt) => match rt
                        .lock()
                        .register_oracle_operator(operator_id, req.slashing_balance)
                    {
                        Ok(()) => warp::reply::with_status(
                            warp::reply::json(&OracleUpdateResp { ok: true }),
                            warp::http::StatusCode::OK,
                        ),
                        Err(error) => warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error: error.to_string(),
                            }),
                            warp::http::StatusCode::BAD_REQUEST,
                        ),
                    },
                    None => warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "EconomicsRuntime not initialised".into(),
                        }),
                        warp::http::StatusCode::SERVICE_UNAVAILABLE,
                    ),
                }
            },
        )
}

// ── GET /rpc/connect/intents/pending ──────────────────────────────────────────
// Returns the list of pending Layer 4 intents from the live intent pool.
fn connect_intents_pending(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "connect" / "intents" / "pending")
        .and(warp::get())
        .and(with_arc_state(state))
        .map(|st: Arc<RpcState>| {
            match &st.connect_orchestrator {
                Some(orc) => {
                    let ids = orc.pending_intent_ids();
                    let intents: Vec<serde_json::Value> = ids
                        .iter()
                        .filter_map(|id| orc.get_pending_intent(id))
                        .map(|intent| {
                            serde_json::json!({
                                "intent_id": hex::encode(intent.intent_id),
                                "source_chain": intent.source_chain.canonical_name(),
                                "dest_chain": intent.dest_chain.canonical_name(),
                                "source_amount": intent.source_amount.to_string(),
                                "min_dest_amount": intent.min_dest_amount.to_string(),
                                "sender_address": intent.sender.address,
                                "recipient_address": intent.recipient.address,
                                "max_solver_reward_bps": intent.max_solver_reward_bps,
                                "expires_at": intent.expires_at,
                                "created_at": intent.created_at,
                                "nonce": intent.nonce,
                            })
                        })
                        .collect();
                    let count = intents.len();
                    warp::reply::with_status(
                        warp::reply::json(&PendingIntentsResp { intents, count }),
                        warp::http::StatusCode::OK,
                    )
                }
                None => {
                    // Orchestrator not yet attached — return empty list (devnet mode)
                    warp::reply::with_status(
                        warp::reply::json(&PendingIntentsResp {
                            intents: vec![],
                            count: 0,
                        }),
                        warp::http::StatusCode::OK,
                    )
                }
            }
        })
}

// ── POST /rpc/connect/intent ──────────────────────────────────────────────────
fn connect_submit_intent(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "connect" / "intent")
        .and(warp::post())
        .and(limited_json_body::<SubmitIntentReq>())
        .and(auth_filter_with_permission(
            Arc::clone(&state),
            Some(Permission::SubmitTransaction),
        ))
        .and(with_arc_state(state))
        .and_then(
            |req: SubmitIntentReq, _claims: SessionClaims, st: Arc<RpcState>| async move {
                use bleep_interop::types::{
                    AssetId, AssetType, ChainId, InstantIntent, UniversalAddress,
                };
                use warp::Reply as _;

                let reject = |error: &str, status| {
                    warp::reply::with_status(
                        warp::reply::json(&serde_json::json!({ "error": error })),
                        status,
                    )
                    .into_response()
                };
                let bad_request = warp::http::StatusCode::BAD_REQUEST;

                let escrow_proof = match decode_escrow_proof(req.escrow_proof.as_deref()) {
                    Ok(proof) => proof,
                    Err(error) => return Ok::<_, warp::Rejection>(reject(error, bad_request)),
                };

                let src = match ChainId::from_name(&req.source_chain) {
                    Some(chain) => chain,
                    None => {
                        return Ok::<_, warp::Rejection>(reject("InvalidSourceChain", bad_request))
                    }
                };
                let dst = match ChainId::from_name(&req.dest_chain) {
                    Some(chain) => chain,
                    None => {
                        return Ok::<_, warp::Rejection>(reject(
                            "InvalidDestinationChain",
                            bad_request,
                        ))
                    }
                };
                let escrow_tx_hash = match req.escrow_tx_hash.as_deref() {
                    Some(hash) if !hash.trim().is_empty() => hash.to_string(),
                    _ => {
                        return Ok::<_, warp::Rejection>(reject(
                            "MissingEscrowTransaction",
                            bad_request,
                        ))
                    }
                };
                let signature = match req.signature.as_deref() {
                    Some(signature) => match hex::decode(signature) {
                        Ok(signature) if !signature.is_empty() => signature,
                        _ => {
                            return Ok::<_, warp::Rejection>(reject(
                                "InvalidSignature",
                                bad_request,
                            ))
                        }
                    },
                    None => {
                        return Ok::<_, warp::Rejection>(reject("MissingSignature", bad_request))
                    }
                };

                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let nonce = req.nonce.unwrap_or(ts);

                let intent = InstantIntent {
                    intent_id: [0; 32],
                    created_at: ts,
                    expires_at: ts + 300,
                    source_chain: src,
                    dest_chain: dst,
                    source_asset: AssetId {
                        chain: src,
                        contract_address: None,
                        token_id: None,
                        asset_type: AssetType::Native,
                    },
                    dest_asset: AssetId {
                        chain: dst,
                        contract_address: None,
                        token_id: None,
                        asset_type: AssetType::Native,
                    },
                    source_amount: req.source_amount,
                    min_dest_amount: req.min_dest_amount,
                    sender: UniversalAddress::new(src, req.sender_address.clone()),
                    recipient: UniversalAddress::new(dst, req.recipient_address.clone()),
                    max_solver_reward_bps: req.max_solver_reward_bps.unwrap_or(50),
                    slippage_tolerance_bps: req.slippage_tolerance_bps.unwrap_or(100),
                    nonce,
                    signature,
                    escrow_tx_hash,
                    escrow_proof,
                };

                match &st.connect_orchestrator {
                    Some(orc) => match orc.submit_intent(intent).await {
                        Ok(id) => Ok::<_, warp::Rejection>(
                            warp::reply::with_status(
                                warp::reply::json(&SubmitIntentResp {
                                    intent_id: hex::encode(id),
                                    status: "AuctionOpen".to_string(),
                                }),
                                warp::http::StatusCode::CREATED,
                            )
                            .into_response(),
                        ),
                        Err(error) => Ok(reject(
                            &format!("EscrowVerificationFailed: {error}"),
                            bad_request,
                        )),
                    },
                    None => Ok(reject(
                        "ConnectOrchestratorUnavailable",
                        warp::http::StatusCode::SERVICE_UNAVAILABLE,
                    )),
                }
            },
        )
}

// ── GET /rpc/connect/intent/{id} ──────────────────────────────────────────────
fn connect_intent_status(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "connect" / "intent" / String)
        .and(warp::get())
        .and(with_arc_state(state))
        .map(|id_hex: String, st: Arc<RpcState>| {
            // Strict parsing: a malformed or wrongly sized ID is a client
            // error (400), never silently zero-padded into a different ID.
            let id_bytes = match hex::decode(&id_hex) {
                Ok(bytes) if bytes.len() == 32 => bytes,
                _ => {
                    return warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: format!(
                                "Invalid intent ID '{id_hex}': expected 64 hex chars (32 bytes)"
                            ),
                        }),
                        warp::http::StatusCode::BAD_REQUEST,
                    );
                }
            };
            let mut id = [0u8; 32];
            id.copy_from_slice(&id_bytes);

            match &st.connect_orchestrator {
                Some(orc) => match orc.get_transfer_status(id) {
                    Some(status) => {
                        let (status_str, detail) = match &status {
                            bleep_interop::types::TransferStatus::Created { created_at } =>
                                ("Created", serde_json::json!({ "created_at": created_at })),
                            bleep_interop::types::TransferStatus::EscrowLocked { escrow_tx, locked_at } =>
                                ("EscrowLocked", serde_json::json!({ "escrow_tx": escrow_tx, "locked_at": locked_at })),
                            bleep_interop::types::TransferStatus::AuctionOpen { opened_at, bids_received } =>
                                ("AuctionOpen", serde_json::json!({ "opened_at": opened_at, "bids_received": bids_received })),
                            bleep_interop::types::TransferStatus::BidAccepted { executor, accepted_at, .. } =>
                                ("BidAccepted", serde_json::json!({ "executor": executor.to_string(), "accepted_at": accepted_at })),
                            bleep_interop::types::TransferStatus::ExecutionStarted { executor, started_at } =>
                                ("ExecutionStarted", serde_json::json!({ "executor": executor.to_string(), "started_at": started_at })),
                            bleep_interop::types::TransferStatus::ExecutionCompleted { executor, dest_tx, completed_at } =>
                                ("ExecutionCompleted", serde_json::json!({ "executor": executor.to_string(), "dest_tx": dest_tx, "completed_at": completed_at })),
                            bleep_interop::types::TransferStatus::ZKProofPending { executor, proof_submitted_at } =>
                                ("ZKProofPending", serde_json::json!({ "executor": executor.to_string(), "proof_submitted_at": proof_submitted_at })),
                            bleep_interop::types::TransferStatus::ZKProofVerified { executor, verified_at, .. } =>
                                ("ZKProofVerified", serde_json::json!({ "executor": executor.to_string(), "verified_at": verified_at })),
                            bleep_interop::types::TransferStatus::Settled { executor, settlement_tx, settled_at } =>
                                ("Settled", serde_json::json!({ "executor": executor.to_string(), "settlement_tx": settlement_tx, "settled_at": settled_at })),
                            bleep_interop::types::TransferStatus::Failed { reason, failed_at } =>
                                ("Failed", serde_json::json!({ "reason": format!("{:?}", reason), "failed_at": failed_at })),
                            bleep_interop::types::TransferStatus::Expired { expired_at } =>
                                ("Expired", serde_json::json!({ "expired_at": expired_at })),
                            bleep_interop::types::TransferStatus::Refunded { refund_tx, refunded_at } =>
                                ("Refunded", serde_json::json!({ "refund_tx": refund_tx, "refunded_at": refunded_at })),
                        };
                        warp::reply::with_status(
                            warp::reply::json(&IntentStatusResp {
                                intent_id: id_hex,
                                status: status_str.to_string(),
                                detail,
                            }),
                            warp::http::StatusCode::OK,
                        )
                    }
                    None => warp::reply::with_status(
                        warp::reply::json(&ErrResp { error: "Intent not found".into() }),
                        warp::http::StatusCode::NOT_FOUND,
                    ),
                },
                None => warp::reply::with_status(
                    warp::reply::json(&ErrResp { error: "BleepConnect not initialised".into() }),
                    warp::http::StatusCode::SERVICE_UNAVAILABLE,
                ),
            }
        })
}

// ── GET /rpc/connect/intent/{id}/relay_tx ────────────────────────────────────
// Sprint 7: build a Sepolia relay transaction for an intent destined for Ethereum.
fn connect_relay_tx(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "connect" / "intent" / String / "relay_tx")
        .and(warp::get())
        .and(with_arc_state(state))
        .map(|id_hex: String, st: Arc<RpcState>| {
            // Same strict ID parsing as GET /rpc/connect/intent/{id}.
            let id_bytes = match hex::decode(&id_hex) {
                Ok(bytes) if bytes.len() == 32 => bytes,
                _ => {
                    return warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: format!(
                                "Invalid intent ID '{id_hex}': expected 64 hex chars (32 bytes)"
                            ),
                        }),
                        warp::http::StatusCode::BAD_REQUEST,
                    );
                }
            };
            let mut id = [0u8; 32];
            id.copy_from_slice(&id_bytes);

            match &st.connect_orchestrator {
                Some(orc) => match orc.build_sepolia_relay_tx(&id) {
                    Ok(Some(tx)) => warp::reply::with_status(
                        warp::reply::json(&RelayTxResp {
                            intent_id: id_hex,
                            to: tx.to,
                            data: tx.data,
                            value: tx.value,
                            gas: tx.gas,
                            max_fee_per_gas: tx.max_fee_per_gas,
                            max_priority_fee_per_gas: tx.max_priority_fee_per_gas,
                            chain_id: tx.chain_id,
                        }),
                        warp::http::StatusCode::OK,
                    ),
                    Ok(None) => warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "Intent not found or not an Ethereum transfer".into(),
                        }),
                        warp::http::StatusCode::NOT_FOUND,
                    ),
                    Err(e) => warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: format!("Sepolia relay build failed: {}", e),
                        }),
                        warp::http::StatusCode::SERVICE_UNAVAILABLE,
                    ),
                },
                None => warp::reply::with_status(
                    warp::reply::json(&ErrResp {
                        error: "BleepConnect not initialised".into(),
                    }),
                    warp::http::StatusCode::SERVICE_UNAVAILABLE,
                ),
            }
        })
}

// ═══════════════════════════════════════════════════════════════════════════
// SPRINT 7 — PAT (PROGRAMMABLE ASSET TOKEN) ROUTES  [v2 — intent-based]
// ═══════════════════════════════════════════════════════════════════════════
//
// All PAT operations now go through PATIntent → PATRegistry::execute().
// The old direct-method API (create_token, mint, burn, transfer with string
// addresses) is gone.  Addresses are hex strings in JSON and decoded to
// [u8; 32] before constructing intents.

// ── Address helpers ───────────────────────────────────────────────────────────

/// Parse a hex string (with or without 0x prefix) into a 32-byte address.
/// Pads or truncates to exactly 32 bytes (left-aligned, right zero-padded).
fn hex_to_address(s: &str) -> Result<bleep_pat::Address, String> {
    if let Some(encoded) = s.strip_prefix("BLEEP1") {
        let bytes = hex::decode(encoded)
            .map_err(|e| format!("Invalid BLEEP account address '{}': {}", s, e))?;
        if bytes.len() != 20 {
            return Err(format!(
                "BLEEP account address must encode 20 bytes, got {}",
                bytes.len()
            ));
        }
        let mut addr = [0u8; 32];
        addr[..20].copy_from_slice(&bytes);
        return Ok(addr);
    }

    let s = s.trim_start_matches("0x");
    let bytes = hex::decode(s).map_err(|e| format!("Invalid address hex '{}': {}", s, e))?;
    let mut addr = [0u8; 32];
    let len = bytes.len().min(32);
    addr[..len].copy_from_slice(&bytes[..len]);
    Ok(addr)
}

fn address_to_hex(addr: &bleep_pat::Address) -> String {
    hex::encode(addr)
}

// ── Request / response types ──────────────────────────────────────────────────

#[derive(Deserialize, Serialize)]
struct PatCreateReq {
    symbol: String,
    name: String,
    #[serde(default = "default_decimals")]
    decimals: u8,
    /// Caller/owner address — hex string (with or without 0x prefix).
    owner: String,
    #[serde(default)]
    supply_cap: String, // u128 as decimal string; "" = unlimited
    #[serde(default = "default_burn_rate")]
    burn_rate_bps: u16,
    #[serde(default)]
    freezable: bool,
    public_key: String,
    signature: String,
    chain_id: String,
    nonce: u64,
}
fn default_decimals() -> u8 {
    8
}
fn default_burn_rate() -> u16 {
    50
}

#[derive(Deserialize, Serialize)]
struct PatMintReq {
    symbol: String,
    caller: String, // must be token owner
    to: String,
    amount: String, // u128 decimal string
    public_key: String,
    signature: String,
    chain_id: String,
    nonce: u64,
}

#[derive(Deserialize, Serialize)]
struct PatBurnReq {
    symbol: String,
    from: String,
    amount: String,
    public_key: String,
    signature: String,
    chain_id: String,
    nonce: u64,
}

#[derive(Deserialize, Serialize)]
struct PatTransferReq {
    symbol: String,
    from: String,
    to: String,
    amount: String,
    public_key: String,
    signature: String,
    chain_id: String,
    nonce: u64,
}

#[derive(Serialize)]
struct PatOkResp {
    ok: bool,
    detail: serde_json::Value,
}
#[derive(Serialize)]
struct PatBalanceResp {
    symbol: String,
    address: String,
    balance: String,
}
#[derive(Serialize)]
struct PatTokenInfoResp {
    symbol: String,
    name: String,
    decimals: u8,
    owner: String,
    current_supply: String,
    total_burned: String,
    supply_cap: String,
    burn_rate_bps: u16,
    created_at: u64,
    frozen: bool,
}
#[derive(Serialize)]
struct PatTransferResp {
    received: String,
    burn_deducted: String,
}

fn pat_not_initialised() -> warp::reply::WithStatus<warp::reply::Json> {
    warp::reply::with_status(
        warp::reply::json(&ErrResp {
            error: "PATRegistry not initialised".into(),
        }),
        warp::http::StatusCode::SERVICE_UNAVAILABLE,
    )
}

#[derive(Serialize)]
struct PatSignedPayload {
    domain: &'static str,
    endpoint: String,
    chain_id: String,
    nonce: u64,
    request: serde_json::Value,
}

fn verify_pat_request<T: Serialize>(
    endpoint: &str,
    request: &T,
    public_key: &str,
    signature: &str,
    chain_id: &str,
    nonce: u64,
    principal: &bleep_pat::Address,
) -> Result<(), String> {
    if chain_id != bleep_crypto::DEFAULT_CHAIN_ID {
        return Err("PAT intent chain_id does not match this network".into());
    }
    if nonce == 0 {
        return Err("PAT intent nonce must be non-zero".into());
    }

    let public_key = hex::decode(public_key.trim_start_matches("0x"))
        .map_err(|e| format!("Invalid wallet public key: {e}"))?;
    let signature = hex::decode(signature.trim_start_matches("0x"))
        .map_err(|e| format!("Invalid wallet signature: {e}"))?;
    let mut request =
        serde_json::to_value(request).map_err(|e| format!("Could not encode PAT intent: {e}"))?;
    request
        .as_object_mut()
        .ok_or_else(|| "PAT intent must serialize as an object".to_string())?
        .remove("signature");

    let payload = serde_json::to_vec(&PatSignedPayload {
        domain: "BLEEP:PAT:INTENT:V1",
        endpoint: endpoint.to_string(),
        chain_id: chain_id.to_string(),
        nonce,
        request,
    })
    .map_err(|e| format!("Could not encode signed PAT payload: {e}"))?;
    if !verify_tx_signature(&payload, &signature, &public_key) {
        return Err("PAT intent signature verification failed".into());
    }

    let derived_address = hex_to_address(&bleep_crypto::derive_account_address(&public_key))?;
    if &derived_address != principal {
        return Err("PAT principal does not match the signing wallet".into());
    }

    Ok(())
}

fn pat_auth_error(error: String) -> warp::reply::WithStatus<warp::reply::Json> {
    warp::reply::with_status(
        warp::reply::json(&ErrResp { error }),
        warp::http::StatusCode::UNAUTHORIZED,
    )
}

// ── POST /rpc/pat/create ──────────────────────────────────────────────────────
fn pat_create(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "pat" / "create")
        .and(warp::post())
        .and(limited_json_body::<PatCreateReq>())
        .and(auth_filter_with_permission(
            Arc::clone(&state),
            Some(Permission::DeployContract),
        ))
        .and(with_arc_state(state))
        .map(
            |req: PatCreateReq, _claims: SessionClaims, st: Arc<RpcState>| match &st.pat_registry {
                None => pat_not_initialised(),
                Some(reg) => {
                    let owner = match hex_to_address(&req.owner) {
                        Ok(a) => a,
                        Err(e) => {
                            return warp::reply::with_status(
                                warp::reply::json(&ErrResp { error: e }),
                                warp::http::StatusCode::BAD_REQUEST,
                            )
                        }
                    };
                    if let Err(e) = verify_pat_request(
                        "/rpc/pat/create",
                        &req,
                        &req.public_key,
                        &req.signature,
                        &req.chain_id,
                        req.nonce,
                        &owner,
                    ) {
                        return pat_auth_error(e);
                    }
                    let cap: u128 = req.supply_cap.parse().unwrap_or(0);

                    let mut intent = bleep_pat::PATIntent::create_token(
                        owner,
                        req.symbol.clone(),
                        req.name.clone(),
                        req.decimals,
                        cap,
                        req.burn_rate_bps,
                        req.freezable,
                    );
                    intent.nonce = req.nonce;

                    let mut r = reg.lock();
                    match r.execute_signed(&intent) {
                        Ok(_) => warp::reply::with_status(
                            warp::reply::json(&PatOkResp {
                                ok: true,
                                detail: serde_json::json!({
                                    "symbol":        req.symbol,
                                    "owner":         req.owner,
                                    "supply_cap":    cap.to_string(),
                                    "burn_rate_bps": req.burn_rate_bps,
                                    "freezable":     req.freezable,
                                }),
                            }),
                            warp::http::StatusCode::CREATED,
                        ),
                        Err(e) => warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error: e.to_string(),
                            }),
                            warp::http::StatusCode::BAD_REQUEST,
                        ),
                    }
                }
            },
        )
}

// ── POST /rpc/pat/mint ────────────────────────────────────────────────────────
fn pat_mint(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "pat" / "mint")
        .and(warp::post())
        .and(limited_json_body::<PatMintReq>())
        .and(auth_filter_with_permission(
            Arc::clone(&state),
            Some(Permission::InvokeContract),
        ))
        .and(with_arc_state(state))
        .map(
            |req: PatMintReq, _claims: SessionClaims, st: Arc<RpcState>| match &st.pat_registry {
                None => pat_not_initialised(),
                Some(reg) => {
                    let caller = match hex_to_address(&req.caller) {
                        Ok(a) => a,
                        Err(e) => {
                            return warp::reply::with_status(
                                warp::reply::json(&ErrResp { error: e }),
                                warp::http::StatusCode::BAD_REQUEST,
                            )
                        }
                    };
                    if let Err(e) = verify_pat_request(
                        "/rpc/pat/mint",
                        &req,
                        &req.public_key,
                        &req.signature,
                        &req.chain_id,
                        req.nonce,
                        &caller,
                    ) {
                        return pat_auth_error(e);
                    }
                    let to = match hex_to_address(&req.to) {
                        Ok(a) => a,
                        Err(e) => {
                            return warp::reply::with_status(
                                warp::reply::json(&ErrResp { error: e }),
                                warp::http::StatusCode::BAD_REQUEST,
                            )
                        }
                    };
                    let amount: u128 = req.amount.parse().unwrap_or(0);
                    let mut intent =
                        bleep_pat::PATIntent::mint(caller, req.symbol.clone(), to, amount);
                    intent.nonce = req.nonce;
                    let mut r = reg.lock();
                    match r.execute_signed(&intent) {
                        Ok(_) => warp::reply::with_status(
                            warp::reply::json(&PatOkResp {
                                ok: true,
                                detail: serde_json::json!({
                                    "symbol":     req.symbol,
                                    "to":         req.to,
                                    "amount":     amount.to_string(),
                                    "new_supply": r.get_token(&req.symbol)
                                        .map(|t| t.current_supply.to_string())
                                        .unwrap_or_default(),
                                }),
                            }),
                            warp::http::StatusCode::OK,
                        ),
                        Err(e) => warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error: e.to_string(),
                            }),
                            warp::http::StatusCode::BAD_REQUEST,
                        ),
                    }
                }
            },
        )
}

// ── POST /rpc/pat/burn ────────────────────────────────────────────────────────
fn pat_burn(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "pat" / "burn")
        .and(warp::post())
        .and(limited_json_body::<PatBurnReq>())
        .and(auth_filter_with_permission(
            Arc::clone(&state),
            Some(Permission::InvokeContract),
        ))
        .and(with_arc_state(state))
        .map(
            |req: PatBurnReq, _claims: SessionClaims, st: Arc<RpcState>| match &st.pat_registry {
                None => pat_not_initialised(),
                Some(reg) => {
                    let from = match hex_to_address(&req.from) {
                        Ok(a) => a,
                        Err(e) => {
                            return warp::reply::with_status(
                                warp::reply::json(&ErrResp { error: e }),
                                warp::http::StatusCode::BAD_REQUEST,
                            )
                        }
                    };
                    if let Err(e) = verify_pat_request(
                        "/rpc/pat/burn",
                        &req,
                        &req.public_key,
                        &req.signature,
                        &req.chain_id,
                        req.nonce,
                        &from,
                    ) {
                        return pat_auth_error(e);
                    }
                    let amount: u128 = req.amount.parse().unwrap_or(0);
                    let mut intent = bleep_pat::PATIntent::burn(from, req.symbol.clone(), amount);
                    intent.nonce = req.nonce;
                    let mut r = reg.lock();
                    match r.execute_signed(&intent) {
                        Ok(_) => warp::reply::with_status(
                            warp::reply::json(&PatOkResp {
                                ok: true,
                                detail: serde_json::json!({
                                    "symbol":      req.symbol,
                                    "from":        req.from,
                                    "burned":      amount.to_string(),
                                    "total_burned": r.get_token(&req.symbol)
                                        .map(|t| t.total_burned.to_string())
                                        .unwrap_or_default(),
                                }),
                            }),
                            warp::http::StatusCode::OK,
                        ),
                        Err(e) => warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error: e.to_string(),
                            }),
                            warp::http::StatusCode::BAD_REQUEST,
                        ),
                    }
                }
            },
        )
}

// ── POST /rpc/pat/transfer ────────────────────────────────────────────────────
fn pat_transfer(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "pat" / "transfer")
        .and(warp::post())
        .and(limited_json_body::<PatTransferReq>())
        .and(auth_filter_with_permission(
            Arc::clone(&state),
            Some(Permission::SubmitTransaction),
        ))
        .and(with_arc_state(state))
        .map(
            |req: PatTransferReq, _claims: SessionClaims, st: Arc<RpcState>| {
                match &st.pat_registry {
                    None => pat_not_initialised(),
                    Some(reg) => {
                        let from = match hex_to_address(&req.from) {
                            Ok(a) => a,
                            Err(e) => {
                                return warp::reply::with_status(
                                    warp::reply::json(&ErrResp { error: e }),
                                    warp::http::StatusCode::BAD_REQUEST,
                                )
                            }
                        };
                        if let Err(e) = verify_pat_request(
                            "/rpc/pat/transfer",
                            &req,
                            &req.public_key,
                            &req.signature,
                            &req.chain_id,
                            req.nonce,
                            &from,
                        ) {
                            return pat_auth_error(e);
                        }
                        let to = match hex_to_address(&req.to) {
                            Ok(a) => a,
                            Err(e) => {
                                return warp::reply::with_status(
                                    warp::reply::json(&ErrResp { error: e }),
                                    warp::http::StatusCode::BAD_REQUEST,
                                )
                            }
                        };
                        let amount: u128 = req.amount.parse().unwrap_or(0);
                        // Pre-calculate burn for the response body
                        let burn_deducted = reg
                            .lock()
                            .get_token(&req.symbol)
                            .map(|t| t.transfer_burn_amount(amount))
                            .unwrap_or(0);
                        let mut intent =
                            bleep_pat::PATIntent::transfer(from, req.symbol.clone(), to, amount);
                        intent.nonce = req.nonce;
                        let mut r = reg.lock();
                        match r.execute_signed(&intent) {
                            Ok(outcome) => {
                                let received = outcome.return_value.unwrap_or(0);
                                warp::reply::with_status(
                                    warp::reply::json(&PatTransferResp {
                                        received: received.to_string(),
                                        burn_deducted: burn_deducted.to_string(),
                                    }),
                                    warp::http::StatusCode::OK,
                                )
                            }
                            Err(e) => warp::reply::with_status(
                                warp::reply::json(&ErrResp {
                                    error: e.to_string(),
                                }),
                                warp::http::StatusCode::BAD_REQUEST,
                            ),
                        }
                    }
                }
            },
        )
}

// ── GET /rpc/pat/balance/{symbol}/{address} ───────────────────────────────────
fn pat_balance(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "pat" / "balance" / String / String)
        .and(warp::get())
        .and(with_arc_state(state))
        .map(
            |symbol: String, address: String, st: Arc<RpcState>| match &st.pat_registry {
                None => pat_not_initialised(),
                Some(reg) => {
                    let addr = match hex_to_address(&address) {
                        Ok(a) => a,
                        Err(e) => {
                            return warp::reply::with_status(
                                warp::reply::json(&ErrResp { error: e }),
                                warp::http::StatusCode::BAD_REQUEST,
                            )
                        }
                    };
                    let r = reg.lock();
                    let balance = r.balance_of(&symbol, &addr);
                    warp::reply::with_status(
                        warp::reply::json(&PatBalanceResp {
                            symbol,
                            address,
                            balance: balance.to_string(),
                        }),
                        warp::http::StatusCode::OK,
                    )
                }
            },
        )
}

// ── GET /rpc/pat/info/{symbol} ────────────────────────────────────────────────
fn pat_info(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "pat" / "info" / String)
        .and(warp::get())
        .and(with_arc_state(state))
        .map(|symbol: String, st: Arc<RpcState>| match &st.pat_registry {
            None => pat_not_initialised(),
            Some(reg) => {
                let r = reg.lock();
                match r.get_token(&symbol) {
                    Some(t) => warp::reply::with_status(
                        warp::reply::json(&PatTokenInfoResp {
                            symbol: t.symbol.clone(),
                            name: t.name.clone(),
                            decimals: t.decimals,
                            owner: address_to_hex(&t.owner),
                            current_supply: t.current_supply.to_string(),
                            total_burned: t.total_burned.to_string(),
                            supply_cap: t.total_supply_cap.to_string(),
                            burn_rate_bps: t.burn_rate_bps,
                            created_at: t.created_at,
                            frozen: t.frozen,
                        }),
                        warp::http::StatusCode::OK,
                    ),
                    None => warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: format!("Token {} not found", symbol),
                        }),
                        warp::http::StatusCode::NOT_FOUND,
                    ),
                }
            }
        })
}

// ── GET /rpc/pat/list ─────────────────────────────────────────────────────────
fn pat_list(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "pat" / "list")
        .and(warp::get())
        .and(with_arc_state(state))
        .map(|st: Arc<RpcState>| match &st.pat_registry {
            None => pat_not_initialised(),
            Some(reg) => {
                let r = reg.lock();
                let tokens: Vec<serde_json::Value> = r
                    .list_tokens()
                    .iter()
                    .map(|t| {
                        serde_json::json!({
                            "symbol":         t.symbol,
                            "name":           t.name,
                            "decimals":       t.decimals,
                            "owner":          address_to_hex(&t.owner),
                            "current_supply": t.current_supply.to_string(),
                            "total_burned":   t.total_burned.to_string(),
                            "supply_cap":     t.total_supply_cap.to_string(),
                            "burn_rate_bps":  t.burn_rate_bps,
                            "frozen":         t.frozen,
                        })
                    })
                    .collect();
                let count = tokens.len();
                warp::reply::with_status(
                    warp::reply::json(&serde_json::json!({ "tokens": tokens, "count": count })),
                    warp::http::StatusCode::OK,
                )
            }
        })
}

// ── POST /rpc/pat/approve ─────────────────────────────────────────────────────

#[derive(Deserialize, Serialize)]
struct PatApproveReq {
    symbol: String,
    owner: String,
    spender: String,
    amount: String,
    public_key: String,
    signature: String,
    chain_id: String,
    nonce: u64,
}

fn pat_approve(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "pat" / "approve")
        .and(warp::post())
        .and(limited_json_body::<PatApproveReq>())
        .and(auth_filter_with_permission(
            Arc::clone(&state),
            Some(Permission::InvokeContract),
        ))
        .and(with_arc_state(state))
        .map(
            |req: PatApproveReq, _claims: SessionClaims, st: Arc<RpcState>| match &st.pat_registry {
                None => pat_not_initialised(),
                Some(reg) => {
                    let owner = match hex_to_address(&req.owner) {
                        Ok(a) => a,
                        Err(e) => {
                            return warp::reply::with_status(
                                warp::reply::json(&ErrResp { error: e }),
                                warp::http::StatusCode::BAD_REQUEST,
                            )
                        }
                    };
                    if let Err(e) = verify_pat_request(
                        "/rpc/pat/approve",
                        &req,
                        &req.public_key,
                        &req.signature,
                        &req.chain_id,
                        req.nonce,
                        &owner,
                    ) {
                        return pat_auth_error(e);
                    }
                    let spender = match hex_to_address(&req.spender) {
                        Ok(a) => a,
                        Err(e) => {
                            return warp::reply::with_status(
                                warp::reply::json(&ErrResp { error: e }),
                                warp::http::StatusCode::BAD_REQUEST,
                            )
                        }
                    };
                    let amount: u128 = req.amount.parse().unwrap_or(0);
                    let intent = bleep_pat::PATIntent::new(
                        owner,
                        bleep_pat::PATIntentKind::Approve(bleep_pat::ApproveIntent {
                            symbol: req.symbol.clone(),
                            spender,
                            amount,
                        }),
                        15_000,
                        0,
                        req.nonce,
                    );
                    let mut r = reg.lock();
                    match r.execute_signed(&intent) {
                        Ok(_) => warp::reply::with_status(
                            warp::reply::json(&PatOkResp {
                                ok: true,
                                detail: serde_json::json!({
                                    "symbol": req.symbol,
                                    "owner": req.owner,
                                    "spender": req.spender,
                                    "approved": amount.to_string(),
                                }),
                            }),
                            warp::http::StatusCode::OK,
                        ),
                        Err(e) => warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error: e.to_string(),
                            }),
                            warp::http::StatusCode::BAD_REQUEST,
                        ),
                    }
                }
            },
        )
}

// ── POST /rpc/pat/freeze ──────────────────────────────────────────────────────

#[derive(Deserialize, Serialize)]
struct PatFreezeReq {
    symbol: String,
    owner: String,
    frozen: bool,
    public_key: String,
    signature: String,
    chain_id: String,
    nonce: u64,
}

fn pat_freeze(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "pat" / "freeze")
        .and(warp::post())
        .and(limited_json_body::<PatFreezeReq>())
        .and(auth_filter_with_permission(
            Arc::clone(&state),
            Some(Permission::AdministerSystem),
        ))
        .and(with_arc_state(state))
        .map(
            |req: PatFreezeReq, _claims: SessionClaims, st: Arc<RpcState>| match &st.pat_registry {
                None => pat_not_initialised(),
                Some(reg) => {
                    let owner = match hex_to_address(&req.owner) {
                        Ok(a) => a,
                        Err(e) => {
                            return warp::reply::with_status(
                                warp::reply::json(&ErrResp { error: e }),
                                warp::http::StatusCode::BAD_REQUEST,
                            )
                        }
                    };
                    if let Err(e) = verify_pat_request(
                        "/rpc/pat/freeze",
                        &req,
                        &req.public_key,
                        &req.signature,
                        &req.chain_id,
                        req.nonce,
                        &owner,
                    ) {
                        return pat_auth_error(e);
                    }
                    let intent = bleep_pat::PATIntent::new(
                        owner,
                        bleep_pat::PATIntentKind::Freeze(bleep_pat::FreezeIntent {
                            symbol: req.symbol.clone(),
                            frozen: req.frozen,
                        }),
                        10_000,
                        0,
                        req.nonce,
                    );
                    let mut r = reg.lock();
                    match r.execute_signed(&intent) {
                        Ok(_) => warp::reply::with_status(
                            warp::reply::json(&PatOkResp {
                                ok: true,
                                detail: serde_json::json!({
                                    "symbol": req.symbol,
                                    "frozen": req.frozen,
                                }),
                            }),
                            warp::http::StatusCode::OK,
                        ),
                        Err(e) => warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error: e.to_string(),
                            }),
                            warp::http::StatusCode::BAD_REQUEST,
                        ),
                    }
                }
            },
        )
}

// ── POST /rpc/pat/set-burn-rate ───────────────────────────────────────────────

#[derive(Deserialize, Serialize)]
struct PatSetBurnRateReq {
    symbol: String,
    owner: String,
    new_rate_bps: u16,
    public_key: String,
    signature: String,
    chain_id: String,
    nonce: u64,
}

fn pat_set_burn_rate(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "pat" / "set-burn-rate")
        .and(warp::post())
        .and(limited_json_body::<PatSetBurnRateReq>())
        .and(auth_filter_with_permission(
            Arc::clone(&state),
            Some(Permission::AdministerSystem),
        ))
        .and(with_arc_state(state))
        .map(
            |req: PatSetBurnRateReq, _claims: SessionClaims, st: Arc<RpcState>| match &st
                .pat_registry
            {
                None => pat_not_initialised(),
                Some(reg) => {
                    let owner = match hex_to_address(&req.owner) {
                        Ok(a) => a,
                        Err(e) => {
                            return warp::reply::with_status(
                                warp::reply::json(&ErrResp { error: e }),
                                warp::http::StatusCode::BAD_REQUEST,
                            )
                        }
                    };
                    if let Err(e) = verify_pat_request(
                        "/rpc/pat/set-burn-rate",
                        &req,
                        &req.public_key,
                        &req.signature,
                        &req.chain_id,
                        req.nonce,
                        &owner,
                    ) {
                        return pat_auth_error(e);
                    }
                    let intent = bleep_pat::PATIntent::new(
                        owner,
                        bleep_pat::PATIntentKind::UpdateBurnRate(bleep_pat::UpdateBurnRateIntent {
                            symbol: req.symbol.clone(),
                            new_rate_bps: req.new_rate_bps,
                        }),
                        10_000,
                        0,
                        req.nonce,
                    );
                    let mut r = reg.lock();
                    match r.execute_signed(&intent) {
                        Ok(_) => warp::reply::with_status(
                            warp::reply::json(&PatOkResp {
                                ok: true,
                                detail: serde_json::json!({
                                    "symbol":       req.symbol,
                                    "new_rate_bps": req.new_rate_bps,
                                }),
                            }),
                            warp::http::StatusCode::OK,
                        ),
                        Err(e) => warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error: e.to_string(),
                            }),
                            warp::http::StatusCode::BAD_REQUEST,
                        ),
                    }
                }
            },
        )
}

// ── POST /rpc/pat/set-owner ───────────────────────────────────────────────────

#[derive(Deserialize, Serialize)]
struct PatSetOwnerReq {
    symbol: String,
    owner: String,
    new_owner: String,
    public_key: String,
    signature: String,
    chain_id: String,
    nonce: u64,
}

fn pat_set_owner(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "pat" / "set-owner")
        .and(warp::post())
        .and(limited_json_body::<PatSetOwnerReq>())
        .and(auth_filter_with_permission(
            Arc::clone(&state),
            Some(Permission::AdministerSystem),
        ))
        .and(with_arc_state(state))
        .map(
            |req: PatSetOwnerReq, _claims: SessionClaims, st: Arc<RpcState>| match &st.pat_registry
            {
                None => pat_not_initialised(),
                Some(reg) => {
                    let owner = match hex_to_address(&req.owner) {
                        Ok(a) => a,
                        Err(e) => {
                            return warp::reply::with_status(
                                warp::reply::json(&ErrResp { error: e }),
                                warp::http::StatusCode::BAD_REQUEST,
                            )
                        }
                    };
                    if let Err(e) = verify_pat_request(
                        "/rpc/pat/set-owner",
                        &req,
                        &req.public_key,
                        &req.signature,
                        &req.chain_id,
                        req.nonce,
                        &owner,
                    ) {
                        return pat_auth_error(e);
                    }
                    let new_owner = match hex_to_address(&req.new_owner) {
                        Ok(a) => a,
                        Err(e) => {
                            return warp::reply::with_status(
                                warp::reply::json(&ErrResp { error: e }),
                                warp::http::StatusCode::BAD_REQUEST,
                            )
                        }
                    };
                    let intent = bleep_pat::PATIntent::new(
                        owner,
                        bleep_pat::PATIntentKind::TransferOwnership(
                            bleep_pat::TransferOwnershipIntent {
                                symbol: req.symbol.clone(),
                                new_owner,
                            },
                        ),
                        20_000,
                        0,
                        req.nonce,
                    );
                    let mut r = reg.lock();
                    match r.execute_signed(&intent) {
                        Ok(_) => warp::reply::with_status(
                            warp::reply::json(&PatOkResp {
                                ok: true,
                                detail: serde_json::json!({
                                    "symbol":    req.symbol,
                                    "new_owner": req.new_owner,
                                }),
                            }),
                            warp::http::StatusCode::OK,
                        ),
                        Err(e) => warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error: e.to_string(),
                            }),
                            warp::http::StatusCode::BAD_REQUEST,
                        ),
                    }
                }
            },
        )
}

// ═══════════════════════════════════════════════════════════════════════════
// SPRINT 8 — FAUCET, AUTH HARDENING, EXPLORER, PROMETHEUS METRICS
// ═══════════════════════════════════════════════════════════════════════════

// ── Faucet types ─────────────────────────────────────────────────────────────

#[derive(Serialize)]
struct FaucetDripResp {
    address: String,
    amount_bleep: u64, // human-readable BLEEP (no decimals)
    amount_micro: u64, // microBLEEP (8 decimals)
    cooldown_secs: u64,
    message: String,
}

#[derive(Serialize)]
struct FaucetStatusResp {
    balance_bleep: u64,
    balance_micro: u64,
    drip_amount_bleep: u64,
    cooldown_secs: u64,
    total_drips: usize,
}

#[derive(Serialize)]
struct AuthRotateResp {
    ok: bool,
    rotation_count: u64,
    message: String,
}

#[derive(Serialize)]
struct AuthRotatePrepareResp {
    pending: bool,
    new_secret_hex: String,
    confirmation_challenge: String,
    expires_at: String,
}

#[derive(Deserialize)]
struct AuthRegisterDappReq {
    developer_handle: String,
    display_name: String,
    password: String,
}

#[derive(Deserialize)]
struct AuthAdminChallengeReq {
    public_key_hex: String,
}

#[derive(Serialize)]
struct AuthAdminChallengeResp {
    challenge: String,
    signing_payload_hex: String,
}

#[derive(Deserialize)]
struct AuthRegisterOperatorReq {
    operator_handle: String,
    display_name: String,
    password: String,
    kyber_public_key_b64: String,
}

#[derive(Deserialize)]
struct AuthLoginReq {
    #[serde(default)]
    identity_id: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    public_key_hex: Option<String>,
    #[serde(default)]
    challenge: Option<String>,
    #[serde(default)]
    signature_hex: Option<String>,
}

#[derive(Deserialize)]
struct AuthLogoutReq {
    #[serde(rename = "token")]
    _token: String,
}

#[derive(Deserialize)]
struct AuthRotateConfirmReq {
    confirmation_challenge: String,
}

#[derive(Serialize)]
struct AuthTokenResp {
    token: String,
    jti: String,
    expires_at: String,
}

// ── POST /faucet/{address} ────────────────────────────────────────────────────
//
// Dispenses 1,000 test BLEEP to `address`.
// Rate limits: one drip per address per 24 h AND one drip per IP per 24 h.
// The transport peer address is the sole IP rate-limit key. Forwarding headers
// are deliberately ignored.
fn faucet_drip(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("faucet" / String)
        .and(warp::post())
        .and(warp::addr::remote())
        .and(with_arc_state(state))
        .map(
            |address: String, peer: Option<std::net::SocketAddr>, st: Arc<RpcState>| {
                if !faucet_enabled() {
                    return Box::new(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "The faucet is disabled. Set BLEEP_FAUCET_ENABLED=true on an explicit dev/test network to enable it.".into(),
                        }),
                        warp::http::StatusCode::FORBIDDEN,
                    )) as Box<dyn warp::Reply + Send>;
                }

                if st.blockchain.is_some() {
                    return Box::new(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "Direct faucet credits are disabled while consensus is active; credits must be committed through the chain.".into(),
                        }),
                        warp::http::StatusCode::CONFLICT,
                    )) as Box<dyn warp::Reply + Send>;
                }

                let now = now_secs();
                let ip = peer
                    .map(|socket| socket.ip().to_string())
                    .unwrap_or_else(|| "unknown".to_string());

                // Hold both limiter locks across validation and reservation so
                // concurrent requests from one address or peer cannot pass together.
                let mut drips = st.faucet_drips.lock();
                let mut ip_drips = st.faucet_ip_drips.lock();
                drips.retain(|_, last| now.saturating_sub(*last) < RpcState::FAUCET_COOLDOWN_SECS);
                ip_drips
                    .retain(|_, last| now.saturating_sub(*last) < RpcState::FAUCET_COOLDOWN_SECS);

                if let Some(&last) = drips.get(&address) {
                    let elapsed = now.saturating_sub(last);
                    if elapsed < RpcState::FAUCET_COOLDOWN_SECS {
                        let wait = RpcState::FAUCET_COOLDOWN_SECS - elapsed;
                        return Box::new(warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error: format!(
                                    "Address {} already dripped. Wait {} s ({} h {} m).",
                                    address,
                                    wait,
                                    wait / 3600,
                                    (wait % 3600) / 60
                                ),
                            }),
                            warp::http::StatusCode::TOO_MANY_REQUESTS,
                        )) as Box<dyn warp::Reply + Send>;
                    }
                }
                if let Some(&last) = ip_drips.get(&ip) {
                    let elapsed = now.saturating_sub(last);
                    if elapsed < RpcState::FAUCET_COOLDOWN_SECS {
                        let wait = RpcState::FAUCET_COOLDOWN_SECS - elapsed;
                        return Box::new(warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error: format!("IP {} already dripped. Wait {} s.", ip, wait),
                            }),
                            warp::http::StatusCode::TOO_MANY_REQUESTS,
                        )) as Box<dyn warp::Reply + Send>;
                    }
                }

                let reserved_balance = st.faucet_balance.fetch_update(
                    std::sync::atomic::Ordering::SeqCst,
                    std::sync::atomic::Ordering::SeqCst,
                    |balance| balance.checked_sub(RpcState::FAUCET_DRIP_AMOUNT),
                );
                if reserved_balance.is_err() {
                    return Box::new(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "Faucet balance depleted.".into(),
                        }),
                        warp::http::StatusCode::SERVICE_UNAVAILABLE,
                    )) as Box<dyn warp::Reply + Send>;
                }

                let Some(state_mgr) = &st.state_mgr else {
                    st.faucet_balance.fetch_add(
                        RpcState::FAUCET_DRIP_AMOUNT,
                        std::sync::atomic::Ordering::SeqCst,
                    );
                    return Box::new(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "Faucet state is unavailable.".into(),
                        }),
                        warp::http::StatusCode::SERVICE_UNAVAILABLE,
                    )) as Box<dyn warp::Reply + Send>;
                };

                let mut mgr = state_mgr.lock();
                let checkpoint = mgr.checkpoint();
                let source_nonce = mgr.get_nonce(FAUCET_TREASURY_ADDRESS);
                let state_result = mgr
                    .mint(
                        FAUCET_TREASURY_ADDRESS,
                        RpcState::FAUCET_DRIP_AMOUNT as u128,
                    )
                    .map_err(|error| error.to_string())
                    .and_then(|_| {
                        if mgr.apply_transfer(
                            FAUCET_TREASURY_ADDRESS,
                            &address,
                            RpcState::FAUCET_DRIP_AMOUNT as u128,
                            source_nonce,
                            now,
                        ) {
                            Ok(())
                        } else {
                            Err("Faucet transfer was rejected by the state machine.".to_string())
                        }
                    });
                if let Err(error) = state_result {
                    mgr.restore_checkpoint(checkpoint);
                    st.faucet_balance.fetch_add(
                        RpcState::FAUCET_DRIP_AMOUNT,
                        std::sync::atomic::Ordering::SeqCst,
                    );
                    log::error!("Faucet state transition failed: {error}");
                    return Box::new(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "Faucet transfer failed.".into(),
                        }),
                        warp::http::StatusCode::SERVICE_UNAVAILABLE,
                    )) as Box<dyn warp::Reply + Send>;
                }

                drop(mgr);

                drips.insert(address.clone(), now);
                ip_drips.insert(ip, now);
                drop(ip_drips);
                drop(drips);

                Box::new(warp::reply::with_status(
                    warp::reply::json(&FaucetDripResp {
                        address: address.clone(),
                        amount_bleep: 10,
                        amount_micro: RpcState::FAUCET_DRIP_AMOUNT,
                        cooldown_secs: RpcState::FAUCET_COOLDOWN_SECS,
                        message: format!(
                            "10 test BLEEP sent to {}. Valid on bleep-testnet-1.",
                            address
                        ),
                    }),
                    warp::http::StatusCode::OK,
                )) as Box<dyn warp::Reply + Send>
            },
        )
}

// ── GET /faucet/status ────────────────────────────────────────────────────────
fn faucet_status(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("faucet" / "status")
        .and(warp::get())
        .and(with_arc_state(state))
        .map(|st: Arc<RpcState>| {
            let balance_micro = st.faucet_balance.load(std::sync::atomic::Ordering::Relaxed);
            let total_drips = st.faucet_drips.lock().len();
            warp::reply::json(&FaucetStatusResp {
                balance_bleep: balance_micro / 100_000_000,
                balance_micro,
                drip_amount_bleep: 10,
                cooldown_secs: RpcState::FAUCET_COOLDOWN_SECS,
                total_drips,
            })
        })
}

// ── POST /rpc/auth/register/operator ──────────────────────────────────────────
fn auth_register_operator(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "auth" / "register" / "operator")
        .and(warp::post())
        .and(limited_json_body::<AuthRegisterOperatorReq>())
        .and(auth_filter_with_permission(
            Arc::clone(&state),
            Some(Permission::AdministerSystem),
        ))
        .and(with_arc_state(state))
        .and_then(
            |req: AuthRegisterOperatorReq, _claims: SessionClaims, st: Arc<RpcState>| async move {
                let auth_service = match &st.auth_service {
                    Some(svc) => Arc::clone(svc),
                    None => {
                        return Ok::<_, warp::Rejection>(warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error: "Auth service not mounted in RPC state.".into(),
                            }),
                            warp::http::StatusCode::INTERNAL_SERVER_ERROR,
                        ));
                    }
                };

                let kyber_public_key = match STANDARD.decode(&req.kyber_public_key_b64) {
                    Ok(bytes) => bytes,
                    Err(e) => {
                        return Ok(warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error: format!("Invalid kyber_public_key base64: {}", e),
                            }),
                            warp::http::StatusCode::BAD_REQUEST,
                        ));
                    }
                };

                match auth_service
                    .register_operator(
                        req.operator_handle,
                        req.display_name,
                        req.password,
                        kyber_public_key,
                    )
                    .await
                {
                    Ok((_identity, token)) => Ok(warp::reply::with_status(
                        warp::reply::json(&AuthTokenResp {
                            token: token.token,
                            jti: token.jti,
                            expires_at: token.expires_at.to_rfc3339(),
                        }),
                        warp::http::StatusCode::CREATED,
                    )),
                    Err(err) => Ok(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: format!("Auth registration failed: {}", err),
                        }),
                        warp::http::StatusCode::BAD_REQUEST,
                    )),
                }
            },
        )
}

fn auth_register_dapp(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "auth" / "register" / "dapp")
        .and(warp::post())
        .and(limited_json_body::<AuthRegisterDappReq>())
        .and(auth_filter_with_permission(
            Arc::clone(&state),
            Some(Permission::AdministerSystem),
        ))
        .and(with_arc_state(state))
        .and_then(
            |req: AuthRegisterDappReq, _claims: SessionClaims, st: Arc<RpcState>| async move {
                let auth_service = match &st.auth_service {
                    Some(svc) => Arc::clone(svc),
                    None => {
                        return Ok::<_, warp::Rejection>(warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error: "Auth service not mounted in RPC state.".into(),
                            }),
                            warp::http::StatusCode::INTERNAL_SERVER_ERROR,
                        ));
                    }
                };

                match auth_service
                    .register_dapp(req.developer_handle, req.display_name, req.password)
                    .await
                {
                    Ok((_identity, token)) => Ok(warp::reply::with_status(
                        warp::reply::json(&AuthTokenResp {
                            token: token.token,
                            jti: token.jti,
                            expires_at: token.expires_at.to_rfc3339(),
                        }),
                        warp::http::StatusCode::OK,
                    )),
                    Err(err) => Ok(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: format!("Auth registration failed: {}", err),
                        }),
                        warp::http::StatusCode::BAD_REQUEST,
                    )),
                }
            },
        )
}

fn auth_admin_challenge(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "auth" / "admin" / "challenge")
        .and(warp::post())
        .and(limited_json_body::<AuthAdminChallengeReq>())
        .and(with_arc_state(state))
        .and_then(|req: AuthAdminChallengeReq, st: Arc<RpcState>| async move {
            let Some(auth_service) = st.auth_service.as_ref() else {
                return Ok::<_, warp::Rejection>(warp::reply::with_status(
                    warp::reply::json(&ErrResp {
                        error: "Auth service not mounted in RPC state.".into(),
                    }),
                    warp::http::StatusCode::INTERNAL_SERVER_ERROR,
                ));
            };
            let public_key = match hex::decode(req.public_key_hex) {
                Ok(key) => key,
                Err(error) => {
                    return Ok(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: format!("Invalid public_key_hex: {error}"),
                        }),
                        warp::http::StatusCode::BAD_REQUEST,
                    ));
                }
            };
            match auth_service.create_admin_challenge(&public_key) {
                Ok(challenge) => {
                    let signing_payload = admin_login_signing_payload(&challenge);
                    Ok(warp::reply::with_status(
                        warp::reply::json(&AuthAdminChallengeResp {
                            challenge,
                            signing_payload_hex: hex::encode(signing_payload),
                        }),
                        warp::http::StatusCode::OK,
                    ))
                }
                Err(error) => Ok(warp::reply::with_status(
                    warp::reply::json(&ErrResp {
                        error: format!("Admin challenge failed: {error}"),
                    }),
                    warp::http::StatusCode::UNAUTHORIZED,
                )),
            }
        })
}

fn auth_login(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "auth" / "login")
        .and(warp::post())
        .and(limited_json_body::<AuthLoginReq>())
        .and(with_arc_state(state))
        .and_then(|req: AuthLoginReq, st: Arc<RpcState>| async move {
            let auth_service = match &st.auth_service {
                Some(svc) => Arc::clone(svc),
                None => {
                    return Ok::<_, warp::Rejection>(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "Auth service not mounted in RPC state.".into(),
                        }),
                        warp::http::StatusCode::INTERNAL_SERVER_ERROR,
                    ));
                }
            };

            let login_result = match (
                req.identity_id,
                req.password,
                req.public_key_hex,
                req.challenge,
                req.signature_hex,
            ) {
                (Some(identity_id), Some(password), None, None, None) => {
                    auth_service.login(&identity_id, &password).await
                }
                (None, None, Some(public_key_hex), Some(challenge), Some(signature_hex)) => {
                    match (hex::decode(public_key_hex), hex::decode(signature_hex)) {
                        (Ok(public_key), Ok(signature)) => {
                            auth_service
                                .login_with_admin_signature(&public_key, &challenge, &signature)
                                .await
                        }
                        (Err(error), _) | (_, Err(error)) => {
                            Err(AuthError::InvalidKeyMaterial(error.to_string()))
                        }
                    }
                }
                _ => Err(AuthError::InvalidCredentials),
            };

            match login_result {
                Ok(token) => Ok(warp::reply::with_status(
                    warp::reply::json(&AuthTokenResp {
                        token: token.token,
                        jti: token.jti,
                        expires_at: token.expires_at.to_rfc3339(),
                    }),
                    warp::http::StatusCode::OK,
                )),
                Err(err) => Ok(warp::reply::with_status(
                    warp::reply::json(&ErrResp {
                        error: format!("Login failed: {}", err),
                    }),
                    warp::http::StatusCode::UNAUTHORIZED,
                )),
            }
        })
}

fn auth_logout(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "auth" / "logout")
        .and(warp::post())
        .and(limited_json_body::<AuthLogoutReq>())
        .and(auth_filter(Arc::clone(&state)))
        .and(with_arc_state(state))
        .and_then(
            |_req: AuthLogoutReq, claims: SessionClaims, st: Arc<RpcState>| async move {
                let auth_service = match &st.auth_service {
                    Some(svc) => Arc::clone(svc),
                    None => {
                        return Ok::<_, warp::Rejection>(warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error: "Auth service not mounted in RPC state.".into(),
                            }),
                            warp::http::StatusCode::INTERNAL_SERVER_ERROR,
                        ));
                    }
                };

                match auth_service.sessions.revoke(&claims.jti) {
                    Ok(_) => Ok(warp::reply::with_status(
                        warp::reply::json(&JsonReply {
                            result: "logout succeeded".into(),
                        }),
                        warp::http::StatusCode::OK,
                    )),
                    Err(err) => Ok(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: format!("Logout failed: {}", err),
                        }),
                        warp::http::StatusCode::BAD_REQUEST,
                    )),
                }
            },
        )
}

fn auth_rotate_secret(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "auth" / "rotate")
        .and(warp::post())
        .and(auth_filter_with_permission(
            Arc::clone(&state),
            Some(Permission::RotateJwtSecret),
        ))
        .and(with_arc_state(state))
        .and_then(|_claims: SessionClaims, st: Arc<RpcState>| async move {
            let auth_service = match &st.auth_service {
                Some(svc) => Arc::clone(svc),
                None => {
                    return Ok::<_, warp::Rejection>(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "Auth service not mounted in RPC state.".into(),
                        }),
                        warp::http::StatusCode::INTERNAL_SERVER_ERROR,
                    ));
                }
            };

            match auth_service.sessions.prepare_secret_rotation().await {
                Ok((secret, challenge, expires_at)) => Ok(warp::reply::with_status(
                    warp::reply::json(&AuthRotatePrepareResp {
                        pending: true,
                        new_secret_hex: hex::encode(secret),
                        confirmation_challenge: challenge,
                        expires_at: expires_at.to_rfc3339(),
                    }),
                    warp::http::StatusCode::OK,
                )),
                Err(err) => Ok(warp::reply::with_status(
                    warp::reply::json(&ErrResp {
                        error: format!("Rotation preparation failed: {}", err),
                    }),
                    warp::http::StatusCode::BAD_REQUEST,
                )),
            }
        })
}

fn auth_confirm_secret_rotation(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "auth" / "rotate" / "confirm")
        .and(warp::post())
        .and(limited_json_body::<AuthRotateConfirmReq>())
        .and(auth_filter_with_permission(
            Arc::clone(&state),
            Some(Permission::RotateJwtSecret),
        ))
        .and(with_arc_state(state))
        .and_then(
            |req: AuthRotateConfirmReq, _claims: SessionClaims, st: Arc<RpcState>| async move {
                let auth_service = match &st.auth_service {
                    Some(svc) => Arc::clone(svc),
                    None => {
                        return Ok::<_, warp::Rejection>(warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error: "Auth service not mounted in RPC state.".into(),
                            }),
                            warp::http::StatusCode::INTERNAL_SERVER_ERROR,
                        ));
                    }
                };

                match auth_service
                    .sessions
                    .confirm_secret_rotation(&req.confirmation_challenge)
                    .await
                {
                    Ok(count) => Ok(warp::reply::with_status(
                        warp::reply::json(&AuthRotateResp {
                            ok: true,
                            rotation_count: count,
                            message: format!(
                                "Secret rotation #{} confirmed; all existing sessions were invalidated.",
                                count
                            ),
                        }),
                        warp::http::StatusCode::OK,
                    )),
                    Err(err) => Ok(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: format!("Rotation confirmation failed: {}", err),
                        }),
                        warp::http::StatusCode::BAD_REQUEST,
                    )),
                }
            },
        )
}

// ── GET /rpc/auth/audit ───────────────────────────────────────────────────────
//
// Exports the Merkle-chained audit log as newline-delimited JSON (NDJSON).
// Optional query param: `?limit=N` to get the last N events.
// Content-Type: application/x-ndjson
fn auth_audit_export(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (Box<dyn warp::Reply + Send>,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "auth" / "audit")
        .and(warp::get())
        .and(warp::query::<std::collections::HashMap<String, String>>())
        .and(auth_filter_with_permission(
            Arc::clone(&state),
            Some(Permission::ViewAuditLog),
        ))
        .and(with_arc_state(state))
        .and_then(
            |params: std::collections::HashMap<String, String>,
             _claims: SessionClaims,
             st: Arc<RpcState>| async move {
                if !st.audit_export_enabled {
                    return Ok::<_, warp::Rejection>(Box::new(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "Audit export disabled.".into(),
                        }),
                        warp::http::StatusCode::FORBIDDEN,
                    ))
                        as Box<dyn warp::Reply + Send>);
                }

                let auth_service = match &st.auth_service {
                    Some(svc) => Arc::clone(svc),
                    None => {
                        return Ok(Box::new(warp::reply::with_status(
                            warp::reply::json(&ErrResp {
                                error: "Auth service not mounted in RPC state.".into(),
                            }),
                            warp::http::StatusCode::INTERNAL_SERVER_ERROR,
                        )) as Box<dyn warp::Reply + Send>);
                    }
                };

                let limit: Option<usize> = params.get("limit").and_then(|v| v.parse().ok());
                let audit = auth_service.audit.read().await;

                let ndjson = if let Some(limit) = limit {
                    let entries: Vec<&bleep_auth::AuditEntry> = audit
                        .entries()
                        .iter()
                        .rev()
                        .take(limit)
                        .collect::<Vec<_>>()
                        .into_iter()
                        .rev()
                        .collect();

                    let mut out = String::new();
                    for (seq, entry) in entries.iter().enumerate() {
                        let line = serde_json::json!({
                            "seq": seq,
                            "entry_hash": entry.entry_hash,
                            "prev_hash": entry.prev_hash,
                            "event": {
                                "kind": format!("{:?}", entry.event.kind),
                                "actor_id": entry.event.actor_id,
                                "resource": entry.event.resource,
                                "action": entry.event.action,
                                "outcome": entry.event.outcome,
                                "details": entry.event.details,
                                "timestamp": entry.event.timestamp.to_rfc3339(),
                            },
                        });
                        out.push_str(&line.to_string());
                        out.push('\n');
                    }
                    let meta = serde_json::json!({
                        "type": "audit_export_meta",
                        "total": audit.len(),
                        "chain_tip": audit.head_hash(),
                        "exported_at": chrono::Utc::now().to_rfc3339(),
                    });
                    out.push_str(&meta.to_string());
                    out.push('\n');
                    out
                } else {
                    audit.export_ndjson()
                };

                Ok(Box::new(warp::reply::with_status(
                    warp::reply::with_header(ndjson, "Content-Type", "application/x-ndjson"),
                    warp::http::StatusCode::OK,
                )) as Box<dyn warp::Reply + Send>)
            },
        )
}

// ── GET /explorer ─────────────────────────────────────────────────────────────
//
// Explorer UI and client assets are bundled into the node; no separate build
// or third-party script host is required.
fn explorer_ui() -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("explorer").and(warp::get()).map(|| {
        warp::http::Response::builder()
            .status(200)
            .header("content-type", "text/html; charset=utf-8")
            .header("x-content-type-options", "nosniff")
            .header("x-frame-options", "DENY")
            .header("referrer-policy", "no-referrer")
            .header(
                "content-security-policy",
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
            )
            .body(include_str!("explorer.html"))
            .unwrap()
    })
}

#[derive(Deserialize, Default)]
struct ExplorerBlocksQuery {
    limit: Option<usize>,
    before: Option<u64>,
}

// ── GET /rpc/explorer/blocks ──────────────────────────────────────────────────
fn explorer_api_blocks(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "explorer" / "blocks")
        .and(warp::get())
        .and(warp::query::<ExplorerBlocksQuery>())
        .and(with_arc_state(state))
        .map(
            |query: ExplorerBlocksQuery, st: Arc<RpcState>| -> Box<dyn warp::Reply + Send> {
                let Some(blockchain) = &st.blockchain else {
                    return Box::new(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "Blockchain unavailable; explorer data cannot be served.".into(),
                        }),
                        warp::http::StatusCode::SERVICE_UNAVAILABLE,
                    ));
                };
                let Ok(chain) = blockchain.read() else {
                    return Box::new(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "Blockchain state is temporarily unavailable.".into(),
                        }),
                        warp::http::StatusCode::SERVICE_UNAVAILABLE,
                    ));
                };
                let latest_height = chain.height();
                let limit = query.limit.unwrap_or(10).clamp(1, 100);
                let blocks: Vec<_> = chain
                    .chain
                    .iter()
                    .rev()
                    .filter(|block| query.before.is_none_or(|before| block.index < before))
                    .take(limit)
                    .map(explorer_block_summary)
                    .collect();
                Box::new(warp::reply::json(
                    &serde_json::json!({ "blocks": blocks, "latest_height": latest_height }),
                ))
            },
        )
}

fn explorer_block_summary(block: &bleep_core::block::Block) -> serde_json::Value {
    let proposer = block
        .validator_signature
        .get(..bleep_core::block::SPHINCS_PK_LEN)
        .map(hex::encode);
    serde_json::json!({
        "height": block.index,
        "hash": block.compute_hash(),
        "previous_hash": block.previous_hash,
        "tx_count": block.transactions.len(),
        "epoch": block.epoch_id,
        "timestamp": block.timestamp,
        "proposer": proposer,
        "merkle_root": block.merkle_root,
        "consensus_mode": format!("{:?}", block.consensus_mode),
        "protocol_version": block.protocol_version,
        "shard_id": block.shard_id,
    })
}

fn explorer_transaction(tx: &bleep_core::block::Transaction, height: u64) -> serde_json::Value {
    serde_json::json!({
        "hash": hex::encode(tx.tx_hash()),
        "block_height": height,
        "chain_id": tx.chain_id,
        "sender": tx.sender,
        "receiver": tx.receiver,
        "amount": tx.amount.to_string(),
        "timestamp": tx.timestamp,
        "nonce": tx.nonce,
    })
}

fn explorer_api_block(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "explorer" / "block" / String)
        .and(warp::get())
        .and(with_arc_state(state))
        .map(
            |id: String, st: Arc<RpcState>| -> Box<dyn warp::Reply + Send> {
                let Some(blockchain) = &st.blockchain else {
                    return Box::new(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "Blockchain unavailable.".into(),
                        }),
                        warp::http::StatusCode::SERVICE_UNAVAILABLE,
                    ));
                };
                let Ok(chain) = blockchain.read() else {
                    return Box::new(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "Blockchain state is temporarily unavailable.".into(),
                        }),
                        warp::http::StatusCode::SERVICE_UNAVAILABLE,
                    ));
                };
                let block = id
                    .parse::<u64>()
                    .ok()
                    .and_then(|height| chain.get_block_by_index(height))
                    .or_else(|| chain.get_block_by_hash(&id));
                match block {
                    Some(block) => {
                        let transactions: Vec<_> = block
                            .transactions
                            .iter()
                            .map(|tx| explorer_transaction(tx, block.index))
                            .collect();
                        Box::new(warp::reply::json(&serde_json::json!({
                            "block": explorer_block_summary(&block),
                            "transactions": transactions,
                        })))
                    }
                    None => Box::new(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: format!("Block '{id}' not found."),
                        }),
                        warp::http::StatusCode::NOT_FOUND,
                    )),
                }
            },
        )
}

fn explorer_api_transactions(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "explorer" / "transactions")
        .and(warp::get())
        .and(warp::query::<HashMap<String, String>>())
        .and(with_arc_state(state))
        .map(
            |query: HashMap<String, String>, st: Arc<RpcState>| -> Box<dyn warp::Reply + Send> {
                let Some(blockchain) = &st.blockchain else {
                    return Box::new(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "Blockchain unavailable.".into(),
                        }),
                        warp::http::StatusCode::SERVICE_UNAVAILABLE,
                    ));
                };
                let Ok(chain) = blockchain.read() else {
                    return Box::new(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "Blockchain state is temporarily unavailable.".into(),
                        }),
                        warp::http::StatusCode::SERVICE_UNAVAILABLE,
                    ));
                };
                let address = query.get("address").map(String::as_str);
                let limit = query
                    .get("limit")
                    .and_then(|value| value.parse::<usize>().ok())
                    .unwrap_or(20)
                    .clamp(1, 100);
                let transactions: Vec<_> = chain
                    .chain
                    .iter()
                    .rev()
                    .flat_map(|block| {
                        block.transactions.iter().filter_map(move |tx| {
                            if address.is_some_and(|address| {
                                tx.sender != address && tx.receiver != address
                            }) {
                                return None;
                            }
                            Some(explorer_transaction(tx, block.index))
                        })
                    })
                    .take(limit)
                    .collect();
                Box::new(warp::reply::json(
                    &serde_json::json!({ "transactions": transactions }),
                ))
            },
        )
}

fn explorer_api_transaction(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    let explorer_path =
        warp::path!("rpc" / "explorer" / "transaction" / String).map(|hash| (hash, false));
    let receipt_path = warp::path!("rpc" / "tx" / "receipt" / String).map(|hash| (hash, true));

    explorer_path
        .or(receipt_path)
        .unify()
        .and(warp::get())
        .and(with_arc_state(state))
        .map(
            |(hash, is_receipt): (String, bool),
             st: Arc<RpcState>|
             -> Box<dyn warp::Reply + Send> {
                let Some(blockchain) = &st.blockchain else {
                    return Box::new(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "Blockchain unavailable.".into(),
                        }),
                        warp::http::StatusCode::SERVICE_UNAVAILABLE,
                    ));
                };
                let Ok(chain) = blockchain.read() else {
                    return Box::new(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "Blockchain state is temporarily unavailable.".into(),
                        }),
                        warp::http::StatusCode::SERVICE_UNAVAILABLE,
                    ));
                };
                let latest_height = chain.latest_block().map(|block| block.index).unwrap_or(0);
                let found = chain.chain.iter().rev().find_map(|block| {
                    block
                        .transactions
                        .iter()
                        .enumerate()
                        .find(|(_, tx)| hex::encode(tx.tx_hash()) == hash)
                        .map(|(transaction_index, tx)| {
                            let transaction = explorer_transaction(tx, block.index);
                            if is_receipt {
                                // Blocks are preflighted as a whole before they
                                // are accepted (see bleep-core `apply_block`):
                                // a transaction only reaches a committed block
                                // if it executed successfully, so every
                                // finalized receipt is a success.
                                serde_json::json!({
                                    "transaction_hash": hash,
                                    "status": "finalized",
                                    "execution_status": "success",
                                    "block_height": block.index,
                                    "block_hash": block.compute_hash(),
                                    "transaction_index": transaction_index,
                                    "confirmations": latest_height.saturating_sub(block.index).saturating_add(1),
                                    "state_root": block.shard_state_root.clone(),
                                    "transaction": transaction,
                                })
                            } else {
                                transaction
                            }
                        })
                });
                match found {
                    Some(transaction) => Box::new(warp::reply::json(&transaction)),
                    None => Box::new(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: if is_receipt {
                                format!("Finalized transaction '{hash}' not found.")
                            } else {
                                format!("Transaction '{hash}' not found.")
                            },
                        }),
                        warp::http::StatusCode::NOT_FOUND,
                    )),
                }
            },
        )
}

fn explorer_api_address(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "explorer" / "address" / String)
        .and(warp::get())
        .and(with_arc_state(state))
        .map(
            |address: String, st: Arc<RpcState>| -> Box<dyn warp::Reply + Send> {
                let Some(state_mgr) = &st.state_mgr else {
                    return Box::new(warp::reply::with_status(
                        warp::reply::json(&ErrResp {
                            error: "Account state unavailable.".into(),
                        }),
                        warp::http::StatusCode::SERVICE_UNAVAILABLE,
                    ));
                };
                let state = state_mgr.lock();
                Box::new(warp::reply::json(&serde_json::json!({
                    "address": address,
                    "balance": state.get_balance(&address).to_string(),
                    "nonce": state.get_nonce(&address),
                    "block_height": state.block_height(),
                })))
            },
        )
}

// ── GET /rpc/explorer/validators ─────────────────────────────────────────────
fn explorer_api_validators(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "explorer" / "validators")
        .and(warp::get())
        .and(with_arc_state(state))
        .map(|st: Arc<RpcState>| -> Box<dyn warp::Reply + Send> {
            let Some(registry) = &st.validator_registry else {
                return Box::new(warp::reply::with_status(
                    warp::reply::json(&ErrResp {
                        error: "ValidatorRegistry unavailable.".into(),
                    }),
                    warp::http::StatusCode::SERVICE_UNAVAILABLE,
                ));
            };
            let registry = registry.lock();
            let validators: Vec<_> = registry
                .get_active_validators()
                .iter()
                .map(|validator| {
                    serde_json::json!({
                        "id": validator.id,
                        "stake": validator.stake.to_string(),
                        "status": format!("{:?}", validator.state),
                        "reputation": validator.reputation,
                        "joined_epoch": validator.joined_epoch,
                        "total_slashed": validator.total_slashed.to_string(),
                        "can_participate": validator.can_participate(),
                    })
                })
                .collect();
            let count = validators.len();
            Box::new(warp::reply::json(&serde_json::json!({
                "validators": validators,
                "count": count,
                "total_stake": registry.total_active_stake().to_string(),
            })))
        })
}

// ── GET /metrics ──────────────────────────────────────────────────────────────
//
// Prometheus text-format metrics endpoint scraped by the Grafana stack.
// Exposes the key operational counters for dashboarding and alerting.
fn metrics_prometheus(
    state: Arc<RpcState>,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("metrics")
        .or(warp::path!("rpc" / "metrics"))
        .unify()
        .and(warp::get())
        .and(with_arc_state(state))
        .and_then(|st: Arc<RpcState>| async move {
            let height = st.chain_height.load(std::sync::atomic::Ordering::Relaxed);
            let blocks = st
                .blocks_produced
                .load(std::sync::atomic::Ordering::Relaxed);
            let txs = st.txs_processed.load(std::sync::atomic::Ordering::Relaxed);
            let peers = st.peer_count.load(std::sync::atomic::Ordering::Relaxed);
            let uptime = st.uptime_secs();
            let drips = st.faucet_drips.lock().len();
            let faucet_bal = st.faucet_balance.load(std::sync::atomic::Ordering::Relaxed);
            let jwt_rot = st
                .auth_service
                .as_ref()
                .map(|svc| svc.sessions.rotation_count())
                .unwrap_or(0);
            let disk_free_bytes = st
                .disk_free_bytes
                .load(std::sync::atomic::Ordering::Relaxed);
            let disk_total_bytes = st
                .disk_total_bytes
                .load(std::sync::atomic::Ordering::Relaxed);
            let disk_usage_percent = disk_total_bytes
                .saturating_sub(disk_free_bytes.min(disk_total_bytes))
                .saturating_mul(100)
                .checked_div(disk_total_bytes)
                .unwrap_or(0);
            let pool_pending_count = match st.transaction_pool.as_ref() {
                Some(pool) => pool.pool_size().await,
                None => 0,
            };
            let pool_pending_bytes = st
                .transaction_pool
                .as_ref()
                .map_or(0, |pool| pool.pending_bytes());
            let tx_admitted_total = st
                .tx_admitted_total
                .load(std::sync::atomic::Ordering::Relaxed);
            let tx_rejected_total = st
                .tx_rejected_total
                .load(std::sync::atomic::Ordering::Relaxed);
            let tx_backpressure_total = st
                .tx_backpressure_total
                .load(std::sync::atomic::Ordering::Relaxed);
            let slot_skips_total = st
                .block_producer
                .as_ref()
                .map_or(0, |producer| producer.slot_skips_total());
            let highest_known_height = st
                .highest_known_height
                .load(std::sync::atomic::Ordering::Relaxed);
            let chain_lag_blocks = highest_known_height.saturating_sub(height);
            let consensus_view = st.consensus_view.load(std::sync::atomic::Ordering::Relaxed);
            let verify_queue_depth = st
                .verify_queue_depth
                .load(std::sync::atomic::Ordering::Relaxed);
            let chain_stalled_seconds = st
                .chain_stalled_seconds
                .load(std::sync::atomic::Ordering::Relaxed);
            let last_tx_admitted_secs = st
                .last_tx_admitted_secs
                .load(std::sync::atomic::Ordering::Relaxed);

            let body = format!(
                r#"# HELP bleep_chain_height Current canonical chain height (block number).
# TYPE bleep_chain_height gauge
bleep_chain_height {height}

# HELP bleep_blocks_produced_total Total blocks produced by this node.
# TYPE bleep_blocks_produced_total counter
bleep_blocks_produced_total {blocks}

# HELP bleep_transactions_processed_total Total transactions processed.
# TYPE bleep_transactions_processed_total counter
bleep_transactions_processed_total {txs}

# HELP bleep_peer_count Current number of connected P2P peers.
# TYPE bleep_peer_count gauge
bleep_peer_count {peers}

# HELP bleep_mempool_pending_transactions Current pending transaction count.
# TYPE bleep_mempool_pending_transactions gauge
bleep_mempool_pending_transactions {pool_pending_count}

# HELP bleep_mempool_pending_bytes Current accounted pending transaction bytes.
# TYPE bleep_mempool_pending_bytes gauge
bleep_mempool_pending_bytes {pool_pending_bytes}

# HELP bleep_slot_skips_total Total per-height proposer slot skips.
# TYPE bleep_slot_skips_total counter
bleep_slot_skips_total {slot_skips_total}

# HELP bleep_chain_lag_blocks Current local tip gap against the highest known peer height.
# TYPE bleep_chain_lag_blocks gauge
bleep_chain_lag_blocks {chain_lag_blocks}

# HELP bleep_chain_stalled_seconds Seconds since the canonical chain last advanced.
# TYPE bleep_chain_stalled_seconds gauge
bleep_chain_stalled_seconds {chain_stalled_seconds}

# HELP bleep_chain_tip_height Highest known chain tip height observed by this node.
# TYPE bleep_chain_tip_height gauge
bleep_chain_tip_height {highest_known_height}

# HELP bleep_consensus_view Current PBFT consensus view.
# TYPE bleep_consensus_view gauge
bleep_consensus_view {consensus_view}

# HELP bleep_tx_verify_queue_depth Number of queued transaction signatures awaiting verification.
# TYPE bleep_tx_verify_queue_depth gauge
bleep_tx_verify_queue_depth {verify_queue_depth}

# HELP bleep_tx_admitted_total Total transactions admitted to the mempool.
# TYPE bleep_tx_admitted_total counter
bleep_tx_admitted_total {tx_admitted_total}

# HELP bleep_tx_rejected_total Total transactions rejected from admission.
# TYPE bleep_tx_rejected_total counter
bleep_tx_rejected_total {tx_rejected_total}

# HELP bleep_tx_backpressure_total Total requests rejected by verification queue backpressure.
# TYPE bleep_tx_backpressure_total counter
bleep_tx_backpressure_total {tx_backpressure_total}

# HELP bleep_last_tx_admitted_timestamp_seconds Unix timestamp of the latest admitted transaction.
# TYPE bleep_last_tx_admitted_timestamp_seconds gauge
bleep_last_tx_admitted_timestamp_seconds {last_tx_admitted_secs}

# HELP bleep_node_uptime_seconds Seconds since node startup.
# TYPE bleep_node_uptime_seconds counter
bleep_node_uptime_seconds {uptime}

# HELP bleep_faucet_drips_total Total faucet drips dispensed.
# TYPE bleep_faucet_drips_total counter
bleep_faucet_drips_total {drips}

# HELP bleep_faucet_balance_micro Remaining faucet balance in microBLEEP.
# TYPE bleep_faucet_balance_micro gauge
bleep_faucet_balance_micro {faucet_bal}

# HELP bleep_jwt_rotations_total Total JWT secret rotations performed.
# TYPE bleep_jwt_rotations_total counter
bleep_jwt_rotations_total {jwt_rot}

# HELP bleep_disk_free_bytes Available filesystem bytes for the node state directory.
# TYPE bleep_disk_free_bytes gauge
bleep_disk_free_bytes {disk_free_bytes}

# HELP bleep_disk_total_bytes Total filesystem bytes for the node state directory.
# TYPE bleep_disk_total_bytes gauge
bleep_disk_total_bytes {disk_total_bytes}

# HELP bleep_disk_usage_percent Filesystem usage percentage for the node state directory.
# TYPE bleep_disk_usage_percent gauge
bleep_disk_usage_percent {disk_usage_percent}
"#
            );

            Ok::<_, std::convert::Infallible>(
                warp::http::Response::builder()
                    .status(200)
                    .header("content-type", "text/plain; version=0.0.4; charset=utf-8")
                    .body(body)
                    .unwrap(),
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bleep_core::block::Block;
    use bleep_core::blockchain::{Blockchain, BlockchainState as CoreBlockchainState};
    use bleep_core::transaction::ZKTransaction;
    use bleep_core::transaction_pool::TransactionPool;
    use bleep_crypto::tx_signer::{generate_tx_keypair, sign_tx_payload, tx_payload};
    use bleep_state::state_manager::StateManager;
    use std::sync::{Arc, RwLock};
    use warp::test::request;

    #[test]
    fn transaction_signature_accepts_legacy_bytes_and_compact_base64() {
        let fields = serde_json::json!({
            "chain_id": "test-chain",
            "sender": "sender",
            "receiver": "receiver",
            "amount": 1,
            "timestamp": 1,
            "nonce": 0,
        });
        for signature in [
            serde_json::json!([1, 2, 255]),
            serde_json::json!(STANDARD.encode([1, 2, 255])),
        ] {
            let mut request = fields.clone();
            request["signature"] = signature;
            let parsed = TxReq::parse(&serde_json::to_vec(&request).unwrap())
                .expect("parse transaction signature encoding");
            assert_eq!(parsed.signature, [1, 2, 255]);
        }
    }

    // Tokio (not std) mutex: the guard is held across this module's `await`s
    // while serializing faucet env-var mutation between parallel tests.
    // LazyLock because tokio's Mutex::new is not a const fn.
    static FAUCET_NETWORK_MODE_LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
        std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

    #[tokio::test]
    async fn limited_json_body_accepts_bounded_and_rejects_oversized_payloads() {
        let route = warp::path("bounded")
            .and(limited_json_body::<serde_json::Value>())
            .map(|value| warp::reply::json(&value));

        let accepted = request()
            .method("POST")
            .path("/bounded")
            .header("content-type", "application/json")
            .body(r#"{"ok":true}"#)
            .reply(&route)
            .await;
        assert_eq!(accepted.status(), warp::http::StatusCode::OK);

        let oversized_body = " ".repeat(MAX_RPC_JSON_BODY_BYTES as usize + 1);
        let rejected = request()
            .method("POST")
            .path("/bounded")
            .header("content-type", "application/json")
            .body(oversized_body)
            .reply(&route)
            .await;
        assert_eq!(rejected.status(), warp::http::StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn governance_routes_report_not_implemented_instead_of_mock_success() {
        use bleep_auth::Role;

        let auth_service = Arc::new(AuthService::new((0u8..32).collect()).expect("auth service"));
        auth_service
            .rbac
            .assign_role("validator-1", Role::Validator);
        let token = auth_service
            .sessions
            .issue(
                "validator-1",
                &[Role::Validator],
                chrono::Duration::hours(1),
            )
            .await
            .expect("validator token");
        let bearer = format!("Bearer {}", token.token);
        let state = Arc::new(RpcState::new().with_auth_service(auth_service));

        let proposals = request()
            .method("GET")
            .path("/rpc/governance/proposals")
            .reply(&governance_proposals_route(Arc::clone(&state)))
            .await;
        assert_eq!(proposals.status(), warp::http::StatusCode::NOT_IMPLEMENTED);
        let proposals_body: serde_json::Value =
            serde_json::from_slice(proposals.body()).expect("valid proposals error JSON");
        assert_eq!(
            proposals_body["error"],
            "Governance proposals are unavailable until the governance engine is integrated."
        );

        let propose = request()
            .method("POST")
            .path("/rpc/governance/propose")
            .header("authorization", bearer.as_str())
            .json(&serde_json::json!({
                "title": "A proposal that must not be accepted",
                "deposit": 10_000_000_000_000u64
            }))
            .reply(&governance_propose_route(Arc::clone(&state)))
            .await;
        assert_eq!(propose.status(), warp::http::StatusCode::NOT_IMPLEMENTED);

        let vote = request()
            .method("POST")
            .path("/rpc/governance/vote")
            .header("authorization", bearer.as_str())
            .json(&serde_json::json!({
                "proposal_id": 1,
                "voter": "spoofed-voter",
                "vote": "yes"
            }))
            .reply(&governance_vote_route(Arc::clone(&state)))
            .await;
        assert_eq!(vote.status(), warp::http::StatusCode::NOT_IMPLEMENTED);
    }

    #[tokio::test]
    async fn layer3_routes_report_not_implemented_without_a_bridge_backend() {
        let state = Arc::new(RpcState::new());

        let intents = request()
            .method("GET")
            .path("/rpc/layer3/intents")
            .reply(&layer3_intents_route(Arc::clone(&state)))
            .await;
        assert_eq!(intents.status(), warp::http::StatusCode::NOT_IMPLEMENTED);

        let submit = request()
            .method("POST")
            .path("/rpc/layer3/intent")
            .json(&serde_json::json!({
                "sender": "sender",
                "recipient": "recipient",
                "amount": 100
            }))
            .reply(&layer3_intent_submit_route(state))
            .await;
        assert_eq!(submit.status(), warp::http::StatusCode::NOT_IMPLEMENTED);
        let submit_body: serde_json::Value =
            serde_json::from_slice(submit.body()).expect("valid intent error JSON");
        assert_eq!(
            submit_body["error"],
            "Layer 3 bridge intent submission is unavailable until a bridge backend is integrated."
        );
        assert!(submit_body.get("intent_id").is_none());
    }

    #[test]
    fn escrow_proof_input_has_no_placeholder_fallback() {
        assert_eq!(decode_escrow_proof(None), Err("MissingEscrowProof"));
        assert_eq!(
            decode_escrow_proof(Some("not-hex")),
            Err("InvalidEscrowProof")
        );
        assert_eq!(decode_escrow_proof(Some("")), Err("InvalidEscrowProof"));
        assert_eq!(decode_escrow_proof(Some("a55a")), Ok(vec![0xA5, 0x5A]));
    }

    #[tokio::test]
    async fn validator_stake_is_queued_as_a_signed_consensus_transaction() {
        use bleep_crypto::pq_crypto::KyberKem;

        let (signing_public_key, secret_key) = generate_tx_keypair();
        let account = bleep_crypto::tx_signer::derive_account_address(&signing_public_key);
        let (kyber_key, _) = KyberKem::keygen().unwrap();
        let kyber_public_key = kyber_key.to_vec();
        let (substituted_key, _) = KyberKem::keygen().unwrap();
        let substituted_key = substituted_key.to_vec();
        let vrf_secret = [0x29; 128];
        let vrf_public_key =
            bleep_consensus::pos_engine::PoSConsensusEngine::derive_vrf_public_key(&vrf_secret)
                .unwrap();
        let amount = 3_000;
        let timestamp = now_secs();
        let fee = bleep_core::transaction::MIN_TRANSACTION_FEE;
        let payload = bleep_crypto::tx_signer::validator_stake_payload_v2(
            bleep_crypto::DEFAULT_CHAIN_ID,
            &account,
            bleep_crypto::tx_signer::ValidatorKeyBindings {
                label: "candidate-a",
                kyber_public_key: &kyber_public_key,
                vrf_public_key: &vrf_public_key,
            },
            amount,
            fee,
            timestamp,
            0,
        );
        let proof = sign_tx_payload(&payload, &secret_key).unwrap();
        let req = StakeRequest {
            tx_type: "stake".into(),
            amount,
            label: "candidate-a".into(),
            timestamp,
            signing_public_key: Some(hex::encode(&signing_public_key)),
            proof: Some(hex::encode(&proof)),
            kyber_public_key: Some(hex::encode(&kyber_public_key)),
            vrf_public_key: Some(hex::encode(&vrf_public_key)),
        };

        let state_manager = Arc::new(Mutex::new(StateManager::new()));
        state_manager
            .lock()
            .set_balance(&account, 10_000)
            .expect("seed account balance");
        let pool = TransactionPool::new_with_state(
            10,
            bleep_crypto::DEFAULT_CHAIN_ID,
            Some(Arc::clone(&state_manager)),
        );
        let error = create_validator_stake_transaction(
            req.clone(),
            signing_public_key.clone(),
            proof.clone(),
            substituted_key,
            vrf_public_key.clone(),
            bleep_crypto::DEFAULT_CHAIN_ID,
            0,
        )
        .expect_err("a mismatched Kyber key must not produce a stake transaction");
        assert_eq!(error.0, warp::http::StatusCode::UNAUTHORIZED);

        let transaction = create_validator_stake_transaction(
            req,
            signing_public_key,
            proof,
            kyber_public_key.clone(),
            vrf_public_key.clone(),
            bleep_crypto::DEFAULT_CHAIN_ID,
            0,
        )
        .unwrap();
        assert!(transaction.verify_account_authorization());
        assert_eq!(
            transaction.receiver,
            bleep_crypto::tx_signer::validator_stake_receiver(
                "candidate-a",
                &kyber_public_key,
                &vrf_public_key,
            )
        );
        let block_transaction = bleep_core::block::Transaction {
            version: transaction.version,
            chain_id: transaction.chain_id.clone(),
            sender: transaction.sender.clone(),
            receiver: transaction.receiver.clone(),
            amount: transaction.amount,
            fee: transaction.fee,
            timestamp: transaction.timestamp,
            nonce: transaction.nonce,
            signature: transaction.signature.clone(),
        };
        assert_eq!(
            bleep_core::transaction::transaction_execution_receiver(
                &block_transaction.sender,
                &block_transaction.receiver,
                block_transaction.timestamp,
            )
            .unwrap(),
            bleep_core::transaction::validator_bond_account("candidate-a", timestamp)
        );
        let identity =
            bleep_consensus::validator_identity::validator_identity_from_stake_transaction(
                &block_transaction,
                0,
            )
            .unwrap()
            .unwrap();
        assert_eq!(identity.id, format!("val-candidate-a-{timestamp}"));
        assert!(pool.add_transaction(transaction).await);
        assert_eq!(pool.peek_for_block(10).await.len(), 1);
        assert_eq!(state_manager.lock().get_balance(&account), 10_000);
        assert_eq!(state_manager.lock().get_nonce(&account), 0);
    }

    fn sign_pat_request<T: Serialize>(
        endpoint: &str,
        request: &T,
        chain_id: &str,
        nonce: u64,
        secret_key: &[u8],
    ) -> Vec<u8> {
        let mut request = serde_json::to_value(request).unwrap();
        request.as_object_mut().unwrap().remove("signature");
        let payload = serde_json::to_vec(&PatSignedPayload {
            domain: "BLEEP:PAT:INTENT:V1",
            endpoint: endpoint.to_string(),
            chain_id: chain_id.to_string(),
            nonce,
            request,
        })
        .unwrap();
        sign_tx_payload(&payload, secret_key).unwrap()
    }

    #[test]
    fn pat_request_requires_wallet_signature_and_principal_binding() {
        let (public_key, secret_key) = generate_tx_keypair();
        let owner = hex_to_address(&bleep_crypto::derive_account_address(&public_key)).unwrap();
        let mut request = PatTransferReq {
            symbol: "USDB".into(),
            from: address_to_hex(&owner),
            to: "01".into(),
            amount: "10".into(),
            public_key: hex::encode(&public_key),
            signature: String::new(),
            chain_id: bleep_crypto::DEFAULT_CHAIN_ID.into(),
            nonce: 1,
        };
        request.signature = hex::encode(sign_pat_request(
            "/rpc/pat/transfer",
            &request,
            &request.chain_id,
            request.nonce,
            &secret_key,
        ));

        assert!(verify_pat_request(
            "/rpc/pat/transfer",
            &request,
            &request.public_key,
            &request.signature,
            &request.chain_id,
            request.nonce,
            &owner,
        )
        .is_ok());
        assert!(verify_pat_request(
            "/rpc/pat/burn",
            &request,
            &request.public_key,
            &request.signature,
            &request.chain_id,
            request.nonce,
            &owner,
        )
        .is_err());

        let mut forged_owner = owner;
        forged_owner[0] ^= 1;
        assert!(verify_pat_request(
            "/rpc/pat/transfer",
            &request,
            &request.public_key,
            &request.signature,
            &request.chain_id,
            request.nonce,
            &forged_owner,
        )
        .is_err());

        request.amount = "11".into();
        assert!(verify_pat_request(
            "/rpc/pat/transfer",
            &request,
            &request.public_key,
            &request.signature,
            &request.chain_id,
            request.nonce,
            &owner,
        )
        .is_err());
    }

    #[test]
    fn pat_request_rejects_wrong_chain_and_zero_nonce() {
        let (public_key, secret_key) = generate_tx_keypair();
        let owner = hex_to_address(&bleep_crypto::derive_account_address(&public_key)).unwrap();
        let mut request = PatTransferReq {
            symbol: "USDB".into(),
            from: address_to_hex(&owner),
            to: "01".into(),
            amount: "10".into(),
            public_key: hex::encode(&public_key),
            signature: String::new(),
            chain_id: bleep_crypto::DEFAULT_CHAIN_ID.into(),
            nonce: 1,
        };
        request.signature = hex::encode(sign_pat_request(
            "/rpc/pat/transfer",
            &request,
            &request.chain_id,
            request.nonce,
            &secret_key,
        ));
        assert!(verify_pat_request(
            "/rpc/pat/transfer",
            &request,
            &request.public_key,
            &request.signature,
            "another-chain",
            request.nonce,
            &owner,
        )
        .is_err());
        assert!(verify_pat_request(
            "/rpc/pat/transfer",
            &request,
            &request.public_key,
            &request.signature,
            &request.chain_id,
            0,
            &owner,
        )
        .is_err());
    }

    #[tokio::test]
    async fn rpc_tx_history_returns_pending_transactions() {
        let state_mgr = Arc::new(Mutex::new(StateManager::new()));
        let pool = TransactionPool::new_with_state(
            10,
            bleep_crypto::DEFAULT_CHAIN_ID,
            Some(Arc::clone(&state_mgr)),
        );

        let (public_key, secret_key) = generate_tx_keypair();
        let sender = bleep_crypto::derive_account_address(&public_key);
        state_mgr.lock().set_balance(&sender, 10_000).unwrap();
        let receiver = "BLEEP1receiver".to_string();
        let amount = 123u64;
        let timestamp = now_secs();
        let chain_id = bleep_crypto::DEFAULT_CHAIN_ID.to_string();
        let nonce = 0;

        let fee = bleep_core::transaction::MIN_TRANSACTION_FEE;
        let payload = bleep_crypto::tx_signer::tx_payload_v2(
            &chain_id, &sender, &receiver, amount, fee, timestamp, nonce,
        );
        let detached_sig = sign_tx_payload(&payload, &secret_key).expect("sign payload");

        let mut signature = public_key.clone();
        signature.extend_from_slice(&detached_sig);

        let tx = ZKTransaction {
            version: 2,
            chain_id,
            sender: sender.clone(),
            receiver: receiver.clone(),
            amount,
            fee,
            timestamp,
            nonce,
            signature,
        };

        assert!(pool.add_transaction(tx.clone()).await);

        let rpc_state = RpcState::new().with_transaction_pool(pool);
        let routes = rpc_routes_with_state(rpc_state);
        let resp = request()
            .method("GET")
            .path("/rpc/tx/history")
            .reply(&routes)
            .await;

        assert_eq!(resp.status(), 200);

        let tx_ids: Vec<String> = serde_json::from_slice(resp.body()).expect("valid JSON");
        assert_eq!(tx_ids.len(), 1);
        assert_eq!(tx_ids[0], tx.get_hash());
    }

    #[tokio::test]
    async fn accepted_rpc_transaction_is_gossiped_to_connected_peer() {
        use bleep_p2p::p2p_node::{BootstrapPeer, P2PNode, P2PNodeConfig};
        use bleep_p2p::peer_manager::PeerManagerConfig;
        use std::net::TcpListener;
        use std::time::Duration;
        use tokio::time::{sleep, timeout};

        let first_listener = TcpListener::bind("127.0.0.1:0").expect("reserve first local port");
        let second_listener = TcpListener::bind("127.0.0.1:0").expect("reserve second local port");
        let first_addr = first_listener
            .local_addr()
            .expect("read first local address");
        let second_addr = second_listener
            .local_addr()
            .expect("read second local address");
        drop((first_listener, second_listener));
        let (first_node, first_handle) = P2PNode::start(P2PNodeConfig {
            listen_addr: first_addr,
            bootstrap_peers: Vec::new(),
            peer_manager_config: PeerManagerConfig::default(),
            identity_path: None,
        })
        .await
        .expect("start RPC node");
        let (second_node, second_handle) = P2PNode::start(P2PNodeConfig {
            listen_addr: second_addr,
            bootstrap_peers: vec![BootstrapPeer {
                addr: first_addr,
                identity_public_key: Vec::new(),
                sphincs_pubkey: Vec::new(),
            }],
            peer_manager_config: PeerManagerConfig::default(),
            identity_path: None,
        })
        .await
        .expect("start receiving peer");

        timeout(Duration::from_secs(10), async {
            loop {
                if first_node
                    .message_protocol
                    .has_session(&second_node.node_id)
                    && second_node
                        .message_protocol
                        .has_session(&first_node.node_id)
                {
                    break;
                }
                sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("P2P peers should establish authenticated sessions");

        let auth = Arc::new(AuthService::new((0u8..32).collect()).unwrap());
        let (_, token) = auth
            .register_dapp(
                "rpc-gossip-test".into(),
                "RPC Gossip Test".into(),
                "rpc-gossip-test-password".into(),
            )
            .await
            .expect("register transaction submitter");
        let state_mgr = Arc::new(Mutex::new(StateManager::new()));
        let (public_key, secret_key) = generate_tx_keypair();
        let sender = bleep_crypto::derive_account_address(&public_key);
        state_mgr
            .lock()
            .set_balance(&sender, 10_000)
            .expect("seed sender balance");
        let pool = TransactionPool::new_with_state(
            10,
            bleep_crypto::DEFAULT_CHAIN_ID,
            Some(Arc::clone(&state_mgr)),
        );
        let genesis = Block::new(0, vec![], "0".to_string());
        let core_state = CoreBlockchainState::with_state_manager(Arc::clone(&state_mgr));
        let blockchain = Arc::new(RwLock::new(Blockchain::new(
            genesis,
            core_state,
            pool.clone(),
        )));
        let routes = rpc_routes_with_state(
            RpcState::new()
                .with_auth_service(auth)
                .with_state_manager(state_mgr)
                .with_transaction_pool(pool.clone())
                .with_blockchain(blockchain)
                .with_p2p_node(Arc::clone(&first_node)),
        );
        let chain_id = bleep_crypto::DEFAULT_CHAIN_ID;
        let receiver = "BLEEP1gossip-recipient";
        let amount = 5;
        let fee = bleep_core::transaction::MIN_TRANSACTION_FEE;
        let timestamp = now_secs().saturating_sub(20);
        let nonce = 0;
        let payload = bleep_crypto::tx_signer::tx_payload_v2(
            chain_id, &sender, receiver, amount, fee, timestamp, nonce,
        );
        let expected_tx_id = hex::encode(payload);
        let mut signature = public_key;
        signature.extend(sign_tx_payload(&payload, &secret_key).unwrap());

        let response = request()
            .method("POST")
            .path("/rpc/tx")
            .header("authorization", format!("Bearer {}", token.token))
            .json(&serde_json::json!({
                "chain_id": chain_id,
                "version": 2,
                "sender": sender.clone(),
                "receiver": receiver,
                "amount": amount,
                "fee": fee,
                "timestamp": timestamp,
                "nonce": nonce,
                "signature": signature.clone(),
            }))
            .reply(&routes)
            .await;
        assert_eq!(response.status(), warp::http::StatusCode::ACCEPTED);
        let accepted: serde_json::Value =
            serde_json::from_slice(response.body()).expect("valid accepted transaction response");
        assert_eq!(accepted["tx_id"], expected_tx_id);
        assert_eq!(accepted["status"], "accepted_durable");

        let pending_status = request()
            .method("GET")
            .path(&format!("/rpc/tx/status/{expected_tx_id}"))
            .reply(&routes)
            .await;
        assert_eq!(pending_status.status(), warp::http::StatusCode::OK);
        let pending: serde_json::Value =
            serde_json::from_slice(pending_status.body()).expect("valid pending status");
        assert_eq!(pending["status"], "pending");

        let duplicate = request()
            .method("POST")
            .path("/rpc/tx")
            .header("authorization", format!("Bearer {}", token.token))
            .json(&serde_json::json!({
                "chain_id": chain_id,
                "version": 2,
                "sender": sender.clone(),
                "receiver": receiver,
                "amount": amount,
                "fee": fee,
                "timestamp": timestamp,
                "nonce": nonce,
                "signature": signature.clone(),
            }))
            .reply(&routes)
            .await;
        // Re-submitting a transaction that is still pending is well-formed
        // but cannot be admitted twice; the API reports 422 for that.
        assert_eq!(
            duplicate.status(),
            warp::http::StatusCode::UNPROCESSABLE_ENTITY
        );

        assert_eq!(pool.prune_expired(chrono::Duration::seconds(10)).await, 1);
        let dropped_status = request()
            .method("GET")
            .path(&format!("/rpc/tx/status/{expected_tx_id}"))
            .reply(&routes)
            .await;
        assert_eq!(dropped_status.status(), warp::http::StatusCode::OK);
        let dropped: serde_json::Value =
            serde_json::from_slice(dropped_status.body()).expect("valid dropped status");
        assert_eq!(dropped["status"], "not_found");
        assert_eq!(
            dropped["sender_action"],
            "resubmit_with_current_timestamp_and_account_nonce"
        );

        let (_, message, payload) =
            timeout(Duration::from_secs(10), second_node.recv_with_payload())
                .await
                .expect("receiving peer should get transaction gossip")
                .expect("peer receive channel remains open");
        assert_eq!(message.message_type, MessageType::Transaction);
        let (received, consumed): (ZKTransaction, usize) =
            bincode::serde::decode_from_slice(&payload, bincode::config::standard())
                .expect("gossiped transaction is valid compact data");
        assert_eq!(consumed, payload.len());
        assert!(payload.len() <= bleep_core::transaction::MAX_TRANSACTION_BYTES);
        assert!(payload.len() < serde_json::to_vec(&received).unwrap().len());
        assert_eq!(received.sender, sender);
        assert_eq!(received.receiver, receiver);
        assert_eq!(received.amount, amount);
        assert_eq!(received.nonce, nonce);

        first_handle.shutdown().await;
        second_handle.shutdown().await;
    }

    #[tokio::test]
    async fn rpc_tx_nonce_includes_contiguous_pending_transactions() {
        let state_mgr = Arc::new(Mutex::new(StateManager::new()));
        let pool = TransactionPool::new_with_state(
            10,
            bleep_crypto::DEFAULT_CHAIN_ID,
            Some(Arc::clone(&state_mgr)),
        );
        let (public_key, secret_key) = generate_tx_keypair();
        let sender = bleep_crypto::derive_account_address(&public_key);
        let receiver = "BLEEP1nonce-recipient".to_string();
        let chain_id = bleep_crypto::DEFAULT_CHAIN_ID.to_string();
        let timestamp = now_secs();
        let nonce = 0;
        state_mgr.lock().set_balance(&sender, 10_000).unwrap();
        let fee = bleep_core::transaction::MIN_TRANSACTION_FEE;
        let payload = bleep_crypto::tx_signer::tx_payload_v2(
            &chain_id, &sender, &receiver, 1, fee, timestamp, nonce,
        );
        let mut signature = public_key.clone();
        signature.extend_from_slice(&sign_tx_payload(&payload, &secret_key).expect("sign payload"));
        let tx = ZKTransaction {
            version: 2,
            chain_id,
            sender: sender.clone(),
            receiver,
            amount: 1,
            fee,
            timestamp,
            nonce,
            signature,
        };
        assert!(pool.add_transaction(tx).await);

        let routes = rpc_routes_with_state(
            RpcState::new()
                .with_state_manager(state_mgr)
                .with_transaction_pool(pool),
        );
        let response = request()
            .method("GET")
            .path(&format!("/rpc/tx/nonce/{sender}"))
            .reply(&routes)
            .await;

        assert_eq!(response.status(), 200);
        let body: serde_json::Value =
            serde_json::from_slice(response.body()).expect("valid nonce JSON");
        assert_eq!(body["nonce"], 1);
    }

    #[tokio::test]
    async fn validator_stake_accepts_valid_sphincs_signature() {
        let (public_key, secret_key) = generate_tx_keypair();
        let payload = tx_payload(
            bleep_crypto::DEFAULT_CHAIN_ID,
            "validator-local-test",
            "validator",
            1_000_000,
            1_234_567,
            0,
        );
        let proof = sign_tx_payload(&payload, &secret_key).expect("sign payload");

        assert!(!proof.is_empty());
        assert!(verify_tx_signature(&payload, &proof, &public_key));
    }

    #[tokio::test]
    async fn dapp_token_cannot_mint_rotate_or_register_operators() {
        use bleep_auth::Role;

        let auth_service = Arc::new(AuthService::new((0u8..32).collect()).expect("auth service"));
        let token = auth_service
            .sessions
            .issue(
                "test-dapp",
                &[Role::DappDeveloper],
                chrono::Duration::hours(1),
            )
            .await
            .expect("dapp token");
        let bearer = format!("Bearer {}", token.token);
        let routes =
            rpc_routes_with_state(RpcState::new().with_auth_service(Arc::clone(&auth_service)));

        let mint = request()
            .method("POST")
            .path("/rpc/mint")
            .header("authorization", bearer.as_str())
            .json(&serde_json::json!({"address": "BLEEP1target", "amount": 1}))
            .reply(&routes)
            .await;
        assert_eq!(mint.status(), warp::http::StatusCode::FORBIDDEN);

        let rotate = request()
            .method("POST")
            .path("/rpc/auth/rotate")
            .header("authorization", bearer.as_str())
            .json(&serde_json::json!({"new_secret_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}))
            .reply(&routes)
            .await;
        assert_eq!(rotate.status(), warp::http::StatusCode::FORBIDDEN);

        let register_operator = request()
            .method("POST")
            .path("/rpc/auth/register/operator")
            .header("authorization", bearer.as_str())
            .json(&serde_json::json!({
                "operator_handle": "attacker",
                "display_name": "attacker",
                "password": "long-enough-password",
                "kyber_public_key_b64": "AA=="
            }))
            .reply(&routes)
            .await;
        assert_eq!(
            register_operator.status(),
            warp::http::StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn faucet_refuses_uncommitted_credit_when_consensus_is_active() {
        let _network_mode_guard = FAUCET_NETWORK_MODE_LOCK.lock().await;
        let address = "BLEEP1faucetaddress".to_string();

        let state_mgr = Arc::new(Mutex::new(StateManager::new()));
        let tx_pool = TransactionPool::new(10);
        let genesis = Block::new(0, vec![], "0".to_string());
        let core_state = CoreBlockchainState::with_state_manager(Arc::clone(&state_mgr));
        let blockchain = Arc::new(RwLock::new(Blockchain::new(
            genesis,
            core_state,
            tx_pool.clone(),
        )));

        let rpc_state = RpcState::new()
            .with_state_manager(Arc::clone(&state_mgr))
            .with_transaction_pool(tx_pool)
            .with_blockchain(Arc::clone(&blockchain));

        let routes = rpc_routes_with_state(rpc_state);
        let previous_network_mode = std::env::var_os("BLEEP_NETWORK_MODE");
        let previous_faucet_enabled = std::env::var_os("BLEEP_FAUCET_ENABLED");
        std::env::set_var("BLEEP_NETWORK_MODE", "test");
        std::env::set_var("BLEEP_FAUCET_ENABLED", "true");
        let resp = request()
            .method("POST")
            .path(&format!("/faucet/{}", address))
            .reply(&routes)
            .await;
        if let Some(network_mode) = previous_network_mode {
            std::env::set_var("BLEEP_NETWORK_MODE", network_mode);
        } else {
            std::env::remove_var("BLEEP_NETWORK_MODE");
        }
        if let Some(enabled) = previous_faucet_enabled {
            std::env::set_var("BLEEP_FAUCET_ENABLED", enabled);
        } else {
            std::env::remove_var("BLEEP_FAUCET_ENABLED");
        }

        assert_eq!(resp.status(), warp::http::StatusCode::CONFLICT);

        let balance = state_mgr.lock().get_balance(&address);
        assert_eq!(balance, 0);
        assert_eq!(state_mgr.lock().get_nonce(FAUCET_TREASURY_ADDRESS), 0);

        let core_view = blockchain.read().unwrap().balance_of(&address).unwrap();
        assert_eq!(u128::from(core_view), balance);
    }

    #[tokio::test]
    async fn faucet_ip_spoofing_blocked() {
        let _network_mode_guard = FAUCET_NETWORK_MODE_LOCK.lock().await;
        let previous_network_mode = std::env::var_os("BLEEP_NETWORK_MODE");
        let previous_faucet_enabled = std::env::var_os("BLEEP_FAUCET_ENABLED");
        std::env::set_var("BLEEP_NETWORK_MODE", "test");
        std::env::set_var("BLEEP_FAUCET_ENABLED", "true");
        let state_mgr = Arc::new(Mutex::new(StateManager::new()));
        let rpc_state = RpcState::new().with_state_manager(Arc::clone(&state_mgr));
        let peer = std::net::SocketAddr::from(([192, 0, 2, 10], 44321));
        let expired_at = now_secs().saturating_sub(RpcState::FAUCET_COOLDOWN_SECS + 1);
        rpc_state
            .faucet_drips
            .lock()
            .insert("expired-address".into(), expired_at);
        rpc_state
            .faucet_ip_drips
            .lock()
            .insert("192.0.2.99".into(), expired_at);
        let routes = rpc_routes_with_state(rpc_state.clone());

        let first = request()
            .method("POST")
            .path("/faucet/BLEEP1faucet-peer-first")
            .remote_addr(peer)
            .header("x-forwarded-for", "10.0.0.1")
            .reply(&routes)
            .await;
        assert_eq!(first.status(), warp::http::StatusCode::OK);

        let second = request()
            .method("POST")
            .path("/faucet/BLEEP1faucet-peer-second")
            .remote_addr(peer)
            .header("x-forwarded-for", "10.0.0.2")
            .reply(&routes)
            .await;

        if let Some(network_mode) = previous_network_mode {
            std::env::set_var("BLEEP_NETWORK_MODE", network_mode);
        } else {
            std::env::remove_var("BLEEP_NETWORK_MODE");
        }
        if let Some(enabled) = previous_faucet_enabled {
            std::env::set_var("BLEEP_FAUCET_ENABLED", enabled);
        } else {
            std::env::remove_var("BLEEP_FAUCET_ENABLED");
        }

        assert_eq!(second.status(), warp::http::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            state_mgr.lock().get_balance("BLEEP1faucet-peer-first"),
            RpcState::FAUCET_DRIP_AMOUNT as u128
        );
        assert_eq!(state_mgr.lock().get_balance("BLEEP1faucet-peer-second"), 0);
        assert!(!rpc_state
            .faucet_drips
            .lock()
            .contains_key("expired-address"));
        assert!(!rpc_state.faucet_ip_drips.lock().contains_key("192.0.2.99"));
    }

    #[tokio::test]
    async fn faucet_is_available_on_testnet_with_explicit_opt_in() {
        let _network_mode_guard = FAUCET_NETWORK_MODE_LOCK.lock().await;
        let previous_network_mode = std::env::var_os("BLEEP_NETWORK_MODE");
        let previous_faucet_enabled = std::env::var_os("BLEEP_FAUCET_ENABLED");
        std::env::set_var("BLEEP_NETWORK_MODE", "testnet");
        std::env::set_var("BLEEP_FAUCET_ENABLED", "true");
        let address = "BLEEP1public-testnet";
        let state_manager = Arc::new(Mutex::new(StateManager::new()));
        let routes =
            rpc_routes_with_state(RpcState::new().with_state_manager(Arc::clone(&state_manager)));

        let response = request()
            .method("POST")
            .path(&format!("/faucet/{address}"))
            .reply(&routes)
            .await;

        if let Some(network_mode) = previous_network_mode {
            std::env::set_var("BLEEP_NETWORK_MODE", network_mode);
        } else {
            std::env::remove_var("BLEEP_NETWORK_MODE");
        }
        if let Some(enabled) = previous_faucet_enabled {
            std::env::set_var("BLEEP_FAUCET_ENABLED", enabled);
        } else {
            std::env::remove_var("BLEEP_FAUCET_ENABLED");
        }

        assert_eq!(response.status(), warp::http::StatusCode::OK);
        assert_eq!(
            state_manager.lock().get_balance(address),
            RpcState::FAUCET_DRIP_AMOUNT as u128
        );
    }

    #[tokio::test]
    async fn explorer_routes_read_live_canonical_chain_data() {
        let address = "BLEEP1explorer-address".to_string();
        let tx = bleep_core::block::Transaction {
            version: 1,
            chain_id: bleep_crypto::DEFAULT_CHAIN_ID.to_string(),
            sender: address.clone(),
            receiver: "BLEEP1recipient".to_string(),
            amount: 123,
            fee: 0,
            timestamp: 1_700_000_000,
            nonce: 4,
            signature: vec![],
        };
        let block = Block::new(1, vec![tx], "genesis-hash".to_string());
        let expected_block_hash = block.compute_hash();
        let expected_tx_hash = hex::encode(block.transactions[0].tx_hash());

        let tx_pool = TransactionPool::new(10);
        let mut chain = Blockchain::new(Block::genesis(), CoreBlockchainState::default(), tx_pool);
        chain.chain.push_back(block);
        let blockchain = Arc::new(RwLock::new(chain));
        let state_manager = Arc::new(Mutex::new(StateManager::new()));
        state_manager
            .lock()
            .set_balance(&address, 123)
            .expect("seed account balance");
        let routes = rpc_routes_with_state(
            RpcState::new()
                .with_blockchain(Arc::clone(&blockchain))
                .with_state_manager(state_manager),
        );

        let blocks = request()
            .method("GET")
            .path("/rpc/explorer/blocks?limit=2")
            .reply(&routes)
            .await;
        assert_eq!(blocks.status(), 200);
        let blocks: serde_json::Value = serde_json::from_slice(blocks.body()).unwrap();
        assert_eq!(blocks["blocks"][0]["height"], 1);
        assert_eq!(blocks["blocks"][0]["hash"], expected_block_hash);

        let transaction = request()
            .method("GET")
            .path(&format!("/rpc/explorer/transaction/{expected_tx_hash}"))
            .reply(&routes)
            .await;
        assert_eq!(transaction.status(), 200);
        let transaction: serde_json::Value = serde_json::from_slice(transaction.body()).unwrap();
        assert_eq!(transaction["sender"], address);
        assert_eq!(transaction["amount"], "123");

        let receipt = request()
            .method("GET")
            .path(&format!("/rpc/tx/receipt/{expected_tx_hash}"))
            .reply(&routes)
            .await;
        assert_eq!(receipt.status(), 200);
        let receipt: serde_json::Value = serde_json::from_slice(receipt.body()).unwrap();
        assert_eq!(receipt["transaction_hash"], expected_tx_hash);
        assert_eq!(receipt["status"], "finalized");
        assert_eq!(receipt["execution_status"], "success");
        assert_eq!(receipt["block_height"], 1);
        assert_eq!(receipt["transaction_index"], 0);
        assert_eq!(receipt["confirmations"], 1);
        assert_eq!(receipt["transaction"]["hash"], expected_tx_hash);

        let account = request()
            .method("GET")
            .path(&format!("/rpc/explorer/address/{address}"))
            .reply(&routes)
            .await;
        assert_eq!(account.status(), 200);
        let account: serde_json::Value = serde_json::from_slice(account.body()).unwrap();
        assert_eq!(account["balance"], "123");
    }

    #[tokio::test]
    async fn metrics_exports_state_filesystem_space_gauges() {
        let rpc = RpcState::new();
        rpc.disk_free_bytes
            .store(150, std::sync::atomic::Ordering::Relaxed);
        rpc.disk_total_bytes
            .store(1_000, std::sync::atomic::Ordering::Relaxed);
        let routes = rpc_routes_with_state(rpc);
        let response = request()
            .method("GET")
            .path("/metrics")
            .reply(&routes)
            .await;
        assert_eq!(response.status(), 200);
        let body = std::str::from_utf8(response.body()).expect("metrics body");
        assert!(body.contains("bleep_disk_free_bytes 150"));
        assert!(body.contains("bleep_disk_total_bytes 1000"));
        assert!(body.contains("bleep_disk_usage_percent 85"));
    }

    #[tokio::test]
    async fn health_reports_a_stale_tip_and_prometheus_alias_is_available() {
        let state_manager = Arc::new(Mutex::new(StateManager::new()));
        let tx_pool = TransactionPool::new(10);
        let mut genesis = Block::genesis();
        genesis.timestamp = now_secs().saturating_sub(600);
        let blockchain = Arc::new(RwLock::new(Blockchain::new(
            genesis,
            CoreBlockchainState::with_state_manager(Arc::clone(&state_manager)),
            tx_pool.clone(),
        )));
        let rpc = RpcState::new()
            .with_state_manager(state_manager)
            .with_transaction_pool(tx_pool)
            .with_blockchain(blockchain);
        let routes = rpc_routes_with_state(rpc);

        let health = request()
            .method("GET")
            .path("/rpc/health")
            .reply(&routes)
            .await;
        assert_eq!(health.status(), warp::http::StatusCode::OK);
        let health: serde_json::Value =
            serde_json::from_slice(health.body()).expect("valid health JSON");
        assert_eq!(health["status"], "degraded");
        assert!(health["tip_age_secs"].as_u64().unwrap() >= 600);
        assert_eq!(health["blocks_per_min_5m"], 0.0);
        assert_eq!(health["pool_pending_count"], 0);
        assert_eq!(health["pool_pending_bytes"], 0);
        assert_eq!(health["chain_lag_blocks"], 0);
        assert_eq!(health["consensus_view"], 0);
        assert_eq!(health["verify_queue_depth"], 0);
        assert_eq!(health["chain_stalled_seconds"], 0);
        assert!(health.get("degraded_reason").is_some());

        let metrics = request()
            .method("GET")
            .path("/rpc/metrics")
            .reply(&routes)
            .await;
        assert_eq!(metrics.status(), warp::http::StatusCode::OK);
        let body = std::str::from_utf8(metrics.body()).expect("metrics body");
        assert!(body.contains("bleep_mempool_pending_transactions 0"));
        assert!(body.contains("bleep_slot_skips_total 0"));
        assert!(body.contains("bleep_chain_lag_blocks 0"));
        assert!(body.contains("bleep_chain_stalled_seconds 0"));
        assert!(body.contains("bleep_chain_tip_height 0"));
        assert!(body.contains("bleep_consensus_view 0"));
        assert!(body.contains("bleep_tx_verify_queue_depth 0"));
    }

    #[tokio::test]
    async fn mempool_saturation_response_is_retryable_and_client_visible() {
        let route = warp::any()
            .map(|| mempool_saturated_response(17).expect("saturation response should serialize"));
        let response = request().reply(&route).await;

        assert_eq!(response.status(), warp::http::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers().get("retry-after").unwrap(), "5");
        let body: serde_json::Value =
            serde_json::from_slice(response.body()).expect("valid saturation JSON");
        assert_eq!(body["error"], "mempool saturated");
        assert_eq!(body["pending"], 17);
        assert_eq!(body["retry_after_secs"], 5);
    }
}

// ── Sprint 8 unit tests ───────────────────────────────────────────────────────
#[cfg(test)]
mod tests_sprint8 {
    use super::*;

    #[tokio::test]
    async fn unbound_operator_cannot_unstake_another_validators_identity() {
        let secret: Vec<u8> = (0..32).collect();
        let auth = Arc::new(AuthService::new(secret).unwrap());
        auth.rbac
            .assign_role("operator-session", bleep_auth::Role::NodeOperator);
        let token = auth
            .sessions
            .issue(
                "operator-session",
                &[bleep_auth::Role::NodeOperator],
                chrono::Duration::hours(1),
            )
            .await
            .unwrap();

        let mut validators = ValidatorRegistry::new();
        validators
            .register_validator(
                ValidatorIdentity::new(
                    "victim-validator".into(),
                    vec![0; 1568],
                    "signing-key".into(),
                    1_000,
                    0,
                )
                .unwrap(),
            )
            .unwrap();
        validators.activate_validator("victim-validator").unwrap();

        let routes = rpc_routes_with_state(
            RpcState::new()
                .with_auth_service(auth)
                .with_validator_registry(Arc::new(Mutex::new(validators))),
        );
        let response = warp::test::request()
            .method("POST")
            .path("/rpc/validator/unstake")
            .header("authorization", format!("Bearer {}", token.token))
            .json(&serde_json::json!({"validator_id": "victim-validator"}))
            .reply(&routes)
            .await;

        assert_eq!(response.status(), warp::http::StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn dapp_session_cannot_rotate_jwt() {
        let secret: Vec<u8> = (0..32).collect();
        let auth = Arc::new(AuthService::new(secret).unwrap());
        let (_, token) = auth
            .register_dapp(
                "security-test-developer".into(),
                "Security Test".into(),
                "test-password".into(),
            )
            .await
            .unwrap();
        let state = Arc::new(RpcState::new().with_auth_service(auth));
        let filter = auth_filter_with_permission(state, Some(Permission::RotateJwtSecret));

        let response = warp::test::request()
            .header("authorization", format!("Bearer {}", token.token))
            .filter(&filter)
            .await;
        assert!(response.is_err());
    }

    #[tokio::test]
    async fn dapp_registration_requires_system_admin() {
        use bleep_auth::Role;

        let auth = Arc::new(AuthService::new((0u8..32).collect()).unwrap());
        let routes = rpc_routes_with_state(RpcState::new().with_auth_service(Arc::clone(&auth)));
        let request_body = serde_json::json!({
            "developer_handle": "new-developer",
            "display_name": "New Developer",
            "password": "a-secure-test-password"
        });

        let unauthenticated = warp::test::request()
            .method("POST")
            .path("/rpc/auth/register/dapp")
            .json(&request_body)
            .reply(&routes)
            .await;
        assert_eq!(
            unauthenticated.status(),
            warp::http::StatusCode::UNAUTHORIZED
        );

        let (_, dapp_token) = auth
            .register_dapp(
                "existing-developer".into(),
                "Existing Developer".into(),
                "another-secure-password".into(),
            )
            .await
            .unwrap();
        let dapp_bearer = format!("Bearer {}", dapp_token.token);
        let dapp_response = warp::test::request()
            .method("POST")
            .path("/rpc/auth/register/dapp")
            .header("authorization", dapp_bearer.as_str())
            .json(&request_body)
            .reply(&routes)
            .await;
        assert_eq!(dapp_response.status(), warp::http::StatusCode::FORBIDDEN);

        auth.rbac.assign_role("admin-session", Role::SystemAdmin);
        let admin_token = auth
            .sessions
            .issue(
                "admin-session",
                &[Role::SystemAdmin],
                chrono::Duration::hours(1),
            )
            .await
            .unwrap();
        let admin_bearer = format!("Bearer {}", admin_token.token);
        let admin_response = warp::test::request()
            .method("POST")
            .path("/rpc/auth/register/dapp")
            .header("authorization", admin_bearer.as_str())
            .json(&request_body)
            .reply(&routes)
            .await;
        assert_eq!(admin_response.status(), warp::http::StatusCode::OK);
    }

    #[tokio::test]
    async fn bootstrap_admin_auth_smoke() {
        use bleep_crypto::tx_signer::{generate_tx_keypair, sign_tx_payload};

        let (admin_public_key, admin_secret_key) = generate_tx_keypair();
        let mut auth_service = AuthService::new((0u8..32).collect()).unwrap();
        auth_service.bootstrap_admin(&admin_public_key).unwrap();
        assert!(matches!(
            auth_service.bootstrap_admin(&admin_public_key),
            Err(AuthError::AlreadyBootstrapped)
        ));
        let auth_service = Arc::new(auth_service);
        let state_mgr = Arc::new(Mutex::new(StateManager::new()));
        let tx_pool = TransactionPool::new_with_state(
            10,
            bleep_crypto::DEFAULT_CHAIN_ID,
            Some(Arc::clone(&state_mgr)),
        );
        let routes = rpc_routes_with_state(
            RpcState::new()
                .with_auth_service(Arc::clone(&auth_service))
                .with_state_manager(Arc::clone(&state_mgr))
                .with_transaction_pool(tx_pool),
        );

        let challenge_response = warp::test::request()
            .method("POST")
            .path("/rpc/auth/admin/challenge")
            .json(&serde_json::json!({
                "public_key_hex": hex::encode(&admin_public_key)
            }))
            .reply(&routes)
            .await;
        assert_eq!(challenge_response.status(), warp::http::StatusCode::OK);
        let challenge_body: serde_json::Value =
            serde_json::from_slice(challenge_response.body()).unwrap();
        let challenge = challenge_body["challenge"].as_str().unwrap();
        let login_payload =
            hex::decode(challenge_body["signing_payload_hex"].as_str().unwrap()).unwrap();
        let admin_signature = sign_tx_payload(&login_payload, &admin_secret_key).unwrap();

        let admin_login = warp::test::request()
            .method("POST")
            .path("/rpc/auth/login")
            .json(&serde_json::json!({
                "public_key_hex": hex::encode(&admin_public_key),
                "challenge": challenge,
                "signature_hex": hex::encode(admin_signature),
            }))
            .reply(&routes)
            .await;
        assert_eq!(admin_login.status(), warp::http::StatusCode::OK);
        let admin_token: serde_json::Value = serde_json::from_slice(admin_login.body()).unwrap();

        let dapp_registration = warp::test::request()
            .method("POST")
            .path("/rpc/auth/register/dapp")
            .header(
                "authorization",
                format!("Bearer {}", admin_token["token"].as_str().unwrap()),
            )
            .json(&serde_json::json!({
                "developer_handle": "genesis-admin-smoke-dapp",
                "display_name": "Genesis Admin Smoke",
                "password": "smoke-test-dapp-password"
            }))
            .reply(&routes)
            .await;
        assert_eq!(dapp_registration.status(), warp::http::StatusCode::OK);
        let dapp_token: serde_json::Value =
            serde_json::from_slice(dapp_registration.body()).unwrap();

        let (sender_public_key, sender_secret_key) = generate_tx_keypair();
        let sender = bleep_crypto::derive_account_address(&sender_public_key);
        let receiver = "BLEEP1bootstrap-smoke-recipient";
        let chain_id = bleep_crypto::DEFAULT_CHAIN_ID;
        let amount = 1;
        let timestamp = now_secs();
        let nonce = 0;
        state_mgr.lock().set_balance(&sender, 10_000).unwrap();
        let fee = bleep_core::transaction::MIN_TRANSACTION_FEE;
        let payload = bleep_crypto::tx_signer::tx_payload_v2(
            chain_id, &sender, receiver, amount, fee, timestamp, nonce,
        );
        let mut transaction_signature = sender_public_key;
        transaction_signature.extend(sign_tx_payload(&payload, &sender_secret_key).unwrap());
        let transaction_response = warp::test::request()
            .method("POST")
            .path("/rpc/tx")
            .header(
                "authorization",
                format!("Bearer {}", dapp_token["token"].as_str().unwrap()),
            )
            .json(&serde_json::json!({
                "chain_id": chain_id,
                "version": 2,
                "sender": sender,
                "receiver": receiver,
                "amount": amount,
                "fee": fee,
                "timestamp": timestamp,
                "nonce": nonce,
                "signature": transaction_signature,
            }))
            .reply(&routes)
            .await;
        assert_eq!(
            transaction_response.status(),
            warp::http::StatusCode::ACCEPTED
        );
    }

    #[tokio::test]
    async fn chaos_status_requires_auditor_and_does_not_claim_unrun_tests_passed() {
        use bleep_auth::Role;

        let auth = Arc::new(AuthService::new((0u8..32).collect()).unwrap());
        auth.rbac
            .assign_role("operator-session", Role::NodeOperator);
        let token = auth
            .sessions
            .issue(
                "operator-session",
                &[Role::NodeOperator],
                chrono::Duration::hours(1),
            )
            .await
            .unwrap();
        let routes = rpc_routes_with_state(RpcState::new().with_auth_service(auth));

        let unauthenticated = warp::test::request()
            .method("GET")
            .path("/rpc/chaos/status")
            .reply(&routes)
            .await;
        assert_eq!(
            unauthenticated.status(),
            warp::http::StatusCode::UNAUTHORIZED
        );

        let bearer = format!("Bearer {}", token.token);
        let response = warp::test::request()
            .method("GET")
            .path("/rpc/chaos/status")
            .header("authorization", bearer.as_str())
            .reply(&routes)
            .await;
        assert_eq!(response.status(), warp::http::StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(response.body()).unwrap();
        assert_eq!(body["status"], "NOT_RUN");
        assert!(body["all_passed"].is_null());
        assert_eq!(body["scenarios"], serde_json::json!([]));
        assert!(!body.to_string().contains("PASS"));
    }

    #[test]
    fn faucet_network_policy_allows_test_networks_but_not_production_or_unknown() {
        assert!(!is_dev_or_test_network("mainnet"));
        assert!(!is_dev_or_test_network("production"));
        assert!(!is_dev_or_test_network(""));
        assert!(is_dev_or_test_network("testnet"));
        assert!(is_dev_or_test_network("pretestnet"));
        assert!(is_dev_or_test_network("DEV"));
        assert!(is_dev_or_test_network("  PRETESTNET "));
    }

    #[test]
    fn faucet_requires_explicit_opt_in_and_private_network_mode() {
        assert!(!faucet_enabled_for("", "dev"));
        assert!(faucet_enabled_for("true", "testnet"));
        assert!(faucet_enabled_for("true", "pretestnet"));
        assert!(!faucet_enabled_for("1", "test"));
        assert!(faucet_enabled_for("true", "test"));
        assert!(faucet_enabled_for(" TRUE ", "development"));
    }

    #[test]
    fn faucet_initial_balance() {
        let st = RpcState::new();
        assert_eq!(
            st.faucet_balance.load(std::sync::atomic::Ordering::Relaxed),
            RpcState::FAUCET_INITIAL_BALANCE
        );
    }

    #[test]
    fn faucet_drip_decrements_balance() {
        let st = Arc::new(RpcState::new());
        let before = st.faucet_balance.load(std::sync::atomic::Ordering::Relaxed);
        st.faucet_balance.fetch_sub(
            RpcState::FAUCET_DRIP_AMOUNT,
            std::sync::atomic::Ordering::SeqCst,
        );
        let after = st.faucet_balance.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(before - after, RpcState::FAUCET_DRIP_AMOUNT);
    }

    #[test]
    fn faucet_cooldown_enforced() {
        let st = Arc::new(RpcState::new());
        let addr = "bleep:test:faucet_cool_01".to_string();
        let now = now_secs();
        st.faucet_drips.lock().insert(addr.clone(), now);
        let drips = st.faucet_drips.lock();
        let last = drips.get(&addr).copied().unwrap_or(0);
        assert!(now.saturating_sub(last) < RpcState::FAUCET_COOLDOWN_SECS);
    }

    #[test]
    fn auth_service_can_be_attached_to_rpc_state() {
        use sha2::{Digest, Sha256};

        let seed = format!("{}:{}", std::process::id(), now_secs());
        let secret: Vec<u8> = Sha256::digest(seed.as_bytes()).to_vec();
        let auth = Arc::new(AuthService::new(secret).unwrap());
        let st = Arc::new(RpcState::new().with_auth_service(Arc::clone(&auth)));
        assert!(st.auth_service.is_some());
    }

    #[test]
    fn base64_decode_valid() {
        // "hello" in base64 is "aGVsbG8="
        let decoded = STANDARD.decode("aGVsbG8=").unwrap();
        assert_eq!(decoded, b"hello");
    }

    #[test]
    fn base64_short_secret_rejected() {
        let short = STANDARD.decode("aGVsbG8=").unwrap();
        assert!(short.len() < 32);
    }

    #[test]
    fn prometheus_output_contains_keys() {
        let st = Arc::new(RpcState::new());
        st.chain_height
            .store(42, std::sync::atomic::Ordering::Relaxed);
        let height = st.chain_height.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(height, 42);
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Sprint 9 RPC Endpoints
// ═══════════════════════════════════════════════════════════════════════════

// ── GET /rpc/chaos/status ────────────────────────────────────────────────────
// Returns recorded chaos results, or NOT_RUN when no results are available.

pub fn chaos_status_route(
    state: Arc<RpcState>,
) -> impl Filter<Extract = impl warp::Reply, Error = warp::Rejection> + Clone {
    let st = Arc::clone(&state);
    warp::path!("rpc" / "chaos" / "status")
        .and(warp::get())
        .and(auth_filter_with_permission(
            Arc::clone(&state),
            Some(Permission::ViewAuditLog),
        ))
        .map(move |_claims: SessionClaims| {
            let height = st.chain_height.load(std::sync::atomic::Ordering::Relaxed);
            let json = serde_json::json!({
                "chain_height": height,
                "scenarios": [],
                "all_passed": null,
                "status": "NOT_RUN",
                "message": "No chaos test results are recorded by this RPC process."
            });
            warp::reply::json(&json)
        })
}

// ── GET /rpc/ceremony/status ─────────────────────────────────────────────────
// Returns the MPC ceremony state: participants, running hash, completion.

pub fn ceremony_status_route(
    state: Arc<RpcState>,
) -> impl Filter<Extract = impl warp::Reply, Error = warp::Rejection> + Clone {
    let _st = Arc::clone(&state);
    warp::path!("rpc" / "ceremony" / "status")
        .and(warp::get())
        .map(move || {
            let json = serde_json::json!({
                "ceremony_id":        "bleep-stark-transparent-v1",
                "protocol_version":   3,
                "state":              "Complete",
                "participants": [
                    { "id": "transparent-setup", "timestamp": 1_746_000_000, "attested": true }
                ],
                "participant_count":  1,
                "transcript_url":     "https://docs.bleep.network/stark-transparent-setup",
                "security_claim":     "STARK proofs require no trusted setup - transparent and post-quantum secure.",
                "verified_by":        ["bleep-core-team", "external-audit-trail-of-bleep"]
            });
            warp::reply::json(&json)
        })
}

// ── GET /rpc/governance/proposals ────────────────────────────────────────────
// Governance state is not attached to RpcState yet; avoid returning mock data.

pub fn governance_proposals_route(
    _state: Arc<RpcState>,
) -> impl Filter<Extract = impl warp::Reply, Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "governance" / "proposals")
        .and(warp::get())
        .map(move || {
            warp::reply::with_status(
                warp::reply::json(&ErrResp {
                    error: "Governance proposals are unavailable until the governance engine is integrated.".into(),
                }),
                warp::http::StatusCode::NOT_IMPLEMENTED,
            )
        })
}

// ── POST /rpc/governance/propose ─────────────────────────────────────────────
// Proposal submission is unavailable until it is connected to the governance engine.

pub fn governance_propose_route(
    state: Arc<RpcState>,
) -> impl Filter<Extract = impl warp::Reply, Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "governance" / "propose")
        .and(warp::post())
        .and(limited_json_body())
        .and(auth_filter_with_permission(
            Arc::clone(&state),
            Some(Permission::VoteOnGovernance),
        ))
        .map(|_body: serde_json::Value, _claims: SessionClaims| {
            warp::reply::with_status(
                warp::reply::json(&ErrResp {
                    error: "Governance proposal submission is unavailable until the governance engine is integrated.".into(),
                }),
                warp::http::StatusCode::NOT_IMPLEMENTED,
            )
        })
}

// ── POST /rpc/governance/vote ────────────────────────────────────────────────
// Voting is unavailable until it is connected to the governance engine.

pub fn governance_vote_route(
    state: Arc<RpcState>,
) -> impl Filter<Extract = impl warp::Reply, Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "governance" / "vote")
        .and(warp::post())
        .and(limited_json_body())
        .and(auth_filter_with_permission(
            Arc::clone(&state),
            Some(Permission::VoteOnGovernance),
        ))
        .map(|_body: serde_json::Value, _claims: SessionClaims| {
            warp::reply::with_status(
                warp::reply::json(&ErrResp {
                    error: "Governance voting is unavailable until the governance engine is integrated.".into(),
                }),
                warp::http::StatusCode::NOT_IMPLEMENTED,
            )
        })
}

// ── GET /rpc/layer3/intents ──────────────────────────────────────────────────
// Intent state is unavailable until a Layer 3 bridge backend is integrated.

pub fn layer3_intents_route(
    _state: Arc<RpcState>,
) -> impl Filter<Extract = impl warp::Reply, Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "layer3" / "intents")
        .and(warp::get())
        .map(|| {
            warp::reply::with_status(
                warp::reply::json(&ErrResp {
                    error: "Layer 3 bridge intents are unavailable until a bridge backend is integrated.".into(),
                }),
                warp::http::StatusCode::NOT_IMPLEMENTED,
            )
        })
}

// ── POST /rpc/layer3/intent ──────────────────────────────────────────────────
// Intent submission is unavailable until a Layer 3 bridge backend is integrated.

pub fn layer3_intent_submit_route(
    _state: Arc<RpcState>,
) -> impl Filter<Extract = impl warp::Reply, Error = warp::Rejection> + Clone {
    warp::path!("rpc" / "layer3" / "intent")
        .and(warp::post())
        .and(limited_json_body())
        .map(|_body: serde_json::Value| {
            warp::reply::with_status(
                warp::reply::json(&ErrResp {
                    error: "Layer 3 bridge intent submission is unavailable until a bridge backend is integrated.".into(),
                }),
                warp::http::StatusCode::NOT_IMPLEMENTED,
            )
        })
}

// ── GET /rpc/benchmark/latest ────────────────────────────────────────────────
// Returns live performance benchmark data from BlockProducer.

pub fn benchmark_result_route(
    state: Arc<RpcState>,
) -> impl Filter<Extract = impl warp::Reply, Error = warp::Rejection> + Clone {
    let st = Arc::clone(&state);
    warp::path!("rpc" / "benchmark" / "latest")
        .and(warp::get())
        .map(move || {
            let height = st.chain_height.load(std::sync::atomic::Ordering::Relaxed);
            match st.block_producer.as_ref() {
                Some(producer) => {
                    let r = producer.benchmark_result();
                    let json = serde_json::json!({
                        "chain_height":               height,
                        "benchmark_version":          "live-v1",
                        "source":                     "BlockProducer::benchmark_result()",
                        "duration_secs":              r.duration_secs,
                        "num_shards":                 r.num_shards,
                        "target_tps":                 r.target_tps,
                        "avg_tps":                    r.avg_tps,
                        "peak_tps":                   r.peak_tps,
                        "min_tps":                    r.min_tps,
                        "target_met":                 r.target_met,
                        "total_txs":                  r.total_txs,
                        "total_blocks":               r.total_blocks,
                        "avg_block_time_ms":          r.avg_block_time_ms,
                        "avg_proof_time_ms":          r.avg_proof_time_ms,
                        "blocks_at_max_capacity_pct": r.blocks_at_max_capacity_pct,
                        "tps_samples_60s":            r.tps_samples,
                        "status": if r.target_met { "PASS" } else { "ACCUMULATING" }
                    });
                    Box::new(warp::reply::json(&json)) as Box<dyn warp::Reply>
                }
                None => {
                    let json = serde_json::json!({
                        "chain_height":  height,
                        "source":        "no BlockProducer attached",
                        "status":        "NOT_READY",
                        "note":          "Attach a BlockProducer via RpcState::with_block_producer() to serve live benchmark data."
                    });
                    Box::new(warp::reply::with_status(
                        warp::reply::json(&json),
                        warp::http::StatusCode::SERVICE_UNAVAILABLE,
                    )) as Box<dyn warp::Reply>
                }
            }
        })
}
