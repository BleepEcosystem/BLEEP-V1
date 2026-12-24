//! Destination-chain execution engine (Protocol Specification §8).
//!
//! `DestinationExecutor` is the seam between the protocol (intents,
//! relayers) and a real destination blockchain. The EVM implementation:
//!
//! 1. fetches the sender nonce (`eth_getTransactionCount`, "pending"),
//! 2. obtains fees (EIP-1559: `eth_maxPriorityFeePerGas` +
//!    `baseFeePerGas` from the latest header; legacy fallback:
//!    `eth_gasPrice`),
//! 3. estimates gas (`eth_estimateGas`, +20% buffer) and **fails closed**
//!    if estimation fails — gas is never guessed silently,
//! 4. builds and signs a transaction with a [`SecureSigner`],
//! 5. broadcasts via `eth_sendRawTransaction` and verifies that the RPC's
//!    returned hash equals `keccak256(signedBytes)` — the hash reported
//!    upward is therefore always the hash of bytes the network accepted,
//!    never a locally fabricated identifier (§8, §19.4),
//! 6. polls the receipt, applies fee-bumped **replacement** transactions
//!    (same nonce) if inclusion stalls, and waits for the configured
//!    finality depth before reporting success.
//!
//! A timeout or revert is reported as an error with the last broadcast
//! hash; callers must treat it as "not delivered" (Layer-4 timeout and
//! refund rules in `bleep-connect-types::state` then apply).

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use bleep_connect_types::ChainId;

use crate::evm_tx::{sign_digest, LegacyTx, Type2Tx};
use crate::verification::{EvmLog, EvmReceipt};

// ═══════════════════════════════════════════════════════════════════════════
//  ERRORS
// ═══════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionError {
    Rpc(String),
    GasEstimationFailed(String),
    Signing(String),
    /// The RPC returned a hash that is not keccak256(signed bytes).
    HashMismatch { expected: String, got: String },
    Reverted { tx_hash: String },
    /// No finalised receipt within the wait budget. `tx_hash` is the last
    /// broadcast hash (may still land; callers must not mark delivered).
    Timeout { tx_hash: String },
    InvalidAddress(String),
}

impl std::fmt::Display for ExecutionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExecutionError::Rpc(m) => write!(f, "rpc error: {m}"),
            ExecutionError::GasEstimationFailed(m) => {
                write!(f, "gas estimation failed: {m}")
            }
            ExecutionError::Signing(m) => write!(f, "signing failed: {m}"),
            ExecutionError::HashMismatch { expected, got } => write!(
                f,
                "returned tx hash {got} does not match keccak256(signed) {expected}"
            ),
            ExecutionError::Reverted { tx_hash } => {
                write!(f, "transaction {tx_hash} reverted on destination chain")
            }
            ExecutionError::Timeout { tx_hash } => {
                write!(f, "timed out waiting for finality of {tx_hash}")
            }
            ExecutionError::InvalidAddress(m) => write!(f, "invalid address: {m}"),
        }
    }
}

impl std::error::Error for ExecutionError {}

pub type ExecutionResult<T> = Result<T, ExecutionError>;

// ═══════════════════════════════════════════════════════════════════════════
//  SECURE SIGNER INTERFACE (§8)
// ═══════════════════════════════════════════════════════════════════════════

/// Signing interface between the executor and key custody. Production
/// deployments back this with an HSM/KMS; the in-process implementation
/// below keeps the key in zeroisable memory and never logs it.
pub trait SecureSigner: Send + Sync {
    /// EVM address (`0x`-prefixed lowercase hex) that signatures spend from.
    fn address_hex(&self) -> String;
    /// Sign a 32-byte digest; returns `(r, s, recovery_id)` low-s.
    fn sign_digest(&self, digest: &[u8; 32]) -> Result<([u8; 32], [u8; 32], u8), String>;
}

/// In-memory secp256k1 signer. Suitable for testnet/low-value operation;
/// production value should use an HSM-backed implementation of
/// [`SecureSigner`] (keys documented in docs/connect/OPERATIONS.md).
pub struct PrivateKeySigner {
    private_key: [u8; 32],
    address: [u8; 20],
}

impl PrivateKeySigner {
    pub fn from_private_key(private_key: [u8; 32]) -> Result<Self, ExecutionError> {
        let address = crate::evm_tx::address_from_private_key(&private_key)
            .map_err(|e| ExecutionError::Signing(e.to_string()))?;
        Ok(Self {
            private_key,
            address,
        })
    }

    /// Parse a `0x`-prefixed (or bare) 64-hex-char private key.
    pub fn from_hex_str(hex_str: &str) -> Result<Self, ExecutionError> {
        let cleaned = hex_str.trim().strip_prefix("0x").unwrap_or(hex_str.trim());
        let bytes = hex::decode(cleaned)
            .map_err(|_| ExecutionError::Signing("private key is not valid hex".into()))?;
        if bytes.len() != 32 {
            return Err(ExecutionError::Signing(format!(
                "private key must be 32 bytes, got {}",
                bytes.len()
            )));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        Self::from_private_key(key)
    }

    /// Load from an environment variable (preferred over file for
    /// short-lived executor processes).
    pub fn from_env(var_name: &str) -> Result<Self, ExecutionError> {
        let value = std::env::var(var_name).map_err(|_| {
            ExecutionError::Signing(format!("environment variable {var_name} is not set"))
        })?;
        Self::from_hex_str(&value)
    }
}

impl SecureSigner for PrivateKeySigner {
    fn address_hex(&self) -> String {
        format!("0x{}", hex::encode(self.address))
    }

    fn sign_digest(&self, digest: &[u8; 32]) -> Result<([u8; 32], [u8; 32], u8), String> {
        sign_digest(&self.private_key, digest).map_err(|e| e.to_string())
    }
}

impl Drop for PrivateKeySigner {
    fn drop(&mut self) {
        // Best-effort scrub when the signer is released.
        for b in self.private_key.iter_mut() {
            *b = 0;
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
//  EXECUTION REQUEST / OUTCOME
// ═══════════════════════════════════════════════════════════════════════════

/// Everything needed to execute one destination transaction.
#[derive(Debug, Clone)]
pub struct ExecutionRequest {
    pub intent_id: [u8; 32],
    /// Destination contract (e.g. BleepFulfill / BleepConnectBridge).
    pub to: [u8; 20],
    pub calldata: Vec<u8>,
    /// Value attached to the call (wei for EVM chains).
    pub value: u128,
    /// Minimum amount that must be delivered (checked by callers against
    /// the receipt event via the verification framework).
    pub min_amount: u128,
    pub deadline: u64,
}

/// Evidence-backed outcome of a completed execution. `tx_hash` is the
/// RPC-accepted transaction hash (verified against the signed bytes).
#[derive(Debug, Clone)]
pub struct ExecutionOutcome {
    pub tx_hash: String,
    pub block_number: u64,
    pub confirmations: u64,
    /// Amount carried by the successful transaction (wei). Callers MUST
    /// still confirm delivery via receipt/event verification (§5).
    pub delivered_amount: u128,
    pub receipt: Option<EvmReceipt>,
}

// ═══════════════════════════════════════════════════════════════════════════
//  DESTINATION EXECUTOR TRAIT
// ═══════════════════════════════════════════════════════════════════════════

/// Pluggable destination execution. Implementations must only return
/// `Ok` on the basis of real destination-chain evidence.
pub trait DestinationExecutor: Send + Sync {
    fn chain_id(&self) -> ChainId;
    fn execute(&self, request: &ExecutionRequest) -> ExecutionResult<ExecutionOutcome>;
}

// ═══════════════════════════════════════════════════════════════════════════
//  EVM DESTINATION EXECUTOR
// ═══════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone)]
pub struct EvmExecutorConfig {
    pub rpc_url: String,
    pub eip155_chain_id: u64,
    /// Confirmations required before `execute` returns success.
    pub finality_blocks: u64,
    /// How long to wait overall for finality.
    pub max_wait: Duration,
    /// Poll interval for receipts.
    pub poll_interval: Duration,
    /// If no receipt within this window, broadcast a fee-bumped
    /// replacement with the same nonce.
    pub replacement_after: Duration,
    pub max_replacements: u32,
}

impl Default for EvmExecutorConfig {
    fn default() -> Self {
        Self {
            rpc_url: "https://rpc.sepolia.org".to_string(),
            eip155_chain_id: 11_155_111,
            finality_blocks: 12,
            max_wait: Duration::from_secs(240),
            poll_interval: Duration::from_secs(2),
            replacement_after: Duration::from_secs(20),
            max_replacements: 3,
        }
    }
}

pub struct EvmDestinationExecutor {
    pub config: EvmExecutorConfig,
    signer: Arc<dyn SecureSigner>,
}

impl EvmDestinationExecutor {
    pub fn new(
        config: EvmExecutorConfig,
        signer: Arc<dyn SecureSigner>,
    ) -> Self {
        Self { config, signer }
    }

    /// Sepolia executor with the supplied signer (initial target, §16 Phase 1).
    pub fn sepolia(signer: Arc<dyn SecureSigner>) -> Self {
        Self::new(EvmExecutorConfig::default(), signer)
    }

    fn rpc(&self, method: &str, params: Value) -> ExecutionResult<Value> {
        let request = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let payload = serde_json::to_string(&request)
            .map_err(|e| ExecutionError::Rpc(e.to_string()))?;
        let response = ureq::post(&self.config.rpc_url)
            .set("Content-Type", "application/json")
            .send_string(&payload)
            .map_err(|e| ExecutionError::Rpc(format!("{method} request failed: {e}")))?;
        let body = response
            .into_string()
            .map_err(|e| ExecutionError::Rpc(format!("{method} response read: {e}")))?;
        let parsed: Value = serde_json::from_str(&body)
            .map_err(|e| ExecutionError::Rpc(format!("{method} response parse: {e}")))?;
        if let Some(err) = parsed.get("error") {
            return Err(ExecutionError::Rpc(format!("{method} error: {err}")));
        }
        Ok(parsed.get("result").cloned().unwrap_or(Value::Null))
    }

    fn parse_hex_u128(value: &str) -> ExecutionResult<u128> {
        let cleaned = value.strip_prefix("0x").unwrap_or(value);
        if cleaned.is_empty() {
            return Ok(0);
        }
        u128::from_str_radix(cleaned, 16)
            .map_err(|_| ExecutionError::Rpc(format!("bad hex quantity {value}")))
    }

    fn rpc_u128(&self, method: &str, params: Value) -> ExecutionResult<u128> {
        let result = self.rpc(method, params)?;
        match result {
            Value::String(s) => Self::parse_hex_u128(&s),
            Value::Number(n) => Ok(n.as_u64().unwrap_or(0) as u128),
            _ => Err(ExecutionError::Rpc(format!("{method} unexpected result"))),
        }
    }

    /// Fetch fees: `(max_priority_fee, max_fee)` for type-2, or legacy
    /// `(gas_price, gas_price)` when no base fee is available.
    fn fetch_fees(&self) -> ExecutionResult<(u128, u128, bool)> {
        let priority = self
            .rpc_u128("eth_maxPriorityFeePerGas", json!([]))
            .unwrap_or(1_000_000_000);
        let latest = self.rpc("eth_getBlockByNumber", json!(["latest", false]))?;
        let base_fee = latest
            .get("baseFeePerGas")
            .and_then(|v| v.as_str())
            .and_then(|s| Self::parse_hex_u128(s).ok());
        match base_fee {
            Some(base) => {
                // maxFee covers base-fee growth headroom + tip.
                Ok((priority, base * 2 + priority, true))
            }
            None => {
                let gas_price = self.rpc_u128("eth_gasPrice", json!([]))?;
                Ok((gas_price, gas_price, false))
            }
        }
    }

    fn build_and_broadcast(
        &self,
        request: &ExecutionRequest,
        nonce: u64,
        gas_limit: u64,
        priority: u128,
        max_fee: u128,
        is_type2: bool,
    ) -> ExecutionResult<String> {
        let raw: Vec<u8> = if is_type2 {
            let tx = Type2Tx {
                chain_id: self.config.eip155_chain_id,
                nonce,
                max_priority_fee_per_gas: priority,
                max_fee_per_gas: max_fee,
                gas_limit,
                to: Some(request.to),
                value: request.value,
                data: request.calldata.clone(),
            };
            let digest = tx.signing_hash();
            let (r, s, recid) = self
                .signer
                .sign_digest(&digest)
                .map_err(ExecutionError::Signing)?;
            // Encode from the abstract signer's output via the single
            // shared signed-encoding implementation (HSM/KMS-safe: the
            // raw key never needs to be in this process).
            tx.encode_signed(&r, &s, recid)
        } else {
            let tx = LegacyTx {
                nonce,
                gas_price: max_fee,
                gas_limit,
                to: Some(request.to),
                value: request.value,
                data: request.calldata.clone(),
                chain_id: self.config.eip155_chain_id,
            };
            let digest = tx.signing_hash();
            let (r, s, recid) = self
                .signer
                .sign_digest(&digest)
                .map_err(ExecutionError::Signing)?;
            tx.encode_signed(&r, &s, recid)
        };

        let raw_hex = format!("0x{}", hex::encode(&raw));
        let returned = self.rpc("eth_sendRawTransaction", json!([raw_hex]))?;
        let returned_hash = returned
            .as_str()
            .ok_or_else(|| ExecutionError::Rpc("sendRawTransaction returned non-string".into()))?
            .to_string();
        let expected_hash = format!("0x{}", hex::encode(crate::rlp::keccak256(&raw)));
        if returned_hash.to_lowercase() != expected_hash {
            return Err(ExecutionError::HashMismatch {
                expected: expected_hash,
                got: returned_hash,
            });
        }
        Ok(returned_hash)
    }

    fn fetch_receipt(&self, tx_hash: &str) -> ExecutionResult<Option<Value>> {
        let result = self.rpc("eth_getTransactionReceipt", json!([tx_hash]))?;
        if result.is_null() {
            Ok(None)
        } else {
            Ok(Some(result))
        }
    }

    fn parse_receipt_json(receipt: &Value) -> Option<EvmReceipt> {
        let status = receipt.get("status")?.as_str()?;
        let success = status == "0x1";
        let cumulative_gas_used = receipt
            .get("cumulativeGasUsed")
            .and_then(|v| v.as_str())
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0);
        let mut logs = Vec::new();
        if let Some(log_arr) = receipt.get("logs").and_then(|v| v.as_array()) {
            for entry in log_arr {
                let addr_hex = entry.get("address")?.as_str()?;
                let addr_bytes = hex::decode(addr_hex.trim_start_matches("0x")).ok()?;
                if addr_bytes.len() != 20 {
                    return None;
                }
                let mut address = [0u8; 20];
                address.copy_from_slice(&addr_bytes);
                let mut topics = Vec::new();
                let topic_arr = entry.get("topics")?.as_array()?;
                for t in topic_arr {
                    let tb = hex::decode(t.as_str()?.trim_start_matches("0x")).ok()?;
                    if tb.len() != 32 {
                        return None;
                    }
                    let mut topic = [0u8; 32];
                    topic.copy_from_slice(&tb);
                    topics.push(topic);
                }
                let data = hex::decode(
                    entry
                        .get("data")?
                        .as_str()?
                        .trim_start_matches("0x"),
                )
                .ok()?;
                logs.push(EvmLog {
                    address,
                    topics,
                    data,
                });
            }
        }
        Some(EvmReceipt {
            success,
            cumulative_gas_used,
            logs,
        })
    }
}

impl DestinationExecutor for EvmDestinationExecutor {
    fn chain_id(&self) -> ChainId {
        // EIP-155 chain id 1 and 11155111 both map to the abstract
        // Ethereum chain identity used across BLEEP Connect.
        ChainId::Ethereum
    }

    fn execute(&self, request: &ExecutionRequest) -> ExecutionResult<ExecutionOutcome> {
        let from = self.signer.address_hex();
        let to_hex = format!("0x{}", rails_to_hex(&request.to));
        let nonce = self
            .rpc_u128("eth_getTransactionCount", json!([from, "pending"]))? as u64;

        // Gas estimation — fail closed rather than guessing.
        let estimate = self
            .rpc_u128(
                "eth_estimateGas",
                json!([{
                    "from": from,
                    "to": to_hex,
                    "value": format!("0x{:x}", request.value),
                    "data": format!("0x{}", hex::encode(&request.calldata)),
                }]),
            )
            .map_err(|e| ExecutionError::GasEstimationFailed(e.to_string()))?;
        // +20% headroom, saturating.
        let gas_limit = (estimate.saturating_mul(120) / 100).max(21_000) as u64;

        let (mut priority, mut max_fee, is_type2) = self.fetch_fees()?;
        let mut tx_hash = self.build_and_broadcast(
            request,
            nonce,
            gas_limit,
            priority,
            max_fee,
            is_type2,
        )?;

        let started = Instant::now();
        let mut last_broadcast_at = Instant::now();
        let mut replacements: u32 = 0;

        loop {
            if started.elapsed() > self.config.max_wait {
                return Err(ExecutionError::Timeout { tx_hash });
            }
            match self.fetch_receipt(&tx_hash)? {
                Some(receipt) => {
                    let status = receipt
                        .get("status")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if status == "0x0" {
                        return Err(ExecutionError::Reverted { tx_hash });
                    }
                    if status == "0x1" {
                        let block_number = receipt
                            .get("blockNumber")
                            .and_then(|v| v.as_str())
                            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                            .unwrap_or(0);
                        let head = self.rpc_u128("eth_blockNumber", json!([]))? as u64;
                        let confirmations = head.saturating_sub(block_number) + 1;
                        if confirmations >= self.config.finality_blocks {
                            return Ok(ExecutionOutcome {
                                tx_hash,
                                block_number,
                                confirmations,
                                delivered_amount: request.value,
                                receipt: Self::parse_receipt_json(&receipt),
                            });
                        }
                        // Included but not yet final: keep polling.
                    }
                }
                None => {
                    // Not mined yet: consider a fee-bumped replacement.
                    if last_broadcast_at.elapsed() >= self.config.replacement_after
                        && replacements < self.config.max_replacements
                    {
                        let bump = |fee: u128| fee.saturating_mul(1125) / 1000;
                        priority = bump(priority);
                        max_fee = bump(max_fee);
                        tx_hash = self.build_and_broadcast(
                            request,
                            nonce,
                            gas_limit,
                            priority,
                            max_fee,
                            is_type2,
                        )?;
                        replacements += 1;
                        last_broadcast_at = Instant::now();
                    }
                }
            }
            std::thread::sleep(self.config.poll_interval);
        }
    }
}

fn rails_to_hex(bytes: &[u8; 20]) -> String {
    hex::encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Local mock JSON-RPC server implementing the executor's call set.
    /// `eth_sendRawTransaction` computes the real keccak256 of the raw
    /// bytes it received (unless `corrupt_hash` is set), mirroring a
    /// truthful node.
    struct MockRpc {
        addr: String,
        stop: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
        send_count: Arc<std::sync::atomic::AtomicU64>,
    }

    impl MockRpc {
        fn start(receipt_status: &str, head_hex: &str, corrupt_hash: bool) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = format!("http://{}", listener.local_addr().unwrap());
            let stop = Arc::new(AtomicBool::new(false));
            let stop_clone = stop.clone();
            let send_count = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let sends_clone = send_count.clone();
            let status = receipt_status.to_string();
            let head = head_hex.to_string();
            let handle = std::thread::spawn(move || {
                while !stop_clone.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let mut buf = [0u8; 8192];
                            let n = stream.read(&mut buf).unwrap_or(0);
                            let request = String::from_utf8_lossy(&buf[..n]).to_string();
                            let body = mock_response(&request, &status, &head, corrupt_hash, &sends_clone);
                            let header = format!(
                                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = stream.write_all(header.as_bytes());
                            let _ = stream.write_all(body.as_bytes());
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                addr,
                stop,
                handle: Some(handle),
                send_count,
            }
        }
    }

    impl Drop for MockRpc {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    fn mock_response(
        request: &str,
        receipt_status: &str,
        head_hex: &str,
        corrupt_hash: bool,
        sends: &std::sync::atomic::AtomicU64,
    ) -> String {
        let result: String = if request.contains("eth_getTransactionCount") {
            "\"0x0\"".into()
        } else if request.contains("eth_maxPriorityFeePerGas") {
            "\"0x3b9aca00\"".into()
        } else if request.contains("eth_getBlockByNumber") {
            "{\"baseFeePerGas\":\"0x3b9aca00\",\"number\":\"0x10\"}".into()
        } else if request.contains("eth_estimateGas") {
            "\"0x493e0\"".into()
        } else if request.contains("eth_sendRawTransaction") {
            sends.fetch_add(1, Ordering::SeqCst);
            // Extract the raw tx hex from params and hash it for real.
            let start = request.find("\"params\":[[") .or_else(|| request.find("0x02").or_else(|| request.find("0xf8")));
            let _ = start;
            let raw_hex = extract_raw_tx(request).unwrap_or_default();
            let raw = hex::decode(raw_hex.trim_start_matches("0x")).unwrap_or_default();
            let hash = if corrupt_hash {
                "0x".to_string() + &"ab".repeat(32)
            } else {
                format!("0x{}", hex::encode(crate::rlp::keccak256(&raw)))
            };
            format!("\"{hash}\"")
        } else if request.contains("eth_getTransactionReceipt") {
            format!(
                "{{\"status\":\"{receipt_status}\",\"blockNumber\":\"0x10\",\"cumulativeGasUsed\":\"0x5208\",\"logs\":[]}}"
            )
        } else if request.contains("eth_blockNumber") {
            format!("\"{head_hex}\"")
        } else {
            "null".into()
        };
        format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{result}}}")
    }

    /// Read one HTTP request (headers + Content-Length body) from the
    /// mock client stream. Mirrors the helper pattern used by the
    /// SepoliaRelay status test in this crate.
    fn read_http_request(stream: &mut std::net::TcpStream) -> String {
        let mut request_bytes = Vec::new();
        let mut buf = [0u8; 4096];
        let content_length = loop {
            let n = stream.read(&mut buf).unwrap_or(0);
            if n == 0 {
                break 0;
            }
            request_bytes.extend_from_slice(&buf[..n]);
            let Some(header_end) = request_bytes
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
            else {
                continue;
            };
            let headers = String::from_utf8_lossy(&request_bytes[..header_end]);
            break headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
        };
        if let Some(header_end) = request_bytes
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|p| p + 4)
        {
            while request_bytes.len() < header_end + content_length {
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                request_bytes.extend_from_slice(&buf[..n]);
            }
        }
        String::from_utf8_lossy(&request_bytes).to_string()
    }

    fn extract_raw_tx(request: &str) -> Option<String> {
        // Find the params array string: "params":["0x..."]
        let idx = request.find("\"params\":[\"")?;
        let rest = &request[idx + "\"params\":[\"".len()..];
        let end = rest.find('"')?;
        Some(rest[..end].to_string())
    }

    fn test_executor(mock: &MockRpc) -> EvmDestinationExecutor {
        let signer = PrivateKeySigner::from_private_key([0x46u8; 32]).unwrap();
        let config = EvmExecutorConfig {
            rpc_url: mock.addr.clone(),
            eip155_chain_id: 11_155_111,
            finality_blocks: 12,
            max_wait: Duration::from_secs(20),
            poll_interval: Duration::from_millis(10),
            replacement_after: Duration::from_secs(30),
            max_replacements: 0,
        };
        EvmDestinationExecutor::new(config, Arc::new(signer))
    }

    fn sample_request() -> ExecutionRequest {
        ExecutionRequest {
            intent_id: [0x42u8; 32],
            to: [0xabu8; 20],
            calldata: vec![0xde, 0xad, 0xbe, 0xef],
            value: 950_000,
            min_amount: 900_000,
            deadline: u64::MAX,
        }
    }

    #[test]
    fn executor_broadcasts_and_reports_real_hash() {
        let mock = MockRpc::start("0x1", "0x20", false);
        let executor = test_executor(&mock);
        let outcome = executor.execute(&sample_request()).unwrap();
        // Real, RPC-verified hash shape.
        assert!(outcome.tx_hash.starts_with("0x"));
        assert_eq!(outcome.tx_hash.len(), 66);
        assert_eq!(outcome.block_number, 16);
        assert!(outcome.confirmations >= 12);
        assert_eq!(outcome.delivered_amount, 950_000);
        assert_eq!(mock.send_count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn executor_detects_revert() {
        let mock = MockRpc::start("0x0", "0x20", false);
        let executor = test_executor(&mock);
        let err = executor.execute(&sample_request()).unwrap_err();
        assert!(matches!(err, ExecutionError::Reverted { .. }), "got {err:?}");
    }

    #[test]
    fn executor_rejects_rpc_hash_mismatch() {
        let mock = MockRpc::start("0x1", "0x20", true);
        let executor = test_executor(&mock);
        let err = executor.execute(&sample_request()).unwrap_err();
        assert!(
            matches!(err, ExecutionError::HashMismatch { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn private_key_signer_never_accepts_zero_key() {
        assert!(PrivateKeySigner::from_private_key([0u8; 32]).is_err());
        let signer =
            PrivateKeySigner::from_hex_str("0x4646464646464646464646464646464646464646464646464646464646464646")
                .unwrap();
        assert_eq!(
            signer.address_hex(),
            "0x4e213137401f82ca97a3a623270e013020a63e74"
        );
    }
}
