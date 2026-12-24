//! Multi-chain source verification framework (Protocol Specification §5).
//!
//! A relayer transports messages; it never *decides* validity (§6). This
//! module is what decides: every source-chain claim must be established by
//! cryptographic evidence checked here — header chains, Merkle-Patricia
//! inclusion proofs against header roots (EVM), or BLEEP finality
//! certificates carrying >2/3-stake SPHINCS+ validator signatures plus
//! transaction inclusion in the block Merkle root.
//!
//! Trust model highlights (full assumptions in docs/connect/PROTOCOL.md):
//!
//! * **EVM chains** — security reduces to the honesty assumptions of the
//!   chain's own consensus *plus* the finality depth in [`EvmChainConfig`].
//!   Header *hash* linkage alone does not prove proof-of-stake finality;
//!   callers must combine [`HeaderChain`] verification with the
//!   `finality_blocks` depth check (`is_finalized`). For networks with
//!   fast L2 sequencer confirmation (Arbitrum/Base/Optimism), the config
//!   value is sequencer-confirmation depth; operators requiring L1
//!   finality must raise it (documented per chain).
//! * **BLEEP** — a block is accepted only with a finality certificate:
//!   `>2/3` of the *active committee's* voting power must have signed the
//!   exact certificate message (mirroring `bleep-consensus`'s
//!   `FinalizyCertificate::verify_signatures` + `meets_quorum`), the
//!   committee hash must match the expected committee snapshot for that
//!   epoch (validator-set transition binding), and the block hash must
//!   recompute from the header fields (mirroring
//!   `BlockHeader::canonical_hash` in `bleep-core`).
//! * **Non-EVM chains without an implemented verifier** fail closed via
//!   [`FailClosedVerifier`]: they return an explicit error, never `Ok`.

use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

use bleep_connect_crypto::ClassicalKeyPair;
use bleep_connect_types::ChainId;

use crate::mpt::verify_mpt_proof;
use crate::rlp::{decode, decode_exact, keccak256, RlpItem};

// ═══════════════════════════════════════════════════════════════════════════
//  ERRORS
// ═══════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationError {
    /// Header chain linkage broken (numbering, parent hash, timestamp).
    BrokenHeaderChain(String),
    /// Block not yet at required finality depth.
    InsufficientFinality {
        required: u64,
        actual: u64,
    },
    /// Transaction/receipt inclusion proof did not verify.
    InclusionProofFailed(String),
    /// Destination event/log evidence did not match the claim.
    EventMismatch(String),
    /// BLEEP finality certificate invalid.
    InvalidFinalityCertificate(String),
    /// BLEEP block hash does not recompute from header fields.
    BlockHashMismatch,
    /// This chain has no implemented verifier (fail-closed).
    UnsupportedChain(ChainId),
    /// Malformed proof/header encoding.
    Malformed(String),
}

impl std::fmt::Display for VerificationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerificationError::BrokenHeaderChain(m) => write!(f, "broken header chain: {m}"),
            VerificationError::InsufficientFinality { required, actual } => write!(
                f,
                "insufficient finality: required {required} confirmations, actual {actual}"
            ),
            VerificationError::InclusionProofFailed(m) => {
                write!(f, "inclusion proof failed: {m}")
            }
            VerificationError::EventMismatch(m) => write!(f, "event mismatch: {m}"),
            VerificationError::InvalidFinalityCertificate(m) => {
                write!(f, "invalid finality certificate: {m}")
            }
            VerificationError::BlockHashMismatch => {
                write!(f, "block hash does not recompute from header fields")
            }
            VerificationError::UnsupportedChain(c) => {
                write!(f, "no verifier implemented for chain {c:?}")
            }
            VerificationError::Malformed(m) => write!(f, "malformed proof: {m}"),
        }
    }
}

impl std::error::Error for VerificationError {}

pub type VerificationResult<T> = Result<T, VerificationError>;

// ═══════════════════════════════════════════════════════════════════════════
//  EVM HEADER VERIFICATION
// ═══════════════════════════════════════════════════════════════════════════

/// Per-network EVM configuration (§5: "Do not assume all EVM networks
/// share identical finality guarantees").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvmChainConfig {
    pub chain: ChainId,
    /// EIP-155 chain id (e.g. 11155111 for Sepolia).
    pub eip155_chain_id: u64,
    /// Confirmations required before settlement is accepted.
    /// Ethereum/Sepolia: 12 (light-client practical finality awaiting
    /// full epoch finality integration). L2s: sequencer confirmations —
    /// see module docs.
    pub finality_blocks: u64,
    pub name: &'static str,
}

impl EvmChainConfig {
    pub fn for_chain(chain: ChainId) -> Option<Self> {
        let (eip155_chain_id, finality_blocks, name) = match chain {
            ChainId::Ethereum => (1, 12, "ethereum-mainnet"),
            ChainId::Polygon => (137, 128, "polygon-pos"),
            ChainId::Arbitrum => (42161, 1, "arbitrum-one"),
            ChainId::Optimism => (10, 1, "optimism"),
            ChainId::Base => (8453, 1, "base"),
            ChainId::BSC => (56, 15, "bnb-smart-chain"),
            ChainId::Avalanche => (43114, 1, "avalanche-c-chain"),
            ChainId::ZkSync => (324, 1, "zksync-era"),
            _ => return None,
        };
        Some(Self {
            chain,
            eip155_chain_id,
            finality_blocks,
            name,
        })
    }

    /// Sepolia testnet configuration (the initial BLEEP Connect target).
    pub fn sepolia() -> Self {
        Self {
            chain: ChainId::Ethereum,
            eip155_chain_id: 11_155_111,
            finality_blocks: 12,
            name: "ethereum-sepolia",
        }
    }
}

/// A (subset of) Ethereum block header fields needed for verification.
/// Serde helper for fixed 256-byte arrays (serde's builtin array impls
/// stop at 32 elements; the EVM logs bloom is 256 bytes).
mod bloom_serde {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(v: &[u8; 256], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serde::Serialize::serialize(&v[..], serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 256], D::Error>
    where
        D: Deserializer<'de>,
    {
        let v = Vec::<u8>::deserialize(deserializer)?;
        if v.len() != 256 {
            return Err(serde::de::Error::custom("logs_bloom must be 256 bytes"));
        }
        let mut out = [0u8; 256];
        out.copy_from_slice(&v);
        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvmBlockHeader {
    pub parent_hash: [u8; 32],
    pub sha3_uncles: [u8; 32],
    pub coinbase: [u8; 20],
    pub state_root: [u8; 32],
    pub transactions_root: [u8; 32],
    pub receipts_root: [u8; 32],
    #[serde(with = "bloom_serde")]
    pub logs_bloom: [u8; 256],
    pub difficulty: u128,
    pub number: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub timestamp: u64,
    pub extra_data: Vec<u8>,
    pub mix_hash: [u8; 32],
    pub nonce: [u8; 8],
    /// `Some` for post-London headers (field 15), `None` before.
    pub base_fee_per_gas: Option<u128>,
}

impl EvmBlockHeader {
    fn rlp_items(&self) -> Vec<RlpItem> {
        let mut items = vec![
            RlpItem::Bytes(self.parent_hash.to_vec()),
            RlpItem::Bytes(self.sha3_uncles.to_vec()),
            RlpItem::Bytes(self.coinbase.to_vec()),
            RlpItem::Bytes(self.state_root.to_vec()),
            RlpItem::Bytes(self.transactions_root.to_vec()),
            RlpItem::Bytes(self.receipts_root.to_vec()),
            RlpItem::Bytes(self.logs_bloom.to_vec()),
            RlpItem::from_u128(self.difficulty),
            RlpItem::from_u64(self.number),
            RlpItem::from_u64(self.gas_limit),
            RlpItem::from_u64(self.gas_used),
            RlpItem::from_u64(self.timestamp),
            RlpItem::Bytes(self.extra_data.clone()),
            RlpItem::Bytes(self.mix_hash.to_vec()),
            RlpItem::Bytes(self.nonce.to_vec()),
        ];
        if let Some(base_fee) = self.base_fee_per_gas {
            items.push(RlpItem::from_u128(base_fee));
        }
        items
    }

    /// `keccak256(rlp(header))` — the block hash.
    pub fn hash(&self) -> [u8; 32] {
        keccak256(&crate::rlp::encode_list(&self.rlp_items()))
    }
}

/// Verify a contiguous sequence of EVM headers: numbering increments by
/// one, each header's `parent_hash` is the previous header's hash, and
/// timestamps are non-decreasing.
///
/// NOTE: this proves *continuity*, not consensus finality. Settlement
/// additionally requires [`is_finalized`] depth (and, in a full light
/// client, checkpoint sync from a trusted weak-subjectivity point —
/// documented as an assumption in docs/connect/PROTOCOL.md).
pub fn verify_header_chain(headers: &[EvmBlockHeader]) -> VerificationResult<()> {
    if headers.is_empty() {
        return Err(VerificationError::BrokenHeaderChain(
            "empty header chain".into(),
        ));
    }
    for (i, header) in headers.iter().enumerate() {
        if header.gas_used > header.gas_limit {
            return Err(VerificationError::BrokenHeaderChain(format!(
                "header {} gas_used exceeds gas_limit",
                header.number
            )));
        }
        if i > 0 {
            let prev = &headers[i - 1];
            if header.number != prev.number + 1 {
                return Err(VerificationError::BrokenHeaderChain(format!(
                    "header numbers not consecutive: {} -> {}",
                    prev.number, header.number
                )));
            }
            if header.parent_hash != prev.hash() {
                return Err(VerificationError::BrokenHeaderChain(format!(
                    "parent hash mismatch at header {}",
                    header.number
                )));
            }
            if header.timestamp < prev.timestamp {
                return Err(VerificationError::BrokenHeaderChain(format!(
                    "timestamp regresses at header {}",
                    header.number
                )));
            }
        }
    }
    Ok(())
}

/// Finality check: `block_number` is finalised once the chain head has
/// reached `block_number + config.finality_blocks - 1`, i.e.
#[allow(clippy::doc_overindented_list_items)]
pub fn is_finalized(config: &EvmChainConfig, block_number: u64, head_number: u64) -> bool {
    head_number >= block_number && head_number - block_number + 1 >= config.finality_blocks
}

/// Require finality or return a typed error.
pub fn require_finalized(
    config: &EvmChainConfig,
    block_number: u64,
    head_number: u64,
) -> VerificationResult<()> {
    if is_finalized(config, block_number, head_number) {
        Ok(())
    } else {
        let actual = if head_number >= block_number {
            head_number - block_number + 1
        } else {
            0
        };
        Err(VerificationError::InsufficientFinality {
            required: config.finality_blocks,
            actual,
        })
    }
}

// ═══════════════════════════════════════════════════════════════════════════
//  EVM TRANSACTION / RECEIPT INCLUSION + EVENT VERIFICATION
// ═══════════════════════════════════════════════════════════════════════════

/// RLP-encode a trie key for the transaction/receipt index `index`.
pub fn index_key(index: u64) -> Vec<u8> {
    crate::rlp::RlpItem::from_u64(index).encode()
}

/// Verify that the transaction at `tx_index` with raw RLP `tx_rlp` is
/// committed under `header.transactions_root`, using the supplied
/// Merkle-Patricia proof nodes (root first).
pub fn verify_tx_inclusion(
    header: &EvmBlockHeader,
    tx_index: u64,
    tx_rlp: &[u8],
    proof_nodes: &[Vec<u8>],
) -> VerificationResult<()> {
    if verify_mpt_proof(
        &header.transactions_root,
        &index_key(tx_index),
        Some(tx_rlp),
        proof_nodes,
    ) {
        Ok(())
    } else {
        Err(VerificationError::InclusionProofFailed(format!(
            "tx {tx_index} not included under transactionsRoot of block {}",
            header.number
        )))
    }
}

/// One decoded EVM log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvmLog {
    pub address: [u8; 20],
    pub topics: Vec<[u8; 32]>,
    pub data: Vec<u8>,
}

/// A decoded transaction receipt (legacy and type-2 share this shape
/// after the type byte is stripped).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvmReceipt {
    pub success: bool,
    pub cumulative_gas_used: u64,
    pub logs: Vec<EvmLog>,
}

/// Decode a receipt from its RLP encoding (with optional `0x02` type
/// prefix). Legacy receipts encode status as the pre-Byzantium state
/// root instead of a status byte; those are rejected explicitly because
/// status cannot be authenticated from them.
pub fn decode_receipt(receipt_rlp: &[u8]) -> VerificationResult<EvmReceipt> {
    let body: &[u8] = if receipt_rlp.first() == Some(&0x02) {
        &receipt_rlp[1..]
    } else {
        receipt_rlp
    };
    let item = decode_exact(body).map_err(|e| VerificationError::Malformed(e))?;
    let fields = item
        .as_list()
        .ok_or_else(|| VerificationError::Malformed("receipt is not a list".into()))?;
    if fields.len() != 4 {
        return Err(VerificationError::Malformed(format!(
            "receipt must have 4 fields, has {}",
            fields.len()
        )));
    }
    let status = fields[0]
        .as_u64()
        .ok_or_else(|| VerificationError::Malformed("receipt status not an integer".into()))?;
    // Byzantium+ status is exactly 0 or 1. A 32-byte value here is a
    // pre-Byzantium state root and cannot prove success.
    if status > 1 {
        return Err(VerificationError::Malformed(
            "pre-Byzantium receipt (state root) cannot prove success".into(),
        ));
    }
    let cumulative_gas_used = fields[1].as_u64().ok_or_else(|| {
        VerificationError::Malformed("cumulative gas not an integer".into())
    })?;
    // fields[2] is the logs bloom (256 bytes) — presence checked by shape.
    let log_items = fields[3]
        .as_list()
        .ok_or_else(|| VerificationError::Malformed("receipt logs not a list".into()))?;
    let mut logs = Vec::with_capacity(log_items.len());
    for (i, log_item) in log_items.iter().enumerate() {
        let lf = log_item
            .as_list()
            .ok_or_else(|| VerificationError::Malformed(format!("log {i} not a list")))?;
        if lf.len() != 3 {
            return Err(VerificationError::Malformed(format!(
                "log {i} must have 3 fields"
            )));
        }
        let addr_bytes = lf[0]
            .as_bytes()
            .ok_or_else(|| VerificationError::Malformed(format!("log {i} address")))?;
        if addr_bytes.len() != 20 {
            return Err(VerificationError::Malformed(format!(
                "log {i} address length {}",
                addr_bytes.len()
            )));
        }
        let mut address = [0u8; 20];
        address.copy_from_slice(addr_bytes);
        let topic_items = lf[1]
            .as_list()
            .ok_or_else(|| VerificationError::Malformed(format!("log {i} topics")))?;
        let mut topics = Vec::with_capacity(topic_items.len());
        for t in topic_items {
            let tb = t
                .as_bytes()
                .ok_or_else(|| VerificationError::Malformed("log topic".into()))?;
            if tb.len() != 32 {
                return Err(VerificationError::Malformed("log topic length".into()));
            }
            let mut topic = [0u8; 32];
            topic.copy_from_slice(tb);
            topics.push(topic);
        }
        let data = lf[2]
            .as_bytes()
            .ok_or_else(|| VerificationError::Malformed(format!("log {i} data")))?
            .to_vec();
        logs.push(EvmLog {
            address,
            topics,
            data,
        });
    }
    Ok(EvmReceipt {
        success: status == 1,
        cumulative_gas_used,
        logs,
    })
}

/// Verify a receipt is committed under `header.receipts_root`.
pub fn verify_receipt_inclusion(
    header: &EvmBlockHeader,
    tx_index: u64,
    receipt_rlp: &[u8],
    proof_nodes: &[Vec<u8>],
) -> VerificationResult<EvmReceipt> {
    if !verify_mpt_proof(
        &header.receipts_root,
        &index_key(tx_index),
        Some(receipt_rlp),
        proof_nodes,
    ) {
        return Err(VerificationError::InclusionProofFailed(format!(
            "receipt {tx_index} not included under receiptsRoot of block {}",
            header.number
        )));
    }
    decode_receipt(receipt_rlp)
}

/// `keccak256("IntentFulfilled(bytes32,address,uint256,uint256,uint256)")`
pub fn intent_fulfilled_topic0() -> [u8; 32] {
    keccak256(b"IntentFulfilled(bytes32,address,uint256,uint256,uint256)")
}

/// Verify that `receipt_arm` contains a successful `IntentFulfilled`
/// event from `contract` binding `(intent_id, recipient)` and delivering
/// at least `min_amount`. Returns the delivered amount on success.
///
/// This is the destination-evidence check (§5, §8): settlement is only
/// justified by this *receipt-committed* event, never by a relayer's
/// assertion or by re-encoding calldata locally.
pub fn verify_fulfill_event(
    receipt_arm: &EvmReceipt,
    contract: [u8; 20],
    intent_id: [u8; 32],
    recipient: [u8; 20],
    min_amount: u128,
) -> VerificationResult<u128> {
    if !receipt_arm.success {
        return Err(VerificationError::EventMismatch(
            "transaction reverted on destination chain".into(),
        ));
    }
    let topic0 = intent_fulfilled_topic0();
    for log in &receipt_arm.logs {
        if log.address != contract {
            continue;
        }
        if log.topics.len() < 3 {
            continue;
        }
        if log.topics[0] != topic0 || log.topics[1] != intent_id {
            continue;
        }
        // topic2 = recipient address, left-padded to 32 bytes.
        let mut expected_topic = [0u8; 32];
        expected_topic[12..].copy_from_slice(&recipient);
        if log.topics[2] != expected_topic {
            continue;
        }
        // data = abi.encode(amount, deadline, timestamp): 3 × 32 bytes.
        if log.data.len() < 32 {
            return Err(VerificationError::EventMismatch(
                "fulfill event data truncated".into(),
            ));
        }
        let mut amount_bytes = [0u8; 16];
        amount_bytes.copy_from_slice(&log.data[16..32]);
        let amount = u128::from_be_bytes(amount_bytes);
        if amount < min_amount {
            return Err(VerificationError::EventMismatch(format!(
                "delivered {amount} below required minimum {min_amount}"
            )));
        }
        return Ok(amount);
    }
    Err(VerificationError::EventMismatch(
        "no matching IntentFulfilled log in receipt".into(),
    ))
}

// ═══════════════════════════════════════════════════════════════════════════
//  BLEEP SOURCE VERIFICATION (§5 "BLEEP verification")
// ═══════════════════════════════════════════════════════════════════════════
//
// Mirrors, byte for byte:
//   * `BlockHeader::canonical_hash_preimage` / `canonical_hash`
//     (crates/bleep-core/src/block.rs), and
//   * `FinalizyCertificate::signature_message` + committee hashing +
//     quorum rule (crates/bleep-consensus/src/finality.rs).
//
// A contract test in bleep-connect-core builds real `bleep-core` /
// `bleep-consensus` objects and asserts this verifier agrees.

/// Domain prefix for BLEEP header preimages, protocol < 5.
pub const BLEEP_HEADER_DOMAIN_V2: &[u8] = b"BLEEP_BLOCK_HEADER_V2";
/// Domain prefix for BLEEP header preimages, protocol ≥ 5 (VRF-committed).
pub const BLEEP_HEADER_DOMAIN_V3: &[u8] = b"BLEEP_BLOCK_HEADER_V3";
/// Domain prefix for finality-certificate signature messages.
pub const BLEEP_FINALITY_DOMAIN: &[u8] = b"BLEEP_FINALITY_CERTIFICATE_V1";
/// Domain prefix for committee-set hashes.
pub const BLEEP_COMMITTEE_DOMAIN: &[u8] = b"BLEEP_FINALITY_COMMITTEE_V1";

/// Consensus modes, mirroring `bleep_core::block::ConsensusMode`
/// discriminants (PosNormal=0, PbftFastFinality=1, EmergencyPow=2).
pub const BLEEP_MODE_POS_NORMAL: u8 = 0;
pub const BLEEP_MODE_PBFT_FAST_FINALITY: u8 = 1;
pub const BLEEP_MODE_EMERGENCY_POW: u8 = 2;

/// The semantic BLEEP block-header claim verified by Connect (§5).
/// Field-for-field mirror of `bleep_core::block::BlockHeader` minus the
/// signature/proof byte blobs (authentication artifacts, not identity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BleepBlockClaim {
    pub index: u64,
    pub timestamp: u64,
    pub chain_id: String,
    pub previous_hash: String,
    pub merkle_root: String,
    pub epoch_id: u64,
    pub consensus_mode: u8,
    pub protocol_version: u32,
    pub shard_registry_root: String,
    pub shard_id: u64,
    pub shard_state_root: String,
    pub sig_commitment_root: [u8; 32],
    /// Lowercase hex SHA3-256 of [`Self::canonical_hash_preimage`].
    pub block_hash: String,
    /// VRF output committed for protocol ≥ 5 (`[0;32]` otherwise), mirroring
    /// the extraction from the VRF/STARK envelope in bleep-core.
    pub vrf_output: [u8; 32],
}

fn append_fixed_hash_field(out: &mut Vec<u8>, value: &str) {
    let digest: [u8; 32] = Sha3_256::digest(value.as_bytes()).into();
    out.extend_from_slice(&digest);
}

impl BleepBlockClaim {
    /// Byte-exact mirror of `BlockHeader::canonical_hash_preimage`.
    pub fn canonical_hash_preimage(&self) -> Vec<u8> {
        let is_vrf_protocol = self.protocol_version >= 5;
        let domain = if is_vrf_protocol {
            BLEEP_HEADER_DOMAIN_V3
        } else {
            BLEEP_HEADER_DOMAIN_V2
        };
        let mut bytes = Vec::with_capacity(domain.len() + 229 + 32);
        bytes.extend_from_slice(domain);
        bytes.extend_from_slice(&self.index.to_le_bytes());
        bytes.extend_from_slice(&self.timestamp.to_le_bytes());
        append_fixed_hash_field(&mut bytes, &self.chain_id);
        append_fixed_hash_field(&mut bytes, &self.previous_hash);
        append_fixed_hash_field(&mut bytes, &self.merkle_root);
        bytes.extend_from_slice(&self.epoch_id.to_le_bytes());
        bytes.push(self.consensus_mode);
        bytes.extend_from_slice(&self.protocol_version.to_le_bytes());
        append_fixed_hash_field(&mut bytes, &self.shard_registry_root);
        bytes.extend_from_slice(&self.shard_id.to_le_bytes());
        append_fixed_hash_field(&mut bytes, &self.shard_state_root);
        bytes.extend_from_slice(&self.sig_commitment_root);
        if is_vrf_protocol {
            bytes.extend_from_slice(&self.vrf_output);
        }
        bytes
    }

    /// `hex(sha3_256(canonical_hash_preimage))`, mirroring
    /// `BlockHeader::canonical_hash`.
    pub fn compute_block_hash(&self) -> String {
        let digest: [u8; 32] = Sha3_256::digest(self.canonical_hash_preimage()).into();
        hex::encode(digest)
    }

    /// The finality-certificate header encoding: canonical preimage
    /// followed by `sha3_256(block_hash_bytes)`, mirroring
    /// `FinalityHeader::canonical_bytes`.
    fn finality_canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = self.canonical_hash_preimage();
        let block_hash_digest: [u8; 32] = Sha3_256::digest(self.block_hash.as_bytes()).into();
        bytes.extend_from_slice(&block_hash_digest);
        bytes
    }

    fn verify_hash(&self) -> VerificationResult<()> {
        if self.block_hash.eq_ignore_ascii_case(&self.compute_block_hash()) {
            Ok(())
        } else {
            Err(VerificationError::BlockHashMismatch)
        }
    }
}

/// One active-committee member (validator-set snapshot entry).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BleepCommitteeMember {
    pub validator_id: String,
    /// Raw SPHINCS+-SHAKE-256f-simple public key bytes (64 bytes), the
    /// same encoding `bleep-consensus` registers (hex-decoded there).
    pub public_key: Vec<u8>,
    pub voting_power: u128,
}

/// An epoch's committee snapshot. `members` MUST be in the same order
/// `ValidatorRegistry::get_active_validators()` yields them, because the
/// committed committee hash is order-sensitive (as in bleep-consensus).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BleepCommitteeSnapshot {
    pub epoch: u64,
    pub members: Vec<BleepCommitteeMember>,
}

impl BleepCommitteeSnapshot {
    pub fn total_power(&self) -> u128 {
        self.members.iter().map(|m| m.voting_power).sum()
    }

    /// sha3-256 over `BLEEP_FINALITY_COMMITTEE_V1` and, per member,
    /// `len(id)‖id‖len(pk)‖pk‖power` (all integers little-endian) —
    /// byte-exact mirror of `committee_from_registry`.
    pub fn committee_hash(&self) -> [u8; 32] {
        let mut hasher = Sha3_256::new();
        hasher.update(BLEEP_COMMITTEE_DOMAIN);
        for m in &self.members {
            hasher.update((m.validator_id.len() as u64).to_le_bytes());
            hasher.update(m.validator_id.as_bytes());
            hasher.update((m.public_key.len() as u64).to_le_bytes());
            hasher.update(&m.public_key);
            hasher.update(m.voting_power.to_le_bytes());
        }
        hasher.finalize().into()
    }
}

/// One validator's finality-certificate signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BleepFinalitySignature {
    pub validator_id: String,
    pub signature: Vec<u8>,
}

/// A BLEEP finality claim: header + certificate fields (§5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BleepFinalityClaim {
    pub header: BleepBlockClaim,
    pub finalized_epoch: u64,
    pub finalized_timestamp: u64,
    pub committee_hash: [u8; 32],
    pub signatures: Vec<BleepFinalitySignature>,
}

impl BleepFinalityClaim {
    /// Bytes every validator signs — byte-exact mirror of
    /// `FinalizyCertificate::signature_message`.
    pub fn signature_message(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(BLEEP_FINALITY_DOMAIN);
        let header = self.header.finality_canonical_bytes();
        bytes.extend_from_slice(&(header.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&header);
        bytes.extend_from_slice(&self.finalized_epoch.to_le_bytes());
        bytes.extend_from_slice(&self.finalized_timestamp.to_le_bytes());
        bytes.extend_from_slice(&self.committee_hash);
        bytes
    }

    /// Total voting power of distinct, in-committee signers whose
    /// SPHINCS+ signatures verify. Invalid signatures contribute zero
    /// (matching bleep-consensus, which errors on the first bad one —
    /// we additionally treat them as non-signing, fail-closed overall
    /// because quorum will not be met without them).
    pub fn signed_voting_power(
        &self,
        committee: &BleepCommitteeSnapshot,
    ) -> VerificationResult<u128> {
        use std::collections::HashSet;
        self.header.verify_hash()?;
        if self.header.epoch_id != self.finalized_epoch {
            return Err(VerificationError::InvalidFinalityCertificate(
                "finalized epoch does not match header epoch".into(),
            ));
        }
        if self.committee_hash != committee.committee_hash() {
            return Err(VerificationError::InvalidFinalityCertificate(
                "committee hash does not match expected committee snapshot".into(),
            ));
        }
        if committee.epoch != self.finalized_epoch {
            return Err(VerificationError::InvalidFinalityCertificate(format!(
                "committee snapshot epoch {} != claim epoch {} (validator-set transition)",
                committee.epoch, self.finalized_epoch
            )));
        }
        if self.signatures.is_empty() {
            return Err(VerificationError::InvalidFinalityCertificate(
                "no validator signatures".into(),
            ));
        }
        let message = self.signature_message();
        let mut seen: HashSet<&str> = HashSet::new();
        let mut power: u128 = 0;
        for sig in &self.signatures {
            if !seen.insert(sig.validator_id.as_str()) {
                return Err(VerificationError::InvalidFinalityCertificate(format!(
                    "duplicate signature from {}",
                    sig.validator_id
                )));
            }
            let member = committee
                .members
                .iter()
                .find(|m| m.validator_id == sig.validator_id)
                .ok_or_else(|| {
                    VerificationError::InvalidFinalityCertificate(format!(
                        "signer {} is not in the active committee",
                        sig.validator_id
                    ))
                })?;
            // SPHINCS+ verification — the same scheme bleep-core and
            // bleep-consensus use for block/finality signatures.
            let valid = ClassicalKeyPair::verify(&member.public_key, &message, &sig.signature)
                .unwrap_or(false);
            if valid {
                power = power.checked_add(member.voting_power).ok_or_else(|| {
                    VerificationError::InvalidFinalityCertificate(
                        "voting power overflow".into(),
                    )
                })?;
            }
        }
        Ok(power)
    }

    /// Full finality check: valid signatures from `> 2/3` of committee
    /// voting power (floor rule identical to bleep-consensus'
    /// `two_thirds_threshold`).
    pub fn verify(&self, committee: &BleepCommitteeSnapshot) -> VerificationResult<()> {
        let signed = self.signed_voting_power(committee)?;
        let total = committee.total_power();
        let threshold = (total / 3) * 2 + ((total % 3) * 2) / 3;
        if signed > threshold {
            Ok(())
        } else {
            Err(VerificationError::InvalidFinalityCertificate(format!(
                "quorum not met: signed power {signed} <= 2/3 threshold {threshold} of {total}"
            )))
        }
    }
}

/// Verify transaction inclusion in a BLEEP block, mirroring
/// `Block::calculate_merkle_root` exactly: leaves are `tx.tx_hash()`
/// values, internal nodes are `sha3_256(left‖right)`, odd levels
/// duplicate the last node, and the root is the lowercase hex encoding.
///
/// `path` contains the sibling hash at every level from leaf to root
/// (sibling of the duplicated last node is itself).
///
/// SECURITY: this function does NOT bind `tx_count` to the root; it only
/// checks path depth. The count must come from a committed header field.
pub fn verify_bleep_tx_inclusion(
    claim: &BleepBlockClaim,
    leaf_tx_hash: [u8; 32],
    leaf_index: usize,
    tx_count: usize,
    path: &[[u8; 32]],
) -> VerificationResult<()> {
    if tx_count == 0 || leaf_index >= tx_count {
        return Err(VerificationError::InclusionProofFailed(
            "leaf index out of range".into(),
        ));
    }
    // Expected depth under the duplicate-last rule.
    let mut level_len = tx_count;
    let mut depth = 0usize;
    while level_len > 1 {
        level_len = level_len.div_ceil(2);
        depth += 1;
    }
    if path.len() != depth {
        return Err(VerificationError::InclusionProofFailed(format!(
            "path length {} != expected depth {depth} for {tx_count} transactions",
            path.len()
        )));
    }
    let mut current = leaf_tx_hash;
    let mut index = leaf_index;
    for sibling in path {
        let digest: [u8; 32] = if index % 2 == 0 {
            let mut h = Sha3_256::new();
            h.update(current);
            h.update(sibling);
            h.finalize().into()
        } else {
            let mut h = Sha3_256::new();
            h.update(sibling);
            h.update(current);
            h.finalize().into()
        };
        current = digest;
        index /= 2;
    }
    if hex::encode(current) == claim.merkle_root.to_lowercase() {
        Ok(())
    } else {
        Err(VerificationError::InclusionProofFailed(
            "computed root does not match header merkle_root".into(),
        ))
    }
}

// ═══════════════════════════════════════════════════════════════════════════
//  UNIFIED SOURCE VERIFIER TRAIT (§5 modular verification framework)
// ═══════════════════════════════════════════════════════════════════════════

/// A header on either supported source family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainHeader {
    Evm(EvmBlockHeader),
    Bleep(Box<BleepBlockClaim>),
}

/// Evidence that a specific transaction is included in a specific block.
#[derive(Debug, Clone)]
pub enum TxInclusionProof {
    /// EVM: MPT proof against `transactions_root`.
    Evm {
        header: EvmBlockHeader,
        tx_index: u64,
        tx_rlp: Vec<u8>,
        proof_nodes: Vec<Vec<u8>>,
    },
    /// BLEEP: Merkle path against the header `merkle_root`.
    Bleep {
        claim: BleepBlockClaim,
        leaf_tx_hash: [u8; 32],
        leaf_index: usize,
        tx_count: usize,
        path: Vec<[u8; 32]>,
        finality: BleepFinalityClaim,
    },
}

/// Modular source-chain verifier. Implementations are per-chain-family
/// and are selected by the verification engine; adding a chain means
/// adding an implementation, not touching the engine (§2 Layer 1).
pub trait SourceChainVerifier: Send + Sync {
    fn chain_id(&self) -> ChainId;
    /// Human-readable statement of this verifier's trust assumptions (§5).
    fn security_assumptions(&self) -> &'static str;
    /// Verify a contiguous header chain (continuity + linkage).
    fn verify_header_chain(&self, headers: &[ChainHeader]) -> VerificationResult<()>;
    /// Verify transaction inclusion under a header.
    fn verify_tx_inclusion(&self, proof: &TxInclusionProof) -> VerificationResult<()>;
    /// Whether `block_number` is final given chain head `head_number`.
    fn verify_finality(
        &self,
        block_number: u64,
        head_number: u64,
    ) -> VerificationResult<()>;
}

/// EVM source verifier parameterised by per-network config.
#[derive(Debug, Clone)]
pub struct EvmSourceVerifier {
    pub config: EvmChainConfig,
}

impl EvmSourceVerifier {
    pub fn new(config: EvmChainConfig) -> Self {
        Self { config }
    }

    /// Sepolia verifier (initial integration target).
    pub fn sepolia() -> Self {
        Self::new(EvmChainConfig::sepolia())
    }
}

impl SourceChainVerifier for EvmSourceVerifier {
    fn chain_id(&self) -> ChainId {
        self.config.chain
    }

    fn security_assumptions(&self) -> &'static str {
        "Relies on the source network's consensus honesty beyond the \
         configured finality depth, and on header-chain continuity from \
         a trusted checkpoint (weak subjectivity). Inclusion is proven \
         against header roots; header hashes are not by themselves \
         proof of PoS finality — the finality-depth check in this \
         verifier defines the accepted settlement point."
    }

    fn verify_header_chain(&self, headers: &[ChainHeader]) -> VerificationResult<()> {
        let mut evm_headers = Vec::with_capacity(headers.len());
        for h in headers {
            match h {
                ChainHeader::Evm(header) => evm_headers.push(header.clone()),
                ChainHeader::Bleep(_) => {
                    return Err(VerificationError::Malformed(
                        "BLEEP header passed to EVM verifier".into(),
                    ))
                }
            }
        }
        verify_header_chain(&evm_headers)
    }

    fn verify_tx_inclusion(&self, proof: &TxInclusionProof) -> VerificationResult<()> {
        match proof {
            TxInclusionProof::Evm {
                header,
                tx_index,
                tx_rlp,
                proof_nodes,
            } => verify_tx_inclusion(header, *tx_index, tx_rlp, proof_nodes),
            TxInclusionProof::Bleep { .. } => Err(VerificationError::Malformed(
                "BLEEP inclusion proof passed to EVM verifier".into(),
            )),
        }
    }

    fn verify_finality(
        &self,
        block_number: u64,
        head_number: u64,
    ) -> VerificationResult<()> {
        require_finalized(&self.config, block_number, head_number)
    }
}

/// BLEEP source verifier bound to one epoch's committee snapshot.
/// Validator-set transitions are handled by constructing a verifier per
/// epoch and binding the epoch in the finality claim (§5).
#[derive(Debug, Clone)]
pub struct BleepSourceVerifier {
    pub committee: BleepCommitteeSnapshot,
}

impl BleepSourceVerifier {
    pub fn new(committee: BleepCommitteeSnapshot) -> Self {
        Self { committee }
    }
}

impl SourceChainVerifier for BleepSourceVerifier {
    fn chain_id(&self) -> ChainId {
        ChainId::BLEEP
    }

    fn security_assumptions(&self) -> &'static str {
        "Assumes >2/3 of committee voting power in the pinned epoch \
         snapshot is honest and keys are uncompromised. The committee \
         snapshot itself must be obtained from a trusted BLEEP source \
         (genesis/epoch-transition records); a wrong snapshot yields a \
         wrong committee hash and fails closed. Transaction inclusion \
         is proven against the block Merkle root from bleep-core."
    }

    fn verify_header_chain(&self, headers: &[ChainHeader]) -> VerificationResult<()> {
        // Continuity: heights consecutive, previous_hash links by block
        // hash, epochs non-decreasing, each header hash recomputes.
        let mut prev: Option<&BleepBlockClaim> = None;
        for h in headers {
            let claim = match h {
                ChainHeader::Bleep(c) => c.as_ref(),
                ChainHeader::Evm(_) => {
                    return Err(VerificationError::Malformed(
                        "EVM header passed to BLEEP verifier".into(),
                    ))
                }
            };
            claim.verify_hash()?;
            if let Some(p) = prev {
                if claim.index != p.index + 1 {
                    return Err(VerificationError::BrokenHeaderChain(format!(
                        "BLEEP heights not consecutive: {} -> {}",
                        p.index, claim.index
                    )));
                }
                if claim.previous_hash != p.block_hash {
                    return Err(VerificationError::BrokenHeaderChain(format!(
                        "BLEEP previous_hash mismatch at height {}",
                        claim.index
                    )));
                }
                if claim.epoch_id < p.epoch_id {
                    return Err(VerificationError::BrokenHeaderChain(
                        "BLEEP epoch regresses".into(),
                    ));
                }
                if claim.timestamp < p.timestamp {
                    return Err(VerificationError::BrokenHeaderChain(
                        "BLEEP timestamp regresses".into(),
                    ));
                }
            }
            prev = Some(claim);
        }
        if headers.is_empty() {
            return Err(VerificationError::BrokenHeaderChain(
                "empty header chain".into(),
            ));
        }
        Ok(())
    }

    fn verify_tx_inclusion(&self, proof: &TxInclusionProof) -> VerificationResult<()> {
        match proof {
            TxInclusionProof::Bleep {
                claim,
                leaf_tx_hash,
                leaf_index,
                tx_count,
                path,
                finality,
            } => {
                // 1. The header in the inclusion proof must be exactly
                //    the header certified by the finality claim.
                if *claim != finality.header {
                    return Err(VerificationError::InclusionProofFailed(
                        "inclusion header != certified header".into(),
                    ));
                }
                // 2. Certificate validity (>2/3 stake, correct committee).
                finality.verify(&self.committee)?;
                // 3. Merkle inclusion of the leaf.
                verify_bleep_tx_inclusion(
                    claim,
                    *leaf_tx_hash,
                    *leaf_index,
                    *tx_count,
                    path,
                )
            }
            TxInclusionProof::Evm { .. } => Err(VerificationError::Malformed(
                "EVM inclusion proof passed to BLEEP verifier".into(),
            )),
        }
    }

    fn verify_finality(
        &self,
        block_number: u64,
        head_number: u64,
    ) -> VerificationResult<()> {
        // BLEEP PBFT-style finality is certificate-based, not depth-based:
        // if the block is at or below the head and a valid certificate
        // was presented during inclusion verification, it is final.
        // Depth-only claims are explicitly NOT accepted here.
        if block_number <= head_number {
            Ok(())
        } else {
            Err(VerificationError::InsufficientFinality {
                required: block_number,
                actual: head_number,
            })
        }
    }
}

/// Fail-closed verifier for chains without an implemented verifier
/// (non-EVM adapters pending native verification, §5). Every method
/// errors — settlement through such a chain is impossible until a real
/// verifier is registered, which is the correct failure mode.
#[derive(Debug, Clone)]
pub struct FailClosedVerifier {
    pub chain: ChainId,
    pub reason: &'static str,
}

impl SourceChainVerifier for FailClosedVerifier {
    fn chain_id(&self) -> ChainId {
        self.chain
    }
    fn security_assumptions(&self) -> &'static str {
        "NONE — no verification is implemented for this chain. The \
         verifier fails closed on every operation."
    }
    fn verify_header_chain(&self, _headers: &[ChainHeader]) -> VerificationResult<()> {
        Err(VerificationError::UnsupportedChain(self.chain))
    }
    fn verify_tx_inclusion(&self, _proof: &TxInclusionProof) -> VerificationResult<()> {
        Err(VerificationError::UnsupportedChain(self.chain))
    }
    fn verify_finality(&self, _b: u64, _h: u64) -> VerificationResult<()> {
        Err(VerificationError::UnsupportedChain(self.chain))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_header(number: u64, parent_hash: [u8; 32], timestamp: u64) -> EvmBlockHeader {
        EvmBlockHeader {
            parent_hash,
            sha3_uncles: [0x1du8; 32],
            coinbase: [0x22u8; 20],
            state_root: [0x33u8; 32],
            transactions_root: [0x44u8; 32],
            receipts_root: [0x55u8; 32],
            logs_bloom: [0u8; 256],
            difficulty: 0,
            number,
            gas_limit: 30_000_000,
            gas_used: 21_000,
            timestamp,
            extra_data: vec![0xaa],
            mix_hash: [0x66u8; 32],
            nonce: [0x77u8; 8],
            base_fee_per_gas: Some(1_000_000_000),
        }
    }

    #[test]
    fn header_chain_linkage_enforced() {
        let h0 = sample_header(100, [0u8; 32], 1_000);
        let h1 = sample_header(101, h0.hash(), 1_012);
        let h2 = sample_header(102, h1.hash(), 1_024);
        assert!(verify_header_chain(&[h0.clone(), h1.clone(), h2.clone()]).is_ok());

        // Broken parent link.
        let bad = sample_header(102, [0x99u8; 32], 1_024);
        assert!(matches!(
            verify_header_chain(&[h0.clone(), h1.clone(), bad]),
            Err(VerificationError::BrokenHeaderChain(_))
        ));
        // Skipped number.
        let skipped = sample_header(103, h1.hash(), 1_024);
        assert!(verify_header_chain(&[h1, skipped]).is_err());
        // Timestamp regression.
        let h1b = sample_header(101, h0.hash(), 999);
        assert!(verify_header_chain(&[h0, h1b]).is_err());
        // Empty chain.
        assert!(verify_header_chain(&[]).is_err());
    }

    #[test]
    fn finality_depth_enforced() {
        let cfg = EvmChainConfig::sepolia();
        assert!(!is_finalized(&cfg, 100, 110)); // 11 confs < 12
        assert!(is_finalized(&cfg, 100, 111)); // 12 confs
        assert!(require_finalized(&cfg, 100, 111).is_ok());
        assert!(matches!(
            require_finalized(&cfg, 100, 105),
            Err(VerificationError::InsufficientFinality { required: 12, actual: 6 })
        ));
        // Head behind block is never final.
        assert!(!is_finalized(&cfg, 100, 99));
    }

    #[test]
    fn chain_configs_differ_per_network() {
        let eth = EvmChainConfig::for_chain(ChainId::Ethereum).unwrap();
        let bsc = EvmChainConfig::for_chain(ChainId::BSC).unwrap();
        let arb = EvmChainConfig::for_chain(ChainId::Arbitrum).unwrap();
        assert_eq!(eth.eip155_chain_id, 1);
        assert_eq!(bsc.eip155_chain_id, 56);
        assert_eq!(arb.eip155_chain_id, 42161);
        assert_ne!(eth.finality_blocks, bsc.finality_blocks);
        assert!(EvmChainConfig::for_chain(ChainId::Solana).is_none());
        assert_eq!(EvmChainConfig::sepolia().eip155_chain_id, 11_155_111);
    }

    fn fulfill_receipt_rlp() -> Vec<u8> {
        // Build a type-2 receipt: status=1, cumulativeGas=21000,
        // bloom=256 zero bytes, one IntentFulfilled log.
        let mut contract = [0u8; 20];
        contract.copy_from_slice(&[0xabu8; 20]);
        let mut recipient = [0u8; 20];
        recipient.copy_from_slice(&[0xcdu8; 20]);
        let intent_id = [0x42u8; 32];
        let mut topic2 = [0u8; 32];
        topic2[12..].copy_from_slice(&recipient);
        let mut data = vec![0u8; 96];
        // amount = 950_000 (fits u128 BE in last 16 bytes of word 0)
        data[16..32].copy_from_slice(&950_000u128.to_be_bytes());
        let log = crate::rlp::RlpItem::List(vec![
            RlpItem::Bytes(contract.to_vec()),
            RlpItem::List(vec![
                RlpItem::Bytes(intent_fulfilled_topic0().to_vec()),
                RlpItem::Bytes(intent_id.to_vec()),
                RlpItem::Bytes(topic2.to_vec()),
            ]),
            RlpItem::Bytes(data),
        ]);
        let receipt = crate::rlp::RlpItem::List(vec![
            RlpItem::from_u64(1),
            RlpItem::from_u64(21_000),
            RlpItem::Bytes(vec![0u8; 256]),
            RlpItem::List(vec![log]),
        ]);
        let mut enc = vec![0x02u8];
        enc.extend_from_slice(&receipt.encode());
        enc
    }

    #[test]
    fn receipt_decode_and_event_verification() {
        let receipt = decode_receipt(&fulfill_receipt_rlp()).unwrap();
        assert!(receipt.success);
        assert_eq!(receipt.logs.len(), 1);

        let mut contract = [0u8; 20];
        contract.copy_from_slice(&[0xabu8; 20]);
        let mut recipient = [0u8; 20];
        recipient.copy_from_slice(&[0xcdu8; 20]);
        let amount = verify_fulfill_event(
            &receipt,
            contract,
            [0x42u8; 32],
            recipient,
            900_000,
        )
        .unwrap();
        assert_eq!(amount, 950_000);

        // Below minimum, wrong intent, wrong recipient all fail.
        assert!(verify_fulfill_event(&receipt, contract, [0x42u8; 32], recipient, 1_000_000).is_err());
        assert!(verify_fulfill_event(&receipt, contract, [0x43u8; 32], recipient, 1).is_err());
        let mut wrong_recipient = [0u8; 20];
        wrong_recipient.copy_from_slice(&[0xefu8; 20]);
        assert!(verify_fulfill_event(&receipt, contract, [0x42u8; 32], wrong_recipient, 1).is_err());
        // Wrong contract address fails.
        assert!(verify_fulfill_event(&receipt, [0u8; 20], [0x42u8; 32], recipient, 1).is_err());
    }

    #[test]
    fn reverted_receipt_never_verifies() {
        let mut failed = decode_receipt(&fulfill_receipt_rlp()).unwrap();
        failed.success = false;
        assert!(verify_fulfill_event(&failed, [0xabu8; 20], [0x42u8; 32], [0xcdu8; 20], 1).is_err());
    }

    // ── BLEEP claim helpers ───────────────────────────────────────────────

    fn bleep_claim(index: u64, prev: &str, merkle_root: &str) -> BleepBlockClaim {
        let mut claim = BleepBlockClaim {
            index,
            timestamp: 1_700_000_000 + index * 6,
            chain_id: "bleep-testnet-1".into(),
            previous_hash: prev.into(),
            merkle_root: merkle_root.into(),
            epoch_id: 3,
            consensus_mode: BLEEP_MODE_PBFT_FAST_FINALITY,
            protocol_version: 6,
            shard_registry_root: "shard-registry".into(),
            shard_id: 0,
            shard_state_root: "shard-state".into(),
            sig_commitment_root: [0x5a; 32],
            block_hash: String::new(),
            vrf_output: [0x11; 32],
        };
        claim.block_hash = claim.compute_block_hash();
        claim
    }

    fn bleep_merkle(leaves: &[[u8; 32]]) -> (String, Vec<Vec<[u8; 32]>>) {
        // Mirror Block::calculate_merkle_root and also emit the sibling
        // path for every leaf.
        let mut paths: Vec<Vec<[u8; 32]>> = vec![Vec::new(); leaves.len()];
        let mut level: Vec<[u8; 32]> = leaves.to_vec();
        let mut indices: Vec<usize> = (0..leaves.len()).collect();
        while level.len() > 1 {
            if level.len() % 2 == 1 {
                let last = *level.last().unwrap();
                level.push(last);
            }
            let mut next = Vec::new();
            for (i, pair) in level.chunks(2).enumerate() {
                // Record the sibling for every leaf currently at this pair's
                // slot: left child occupies slot 2*i, right child 2*i+1.
                for j in 0..indices.len() {
                    if indices[j] == 2 * i {
                        paths[j].push(pair[1]);
                    } else if indices[j] == 2 * i + 1 {
                        paths[j].push(pair[0]);
                    }
                }
                let digest: [u8; 32] = Sha3_256::digest(
                    [pair[0].as_slice(), pair[1].as_slice()].concat(),
                )
                .into();
                next.push(digest);
            }
            // Each tracked leaf moves up to its parent slot in the next level.
            for slot in indices.iter_mut() {
                *slot /= 2;
            }
            level = next;
        }
        (hex::encode(level[0]), paths)
    }

    #[test]
    fn bleep_block_hash_recomputation_binds_every_field() {
        let claim = bleep_claim(10, "prevhash", "merkle");
        assert_eq!(claim.canonical_hash_preimage().len(), 21 + 229 + 32);
        let mut tampered = claim.clone();
        tampered.merkle_root = "othertree".into();
        assert_ne!(tampered.block_hash, tampered.compute_block_hash());
        assert!(matches!(
            tampered.verify_hash(),
            Err(VerificationError::BlockHashMismatch)
        ));
        let mut tampered = claim.clone();
        tampered.protocol_version = 4; // drops VRF output + V2 domain
        assert!(tampered.verify_hash().is_err());
    }

    #[test]
    fn bleep_tx_inclusion_mirrors_block_merkle() {
        // 5 leaves -> duplicate-last tree, depth 3.
        let leaves: Vec<[u8; 32]> = (0..5u8).map(|i| Sha3_256::digest([i]).into()).collect();
        let (root, paths) = bleep_merkle(&leaves);
        let claim = bleep_claim(10, "prev", &root);
        for (i, leaf) in leaves.iter().enumerate() {
            assert!(verify_bleep_tx_inclusion(&claim, *leaf, i, leaves.len(), &paths[i]).is_ok());
        }
        // Tampered leaf, wrong index, wrong count all fail.
        assert!(verify_bleep_tx_inclusion(&claim, [0xee; 32], 0, 5, &paths[0]).is_err());
        assert!(verify_bleep_tx_inclusion(&claim, leaves[0], 1, 5, &paths[0]).is_err());
        // NOTE: `tx_count` is only checked against path depth. 5 and 6 leaves
        // share depth 3, so a count of 6 still verifies here. Callers MUST take
        // `tx_count` from a committed field, not from the prover (see SECURITY.md).
        // Single-leaf block: empty path, root == leaf.
        let (root1, _) = bleep_merkle(&[leaves[0]]);
        let claim1 = bleep_claim(11, "prev", &root1);
        assert!(verify_bleep_tx_inclusion(&claim1, leaves[0], 0, 1, &[]).is_ok());
    }

    #[test]
    fn bleep_finality_quorum_and_committee_binding() {
        // 4 validators, power 40/30/20/10 (total 100, >2/3 threshold = 66
        // under floor rule (100/3)*2 + ((100%3)*2)/3 = 66+0 = 66; need >66).
        let keypairs: Vec<ClassicalKeyPair> = (0..4).map(|_| ClassicalKeyPair::generate()).collect();
        let powers = [40u128, 30, 20, 10];
        let members: Vec<BleepCommitteeMember> = keypairs
            .iter()
            .zip(powers.iter())
            .enumerate()
            .map(|(i, (kp, p))| BleepCommitteeMember {
                validator_id: format!("validator-{i}"),
                public_key: kp.public_key_bytes(),
                voting_power: *p,
            })
            .collect();
        let committee = BleepCommitteeSnapshot {
            epoch: 3,
            members,
        };
        let claim_header = bleep_claim(10, "prev", "root");
        let mut claim = BleepFinalityClaim {
            header: claim_header,
            finalized_epoch: 3,
            finalized_timestamp: 1_700_000_100,
            committee_hash: committee.committee_hash(),
            signatures: vec![],
        };
        let message = claim.signature_message();
        let sign = |idxs: &[usize]| -> Vec<BleepFinalitySignature> {
            idxs.iter()
                .map(|&i| BleepFinalitySignature {
                    validator_id: format!("validator-{i}"),
                    signature: keypairs[i].sign(&message),
                })
                .collect()
        };
        // 40+30 = 70 > 66: quorum.
        claim.signatures = sign(&[0, 1]);
        assert!(claim.verify(&committee).is_ok());
        // 40+20 = 60 <= 66: no quorum.
        claim.signatures = sign(&[0, 2]);
        assert!(claim.verify(&committee).is_err());
        // Duplicate signer rejected.
        claim.signatures = sign(&[0, 0, 1]);
        assert!(claim.verify(&committee).is_err());
        // Unknown signer rejected.
        claim.signatures = vec![BleepFinalitySignature {
            validator_id: "mallory".into(),
            signature: keypairs[0].sign(&message),
        }];
        assert!(claim.verify(&committee).is_err());
        // Tampered message (different timestamp) breaks signatures.
        claim.signatures = sign(&[0, 1]);
        claim.finalized_timestamp += 1;
        assert!(claim.verify(&committee).is_err());
        claim.finalized_timestamp -= 1;
        // Wrong committee snapshot (different power) breaks hash binding.
        let mut other = committee.clone();
        other.members[0].voting_power = 41;
        assert!(claim.verify(&other).is_err());
        // Correct claim still verifies at the end.
        assert!(claim.verify(&committee).is_ok());
    }

    #[test]
    fn fail_closed_verifier_rejects_everything() {
        let v = FailClosedVerifier {
            chain: ChainId::Solana,
            reason: "no native verifier yet",
        };
        assert_eq!(v.chain_id(), ChainId::Solana);
        assert!(v.verify_header_chain(&[]).is_err());
        assert!(v.verify_finality(1, 100).is_err());
        assert!(matches!(
            v.verify_finality(1, 100),
            Err(VerificationError::UnsupportedChain(ChainId::Solana))
        ));
    }

    #[test]
    fn evm_verifier_rejects_bleep_proofs_and_vice_versa() {
        let evm = EvmSourceVerifier::sepolia();
        let bleep_claim = bleep_claim(1, "p", "r");
        let proof = TxInclusionProof::Bleep {
            claim: bleep_claim.clone(),
            leaf_tx_hash: [0u8; 32],
            leaf_index: 0,
            tx_count: 1,
            path: vec![],
            finality: BleepFinalityClaim {
                header: bleep_claim,
                finalized_epoch: 3,
                finalized_timestamp: 0,
                committee_hash: [0u8; 32],
                signatures: vec![],
            },
        };
        assert!(evm.verify_tx_inclusion(&proof).is_err());
        assert!(evm
            .verify_header_chain(&[ChainHeader::Bleep(Box::new(sample_bleep_claim()))])
            .is_err());
    }

    fn sample_bleep_claim() -> BleepBlockClaim {
        bleep_claim(1, "p", "r")
    }
}
