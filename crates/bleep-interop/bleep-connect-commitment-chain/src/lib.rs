//! # bleep-connect-commitment-chain
//!
//! A minimal BFT blockchain that anchors cross-chain state commitments.
//! Validators produce blocks containing StateCommitments from all protocol layers.
//! Consensus requires at least two-thirds of validator stake to sign each block (BFT).

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use rocksdb::{ColumnFamilyDescriptor, Options, DB};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock};
use tracing::{info, warn};

use bleep_connect_crypto::{sha256, ClassicalKeyPair};
use bleep_connect_types::{
    BleepConnectError, BleepConnectResult, CommitmentBlock, StateCommitment, ValidatorSignature,
};

pub use bleep_connect_types::CommitmentType;

// ─────────────────────────────────────────────────────────────────────────────
// STORAGE
// ─────────────────────────────────────────────────────────────────────────────

const CF_BLOCKS: &str = "blocks";
const CF_COMMITMENTS: &str = "commitments";
const CF_VALIDATORS: &str = "validators";
const CF_META: &str = "meta";

pub struct ChainStorage {
    db: Arc<DB>,
}

impl ChainStorage {
    pub fn open(path: &Path) -> BleepConnectResult<Self> {
        std::fs::create_dir_all(path).map_err(|e| {
            BleepConnectError::DatabaseError(format!(
                "failed to create db directory {}: {e}",
                path.display()
            ))
        })?;

        let mut opts = Options::default();
        opts.create_if_missing(true);
        opts.create_missing_column_families(true);

        let open_db = |opts: &Options| {
            DB::open_cf_descriptors(
                opts,
                path,
                vec![
                    ColumnFamilyDescriptor::new(CF_BLOCKS, Options::default()),
                    ColumnFamilyDescriptor::new(CF_COMMITMENTS, Options::default()),
                    ColumnFamilyDescriptor::new(CF_VALIDATORS, Options::default()),
                    ColumnFamilyDescriptor::new(CF_META, Options::default()),
                ],
            )
        };

        let db = match open_db(&opts) {
            Ok(db) => db,
            Err(e) => {
                let err = e.to_string();
                if err.contains("LOCK") || err.contains("Resource temporarily unavailable") {
                    let lock_path = path.join("LOCK");
                    if lock_path.exists() {
                        warn!(
                            "Removing stale RocksDB lock file at {} before reopening",
                            lock_path.display()
                        );
                        let _ = std::fs::remove_file(&lock_path);
                    }
                    open_db(&opts).map_err(|e| BleepConnectError::DatabaseError(e.to_string()))?
                } else {
                    return Err(BleepConnectError::DatabaseError(err));
                }
            }
        };

        Ok(Self { db: Arc::new(db) })
    }

    pub fn store_block(&self, block: &CommitmentBlock) -> BleepConnectResult<()> {
        let cf = self
            .db
            .cf_handle(CF_BLOCKS)
            .ok_or_else(|| BleepConnectError::DatabaseError("blocks CF missing".into()))?;
        let key = block.block_number.to_be_bytes();
        let value = bincode::serde::encode_to_vec(block, bincode::config::standard())
            .map_err(|e| BleepConnectError::SerializationError(e.to_string()))?;
        self.db
            .put_cf(&cf, key, value)
            .map_err(|e| BleepConnectError::DatabaseError(e.to_string()))?;
        // Update chain tip
        let meta_cf = self
            .db
            .cf_handle(CF_META)
            .ok_or_else(|| BleepConnectError::DatabaseError("meta CF missing".into()))?;
        self.db
            .put_cf(&meta_cf, b"tip", block.block_number.to_be_bytes())
            .map_err(|e| BleepConnectError::DatabaseError(e.to_string()))?;
        Ok(())
    }

    pub fn get_block(&self, number: u64) -> BleepConnectResult<Option<CommitmentBlock>> {
        let cf = self
            .db
            .cf_handle(CF_BLOCKS)
            .ok_or_else(|| BleepConnectError::DatabaseError("blocks CF missing".into()))?;
        match self
            .db
            .get_cf(&cf, number.to_be_bytes())
            .map_err(|e| BleepConnectError::DatabaseError(e.to_string()))?
        {
            Some(bytes) => {
                let block = bincode::serde::decode_from_slice::<CommitmentBlock, _>(
                    &bytes,
                    bincode::config::standard().with_limit::<{ 64 * 1024 * 1024 }>(),
                )
                .map(|(v, _)| v)
                .map_err(|e| BleepConnectError::SerializationError(e.to_string()))?;
                Ok(Some(block))
            }
            None => Ok(None),
        }
    }

    pub fn get_tip(&self) -> BleepConnectResult<u64> {
        let cf = self
            .db
            .cf_handle(CF_META)
            .ok_or_else(|| BleepConnectError::DatabaseError("meta CF missing".into()))?;
        match self
            .db
            .get_cf(&cf, b"tip")
            .map_err(|e| BleepConnectError::DatabaseError(e.to_string()))?
        {
            Some(bytes) if bytes.len() == 8 => {
                let arr: [u8; 8] = bytes
                    .try_into()
                    .map_err(|_| BleepConnectError::DatabaseError("invalid tip bytes".into()))?;
                Ok(u64::from_be_bytes(arr))
            }
            _ => Ok(0),
        }
    }

    pub fn store_commitment(&self, c: &StateCommitment) -> BleepConnectResult<()> {
        let cf = self
            .db
            .cf_handle(CF_COMMITMENTS)
            .ok_or_else(|| BleepConnectError::DatabaseError("commitments CF missing".into()))?;
        let value = bincode::serde::encode_to_vec(c, bincode::config::standard())
            .map_err(|e| BleepConnectError::SerializationError(e.to_string()))?;
        self.db
            .put_cf(&cf, c.commitment_id, value)
            .map_err(|e| BleepConnectError::DatabaseError(e.to_string()))
    }

    pub fn get_commitment(&self, id: &[u8; 32]) -> BleepConnectResult<Option<StateCommitment>> {
        let cf = self
            .db
            .cf_handle(CF_COMMITMENTS)
            .ok_or_else(|| BleepConnectError::DatabaseError("commitments CF missing".into()))?;
        match self
            .db
            .get_cf(&cf, id)
            .map_err(|e| BleepConnectError::DatabaseError(e.to_string()))?
        {
            Some(bytes) => Ok(Some(
                bincode::serde::decode_from_slice::<StateCommitment, _>(
                    &bytes,
                    bincode::config::standard().with_limit::<{ 64 * 1024 * 1024 }>(),
                )
                .map(|(v, _)| v)
                .map_err(|e| BleepConnectError::SerializationError(e.to_string()))?,
            )),
            None => Ok(None),
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// VALIDATOR
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Validator {
    pub id: [u8; 32],
    pub public_key: Vec<u8>,
    pub stake: u128,
    pub registered_at: u64,
}

impl Validator {
    pub fn new(public_key: Vec<u8>, stake: u128) -> Self {
        Self {
            id: sha256(&public_key),
            public_key,
            stake,
            registered_at: now(),
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// BLOCK PRODUCER
// ─────────────────────────────────────────────────────────────────────────────

pub struct BlockProducer {
    validator_keypair: ClassicalKeyPair,
    validator_id: [u8; 32],
}

impl BlockProducer {
    pub fn new(keypair: ClassicalKeyPair) -> Self {
        let pk = keypair.public_key_bytes();
        let id = sha256(&pk);
        Self {
            validator_keypair: keypair,
            validator_id: id,
        }
    }

    pub fn produce_block(
        &self,
        block_number: u64,
        previous_hash: [u8; 32],
        commitments: Vec<StateCommitment>,
    ) -> (CommitmentBlock, ValidatorSignature) {
        let ts = now();
        // Build block without signatures first
        let mut block = CommitmentBlock {
            block_number,
            timestamp: ts,
            previous_hash,
            commitments,
            validator_signatures: vec![],
        };
        let block_hash = block.calculate_hash();
        let sig = self.validator_keypair.sign(&block_hash);
        let vsig = ValidatorSignature {
            validator_id: self.validator_id,
            signature: sig,
            signed_at: ts,
        };
        block.validator_signatures.push(vsig.clone());
        (block, vsig)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// CONSENSUS ENGINE
// ─────────────────────────────────────────────────────────────────────────────

pub struct ConsensusEngine {
    validators: Arc<RwLock<Vec<Validator>>>,
}

impl ConsensusEngine {
    pub fn new(validators: Vec<Validator>) -> Self {
        Self {
            validators: Arc::new(RwLock::new(validators)),
        }
    }

    /// Check if a block has sufficient valid signatures to be finalized.
    pub async fn has_consensus(&self, block: &CommitmentBlock) -> bool {
        let validators = self.validators.read().await;
        let Some(total_stake) = validators
            .iter()
            .try_fold(0u128, |total, validator| total.checked_add(validator.stake))
        else {
            return false;
        };
        if total_stake == 0 {
            return false;
        }
        let required_stake = total_stake / 3 * 2 + (total_stake % 3) * 2 / 3;
        let block_hash = block.calculate_hash();
        let mut seen = HashSet::new();
        let mut valid_stake = 0u128;

        for vsig in &block.validator_signatures {
            if !seen.insert(vsig.validator_id) {
                continue;
            }

            if let Some(validator) = validators.iter().find(|v| v.id == vsig.validator_id) {
                if ClassicalKeyPair::verify(&validator.public_key, &block_hash, &vsig.signature)
                    .unwrap_or(false)
                {
                    let Some(stake) = valid_stake.checked_add(validator.stake) else {
                        return false;
                    };
                    valid_stake = stake;
                }
            }
        }

        info!(
            "Block {} consensus: {}/{} valid stake (need {})",
            block.block_number, valid_stake, total_stake, required_stake
        );
        valid_stake >= required_stake
    }

    pub async fn add_validator(&self, v: Validator) {
        self.validators.write().await.push(v);
    }

    pub async fn validator_count(&self) -> usize {
        self.validators.read().await.len()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// COMMITMENT CHAIN (main interface)
// ─────────────────────────────────────────────────────────────────────────────

/// Pending commitments waiting to be included in the next block.
pub struct CommitmentChain {
    storage: Arc<ChainStorage>,
    consensus: Arc<ConsensusEngine>,
    producer: Arc<BlockProducer>,
    pending: Arc<Mutex<Vec<StateCommitment>>>,
    /// A produced block awaiting validator quorum before it may be
    /// stored/finalized (multi-validator deployments).
    pending_block: Arc<Mutex<Option<CommitmentBlock>>>,
}

impl CommitmentChain {
    pub fn new(
        data_path: &Path,
        producer_keypair: ClassicalKeyPair,
        initial_validators: Vec<Validator>,
    ) -> BleepConnectResult<Self> {
        // In tests, use an in-memory path; in production, real path
        let storage = ChainStorage::open(data_path)?;
        let consensus = ConsensusEngine::new(initial_validators);
        let producer = BlockProducer::new(producer_keypair);
        Ok(Self {
            storage: Arc::new(storage),
            consensus: Arc::new(consensus),
            producer: Arc::new(producer),
            pending: Arc::new(Mutex::new(Vec::new())),
            pending_block: Arc::new(Mutex::new(None)),
        })
    }

    /// Add a state commitment to the pending pool.
    pub async fn submit_commitment(&self, commitment: StateCommitment) -> BleepConnectResult<()> {
        self.storage.store_commitment(&commitment)?;
        self.pending.lock().await.push(commitment);
        Ok(())
    }

    /// Produce and finalize a new block from pending commitments.
    pub async fn produce_block(&self) -> BleepConnectResult<CommitmentBlock> {
        let tip = self.storage.get_tip()?;
        let previous_hash = if tip == 0 {
            [0u8; 32]
        } else {
            self.storage
                .get_block(tip)?
                .map(|b| b.calculate_hash())
                .unwrap_or([0u8; 32])
        };

        let commitments = {
            let mut pending = self.pending.lock().await;
            std::mem::take(&mut *pending)
        };

        if commitments.is_empty() {
            return Err(BleepConnectError::InternalError(
                "No commitments to include in block".into(),
            ));
        }

        let (block, _sig) = self
            .producer
            .produce_block(tip + 1, previous_hash, commitments);

        // Only store blocks that have reached validator quorum
        // (>2/3 stake, deduplicated, signatures verified by
        // `ConsensusEngine::has_consensus`). A block carrying only
        // the producer's signature in a multi-validator set is
        // retained as pending (signatures can be attached via
        // `add_validator_signature`) and its commitments restored to
        // the pending pool so nothing is silently lost. In a
        // single-validator setup the producer holds 100% of stake, so
        // quorum is met immediately and dev behaviour is unchanged.
        if !self.consensus.has_consensus(&block).await {
            let mut pending_block = self.pending_block.lock().await;
            *pending_block = Some(block.clone());
            drop(pending_block);
            let mut pending = self.pending.lock().await;
            let mut restored = block.commitments.clone();
            restored.extend(pending.drain(..));
            *pending = restored;
            return Err(BleepConnectError::InternalError(format!(
                "commitment block #{} awaiting validator signatures (quorum not reached); commitments retained",
                block.block_number
            )));
        }
        self.storage.store_block(&block)?;
        info!("Produced commitment block #{}", block.block_number);
        Ok(block)
    }

    /// Attach a validator signature to the pending (produced but not
    /// yet finalized) block — e.g. a signature received via P2P gossip
    /// in a multi-validator deployment. Returns `true` iff the block
    /// reached quorum and was stored/finalized by this call.
    pub async fn add_validator_signature(
        &self,
        sig: ValidatorSignature,
    ) -> BleepConnectResult<bool> {
        let mut pending = self.pending_block.lock().await;
        let Some(block) = pending.as_mut() else {
            return Ok(false);
        };
        block.validator_signatures.push(sig);
        if self.consensus.has_consensus(block).await {
            let finished = pending.take().expect("pending block present");
            drop(pending);
            self.storage.store_block(&finished)?;
            info!(
                "Finalized commitment block #{} after validator signatures",
                finished.block_number
            );
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// The produced-but-not-yet-finalized block, if any.
    pub async fn pending_block(&self) -> Option<CommitmentBlock> {
        self.pending_block.lock().await.clone()
    }

    /// Get the latest finalized block.
    pub fn get_latest_block(&self) -> BleepConnectResult<Option<CommitmentBlock>> {
        let tip = self.storage.get_tip()?;
        if tip == 0 {
            Ok(None)
        } else {
            self.storage.get_block(tip)
        }
    }

    /// Validate an embedded commitment against the chain.
    pub fn validate_commitment(&self, commitment: &StateCommitment) -> BleepConnectResult<()> {
        match self.storage.get_commitment(&commitment.commitment_id)? {
            Some(stored) => {
                if stored.data_hash != commitment.data_hash {
                    return Err(BleepConnectError::InternalError(
                        "Commitment data hash mismatch".into(),
                    ));
                }
                Ok(())
            }
            None => Err(BleepConnectError::InternalError(format!(
                "Unknown commitment: {}",
                hex::encode(commitment.commitment_id)
            ))),
        }
    }

    pub async fn add_validator(&self, v: Validator) {
        self.consensus.add_validator(v).await;
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// HELPERS
// ─────────────────────────────────────────────────────────────────────────────

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use bleep_connect_types::CommitmentType;
    use tempfile::tempdir;

    fn make_commitment(i: u8) -> StateCommitment {
        StateCommitment {
            commitment_id: sha256(&[i]),
            commitment_type: CommitmentType::InstantTransfer,
            data_hash: sha256(&[i, i]),
            layer: 4,
            created_at: now(),
        }
    }

    #[tokio::test]
    async fn test_produce_block() {
        let dir = tempdir().unwrap();
        let kp = ClassicalKeyPair::generate();
        let validator_pk = kp.public_key_bytes();
        let validators = vec![Validator::new(validator_pk, 1_000_000)];
        let chain = CommitmentChain::new(dir.path(), kp, validators).unwrap();

        let c1 = make_commitment(1);
        let c2 = make_commitment(2);
        chain.submit_commitment(c1).await.unwrap();
        chain.submit_commitment(c2).await.unwrap();
        let block = chain.produce_block().await.unwrap();
        assert_eq!(block.block_number, 1);
        assert_eq!(block.commitments.len(), 2);
    }

    #[tokio::test]
    async fn test_consensus_deduplicates_signatures_and_weights_stake() {
        let keypairs: Vec<_> = (0..3).map(|_| ClassicalKeyPair::generate()).collect();
        let validators: Vec<_> = keypairs
            .iter()
            .zip([60u128, 25, 15])
            .map(|(keypair, stake)| Validator::new(keypair.public_key_bytes(), stake))
            .collect();
        let engine = ConsensusEngine::new(validators.clone());
        let mut block = CommitmentBlock {
            block_number: 1,
            timestamp: now(),
            previous_hash: [0; 32],
            commitments: vec![],
            validator_signatures: vec![],
        };
        let block_hash = block.calculate_hash();

        let first_signature = ValidatorSignature {
            validator_id: validators[0].id,
            signature: keypairs[0].sign(&block_hash),
            signed_at: now(),
        };
        block.validator_signatures.push(first_signature.clone());
        block.validator_signatures.push(first_signature);

        assert!(!engine.has_consensus(&block).await);

        block.validator_signatures.push(ValidatorSignature {
            validator_id: validators[1].id,
            signature: keypairs[1].sign(&block_hash),
            signed_at: now(),
        });
        assert!(engine.has_consensus(&block).await);
    }

    #[test]
    fn test_storage_roundtrip() {
        let dir = tempdir().unwrap();
        let storage = ChainStorage::open(dir.path()).unwrap();
        let c = make_commitment(42);
        storage.store_commitment(&c).unwrap();
        let loaded = storage.get_commitment(&c.commitment_id).unwrap().unwrap();
        assert_eq!(loaded.commitment_id, c.commitment_id);
    }

    #[test]
    fn test_storage_reopens_after_stale_lock() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("commitment_chain");
        std::fs::create_dir_all(&path).unwrap();

        let storage = ChainStorage::open(&path).unwrap();
        let lock_path = path.join("LOCK");
        assert!(
            lock_path.exists(),
            "expected RocksDB lock file to be created"
        );
        drop(storage);

        std::fs::write(&lock_path, b"stale-lock").unwrap();

        let reopened = ChainStorage::open(&path).unwrap();
        assert!(reopened.db.cf_handle(CF_BLOCKS).is_some());
    }
}
