// PHASE 1: PBFT FINALITY GADGET CONSENSUS ENGINE
// Practical Byzantine Fault Tolerance for fast finality
//
// SAFETY CONSTRAINTS:
// 1. PBFT DOES NOT produce blocks independently
// 2. PBFT finalizes blocks already produced by PoS
// 3. PBFT cannot reorder finalized blocks
// 4. PBFT requires both a 2/3+1 validator-count quorum and >2/3 voting stake
// 5. Finality is Byzantine-fault-tolerant once committed

use crate::engine::{ConsensusEngine, ConsensusError};
use crate::epoch::EpochState;
use bleep_core::block::{Block, ConsensusMode, Transaction, SPHINCS_PK_LEN, SPHINCS_SIG_LEN};
use bleep_core::blockchain::BlockchainState;
use bleep_p2p::p2p_node::P2PNode;
use bleep_p2p::types::MessageType;
use log::{info, warn};
use parking_lot::Mutex;
use pqcrypto_sphincsplus::sphincsshake256fsimple;
use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _, SecretKey as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Notify;

const PBFT_VOTE_DOMAIN: &[u8] = b"BLEEP:PBFT:VOTE:V1\0";
const PBFT_COMMITTEE_DOMAIN: &[u8] = b"BLEEP:PBFT:COMMITTEE:V1\0";
pub const PBFT_MESSAGE_TYPE: &str = "BLEEP_PBFT_V5";
pub const PBFT_VIEW_TIMEOUT: Duration = Duration::from_secs(30);
pub const MAX_PBFT_PROPOSAL_BYTES: usize = bleep_p2p::message_protocol::MAX_FRAME_BYTES - 64 * 1024;

fn view_change_signature_payload(
    height: u64,
    round: u64,
    live_validators: &[String],
    prepared_block_hash: Option<&str>,
) -> Vec<u8> {
    let mut payload = b"BLEEP_PBFT_VIEW_CHANGE_V2".to_vec();
    payload.extend_from_slice(&height.to_le_bytes());
    payload.extend_from_slice(&round.to_le_bytes());
    let mut live = live_validators.to_vec();
    live.sort();
    live.dedup();
    for validator_id in live {
        payload.extend_from_slice(&(validator_id.len() as u32).to_le_bytes());
        payload.extend_from_slice(validator_id.as_bytes());
    }
    match prepared_block_hash {
        Some(block_hash) => {
            payload.push(1);
            payload.extend_from_slice(&(block_hash.len() as u32).to_le_bytes());
            payload.extend_from_slice(block_hash.as_bytes());
        }
        None => payload.push(0),
    }
    payload
}

fn canonical_validator_ids(validators: &[String]) -> Vec<String> {
    let mut canonical = validators.to_vec();
    canonical.sort();
    canonical.dedup();
    canonical
}

fn minimum_stake_quorum(total_stake: u128) -> u128 {
    (total_stake / 3) * 2 + ((total_stake % 3) * 2) / 3 + 1
}

/// Encode the signed payload for one prepare or commit vote.
pub fn pbft_vote_message(
    phase: PbftPhase,
    block_height: u64,
    block_hash: &str,
    validator_id: &str,
) -> Vec<u8> {
    let mut message = Vec::with_capacity(
        PBFT_VOTE_DOMAIN.len() + 1 + 8 + block_hash.len() + 8 + validator_id.len(),
    );
    message.extend_from_slice(PBFT_VOTE_DOMAIN);
    message.push(match phase {
        PbftPhase::PrePrepare => 0,
        PbftPhase::Prepare => 1,
        PbftPhase::Commit => 2,
    });
    message.extend_from_slice(&block_height.to_le_bytes());
    message.extend_from_slice(&(block_hash.len() as u64).to_le_bytes());
    message.extend_from_slice(block_hash.as_bytes());
    message.extend_from_slice(&(validator_id.len() as u64).to_le_bytes());
    message.extend_from_slice(validator_id.as_bytes());
    message
}

/// PBFT message types for the 3-phase protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PbftPhase {
    /// Pre-prepare phase: leader proposes block
    PrePrepare,

    /// Prepare phase: validators acknowledge proposal
    Prepare,

    /// Commit phase: validators finalize block
    Commit,
}

/// PBFT traffic carried inside authenticated P2P messages.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PbftMessage {
    Proposal {
        block: Block,
        view: u64,
        view_change_certificate: Option<PbftViewChangeCertificate>,
    },
    Vote {
        phase: PbftPhase,
        block_height: u64,
        block_hash: String,
        validator_id: String,
        signature: Vec<u8>,
    },
    ViewChange {
        height: u64,
        round: u64,
        validator_id: String,
        live_validators: Vec<String>,
        prepared_proposal: Option<Block>,
        signature: Vec<u8>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PbftViewChangeSignature {
    pub validator_id: String,
    pub prepared_block_hash: Option<String>,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PbftViewChangeCertificate {
    pub height: u64,
    pub round: u64,
    pub committee: Vec<String>,
    pub signatures: Vec<PbftViewChangeSignature>,
    pub prepared_block_hash: Option<String>,
}

#[derive(Clone)]
struct PbftViewChangeVote {
    signature: Vec<u8>,
    prepared_block_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PbftCommitSignature {
    pub validator_id: String,
    pub signature: Vec<u8>,
}

/// Authenticated commit quorum evidence for a canonical block.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PbftFinalityCertificate {
    pub block_height: u64,
    pub block_hash: String,
    pub committee_hash: [u8; 32],
    pub commit_signatures: Vec<PbftCommitSignature>,
}

impl PbftFinalityCertificate {
    /// Verify the certificate against the committee active at the block's parent.
    pub fn verify(
        &self,
        block: &Block,
        validator_keys: &[(String, Vec<u8>)],
    ) -> Result<(), String> {
        if self.block_height != block.index || self.block_hash != block.compute_hash() {
            return Err("PBFT certificate does not match the block".into());
        }
        let committee_hash = pbft_committee_hash(validator_keys)?;
        if self.committee_hash != committee_hash {
            return Err("PBFT certificate committee does not match the active registry".into());
        }
        let quorum_size = validator_keys.len().saturating_mul(2) / 3 + 1;
        if self.commit_signatures.len() < quorum_size {
            return Err(format!(
                "PBFT certificate has {} commit signatures; quorum requires {quorum_size}",
                self.commit_signatures.len()
            ));
        }

        let mut seen = HashSet::with_capacity(self.commit_signatures.len());
        for vote in &self.commit_signatures {
            if !seen.insert(vote.validator_id.as_str()) {
                return Err(format!(
                    "PBFT certificate contains duplicate signer {}",
                    vote.validator_id
                ));
            }
            let public_key = validator_keys
                .iter()
                .find(|(id, _)| id == &vote.validator_id)
                .map(|(_, key)| key)
                .ok_or_else(|| {
                    format!(
                        "PBFT certificate signer {} is not in the active committee",
                        vote.validator_id
                    )
                })?;
            verify_pbft_signature(
                public_key,
                &pbft_vote_message(
                    PbftPhase::Commit,
                    self.block_height,
                    &self.block_hash,
                    &vote.validator_id,
                ),
                &vote.signature,
                &vote.validator_id,
            )?;
        }
        Ok(())
    }

    /// Verify both the PBFT validator-count quorum and stake-weighted finality.
    pub fn verify_weighted(
        &self,
        block: &Block,
        validator_keys: &[(String, Vec<u8>)],
        validator_stakes: &[(String, u128)],
    ) -> Result<(), String> {
        self.verify(block, validator_keys)?;
        if validator_stakes.len() != validator_keys.len() {
            return Err("PBFT committee stake snapshot does not match validator keys".into());
        }

        let mut stakes = HashMap::new();
        let mut total = 0u128;
        for (id, stake) in validator_stakes {
            if *stake == 0 {
                return Err(format!("PBFT validator {id} has zero voting stake"));
            }
            if stakes.insert(id.as_str(), *stake).is_some() {
                return Err(format!(
                    "PBFT stake snapshot contains duplicate signer {id}"
                ));
            }
            total = total
                .checked_add(*stake)
                .ok_or_else(|| "PBFT committee stake overflow".to_string())?;
        }
        let committee_ids: HashSet<_> = validator_keys.iter().map(|(id, _)| id.as_str()).collect();
        if stakes.len() != committee_ids.len()
            || stakes.keys().any(|id| !committee_ids.contains(id))
        {
            return Err("PBFT stake snapshot does not match the active committee".into());
        }

        let mut seen = HashSet::new();
        let mut signed = 0u128;
        for vote in &self.commit_signatures {
            if !seen.insert(vote.validator_id.as_str()) {
                return Err(format!(
                    "PBFT certificate contains duplicate signer {}",
                    vote.validator_id
                ));
            }
            signed = signed
                .checked_add(*stakes.get(vote.validator_id.as_str()).ok_or_else(|| {
                    format!(
                        "PBFT signer {} has no stake in the active committee",
                        vote.validator_id
                    )
                })?)
                .ok_or_else(|| "PBFT signed stake overflow".to_string())?;
        }
        let minimum_signed = (total / 3) * 2 + ((total % 3) * 2) / 3 + 1;
        if signed < minimum_signed {
            return Err(format!(
                "PBFT stake quorum not met: signed {signed}, minimum required {minimum_signed}"
            ));
        }
        Ok(())
    }
}

fn pbft_committee_hash(validator_keys: &[(String, Vec<u8>)]) -> Result<[u8; 32], String> {
    let mut keys = validator_keys.iter().collect::<Vec<_>>();
    keys.sort_by(|left, right| left.0.cmp(&right.0));
    if keys.is_empty() {
        return Err("PBFT committee cannot be empty".into());
    }
    let mut seen = HashSet::with_capacity(keys.len());
    let mut hasher = Sha256::new();
    hasher.update(PBFT_COMMITTEE_DOMAIN);
    for (id, key) in keys {
        if id.is_empty() || key.len() != SPHINCS_PK_LEN || !seen.insert(id.as_str()) {
            return Err("Invalid or duplicate validator in PBFT committee".into());
        }
        hasher.update((id.len() as u64).to_le_bytes());
        hasher.update(id.as_bytes());
        hasher.update((key.len() as u64).to_le_bytes());
        hasher.update(key);
    }
    Ok(hasher.finalize().into())
}

fn verify_pbft_signature(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    validator_id: &str,
) -> Result<(), String> {
    if public_key.len() != SPHINCS_PK_LEN || signature.len() != SPHINCS_SIG_LEN {
        return Err(format!(
            "Invalid PBFT signature or public key length for {validator_id}"
        ));
    }
    let public_key = sphincsshake256fsimple::PublicKey::from_bytes(public_key)
        .map_err(|error| format!("Invalid PBFT public key for {validator_id}: {error:?}"))?;
    let signature = sphincsshake256fsimple::DetachedSignature::from_bytes(signature)
        .map_err(|error| format!("Invalid PBFT signature for {validator_id}: {error:?}"))?;
    sphincsshake256fsimple::verify_detached_signature(&signature, message, &public_key)
        .map_err(|_| format!("PBFT signature verification failed for {validator_id}"))
}

struct PendingPbftVote {
    phase: PbftPhase,
    validator_id: String,
    signature: Vec<u8>,
}

struct PendingPbftVotes {
    received_at: Instant,
    votes: Vec<PendingPbftVote>,
}

/// Live transport and quorum state for the running node.
///
/// Proposal blocks are only candidates. The producer may commit one after this
/// coordinator has authenticated both validator-count and stake quorums for
/// prepare and commit.
pub struct LivePbftFinality {
    local_validator_id: String,
    local_secret_key: Vec<u8>,
    local_public_key: Vec<u8>,
    p2p: Option<Arc<P2PNode>>,
    engine: Arc<Mutex<PbftConsensusEngine>>,
    prepare_locks: Arc<Mutex<HashMap<u64, String>>>,
    prepare_lock_journal: Mutex<Option<PathBuf>>,
    prepared_proposals: Arc<Mutex<HashMap<u64, Block>>>,
    prepared_proposal_journal: Mutex<Option<PathBuf>>,
    local_prepare_sent: Arc<Mutex<HashSet<u64>>>,
    local_commit_sent: Arc<Mutex<HashSet<u64>>>,
    pending_votes: Arc<Mutex<HashMap<(u64, String), PendingPbftVotes>>>,
    view_change_votes: Arc<Mutex<HashMap<(u64, u64), HashMap<String, PbftViewChangeVote>>>>,
    view_change_prepared_proposals: Arc<Mutex<HashMap<(u64, u64), Block>>>,
    finalized: Notify,
}

impl LivePbftFinality {
    pub fn current_view(&self) -> u64 {
        self.engine.lock().current_view
    }

    pub fn certified_view(&self) -> u64 {
        self.engine.lock().certified_view
    }

    pub fn certified_view_for_height(&self, height: u64) -> u64 {
        let engine = self.engine.lock();
        if engine.view_height == Some(height) {
            engine.certified_view
        } else {
            0
        }
    }

    pub fn advance_view_if_certified(&self, height: u64, round: u64) -> Result<bool, String> {
        let view_votes = self.view_change_votes.lock();
        let Some(votes) = view_votes.get(&(height, round)) else {
            return Ok(false);
        };
        let engine = self.engine.lock();
        if engine.is_finalized(height) {
            return Ok(false);
        }
        if engine.view_height == Some(height) && round <= engine.certified_view {
            return Ok(true);
        }
        if votes.len() < engine.quorum_size
            || votes
                .keys()
                .filter_map(|id| engine.validator_stakes.get(id))
                .copied()
                .sum::<u128>()
                < engine.stake_quorum
        {
            return Ok(false);
        }
        drop(engine);
        let mut engine = self.engine.lock();
        if engine.view_height != Some(height) || round > engine.current_view {
            engine.current_view = round;
        }
        if engine.view_height != Some(height) || round > engine.certified_view {
            engine.certified_view = round;
        }
        engine.view_height = Some(height);
        drop(engine);
        drop(view_votes);
        self.view_change_votes
            .lock()
            .retain(|(vote_height, vote_round), _| *vote_height != height || *vote_round >= round);
        self.view_change_prepared_proposals
            .lock()
            .retain(|(vote_height, vote_round), _| *vote_height != height || *vote_round >= round);
        Ok(true)
    }

    pub fn broadcast_view_change(
        &self,
        height: u64,
        round: u64,
        live_validators: Vec<String>,
    ) -> Result<(), String> {
        if round == 0 || round > 64 {
            return Err("Invalid view-change round".into());
        }
        let committee = canonical_validator_ids(&live_validators);
        let expected_committee = {
            let engine = self.engine.lock();
            if engine.is_finalized(height) {
                return Err(format!(
                    "Cannot request PBFT view change at finalized height {height}"
                ));
            }
            canonical_validator_ids(&engine.known_validators.iter().cloned().collect::<Vec<_>>())
        };
        if committee != expected_committee {
            return Err("View-change committee does not match the active committee".into());
        }
        let prepared_proposal = match self.prepare_locks.lock().get(&height).cloned() {
            Some(locked_hash) => {
                let block = self.prepared_proposal(height).ok_or_else(|| {
                    format!(
                        "PBFT prepare lock at height {height} has no recoverable proposal payload"
                    )
                })?;
                if block.compute_hash() != locked_hash {
                    return Err(format!(
                        "Recovered PBFT proposal at height {height} conflicts with its prepare lock"
                    ));
                }
                Some(block)
            }
            None => None,
        };
        let prepared_block_hash = prepared_proposal.as_ref().map(Block::compute_hash);
        let payload = view_change_signature_payload(
            height,
            round,
            &committee,
            prepared_block_hash.as_deref(),
        );
        let secret_key = sphincsshake256fsimple::SecretKey::from_bytes(&self.local_secret_key)
            .map_err(|error| format!("Invalid local PBFT secret key: {error:?}"))?;
        let signature = sphincsshake256fsimple::detached_sign(&payload, &secret_key)
            .as_bytes()
            .to_vec();
        let message = PbftMessage::ViewChange {
            height,
            round,
            validator_id: self.local_validator_id.clone(),
            live_validators: committee.clone(),
            prepared_proposal: prepared_proposal.clone(),
            signature: signature.clone(),
        };
        let encoded_message = bincode::serde::encode_to_vec(&message, bincode::config::standard())
            .map_err(|error| format!("Failed encoding PBFT view change: {error}"))?;
        if encoded_message.len() > MAX_PBFT_PROPOSAL_BYTES {
            return Err(format!(
                "PBFT view-change message is {} bytes; the safe frame budget is {} bytes",
                encoded_message.len(),
                MAX_PBFT_PROPOSAL_BYTES
            ));
        }
        self.receive_view_change(
            height,
            round,
            &self.local_validator_id,
            &committee,
            prepared_proposal.as_ref(),
            &signature,
        )?;
        if let Some(p2p) = self.p2p.as_ref() {
            p2p.broadcast_priority(
                bleep_p2p::types::MessageType::Custom(PBFT_MESSAGE_TYPE.to_string()),
                encoded_message,
            );
        }
        Ok(())
    }

    pub fn receive_view_change(
        &self,
        height: u64,
        round: u64,
        validator_id: &str,
        live_validators: &[String],
        prepared_proposal: Option<&Block>,
        signature: &[u8],
    ) -> Result<bool, String> {
        let engine = self.engine.lock();
        if round == 0 || round > 64 {
            return Err("Invalid view-change round".into());
        }
        if engine.is_finalized(height) {
            return Ok(false);
        }
        let already_certified =
            engine.view_height == Some(height) && round <= engine.certified_view;
        let expected_committee =
            canonical_validator_ids(&engine.known_validators.iter().cloned().collect::<Vec<_>>());
        if canonical_validator_ids(live_validators) != expected_committee {
            return Err("View-change committee does not match the active committee".into());
        }
        if let Some(block) = prepared_proposal {
            if block.index != height {
                return Err("Prepared proposal height does not match view change".into());
            }
            engine
                .verify_registered_block_signature(block)
                .map_err(|error| format!("Invalid prepared proposal in view change: {error}"))?;
        }
        let public_key = engine
            .validator_pubkeys
            .get(validator_id)
            .ok_or_else(|| format!("View-change signer {validator_id} is not in committee"))?;
        let prepared_block_hash = prepared_proposal.map(|block| block.compute_hash());
        let signed_payload = view_change_signature_payload(
            height,
            round,
            &expected_committee,
            prepared_block_hash.as_deref(),
        );
        verify_pbft_signature(public_key, &signed_payload, signature, validator_id)
            .map_err(|error| format!("Invalid view-change signature: {error}"))?;
        drop(engine);
        if already_certified {
            return Ok(true);
        }

        let mut view_votes = self.view_change_votes.lock();
        let round_votes = view_votes.entry((height, round)).or_default();
        let vote = PbftViewChangeVote {
            signature: signature.to_vec(),
            prepared_block_hash: prepared_block_hash.clone(),
        };
        if let Some(existing) = round_votes.get(validator_id) {
            if existing.prepared_block_hash != vote.prepared_block_hash {
                return Err(format!(
                    "Conflicting PBFT view-change vote from {validator_id}"
                ));
            }
        } else {
            if prepared_block_hash.as_ref().is_some_and(|new_hash| {
                round_votes.values().any(|existing| {
                    existing
                        .prepared_block_hash
                        .as_ref()
                        .is_some_and(|existing_hash| existing_hash != new_hash)
                })
            }) {
                return Err("Conflicting prepared proposals in PBFT view-change votes".into());
            }
            if let Some(block) = prepared_proposal {
                let mut prepared_proposals = self.view_change_prepared_proposals.lock();
                if prepared_proposals
                    .get(&(height, round))
                    .is_some_and(|existing| existing.compute_hash() != block.compute_hash())
                {
                    return Err("Conflicting prepared proposals in PBFT view-change votes".into());
                }
                prepared_proposals
                    .entry((height, round))
                    .or_insert_with(|| block.clone());
            }
            round_votes.insert(validator_id.to_string(), vote);
        }
        let vote_count = round_votes.len();
        drop(view_votes);
        let advanced = self.advance_view_if_certified(height, round)?;
        info!(
            "Accepted PBFT view-change vote height={} round={} validator={} vote_count={} advanced={}",
            height, round, validator_id, vote_count, advanced
        );
        Ok(advanced)
    }

    pub fn view_change_certificate(
        &self,
        height: u64,
        round: u64,
    ) -> Option<PbftViewChangeCertificate> {
        let view_votes = self.view_change_votes.lock();
        let votes = view_votes.get(&(height, round))?;
        let engine = self.engine.lock();
        if engine.is_finalized(height)
            || engine.view_height != Some(height)
            || engine.certified_view != round
            || votes.len() < engine.quorum_size
            || votes
                .keys()
                .filter_map(|id| engine.validator_stakes.get(id))
                .copied()
                .sum::<u128>()
                < engine.stake_quorum
        {
            return None;
        }
        let mut prepared_block_hash = None;
        let mut signatures = Vec::with_capacity(votes.len());
        for (validator_id, vote) in votes {
            if let Some(block_hash) = &vote.prepared_block_hash {
                if prepared_block_hash
                    .as_ref()
                    .is_some_and(|known| known != block_hash)
                {
                    return None;
                }
                prepared_block_hash = Some(block_hash.clone());
            }
            signatures.push(PbftViewChangeSignature {
                validator_id: validator_id.clone(),
                prepared_block_hash: vote.prepared_block_hash.clone(),
                signature: vote.signature.clone(),
            });
        }
        signatures.sort_by(|left, right| left.validator_id.cmp(&right.validator_id));
        Some(PbftViewChangeCertificate {
            height,
            round,
            committee: canonical_validator_ids(
                &engine.known_validators.iter().cloned().collect::<Vec<_>>(),
            ),
            signatures,
            prepared_block_hash,
        })
    }

    fn verify_view_change_certificate(
        &self,
        certificate: &PbftViewChangeCertificate,
    ) -> Result<(), String> {
        if certificate.round == 0 || certificate.round > 64 {
            return Err("Invalid view-change certificate round".into());
        }
        let engine = self.engine.lock();
        if engine.is_finalized(certificate.height) {
            return Err(format!(
                "View-change certificate targets finalized height {}",
                certificate.height
            ));
        }
        let expected_committee =
            canonical_validator_ids(&engine.known_validators.iter().cloned().collect::<Vec<_>>());
        if canonical_validator_ids(&certificate.committee) != expected_committee {
            return Err(
                "View-change certificate committee does not match the active committee".into(),
            );
        }
        let mut signers = HashSet::with_capacity(certificate.signatures.len());
        let mut signed_stake = 0u128;
        let mut reported_prepared_hash = None;
        for vote in &certificate.signatures {
            if !signers.insert(vote.validator_id.as_str()) {
                return Err(format!(
                    "Duplicate view-change signer {}",
                    vote.validator_id
                ));
            }
            let public_key = engine
                .validator_pubkeys
                .get(&vote.validator_id)
                .ok_or_else(|| {
                    format!(
                        "View-change signer {} is not in the active committee",
                        vote.validator_id
                    )
                })?;
            if let Some(prepared_hash) = &vote.prepared_block_hash {
                if reported_prepared_hash
                    .as_ref()
                    .is_some_and(|known| known != prepared_hash)
                {
                    return Err(
                        "View-change certificate contains conflicting prepared proposals".into(),
                    );
                }
                reported_prepared_hash = Some(prepared_hash.clone());
            }
            let payload = view_change_signature_payload(
                certificate.height,
                certificate.round,
                &expected_committee,
                vote.prepared_block_hash.as_deref(),
            );
            verify_pbft_signature(public_key, &payload, &vote.signature, &vote.validator_id)?;
            let stake = engine
                .validator_stakes
                .get(&vote.validator_id)
                .ok_or_else(|| format!("Missing voting stake for {}", vote.validator_id))?;
            signed_stake = signed_stake
                .checked_add(*stake)
                .ok_or_else(|| "View-change stake total overflow".to_string())?;
        }
        if signers.len() < engine.quorum_size {
            return Err(format!(
                "View-change certificate has {} signers; quorum requires {}",
                signers.len(),
                engine.quorum_size
            ));
        }
        if signed_stake < engine.stake_quorum {
            return Err(format!(
                "View-change stake quorum not met: signed {signed_stake}, minimum required {}",
                engine.stake_quorum
            ));
        }
        if reported_prepared_hash.as_ref() != certificate.prepared_block_hash.as_ref() {
            return Err("View-change certificate is missing its reported prepared proposal".into());
        }
        Ok(())
    }

    fn accept_view_change_certificate(
        &self,
        certificate: &PbftViewChangeCertificate,
        prepared_proposal: &Block,
    ) -> Result<(), String> {
        self.verify_view_change_certificate(certificate)?;
        let prepared_hash = prepared_proposal.compute_hash();
        if prepared_proposal.index != certificate.height
            || certificate
                .prepared_block_hash
                .as_ref()
                .is_some_and(|expected| expected != &prepared_hash)
        {
            return Err(
                "Proposal does not match the prepared block selected by the view-change certificate"
                    .into(),
            );
        }
        let current_view = self.certified_view_for_height(certificate.height);
        if certificate.round < current_view {
            return Err(format!(
                "Stale view-change certificate round {}; current view is {current_view}",
                certificate.round
            ));
        }
        if certificate.round == current_view {
            return Ok(());
        }
        for vote in &certificate.signatures {
            self.receive_view_change(
                certificate.height,
                certificate.round,
                &vote.validator_id,
                &certificate.committee,
                if vote.prepared_block_hash.is_some() {
                    Some(prepared_proposal)
                } else {
                    None
                },
                &vote.signature,
            )?;
        }
        if self.certified_view_for_height(certificate.height) != certificate.round {
            return Err("View-change certificate did not advance the certified view".into());
        }
        Ok(())
    }

    pub fn new(
        local_validator_id: String,
        validator_keys: Vec<(String, Vec<u8>)>,
        local_secret_key: Vec<u8>,
        local_public_key: Vec<u8>,
        p2p: Option<Arc<P2PNode>>,
    ) -> Result<Self, String> {
        let validator_stakes = validator_keys
            .iter()
            .map(|(id, _)| (id.clone(), 1))
            .collect();
        Self::new_with_stakes(
            local_validator_id,
            validator_keys,
            validator_stakes,
            local_secret_key,
            local_public_key,
            p2p,
        )
    }

    pub fn new_with_stakes(
        local_validator_id: String,
        validator_keys: Vec<(String, Vec<u8>)>,
        validator_stakes: Vec<(String, u128)>,
        local_secret_key: Vec<u8>,
        local_public_key: Vec<u8>,
        p2p: Option<Arc<P2PNode>>,
    ) -> Result<Self, String> {
        let local_key = validator_keys
            .iter()
            .find(|(id, _)| id == &local_validator_id)
            .map(|(_, key)| key)
            .ok_or_else(|| {
                format!("Local validator {local_validator_id} is not in the PBFT set")
            })?;
        if local_key != &local_public_key {
            return Err("Local PBFT public key does not match the active validator record".into());
        }

        let secret_key = sphincsshake256fsimple::SecretKey::from_bytes(&local_secret_key)
            .map_err(|e| format!("Invalid local PBFT SPHINCS+ secret key: {e:?}"))?;
        let public_key = sphincsshake256fsimple::PublicKey::from_bytes(&local_public_key)
            .map_err(|e| format!("Invalid local PBFT SPHINCS+ public key: {e:?}"))?;
        let challenge = b"BLEEP:PBFT:LOCAL-KEY-CHECK:V1";
        let signature = sphincsshake256fsimple::detached_sign(challenge, &secret_key);
        sphincsshake256fsimple::verify_detached_signature(&signature, challenge, &public_key)
            .map_err(|_| "Local PBFT secret key does not match its public key".to_string())?;

        let engine = PbftConsensusEngine::new_with_validator_keys_and_stakes(
            local_validator_id.clone(),
            validator_keys,
            validator_stakes,
        )
        .map_err(|e| format!("PBFT committee initialization failed: {e}"))?;

        Ok(Self {
            local_validator_id,
            local_secret_key,
            local_public_key,
            p2p,
            engine: Arc::new(Mutex::new(engine)),
            prepare_locks: Arc::new(Mutex::new(HashMap::new())),
            prepare_lock_journal: Mutex::new(None),
            prepared_proposals: Arc::new(Mutex::new(HashMap::new())),
            prepared_proposal_journal: Mutex::new(None),
            local_prepare_sent: Arc::new(Mutex::new(HashSet::new())),
            local_commit_sent: Arc::new(Mutex::new(HashSet::new())),
            pending_votes: Arc::new(Mutex::new(HashMap::new())),
            view_change_votes: Arc::new(Mutex::new(HashMap::new())),
            view_change_prepared_proposals: Arc::new(Mutex::new(HashMap::new())),
            finalized: Notify::new(),
        })
    }

    /// Restore durable local prepare locks before accepting PBFT traffic.
    ///
    /// A node must never prepare a conflicting block at a height after a
    /// restart. This journal records each local prepare before its vote is sent.
    pub fn configure_prepare_lock_journal(&self, path: impl AsRef<Path>) -> Result<(), String> {
        let path = path.as_ref().to_path_buf();
        let mut locks = HashMap::new();
        match fs::read(&path) {
            Ok(contents) => {
                for (line_number, line) in contents.split(|byte| *byte == b'\n').enumerate() {
                    if line.is_empty() {
                        continue;
                    }
                    let record: PrepareLockRecord =
                        serde_json::from_slice(line).map_err(|error| {
                            format!(
                                "Invalid PBFT prepare-lock journal {} at line {}: {error}",
                                path.display(),
                                line_number + 1
                            )
                        })?;
                    if !matches!(hex::decode(&record.block_hash), Ok(hash) if hash.len() == 32) {
                        return Err(format!(
                            "Invalid block hash in PBFT prepare-lock journal {} at line {}",
                            path.display(),
                            line_number + 1
                        ));
                    }
                    if locks
                        .insert(record.height, record.block_hash.clone())
                        .is_some_and(|existing| existing != record.block_hash)
                    {
                        return Err(format!(
                            "Conflicting PBFT prepare locks in journal {} at height {}",
                            path.display(),
                            record.height
                        ));
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!(
                    "Failed reading PBFT prepare-lock journal {}: {error}",
                    path.display()
                ));
            }
        }
        let proposal_path = path.with_extension("proposal.json");
        let mut prepared_proposals = HashMap::new();
        match fs::read(&proposal_path) {
            Ok(contents) => {
                let record: PreparedProposalRecord =
                    serde_json::from_slice(&contents).map_err(|error| {
                        format!(
                            "Invalid PBFT prepared-proposal file {}: {error}",
                            proposal_path.display()
                        )
                    })?;
                let block_hash = record.block.compute_hash();
                if record.height != record.block.index {
                    return Err(format!(
                        "Prepared PBFT proposal height does not match its block in {}",
                        proposal_path.display()
                    ));
                }
                match locks.get(&record.height) {
                    Some(locked_hash) if locked_hash == &block_hash => {
                        prepared_proposals.insert(record.height, record.block);
                    }
                    Some(_) => {
                        return Err(format!(
                            "Prepared PBFT proposal conflicts with the prepare-lock journal {}",
                            proposal_path.display()
                        ));
                    }
                    None => {}
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!(
                    "Failed reading PBFT prepared-proposal file {}: {error}",
                    proposal_path.display()
                ));
            }
        }
        *self.prepare_locks.lock() = locks;
        *self.prepared_proposals.lock() = prepared_proposals;
        *self.prepare_lock_journal.lock() = Some(path);
        *self.prepared_proposal_journal.lock() = Some(proposal_path);
        Ok(())
    }

    pub fn has_prepare_lock(&self, height: u64) -> bool {
        self.prepare_locks.lock().contains_key(&height)
    }

    pub fn prepared_proposal(&self, height: u64) -> Option<Block> {
        self.prepared_proposals.lock().get(&height).cloned()
    }

    pub fn validator_count(&self) -> usize {
        self.engine.lock().total_validators
    }

    pub fn matches_committee(&self, validator_keys: &[(String, Vec<u8>)]) -> bool {
        let engine = self.engine.lock();
        let mut seen = HashSet::with_capacity(validator_keys.len());
        engine.total_validators == validator_keys.len()
            && validator_keys.iter().all(|(id, key)| {
                seen.insert(id.as_str())
                    && engine
                        .validator_pubkeys
                        .get(id)
                        .is_some_and(|known| known == key)
            })
    }

    pub fn matches_committee_with_stakes(
        &self,
        validator_keys: &[(String, Vec<u8>)],
        validator_stakes: &[(String, u128)],
    ) -> bool {
        let engine = self.engine.lock();
        let mut seen_keys = HashSet::with_capacity(validator_keys.len());
        let mut seen_stakes = HashSet::with_capacity(validator_stakes.len());
        engine.total_validators == validator_keys.len()
            && validator_keys.iter().all(|(id, key)| {
                seen_keys.insert(id.as_str())
                    && engine
                        .validator_pubkeys
                        .get(id)
                        .is_some_and(|known| known == key)
            })
            && validator_stakes.len() == engine.validator_stakes.len()
            && validator_stakes.iter().all(|(id, stake)| {
                seen_stakes.insert(id.as_str()) && engine.validator_stakes.get(id) == Some(stake)
            })
    }

    /// Reconcile the PBFT committee with the live validator registry.
    ///
    /// Call whenever the active validator set changes. Without this, committee
    /// checks continue comparing the registry against the startup snapshot.
    pub fn sync_committee(&self, validator_keys: Vec<(String, Vec<u8>)>) -> Result<(), String> {
        let stakes = validator_keys
            .iter()
            .map(|(id, _)| (id.clone(), 1))
            .collect();
        self.sync_committee_with_stakes(validator_keys, stakes)
    }

    pub fn sync_committee_with_stakes(
        &self,
        validator_keys: Vec<(String, Vec<u8>)>,
        validator_stakes: Vec<(String, u128)>,
    ) -> Result<(), String> {
        let mut engine = self.engine.lock();
        let finalized_before: HashSet<u64> = engine
            .finalized_blocks
            .iter()
            .filter_map(|(height, state)| (*state == PbftBlockState::Committed).then_some(*height))
            .collect();
        engine
            .set_committee_with_stakes(validator_keys, validator_stakes)
            .map_err(|e| format!("PBFT committee sync failed: {e}"))?;
        let newly_finalized = engine.finalized_blocks.iter().any(|(height, state)| {
            *state == PbftBlockState::Committed && !finalized_before.contains(height)
        });
        engine.current_view = 0;
        engine.certified_view = 0;
        engine.view_height = None;
        drop(engine);
        self.local_prepare_sent.lock().clear();
        self.local_commit_sent.lock().clear();
        self.pending_votes.lock().clear();
        self.view_change_votes.lock().clear();
        self.view_change_prepared_proposals.lock().clear();
        if newly_finalized {
            self.finalized.notify_waiters();
        }
        Ok(())
    }

    /// Start PBFT for a locally proposed block and cast the local prepare vote.
    pub fn propose(&self, block: &Block) -> Result<(), String> {
        let view = self.certified_view_for_height(block.index);
        self.propose_for_view(block, view)
    }

    pub fn propose_for_view(&self, block: &Block, view: u64) -> Result<(), String> {
        let current_view = self.certified_view_for_height(block.index);
        if view != current_view {
            return Err(format!(
                "Cannot propose in view {view}; certified view is {current_view}"
            ));
        }
        let certificate = if view == 0 {
            None
        } else {
            Some(
                self.view_change_certificate(block.index, view)
                    .ok_or_else(|| {
                        format!(
                            "No quorum view-change certificate for height {} view {view}",
                            block.index
                        )
                    })?,
            )
        };
        if certificate
            .as_ref()
            .and_then(|certificate| certificate.prepared_block_hash.as_ref())
            .is_some_and(|prepared_hash| prepared_hash != &block.compute_hash())
        {
            return Err(
                "Proposal does not adopt the prepared block selected by the view-change certificate"
                    .into(),
            );
        }
        let signer = block
            .validator_signature
            .get(..SPHINCS_PK_LEN)
            .ok_or_else(|| format!("Block {} has no proposer public key", block.index))?;
        let is_certified_adoption = certificate
            .as_ref()
            .and_then(|certificate| certificate.prepared_block_hash.as_ref())
            .is_some_and(|prepared_hash| prepared_hash == &block.compute_hash());
        if signer != self.local_public_key && !is_certified_adoption {
            return Err(format!(
                "Block {} is not signed by local validator {} and is not a certified prepared-block adoption",
                block.index, self.local_validator_id
            ));
        }
        self.start_proposal(block)?;
        let result = self
            .broadcast(&PbftMessage::Proposal {
                block: block.clone(),
                view,
                view_change_certificate: certificate,
            })
            .and_then(|()| self.send_local_vote(PbftPhase::Prepare, block.index))
            .and_then(|()| self.apply_pending_votes(block.index, &block.compute_hash()));
        if let Err(error) = result {
            return self.abandon_after_error(block.index, error);
        }
        Ok(())
    }

    pub fn prepared_proposal_for_view(&self, height: u64, view: u64) -> Option<Block> {
        let certificate = self.view_change_certificate(height, view)?;
        let expected_hash = certificate.prepared_block_hash?;
        self.view_change_prepared_proposals
            .lock()
            .get(&(height, view))
            .filter(|block| block.compute_hash() == expected_hash)
            .cloned()
    }

    /// Accept a validated remote candidate and respond with a prepare vote.
    pub fn receive_proposal(&self, block: &Block) -> Result<(), String> {
        let view = self.certified_view_for_height(block.index);
        let certificate = if view == 0 {
            None
        } else {
            self.view_change_certificate(block.index, view)
        };
        self.receive_proposal_for_view(block, view, certificate.as_ref())
    }

    pub fn receive_proposal_for_view(
        &self,
        block: &Block,
        view: u64,
        certificate: Option<&PbftViewChangeCertificate>,
    ) -> Result<(), String> {
        if view == 0 {
            if certificate.is_some() {
                return Err(
                    "Initial-view proposal must not include a view-change certificate".into(),
                );
            }
        } else {
            let certificate = certificate.ok_or_else(|| {
                format!("Proposal for view {view} is missing a view-change certificate")
            })?;
            if certificate.height != block.index || certificate.round != view {
                return Err("Proposal view does not match its view-change certificate".into());
            }
            if certificate
                .prepared_block_hash
                .as_ref()
                .is_some_and(|prepared_hash| prepared_hash != &block.compute_hash())
            {
                return Err(
                    "Proposal conflicts with the prepared block selected by the view-change certificate"
                        .into(),
                );
            }
            self.accept_view_change_certificate(certificate, block)?;
        }
        let current_view = self.certified_view_for_height(block.index);
        if view != current_view {
            return Err(format!(
                "Stale or uncertified proposal view {view}; current view is {current_view}"
            ));
        }
        let is_new = self.start_proposal(block)?;
        if is_new {
            if let Err(error) = self.send_local_vote(PbftPhase::Prepare, block.index) {
                return self.abandon_after_error(block.index, error);
            }
            if let Err(error) = self.apply_pending_votes(block.index, &block.compute_hash()) {
                return self.abandon_after_error(block.index, error);
            }
        }
        Ok(())
    }

    fn abandon_after_error(&self, height: u64, error: String) -> Result<(), String> {
        match self.abandon_proposal(height) {
            Ok(()) => Err(error),
            Err(cleanup_error) => Err(format!("{error}; proposal cleanup failed: {cleanup_error}")),
        }
    }

    pub fn receive_vote(
        &self,
        phase: PbftPhase,
        block_height: u64,
        block_hash: &str,
        validator_id: &str,
        signature: &[u8],
    ) -> Result<(), String> {
        self.expire_stalled_proposal(block_height)?;
        if phase == PbftPhase::PrePrepare {
            return Err("PBFT proposal phase cannot be submitted as a vote".into());
        }
        let finalized = {
            let mut engine = self.engine.lock();
            if !engine.known_validators.contains(validator_id) {
                return Err(format!(
                    "PBFT vote from unregistered validator {validator_id}"
                ));
            }
            let Some(known_hash) = engine.block_hashes.get(&block_height) else {
                engine
                    .verify_vote_for_hash(phase, block_height, block_hash, validator_id, signature)
                    .map_err(|e| e.to_string())?;
                drop(engine);
                self.defer_vote(phase, block_height, block_hash, validator_id, signature)?;
                return Ok(());
            };
            if known_hash != block_hash {
                return Err(format!(
                    "PBFT vote from {validator_id} refers to an unknown block at height {block_height}"
                ));
            }
            match phase {
                PbftPhase::Prepare => engine
                    .process_prepare(block_height, validator_id, signature)
                    .map_err(|e| e.to_string())?,
                PbftPhase::Commit => {
                    if engine.block_state(block_height) == Some(PbftBlockState::Proposed) {
                        engine
                            .verify_vote(phase, block_height, validator_id, signature)
                            .map_err(|e| e.to_string())?;
                        drop(engine);
                        self.defer_vote(phase, block_height, block_hash, validator_id, signature)?;
                        return Ok(());
                    }
                    engine
                        .process_commit(block_height, validator_id, signature)
                        .map_err(|e| e.to_string())?
                }
                PbftPhase::PrePrepare => unreachable!("proposal phase was rejected above"),
            }
            if engine.is_finalized(block_height) {
                self.finalized.notify_one();
                self.local_prepare_sent.lock().remove(&block_height);
                self.local_commit_sent.lock().remove(&block_height);
                self.pending_votes
                    .lock()
                    .retain(|(height, _), _| *height != block_height);
                if engine.view_height == Some(block_height) {
                    engine.current_view = 0;
                    engine.certified_view = 0;
                    engine.view_height = None;
                }
            }
            engine.is_finalized(block_height)
        };
        if finalized {
            self.view_change_votes
                .lock()
                .retain(|(height, _), _| *height != block_height);
            self.view_change_prepared_proposals
                .lock()
                .retain(|(height, _), _| *height != block_height);
        }

        if phase == PbftPhase::Prepare {
            self.start_local_commit_if_prepared(block_height)?;
            if self.engine.lock().block_state(block_height) == Some(PbftBlockState::Prepared) {
                self.apply_pending_votes(block_height, block_hash)?;
            }
        }
        Ok(())
    }

    pub fn receive_message(&self, message: PbftMessage) -> Result<(), String> {
        match message {
            PbftMessage::Proposal {
                block,
                view,
                view_change_certificate,
            } => self.receive_proposal_for_view(&block, view, view_change_certificate.as_ref()),
            PbftMessage::Vote {
                phase,
                block_height,
                block_hash,
                validator_id,
                signature,
            } => self.receive_vote(phase, block_height, &block_hash, &validator_id, &signature),
            PbftMessage::ViewChange {
                height,
                round,
                validator_id,
                live_validators,
                prepared_proposal,
                signature,
            } => self
                .receive_view_change(
                    height,
                    round,
                    &validator_id,
                    &live_validators,
                    prepared_proposal.as_ref(),
                    &signature,
                )
                .map(|_| ()),
        }
    }

    pub fn is_finalized(&self, height: u64, block_hash: &str) -> bool {
        let engine = self.engine.lock();
        engine.is_finalized(height)
            && engine.block_hashes.get(&height).map(String::as_str) == Some(block_hash)
    }

    pub fn is_prepared(&self, height: u64, block_hash: &str) -> bool {
        let engine = self.engine.lock();
        engine.block_state(height) == Some(PbftBlockState::Prepared)
            && engine.block_hashes.get(&height).map(String::as_str) == Some(block_hash)
    }

    pub fn finality_certificate(
        &self,
        height: u64,
        block_hash: &str,
    ) -> Option<PbftFinalityCertificate> {
        let engine = self.engine.lock();
        if !engine.is_finalized(height)
            || engine.block_hashes.get(&height).map(String::as_str) != Some(block_hash)
        {
            return None;
        }
        engine.finality_certificates.get(&height).cloned()
    }

    /// Import a commit certificate for a block missed while this node was offline.
    /// It is checked against the engine's active stake snapshot.
    pub fn accept_finality_certificate(
        &self,
        block: &Block,
        certificate: PbftFinalityCertificate,
        validator_keys: &[(String, Vec<u8>)],
    ) -> Result<(), String> {
        let validator_stakes = {
            let engine = self.engine.lock();
            engine
                .validator_stakes
                .iter()
                .map(|(id, stake)| (id.clone(), *stake))
                .collect::<Vec<_>>()
        };
        certificate.verify_weighted(block, validator_keys, &validator_stakes)?;
        self.accept_verified_certificate(block, certificate, validator_keys, &validator_stakes)
    }

    /// Import a certificate only after both validator-count and stake quorums pass.
    pub fn accept_weighted_finality_certificate(
        &self,
        block: &Block,
        certificate: PbftFinalityCertificate,
        validator_keys: &[(String, Vec<u8>)],
        validator_stakes: &[(String, u128)],
    ) -> Result<(), String> {
        certificate.verify_weighted(block, validator_keys, validator_stakes)?;
        self.accept_verified_certificate(block, certificate, validator_keys, validator_stakes)
    }

    fn accept_verified_certificate(
        &self,
        block: &Block,
        certificate: PbftFinalityCertificate,
        validator_keys: &[(String, Vec<u8>)],
        validator_stakes: &[(String, u128)],
    ) -> Result<(), String> {
        if self
            .prepare_locks
            .lock()
            .get(&block.index)
            .is_some_and(|locked_hash| locked_hash != &certificate.block_hash)
        {
            return Err(format!(
                "PBFT certificate conflicts with the local prepare lock at height {}",
                block.index
            ));
        }
        let mut engine = self.engine.lock();
        if engine.total_validators != validator_keys.len()
            || validator_keys.iter().any(|(id, key)| {
                engine
                    .validator_pubkeys
                    .get(id)
                    .is_none_or(|known| known != key)
            })
            || engine.validator_stakes.len() != validator_stakes.len()
            || validator_stakes
                .iter()
                .any(|(id, stake)| engine.validator_stakes.get(id) != Some(stake))
        {
            return Err(
                "PBFT certificate committee differs from the live consensus committee".into(),
            );
        }
        if engine
            .block_hashes
            .get(&block.index)
            .is_some_and(|known| known != &certificate.block_hash)
        {
            return Err(format!(
                "Conflicting PBFT certificate at height {}",
                block.index
            ));
        }
        engine
            .block_hashes
            .insert(block.index, certificate.block_hash.clone());
        engine
            .finalized_blocks
            .insert(block.index, PbftBlockState::Committed);
        engine.proposal_started_at.remove(&block.index);
        engine
            .finality_certificates
            .insert(block.index, certificate);
        if engine.view_height == Some(block.index) {
            engine.current_view = 0;
            engine.certified_view = 0;
            engine.view_height = None;
        }
        drop(engine);
        self.local_prepare_sent.lock().remove(&block.index);
        self.local_commit_sent.lock().remove(&block.index);
        self.pending_votes
            .lock()
            .retain(|(height, _), _| *height != block.index);
        self.view_change_votes
            .lock()
            .retain(|(height, _), _| *height != block.index);
        self.view_change_prepared_proposals
            .lock()
            .retain(|(height, _), _| *height != block.index);
        self.finalized.notify_one();
        Ok(())
    }

    /// Wait until a verified commit quorum finalizes this exact candidate.
    /// An unprepared candidate is abandoned after the timeout. A locally
    /// prepared candidate remains locked because there is no view-change proof
    /// permitting a safe replacement.
    pub async fn wait_for_finality(&self, height: u64, block_hash: &str) -> Result<(), String> {
        if self.is_finalized(height, block_hash) {
            return Ok(());
        }
        self.engine
            .lock()
            .proposal_started_at
            .get(&height)
            .copied()
            .ok_or_else(|| format!("No PBFT proposal recorded at height {height}"))?;
        let wait_for_commit = async {
            loop {
                let notified = self.finalized.notified();
                if self.is_finalized(height, block_hash) {
                    return Ok(());
                }
                notified.await;
            }
        };
        match tokio::time::timeout(PBFT_VIEW_TIMEOUT, wait_for_commit).await {
            Ok(result) => result,
            Err(_) => {
                if !self.prepare_locks.lock().contains_key(&height) {
                    self.abandon_proposal(height)?;
                }
                Err(format!(
                    "PBFT proposal at height {height} timed out after {:?}",
                    PBFT_VIEW_TIMEOUT
                ))
            }
        }
    }

    /// Roll back an uncommitted candidate and all proposal-scoped local state.
    ///
    /// A committed proposal cannot be abandoned: PBFT finality is irreversible.
    pub fn abandon_proposal(&self, height: u64) -> Result<(), String> {
        let mut engine = self.engine.lock();
        if engine.block_state(height) == Some(PbftBlockState::Committed) {
            return Err(format!(
                "Cannot abandon committed PBFT proposal at height {height}"
            ));
        }
        if self.prepare_locks.lock().contains_key(&height) {
            return Err(format!(
                "Cannot abandon locally prepared PBFT proposal at height {height}"
            ));
        }
        clear_proposal_state(&mut engine, height);
        self.local_prepare_sent.lock().remove(&height);
        self.local_commit_sent.lock().remove(&height);
        self.pending_votes
            .lock()
            .retain(|(pending_height, _), _| *pending_height != height);
        Ok(())
    }

    fn defer_vote(
        &self,
        phase: PbftPhase,
        height: u64,
        block_hash: &str,
        validator_id: &str,
        signature: &[u8],
    ) -> Result<(), String> {
        const MAX_PENDING_CANDIDATES: usize = 64;

        let max_votes = self.validator_count().saturating_mul(2);
        let mut pending = self.pending_votes.lock();
        pending.retain(|_, votes| votes.received_at.elapsed() < PBFT_VIEW_TIMEOUT);
        let key = (height, block_hash.to_string());
        if !pending.contains_key(&key) && pending.len() >= MAX_PENDING_CANDIDATES {
            return Err("PBFT pending-vote buffer is full".into());
        }

        let bucket = pending.entry(key).or_insert_with(|| PendingPbftVotes {
            received_at: Instant::now(),
            votes: Vec::new(),
        });
        if bucket
            .votes
            .iter()
            .any(|vote| vote.phase == phase && vote.validator_id == validator_id)
        {
            return Ok(());
        }
        if bucket.votes.len() >= max_votes {
            return Err("PBFT pending-vote bucket is full".into());
        }
        bucket.votes.push(PendingPbftVote {
            phase,
            validator_id: validator_id.to_string(),
            signature: signature.to_vec(),
        });
        Ok(())
    }

    fn apply_pending_votes(&self, height: u64, block_hash: &str) -> Result<(), String> {
        let pending = self
            .pending_votes
            .lock()
            .remove(&(height, block_hash.to_string()));
        if let Some(mut pending) = pending {
            if pending.received_at.elapsed() >= PBFT_VIEW_TIMEOUT {
                return Ok(());
            }
            pending.votes.sort_by_key(|vote| match vote.phase {
                PbftPhase::Prepare => 0,
                PbftPhase::Commit => 1,
                PbftPhase::PrePrepare => 2,
            });
            for vote in pending.votes {
                self.receive_vote(
                    vote.phase,
                    height,
                    block_hash,
                    &vote.validator_id,
                    &vote.signature,
                )?;
            }
        }
        Ok(())
    }

    fn schedule_view_timeout(&self, height: u64, block_hash: String, started_at: Instant) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let engine = Arc::clone(&self.engine);
        let local_prepare_sent = Arc::clone(&self.local_prepare_sent);
        let local_commit_sent = Arc::clone(&self.local_commit_sent);
        let pending_votes = Arc::clone(&self.pending_votes);
        let prepare_locks = Arc::clone(&self.prepare_locks);
        runtime.spawn(async move {
            tokio::time::sleep_until(tokio::time::Instant::from_std(
                started_at + PBFT_VIEW_TIMEOUT,
            ))
            .await;
            let mut engine = engine.lock();
            let is_same_uncommitted_proposal = engine.block_hashes.get(&height)
                == Some(&block_hash)
                && engine.proposal_started_at.get(&height) == Some(&started_at)
                && engine.block_state(height) != Some(PbftBlockState::Committed)
                && !prepare_locks.lock().contains_key(&height);
            if is_same_uncommitted_proposal {
                clear_proposal_state(&mut engine, height);
                local_prepare_sent.lock().remove(&height);
                local_commit_sent.lock().remove(&height);
                pending_votes.lock().remove(&(height, block_hash));
            }
        });
    }

    fn expire_stalled_proposal(&self, height: u64) -> Result<(), String> {
        let expired = self
            .engine
            .lock()
            .proposal_started_at
            .get(&height)
            .is_some_and(|started_at| started_at.elapsed() >= PBFT_VIEW_TIMEOUT);
        if expired {
            if !self.prepare_locks.lock().contains_key(&height) {
                self.abandon_proposal(height)?;
            }
        }
        Ok(())
    }

    fn start_proposal(&self, block: &Block) -> Result<bool, String> {
        self.expire_stalled_proposal(block.index)?;
        let mut engine = self.engine.lock();
        let block_hash = block.compute_hash();
        if self
            .prepare_locks
            .lock()
            .get(&block.index)
            .is_some_and(|locked_hash| locked_hash != &block_hash)
        {
            return Err(format!(
                "Conflicting PBFT proposal at height {} violates the local prepare lock",
                block.index
            ));
        }
        if let Some(existing_hash) = engine.block_hashes.get(&block.index) {
            if existing_hash != &block_hash {
                return Err(format!(
                    "Conflicting PBFT proposal at height {}",
                    block.index
                ));
            }
            return Ok(false);
        }
        engine
            .pre_prepare(block.index, block)
            .map_err(|e| e.to_string())?;
        let mut prepared_proposals = self.prepared_proposals.lock();
        prepared_proposals.retain(|height, _| *height >= block.index.saturating_sub(1));
        prepared_proposals.insert(block.index, block.clone());
        drop(prepared_proposals);
        let started_at = engine.proposal_started_at[&block.index];
        drop(engine);
        self.schedule_view_timeout(block.index, block_hash, started_at);
        Ok(true)
    }

    fn send_local_vote(&self, phase: PbftPhase, height: u64) -> Result<(), String> {
        let block_hash = self
            .engine
            .lock()
            .block_hashes
            .get(&height)
            .cloned()
            .ok_or_else(|| format!("No PBFT proposal recorded at height {height}"))?;
        if phase == PbftPhase::Prepare {
            self.persist_prepare_lock(height, &block_hash)?;
            if !self.local_prepare_sent.lock().insert(height) {
                return Ok(());
            }
        }
        let message = pbft_vote_message(phase, height, &block_hash, &self.local_validator_id);
        let secret_key = sphincsshake256fsimple::SecretKey::from_bytes(&self.local_secret_key)
            .map_err(|e| format!("Invalid local PBFT secret key: {e:?}"))?;
        let signature = sphincsshake256fsimple::detached_sign(&message, &secret_key)
            .as_bytes()
            .to_vec();

        match phase {
            PbftPhase::Prepare => self
                .engine
                .lock()
                .process_prepare(height, &self.local_validator_id, &signature)
                .map_err(|e| e.to_string())?,
            PbftPhase::Commit => self
                .engine
                .lock()
                .process_commit(height, &self.local_validator_id, &signature)
                .map_err(|e| e.to_string())?,
            PbftPhase::PrePrepare => return Err("Cannot sign a PBFT pre-prepare vote".into()),
        }

        self.broadcast(&PbftMessage::Vote {
            phase,
            block_height: height,
            block_hash,
            validator_id: self.local_validator_id.clone(),
            signature,
        })?;

        if phase == PbftPhase::Prepare {
            self.start_local_commit_if_prepared(height)?;
        } else if self.engine.lock().is_finalized(height) {
            self.local_prepare_sent.lock().remove(&height);
            self.local_commit_sent.lock().remove(&height);
            self.finalized.notify_one();
        }
        Ok(())
    }

    fn persist_prepare_lock(&self, height: u64, block_hash: &str) -> Result<(), String> {
        let mut locks = self.prepare_locks.lock();
        if let Some(existing) = locks.get(&height) {
            return if existing == block_hash {
                Ok(())
            } else {
                Err(format!(
                    "Refusing conflicting PBFT prepare vote at height {height}"
                ))
            };
        }

        let block = self
            .prepared_proposals
            .lock()
            .get(&height)
            .cloned()
            .ok_or_else(|| format!("No prepared block available to persist at height {height}"))?;
        if block.compute_hash() != block_hash {
            return Err(format!(
                "Prepared block hash changed before persisting height {height}"
            ));
        }

        if let Some(path) = self.prepared_proposal_journal.lock().as_ref() {
            persist_prepared_proposal(path, height, &block)?;
        }

        if let Some(path) = self.prepare_lock_journal.lock().as_ref() {
            if let Some(parent) = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
            {
                fs::create_dir_all(parent).map_err(|error| {
                    format!(
                        "Failed creating PBFT prepare-lock journal directory {}: {error}",
                        parent.display()
                    )
                })?;
            }
            let mut options = OpenOptions::new();
            options.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(path).map_err(|error| {
                format!(
                    "Failed opening PBFT prepare-lock journal {}: {error}",
                    path.display()
                )
            })?;
            let mut record = serde_json::to_vec(&PrepareLockRecord {
                height,
                block_hash: block_hash.to_string(),
            })
            .map_err(|error| format!("Failed encoding PBFT prepare lock: {error}"))?;
            record.push(b'\n');
            file.write_all(&record).map_err(|error| {
                format!(
                    "Failed writing PBFT prepare-lock journal {}: {error}",
                    path.display()
                )
            })?;
            file.sync_data().map_err(|error| {
                format!(
                    "Failed syncing PBFT prepare-lock journal {}: {error}",
                    path.display()
                )
            })?;
        }
        locks.insert(height, block_hash.to_string());
        Ok(())
    }

    fn start_local_commit_if_prepared(&self, height: u64) -> Result<(), String> {
        if self.engine.lock().block_state(height) != Some(PbftBlockState::Prepared) {
            return Ok(());
        }
        if !self.local_commit_sent.lock().insert(height) {
            return Ok(());
        }
        self.send_local_vote(PbftPhase::Commit, height)
    }

    fn broadcast(&self, message: &PbftMessage) -> Result<(), String> {
        let payload = bincode::serde::encode_to_vec(message, bincode::config::standard())
            .map_err(|e| format!("PBFT message serialization failed: {e}"))?;
        if payload.len() > MAX_PBFT_PROPOSAL_BYTES {
            return Err(format!(
                "PBFT message is {} bytes; the safe frame budget is {} bytes",
                payload.len(),
                MAX_PBFT_PROPOSAL_BYTES
            ));
        }
        if let Some(p2p) = &self.p2p {
            p2p.broadcast_priority(MessageType::Custom(PBFT_MESSAGE_TYPE.to_string()), payload);
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
struct PrepareLockRecord {
    height: u64,
    block_hash: String,
}

#[derive(Serialize, Deserialize)]
struct PreparedProposalRecord {
    height: u64,
    block: Block,
}

fn persist_prepared_proposal(path: &Path, height: u64, block: &Block) -> Result<(), String> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).map_err(|error| {
            format!(
                "Failed creating prepared-proposal directory {}: {error}",
                parent.display()
            )
        })?;
    }
    let temp_path = path.with_extension("tmp");
    let record = serde_json::to_vec(&PreparedProposalRecord {
        height,
        block: block.clone(),
    })
    .map_err(|error| format!("Failed encoding prepared PBFT proposal: {error}"))?;
    let mut options = OpenOptions::new();
    options.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp_path).map_err(|error| {
        format!(
            "Failed opening prepared PBFT proposal {}: {error}",
            temp_path.display()
        )
    })?;
    file.write_all(&record).map_err(|error| {
        format!(
            "Failed writing prepared PBFT proposal {}: {error}",
            temp_path.display()
        )
    })?;
    file.sync_all().map_err(|error| {
        format!(
            "Failed syncing prepared PBFT proposal {}: {error}",
            temp_path.display()
        )
    })?;
    fs::rename(&temp_path, path).map_err(|error| {
        format!(
            "Failed installing prepared PBFT proposal {}: {error}",
            path.display()
        )
    })?;
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| {
                format!(
                    "Failed syncing prepared-proposal directory {}: {error}",
                    parent.display()
                )
            })?;
    }
    Ok(())
}

fn clear_proposal_state(engine: &mut PbftConsensusEngine, height: u64) {
    engine.finalized_blocks.remove(&height);
    engine.block_hashes.remove(&height);
    engine.prepare_votes.remove(&height);
    engine.commit_votes.remove(&height);
    engine.proposal_started_at.remove(&height);
}

/// State of a block in the PBFT pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PbftBlockState {
    /// Block has been proposed but not yet prepared
    Proposed,

    /// Both validator-count and stake quorums have prepared
    Prepared,

    /// Both validator-count and stake quorums have committed (finalized)
    Committed,
}

/// PBFT consensus engine.
///
/// SAFETY: Acts as a finality gadget only. Does NOT produce or order blocks.
/// Blocks must already be produced by PoS consensus before PBFT can finalize them.
///
/// # H-02 FIX: Real vote counting
///
/// The previous implementation "simulated" quorum by advancing the block state
/// on the very first prepare/commit call, regardless of how many validators
/// had actually voted:
///
/// ```rust,ignore
/// fn process_prepare(&mut self, block_height: u64, _preparer_id: &str) {
///     // "For now, we simulate deterministically"
///     // → instantly jumps to Prepared on the first call with ANY sender ID
/// }
/// ```
///
/// This means a single Byzantine validator could finalize any block by calling
/// `process_prepare` + `process_commit` once each, completely bypassing the
/// 2/3+1 quorum requirement that PBFT's Byzantine-fault tolerance depends on.
///
/// Vote accumulators are updated only after a registered validator's signature
/// verifies over the exact phase, block height, block hash, and validator ID.
pub struct PbftConsensusEngine {
    total_validators: usize,
    quorum_size: usize,
    validator_stakes: HashMap<String, u128>,
    total_stake: u128,
    stake_quorum: u128,
    finalized_blocks: HashMap<u64, PbftBlockState>,
    #[allow(dead_code)]
    current_view: u64,
    certified_view: u64,
    view_height: Option<u64>,

    /// Per-block prepare-vote accumulators, populated after signature checks.
    prepare_votes: HashMap<u64, HashSet<String>>,

    /// Per-block commit-vote accumulators, populated after signature checks.
    commit_votes: HashMap<u64, HashMap<String, Vec<u8>>>,
    finality_certificates: HashMap<u64, PbftFinalityCertificate>,

    /// The set of validator IDs that are currently registered.
    /// Only votes from known validators are counted.
    known_validators: HashSet<String>,
    validator_pubkeys: HashMap<String, Vec<u8>>,
    block_hashes: HashMap<u64, String>,
    proposal_started_at: HashMap<u64, Instant>,
}

impl PbftConsensusEngine {
    /// Create a new PBFT engine.
    ///
    /// `validator_ids` is the full validator set for the current epoch.
    /// The quorum is computed as `2/3 * len + 1` (BFT threshold).
    /// This ID-only constructor is retained for compatibility; votes and blocks
    /// cannot be authenticated until public keys are registered.
    pub fn new(validator_id: String, validator_ids: Vec<String>) -> Result<Self, ConsensusError> {
        let known_validators: HashSet<String> = validator_ids.into_iter().collect();
        if known_validators.is_empty() {
            return Err(ConsensusError::ProposalRejected {
                reason: "total_validators must be > 0".to_string(),
            });
        }
        if !known_validators.contains(&validator_id) {
            return Err(ConsensusError::ProposalRejected {
                reason: format!("Local validator '{validator_id}' is not registered"),
            });
        }
        let validator_stakes = known_validators.iter().map(|id| (id.clone(), 1)).collect();
        Ok(Self::from_validator_keys(
            known_validators,
            HashMap::new(),
            validator_stakes,
        )?)
    }

    /// Create a PBFT engine with SPHINCS+ public keys for every voting validator.
    pub fn new_with_validator_keys(
        validator_id: String,
        validator_keys: Vec<(String, Vec<u8>)>,
    ) -> Result<Self, ConsensusError> {
        let stakes = validator_keys
            .iter()
            .map(|(id, _)| (id.clone(), 1))
            .collect();
        Self::new_with_validator_keys_and_stakes(validator_id, validator_keys, stakes)
    }

    /// Create a PBFT engine with the active committee's validator keys and
    /// voting power. Both classical count and strict two-thirds stake quorums
    /// are required for prepare and commit.
    pub fn new_with_validator_keys_and_stakes(
        validator_id: String,
        validator_keys: Vec<(String, Vec<u8>)>,
        validator_stakes: Vec<(String, u128)>,
    ) -> Result<Self, ConsensusError> {
        if validator_keys.is_empty() {
            return Err(ConsensusError::ProposalRejected {
                reason: "total_validators must be > 0".to_string(),
            });
        }

        let mut public_keys = HashMap::with_capacity(validator_keys.len());
        for (id, key) in validator_keys {
            if id.is_empty() || key.len() != SPHINCS_PK_LEN {
                return Err(ConsensusError::ProposalRejected {
                    reason: format!("Invalid validator ID or SPHINCS+ public key for '{id}'"),
                });
            }
            sphincsshake256fsimple::PublicKey::from_bytes(&key).map_err(|e| {
                ConsensusError::ProposalRejected {
                    reason: format!("Invalid SPHINCS+ public key for '{id}': {e:?}"),
                }
            })?;
            if public_keys.insert(id.clone(), key).is_some() {
                return Err(ConsensusError::ProposalRejected {
                    reason: format!("Duplicate validator ID '{id}'"),
                });
            }
        }

        let known_validators = public_keys.keys().cloned().collect();
        if !public_keys.contains_key(&validator_id) {
            return Err(ConsensusError::ProposalRejected {
                reason: format!("Local validator '{validator_id}' has no registered public key"),
            });
        }
        let validator_stakes = Self::validated_stakes(&known_validators, validator_stakes)?;
        Ok(Self::from_validator_keys(
            known_validators,
            public_keys,
            validator_stakes,
        )?)
    }

    fn from_validator_keys(
        known_validators: HashSet<String>,
        validator_pubkeys: HashMap<String, Vec<u8>>,
        validator_stakes: HashMap<String, u128>,
    ) -> Result<Self, ConsensusError> {
        let total_validators = known_validators.len();
        let total_stake = validator_stakes
            .values()
            .try_fold(0u128, |total, stake| total.checked_add(*stake))
            .ok_or_else(|| ConsensusError::ProposalRejected {
                reason: "PBFT committee voting stake overflow".to_string(),
            })?;
        if total_stake == 0 {
            return Err(ConsensusError::ProposalRejected {
                reason: "PBFT committee voting stake must be positive".to_string(),
            });
        }
        Ok(Self {
            total_validators,
            quorum_size: (total_validators * 2) / 3 + 1,
            validator_stakes,
            total_stake,
            stake_quorum: minimum_stake_quorum(total_stake),
            finalized_blocks: HashMap::new(),
            current_view: 0,
            certified_view: 0,
            view_height: None,
            prepare_votes: HashMap::new(),
            commit_votes: HashMap::new(),
            finality_certificates: HashMap::new(),
            known_validators,
            validator_pubkeys,
            block_hashes: HashMap::new(),
            proposal_started_at: HashMap::new(),
        })
    }

    fn validated_stakes(
        known_validators: &HashSet<String>,
        stakes: Vec<(String, u128)>,
    ) -> Result<HashMap<String, u128>, ConsensusError> {
        let mut result = HashMap::with_capacity(stakes.len());
        for (validator_id, stake) in stakes {
            if stake == 0 || !known_validators.contains(&validator_id) {
                return Err(ConsensusError::ProposalRejected {
                    reason: format!("Invalid PBFT stake entry for validator '{validator_id}'"),
                });
            }
            if result.insert(validator_id.clone(), stake).is_some() {
                return Err(ConsensusError::ProposalRejected {
                    reason: format!("Duplicate PBFT stake entry for validator '{validator_id}'"),
                });
            }
        }
        if result.len() != known_validators.len() {
            return Err(ConsensusError::ProposalRejected {
                reason: "PBFT stakes must cover the complete active committee".to_string(),
            });
        }
        let total = result
            .values()
            .try_fold(0u128, |sum, stake| sum.checked_add(*stake));
        if total.is_none() {
            return Err(ConsensusError::ProposalRejected {
                reason: "PBFT committee voting stake overflow".to_string(),
            });
        }
        Ok(result)
    }

    fn has_stake_quorum<'a>(&self, voters: impl Iterator<Item = &'a String>) -> bool {
        voters
            .filter_map(|id| self.validator_stakes.get(id))
            .copied()
            .sum::<u128>()
            >= self.stake_quorum
    }

    /// Atomically replace the full voting committee with equal voting power.
    ///
    /// Production callers with stake-weighted validators must use
    /// `set_committee_with_stakes`.
    ///
    /// Build and validate the replacement before changing engine state so
    /// callers never observe a partially updated quorum or key registry.
    pub fn set_committee(
        &mut self,
        validator_keys: Vec<(String, Vec<u8>)>,
    ) -> Result<(), ConsensusError> {
        let stakes = validator_keys
            .iter()
            .map(|(id, _)| (id.clone(), 1))
            .collect();
        self.set_committee_with_stakes(validator_keys, stakes)
    }

    /// Atomically replace committee keys and their active voting-power snapshot.
    pub fn set_committee_with_stakes(
        &mut self,
        validator_keys: Vec<(String, Vec<u8>)>,
        validator_stakes: Vec<(String, u128)>,
    ) -> Result<(), ConsensusError> {
        if validator_keys.is_empty() {
            return Err(ConsensusError::ProposalRejected {
                reason: "committee must contain at least one validator".to_string(),
            });
        }

        let mut public_keys = HashMap::with_capacity(validator_keys.len());
        for (id, key) in validator_keys {
            if id.is_empty() || key.len() != SPHINCS_PK_LEN {
                return Err(ConsensusError::ProposalRejected {
                    reason: format!("Invalid validator ID or SPHINCS+ public key for '{id}'"),
                });
            }
            sphincsshake256fsimple::PublicKey::from_bytes(&key).map_err(|e| {
                ConsensusError::ProposalRejected {
                    reason: format!("Invalid SPHINCS+ public key for '{id}': {e:?}"),
                }
            })?;
            if public_keys.insert(id.clone(), key).is_some() {
                return Err(ConsensusError::ProposalRejected {
                    reason: format!("Duplicate validator ID '{id}'"),
                });
            }
        }

        let known_validators: HashSet<String> = public_keys.keys().cloned().collect();
        let validator_stakes = Self::validated_stakes(&known_validators, validator_stakes)?;
        let total_validators = known_validators.len();
        let total_stake = validator_stakes
            .values()
            .try_fold(0u128, |total, stake| total.checked_add(*stake))
            .ok_or_else(|| ConsensusError::ProposalRejected {
                reason: "PBFT committee voting stake overflow".to_string(),
            })?;
        let retained_voters: HashSet<String> = public_keys
            .iter()
            .filter_map(|(id, key)| {
                (self.validator_pubkeys.get(id) == Some(key)).then_some(id.clone())
            })
            .collect();
        for votes in self.prepare_votes.values_mut() {
            votes.retain(|id| retained_voters.contains(id));
        }
        for votes in self.commit_votes.values_mut() {
            votes.retain(|id, _| retained_voters.contains(id));
        }

        self.known_validators = known_validators;
        self.validator_pubkeys = public_keys;
        self.total_validators = total_validators;
        self.quorum_size = (total_validators * 2) / 3 + 1;
        self.validator_stakes = validator_stakes;
        self.total_stake = total_stake;
        self.stake_quorum = minimum_stake_quorum(total_stake);
        let quorum_size = self.quorum_size;
        let prepare_quorums: HashSet<u64> = self
            .prepare_votes
            .iter()
            .filter_map(|(height, votes)| {
                (votes.len() >= quorum_size && self.has_stake_quorum(votes.iter()))
                    .then_some(*height)
            })
            .collect();
        let commit_quorums: HashSet<u64> = self
            .commit_votes
            .iter()
            .filter_map(|(height, votes)| {
                (votes.len() >= quorum_size && self.has_stake_quorum(votes.keys()))
                    .then_some(*height)
            })
            .collect();

        let mut newly_committed = Vec::new();
        let mut rollback_prepared = Vec::new();
        for (height, state) in &mut self.finalized_blocks {
            if *state == PbftBlockState::Proposed && prepare_quorums.contains(height) {
                *state = PbftBlockState::Prepared;
            }
            if *state == PbftBlockState::Prepared && !prepare_quorums.contains(height) {
                *state = PbftBlockState::Proposed;
                rollback_prepared.push(*height);
                continue;
            }
            if *state == PbftBlockState::Prepared && commit_quorums.contains(height) {
                *state = PbftBlockState::Committed;
                newly_committed.push(*height);
            }
        }
        for height in newly_committed {
            self.prepare_votes.remove(&height);
            self.commit_votes.remove(&height);
        }
        for height in rollback_prepared {
            self.commit_votes.remove(&height);
        }
        Ok(())
    }

    /// Register an ID-only validator (e.g. after an epoch rotation).
    ///
    /// This updates the quorum set, but the validator cannot vote until its
    /// public key is registered with `add_validator_with_public_key`.
    pub fn add_validator(&mut self, validator_id: String) -> Result<(), ConsensusError> {
        if !self.known_validators.contains(&validator_id) {
            let total_stake = self.total_stake.checked_add(1).ok_or_else(|| {
                ConsensusError::ProposalRejected {
                    reason: "PBFT committee voting stake overflow".to_string(),
                }
            })?;
            self.known_validators.insert(validator_id.clone());
            self.validator_stakes.insert(validator_id, 1);
            self.total_stake = total_stake;
            self.stake_quorum = minimum_stake_quorum(total_stake);
        }
        self.total_validators = self.known_validators.len();
        self.quorum_size = (self.total_validators * 2) / 3 + 1;
        Ok(())
    }

    /// Register a validator with the public key required to authenticate votes.
    pub fn add_validator_with_public_key(
        &mut self,
        validator_id: String,
        public_key: Vec<u8>,
    ) -> Result<(), ConsensusError> {
        if validator_id.is_empty() || public_key.len() != SPHINCS_PK_LEN {
            return Err(ConsensusError::ProposalRejected {
                reason: "Invalid validator ID or SPHINCS+ public key".to_string(),
            });
        }
        sphincsshake256fsimple::PublicKey::from_bytes(&public_key).map_err(|e| {
            ConsensusError::ProposalRejected {
                reason: format!("Invalid SPHINCS+ public key: {e:?}"),
            }
        })?;
        if !self.known_validators.contains(&validator_id) {
            self.total_stake = self.total_stake.checked_add(1).ok_or_else(|| {
                ConsensusError::ProposalRejected {
                    reason: "PBFT committee voting stake overflow".to_string(),
                }
            })?;
            self.validator_stakes.insert(validator_id.clone(), 1);
            self.stake_quorum = minimum_stake_quorum(self.total_stake);
        }
        self.known_validators.insert(validator_id.clone());
        self.validator_pubkeys
            .insert(validator_id.clone(), public_key);
        self.total_validators = self.known_validators.len();
        self.quorum_size = (self.total_validators * 2) / 3 + 1;
        Ok(())
    }

    /// Remove a validator (e.g. after slashing or exit).
    pub fn remove_validator(&mut self, validator_id: &str) {
        self.known_validators.remove(validator_id);
        self.validator_pubkeys.remove(validator_id);
        self.validator_stakes.remove(validator_id);
        for votes in self.prepare_votes.values_mut() {
            votes.remove(validator_id);
        }
        for votes in self.commit_votes.values_mut() {
            votes.remove(validator_id);
        }
        self.total_stake = self.validator_stakes.values().copied().sum();
        self.stake_quorum = minimum_stake_quorum(self.total_stake);
        self.total_validators = self.known_validators.len();
        self.quorum_size = if self.total_validators > 0 {
            (self.total_validators * 2) / 3 + 1
        } else {
            1
        };
    }

    /// Process a pre-prepare message (block proposal from the leader).
    ///
    /// SAFETY: Block must already be produced by PoS. PBFT only finalizes.
    #[allow(dead_code)]
    fn pre_prepare(&mut self, block_height: u64, block: &Block) -> Result<(), ConsensusError> {
        if block.index != block_height {
            return Err(ConsensusError::ProposalRejected {
                reason: format!(
                    "Pre-prepare height {} does not match block height {}",
                    block_height, block.index
                ),
            });
        }
        self.verify_registered_block_signature(block)?;
        if self.finalized_blocks.contains_key(&block_height) {
            return Err(ConsensusError::ProposalRejected {
                reason: format!("Block {} already in finalization pipeline", block_height),
            });
        }

        self.finalized_blocks
            .insert(block_height, PbftBlockState::Proposed);
        self.block_hashes.insert(block_height, block.compute_hash());
        self.proposal_started_at
            .insert(block_height, Instant::now());
        self.prepare_votes.entry(block_height).or_default();
        self.commit_votes.entry(block_height).or_default();

        info!(
            "PBFT: Pre-prepare block {} view={} quorum_needed={}",
            block_height, self.current_view, self.quorum_size
        );
        Ok(())
    }

    fn verify_registered_block_signature(&self, block: &Block) -> Result<(), ConsensusError> {
        if block.validator_signature.len() != SPHINCS_PK_LEN + SPHINCS_SIG_LEN {
            return Err(ConsensusError::InvalidSignature {
                validator_id: "unknown".to_string(),
            });
        }
        let stored_public_key = &block.validator_signature[..SPHINCS_PK_LEN];
        let (validator_id, public_key) = self
            .validator_pubkeys
            .iter()
            .find(|(_, key)| key.as_slice() == stored_public_key)
            .ok_or_else(|| ConsensusError::InvalidSignature {
                validator_id: "unregistered".to_string(),
            })?;
        if !block
            .verify_signature(public_key)
            .map_err(|_| ConsensusError::InvalidSignature {
                validator_id: validator_id.clone(),
            })?
        {
            return Err(ConsensusError::InvalidSignature {
                validator_id: validator_id.clone(),
            });
        }
        Ok(())
    }

    /// Process a prepare vote from `preparer_id` after verifying its SPHINCS+
    /// signature over the canonical vote payload.
    #[allow(dead_code)]
    fn process_prepare(
        &mut self,
        block_height: u64,
        preparer_id: &str,
        signature: &[u8],
    ) -> Result<(), ConsensusError> {
        // Only count votes from registered validators
        if !self.known_validators.contains(preparer_id) {
            warn!(
                "PBFT: Ignoring prepare vote from unknown validator {}",
                preparer_id
            );
            return Ok(());
        }
        self.verify_vote(PbftPhase::Prepare, block_height, preparer_id, signature)?;

        // Only accept votes for blocks in Proposed state
        if self.finalized_blocks.get(&block_height) != Some(&PbftBlockState::Proposed) {
            return Ok(()); // ignore out-of-order or duplicate messages
        }

        let votes = self.prepare_votes.entry(block_height).or_default();
        votes.insert(preparer_id.to_string());

        let count = votes.len();
        log::debug!(
            "PBFT: Block {} prepare votes: {}/{}",
            block_height,
            count,
            self.quorum_size
        );

        let signed_stake: u128 = votes
            .iter()
            .filter_map(|id| self.validator_stakes.get(id))
            .copied()
            .sum();
        if count >= self.quorum_size && signed_stake >= self.stake_quorum {
            self.finalized_blocks
                .insert(block_height, PbftBlockState::Prepared);
            info!(
                "PBFT: Block {} reached PREPARED state ({} votes, count quorum={}, stake={}/{})",
                block_height, count, self.quorum_size, signed_stake, self.total_stake
            );
        }

        Ok(())
    }

    /// Process a commit vote from `committer_id` after verifying its SPHINCS+
    /// signature over the canonical vote payload.
    #[allow(dead_code)]
    fn process_commit(
        &mut self,
        block_height: u64,
        committer_id: &str,
        signature: &[u8],
    ) -> Result<(), ConsensusError> {
        if !self.known_validators.contains(committer_id) {
            warn!(
                "PBFT: Ignoring commit vote from unknown validator {}",
                committer_id
            );
            return Ok(());
        }
        self.verify_vote(PbftPhase::Commit, block_height, committer_id, signature)?;

        // Only count commits for blocks that have reached Prepared
        if self.finalized_blocks.get(&block_height) != Some(&PbftBlockState::Prepared) {
            return Ok(());
        }

        let votes = self.commit_votes.entry(block_height).or_default();
        votes.insert(committer_id.to_string(), signature.to_vec());

        let count = votes.len();
        log::debug!(
            "PBFT: Block {} commit votes: {}/{}",
            block_height,
            count,
            self.quorum_size
        );

        let signed_stake: u128 = votes
            .keys()
            .filter_map(|id| self.validator_stakes.get(id))
            .copied()
            .sum();
        if count >= self.quorum_size && signed_stake >= self.stake_quorum {
            let certificate = PbftFinalityCertificate {
                block_height,
                block_hash: self
                    .block_hashes
                    .get(&block_height)
                    .cloned()
                    .ok_or_else(|| ConsensusError::ProposalRejected {
                        reason: format!("Missing block hash for PBFT height {block_height}"),
                    })?,
                committee_hash: pbft_committee_hash(
                    &self
                        .validator_pubkeys
                        .iter()
                        .map(|(id, key)| (id.clone(), key.clone()))
                        .collect::<Vec<_>>(),
                )
                .map_err(|reason| ConsensusError::ProposalRejected { reason })?,
                commit_signatures: votes
                    .iter()
                    .map(|(validator_id, signature)| PbftCommitSignature {
                        validator_id: validator_id.clone(),
                        signature: signature.clone(),
                    })
                    .collect(),
            };
            self.finality_certificates.insert(block_height, certificate);
            self.finalized_blocks
                .insert(block_height, PbftBlockState::Committed);
            // Free vote accumulator memory once committed
            self.prepare_votes.remove(&block_height);
            self.commit_votes.remove(&block_height);
            self.proposal_started_at.remove(&block_height);
            info!(
                "PBFT: Block {} COMMITTED and finalized ({} votes, count quorum={}, stake={}/{})",
                block_height, count, self.quorum_size, signed_stake, self.total_stake
            );
        }

        Ok(())
    }

    fn verify_vote(
        &self,
        phase: PbftPhase,
        block_height: u64,
        validator_id: &str,
        signature: &[u8],
    ) -> Result<(), ConsensusError> {
        let block_hash = self.block_hashes.get(&block_height).ok_or_else(|| {
            ConsensusError::ProposalRejected {
                reason: format!("No pre-prepare block hash for height {block_height}"),
            }
        })?;
        self.verify_vote_for_hash(phase, block_height, block_hash, validator_id, signature)
    }

    fn verify_vote_for_hash(
        &self,
        phase: PbftPhase,
        block_height: u64,
        block_hash: &str,
        validator_id: &str,
        signature: &[u8],
    ) -> Result<(), ConsensusError> {
        let public_key = self.validator_pubkeys.get(validator_id).ok_or_else(|| {
            ConsensusError::InvalidSignature {
                validator_id: validator_id.to_string(),
            }
        })?;
        if signature.len() != SPHINCS_SIG_LEN {
            return Err(ConsensusError::InvalidSignature {
                validator_id: validator_id.to_string(),
            });
        }
        let message = pbft_vote_message(phase, block_height, block_hash, validator_id);
        verify_pbft_signature(public_key, &message, signature, validator_id).map_err(|_| {
            ConsensusError::InvalidSignature {
                validator_id: validator_id.to_string(),
            }
        })
    }

    /// Returns how many distinct prepare votes have been received for `block_height`.
    pub fn prepare_vote_count(&self, block_height: u64) -> usize {
        self.prepare_votes.get(&block_height).map_or(0, |v| v.len())
    }

    /// Returns how many distinct commit votes have been received for `block_height`.
    pub fn commit_vote_count(&self, block_height: u64) -> usize {
        self.commit_votes.get(&block_height).map_or(0, HashMap::len)
    }

    /// Check if a block is finalized in PBFT.
    pub fn is_finalized(&self, block_height: u64) -> bool {
        self.finalized_blocks.get(&block_height) == Some(&PbftBlockState::Committed)
    }

    /// Check the current PBFT state of a block.
    pub fn block_state(&self, block_height: u64) -> Option<PbftBlockState> {
        self.finalized_blocks.get(&block_height).copied()
    }
}

impl ConsensusEngine for PbftConsensusEngine {
    fn verify_block(
        &self,
        block: &Block,
        epoch_state: &EpochState,
        _blockchain_state: &BlockchainState,
    ) -> Result<(), ConsensusError> {
        // SAFETY: Verify consensus mode is PBFT
        if block.consensus_mode != ConsensusMode::PbftFastFinality {
            return Err(ConsensusError::ConsensusModeMismatch {
                expected: "PBFT_FINALITY".to_string(),
                got: format!("{:?}", block.consensus_mode),
                epoch: epoch_state.epoch_id,
            });
        }

        // SAFETY: Verify block height is within epoch
        if !epoch_state.contains_height(block.index) {
            return Err(ConsensusError::ProposalRejected {
                reason: format!(
                    "Block height {} outside epoch bounds [{}, {}]",
                    block.index, epoch_state.start_height, epoch_state.end_height
                ),
            });
        }

        self.verify_registered_block_signature(block)?;

        info!(
            "PBFT verification passed for block {} in epoch {}",
            block.index, epoch_state.epoch_id
        );

        Ok(())
    }

    fn propose_block(
        &self,
        _height: u64,
        _previous_hash: String,
        _transactions: Vec<Transaction>,
        _epoch_state: &EpochState,
        _blockchain_state: &BlockchainState,
    ) -> Result<Block, ConsensusError> {
        Err(ConsensusError::ProposalRejected {
            reason: "PBFT is a finality gadget and cannot propose blocks".to_string(),
        })
    }

    fn consensus_mode(&self) -> crate::epoch::ConsensusMode {
        crate::epoch::ConsensusMode::PbftFastFinality
    }

    fn health_status(&self) -> f64 {
        // Health = number of finalized blocks / total blocks proposed
        if self.finalized_blocks.is_empty() {
            return 1.0; // No blocks yet, healthy
        }

        let finalized = self
            .finalized_blocks
            .values()
            .filter(|&&state| state == PbftBlockState::Committed)
            .count();

        finalized as f64 / self.finalized_blocks.len() as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::epoch::{ConsensusMode as EpochConsensusMode, EpochState};
    use bleep_core::blockchain::BlockchainState;

    fn validators(ids: &[&str]) -> Vec<String> {
        ids.iter().map(|s| s.to_string()).collect()
    }

    fn engine_with_keys(ids: &[&str]) -> (PbftConsensusEngine, HashMap<String, Vec<u8>>) {
        let mut keys = Vec::new();
        let mut secret_keys = HashMap::new();
        for id in ids {
            let (public_key, secret_key) = sphincsshake256fsimple::keypair();
            keys.push(((*id).to_string(), public_key.as_bytes().to_vec()));
            secret_keys.insert((*id).to_string(), secret_key.as_bytes().to_vec());
        }
        (
            PbftConsensusEngine::new_with_validator_keys("v1".to_string(), keys).unwrap(),
            secret_keys,
        )
    }

    fn signed_vote(
        engine: &PbftConsensusEngine,
        secret_keys: &HashMap<String, Vec<u8>>,
        phase: PbftPhase,
        height: u64,
        validator_id: &str,
    ) -> Vec<u8> {
        let block_hash = engine.block_hashes.get(&height).unwrap();
        let message = pbft_vote_message(phase, height, block_hash, validator_id);
        let secret_key =
            sphincsshake256fsimple::SecretKey::from_bytes(secret_keys.get(validator_id).unwrap())
                .unwrap();
        sphincsshake256fsimple::detached_sign(&message, &secret_key)
            .as_bytes()
            .to_vec()
    }

    fn signed_view_change(
        secret_keys: &HashMap<String, Vec<u8>>,
        height: u64,
        round: u64,
        committee: &[String],
        validator_id: &str,
        prepared_proposal: Option<&Block>,
    ) -> Vec<u8> {
        let prepared_hash = prepared_proposal.map(|block| block.compute_hash());
        let payload =
            view_change_signature_payload(height, round, committee, prepared_hash.as_deref());
        let secret_key =
            sphincsshake256fsimple::SecretKey::from_bytes(secret_keys.get(validator_id).unwrap())
                .unwrap();
        sphincsshake256fsimple::detached_sign(&payload, &secret_key)
            .as_bytes()
            .to_vec()
    }

    fn signed_block(
        engine: &PbftConsensusEngine,
        secret_keys: &HashMap<String, Vec<u8>>,
        height: u64,
        previous_hash: &str,
    ) -> Block {
        let public_key = engine.validator_pubkeys.get("v1").unwrap();
        let mut block = Block::with_consensus_and_sharding(
            height,
            vec![],
            previous_hash.to_string(),
            0,
            ConsensusMode::PosNormal,
            1,
            String::new(),
            0,
            String::new(),
        );
        block
            .sign_block_with_pk(secret_keys.get("v1").unwrap(), public_key)
            .unwrap();
        block
    }

    #[test]
    fn maximum_transaction_count_proposal_fits_safe_frame_budget() {
        let (engine, secret_keys) = engine_with_keys(&["v1"]);
        let mut block = signed_block(&engine, &secret_keys, 1, "genesis");
        block.transactions = (0..crate::block_producer::MAX_TXS_PER_BLOCK)
            .map(|index| Transaction {
                version: 2,
                chain_id: "BLEEP-Test".into(),
                sender: format!("sender-{index}"),
                receiver: format!("receiver-{index}"),
                amount: 1,
                fee: 1,
                timestamp: 1,
                nonce: 0,
                signature: vec![u8::MAX; SPHINCS_PK_LEN + SPHINCS_SIG_LEN],
            })
            .collect();
        let transaction_count = block.transactions.len();
        let proposal = PbftMessage::Proposal {
            block,
            view: 0,
            view_change_certificate: None,
        };
        let encoded =
            bincode::serde::encode_to_vec(&proposal, bincode::config::standard()).unwrap();
        let legacy_json = serde_json::to_vec(&proposal).unwrap();

        assert!(encoded.len() <= MAX_PBFT_PROPOSAL_BYTES);
        assert!(encoded.len() < transaction_count * (SPHINCS_PK_LEN + SPHINCS_SIG_LEN) * 2);
        assert!(legacy_json.len() > bleep_p2p::message_protocol::MAX_FRAME_BYTES);
    }

    #[test]
    fn committee_tracks_validator_set_changes() {
        let mut validator_keys = HashMap::new();
        let mut secret_keys = HashMap::new();
        for id in ["v1", "v2", "v3", "v4"] {
            let (public_key, secret_key) = sphincsshake256fsimple::keypair();
            validator_keys.insert(id, public_key.as_bytes().to_vec());
            secret_keys.insert(id, secret_key.as_bytes().to_vec());
        }

        let pk1 = validator_keys["v1"].clone();
        let pk2 = validator_keys["v2"].clone();
        let pk3 = validator_keys["v3"].clone();
        let pk4 = validator_keys["v4"].clone();
        let keys3 = vec![
            ("v1".into(), pk1.clone()),
            ("v2".into(), pk2.clone()),
            ("v3".into(), pk3.clone()),
        ];
        let finality = LivePbftFinality::new(
            "v1".into(),
            keys3.clone(),
            secret_keys["v1"].clone(),
            pk1.clone(),
            None,
        )
        .unwrap();
        assert!(finality.matches_committee(&keys3));
        let duplicate_keys = vec![keys3[0].clone(), keys3[0].clone(), keys3[1].clone()];
        let duplicate_stakes = vec![("v1".into(), 1), ("v1".into(), 1), ("v2".into(), 1)];
        assert!(!finality.matches_committee(&duplicate_keys));
        assert!(!finality.matches_committee_with_stakes(&duplicate_keys, &duplicate_stakes));

        let keys2 = vec![("v1".into(), pk1.clone()), ("v2".into(), pk2.clone())];
        assert!(!finality.matches_committee(&keys2));
        finality.sync_committee(keys2.clone()).unwrap();
        assert!(finality.matches_committee(&keys2));
        assert_eq!(finality.validator_count(), 2);
        assert_eq!(finality.engine.lock().quorum_size, 2);

        let keys4 = vec![
            ("v1".into(), pk1),
            ("v2".into(), pk2),
            ("v3".into(), pk3),
            ("v4".into(), pk4),
        ];
        finality.sync_committee(keys4.clone()).unwrap();
        assert!(finality.matches_committee(&keys4));
        assert_eq!(finality.validator_count(), 4);
        assert_eq!(finality.engine.lock().quorum_size, 3);

        assert!(finality.sync_committee(Vec::new()).is_err());
        assert!(finality.matches_committee(&keys4));
    }

    fn process_all_votes(engine: &mut PbftConsensusEngine, secret_keys: &HashMap<String, Vec<u8>>) {
        for id in ["v1", "v2", "v3"] {
            let signature = signed_vote(engine, secret_keys, PbftPhase::Prepare, 100, id);
            engine.process_prepare(100, id, &signature).unwrap();
        }
        for id in ["v1", "v2", "v3"] {
            let signature = signed_vote(engine, secret_keys, PbftPhase::Commit, 100, id);
            engine.process_commit(100, id, &signature).unwrap();
        }
    }

    #[test]
    fn live_pbft_requires_authenticated_prepare_and_commit_quorums() {
        let (engine, secret_keys) = engine_with_keys(&["v1", "v2", "v3"]);
        let validator_keys = engine
            .validator_pubkeys
            .iter()
            .map(|(id, key)| (id.clone(), key.clone()))
            .collect::<Vec<_>>();
        let finality = LivePbftFinality::new(
            "v1".to_string(),
            validator_keys.clone(),
            secret_keys["v1"].clone(),
            engine.validator_pubkeys["v1"].clone(),
            None,
        )
        .unwrap();
        let block = signed_block(&engine, &secret_keys, 600, "h599");
        let block_hash = block.compute_hash();
        let validator_id = "v2";
        let message = pbft_vote_message(PbftPhase::Prepare, 600, &block_hash, validator_id);
        let secret_key =
            sphincsshake256fsimple::SecretKey::from_bytes(&secret_keys[validator_id]).unwrap();
        let signature = sphincsshake256fsimple::detached_sign(&message, &secret_key)
            .as_bytes()
            .to_vec();
        finality
            .receive_vote(
                PbftPhase::Prepare,
                600,
                &block_hash,
                validator_id,
                &signature,
            )
            .unwrap();

        finality.propose(&block).unwrap();
        assert!(!finality.is_finalized(600, &block_hash));

        assert_eq!(
            finality.engine.lock().block_state(600),
            Some(PbftBlockState::Proposed)
        );

        for validator_id in ["v2", "v3"] {
            let message = pbft_vote_message(PbftPhase::Commit, 600, &block_hash, validator_id);
            let secret_key =
                sphincsshake256fsimple::SecretKey::from_bytes(&secret_keys[validator_id]).unwrap();
            let signature = sphincsshake256fsimple::detached_sign(&message, &secret_key)
                .as_bytes()
                .to_vec();
            finality
                .receive_vote(
                    PbftPhase::Commit,
                    600,
                    &block_hash,
                    validator_id,
                    &signature,
                )
                .unwrap();
        }

        assert!(!finality.is_finalized(600, &block_hash));
        let validator_id = "v3";
        let message = pbft_vote_message(PbftPhase::Prepare, 600, &block_hash, validator_id);
        let secret_key =
            sphincsshake256fsimple::SecretKey::from_bytes(&secret_keys[validator_id]).unwrap();
        let signature = sphincsshake256fsimple::detached_sign(&message, &secret_key)
            .as_bytes()
            .to_vec();
        finality
            .receive_vote(
                PbftPhase::Prepare,
                600,
                &block_hash,
                validator_id,
                &signature,
            )
            .unwrap();

        assert!(finality.is_finalized(600, &block_hash));
        let certificate = finality
            .finality_certificate(600, &block_hash)
            .expect("finalized block certificate");
        certificate.verify(&block, &validator_keys).unwrap();
        let mut incomplete_certificate = certificate.clone();
        incomplete_certificate.commit_signatures.pop();
        assert!(incomplete_certificate
            .verify(&block, &validator_keys)
            .is_err());
        let mut duplicate_signer_certificate = certificate.clone();
        duplicate_signer_certificate.commit_signatures[1] =
            duplicate_signer_certificate.commit_signatures[0].clone();
        assert!(duplicate_signer_certificate
            .verify(&block, &validator_keys)
            .is_err());

        let recovered = LivePbftFinality::new(
            "v1".to_string(),
            validator_keys.clone(),
            secret_keys["v1"].clone(),
            engine.validator_pubkeys["v1"].clone(),
            None,
        )
        .unwrap();
        recovered
            .accept_finality_certificate(&block, certificate, &validator_keys)
            .unwrap();
        assert!(recovered.is_finalized(600, &block_hash));
    }

    #[test]
    fn live_pbft_requires_both_validator_count_and_stake_quorums() {
        let (mut engine, secret_keys) = engine_with_keys(&["v1", "v2", "v3", "v4"]);
        let validator_keys: Vec<_> = engine
            .validator_pubkeys
            .iter()
            .map(|(id, key)| (id.clone(), key.clone()))
            .collect();
        let validator_stakes = vec![
            ("v1".to_string(), 70),
            ("v2".to_string(), 10),
            ("v3".to_string(), 10),
            ("v4".to_string(), 10),
        ];
        engine
            .set_committee_with_stakes(validator_keys.clone(), validator_stakes.clone())
            .unwrap();
        let block = signed_block(&engine, &secret_keys, 801, "h800");
        engine.pre_prepare(801, &block).unwrap();

        for id in ["v2", "v3", "v4"] {
            let signature = signed_vote(&engine, &secret_keys, PbftPhase::Prepare, 801, id);
            engine.process_prepare(801, id, &signature).unwrap();
        }
        assert_eq!(engine.prepare_vote_count(801), 3);
        assert_eq!(engine.block_state(801), Some(PbftBlockState::Proposed));
        let count_only_certificate = PbftFinalityCertificate {
            block_height: 801,
            block_hash: block.compute_hash(),
            committee_hash: pbft_committee_hash(&validator_keys).unwrap(),
            commit_signatures: ["v2", "v3", "v4"]
                .into_iter()
                .map(|id| PbftCommitSignature {
                    validator_id: id.to_string(),
                    signature: signed_vote(&engine, &secret_keys, PbftPhase::Commit, 801, id),
                })
                .collect(),
        };
        count_only_certificate
            .verify(&block, &validator_keys)
            .unwrap();
        assert!(count_only_certificate
            .verify_weighted(&block, &validator_keys, &validator_stakes)
            .is_err());

        let signature = signed_vote(&engine, &secret_keys, PbftPhase::Prepare, 801, "v1");
        engine.process_prepare(801, "v1", &signature).unwrap();
        assert_eq!(engine.block_state(801), Some(PbftBlockState::Prepared));

        for id in ["v2", "v3", "v4"] {
            let signature = signed_vote(&engine, &secret_keys, PbftPhase::Commit, 801, id);
            engine.process_commit(801, id, &signature).unwrap();
        }
        assert_eq!(engine.block_state(801), Some(PbftBlockState::Prepared));

        let signature = signed_vote(&engine, &secret_keys, PbftPhase::Commit, 801, "v1");
        engine.process_commit(801, "v1", &signature).unwrap();
        assert_eq!(engine.block_state(801), Some(PbftBlockState::Committed));
        engine
            .finality_certificates
            .get(&801)
            .unwrap()
            .verify_weighted(&block, &validator_keys, &validator_stakes)
            .unwrap();
    }

    #[test]
    fn stake_quorum_math_handles_large_totals_without_overflow() {
        assert_eq!(minimum_stake_quorum(3), 3);
        assert_eq!(minimum_stake_quorum(100), 67);
        assert_eq!(minimum_stake_quorum(u128::MAX), (u128::MAX / 3) * 2 + 1);
    }

    #[tokio::test]
    async fn locally_prepared_proposal_cannot_be_replaced_at_same_height() {
        let (engine, secret_keys) = engine_with_keys(&["v1", "v2", "v3"]);
        let validator_keys: Vec<_> = engine
            .validator_pubkeys
            .iter()
            .map(|(id, key)| (id.clone(), key.clone()))
            .collect();
        let finality = LivePbftFinality::new(
            "v1".into(),
            validator_keys.clone(),
            secret_keys["v1"].clone(),
            engine.validator_pubkeys["v1"].clone(),
            None,
        )
        .unwrap();

        let mut rejected = signed_block(&engine, &secret_keys, 1, "genesis");
        rejected.timestamp = 1;
        rejected
            .sign_block_with_pk(&secret_keys["v1"], &engine.validator_pubkeys["v1"])
            .unwrap();
        finality.receive_proposal(&rejected).unwrap();
        assert_eq!(
            finality.engine.lock().block_state(1),
            Some(PbftBlockState::Proposed)
        );
        assert!(finality.abandon_proposal(1).is_err());
        assert!(finality.local_prepare_sent.lock().contains(&1));

        let mut replacement = signed_block(&engine, &secret_keys, 1, "genesis");
        replacement.timestamp = 2;
        replacement
            .sign_block_with_pk(&secret_keys["v1"], &engine.validator_pubkeys["v1"])
            .unwrap();
        let replacement_hash = replacement.compute_hash();
        assert!(finality.propose(&replacement).is_err());
        assert_eq!(
            finality.engine.lock().block_hashes.get(&1),
            Some(&rejected.compute_hash())
        );

        finality.receive_proposal(&rejected).unwrap();
        assert_eq!(
            finality.engine.lock().block_hashes.get(&1),
            Some(&rejected.compute_hash())
        );
        assert_ne!(replacement_hash, rejected.compute_hash());
    }

    #[tokio::test]
    async fn prepared_proposal_is_detected_without_rebroadcasting() {
        let (engine, secret_keys) = engine_with_keys(&["v1", "v2", "v3"]);
        let validator_keys = engine
            .validator_pubkeys
            .iter()
            .map(|(id, key)| (id.clone(), key.clone()))
            .collect();
        let finality = LivePbftFinality::new(
            "v1".into(),
            validator_keys,
            secret_keys["v1"].clone(),
            engine.validator_pubkeys["v1"].clone(),
            None,
        )
        .unwrap();
        let block = signed_block(&engine, &secret_keys, 1, "genesis");
        let block_hash = block.compute_hash();

        assert!(!finality.is_prepared(1, &block_hash));
        finality.receive_proposal(&block).unwrap();
        for validator_id in ["v2", "v3"] {
            let signature = {
                let engine = finality.engine.lock();
                signed_vote(&engine, &secret_keys, PbftPhase::Prepare, 1, validator_id)
            };
            finality
                .receive_vote(PbftPhase::Prepare, 1, &block_hash, validator_id, &signature)
                .unwrap();
        }

        assert!(finality.is_prepared(1, &block_hash));
        assert!(!finality.is_prepared(1, "different-block"));
    }

    #[tokio::test]
    async fn locally_prepared_proposal_remains_locked_after_view_timeout() {
        let (engine, secret_keys) = engine_with_keys(&["v1", "v2", "v3"]);
        let validator_keys: Vec<_> = engine
            .validator_pubkeys
            .iter()
            .map(|(id, key)| (id.clone(), key.clone()))
            .collect();
        let finality = LivePbftFinality::new(
            "v1".into(),
            validator_keys,
            secret_keys["v1"].clone(),
            engine.validator_pubkeys["v1"].clone(),
            None,
        )
        .unwrap();

        let stalled = signed_block(&engine, &secret_keys, 1, "genesis");
        finality.receive_proposal(&stalled).unwrap();
        tokio::time::sleep(PBFT_VIEW_TIMEOUT + Duration::from_millis(100)).await;
        assert_eq!(
            finality.engine.lock().block_state(1),
            Some(PbftBlockState::Proposed)
        );
        assert!(finality.local_prepare_sent.lock().contains(&1));

        let stalled_hash = stalled.compute_hash();
        finality.propose(&stalled).unwrap();
        assert_eq!(
            finality.engine.lock().block_hashes.get(&1),
            Some(&stalled_hash)
        );
        assert!(finality.abandon_proposal(1).is_err());

        let mut replacement = signed_block(&engine, &secret_keys, 1, "genesis");
        replacement.timestamp = replacement.timestamp.saturating_add(1);
        replacement
            .sign_block_with_pk(&secret_keys["v1"], &engine.validator_pubkeys["v1"])
            .unwrap();
        assert!(finality.receive_proposal(&replacement).is_err());
        assert_eq!(
            finality.engine.lock().block_hashes.get(&1),
            Some(&stalled_hash)
        );
    }

    #[test]
    fn prepare_lock_journal_prevents_conflicting_vote_after_restart() {
        let (engine, secret_keys) = engine_with_keys(&["v1", "v2", "v3"]);
        let validator_keys: Vec<_> = engine
            .validator_pubkeys
            .iter()
            .map(|(id, key)| (id.clone(), key.clone()))
            .collect();
        let journal = std::env::temp_dir().join(format!(
            "bleep-pbft-lock-{}-{}.jsonl",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        let proposal_path = journal.with_extension("proposal.json");
        let make_finality = || {
            LivePbftFinality::new(
                "v1".into(),
                validator_keys.clone(),
                secret_keys["v1"].clone(),
                engine.validator_pubkeys["v1"].clone(),
                None,
            )
            .unwrap()
        };
        let finality = make_finality();
        finality.configure_prepare_lock_journal(&journal).unwrap();
        let proposal = signed_block(&engine, &secret_keys, 1, "genesis");
        finality.receive_proposal(&proposal).unwrap();

        let recovered = make_finality();
        recovered.configure_prepare_lock_journal(&journal).unwrap();
        assert_eq!(
            recovered
                .prepared_proposal(1)
                .map(|block| block.compute_hash()),
            Some(proposal.compute_hash())
        );
        let mut conflicting = signed_block(&engine, &secret_keys, 1, "genesis");
        conflicting.timestamp = conflicting.timestamp.saturating_add(1);
        conflicting
            .sign_block_with_pk(&secret_keys["v1"], &engine.validator_pubkeys["v1"])
            .unwrap();
        assert!(recovered.receive_proposal(&conflicting).is_err());
        assert!(recovered.receive_proposal(&proposal).is_ok());
        recovered
            .broadcast_view_change(1, 1, vec!["v1".into(), "v2".into(), "v3".into()])
            .unwrap();
        let recovered_claim = recovered.view_change_votes.lock()[&(1, 1)]["v1"]
            .prepared_block_hash
            .clone();
        assert_eq!(recovered_claim, Some(proposal.compute_hash()));

        std::fs::remove_file(journal).unwrap();
        std::fs::remove_file(proposal_path).unwrap();
    }

    #[test]
    fn test_pbft_engine_creation() {
        let engine = PbftConsensusEngine::new(
            "validator1".to_string(),
            validators(&["validator1", "v2", "v3"]),
        )
        .unwrap();
        assert_eq!(engine.total_validators, 3);
        assert_eq!(engine.quorum_size, 3); // 2/3 + 1 of 3 = 3
    }

    #[test]
    fn view_change_never_creates_finality_certificate() {
        let engine = PbftConsensusEngine::new(
            "v1".to_string(),
            vec!["v1".into(), "v2".into(), "v3".into()],
        )
        .unwrap();
        assert_eq!(engine.current_view, 0);
        assert_eq!(engine.certified_view, 0);
        assert!(engine.finality_certificates.is_empty());
    }

    #[test]
    fn view_change_requires_authenticated_count_and_stake_quorums() {
        let (engine, secret_keys) = engine_with_keys(&["v1", "v2", "v3", "v4"]);
        let validator_keys: Vec<_> = engine
            .validator_pubkeys
            .iter()
            .map(|(id, key)| (id.clone(), key.clone()))
            .collect();
        let finality = LivePbftFinality::new(
            "v1".into(),
            validator_keys.clone(),
            secret_keys["v1"].clone(),
            engine.validator_pubkeys["v1"].clone(),
            None,
        )
        .unwrap();
        let committee = vec!["v1", "v2", "v3", "v4"]
            .into_iter()
            .map(str::to_string)
            .collect::<Vec<_>>();

        assert!(finality
            .broadcast_view_change(7, 1, committee.clone())
            .is_ok());
        let v2_signature = signed_view_change(&secret_keys, 7, 1, &committee, "v2", None);
        assert!(!finality
            .receive_view_change(7, 1, "v2", &committee, None, &v2_signature)
            .unwrap());
        assert_eq!(finality.certified_view(), 0);

        let v3_signature = signed_view_change(&secret_keys, 7, 1, &committee, "v3", None);
        assert!(finality
            .receive_view_change(7, 1, "v3", &committee, None, &v3_signature)
            .unwrap());
        assert_eq!(finality.current_view(), 1);
        assert_eq!(finality.certified_view(), 1);
        assert!(finality.engine.lock().finality_certificates.is_empty());

        let certificate = finality.view_change_certificate(7, 1).unwrap();
        let receiver = LivePbftFinality::new(
            "v4".into(),
            validator_keys,
            secret_keys["v4"].clone(),
            engine.validator_pubkeys["v4"].clone(),
            None,
        )
        .unwrap();
        let proposal = signed_block(&engine, &secret_keys, 7, "h6");
        let mut incomplete_certificate = certificate.clone();
        incomplete_certificate.signatures.pop();
        assert!(receiver
            .receive_proposal_for_view(&proposal, 1, Some(&incomplete_certificate))
            .is_err());
        assert_eq!(receiver.certified_view_for_height(7), 0);

        let mut invalid_signature_certificate = certificate.clone();
        invalid_signature_certificate.signatures[0].signature[0] ^= 1;
        assert!(receiver
            .receive_proposal_for_view(&proposal, 1, Some(&invalid_signature_certificate))
            .is_err());
        assert_eq!(receiver.certified_view_for_height(7), 0);

        receiver
            .receive_proposal_for_view(&proposal, 1, Some(&certificate))
            .unwrap();
        assert_eq!(receiver.certified_view_for_height(7), 1);
        assert_eq!(receiver.certified_view_for_height(8), 0);
        assert!(receiver.has_prepare_lock(7));
    }

    #[test]
    fn locally_locked_prepared_proposal_is_bound_to_view_change_certificate() {
        let (engine, secret_keys) = engine_with_keys(&["v1", "v2", "v3", "v4"]);
        let validator_keys: Vec<_> = engine
            .validator_pubkeys
            .iter()
            .map(|(id, key)| (id.clone(), key.clone()))
            .collect();
        let finality = LivePbftFinality::new(
            "v1".into(),
            validator_keys,
            secret_keys["v1"].clone(),
            engine.validator_pubkeys["v1"].clone(),
            None,
        )
        .unwrap();
        let committee: Vec<String> = vec!["v1", "v2", "v3", "v4"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let proposal = signed_block(&engine, &secret_keys, 8, "h7");

        finality.receive_proposal(&proposal).unwrap();
        assert!(finality.has_prepare_lock(8));
        finality
            .broadcast_view_change(8, 1, committee.clone())
            .unwrap();
        for validator_id in ["v2", "v3"] {
            let signature = signed_view_change(
                &secret_keys,
                8,
                1,
                &committee,
                validator_id,
                Some(&proposal),
            );
            finality
                .receive_view_change(8, 1, validator_id, &committee, Some(&proposal), &signature)
                .unwrap();
        }

        let certificate = finality.view_change_certificate(8, 1).unwrap();
        assert_eq!(
            certificate.prepared_block_hash,
            Some(proposal.compute_hash())
        );
        let mut conflicting = signed_block(&engine, &secret_keys, 8, "h7");
        conflicting.timestamp = conflicting.timestamp.saturating_add(1);
        conflicting
            .sign_block_with_pk(&secret_keys["v1"], &engine.validator_pubkeys["v1"])
            .unwrap();
        let unchanged_claim_signature =
            signed_view_change(&secret_keys, 8, 1, &committee, "v4", Some(&proposal));
        assert!(finality
            .receive_view_change(
                8,
                1,
                "v4",
                &committee,
                Some(&conflicting),
                &unchanged_claim_signature,
            )
            .is_err());
        assert!(finality.propose_for_view(&conflicting, 1).is_err());
        assert!(finality
            .receive_proposal_for_view(&conflicting, 1, Some(&certificate))
            .is_err());
        assert_ne!(conflicting.compute_hash(), proposal.compute_hash());
    }

    #[test]
    fn four_validators_adopt_and_finalize_the_same_prepared_block_after_view_change() {
        let (engine, secret_keys) = engine_with_keys(&["v1", "v2", "v3", "v4"]);
        let validator_keys: Vec<_> = engine
            .validator_pubkeys
            .iter()
            .map(|(id, key)| (id.clone(), key.clone()))
            .collect();
        let proposal = signed_block(&engine, &secret_keys, 9, "h8");
        let original_signature = proposal.validator_signature.clone();
        assert_eq!(
            &proposal.validator_signature[..SPHINCS_PK_LEN],
            engine.validator_pubkeys["v1"]
        );
        assert_ne!(
            &proposal.validator_signature[..SPHINCS_PK_LEN],
            engine.validator_pubkeys["v2"]
        );
        let uncertified_leader = LivePbftFinality::new(
            "v2".into(),
            validator_keys.clone(),
            secret_keys["v2"].clone(),
            engine.validator_pubkeys["v2"].clone(),
            None,
        )
        .unwrap();
        assert!(uncertified_leader.propose(&proposal).is_err());
        let proposal_hash = proposal.compute_hash();
        let committee = vec!["v1", "v2", "v3", "v4"]
            .into_iter()
            .map(str::to_string)
            .collect::<Vec<_>>();
        let view_change_signatures = ["v2", "v3", "v4"]
            .into_iter()
            .map(|validator_id| {
                (
                    validator_id.to_string(),
                    signed_view_change(
                        &secret_keys,
                        9,
                        1,
                        &committee,
                        validator_id,
                        Some(&proposal),
                    ),
                )
            })
            .collect::<HashMap<_, _>>();
        let signed_votes = |phase| {
            ["v1", "v2", "v3", "v4"]
                .into_iter()
                .map(|validator_id| {
                    let message = pbft_vote_message(phase, 9, &proposal_hash, validator_id);
                    let secret_key =
                        sphincsshake256fsimple::SecretKey::from_bytes(&secret_keys[validator_id])
                            .unwrap();
                    (
                        validator_id.to_string(),
                        sphincsshake256fsimple::detached_sign(&message, &secret_key)
                            .as_bytes()
                            .to_vec(),
                    )
                })
                .collect::<HashMap<_, _>>()
        };
        let prepare_signatures = signed_votes(PbftPhase::Prepare);
        let commit_signatures = signed_votes(PbftPhase::Commit);
        let finalities = ["v1", "v2", "v3", "v4"]
            .into_iter()
            .map(|validator_id| {
                LivePbftFinality::new(
                    validator_id.into(),
                    validator_keys.clone(),
                    secret_keys[validator_id].clone(),
                    engine.validator_pubkeys[validator_id].clone(),
                    None,
                )
                .unwrap()
            })
            .collect::<Vec<_>>();

        for finality in &finalities {
            finality.receive_proposal(&proposal).unwrap();
        }
        for finality in &finalities {
            for validator_id in ["v1", "v2", "v3", "v4"] {
                finality
                    .receive_vote(
                        PbftPhase::Prepare,
                        9,
                        &proposal_hash,
                        validator_id,
                        &prepare_signatures[validator_id],
                    )
                    .unwrap();
            }
            assert!(finality.is_prepared(9, &proposal_hash));
        }

        for finality in &finalities {
            if finality.local_validator_id != "v1" {
                finality
                    .broadcast_view_change(9, 1, committee.clone())
                    .unwrap();
            }
            for validator_id in ["v2", "v3", "v4"] {
                if validator_id == finality.local_validator_id.as_str() {
                    continue;
                }
                let message = PbftMessage::ViewChange {
                    height: 9,
                    round: 1,
                    validator_id: validator_id.into(),
                    live_validators: committee.clone(),
                    prepared_proposal: Some(proposal.clone()),
                    signature: view_change_signatures[validator_id].clone(),
                };
                let encoded =
                    bincode::serde::encode_to_vec(&message, bincode::config::standard()).unwrap();
                let (decoded, _): (PbftMessage, usize) =
                    bincode::serde::decode_from_slice(&encoded, bincode::config::standard())
                        .unwrap();
                finality.receive_message(decoded).unwrap();
            }
        }

        let certificate = finalities[1].view_change_certificate(9, 1).unwrap();
        assert_eq!(certificate.prepared_block_hash, Some(proposal_hash.clone()));
        assert_eq!(
            finalities[1]
                .prepared_proposal_for_view(9, 1)
                .map(|block| block.compute_hash()),
            Some(proposal_hash.clone())
        );
        assert_eq!(finalities[1].local_validator_id, "v2");
        finalities[1].propose_for_view(&proposal, 1).unwrap();
        assert_eq!(proposal.validator_signature, original_signature);
        finalities[1]
            .engine
            .lock()
            .verify_registered_block_signature(&proposal)
            .unwrap();
        for finality in &finalities {
            finality
                .receive_proposal_for_view(&proposal, 1, Some(&certificate))
                .unwrap();
        }

        let mut conflicting = signed_block(&engine, &secret_keys, 9, "h8");
        conflicting.timestamp = conflicting.timestamp.saturating_add(1);
        conflicting
            .sign_block_with_pk(&secret_keys["v1"], &engine.validator_pubkeys["v1"])
            .unwrap();
        for finality in &finalities {
            assert!(finality
                .receive_proposal_for_view(&conflicting, 1, Some(&certificate))
                .is_err());
        }

        for finality in &finalities {
            for validator_id in ["v1", "v2", "v3", "v4"] {
                finality
                    .receive_vote(
                        PbftPhase::Commit,
                        9,
                        &proposal_hash,
                        validator_id,
                        &commit_signatures[validator_id],
                    )
                    .unwrap();
            }
            assert!(finality.is_finalized(9, &proposal_hash));
            assert!(!finality.is_finalized(9, &conflicting.compute_hash()));
        }
    }

    #[test]
    fn test_pbft_quorum_size_calculation() {
        let e3 = PbftConsensusEngine::new("v".to_string(), validators(&["v", "v2", "v3"])).unwrap();
        assert_eq!(e3.quorum_size, 3);

        let ids7: Vec<String> = (1..=7).map(|i| format!("v{i}")).collect();
        let e7 = PbftConsensusEngine::new("v1".to_string(), ids7).unwrap();
        assert_eq!(e7.quorum_size, 5); // 2/3 + 1 of 7 = 5

        let ids10: Vec<String> = (1..=10).map(|i| format!("v{i}")).collect();
        let e10 = PbftConsensusEngine::new("v1".to_string(), ids10).unwrap();
        assert_eq!(e10.quorum_size, 7); // 2/3 + 1 of 10 = 7
    }

    #[test]
    fn test_pbft_zero_validators_error() {
        let result = PbftConsensusEngine::new("v".to_string(), vec![]);
        assert!(result.is_err());
    }

    #[test]
    fn test_pbft_real_quorum_required() {
        // 3 validators: quorum = 3
        let (mut engine, secret_keys) = engine_with_keys(&["v1", "v2", "v3"]);
        let block = signed_block(&engine, &secret_keys, 100, "hash99");
        engine.pre_prepare(100, &block).unwrap();

        // After 1 prepare vote — should still be Proposed (not Prepared yet)
        let signature = signed_vote(&engine, &secret_keys, PbftPhase::Prepare, 100, "v1");
        engine.process_prepare(100, "v1", &signature).unwrap();
        assert_eq!(
            engine.block_state(100),
            Some(PbftBlockState::Proposed),
            "H-02: should not advance to Prepared after just 1 of 3 needed votes"
        );

        // After 2nd prepare vote — still Proposed
        let signature = signed_vote(&engine, &secret_keys, PbftPhase::Prepare, 100, "v2");
        engine.process_prepare(100, "v2", &signature).unwrap();
        assert_eq!(engine.block_state(100), Some(PbftBlockState::Proposed));

        // After 3rd prepare vote — quorum reached, now Prepared
        let signature = signed_vote(&engine, &secret_keys, PbftPhase::Prepare, 100, "v3");
        engine.process_prepare(100, "v3", &signature).unwrap();
        assert_eq!(engine.block_state(100), Some(PbftBlockState::Prepared));

        // Commit: need 3 votes too
        let signature = signed_vote(&engine, &secret_keys, PbftPhase::Commit, 100, "v1");
        engine.process_commit(100, "v1", &signature).unwrap();
        assert_eq!(engine.block_state(100), Some(PbftBlockState::Prepared));
        let signature = signed_vote(&engine, &secret_keys, PbftPhase::Commit, 100, "v2");
        engine.process_commit(100, "v2", &signature).unwrap();
        assert_eq!(engine.block_state(100), Some(PbftBlockState::Prepared));
        let signature = signed_vote(&engine, &secret_keys, PbftPhase::Commit, 100, "v3");
        engine.process_commit(100, "v3", &signature).unwrap();
        assert_eq!(engine.block_state(100), Some(PbftBlockState::Committed));
        assert!(engine.is_finalized(100));
    }

    #[test]
    fn test_pbft_unknown_validator_vote_ignored() {
        let (mut engine, secret_keys) = engine_with_keys(&["v1", "v2", "v3"]);
        let block = signed_block(&engine, &secret_keys, 200, "h199");
        engine.pre_prepare(200, &block).unwrap();

        // Vote from an unknown validator — should be ignored
        engine
            .process_prepare(200, "attacker", &[0; SPHINCS_SIG_LEN])
            .unwrap();
        assert_eq!(
            engine.prepare_vote_count(200),
            0,
            "H-02: vote from unknown validator must not be counted"
        );
        assert_eq!(engine.block_state(200), Some(PbftBlockState::Proposed));
    }

    #[test]
    fn test_pbft_duplicate_vote_not_double_counted() {
        let (mut engine, secret_keys) = engine_with_keys(&["v1", "v2", "v3"]);
        let block = signed_block(&engine, &secret_keys, 300, "h299");
        engine.pre_prepare(300, &block).unwrap();

        // v2 votes three times — must only count once
        let signature = signed_vote(&engine, &secret_keys, PbftPhase::Prepare, 300, "v2");
        engine.process_prepare(300, "v2", &signature).unwrap();
        engine.process_prepare(300, "v2", &signature).unwrap();
        engine.process_prepare(300, "v2", &signature).unwrap();
        assert_eq!(
            engine.prepare_vote_count(300),
            1,
            "H-02: duplicate votes must not manufacture a false quorum"
        );
        assert_eq!(engine.block_state(300), Some(PbftBlockState::Proposed));
    }

    #[test]
    fn test_pbft_health_status_perfect() {
        let (mut engine, secret_keys) = engine_with_keys(&["v1", "v2", "v3"]);
        let block = signed_block(&engine, &secret_keys, 100, "hash99");
        engine.pre_prepare(100, &block).unwrap();
        process_all_votes(&mut engine, &secret_keys);
        assert_eq!(engine.health_status(), 1.0);
    }

    #[test]
    fn test_pbft_health_status_degraded() {
        let (mut engine, secret_keys) = engine_with_keys(&["v1", "v2", "v3"]);
        let block1 = signed_block(&engine, &secret_keys, 100, "hash99");
        engine.pre_prepare(100, &block1).unwrap();
        process_all_votes(&mut engine, &secret_keys);

        let block2 = signed_block(&engine, &secret_keys, 101, "hash100");
        engine.pre_prepare(101, &block2).unwrap();

        // 1 finalized / 2 total = 0.5
        assert_eq!(engine.health_status(), 0.5);
    }

    #[test]
    fn test_pbft_forged_votes_do_not_advance_quorum() {
        let (mut engine, secret_keys) = engine_with_keys(&["v1", "v2", "v3"]);
        let block = signed_block(&engine, &secret_keys, 400, "h399");
        engine.pre_prepare(400, &block).unwrap();

        for id in ["v1", "v2", "v3"] {
            assert!(engine
                .process_prepare(400, id, &[0; SPHINCS_SIG_LEN])
                .is_err());
        }
        assert_eq!(engine.prepare_vote_count(400), 0);
        assert_eq!(engine.block_state(400), Some(PbftBlockState::Proposed));
    }

    #[test]
    fn test_pbft_vote_signature_is_bound_to_phase_and_block() {
        let (mut engine, secret_keys) = engine_with_keys(&["v1", "v2", "v3"]);
        let block = signed_block(&engine, &secret_keys, 500, "h499");
        engine.pre_prepare(500, &block).unwrap();

        let wrong_block_message =
            pbft_vote_message(PbftPhase::Prepare, 500, "different-block-hash", "v1");
        let secret_key =
            sphincsshake256fsimple::SecretKey::from_bytes(secret_keys.get("v1").unwrap()).unwrap();
        let wrong_block_signature =
            sphincsshake256fsimple::detached_sign(&wrong_block_message, &secret_key)
                .as_bytes()
                .to_vec();
        assert!(engine
            .process_prepare(500, "v1", &wrong_block_signature)
            .is_err());
        assert_eq!(engine.prepare_vote_count(500), 0);

        for id in ["v1", "v2", "v3"] {
            let signature = signed_vote(&engine, &secret_keys, PbftPhase::Prepare, 500, id);
            engine.process_prepare(500, id, &signature).unwrap();
        }
        let prepare = signed_vote(&engine, &secret_keys, PbftPhase::Prepare, 500, "v1");
        assert!(engine.process_commit(500, "v1", &prepare).is_err());
        assert_eq!(engine.commit_vote_count(500), 0);
    }

    #[test]
    fn test_pbft_propose_block_fails_closed() {
        let engine = PbftConsensusEngine::new("v1".to_string(), validators(&["v1"])).unwrap();
        let epoch = EpochState::new(0, EpochConsensusMode::PbftFastFinality, 0, 999);
        let result = engine.propose_block(
            1,
            "previous".to_string(),
            vec![],
            &epoch,
            &BlockchainState::new(),
        );
        assert!(matches!(
            result,
            Err(ConsensusError::ProposalRejected { .. })
        ));
    }

    #[test]
    fn test_pbft_verify_block_rejects_id_bytes_as_signature() {
        let engine = PbftConsensusEngine::new("v1".to_string(), validators(&["v1"])).unwrap();
        let epoch = EpochState::new(0, EpochConsensusMode::PbftFastFinality, 0, 999);
        let mut block = Block::with_consensus_and_sharding(
            1,
            vec![],
            "previous".to_string(),
            0,
            ConsensusMode::PbftFastFinality,
            1,
            String::new(),
            0,
            String::new(),
        );
        block.validator_signature = b"v1".to_vec();
        assert!(matches!(
            engine.verify_block(&block, &epoch, &BlockchainState::new()),
            Err(ConsensusError::InvalidSignature { .. })
        ));
    }

    #[test]
    fn test_pbft_verify_block_accepts_registered_cryptographic_signature() {
        let (engine, secret_keys) = engine_with_keys(&["v1"]);
        let public_key = engine.validator_pubkeys.get("v1").unwrap();
        let secret_key = secret_keys.get("v1").unwrap();
        let mut block = Block::with_consensus_and_sharding(
            1,
            vec![],
            "previous".to_string(),
            0,
            ConsensusMode::PbftFastFinality,
            1,
            String::new(),
            0,
            String::new(),
        );
        block.sign_block_with_pk(secret_key, public_key).unwrap();
        let epoch = EpochState::new(0, EpochConsensusMode::PbftFastFinality, 0, 999);
        assert!(engine
            .verify_block(&block, &epoch, &BlockchainState::new())
            .is_ok());
    }
}
