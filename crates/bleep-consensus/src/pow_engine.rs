// PHASE 1: EMERGENCY PROOF-OF-WORK CONSENSUS ENGINE
// Time-bounded emergency consensus when validator availability drops
//
// SAFETY CONSTRAINTS:
// 1. PoW CAN ONLY activate via the Orchestrator
// 2. PoW is RATE-LIMITED (max duration: 5 epochs)
// 3. PoW MUST auto-exit when conditions improve
// 4. PoW CANNOT become permanent
// 5. PoW difficulty auto-adjusts to maintain block time

use crate::engine::{ConsensusEngine, ConsensusError};
use crate::epoch::EpochState;
use bleep_core::block::{Block, ConsensusMode, Transaction};
use bleep_core::blockchain::BlockchainState;
use log::info;
use sha2::{Digest, Sha256};

const MAX_POW_DIFFICULTY: u32 = 64;

/// Emergency PoW consensus engine.
///
/// SAFETY: PoW is activated ONLY by the Orchestrator when Byzantine faults
/// are detected or validator participation drops below 66%.
/// PoW is time-bounded and will auto-exit.
pub struct EmergencyPoWEngine {
    /// Current difficulty (number of leading zeros required in hash)
    difficulty: u32,

    /// Target block time in milliseconds (default: 14,400 ms = 14.4 sec)
    target_block_time_ms: u64,

    /// Adjustment period (recalculate difficulty every N blocks)
    difficulty_adjustment_period: u64,

    /// Number of blocks mined with current difficulty
    blocks_mined: u64,

    /// Timestamp of first block in current adjustment period
    period_start_time: u64,
}

impl EmergencyPoWEngine {
    /// Create a new emergency PoW engine.
    ///
    /// # Arguments
    /// * `initial_difficulty` - Starting difficulty (leading zeros in hash)
    /// * `target_block_time_ms` - Target time between blocks
    pub fn new(initial_difficulty: u32, target_block_time_ms: u64) -> Self {
        EmergencyPoWEngine {
            difficulty: initial_difficulty,
            target_block_time_ms,
            difficulty_adjustment_period: 100,
            blocks_mined: 0,
            period_start_time: 0,
        }
    }

    /// Get the current difficulty setting.
    pub fn difficulty(&self) -> u32 {
        self.difficulty
    }

    /// Get the target block time in milliseconds.
    pub fn target_block_time_ms(&self) -> u64 {
        self.target_block_time_ms
    }

    /// Get the difficulty adjustment period.
    pub fn difficulty_adjustment_period(&self) -> u64 {
        self.difficulty_adjustment_period
    }

    /// Get the number of blocks mined in current period.
    pub fn blocks_mined(&self) -> u64 {
        self.blocks_mined
    }

    /// Get the start time of current adjustment period.
    pub fn period_start_time(&self) -> u64 {
        self.period_start_time
    }

    /// Compute the Proof-of-Work for a block.
    ///
    /// SAFETY: This is computationally expensive but deterministic.
    /// The work difficulty is adjusted to maintain target block time.
    ///
    /// # Returns
    /// - `Ok((nonce, hash))` if PoW is found
    /// - `Err(...)` if max attempts exceeded
    #[cfg(test)]
    fn compute_pow(&self, block_data: &str) -> Result<(u64, [u8; 32]), ConsensusError> {
        if !(1..=MAX_POW_DIFFICULTY).contains(&self.difficulty) {
            return Err(ConsensusError::InsufficientProofOfWork {
                reason: format!(
                    "PoW difficulty must be between 1 and {MAX_POW_DIFFICULTY} hexadecimal zeroes"
                ),
            });
        }
        const MAX_ATTEMPTS: u64 = 1_000_000;

        for nonce in 0..MAX_ATTEMPTS {
            let hash = Self::pow_hash(block_data, nonce)?;

            if Self::meets_difficulty(&hash, self.difficulty) {
                info!(
                    "PoW found: difficulty={}, nonce={}, hash={}",
                    self.difficulty,
                    nonce,
                    &hex::encode(hash)[..16]
                );
                return Ok((nonce, hash));
            }
        }

        Err(ConsensusError::InsufficientProofOfWork {
            reason: format!(
                "Could not find PoW within {} attempts at difficulty {}",
                MAX_ATTEMPTS, self.difficulty
            ),
        })
    }

    fn pow_hash(block_data: &str, nonce: u64) -> Result<[u8; 32], ConsensusError> {
        let block_hash =
            hex::decode(block_data).map_err(|error| ConsensusError::InsufficientProofOfWork {
                reason: format!("Invalid canonical block hash for PoW: {error}"),
            })?;
        if block_hash.len() != 32 {
            return Err(ConsensusError::InsufficientProofOfWork {
                reason: "PoW input must be a 32-byte canonical block hash".into(),
            });
        }
        let mut hasher = Sha256::new();
        hasher.update(b"BLEEP_EMERGENCY_POW_V1");
        hasher.update(block_hash);
        hasher.update(nonce.to_le_bytes());
        Ok(hasher.finalize().into())
    }

    fn meets_difficulty(hash: &[u8; 32], difficulty: u32) -> bool {
        if difficulty > MAX_POW_DIFFICULTY {
            return false;
        }
        (0..difficulty as usize).all(|nibble| {
            let byte = hash[nibble / 2];
            if nibble % 2 == 0 {
                byte >> 4 == 0
            } else {
                byte & 0x0f == 0
            }
        })
    }

    /// Verify that a block's PoW is valid.
    ///
    /// SAFETY: Checks that the hash meets the difficulty requirement.
    /// The block_data is verified by comparing the expected hash to the provided hash.
    ///
    /// PUBLIC: Called by orchestrator to verify PoW blocks.
    ///
    /// # Arguments
    /// * `block_data` - The block data that was hashed
    /// * `nonce` - The nonce used to produce the claimed hash
    /// * `claimed_hash` - The digest claimed to prove work
    pub fn verify_pow(
        &self,
        block_data: &str,
        nonce: u64,
        claimed_hash: &[u8; 32],
    ) -> Result<(), ConsensusError> {
        if block_data.is_empty() {
            return Err(ConsensusError::ProposalRejected {
                reason: "Block data cannot be empty".to_string(),
            });
        }
        if !(1..=MAX_POW_DIFFICULTY).contains(&self.difficulty) {
            return Err(ConsensusError::InsufficientProofOfWork {
                reason: format!(
                    "PoW difficulty must be between 1 and {MAX_POW_DIFFICULTY} hexadecimal zeroes"
                ),
            });
        }
        let actual_hash = Self::pow_hash(block_data, nonce)?;
        if actual_hash != *claimed_hash {
            return Err(ConsensusError::InsufficientProofOfWork {
                reason: "Claimed PoW hash does not match the canonical block hash and nonce".into(),
            });
        }
        if Self::meets_difficulty(&actual_hash, self.difficulty) {
            info!(
                "PoW verification passed: difficulty={}, hash={}, data_len={}",
                self.difficulty,
                &hex::encode(actual_hash)[..16],
                block_data.len()
            );
            Ok(())
        } else {
            Err(ConsensusError::InsufficientProofOfWork {
                reason: format!(
                    "Hash does not meet difficulty requirement (need {} leading zeros, got {})",
                    self.difficulty,
                    actual_hash
                        .iter()
                        .flat_map(|byte| [byte >> 4, byte & 0x0f])
                        .take_while(|nibble| *nibble == 0)
                        .count()
                ),
            })
        }
    }

    /// Adjust difficulty based on average block time.
    ///
    /// SAFETY: Difficulty adjustment is deterministic.
    /// If blocks are coming too fast, increase difficulty.
    /// If blocks are coming too slowly, decrease difficulty.
    ///
    /// PUBLIC: Called by orchestrator to dynamically adjust PoW difficulty.
    pub fn adjust_difficulty(&mut self, actual_block_time_ms: u64) {
        let target = self.target_block_time_ms as f64;
        let actual = actual_block_time_ms as f64;
        let ratio = actual / target;

        // Adjust difficulty by +/- 1 if ratio is significantly off
        if ratio < 0.8 {
            // Blocks too fast, increase difficulty
            self.difficulty += 1;
            info!(
                "Difficulty increased to {} (blocks too fast: {:.1}% of target)",
                self.difficulty,
                ratio * 100.0
            );
        } else if ratio > 1.2 && self.difficulty > 2 {
            // Blocks too slow, decrease difficulty
            self.difficulty -= 1;
            info!(
                "Difficulty decreased to {} (blocks too slow: {:.1}% of target)",
                self.difficulty,
                ratio * 100.0
            );
        }

        self.blocks_mined = 0;
        self.period_start_time = 0;
    }
}

impl ConsensusEngine for EmergencyPoWEngine {
    fn verify_block(
        &self,
        block: &Block,
        epoch_state: &EpochState,
        _blockchain_state: &BlockchainState,
    ) -> Result<(), ConsensusError> {
        // SAFETY: Verify consensus mode is Emergency PoW
        if block.consensus_mode != ConsensusMode::EmergencyPow {
            return Err(ConsensusError::ConsensusModeMismatch {
                expected: "EMERGENCY_POW".to_string(),
                got: format!("{:?}", block.consensus_mode),
                epoch: epoch_state.epoch_id,
            });
        }

        Err(ConsensusError::ProposalRejected {
            reason: "Emergency PoW block validation is disabled until block signatures, transaction signatures, and STARK proofs are integrated".into(),
        })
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
            reason: "Emergency PoW block production is disabled until block signatures, transaction signatures, and STARK proofs are integrated".into(),
        })
    }

    fn consensus_mode(&self) -> crate::epoch::ConsensusMode {
        crate::epoch::ConsensusMode::EmergencyPow
    }

    fn health_status(&self) -> f64 {
        // Health = inverse of difficulty (higher difficulty = lower health during emergency)
        // Normalized to [0.0, 1.0]
        let max_difficulty = 30u32;
        let health = 1.0 - (self.difficulty as f64 / max_difficulty as f64);
        health.clamp(0.0, 1.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pow_engine_creation() {
        let engine = EmergencyPoWEngine::new(4, 14400);
        assert_eq!(engine.difficulty, 4);
        assert_eq!(engine.target_block_time_ms, 14400);
    }

    #[test]
    fn test_pow_compute_easy_difficulty() {
        let engine = EmergencyPoWEngine::new(1, 14400);
        let block_data = "00".repeat(32);

        let result = engine.compute_pow(&block_data);
        assert!(result.is_ok());

        let (nonce, hash) = result.unwrap();
        assert!(EmergencyPoWEngine::meets_difficulty(&hash, 1));
        assert!(engine.verify_pow(&block_data, nonce, &hash).is_ok());
    }

    #[test]
    fn test_pow_verify_valid_hash() {
        let engine = EmergencyPoWEngine::new(1, 14400);

        let block_hash = "00".repeat(32);
        let (nonce, valid_hash) = engine.compute_pow(&block_hash).unwrap();
        assert!(engine.verify_pow(&block_hash, nonce, &valid_hash).is_ok());
        assert!(engine
            .verify_pow(&"11".repeat(32), nonce, &valid_hash)
            .is_err());
        assert!(engine
            .verify_pow(&block_hash, nonce.saturating_add(1), &valid_hash)
            .is_err());
    }

    #[test]
    fn test_pow_verify_invalid_hash() {
        let engine = EmergencyPoWEngine::new(1, 14400);

        let block_hash = "11".repeat(32);
        let nonce = 0;
        let invalid_hash = EmergencyPoWEngine::pow_hash(&block_hash, nonce).unwrap();
        assert!(engine
            .verify_pow(&block_hash, nonce, &invalid_hash)
            .is_err());
    }

    #[test]
    fn emergency_pow_block_production_and_validation_fail_closed() {
        let engine = EmergencyPoWEngine::new(1, 14400);
        let epoch_state = EpochState::new(0, crate::epoch::ConsensusMode::EmergencyPow, 1, 100);
        let blockchain_state = BlockchainState::new();
        assert!(engine
            .propose_block(1, "parent".into(), vec![], &epoch_state, &blockchain_state)
            .is_err());

        let block = Block::with_consensus_and_sharding(
            1,
            vec![],
            "parent".into(),
            epoch_state.epoch_id,
            ConsensusMode::EmergencyPow,
            bleep_core::block::CURRENT_PROTOCOL_VERSION,
            String::new(),
            0,
            String::new(),
        );
        assert!(engine
            .verify_block(&block, &epoch_state, &blockchain_state)
            .is_err());
    }

    #[test]
    fn test_pow_difficulty_increase() {
        let mut engine = EmergencyPoWEngine::new(4, 14400);
        let initial_difficulty = engine.difficulty;

        // Simulate fast block time (blocks coming too fast)
        let fast_block_time = 10000; // Much faster than 14400 target
        engine.adjust_difficulty(fast_block_time);

        assert!(engine.difficulty > initial_difficulty);
    }

    #[test]
    fn test_pow_difficulty_decrease() {
        let mut engine = EmergencyPoWEngine::new(4, 14400);
        let initial_difficulty = engine.difficulty;

        // Simulate slow block time (blocks coming too slowly)
        let slow_block_time = 20000; // Much slower than 14400 target
        engine.adjust_difficulty(slow_block_time);

        assert!(engine.difficulty < initial_difficulty);
    }

    #[test]
    fn test_pow_difficulty_no_change_on_target() {
        let mut engine = EmergencyPoWEngine::new(4, 14400);
        let initial_difficulty = engine.difficulty;

        // Simulate block time close to target
        let target_block_time = 14400;
        engine.adjust_difficulty(target_block_time);

        assert_eq!(engine.difficulty, initial_difficulty);
    }

    #[test]
    fn test_pow_health_status() {
        let engine = EmergencyPoWEngine::new(4, 14400);
        let health = engine.health_status();

        // Health should be between 0 and 1
        assert!(health >= 0.0);
        assert!(health <= 1.0);

        // At difficulty 4, health should be reasonably high
        assert!(health > 0.5);
    }

    #[test]
    fn test_pow_consensus_mode() {
        let engine = EmergencyPoWEngine::new(4, 14400);
        assert_eq!(
            engine.consensus_mode(),
            crate::epoch::ConsensusMode::EmergencyPow
        );
    }
}
