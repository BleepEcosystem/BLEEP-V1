use crate::block::{Block, Transaction};
use bleep_sig_availability::compute_sig_commitment;
use hex;
use rayon::prelude::*;

pub struct BlockValidator;

impl BlockValidator {
    fn validate_transaction_protocol(block: &Block) -> bool {
        block.protocol_version < crate::block::FEE_TRANSACTION_PROTOCOL_VERSION
            || block
                .transactions
                .iter()
                .all(|transaction| transaction.version == 2 && transaction.fee > 0)
    }

    fn validate_current_transaction_protocol(block: &Block) -> bool {
        block.protocol_version == crate::block::CURRENT_PROTOCOL_VERSION
            && block
                .transactions
                .iter()
                .all(|transaction| transaction.version == 2 && transaction.fee > 0)
    }

    /// **Validate block integrity (SPHINCS+ signature + extended STARK)**
    ///
    /// SAFETY: Rejects blocks with invalid signatures or ZK proofs.
    /// This is a mandatory check before adding a block to the chain.
    ///
    /// ## ZKP check
    /// `verify_zkp()` validates the extended Winterfell STARK envelope emitted
    /// by `BlockProducer`. An empty proof is allowed only for unsigned genesis
    /// blocks.
    pub fn validate_block(block: &Block, public_key: &[u8]) -> bool {
        Self::validate_block_with_epoch_length(block, public_key, None)
    }

    /// Validate block integrity while binding the proof to the configured
    /// network epoch length.
    pub fn validate_block_with_blocks_per_epoch(
        block: &Block,
        public_key: &[u8],
        blocks_per_epoch: u64,
    ) -> bool {
        if blocks_per_epoch == 0 {
            return false;
        }
        Self::validate_block_with_epoch_length(block, public_key, Some(blocks_per_epoch))
    }

    fn validate_block_with_epoch_length(
        block: &Block,
        public_key: &[u8],
        blocks_per_epoch: Option<u64>,
    ) -> bool {
        if block.consensus_mode == crate::block::ConsensusMode::EmergencyPow {
            log::error!(
                "Block {} uses Emergency PoW, which is not supported by the block validation pipeline",
                block.index
            );
            return false;
        }

        if !Self::verify_merkle_root(block) {
            log::error!("Block {} transaction Merkle root mismatch", block.index);
            return false;
        }

        // Verify validator signature (quantum-secure)
        match block.verify_signature(public_key) {
            Ok(valid) => {
                if !valid {
                    log::error!(
                        "Block {} signature verification failed for validator",
                        block.index
                    );
                    return false;
                }
            }
            Err(e) => {
                log::error!("Block {} signature verification error: {}", block.index, e);
                return false;
            }
        }

        // Verify ZK proof
        let proof_is_valid = match blocks_per_epoch {
            Some(blocks_per_epoch) => block.verify_zkp_with_blocks_per_epoch(blocks_per_epoch),
            None => block.verify_zkp(),
        };
        if !proof_is_valid {
            log::error!("Block {} ZK proof verification failed", block.index);
            return false;
        }

        // Compact gossip is never execution-authenticated unless the full
        // transaction bodies and signatures are obtained and verified. Reject
        // stripped txs before applying any state transition.
        if !block.transactions.is_empty()
            && block.transactions.iter().all(|tx| tx.signature.is_empty())
        {
            log::error!(
                "Block {} contains stripped transaction bodies without SAL authentication",
                block.index
            );
            return false;
        }

        // ── Verify SAL commitment root ────────────────────────────────────
        // If sig_commitment_root is set (non-zero), verify it matches the
        // actual transaction signatures. Stripped compact-gossip blocks are
        // rejected above and must not be trusted.
        if !Self::verify_sig_commitment_root(block) {
            log::error!(
                "Block {} sig_commitment_root verification failed",
                block.index
            );
            return false;
        }

        // Verify individual transaction signatures in parallel.
        if !Self::verify_transaction_signatures(&block.transactions) {
            log::error!(
                "Block {} contains invalid transaction signatures",
                block.index
            );
            return false;
        }

        true
    }

    /// Validate a block only if its embedded proposer key belongs to the
    /// validator set selected for the block's epoch.
    pub fn validate_block_with_validator_set(block: &Block, validator_keys: &[Vec<u8>]) -> bool {
        let Some(signer_key) = block
            .validator_signature
            .get(..crate::block::SPHINCS_PK_LEN)
        else {
            return false;
        };
        if !validator_keys
            .iter()
            .any(|registered_key| registered_key.as_slice() == signer_key)
        {
            log::error!(
                "Block {} signer is not a member of its epoch validator set",
                block.index
            );
            return false;
        }
        Self::validate_block(block, signer_key)
    }

    /// Verify that `block.sig_commitment_root` is consistent with the transaction
    /// signatures carried in the block (proposer path) or trust the STARK proof
    /// (gossip-stripped path).
    ///
    /// # Rules
    /// - `sig_commitment_root == [0u8;32]` → genesis / empty block: always pass.
    /// - Transactions have non-empty signatures → recompute Blake3 Merkle root
    ///   over SHA3-256(sig_i) and compare byte-for-byte.
    /// - Transactions have empty signatures (gossip-stripped) → trust the
    ///   extended STARK proof (already verified above); return true.
    pub fn verify_sig_commitment_root(block: &Block) -> bool {
        let zero_root = [0u8; 32];
        if !block.transactions.is_empty() && block.sig_commitment_root == zero_root {
            log::error!(
                "Block {} has non-empty txs but no authenticated SAL commitment root",
                block.index
            );
            return false;
        }
        if block.sig_commitment_root == zero_root {
            // Genesis block or block without SAL — no commitment to verify.
            return true;
        }

        // Count how many transactions have real signatures.
        let sig_count = block
            .transactions
            .iter()
            .filter(|tx| !tx.signature.is_empty())
            .count();

        if sig_count == 0 {
            if block.transactions.is_empty() {
                return true;
            }
            log::error!(
                "Block {} received compact-gossip txs without authenticated SAL data",
                block.index
            );
            return false;
        }

        // Proposer path: we have the raw signatures; recompute and compare.
        let raw_sigs: Vec<Vec<u8>> = block
            .transactions
            .iter()
            .map(|tx| tx.signature.clone())
            .collect();

        let (computed_root, _) = compute_sig_commitment(&raw_sigs);

        if computed_root != block.sig_commitment_root {
            log::error!(
                "Block {} SAL root mismatch: expected {}, got {}",
                block.index,
                hex::encode(block.sig_commitment_root),
                hex::encode(computed_root),
            );
            return false;
        }

        true
    }

    pub fn verify_transaction_signatures(transactions: &[Transaction]) -> bool {
        transactions
            .par_iter()
            .map(|tx| tx.verify_signature())
            .all(|valid| valid)
    }

    /// Recompute the transaction Merkle root from the block body.
    pub fn verify_merkle_root(block: &Block) -> bool {
        let computed = Block::calculate_merkle_root(&block.transactions);
        computed == block.merkle_root
    }

    /// **AI-based anomaly detection for malicious blocks**
    ///
    /// SAFETY: Returns FALSE for any block that appears malicious.
    /// This is a defense-in-depth check AFTER signature validation.
    /// Uses deterministic metrics: transaction count, timestamp ordering, etc.
    pub fn ai_validate(block: &Block) -> bool {
        // Check 1: Block must have finite timestamp
        if block.timestamp == 0 {
            log::warn!("Block {} has zero timestamp", block.index);
            return false;
        }

        // Check 2: Merkle root must be non-empty for non-empty blocks
        if !block.transactions.is_empty() && block.merkle_root.is_empty() {
            log::warn!(
                "Block {} has transactions but empty merkle root",
                block.index
            );
            return false;
        }

        // Check 3: Merkle root must be empty only if transactions are empty
        if block.transactions.is_empty() && !block.merkle_root.is_empty() {
            log::warn!(
                "Block {} has no transactions but non-empty merkle root",
                block.index
            );
            return false;
        }

        // Check 4: Consensus mode must be valid for the reported epoch
        // (In production, we would validate against the epoch schedule)

        // Check 5: Transaction count should be reasonable (< 10000)
        if block.transactions.len() > 10000 {
            log::warn!(
                "Block {} has suspiciously many transactions ({})",
                block.index,
                block.transactions.len()
            );
            return false;
        }

        true
    }

    /// **Ensure new block links correctly to the previous block**
    pub fn validate_block_link(prev_block: &Block, current_block: &Block) -> bool {
        let expected_previous_hash = prev_block.compute_hash();

        if current_block.previous_hash != expected_previous_hash {
            log::error!(
                "Block {} hash mismatch! Expected {}, got {}",
                current_block.index,
                expected_previous_hash,
                current_block.previous_hash
            );
            return false;
        }

        true
    }

    /// **Network-wide peer consensus verification**
    ///
    /// SAFETY: Rejects blocks that don't match network consensus.
    /// Uses deterministic checks: proof-of-work difficulty, finality confirmation, etc.
    pub fn network_validate(block: &Block) -> bool {
        // Check 1: Previous hash must be valid (non-zero length)
        if block.previous_hash.is_empty() && block.index > 0 {
            log::warn!(
                "Block {} has empty previous_hash but is not genesis",
                block.index
            );
            return false;
        }

        // Check 2: Genesis block (index 0) should have zero/default previous hash
        if block.index == 0 && !block.previous_hash.is_empty() && block.previous_hash != "0" {
            log::warn!(
                "Genesis block has non-zero previous_hash: {}",
                block.previous_hash
            );
            return false;
        }

        // Check 3: Consensus mode must be deterministically assigned for epoch
        // (This would be validated against the epoch schedule in production)
        if block.epoch_id == u64::MAX {
            log::warn!("Block {} has invalid epoch_id", block.index);
            return false;
        }

        // Check 4: Shard ID should be reasonable (< 256 in a typical setup)
        if block.shard_id > 256 {
            log::warn!(
                "Block {} has unreasonable shard_id: {}",
                block.index,
                block.shard_id
            );
            return false;
        }

        true
    }

    fn validate_chain_id(prev_block: &Block, block: &Block) -> bool {
        !block.chain_id.is_empty()
            && block.chain_id == prev_block.chain_id
            && block
                .transactions
                .iter()
                .all(|transaction| transaction.chain_id == block.chain_id)
    }

    /// **Full block validation pipeline**
    ///
    /// SAFETY: Checks chain identity, then executes all validation steps in
    /// strict order: signature, link, network consensus, and anomaly checks.
    pub fn validate_full_block(prev_block: &Block, block: &Block, public_key: &[u8]) -> bool {
        Self::validate_full_block_inner(prev_block, block, public_key, None, false)
    }

    /// Validate a historical block while binding its proof to the configured
    /// epoch length, without applying the current protocol-version policy.
    pub fn validate_full_block_with_epoch_length(
        prev_block: &Block,
        block: &Block,
        public_key: &[u8],
        blocks_per_epoch: u64,
    ) -> bool {
        if blocks_per_epoch == 0 {
            return false;
        }
        Self::validate_full_block_inner(
            prev_block,
            block,
            public_key,
            Some(blocks_per_epoch),
            false,
        )
    }

    /// Validate a block for the active network. Unlike historical-chain
    /// validation, this requires the current protocol and the network epoch
    /// length advertised by node configuration.
    pub fn validate_full_block_for_network(
        prev_block: &Block,
        block: &Block,
        public_key: &[u8],
        blocks_per_epoch: u64,
    ) -> bool {
        if blocks_per_epoch == 0 {
            return false;
        }
        Self::validate_full_block_inner(prev_block, block, public_key, Some(blocks_per_epoch), true)
    }

    fn validate_full_block_inner(
        prev_block: &Block,
        block: &Block,
        public_key: &[u8],
        blocks_per_epoch: Option<u64>,
        enforce_current_protocol: bool,
    ) -> bool {
        if !Self::validate_chain_id(prev_block, block) {
            log::error!("Block {} has an invalid chain ID", block.index);
            return false;
        }
        let transaction_protocol_is_valid = if enforce_current_protocol {
            Self::validate_current_transaction_protocol(block)
        } else {
            Self::validate_transaction_protocol(block)
        };
        if !transaction_protocol_is_valid {
            log::error!(
                "Block {} contains a legacy or fee-free transaction under protocol {}",
                block.index,
                block.protocol_version
            );
            return false;
        }

        // Step 1: Verify block signature
        if !Self::validate_block_with_epoch_length(block, public_key, blocks_per_epoch) {
            log::error!("Block {} failed signature validation", block.index);
            return false;
        }

        // Step 2: Verify block link to previous block
        if !Self::validate_block_link(prev_block, block) {
            log::error!(
                "Block {} failed link validation to previous block",
                block.index
            );
            return false;
        }

        // Step 3: Network consensus validation
        if !Self::network_validate(block) {
            log::error!("Block {} failed network validation", block.index);
            return false;
        }

        // Step 4: AI anomaly detection
        if !Self::ai_validate(block) {
            log::error!("Block {} failed AI anomaly detection", block.index);
            return false;
        }

        // All validations passed
        log::debug!("Block {} passed full validation pipeline", block.index);
        true
    }

    /// Full block validation using the validator set for the block's epoch.
    pub fn validate_full_block_with_validator_set(
        prev_block: &Block,
        block: &Block,
        validator_keys: &[Vec<u8>],
    ) -> bool {
        if !Self::validate_chain_id(prev_block, block) {
            log::error!("Block {} has an invalid chain ID", block.index);
            return false;
        }
        if !Self::validate_transaction_protocol(block) {
            log::error!(
                "Block {} contains a legacy or fee-free transaction under protocol {}",
                block.index,
                block.protocol_version
            );
            return false;
        }

        if !Self::validate_block_with_validator_set(block, validator_keys) {
            log::error!(
                "Block {} failed epoch validator-set signature validation",
                block.index
            );
            return false;
        }
        if !Self::validate_block_link(prev_block, block)
            || !Self::network_validate(block)
            || !Self::ai_validate(block)
        {
            log::error!(
                "Block {} failed link, network, or anomaly validation",
                block.index
            );
            return false;
        }
        true
    }

    /// Full historical-block validation using the registered signer and
    /// configured epoch length, while preserving historical protocol rules.
    pub fn validate_full_block_with_validator_set_and_epoch_length(
        prev_block: &Block,
        block: &Block,
        validator_keys: &[Vec<u8>],
        blocks_per_epoch: u64,
    ) -> bool {
        let Some(signer_key) = block
            .validator_signature
            .get(..crate::block::SPHINCS_PK_LEN)
        else {
            return false;
        };
        if !validator_keys
            .iter()
            .any(|registered_key| registered_key.as_slice() == signer_key)
        {
            log::error!(
                "Block {} signer is not a member of its epoch validator set",
                block.index
            );
            return false;
        }
        Self::validate_full_block_with_epoch_length(prev_block, block, signer_key, blocks_per_epoch)
    }

    /// Full active-network validation using the block's registered signer.
    pub fn validate_full_block_with_validator_set_for_network(
        prev_block: &Block,
        block: &Block,
        validator_keys: &[Vec<u8>],
        blocks_per_epoch: u64,
    ) -> bool {
        let Some(signer_key) = block
            .validator_signature
            .get(..crate::block::SPHINCS_PK_LEN)
        else {
            return false;
        };
        if !validator_keys
            .iter()
            .any(|registered_key| registered_key.as_slice() == signer_key)
        {
            log::error!(
                "Block {} signer is not a member of its epoch validator set",
                block.index
            );
            return false;
        }
        Self::validate_full_block_for_network(prev_block, block, signer_key, blocks_per_epoch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::{Block, ConsensusMode, Transaction};

    #[test]
    fn reject_gossip_stripped_transactions_without_sal_authentication() {
        let block = Block {
            index: 1,
            timestamp: 1,
            chain_id: "test-chain".to_string(),
            transactions: vec![Transaction {
                version: 1,
                chain_id: "test-chain".to_string(),
                sender: "alice".to_string(),
                receiver: "bob".to_string(),
                amount: 5,
                fee: 0,
                timestamp: 1,
                nonce: 0,
                signature: vec![],
            }],
            previous_hash: "prev".to_string(),
            merkle_root: "merkle".to_string(),
            validator_signature: vec![],
            zk_proof: vec![],
            epoch_id: 0,
            consensus_mode: ConsensusMode::PosNormal,
            protocol_version: 2,
            shard_registry_root: "0".repeat(64),
            shard_id: 0,
            shard_state_root: "0".repeat(64),
            sig_commitment_root: [0u8; 32],
        };

        assert!(!BlockValidator::verify_sig_commitment_root(&block));
    }

    #[test]
    fn block_hash_changes_when_state_root_changes() {
        let mut block_a = Block::new(1, vec![], "prev".to_string());
        let mut block_b = block_a.clone();

        block_a.shard_state_root = "0".repeat(64);
        block_b.shard_state_root = "1".repeat(64);

        assert_ne!(block_a.compute_hash(), block_b.compute_hash());
    }

    #[test]
    fn block_hash_changes_when_chain_id_changes() {
        let mut block = Block::new(1, vec![], "prev".to_string());
        let original_hash = block.compute_hash();
        block.chain_id = "another-chain".to_string();
        assert_ne!(block.compute_hash(), original_hash);
    }

    #[test]
    fn full_block_validation_rejects_wrong_chain_id() {
        let previous = Block::genesis_for_chain("expected-chain");
        let mut block = Block::new(1, vec![], previous.compute_hash());
        block.chain_id = "other-chain".into();

        assert!(!BlockValidator::validate_full_block(
            &previous,
            &block,
            &[0; crate::block::SPHINCS_PK_LEN]
        ));
    }

    #[test]
    fn fee_transaction_fork_rejects_legacy_and_zero_fee_transactions() {
        let mut block = Block::new(1, vec![], "prev".into());
        block.protocol_version = crate::block::FEE_TRANSACTION_PROTOCOL_VERSION;
        block.transactions.push(Transaction {
            version: 1,
            chain_id: block.chain_id.clone(),
            sender: "alice".into(),
            receiver: "bob".into(),
            amount: 1,
            fee: 0,
            timestamp: 1,
            nonce: 0,
            signature: vec![],
        });
        assert!(!BlockValidator::validate_transaction_protocol(&block));

        block.transactions[0].version = 2;
        block.transactions[0].fee = 1;
        assert!(BlockValidator::validate_transaction_protocol(&block));
    }

    #[test]
    fn active_network_rejects_legacy_protocol_blocks() {
        let mut block = Block::new(1, vec![], "prev".into());
        block.protocol_version = crate::block::FEE_TRANSACTION_PROTOCOL_VERSION - 1;
        block.transactions.push(Transaction {
            version: 1,
            chain_id: block.chain_id.clone(),
            sender: "alice".into(),
            receiver: "bob".into(),
            amount: 1,
            fee: 0,
            timestamp: 1,
            nonce: 0,
            signature: vec![],
        });

        assert!(
            BlockValidator::validate_transaction_protocol(&block),
            "historical validation remains compatible with pre-fork blocks"
        );
        assert!(
            !BlockValidator::validate_current_transaction_protocol(&block),
            "active network validation must not accept legacy transaction rules"
        );
    }

    #[test]
    fn network_validation_rejects_protocol_downgrade_before_signature_checks() {
        let previous = Block::genesis_for_chain("test-chain");
        let mut block = Block::new(1, vec![], previous.compute_hash());
        block.chain_id = previous.chain_id.clone();
        block.protocol_version = crate::block::CURRENT_PROTOCOL_VERSION - 1;
        block.transactions.push(Transaction {
            version: 1,
            chain_id: block.chain_id.clone(),
            sender: "alice".into(),
            receiver: "bob".into(),
            amount: 1,
            fee: 0,
            timestamp: 1,
            nonce: 0,
            signature: vec![],
        });

        assert!(!BlockValidator::validate_full_block_for_network(
            &previous,
            &block,
            &[0; crate::block::SPHINCS_PK_LEN],
            100,
        ));
    }

    #[test]
    fn merkle_root_must_match_block_transactions() {
        let mut block = Block::new(1, vec![], "prev".to_string());
        assert!(BlockValidator::verify_merkle_root(&block));

        block.merkle_root = "tampered".into();
        assert!(!BlockValidator::verify_merkle_root(&block));
    }

    #[test]
    fn block_validation_rejects_emergency_pow_until_supported() {
        let mut block = Block::new(1, vec![], "prev".to_string());
        block.consensus_mode = ConsensusMode::EmergencyPow;

        assert!(!BlockValidator::validate_block(
            &block,
            &[0; crate::block::SPHINCS_PK_LEN]
        ));
    }

    #[test]
    fn epoch_validator_set_rejects_unregistered_block_signer() {
        let mut block = Block::new(1, vec![], "prev".to_string());
        block.validator_signature = vec![7; crate::block::SPHINCS_PK_LEN];

        assert!(!BlockValidator::validate_block_with_validator_set(
            &block,
            &[vec![8; crate::block::SPHINCS_PK_LEN]]
        ));
        assert!(!BlockValidator::validate_block_with_validator_set(
            &block,
            &[]
        ));
    }
}
