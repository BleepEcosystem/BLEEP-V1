use bleep_crypto::merkle_commitment::verify_merkle_path;
use serde::{Deserialize, Serialize};

/// Hash-based Merkle path for identity verification (post-quantum secure)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerklePath {
    pub leaf_hash: [u8; 32],
    pub root_hash: [u8; 32],
    pub proof_elements: Vec<[u8; 32]>,
    pub path_indices: Vec<bool>, // true = right, false = left
}

impl MerklePath {
    pub fn new(
        leaf_hash: [u8; 32],
        root_hash: [u8; 32],
        proof_elements: Vec<[u8; 32]>,
        path_indices: Vec<bool>,
    ) -> Self {
        Self {
            leaf_hash,
            root_hash,
            proof_elements,
            path_indices,
        }
    }

    /// Verify the Merkle path against a root obtained from a trusted source.
    pub fn verify(&self, trusted_root: &[u8; 32]) -> bool {
        if self.root_hash != *trusted_root {
            return false;
        }

        let depth = self.proof_elements.len();
        if self.path_indices.len() != depth || depth >= usize::BITS as usize {
            return false;
        }

        let Some(padded_len) = 1usize.checked_shl(depth as u32) else {
            return false;
        };
        let mut leaf_index = 0usize;
        for (level, is_right) in self.path_indices.iter().enumerate() {
            if *is_right {
                let Some(bit) = 1usize.checked_shl(level as u32) else {
                    return false;
                };
                leaf_index |= bit;
            }
        }

        verify_merkle_path(
            &self.root_hash,
            &self.leaf_hash,
            leaf_index,
            padded_len,
            &self.proof_elements,
        )
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct IdentityProof {
    pub merkle_path: MerklePath,
    pub leaf_hash: [u8; 32],
    pub proof: Vec<u8>, // SPHINCS+ signature proof
}

pub struct ProofOfIdentity;

impl ProofOfIdentity {
    /// Create a new identity proof system
    pub fn new() -> Result<Self, String> {
        Ok(Self)
    }

    /// Proof generation is unavailable until real Merkle paths and signatures
    /// can be produced; never return placeholder proof material.
    pub fn generate_proof(
        &self,
        _user_address: &str,
        _balance: u128,
        _nonce: u64,
    ) -> Result<IdentityProof, String> {
        Err("Identity proof generation is not implemented".into())
    }

    pub fn verify_proof(&self, _proof: &IdentityProof, _trusted_root: &[u8; 32]) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bleep_crypto::merkle_commitment::{merkle_hash_node, version_merkle_root};

    #[test]
    fn identity_proof_api_fails_closed_until_real_proofs_are_implemented() {
        let verifier = ProofOfIdentity::new().unwrap();
        assert!(verifier.generate_proof("alice", 1, 0).is_err());
        let fake = IdentityProof {
            merkle_path: MerklePath::new([0; 32], [0; 32], vec![], vec![]),
            leaf_hash: [0; 32],
            proof: vec![0; 64],
        };
        assert!(!verifier.verify_proof(&fake, &[0; 32]));
    }

    #[test]
    fn verifies_canonical_position_bound_path() {
        let leaf_hash = [1u8; 32];
        let sibling_at_level_0 = [2u8; 32];
        let sibling_at_level_1 = [3u8; 32];
        let left_parent = merkle_hash_node(&leaf_hash, &sibling_at_level_0, 1);
        let tree_root = merkle_hash_node(&sibling_at_level_1, &left_parent, 0);
        let proof = MerklePath::new(
            leaf_hash,
            version_merkle_root(&tree_root),
            vec![sibling_at_level_0, sibling_at_level_1],
            vec![false, true],
        );

        assert!(proof.verify(&version_merkle_root(&tree_root)));
    }

    #[test]
    fn rejects_path_direction_length_mismatch() {
        let proof = MerklePath::new([1u8; 32], [2u8; 32], vec![[3u8; 32]], vec![]);
        assert!(!proof.verify(&[2u8; 32]));
    }

    #[test]
    fn rejects_unrepresentable_path_depth() {
        let proof = MerklePath::new(
            [1u8; 32],
            [2u8; 32],
            vec![[3u8; 32]; usize::BITS as usize],
            vec![false; usize::BITS as usize],
        );
        assert!(!proof.verify(&[2u8; 32]));
    }
}
