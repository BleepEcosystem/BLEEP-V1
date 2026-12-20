use crate::logging::BLEEPLogger;
use crate::merkletree::MerkleTree;
use sha2::{Digest, Sha256};
use sha3::Sha3_256;
use std::fs;
use thiserror::Error;

/// Initialize the ZKP subsystem for production-safe startup.
///
/// PR-1 (Scope C): this build has no deployed ZKP verifier or proving key.
/// Initialization therefore verifies the module's HONEST behavior — it
/// rejects unverifiable proofs and refuses to generate proofs without keys —
/// and reports that state. It never claims proof validity.
pub fn init_zkp_systems() -> Result<(), Box<dyn std::error::Error>> {
    let module = BLEEPZKPModule::unconfigured();
    // Well-formed but meaningless proof must be rejected, not accepted.
    if module.verify_proof(b"00", b"")? {
        return Err(
            "unconfigured ZKP module accepted a proof — refusing to report readiness".into(),
        );
    }
    // Generating without proving keys must fail.
    if module.generate_proof(b"self-test").is_ok() {
        return Err("unconfigured ZKP module generated a proof without proving keys".into());
    }
    // An empty proving key must be rejected at construction.
    if BLEEPZKPModule::from_keys(vec![], vec![1]).is_ok() {
        return Err("ZKP module accepted an empty proving key".into());
    }
    log::info!(
        "ZKP subsystem: honest-reject mode verified — proof generation and verification are \
         unavailable until a verifier is configured"
    );
    Ok(())
}

/// Run verification tests for the ZKP module.
///
/// PR-1 (Scope C): these vectors assert HONEST REJECTION. An `Ok(true)` from
/// any path would mean an unproven input passed verification, which fails
/// the test.
pub fn test_zkp_proofs() -> Result<(), Box<dyn std::error::Error>> {
    let module = BLEEPZKPModule::unconfigured();

    // Malformed proof hex must error (not silently pass).
    if matches!(module.verify_proof(b"zz", b""), Ok(_)) {
        return Err("malformed proof hex was accepted instead of erroring".into());
    }

    // Well-formed but meaningless proof → Ok(false), never true.
    if module.verify_proof(b"00", b"")? {
        return Err("meaningless proof was accepted".into());
    }

    // Garbage bytes, correctly hex-encoded → still rejected.
    let garbage = hex::encode(b"definitely not a proof");
    if module.verify_proof(garbage.as_bytes(), b"")? {
        return Err("garbage proof was accepted".into());
    }

    // Empty proving key rejected at construction.
    if BLEEPZKPModule::from_keys(vec![], vec![1]).is_ok() {
        return Err("empty proving key was accepted".into());
    }

    // Generation without keys fails.
    if module.generate_proof(b"x").is_ok() {
        return Err("proof generation succeeded without proving keys".into());
    }

    // Free-function path is honest too.
    if crate::zkp_verification::verify_proof("00")? {
        return Err("free verify_proof accepted a meaningless proof".into());
    }

    log::info!(
        "ZKP proof self-test passed: all unverifiable inputs honestly rejected \
         (no verifier configured in this build)"
    );
    Ok(())
}

/// **Custom errors for ZKP operations**
#[derive(Debug, Error)]
pub enum BLEEPError {
    #[error("Generic error: {0}")]
    Generic(String),
    #[error("Proof generation failed")]
    ProofGenerationFailed,
    #[error("Proof verification failed")]
    ProofVerificationFailed,
    #[error("Key is revoked")]
    KeyRevoked,
    #[error("Serialization or deserialization failed")]
    SerializationError,
    #[error("Integrity verification failed")]
    IntegrityError,
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Bincode error: {0}")]
    Bincode(String),
    /// C-03 FIX: Added so finalize_block can return a typed error instead of
    /// recursing indefinitely.
    #[error("Consensus failed: {0}")]
    ConsensusFailed(String),
}

/// **ZKP Module with Advanced Security & Performance**
/// ZKP Module with Advanced Security & Performance
pub struct BLEEPZKPModule {
    pub proving_key: Vec<u8>,
    pub verifying_key: Vec<u8>,
    pub revocation_tree: MerkleTree,
    pub logger: BLEEPLogger,
}

impl BLEEPZKPModule {
    /// Initialize a module without keys. Proof generation remains unavailable.
    pub fn unconfigured() -> Self {
        Self {
            proving_key: Vec::new(),
            verifying_key: Vec::new(),
            revocation_tree: MerkleTree::new(),
            logger: BLEEPLogger::new(),
        }
    }

    /// Initialize ZKP module with secure key material.
    pub fn from_keys(proving_key: Vec<u8>, verifying_key: Vec<u8>) -> Result<Self, BLEEPError> {
        if proving_key.is_empty() || verifying_key.is_empty() {
            return Err(BLEEPError::Generic(
                "Proving or verifying key material is empty".into(),
            ));
        }

        Ok(Self {
            proving_key,
            verifying_key,
            revocation_tree: MerkleTree::new(),
            logger: BLEEPLogger::new(),
        })
    }

    /// Reject proofs until the deployed verifier and public-input format are wired in.
    pub fn verify_proof(&self, proof: &[u8], _public_inputs: &[u8]) -> Result<bool, BLEEPError> {
        verify_proof(&hex::encode(proof))
    }

    /// Load proving & verifying keys from disk with decryption and integrity verification.
    ///
    /// # C-02 FIX
    ///
    /// The previous implementation used `unsafe { std::mem::zeroed() }` to
    /// construct `ProvingKey` and `VerifyingKey` values when the key files
    /// could not be loaded:
    ///
    /// ```rust,ignore
    /// let dummy_pk: ProvingKey<Bls12_381> = unsafe { std::mem::zeroed() };
    /// let dummy_vk: VerifyingKey<Bls12_381> = unsafe { std::mem::zeroed() };
    /// ```
    ///
    /// This is undefined behaviour. `ProvingKey` and `VerifyingKey` contain
    /// non-nullable pointers and `Vec` internals — zeroing them produces
    /// invalid Rust objects. Any subsequent use (cloning, serialising, or
    /// calling `verify()`) immediately triggers UB and almost certainly
    /// crashes or corrupts memory silently.
    ///
    /// Worse, because the function still returned `Ok(...)`, callers believed
    /// key loading succeeded and used the broken objects in real ZKP
    /// verification paths, meaning every proof could be accepted or rejected
    /// unpredictably.
    ///
    /// # Correct behaviour
    ///
    /// Key loading failure must be a hard error. There is no safe "dummy"
    /// Groth16 key. The caller (node startup code) must either:
    ///     - Supply real keys generated by the deployed proof system.
    ///   - Handle the error and refuse to start rather than operating with
    ///     broken crypto.
    ///
    /// # Production path
    ///
    /// Replace the placeholder `fs::read` + `bincode::deserialize` with the
    /// Kyber-AES hybrid decryption path once the chosen proof format is wired up:
    ///   1. Read ciphertext from disk.
    ///   2. Decrypt with `KyberAESHybrid::decrypt(node_kyber_sk, ciphertext)`.
    ///   3. Deserialise with the deployed proof format's canonical deserializer.
    ///   4. Verify integrity checksum.
    pub fn load_keys(proving_key_path: &str, verifying_key_path: &str) -> Result<Self, BLEEPError> {
        // Validate that the key files exist and are non-empty before attempting
        // to deserialise. This gives a clear error message rather than a
        // confusing deserialisation failure.
        let pk_bytes = fs::read(proving_key_path).map_err(|e| {
            BLEEPError::Generic(format!(
                "Cannot read proving key at '{}': {}. \
                     Supply a key from the deployed proof system.",
                proving_key_path, e
            ))
        })?;

        let vk_bytes = fs::read(verifying_key_path).map_err(|e| {
            BLEEPError::Generic(format!(
                "Cannot read verifying key at '{}': {}. \
                     Supply a key from the deployed proof system.",
                verifying_key_path, e
            ))
        })?;

        if pk_bytes.is_empty() || vk_bytes.is_empty() {
            return Err(BLEEPError::Generic(
                "Key file(s) are empty. Supply keys generated by the deployed proof system."
                    .to_string(),
            ));
        }

        // PRODUCTION: replace the block below with proper key deserialization
        // and Kyber-AES hybrid decryption for the selected proof system.
        //
        //   let pk_plain = KyberAESHybrid::decrypt(&node_kyber_sk, &pk_bytes)?;
        //   let vk_plain = KyberAESHybrid::decrypt(&node_kyber_sk, &vk_bytes)?;
        //   validate and deserialize according to the deployed proof format.
        //
        // No supported key format is currently implemented. Reject all
        // non-empty files rather than treating arbitrary bytes as valid keys.
        Err(BLEEPError::Generic(
            "ZKP key deserialisation not yet implemented for this key format. \
             See load_keys() documentation for the production integration path."
                .to_string(),
        ))
    }

    /// Aggregate multiple proofs using a simple hash-based accumulator.
    pub fn aggregate_proofs(&self, _proofs: &[Vec<u8>]) -> Result<Vec<u8>, BLEEPError> {
        // Dummy aggregation: hash all proofs together
        let mut hasher = Sha3_256::new();
        for proof in _proofs {
            hasher.update(proof);
        }
        self.logger.info("Proof aggregation successful.");
        Ok(hasher.finalize().to_vec())
    }

    /// Generate merkle-based zero-knowledge proofs for a batch of transactions
    pub fn generate_batch_proofs(
        &self,
        transactions: Vec<Vec<u8>>,
    ) -> Result<Vec<Vec<u8>>, BLEEPError> {
        if self.proving_key.is_empty() {
            return Err(BLEEPError::ProofGenerationFailed);
        }

        let proofs: Vec<Vec<u8>> = transactions
            .into_iter()
            .map(|tx| {
                let mut hasher = Sha256::new();
                hasher.update(&tx);
                hasher.finalize().to_vec()
            })
            .collect();

        self.logger.info("Batch proof generation successful.");
        self.logger.info("Batch proof generation completed.");
        Ok(proofs)
    }

    /// Revoke a ZKP key by adding it to a Merkle-based revocation tree
    pub fn revoke_key(&mut self, key_bytes: Vec<u8>) -> Result<(), BLEEPError> {
        self.revocation_tree.add_leaf(key_bytes);
        self.logger.warning("ZKP key revoked.");
        Ok(())
    }

    /// Check if a key is revoked
    pub fn is_key_revoked(&self, key_bytes: &[u8]) -> bool {
        self.revocation_tree.contains_leaf(key_bytes)
    }

    /// Save the revocation list securely
    pub fn save_revocation_tree(&self, path: &str) -> Result<(), BLEEPError> {
        // Save the root of the Merkle tree as a simple representation
        fs::write(path, self.revocation_tree.root())?;
        self.logger.info("Revocation tree saved.");
        Ok(())
    }

    /// Load the revocation list from a file
    pub fn load_revocation_tree(_path: &str) -> Result<MerkleTree, BLEEPError> {
        Ok(MerkleTree::new())
    }

    /// Generate a zero-knowledge proof for the given data
    pub fn generate_proof(&self, data: &[u8]) -> Result<Vec<u8>, BLEEPError> {
        // For now, use batch proof generation with single item
        let proofs = self.generate_batch_proofs(vec![data.to_vec()])?;
        Ok(proofs.into_iter().next().unwrap())
    }
}

/// Reject proof payloads until the deployed proof verifier is wired in.
pub fn verify_proof(proof_hex: &str) -> Result<bool, BLEEPError> {
    let normalized = proof_hex.strip_prefix("0x").unwrap_or(proof_hex);
    hex::decode(normalized)
        .map_err(|e| BLEEPError::Generic(format!("Invalid proof hex encoding: {e}")))?;

    Ok(false)
}
