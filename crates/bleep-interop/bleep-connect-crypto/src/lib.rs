//! # bleep-connect-crypto
//!
//! Production-grade quantum-resistant and classical cryptography for BLEEP Connect.
//!
//! ## Algorithms
//! - **SPHINCS+**: Hash-based post-quantum signature scheme (signing/verification)
//! - **ML-KEM-1024**: Post-quantum key encapsulation mechanism (encryption)
//! - **SPHINCS+**: Hash-based post-quantum signatures for all signing paths
//! - **AES-256-GCM**: Authenticated symmetric encryption
//! - **BLAKE2b / SHA-256 / SHA-3**: Hashing

use aes_gcm::{
    aead::{Aead, AeadCore, KeyInit},
    Aes256Gcm, Key, Nonce,
};
use blake2::Blake2b512;
use bleep_crypto::merkle_commitment::merkle_root_from_hashes;
use hkdf::Hkdf;
use pqcrypto_mlkem::mlkem1024;
use pqcrypto_sphincsplus::sphincsshake256fsimple;
use pqcrypto_traits::kem::{Ciphertext, PublicKey as KemPk, SecretKey as KemSk, SharedSecret};
use pqcrypto_traits::sign::{DetachedSignature, PublicKey as SignPk, SecretKey as SignSk};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};
use sha3::Sha3_256;
use thiserror::Error;
use zeroize::ZeroizeOnDrop;

/// Errors from cryptographic operations.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("Signature verification failed")]
    SignatureVerificationFailed,
    #[error("Decryption failed")]
    DecryptionFailed,
    #[error("Key derivation failed: {0}")]
    KeyDerivationFailed(String),
    #[error("Invalid key length: expected {expected}, got {got}")]
    InvalidKeyLength { expected: usize, got: usize },
    #[error("Invalid ciphertext")]
    InvalidCiphertext,
    #[error("Random number generation failed")]
    RngFailed,
    #[error("SPHINCS+ error: {0}")]
    SphincsError(String),
}

pub type CryptoResult<T> = Result<T, CryptoError>;

// ─────────────────────────────────────────────────────────────────────────────
// QUANTUM KEY PAIR (SPHINCS+ signing + ML-KEM-1024 KEM)
// ─────────────────────────────────────────────────────────────────────────────

/// A post-quantum keypair: SPHINCS+ for signing, ML-KEM-1024 for key encapsulation.
#[derive(ZeroizeOnDrop)]
pub struct QuantumKeyPair {
    /// SPHINCS+ signing secret key bytes
    sign_sk: Vec<u8>,
    /// SPHINCS+ signing public key bytes (kept with the pair for convenience)
    sign_pk: Vec<u8>,
    /// ML-KEM-1024 secret key bytes
    kem_sk: Vec<u8>,
    /// ML-KEM-1024 public key bytes
    kem_pk: Vec<u8>,
}

impl QuantumKeyPair {
    /// Generate a fresh quantum keypair using OS randomness.
    pub fn generate() -> Self {
        let (sign_pk, sign_sk) = sphincsshake256fsimple::keypair();
        let (kem_pk, kem_sk) = mlkem1024::keypair();
        Self {
            sign_sk: sign_sk.as_bytes().to_vec(),
            sign_pk: sign_pk.as_bytes().to_vec(),
            kem_sk: kem_sk.as_bytes().to_vec(),
            kem_pk: kem_pk.as_bytes().to_vec(),
        }
    }

    /// Return the SPHINCS+ public key bytes (for sharing).
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.sign_pk
    }

    /// Sign a message with SPHINCS+. Returns a detached signature.
    pub fn sign(&self, message: &[u8]) -> CryptoResult<QuantumSignature> {
        let sk = sphincsshake256fsimple::SecretKey::from_bytes(&self.sign_sk).map_err(|_| {
            CryptoError::InvalidKeyLength {
                expected: sphincsshake256fsimple::secret_key_bytes(),
                got: self.sign_sk.len(),
            }
        })?;
        let sig = sphincsshake256fsimple::detached_sign(message, &sk);
        Ok(QuantumSignature {
            bytes: sig.as_bytes().to_vec(),
        })
    }

    /// Encrypt data using ML-KEM-1024 + AES-256-GCM hybrid encryption.
    /// The returned payload contains the ML-KEM encapsulation, AES-GCM
    /// ciphertext, and random HKDF salt required for decryption.
    pub fn encrypt(&self, plaintext: &[u8]) -> CryptoResult<EncryptedPayload> {
        let pk = mlkem1024::PublicKey::from_bytes(&self.kem_pk).map_err(|_| {
            CryptoError::InvalidKeyLength {
                expected: mlkem1024::public_key_bytes(),
                got: self.kem_pk.len(),
            }
        })?;
        let (shared_secret, kem_ciphertext) = mlkem1024::encapsulate(&pk);
        let mut hkdf_salt = [0u8; 32];
        OsRng.fill_bytes(&mut hkdf_salt);
        let aes_key = derive_aes_key(shared_secret.as_bytes(), &hkdf_salt)?;
        let encrypted = aes_gcm_encrypt(&aes_key, plaintext)?;
        Ok(EncryptedPayload {
            kem_ciphertext: kem_ciphertext.as_bytes().to_vec(),
            aes_ciphertext: encrypted,
            hkdf_salt: hkdf_salt.to_vec(),
        })
    }

    /// Decrypt a payload encrypted with our KEM public key.
    pub fn decrypt(&self, payload: &EncryptedPayload) -> CryptoResult<Vec<u8>> {
        let sk = mlkem1024::SecretKey::from_bytes(&self.kem_sk).map_err(|_| {
            CryptoError::InvalidKeyLength {
                expected: mlkem1024::secret_key_bytes(),
                got: self.kem_sk.len(),
            }
        })?;
        let ct = mlkem1024::Ciphertext::from_bytes(&payload.kem_ciphertext)
            .map_err(|_| CryptoError::InvalidCiphertext)?;
        if payload.hkdf_salt.len() != 32 {
            return Err(CryptoError::InvalidCiphertext);
        }
        let shared_secret = mlkem1024::decapsulate(&ct, &sk);
        let aes_key = derive_aes_key(shared_secret.as_bytes(), &payload.hkdf_salt)?;
        aes_gcm_decrypt(&aes_key, &payload.aes_ciphertext)
    }
}

/// A detached SPHINCS+ signature.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuantumSignature {
    pub bytes: Vec<u8>,
}

/// Encrypted payload: ML-KEM encapsulation, AES-256-GCM ciphertext, and HKDF salt.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedPayload {
    pub kem_ciphertext: Vec<u8>,
    pub aes_ciphertext: Vec<u8>,
    pub hkdf_salt: Vec<u8>,
}

/// A public-only quantum verifier (for verifying signatures without the secret key).
pub struct QuantumVerifier {
    sign_pk: Vec<u8>,
}

impl QuantumVerifier {
    pub fn new(sign_pk_bytes: &[u8]) -> Self {
        Self {
            sign_pk: sign_pk_bytes.to_vec(),
        }
    }

    /// Verify a SPHINCS+ detached signature over `message`.
    pub fn verify_sphincs(&self, message: &[u8], signature: &QuantumSignature) -> bool {
        let pk = match sphincsshake256fsimple::PublicKey::from_bytes(&self.sign_pk) {
            Ok(k) => k,
            Err(_) => return false,
        };
        let sig = match sphincsshake256fsimple::DetachedSignature::from_bytes(&signature.bytes) {
            Ok(s) => s,
            Err(_) => return false,
        };
        sphincsshake256fsimple::verify_detached_signature(&sig, message, &pk).is_ok()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// POST-QUANTUM SIGNING (legacy type name retained for API compatibility)
// ─────────────────────────────────────────────────────────────────────────────

/// A SPHINCS+-SHAKE-256f-simple keypair.
///
/// The legacy `ClassicalKeyPair` name remains source-compatible, but this type
/// creates and verifies only SPHINCS+ signatures.
pub struct ClassicalKeyPair {
    signing_key: Vec<u8>,
    verifying_key: Vec<u8>,
}

impl ClassicalKeyPair {
    pub fn generate() -> Self {
        let (verifying_key, signing_key) = sphincsshake256fsimple::keypair();
        Self {
            signing_key: signing_key.as_bytes().to_vec(),
            verifying_key: verifying_key.as_bytes().to_vec(),
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> CryptoResult<Self> {
        let secret_len = sphincsshake256fsimple::secret_key_bytes();
        let public_len = sphincsshake256fsimple::public_key_bytes();
        if bytes.len() != secret_len + public_len {
            return Err(CryptoError::InvalidKeyLength {
                expected: secret_len + public_len,
                got: bytes.len(),
            });
        }
        let signing_key = sphincsshake256fsimple::SecretKey::from_bytes(&bytes[..secret_len])
            .map_err(|e| CryptoError::SphincsError(e.to_string()))?;
        let verifying_key = sphincsshake256fsimple::PublicKey::from_bytes(&bytes[secret_len..])
            .map_err(|e| CryptoError::SphincsError(e.to_string()))?;
        Ok(Self {
            signing_key: signing_key.as_bytes().to_vec(),
            verifying_key: verifying_key.as_bytes().to_vec(),
        })
    }

    /// Serialize the secret and public key together for persistence.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.signing_key.len() + self.verifying_key.len());
        bytes.extend_from_slice(&self.signing_key);
        bytes.extend_from_slice(&self.verifying_key);
        bytes
    }

    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.verifying_key.clone()
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signing_key = sphincsshake256fsimple::SecretKey::from_bytes(&self.signing_key)
            .expect("SPHINCS+ keypair contains a valid secret key");
        sphincsshake256fsimple::detached_sign(message, &signing_key)
            .as_bytes()
            .to_vec()
    }

    pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> CryptoResult<bool> {
        let vk = sphincsshake256fsimple::PublicKey::from_bytes(public_key)
            .map_err(|e| CryptoError::SphincsError(e.to_string()))?;
        let sig = sphincsshake256fsimple::DetachedSignature::from_bytes(signature)
            .map_err(|e| CryptoError::SphincsError(e.to_string()))?;
        Ok(sphincsshake256fsimple::verify_detached_signature(&sig, message, &vk).is_ok())
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// HASHING UTILITIES
// ─────────────────────────────────────────────────────────────────────────────

/// SHA-256 hash of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// SHA-3-256 hash of `data`.
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(data);
    h.finalize().into()
}

/// BLAKE2b-512 hash of `data`, truncated to 32 bytes.
pub fn blake2b_32(data: &[u8]) -> [u8; 32] {
    let mut h = Blake2b512::new();
    h.update(data);
    let result = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result[..32]);
    out
}

/// BLAKE2b-512 hash of `data`.
pub fn blake3_hash(data: &[u8]) -> [u8; 32] {
    blake2b_32(data)
}

/// Compute the canonical, domain-separated Merkle root from pre-hashed leaves.
///
/// Empty input or a leaf count whose padded tree width overflows returns `None`.
pub fn merkle_root(leaves: &[[u8; 32]]) -> Option<[u8; 32]> {
    merkle_root_from_hashes(leaves)
}

// ─────────────────────────────────────────────────────────────────────────────
// INTERNAL HELPERS
// ─────────────────────────────────────────────────────────────────────────────

fn derive_aes_key(shared_secret: &[u8], salt: &[u8]) -> CryptoResult<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), shared_secret);
    let mut key = [0u8; 32];
    hk.expand(b"BLEEP/BleepConnect/ML-KEM-1024/AES-256-GCM/v1", &mut key)
        .map_err(|e| CryptoError::KeyDerivationFailed(e.to_string()))?;
    Ok(key)
}

fn aes_gcm_encrypt(key: &[u8; 32], plaintext: &[u8]) -> CryptoResult<Vec<u8>> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let mut ciphertext = cipher
        .encrypt(&nonce, plaintext)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    // Prepend 12-byte nonce to ciphertext
    let mut output = nonce.to_vec();
    output.append(&mut ciphertext);
    Ok(output)
}

fn aes_gcm_decrypt(key: &[u8; 32], data: &[u8]) -> CryptoResult<Vec<u8>> {
    if data.len() < 12 {
        return Err(CryptoError::InvalidCiphertext);
    }
    let nonce = Nonce::from_slice(&data[..12]);
    let ciphertext = &data[12..];
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| CryptoError::DecryptionFailed)
}

// ─────────────────────────────────────────────────────────────────────────────
// VALIDATOR MULTI-SIG AGGREGATION
// ─────────────────────────────────────────────────────────────────────────────

/// Aggregate multiple SPHINCS+ validator signatures into a compact representation.
/// Returns the concatenated signatures and public keys; verification checks
/// that at least `threshold` distinct validators signed correctly.
pub struct ValidatorMultiSig {
    pub signatures: Vec<Vec<u8>>,
    pub public_keys: Vec<Vec<u8>>,
    pub message_hash: [u8; 32],
}

impl ValidatorMultiSig {
    pub fn new(message: &[u8]) -> Self {
        Self {
            signatures: Vec::new(),
            public_keys: Vec::new(),
            message_hash: sha256(message),
        }
    }

    pub fn add_signature(&mut self, public_key: Vec<u8>, signature: Vec<u8>) {
        self.public_keys.push(public_key);
        self.signatures.push(signature);
    }

    /// Verify that at least `threshold` signatures are valid.
    pub fn verify_threshold(&self, threshold: usize) -> bool {
        use std::collections::BTreeMap;

        let mut seen: BTreeMap<&[u8], bool> = BTreeMap::new();
        for (pk, sig) in self.public_keys.iter().zip(self.signatures.iter()) {
            if seen.contains_key(pk.as_slice()) {
                continue;
            }
            let valid = ClassicalKeyPair::verify(pk, &self.message_hash, sig).unwrap_or(false);
            seen.insert(pk.as_slice(), valid);
        }

        seen.values().filter(|valid| **valid).count() >= threshold
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_quantum_sign_verify() {
        let kp = QuantumKeyPair::generate();
        let msg = b"cross-chain transfer payload";
        let sig = kp.sign(msg).expect("sign failed");
        let verifier = QuantumVerifier::new(kp.public_key_bytes());
        assert!(verifier.verify_sphincs(msg, &sig));
        // Tampered message must fail
        let sig2 = kp.sign(b"different message").expect("sign failed");
        assert!(!verifier.verify_sphincs(msg, &sig2));
    }

    #[test]
    fn test_quantum_encrypt_decrypt() {
        let kp = QuantumKeyPair::generate();
        let plaintext = b"secret cross-chain data";
        let enc = kp.encrypt(plaintext).expect("encrypt failed");
        let second_enc = kp.encrypt(plaintext).expect("encrypt failed");
        assert_eq!(enc.hkdf_salt.len(), 32);
        assert_ne!(enc.hkdf_salt, second_enc.hkdf_salt);
        let dec = kp.decrypt(&enc).expect("decrypt failed");
        assert_eq!(dec, plaintext);

        let mut tampered_salt = enc;
        tampered_salt.hkdf_salt[0] ^= 1;
        assert!(kp.decrypt(&tampered_salt).is_err());
    }

    #[test]
    fn test_quantum_signing_keypair() {
        let kp = ClassicalKeyPair::generate();
        let msg = b"evm compatible message";
        let sig = kp.sign(msg);
        assert!(ClassicalKeyPair::verify(&kp.public_key_bytes(), msg, &sig).unwrap());
    }

    #[test]
    fn test_merkle_root() {
        let leaves: Vec<[u8; 32]> = (0u8..4).map(|i| sha256(&[i])).collect();
        let root = merkle_root(&leaves).unwrap();
        assert_ne!(root, [0u8; 32]);
        // Same leaves, same root
        let root2 = merkle_root(&leaves);
        assert_eq!(Some(root), root2);
        assert_eq!(
            Some(root),
            bleep_crypto::merkle_commitment::merkle_root_from_hashes(&leaves)
        );
    }

    #[test]
    fn test_merkle_root_rejects_empty_tree() {
        assert_eq!(merkle_root(&[]), None);
    }

    #[test]
    fn test_validator_multisig() {
        let kp1 = ClassicalKeyPair::generate();
        let kp2 = ClassicalKeyPair::generate();
        let kp3 = ClassicalKeyPair::generate();
        let msg = b"commit block 42";
        let mut multi = ValidatorMultiSig::new(msg);
        multi.add_signature(kp1.public_key_bytes(), kp1.sign(&sha256(msg)));
        multi.add_signature(kp2.public_key_bytes(), kp2.sign(&sha256(msg)));
        multi.add_signature(kp3.public_key_bytes(), kp3.sign(&sha256(msg)));
        // Threshold 2 of 3 must pass
        assert!(multi.verify_threshold(2));
        // Threshold 4 of 3 must fail
        assert!(!multi.verify_threshold(4));
    }

    #[test]
    fn test_validator_multisig_counts_each_public_key_once() {
        let kp = ClassicalKeyPair::generate();
        let msg = b"deduplicated validator vote";
        let signature = kp.sign(&sha256(msg));
        let mut multi = ValidatorMultiSig::new(msg);
        multi.add_signature(kp.public_key_bytes(), signature.clone());
        multi.add_signature(kp.public_key_bytes(), signature);

        assert!(multi.verify_threshold(1));
        assert!(!multi.verify_threshold(2));
    }
}
