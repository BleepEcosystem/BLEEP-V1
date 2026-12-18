//! Production post-quantum and classical cryptography for bleep-p2p.
//!
//! Algorithms used:
//! - Key encapsulation : ML-KEM-1024
//! - Signatures        : SPHINCS+-SHAKE-256f-simple (FIPS 205, security level 5)
//! - Signatures        : SPHINCS+-SHAKE-256f-simple for all protocol authentication
//! - Symmetric         : AES-256-GCM with random 12-byte nonce prepended
//! - KDF               : HKDF-SHA256

use aes_gcm::{
    aead::{Aead, AeadCore, KeyInit, OsRng as AeadOsRng},
    Aes256Gcm, Key, Nonce,
};
use hkdf::Hkdf;
use pqcrypto_mlkem::mlkem1024;
use pqcrypto_sphincsplus::sphincsshake256fsimple as sphincs;
use pqcrypto_traits::{
    kem::{Ciphertext as KemCiphertext, PublicKey as KemPk, SecretKey as KemSk, SharedSecret},
    sign::{PublicKey as SignPk, SecretKey as SignSk, SignedMessage},
};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{P2PError, P2PResult};

// ─────────────────────────────────────────────────────────────────────────────
// KYBER KEY ENCAPSULATION
// ─────────────────────────────────────────────────────────────────────────────

/// ML-KEM-1024 public key.
#[derive(Clone)]
pub struct KyberPublicKey(pub Vec<u8>);

/// ML-KEM-1024 secret key. Contents are zeroized on drop. Not publicly readable.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct KyberSecretKey(Vec<u8>);

impl KyberSecretKey {
    pub fn from_bytes(bytes: &[u8]) -> P2PResult<Self> {
        let secret_key = mlkem1024::SecretKey::from_bytes(bytes)
            .map_err(|e| P2PError::Crypto(format!("ML-KEM secret key parse: {e}")))?;
        Ok(Self(secret_key.as_bytes().to_vec()))
    }

    pub(crate) fn expose(&self) -> &[u8] {
        &self.0
    }
}

/// A generated ML-KEM-1024 keypair.
#[derive(Clone)]
pub struct KyberKeypair {
    pub public_key: KyberPublicKey,
    pub(crate) secret_key: KyberSecretKey,
}

impl KyberKeypair {
    /// Generate a fresh ML-KEM-1024 keypair.
    pub fn generate() -> Self {
        let (pk, sk) = mlkem1024::keypair();
        KyberKeypair {
            public_key: KyberPublicKey(pk.as_bytes().to_vec()),
            secret_key: KyberSecretKey::from_bytes(sk.as_bytes())
                .expect("ML-KEM keypair generator returns a valid secret key"),
        }
    }
}

/// Encapsulate a shared secret to `recipient_pk`.
/// Returns `(ciphertext_bytes, shared_secret_bytes)`.
pub fn kyber_encapsulate(recipient_pk_bytes: &[u8]) -> P2PResult<(Vec<u8>, Vec<u8>)> {
    let pk = mlkem1024::PublicKey::from_bytes(recipient_pk_bytes)
        .map_err(|e| P2PError::Crypto(format!("ML-KEM public key parse: {e}")))?;
    let (ss, ct) = mlkem1024::encapsulate(&pk);
    Ok((ct.as_bytes().to_vec(), ss.as_bytes().to_vec()))
}

/// Decapsulate to recover the shared secret.
pub fn kyber_decapsulate(ciphertext_bytes: &[u8], sk_bytes: &[u8]) -> P2PResult<Vec<u8>> {
    let ct = mlkem1024::Ciphertext::from_bytes(ciphertext_bytes)
        .map_err(|e| P2PError::Crypto(format!("ML-KEM ciphertext parse: {e}")))?;
    let sk = mlkem1024::SecretKey::from_bytes(sk_bytes)
        .map_err(|e| P2PError::Crypto(format!("ML-KEM secret key parse: {e}")))?;
    let ss = mlkem1024::decapsulate(&ct, &sk);
    Ok(ss.as_bytes().to_vec())
}

// ─────────────────────────────────────────────────────────────────────────────
// SPHINCS+ SIGNATURES
// ─────────────────────────────────────────────────────────────────────────────

/// SPHINCS+-SHAKE-256f-simple public key.
#[derive(Clone, Debug)]
pub struct SphincsPublicKey(pub Vec<u8>);

/// SPHINCS+-SHAKE-256f-simple secret key. Contents are zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SphincsSecretKey(Vec<u8>);

impl SphincsSecretKey {
    pub fn from_bytes(bytes: &[u8]) -> P2PResult<Self> {
        let secret_key = sphincs::SecretKey::from_bytes(bytes)
            .map_err(|e| P2PError::Crypto(format!("SPHINCS+ sk parse: {e}")))?;
        Ok(Self(secret_key.as_bytes().to_vec()))
    }

    pub(crate) fn expose(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Clone)]
pub struct SphincsKeypair {
    pub public_key: SphincsPublicKey,
    pub(crate) secret_key: SphincsSecretKey,
}

impl SphincsKeypair {
    pub fn generate() -> Self {
        let (pk, sk) = sphincs::keypair();
        SphincsKeypair {
            public_key: SphincsPublicKey(pk.as_bytes().to_vec()),
            secret_key: SphincsSecretKey::from_bytes(sk.as_bytes())
                .expect("SPHINCS+ keypair generator returns a valid secret key"),
        }
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        sphincs_sign(message, self.secret_key.expose()).expect("SPHINCS+ signing failed")
    }

    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.public_key.0.clone()
    }
}

/// Sign `message` with SPHINCS+ and return the detached signature bytes.
pub fn sphincs_sign(message: &[u8], sk_bytes: &[u8]) -> P2PResult<Vec<u8>> {
    let sk = sphincs::SecretKey::from_bytes(sk_bytes)
        .map_err(|e| P2PError::Crypto(format!("SPHINCS+ sk parse: {e}")))?;
    let signed = sphincs::sign(message, &sk);
    // Extract detached signature: signed_message = signature ‖ message
    let sig_len = signed.as_bytes().len() - message.len();
    Ok(signed.as_bytes()[..sig_len].to_vec())
}

/// Verify a detached SPHINCS+ signature.
pub fn sphincs_verify(message: &[u8], signature_bytes: &[u8], pk_bytes: &[u8]) -> P2PResult<()> {
    let pk = sphincs::PublicKey::from_bytes(pk_bytes)
        .map_err(|e| P2PError::Crypto(format!("SPHINCS+ pk parse: {e}")))?;
    // Re-assemble signed message = signature ‖ message
    let mut signed_bytes = signature_bytes.to_vec();
    signed_bytes.extend_from_slice(message);
    let signed = sphincs::SignedMessage::from_bytes(&signed_bytes)
        .map_err(|e| P2PError::Crypto(format!("SPHINCS+ signed parse: {e}")))?;
    sphincs::open(&signed, &pk)
        .map(|_| ())
        .map_err(|_| P2PError::AuthenticationFailed)
}

/// Verify a SPHINCS+ signature.
pub fn sphincs_verify_message(
    message: &[u8],
    signature_bytes: &[u8],
    public_key_bytes: &[u8],
) -> P2PResult<()> {
    sphincs_verify(message, signature_bytes, public_key_bytes)
}

// ─────────────────────────────────────────────────────────────────────────────
// SYMMETRIC ENCRYPTION — AES-256-GCM + HKDF
// ─────────────────────────────────────────────────────────────────────────────

/// Derive a 32-byte symmetric key from `ikm` using HKDF-SHA256.
/// `info` is a domain-separation label (e.g., b"bleep-p2p-session-key").
pub fn derive_key(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<sha2::Sha256>::new(Some(salt), ikm);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm)
        .expect("HKDF expand should not fail for 32-byte output");
    okm
}

/// Encrypt `plaintext` with AES-256-GCM.
/// Returns `nonce (12 bytes) ‖ ciphertext`.
pub fn aes_gcm_encrypt(key: &[u8; 32], plaintext: &[u8]) -> P2PResult<Vec<u8>> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let nonce = Aes256Gcm::generate_nonce(&mut AeadOsRng);
    let ciphertext = cipher
        .encrypt(&nonce, plaintext)
        .map_err(|e| P2PError::Crypto(format!("AES-GCM encrypt: {e}")))?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt `nonce ‖ ciphertext` with AES-256-GCM.
pub fn aes_gcm_decrypt(key: &[u8; 32], nonce_and_ciphertext: &[u8]) -> P2PResult<Vec<u8>> {
    if nonce_and_ciphertext.len() < 12 {
        return Err(P2PError::DecryptionFailed);
    }
    let (nonce_bytes, ciphertext) = nonce_and_ciphertext.split_at(12);
    let nonce = Nonce::from_slice(nonce_bytes);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| P2PError::DecryptionFailed)
}

// ─────────────────────────────────────────────────────────────────────────────
// SESSION KEY MATERIAL
// ─────────────────────────────────────────────────────────────────────────────

/// An ML-KEM-derived session key shared between two peers.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SessionKey {
    pub key_material: [u8; 32],
    pub peer_id_bytes: Vec<u8>,
}

impl SessionKey {
    /// Derive a session key from an ML-KEM shared secret and a peer-specific salt.
    pub fn from_shared_secret(shared_secret: &[u8], peer_id_bytes: &[u8]) -> Self {
        let key_material = derive_key(shared_secret, peer_id_bytes, b"bleep-p2p-session-v1");
        SessionKey {
            key_material,
            peer_id_bytes: peer_id_bytes.to_vec(),
        }
    }

    pub fn encrypt(&self, plaintext: &[u8]) -> P2PResult<Vec<u8>> {
        aes_gcm_encrypt(&self.key_material, plaintext)
    }

    pub fn decrypt(&self, nonce_and_ct: &[u8]) -> P2PResult<Vec<u8>> {
        aes_gcm_decrypt(&self.key_material, nonce_and_ct)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// PROOF OF IDENTITY (ZK-lite Schnorr-like commitment)
// ─────────────────────────────────────────────────────────────────────────────

/// A non-interactive proof-of-identity built on SPHINCS+ + SHA-256 Fiat-Shamir.
///
/// The prover demonstrates knowledge of the signing key for `public_key` by:
/// 1. Generating a random commitment `R = r·G`.
/// 2. Computing challenge `c = SHA-256(R ‖ public_key ‖ context)`.
/// 3. Signing the challenge with the node's SPHINCS+ secret key.
pub struct ProofOfIdentity {
    /// The challenge that was signed.
    pub challenge: Vec<u8>,
    /// The SPHINCS+ signature over the challenge.
    pub signature: Vec<u8>,
    /// The signer's SPHINCS+ public key.
    pub public_key: Vec<u8>,
}

impl ProofOfIdentity {
    /// Create a proof of identity for `context` (e.g., `b"bleep-p2p-handshake"` ‖ peer_nonce).
    pub fn create(keypair: &SphincsKeypair, context: &[u8]) -> Self {
        // Challenge = SHA-256(public_key ‖ context ‖ random_nonce)
        let mut rng_bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut rng_bytes);
        let mut hasher = Sha256::new();
        hasher.update(keypair.public_key_bytes());
        hasher.update(context);
        hasher.update(rng_bytes);
        let challenge = hasher.finalize().to_vec();

        let signature = keypair.sign(&challenge);
        ProofOfIdentity {
            challenge,
            signature,
            public_key: keypair.public_key_bytes(),
        }
    }

    /// Verify the proof.
    pub fn verify(&self) -> P2PResult<()> {
        sphincs_verify(&self.challenge, &self.signature, &self.public_key)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// NODE IDENTITY — SPHINCS+ + KYBER
// ─────────────────────────────────────────────────────────────────────────────

/// A complete node identity that holds both classical and post-quantum keys.
pub struct NodeIdentity {
    pub identity_keypair: SphincsKeypair,
    pub sphincs_keypair: SphincsKeypair,
    pub kyber_keypair: KyberKeypair,
}

impl NodeIdentity {
    pub fn generate() -> Self {
        let identity_keypair = SphincsKeypair::generate();
        NodeIdentity {
            sphincs_keypair: identity_keypair.clone(),
            identity_keypair,
            kyber_keypair: KyberKeypair::generate(),
        }
    }

    pub fn load_or_generate(path: impl AsRef<Path>) -> P2PResult<Self> {
        let path = path.as_ref();
        if path.exists() {
            return Self::load(path);
        }

        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent)?;
        }

        let identity = Self::generate();
        let persisted = PersistedNodeIdentity {
            version: 1,
            sphincs_public_key: identity.identity_keypair.public_key_bytes(),
            sphincs_secret_key: identity.identity_keypair.secret_key.expose().to_vec(),
            kyber_public_key: identity.kyber_keypair.public_key.0.clone(),
            kyber_secret_key: identity.kyber_keypair.secret_key.expose().to_vec(),
        };
        let bytes = bincode::serde::encode_to_vec(&persisted, bincode::config::standard())
            .map_err(|error| P2PError::Serialization(error.to_string()))?;

        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }

        match options.open(path) {
            Ok(mut file) => {
                if let Err(error) = file.write_all(&bytes).and_then(|_| file.sync_all()) {
                    drop(file);
                    let _ = fs::remove_file(path);
                    return Err(P2PError::Io(error));
                }
                Ok(identity)
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Self::load(path),
            Err(error) => Err(P2PError::Io(error)),
        }
    }

    fn load(path: &Path) -> P2PResult<Self> {
        let file = File::open(path)?;
        let metadata = file.metadata()?;
        if metadata.len() > 16 * 1024 {
            return Err(P2PError::Crypto(
                "Persisted P2P identity exceeds the maximum supported size".into(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.mode() & 0o077 != 0 {
                return Err(P2PError::Crypto(
                    "Persisted P2P identity permissions must be restricted to the owner".into(),
                ));
            }
        }

        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        file.take(16 * 1024 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > 16 * 1024 {
            return Err(P2PError::Crypto(
                "Persisted P2P identity exceeds the maximum supported size".into(),
            ));
        }
        let (persisted, consumed): (PersistedNodeIdentity, usize) =
            bincode::serde::decode_from_slice(
                &bytes,
                bincode::config::standard().with_limit::<{ 64 * 1024 * 1024 }>(),
            )
            .map_err(|error| P2PError::Serialization(error.to_string()))?;
        if consumed != bytes.len() || persisted.version != 1 {
            return Err(P2PError::Crypto(
                "Persisted P2P identity has an unsupported format".into(),
            ));
        }

        let sphincs_public = sphincs::PublicKey::from_bytes(&persisted.sphincs_public_key)
            .map_err(|error| P2PError::Crypto(format!("SPHINCS+ public key parse: {error}")))?;
        let sphincs_secret = SphincsSecretKey::from_bytes(&persisted.sphincs_secret_key)?;
        let identity_keypair = SphincsKeypair {
            public_key: SphincsPublicKey(sphincs_public.as_bytes().to_vec()),
            secret_key: sphincs_secret,
        };
        let challenge = b"BLEEP persisted P2P identity validation";
        sphincs_verify(
            challenge,
            &identity_keypair.sign(challenge),
            &identity_keypair.public_key_bytes(),
        )?;

        let kyber_public = mlkem1024::PublicKey::from_bytes(&persisted.kyber_public_key)
            .map_err(|error| P2PError::Crypto(format!("ML-KEM public key parse: {error}")))?;
        let kyber_secret = KyberSecretKey::from_bytes(&persisted.kyber_secret_key)?;
        let (ciphertext, shared_secret) = kyber_encapsulate(kyber_public.as_bytes())?;
        if kyber_decapsulate(&ciphertext, kyber_secret.expose())? != shared_secret {
            return Err(P2PError::Crypto(
                "Persisted ML-KEM public and secret keys do not match".into(),
            ));
        }

        Ok(NodeIdentity {
            sphincs_keypair: identity_keypair.clone(),
            identity_keypair,
            kyber_keypair: KyberKeypair {
                public_key: KyberPublicKey(kyber_public.as_bytes().to_vec()),
                secret_key: kyber_secret,
            },
        })
    }

    /// Derive the NodeId from the SPHINCS+ public key.
    pub fn node_id(&self) -> crate::types::NodeId {
        crate::types::NodeId::from_bytes(&self.identity_keypair.public_key_bytes())
    }

    /// Sign message with SPHINCS+ for quantum-safe gossip authentication.
    pub fn sign_identity(&self, message: &[u8]) -> Vec<u8> {
        self.identity_keypair.sign(message)
    }

    /// Sign message with SPHINCS+ (quantum-safe — used for identity proofs).
    pub fn sign_sphincs(&self, message: &[u8]) -> P2PResult<Vec<u8>> {
        sphincs_sign(message, self.identity_keypair.secret_key.expose())
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PersistedNodeIdentity {
    version: u8,
    sphincs_public_key: Vec<u8>,
    sphincs_secret_key: Vec<u8>,
    kyber_public_key: Vec<u8>,
    kyber_secret_key: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_kyber_encap_decap_roundtrip() {
        let kp = KyberKeypair::generate();
        let (ct, ss1) = kyber_encapsulate(&kp.public_key.0).unwrap();
        let ss2 = kyber_decapsulate(&ct, kp.secret_key.expose()).unwrap();
        assert_eq!(ss1, ss2, "Shared secrets must match");
        assert_eq!(ss1.len(), 32, "ML-KEM-1024 shared secret is 32 bytes");
    }

    #[test]
    fn test_sphincs_sign_verify() {
        let kp = SphincsKeypair::generate();
        let msg = b"bleep identity proof test";
        let sig = sphincs_sign(msg, kp.secret_key.expose()).unwrap();
        sphincs_verify(msg, &sig, &kp.public_key.0).unwrap();
    }

    #[test]
    fn test_sphincs_verify_wrong_message_fails() {
        let kp = SphincsKeypair::generate();
        let sig = sphincs_sign(b"correct", kp.secret_key.expose()).unwrap();
        assert!(sphincs_verify(b"wrong", &sig, &kp.public_key.0).is_err());
    }

    #[test]
    fn test_sphincs_verify_wrong_sig_fails() {
        let kp = SphincsKeypair::generate();
        let msg = b"test message";
        let mut sig = kp.sign(msg);
        sig[0] ^= 0xff;
        assert!(sphincs_verify(msg, &sig, &kp.public_key_bytes()).is_err());
    }

    #[test]
    fn test_aes_gcm_roundtrip() {
        let key = derive_key(b"secret", b"salt", b"test");
        let pt = b"hello bleep p2p";
        let ct = aes_gcm_encrypt(&key, pt).unwrap();
        let recovered = aes_gcm_decrypt(&key, &ct).unwrap();
        assert_eq!(recovered, pt);
    }

    #[test]
    fn test_aes_gcm_decrypt_wrong_key_fails() {
        let key1 = derive_key(b"secret1", b"salt", b"test");
        let key2 = derive_key(b"secret2", b"salt", b"test");
        let ct = aes_gcm_encrypt(&key1, b"data").unwrap();
        assert!(aes_gcm_decrypt(&key2, &ct).is_err());
    }

    #[test]
    fn test_session_key_encrypt_decrypt() {
        let shared = b"kyber_shared_secret_32_bytes____";
        let peer_id = b"peer123";
        let sk = SessionKey::from_shared_secret(shared, peer_id);
        let pt = b"transaction payload";
        let ct = sk.encrypt(pt).unwrap();
        let dec = sk.decrypt(&ct).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn test_proof_of_identity() {
        let kp = SphincsKeypair::generate();
        let proof = ProofOfIdentity::create(&kp, b"bleep-p2p-handshake-context");
        proof.verify().unwrap();
    }

    #[test]
    fn test_node_identity_node_id_is_deterministic() {
        let id = NodeIdentity::generate();
        let n1 = id.node_id();
        let n2 = crate::types::NodeId::from_bytes(&id.identity_keypair.public_key_bytes());
        assert_eq!(n1.0, n2.0);
        assert_eq!(
            id.identity_keypair.public_key_bytes(),
            id.sphincs_keypair.public_key_bytes()
        );
        let message = b"single-key identity proof";
        let signature = id.sign_sphincs(message).unwrap();
        sphincs_verify(message, &signature, &id.identity_keypair.public_key_bytes()).unwrap();
    }

    #[test]
    fn persisted_node_identity_is_stable_and_owner_only() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("p2p-identity.bin");
        let first = NodeIdentity::load_or_generate(&path).unwrap();
        let restored = NodeIdentity::load_or_generate(&path).unwrap();

        assert_eq!(first.node_id(), restored.node_id());
        assert_eq!(
            first.kyber_keypair.public_key.0,
            restored.kyber_keypair.public_key.0
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
}
