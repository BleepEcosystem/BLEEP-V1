//! Generalized cross-chain messaging (§3).
//!
//! BLEEP Connect is not a single-purpose bridge: the same authenticated,
//! replay-protected message format carries asset-transfer instructions,
//! arbitrary contract calls, and application-to-application data.
//!
//! A [`ConnectMessage`] is:
//!
//! * **Domain-separated** — message IDs and signing bytes are hashed under
//!   `BLEEP-CONNECT-MESSAGE-V1:` so they can never collide with intent IDs,
//!   block hashes or any other protocol object.
//! * **Canonical** — [`ConnectMessage::to_canonical_bytes`] is a fixed,
//!   length-prefixed encoding. Two different encodings of "the same"
//!   message cannot exist, so signatures cannot be replayed across
//!   encodings.
//! * **Authenticatable** — the sender signs [`ConnectMessage::signing_bytes`]
//!   with an algorithm-agile [`SignatureAlgorithm`] (§5). The signature is
//!   excluded from the message ID, so the ID is stable whether or not the
//!   signature is attached.
//! * **Replay-protected** — the ID commits to (source chain, sender, nonce,
//!   payload hash, expiry); engines additionally track spent IDs/nonces
//!   (nullifier sets, §10).
//! * **Bounded** — payload size and expiry are validated before any
//!   signature check is attempted (DoS resistance).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{BleepConnectError, BleepConnectResult, ChainId, UniversalAddress};

/// Caller-supplied signature check used by [`ConnectMessage::verify_auth`]
/// and [`crate::CrossChainIntent::verify_auth`]: receives
/// `(algorithm, signer, signing_bytes, signature)` and returns whether the
/// signature is valid. Supplying the check from the caller keeps this crate
/// free of a cryptographic backend dependency while making it impossible to
/// "verify" against the wrong preimage.
pub type AuthVerifier<'a> =
    dyn Fn(SignatureAlgorithm, &UniversalAddress, &[u8], &[u8]) -> bool + 'a;

/// Current generalized-message protocol version.
pub const MESSAGE_PROTOCOL_VERSION: u16 = 1;

/// Maximum payload size accepted by the message layer (1 MiB).
pub const MAX_MESSAGE_PAYLOAD_BYTES: usize = 1024 * 1024;

/// Domain separation prefix for message identifiers and signing bytes.
pub const MESSAGE_DOMAIN: &[u8] = b"BLEEP-CONNECT-MESSAGE-V1:";

/// Domain separation prefix for destination acknowledgements.
pub const MESSAGE_ACK_DOMAIN: &[u8] = b"BLEEP-CONNECT-MESSAGE-ACK-V1:";

/// Signature algorithms understood by the message layer (§5 algorithm
/// agility). The algorithm byte is committed in the canonical encoding;
/// unknown algorithms are rejected, never silently downgraded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SignatureAlgorithm {
    /// SPHINCS+-SHAKE-256f-simple (post-quantum, hash-based). The same
    /// algorithm used by BLEEP consensus validator signatures.
    SphincsPlusShake256f = 1,
    /// Legacy Ed25519. Retained for interoperability with external chains;
    /// not used for BLEEP-native signing.
    Ed25519 = 2,
    /// ECDSA over secp256k1 (Ethereum-compatible).
    Secp256k1 = 3,
}

impl SignatureAlgorithm {
    pub fn from_byte(b: u8) -> BleepConnectResult<Self> {
        match b {
            1 => Ok(Self::SphincsPlusShake256f),
            2 => Ok(Self::Ed25519),
            3 => Ok(Self::Secp256k1),
            other => Err(BleepConnectError::UnsupportedSignatureAlgorithm(other)),
        }
    }
}

/// Authentication evidence attached to a message or acknowledgement.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageAuth {
    /// Signer identity (chain + address/public-key identifier).
    pub signer: UniversalAddress,
    pub algorithm: SignatureAlgorithm,
    pub signature: Vec<u8>,
}

/// Conditions a destination executor/verifier must enforce before executing
/// a message (§3, §4). Conditions are committed in the canonical encoding,
/// i.e. covered by the sender signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionCondition {
    /// At least `amount` base units (of the message's asset, if any) must
    /// be delivered on the destination chain.
    MinAmount { amount: u128 },
    /// `sha256(payload)` must equal `hash`. Binds execution to an exact
    /// payload even if the transport layer mangles bytes in flight.
    PayloadHash { hash: [u8; 32] },
    /// Execution must not start before this Unix timestamp.
    NotBefore { timestamp: u64 },
    /// Execution must complete by this Unix timestamp (in addition to the
    /// message expiry, which governs acceptance).
    NotAfter { timestamp: u64 },
}

/// A generalized, authenticated cross-chain message (§3).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectMessage {
    pub protocol_version: u16,
    /// Application identifier on the source chain (e.g. contract address
    /// or module name). Empty is rejected by [`Self::validate`].
    pub source_app: String,
    /// Application identifier on the destination chain.
    pub dest_app: String,
    pub source_chain: ChainId,
    pub dest_chain: ChainId,
    /// Reference to the source-chain transaction that emitted this
    /// message (hex tx hash). Committed in the canonical encoding so a
    /// message cannot be rebound to a different source transaction.
    pub source_tx_ref: String,
    pub sender: UniversalAddress,
    pub recipient: UniversalAddress,
    /// Opaque application payload. Asset-transfer messages encode their
    /// transfer parameters here (see `intent.rs`).
    pub payload: Vec<u8>,
    /// Per-(source chain, sender, dest chain, dest app) monotonic nonce
    /// used for replay protection.
    pub nonce: u64,
    /// Unix timestamp after which the message must not be accepted.
    pub expires_at: u64,
    pub conditions: Vec<ExecutionCondition>,
    /// Sender authentication. Excluded from the message ID.
    pub auth: Option<MessageAuth>,
}

/// Destination acknowledgement for an executed message (§3 step 8).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageAck {
    pub protocol_version: u16,
    pub message_id: [u8; 32],
    /// Destination-chain transaction reference evidencing execution.
    pub dest_tx_ref: String,
    /// Unix timestamp of acknowledgement.
    pub acknowledged_at: u64,
    /// Signature by the destination application/recipient over
    /// [`MessageAck::signing_bytes`].
    pub auth: MessageAuth,
}

fn put_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn put_condition(out: &mut Vec<u8>, condition: &ExecutionCondition) {
    match condition {
        ExecutionCondition::MinAmount { amount } => {
            out.push(1u8);
            out.extend_from_slice(&amount.to_be_bytes());
        }
        ExecutionCondition::PayloadHash { hash } => {
            out.push(2u8);
            out.extend_from_slice(hash);
        }
        ExecutionCondition::NotBefore { timestamp } => {
            out.push(3u8);
            out.extend_from_slice(&timestamp.to_be_bytes());
        }
        ExecutionCondition::NotAfter { timestamp } => {
            out.push(4u8);
            out.extend_from_slice(&timestamp.to_be_bytes());
        }
    }
}

impl ConnectMessage {
    /// Canonical encoding of every field **except** the signature bytes.
    /// This is both the signing preimage (with domain prefix) and the
    /// preimage of the message ID.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256 + self.payload.len());
        out.extend_from_slice(&self.protocol_version.to_be_bytes());
        put_len_prefixed(&mut out, self.source_app.as_bytes());
        put_len_prefixed(&mut out, self.dest_app.as_bytes());
        out.extend_from_slice(&self.source_chain.to_u32().to_be_bytes());
        out.extend_from_slice(&self.dest_chain.to_u32().to_be_bytes());
        put_len_prefixed(&mut out, self.source_tx_ref.as_bytes());
        put_len_prefixed(&mut out, &self.sender.to_bytes());
        put_len_prefixed(&mut out, &self.recipient.to_bytes());
        put_len_prefixed(&mut out, &self.payload);
        out.extend_from_slice(&self.nonce.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out.extend_from_slice(&(self.conditions.len() as u32).to_be_bytes());
        for condition in &self.conditions {
            put_condition(&mut out, condition);
        }
        // Commit the signer identity + algorithm (but not the signature
        // itself) so the signature cannot be lifted onto another signer.
        match &self.auth {
            Some(auth) => {
                out.push(1u8);
                put_len_prefixed(&mut out, &auth.signer.to_bytes());
                out.push(auth.algorithm as u8);
            }
            None => out.push(0u8),
        }
        out
    }

    /// Bytes the sender signs: domain prefix + canonical encoding.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MESSAGE_DOMAIN.len() + 256);
        out.extend_from_slice(MESSAGE_DOMAIN);
        out.extend_from_slice(&self.canonical_bytes());
        out
    }

    /// The unique, domain-separated message ID.
    pub fn calculate_id(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(MESSAGE_DOMAIN);
        hasher.update(self.canonical_bytes());
        hasher.finalize().into()
    }

    /// Structural validation that does not require cryptographic
    /// verification. Engines must run this before attempting signature
    /// verification (§10 DoS resistance).
    pub fn validate(&self, now: u64) -> BleepConnectResult<()> {
        if self.protocol_version != MESSAGE_PROTOCOL_VERSION {
            return Err(BleepConnectError::UnsupportedProtocolVersion(
                self.protocol_version,
            ));
        }
        if self.source_chain == self.dest_chain {
            return Err(BleepConnectError::InternalError(
                "message source and destination chains must differ".into(),
            ));
        }
        if self.source_app.trim().is_empty() || self.dest_app.trim().is_empty() {
            return Err(BleepConnectError::InternalError(
                "message source_app and dest_app must not be empty".into(),
            ));
        }
        if self.payload.len() > MAX_MESSAGE_PAYLOAD_BYTES {
            return Err(BleepConnectError::InternalError(format!(
                "message payload {} bytes exceeds maximum {}",
                self.payload.len(),
                MAX_MESSAGE_PAYLOAD_BYTES
            )));
        }
        if self.expires_at == 0 || now > self.expires_at {
            return Err(BleepConnectError::MessageExpired(self.expires_at));
        }
        for condition in &self.conditions {
            if let ExecutionCondition::NotAfter { timestamp } = condition {
                if *timestamp > self.expires_at {
                    return Err(BleepConnectError::InternalError(
                        "NotAfter condition exceeds message expiry".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Verify the attached sender signature. `verifier` performs the
    /// algorithm-specific check: it receives
    /// `(algorithm, signer, signing_bytes, signature)` and returns whether
    /// the signature is valid. Supplying the check from the caller keeps
    /// this crate free of a cryptographic backend dependency while making
    /// it impossible to "verify" against the wrong preimage.
    pub fn verify_auth(&self, verifier: &AuthVerifier<'_>) -> BleepConnectResult<()> {
        let auth = self
            .auth
            .as_ref()
            .ok_or(BleepConnectError::SignatureVerificationFailed)?;
        if auth.signature.is_empty() {
            return Err(BleepConnectError::SignatureVerificationFailed);
        }
        if auth.signer != self.sender {
            return Err(BleepConnectError::SignatureVerificationFailed);
        }
        let signing = self.signing_bytes();
        if verifier(auth.algorithm, &auth.signer, &signing, &auth.signature) {
            Ok(())
        } else {
            Err(BleepConnectError::SignatureVerificationFailed)
        }
    }

    /// Check execution conditions that can be evaluated locally at
    /// execution time (`now` must be ≥ `NotBefore`, ≤ `NotAfter`, and the
    /// payload hash condition must hold).
    pub fn check_conditions(&self, now: u64) -> BleepConnectResult<()> {
        for condition in &self.conditions {
            match condition {
                ExecutionCondition::MinAmount { .. } => {
                    // Enforced by the destination executor against the
                    // delivered amount; nothing to check locally.
                }
                ExecutionCondition::PayloadHash { hash } => {
                    let mut h = Sha256::new();
                    h.update(&self.payload);
                    let digest: [u8; 32] = h.finalize().into();
                    if digest != *hash {
                        return Err(BleepConnectError::InternalError(
                            "payload hash condition violated".into(),
                        ));
                    }
                }
                ExecutionCondition::NotBefore { timestamp } => {
                    if now < *timestamp {
                        return Err(BleepConnectError::InternalError(format!(
                            "message not executable before {timestamp} (now {now})"
                        )));
                    }
                }
                ExecutionCondition::NotAfter { timestamp } => {
                    if now > *timestamp {
                        return Err(BleepConnectError::MessageExpired(*timestamp));
                    }
                }
            }
        }
        Ok(())
    }

    /// Hex form of the message ID, for explorers/APIs.
    pub fn id_hex(&self) -> String {
        self.calculate_id()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}

impl MessageAck {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(MESSAGE_ACK_DOMAIN);
        out.extend_from_slice(&self.protocol_version.to_be_bytes());
        out.extend_from_slice(&self.message_id);
        put_len_prefixed(&mut out, self.dest_tx_ref.as_bytes());
        out.extend_from_slice(&self.acknowledged_at.to_be_bytes());
        put_len_prefixed(&mut out, &self.auth.signer.to_bytes());
        out.push(self.auth.algorithm as u8);
        out
    }

    /// Verify the acknowledgement signature with a caller-supplied
    /// algorithm-specific verifier (see [`ConnectMessage::verify_auth`]).
    pub fn verify_auth(&self, verifier: &AuthVerifier<'_>) -> BleepConnectResult<()> {
        if self.protocol_version != MESSAGE_PROTOCOL_VERSION {
            return Err(BleepConnectError::UnsupportedProtocolVersion(
                self.protocol_version,
            ));
        }
        if self.auth.signature.is_empty() {
            return Err(BleepConnectError::SignatureVerificationFailed);
        }
        let signing = self.signing_bytes();
        if verifier(
            self.auth.algorithm,
            &self.auth.signer,
            &signing,
            &self.auth.signature,
        ) {
            Ok(())
        } else {
            Err(BleepConnectError::SignatureVerificationFailed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_message() -> ConnectMessage {
        ConnectMessage {
            protocol_version: MESSAGE_PROTOCOL_VERSION,
            source_app: "bleep-escrow-vault".into(),
            dest_app: "bleep-fulfill-v1".into(),
            source_chain: ChainId::BLEEP,
            dest_chain: ChainId::Ethereum,
            source_tx_ref: "0xabc123".into(),
            sender: UniversalAddress::new(ChainId::BLEEP, "bleep1sender".into()),
            recipient: UniversalAddress::ethereum("0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"),
            payload: b"hello-sepolia".to_vec(),
            nonce: 7,
            expires_at: 2_000_000_000,
            conditions: vec![
                ExecutionCondition::MinAmount { amount: 950 },
                ExecutionCondition::PayloadHash {
                    hash: Sha256::digest(b"hello-sepolia").into(),
                },
            ],
            auth: Some(MessageAuth {
                signer: UniversalAddress::new(ChainId::BLEEP, "bleep1sender".into()),
                algorithm: SignatureAlgorithm::SphincsPlusShake256f,
                signature: vec![9, 9, 9],
            }),
        }
    }

    #[test]
    fn message_id_is_stable_and_signature_independent() {
        let m = sample_message();
        let id = m.calculate_id();
        assert_eq!(id, m.calculate_id());
        assert_ne!(id, [0u8; 32]);
        // Changing only the signature bytes must not change the ID
        // (otherwise signatures could be malleated into new messages).
        let mut altered = m.clone();
        altered.auth.as_mut().unwrap().signature = vec![1, 2, 3];
        assert_eq!(altered.calculate_id(), id);
        // But changing any committed field must change the ID.
        let mut altered = m.clone();
        altered.nonce = 8;
        assert_ne!(altered.calculate_id(), id);
        let mut altered = m.clone();
        altered.payload = b"hello-sepolia!".to_vec();
        assert_ne!(altered.calculate_id(), id);
        let mut altered = m.clone();
        altered.source_tx_ref = "0xother".into();
        assert_ne!(altered.calculate_id(), id);
    }

    #[test]
    fn validation_rejects_bad_messages() {
        let now = 1_700_000_000;
        assert!(sample_message().validate(now).is_ok());

        let mut m = sample_message();
        m.protocol_version = 99;
        assert!(matches!(
            m.validate(now),
            Err(BleepConnectError::UnsupportedProtocolVersion(99))
        ));

        let mut m = sample_message();
        m.dest_chain = ChainId::BLEEP;
        assert!(m.validate(now).is_err());

        let mut m = sample_message();
        m.expires_at = now - 1;
        assert!(matches!(
            m.validate(now),
            Err(BleepConnectError::MessageExpired(_))
        ));

        let mut m = sample_message();
        m.payload = vec![0u8; MAX_MESSAGE_PAYLOAD_BYTES + 1];
        assert!(m.validate(now).is_err());

        let mut m = sample_message();
        m.source_app = "  ".into();
        assert!(m.validate(now).is_err());
    }

    #[test]
    fn auth_verification_uses_committed_signing_bytes() {
        let m = sample_message();
        // Verifier that only accepts the exact signature [9,9,9] over the
        // canonical signing bytes.
        let expected = m.signing_bytes();
        let expected_ok = expected.clone();
        let ok = m.verify_auth(&move |alg, signer, bytes, sig| {
            alg == SignatureAlgorithm::SphincsPlusShake256f
                && signer.address == "bleep1sender"
                && bytes == expected_ok
                && sig == [9u8, 9, 9]
        });
        assert!(ok.is_ok());

        // Tampered payload => signing bytes change => verification fails.
        let mut tampered = m.clone();
        tampered.payload = b"evil".to_vec();
        assert!(tampered
            .verify_auth(&move |_, _, bytes, _| bytes == expected)
            .is_err());

        // Signer mismatch is rejected even if the closure would accept.
        let mut m2 = m.clone();
        m2.auth.as_mut().unwrap().signer =
            UniversalAddress::new(ChainId::BLEEP, "bleep1mallory".into());
        assert!(m2.verify_auth(&|_, _, _, _| true).is_err());

        // Missing auth is rejected.
        let mut m3 = m.clone();
        m3.auth = None;
        assert!(m3.verify_auth(&|_, _, _, _| true).is_err());
    }

    #[test]
    fn conditions_are_enforced_at_execution_time() {
        let m = sample_message();
        assert!(m.check_conditions(1_700_000_000).is_ok());

        let mut m2 = m.clone();
        m2.conditions.push(ExecutionCondition::NotBefore {
            timestamp: 1_800_000_000,
        });
        assert!(m2.check_conditions(1_700_000_000).is_err());
        assert!(m2.check_conditions(1_900_000_000).is_ok());

        let mut m3 = m.clone();
        m3.payload = b"tampered".to_vec();
        assert!(m3.check_conditions(1_700_000_000).is_err());
    }

    #[test]
    fn unknown_signature_algorithm_is_rejected() {
        assert!(SignatureAlgorithm::from_byte(1).is_ok());
        assert!(matches!(
            SignatureAlgorithm::from_byte(77),
            Err(BleepConnectError::UnsupportedSignatureAlgorithm(77))
        ));
    }
}
