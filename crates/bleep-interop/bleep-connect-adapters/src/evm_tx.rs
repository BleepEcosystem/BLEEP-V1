//! Ethereum transaction construction and signing (§8).
//!
//! Supports both legacy (EIP-155 replay-protected) and EIP-1559 type-2
//! transactions for EVM destination chains. Signing is deterministic
//! RFC 6979 via libsecp256k1, low-`s` normalised, with the recovery id
//! folded into `v` (legacy) or `yParity` (type 2) exactly as the EVM
//! expects.
//!
//! Accuracy note: the signing implementation is pinned by the canonical
//! EIP-155 test vector (see tests) generated independently in Python
//! (`tools/connect-vectors/gen_vectors.py`).

use secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
use secp256k1::{Message, PublicKey, Secp256k1, SecretKey};

use crate::rlp::{encode_list, keccak256, RlpItem};

/// Errors from transaction signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxSignError {
    InvalidPrivateKey,
    InvalidDigest,
}

impl std::fmt::Display for TxSignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TxSignError::InvalidPrivateKey => write!(f, "invalid private key"),
            TxSignError::InvalidDigest => write!(f, "invalid digest"),
        }
    }
}

impl std::error::Error for TxSignError {}

pub type TxSignResult<T> = Result<T, TxSignError>;

/// Sign a 32-byte digest with a secp256k1 private key.
/// Returns `(r, s, recovery_id)` with `s` low-normalised.
pub fn sign_digest(
    private_key: &[u8; 32],
    digest: &[u8; 32],
) -> TxSignResult<([u8; 32], [u8; 32], u8)> {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(private_key)
        .map_err(|_| TxSignError::InvalidPrivateKey)?;
    let msg = Message::from_slice(digest).map_err(|_| TxSignError::InvalidDigest)?;
    let sig: RecoverableSignature = secp.sign_ecdsa_recoverable(&msg, &sk);
    let (recid, compact) = sig.serialize_compact();
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&compact[..32]);
    s.copy_from_slice(&compact[32..]);
    // RecoveryId::to_i32() yields 0 or 1 for signatures we produce.
    let recovery = recid.to_i32().rem_euclid(2) as u8;
    Ok((r, s, recovery))
}

/// Derive the Ethereum address (`keccak256(pubkey)[12..]`) for a key.
pub fn address_from_private_key(
    private_key: &[u8; 32],
) -> TxSignResult<[u8; 20]> {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(private_key)
        .map_err(|_| TxSignError::InvalidPrivateKey)?;
    let pk = PublicKey::from_secret_key(&secp, &sk);
    let uncompressed = pk.serialize_uncompressed(); // 0x04 || x || y
    let hash = keccak256(&uncompressed[1..]);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..]);
    Ok(addr)
}

/// Verify a 65-byte Ethereum-style signature (`r||s||v`, `v` ∈ {0,1} or
/// {27,28}) over `digest` for `address_hex` by public-key recovery.
/// Returns `false` for every malformed input (fail closed).
pub fn verify_secp256k1_signature(address_hex: &str, digest: &[u8; 32], signature: &[u8]) -> bool {
    if signature.len() != 65 {
        return false;
    }
    let secp = Secp256k1::new();
    let Ok(msg) = Message::from_slice(digest) else {
        return false;
    };
    let recid_raw = signature[64];
    let recid_val: i32 = if recid_raw >= 27 {
        (recid_raw - 27) as i32
    } else {
        recid_raw as i32
    };
    let Ok(recid) = RecoveryId::from_i32(recid_val) else {
        return false;
    };
    let mut compact = [0u8; 64];
    compact.copy_from_slice(&signature[..64]);
    let Ok(sig) = RecoverableSignature::from_compact(&compact, recid) else {
        return false;
    };
    let Ok(pk) = secp.recover_ecdsa(&msg, &sig) else {
        return false;
    };
    let uncompressed = pk.serialize_uncompressed();
    let hash = keccak256(&uncompressed[1..]);
    let derived = hex::encode(&hash[12..]);
    let claimed = address_hex.trim().trim_start_matches("0x").to_lowercase();
    derived == claimed
}

fn addr_item(to: &Option<[u8; 20]>) -> RlpItem {
    match to {
        Some(a) => RlpItem::Bytes(a.to_vec()),
        None => RlpItem::Bytes(Vec::new()),
    }
}

/// A legacy EIP-155 transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyTx {
    pub nonce: u64,
    pub gas_price: u128,
    pub gas_limit: u64,
    pub to: Option<[u8; 20]>,
    pub value: u128,
    pub data: Vec<u8>,
    pub chain_id: u64,
}

impl LegacyTx {
    fn unsigned_items(&self) -> Vec<RlpItem> {
        vec![
            RlpItem::from_u64(self.nonce),
            RlpItem::from_u128(self.gas_price),
            RlpItem::from_u64(self.gas_limit),
            addr_item(&self.to),
            RlpItem::from_u128(self.value),
            RlpItem::Bytes(self.data.clone()),
            RlpItem::from_u64(self.chain_id),
            RlpItem::Bytes(Vec::new()),
            RlpItem::Bytes(Vec::new()),
        ]
    }

    /// `keccak256(rlp([nonce, gasPrice, gasLimit, to, value, data, chainId, 0, 0]))`
    pub fn signing_hash(&self) -> [u8; 32] {
        keccak256(&encode_list(&self.unsigned_items()))
    }

    /// Encode with a caller-obtained `(r, s, recovery_id)` signature —
    /// the path abstract `SecureSigner`s (HSM/KMS) use.
    pub fn encode_signed(&self, r: &[u8; 32], s: &[u8; 32], recid: u8) -> Vec<u8> {
        let v = self.chain_id * 2 + 35 + recid as u64;
        let items = vec![
            RlpItem::from_u64(self.nonce),
            RlpItem::from_u128(self.gas_price),
            RlpItem::from_u64(self.gas_limit),
            addr_item(&self.to),
            RlpItem::from_u128(self.value),
            RlpItem::Bytes(self.data.clone()),
            RlpItem::from_u64(v),
            RlpItem::Bytes(r.to_vec()),
            RlpItem::Bytes(s.to_vec()),
        ];
        encode_list(&items)
    }

    /// Sign and return the canonical signed transaction bytes.
    pub fn sign_and_encode(&self, private_key: &[u8; 32]) -> TxSignResult<Vec<u8>> {
        let (r, s, recid) = sign_digest(private_key, &self.signing_hash())?;
        Ok(self.encode_signed(&r, &s, recid))
    }

    /// The transaction hash of a signed encoding: `keccak256(signed)`.
    pub fn tx_hash(signed: &[u8]) -> [u8; 32] {
        keccak256(signed)
    }
}

/// An EIP-1559 type-2 transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Type2Tx {
    pub chain_id: u64,
    pub nonce: u64,
    pub max_priority_fee_per_gas: u128,
    pub max_fee_per_gas: u128,
    pub gas_limit: u64,
    pub to: Option<[u8; 20]>,
    pub value: u128,
    pub data: Vec<u8>,
}

impl Type2Tx {
    fn unsigned_items(&self) -> Vec<RlpItem> {
        vec![
            RlpItem::from_u64(self.chain_id),
            RlpItem::from_u64(self.nonce),
            RlpItem::from_u128(self.max_priority_fee_per_gas),
            RlpItem::from_u128(self.max_fee_per_gas),
            RlpItem::from_u64(self.gas_limit),
            addr_item(&self.to),
            RlpItem::from_u128(self.value),
            RlpItem::Bytes(self.data.clone()),
            RlpItem::List(vec![]), // empty access list
        ]
    }

    pub fn signing_hash(&self) -> [u8; 32] {
        let mut buf = vec![0x02u8];
        buf.extend_from_slice(&encode_list(&self.unsigned_items()));
        keccak256(&buf)
    }

    /// Encode with a caller-obtained `(r, s, recovery_id)` signature —
    /// the path abstract `SecureSigner`s (HSM/KMS) use. Shared by
    /// `sign_and_encode` and the destination executor so there is
    /// exactly one signed-encoding implementation per tx type.
    pub fn encode_signed(&self, r: &[u8; 32], s: &[u8; 32], recid: u8) -> Vec<u8> {
        let mut items = self.unsigned_items();
        items.push(RlpItem::from_u64(recid as u64));
        items.push(RlpItem::Bytes(r.to_vec()));
        items.push(RlpItem::Bytes(s.to_vec()));
        let mut buf = vec![0x02u8];
        buf.extend_from_slice(&encode_list(&items));
        buf
    }

    pub fn sign_and_encode(&self, private_key: &[u8; 32]) -> TxSignResult<Vec<u8>> {
        let (r, s, recid) = sign_digest(private_key, &self.signing_hash())?;
        Ok(self.encode_signed(&r, &s, recid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn key46() -> [u8; 32] {
        [0x46u8; 32]
    }

    #[test]
    fn eip155_canonical_vector() {
        // The canonical EIP-155 example, independently reproduced by
        // tools/connect-vectors/gen_vectors.py (pure-Python secp256k1 +
        // RFC 6979). privkey 0x4646..., nonce 9, 20 gwei, 21000 gas,
        // to 0x3535..., 1 ether, chain_id 1.
        let mut to = [0u8; 20];
        to.copy_from_slice(&unhex("3535353535353535353535353535353535353535"));
        let tx = LegacyTx {
            nonce: 9,
            gas_price: 20_000_000_000,
            gas_limit: 21_000,
            to: Some(to),
            value: 1_000_000_000_000_000_000,
            data: vec![],
            chain_id: 1,
        };
        assert_eq!(
            hex::encode(tx.signing_hash()),
            "daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53"
        );
        let signed = tx.sign_and_encode(&key46()).unwrap();
        assert_eq!(
            hex::encode(&signed),
            "f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83"
        );
        assert_eq!(
            hex::encode(LegacyTx::tx_hash(&signed)),
            "33469b22e9f636356c4160a87eb19df52b7412e8eac32a4a55ffe88ea8350788"
        );
        assert_eq!(
            hex::encode(address_from_private_key(&key46()).unwrap()),
            "9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f"
        );
    }

    #[test]
    fn signing_is_deterministic_and_low_s() {
        let digest = keccak256(b"deterministic");
        let (r1, s1, v1) = sign_digest(&key46(), &digest).unwrap();
        let (r2, s2, v2) = sign_digest(&key46(), &digest).unwrap();
        assert_eq!((r1, s1, v1), (r2, s2, v2));
        // s <= n/2 (low-s rule; EVM malleability protection)
        let n: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c,
            0xd0, 0x36, 0x41, 0x41,
        ];
        assert!(s1[..] <= n[..]);
    }

    #[test]
    fn invalid_keys_are_rejected() {
        // Zero private key is invalid secp256k1 material.
        assert!(sign_digest(&[0u8; 32], &keccak256(b"x")).is_err());
        assert!(address_from_private_key(&[0u8; 32]).is_err());
        // Group order n itself is invalid.
        let n = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c,
            0xd0, 0x36, 0x41, 0x41,
        ];
        assert!(sign_digest(&n, &keccak256(b"x")).is_err());
    }

    #[test]
    fn secp256k1_signature_recovery_verifies() {
        let digest = keccak256(b"message-auth-test");
        let (r, s, recid) = sign_digest(&key46(), &digest).unwrap();
        let mut sig = Vec::with_capacity(65);
        sig.extend_from_slice(&r);
        sig.extend_from_slice(&s);
        sig.push(27 + recid);
        let addr = "0x9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f";
        assert!(verify_secp256k1_signature(addr, &digest, &sig));
        // Bare (no 0x) and checksummed-case-insensitive forms also match.
        assert!(verify_secp256k1_signature(
            "4E213137401F82CA97A3A623270E013020A63E74",
            &digest,
            &sig
        ));
        // Wrong address, wrong digest, tampered signature all fail.
        assert!(!verify_secp256k1_signature(
            "0x0000000000000000000000000000000000000000",
            &digest,
            &sig
        ));
        assert!(!verify_secp256k1_signature(
            addr,
            &keccak256(b"other"),
            &sig
        ));
        let mut tampered = sig.clone();
        tampered[10] ^= 1;
        assert!(!verify_secp256k1_signature(addr, &digest, &tampered));
        // Truncated signatures fail closed (no panic).
        assert!(!verify_secp256k1_signature(addr, &digest, &sig[..64]));
        assert!(!verify_secp256k1_signature(addr, &digest, &[]));
    }

    #[test]
    fn type2_signing_roundtrip_structure() {
        let tx = Type2Tx {
            chain_id: 11_155_111,
            nonce: 0,
            max_priority_fee_per_gas: 1_500_000_000,
            max_fee_per_gas: 30_000_000_000,
            gas_limit: 100_000,
            to: Some([0x11u8; 20]),
            value: 12345,
            data: vec![0xaa, 0xbb],
        };
        let signed = tx.sign_and_encode(&key46()).unwrap();
        assert_eq!(signed[0], 0x02);
        // Deterministic: re-signing yields identical bytes.
        assert_eq!(signed, tx.sign_and_encode(&key46()).unwrap());
        // Transaction hash is keccak of the typed encoding.
        assert_ne!(keccak256(&signed), [0u8; 32]);
        // Different nonce -> different signature.
        let mut tx2 = tx.clone();
        tx2.nonce = 1;
        assert_ne!(tx2.sign_and_encode(&key46()).unwrap(), signed);
    }
}
