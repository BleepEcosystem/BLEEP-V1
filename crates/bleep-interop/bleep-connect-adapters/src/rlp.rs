//! Minimal, canonical RLP encoding/decoding.
//!
//! Needed by the verification framework (header hashing, Merkle-Patricia
//! inclusion proofs) and by EVM transaction signing. Decoding rejects
//! non-canonical encodings (long-form lengths for short payloads, leading
//! zeros are the caller's concern for integer use) so that two different
//! byte strings can never decode to the same value — a precondition for
//! proof soundness.

use sha3::{Digest, Keccak256};

/// One RLP item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RlpItem {
    Bytes(Vec<u8>),
    List(Vec<RlpItem>),
}

impl RlpItem {
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            RlpItem::Bytes(b) => Some(b),
            RlpItem::List(_) => None,
        }
    }

    pub fn as_list(&self) -> Option<&[RlpItem]> {
        match self {
            RlpItem::List(l) => Some(l),
            RlpItem::Bytes(_) => None,
        }
    }

    /// Interpret as a big-endian unsigned integer (empty bytes = 0).
    pub fn as_u128(&self) -> Option<u128> {
        let b = self.as_bytes()?;
        if b.len() > 16 {
            return None;
        }
        let mut v: u128 = 0;
        for byte in b {
            v = (v << 8) | *byte as u128;
        }
        Some(v)
    }

    pub fn as_u64(&self) -> Option<u64> {
        let b = self.as_bytes()?;
        if b.len() > 8 {
            return None;
        }
        let mut v: u64 = 0;
        for byte in b {
            v = (v << 8) | *byte as u64;
        }
        Some(v)
    }

    /// Encode this item to canonical RLP.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            RlpItem::Bytes(b) => encode_bytes_into(b, out),
            RlpItem::List(items) => {
                let mut payload = Vec::new();
                for item in items {
                    item.encode_into(&mut payload);
                }
                encode_length(payload.len(), 0xc0, out);
                out.extend_from_slice(&payload);
            }
        }
    }

    /// Encode a big-endian unsigned integer minimally (0 = empty string).
    pub fn from_u128(value: u128) -> Self {
        if value == 0 {
            return RlpItem::Bytes(Vec::new());
        }
        let bytes = value.to_be_bytes();
        let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
        RlpItem::Bytes(bytes[first..].to_vec())
    }

    pub fn from_u64(value: u64) -> Self {
        if value == 0 {
            return RlpItem::Bytes(Vec::new());
        }
        let bytes = value.to_be_bytes();
        let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
        RlpItem::Bytes(bytes[first..].to_vec())
    }
}

fn encode_length(len: usize, offset: u8, out: &mut Vec<u8>) {
    if len < 56 {
        out.push(offset + len as u8);
    } else {
        let len_bytes = len.to_be_bytes();
        let significant = len_bytes
            .iter()
            .position(|b| *b != 0)
            .unwrap_or(len_bytes.len());
        let len_be = &len_bytes[significant..];
        out.push(offset + 55 + len_be.len() as u8);
        out.extend_from_slice(len_be);
    }
}

fn encode_bytes_into(b: &[u8], out: &mut Vec<u8>) {
    if b.len() == 1 && b[0] < 0x80 {
        out.push(b[0]);
    } else {
        encode_length(b.len(), 0x80, out);
        out.extend_from_slice(b);
    }
}

/// Encode a byte string as an RLP item.
pub fn encode_bytes(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len() + 9);
    encode_bytes_into(b, &mut out);
    out
}

/// Encode a list of items.
pub fn encode_list(items: &[RlpItem]) -> Vec<u8> {
    RlpItem::List(items.to_vec()).encode()
}

/// Decode exactly one RLP item from the front of `input`, returning the
/// item and the number of bytes consumed. Rejects truncated and
/// non-canonical (long-form-for-short-payload) encodings.
pub fn decode(input: &[u8]) -> Result<(RlpItem, usize), String> {
    if input.is_empty() {
        return Err("rlp: empty input".into());
    }
    let prefix = input[0];
    match prefix {
        0x00..=0x7f => Ok((RlpItem::Bytes(vec![prefix]), 1)),
        0x80..=0xb7 => {
            let len = (prefix - 0x80) as usize;
            if input.len() < 1 + len {
                return Err("rlp: truncated short string".into());
            }
            Ok((RlpItem::Bytes(input[1..1 + len].to_vec()), 1 + len))
        }
        0xb8..=0xbf => {
            let (len, header_len) = decode_long_length(input, prefix - 0xb7)?;
            if input.len() < header_len + len {
                return Err("rlp: truncated long string".into());
            }
            Ok((
                RlpItem::Bytes(input[header_len..header_len + len].to_vec()),
                header_len + len,
            ))
        }
        0xc0..=0xf7 => {
            let len = (prefix - 0xc0) as usize;
            if input.len() < 1 + len {
                return Err("rlp: truncated short list".into());
            }
            let items = decode_list_payload(&input[1..1 + len])?;
            Ok((RlpItem::List(items), 1 + len))
        }
        0xf8..=0xff => {
            let (len, header_len) = decode_long_length(input, prefix - 0xf7)?;
            if input.len() < header_len + len {
                return Err("rlp: truncated long list".into());
            }
            let items = decode_list_payload(&input[header_len..header_len + len])?;
            Ok((RlpItem::List(items), header_len + len))
        }
    }
}

fn decode_long_length(input: &[u8], len_of_len: u8) -> Result<(usize, usize), String> {
    let header_len = 1 + len_of_len as usize;
    if input.len() < header_len {
        return Err("rlp: truncated length".into());
    }
    let len_bytes = &input[1..header_len];
    if !len_bytes.is_empty() && len_bytes[0] == 0 {
        return Err("rlp: non-canonical length (leading zero)".into());
    }
    let mut len: usize = 0;
    for b in len_bytes {
        len = len
            .checked_mul(256)
            .and_then(|v| v.checked_add(*b as usize))
            .ok_or("rlp: length overflow")?;
    }
    // Long form is only canonical for payloads >= 56 bytes.
    if len < 56 {
        return Err("rlp: non-canonical long form for short payload".into());
    }
    Ok((len, header_len))
}

fn decode_list_payload(payload: &[u8]) -> Result<Vec<RlpItem>, String> {
    let mut items = Vec::new();
    let mut offset = 0;
    while offset < payload.len() {
        let (item, consumed) = decode(&payload[offset..])?;
        offset += consumed;
        items.push(item);
    }
    if offset != payload.len() {
        return Err("rlp: list payload overrun".into());
    }
    Ok(items)
}

/// Decode a complete buffer that must contain exactly one RLP item.
pub fn decode_exact(input: &[u8]) -> Result<RlpItem, String> {
    let (item, consumed) = decode(input)?;
    if consumed != input.len() {
        return Err(format!(
            "rlp: trailing bytes ({} of {} consumed)",
            consumed,
            input.len()
        ));
    }
    Ok(item)
}

/// Keccak-256 (Ethereum's hash function — pre-NIST padding, NOT SHA3-256).
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(data);
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_known_vectors() {
        // "dog" -> 0x83646f67 (RLP spec example)
        assert_eq!(encode_bytes(b"dog"), vec![0x83, b'd', b'o', b'g']);
        // [] -> 0xc0 ; "" -> 0x80 ; 0 -> 0x80 (as integer)
        assert_eq!(encode_bytes(b""), vec![0x80]);
        assert_eq!(encode_list(&[]), vec![0xc0]);
        assert_eq!(RlpItem::from_u128(0).encode(), vec![0x80]);
        // 1024 -> 0x820400
        assert_eq!(RlpItem::from_u128(1024).encode(), vec![0x82, 0x04, 0x00]);
        // single byte < 0x80 encodes as itself
        assert_eq!(encode_bytes(&[0x0f]), vec![0x0f]);
        // nested list [[], [[]], [[], [[]]]] -> 0xc7c0c1c0c3c0c1c0
        let nested = RlpItem::List(vec![
            RlpItem::List(vec![]),
            RlpItem::List(vec![RlpItem::List(vec![])]),
            RlpItem::List(vec![
                RlpItem::List(vec![]),
                RlpItem::List(vec![RlpItem::List(vec![])]),
            ]),
        ]);
        assert_eq!(
            nested.encode(),
            vec![0xc7, 0xc0, 0xc1, 0xc0, 0xc3, 0xc0, 0xc1, 0xc0]
        );
        // 56-byte string uses long form: 0xb8 0x38 <bytes>
        let s = vec![b'a'; 56];
        let enc = encode_bytes(&s);
        assert_eq!(enc[0], 0xb8);
        assert_eq!(enc[1], 56);
        assert_eq!(&enc[2..], &s[..]);
    }

    #[test]
    fn decode_roundtrip_and_rejects_noncanonical() {
        let item = RlpItem::List(vec![
            RlpItem::Bytes(b"cat".to_vec()),
            RlpItem::List(vec![RlpItem::Bytes(b"dog".to_vec())]),
            RlpItem::from_u128(1_000_000),
        ]);
        let enc = item.encode();
        assert_eq!(decode_exact(&enc).unwrap(), item);

        // Long form for a 3-byte string is non-canonical.
        let bad = vec![0xb8, 0x03, b'd', b'o', b'g'];
        assert!(decode_exact(&bad).is_err());
        // Truncated.
        assert!(decode_exact(&[0x83, b'd']).is_err());
        // Trailing garbage.
        let mut trailing = encode_bytes(b"dog");
        trailing.push(0x00);
        assert!(decode_exact(&trailing).is_err());
        // Empty trie root hash: keccak(rlp("")) is the well-known constant.
        let root = keccak256(&encode_bytes(b""));
        assert_eq!(
            hex::encode(root),
            "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
        );
    }

    #[test]
    fn integer_helpers() {
        assert_eq!(RlpItem::from_u128(42).as_u128(), Some(42));
        assert_eq!(RlpItem::Bytes(vec![]).as_u128(), Some(0));
        assert_eq!(RlpItem::Bytes(vec![0xff; 17]).as_u128(), None);
        assert_eq!(RlpItem::from_u64(u64::MAX).as_u64(), Some(u64::MAX));
    }
}
