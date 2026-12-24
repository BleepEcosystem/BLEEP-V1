//! Generalized cross-chain intent engine types (§4).
//!
//! [`CrossChainIntent`] expresses any cross-chain outcome a user or
//! application wants: an asset transfer, a contract call on another
//! network, authenticated information delivery, or a conditional
//! combination of these. The optimistic Layer-4 [`super::InstantIntent`]
//! remains the fast path for plain asset transfers and is a strict subset:
//! [`CrossChainIntent::to_instant_intent`] succeeds exactly for
//! `IntentKind::AssetTransfer`.
//!
//! Executor selection (§4) is deliberately *not* modelled here: bidding
//! can choose *who* executes and what they are paid, but can never waive
//! verification. [`CrossChainIntent::is_expired`] and the committed
//! [`ExecutionCondition`]s are the only execution gates besides source
//! proof verification.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    AssetId, BleepConnectError, BleepConnectResult, ChainId, ConnectMessage, ExecutionCondition,
    InstantIntent, MessageAuth, SignatureAlgorithm, UniversalAddress, MESSAGE_PROTOCOL_VERSION,
};

/// Domain separation for generalized intent identifiers.
pub const INTENT_DOMAIN: &[u8] = b"BLEEP-CONNECT-GENERAL-INTENT-V1:";

/// What the user wants to happen on the destination chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IntentKind {
    /// Move `source_amount` of `source_asset` to the recipient, delivering
    /// at least `min_dest_amount` of `dest_asset`.
    AssetTransfer {
        source_asset: AssetId,
        dest_asset: AssetId,
        source_amount: u128,
        min_dest_amount: u128,
    },
    /// Call a contract/function on the destination chain with `value`
    /// base units of the native asset attached.
    ContractCall {
        target: String,
        calldata: Vec<u8>,
        value: u128,
    },
    /// Deliver an authenticated payload to the destination application;
    /// no asset movement is implied.
    MessageDelivery { payload: Vec<u8> },
    /// Conditional execution guarded by [`ExecutionCondition`]s; the
    /// payload carries the application-specific instruction.
    Conditional { payload: Vec<u8> },
}

impl IntentKind {
    pub fn discriminant(&self) -> u8 {
        match self {
            IntentKind::AssetTransfer { .. } => 1,
            IntentKind::ContractCall { .. } => 2,
            IntentKind::MessageDelivery { .. } => 3,
            IntentKind::Conditional { .. } => 4,
        }
    }
}

/// A generalized cross-chain intent (§4).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossChainIntent {
    pub protocol_version: u16,
    pub source_chain: ChainId,
    pub dest_chain: ChainId,
    pub source_app: String,
    pub dest_app: String,
    pub sender: UniversalAddress,
    pub recipient: UniversalAddress,
    pub kind: IntentKind,
    pub nonce: u64,
    pub expires_at: u64,
    /// Maximum solver/executor reward the user authorises, in bps of the
    /// transfer value (asset intents only; 0 for pure messages).
    pub max_solver_reward_bps: u16,
    pub conditions: Vec<ExecutionCondition>,
    /// Source escrow evidence for asset intents (empty for pure messages).
    pub escrow_tx_hash: String,
    pub escrow_proof: Vec<u8>,
    pub auth: Option<MessageAuth>,
}

fn put_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn put_asset(out: &mut Vec<u8>, asset: &AssetId) {
    out.extend_from_slice(&asset.chain.to_u32().to_be_bytes());
    match &asset.contract_address {
        Some(addr) => {
            out.push(1u8);
            put_len_prefixed(out, addr.as_bytes());
        }
        None => out.push(0u8),
    }
    match &asset.token_id {
        Some(id) => {
            out.push(1u8);
            put_len_prefixed(out, id.as_bytes());
        }
        None => out.push(0u8),
    }
    out.push(asset.asset_type as u8);
}

impl CrossChainIntent {
    /// Canonical encoding (signature excluded), used for both the intent
    /// ID and the signing preimage.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(&self.protocol_version.to_be_bytes());
        put_len_prefixed(&mut out, self.source_app.as_bytes());
        put_len_prefixed(&mut out, self.dest_app.as_bytes());
        out.extend_from_slice(&self.source_chain.to_u32().to_be_bytes());
        out.extend_from_slice(&self.dest_chain.to_u32().to_be_bytes());
        put_len_prefixed(&mut out, &self.sender.to_bytes());
        put_len_prefixed(&mut out, &self.recipient.to_bytes());
        out.push(self.kind.discriminant());
        match &self.kind {
            IntentKind::AssetTransfer {
                source_asset,
                dest_asset,
                source_amount,
                min_dest_amount,
            } => {
                put_asset(&mut out, source_asset);
                put_asset(&mut out, dest_asset);
                out.extend_from_slice(&source_amount.to_be_bytes());
                out.extend_from_slice(&min_dest_amount.to_be_bytes());
            }
            IntentKind::ContractCall {
                target,
                calldata,
                value,
            } => {
                put_len_prefixed(&mut out, target.as_bytes());
                put_len_prefixed(&mut out, calldata);
                out.extend_from_slice(&value.to_be_bytes());
            }
            IntentKind::MessageDelivery { payload } | IntentKind::Conditional { payload } => {
                put_len_prefixed(&mut out, payload);
            }
        }
        out.extend_from_slice(&self.nonce.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out.extend_from_slice(&self.max_solver_reward_bps.to_be_bytes());
        out.extend_from_slice(&(self.conditions.len() as u32).to_be_bytes());
        for condition in &self.conditions {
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
        put_len_prefixed(&mut out, self.escrow_tx_hash.as_bytes());
        put_len_prefixed(&mut out, &self.escrow_proof);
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

    pub fn calculate_id(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(INTENT_DOMAIN);
        hasher.update(self.canonical_bytes());
        let id: [u8; 32] = hasher.finalize().into();
        id
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(INTENT_DOMAIN.len() + 256);
        out.extend_from_slice(INTENT_DOMAIN);
        out.extend_from_slice(&self.canonical_bytes());
        out
    }

    pub fn is_expired(&self, now: u64) -> bool {
        now > self.expires_at
    }

    /// Whether this intent carries an asset transfer (and can therefore
    /// use the Layer-4 optimistic fast path).
    pub fn is_asset_transfer(&self) -> bool {
        matches!(self.kind, IntentKind::AssetTransfer { .. })
    }

    /// The transfer value used for bond/reward calculations, if any.
    pub fn transfer_value(&self) -> Option<u128> {
        match &self.kind {
            IntentKind::AssetTransfer { source_amount, .. } => Some(*source_amount),
            IntentKind::ContractCall { value, .. } => Some(*value),
            _ => None,
        }
    }

    pub fn validate(&self, now: u64) -> BleepConnectResult<()> {
        if self.protocol_version != MESSAGE_PROTOCOL_VERSION {
            return Err(BleepConnectError::UnsupportedProtocolVersion(
                self.protocol_version,
            ));
        }
        if self.source_chain == self.dest_chain {
            return Err(BleepConnectError::InternalError(
                "intent source and destination chains must differ".into(),
            ));
        }
        if self.source_app.trim().is_empty() || self.dest_app.trim().is_empty() {
            return Err(BleepConnectError::InternalError(
                "intent source_app and dest_app must not be empty".into(),
            ));
        }
        if self.expires_at == 0 || now > self.expires_at {
            return Err(BleepConnectError::MessageExpired(self.expires_at));
        }
        match &self.kind {
            IntentKind::AssetTransfer {
                source_amount,
                min_dest_amount,
                ..
            } => {
                if *source_amount == 0 {
                    return Err(BleepConnectError::InternalError(
                        "asset transfer amount must be non-zero".into(),
                    ));
                }
                if *min_dest_amount > *source_amount && self.max_solver_reward_bps == 0 {
                    // A minimum above the escrowed amount can only be
                    // honoured by the executor subsidising the transfer;
                    // require an explicit reward authorisation for that.
                    return Err(BleepConnectError::InternalError(
                        "min_dest_amount exceeds source_amount without a solver reward".into(),
                    ));
                }
                if self.escrow_tx_hash.trim().is_empty() {
                    return Err(BleepConnectError::InternalError(
                        "asset transfer intents must reference a source escrow".into(),
                    ));
                }
            }
            IntentKind::ContractCall { target, .. } => {
                if target.trim().is_empty() {
                    return Err(BleepConnectError::InternalError(
                        "contract call target must not be empty".into(),
                    ));
                }
            }
            IntentKind::MessageDelivery { payload } | IntentKind::Conditional { payload } => {
                if payload.len() > super::MAX_MESSAGE_PAYLOAD_BYTES {
                    return Err(BleepConnectError::InternalError(
                        "intent payload exceeds maximum message size".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Verify the sender signature with a caller-supplied verifier
    /// (same contract as [`ConnectMessage::verify_auth`]).
    pub fn verify_auth(
        &self,
        verifier: &dyn Fn(SignatureAlgorithm, &UniversalAddress, &[u8], &[u8]) -> bool,
    ) -> BleepConnectResult<()> {
        let auth = self
            .auth
            .as_ref()
            .ok_or(BleepConnectError::SignatureVerificationFailed)?;
        if auth.signature.is_empty() || auth.signer != self.sender {
            return Err(BleepConnectError::SignatureVerificationFailed);
        }
        if verifier(
            auth.algorithm,
            &auth.signer,
            &self.signing_bytes(),
            &auth.signature,
        ) {
            Ok(())
        } else {
            Err(BleepConnectError::SignatureVerificationFailed)
        }
    }

    /// Express this intent as a generalized [`ConnectMessage`] for
    /// transport (§3): the canonical intent bytes become the payload and
    /// the intent ID becomes the message's source reference binding.
    pub fn to_message(&self, source_tx_ref: String) -> ConnectMessage {
        let condition_amount = match &self.kind {
            IntentKind::AssetTransfer {
                min_dest_amount, ..
            } => Some(*min_dest_amount),
            _ => None,
        };
        let mut conditions = self.conditions.clone();
        if let Some(amount) = condition_amount {
            conditions.push(ExecutionCondition::MinAmount { amount });
        }
        ConnectMessage {
            protocol_version: self.protocol_version,
            source_app: self.source_app.clone(),
            dest_app: self.dest_app.clone(),
            source_chain: self.source_chain,
            dest_chain: self.dest_chain,
            source_tx_ref,
            sender: self.sender.clone(),
            recipient: self.recipient.clone(),
            payload: self.canonical_bytes(),
            nonce: self.nonce,
            expires_at: self.expires_at,
            conditions,
            auth: self.auth.clone(),
        }
    }

    /// Convert to the Layer-4 fast-path representation. Only
    /// `AssetTransfer` intents convert; all other kinds return `None` and
    /// must be executed through generalized messaging.
    pub fn to_instant_intent(&self, created_at: u64) -> Option<InstantIntent> {
        match &self.kind {
            IntentKind::AssetTransfer {
                source_asset,
                dest_asset,
                source_amount,
                min_dest_amount,
            } => Some(InstantIntent {
                intent_id: self.calculate_id(),
                created_at,
                expires_at: self.expires_at,
                source_chain: self.source_chain,
                dest_chain: self.dest_chain,
                source_asset: source_asset.clone(),
                dest_asset: dest_asset.clone(),
                source_amount: *source_amount,
                min_dest_amount: *min_dest_amount,
                sender: self.sender.clone(),
                recipient: self.recipient.clone(),
                max_solver_reward_bps: self.max_solver_reward_bps,
                slippage_tolerance_bps: 0,
                nonce: self.nonce,
                signature: self
                    .auth
                    .as_ref()
                    .map(|a| a.signature.clone())
                    .unwrap_or_default(),
                escrow_tx_hash: self.escrow_tx_hash.clone(),
                escrow_proof: self.escrow_proof.clone(),
            }),
            _ => None,
        }
    }

    /// Build a generalized intent from a legacy Layer-4 intent. The
    /// resulting generalized ID differs from the legacy intent ID (the
    /// generalized encoding commits to more fields); callers must treat
    /// the generalized intent as the canonical record once converted.
    pub fn from_instant_intent(intent: &InstantIntent) -> Self {
        Self {
            protocol_version: MESSAGE_PROTOCOL_VERSION,
            source_chain: intent.source_chain,
            dest_chain: intent.dest_chain,
            source_app: "bleep-connect-layer4".into(),
            dest_app: "bleep-connect-layer4".into(),
            sender: intent.sender.clone(),
            recipient: intent.recipient.clone(),
            kind: IntentKind::AssetTransfer {
                source_asset: intent.source_asset.clone(),
                dest_asset: intent.dest_asset.clone(),
                source_amount: intent.source_amount,
                min_dest_amount: intent.min_dest_amount,
            },
            nonce: intent.nonce,
            expires_at: intent.expires_at,
            max_solver_reward_bps: intent.max_solver_reward_bps,
            conditions: vec![ExecutionCondition::MinAmount {
                amount: intent.min_dest_amount,
            }],
            escrow_tx_hash: intent.escrow_tx_hash.clone(),
            escrow_proof: intent.escrow_proof.clone(),
            auth: if intent.signature.is_empty() {
                None
            } else {
                Some(MessageAuth {
                    signer: intent.sender.clone(),
                    algorithm: SignatureAlgorithm::SphincsPlusShake256f,
                    signature: intent.signature.clone(),
                })
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AssetId;

    fn transfer_intent() -> CrossChainIntent {
        CrossChainIntent {
            protocol_version: MESSAGE_PROTOCOL_VERSION,
            source_chain: ChainId::BLEEP,
            dest_chain: ChainId::Ethereum,
            source_app: "vault".into(),
            dest_app: "fulfill".into(),
            sender: UniversalAddress::new(ChainId::BLEEP, "bleep1a".into()),
            recipient: UniversalAddress::ethereum("0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"),
            kind: IntentKind::AssetTransfer {
                source_asset: AssetId::native(ChainId::BLEEP),
                dest_asset: AssetId::native(ChainId::Ethereum),
                source_amount: 1_000_000_000,
                min_dest_amount: 950_000_000,
            },
            nonce: 3,
            expires_at: 2_000_000_000,
            max_solver_reward_bps: 50,
            conditions: vec![],
            escrow_tx_hash: "0xescrow".into(),
            escrow_proof: vec![1, 2],
            auth: None,
        }
    }

    #[test]
    fn asset_transfer_converts_to_and_from_instant_intent() {
        let intent = transfer_intent();
        assert!(intent.is_asset_transfer());
        let instant = intent.to_instant_intent(1_700_000_000).unwrap();
        assert_eq!(instant.source_amount, 1_000_000_000);
        assert_eq!(instant.min_dest_amount, 950_000_000);
        assert_eq!(instant.escrow_tx_hash, "0xescrow");

        let back = CrossChainIntent::from_instant_intent(&instant);
        assert_eq!(back.transfer_value(), Some(1_000_000_000));
        assert!(back.validate(1_700_000_000).is_ok());
    }

    #[test]
    fn non_asset_kinds_do_not_convert_to_instant() {
        let mut intent = transfer_intent();
        intent.kind = IntentKind::MessageDelivery {
            payload: b"ping".to_vec(),
        };
        assert!(!intent.is_asset_transfer());
        assert!(intent.to_instant_intent(0).is_none());
        intent.kind = IntentKind::ContractCall {
            target: "0xabc".into(),
            calldata: vec![1],
            value: 5,
        };
        assert!(intent.to_instant_intent(0).is_none());
        assert_eq!(intent.transfer_value(), Some(5));
    }

    #[test]
    fn intent_id_commits_to_kind_and_conditions() {
        let base = transfer_intent().calculate_id();
        let mut changed = transfer_intent();
        changed.kind = IntentKind::ContractCall {
            target: "0xabc".into(),
            calldata: vec![],
            value: 0,
        };
        assert_ne!(changed.calculate_id(), base);
        let mut changed = transfer_intent();
        changed
            .conditions
            .push(ExecutionCondition::NotBefore { timestamp: 42 });
        assert_ne!(changed.calculate_id(), base);
        let mut changed = transfer_intent();
        changed.max_solver_reward_bps = 51;
        assert_ne!(changed.calculate_id(), base);
    }

    #[test]
    fn validation_rejects_nonsense_intents() {
        let now = 1_700_000_000;
        assert!(transfer_intent().validate(now).is_ok());

        let mut i = transfer_intent();
        i.kind = IntentKind::AssetTransfer {
            source_asset: AssetId::native(ChainId::BLEEP),
            dest_asset: AssetId::native(ChainId::Ethereum),
            source_amount: 0,
            min_dest_amount: 0,
        };
        assert!(i.validate(now).is_err());

        let mut i = transfer_intent();
        i.escrow_tx_hash = String::new();
        assert!(i.validate(now).is_err());

        let mut i = transfer_intent();
        i.expires_at = now - 1;
        assert!(i.validate(now).is_err());
    }

    #[test]
    fn to_message_carries_min_amount_condition() {
        let msg = transfer_intent().to_message("0xsrc".into());
        assert_eq!(msg.source_tx_ref, "0xsrc");
        assert!(msg.conditions.iter().any(|c| matches!(
            c,
            ExecutionCondition::MinAmount {
                amount: 950_000_000
            }
        )));
        assert!(msg.validate(1_700_000_000).is_ok());
    }
}
