//! Canonical asset identities, decimal conversion and fee schedule (§7, §11).
//!
//! Every asset that can cross chains has ONE canonical identity in the
//! protocol. A represention on each chain (native coin, ERC-20 contract,
//! wrapped token, …) is registered against that identity together with its
//! decimals and its backing model. Amount conversion between decimals is
//! always checked: silent truncation or overflow is a correctness bug that
//! mints or burns value out of thin air.

use std::collections::HashMap;
use std::sync::RwLock;

use serde::{Deserialize, Serialize};

use super::{BleepConnectError, BleepConnectResult, ChainId};

// ═══════════════════════════════════════════════════════════════════════════
//  BACKING MODELS (§7)
// ═══════════════════════════════════════════════════════════════════════════

/// How a cross-chain representation of an asset is backed.
///
/// Every registered asset MUST declare exactly one model; the settlement
/// ledger (bleep-connect-core `assets`) enforces the accounting invariant
/// appropriate to the model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BackingModel {
    /// Assets are locked in a source-chain vault and minted 1:1 (modulo
    /// decimals) on the destination chain. Invariant: minted supply on the
    /// destination side never exceeds locked supply on the source side.
    LockAndMint,
    /// Destination representations are burned to release locked source
    /// assets. The mirror image of `LockAndMint`.
    BurnAndRelease,
    /// Settlement is provided by executor/relayer liquidity pools rather
    /// than by locking. Accounting is explicit pool accounting: a transfer
    /// debits the executor pool on the destination and is later refinanced
    /// from the source escrow. This model is used by the optimistic
    /// Layer-4 path. It is NOT a native lock-and-mint bridge and must
    /// never be described as one.
    LiquidityPool,
    /// The asset exists natively on both chains (e.g. the same account
    /// asset recognised by a sovereign bridge); value moves by attested
    /// burn/mint under governance-registered parameters.
    NativePassthrough,
}

// ═══════════════════════════════════════════════════════════════════════════
//  CANONICAL ASSETS
// ═══════════════════════════════════════════════════════════════════════════

/// One chain's representation of a canonical asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetRepresentation {
    pub chain: ChainId,
    /// Contract address on that chain, `None` for the native asset.
    pub contract_address: Option<String>,
    /// Decimals of this representation (e.g. 18 for ETH, 8 for BLEEP).
    pub decimals: u8,
}

/// A canonical cross-chain asset identity (§7).
///
/// `canonical_id` is the protocol-wide stable identifier, e.g.
/// `"bleep:BLEEP"`, `"ethereum:ETH"`, `"ethereum:0xA0b8…:USDC"`.
/// Representations are keyed by chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalAsset {
    pub canonical_id: String,
    pub symbol: String,
    pub backing: BackingModel,
    /// The chain whose supply is the backing source of truth for
    /// lock/mint and burn/release models.
    pub origin_chain: ChainId,
    pub representations: Vec<AssetRepresentation>,
}

impl CanonicalAsset {
    /// The representation registered for `chain`, if any.
    pub fn representation(&self, chain: ChainId) -> Option<&AssetRepresentation> {
        self.representations.iter().find(|r| r.chain == chain)
    }

    /// Decimals of the representation on `chain`.
    pub fn decimals_on(&self, chain: ChainId) -> BleepConnectResult<u8> {
        self.representation(chain)
            .map(|r| r.decimals)
            .ok_or_else(|| {
                BleepConnectError::InternalError(format!(
                    "asset {} has no representation on {:?}",
                    self.canonical_id, chain
                ))
            })
    }
}

/// Thread-safe registry of canonical assets. Registration is a governance
/// action (§12); the registry itself is append/overwrite by canonical ID.
#[derive(Debug, Default)]
pub struct AssetRegistry {
    assets: RwLock<HashMap<String, CanonicalAsset>>,
}

impl AssetRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register (or replace) a canonical asset.
    pub fn register(&self, asset: CanonicalAsset) -> BleepConnectResult<()> {
        if asset.canonical_id.trim().is_empty() {
            return Err(BleepConnectError::InternalError(
                "canonical asset id must not be empty".into(),
            ));
        }
        if asset.representations.is_empty() {
            return Err(BleepConnectError::InternalError(format!(
                "asset {} must declare at least one chain representation",
                asset.canonical_id
            )));
        }
        self.assets
            .write()
            .map_err(|_| BleepConnectError::InternalError("asset registry lock poisoned".into()))?
            .insert(asset.canonical_id.clone(), asset);
        Ok(())
    }

    pub fn get(&self, canonical_id: &str) -> Option<CanonicalAsset> {
        self.assets
            .read()
            .ok()
            .and_then(|m| m.get(canonical_id).cloned())
    }

    pub fn list(&self) -> Vec<CanonicalAsset> {
        self.assets
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn len(&self) -> usize {
        self.assets.read().map(|m| m.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// ═══════════════════════════════════════════════════════════════════════════
//  DECIMAL CONVERSION (§7: "incorrect decimal conversions" must be prevented)
// ═══════════════════════════════════════════════════════════════════════════

/// Convert `amount` between decimal precisions with checked arithmetic.
///
/// * Scaling up multiplies by `10^(to - from)` — overflow is an error,
///   never a wrap.
/// * Scaling down divides by `10^(from - to)` and is an error if any
///   non-zero remainder would be silently destroyed (dust loss must be an
///   explicit protocol decision, not an accident of conversion).
pub fn convert_amount(amount: u128, from_decimals: u8, to_decimals: u8) -> BleepConnectResult<u128> {
    if from_decimals == to_decimals {
        return Ok(amount);
    }
    if to_decimals > from_decimals {
        let factor = 10u128.checked_pow((to_decimals - from_decimals) as u32).ok_or(
            BleepConnectError::AmountOverflow,
        )?;
        amount
            .checked_mul(factor)
            .ok_or(BleepConnectError::AmountOverflow)
    } else {
        let factor = 10u128
            .checked_pow((from_decimals - to_decimals) as u32)
            .ok_or(BleepConnectError::AmountOverflow)?;
        if amount % factor != 0 {
            return Err(BleepConnectError::InternalError(format!(
                "amount {amount} cannot be represented exactly at {to_decimals} decimals \
                 (would discard {} base units)",
                amount % factor
            )));
        }
        Ok(amount / factor)
    }
}

// ═══════════════════════════════════════════════════════════════════════════
//  FEE SCHEDULE (§11)
// ═══════════════════════════════════════════════════════════════════════════

/// Protocol fee configuration. All values are basis points (1 bps = 0.01%).
///
/// Economic purpose of each component (see docs/connect/PROTOCOL.md §11):
/// * `protocol_fee_bps` — funds the protocol treasury (verification
///   infrastructure, audits, incident reserves).
/// * `relayer_fee_bps` — compensates relayers/executors for proof
///   submission and destination transaction costs.
/// * `liquidity_fee_bps` — compensates destination-side liquidity
///   providers on the liquidity-pool model.
///
/// No component exists to create speculative token demand; every fee maps
/// to an operational cost or a risk being borne.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeSchedule {
    pub protocol_fee_bps: u16,
    pub relayer_fee_bps: u16,
    pub liquidity_fee_bps: u16,
}

impl Default for FeeSchedule {
    fn default() -> Self {
        // Matches the long-standing protocol constants: 10 bps protocol fee.
        Self {
            protocol_fee_bps: 10,
            relayer_fee_bps: 5,
            liquidity_fee_bps: 0,
        }
    }
}

impl FeeSchedule {
    pub fn total_bps(&self) -> u32 {
        self.protocol_fee_bps as u32 + self.relayer_fee_bps as u32 + self.liquidity_fee_bps as u32
    }

    /// Validate the schedule: total fees must stay below 10% and each
    /// component below the total cap.
    pub fn validate(&self) -> BleepConnectResult<()> {
        if self.total_bps() > 1_000 {
            return Err(BleepConnectError::InternalError(format!(
                "total protocol fees {} bps exceed the 10% safety cap",
                self.total_bps()
            )));
        }
        Ok(())
    }
}

/// Result of applying a [`FeeSchedule`] to a transfer amount.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeBreakdown {
    pub protocol_fee: u128,
    pub relayer_fee: u128,
    pub liquidity_fee: u128,
    /// Amount remaining for delivery to the recipient.
    pub net_amount: u128,
}

impl FeeSchedule {
    /// Split `amount` into protocol / relayer / liquidity fees and the
    /// net delivered amount. Rounding dust stays with the recipient
    /// (fees are floored), so the breakdown always sums to `amount`.
    pub fn apply(&self, amount: u128) -> BleepConnectResult<FeeBreakdown> {
        self.validate()?;
        let fee = |bps: u16| -> BleepConnectResult<u128> {
            Ok(amount
                .checked_mul(bps as u128)
                .ok_or(BleepConnectError::AmountOverflow)?
                / 10_000)
        };
        let protocol_fee = fee(self.protocol_fee_bps)?;
        let relayer_fee = fee(self.relayer_fee_bps)?;
        let liquidity_fee = fee(self.liquidity_fee_bps)?;
        let total_fees = protocol_fee + relayer_fee + liquidity_fee;
        Ok(FeeBreakdown {
            protocol_fee,
            relayer_fee,
            liquidity_fee,
            net_amount: amount - total_fees,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_conversion_scales_both_ways() {
        // 1.5 BLEEP (8 dp) -> 18 dp
        assert_eq!(
            convert_amount(150_000_000, 8, 18).unwrap(),
            1_500_000_000_000_000_000
        );
        // and back, exactly
        assert_eq!(
            convert_amount(1_500_000_000_000_000_000, 18, 8).unwrap(),
            150_000_000
        );
        assert_eq!(convert_amount(42, 6, 6).unwrap(), 42);
        assert_eq!(convert_amount(0, 8, 18).unwrap(), 0);
    }

    #[test]
    fn decimal_conversion_rejects_dust_loss_and_overflow() {
        // 1 base unit at 18dp cannot be represented at 8dp: must error,
        // not silently truncate to 0.
        assert!(convert_amount(1, 18, 8).is_err());
        assert!(convert_amount(1, 18, 17).is_err());
        // Overflow on scale-up is an error, never a wrap.
        assert!(convert_amount(u128::MAX, 0, 18).is_err());
        // Absurd decimal gap overflows the factor computation cleanly.
        assert!(convert_amount(1, 0, 40).is_err());
    }

    #[test]
    fn fee_schedule_split_sums_to_amount() {
        let schedule = FeeSchedule {
            protocol_fee_bps: 10,
            relayer_fee_bps: 5,
            liquidity_fee_bps: 2,
        };
        let b = schedule.apply(1_000_000).unwrap();
        assert_eq!(b.protocol_fee, 1_000);
        assert_eq!(b.relayer_fee, 500);
        assert_eq!(b.liquidity_fee, 200);
        assert_eq!(b.net_amount, 998_300);
        assert_eq!(
            b.protocol_fee + b.relayer_fee + b.liquidity_fee + b.net_amount,
            1_000_000
        );
        // Small amounts floor to zero fees rather than underflowing.
        let dust = schedule.apply(99).unwrap();
        assert_eq!(dust.net_amount, 99);
    }

    #[test]
    fn fee_schedule_rejects_excessive_totals() {
        let bad = FeeSchedule {
            protocol_fee_bps: 9_000,
            relayer_fee_bps: 9_000,
            liquidity_fee_bps: 0,
        };
        assert!(bad.apply(1_000_000).is_err());
    }

    #[test]
    fn registry_roundtrip_and_validation() {
        let reg = AssetRegistry::new();
        assert!(reg.is_empty());
        reg.register(CanonicalAsset {
            canonical_id: "bleep:BLEEP".into(),
            symbol: "BLEEP".into(),
            backing: BackingModel::LockAndMint,
            origin_chain: ChainId::BLEEP,
            representations: vec![
                AssetRepresentation {
                    chain: ChainId::BLEEP,
                    contract_address: None,
                    decimals: 8,
                },
                AssetRepresentation {
                    chain: ChainId::Ethereum,
                    contract_address: Some(
                        "0x000000000000000000000000000000000000beef".into(),
                    ),
                    decimals: 18,
                },
            ],
        })
        .unwrap();
        let asset = reg.get("bleep:BLEEP").unwrap();
        assert_eq!(asset.decimals_on(ChainId::BLEEP).unwrap(), 8);
        assert_eq!(asset.decimals_on(ChainId::Ethereum).unwrap(), 18);
        assert!(asset.decimals_on(ChainId::Solana).is_err());
        assert_eq!(reg.len(), 1);
    }
}
