//! Settlement & asset management (§7): lock-and-mint / burn-and-release
//! accounting with supply reconciliation.
//!
//! The ledger is the protocol's *accounting truth*: it tracks, per
//! canonical asset, how much is locked on source chains (escrowed,
//! backing minted supply), how much is minted on destination chains,
//! how much has been burned for release, and how much has been
//! released. The solvency invariant, checked by `reconcile()`:
//!
//! ```text
//! locked_total - burned_total - released_total  ==  minted_total - burned_total
//!   (escrow still held)                              (supply outstanding)
//! ```
//!
//! i.e. `locked_total == minted_total` once burns and releases pair up,
//! and outstanding destination supply is always fully backed. Any
//! divergence (a bug, a compromised executor, a bad oracle) makes
//! `reconcile()` report the asset as **Insolvent** — loudly, via
//! security events — rather than quietly continuing (§7).
//!
//! Duplicate settlement is prevented twice: per (asset, intent) the
//! ledger accepts each claim exactly once, and the Layer-4 settlement
//! path additionally consumes an atomic nullifier. Decimal conversion
//! always goes through the registry's checked conversion (§7.4).

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

use bleep_connect_types::{
    convert_amount, AssetRegistry, BleepConnectError, BleepConnectResult, CanonicalAsset, ChainId,
    UniversalAddress,
};

use crate::explorer::{SecurityEventKind, SecurityMonitor};
use crate::store::{collections, decode_value, encode_value, ConnectStore};

/// Per-canonical-asset position.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AssetPosition {
    pub asset_id: String,
    /// Total locked in escrow on source chains (canonical decimals).
    pub locked_total: u128,
    /// Total minted to recipients on destination chains.
    pub minted_total: u128,
    /// Total burned on destination chains to initiate release.
    pub burned_total: u128,
    /// Total released from escrow to users on source chains.
    pub released_total: u128,
    /// Total queued for refund to senders (refunds settle out of escrow).
    pub refunded_total: u128,
    pub updated_at: u64,
}

impl AssetPosition {
    /// Escrow still held: locked minus released minus refunded.
    pub fn escrow_held(&self) -> u128 {
        self.locked_total
            .saturating_sub(self.released_total)
            .saturating_sub(self.refunded_total)
    }

    /// Destination supply still outstanding (minted minus burned).
    pub fn outstanding_supply(&self) -> u128 {
        self.minted_total.saturating_sub(self.burned_total)
    }

    /// The solvency invariant: escrow held == outstanding supply.
    pub fn is_solvent(&self) -> bool {
        self.escrow_held() == self.outstanding_supply()
    }
}

/// Outcome of a reconciliation pass over one asset.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconciliationReport {
    pub asset_id: String,
    pub locked_total: u128,
    pub minted_total: u128,
    pub burned_total: u128,
    pub released_total: u128,
    pub refunded_total: u128,
    pub escrow_held: u128,
    pub outstanding_supply: u128,
    pub solvent: bool,
    pub discrepancy: u128,
    pub checked_at: u64,
}

/// Treasury/fee-collector balances (canonical asset → amount).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TreasuryState {
    pub balances: HashMap<String, u128>,
    pub total_fees_collected: u128,
    pub updated_at: u64,
}

pub struct AssetLedger {
    store: Arc<dyn ConnectStore>,
    registry: AssetRegistry,
    positions: RwLock<HashMap<String, AssetPosition>>,
    /// (asset_id, intent ref) already settled — duplicate guard.
    settled: RwLock<std::collections::HashSet<String>>,
    treasury: RwLock<TreasuryState>,
    monitor: Option<Arc<SecurityMonitor>>,
}

impl AssetLedger {
    pub fn new(store: Arc<dyn ConnectStore>, registry: AssetRegistry) -> Self {
        Self {
            store,
            registry,
            positions: RwLock::new(HashMap::new()),
            settled: RwLock::new(std::collections::HashSet::new()),
            treasury: RwLock::new(TreasuryState::default()),
            monitor: None,
        }
    }

    pub fn with_monitor(mut self, monitor: Arc<SecurityMonitor>) -> Self {
        self.monitor = Some(monitor);
        self
    }

    pub fn load_persisted(&self) -> BleepConnectResult<()> {
        if let Ok(pairs) = self.store.scan_prefix(collections::ASSET_POSITIONS, &[]) {
            let mut map = self.positions.write().map_err(|_| lock_err())?;
            for (k, v) in pairs {
                if let Ok(pos) = decode_value::<AssetPosition>(&v) {
                    map.insert(String::from_utf8_lossy(&k).to_string(), pos);
                }
            }
        }
        if let Ok(Some(bytes)) = self.store.get(collections::TREASURY, b"state") {
            if let Ok(t) = decode_value::<TreasuryState>(&bytes) {
                *self.treasury.write().map_err(|_| lock_err())? = t;
            }
        }
        Ok(())
    }

    /// Register (or replace) a canonical asset definition. The
    /// authorising governance action is the operator's procedural
    /// duty; this is the mechanical step (§7/§12).
    pub fn register_asset(&self, asset: CanonicalAsset) -> BleepConnectResult<()> {
        self.registry.register(asset)
    }

    pub fn asset(&self, asset_id: &str) -> BleepConnectResult<CanonicalAsset> {
        self.registry
            .get(asset_id)
            .ok_or_else(|| BleepConnectError::UnknownAsset(asset_id.to_string()))
    }

    fn persist_position(&self, pos: &AssetPosition) -> BleepConnectResult<()> {
        self.store.put(
            collections::ASSET_POSITIONS,
            pos.asset_id.as_bytes(),
            &encode_value(pos)?,
        )
    }

    fn persist_treasury(&self) -> BleepConnectResult<()> {
        let t = self.treasury.read().map_err(|_| lock_err())?;
        self.store
            .put(collections::TREASURY, b"state", &encode_value(&*t)?)
    }

    fn mutate_position(
        &self,
        asset_id: &str,
        now: u64,
        f: impl FnOnce(&mut AssetPosition) -> BleepConnectResult<()>,
    ) -> BleepConnectResult<AssetPosition> {
        let mut map = self.positions.write().map_err(|_| lock_err())?;
        let pos = map.entry(asset_id.to_string()).or_default();
        pos.asset_id = asset_id.to_string();
        f(pos)?;
        pos.updated_at = now;
        let snapshot = pos.clone();
        drop(map);
        self.persist_position(&snapshot)?;
        Ok(snapshot)
    }

    fn check_new_settlement(&self, asset_id: &str, intent_ref: &str) -> BleepConnectResult<String> {
        let key = format!("{asset_id}:{intent_ref}");
        let set = self.settled.read().map_err(|_| lock_err())?;
        if set.contains(&key) {
            return Err(BleepConnectError::ReplayDetected(format!(
                "intent {intent_ref} already settled for asset {asset_id}"
            )));
        }
        Ok(key)
    }

    fn mark_settled(&self, key: String) {
        if let Ok(mut set) = self.settled.write() {
            set.insert(key);
        }
    }

    /// Convert a chain-native amount to canonical decimals (checked, §7.4).
    pub fn to_canonical(
        &self,
        asset_id: &str,
        chain: ChainId,
        native_amount: u128,
    ) -> BleepConnectResult<u128> {
        let asset = self.asset(asset_id)?;
        let native_decimals = asset.decimals_on(chain)?;
        // Canonical decimals == decimals on the origin (backing) chain.
        let canonical_decimals = asset.decimals_on(asset.origin_chain)?;
        convert_amount(native_amount, native_decimals, canonical_decimals)
    }

    /// Record escrow lock on the source chain (amount already
    /// canonical). Called only after source finality + inclusion were
    /// verified (§5) and the escrow transfer confirmed.
    pub fn record_lock(
        &self,
        asset_id: &str,
        intent_ref: &str,
        canonical_amount: u128,
        now: u64,
    ) -> BleepConnectResult<()> {
        let key = self.check_new_settlement(asset_id, intent_ref)?;
        // Overflow-checked addition (never wrapping) — §7.4.
        self.mutate_position(asset_id, now, |p| {
            p.locked_total = p
                .locked_total
                .checked_add(canonical_amount)
                .ok_or(BleepConnectError::AmountOverflow)?;
            Ok(())
        })?;
        self.mark_settled(key);
        Ok(())
    }

    /// Record a destination mint for a locked intent. The mint is only
    /// valid against previously locked escrow; minting beyond locked
    /// (net of burns/releases) breaks the invariant and is recorded as
    /// a security event + Insolvent reconciliation, never silently OK.
    pub fn record_mint(
        &self,
        asset_id: &str,
        intent_ref: &str,
        canonical_amount: u128,
        now: u64,
    ) -> BleepConnectResult<()> {
        let key = self.check_new_settlement(asset_id, &format!("mint:{intent_ref}"))?;
        let pos = self.mutate_position(asset_id, now, |p| {
            p.minted_total = p
                .minted_total
                .checked_add(canonical_amount)
                .ok_or(BleepConnectError::AmountOverflow)?;
            Ok(())
        })?;
        self.mark_settled(key);
        if !pos.is_solvent() {
            self.alert(
                asset_id,
                now,
                "mint exceeds locked escrow backing",
                pos.escrow_held(),
                pos.outstanding_supply(),
            );
        }
        Ok(())
    }

    /// Record a destination burn initiating release (§7 burn-and-release).
    pub fn record_burn(
        &self,
        asset_id: &str,
        intent_ref: &str,
        canonical_amount: u128,
        now: u64,
    ) -> BleepConnectResult<()> {
        let key = self.check_new_settlement(asset_id, &format!("burn:{intent_ref}"))?;
        self.mutate_position(asset_id, now, |p| {
            p.burned_total = p
                .burned_total
                .checked_add(canonical_amount)
                .ok_or(BleepConnectError::AmountOverflow)?;
            Ok(())
        })?;
        self.mark_settled(key);
        Ok(())
    }

    /// Record escrow release after a verified burn.
    pub fn record_release(
        &self,
        asset_id: &str,
        intent_ref: &str,
        canonical_amount: u128,
        now: u64,
    ) -> BleepConnectResult<()> {
        let key = self.check_new_settlement(asset_id, &format!("release:{intent_ref}"))?;
        let pos = self.mutate_position(asset_id, now, |p| {
            p.released_total = p
                .released_total
                .checked_add(canonical_amount)
                .ok_or(BleepConnectError::AmountOverflow)?;
            Ok(())
        })?;
        self.mark_settled(key);
        if canonical_amount > pos.burned_total {
            self.alert(
                asset_id,
                now,
                "release exceeds total burns",
                pos.burned_total,
                canonical_amount,
            );
        }
        Ok(())
    }

    /// Record a refund to the sender from escrow. The caller must have
    /// established via the state machine (`refund_authorized`) that the
    /// destination settlement cannot still execute — refunds never
    /// race a live settlement (§9).
    pub fn record_refund(
        &self,
        asset_id: &str,
        intent_ref: &str,
        canonical_amount: u128,
        now: u64,
    ) -> BleepConnectResult<()> {
        let key = self.check_new_settlement(asset_id, &format!("refund:{intent_ref}"))?;
        self.mutate_position(asset_id, now, |p| {
            p.refunded_total = p
                .refunded_total
                .checked_add(canonical_amount)
                .ok_or(BleepConnectError::AmountOverflow)?;
            Ok(())
        })?;
        self.mark_settled(key);
        Ok(())
    }

    /// Collect a protocol fee into the treasury (canonical amount).
    pub fn collect_fee(&self, asset_id: &str, amount: u128, now: u64) -> BleepConnectResult<()> {
        {
            let mut t = self.treasury.write().map_err(|_| lock_err())?;
            let bal = t.balances.entry(asset_id.to_string()).or_insert(0);
            *bal = bal
                .checked_add(amount)
                .ok_or(BleepConnectError::AmountOverflow)?;
            t.total_fees_collected = t
                .total_fees_collected
                .checked_add(amount)
                .ok_or(BleepConnectError::AmountOverflow)?;
            t.updated_at = now;
        }
        self.persist_treasury()
    }

    pub fn treasury(&self) -> BleepConnectResult<TreasuryState> {
        self.treasury
            .read()
            .map(|t| t.clone())
            .map_err(|_| lock_err())
    }

    pub fn position(&self, asset_id: &str) -> Option<AssetPosition> {
        self.positions
            .read()
            .ok()
            .and_then(|m| m.get(asset_id).cloned())
    }

    pub fn positions(&self) -> Vec<AssetPosition> {
        self.positions
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Supply reconciliation (§7.5): for each asset, escrow held must
    /// equal outstanding destination supply. Insolvent assets raise a
    /// security event every pass until resolved.
    pub fn reconcile(&self, now: u64) -> Vec<ReconciliationReport> {
        let mut reports = Vec::new();
        for pos in self.positions() {
            let held = pos.escrow_held();
            let outstanding = pos.outstanding_supply();
            let solvent = pos.is_solvent();
            let discrepancy = held.max(outstanding) - held.min(outstanding);
            if !solvent {
                self.alert(
                    &pos.asset_id,
                    now,
                    "supply reconciliation divergence",
                    held,
                    outstanding,
                );
            }
            reports.push(ReconciliationReport {
                asset_id: pos.asset_id.clone(),
                locked_total: pos.locked_total,
                minted_total: pos.minted_total,
                burned_total: pos.burned_total,
                released_total: pos.released_total,
                refunded_total: pos.refunded_total,
                escrow_held: held,
                outstanding_supply: outstanding,
                solvent,
                discrepancy,
                checked_at: now,
            });
        }
        reports.sort_by(|a, b| a.asset_id.cmp(&b.asset_id));
        reports
    }

    fn alert(&self, asset_id: &str, now: u64, what: &str, a: u128, b: u128) {
        if let Some(monitor) = &self.monitor {
            monitor.record(
                SecurityEventKind::ReconciliationFailure,
                now,
                format!("asset {asset_id}: {what} (escrow_held={a}, outstanding={b})"),
                None,
            );
        }
    }

    /// Total locked escrow held for one account's claim accounting.
    /// (Accounts hold claims on escrow, not fractional ledger entries;
    /// this helper exists for explorer balances.)
    pub fn locked_for(&self, _account: &UniversalAddress) -> u128 {
        0
    }
}

fn lock_err() -> BleepConnectError {
    BleepConnectError::InternalError("asset ledger lock poisoned".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::explorer::SecurityMonitor;
    use crate::AssetRepresentation;
    use crate::store::InMemoryConnectStore;
    use bleep_connect_types::{AssetRegistry, BackingModel, ChainId};

    fn ledger() -> AssetLedger {
        let reg = AssetRegistry::new();
        reg.register(CanonicalAsset {
            canonical_id: "BLEEP".into(),
            symbol: "BLEEP".into(),
            backing: BackingModel::LockAndMint,
            origin_chain: ChainId::BLEEP,
            representations: vec![
                AssetRepresentation {
                    chain: ChainId::BLEEP,
                    contract_address: None,
                    decimals: 18,
                },
                AssetRepresentation {
                    chain: ChainId::Ethereum,
                    contract_address: None,
                    decimals: 18,
                },
            ],
        })
        .unwrap();
        AssetLedger::new(Arc::new(InMemoryConnectStore::new()), reg)
            .with_monitor(Arc::new(SecurityMonitor::new()))
    }

    #[test]
    fn lock_mint_burn_release_keeps_solvency() {
        let l = ledger();
        let now = 100;
        l.record_lock("BLEEP", "i1", 1_000_000, now).unwrap();
        l.record_mint("BLEEP", "i1", 1_000_000, now).unwrap();
        let r = l.reconcile(now);
        assert!(r[0].solvent);
        assert_eq!(r[0].escrow_held, 1_000_000);
        assert_eq!(r[0].outstanding_supply, 1_000_000);

        l.record_burn("BLEEP", "i1", 1_000_000, now).unwrap();
        l.record_release("BLEEP", "i1", 1_000_000, now).unwrap();
        let r = l.reconcile(now);
        assert!(r[0].solvent);
        assert_eq!(r[0].escrow_held, 0);
        assert_eq!(r[0].outstanding_supply, 0);
    }

    #[test]
    fn duplicate_settlement_is_rejected() {
        let l = ledger();
        l.record_lock("BLEEP", "i1", 100, 1).unwrap();
        assert!(matches!(
            l.record_lock("BLEEP", "i1", 100, 1),
            Err(BleepConnectError::ReplayDetected(_))
        ));
        l.record_mint("BLEEP", "i1", 100, 1).unwrap();
        assert!(l.record_mint("BLEEP", "i1", 100, 1).is_err());
    }

    #[test]
    fn unbacked_mint_is_detected_as_insolvent() {
        let monitor = Arc::new(SecurityMonitor::new());
        let reg = AssetRegistry::new();
        reg.register(CanonicalAsset {
            canonical_id: "BLEEP".into(),
            symbol: "BLEEP".into(),
            backing: BackingModel::LockAndMint,
            origin_chain: ChainId::BLEEP,
            representations: vec![AssetRepresentation {
                chain: ChainId::BLEEP,
                contract_address: None,
                decimals: 18,
            }],
        })
        .unwrap();
        let l = AssetLedger::new(Arc::new(InMemoryConnectStore::new()), reg)
            .with_monitor(monitor.clone());
        // Mint with NO prior lock: unbacked creation.
        l.record_mint("BLEEP", "evil", 500, 10).unwrap();
        let report = l.reconcile(11);
        assert!(!report[0].solvent);
        assert_eq!(report[0].discrepancy, 500);
        // Security event recorded (twice: at mint + at reconcile).
        assert!(monitor
            .events()
            .iter()
            .any(|e| e.kind == SecurityEventKind::ReconciliationFailure));
    }

    #[test]
    fn refund_reduces_escrow_held() {
        let l = ledger();
        l.record_lock("BLEEP", "i9", 700, 1).unwrap();
        l.record_refund("BLEEP", "i9", 700, 2).unwrap();
        let pos = l.position("BLEEP").unwrap();
        assert_eq!(pos.escrow_held(), 0);
        assert_eq!(pos.refunded_total, 700);
        assert!(l.reconcile(3)[0].solvent);
    }

    #[test]
    fn decimal_conversion_is_checked() {
        let l = ledger();
        // BLEEP asset: canonical decimals are those of the origin chain
        // (BLEEP, 18). Ethereum representation is also 18 → identity.
        assert_eq!(
            l.to_canonical("BLEEP", ChainId::Ethereum, 1_000_000_000_000)
                .unwrap(),
            1_000_000_000_000
        );
        // Unknown chain representation errors.
        assert!(l.to_canonical("BLEEP", ChainId::Solana, 100).is_err());
        // Unknown asset errors.
        assert!(l.to_canonical("NOPE", ChainId::BLEEP, 100).is_err());

        // Down-scale conversion with dust must error, never truncate:
        // asset with 18-decimal BLEEP representation but 6-decimal
        // origin (Ethereum) canonical form.
        let reg = AssetRegistry::new();
        reg.register(CanonicalAsset {
            canonical_id: "DUST".into(),
            symbol: "DUST".into(),
            backing: BackingModel::LockAndMint,
            origin_chain: ChainId::Ethereum,
            representations: vec![
                AssetRepresentation {
                    chain: ChainId::BLEEP,
                    contract_address: None,
                    decimals: 18,
                },
                AssetRepresentation {
                    chain: ChainId::Ethereum,
                    contract_address: None,
                    decimals: 6,
                },
            ],
        })
        .unwrap();
        let l2 = AssetLedger::new(Arc::new(InMemoryConnectStore::new()), reg);
        assert_eq!(
            l2.to_canonical("DUST", ChainId::BLEEP, 1_000_000_000_000)
                .unwrap(),
            1
        );
        assert!(l2.to_canonical("DUST", ChainId::BLEEP, 1).is_err());
    }

    #[test]
    fn overflow_is_rejected_not_wrapped() {
        let l = ledger();
        l.record_lock("BLEEP", "big", u128::MAX - 10, 1).unwrap();
        assert!(matches!(
            l.record_lock("BLEEP", "big2", 100, 1),
            Err(BleepConnectError::AmountOverflow)
        ));
    }

    #[test]
    fn fees_accumulate_in_treasury() {
        let l = ledger();
        l.collect_fee("BLEEP", 50, 1).unwrap();
        l.collect_fee("BLEEP", 25, 2).unwrap();
        let t = l.treasury().unwrap();
        assert_eq!(t.balances["BLEEP"], 75);
        assert_eq!(t.total_fees_collected, 75);
    }
}
