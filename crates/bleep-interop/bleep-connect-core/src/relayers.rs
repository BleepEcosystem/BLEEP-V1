//! Decentralized relayer network (§6).
//!
//! Relayers transport authenticated messages and execute destination
//! operations; they never decide validity — verification does (§5).
//! Any single relayer is replaceable: claims are single-winner,
//! heartbeats expose liveness, and a stalled claim can be taken over
//! after its lease expires.
//!
//! Economic security is deliberately conservative (§6): slashing is
//! applied **only** for objectively provable faults (invalid proof
//! submitted, double-execution claim, forged receipt), each with an
//! evidence hash, a dispute/appeal window, and an explicit uphold step.
//! There is no slashing for being slow, offline, or unpopular — those
//! are availability/reputation matters, handled by lease expiry and
//! reputation scoring, not bond destruction.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

use bleep_connect_types::{BleepConnectError, BleepConnectResult, UniversalAddress};

use crate::store::{collections, decode_value, encode_value, ConnectStore};

/// Default minimum relayer bond (base units of the bond asset).
pub const DEFAULT_MIN_RELAYER_BOND: u128 = 10_000_000_000;
/// Heartbeat freshness window: older than this, a relayer is `Degraded`.
pub const RELAYER_HEARTBEAT_STALE_SECS: u64 = 300;
/// Default dispute/appeal window before a fault bond may be slashed.
pub const DEFAULT_DISPUTE_WINDOW_SECS: u64 = 3_600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelayerStatus {
    Active,
    Degraded,
    Suspended,
}

impl RelayerStatus {
    pub fn name(&self) -> &'static str {
        match self {
            RelayerStatus::Active => "active",
            RelayerStatus::Degraded => "degraded",
            RelayerStatus::Suspended => "suspended",
        }
    }
}

/// A registered relayer operator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayerProfile {
    pub relayer_id: String,
    pub operator: String,
    pub address: UniversalAddress,
    /// Bond currently locked (base units).
    pub bond_amount: u128,
    pub status: RelayerStatus,
    pub registered_at: u64,
    pub last_heartbeat_at: u64,
    pub assigned: u64,
    pub delivered: u64,
    pub failed: u64,
    pub invalid_proofs: u64,
    /// Reputation 0..=10_000 bps, EMA-updated on outcomes.
    pub reputation_bps: u16,
}

impl RelayerProfile {
    /// Effective status at `now`: heartbeat staleness degrades (but does
    /// not suspend) an otherwise active relayer.
    pub fn effective_status(&self, now: u64) -> RelayerStatus {
        if self.status == RelayerStatus::Suspended {
            return RelayerStatus::Suspended;
        }
        if now.saturating_sub(self.last_heartbeat_at) > RELAYER_HEARTBEAT_STALE_SECS {
            RelayerStatus::Degraded
        } else {
            self.status
        }
    }
}

/// Objectively provable relayer faults (§6). Only these may ever slash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProvableFault {
    /// Submitted a proof/receipt that the verification engine rejects
    /// (evidence: the rejected proof hash).
    InvalidProofSubmitted,
    /// Attempted to claim/execute a message already claimed by another
    /// relayer (evidence: both claim records).
    DoubleExecutionClaim,
    /// Presented a forged destination receipt (evidence: receipt hash
    /// that does not match any committed receipt root).
    ForgedReceipt,
}

impl ProvableFault {
    /// Fraction of bond slashed when the fault is upheld (bps).
    pub fn slash_bps(&self) -> u16 {
        match self {
            ProvableFault::InvalidProofSubmitted => 5_000, // 50%
            ProvableFault::DoubleExecutionClaim => 2_500,  // 25%
            ProvableFault::ForgedReceipt => 10_000,        // 100%
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            ProvableFault::InvalidProofSubmitted => "invalid_proof_submitted",
            ProvableFault::DoubleExecutionClaim => "double_execution_claim",
            ProvableFault::ForgedReceipt => "forged_receipt",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DisputeStatus {
    /// Reported; relayer suspended pending evidence review/appeal.
    Pending,
    /// Fault proven after the window; bond slashed.
    Upheld,
    /// Report dismissed (appeal succeeded / evidence insufficient).
    Dismissed,
}

/// A fault report with evidence (§6 dispute mechanism).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FaultReport {
    pub evidence_hash: [u8; 32],
    pub relayer_id: String,
    pub fault: ProvableFault,
    pub reporter: String,
    pub reported_at: u64,
    pub dispute_until: u64,
    pub status: DisputeStatus,
    pub slashed_amount: u128,
}

pub struct RelayerRegistry {
    store: Arc<dyn ConnectStore>,
    relayers: RwLock<HashMap<String, RelayerProfile>>,
    /// message_id -> relayer_id (durable single-winner claims)
    claims: RwLock<HashMap<[u8; 32], String>>,
    /// evidence_hash -> report
    faults: RwLock<HashMap<[u8; 32], FaultReport>>,
    min_bond: RwLock<u128>,
    pub dispute_window_secs: u64,
}

impl RelayerRegistry {
    pub fn new(store: Arc<dyn ConnectStore>) -> Self {
        Self {
            store,
            relayers: RwLock::new(HashMap::new()),
            claims: RwLock::new(HashMap::new()),
            faults: RwLock::new(HashMap::new()),
            min_bond: RwLock::new(DEFAULT_MIN_RELAYER_BOND),
            dispute_window_secs: DEFAULT_DISPUTE_WINDOW_SECS,
        }
    }

    /// Current minimum bond requirement.
    pub fn min_bond(&self) -> u128 {
        self.min_bond
            .read()
            .map(|v| *v)
            .unwrap_or(DEFAULT_MIN_RELAYER_BOND)
    }

    /// Update the minimum bond (governance-applied, §12).
    pub fn set_min_bond(&self, amount: u128) -> BleepConnectResult<()> {
        *self.min_bond.write().map_err(|_| lock_err("min_bond"))? = amount;
        Ok(())
    }

    pub fn load_persisted(&self) -> BleepConnectResult<()> {
        if let Ok(pairs) = self.store.scan_prefix(collections::RELAYERS, &[]) {
            let mut map = self.relayers.write().map_err(|_| lock_err("relayers"))?;
            for (_, v) in pairs {
                if let Ok(profile) = decode_value::<RelayerProfile>(&v) {
                    map.insert(profile.relayer_id.clone(), profile);
                }
            }
        }
        if let Ok(pairs) = self.store.scan_prefix(collections::RELAYER_CLAIMS, &[]) {
            let mut map = self.claims.write().map_err(|_| lock_err("claims"))?;
            for (k, v) in pairs {
                if k.len() == 32 {
                    if let Ok(relayer) = decode_value::<String>(&v) {
                        let mut id = [0u8; 32];
                        id.copy_from_slice(&k);
                        map.insert(id, relayer);
                    }
                }
            }
        }
        if let Ok(pairs) = self.store.scan_prefix(collections::RELAYER_FAULTS, &[]) {
            let mut map = self.faults.write().map_err(|_| lock_err("faults"))?;
            for (_, v) in pairs {
                if let Ok(report) = decode_value::<FaultReport>(&v) {
                    map.insert(report.evidence_hash, report);
                }
            }
        }
        Ok(())
    }

    fn persist_profile(&self, profile: &RelayerProfile) -> BleepConnectResult<()> {
        self.store.put(
            collections::RELAYERS,
            profile.relayer_id.as_bytes(),
            &encode_value(profile)?,
        )
    }

    fn persist_fault(&self, report: &FaultReport) -> BleepConnectResult<()> {
        self.store.put(
            collections::RELAYER_FAULTS,
            &report.evidence_hash,
            &encode_value(report)?,
        )
    }

    /// Register a relayer. Bond must meet `min_bond`; underbonded
    /// registrations are rejected rather than silently accepted.
    pub fn register(
        &self,
        relayer_id: &str,
        operator: &str,
        address: UniversalAddress,
        bond_amount: u128,
        now: u64,
    ) -> BleepConnectResult<RelayerProfile> {
        if relayer_id.trim().is_empty() {
            return Err(BleepConnectError::InternalError(
                "relayer_id must not be empty".into(),
            ));
        }
        let min_bond = self.min_bond();
        if bond_amount < min_bond {
            return Err(BleepConnectError::InsufficientBond {
                required: min_bond,
                provided: bond_amount,
            });
        }
        let profile = RelayerProfile {
            relayer_id: relayer_id.to_string(),
            operator: operator.to_string(),
            address,
            bond_amount,
            status: RelayerStatus::Active,
            registered_at: now,
            last_heartbeat_at: now,
            assigned: 0,
            delivered: 0,
            failed: 0,
            invalid_proofs: 0,
            reputation_bps: 5_000,
        };
        self.persist_profile(&profile)?;
        self.relayers
            .write()
            .map_err(|_| lock_err("relayers"))?
            .insert(relayer_id.to_string(), profile.clone());
        Ok(profile)
    }

    pub fn get(&self, relayer_id: &str) -> Option<RelayerProfile> {
        self.relayers
            .read()
            .ok()
            .and_then(|m| m.get(relayer_id).cloned())
    }

    pub fn list(&self, now: u64) -> Vec<RelayerProfile> {
        let mut out: Vec<RelayerProfile> = self
            .relayers
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        for p in &mut out {
            p.status = p.effective_status(now);
        }
        out.sort_by(|a, b| a.relayer_id.cmp(&b.relayer_id));
        out
    }

    pub fn heartbeat(&self, relayer_id: &str, now: u64) -> BleepConnectResult<()> {
        let profile = {
            let mut map = self.relayers.write().map_err(|_| lock_err("relayers"))?;
            let p = map
                .get_mut(relayer_id)
                .ok_or_else(|| BleepConnectError::InternalError("unknown relayer".into()))?;
            p.last_heartbeat_at = now;
            if p.status == RelayerStatus::Degraded {
                p.status = RelayerStatus::Active;
            }
            p.clone()
        };
        self.persist_profile(&profile)
    }

    /// Claim a message for execution (single winner, durable).
    /// Re-claiming by the same relayer is idempotent.
    pub fn claim_message(
        &self,
        message_id: [u8; 32],
        relayer_id: &str,
        now: u64,
    ) -> BleepConnectResult<()> {
        {
            let map = self.claims.read().map_err(|_| lock_err("claims"))?;
            if let Some(existing) = map.get(&message_id) {
                if existing == relayer_id {
                    return Ok(());
                }
                return Err(BleepConnectError::ReplayDetected(format!(
                    "message {} already claimed by {existing}",
                    hex::encode(message_id)
                )));
            }
        }
        // Check relayer eligibility before persisting the claim.
        {
            let map = self.relayers.read().map_err(|_| lock_err("relayers"))?;
            let profile = map
                .get(relayer_id)
                .ok_or_else(|| BleepConnectError::InternalError("unknown relayer".into()))?;
            if profile.effective_status(now) == RelayerStatus::Suspended {
                return Err(BleepConnectError::ExecutorNotQualified(format!(
                    "relayer {relayer_id} is suspended"
                )));
            }
        }
        self.store.put(
            collections::RELAYER_CLAIMS,
            &message_id,
            &encode_value(&relayer_id.to_string())?,
        )?;
        let mut claims = self.claims.write().map_err(|_| lock_err("claims"))?;
        // Re-check under the write lock (concurrent claim race).
        if let Some(existing) = claims.get(&message_id) {
            if existing != relayer_id {
                return Err(BleepConnectError::ReplayDetected(format!(
                    "message {} already claimed by {existing}",
                    hex::encode(message_id)
                )));
            }
            return Ok(());
        }
        claims.insert(message_id, relayer_id.to_string());
        drop(claims);
        // Stats: assigned += 1, reputation nudged by liveness.
        let profile = {
            let mut map = self.relayers.write().map_err(|_| lock_err("relayers"))?;
            let p = map.get_mut(relayer_id).unwrap();
            p.assigned += 1;
            p.clone()
        };
        self.persist_profile(&profile)
    }

    pub fn claimed_by(&self, message_id: &[u8; 32]) -> Option<String> {
        self.claims
            .read()
            .ok()
            .and_then(|m| m.get(message_id).cloned())
    }

    /// Release a claim (executor finished, failed, or lease takeover
    /// after expiry is handled by the caller removing the claim).
    pub fn release_claim(&self, message_id: &[u8; 32]) -> BleepConnectResult<()> {
        self.store.delete(collections::RELAYER_CLAIMS, message_id)?;
        self.claims
            .write()
            .map_err(|_| lock_err("claims"))?
            .remove(message_id);
        Ok(())
    }

    /// Record an execution outcome for reputation/performance (§6).
    pub fn record_outcome(&self, relayer_id: &str, success: bool) -> BleepConnectResult<()> {
        let profile = {
            let mut map = self.relayers.write().map_err(|_| lock_err("relayers"))?;
            let p = map
                .get_mut(relayer_id)
                .ok_or_else(|| BleepConnectError::InternalError("unknown relayer".into()))?;
            if success {
                p.delivered += 1;
                // EMA toward 100%: rep = (9*rep + 10000)/10
                p.reputation_bps = ((p.reputation_bps as u32 * 9 + 10_000) / 10) as u16;
            } else {
                p.failed += 1;
                // EMA toward 0%: rep = (9*rep)/10 — reputation only.
                // Failures never slash bonds (§6: fault != unavailability).
                p.reputation_bps = ((p.reputation_bps as u32 * 9) / 10) as u16;
            }
            p.clone()
        };
        self.persist_profile(&profile)
    }

    /// Report an objectively provable fault (§6). The relayer is
    /// suspended immediately (protective), but NO bond is slashed until
    /// the dispute window passes and the fault is upheld — that window
    /// is the appeal process.
    pub fn report_fault(
        &self,
        fault: ProvableFault,
        relayer_id: &str,
        evidence_hash: [u8; 32],
        reporter: &str,
        now: u64,
    ) -> BleepConnectResult<FaultReport> {
        let report = FaultReport {
            evidence_hash,
            relayer_id: relayer_id.to_string(),
            fault,
            reporter: reporter.to_string(),
            reported_at: now,
            dispute_until: now + self.dispute_window_secs,
            status: DisputeStatus::Pending,
            slashed_amount: 0,
        };
        self.persist_fault(&report)?;
        {
            let mut faults = self.faults.write().map_err(|_| lock_err("faults"))?;
            faults.insert(evidence_hash, report.clone());
        }
        let profile = {
            let mut map = self.relayers.write().map_err(|_| lock_err("relayers"))?;
            let p = map
                .get_mut(relayer_id)
                .ok_or_else(|| BleepConnectError::InternalError("unknown relayer".into()))?;
            p.status = RelayerStatus::Suspended;
            if matches!(fault, ProvableFault::InvalidProofSubmitted) {
                p.invalid_proofs += 1;
            }
            p.clone()
        };
        self.persist_profile(&profile)?;
        Ok(report)
    }

    pub fn get_fault(&self, evidence_hash: &[u8; 32]) -> Option<FaultReport> {
        self.faults
            .read()
            .ok()
            .and_then(|m| m.get(evidence_hash).cloned())
    }

    pub fn list_faults(&self) -> Vec<FaultReport> {
        let mut out: Vec<FaultReport> = self
            .faults
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        out.sort_by_key(|r| r.reported_at);
        out
    }

    /// Uphold a proven fault after the dispute window: slash the
    /// fault-defined fraction of the relayer's bond. Returns the amount
    /// slashed. Calling this early (inside the appeal window) is an
    /// error — slashing without appeal is precisely what §6 forbids.
    pub fn uphold_fault(&self, evidence_hash: &[u8; 32], now: u64) -> BleepConnectResult<u128> {
        let mut report = self
            .get_fault(evidence_hash)
            .ok_or_else(|| BleepConnectError::InternalError("unknown fault report".into()))?;
        if report.status != DisputeStatus::Pending {
            return Err(BleepConnectError::InternalError(format!(
                "fault dispute already {:?}",
                report.status
            )));
        }
        if now < report.dispute_until {
            return Err(BleepConnectError::InternalError(format!(
                "dispute window still open until {} (appeal period)",
                report.dispute_until
            )));
        }
        let slashed = {
            let mut map = self.relayers.write().map_err(|_| lock_err("relayers"))?;
            let p = map
                .get_mut(&report.relayer_id)
                .ok_or_else(|| BleepConnectError::InternalError("relayer not found".into()))?;
            let amount = p.bond_amount * report.fault.slash_bps() as u128 / 10_000;
            p.bond_amount -= amount;
            // Keep the relayer suspended after upheld faults; it must
            // re-bond/top-up and register again to resume.
            amount
        };
        report.status = DisputeStatus::Upheld;
        report.slashed_amount = slashed;
        self.persist_fault(&report)?;
        self.faults
            .write()
            .map_err(|_| lock_err("faults"))?
            .insert(*evidence_hash, report);
        Ok(slashed)
    }

    /// Dismiss a fault report (appeal succeeded / insufficient evidence):
    /// the relayer is reinstated unless other pending faults remain.
    pub fn dismiss_fault(&self, evidence_hash: &[u8; 32]) -> BleepConnectResult<()> {
        let mut report = self
            .get_fault(evidence_hash)
            .ok_or_else(|| BleepConnectError::InternalError("unknown fault report".into()))?;
        if report.status != DisputeStatus::Pending {
            return Err(BleepConnectError::InternalError(
                "fault dispute already decided".into(),
            ));
        }
        report.status = DisputeStatus::Dismissed;
        self.persist_fault(&report)?;
        self.faults
            .write()
            .map_err(|_| lock_err("faults"))?
            .insert(*evidence_hash, report.clone());
        // Reinstate if no other pending faults against this relayer.
        let still_pending = self
            .list_faults()
            .iter()
            .any(|r| r.relayer_id == report.relayer_id && r.status == DisputeStatus::Pending);
        if !still_pending {
            let reinstated = {
                let mut map = self.relayers.write().map_err(|_| lock_err("relayers"))?;
                match map.get_mut(&report.relayer_id) {
                    Some(p) => {
                        p.status = RelayerStatus::Active;
                        Some(p.clone())
                    }
                    None => None,
                }
            };
            if let Some(p) = reinstated {
                self.persist_profile(&p)?;
            }
        }
        Ok(())
    }
}

fn lock_err(what: &str) -> BleepConnectError {
    BleepConnectError::InternalError(format!("relayer registry lock poisoned: {what}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::InMemoryConnectStore;
    use bleep_connect_types::ChainId;

    fn registry() -> RelayerRegistry {
        let r = RelayerRegistry::new(Arc::new(InMemoryConnectStore::new()));
        r
    }

    fn addr() -> UniversalAddress {
        UniversalAddress::new(ChainId::BLEEP, "bleep1relayer".into())
    }

    #[test]
    fn registration_requires_minimum_bond() {
        let r = registry();
        assert!(r
            .register("r1", "op", addr(), DEFAULT_MIN_RELAYER_BOND - 1, 100)
            .is_err());
        let p = r
            .register("r1", "op", addr(), DEFAULT_MIN_RELAYER_BOND, 100)
            .unwrap();
        assert_eq!(p.status, RelayerStatus::Active);
        assert_eq!(r.get("r1").unwrap().bond_amount, DEFAULT_MIN_RELAYER_BOND);
    }

    #[test]
    fn claims_are_single_winner_and_durable() {
        let r = registry();
        r.register("r1", "op1", addr(), DEFAULT_MIN_RELAYER_BOND, 100)
            .unwrap();
        r.register("r2", "op2", addr(), DEFAULT_MIN_RELAYER_BOND, 100)
            .unwrap();
        let msg = [7u8; 32];
        r.claim_message(msg, "r1", 110).unwrap();
        // Idempotent for the owner.
        r.claim_message(msg, "r1", 115).unwrap();
        assert_eq!(r.get("r1").unwrap().assigned, 1);
        // Another relayer cannot steal it.
        assert!(r.claim_message(msg, "r2", 120).is_err());
        assert_eq!(r.claimed_by(&msg).as_deref(), Some("r1"));
        // Release frees it for takeover (lease expiry path).
        r.release_claim(&msg).unwrap();
        r.claim_message(msg, "r2", 130).unwrap();
        assert_eq!(r.claimed_by(&msg).as_deref(), Some("r2"));
    }

    #[test]
    fn heartbeat_staleness_degrades_status() {
        let r = registry();
        r.register("r1", "op", addr(), DEFAULT_MIN_RELAYER_BOND, 1_000)
            .unwrap();
        assert_eq!(r.list(1_100)[0].status, RelayerStatus::Active);
        assert_eq!(
            r.list(1_000 + RELAYER_HEARTBEAT_STALE_SECS + 1)[0].status,
            RelayerStatus::Degraded
        );
        r.heartbeat("r1", 5_000).unwrap();
        assert_eq!(r.get("r1").unwrap().last_heartbeat_at, 5_000);
        assert_eq!(r.list(5_100)[0].status, RelayerStatus::Active);
    }

    #[test]
    fn outcomes_move_reputation_but_never_slash() {
        let r = registry();
        r.register("r1", "op", addr(), DEFAULT_MIN_RELAYER_BOND, 100)
            .unwrap();
        let bond_before = r.get("r1").unwrap().bond_amount;
        r.record_outcome("r1", true).unwrap();
        let p = r.get("r1").unwrap();
        assert!(p.reputation_bps > 5_000);
        assert_eq!(p.delivered, 1);
        r.record_outcome("r1", false).unwrap();
        let p = r.get("r1").unwrap();
        assert_eq!(p.failed, 1);
        assert_eq!(p.bond_amount, bond_before);
    }

    #[test]
    fn fault_slashing_requires_window_and_appeal_path() {
        let r = registry();
        r.register("r1", "op", addr(), 100_000_000_000, 100)
            .unwrap();
        let evidence = [0xabu8; 32];
        let report = r
            .report_fault(
                ProvableFault::InvalidProofSubmitted,
                "r1",
                evidence,
                "monitor",
                200,
            )
            .unwrap();
        assert_eq!(report.status, DisputeStatus::Pending);
        // Suspended immediately (protective), bond untouched.
        assert_eq!(r.get("r1").unwrap().status, RelayerStatus::Suspended);
        assert_eq!(r.get("r1").unwrap().bond_amount, 100_000_000_000);
        assert_eq!(r.get("r1").unwrap().invalid_proofs, 1);
        // Cannot slash inside the appeal window.
        assert!(r.uphold_fault(&evidence, 201).is_err());
        assert_eq!(r.get("r1").unwrap().bond_amount, 100_000_000_000);
        // After the window: 50% of bond slashed for InvalidProofSubmitted.
        let window_end = 200 + r.dispute_window_secs;
        let slashed = r.uphold_fault(&evidence, window_end + 1).unwrap();
        assert_eq!(slashed, 50_000_000_000);
        assert_eq!(r.get("r1").unwrap().bond_amount, 50_000_000_000);
        assert_eq!(
            r.get_fault(&evidence).unwrap().status,
            DisputeStatus::Upheld
        );
        // Double-uphold rejected.
        assert!(r.uphold_fault(&evidence, window_end + 2).is_err());
    }

    #[test]
    fn dismissed_fault_reinstates_relayer() {
        let r = registry();
        r.register("r1", "op", addr(), 100_000_000_000, 100)
            .unwrap();
        let evidence = [0xbbu8; 32];
        r.report_fault(
            ProvableFault::DoubleExecutionClaim,
            "r1",
            evidence,
            "monitor",
            200,
        )
        .unwrap();
        assert_eq!(r.get("r1").unwrap().status, RelayerStatus::Suspended);
        r.dismiss_fault(&evidence).unwrap();
        assert_eq!(r.get("r1").unwrap().status, RelayerStatus::Active);
        assert_eq!(r.get("r1").unwrap().bond_amount, 100_000_000_000);
        assert_eq!(
            r.get_fault(&evidence).unwrap().status,
            DisputeStatus::Dismissed
        );
    }

    #[test]
    fn suspended_relayer_cannot_claim() {
        let r = registry();
        r.register("r1", "op", addr(), DEFAULT_MIN_RELAYER_BOND, 100)
            .unwrap();
        r.report_fault(
            ProvableFault::ForgedReceipt,
            "r1",
            [0xcc; 32],
            "monitor",
            200,
        )
        .unwrap();
        assert!(r.claim_message([1u8; 32], "r1", 210).is_err());
    }
}
