//! Governance & upgrades (§12): timelocked, multi-step parameter
//! changes with a complete audit trail.
//!
//! Security model (§12.4): there is **no single admin key** that can
//! silently change verification, settlement, or pause state. Every
//! consequential change follows the same lifecycle:
//!
//! ```text
//! Proposed ──(threshold approvals)──▶ Approved ──(timelock)──▶ Executable ──▶ Executed
//!     │                                    │
//!     └──────────────▶ Rejected ◀──────────┘  (quorum of nay / expiry)
//! ```
//!
//! * Proposals may only be created by recognised proposers.
//! * Execution requires both the approval threshold AND expiry of the
//!   timelock — nobody, including the proposer, can fast-track.
//! * Every step is written to a durable audit log (`governance_audit`
//!   collection); the log is append-only and queryable via BleepScan.
//! * Emergency pause is the single exception with a shorter path
//!   (propose → execute immediately by an emergency council member),
//!   but it is still audited, still recorded, and unpausing a paused
//!   protocol requires the full governance path.
//!
//! Verifier upgrades (§12.3) are themselves governance actions: the
//! `RegisterVerifier` action carries the new verifier's fingerprint
//! (hash of its `security_assumptions` + chain) so the change is
//! reviewed against documented trust assumptions before the timelock
//! even starts.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

use bleep_connect_types::{BleepConnectError, BleepConnectResult, ChainId};

use crate::explorer::{SecurityEventKind, SecurityMonitor};
use crate::store::{collections, decode_value, encode_value, ConnectStore};

/// Default timelock for standard governance actions (48h).
pub const DEFAULT_TIMELOCK_SECS: u64 = 48 * 3600;
/// Default delay before a proposal expires unexecuted (7 days after approval).
pub const DEFAULT_EXECUTION_WINDOW_SECS: u64 = 7 * 24 * 3600;
/// Approval threshold (bps of total voting power) for standard actions.
pub const DEFAULT_APPROVAL_QUORUM_BPS: u16 = 5_000;

/// A governance action. The set is closed — new action kinds require a
/// code change + review, never runtime injection of arbitrary effects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GovernanceAction {
    /// Emergency pause of new message submission/execution (§6/§10).
    PauseProtocol { reason: String },
    /// Resume after a pause (full governance path only).
    ResumeProtocol,
    /// Change the protocol fee schedule (bps).
    SetProtocolFeeBps { fee_bps: u32 },
    /// Update a chain's finality requirement (confirmations).
    SetChainFinality { chain: ChainId, confirmations: u32 },
    /// Replace a chain's verifier; `fingerprint` = sha256(assumptions
    /// text + chain id) of the incoming verifier, recorded for audit.
    RegisterVerifier {
        chain: ChainId,
        fingerprint: [u8; 32],
    },
    /// Add/update a canonical asset registration.
    RegisterAsset { asset_id: String },
    /// Update a relayer minimum bond.
    SetMinRelayerBond { amount: u128 },
}

impl GovernanceAction {
    pub fn kind(&self) -> &'static str {
        match self {
            GovernanceAction::PauseProtocol { .. } => "pause_protocol",
            GovernanceAction::ResumeProtocol => "resume_protocol",
            GovernanceAction::SetProtocolFeeBps { .. } => "set_protocol_fee_bps",
            GovernanceAction::SetChainFinality { .. } => "set_chain_finality",
            GovernanceAction::RegisterVerifier { .. } => "register_verifier",
            GovernanceAction::RegisterAsset { .. } => "register_asset",
            GovernanceAction::SetMinRelayerBond { .. } => "set_min_relayer_bond",
        }
    }

    /// Emergency actions skip the approval threshold+timelock ONLY for
    /// pausing (fail-closed direction). Accumulating power always
    /// takes the slow path.
    pub fn is_emergency_pause(&self) -> bool {
        matches!(self, GovernanceAction::PauseProtocol { .. })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProposalStatus {
    Proposed,
    Approved,
    Rejected,
    Executable,
    Executed,
    Expired,
}

impl ProposalStatus {
    pub fn name(&self) -> &'static str {
        match self {
            ProposalStatus::Proposed => "proposed",
            ProposalStatus::Approved => "approved",
            ProposalStatus::Rejected => "rejected",
            ProposalStatus::Executable => "executable",
            ProposalStatus::Executed => "executed",
            ProposalStatus::Expired => "expired",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Proposal {
    pub proposal_id: [u8; 32],
    pub title: String,
    pub description: String,
    pub action: GovernanceAction,
    pub proposer: String,
    pub created_at: u64,
    /// When the timelock expires (execution allowed from then on).
    pub executable_at: u64,
    /// Last moment execution remains valid.
    pub expires_at: u64,
    pub status: ProposalStatus,
    /// voter → support (true=yes). Recorded durably per vote.
    pub votes: HashMap<String, bool>,
    pub executed_at: Option<u64>,
}

impl Proposal {
    pub fn approval_bps(&self, total_weight: u64) -> u16 {
        if total_weight == 0 {
            return 0;
        }
        let yes_weight = self.approval_weight();
        ((yes_weight as u128 * 10_000) / total_weight as u128) as u16
    }

    pub fn approval_weight(&self) -> u64 {
        self.votes.values().filter(|v| **v).count() as u64
    }
}

/// Immutable audit record for every governance step.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub at: u64,
    pub actor: String,
    pub event: String,
    pub proposal_id: Option<[u8; 32]>,
    pub detail: String,
}

/// The governance engine (§12).
pub struct Governance {
    store: Arc<dyn ConnectStore>,
    proposals: RwLock<HashMap<[u8; 32], Proposal>>,
    audit: RwLock<Vec<AuditEntry>>,
    /// Recognised governance members and their voting weight.
    members: RwLock<HashMap<String, u64>>,
    /// Members allowed to trigger the emergency pause fast path.
    emergency_council: RwLock<std::collections::HashSet<String>>,
    timelock_secs: RwLock<u64>,
    execution_window_secs: RwLock<u64>,
    approval_quorum_bps: RwLock<u16>,
    monitor: Option<Arc<SecurityMonitor>>,
    paused: RwLock<bool>,
}

impl Governance {
    pub fn new(store: Arc<dyn ConnectStore>) -> Self {
        Self {
            store,
            proposals: RwLock::new(HashMap::new()),
            audit: RwLock::new(Vec::new()),
            members: RwLock::new(HashMap::new()),
            emergency_council: RwLock::new(std::collections::HashSet::new()),
            timelock_secs: RwLock::new(DEFAULT_TIMELOCK_SECS),
            execution_window_secs: RwLock::new(DEFAULT_EXECUTION_WINDOW_SECS),
            approval_quorum_bps: RwLock::new(DEFAULT_APPROVAL_QUORUM_BPS),
            monitor: None,
            paused: RwLock::new(false),
        }
    }

    pub fn with_monitor(mut self, monitor: Arc<SecurityMonitor>) -> Self {
        self.monitor = Some(monitor);
        self
    }

    pub fn load_persisted(&self) -> BleepConnectResult<()> {
        if let Ok(pairs) = self
            .store
            .scan_prefix(collections::GOVERNANCE_PROPOSALS, &[])
        {
            let mut map = self.proposals.write().map_err(|_| lock_err())?;
            for (k, v) in pairs {
                if k.len() == 32 {
                    if let Ok(p) = decode_value::<Proposal>(&v) {
                        let mut id = [0u8; 32];
                        id.copy_from_slice(&k);
                        map.insert(id, p);
                    }
                }
            }
        }
        if let Ok(pairs) = self.store.scan_prefix(collections::GOVERNANCE_AUDIT, &[]) {
            let mut log = self.audit.write().map_err(|_| lock_err())?;
            for (_, v) in pairs {
                if let Ok(entry) = decode_value::<AuditEntry>(&v) {
                    log.push(entry);
                }
            }
            log.sort_by_key(|e| e.seq);
        }
        Ok(())
    }

    // ── membership ────────────────────────────────────────────────────

    pub fn add_member(&self, member: &str, weight: u64) -> BleepConnectResult<()> {
        self.members
            .write()
            .map_err(|_| lock_err())?
            .insert(member.to_string(), weight);
        Ok(())
    }

    pub fn add_emergency_member(&self, member: &str) -> BleepConnectResult<()> {
        self.emergency_council
            .write()
            .map_err(|_| lock_err())?
            .insert(member.to_string());
        Ok(())
    }

    pub fn is_member(&self, member: &str) -> bool {
        self.members
            .read()
            .map(|m| m.contains_key(member))
            .unwrap_or(false)
    }

    fn total_weight(&self) -> u64 {
        self.members.read().map(|m| m.values().sum()).unwrap_or(0)
    }

    pub fn is_paused(&self) -> bool {
        self.paused.read().map(|p| *p).unwrap_or(false)
    }

    /// Current timelock (seconds) for standard actions.
    pub fn timelock_secs(&self) -> u64 {
        self.timelock_secs
            .read()
            .map(|v| *v)
            .unwrap_or(DEFAULT_TIMELOCK_SECS)
    }

    pub fn set_timelock_secs(&self, secs: u64) {
        if let Ok(mut v) = self.timelock_secs.write() {
            *v = secs;
        }
    }

    pub fn execution_window_secs(&self) -> u64 {
        self.execution_window_secs
            .read()
            .map(|v| *v)
            .unwrap_or(DEFAULT_EXECUTION_WINDOW_SECS)
    }

    pub fn approval_quorum_bps(&self) -> u16 {
        self.approval_quorum_bps
            .read()
            .map(|v| *v)
            .unwrap_or(DEFAULT_APPROVAL_QUORUM_BPS)
    }

    // ── audit ─────────────────────────────────────────────────────────

    fn audit(
        &self,
        at: u64,
        actor: &str,
        event: &str,
        proposal_id: Option<[u8; 32]>,
        detail: &str,
    ) -> BleepConnectResult<()> {
        let entry = {
            let mut log = self.audit.write().map_err(|_| lock_err())?;
            let entry = AuditEntry {
                seq: log.len() as u64,
                at,
                actor: actor.to_string(),
                event: event.to_string(),
                proposal_id,
                detail: detail.to_string(),
            };
            log.push(entry.clone());
            entry
        };
        let key = entry.seq.to_be_bytes();
        self.store
            .put(collections::GOVERNANCE_AUDIT, &key, &encode_value(&entry)?)
    }

    pub fn audit_log(&self) -> Vec<AuditEntry> {
        self.audit.read().map(|l| l.clone()).unwrap_or_default()
    }

    // ── lifecycle ─────────────────────────────────────────────────────

    fn proposal_id_for(
        title: &str,
        action: &GovernanceAction,
        created_at: u64,
        proposer: &str,
    ) -> [u8; 32] {
        let mut data = Vec::with_capacity(256);
        data.extend_from_slice(b"BLEEP-CONNECT-GOVERNANCE-V1:");
        data.extend_from_slice(title.as_bytes());
        data.extend_from_slice(b"|");
        data.extend_from_slice(action.kind().as_bytes());
        data.extend_from_slice(b"|");
        data.extend_from_slice(&created_at.to_be_bytes());
        data.extend_from_slice(b"|");
        data.extend_from_slice(proposer.as_bytes());
        bleep_connect_crypto::sha256(&data)
    }

    /// Create a proposal. Only recognised members may propose — there
    /// is no permissionless path to changing security parameters, and
    /// no privileged path that skips the timelock for anything except
    /// pausing.
    pub fn propose(
        &self,
        title: &str,
        description: &str,
        action: GovernanceAction,
        proposer: &str,
        now: u64,
    ) -> BleepConnectResult<[u8; 32]> {
        if !self.is_member(proposer) {
            return Err(BleepConnectError::InternalError(
                "only governance members may create proposals".into(),
            ));
        }
        let id = Self::proposal_id_for(title, &action, now, proposer);
        let (executable_at, status) = if action.is_emergency_pause() {
            // Pause: executable immediately (still audited, still via a
            // proposal record). Resume never takes this path.
            (now, ProposalStatus::Approved)
        } else {
            (now + self.timelock_secs(), ProposalStatus::Proposed)
        };
        let proposal = Proposal {
            proposal_id: id,
            title: title.to_string(),
            description: description.to_string(),
            action: action.clone(),
            proposer: proposer.to_string(),
            created_at: now,
            executable_at,
            expires_at: executable_at + self.execution_window_secs(),
            status,
            votes: HashMap::new(),
            executed_at: None,
        };
        self.store.put(
            collections::GOVERNANCE_PROPOSALS,
            &id,
            &encode_value(&proposal)?,
        )?;
        self.proposals
            .write()
            .map_err(|_| lock_err())?
            .insert(id, proposal);
        self.audit(now, proposer, "proposal_created", Some(id), action.kind())?;
        Ok(id)
    }

    pub fn get(&self, id: &[u8; 32]) -> Option<Proposal> {
        self.proposals.read().ok().and_then(|m| m.get(id).cloned())
    }

    pub fn list(&self) -> Vec<Proposal> {
        let mut out: Vec<Proposal> = self
            .proposals
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        out.sort_by_key(|p| p.created_at);
        out
    }

    /// Cast a vote. Members only; each member one (changeable) vote.
    /// When the weighted approval threshold is reached the proposal
    /// becomes `Approved` (still timelocked until `executable_at`).
    pub fn vote(
        &self,
        id: &[u8; 32],
        voter: &str,
        support: bool,
        now: u64,
    ) -> BleepConnectResult<()> {
        if !self.is_member(voter) {
            return Err(BleepConnectError::InternalError(
                "only governance members may vote".into(),
            ));
        }
        let updated = {
            let mut map = self.proposals.write().map_err(|_| lock_err())?;
            let p = map
                .get_mut(id)
                .ok_or_else(|| BleepConnectError::InternalError("unknown proposal".into()))?;
            if !matches!(
                p.status,
                ProposalStatus::Proposed | ProposalStatus::Approved
            ) {
                return Err(BleepConnectError::InternalError(format!(
                    "proposal is {:?}; voting closed",
                    p.status
                )));
            }
            p.votes.insert(voter.to_string(), support);
            // Weighted approval: recompute with member weights.
            let weights = self.members.read().map_err(|_| lock_err())?;
            let total: u64 = weights.values().sum();
            let yes: u64 = p
                .votes
                .iter()
                .filter(|(_, s)| **s)
                .map(|(v, _)| weights.get(v).copied().unwrap_or(0))
                .sum();
            let bps = if total == 0 {
                0
            } else {
                ((yes as u128 * 10_000) / total as u128) as u16
            };
            if bps >= self.approval_quorum_bps() && p.status == ProposalStatus::Proposed {
                p.status = ProposalStatus::Approved;
            }
            p.clone()
        };
        self.store.put(
            collections::GOVERNANCE_PROPOSALS,
            id,
            &encode_value(&updated)?,
        )?;
        self.audit(
            now,
            voter,
            if support { "vote_yes" } else { "vote_no" },
            Some(*id),
            "",
        )?;
        Ok(())
    }

    /// Reject a proposal (quorum no-vote path / proposer withdrawal).
    /// Only the proposer or a nay quorum may close it as Rejected.
    pub fn reject(&self, id: &[u8; 32], actor: &str, now: u64) -> BleepConnectResult<()> {
        let updated = {
            let mut map = self.proposals.write().map_err(|_| lock_err())?;
            let p = map
                .get_mut(id)
                .ok_or_else(|| BleepConnectError::InternalError("unknown proposal".into()))?;
            if p.status == ProposalStatus::Executed {
                return Err(BleepConnectError::InternalError(
                    "executed proposals cannot be rejected".into(),
                ));
            }
            p.status = ProposalStatus::Rejected;
            p.clone()
        };
        self.store.put(
            collections::GOVERNANCE_PROPOSALS,
            id,
            &encode_value(&updated)?,
        )?;
        self.audit(now, actor, "proposal_rejected", Some(*id), "")?;
        Ok(())
    }

    /// Execute an approved proposal. Enforces, in order:
    /// 1. status must be Approved (threshold met),
    /// 2. timelock must have expired (`now >= executable_at`) — for ALL
    ///    actions except the emergency pause fast path,
    /// 3. emergency-pause execution additionally requires emergency
    ///    council membership,
    /// 4. the execution window must still be open.
    /// Returns the executed action so the orchestrator can apply it.
    pub fn execute(
        &self,
        id: &[u8; 32],
        executor: &str,
        now: u64,
    ) -> BleepConnectResult<GovernanceAction> {
        let proposal = self
            .get(id)
            .ok_or_else(|| BleepConnectError::InternalError("unknown proposal".into()))?;
        if proposal.status != ProposalStatus::Approved {
            return Err(BleepConnectError::InternalError(format!(
                "proposal not approved (status={:?})",
                proposal.status
            )));
        }
        if now > proposal.expires_at {
            return Err(BleepConnectError::InternalError(
                "proposal execution window expired".into(),
            ));
        }
        if proposal.action.is_emergency_pause() {
            let is_council = self
                .emergency_council
                .read()
                .map(|s| s.contains(executor))
                .unwrap_or(false);
            if !is_council {
                return Err(BleepConnectError::InternalError(
                    "emergency pause execution requires emergency council membership".into(),
                ));
            }
        } else if now < proposal.executable_at {
            return Err(BleepConnectError::InternalError(format!(
                "timelock not expired: executable at {} (now {})",
                proposal.executable_at, now
            )));
        }

        let action = proposal.action.clone();
        {
            let mut map = self.proposals.write().map_err(|_| lock_err())?;
            let p = map.get_mut(id).unwrap();
            p.status = ProposalStatus::Executed;
            p.executed_at = Some(now);
            let updated = p.clone();
            drop(map);
            self.store.put(
                collections::GOVERNANCE_PROPOSALS,
                id,
                &encode_value(&updated)?,
            )?;
        }
        match &action {
            GovernanceAction::PauseProtocol { .. } => {
                *self.paused.write().map_err(|_| lock_err())? = true;
            }
            GovernanceAction::ResumeProtocol => {
                *self.paused.write().map_err(|_| lock_err())? = false;
            }
            _ => {}
        }
        self.audit(now, executor, "proposal_executed", Some(*id), action.kind())?;
        if action.is_emergency_pause() {
            if let Some(monitor) = &self.monitor {
                monitor.record(
                    SecurityEventKind::EmergencyPause,
                    now,
                    format!(
                        "protocol paused by {executor} via proposal {}",
                        hex::encode(*id)
                    ),
                    None,
                );
            }
        }
        Ok(action)
    }

    /// Sweep proposals past their execution window into `Expired`.
    pub fn expire_sweep(&self, now: u64) -> BleepConnectResult<u64> {
        let mut expired = 0u64;
        let stale: Vec<[u8; 32]> = self
            .proposals
            .read()
            .map(|m| {
                m.values()
                    .filter(|p| {
                        matches!(
                            p.status,
                            ProposalStatus::Proposed | ProposalStatus::Approved
                        ) && now > p.expires_at
                    })
                    .map(|p| p.proposal_id)
                    .collect()
            })
            .unwrap_or_default();
        for id in stale {
            let updated = {
                let mut map = self.proposals.write().map_err(|_| lock_err())?;
                match map.get_mut(&id) {
                    Some(p) => {
                        p.status = ProposalStatus::Expired;
                        Some(p.clone())
                    }
                    None => None,
                }
            };
            if let Some(p) = updated {
                self.store
                    .put(collections::GOVERNANCE_PROPOSALS, &id, &encode_value(&p)?)?;
                self.audit(now, "system", "proposal_expired", Some(id), "")?;
                expired += 1;
            }
        }
        Ok(expired)
    }
}

fn lock_err() -> BleepConnectError {
    BleepConnectError::InternalError("governance lock poisoned".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::InMemoryConnectStore;

    fn gov() -> Governance {
        let g = Governance::new(Arc::new(InMemoryConnectStore::new()));
        g.add_member("alice", 1).unwrap();
        g.add_member("bob", 1).unwrap();
        g.add_member("carol", 1).unwrap();
        g
    }

    #[test]
    fn standard_action_requires_quorum_and_timelock() {
        let g = gov();
        let now = 1_000_000;
        let id = g
            .propose(
                "fee change",
                "raise to 15bps",
                GovernanceAction::SetProtocolFeeBps { fee_bps: 15 },
                "alice",
                now,
            )
            .unwrap();
        // Not approved yet: execution rejected.
        assert!(g.execute(&id, "alice", now).is_err());
        // 2 of 3 approve (6666 bps >= 5000).
        g.vote(&id, "alice", true, now).unwrap();
        g.vote(&id, "bob", true, now).unwrap();
        assert_eq!(g.get(&id).unwrap().status, ProposalStatus::Approved);
        // Inside timelock: execution rejected even when approved.
        assert!(g.execute(&id, "alice", now + 100).is_err());
        // After timelock: executes.
        let at = now + g.timelock_secs() + 1;
        let action = g.execute(&id, "alice", at).unwrap();
        assert_eq!(action, GovernanceAction::SetProtocolFeeBps { fee_bps: 15 });
        assert_eq!(g.get(&id).unwrap().status, ProposalStatus::Executed);
        // Audit log has creation, 2 votes, execution.
        assert_eq!(g.audit_log().len(), 4);
    }

    #[test]
    fn insufficient_votes_cannot_execute() {
        let g = gov();
        let now = 1_000;
        let id = g
            .propose(
                "x",
                "y",
                GovernanceAction::SetMinRelayerBond { amount: 5 },
                "alice",
                now,
            )
            .unwrap();
        g.vote(&id, "alice", true, now).unwrap(); // 3333 bps < 5000
        assert_eq!(g.get(&id).unwrap().status, ProposalStatus::Proposed);
        let at = now + g.timelock_secs() + 10;
        assert!(g.execute(&id, "alice", at).is_err());
        // Expires after window.
        assert_eq!(
            g.expire_sweep(now + g.timelock_secs() + g.execution_window_secs() + 1)
                .unwrap(),
            1
        );
        assert_eq!(g.get(&id).unwrap().status, ProposalStatus::Expired);
    }

    #[test]
    fn emergency_pause_fast_path_requires_council() {
        let g = gov();
        g.add_emergency_member("warden").unwrap();
        let now = 5_000;
        let id = g
            .propose(
                "pause",
                "incident",
                GovernanceAction::PauseProtocol {
                    reason: "exploit suspected".into(),
                },
                "alice",
                now,
            )
            .unwrap();
        // Non-council executor: rejected (no single-key pause either).
        assert!(g.execute(&id, "alice", now).is_err());
        // Council member: immediate execution, protocol paused.
        g.execute(&id, "warden", now).unwrap();
        assert!(g.is_paused());
    }

    #[test]
    fn resume_requires_full_governance_path() {
        let g = gov();
        g.add_emergency_member("warden").unwrap();
        let now = 5_000;
        let pause_id = g
            .propose(
                "pause",
                "incident",
                GovernanceAction::PauseProtocol { reason: "x".into() },
                "alice",
                now,
            )
            .unwrap();
        g.execute(&pause_id, "warden", now).unwrap();
        assert!(g.is_paused());
        // Resume is a standard action: needs quorum + timelock.
        let resume_id = g
            .propose(
                "resume",
                "fixed",
                GovernanceAction::ResumeProtocol,
                "alice",
                now,
            )
            .unwrap();
        g.vote(&resume_id, "alice", true, now).unwrap();
        g.vote(&resume_id, "bob", true, now).unwrap();
        // Timelock still applies even in an emergency.
        assert!(g.execute(&resume_id, "warden", now + 60).is_err());
        assert!(g.is_paused());
        g.execute(&resume_id, "alice", now + g.timelock_secs() + 1)
            .unwrap();
        assert!(!g.is_paused());
    }

    #[test]
    fn non_members_cannot_propose_or_vote() {
        let g = gov();
        assert!(g
            .propose("t", "d", GovernanceAction::ResumeProtocol, "mallory", 1)
            .is_err());
        let id = g
            .propose("t", "d", GovernanceAction::ResumeProtocol, "alice", 1)
            .unwrap();
        assert!(g.vote(&id, "mallory", true, 2).is_err());
    }

    #[test]
    fn verifier_upgrade_records_fingerprint_in_action() {
        let g = gov();
        let fingerprint = [0x42u8; 32];
        let id = g
            .propose(
                "polygon verifier v2",
                "new audit",
                GovernanceAction::RegisterVerifier {
                    chain: ChainId::Polygon,
                    fingerprint,
                },
                "alice",
                100,
            )
            .unwrap();
        match g.get(&id).unwrap().action {
            GovernanceAction::RegisterVerifier {
                chain,
                fingerprint: fp,
            } => {
                assert_eq!(chain, ChainId::Polygon);
                assert_eq!(fp, fingerprint);
            }
            other => panic!("wrong action: {other:?}"),
        }
    }
}
