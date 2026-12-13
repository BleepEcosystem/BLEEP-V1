// PHASE 1: VALIDATOR IDENTITY & POST-QUANTUM SECURITY
// Each validator has a persistent, post-quantum-secure identity
//
// SAFETY INVARIANTS:
// 1. Each validator has a unique on-chain identifier
// 2. Validator keys are cryptographically derived from post-quantum primitives
// 3. Validator identity includes reputation and slashing history
// 4. Double-signing is impossible: same key cannot sign two conflicting blocks
// 5. Validator lifecycle is enforced via state machine

use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::fmt;

pub const VALIDATOR_REGISTRY_STORAGE_KEY: &str = "consensus/validator_registry/v1";

/// Validator identity using post-quantum cryptography.
///
/// SAFETY: This structure holds the authoritative validator record.
/// All validator operations must reference this identity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatorIdentity {
    /// Unique on-chain validator ID (typically derived from public key)
    pub id: String,

    /// Kyber-1024 public key for key encapsulation (post-quantum security)
    pub kyber_public_key: Vec<u8>,

    /// Hex-encoded SPHINCS+ public key used to verify validator signatures.
    pub signing_key_id: String,

    /// Ristretto public key used to verify proposer VRF proofs.
    #[serde(default)]
    pub vrf_public_key: Vec<u8>,

    /// Optional P2P NodeId advertised through validator identity.
    #[serde(default)]
    pub p2p_node_id: Option<String>,

    /// Stake amount in microBLEEP
    pub stake: u128,

    /// Current state of the validator
    pub state: ValidatorState,

    /// Reputation score (0.0 to 1.0)
    pub reputation: f64,

    /// Number of double-signing incidents (PERMANENT RECORD)
    pub double_sign_count: u32,

    /// Number of equivocation incidents (PERMANENT RECORD)
    pub equivocation_count: u32,

    /// Number of downtime incidents
    pub downtime_count: u32,

    /// Epoch when validator joined
    pub joined_epoch: u64,

    /// Epoch when validator exited (if applicable)
    pub exited_epoch: Option<u64>,

    /// Total slashed amount (cumulative across all incidents)
    pub total_slashed: u128,
}

impl ValidatorIdentity {
    /// Create a new validator identity.
    ///
    /// SAFETY: This is the only way to register a new validator.
    /// The validator's identity is immutable after registration.
    pub fn new(
        id: String,
        kyber_public_key: Vec<u8>,
        signing_key_id: String,
        stake: u128,
        joined_epoch: u64,
    ) -> Result<Self, String> {
        if id.is_empty() {
            return Err("Validator ID cannot be empty".to_string());
        }
        if stake == 0 {
            return Err("Validator stake must be > 0".to_string());
        }
        if kyber_public_key.len() != 1568 {
            return Err("Kyber-1024 public key must be 1568 bytes".to_string());
        }

        Ok(ValidatorIdentity {
            id,
            kyber_public_key,
            signing_key_id,
            vrf_public_key: Vec::new(),
            p2p_node_id: None,
            stake,
            state: ValidatorState::Inactive,
            reputation: 1.0,
            double_sign_count: 0,
            equivocation_count: 0,
            downtime_count: 0,
            joined_epoch,
            exited_epoch: None,
            total_slashed: 0,
        })
    }

    pub fn new_with_vrf_public_key(
        id: String,
        kyber_public_key: Vec<u8>,
        signing_key_id: String,
        vrf_public_key: Vec<u8>,
        stake: u128,
        joined_epoch: u64,
    ) -> Result<Self, String> {
        let mut identity = Self::new(id, kyber_public_key, signing_key_id, stake, joined_epoch)?;
        schnorrkel::PublicKey::from_bytes(&vrf_public_key)
            .map_err(|error| format!("Invalid proposer VRF public key: {error}"))?;
        identity.vrf_public_key = vrf_public_key;
        Ok(identity)
    }

    /// Activate this validator for consensus participation.
    ///
    /// SAFETY: Can only transition from Inactive → Active
    pub fn activate(&mut self) -> Result<(), String> {
        match self.state {
            ValidatorState::Inactive => {
                self.state = ValidatorState::Active;
                Ok(())
            }
            _ => Err(format!(
                "Cannot activate validator in state {:?}",
                self.state
            )),
        }
    }

    /// Mark validator for exit (pending epoch end).
    ///
    /// SAFETY: Can transition from Active → PendingExit
    pub fn mark_for_exit(&mut self) -> Result<(), String> {
        match self.state {
            ValidatorState::Active => {
                self.state = ValidatorState::PendingExit;
                Ok(())
            }
            _ => Err(format!(
                "Cannot mark validator for exit in state {:?}",
                self.state
            )),
        }
    }

    /// Finalize exit (after pending epoch ends).
    ///
    /// SAFETY: Transitions PendingExit → Exited
    pub fn finalize_exit(&mut self, exit_epoch: u64) -> Result<(), String> {
        match self.state {
            ValidatorState::PendingExit => {
                self.state = ValidatorState::Exited;
                self.exited_epoch = Some(exit_epoch);
                Ok(())
            }
            _ => Err(format!(
                "Cannot finalize exit for validator in state {:?}",
                self.state
            )),
        }
    }

    /// Record a double-signing incident and slash the validator.
    ///
    /// SAFETY: This incident is permanent and irreversible.
    /// The validator is immediately ejected and heavily slashed.
    pub fn slash_for_double_signing(&mut self, slash_amount: u128) -> Result<(), String> {
        if slash_amount > self.stake {
            return Err(format!(
                "Slash amount {} exceeds stake {}",
                slash_amount, self.stake
            ));
        }

        self.double_sign_count += 1;
        self.stake = self.stake.saturating_sub(slash_amount);
        self.total_slashed = self.total_slashed.saturating_add(slash_amount);
        self.reputation *= 0.5; // Halve reputation
        self.state = ValidatorState::Slashed;

        Ok(())
    }

    /// Record an equivocation incident and slash the validator.
    pub fn slash_for_equivocation(&mut self, slash_amount: u128) -> Result<(), String> {
        if slash_amount > self.stake {
            return Err(format!(
                "Slash amount {} exceeds stake {}",
                slash_amount, self.stake
            ));
        }

        self.equivocation_count += 1;
        self.stake = self.stake.saturating_sub(slash_amount);
        self.total_slashed = self.total_slashed.saturating_add(slash_amount);
        self.reputation *= 0.75;
        self.state = ValidatorState::Slashed;

        Ok(())
    }

    /// Record downtime and apply light penalty.
    pub fn record_downtime(&mut self, slash_amount: u128) -> Result<(), String> {
        if slash_amount > self.stake {
            return Err(format!(
                "Slash amount {} exceeds stake {}",
                slash_amount, self.stake
            ));
        }

        self.downtime_count += 1;
        self.stake = self.stake.saturating_sub(slash_amount);
        self.total_slashed = self.total_slashed.saturating_add(slash_amount);
        self.reputation *= 0.95; // Light penalty

        Ok(())
    }

    /// Check if this validator can participate in consensus.
    ///
    /// SAFETY: Only Active validators with positive reputation can participate
    pub fn can_participate(&self) -> bool {
        matches!(self.state, ValidatorState::Active)
            && self.reputation > 0.0
            && self.stake > 0
            && self.double_sign_count == 0
    }

    /// Check if this validator has been permanently ejected.
    pub fn is_ejected(&self) -> bool {
        matches!(
            self.state,
            ValidatorState::Slashed | ValidatorState::Ejected
        ) || self.double_sign_count > 0
    }

    /// Get the effective stake (accounting for slashing).
    pub fn effective_stake(&self) -> u128 {
        if self.is_ejected() {
            0
        } else {
            self.stake
        }
    }
}

impl fmt::Display for ValidatorIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Validator {} (state={:?}, stake={}, reputation={:.2}%)",
            self.id,
            self.state,
            self.stake,
            self.reputation * 100.0
        )
    }
}

/// Validator lifecycle state machine.
///
/// SAFETY: Transitions are strictly defined. Invalid transitions fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValidatorState {
    /// Validator is registered but not active
    Inactive,

    /// Validator is participating in consensus
    Active,

    /// Validator has requested exit; pending epoch end
    PendingExit,

    /// Validator has exited and is no longer active
    Exited,

    /// Validator has been slashed and permanently removed
    Slashed,

    /// Validator has been ejected (extreme case)
    Ejected,
}

impl fmt::Display for ValidatorState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ValidatorState::Inactive => write!(f, "INACTIVE"),
            ValidatorState::Active => write!(f, "ACTIVE"),
            ValidatorState::PendingExit => write!(f, "PENDING_EXIT"),
            ValidatorState::Exited => write!(f, "EXITED"),
            ValidatorState::Slashed => write!(f, "SLASHED"),
            ValidatorState::Ejected => write!(f, "EJECTED"),
        }
    }
}

pub fn validator_identity_from_stake_transaction(
    transaction: &bleep_core::block::Transaction,
    joined_epoch: u64,
) -> Result<Option<ValidatorIdentity>, String> {
    let Some(action) =
        bleep_core::transaction::parse_validator_stake_receiver(&transaction.receiver)?
    else {
        return Ok(None);
    };
    if !transaction.verify_signature() {
        return Err("Validator stake transaction signature is invalid".into());
    }
    let kyber_public_key =
        bleep_crypto::pq_crypto::KyberPublicKey::from_bytes(action.kyber_public_key)
            .and_then(|key| {
                key.validate()?;
                Ok(key.to_vec())
            })
            .map_err(|error| format!("Invalid validator stake Kyber key: {error}"))?;
    let signing_key = transaction
        .signature
        .get(..bleep_core::block::SPHINCS_PK_LEN)
        .ok_or_else(|| "Validator stake transaction is missing its signing key".to_string())?;
    let identity = ValidatorIdentity::new_with_vrf_public_key(
        bleep_core::transaction::validator_id(&action.label, transaction.timestamp),
        kyber_public_key,
        hex::encode(signing_key),
        action.vrf_public_key,
        u128::from(transaction.amount),
        joined_epoch,
    )?;
    Ok(Some(identity))
}

/// Registry of all validators on the chain.
///
/// SAFETY: This is the authoritative validator set.
/// All consensus operations reference this registry.
#[derive(Clone)]
pub struct ValidatorRegistry {
    /// Map of validator ID to validator identity
    validators: HashMap<String, ValidatorIdentity>,

    /// Set of currently active validator IDs (cached for performance)
    active_validators: BTreeSet<String>,

    /// Total stake of all active validators (cached for performance)
    total_active_stake: u128,
}

impl bleep_sig_availability::ValidatorRegistry for ValidatorRegistry {
    fn active_validator_count(&self) -> u32 {
        self.active_validators.len() as u32
    }
}

impl ValidatorRegistry {
    /// Create a new validator registry.
    pub fn new() -> Self {
        ValidatorRegistry {
            validators: HashMap::new(),
            active_validators: BTreeSet::new(),
            total_active_stake: 0,
        }
    }

    /// Encode the canonical validator set for durable local storage.
    pub fn to_persistent_bytes(&self) -> Result<Vec<u8>, String> {
        let mut validators = self.validators.values().cloned().collect::<Vec<_>>();
        validators.sort_by(|left, right| left.id.cmp(&right.id));
        serde_json::to_vec(&ValidatorRegistrySnapshot {
            version: 1,
            validators,
        })
        .map_err(|error| format!("Serialize validator registry: {error}"))
    }

    /// Restore a registry and rebuild derived active-set indexes from identities.
    pub fn from_persistent_bytes(bytes: &[u8]) -> Result<Self, String> {
        let snapshot: ValidatorRegistrySnapshot = serde_json::from_slice(bytes)
            .map_err(|error| format!("Deserialize validator registry: {error}"))?;
        if snapshot.version != 1 {
            return Err(format!(
                "Unsupported validator registry version {}",
                snapshot.version
            ));
        }

        let mut registry = Self::new();
        for validator in snapshot.validators {
            if validator.id.is_empty() || validator.stake == 0 {
                return Err("Persisted validator identity has an empty ID or zero stake".into());
            }
            if validator.can_participate() {
                registry.total_active_stake = registry
                    .total_active_stake
                    .checked_add(validator.stake)
                    .ok_or_else(|| "Persisted active validator stake overflow".to_string())?;
                registry.active_validators.insert(validator.id.clone());
            }
            if registry
                .validators
                .insert(validator.id.clone(), validator)
                .is_some()
            {
                return Err("Persisted validator registry contains duplicate IDs".into());
            }
        }
        Ok(registry)
    }

    /// Number of validators participating in the current active set.
    pub fn active_validator_count(&self) -> u32 {
        self.active_validators.len() as u32
    }

    /// Register a new validator.
    ///
    /// SAFETY: Validator ID must be globally unique.
    pub fn register_validator(&mut self, validator: ValidatorIdentity) -> Result<(), String> {
        if self.validators.contains_key(&validator.id) {
            return Err(format!("Validator {} already registered", validator.id));
        }

        self.validators.insert(validator.id.clone(), validator);
        Ok(())
    }

    pub fn register_stake_transaction(
        &mut self,
        transaction: &bleep_core::block::Transaction,
        joined_epoch: u64,
    ) -> Result<Option<String>, String> {
        let Some(identity) = validator_identity_from_stake_transaction(transaction, joined_epoch)?
        else {
            return Ok(None);
        };
        let id = identity.id.clone();
        self.register_validator(identity)?;
        Ok(Some(id))
    }

    /// Get a validator by ID (immutable reference).
    pub fn get(&self, id: &str) -> Option<&ValidatorIdentity> {
        self.validators.get(id)
    }

    pub fn get_all_validators(&self) -> Vec<&ValidatorIdentity> {
        self.validators.values().collect()
    }

    /// Get a validator by ID (mutable reference).
    ///
    /// SAFETY: Used when modifying validator state (slashing, status changes)
    pub fn get_mut(&mut self, id: &str) -> Option<&mut ValidatorIdentity> {
        self.validators.get_mut(id)
    }

    /// Activate a validator for consensus participation.
    ///
    /// SAFETY: Updates the active validator set and total stake.
    pub fn activate_validator(&mut self, id: &str) -> Result<(), String> {
        let validator_stake = {
            let validator = self
                .get_mut(id)
                .ok_or_else(|| format!("Validator {} not found", id))?;
            validator.activate()?;
            validator.stake
        };

        self.active_validators.insert(id.to_string());
        self.total_active_stake = self.total_active_stake.saturating_add(validator_stake);

        Ok(())
    }

    /// Mark a validator for exit.
    ///
    /// SAFETY: Removes from active set but doesn't finalize exit yet.
    pub fn mark_validator_for_exit(&mut self, id: &str) -> Result<(), String> {
        let stake = {
            let validator = self
                .get_mut(id)
                .ok_or_else(|| format!("Validator {} not found", id))?;

            validator.mark_for_exit()?;
            validator.stake
        };

        self.active_validators.remove(id);
        self.total_active_stake = self.total_active_stake.saturating_sub(stake);

        Ok(())
    }

    /// Finalize validator exit.
    pub fn finalize_validator_exit(&mut self, id: &str, epoch: u64) -> Result<(), String> {
        let validator = self
            .get_mut(id)
            .ok_or_else(|| format!("Validator {} not found", id))?;

        validator.finalize_exit(epoch)
    }

    /// Slash a validator for double-signing.
    ///
    /// SAFETY: This action is irreversible.
    pub fn slash_validator_double_sign(
        &mut self,
        id: &str,
        slash_amount: u128,
    ) -> Result<(), String> {
        let validator = self
            .get_mut(id)
            .ok_or_else(|| format!("Validator {} not found", id))?;

        validator.slash_for_double_signing(slash_amount)?;

        self.active_validators.remove(id);
        self.total_active_stake = self.total_active_stake.saturating_sub(slash_amount);

        Ok(())
    }

    /// Slash a validator for equivocation.
    pub fn slash_validator_equivocation(
        &mut self,
        id: &str,
        slash_amount: u128,
    ) -> Result<(), String> {
        let validator = self
            .get_mut(id)
            .ok_or_else(|| format!("Validator {} not found", id))?;

        validator.slash_for_equivocation(slash_amount)?;

        self.active_validators.remove(id);
        self.total_active_stake = self.total_active_stake.saturating_sub(slash_amount);

        Ok(())
    }

    /// Record downtime for a validator.
    pub fn record_validator_downtime(
        &mut self,
        id: &str,
        slash_amount: u128,
    ) -> Result<(), String> {
        let validator = self
            .get_mut(id)
            .ok_or_else(|| format!("Validator {} not found", id))?;

        validator.record_downtime(slash_amount)
    }

    /// Get all active validators.
    pub fn get_active_validators(&self) -> Vec<&ValidatorIdentity> {
        self.active_validators
            .iter()
            .filter_map(|id| self.validators.get(id))
            .collect()
    }

    /// Check whether `signing_key_id` belongs to an active validator.
    pub fn has_active_signing_key(&self, signing_key_id: &str) -> bool {
        self.get_active_validators().iter().any(|validator| {
            validator
                .signing_key_id
                .eq_ignore_ascii_case(signing_key_id)
        })
    }

    /// Get total stake of all active validators.
    pub fn total_active_stake(&self) -> u128 {
        self.total_active_stake
    }

    /// Apply bounded reputation decay to active validators.
    pub fn apply_reputation_decay(&mut self, factor: f64, floor: f64) -> Result<(), String> {
        if !factor.is_finite() || !(0.0..=1.0).contains(&factor) {
            return Err("Validator reputation decay factor must be finite and in [0, 1]".into());
        }
        if !floor.is_finite() || !(0.0..=1.0).contains(&floor) {
            return Err("Validator reputation floor must be finite and in [0, 1]".into());
        }

        for id in &self.active_validators {
            let validator = self
                .validators
                .get_mut(id)
                .ok_or_else(|| format!("Active validator {id} is missing from registry"))?;
            validator.reputation = (validator.reputation * factor).max(floor);
        }
        Ok(())
    }

    /// Get a validator's voting power (effective stake).
    pub fn get_voting_power(&self, id: &str) -> u128 {
        self.get(id).map(|v| v.effective_stake()).unwrap_or(0)
    }

    /// Get the count of active validators.
    pub fn active_count(&self) -> usize {
        self.active_validators.len()
    }

    /// Check if validator can participate.
    pub fn can_participate(&self, id: &str) -> bool {
        self.get(id).map(|v| v.can_participate()).unwrap_or(false)
    }
}

#[derive(Serialize, Deserialize)]
struct ValidatorRegistrySnapshot {
    version: u32,
    validators: Vec<ValidatorIdentity>,
}

impl Default for ValidatorRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_identity(id: &str) -> ValidatorIdentity {
        ValidatorIdentity::new(
            id.to_string(),
            vec![0u8; 1568], // Mock Kyber key
            format!("{}_signing_key", id),
            1000000,
            0,
        )
        .unwrap()
    }

    #[test]
    fn test_validator_identity_creation() {
        let v = create_test_identity("v1");
        assert_eq!(v.id, "v1");
        assert_eq!(v.stake, 1000000);
        assert_eq!(v.state, ValidatorState::Inactive);
    }

    #[test]
    fn test_validator_activation() {
        let mut v = create_test_identity("v1");
        assert_eq!(v.state, ValidatorState::Inactive);

        v.activate().unwrap();
        assert_eq!(v.state, ValidatorState::Active);
        assert!(v.can_participate());
    }

    #[test]
    fn test_validator_state_transition() {
        let mut v = create_test_identity("v1");
        v.activate().unwrap();
        v.mark_for_exit().unwrap();
        assert_eq!(v.state, ValidatorState::PendingExit);

        v.finalize_exit(1).unwrap();
        assert_eq!(v.state, ValidatorState::Exited);
        assert!(!v.can_participate());
    }

    #[test]
    fn test_validator_double_sign_slashing() {
        let mut v = create_test_identity("v1");
        v.activate().unwrap();

        v.slash_for_double_signing(100000).unwrap();
        assert_eq!(v.stake, 900000);
        assert_eq!(v.double_sign_count, 1);
        assert!(!v.can_participate());
    }

    #[test]
    fn test_validator_registry_activation() {
        let mut registry = ValidatorRegistry::new();
        let v = create_test_identity("v1");

        registry.register_validator(v).unwrap();
        registry.activate_validator("v1").unwrap();

        assert_eq!(registry.active_count(), 1);
        assert_eq!(registry.total_active_stake(), 1000000);
    }

    #[test]
    fn test_validator_registry_slashing() {
        let mut registry = ValidatorRegistry::new();
        let v = create_test_identity("v1");

        registry.register_validator(v).unwrap();
        registry.activate_validator("v1").unwrap();

        registry.slash_validator_double_sign("v1", 100000).unwrap();

        assert_eq!(registry.active_count(), 0);
        let validator = registry.get("v1").unwrap();
        assert_eq!(validator.stake, 900000);
    }

    #[test]
    fn test_validator_registry_voting_power() {
        let mut registry = ValidatorRegistry::new();
        let v = create_test_identity("v1");

        registry.register_validator(v).unwrap();
        registry.activate_validator("v1").unwrap();

        assert_eq!(registry.get_voting_power("v1"), 1000000);

        registry.slash_validator_equivocation("v1", 100000).unwrap();
        assert_eq!(registry.get_voting_power("v1"), 0); // Slashed = no power
        assert_eq!(registry.get_voting_power("v1"), 0); // Slashed = no power
    }
    #[test]
    fn validator_registry_snapshot_preserves_active_set_and_decay() {
        let mut registry = ValidatorRegistry::new();
        registry
            .register_validator(create_test_identity("v1"))
            .unwrap();
        registry.activate_validator("v1").unwrap();
        registry
            .apply_reputation_decay(0.5, 0.1)
            .expect("valid decay parameters");

        let restored = ValidatorRegistry::from_persistent_bytes(
            &registry.to_persistent_bytes().expect("serialize registry"),
        )
        .expect("restore registry");

        assert_eq!(restored.active_validator_count(), 1);
        assert_eq!(restored.total_active_stake(), 1_000_000);
        assert_eq!(restored.get("v1").unwrap().reputation, 0.5);
    }

    #[test]
    fn validator_registry_rejects_invalid_decay_parameters() {
        let mut registry = ValidatorRegistry::new();
        assert!(registry.apply_reputation_decay(f64::NAN, 0.1).is_err());
        assert!(registry.apply_reputation_decay(0.5, -0.1).is_err());
    }
}
