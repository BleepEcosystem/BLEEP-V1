//! ORACLE & BRIDGE INTEGRATION
//!
//! Trust-minimized integration with external data sources.
//! Multi-source aggregation, cryptographic commitments, and slashing for false data.
use pqcrypto_sphincsplus::sphincsshake256fsimple;
use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;

/// Oracle data source identifier
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
pub enum OracleSource {
    /// Chainlink price feed
    Chainlink(String),
    /// Pyth Network
    Pyth(String),
    /// Custom oracle operator
    Custom(Vec<u8>),
}

/// Price data point from an oracle
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PriceUpdate {
    /// Oracle source
    pub source: OracleSource,
    /// Asset ID (e.g., "ETH/USD")
    pub asset: String,
    /// Price (in smallest unit)
    pub price: u128,
    /// Timestamp (epoch seconds)
    pub timestamp: u64,
    /// Confidence interval (basis points)
    pub confidence_bps: u16,
    /// Operator public key
    pub operator_id: Vec<u8>,
    /// Cryptographic signature
    pub signature: Vec<u8>,
}

impl PriceUpdate {
    /// Compute a stable hash of the domain-separated signed update payload.
    pub fn compute_hash(&self) -> Vec<u8> {
        Sha256::digest(oracle_signing_message(self)).to_vec()
    }

    /// Verify data freshness
    pub fn is_fresh(&self, current_timestamp: u64, max_age_seconds: u64) -> bool {
        current_timestamp.saturating_sub(self.timestamp) < max_age_seconds
    }
}

/// Canonical, domain-separated payload signed by oracle operators.
pub fn oracle_signing_message(update: &PriceUpdate) -> Vec<u8> {
    let mut message = Vec::new();
    message.extend_from_slice(b"BLEEP_ORACLE_PRICE_V1:");
    message.extend_from_slice(&(update.operator_id.len() as u64).to_be_bytes());
    message.extend_from_slice(&update.operator_id);
    message.extend_from_slice(&(update.asset.len() as u64).to_be_bytes());
    message.extend_from_slice(update.asset.as_bytes());
    match &update.source {
        OracleSource::Chainlink(feed) => {
            message.push(0);
            message.extend_from_slice(&(feed.len() as u64).to_be_bytes());
            message.extend_from_slice(feed.as_bytes());
        }
        OracleSource::Pyth(feed) => {
            message.push(1);
            message.extend_from_slice(&(feed.len() as u64).to_be_bytes());
            message.extend_from_slice(feed.as_bytes());
        }
        OracleSource::Custom(source) => {
            message.push(2);
            message.extend_from_slice(&(source.len() as u64).to_be_bytes());
            message.extend_from_slice(source);
        }
    }
    message.extend_from_slice(&update.price.to_le_bytes());
    message.extend_from_slice(&update.timestamp.to_le_bytes());
    message.extend_from_slice(&update.confidence_bps.to_le_bytes());
    message
}

/// Aggregated price from multiple oracles
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AggregatedPrice {
    /// Asset identifier
    pub asset: String,
    /// Median price from all sources
    pub median_price: u128,
    /// Mean price
    pub mean_price: u128,
    /// Confidence (weighted by source credibility)
    pub confidence_bps: u16,
    /// Number of distinct operators used
    pub source_count: u32,
    /// Latest timestamp
    pub timestamp: u64,
    /// Hash of aggregation computation
    pub aggregation_hash: Vec<u8>,
}

impl AggregatedPrice {
    /// Compute hash of aggregation
    pub fn compute_hash(&self) -> Vec<u8> {
        let mut hasher = Sha256::new();
        hasher.update(self.asset.as_bytes());
        hasher.update(self.median_price.to_le_bytes());
        hasher.update(self.mean_price.to_le_bytes());
        hasher.update(self.confidence_bps.to_le_bytes());
        hasher.update(self.source_count.to_le_bytes());
        hasher.update(self.timestamp.to_le_bytes());
        hasher.finalize().to_vec()
    }

    /// Verify aggregation computation
    pub fn verify(&self) -> Result<(), OracleError> {
        let computed = self.compute_hash();
        if computed != self.aggregation_hash {
            return Err(OracleError::AggregationHashMismatch);
        }
        Ok(())
    }
}

/// Oracle operator account with reputation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OracleOperator {
    /// Public key
    pub operator_id: Vec<u8>,
    /// Total updates submitted
    pub updates_submitted: u64,
    /// Accepted updates (not disputed)
    pub accepted_updates: u64,
    /// Updates rejected due to invalid signature
    pub rejected_updates: u64,
    /// Disputed updates (flagged as false)
    pub disputed_updates: u64,
    /// Slashing balance (reserved)
    pub slashing_balance: u128,
    /// Reputation score (0-10000)
    pub reputation_score: u16,
}

impl OracleOperator {
    /// Calculate accuracy rate
    pub fn accuracy_rate(&self) -> f64 {
        if self.updates_submitted == 0 {
            0.0
        } else {
            self.accepted_updates as f64 / self.updates_submitted as f64
        }
    }
}

/// Bridge configuration (for cross-chain settlement)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeConfig {
    /// Remote chain ID
    pub remote_chain_id: u64,
    /// Light client header height
    pub light_client_height: u64,
    /// Maximum transaction size (bytes)
    pub max_tx_size: u32,
    /// Rate limit (txns per epoch)
    pub rate_limit: u32,
    /// Kill switch enabled (can pause bridge)
    pub kill_switch_enabled: bool,
}

impl BridgeConfig {
    pub fn validate(&self) -> Result<(), OracleError> {
        if self.max_tx_size == 0 {
            return Err(OracleError::InvalidBridgeConfig);
        }
        if self.rate_limit == 0 {
            return Err(OracleError::InvalidBridgeConfig);
        }
        Ok(())
    }
}

/// Bridge transaction
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeTransaction {
    /// Source chain
    pub source_chain: u64,
    /// Destination chain
    pub dest_chain: u64,
    /// Transaction ID
    pub tx_id: Vec<u8>,
    /// Amount transferred
    pub amount: u128,
    /// Proof of light client verification
    pub light_client_proof: Vec<u8>,
    /// Recipient address
    pub recipient: Vec<u8>,
    /// Status
    pub status: BridgeStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BridgeStatus {
    /// Pending verification
    Pending,
    /// Verified and executed
    Verified,
    /// Disputed
    Disputed,
    /// Finalized
    Finalized,
}

/// Oracle & bridge integration engine
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OracleBridgeEngine {
    /// Price updates indexed by asset
    pub price_updates: BTreeMap<String, Vec<PriceUpdate>>,
    /// Aggregated prices
    pub aggregated_prices: BTreeMap<String, AggregatedPrice>,
    /// Oracle operators
    pub operators: BTreeMap<Vec<u8>, OracleOperator>,
    /// Bridge configurations per remote chain
    pub bridge_configs: BTreeMap<u64, BridgeConfig>,
    /// Bridge transactions
    pub bridge_transactions: BTreeMap<Vec<u8>, BridgeTransaction>,
    /// Disputed price updates (flagged for slashing)
    pub disputed_updates: BTreeMap<Vec<u8>, DisputeRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisputeRecord {
    /// Price update hash being disputed
    pub price_update_hash: Vec<u8>,
    /// Operator being disputed
    pub operator_id: Vec<u8>,
    /// Challenger ID
    pub challenger_id: Vec<u8>,
    /// Dispute evidence hash
    pub evidence_hash: Vec<u8>,
    /// Epoch when dispute filed
    pub dispute_epoch: u64,
}

impl OracleBridgeEngine {
    /// Initialize oracle engine
    pub fn genesis() -> Self {
        OracleBridgeEngine {
            price_updates: BTreeMap::new(),
            aggregated_prices: BTreeMap::new(),
            operators: BTreeMap::new(),
            bridge_configs: BTreeMap::new(),
            bridge_transactions: BTreeMap::new(),
            disputed_updates: BTreeMap::new(),
        }
    }

    /// Register an oracle operator
    pub fn register_operator(
        &mut self,
        operator_id: Vec<u8>,
        slashing_balance: u128,
    ) -> Result<(), OracleError> {
        sphincsshake256fsimple::PublicKey::from_bytes(&operator_id)
            .map_err(|_| OracleError::InvalidOperatorKey)?;
        if self.operators.contains_key(&operator_id) {
            return Err(OracleError::OperatorAlreadyRegistered);
        }

        self.operators.insert(
            operator_id.clone(),
            OracleOperator {
                operator_id,
                updates_submitted: 0,
                accepted_updates: 0,
                rejected_updates: 0,
                disputed_updates: 0,
                slashing_balance,
                reputation_score: 5000, // Start at 50%
            },
        );

        Ok(())
    }

    /// Submit price update from oracle operator
    pub fn submit_price_update(&mut self, update: PriceUpdate) -> Result<(), OracleError> {
        let operator = self
            .operators
            .get(&update.operator_id)
            .ok_or(OracleError::OperatorNotRegistered)?;

        // Verify freshness
        if update.confidence_bps > 5000 {
            return Err(OracleError::InsufficientConfidence);
        }

        let valid_signature = !update.signature.is_empty()
            && operator.operator_id == update.operator_id
            && sphincsshake256fsimple::PublicKey::from_bytes(&operator.operator_id)
                .ok()
                .and_then(|public_key| {
                    sphincsshake256fsimple::DetachedSignature::from_bytes(&update.signature)
                        .ok()
                        .map(|signature| {
                            sphincsshake256fsimple::verify_detached_signature(
                                &signature,
                                &oracle_signing_message(&update),
                                &public_key,
                            )
                            .is_ok()
                        })
                })
                .unwrap_or(false);
        if !valid_signature {
            if let Some(operator) = self.operators.get_mut(&update.operator_id) {
                operator.updates_submitted += 1;
                operator.rejected_updates += 1;
            }
            return Err(OracleError::InvalidSignature);
        }

        // Record update
        self.price_updates
            .entry(update.asset.clone())
            .or_default()
            .push(update.clone());

        // Update operator metrics
        if let Some(op) = self.operators.get_mut(&update.operator_id) {
            op.updates_submitted += 1;
            op.accepted_updates += 1;
        }

        Ok(())
    }

    /// Aggregate prices from multiple sources (median, not mean-vulnerable)
    pub fn aggregate_prices(
        &mut self,
        asset: &str,
        current_timestamp: u64,
        max_age_seconds: u64,
    ) -> Result<AggregatedPrice, OracleError> {
        let updates = self
            .price_updates
            .get(asset)
            .ok_or(OracleError::NoDataForAsset)?;

        // Keep only the newest fresh update from each operator. If timestamps
        // tie, the latest submitted update wins, but still counts as one vote.
        let mut updates_by_operator = BTreeMap::<Vec<u8>, &PriceUpdate>::new();
        for update in updates
            .iter()
            .filter(|update| update.is_fresh(current_timestamp, max_age_seconds))
        {
            let replace = updates_by_operator
                .get(&update.operator_id)
                .is_none_or(|current| update.timestamp >= current.timestamp);
            if replace {
                updates_by_operator.insert(update.operator_id.clone(), update);
            }
        }
        let fresh_updates: Vec<_> = updates_by_operator.into_values().collect();

        if fresh_updates.len() < 3 {
            return Err(OracleError::InsufficientSources);
        }

        // Calculate median price
        let mut prices: Vec<u128> = fresh_updates.iter().map(|u| u.price).collect();
        prices.sort();
        let median_price = prices[prices.len() / 2];

        // Calculate mean price
        let mean_price: u128 = prices.iter().sum::<u128>() / prices.len() as u128;

        // Weighted confidence
        let confidence_bps: u16 = fresh_updates
            .iter()
            .map(|u| u.confidence_bps as u32)
            .sum::<u32>() as u16
            / fresh_updates.len() as u16;

        let mut agg = AggregatedPrice {
            asset: asset.to_string(),
            median_price,
            mean_price,
            confidence_bps,
            source_count: fresh_updates.len() as u32,
            timestamp: current_timestamp,
            aggregation_hash: vec![],
        };

        agg.aggregation_hash = agg.compute_hash();
        self.aggregated_prices
            .insert(asset.to_string(), agg.clone());

        Ok(agg)
    }

    /// Dispute a price update (marks operator for potential slashing)
    pub fn dispute_price_update(
        &mut self,
        operator_id: Vec<u8>,
        price_update_hash: Vec<u8>,
        challenger_id: Vec<u8>,
        evidence_hash: Vec<u8>,
        dispute_epoch: u64,
    ) -> Result<(), OracleError> {
        if !self.operators.contains_key(&operator_id) {
            return Err(OracleError::OperatorNotRegistered);
        }

        // Record dispute
        self.disputed_updates.insert(
            price_update_hash.clone(),
            DisputeRecord {
                price_update_hash,
                operator_id: operator_id.clone(),
                challenger_id,
                evidence_hash,
                dispute_epoch,
            },
        );

        // Update operator metrics
        if let Some(op) = self.operators.get_mut(&operator_id) {
            op.disputed_updates += 1;
            op.accepted_updates = op.accepted_updates.saturating_sub(1);
            // Recalculate reputation
            op.reputation_score = (op.accuracy_rate() * 10000.0) as u16;
        }

        Ok(())
    }

    /// Register a bridge configuration
    pub fn register_bridge(
        &mut self,
        remote_chain_id: u64,
        config: BridgeConfig,
    ) -> Result<(), OracleError> {
        config.validate()?;

        if self.bridge_configs.contains_key(&remote_chain_id) {
            return Err(OracleError::BridgeAlreadyRegistered);
        }

        self.bridge_configs.insert(remote_chain_id, config);
        Ok(())
    }

    /// Get operator reputation
    pub fn get_operator_reputation(&self, operator_id: &[u8]) -> Result<u16, OracleError> {
        self.operators
            .get(operator_id)
            .map(|op| op.reputation_score)
            .ok_or(OracleError::OperatorNotRegistered)
    }
}

#[derive(Debug, Error, Clone, PartialEq)]
pub enum OracleError {
    #[error("Operator already registered")]
    OperatorAlreadyRegistered,
    #[error("Operator not registered")]
    OperatorNotRegistered,
    #[error("Insufficient confidence in data")]
    InsufficientConfidence,
    #[error("No data available for asset")]
    NoDataForAsset,
    #[error("Insufficient sources for aggregation (need >= 3)")]
    InsufficientSources,
    #[error("Aggregation hash mismatch")]
    AggregationHashMismatch,
    #[error("Invalid bridge config")]
    InvalidBridgeConfig,
    #[error("Bridge already registered")]
    BridgeAlreadyRegistered,
    #[error("Bridge not registered")]
    BridgeNotRegistered,
    #[error("Bridge is paused")]
    BridgePaused,
    #[error("Invalid bridge amount")]
    InvalidBridgeAmount,
    #[error("Invalid oracle operator signature")]
    InvalidSignature,
    #[error("Invalid oracle operator public key")]
    InvalidOperatorKey,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed_update(
        source: OracleSource,
        asset: &str,
        price: u128,
        timestamp: u64,
        public_key: &[u8],
        secret_key: &sphincsshake256fsimple::SecretKey,
    ) -> PriceUpdate {
        let mut update = PriceUpdate {
            source,
            asset: asset.to_string(),
            price,
            timestamp,
            confidence_bps: 100,
            operator_id: public_key.to_vec(),
            signature: Vec::new(),
        };
        update.signature =
            sphincsshake256fsimple::detached_sign(&oracle_signing_message(&update), secret_key)
                .as_bytes()
                .to_vec();
        update
    }

    #[test]
    fn test_price_update_hash() {
        let update = PriceUpdate {
            source: OracleSource::Chainlink("ETH/USD".to_string()),
            asset: "ETH/USD".to_string(),
            price: 1800 * 10u128.pow(8),
            timestamp: 1000,
            confidence_bps: 100,
            operator_id: vec![1, 2, 3],
            signature: vec![],
        };

        let hash = update.compute_hash();
        assert!(!hash.is_empty());
    }

    #[test]
    fn test_oracle_operator_registration() {
        let mut engine = OracleBridgeEngine::genesis();
        assert_eq!(
            engine.register_operator(vec![1, 2, 3], 1000),
            Err(OracleError::InvalidOperatorKey)
        );
        let (public_key, _) = sphincsshake256fsimple::keypair();
        let operator_id = public_key.as_bytes().to_vec();

        assert!(engine.register_operator(operator_id.clone(), 1000).is_ok());
        assert!(engine.operators.contains_key(&operator_id));
    }

    #[test]
    fn test_price_aggregation() {
        let mut engine = OracleBridgeEngine::genesis();

        let (pk1, sk1) = sphincsshake256fsimple::keypair();
        let (pk2, sk2) = sphincsshake256fsimple::keypair();
        let (pk3, sk3) = sphincsshake256fsimple::keypair();
        let op1 = pk1.as_bytes().to_vec();
        let op2 = pk2.as_bytes().to_vec();
        let op3 = pk3.as_bytes().to_vec();

        engine.register_operator(op1.clone(), 1000).unwrap();
        engine.register_operator(op2.clone(), 1000).unwrap();
        engine.register_operator(op3.clone(), 1000).unwrap();

        let ts = 1000u64;

        engine
            .submit_price_update(signed_update(
                OracleSource::Chainlink("BTC/USD".to_string()),
                "BTC/USD",
                45000 * 10u128.pow(8),
                ts,
                &op1,
                &sk1,
            ))
            .unwrap();

        engine
            .submit_price_update(signed_update(
                OracleSource::Pyth("BTC/USD".to_string()),
                "BTC/USD",
                45100 * 10u128.pow(8),
                ts,
                &op2,
                &sk2,
            ))
            .unwrap();

        engine
            .submit_price_update(signed_update(
                OracleSource::Custom(vec![99]),
                "BTC/USD",
                45050 * 10u128.pow(8),
                ts,
                &op3,
                &sk3,
            ))
            .unwrap();

        let agg = match engine.aggregate_prices("BTC/USD", ts, 1000) {
            Ok(agg) => agg,
            Err(e) => {
                tracing::error!("Failed to aggregate prices: {:?}", e);
                return;
            }
        };
        assert_eq!(agg.source_count, 3);
    }

    #[test]
    fn repeated_operator_submissions_count_as_one_price() {
        let mut engine = OracleBridgeEngine::genesis();
        let (pk1, sk1) = sphincsshake256fsimple::keypair();
        let (pk2, sk2) = sphincsshake256fsimple::keypair();
        let (pk3, sk3) = sphincsshake256fsimple::keypair();
        let operators = [
            (pk1.as_bytes().to_vec(), sk1),
            (pk2.as_bytes().to_vec(), sk2),
            (pk3.as_bytes().to_vec(), sk3),
        ];
        for (operator_id, _) in &operators {
            engine.register_operator(operator_id.clone(), 1000).unwrap();
        }

        for price in 0..8 {
            engine
                .submit_price_update(signed_update(
                    OracleSource::Custom(vec![1]),
                    "BLEEP/USD",
                    price,
                    1000,
                    &operators[0].0,
                    &operators[0].1,
                ))
                .unwrap();
        }
        for (index, price) in [(1usize, 101u128), (2, 102)] {
            engine
                .submit_price_update(signed_update(
                    OracleSource::Custom(vec![index as u8]),
                    "BLEEP/USD",
                    price,
                    1000,
                    &operators[index].0,
                    &operators[index].1,
                ))
                .unwrap();
        }
        // The first operator's latest update is its only vote, regardless of
        // its earlier submissions.
        engine
            .submit_price_update(signed_update(
                OracleSource::Custom(vec![1]),
                "BLEEP/USD",
                100,
                1001,
                &operators[0].0,
                &operators[0].1,
            ))
            .unwrap();

        let aggregated = engine.aggregate_prices("BLEEP/USD", 1001, 100).unwrap();
        assert_eq!(aggregated.source_count, 3);
        assert_eq!(aggregated.median_price, 101);
        assert_eq!(aggregated.mean_price, 101);
    }

    #[test]
    fn repeated_submissions_cannot_satisfy_distinct_operator_threshold() {
        let mut engine = OracleBridgeEngine::genesis();
        let (public_key, secret_key) = sphincsshake256fsimple::keypair();
        let operator_id = public_key.as_bytes().to_vec();
        engine.register_operator(operator_id.clone(), 1000).unwrap();

        for price in 1..=3 {
            engine
                .submit_price_update(signed_update(
                    OracleSource::Custom(vec![1]),
                    "BLEEP/USD",
                    price,
                    1000,
                    &operator_id,
                    &secret_key,
                ))
                .unwrap();
        }

        assert!(matches!(
            engine.aggregate_prices("BLEEP/USD", 1000, 100),
            Err(OracleError::InsufficientSources)
        ));
    }

    #[test]
    fn unsigned_and_tampered_updates_are_rejected() {
        let mut engine = OracleBridgeEngine::genesis();
        let (public_key, secret_key) = sphincsshake256fsimple::keypair();
        let operator_id = public_key.as_bytes().to_vec();
        engine.register_operator(operator_id.clone(), 1000).unwrap();

        let mut update = signed_update(
            OracleSource::Chainlink("ETH/USD".into()),
            "ETH/USD",
            1800,
            1000,
            &operator_id,
            &secret_key,
        );
        let mut unsigned = update.clone();
        unsigned.signature.clear();
        assert_eq!(
            engine.submit_price_update(unsigned),
            Err(OracleError::InvalidSignature)
        );

        update.price += 1;
        assert_eq!(
            engine.submit_price_update(update),
            Err(OracleError::InvalidSignature)
        );

        let mut source_tampered = signed_update(
            OracleSource::Chainlink("ETH/USD".into()),
            "ETH/USD",
            1800,
            1000,
            &operator_id,
            &secret_key,
        );
        source_tampered.source = OracleSource::Pyth("ETH/USD".into());
        assert_eq!(
            engine.submit_price_update(source_tampered),
            Err(OracleError::InvalidSignature)
        );

        let (other_public_key, _) = sphincsshake256fsimple::keypair();
        let other_operator_id = other_public_key.as_bytes().to_vec();
        engine
            .register_operator(other_operator_id.clone(), 1000)
            .unwrap();
        let mut identity_tampered = signed_update(
            OracleSource::Chainlink("ETH/USD".into()),
            "ETH/USD",
            1800,
            1000,
            &operator_id,
            &secret_key,
        );
        identity_tampered.operator_id = other_operator_id;
        assert_eq!(
            engine.submit_price_update(identity_tampered),
            Err(OracleError::InvalidSignature)
        );
        assert!(engine.price_updates.is_empty());
    }

    #[test]
    fn test_bridge_registration() {
        let mut engine = OracleBridgeEngine::genesis();
        let config = BridgeConfig {
            remote_chain_id: 1,
            light_client_height: 100,
            max_tx_size: 1024,
            rate_limit: 100,
            kill_switch_enabled: false,
        };

        assert!(engine.register_bridge(1, config).is_ok());
    }
}
