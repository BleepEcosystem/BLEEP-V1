//! Verification engine (§5): dispatches source-proof checks to the
//! per-chain [`SourceChainVerifier`] implementations and records
//! security events on failure (§10 monitoring, §13 security explorer).
//!
//! The engine owns the verifier registry. Governance (§12) can replace
//! a chain's verifier implementation only through a timelocked proposal
//! (see `governance.rs`); there is deliberately no silent hot-swap API
//! that bypasses the audit log — `register_verifier` is the low-level
//! primitive and the orchestrator's governance path is the authorised
//! caller in production deployments.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use bleep_connect_adapters::verification::{
    BleepSourceVerifier, ChainHeader, EvmChainConfig, EvmSourceVerifier, FailClosedVerifier,
    SourceChainVerifier, TxInclusionProof, VerificationError,
};
use bleep_connect_types::{BleepConnectError, BleepConnectResult, ChainId};

use crate::explorer::{SecurityEventKind, SecurityMonitor};

/// All chain identities the protocol knows about, for default registry
/// construction.
pub const KNOWN_CHAINS: &[ChainId] = &[
    ChainId::BLEEP,
    ChainId::Ethereum,
    ChainId::Bitcoin,
    ChainId::Solana,
    ChainId::Polygon,
    ChainId::Arbitrum,
    ChainId::Optimism,
    ChainId::Base,
    ChainId::Avalanche,
    ChainId::BSC,
    ChainId::Cosmos,
    ChainId::Near,
    ChainId::Polkadot,
    ChainId::ZkSync,
    ChainId::StarkNet,
    ChainId::Filecoin,
    ChainId::Celestia,
    ChainId::Sui,
    ChainId::Aptos,
];

pub struct VerificationEngine {
    verifiers: RwLock<HashMap<u32, Arc<dyn SourceChainVerifier>>>,
    monitor: Arc<SecurityMonitor>,
}

impl VerificationEngine {
    pub fn new(monitor: Arc<SecurityMonitor>) -> Self {
        Self {
            verifiers: RwLock::new(HashMap::new()),
            monitor,
        }
    }

    /// Default registry: real verifiers where implemented (EVM family),
    /// explicit fail-closed verifiers everywhere else, and BLEEP only
    /// when a committee snapshot is supplied via `with_bleep_committee`
    /// (a BLEEP verifier without a pinned committee would be meaningless,
    /// so BLEEP is *absent* — not fail-closed-with-fake-data — until the
    /// operator pins the epoch committee).
    pub fn with_defaults(monitor: Arc<SecurityMonitor>) -> Self {
        let engine = Self::new(monitor);
        for chain in KNOWN_CHAINS {
            if *chain == ChainId::BLEEP {
                continue;
            }
            if let Some(config) = EvmChainConfig::for_chain(*chain) {
                engine.register_verifier(Arc::new(EvmSourceVerifier::new(config)));
            } else {
                engine.register_verifier(Arc::new(FailClosedVerifier {
                    chain: *chain,
                    reason: "no native source verifier implemented for this chain yet",
                }));
            }
        }
        engine
    }

    /// Pin the BLEEP committee snapshot for an epoch and register the
    /// BLEEP verifier. Call again (via governance) on epoch transitions.
    pub fn with_bleep_committee(
        self: &Arc<Self>,
        committee: bleep_connect_adapters::verification::BleepCommitteeSnapshot,
    ) {
        self.register_verifier(Arc::new(BleepSourceVerifier::new(committee)));
    }

    pub fn register_verifier(&self, verifier: Arc<dyn SourceChainVerifier>) {
        if let Ok(mut map) = self.verifiers.write() {
            map.insert(verifier.chain_id().to_u32(), verifier);
        }
    }

    pub fn verifier(&self, chain: ChainId) -> Option<Arc<dyn SourceChainVerifier>> {
        self.verifiers
            .read()
            .ok()
            .and_then(|m| m.get(&chain.to_u32()).cloned())
    }

    pub fn supported_chains(&self) -> Vec<ChainId> {
        self.verifiers
            .read()
            .map(|m| {
                let present: std::collections::HashSet<u32> = m.keys().copied().collect();
                KNOWN_CHAINS
                    .iter()
                    .filter(|c| present.contains(&c.to_u32()))
                    .copied()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Chains with a *working* verifier (fail-closed entries excluded).
    pub fn verifiable_chains(&self) -> Vec<ChainId> {
        self.supported_chains()
            .into_iter()
            .filter(|c| {
                self.verifier(*c)
                    .map(|v| {
                        !matches!(
                            v.verify_finality(0, 0),
                            Err(VerificationError::UnsupportedChain(_))
                        )
                    })
                    .unwrap_or(false)
            })
            .collect()
    }

    pub fn security_assumptions(&self, chain: ChainId) -> Option<&'static str> {
        self.verifier(chain).map(|v| v.security_assumptions())
    }

    /// Fail-closed error for a chain with no registered verifier. The
    /// refusal is recorded as a security event so unsupported-chain
    /// attempts are visible to monitoring, not silently dropped.
    fn no_verifier(&self, chain: ChainId, now: u64, context: &str) -> BleepConnectError {
        self.monitor.record(
            SecurityEventKind::VerificationFailure,
            now,
            format!("{context} on {chain:?}: no verifier registered"),
            None,
        );
        BleepConnectError::ProofVerificationFailed(format!(
            "no verifier registered for chain {chain:?}"
        ))
    }

    fn map_err(
        &self,
        chain: ChainId,
        now: u64,
        context: &str,
        err: VerificationError,
    ) -> BleepConnectError {
        let kind = match &err {
            VerificationError::InclusionProofFailed(_) => SecurityEventKind::InvalidProofAttempt,
            _ => SecurityEventKind::VerificationFailure,
        };
        self.monitor
            .record(kind, now, format!("{context} on {chain:?}: {err}"), None);
        BleepConnectError::ProofVerificationFailed(format!("{context}: {err}"))
    }

    pub fn verify_tx_inclusion(
        &self,
        chain: ChainId,
        proof: &TxInclusionProof,
        now: u64,
    ) -> BleepConnectResult<()> {
        let verifier = self
            .verifier(chain)
            .ok_or_else(|| self.no_verifier(chain, now, "tx inclusion"))?;
        verifier
            .verify_tx_inclusion(proof)
            .map_err(|e| self.map_err(chain, now, "tx inclusion", e))
    }

    pub fn verify_header_chain(
        &self,
        chain: ChainId,
        headers: &[ChainHeader],
        now: u64,
    ) -> BleepConnectResult<()> {
        let verifier = self
            .verifier(chain)
            .ok_or_else(|| self.no_verifier(chain, now, "header chain"))?;
        verifier
            .verify_header_chain(headers)
            .map_err(|e| self.map_err(chain, now, "header chain", e))
    }

    pub fn verify_finality(
        &self,
        chain: ChainId,
        block_number: u64,
        head_number: u64,
        now: u64,
    ) -> BleepConnectResult<()> {
        let verifier = self
            .verifier(chain)
            .ok_or_else(|| self.no_verifier(chain, now, "finality"))?;
        verifier
            .verify_finality(block_number, head_number)
            .map_err(|e| self.map_err(chain, now, "finality", e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::explorer::SecurityMonitor;
    use bleep_connect_adapters::verification::{EvmBlockHeader, TxInclusionProof};

    fn header(number: u64, parent: [u8; 32]) -> EvmBlockHeader {
        EvmBlockHeader {
            parent_hash: parent,
            sha3_uncles: [0x1du8; 32],
            coinbase: [0x22u8; 20],
            state_root: [0x33u8; 32],
            transactions_root: [0x56u8; 32],
            receipts_root: [0x55u8; 32],
            logs_bloom: [0u8; 256],
            difficulty: 0,
            number,
            gas_limit: 30_000_000,
            gas_used: 21_000,
            timestamp: 1_700_000_000 + number * 12,
            extra_data: vec![],
            mix_hash: [0x66u8; 32],
            nonce: [0x77u8; 8],
            base_fee_per_gas: Some(1_000_000_000),
        }
    }

    #[test]
    fn defaults_cover_evm_and_fail_closed_elsewhere() {
        let monitor = Arc::new(SecurityMonitor::new());
        let engine = VerificationEngine::with_defaults(monitor.clone());
        let supported = engine.supported_chains();
        // BLEEP absent until committee pinned; Custom chains absent.
        assert!(!supported.contains(&ChainId::BLEEP));
        assert!(supported.contains(&ChainId::Ethereum));
        assert!(supported.contains(&ChainId::Polygon));
        assert!(supported.contains(&ChainId::Solana)); // fail-closed registered

        let verifiable = engine.verifiable_chains();
        assert!(verifiable.contains(&ChainId::Ethereum));
        assert!(!verifiable.contains(&ChainId::Solana));

        // Fail-closed chain rejects finality checks loudly.
        let now = 1_700_000_000;
        assert!(engine
            .verify_finality(ChainId::Solana, 1, 100, now)
            .is_err());
        // Unknown chain (no verifier) rejects too.
        assert!(engine.verify_finality(ChainId::BLEEP, 1, 100, now).is_err());
        // Security events were recorded for both failures.
        assert_eq!(monitor.events().len(), 2);
    }

    #[test]
    fn header_chain_and_finality_dispatch() {
        let monitor = Arc::new(SecurityMonitor::new());
        let engine = VerificationEngine::with_defaults(monitor);
        let now = 1_700_000_000;
        let h0 = header(100, [0u8; 32]);
        let h1 = header(101, h0.hash());
        let headers = vec![
            ChainHeader::Evm(Box::new(h0)),
            ChainHeader::Evm(Box::new(h1)),
        ];
        assert!(engine
            .verify_header_chain(ChainId::Ethereum, &headers, now)
            .is_ok());
        // Sepolia-style config via mainnet Ethereum verifier: 12 confs.
        assert!(engine
            .verify_finality(ChainId::Ethereum, 100, 111, now)
            .is_ok());
        assert!(engine
            .verify_finality(ChainId::Ethereum, 100, 105, now)
            .is_err());
    }

    #[test]
    fn inclusion_failure_records_invalid_proof_event() {
        let monitor = Arc::new(SecurityMonitor::new());
        let engine = VerificationEngine::with_defaults(monitor.clone());
        let now = 1_700_000_000;
        let proof = TxInclusionProof::Evm {
            header: header(100, [0u8; 32]),
            tx_index: 0,
            tx_rlp: vec![0xaa],
            proof_nodes: vec![vec![0xbb]],
        };
        assert!(engine
            .verify_tx_inclusion(ChainId::Ethereum, &proof, now)
            .is_err());
        let events = monitor.events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, SecurityEventKind::InvalidProofAttempt);
    }

    #[test]
    fn assumptions_are_documented() {
        let monitor = Arc::new(SecurityMonitor::new());
        let engine = VerificationEngine::with_defaults(monitor);
        let a = engine.security_assumptions(ChainId::Ethereum).unwrap();
        assert!(a.contains("finality") || a.contains("weak subjectivity"));
        let s = engine.security_assumptions(ChainId::Solana).unwrap();
        assert!(s.contains("NONE"));
    }
}
