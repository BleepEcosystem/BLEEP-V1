//! BleepScan explorer data layer (§13) + security monitoring (§10).
//!
//! Everything served here derives from real protocol state: persisted
//! messages/intents (via the engines), the asset ledger, the relayer
//! registry, and the security-event log. There is no synthetic data
//! path — an empty protocol shows empty dashboards, which is the
//! honest behaviour §13 requires ("real data only").
//!
//! Pagination is cursor-based (`after` = last-seen id) so explorers can
//! page without OFFSET drift under concurrent writes.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

use bleep_connect_types::{
    transfer_status_name, BleepConnectError, BleepConnectResult, ChainId, MessageStatus,
    TransferStatus,
};

use crate::assets::{AssetLedger, ReconciliationReport};
use crate::messaging::MessageEngine;
use crate::relayers::RelayerRegistry;
use crate::store::{collections, decode_value, encode_value, ConnectStore};
use bleep_connect_adapters::execution::DestinationExecutor;

/// Upper bound on explorer page size (§10 rate-limit-friendly defaults).
pub const MAX_PAGE_SIZE: usize = 200;
pub const DEFAULT_PAGE_SIZE: usize = 50;

/// Kinds of security-relevant events monitored (§10) and surfaced in
/// the BleepScan security dashboard (§13.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecurityEventKind {
    InvalidProofAttempt,
    VerificationFailure,
    ReplayAttempt,
    ReconciliationFailure,
    EmergencyPause,
    DoubleExecutionAttempt,
    RateLimitExceeded,
    GovernanceAction,
    MaliciousRpcReport,
    KeyCompromiseReport,
}

impl SecurityEventKind {
    pub fn name(&self) -> &'static str {
        match self {
            SecurityEventKind::InvalidProofAttempt => "invalid_proof_attempt",
            SecurityEventKind::VerificationFailure => "verification_failure",
            SecurityEventKind::ReplayAttempt => "replay_attempt",
            SecurityEventKind::ReconciliationFailure => "reconciliation_failure",
            SecurityEventKind::EmergencyPause => "emergency_pause",
            SecurityEventKind::DoubleExecutionAttempt => "double_execution_attempt",
            SecurityEventKind::RateLimitExceeded => "rate_limit_exceeded",
            SecurityEventKind::GovernanceAction => "governance_action",
            SecurityEventKind::MaliciousRpcReport => "malicious_rpc_report",
            SecurityEventKind::KeyCompromiseReport => "key_compromise_report",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub seq: u64,
    pub at: u64,
    pub kind: SecurityEventKind,
    pub detail: String,
    pub related_id: Option<String>,
}

/// Append-only security event log, persisted so the dashboard survives
/// restarts (§9/§10 monitoring).
pub struct SecurityMonitor {
    store: Option<Arc<dyn ConnectStore>>,
    events: RwLock<Vec<SecurityEvent>>,
}

impl SecurityMonitor {
    pub fn new() -> Self {
        Self {
            store: None,
            events: RwLock::new(Vec::new()),
        }
    }

    pub fn with_store(store: Arc<dyn ConnectStore>) -> Self {
        let monitor = Self {
            store: Some(store),
            events: RwLock::new(Vec::new()),
        };
        monitor.load_persisted();
        monitor
    }

    fn load_persisted(&self) {
        let Some(store) = &self.store else { return };
        if let Ok(pairs) = store.scan_prefix(collections::SECURITY_EVENTS, &[]) {
            if let Ok(mut log) = self.events.write() {
                for (_, v) in pairs {
                    if let Ok(event) = decode_value::<SecurityEvent>(&v) {
                        log.push(event);
                    }
                }
                log.sort_by_key(|e| e.seq);
            }
        }
    }

    pub fn record(
        &self,
        kind: SecurityEventKind,
        at: u64,
        detail: impl Into<String>,
        related_id: Option<String>,
    ) {
        let event = {
            let Ok(mut log) = self.events.write() else {
                return;
            };
            let event = SecurityEvent {
                seq: log.len() as u64,
                at,
                kind,
                detail: detail.into(),
                related_id,
            };
            log.push(event.clone());
            event
        };
        if let Some(store) = &self.store {
            let key = event.seq.to_be_bytes();
            let _ = store.put(
                collections::SECURITY_EVENTS,
                &key,
                &encode_value(&event).unwrap_or_default(),
            );
        }
    }

    pub fn events(&self) -> Vec<SecurityEvent> {
        self.events.read().map(|l| l.clone()).unwrap_or_default()
    }

    pub fn events_since(&self, since_seq: u64) -> Vec<SecurityEvent> {
        self.events
            .read()
            .map(|l| l.iter().filter(|e| e.seq >= since_seq).cloned().collect())
            .unwrap_or_default()
    }

    /// Summary counts by kind for the security dashboard (§13.4).
    pub fn summary(&self) -> HashMap<String, u64> {
        let mut counts: HashMap<String, u64> = HashMap::new();
        if let Ok(log) = self.events.read() {
            for e in log.iter() {
                *counts.entry(e.kind.name().to_string()).or_insert(0) += 1;
            }
        }
        counts
    }
}

impl Default for SecurityMonitor {
    fn default() -> Self {
        Self::new()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
//  DTOs (BleepScan views)
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageView {
    pub message_id: String,
    pub protocol_version: u16,
    pub status: String,
    pub source_chain: String,
    pub dest_chain: String,
    pub source_app: String,
    pub dest_app: String,
    pub source_tx_ref: String,
    pub sender: String,
    pub recipient: String,
    pub nonce: u64,
    pub expires_at: u64,
    pub created_at: u64,
    pub updated_at: u64,
    pub claimed_by: Option<String>,
    pub dest_tx_ref: Option<String>,
    pub payload_size: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntentView {
    pub intent_id: String,
    pub status: String,
    pub source_chain: String,
    pub dest_chain: String,
    pub asset_id: String,
    pub amount: u128,
    pub recipient: String,
    pub deadline: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayerView {
    pub relayer_id: String,
    pub operator: String,
    pub status: String,
    pub bond_amount: u128,
    pub assigned: u64,
    pub delivered: u64,
    pub failed: u64,
    pub invalid_proofs: u64,
    pub reputation_bps: u16,
    pub last_heartbeat_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardView {
    pub messages_by_status: HashMap<String, u64>,
    pub total_messages: u64,
    pub total_assets: usize,
    pub solvent_assets: usize,
    pub insolvent_assets: usize,
    pub active_relayers: usize,
    pub suspended_relayers: usize,
    pub security_events_total: u64,
    pub security_events_by_kind: HashMap<String, u64>,
    pub protocol_paused: bool,
    pub supported_chains: Vec<String>,
    pub verifiable_chains: Vec<String>,
    pub generated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    /// Cursor for the next page (last item id of this page).
    pub next_cursor: Option<String>,
    pub page_size: usize,
}

fn clamp_page_size(size: usize) -> usize {
    if size == 0 {
        DEFAULT_PAGE_SIZE
    } else {
        size.min(MAX_PAGE_SIZE)
    }
}

fn chain_name(chain: ChainId) -> String {
    format!("{chain:?}")
}

/// BleepScan read model over the live engines (§13). Read-only: every
/// method derives its answer from persisted protocol state.
pub struct BleepScan<'a> {
    messages: &'a MessageEngine,
    assets: &'a AssetLedger,
    relayers: &'a RelayerRegistry,
    monitor: &'a SecurityMonitor,
    /// (intent_id_hex, status_name, deadline) snapshot feed, supplied
    /// by the orchestrator from the Layer-4 pool (the core crate does
    /// not depend on Layer 4 internals beyond this read model).
    intents: RwLock<Vec<IntentView>>,
    protocol_paused: bool,
    supported_chains: Vec<ChainId>,
    verifiable_chains: Vec<ChainId>,
}

impl<'a> BleepScan<'a> {
    pub fn new(
        messages: &'a MessageEngine,
        assets: &'a AssetLedger,
        relayers: &'a RelayerRegistry,
        monitor: &'a SecurityMonitor,
    ) -> Self {
        Self {
            messages,
            assets,
            relayers,
            monitor,
            intents: RwLock::new(Vec::new()),
            protocol_paused: false,
            supported_chains: Vec::new(),
            verifiable_chains: Vec::new(),
        }
    }

    pub fn with_runtime_flags(
        mut self,
        protocol_paused: bool,
        supported_chains: Vec<ChainId>,
        verifiable_chains: Vec<ChainId>,
    ) -> Self {
        self.protocol_paused = protocol_paused;
        self.supported_chains = supported_chains;
        self.verifiable_chains = verifiable_chains;
        self
    }

    /// Feed Layer-4 intent snapshots (called by the orchestrator after
    /// each auction state change; cheap and append-replaced by id).
    pub fn set_intents(&self, intents: Vec<IntentView>) {
        if let Ok(mut slot) = self.intents.write() {
            *slot = intents;
        }
    }

    pub fn dashboard(&self, now: u64) -> DashboardView {
        let mut by_status: HashMap<String, u64> = HashMap::new();
        let records = self.messages.list();
        for r in &records {
            *by_status.entry(r.status.name().to_string()).or_insert(0) += 1;
        }
        let reports = self.assets.reconcile(now);
        let solvent = reports.iter().filter(|r| r.solvent).count();
        let relayer_list = self.relayers.list(now);
        let active = relayer_list
            .iter()
            .filter(|p| p.effective_status(now) == crate::relayers::RelayerStatus::Active)
            .count();
        let suspended = relayer_list
            .iter()
            .filter(|p| p.effective_status(now) == crate::relayers::RelayerStatus::Suspended)
            .count();
        DashboardView {
            total_messages: records.len() as u64,
            messages_by_status: by_status,
            total_assets: reports.len(),
            solvent_assets: solvent,
            insolvent_assets: reports.len() - solvent,
            active_relayers: active,
            suspended_relayers: suspended,
            security_events_total: self.monitor.events().len() as u64,
            security_events_by_kind: self.monitor.summary(),
            protocol_paused: self.protocol_paused,
            supported_chains: self
                .supported_chains
                .iter()
                .map(|c| chain_name(*c))
                .collect(),
            verifiable_chains: self
                .verifiable_chains
                .iter()
                .map(|c| chain_name(*c))
                .collect(),
            generated_at: now,
        }
    }

    /// Paginated message explorer. `after` = hex message id cursor.
    pub fn list_messages(
        &self,
        after: Option<&str>,
        page_size: usize,
        status_filter: Option<MessageStatus>,
    ) -> BleepConnectResult<Page<MessageView>> {
        let size = clamp_page_size(page_size);
        let mut views: Vec<MessageView> = self
            .messages
            .list()
            .into_iter()
            .filter(|r| status_filter.map(|s| r.status == s).unwrap_or(true))
            .map(|r| MessageView {
                message_id: hex::encode(r.id()),
                protocol_version: r.message.protocol_version,
                status: r.status.name().to_string(),
                source_chain: chain_name(r.message.source_chain),
                dest_chain: chain_name(r.message.dest_chain),
                source_app: r.message.source_app.clone(),
                dest_app: r.message.dest_app.clone(),
                source_tx_ref: r.message.source_tx_ref.clone(),
                sender: r.message.sender.to_string(),
                recipient: r.message.recipient.to_string(),
                nonce: r.message.nonce,
                expires_at: r.message.expires_at,
                created_at: r.created_at,
                updated_at: r.updated_at,
                claimed_by: r.claimed_by.clone(),
                dest_tx_ref: r.dest_tx_ref.clone(),
                payload_size: r.message.payload.len(),
            })
            .collect();
        views.sort_by(|a, b| a.message_id.cmp(&b.message_id));
        if let Some(cursor) = after {
            views.retain(|v| v.message_id.as_str() > cursor);
        }
        let next_cursor = if views.len() > size {
            Some(views[size - 1].message_id.clone())
        } else {
            None
        };
        views.truncate(size);
        Ok(Page {
            items: views,
            next_cursor,
            page_size: size,
        })
    }

    pub fn get_message(&self, message_id_hex: &str) -> BleepConnectResult<MessageView> {
        let id = parse_id(message_id_hex)?;
        let record = self
            .messages
            .get(&id)
            .ok_or_else(|| BleepConnectError::InternalError("unknown message id".into()))?;
        Ok(MessageView {
            message_id: hex::encode(record.id()),
            protocol_version: record.message.protocol_version,
            status: record.status.name().to_string(),
            source_chain: chain_name(record.message.source_chain),
            dest_chain: chain_name(record.message.dest_chain),
            source_app: record.message.source_app.clone(),
            dest_app: record.message.dest_app.clone(),
            source_tx_ref: record.message.source_tx_ref.clone(),
            sender: record.message.sender.to_string(),
            recipient: record.message.recipient.to_string(),
            nonce: record.message.nonce,
            expires_at: record.message.expires_at,
            created_at: record.created_at,
            updated_at: record.updated_at,
            claimed_by: record.claimed_by.clone(),
            dest_tx_ref: record.dest_tx_ref.clone(),
            payload_size: record.message.payload.len(),
        })
    }

    pub fn list_intents(&self, after: Option<&str>, page_size: usize) -> Page<IntentView> {
        let size = clamp_page_size(page_size);
        let mut items: Vec<IntentView> = self.intents.read().map(|g| g.clone()).unwrap_or_default();
        items.sort_by(|a, b| a.intent_id.cmp(&b.intent_id));
        if let Some(cursor) = after {
            items.retain(|v| v.intent_id.as_str() > cursor);
        }
        let next_cursor = if items.len() > size {
            Some(items[size - 1].intent_id.clone())
        } else {
            None
        };
        items.truncate(size);
        Page {
            items,
            next_cursor,
            page_size: size,
        }
    }

    pub fn list_relayers(&self, now: u64) -> Vec<RelayerView> {
        self.relayers
            .list(now)
            .iter()
            .map(|p| RelayerView {
                relayer_id: p.relayer_id.clone(),
                operator: p.operator.clone(),
                status: p.effective_status(now).name().to_string(),
                bond_amount: p.bond_amount,
                assigned: p.assigned,
                delivered: p.delivered,
                failed: p.failed,
                invalid_proofs: p.invalid_proofs,
                reputation_bps: p.reputation_bps,
                last_heartbeat_at: p.last_heartbeat_at,
            })
            .collect()
    }

    pub fn reconciliation_reports(&self, now: u64) -> Vec<ReconciliationReport> {
        self.assets.reconcile(now)
    }

    pub fn security_events(&self, since_seq: u64, page_size: usize) -> Page<SecurityEvent> {
        let size = clamp_page_size(page_size);
        let mut items = self.monitor.events_since(since_seq);
        items.sort_by_key(|e| e.seq);
        let next_cursor = if items.len() > size {
            Some(items[size - 1].seq.to_string())
        } else {
            None
        };
        items.truncate(size);
        Page {
            items,
            next_cursor,
            page_size: size,
        }
    }
}

fn parse_id(hex_str: &str) -> BleepConnectResult<[u8; 32]> {
    let bytes = hex::decode(hex_str.trim().trim_start_matches("0x"))
        .map_err(|e| BleepConnectError::InternalError(format!("invalid hex id: {e}")))?;
    if bytes.len() != 32 {
        return Err(BleepConnectError::InternalError(
            "id must be 32 bytes".into(),
        ));
    }
    let mut id = [0u8; 32];
    id.copy_from_slice(&bytes);
    Ok(id)
}

/// Convenience constructor used by the orchestrator to build an
/// [`IntentView`] from a Layer-4 `InstantIntent` snapshot.
#[allow(clippy::too_many_arguments)]
pub fn intent_view_from(
    intent_id: [u8; 32],
    status: TransferStatus,
    source_chain: ChainId,
    dest_chain: ChainId,
    asset_id: &str,
    amount: u128,
    recipient: &str,
    deadline: u64,
) -> IntentView {
    IntentView {
        intent_id: hex::encode(intent_id),
        status: transfer_status_name(&status).to_string(),
        source_chain: chain_name(source_chain),
        dest_chain: chain_name(dest_chain),
        asset_id: asset_id.to_string(),
        amount,
        recipient: recipient.to_string(),
        deadline,
    }
}

/// Compile-time reminder that destination executors are part of the
/// explorer's world (dest_tx_ref attribution) — referenced here to keep
/// the dependency explicit for auditors.
#[allow(dead_code)]
fn _executor_marker(_e: &dyn DestinationExecutor) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assets::AssetLedger;
    use crate::messaging::{MessageAuthVerifier, MessageEngine};
    use crate::store::InMemoryConnectStore;
    use bleep_connect_types::{
        AssetRegistry, AssetRepresentation, BackingModel, CanonicalAsset, ConnectMessage,
        MessageAuth, SignatureAlgorithm,
    };

    struct TestAuth;
    impl MessageAuthVerifier for TestAuth {
        fn verify(
            &self,
            _alg: SignatureAlgorithm,
            signer: &bleep_connect_types::UniversalAddress,
            signing_bytes: &[u8],
            signature: &[u8],
        ) -> bool {
            let mut data = signer.address.as_bytes().to_vec();
            data.extend_from_slice(signing_bytes);
            signature == bleep_connect_crypto::sha256(&data).as_slice()
        }
    }

    fn sign(msg: &mut ConnectMessage) {
        // canonical_bytes commits to the auth header (signer + algorithm),
        // so the header must be attached BEFORE computing the signing bytes;
        // the signature itself is excluded from the preimage.
        let signer = msg.sender.clone();
        msg.auth = Some(MessageAuth {
            signer: signer.clone(),
            algorithm: SignatureAlgorithm::SphincsPlusShake256f,
            signature: vec![],
        });
        let mut data = signer.address.as_bytes().to_vec();
        data.extend_from_slice(&msg.signing_bytes());
        msg.auth.as_mut().unwrap().signature = bleep_connect_crypto::sha256(&data).to_vec();
    }

    fn msg(nonce: u64) -> ConnectMessage {
        let mut m = ConnectMessage {
            protocol_version: bleep_connect_types::MESSAGE_PROTOCOL_VERSION,
            source_app: "app".into(),
            dest_app: "fulfill".into(),
            source_chain: ChainId::BLEEP,
            dest_chain: ChainId::Ethereum,
            source_tx_ref: format!("src-{nonce}"),
            sender: bleep_connect_types::UniversalAddress::new(ChainId::BLEEP, "bleep1s".into()),
            recipient: bleep_connect_types::UniversalAddress::ethereum(
                "0x00000000000000000000000000000000000000aa",
            ),
            payload: b"p".to_vec(),
            nonce,
            expires_at: 2_000_000_000,
            conditions: vec![],
            auth: None,
        };
        sign(&mut m);
        m
    }

    fn setup() -> (MessageEngine, AssetLedger, RelayerRegistry, SecurityMonitor) {
        let store: Arc<dyn ConnectStore> = Arc::new(InMemoryConnectStore::new());
        let messages = MessageEngine::new(store.clone(), Arc::new(TestAuth));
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
        let monitor = SecurityMonitor::new();
        let assets = AssetLedger::new(store.clone(), reg);
        let relayers = RelayerRegistry::new(store);
        (messages, assets, relayers, monitor)
    }

    #[test]
    fn dashboard_reflects_real_state_only() {
        let (messages, assets, relayers, monitor) = setup();
        let now = 1_700_000_000;
        let scan = BleepScan::new(&messages, &assets, &relayers, &monitor).with_runtime_flags(
            false,
            vec![ChainId::Ethereum],
            vec![ChainId::Ethereum],
        );
        let dash = scan.dashboard(now);
        assert_eq!(dash.total_messages, 0);
        assert_eq!(dash.total_assets, 0);
        assert_eq!(dash.active_relayers, 0);
        assert_eq!(dash.security_events_total, 0);
        assert_eq!(dash.supported_chains, vec!["Ethereum".to_string()]);

        // Real activity appears.
        // lgtm[rust/hard-coded-cryptographic-value]
        messages.submit(msg(1), now).unwrap();
        assets.record_lock("BLEEP", "i1", 100, now).unwrap();
        // A lock alone is in-transit escrow; solvency (escrow == outstanding
        // supply) holds only once the destination mint is recorded.
        assets.record_mint("BLEEP", "i1", 100, now).unwrap();
        relayers
            .register(
                "r1",
                "op",
                bleep_connect_types::UniversalAddress::new(ChainId::BLEEP, "bleep1r".into()),
                crate::relayers::DEFAULT_MIN_RELAYER_BOND,
                now,
            )
            .unwrap();
        let dash = scan.dashboard(now);
        assert_eq!(dash.total_messages, 1);
        assert_eq!(dash.messages_by_status["authenticated"], 1);
        assert_eq!(dash.total_assets, 1);
        assert_eq!(dash.solvent_assets, 1);
        assert_eq!(dash.active_relayers, 1);
    }

    #[test]
    fn message_pagination_is_cursor_stable() {
        let (messages, assets, relayers, monitor) = setup();
        let now = 1_700_000_000;
        for n in 1..=5u64 {
            messages.submit(msg(n), now).unwrap();
        }
        let scan = BleepScan::new(&messages, &assets, &relayers, &monitor);
        let p1 = scan.list_messages(None, 2, None).unwrap();
        assert_eq!(p1.items.len(), 2);
        let cursor = p1.next_cursor.clone().expect("more pages");
        let p2 = scan.list_messages(Some(&cursor), 2, None).unwrap();
        assert_eq!(p2.items.len(), 2);
        let cursor2 = p2.next_cursor.clone().expect("more pages");
        let p3 = scan.list_messages(Some(&cursor2), 2, None).unwrap();
        assert_eq!(p3.items.len(), 1);
        assert!(p3.next_cursor.is_none());
        // No overlap between pages.
        let all: Vec<&str> = p1
            .items
            .iter()
            .chain(p2.items.iter())
            .chain(p3.items.iter())
            .map(|v| v.message_id.as_str())
            .collect();
        let mut dedup = all.clone();
        dedup.sort();
        dedup.dedup();
        assert_eq!(all.len(), dedup.len());
    }

    #[test]
    fn security_events_are_recorded_and_paged() {
        let monitor = SecurityMonitor::new();
        monitor.record(
            SecurityEventKind::InvalidProofAttempt,
            10,
            "bad proof",
            None,
        );
        monitor.record(
            SecurityEventKind::ReplayAttempt,
            11,
            "replay",
            Some("abc".into()),
        );
        monitor.record(SecurityEventKind::EmergencyPause, 12, "paused", None);
        assert_eq!(monitor.events().len(), 3);
        assert_eq!(monitor.summary()["invalid_proof_attempt"], 1);
        assert_eq!(monitor.events_since(1).len(), 2);
    }

    #[test]
    fn get_message_roundtrip() {
        let (messages, assets, relayers, monitor) = setup();
        let now = 1_700_000_000;
        // lgtm[rust/hard-coded-cryptographic-value]
        let id = messages.submit(msg(9), now).unwrap();
        let scan = BleepScan::new(&messages, &assets, &relayers, &monitor);
        let view = scan.get_message(&hex::encode(id)).unwrap();
        assert_eq!(view.nonce, 9);
        assert_eq!(view.status, "authenticated");
        assert!(scan.get_message("abcd").is_err());
    }
}
