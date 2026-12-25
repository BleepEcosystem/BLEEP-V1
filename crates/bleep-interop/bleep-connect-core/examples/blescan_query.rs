//! BleepScan + relayer-registry query flow (§13/§6): register a
//! relayer, then read explorer views derived from live state.
//!
//! Run with: `cargo run --example blescan_query -p bleep-connect-core`

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bleep_connect_core::relayers::DEFAULT_MIN_RELAYER_BOND;
use bleep_connect_core::BleepConnectOrchestrator;
use bleep_connect_core::{BleepConnectConfig, DefaultMessageAuthVerifier, InMemoryConnectStore};
use bleep_connect_crypto::ClassicalKeyPair;
use bleep_connect_types::{ChainId, UniversalAddress};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = PathBuf::from(format!(
        "/tmp/bleep-connect-blescan-example-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir)?;
    let config = BleepConnectConfig {
        data_directory: dir,
        commitment_chain_block_interval_secs: 999,
        ..BleepConnectConfig::default()
    };

    let orc = BleepConnectOrchestrator::new_with_store(
        config,
        ClassicalKeyPair::generate(),
        None,
        Arc::new(InMemoryConnectStore::new()),
        Arc::new(DefaultMessageAuthVerifier::new()),
    )
    .await?;

    // Register a bonded relayer (§6). Underbonded registrations fail.
    let profile = orc.relayers.register(
        "relayer-1",
        "example-operator",
        UniversalAddress::new(ChainId::BLEEP, "bleep1relayer".into()),
        DEFAULT_MIN_RELAYER_BOND,
        now(),
    )?;
    println!(
        "registered relayer: {} (bond {})",
        profile.relayer_id, profile.bond_amount
    );

    let scan = orc.blescan().await;
    let dashboard = scan.dashboard(now());
    println!(
        "dashboard: active_relayers={} verifiable_chains={:?} paused={}",
        dashboard.active_relayers, dashboard.verifiable_chains, dashboard.protocol_paused
    );
    for r in scan.list_relayers(now()) {
        println!(
            "  relayer {} status={} reputation_bps={} delivered={}",
            r.relayer_id, r.status, r.reputation_bps, r.delivered
        );
    }
    println!(
        "reconciliation reports: {}",
        scan.reconciliation_reports(now()).len()
    );
    println!(
        "security events: {}",
        scan.security_events(0, 10).items.len()
    );
    Ok(())
}
