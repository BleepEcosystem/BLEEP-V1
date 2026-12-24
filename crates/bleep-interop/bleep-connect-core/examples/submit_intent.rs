//! Minimal Rust SDK flow (§14): build an orchestrator with an
//! in-memory store, submit an escrow-backed intent, read its status
//! and query the BleepScan dashboard.
//!
//! Run with: `cargo run --example submit_intent -p bleep-connect-core`
//!
//! NOTE: the escrow verifier below is a *fixture-specific test double*
//! (it recognises one hard-coded escrow proof). Production nodes must
//! supply a real `EscrowVerifier` that checks source-chain inclusion
//! against the verification engine (§5).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;

use bleep_connect_core::{
    BleepConnectConfig, BleepConnectOrchestrator, DefaultMessageAuthVerifier, EscrowVerifier,
    InMemoryConnectStore, VerifiedEscrow,
};
use bleep_connect_crypto::ClassicalKeyPair;
use bleep_connect_types::{AssetId, ChainId, InstantIntent, UniversalAddress};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Recognises exactly one escrow fixture (see module docs).
struct FixtureEscrowVerifier;

#[async_trait]
impl EscrowVerifier for FixtureEscrowVerifier {
    async fn verify_escrow(&self, intent: &InstantIntent) -> Result<VerifiedEscrow, String> {
        if intent.escrow_tx_hash != "0xescrow" || intent.escrow_proof != [0xA5, 0x5A] {
            return Err("unrecognized escrow fixture".into());
        }
        Ok(VerifiedEscrow {
            amount: intent.source_amount,
            recipient: intent.recipient.address.clone(),
        })
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = PathBuf::from(format!(
        "/tmp/bleep-connect-example-{}",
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
        Some(Arc::new(FixtureEscrowVerifier)),
        Arc::new(InMemoryConnectStore::new()),
        Arc::new(DefaultMessageAuthVerifier::new()),
    )
    .await?;

    let ts = now();
    let intent = InstantIntent {
        intent_id: [0u8; 32],
        created_at: ts,
        expires_at: ts + 300,
        source_chain: ChainId::BLEEP,
        dest_chain: ChainId::Ethereum,
        source_asset: AssetId::native(ChainId::BLEEP),
        dest_asset: AssetId::native(ChainId::Ethereum),
        source_amount: 1_000_000_000,
        min_dest_amount: 950_000_000,
        sender: UniversalAddress::new(ChainId::BLEEP, "bleep1sender".into()),
        recipient: UniversalAddress::ethereum(
            "0x00000000000000000000000000000000000000aa",
        ),
        max_solver_reward_bps: 50,
        slippage_tolerance_bps: 100,
        nonce: 1,
        signature: vec![1],
        escrow_tx_hash: "0xescrow".into(),
        escrow_proof: vec![0xA5, 0x5A],
    };

    let id = orc.submit_intent(intent).await?;
    println!("intent submitted: {}", hex::encode(id));
    println!("status: {:?}", orc.get_transfer_status(id));

    let scan = orc.blescan().await;
    let dashboard = scan.dashboard(now());
    println!(
        "blescan: {} message(s), {} asset position(s), {} solvent / {} insolvent",
        dashboard.total_messages,
        dashboard.total_assets,
        dashboard.solvent_assets,
        dashboard.insolvent_assets
    );
    let intents = scan.list_intents(None, 10);
    for view in &intents.items {
        println!(
            "  intent {} status={} asset={} amount={}",
            &view.intent_id[..12], view.status, view.asset_id, view.amount
        );
    }
    Ok(())
}
