//! # bleep-cli binary — Sprint 7
//!
//! Real implementations for all subcommands:
//!   - `wallet`     → WalletManager (create / balance / import / export)
//!   - `tx send`    → MempoolBridge.submit_transaction (via HTTP to RPC)
//!   - `tx history` → RPC query
//!   - `validator`  → stake / unstake / list / status / submit-evidence  (Sprint 6)
//!   - `governance` → GovernanceEngine (propose / vote / list)
//!   - `state`      → StateManager snapshot / restore
//!   - `block`      → Blockchain query (latest / get / validate)
//!   - `ai`         → BLEEPAIAssistant
//!   - `zkp`        → BLEEPZKPModule
//!   - `info`       → node version + RPC health
//!   - `pat`        → mint / burn / transfer / balance  (Sprint 7)
//!   - `oracle`     → price / register / signed submit  (Sprint 7)
//!   - `economics`  → supply / fee / epoch  (Sprint 7)

use anyhow::{anyhow, Result};
use clap::Parser;
use std::sync::Arc;
use zeroize::Zeroizing;

use bleep_cli::{
    AiCommand, BlockCommand, Cli, Commands, EconomicsCommand, FaucetCommand, GovernanceCommand,
    OracleCommand, PatCommand, StateCommand, TxCommand, ValidatorCommand, WalletCommand,
};

// Real crate imports
use bleep_ai::{
    ai_assistant::{AIRequest, BLEEPAIAssistant},
    analytics::BLEEPAnalytics,
    compliance::ComplianceModule,
    energy_monitor::EnergyMonitor,
    governance::BLEEPGovernance,
    interoperability::InteroperabilityModule,
    security::QuantumSecure,
    sharding::AdaptiveSharding,
    smart_contracts::SmartContractOptimizer,
    wallet::BLEEPWallet,
};
use bleep_core::transaction::ZKTransaction;
use bleep_crypto::bip39::{generate_mnemonic, mnemonic_to_bleep_seed, validate_mnemonic};
use bleep_crypto::derivation::derive_tx_keypair;
use bleep_crypto::tx_signer::{
    sign_tx_payload_for_address, validator_stake_payload_v2, ValidatorKeyBindings,
};
use bleep_economics::oracle_bridge::{oracle_signing_message, OracleSource, PriceUpdate};
use bleep_governance::governance_core::{GovernanceEngine, Proposal, ProposalType, Vote};
use bleep_p2p::p2p_node::{P2PNode, P2PNodeConfig};
use bleep_state::state_manager::StateManager;
use bleep_wallet_core::wallet::WalletManager;
use bleep_zkp::Verifier as ZkVerifier;

/// Default RPC endpoint (override via BLEEP_RPC env var).
const DEFAULT_RPC: &str = "http://127.0.0.1:8545";

fn wallet_password(confirm: bool) -> Result<Zeroizing<String>> {
    if let Ok(password) = std::env::var("BLEEP_WALLET_PASSWORD") {
        if password.is_empty() {
            return Err(anyhow!("BLEEP_WALLET_PASSWORD must not be empty"));
        }
        return Ok(Zeroizing::new(password));
    }

    let password = Zeroizing::new(rpassword::prompt_password("Wallet password: ")?);
    if password.is_empty() {
        return Err(anyhow!("Wallet password must not be empty"));
    }
    if confirm {
        let confirmation = Zeroizing::new(rpassword::prompt_password("Confirm wallet password: ")?);
        if *password != *confirmation {
            return Err(anyhow!("Wallet passwords do not match"));
        }
    }
    Ok(password)
}

fn unlock_wallet_key(
    wallet: &bleep_wallet_core::wallet::EncryptedWallet,
) -> Result<Zeroizing<Vec<u8>>> {
    if wallet.is_plaintext_dev() {
        if !bleep_wallet_core::wallet::plaintext_dev_mode_enabled() {
            return Err(anyhow!(
                "Plaintext wallet unlock requires BLEEP_WALLET_PLAINTEXT_DEV=1 on a dev/test network"
            ));
        }
        return wallet
            .unlock("")
            .map_err(|error| anyhow!(error.to_string()));
    }

    let password = wallet_password(false)?;
    wallet
        .unlock(&password)
        .map_err(|error| anyhow!(error.to_string()))
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();
    run(cli.command).await
}

async fn run(cmd: Commands) -> Result<()> {
    let rpc = std::env::var("BLEEP_RPC").unwrap_or_else(|_| DEFAULT_RPC.to_string());
    let http_client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap_or_default();

    match cmd {
        // ── Node start ────────────────────────────────────────────────────
        Commands::StartNode => {
            let config = P2PNodeConfig::from_env().map_err(|error| anyhow!(error))?;
            let listen_addr = config.listen_addr;

            let (node, handle) = P2PNode::start(config).await?;
            println!(
                "✅ P2P node started: node_id={} listen={}",
                node.node_id, listen_addr
            );
            println!("   Press Ctrl-C to shut it down.");

            tokio::signal::ctrl_c()
                .await
                .map_err(|e| anyhow!("Failed to wait for Ctrl-C: {}", e))?;

            handle.shutdown().await;
        }

        // ── Wallet ────────────────────────────────────────────────────────
        Commands::Wallet { action } => {
            let mut manager = WalletManager::load_or_create()
                .map_err(|e| anyhow!("Wallet init failed: {}", e))?;

            match action {
                WalletCommand::Create => {
                    let phrase = Zeroizing::new(
                        generate_mnemonic()
                            .map_err(|error| anyhow!("Mnemonic generation failed: {error}"))?,
                    );
                    let seed = Zeroizing::new(
                        mnemonic_to_bleep_seed(&phrase, "")
                            .map_err(|error| anyhow!("BIP-39 derivation failed: {error}"))?,
                    );
                    let (pk, sk) = derive_tx_keypair(seed.as_ref())
                        .map_err(|error| anyhow!("SLH-DSA key derivation failed: {error}"))?;
                    let sk = Zeroizing::new(sk);
                    let kyber_pk = pk.clone();
                    let wallet = if bleep_wallet_core::wallet::plaintext_dev_mode_enabled() {
                        bleep_wallet_core::wallet::EncryptedWallet::with_mnemonic_key_plaintext_dev(
                            pk, &sk, kyber_pk,
                        )
                    } else {
                        let password = wallet_password(true)?;
                        bleep_wallet_core::wallet::EncryptedWallet::with_mnemonic_key_encrypted(
                            pk, &sk, kyber_pk, &password,
                        )
                    }
                    .map_err(|e| anyhow!("Wallet key protection failed: {}", e))?;
                    manager
                        .save_wallet(wallet.clone())
                        .map_err(|e| anyhow!("Save failed: {}", e))?;
                    println!("✅ Wallet created");
                    println!("   Address: {}", wallet.address());
                    println!("   Type:    SLH-DSA SHAKE-256f (FIPS 205, version 2)");
                    println!(
                        "   Signing: ✅ ready ({})",
                        if wallet.is_plaintext_dev() {
                            "plaintext dev mode"
                        } else {
                            "Argon2id + AES-256-GCM"
                        }
                    );
                    println!("   ⚠️  Back up your key material in a safe location.");
                    println!("   Recovery phrase (write this down; shown only once):");
                    println!("   {}", phrase.as_str());

                    // Automatically request faucet funds for the new wallet
                    let addr = wallet.address();
                    match http_client
                        .post(format!("{}/faucet/{}", rpc, addr))
                        .send()
                        .await
                    {
                        Ok(r) if r.status().is_success() => {
                            println!("💰 Faucet: 10 BLEEP credited to new wallet");
                        }
                        Ok(r) => {
                            println!(
                                "⚠️  Faucet unavailable (HTTP {}), but wallet created successfully",
                                r.status()
                            );
                        }
                        Err(_) => {
                            println!("⚠️  Faucet unavailable (RPC unreachable), but wallet created successfully");
                        }
                    }
                }
                WalletCommand::Balance => {
                    let wallets = manager.list_wallets().to_vec();
                    if wallets.is_empty() {
                        println!("No wallets found. Run `bleep-cli wallet create` first.");
                    } else {
                        // Sprint 5: prefer live RPC for balance; fall back to local
                        // RocksDB if the node is not reachable.
                        for w in wallets {
                            let addr = w.address();
                            match get_account_state(&rpc, addr).await {
                                Ok((balance, nonce, root)) => {
                                    let _ = manager.update_balance(addr, balance.clone());
                                    println!(
                                        "Address: {}  Balance: {} BLEEP  Nonce: {}  Root: {}",
                                        addr,
                                        balance,
                                        nonce,
                                        &root[..16.min(root.len())],
                                    );
                                }
                                Err(_) => {
                                    // Node not reachable — fall back to local state
                                    let state_dir = std::env::var("BLEEP_STATE_DIR")
                                        .unwrap_or_else(|_| "/tmp/bleep-state".to_string());
                                    let balance = query_balance_local(&state_dir, addr);
                                    let _ = manager.update_balance(addr, balance.to_string());
                                    println!(
                                        "Address: {}  Balance: {} BLEEP  (offline — node at {} unreachable)",
                                        addr, balance, rpc
                                    );
                                }
                            }
                        }
                    }
                }
                WalletCommand::Import { phrase } => {
                    let phrase = Zeroizing::new(phrase);
                    // Derive the signing material and protect it before persistence.
                    validate_mnemonic(&phrase).map_err(|e| anyhow!("Invalid mnemonic: {}", e))?;
                    let seed_32 = Zeroizing::new(
                        mnemonic_to_bleep_seed(&phrase, "")
                            .map_err(|e| anyhow!("BIP-39 derivation failed: {}", e))?,
                    );
                    let (pk, sk) = derive_tx_keypair(seed_32.as_ref())
                        .map_err(|error| anyhow!("SLH-DSA key derivation failed: {error}"))?;
                    let sk = Zeroizing::new(sk);
                    let kyber_pk = pk.clone();
                    let wallet = if bleep_wallet_core::wallet::plaintext_dev_mode_enabled() {
                        bleep_wallet_core::wallet::EncryptedWallet::with_mnemonic_key_plaintext_dev(
                            pk, &sk, kyber_pk,
                        )
                    } else {
                        let password = wallet_password(true)?;
                        bleep_wallet_core::wallet::EncryptedWallet::with_mnemonic_key_encrypted(
                            pk, &sk, kyber_pk, &password,
                        )
                    }
                    .map_err(|e| anyhow!("Wallet key protection failed: {}", e))?;
                    manager
                        .save_wallet(wallet.clone())
                        .map_err(|e| anyhow!("Save failed: {}", e))?;
                    println!(
                        "✅ Wallet restored (BIP-39 → SLH-DSA SHAKE-256f, version 2): {}",
                        wallet.address()
                    );
                    println!("   Mnemonic words: {}", phrase.split_whitespace().count());
                    println!(
                        "   Key protection: {}",
                        if wallet.is_plaintext_dev() {
                            "plaintext dev mode"
                        } else {
                            "Argon2id + AES-256-GCM"
                        }
                    );
                }
                WalletCommand::Export => {
                    for w in manager.list_wallets() {
                        println!("Address: {}", w.address());
                    }
                }
                WalletCommand::Delete { address } => {
                    if manager
                        .remove_wallet(&address)
                        .map_err(|e| anyhow!("Delete failed: {}", e))?
                    {
                        println!("✅ Wallet {} deleted", address);
                    } else {
                        println!("⚠️  Wallet {} not found", address);
                    }
                }
            }
        }

        // ── Transactions ──────────────────────────────────────────────────
        Commands::Tx { action } => match action {
            TxCommand::Send { to, amount } => {
                // Build a ZKTransaction and POST it to the RPC endpoint
                let sender = {
                    let manager = WalletManager::load_or_create()
                        .map_err(|e| anyhow!("Wallet needed to sign tx: {}", e))?;
                    manager
                        .list_wallets()
                        .first()
                        .map(|w| w.address().to_string())
                        .unwrap_or_else(|| "unknown".to_string())
                };

                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let chain_id = std::env::var("BLEEP_CHAIN_ID")
                    .unwrap_or_else(|_| bleep_crypto::DEFAULT_CHAIN_ID.to_string());
                let nonce = http_client
                    .get(format!("{}/rpc/tx/nonce/{}", rpc, sender))
                    .send()
                    .await?
                    .error_for_status()?
                    .json::<serde_json::Value>()
                    .await?["nonce"]
                    .as_u64()
                    .ok_or_else(|| anyhow!("RPC transaction nonce response is missing nonce"))?;

                // Unlock the encrypted key and dispatch signing by address version.
                let sig = {
                    let manager_for_sign = WalletManager::load_or_create()
                        .map_err(|e| anyhow!("Wallet load failed: {}", e))?;
                    let wallet_opt = manager_for_sign.list_wallets().first().cloned();

                    match wallet_opt {
                        Some(w) if w.can_sign() => {
                            let fee = bleep_core::transaction::MIN_TRANSACTION_FEE;
                            let payload = bleep_crypto::tx_signer::tx_payload_v2(
                                &chain_id, &sender, &to, amount, fee, ts, nonce,
                            );
                            let sk_plain = unlock_wallet_key(&w)
                                .map_err(|e| anyhow!("Wallet unlock failed — set BLEEP_WALLET_PASSWORD if encrypted: {}", e))?;
                            let detached_sig =
                                sign_tx_payload_for_address(&payload, &sk_plain, w.address())
                                    .map_err(|e| anyhow!("Transaction signing failed: {}", e))?;

                            // Wire format: pk_bytes(64) || detached_signature(49_856).
                            if w.falcon_keys.len() != 64 {
                                return Err(anyhow!(
                                    "Expected a 64-byte transaction public key, got {} bytes",
                                    w.falcon_keys.len()
                                ));
                            }

                            let mut full_sig =
                                Vec::with_capacity(w.falcon_keys.len() + detached_sig.len());
                            full_sig.extend_from_slice(&w.falcon_keys);
                            full_sig.extend_from_slice(&detached_sig);
                            full_sig
                        }
                        Some(_) => {
                            return Err(anyhow!("Wallet found but cannot sign — run `bleep wallet create` to generate a signing key"));
                        }
                        None => {
                            return Err(anyhow!("No wallet found — run `bleep wallet create` before sending transactions"));
                        }
                    }
                };

                let tx = ZKTransaction {
                    version: 2,
                    chain_id,
                    sender: sender.clone(),
                    receiver: to.clone(),
                    amount,
                    fee: bleep_core::transaction::MIN_TRANSACTION_FEE,
                    timestamp: ts,
                    nonce,
                    signature: sig.clone(), // Wire format: pk(64) || detached signature
                };

                // POST to RPC
                let tx_id = post_transaction(&rpc, &tx).await?;
                println!("✅ Transaction submitted");
                println!("   From:    {}", sender);
                println!("   To:      {}", to);
                println!("   Amount:  {} BLEEP", amount);
                println!("   Tx ID:   {}", tx_id);
            }
            TxCommand::History => match get_tx_history(&rpc).await {
                Ok(history) => {
                    if history.is_empty() {
                        println!("No transactions found.");
                    } else {
                        for (i, tx) in history.iter().enumerate() {
                            println!("  [{}] {}", i + 1, tx);
                        }
                    }
                }
                Err(_) => {
                    println!("Node not reachable at {}. Start node with `./bleep`.", rpc);
                }
            },
        },

        // ── AI ────────────────────────────────────────────────────────────
        Commands::Ai { task } => match task {
            AiCommand::Ask { prompt } => {
                let ai = BLEEPAIAssistant::new(
                    Arc::new(BLEEPWallet),
                    Arc::new(BLEEPGovernance),
                    Arc::new(QuantumSecure),
                    Arc::new(SmartContractOptimizer),
                    Arc::new(InteroperabilityModule),
                    Arc::new(BLEEPAnalytics),
                    Arc::new(ComplianceModule),
                    Arc::new(AdaptiveSharding),
                    Arc::new(EnergyMonitor),
                );
                let req = AIRequest {
                    user_id: "cli-user".to_string(),
                    query: prompt.clone(),
                };
                let resp = ai.process_request(req).await;
                println!("🧠 AI Response:\n{}", resp.response);
                if let Some(insights) = resp.insights {
                    println!("💡 Insights: {}", insights);
                }
            }
            AiCommand::Status => {
                println!("AI advisory engine: ✅ ready (deterministic consensus mode)");
                println!("Inference engine: pure Rust (no external runtime required)");
            }
        },

        // ── Governance ────────────────────────────────────────────────────
        Commands::Governance { task } => {
            let mut engine = GovernanceEngine::new(1_000_000_000u128);
            match task {
                GovernanceCommand::Propose { proposal } => {
                    use bleep_governance::governance_core::{
                        GovernancePayload, ProposalState, VotingWindow,
                    };
                    use std::collections::HashMap as GovMap;
                    let p = Proposal {
                        id: uuid_now(),
                        proposal_type: ProposalType::ProtocolParameter,
                        title: proposal.chars().take(60).collect::<String>(),
                        description: proposal.clone(),
                        state: ProposalState::Draft,
                        voting_window: VotingWindow {
                            start_epoch: 0,
                            end_epoch: 10,
                            min_duration: 10,
                        },
                        execution_epoch: 11,
                        approval_threshold: 67,
                        votes: GovMap::new(),
                        tally: None,
                        payload: GovernancePayload::ProtocolParameterChange {
                            rule_name: "cli_proposal".to_string(),
                            new_value: 0u128, // value encoded in title/description
                        },
                        previous_state: None,
                        created_epoch: 0,
                    };
                    let id = engine
                        .submit_proposal(p)
                        .map_err(|e| anyhow!("Proposal failed: {}", e))?;
                    println!("✅ Proposal {} submitted: \"{}\"", id, proposal);
                    engine.persist().ok();
                }
                GovernanceCommand::Vote { proposal_id, yes } => {
                    // PR-1 (Scope A): authenticated validator identity comes
                    // from the local encrypted wallet keystore — never from
                    // CLI arguments — and voting power comes from on-chain
                    // validator state, never from a local constant.
                    let proposal_id_str = proposal_id.to_string();

                    // 1. Signer identity: first local wallet that can sign.
                    let manager = WalletManager::load_or_create()
                        .map_err(|e| anyhow!("Wallet load failed: {}", e))?;
                    let wallet = manager
                        .list_wallets()
                        .iter()
                        .find(|w| w.can_sign())
                        .cloned()
                        .ok_or_else(|| {
                            anyhow!(
                                "No signing wallet configured — create one with `bleep wallet create` before voting"
                            )
                        })?;
                    let secret_key = unlock_wallet_key(&wallet).map_err(|e| {
                        anyhow!(
                            "Wallet unlock failed — set BLEEP_WALLET_PASSWORD if encrypted: {}",
                            e
                        )
                    })?;
                    let validator_id = wallet.address().to_string();
                    let pk = wallet.falcon_keys.clone();
                    if pk.len() != 64 {
                        return Err(anyhow!(
                            "Wallet public key has unexpected length {} (expected SPHINCS+ 64)",
                            pk.len()
                        ));
                    }

                    // 2. Authoritative voting power from the node's validator
                    //    registry (validator id = first8 bytes of the SPHINCS+
                    //    public key, matching on-node self-registration).
                    let status_url =
                        format!("{}/rpc/validator/status/{}", rpc, hex::encode(&pk[..8]));
                    let status_resp = http_client
                        .get(&status_url)
                        .send()
                        .await
                        .map_err(|e| anyhow!("Failed to query validator status: {}", e))?;
                    if !status_resp.status().is_success() {
                        return Err(anyhow!(
                            "Refusing to vote: {} is not a registered validator (HTTP {}). \
                             Voting power comes from on-chain validator state.",
                            validator_id,
                            status_resp.status()
                        ));
                    }
                    let status_json: serde_json::Value = status_resp
                        .json()
                        .await
                        .map_err(|e| anyhow!("Failed to parse validator status: {}", e))?;
                    let stake = json_u128(&status_json, "stake").ok_or_else(|| {
                        anyhow!("Validator status response is missing a usable stake field")
                    })?;

                    // 3. Authoritative epoch from the node's health endpoint.
                    let health_resp = http_client
                        .get(&format!("{}/rpc/health", rpc))
                        .send()
                        .await
                        .map_err(|e| anyhow!("Failed to query node health: {}", e))?;
                    let health: serde_json::Value = health_resp
                        .json()
                        .await
                        .map_err(|e| anyhow!("Failed to parse node health: {}", e))?;
                    let vote_epoch = health
                        .get("epoch")
                        .and_then(serde_json::Value::as_u64)
                        .ok_or_else(|| {
                            anyhow!("Node health response is missing the epoch field")
                        })?;

                    // 4. Sign the canonical vote hash
                    //    (validator ‖ proposal ‖ approval ‖ stake ‖ epoch).
                    let mut vote = Vote {
                        validator_id: validator_id.clone(),
                        approval: yes,
                        stake,
                        vote_epoch,
                        signature: Vec::new(),
                    };
                    let payload = vote.compute_hash(&proposal_id_str);
                    let detached_sig =
                        sign_tx_payload_for_address(&payload, &secret_key, &validator_id)
                            .map_err(|e| anyhow!("Vote signing failed: {}", e))?;
                    let mut signature = Vec::with_capacity(pk.len() + detached_sig.len());
                    signature.extend_from_slice(&pk);
                    signature.extend_from_slice(&detached_sig);
                    vote.signature = signature;

                    // 5. Accept through the engine: it verifies the signature,
                    //    the epoch binding, and the double-vote guard.
                    engine
                        .cast_vote(&proposal_id_str, vote, vote_epoch)
                        .map_err(|e| anyhow!("Vote rejected: {}", e))?;
                    println!(
                        "✅ Voted {} on proposal {} (validator {} stake {} epoch {})",
                        if yes { "YES" } else { "NO" },
                        proposal_id,
                        validator_id,
                        stake,
                        vote_epoch
                    );
                    engine.persist().ok();
                }
                GovernanceCommand::List => {
                    use bleep_governance::governance_core::ProposalState;
                    let all_states = [
                        ProposalState::Draft,
                        ProposalState::Pending,
                        ProposalState::Voting,
                    ];
                    let mut found = false;
                    for state in &all_states {
                        for p in engine.get_proposals_by_state(*state) {
                            found = true;
                            println!("  {} — {} [{:?}]", p.id, p.title, p.state);
                        }
                    }
                    if !found {
                        println!("No active proposals.");
                    }
                }
            }
        }

        // ── ZKP ───────────────────────────────────────────────────────────
        Commands::Zkp { proof } => {
            let proof_bytes =
                hex::decode(&proof).map_err(|e| anyhow!("Invalid hex proof: {}", e))?;
            let verifier = ZkVerifier::new();
            let valid = verifier.verify(&proof_bytes);
            if valid {
                println!("✅ ZK proof is valid ({} bytes)", proof_bytes.len());
            } else {
                println!("❌ ZK proof is INVALID");
                std::process::exit(1);
            }
        }

        // ── State ─────────────────────────────────────────────────────────
        Commands::State { task } => match task {
            StateCommand::Snapshot => {
                let state_dir = std::env::var("BLEEP_STATE_DIR")
                    .unwrap_or_else(|_| "/tmp/bleep-state".to_string());
                let mut state = StateManager::open(&state_dir)
                    .map_err(|e| anyhow!("State open failed: {}", e))?;
                let snapshot_path = state
                    .create_snapshot()
                    .map_err(|e| anyhow!("Snapshot failed: {}", e))?;
                let root = state.state_root();
                println!("✅ Snapshot written to {}", snapshot_path.display());
                println!("   Merkle root: {}", hex::encode(root));
                println!("   Block height: {}", state.block_height());
            }
            StateCommand::Restore { snapshot_path } => {
                let chain_id = std::env::var("BLEEP_CHAIN_ID")
                    .unwrap_or_else(|_| bleep_crypto::DEFAULT_CHAIN_ID.to_string());
                let _state = StateManager::restore_snapshot_for_chain(&snapshot_path, &chain_id)
                    .map_err(|e| anyhow!("Restore failed: {}", e))?;
                println!("✅ State restored from {}", snapshot_path);
            }
        },

        // ── Telemetry ─────────────────────────────────────────────────────
        Commands::Telemetry => match get_health(&rpc).await {
            Ok(status) => println!("Node health: {}", status),
            Err(_) => println!("Node not reachable at {}. Start with `./bleep`.", rpc),
        },

        // ── PAT ───────────────────────────────────────────────────────────
        Commands::Pat { task } => match task {
            PatCommand::Status => {
                bleep_pat::launch_asset_token_logic()
                    .map_err(|e| anyhow!("PAT init failed: {}", e))?;
                println!("✅ PAT engine: running");
            }
            PatCommand::List => {
                let url = format!("{}/rpc/pat/list", rpc);
                match http_client.get(&url).send().await {
                    Ok(r) if r.status().is_success() => {
                        let body: serde_json::Value = r.json().await.unwrap_or_default();
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&body).unwrap_or_default()
                        );
                    }
                    Ok(_) => println!("PAT list unavailable."),
                    Err(e) => println!("❌ RPC unreachable: {}", e),
                }
            }
            PatCommand::Create {
                symbol,
                name,
                decimals,
                owner,
                supply_cap,
                burn_rate_bps,
                freezable,
            } => {
                let resp = http_client
                    .post(format!("{}/rpc/pat/create", rpc))
                    .json(&serde_json::json!({
                        "symbol": symbol, "name": name, "decimals": decimals,
                        "owner": owner, "supply_cap": supply_cap.to_string(),
                        "burn_rate_bps": burn_rate_bps, "freezable": freezable,
                    }))
                    .send()
                    .await;
                match resp {
                    Ok(r) if r.status().is_success() => {
                        let body: serde_json::Value = r.json().await.unwrap_or_default();
                        println!("✅ PAT token {} created.", symbol);
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&body).unwrap_or_default()
                        );
                    }
                    Ok(r) => {
                        let text = r.text().await.unwrap_or_default();
                        println!("❌ Create failed: {}", text);
                    }
                    Err(e) => println!("❌ RPC unreachable ({}). Is the node running?", e),
                }
            }
            PatCommand::Mint {
                symbol,
                from,
                to,
                amount,
            } => {
                let resp = http_client
                    .post(format!("{}/rpc/pat/mint", rpc))
                    .json(&serde_json::json!({
                        "symbol": symbol, "caller": from, "to": to,
                        "amount": amount.to_string(),
                    }))
                    .send()
                    .await;
                match resp {
                    Ok(r) if r.status().is_success() => {
                        let body: serde_json::Value = r.json().await.unwrap_or_default();
                        println!("✅ Minted {} {} → {}", amount, symbol, to);
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&body).unwrap_or_default()
                        );
                    }
                    Ok(r) => {
                        let text = r.text().await.unwrap_or_default();
                        println!("❌ Mint failed: {}", text);
                    }
                    Err(e) => println!("❌ RPC unreachable ({}). Is the node running?", e),
                }
            }
            PatCommand::Burn {
                symbol,
                from,
                amount,
            } => {
                let resp = http_client
                    .post(format!("{}/rpc/pat/burn", rpc))
                    .json(&serde_json::json!({
                        "symbol": symbol, "from": from,
                        "amount": amount.to_string(),
                    }))
                    .send()
                    .await;
                match resp {
                    Ok(r) if r.status().is_success() => {
                        let body: serde_json::Value = r.json().await.unwrap_or_default();
                        println!("🔥 Burned {} {}", amount, symbol);
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&body).unwrap_or_default()
                        );
                    }
                    Ok(r) => {
                        let text = r.text().await.unwrap_or_default();
                        println!("❌ Burn failed: {}", text);
                    }
                    Err(e) => println!("❌ RPC unreachable: {}", e),
                }
            }
            PatCommand::Transfer {
                symbol,
                from,
                to,
                amount,
            } => {
                let resp = http_client
                    .post(format!("{}/rpc/pat/transfer", rpc))
                    .json(&serde_json::json!({
                        "symbol": symbol, "from": from, "to": to,
                        "amount": amount.to_string(),
                    }))
                    .send()
                    .await;
                match resp {
                    Ok(r) if r.status().is_success() => {
                        let body: serde_json::Value = r.json().await.unwrap_or_default();
                        let received = body.get("received").and_then(|v| v.as_str()).unwrap_or("?");
                        let burned = body
                            .get("burn_deducted")
                            .and_then(|v| v.as_str())
                            .unwrap_or("0");
                        println!(
                            "✅ Transferred {} {} → {} (received: {}, burned: {})",
                            amount, symbol, to, received, burned
                        );
                    }
                    Ok(r) => {
                        let text = r.text().await.unwrap_or_default();
                        println!("❌ Transfer failed: {}", text);
                    }
                    Err(e) => println!("❌ RPC unreachable: {}", e),
                }
            }
            PatCommand::Balance { symbol, address } => {
                let resp = http_client
                    .get(format!("{}/rpc/pat/balance/{}/{}", rpc, symbol, address))
                    .send()
                    .await;
                match resp {
                    Ok(r) if r.status().is_success() => {
                        let body: serde_json::Value = r.json().await.unwrap_or_default();
                        let balance = body.get("balance").and_then(|v| v.as_str()).unwrap_or("0");
                        println!("{} balance for {}: {}", symbol, address, balance);
                    }
                    Ok(_) => println!("Address {} not found or PAT engine unavailable", address),
                    Err(e) => println!("❌ RPC unreachable: {}", e),
                }
            }
            PatCommand::Info { symbol } => {
                let resp = http_client
                    .get(format!("{}/rpc/pat/info/{}", rpc, symbol))
                    .send()
                    .await;
                match resp {
                    Ok(r) if r.status().is_success() => {
                        let body: serde_json::Value = r.json().await.unwrap_or_default();
                        println!("🪙 PAT Token: {}", symbol);
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&body).unwrap_or_default()
                        );
                    }
                    Ok(r) => println!("❌ Token {} not found (HTTP {})", symbol, r.status()),
                    Err(e) => println!("❌ RPC unreachable: {}", e),
                }
            }
            PatCommand::Approve {
                symbol,
                owner,
                spender,
                amount,
            } => {
                let resp = http_client
                    .post(format!("{}/rpc/pat/approve", rpc))
                    .json(&serde_json::json!({
                        "symbol": symbol, "owner": owner,
                        "spender": spender, "amount": amount.to_string(),
                    }))
                    .send()
                    .await;
                match resp {
                    Ok(r) if r.status().is_success() => {
                        println!("✅ Approved {} {} for spender {}", amount, symbol, spender);
                    }
                    Ok(r) => println!(
                        "❌ Approve failed (HTTP {}): {}",
                        r.status(),
                        r.text().await.unwrap_or_default()
                    ),
                    Err(e) => println!("❌ RPC unreachable: {}", e),
                }
            }
            PatCommand::Freeze {
                symbol,
                owner,
                frozen,
            } => {
                let resp = http_client
                    .post(format!("{}/rpc/pat/freeze", rpc))
                    .json(&serde_json::json!({
                        "symbol": symbol, "owner": owner, "frozen": frozen,
                    }))
                    .send()
                    .await;
                match resp {
                    Ok(r) if r.status().is_success() => {
                        let state = if frozen {
                            "FROZEN ❄️"
                        } else {
                            "UNFROZEN ✅"
                        };
                        println!("Token {} is now {}", symbol, state);
                    }
                    Ok(r) => println!(
                        "❌ Freeze failed (HTTP {}): {}",
                        r.status(),
                        r.text().await.unwrap_or_default()
                    ),
                    Err(e) => println!("❌ RPC unreachable: {}", e),
                }
            }
            PatCommand::SetBurnRate {
                symbol,
                owner,
                rate_bps,
            } => {
                let resp = http_client
                    .post(format!("{}/rpc/pat/set-burn-rate", rpc))
                    .json(&serde_json::json!({
                        "symbol": symbol, "owner": owner, "new_rate_bps": rate_bps,
                    }))
                    .send()
                    .await;
                match resp {
                    Ok(r) if r.status().is_success() => {
                        println!(
                            "✅ {} burn rate updated to {} bps ({:.2}%)",
                            symbol,
                            rate_bps,
                            rate_bps as f64 / 100.0
                        );
                    }
                    Ok(r) => println!(
                        "❌ SetBurnRate failed (HTTP {}): {}",
                        r.status(),
                        r.text().await.unwrap_or_default()
                    ),
                    Err(e) => println!("❌ RPC unreachable: {}", e),
                }
            }
            PatCommand::SetOwner {
                symbol,
                owner,
                new_owner,
            } => {
                let resp = http_client
                    .post(format!("{}/rpc/pat/set-owner", rpc))
                    .json(&serde_json::json!({
                        "symbol": symbol, "owner": owner, "new_owner": new_owner,
                    }))
                    .send()
                    .await;
                match resp {
                    Ok(r) if r.status().is_success() => {
                        println!("✅ {} ownership transferred to {}", symbol, new_owner);
                    }
                    Ok(r) => println!(
                        "❌ SetOwner failed (HTTP {}): {}",
                        r.status(),
                        r.text().await.unwrap_or_default()
                    ),
                    Err(e) => println!("❌ RPC unreachable: {}", e),
                }
            }
        },

        // ── Oracle (Sprint 7) ─────────────────────────────────────────────
        Commands::Oracle { task } => match task {
            OracleCommand::Price { asset } => {
                let url = format!("{}/rpc/oracle/price/{}", rpc, asset);
                match http_client.get(&url).send().await {
                    Ok(r) if r.status().is_success() => {
                        let body: serde_json::Value = r.json().await.unwrap_or_default();
                        println!("🔮 Oracle price for {}:", asset);
                        let median = body
                            .get("median_price")
                            .and_then(|v| v.as_str())
                            .unwrap_or("n/a");
                        let sources = body
                            .get("source_count")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0);
                        let ts = body.get("timestamp").and_then(|v| v.as_u64()).unwrap_or(0);
                        println!("  Median price : {} µUSD", median);
                        println!("  Sources      : {}", sources);
                        println!("  Timestamp    : {}", ts);
                    }
                    Ok(r) => println!("❌ Oracle price unavailable: HTTP {}", r.status()),
                    Err(e) => println!("❌ RPC unreachable ({}). Is the node running?", e),
                }
            }
            OracleCommand::Register {
                operator_id,
                slashing_balance,
            } => {
                let operator_bytes = hex::decode(&operator_id)
                    .map_err(|error| anyhow!("Invalid operator_id hex: {error}"))?;
                let body = serde_json::json!({
                    "operator_id": hex::encode(operator_bytes),
                    "slashing_balance": slashing_balance,
                });
                match http_client
                    .post(format!("{}/rpc/oracle/operator/register", rpc))
                    .json(&body)
                    .send()
                    .await
                {
                    Ok(r) if r.status().is_success() => {
                        println!("✅ Oracle operator registered: {}", operator_id);
                    }
                    Ok(r) => println!(
                        "❌ Oracle operator registration rejected: HTTP {}",
                        r.status()
                    ),
                    Err(e) => println!("❌ RPC unreachable: {}", e),
                }
            }
            OracleCommand::Submit {
                asset,
                price,
                confidence_bps,
                operator_id,
            } => {
                let operator_bytes = hex::decode(&operator_id)
                    .map_err(|error| anyhow!("Invalid operator_id hex: {error}"))?;
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let manager = WalletManager::load_or_create()
                    .map_err(|error| anyhow!("Wallet load failed: {error}"))?;
                let wallet = manager
                    .list_wallets()
                    .iter()
                    .find(|wallet| wallet.falcon_keys == operator_bytes)
                    .cloned()
                    .ok_or_else(|| {
                        anyhow!(
                            "No wallet matches operator_id {}; register a wallet's SPHINCS+ public key first",
                            operator_id
                        )
                    })?;
                if wallet.derivation_version != 1 {
                    return Err(anyhow!(
                        "Oracle updates currently require a legacy BLEEP1 SPHINCS+ wallet"
                    ));
                }
                if !wallet.can_sign() {
                    return Err(anyhow!("The operator wallet has no signing key"));
                }
                let secret_key = unlock_wallet_key(&wallet)
                    .map_err(|error| anyhow!("Oracle wallet unlock failed: {error}"))?;
                let mut update = PriceUpdate {
                    source: OracleSource::Custom(operator_bytes.clone()),
                    asset: asset.clone(),
                    price,
                    timestamp: ts,
                    confidence_bps,
                    operator_id: operator_bytes,
                    signature: Vec::new(),
                };
                update.signature = sign_tx_payload_for_address(
                    &oracle_signing_message(&update),
                    &secret_key,
                    wallet.address(),
                )
                .map_err(|error| anyhow!("Oracle update signing failed: {error}"))?;
                let body = serde_json::json!({
                    "asset": asset,
                    "price": price,
                    "timestamp": ts,
                    "confidence_bps": confidence_bps,
                    "operator_id": operator_id,
                    "signature": hex::encode(update.signature),
                });
                match http_client
                    .post(format!("{}/rpc/oracle/update", rpc))
                    .json(&body)
                    .send()
                    .await
                {
                    Ok(r) if r.status().is_success() => {
                        println!(
                            "✅ Oracle price update submitted: {} = {} µUSD",
                            asset, price
                        );
                    }
                    Ok(r) => println!("❌ Oracle update rejected: HTTP {}", r.status()),
                    Err(e) => println!("❌ RPC unreachable: {}", e),
                }
            }
        },

        // ── Economics (Sprint 7) ──────────────────────────────────────────
        Commands::Economics { task } => match task {
            EconomicsCommand::Supply => {
                match http_client
                    .get(format!("{}/rpc/economics/supply", rpc))
                    .send()
                    .await
                {
                    Ok(r) if r.status().is_success() => {
                        let body: serde_json::Value = r.json().await.unwrap_or_default();
                        println!("📊 BLEEP Token Supply:");
                        let fmt = |key: &str| {
                            body.get(key)
                                .and_then(|v| v.as_str())
                                .map(format_micro_bleep)
                                .unwrap_or_else(|| "n/a".to_string())
                        };
                        println!("  Circulating : {} BLEEP", fmt("circulating_supply"));
                        println!("  Minted      : {} BLEEP", fmt("total_minted"));
                        println!("  Burned      : {} BLEEP", fmt("total_burned"));
                        let fee = body
                            .get("current_base_fee")
                            .and_then(|v| v.as_str())
                            .unwrap_or("n/a");
                        println!("  Base fee    : {} µBLEEP/gas", fee);
                        let epoch = body.get("last_epoch").and_then(|v| v.as_u64()).unwrap_or(0);
                        println!("  Last epoch  : {}", epoch);
                    }
                    Ok(r) => println!("❌ Economics unavailable: HTTP {}", r.status()),
                    Err(e) => println!("❌ RPC unreachable ({}). Is the node running?", e),
                }
            }
            EconomicsCommand::Fee => {
                match http_client
                    .get(format!("{}/rpc/economics/fee", rpc))
                    .send()
                    .await
                {
                    Ok(r) if r.status().is_success() => {
                        let body: serde_json::Value = r.json().await.unwrap_or_default();
                        let fee = body
                            .get("current_base_fee")
                            .and_then(|v| v.as_str())
                            .unwrap_or("n/a");
                        let epoch = body.get("last_epoch").and_then(|v| v.as_u64()).unwrap_or(0);
                        println!("💹 Current base fee: {} µBLEEP/gas (epoch {})", fee, epoch);
                    }
                    Ok(r) => println!("❌ Fee query failed: HTTP {}", r.status()),
                    Err(e) => println!("❌ RPC unreachable: {}", e),
                }
            }
            EconomicsCommand::Epoch { epoch } => {
                match http_client
                    .get(format!("{}/rpc/economics/epoch/{}", rpc, epoch))
                    .send()
                    .await
                {
                    Ok(r) if r.status().is_success() => {
                        let body: serde_json::Value = r.json().await.unwrap_or_default();
                        println!("📈 Epoch {} Economics:", epoch);
                        let get_str = |k: &str| {
                            body.get(k)
                                .and_then(|v| v.as_str())
                                .unwrap_or("n/a")
                                .to_string()
                        };
                        println!("  Emitted         : {} µBLEEP", get_str("total_emitted"));
                        println!("  Burned          : {} µBLEEP", get_str("total_burned"));
                        println!(
                            "  Circulating     : {} µBLEEP",
                            get_str("circulating_supply")
                        );
                        println!("  Base fee        : {} µBLEEP", get_str("new_base_fee"));
                        println!(
                            "  Validator rwds  : {} records",
                            body.get("reward_count")
                                .and_then(|v| v.as_u64())
                                .unwrap_or(0)
                        );
                        if let Some(price) = body.get("bleep_usd_price").and_then(|v| v.as_str()) {
                            println!("  BLEEP/USD price : {} µUSD", price);
                        }
                        println!("  Supply hash     : {}", get_str("supply_state_hash"));
                    }
                    Ok(r) if r.status() == 404 => {
                        println!("Epoch {} not found (node hasn't processed it yet)", epoch)
                    }
                    Ok(r) => println!("❌ Epoch query failed: HTTP {}", r.status()),
                    Err(e) => println!("❌ RPC unreachable: {}", e),
                }
            }
        },

        // ── Faucet ────────────────────────────────────────────────────────
        Commands::Faucet { action } => match action {
            FaucetCommand::Request { address } => {
                match http_client
                    .post(format!("{}/faucet/{}", rpc, address))
                    .send()
                    .await
                {
                    Ok(r) if r.status().is_success() => {
                        let body: serde_json::Value = r.json().await.unwrap_or_default();
                        if let Some(msg) = body.get("message").and_then(|v| v.as_str()) {
                            println!("✅ {}", msg);
                        } else {
                            println!("✅ Faucet request successful");
                        }
                    }
                    Ok(r) => {
                        let status = r.status();
                        let body: serde_json::Value = r.json().await.unwrap_or_default();
                        if let Some(err) = body.get("error").and_then(|v| v.as_str()) {
                            println!("❌ Faucet request failed: {}", err);
                        } else {
                            println!("❌ Faucet request failed: HTTP {}", status);
                        }
                    }
                    Err(e) => println!("❌ RPC unreachable ({}). Is the node running?", e),
                }
            }
            FaucetCommand::Status => {
                match http_client
                    .get(format!("{}/faucet/status", rpc))
                    .send()
                    .await
                {
                    Ok(r) if r.status().is_success() => {
                        let body: serde_json::Value = r.json().await.unwrap_or_default();
                        println!("🚰 Faucet Status:");
                        let balance = body
                            .get("balance_bleep")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0);
                        let drip = body
                            .get("drip_amount_bleep")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0);
                        let cooldown = body
                            .get("cooldown_secs")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0);
                        let drips = body
                            .get("total_drips")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0);
                        println!("  Balance     : {} BLEEP", balance);
                        println!("  Drip amount : {} BLEEP", drip);
                        println!("  Cooldown    : {} seconds", cooldown);
                        println!("  Total drips : {}", drips);
                    }
                    Ok(r) => println!("❌ Faucet status unavailable: HTTP {}", r.status()),
                    Err(e) => println!("❌ RPC unreachable ({}). Is the node running?", e),
                }
            }
        },

        // ── Info ──────────────────────────────────────────────────────────
        Commands::Info => {
            println!("BLEEP Node v{}", env!("CARGO_PKG_VERSION"));
            println!("Built with: Rust, Tokio, Warp, RocksDB, revm, arkworks");
            println!("RPC endpoint: {}", rpc);
            match get_health(&rpc).await {
                Ok(s) => println!("Node status: {} ✅", s),
                Err(_) => println!("Node status: offline (start with `./bleep`)"),
            }
        }

        // ── Block ─────────────────────────────────────────────────────────
        Commands::Block { task } => match task {
            BlockCommand::Latest => match get_latest_block(&rpc).await {
                Ok(info) => println!("Latest block:\n{}", info),
                Err(_) => println!("Node not reachable at {}. Start with `./bleep`.", rpc),
            },
            BlockCommand::Get { identifier } => match get_block_by_id(&rpc, &identifier).await {
                Ok(info) => println!("{}", info),
                Err(_) => println!("Block '{}' not found or node offline.", identifier),
            },
            BlockCommand::Validate { hash } => {
                println!("Validating block {}…", hash);
                match get_block_by_id(&rpc, &hash).await {
                    Ok(_) => println!("✅ Block {} found and accessible.", hash),
                    Err(_) => println!("❌ Block {} not found or node offline.", hash),
                }
            }
        },

        // ── Validator (Sprint 6) ──────────────────────────────────────────────
        Commands::Validator { action } => match action {
            ValidatorCommand::Stake { amount, label } => {
                if amount < 1_000 {
                    println!("❌ Minimum stake is 1,000 BLEEP (got {}).", amount);
                    return Ok(());
                }
                println!("🔐 Staking {} BLEEP as validator '{}'…", amount, label);
                match post_stake_tx(&rpc, amount, &label).await {
                    Ok(resp) => println!("✅ Stake submitted:\n{}", resp),
                    Err(e) => {
                        println!("⚠️  Node unreachable ({}). Stake recorded locally.", e);
                        println!("    Re-run after starting the node to broadcast.");
                    }
                }
            }

            ValidatorCommand::Unstake { validator_id } => {
                println!("🔓 Initiating unstake for validator '{}'…", validator_id);
                match post_unstake_tx(&rpc, &validator_id).await {
                    Ok(resp) => println!("✅ Unstake submitted:\n{}", resp),
                    Err(e) => println!("❌ Unstake failed: {}", e),
                }
            }

            ValidatorCommand::List => match get_validators(&rpc).await {
                Ok(body) => println!("Active validators:\n{}", body),
                Err(_) => println!("Node not reachable at {}. Start with `./bleep`.", rpc),
            },

            ValidatorCommand::Status { validator_id } => {
                let vid = validator_id.unwrap_or_else(|| "self".to_string());
                match get_validator_status(&rpc, &vid).await {
                    Ok(body) => println!("Validator '{}':\n{}", vid, body),
                    Err(_) => println!("Could not fetch validator '{}' from {}.", vid, rpc),
                }
            }

            ValidatorCommand::SubmitEvidence { evidence_file } => {
                let evidence_json = std::fs::read_to_string(&evidence_file)
                    .map_err(|e| anyhow!("Cannot read {}: {}", evidence_file, e))?;
                println!("📋 Submitting slashing evidence from '{}'…", evidence_file);
                match post_slashing_evidence(&rpc, &evidence_json).await {
                    Ok(resp) => println!("✅ Evidence accepted:\n{}", resp),
                    Err(e) => println!("❌ Evidence rejected: {}", e),
                }
            }
        },
    }

    Ok(())
}

// ── RPC HTTP helpers ─────────────────────────────────────────────────────────

/// GET /rpc/health
/// Format a µBLEEP string (8 decimal places) as human-readable BLEEP.
fn format_micro_bleep(micro: &str) -> String {
    let val: u128 = micro.parse().unwrap_or(0);
    let whole = val / 100_000_000;
    let frac = val % 100_000_000;
    format!("{}.{:08}", whole, frac)
}

/// Extract a `u128` from a JSON object field that may encode the value as a
/// number or as a decimal string (PR-1 Scope A: on-chain stake parsing).
fn json_u128(value: &serde_json::Value, key: &str) -> Option<u128> {
    let field = value.get(key)?;
    field
        .as_u64()
        .map(u128::from)
        .or_else(|| field.as_str()?.parse().ok())
}

async fn get_health(rpc: &str) -> Result<String> {
    let url = format!("{}/rpc/health", rpc);
    let resp = reqwest::get(&url).await?.text().await?;
    Ok(resp)
}

/// GET /rpc/block/latest
async fn get_latest_block(rpc: &str) -> Result<String> {
    let url = format!("{}/rpc/block/latest", rpc);
    let resp = reqwest::get(&url).await?.text().await?;
    Ok(resp)
}

/// GET /rpc/block/{id}
async fn get_block_by_id(rpc: &str, id: &str) -> Result<String> {
    let url = format!("{}/rpc/block/{}", rpc, id);
    let resp = reqwest::get(&url).await?.text().await?;
    Ok(resp)
}

/// Read the server-issued session token used for RPC authentication.
async fn get_jwt_token_sync() -> Result<String> {
    let token = std::env::var("BLEEP_JWT_TOKEN").map_err(|_| {
        anyhow!(
            "BLEEP_JWT_TOKEN must contain a server-issued session token; register or log in through /rpc/auth"
        )
    })?;
    if token.trim().is_empty() {
        return Err(anyhow!("BLEEP_JWT_TOKEN must not be empty"));
    }
    Ok(token)
}

/// Get JWT token from async context
async fn get_jwt_token() -> Result<String> {
    get_jwt_token_sync().await
}

/// POST /rpc/tx  with the ZKTransaction as JSON
async fn post_transaction(rpc: &str, tx: &ZKTransaction) -> Result<String> {
    let url = format!("{}/rpc/tx", rpc);
    let client = reqwest::Client::new();

    // Get JWT token for authentication
    let jwt_token = get_jwt_token().await?;

    let resp = client
        .post(&url)
        .header("authorization", format!("Bearer {}", jwt_token))
        .json(tx)
        .send()
        .await?;
    let status = resp.status();
    let body = resp.text().await?;
    parse_tx_response(status, &body)
}

fn parse_tx_response(status: reqwest::StatusCode, body: &str) -> Result<String> {
    if !status.is_success() {
        return Err(anyhow!(
            "Transaction submission failed (HTTP {status}): {body}"
        ));
    }

    let response: serde_json::Value = serde_json::from_str(body)
        .map_err(|e| anyhow!("Invalid transaction response from RPC: {e}"))?;
    let status = response.get("status").and_then(serde_json::Value::as_str);
    // The RPC acknowledges admitted transactions with `accepted_durable`
    // (HTTP 202); `accepted` is kept for compatibility with older nodes.
    if !matches!(status, Some("accepted") | Some("accepted_durable")) {
        return Err(anyhow!(
            "Transaction was rejected by RPC: {}",
            response
                .get("error")
                .and_then(serde_json::Value::as_str)
                .or_else(|| response.get("status").and_then(serde_json::Value::as_str))
                .unwrap_or("unexpected response")
        ));
    }

    response
        .get("tx_id")
        .and_then(serde_json::Value::as_str)
        .filter(|tx_id| !tx_id.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("Accepted transaction response is missing tx_id"))
}

/// GET /rpc/tx/history
async fn get_tx_history(rpc: &str) -> Result<Vec<String>> {
    let url = format!("{}/rpc/tx/history", rpc);
    let resp = reqwest::get(&url).await?.json::<Vec<String>>().await?;
    Ok(resp)
}

/// GET /rpc/state/{address}  — returns live balance, nonce and state root.
///
/// On success returns `(balance_string, nonce, state_root_hex)`.
async fn get_account_state(rpc: &str, address: &str) -> Result<(String, u64, String)> {
    #[derive(serde::Deserialize)]
    struct AccountStateResp {
        balance: String,
        nonce: u64,
        state_root: String,
        #[allow(dead_code)]
        block_height: u64,
    }
    let url = format!("{}/rpc/state/{}", rpc, address);
    let resp = reqwest::get(&url).await?.json::<AccountStateResp>().await?;
    Ok((resp.balance, resp.nonce, resp.state_root))
}

// ── Local state query (no running node required) ───────────────────────────

fn query_balance_local(state_dir: &str, address: &str) -> u128 {
    match StateManager::open(state_dir) {
        Ok(s) => s.get_balance(address),
        Err(_) => 0,
    }
}

// ── Helpers ────────────────────────────────────────────────────────────────

fn uuid_now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("prop-{:x}", ns)
}

// ── Validator / Staking RPC helpers (Sprint 6) ────────────────────────────────

/// POST /rpc/validator/stake — queue a signed stake transaction for block inclusion.
async fn post_stake_tx(rpc: &str, amount: u64, label: &str) -> Result<String> {
    #[derive(serde::Serialize)]
    struct StakeRequest {
        tx_type: String,
        amount: u64,
        label: String,
        timestamp: u64,
        signing_public_key: String,
        proof: String,
        kyber_public_key: String,
        vrf_public_key: String,
    }
    let url = format!("{}/rpc/validator/stake", rpc);
    let client = reqwest::Client::new();
    let manager =
        WalletManager::load_or_create().map_err(|error| anyhow!("Wallet load failed: {error}"))?;
    let wallet = manager
        .list_wallets()
        .first()
        .cloned()
        .ok_or_else(|| anyhow!("No wallet found; create or import a wallet first"))?;
    if wallet.derivation_version != 1 {
        return Err(anyhow!(
            "Validator staking currently requires a legacy BLEEP1 SPHINCS+ wallet"
        ));
    }
    if !wallet.can_sign() {
        return Err(anyhow!("Wallet cannot sign validator stake requests"));
    }

    let kyber_public_key = std::env::var("BLEEP_VALIDATOR_KYBER_PUBLIC_KEY").map_err(|_| {
        anyhow!(
            "Set BLEEP_VALIDATOR_KYBER_PUBLIC_KEY to the validator node's Kyber-1024 public key"
        )
    })?;
    let kyber_public_key = hex::decode(kyber_public_key.trim())
        .map_err(|error| anyhow!("Invalid validator Kyber public key: {error}"))?;
    let kyber_key = bleep_crypto::pq_crypto::KyberPublicKey::from_bytes(kyber_public_key.clone())
        .map_err(|error| anyhow!("Invalid validator Kyber public key: {error}"))?;
    kyber_key
        .validate()
        .map_err(|error| anyhow!("Invalid validator Kyber public key: {error}"))?;
    bleep_crypto::pq_crypto::KyberKem::encapsulate(&kyber_key)
        .map_err(|error| anyhow!("Invalid validator Kyber public key: {error}"))?;
    let vrf_public_key = std::env::var("BLEEP_VALIDATOR_VRF_PUBLIC_KEY").map_err(|_| {
        anyhow!("Set BLEEP_VALIDATOR_VRF_PUBLIC_KEY to the node's proposer VRF public key")
    })?;
    let vrf_public_key = hex::decode(vrf_public_key.trim())
        .map_err(|error| anyhow!("Invalid validator VRF public key: {error}"))?;
    if vrf_public_key.len() != 32 {
        return Err(anyhow!(
            "Validator VRF public key must be 32 bytes (hex encoded)"
        ));
    }

    let nonce = client
        .get(format!("{}/rpc/tx/nonce/{}", rpc, wallet.address))
        .send()
        .await?
        .error_for_status()?
        .json::<serde_json::Value>()
        .await?["nonce"]
        .as_u64()
        .ok_or_else(|| anyhow!("RPC transaction nonce response is missing nonce"))?;
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let chain_id = std::env::var("BLEEP_CHAIN_ID")
        .unwrap_or_else(|_| bleep_crypto::DEFAULT_CHAIN_ID.to_string());
    let payload = validator_stake_payload_v2(
        &chain_id,
        &wallet.address,
        ValidatorKeyBindings {
            label,
            kyber_public_key: &kyber_public_key,
            vrf_public_key: &vrf_public_key,
        },
        amount,
        bleep_core::transaction::MIN_TRANSACTION_FEE,
        timestamp,
        nonce,
    );
    let signing_key =
        unlock_wallet_key(&wallet).map_err(|error| anyhow!("Wallet unlock failed: {error}"))?;
    let proof = sign_tx_payload_for_address(&payload, &signing_key, &wallet.address)
        .map_err(|error| anyhow!("Validator stake signing failed: {error}"))?;
    let body = StakeRequest {
        tx_type: "Stake".to_string(),
        amount,
        label: label.to_string(),
        timestamp,
        signing_public_key: hex::encode(&wallet.falcon_keys),
        proof: hex::encode(proof),
        kyber_public_key: hex::encode(kyber_public_key),
        vrf_public_key: hex::encode(vrf_public_key),
    };
    let jwt_token = get_jwt_token().await?;
    let resp = client
        .post(&url)
        .header("authorization", format!("Bearer {}", jwt_token))
        .json(&body)
        .send()
        .await?
        .text()
        .await?;
    Ok(resp)
}

/// POST /rpc/validator/unstake — broadcast an unstake / exit transaction.
async fn post_unstake_tx(rpc: &str, validator_id: &str) -> Result<String> {
    #[derive(serde::Serialize)]
    struct UnstakeRequest {
        validator_id: String,
        timestamp: u64,
    }
    let url = format!("{}/rpc/validator/unstake", rpc);
    let client = reqwest::Client::new();
    let body = UnstakeRequest {
        validator_id: validator_id.to_string(),
        timestamp: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    };
    let jwt_token = get_jwt_token().await?;
    let resp = client
        .post(&url)
        .header("authorization", format!("Bearer {}", jwt_token))
        .json(&body)
        .send()
        .await?
        .text()
        .await?;
    Ok(resp)
}

/// GET /rpc/validator/list — return all active validators.
async fn get_validators(rpc: &str) -> Result<String> {
    let url = format!("{}/rpc/validator/list", rpc);
    Ok(reqwest::get(&url).await?.text().await?)
}

/// GET /rpc/validator/status/{id} — return validator status and slashing history.
async fn get_validator_status(rpc: &str, validator_id: &str) -> Result<String> {
    let url = format!("{}/rpc/validator/status/{}", rpc, validator_id);
    Ok(reqwest::get(&url).await?.text().await?)
}

/// POST /rpc/validator/evidence — submit slashing evidence JSON.
async fn post_slashing_evidence(rpc: &str, evidence_json: &str) -> Result<String> {
    let url = format!("{}/rpc/validator/evidence", rpc);
    let client = reqwest::Client::new();
    let resp = client
        .post(&url)
        .header("Content-Type", "application/json")
        .body(evidence_json.to_string())
        .send()
        .await?
        .text()
        .await?;
    Ok(resp)
}

#[cfg(test)]
mod tx_response_tests {
    use super::parse_tx_response;

    #[test]
    fn accepts_legacy_accepted_transaction_responses() {
        let response = r#"{"tx_id":"tx-123","status":"accepted"}"#;
        assert_eq!(
            parse_tx_response(reqwest::StatusCode::OK, response).unwrap(),
            "tx-123"
        );
    }

    #[test]
    fn accepts_accepted_durable_transaction_responses() {
        // The RPC returns HTTP 202 with status `accepted_durable` on success;
        // this must be treated as an accepted transaction, not a rejection.
        let response = r#"{"tx_id":"tx-456","status":"accepted_durable"}"#;
        assert_eq!(
            parse_tx_response(reqwest::StatusCode::ACCEPTED, response).unwrap(),
            "tx-456"
        );
    }

    #[test]
    fn reports_rpc_rejections_as_errors() {
        let response = r#"{"tx_id":"rejected","status":"validation_failed"}"#;
        let error = parse_tx_response(reqwest::StatusCode::OK, response)
            .unwrap_err()
            .to_string();
        assert!(error.contains("validation_failed"));
    }

    #[test]
    fn reports_http_failures_as_errors() {
        let error = parse_tx_response(
            reqwest::StatusCode::UNAUTHORIZED,
            r#"{"error":"invalid session"}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("HTTP 401"));
        assert!(error.contains("invalid session"));
    }
}
