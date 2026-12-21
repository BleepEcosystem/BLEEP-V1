use super::*;
use bleep_core::block::Block;
use bleep_core::blockchain::{Blockchain, BlockchainState as CoreBlockchainState};
use bleep_core::transaction::ZKTransaction;
use bleep_core::transaction_pool::TransactionPool;
use bleep_crypto::tx_signer::{generate_tx_keypair, sign_tx_payload, tx_payload};
use bleep_state::state_manager::StateManager;
use std::sync::{Arc, RwLock};
use warp::test::request;

#[test]
fn transaction_signature_accepts_legacy_bytes_and_compact_base64() {
    let fields = serde_json::json!({
        "chain_id": "test-chain",
        "sender": "sender",
        "receiver": "receiver",
        "amount": 1,
        "timestamp": 1,
        "nonce": 0,
    });
    for signature in [
        serde_json::json!([1, 2, 255]),
        serde_json::json!(STANDARD.encode([1, 2, 255])),
    ] {
        let mut request = fields.clone();
        request["signature"] = signature;
        let parsed = TxReq::parse(&serde_json::to_vec(&request).unwrap())
            .expect("parse transaction signature encoding");
        assert_eq!(parsed.signature, [1, 2, 255]);
    }
}

// Tokio (not std) mutex: the guard is held across this module's `await`s
// while serializing faucet env-var mutation between parallel tests.
// LazyLock because tokio's Mutex::new is not a const fn.
static FAUCET_NETWORK_MODE_LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

#[tokio::test]
async fn limited_json_body_accepts_bounded_and_rejects_oversized_payloads() {
    let route = warp::path("bounded")
        .and(limited_json_body::<serde_json::Value>())
        .map(|value| warp::reply::json(&value));

    let accepted = request()
        .method("POST")
        .path("/bounded")
        .header("content-type", "application/json")
        .body(r#"{"ok":true}"#)
        .reply(&route)
        .await;
    assert_eq!(accepted.status(), warp::http::StatusCode::OK);

    let oversized_body = " ".repeat(MAX_RPC_JSON_BODY_BYTES as usize + 1);
    let rejected = request()
        .method("POST")
        .path("/bounded")
        .header("content-type", "application/json")
        .body(oversized_body)
        .reply(&route)
        .await;
    assert_eq!(rejected.status(), warp::http::StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn governance_routes_report_not_implemented_instead_of_mock_success() {
    use bleep_auth::Role;

    let auth_service = Arc::new(AuthService::new((0u8..32).collect()).expect("auth service"));
    auth_service
        .rbac
        .assign_role("validator-1", Role::Validator);
    let token = auth_service
        .sessions
        .issue(
            "validator-1",
            &[Role::Validator],
            chrono::Duration::hours(1),
        )
        .await
        .expect("validator token");
    let bearer = format!("Bearer {}", token.token);
    let state = Arc::new(RpcState::new().with_auth_service(auth_service));

    let proposals = request()
        .method("GET")
        .path("/rpc/governance/proposals")
        .reply(&governance_proposals_route(Arc::clone(&state)))
        .await;
    assert_eq!(proposals.status(), warp::http::StatusCode::NOT_IMPLEMENTED);
    let proposals_body: serde_json::Value =
        serde_json::from_slice(proposals.body()).expect("valid proposals error JSON");
    assert_eq!(
        proposals_body["error"],
        "Governance proposals are unavailable until the governance engine is integrated."
    );

    let propose = request()
        .method("POST")
        .path("/rpc/governance/propose")
        .header("authorization", bearer.as_str())
        .json(&serde_json::json!({
            "title": "A proposal that must not be accepted",
            "deposit": 10_000_000_000_000u64
        }))
        .reply(&governance_propose_route(Arc::clone(&state)))
        .await;
    assert_eq!(propose.status(), warp::http::StatusCode::NOT_IMPLEMENTED);

    let vote = request()
        .method("POST")
        .path("/rpc/governance/vote")
        .header("authorization", bearer.as_str())
        .json(&serde_json::json!({
            "proposal_id": 1,
            "voter": "spoofed-voter",
            "vote": "yes"
        }))
        .reply(&governance_vote_route(Arc::clone(&state)))
        .await;
    assert_eq!(vote.status(), warp::http::StatusCode::NOT_IMPLEMENTED);
}

#[tokio::test]
async fn layer3_routes_report_not_implemented_without_a_bridge_backend() {
    let state = Arc::new(RpcState::new());

    let intents = request()
        .method("GET")
        .path("/rpc/layer3/intents")
        .reply(&layer3_intents_route(Arc::clone(&state)))
        .await;
    assert_eq!(intents.status(), warp::http::StatusCode::NOT_IMPLEMENTED);

    let submit = request()
        .method("POST")
        .path("/rpc/layer3/intent")
        .json(&serde_json::json!({
            "sender": "sender",
            "recipient": "recipient",
            "amount": 100
        }))
        .reply(&layer3_intent_submit_route(state))
        .await;
    assert_eq!(submit.status(), warp::http::StatusCode::NOT_IMPLEMENTED);
    let submit_body: serde_json::Value =
        serde_json::from_slice(submit.body()).expect("valid intent error JSON");
    assert_eq!(
        submit_body["error"],
        "Layer 3 bridge intent submission is unavailable until a bridge backend is integrated."
    );
    assert!(submit_body.get("intent_id").is_none());
}

#[test]
fn escrow_proof_input_has_no_placeholder_fallback() {
    assert_eq!(decode_escrow_proof(None), Err("MissingEscrowProof"));
    assert_eq!(
        decode_escrow_proof(Some("not-hex")),
        Err("InvalidEscrowProof")
    );
    assert_eq!(decode_escrow_proof(Some("")), Err("InvalidEscrowProof"));
    assert_eq!(decode_escrow_proof(Some("a55a")), Ok(vec![0xA5, 0x5A]));
}

#[tokio::test]
async fn validator_stake_is_queued_as_a_signed_consensus_transaction() {
    use bleep_crypto::pq_crypto::KyberKem;

    let (signing_public_key, secret_key) = generate_tx_keypair();
    let account = bleep_crypto::tx_signer::derive_account_address(&signing_public_key);
    let (kyber_key, _) = KyberKem::keygen().unwrap();
    let kyber_public_key = kyber_key.to_vec();
    let (substituted_key, _) = KyberKem::keygen().unwrap();
    let substituted_key = substituted_key.to_vec();
    let vrf_secret = [0x29; 128];
    let vrf_public_key =
        bleep_consensus::pos_engine::PoSConsensusEngine::derive_vrf_public_key(&vrf_secret)
            .unwrap();
    let amount = 3_000;
    let timestamp = now_secs();
    let fee = bleep_core::transaction::MIN_TRANSACTION_FEE;
    let payload = bleep_crypto::tx_signer::validator_stake_payload_v2(
        bleep_crypto::DEFAULT_CHAIN_ID,
        &account,
        bleep_crypto::tx_signer::ValidatorKeyBindings {
            label: "candidate-a",
            kyber_public_key: &kyber_public_key,
            vrf_public_key: &vrf_public_key,
        },
        amount,
        fee,
        timestamp,
        0,
    );
    let proof = sign_tx_payload(&payload, &secret_key).unwrap();
    let req = StakeRequest {
        tx_type: "stake".into(),
        amount,
        label: "candidate-a".into(),
        timestamp,
        signing_public_key: Some(hex::encode(&signing_public_key)),
        proof: Some(hex::encode(&proof)),
        kyber_public_key: Some(hex::encode(&kyber_public_key)),
        vrf_public_key: Some(hex::encode(&vrf_public_key)),
    };

    let state_manager = Arc::new(Mutex::new(StateManager::new()));
    state_manager
        .lock()
        .set_balance(&account, 10_000)
        .expect("seed account balance");
    let pool = TransactionPool::new_with_state(
        10,
        bleep_crypto::DEFAULT_CHAIN_ID,
        Some(Arc::clone(&state_manager)),
    );
    let error = create_validator_stake_transaction(
        req.clone(),
        signing_public_key.clone(),
        proof.clone(),
        substituted_key,
        vrf_public_key.clone(),
        bleep_crypto::DEFAULT_CHAIN_ID,
        0,
    )
    .expect_err("a mismatched Kyber key must not produce a stake transaction");
    assert_eq!(error.0, warp::http::StatusCode::UNAUTHORIZED);

    let transaction = create_validator_stake_transaction(
        req,
        signing_public_key,
        proof,
        kyber_public_key.clone(),
        vrf_public_key.clone(),
        bleep_crypto::DEFAULT_CHAIN_ID,
        0,
    )
    .unwrap();
    assert!(transaction.verify_account_authorization());
    assert_eq!(
        transaction.receiver,
        bleep_crypto::tx_signer::validator_stake_receiver(
            "candidate-a",
            &kyber_public_key,
            &vrf_public_key,
        )
    );
    let block_transaction = bleep_core::block::Transaction {
        version: transaction.version,
        chain_id: transaction.chain_id.clone(),
        sender: transaction.sender.clone(),
        receiver: transaction.receiver.clone(),
        amount: transaction.amount,
        fee: transaction.fee,
        timestamp: transaction.timestamp,
        nonce: transaction.nonce,
        signature: transaction.signature.clone(),
    };
    assert_eq!(
        bleep_core::transaction::transaction_execution_receiver(
            &block_transaction.sender,
            &block_transaction.receiver,
            block_transaction.timestamp,
        )
        .unwrap(),
        bleep_core::transaction::validator_bond_account("candidate-a", timestamp)
    );
    let identity = bleep_consensus::validator_identity::validator_identity_from_stake_transaction(
        &block_transaction,
        0,
    )
    .unwrap()
    .unwrap();
    assert_eq!(identity.id, format!("val-candidate-a-{timestamp}"));
    assert!(pool.add_transaction(transaction).await);
    assert_eq!(pool.peek_for_block(10).await.len(), 1);
    assert_eq!(state_manager.lock().get_balance(&account), 10_000);
    assert_eq!(state_manager.lock().get_nonce(&account), 0);
}

fn sign_pat_request<T: Serialize>(
    endpoint: &str,
    request: &T,
    chain_id: &str,
    nonce: u64,
    secret_key: &[u8],
) -> Vec<u8> {
    let mut request = serde_json::to_value(request).unwrap();
    request.as_object_mut().unwrap().remove("signature");
    let payload = serde_json::to_vec(&PatSignedPayload {
        domain: "BLEEP:PAT:INTENT:V1",
        endpoint: endpoint.to_string(),
        chain_id: chain_id.to_string(),
        nonce,
        request,
    })
    .unwrap();
    sign_tx_payload(&payload, secret_key).unwrap()
}

#[test]
fn pat_request_requires_wallet_signature_and_principal_binding() {
    let (public_key, secret_key) = generate_tx_keypair();
    let owner = hex_to_address(&bleep_crypto::derive_account_address(&public_key)).unwrap();
    let mut request = PatTransferReq {
        symbol: "USDB".into(),
        from: address_to_hex(&owner),
        to: "01".into(),
        amount: "10".into(),
        public_key: hex::encode(&public_key),
        signature: String::new(),
        chain_id: bleep_crypto::DEFAULT_CHAIN_ID.into(),
        nonce: 1,
    };
    request.signature = hex::encode(sign_pat_request(
        "/rpc/pat/transfer",
        &request,
        &request.chain_id,
        request.nonce,
        &secret_key,
    ));

    assert!(verify_pat_request(
        "/rpc/pat/transfer",
        &request,
        &request.public_key,
        &request.signature,
        &request.chain_id,
        request.nonce,
        &owner,
    )
    .is_ok());
    assert!(verify_pat_request(
        "/rpc/pat/burn",
        &request,
        &request.public_key,
        &request.signature,
        &request.chain_id,
        request.nonce,
        &owner,
    )
    .is_err());

    let mut forged_owner = owner;
    forged_owner[0] ^= 1;
    assert!(verify_pat_request(
        "/rpc/pat/transfer",
        &request,
        &request.public_key,
        &request.signature,
        &request.chain_id,
        request.nonce,
        &forged_owner,
    )
    .is_err());

    request.amount = "11".into();
    assert!(verify_pat_request(
        "/rpc/pat/transfer",
        &request,
        &request.public_key,
        &request.signature,
        &request.chain_id,
        request.nonce,
        &owner,
    )
    .is_err());
}

#[test]
fn pat_request_rejects_wrong_chain_and_zero_nonce() {
    let (public_key, secret_key) = generate_tx_keypair();
    let owner = hex_to_address(&bleep_crypto::derive_account_address(&public_key)).unwrap();
    let mut request = PatTransferReq {
        symbol: "USDB".into(),
        from: address_to_hex(&owner),
        to: "01".into(),
        amount: "10".into(),
        public_key: hex::encode(&public_key),
        signature: String::new(),
        chain_id: bleep_crypto::DEFAULT_CHAIN_ID.into(),
        nonce: 1,
    };
    request.signature = hex::encode(sign_pat_request(
        "/rpc/pat/transfer",
        &request,
        &request.chain_id,
        request.nonce,
        &secret_key,
    ));
    assert!(verify_pat_request(
        "/rpc/pat/transfer",
        &request,
        &request.public_key,
        &request.signature,
        "another-chain",
        request.nonce,
        &owner,
    )
    .is_err());
    assert!(verify_pat_request(
        "/rpc/pat/transfer",
        &request,
        &request.public_key,
        &request.signature,
        &request.chain_id,
        0,
        &owner,
    )
    .is_err());
}

#[tokio::test]
async fn rpc_tx_history_returns_pending_transactions() {
    let state_mgr = Arc::new(Mutex::new(StateManager::new()));
    let pool = TransactionPool::new_with_state(
        10,
        bleep_crypto::DEFAULT_CHAIN_ID,
        Some(Arc::clone(&state_mgr)),
    );

    let (public_key, secret_key) = generate_tx_keypair();
    let sender = bleep_crypto::derive_account_address(&public_key);
    state_mgr.lock().set_balance(&sender, 10_000).unwrap();
    let receiver = "BLEEP1receiver".to_string();
    let amount = 123u64;
    let timestamp = now_secs();
    let chain_id = bleep_crypto::DEFAULT_CHAIN_ID.to_string();
    let nonce = 0;

    let fee = bleep_core::transaction::MIN_TRANSACTION_FEE;
    let payload = bleep_crypto::tx_signer::tx_payload_v2(
        &chain_id, &sender, &receiver, amount, fee, timestamp, nonce,
    );
    let detached_sig = sign_tx_payload(&payload, &secret_key).expect("sign payload");

    let mut signature = public_key.clone();
    signature.extend_from_slice(&detached_sig);

    let tx = ZKTransaction {
        version: 2,
        chain_id,
        sender: sender.clone(),
        receiver: receiver.clone(),
        amount,
        fee,
        timestamp,
        nonce,
        signature,
    };

    assert!(pool.add_transaction(tx.clone()).await);

    let rpc_state = RpcState::new().with_transaction_pool(pool);
    let routes = rpc_routes_with_state(rpc_state);
    let resp = request()
        .method("GET")
        .path("/rpc/tx/history")
        .reply(&routes)
        .await;

    assert_eq!(resp.status(), 200);

    let tx_ids: Vec<String> = serde_json::from_slice(resp.body()).expect("valid JSON");
    assert_eq!(tx_ids.len(), 1);
    assert_eq!(tx_ids[0], tx.get_hash());
}

#[tokio::test]
async fn accepted_rpc_transaction_is_gossiped_to_connected_peer() {
    use bleep_p2p::p2p_node::{BootstrapPeer, P2PNode, P2PNodeConfig};
    use bleep_p2p::peer_manager::PeerManagerConfig;
    use std::net::TcpListener;
    use std::time::Duration;
    use tokio::time::{sleep, timeout};

    let first_listener = TcpListener::bind("127.0.0.1:0").expect("reserve first local port");
    let second_listener = TcpListener::bind("127.0.0.1:0").expect("reserve second local port");
    let first_addr = first_listener
        .local_addr()
        .expect("read first local address");
    let second_addr = second_listener
        .local_addr()
        .expect("read second local address");
    drop((first_listener, second_listener));
    let (first_node, first_handle) = P2PNode::start(P2PNodeConfig {
        listen_addr: first_addr,
        bootstrap_peers: Vec::new(),
        peer_manager_config: PeerManagerConfig::default(),
        identity_path: None,
    })
    .await
    .expect("start RPC node");
    let (second_node, second_handle) = P2PNode::start(P2PNodeConfig {
        listen_addr: second_addr,
        bootstrap_peers: vec![BootstrapPeer {
            addr: first_addr,
            identity_public_key: Vec::new(),
            sphincs_pubkey: Vec::new(),
        }],
        peer_manager_config: PeerManagerConfig::default(),
        identity_path: None,
    })
    .await
    .expect("start receiving peer");

    timeout(Duration::from_secs(10), async {
        loop {
            if first_node
                .message_protocol
                .has_session(&second_node.node_id)
                && second_node
                    .message_protocol
                    .has_session(&first_node.node_id)
            {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("P2P peers should establish authenticated sessions");

    let auth = Arc::new(AuthService::new((0u8..32).collect()).unwrap());
    let (_, token) = auth
        .register_dapp(
            "rpc-gossip-test".into(),
            "RPC Gossip Test".into(),
            "rpc-gossip-test-password".into(),
        )
        .await
        .expect("register transaction submitter");
    let state_mgr = Arc::new(Mutex::new(StateManager::new()));
    let (public_key, secret_key) = generate_tx_keypair();
    let sender = bleep_crypto::derive_account_address(&public_key);
    state_mgr
        .lock()
        .set_balance(&sender, 10_000)
        .expect("seed sender balance");
    let pool = TransactionPool::new_with_state(
        10,
        bleep_crypto::DEFAULT_CHAIN_ID,
        Some(Arc::clone(&state_mgr)),
    );
    let genesis = Block::new(0, vec![], "0".to_string());
    let core_state = CoreBlockchainState::with_state_manager(Arc::clone(&state_mgr));
    let blockchain = Arc::new(RwLock::new(Blockchain::new(
        genesis,
        core_state,
        pool.clone(),
    )));
    let routes = rpc_routes_with_state(
        RpcState::new()
            .with_auth_service(auth)
            .with_state_manager(state_mgr)
            .with_transaction_pool(pool.clone())
            .with_blockchain(blockchain)
            .with_p2p_node(Arc::clone(&first_node)),
    );
    let chain_id = bleep_crypto::DEFAULT_CHAIN_ID;
    let receiver = "BLEEP1gossip-recipient";
    let amount = 5;
    let fee = bleep_core::transaction::MIN_TRANSACTION_FEE;
    let timestamp = now_secs().saturating_sub(20);
    let nonce = 0;
    let payload = bleep_crypto::tx_signer::tx_payload_v2(
        chain_id, &sender, receiver, amount, fee, timestamp, nonce,
    );
    let expected_tx_id = hex::encode(payload);
    let mut signature = public_key;
    signature.extend(sign_tx_payload(&payload, &secret_key).unwrap());

    let response = request()
        .method("POST")
        .path("/rpc/tx")
        .header("authorization", format!("Bearer {}", token.token))
        .json(&serde_json::json!({
            "chain_id": chain_id,
            "version": 2,
            "sender": sender.clone(),
            "receiver": receiver,
            "amount": amount,
            "fee": fee,
            "timestamp": timestamp,
            "nonce": nonce,
            "signature": signature.clone(),
        }))
        .reply(&routes)
        .await;
    assert_eq!(response.status(), warp::http::StatusCode::ACCEPTED);
    let accepted: serde_json::Value =
        serde_json::from_slice(response.body()).expect("valid accepted transaction response");
    assert_eq!(accepted["tx_id"], expected_tx_id);
    assert_eq!(accepted["status"], "accepted_durable");

    let pending_status = request()
        .method("GET")
        .path(&format!("/rpc/tx/status/{expected_tx_id}"))
        .reply(&routes)
        .await;
    assert_eq!(pending_status.status(), warp::http::StatusCode::OK);
    let pending: serde_json::Value =
        serde_json::from_slice(pending_status.body()).expect("valid pending status");
    assert_eq!(pending["status"], "pending");

    let duplicate = request()
        .method("POST")
        .path("/rpc/tx")
        .header("authorization", format!("Bearer {}", token.token))
        .json(&serde_json::json!({
            "chain_id": chain_id,
            "version": 2,
            "sender": sender.clone(),
            "receiver": receiver,
            "amount": amount,
            "fee": fee,
            "timestamp": timestamp,
            "nonce": nonce,
            "signature": signature.clone(),
        }))
        .reply(&routes)
        .await;
    // Re-submitting a transaction that is still pending is well-formed
    // but cannot be admitted twice; the API reports 422 for that.
    assert_eq!(
        duplicate.status(),
        warp::http::StatusCode::UNPROCESSABLE_ENTITY
    );

    assert_eq!(pool.prune_expired(chrono::Duration::seconds(10)).await, 1);
    let dropped_status = request()
        .method("GET")
        .path(&format!("/rpc/tx/status/{expected_tx_id}"))
        .reply(&routes)
        .await;
    assert_eq!(dropped_status.status(), warp::http::StatusCode::OK);
    let dropped: serde_json::Value =
        serde_json::from_slice(dropped_status.body()).expect("valid dropped status");
    assert_eq!(dropped["status"], "not_found");
    assert_eq!(
        dropped["sender_action"],
        "resubmit_with_current_timestamp_and_account_nonce"
    );

    let (_, message, payload) = timeout(Duration::from_secs(10), second_node.recv_with_payload())
        .await
        .expect("receiving peer should get transaction gossip")
        .expect("peer receive channel remains open");
    assert_eq!(message.message_type, MessageType::Transaction);
    let (received, consumed): (ZKTransaction, usize) =
        bincode::serde::decode_from_slice(&payload, bincode::config::standard())
            .expect("gossiped transaction is valid compact data");
    assert_eq!(consumed, payload.len());
    assert!(payload.len() <= bleep_core::transaction::MAX_TRANSACTION_BYTES);
    assert!(payload.len() < serde_json::to_vec(&received).unwrap().len());
    assert_eq!(received.sender, sender);
    assert_eq!(received.receiver, receiver);
    assert_eq!(received.amount, amount);
    assert_eq!(received.nonce, nonce);

    first_handle.shutdown().await;
    second_handle.shutdown().await;
}

#[tokio::test]
async fn rpc_tx_nonce_includes_contiguous_pending_transactions() {
    let state_mgr = Arc::new(Mutex::new(StateManager::new()));
    let pool = TransactionPool::new_with_state(
        10,
        bleep_crypto::DEFAULT_CHAIN_ID,
        Some(Arc::clone(&state_mgr)),
    );
    let (public_key, secret_key) = generate_tx_keypair();
    let sender = bleep_crypto::derive_account_address(&public_key);
    let receiver = "BLEEP1nonce-recipient".to_string();
    let chain_id = bleep_crypto::DEFAULT_CHAIN_ID.to_string();
    let timestamp = now_secs();
    let nonce = 0;
    state_mgr.lock().set_balance(&sender, 10_000).unwrap();
    let fee = bleep_core::transaction::MIN_TRANSACTION_FEE;
    let payload = bleep_crypto::tx_signer::tx_payload_v2(
        &chain_id, &sender, &receiver, 1, fee, timestamp, nonce,
    );
    let mut signature = public_key.clone();
    signature.extend_from_slice(&sign_tx_payload(&payload, &secret_key).expect("sign payload"));
    let tx = ZKTransaction {
        version: 2,
        chain_id,
        sender: sender.clone(),
        receiver,
        amount: 1,
        fee,
        timestamp,
        nonce,
        signature,
    };
    assert!(pool.add_transaction(tx).await);

    let routes = rpc_routes_with_state(
        RpcState::new()
            .with_state_manager(state_mgr)
            .with_transaction_pool(pool),
    );
    let response = request()
        .method("GET")
        .path(&format!("/rpc/tx/nonce/{sender}"))
        .reply(&routes)
        .await;

    assert_eq!(response.status(), 200);
    let body: serde_json::Value =
        serde_json::from_slice(response.body()).expect("valid nonce JSON");
    assert_eq!(body["nonce"], 1);
}

#[tokio::test]
async fn validator_stake_accepts_valid_sphincs_signature() {
    let (public_key, secret_key) = generate_tx_keypair();
    let payload = tx_payload(
        bleep_crypto::DEFAULT_CHAIN_ID,
        "validator-local-test",
        "validator",
        1_000_000,
        1_234_567,
        0,
    );
    let proof = sign_tx_payload(&payload, &secret_key).expect("sign payload");

    assert!(!proof.is_empty());
    assert!(verify_tx_signature(&payload, &proof, &public_key));
}

#[tokio::test]
async fn dapp_token_cannot_mint_rotate_or_register_operators() {
    use bleep_auth::Role;

    let auth_service = Arc::new(AuthService::new((0u8..32).collect()).expect("auth service"));
    let token = auth_service
        .sessions
        .issue(
            "test-dapp",
            &[Role::DappDeveloper],
            chrono::Duration::hours(1),
        )
        .await
        .expect("dapp token");
    let bearer = format!("Bearer {}", token.token);
    let routes =
        rpc_routes_with_state(RpcState::new().with_auth_service(Arc::clone(&auth_service)));

    let mint = request()
        .method("POST")
        .path("/rpc/mint")
        .header("authorization", bearer.as_str())
        .json(&serde_json::json!({"address": "BLEEP1target", "amount": 1}))
        .reply(&routes)
        .await;
    assert_eq!(mint.status(), warp::http::StatusCode::FORBIDDEN);

    let rotate = request()
        .method("POST")
        .path("/rpc/auth/rotate")
        .header("authorization", bearer.as_str())
        .json(
            &serde_json::json!({"new_secret_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}),
        )
        .reply(&routes)
        .await;
    assert_eq!(rotate.status(), warp::http::StatusCode::FORBIDDEN);

    let register_operator = request()
        .method("POST")
        .path("/rpc/auth/register/operator")
        .header("authorization", bearer.as_str())
        .json(&serde_json::json!({
            "operator_handle": "attacker",
            "display_name": "attacker",
            "password": "long-enough-password",
            "kyber_public_key_b64": "AA=="
        }))
        .reply(&routes)
        .await;
    assert_eq!(
        register_operator.status(),
        warp::http::StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn faucet_refuses_uncommitted_credit_when_consensus_is_active() {
    let _network_mode_guard = FAUCET_NETWORK_MODE_LOCK.lock().await;
    let address = "BLEEP1faucetaddress".to_string();

    let state_mgr = Arc::new(Mutex::new(StateManager::new()));
    let tx_pool = TransactionPool::new(10);
    let genesis = Block::new(0, vec![], "0".to_string());
    let core_state = CoreBlockchainState::with_state_manager(Arc::clone(&state_mgr));
    let blockchain = Arc::new(RwLock::new(Blockchain::new(
        genesis,
        core_state,
        tx_pool.clone(),
    )));

    let rpc_state = RpcState::new()
        .with_state_manager(Arc::clone(&state_mgr))
        .with_transaction_pool(tx_pool)
        .with_blockchain(Arc::clone(&blockchain));

    let routes = rpc_routes_with_state(rpc_state);
    let previous_network_mode = std::env::var_os("BLEEP_NETWORK_MODE");
    let previous_faucet_enabled = std::env::var_os("BLEEP_FAUCET_ENABLED");
    std::env::set_var("BLEEP_NETWORK_MODE", "test");
    std::env::set_var("BLEEP_FAUCET_ENABLED", "true");
    let resp = request()
        .method("POST")
        .path(&format!("/faucet/{}", address))
        .reply(&routes)
        .await;
    if let Some(network_mode) = previous_network_mode {
        std::env::set_var("BLEEP_NETWORK_MODE", network_mode);
    } else {
        std::env::remove_var("BLEEP_NETWORK_MODE");
    }
    if let Some(enabled) = previous_faucet_enabled {
        std::env::set_var("BLEEP_FAUCET_ENABLED", enabled);
    } else {
        std::env::remove_var("BLEEP_FAUCET_ENABLED");
    }

    assert_eq!(resp.status(), warp::http::StatusCode::CONFLICT);

    let balance = state_mgr.lock().get_balance(&address);
    assert_eq!(balance, 0);
    assert_eq!(state_mgr.lock().get_nonce(FAUCET_TREASURY_ADDRESS), 0);

    let core_view = blockchain.read().unwrap().balance_of(&address).unwrap();
    assert_eq!(u128::from(core_view), balance);
}

#[tokio::test]
async fn faucet_ip_spoofing_blocked() {
    let _network_mode_guard = FAUCET_NETWORK_MODE_LOCK.lock().await;
    let previous_network_mode = std::env::var_os("BLEEP_NETWORK_MODE");
    let previous_faucet_enabled = std::env::var_os("BLEEP_FAUCET_ENABLED");
    std::env::set_var("BLEEP_NETWORK_MODE", "test");
    std::env::set_var("BLEEP_FAUCET_ENABLED", "true");
    let state_mgr = Arc::new(Mutex::new(StateManager::new()));
    let rpc_state = RpcState::new().with_state_manager(Arc::clone(&state_mgr));
    let peer = std::net::SocketAddr::from(([192, 0, 2, 10], 44321));
    let expired_at = now_secs().saturating_sub(RpcState::FAUCET_COOLDOWN_SECS + 1);
    rpc_state
        .faucet_drips
        .lock()
        .insert("expired-address".into(), expired_at);
    rpc_state
        .faucet_ip_drips
        .lock()
        .insert("192.0.2.99".into(), expired_at);
    let routes = rpc_routes_with_state(rpc_state.clone());

    let first = request()
        .method("POST")
        .path("/faucet/BLEEP1faucet-peer-first")
        .remote_addr(peer)
        .header("x-forwarded-for", "10.0.0.1")
        .reply(&routes)
        .await;
    assert_eq!(first.status(), warp::http::StatusCode::OK);

    let second = request()
        .method("POST")
        .path("/faucet/BLEEP1faucet-peer-second")
        .remote_addr(peer)
        .header("x-forwarded-for", "10.0.0.2")
        .reply(&routes)
        .await;

    if let Some(network_mode) = previous_network_mode {
        std::env::set_var("BLEEP_NETWORK_MODE", network_mode);
    } else {
        std::env::remove_var("BLEEP_NETWORK_MODE");
    }
    if let Some(enabled) = previous_faucet_enabled {
        std::env::set_var("BLEEP_FAUCET_ENABLED", enabled);
    } else {
        std::env::remove_var("BLEEP_FAUCET_ENABLED");
    }

    assert_eq!(second.status(), warp::http::StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        state_mgr.lock().get_balance("BLEEP1faucet-peer-first"),
        RpcState::FAUCET_DRIP_AMOUNT as u128
    );
    assert_eq!(state_mgr.lock().get_balance("BLEEP1faucet-peer-second"), 0);
    assert!(!rpc_state
        .faucet_drips
        .lock()
        .contains_key("expired-address"));
    assert!(!rpc_state.faucet_ip_drips.lock().contains_key("192.0.2.99"));
}

#[tokio::test]
async fn faucet_is_available_on_testnet_with_explicit_opt_in() {
    let _network_mode_guard = FAUCET_NETWORK_MODE_LOCK.lock().await;
    let previous_network_mode = std::env::var_os("BLEEP_NETWORK_MODE");
    let previous_faucet_enabled = std::env::var_os("BLEEP_FAUCET_ENABLED");
    std::env::set_var("BLEEP_NETWORK_MODE", "testnet");
    std::env::set_var("BLEEP_FAUCET_ENABLED", "true");
    let address = "BLEEP1public-testnet";
    let state_manager = Arc::new(Mutex::new(StateManager::new()));
    let routes =
        rpc_routes_with_state(RpcState::new().with_state_manager(Arc::clone(&state_manager)));

    let response = request()
        .method("POST")
        .path(&format!("/faucet/{address}"))
        .reply(&routes)
        .await;

    if let Some(network_mode) = previous_network_mode {
        std::env::set_var("BLEEP_NETWORK_MODE", network_mode);
    } else {
        std::env::remove_var("BLEEP_NETWORK_MODE");
    }
    if let Some(enabled) = previous_faucet_enabled {
        std::env::set_var("BLEEP_FAUCET_ENABLED", enabled);
    } else {
        std::env::remove_var("BLEEP_FAUCET_ENABLED");
    }

    assert_eq!(response.status(), warp::http::StatusCode::OK);
    assert_eq!(
        state_manager.lock().get_balance(address),
        RpcState::FAUCET_DRIP_AMOUNT as u128
    );
}

#[tokio::test]
async fn explorer_routes_read_live_canonical_chain_data() {
    let address = "BLEEP1explorer-address".to_string();
    let tx = bleep_core::block::Transaction {
        version: 1,
        chain_id: bleep_crypto::DEFAULT_CHAIN_ID.to_string(),
        sender: address.clone(),
        receiver: "BLEEP1recipient".to_string(),
        amount: 123,
        fee: 0,
        timestamp: 1_700_000_000,
        nonce: 4,
        signature: vec![],
    };
    let block = Block::new(1, vec![tx], "genesis-hash".to_string());
    let expected_block_hash = block.compute_hash();
    let expected_tx_hash = hex::encode(block.transactions[0].tx_hash());

    let tx_pool = TransactionPool::new(10);
    let mut chain = Blockchain::new(Block::genesis(), CoreBlockchainState::default(), tx_pool);
    chain.chain.push_back(block);
    let blockchain = Arc::new(RwLock::new(chain));
    let state_manager = Arc::new(Mutex::new(StateManager::new()));
    state_manager
        .lock()
        .set_balance(&address, 123)
        .expect("seed account balance");
    let routes = rpc_routes_with_state(
        RpcState::new()
            .with_blockchain(Arc::clone(&blockchain))
            .with_state_manager(state_manager),
    );

    let blocks = request()
        .method("GET")
        .path("/rpc/explorer/blocks?limit=2")
        .reply(&routes)
        .await;
    assert_eq!(blocks.status(), 200);
    let blocks: serde_json::Value = serde_json::from_slice(blocks.body()).unwrap();
    assert_eq!(blocks["blocks"][0]["height"], 1);
    assert_eq!(blocks["blocks"][0]["hash"], expected_block_hash);

    let transaction = request()
        .method("GET")
        .path(&format!("/rpc/explorer/transaction/{expected_tx_hash}"))
        .reply(&routes)
        .await;
    assert_eq!(transaction.status(), 200);
    let transaction: serde_json::Value = serde_json::from_slice(transaction.body()).unwrap();
    assert_eq!(transaction["sender"], address);
    assert_eq!(transaction["amount"], "123");

    let receipt = request()
        .method("GET")
        .path(&format!("/rpc/tx/receipt/{expected_tx_hash}"))
        .reply(&routes)
        .await;
    assert_eq!(receipt.status(), 200);
    let receipt: serde_json::Value = serde_json::from_slice(receipt.body()).unwrap();
    assert_eq!(receipt["transaction_hash"], expected_tx_hash);
    assert_eq!(receipt["status"], "finalized");
    assert_eq!(receipt["execution_status"], "success");
    assert_eq!(receipt["block_height"], 1);
    assert_eq!(receipt["transaction_index"], 0);
    assert_eq!(receipt["confirmations"], 1);
    assert_eq!(receipt["transaction"]["hash"], expected_tx_hash);

    let account = request()
        .method("GET")
        .path(&format!("/rpc/explorer/address/{address}"))
        .reply(&routes)
        .await;
    assert_eq!(account.status(), 200);
    let account: serde_json::Value = serde_json::from_slice(account.body()).unwrap();
    assert_eq!(account["balance"], "123");
}

#[tokio::test]
async fn metrics_exports_state_filesystem_space_gauges() {
    let rpc = RpcState::new();
    rpc.disk_free_bytes
        .store(150, std::sync::atomic::Ordering::Relaxed);
    rpc.disk_total_bytes
        .store(1_000, std::sync::atomic::Ordering::Relaxed);
    let routes = rpc_routes_with_state(rpc);
    let response = request()
        .method("GET")
        .path("/metrics")
        .reply(&routes)
        .await;
    assert_eq!(response.status(), 200);
    let body = std::str::from_utf8(response.body()).expect("metrics body");
    assert!(body.contains("bleep_disk_free_bytes 150"));
    assert!(body.contains("bleep_disk_total_bytes 1000"));
    assert!(body.contains("bleep_disk_usage_percent 85"));
}

#[tokio::test]
async fn health_reports_a_stale_tip_and_prometheus_alias_is_available() {
    let state_manager = Arc::new(Mutex::new(StateManager::new()));
    let tx_pool = TransactionPool::new(10);
    let mut genesis = Block::genesis();
    genesis.timestamp = now_secs().saturating_sub(600);
    let blockchain = Arc::new(RwLock::new(Blockchain::new(
        genesis,
        CoreBlockchainState::with_state_manager(Arc::clone(&state_manager)),
        tx_pool.clone(),
    )));
    let rpc = RpcState::new()
        .with_state_manager(state_manager)
        .with_transaction_pool(tx_pool)
        .with_blockchain(blockchain);
    let routes = rpc_routes_with_state(rpc);

    let health = request()
        .method("GET")
        .path("/rpc/health")
        .reply(&routes)
        .await;
    assert_eq!(health.status(), warp::http::StatusCode::OK);
    let health: serde_json::Value =
        serde_json::from_slice(health.body()).expect("valid health JSON");
    assert_eq!(health["status"], "degraded");
    assert!(health["tip_age_secs"].as_u64().unwrap() >= 600);
    assert_eq!(health["blocks_per_min_5m"], 0.0);
    assert_eq!(health["pool_pending_count"], 0);
    assert_eq!(health["pool_pending_bytes"], 0);
    assert_eq!(health["chain_lag_blocks"], 0);
    assert_eq!(health["consensus_view"], 0);
    assert_eq!(health["verify_queue_depth"], 0);
    assert_eq!(health["chain_stalled_seconds"], 0);
    assert!(health.get("degraded_reason").is_some());
    // PR-1 (Scope D): additive health fields are always present.
    assert!(health.get("epoch").and_then(|e| e.as_u64()).is_some());
    assert!(health
        .get("blocks_per_epoch")
        .and_then(|e| e.as_u64())
        .is_some());
    assert!(health.get("storage_degraded").is_some());

    let metrics = request()
        .method("GET")
        .path("/rpc/metrics")
        .reply(&routes)
        .await;
    assert_eq!(metrics.status(), warp::http::StatusCode::OK);
    let body = std::str::from_utf8(metrics.body()).expect("metrics body");
    assert!(body.contains("bleep_mempool_pending_transactions 0"));
    assert!(body.contains("bleep_slot_skips_total 0"));
    assert!(body.contains("bleep_chain_lag_blocks 0"));
    assert!(body.contains("bleep_chain_stalled_seconds 0"));
    assert!(body.contains("bleep_chain_tip_height 0"));
    assert!(body.contains("bleep_consensus_view 0"));
    assert!(body.contains("bleep_tx_verify_queue_depth 0"));
}

#[tokio::test]
async fn health_stops_reporting_healthy_after_a_latched_storage_failure() {
    // PR-1 (Scope D): a recorded critical storage failure must surface as a
    // measurable degraded state on /rpc/health, and clearing it (explicit
    // state recovery) must restore the healthy report.
    bleep_telemetry::clear_critical_storage_failure();

    let routes = rpc_routes_with_state(RpcState::new());

    let baseline = request()
        .method("GET")
        .path("/rpc/health")
        .reply(&routes)
        .await;
    let baseline: serde_json::Value =
        serde_json::from_slice(baseline.body()).expect("valid health JSON");
    assert_eq!(baseline["storage_degraded"], false);

    bleep_telemetry::record_critical_storage_failure("test_context", "disk full while persisting");

    let degraded = request()
        .method("GET")
        .path("/rpc/health")
        .reply(&routes)
        .await;
    let degraded: serde_json::Value =
        serde_json::from_slice(degraded.body()).expect("valid health JSON");
    assert_eq!(degraded["storage_degraded"], true);
    assert_eq!(degraded["status"], "degraded");
    let reason = degraded["degraded_reason"]
        .as_str()
        .expect("degraded_reason must be present");
    assert!(reason.contains("critical_storage_failure"));
    assert!(reason.contains("disk full"));

    bleep_telemetry::clear_critical_storage_failure();

    let recovered = request()
        .method("GET")
        .path("/rpc/health")
        .reply(&routes)
        .await;
    let recovered: serde_json::Value =
        serde_json::from_slice(recovered.body()).expect("valid health JSON");
    assert_eq!(recovered["storage_degraded"], false);
}

#[tokio::test]
async fn mempool_saturation_response_is_retryable_and_client_visible() {
    let route = warp::any()
        .map(|| mempool_saturated_response(17).expect("saturation response should serialize"));
    let response = request().reply(&route).await;

    assert_eq!(response.status(), warp::http::StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(response.headers().get("retry-after").unwrap(), "5");
    let body: serde_json::Value =
        serde_json::from_slice(response.body()).expect("valid saturation JSON");
    assert_eq!(body["error"], "mempool saturated");
    assert_eq!(body["pending"], 17);
    assert_eq!(body["retry_after_secs"], 5);
}

#[tokio::test]
async fn index_routes_serve_status_and_block_queries() {
    use bleep_indexer::{BlockData, IndexerEvent, IndexerService};

    let (indexer, _handle) = IndexerService::start(16);
    indexer
        .ingest(IndexerEvent::Block(BlockData {
            hash: "0xabc".to_string(),
            parent_hash: String::new(),
            height: 5,
            epoch: 0,
            shard_id: 0,
            timestamp: 0,
            producer: "test-validator".to_string(),
            consensus_mode: "pbft_stark".to_string(),
            transaction_count: 1,
            transactions: Vec::new(),
            merkle_root: String::new(),
            state_root: "00".repeat(32),
            gas_used: 21_000,
            gas_limit: 1_000_000,
        }))
        .await
        .expect("ingest must succeed");
    for _ in 0..100 {
        if indexer.blocks.head_height() >= 5 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    let state = Arc::new(RpcState::new().with_indexer(indexer));
    let routes = super::index_routes(state);

    let response = warp::test::request()
        .method("GET")
        .path("/rpc/index/status")
        .reply(&routes)
        .await;
    assert_eq!(response.status(), 200);
    let body: serde_json::Value = serde_json::from_slice(response.body()).unwrap();
    assert_eq!(body["head_height"], 5);
    assert_eq!(body["total_blocks"], 1);

    let response = warp::test::request()
        .method("GET")
        .path("/rpc/index/block/5")
        .reply(&routes)
        .await;
    assert_eq!(response.status(), 200);
    let body: serde_json::Value = serde_json::from_slice(response.body()).unwrap();
    assert_eq!(body["hash"], "0xabc");
    assert_eq!(body["producer"], "test-validator");

    let response = warp::test::request()
        .method("GET")
        .path("/rpc/index/block/99")
        .reply(&routes)
        .await;
    assert_eq!(response.status(), 404);
}
