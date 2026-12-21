use crate::block::{SPHINCS_PK_LEN, SPHINCS_SIG_LEN};
use crate::transaction::{
    compact_transaction_size, configured_pool_limits, pending_admission_allowed, transaction_size,
    ZKTransaction, MAX_POOL_BYTES, MAX_TRANSACTION_BYTES, MIN_TRANSACTION_FEE,
};
use bleep_state::state_manager::StateManager;
use parking_lot::Mutex as StateMutex;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::Mutex;

/// Maximum pending transactions and corresponding seen IDs retained by the
/// P2P-facing mempool.
pub const MAX_MEMPOOL_ENTRIES: usize = crate::transaction::MAX_POOL_ENTRIES;

type SenderPublicKeyResolver = dyn Fn(&str, &[u8]) -> Option<Vec<u8>> + Send + Sync + 'static;

/// The Mempool stores validated, unconfirmed transactions before block inclusion.
pub struct Mempool {
    transactions: Mutex<HashMap<String, ZKTransaction>>,
    seen_transactions: Mutex<HashSet<String>>,
    chain_id: String,
    sender_public_key: Arc<SenderPublicKeyResolver>,
    max_entries: usize,
    max_bytes: usize,
    state: Option<Arc<StateMutex<StateManager>>>,
    pool_bytes: AtomicUsize,
}

impl Mempool {
    /// Initializes a mempool for one chain with a sender-key resolver.
    pub fn new(
        chain_id: impl Into<String>,
        sender_public_key: impl Fn(&str, &[u8]) -> Option<Vec<u8>> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Self::new_with_state(chain_id, sender_public_key, None)
    }

    pub fn new_with_state(
        chain_id: impl Into<String>,
        sender_public_key: impl Fn(&str, &[u8]) -> Option<Vec<u8>> + Send + Sync + 'static,
        state: Option<Arc<StateMutex<StateManager>>>,
    ) -> Arc<Self> {
        Self::with_capacity(
            chain_id.into(),
            Arc::new(sender_public_key),
            MAX_MEMPOOL_ENTRIES,
            state,
        )
    }

    fn with_capacity(
        chain_id: String,
        sender_public_key: Arc<SenderPublicKeyResolver>,
        max_entries: usize,
        state: Option<Arc<StateMutex<StateManager>>>,
    ) -> Arc<Self> {
        let (max_entries, max_bytes) = configured_pool_limits(max_entries, MAX_POOL_BYTES);
        Arc::new(Self {
            transactions: Mutex::new(HashMap::new()),
            seen_transactions: Mutex::new(HashSet::new()),
            chain_id,
            sender_public_key,
            max_entries,
            max_bytes,
            state,
            pool_bytes: AtomicUsize::new(0),
        })
    }

    /// Resolve a sender key from the public key prefix carried in the
    /// transaction signature, requiring it to derive the claimed sender.
    ///
    /// This is the production resolver: account addresses are key-derived and
    /// this repository has no separate general-account public-key registry.
    pub fn embedded_sender_public_key(sender: &str, signature: &[u8]) -> Option<Vec<u8>> {
        let public_key = signature.get(..SPHINCS_PK_LEN)?;
        bleep_crypto::account_address_matches_public_key(sender, public_key)
            .then(|| public_key.to_vec())
    }

    /// Adds a transaction after checking its chain, account binding, and
    /// SPHINCS+ signature.
    pub async fn add_transaction(&self, transaction: ZKTransaction) -> bool {
        if transaction.sender.is_empty() || transaction.receiver.is_empty() {
            log::error!("Transaction validation failed: missing sender or receiver");
            return false;
        }
        if transaction.amount == 0 {
            log::error!("Transaction validation failed: zero amount");
            return false;
        }
        if transaction.version != 2 || transaction.fee < MIN_TRANSACTION_FEE {
            log::warn!("Transaction validation failed: non-fee-bearing transaction version");
            return false;
        }
        if transaction.sender == transaction.receiver {
            log::error!("Transaction validation failed: sender cannot equal receiver");
            return false;
        }
        if transaction.chain_id != self.chain_id {
            log::error!(
                "Transaction validation failed: chain_id '{}' != node chain_id '{}'",
                transaction.chain_id,
                self.chain_id
            );
            return false;
        }
        if transaction.signature.len() != SPHINCS_PK_LEN + SPHINCS_SIG_LEN {
            log::error!("Transaction validation failed: invalid signature length");
            return false;
        }

        match compact_transaction_size(&transaction) {
            Ok(size) if size <= MAX_TRANSACTION_BYTES => {}
            Ok(size) => {
                log::warn!(
                    "Mempool rejected transaction: compact payload is {size} bytes, limit is {MAX_TRANSACTION_BYTES}"
                );
                return false;
            }
            Err(error) => {
                log::error!("Mempool rejected transaction: {error}");
                return false;
            }
        }

        let Some(sender_pk) = (self.sender_public_key)(&transaction.sender, &transaction.signature)
        else {
            log::error!(
                "Transaction validation failed: unknown sender '{}'",
                transaction.sender
            );
            return false;
        };
        if sender_pk.len() != SPHINCS_PK_LEN
            || !bleep_crypto::account_address_matches_public_key(&transaction.sender, &sender_pk)
        {
            log::error!("Transaction validation failed: sender key does not match address");
            return false;
        }

        let payload = bleep_crypto::tx_signer::tx_payload_v2(
            &transaction.chain_id,
            &transaction.sender,
            &transaction.receiver,
            transaction.amount,
            transaction.fee,
            transaction.timestamp,
            transaction.nonce,
        );
        if !bleep_crypto::tx_signer::verify_tx_signature_for_address(
            &payload,
            &transaction.signature[SPHINCS_PK_LEN..],
            &sender_pk,
            &transaction.sender,
        ) {
            log::error!("Transaction validation failed: invalid signature");
            return false;
        }

        let tx_id = transaction.get_hash();
        let mut transactions = self.transactions.lock().await;
        let mut seen_transactions = self.seen_transactions.lock().await;

        if seen_transactions.contains(&tx_id) {
            log::warn!("Attempting to add duplicate transaction: {}", tx_id);
            return false;
        }
        let Some(state) = self.state.as_ref() else {
            log::warn!("Mempool rejected transaction: state-backed admission unavailable");
            return false;
        };
        let state = state.lock();
        let sender_pending: Vec<_> = transactions
            .values()
            .filter(|tx| tx.sender == transaction.sender)
            .cloned()
            .collect();
        if !pending_admission_allowed(&state, &sender_pending, &transaction) {
            log::warn!("Mempool rejected transaction: balance, nonce, or sender limit failed");
            return false;
        }

        if self.max_entries == 0 {
            return false;
        }
        let transaction_bytes = transaction_size(&transaction);
        if transaction_bytes > self.max_bytes {
            return false;
        }
        let projected_count = transactions.len().saturating_add(1);
        let projected_bytes = self
            .pool_bytes
            .load(Ordering::Relaxed)
            .saturating_add(transaction_bytes);
        if projected_count > self.max_entries || projected_bytes > self.max_bytes {
            log::warn!(
                "Mempool rejected transaction: saturated (pending={}, pending_bytes={}, max_entries={}, max_bytes={})",
                transactions.len(),
                self.pool_bytes.load(Ordering::Relaxed),
                self.max_entries,
                self.max_bytes
            );
            return false;
        }

        self.pool_bytes
            .fetch_add(transaction_bytes, Ordering::Relaxed);
        seen_transactions.insert(tx_id.clone());
        transactions.insert(tx_id, transaction);
        log::debug!(
            "Transaction added to mempool. Total: {}",
            transactions.len()
        );
        true
    }

    /// Removes a transaction after it is included in a block.
    pub async fn remove_transaction(&self, tx_id: &str) {
        let mut transactions = self.transactions.lock().await;
        let mut seen_transactions = self.seen_transactions.lock().await;
        if let Some(transaction) = transactions.remove(tx_id) {
            self.pool_bytes
                .fetch_sub(transaction_size(&transaction), Ordering::Relaxed);
        }
        seen_transactions.remove(tx_id);
    }

    /// Returns a list of pending transactions for block inclusion.
    pub async fn get_pending_transactions(&self) -> Vec<ZKTransaction> {
        let transactions = self.transactions.lock().await;
        transactions.values().cloned().collect()
    }
}

impl ZKTransaction {
    /// Generates the canonical transaction ID used by blocks and receipts.
    pub fn get_hash(&self) -> String {
        let payload = if self.version == 2 && self.fee > 0 {
            bleep_crypto::tx_signer::tx_payload_v2(
                &self.chain_id,
                &self.sender,
                &self.receiver,
                self.amount,
                self.fee,
                self.timestamp,
                self.nonce,
            )
        } else {
            bleep_crypto::tx_signer::tx_payload(
                &self.chain_id,
                &self.sender,
                &self.receiver,
                self.amount,
                self.timestamp,
                self.nonce,
            )
        };
        hex::encode(payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bleep_crypto::tx_signer::{generate_tx_keypair, sign_tx_payload};

    fn test_state() -> StateManager {
        static NEXT_STATE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "bleep-mempool-test-{}-{}",
            std::process::id(),
            NEXT_STATE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        StateManager::open(path).expect("open test state")
    }

    fn mempool_with_capacity(max_entries: usize) -> Arc<Mempool> {
        Mempool::with_capacity(
            bleep_crypto::DEFAULT_CHAIN_ID.to_string(),
            Arc::new(Mempool::embedded_sender_public_key),
            max_entries,
            Some(Arc::new(StateMutex::new(test_state()))),
        )
    }

    fn fund(mempool: &Mempool, transaction: &ZKTransaction) {
        mempool
            .state
            .as_ref()
            .unwrap()
            .lock()
            .set_balance(&transaction.sender, 10_000)
            .expect("fund test sender");
    }

    fn signed_transaction(receiver: &str, amount: u64, nonce: u64) -> ZKTransaction {
        let (public_key, secret_key) = generate_tx_keypair();
        let sender = bleep_crypto::derive_account_address(&public_key);
        let chain_id = bleep_crypto::DEFAULT_CHAIN_ID.to_string();
        let timestamp = chrono::Utc::now().timestamp().max(0) as u64;
        let fee = MIN_TRANSACTION_FEE;
        let payload = bleep_crypto::tx_signer::tx_payload_v2(
            &chain_id, &sender, receiver, amount, fee, timestamp, nonce,
        );
        let signature = sign_tx_payload(&payload, &secret_key).expect("sign transaction");
        let mut signed_bytes = public_key;
        signed_bytes.extend_from_slice(&signature);
        ZKTransaction {
            version: 2,
            chain_id,
            sender,
            receiver: receiver.to_string(),
            amount,
            fee,
            timestamp,
            nonce,
            signature: signed_bytes,
        }
    }

    #[test]
    fn transaction_id_matches_the_hash_used_by_blocks() {
        let transaction = signed_transaction("recipient", 10, 0);
        let block_transaction = crate::block::Transaction {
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
            transaction.get_hash(),
            hex::encode(block_transaction.tx_hash())
        );
    }

    #[tokio::test]
    async fn mempool_rejects_forged_signature() {
        let mempool = mempool_with_capacity(10);
        let mut transaction = signed_transaction("recipient", 10, 0);
        fund(&mempool, &transaction);
        *transaction.signature.last_mut().unwrap() ^= 1;
        assert!(!mempool.add_transaction(transaction).await);
    }

    #[tokio::test]
    async fn mempool_rejects_wrong_chain_id() {
        let mempool = mempool_with_capacity(10);
        let mut transaction = signed_transaction("recipient", 10, 0);
        fund(&mempool, &transaction);
        transaction.chain_id = "BLEEP-Mainnet".into();
        assert!(!mempool.add_transaction(transaction).await);
    }

    #[tokio::test]
    async fn mempool_capacity_rejects_without_dropping_accepted_transactions() {
        let mempool = mempool_with_capacity(2);
        let first = signed_transaction("recipient-a", 10, 0);
        fund(&mempool, &first);
        assert!(mempool.add_transaction(first).await);
        let second = signed_transaction("recipient-b", 11, 0);
        fund(&mempool, &second);
        assert!(mempool.add_transaction(second).await);
        let third = signed_transaction("recipient-c", 12, 0);
        fund(&mempool, &third);
        assert!(!mempool.add_transaction(third).await);
        assert_eq!(mempool.transactions.lock().await.len(), 2);
        assert_eq!(mempool.seen_transactions.lock().await.len(), 2);
    }
}
