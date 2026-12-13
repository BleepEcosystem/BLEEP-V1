use crate::consensus::BLEEPAdaptiveConsensus;
use crate::p2p::P2PNode;
use crate::state_storage::BlockchainState;
use crate::transaction::Transaction;
use log::{error, info, warn};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[derive(Debug)]
pub enum BLEEPError {
    MutexPoisoned,
    InvalidShard,
    BroadcastFailed,
    Other(String),
}

pub struct Shard {
    pub transactions: VecDeque<Transaction>,
    pub load: usize,
}

pub struct BLEEPShardingModule {
    pub shards: HashMap<u64, Arc<Mutex<Shard>>>,
    pub shard_states: HashMap<u64, BlockchainState>,
    pub persistence_dir: PathBuf,
    pub p2p_node: Arc<P2PNode>,
}

impl BLEEPShardingModule {
    pub fn new(
        num_shards: u64,
        _consensus: Arc<Mutex<BLEEPAdaptiveConsensus>>,
        p2p_node: Arc<P2PNode>,
    ) -> Result<Self, BLEEPError> {
        let mut shards = HashMap::new();
        let mut shard_states = HashMap::new();
        for shard_id in 0..num_shards {
            shards.insert(
                shard_id,
                Arc::new(Mutex::new(Shard {
                    transactions: VecDeque::new(),
                    load: 0,
                })),
            );
            shard_states.insert(shard_id, BlockchainState::new(shard_id));
        }
        let persistence_dir = std::env::var_os("BLEEP_SHARD_STATE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("state/shards"));
        Ok(Self {
            shards,
            shard_states,
            persistence_dir,
            p2p_node,
        })
    }

    pub fn get_shard_state(&self, shard_id: u64) -> Option<BlockchainState> {
        self.shard_states.get(&shard_id).cloned()
    }

    /// Load a persisted shard snapshot when initializing or recovering a node.
    pub fn recover_shard_state(&mut self, shard_id: u64) -> Result<bool, BLEEPError> {
        if !self.shards.contains_key(&shard_id) {
            return Err(BLEEPError::InvalidShard);
        }
        let path = self.persistence_dir.join(format!("shard-{shard_id}.bin"));
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => {
                return Err(BLEEPError::Other(format!(
                    "failed reading shard {} state: {error}",
                    shard_id
                )))
            }
        };
        let (state, consumed) = bincode::serde::decode_from_slice::<BlockchainState, _>(
            &bytes,
            bincode::config::standard(),
        )
        .map_err(|error| {
            BLEEPError::Other(format!("failed decoding shard {} state: {error}", shard_id))
        })?;
        if consumed != bytes.len() || state.shard_id != shard_id {
            return Err(BLEEPError::Other(format!(
                "invalid persisted state for shard {}",
                shard_id
            )));
        }
        self.shard_states.insert(shard_id, state);
        info!(
            "[ShardManager] Recovered persisted state for shard {}",
            shard_id
        );
        Ok(true)
    }

    pub fn assign_transaction(&mut self, transaction: Transaction) -> Result<(), BLEEPError> {
        let shard_count = self.shards.len() as u64;
        if shard_count == 0 {
            return Err(BLEEPError::InvalidShard);
        }
        let routing_input = format!("{}{}{}", transaction.from, transaction.to, transaction.id);
        let shard_id = (blake3::hash(routing_input.as_bytes()).as_bytes()[0] as u64) % shard_count;
        let shard = self.shards.get(&shard_id).ok_or(BLEEPError::InvalidShard)?;
        let mut shard_guard = shard.lock().map_err(|_| BLEEPError::MutexPoisoned)?;
        shard_guard.transactions.push_back(transaction.clone());
        shard_guard.load = shard_guard.transactions.len();
        drop(shard_guard);
        if let Some(state) = self.shard_states.get_mut(&shard_id) {
            state.update_state(std::slice::from_ref(&transaction));
        }
        self.persist_shard_state(shard_id);
        Ok(())
    }

    pub fn persist_shard_state(&self, shard_id: u64) {
        let Some(state) = self.shard_states.get(&shard_id) else {
            warn!("[ShardManager] Cannot persist missing shard {}", shard_id);
            return;
        };
        if let Err(error) = fs::create_dir_all(&self.persistence_dir) {
            error!(
                "[ShardManager] Cannot create shard state directory: {}",
                error
            );
            return;
        }
        let path = self.persistence_dir.join(format!("shard-{shard_id}.bin"));
        match bincode::serde::encode_to_vec(state, bincode::config::standard()) {
            Ok(bytes) => {
                if let Err(error) = fs::write(path, bytes) {
                    error!(
                        "[ShardManager] Cannot persist shard {}: {}",
                        shard_id, error
                    );
                }
            }
            Err(error) => error!("[ShardManager] Cannot encode shard {}: {}", shard_id, error),
        }
    }

    pub fn monitor_and_auto_rebalance(&mut self) {
        let Some((&source_id, source)) = self
            .shards
            .iter()
            .filter_map(|(id, shard)| {
                let load = shard.lock().map(|s| s.load).unwrap_or(0);
                Some((id, (shard, load)))
            })
            .max_by_key(|(_, (_, load))| *load)
        else {
            return;
        };
        let source_load = source.1;
        let Some((&target_id, target)) = self
            .shards
            .iter()
            .filter(|(id, _)| **id != source_id)
            .filter_map(|(id, shard)| {
                let load = shard.lock().map(|s| s.load).unwrap_or(0);
                Some((id, (shard, load)))
            })
            .min_by_key(|(_, (_, load))| *load)
        else {
            return;
        };
        let target_load = target.1;
        if source_load <= target_load.saturating_add(1) {
            return;
        }
        let movable = (source_load - target_load) / 2;
        if movable == 0 {
            return;
        }
        let mut moved = Vec::new();
        if let Ok(mut source_shard) = source.0.lock() {
            for _ in 0..movable {
                if let Some(transaction) = source_shard.transactions.pop_back() {
                    moved.push(transaction);
                }
            }
            source_shard.load = source_shard.transactions.len();
        }
        if let Ok(mut target_shard) = target.0.lock() {
            for transaction in moved {
                target_shard.transactions.push_back(transaction);
            }
            target_shard.load = target_shard.transactions.len();
        }
        self.persist_shard_state(source_id);
        self.persist_shard_state(target_id);
        info!(
            "[ShardManager] Rebalanced {} transactions from shard {} to shard {}",
            movable, source_id, target_id
        );
    }

    pub fn get_shard_summary(&self) -> HashMap<u64, usize> {
        self.shards
            .iter()
            .map(|(id, shard)| {
                let load = shard.lock().map(|s| s.load).unwrap_or_default();
                (*id, load)
            })
            .collect()
    }
}

pub struct ShardManager {
    pub sharding_module: Arc<Mutex<BLEEPShardingModule>>,
}

impl ShardManager {
    /// Retrieve the current state for a specific shard
    ///
    /// Returns None if shard is not found or state is not available
    pub fn get_state_for_shard(&self, shard_id: u64) -> Option<BlockchainState> {
        // Attempt to lock the sharding module and retrieve shard state
        let sharding = self.sharding_module.lock().ok()?;
        sharding.get_shard_state(shard_id)
    }

    /// Initializes the ShardManager with a given number of shards
    pub fn new(
        num_shards: u64,
        consensus: Arc<Mutex<BLEEPAdaptiveConsensus>>,
        p2p_node: Arc<P2PNode>,
    ) -> Result<Self, BLEEPError> {
        let sharding_module = BLEEPShardingModule::new(num_shards, consensus, p2p_node)?;
        Ok(Self {
            sharding_module: Arc::new(Mutex::new(sharding_module)),
        })
    }

    /// Adds a transaction to the appropriate shard
    pub fn add_transaction(&self, transaction: Transaction) -> Result<(), BLEEPError> {
        let mut sharding_module = self
            .sharding_module
            .lock()
            .map_err(|_| BLEEPError::MutexPoisoned)?;
        info!(
            "[ShardManager] Adding transaction ID {} from {} to {} with amount {}",
            transaction.id, transaction.from, transaction.to, transaction.amount
        );

        match sharding_module.assign_transaction(transaction) {
            Ok(_) => Ok(()),
            Err(err) => {
                error!("[ShardManager] Transaction assignment failed: {:?}", err);
                Err(err)
            }
        }
    }

    /// Manually assigns a transaction to a specific shard
    pub fn assign_transaction_to_shard(
        &self,
        transaction: Transaction,
        shard_id: u64,
    ) -> Result<(), BLEEPError> {
        let mut sharding_module = self
            .sharding_module
            .lock()
            .map_err(|_| BLEEPError::MutexPoisoned)?;

        if let Some(shard) = sharding_module.shards.get(&shard_id).cloned() {
            let mut shard_guard = shard.lock().map_err(|_| BLEEPError::MutexPoisoned)?;
            shard_guard.transactions.push_back(transaction.clone());
            shard_guard.load += 1;
            drop(shard_guard);
            if let Some(state) = sharding_module.shard_states.get_mut(&shard_id) {
                state.update_state(std::slice::from_ref(&transaction));
            }
            info!(
                "[ShardManager] Manually assigned transaction ID {} to Shard {}",
                transaction.id, shard_id
            );
            sharding_module.persist_shard_state(shard_id);
            Ok(())
        } else {
            error!("[ShardManager] Invalid shard ID: {}", shard_id);
            Err(BLEEPError::InvalidShard)
        }
    }

    /// Triggers a manual rebalance across all shards
    pub fn rebalance_shards(&self) -> Result<(), BLEEPError> {
        let mut sharding_module = self
            .sharding_module
            .lock()
            .map_err(|_| BLEEPError::MutexPoisoned)?;
        info!("[ShardManager] Triggering manual rebalance across all shards...");
        sharding_module.monitor_and_auto_rebalance();
        Ok(())
    }

    /// Broadcasts all shard states to the P2P network for consistency
    pub fn broadcast_shard_states(&self) -> Result<(), BLEEPError> {
        let sharding_module = self
            .sharding_module
            .lock()
            .map_err(|_| BLEEPError::MutexPoisoned)?;
        info!("[ShardManager] Broadcasting shard states to the P2P network...");
        let summary = sharding_module.get_shard_summary();
        let p2p = sharding_module.p2p_node.clone();
        let payload = summary
            .iter()
            .map(|(id, load)| format!("{}={}", id, load))
            .collect::<Vec<_>>()
            .join(",");
        p2p.broadcast(crate::p2p::P2PMessage::ShardState(payload))
            .map_err(|error| BLEEPError::Other(error.to_string()))?;
        info!("[ShardManager] Shard states broadcasted successfully.");
        Ok(())
    }

    /// Returns the current state of all shards
    pub fn get_shard_states(&self) -> Result<HashMap<u64, usize>, BLEEPError> {
        let sharding_module = self
            .sharding_module
            .lock()
            .map_err(|_| BLEEPError::MutexPoisoned)?;
        Ok(sharding_module.get_shard_summary())
    }

    /// Checks node health (logs inactive peers)
    pub fn check_node_health(&self) -> Result<(), BLEEPError> {
        let p2p_node = self
            .sharding_module
            .lock()
            .map_err(|_| BLEEPError::MutexPoisoned)?
            .p2p_node
            .clone();
        let peers = p2p_node.peers().clone();

        for peer in peers.iter() {
            if !p2p_node.is_peer_active(peer) {
                warn!("[ShardManager] Peer {:?} is unresponsive.", peer);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::BLEEPAdaptiveConsensus;

    fn consensus() -> Arc<Mutex<BLEEPAdaptiveConsensus>> {
        Arc::new(Mutex::new(BLEEPAdaptiveConsensus))
    }

    #[test]
    fn assignment_updates_the_routed_shard_state_deterministically() {
        let mut module =
            BLEEPShardingModule::new(4, consensus(), Arc::new(P2PNode::new("test-node".into())))
                .expect("sharding module should initialize");
        let tx = Transaction {
            id: 42,
            from: "alice".into(),
            to: "bob".into(),
            amount: 25,
        };

        module
            .assign_transaction(tx.clone())
            .expect("assignment should succeed");

        let routing_input = format!("{}{}{}", tx.from, tx.to, tx.id);
        let expected = (blake3::hash(routing_input.as_bytes()).as_bytes()[0] as u64) % 4;
        let shard = module
            .shards
            .get(&expected)
            .expect("routed shard should exist");
        assert_eq!(shard.lock().expect("shard mutex").transactions.len(), 1);
        assert_eq!(
            module
                .get_shard_state(expected)
                .expect("routed state should exist")
                .get_balance("alice"),
            0
        );
    }

    #[test]
    fn zero_shard_count_is_rejected() {
        let mut module =
            BLEEPShardingModule::new(0, consensus(), Arc::new(P2PNode::new("test-node".into())))
                .expect("empty module should initialize");
        let result = module.assign_transaction(Transaction {
            id: 1,
            from: "a".into(),
            to: "b".into(),
            amount: 1,
        });
        assert!(matches!(result, Err(BLEEPError::InvalidShard)));
    }
}
