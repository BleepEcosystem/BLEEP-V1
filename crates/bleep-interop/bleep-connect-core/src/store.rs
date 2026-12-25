//! Persistent Connect state store (§9: persistent intent/message state,
//! checkpoints, restart recovery; §19.9: no silent storage failures).
//!
//! Every mutation performed by the engines in this crate is written
//! through to a [`ConnectStore`] with `sync=true` RocksDB writes before
//! it is acknowledged, so a crash cannot leave in-memory state that the
//! chain never saw (or vice versa). Storage errors propagate as typed
//! errors — never swallowed (§19.9).
//!
//! Two implementations:
//! * [`InMemoryConnectStore`] — tests/devnets; volatile.
//! * [`RocksDbConnectStore`] — production; single DB, keys namespaced by
//!   collection (`<collection>\0<key>`), prefix scans per collection.

use std::collections::HashMap;
use std::path::Path;
use std::sync::RwLock;

use serde::{de::DeserializeOwned, Serialize};

use bleep_connect_types::{BleepConnectError, BleepConnectResult};

/// Collection names used by the Connect engines.
pub mod collections {
    pub const MESSAGES: &str = "messages";
    pub const MESSAGE_NONCES: &str = "message_nonces";
    pub const MESSAGE_CHECKPOINTS: &str = "message_checkpoints";
    pub const ASSET_POSITIONS: &str = "asset_positions";
    pub const TREASURY: &str = "treasury";
    pub const RELAYERS: &str = "relayers";
    pub const RELAYER_CLAIMS: &str = "relayer_claims";
    pub const RELAYER_FAULTS: &str = "relayer_faults";
    pub const GOVERNANCE_PROPOSALS: &str = "governance_proposals";
    pub const GOVERNANCE_AUDIT: &str = "governance_audit";
    pub const SECURITY_EVENTS: &str = "security_events";
}

fn db_err(context: &str, e: impl std::fmt::Display) -> BleepConnectError {
    BleepConnectError::DatabaseError(format!("{context}: {e}"))
}

/// Key-value persistence seam for all Connect engines.
pub trait ConnectStore: Send + Sync {
    /// Insert or replace `value` under (`collection`, `key`). Must be
    /// durable before returning (sync writes in the RocksDB impl).
    fn put(&self, collection: &str, key: &[u8], value: &[u8]) -> BleepConnectResult<()>;
    fn get(&self, collection: &str, key: &[u8]) -> BleepConnectResult<Option<Vec<u8>>>;
    fn delete(&self, collection: &str, key: &[u8]) -> BleepConnectResult<()>;
    /// All `(key, value)` pairs in `collection` whose key starts with
    /// `prefix` (empty prefix = whole collection), in key order.
    fn scan_prefix(
        &self,
        collection: &str,
        prefix: &[u8],
    ) -> BleepConnectResult<Vec<(Vec<u8>, Vec<u8>)>>;
}

/// Volatile in-memory store (unit tests, ephemeral devnets).
#[derive(Default)]
pub struct InMemoryConnectStore {
    data: RwLock<HashMap<Vec<u8>, Vec<u8>>>,
}

impl InMemoryConnectStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn composite(collection: &str, key: &[u8]) -> Vec<u8> {
        let mut k = Vec::with_capacity(collection.len() + 1 + key.len());
        k.extend_from_slice(collection.as_bytes());
        k.push(0);
        k.extend_from_slice(key);
        k
    }
}

impl ConnectStore for InMemoryConnectStore {
    fn put(&self, collection: &str, key: &[u8], value: &[u8]) -> BleepConnectResult<()> {
        let mut guard = self
            .data
            .write()
            .map_err(|_| db_err("in-memory store lock poisoned", "put"))?;
        guard.insert(Self::composite(collection, key), value.to_vec());
        Ok(())
    }

    fn get(&self, collection: &str, key: &[u8]) -> BleepConnectResult<Option<Vec<u8>>> {
        let guard = self
            .data
            .read()
            .map_err(|_| db_err("in-memory store lock poisoned", "get"))?;
        Ok(guard.get(&Self::composite(collection, key)).cloned())
    }

    fn delete(&self, collection: &str, key: &[u8]) -> BleepConnectResult<()> {
        let mut guard = self
            .data
            .write()
            .map_err(|_| db_err("in-memory store lock poisoned", "delete"))?;
        guard.remove(&Self::composite(collection, key));
        Ok(())
    }

    fn scan_prefix(
        &self,
        collection: &str,
        prefix: &[u8],
    ) -> BleepConnectResult<Vec<(Vec<u8>, Vec<u8>)>> {
        let guard = self
            .data
            .read()
            .map_err(|_| db_err("in-memory store lock poisoned", "scan"))?;
        let mut base = collection.as_bytes().to_vec();
        base.push(0);
        base.extend_from_slice(prefix);
        let mut out: Vec<(Vec<u8>, Vec<u8>)> = guard
            .iter()
            .filter(|(k, _)| k.starts_with(&base))
            .map(|(k, v)| (k[collection.len() + 1..].to_vec(), v.clone()))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }
}

/// RocksDB-backed persistent store with synchronous writes.
pub struct RocksDbConnectStore {
    db: rocksdb::DB,
}

impl RocksDbConnectStore {
    pub fn open(path: &Path) -> BleepConnectResult<Self> {
        let mut options = rocksdb::Options::default();
        options.create_if_missing(true);
        options.set_write_buffer_size(8 * 1024 * 1024);
        let db = rocksdb::DB::open(&options, path).map_err(|e| db_err("rocksdb open", e))?;
        Ok(Self { db })
    }

    fn composite(collection: &str, key: &[u8]) -> Vec<u8> {
        let mut k = Vec::with_capacity(collection.len() + 1 + key.len());
        k.extend_from_slice(collection.as_bytes());
        k.push(0);
        k.extend_from_slice(key);
        k
    }
}

impl ConnectStore for RocksDbConnectStore {
    fn put(&self, collection: &str, key: &[u8], value: &[u8]) -> BleepConnectResult<()> {
        let mut write_opts = rocksdb::WriteOptions::default();
        write_opts.set_sync(true);
        self.db
            .put_opt(Self::composite(collection, key), value, &write_opts)
            .map_err(|e| db_err("rocksdb put", e))
    }

    fn get(&self, collection: &str, key: &[u8]) -> BleepConnectResult<Option<Vec<u8>>> {
        self.db
            .get(Self::composite(collection, key))
            .map_err(|e| db_err("rocksdb get", e))
    }

    fn delete(&self, collection: &str, key: &[u8]) -> BleepConnectResult<()> {
        let mut write_opts = rocksdb::WriteOptions::default();
        write_opts.set_sync(true);
        self.db
            .delete_opt(Self::composite(collection, key), &write_opts)
            .map_err(|e| db_err("rocksdb delete", e))
    }

    fn scan_prefix(
        &self,
        collection: &str,
        prefix: &[u8],
    ) -> BleepConnectResult<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut base = collection.as_bytes().to_vec();
        base.push(0);
        base.extend_from_slice(prefix);
        let mut opts = rocksdb::ReadOptions::default();
        opts.set_prefix_same_as_start(true);
        let iter = self.db.iterator_opt(
            rocksdb::IteratorMode::From(&base, rocksdb::Direction::Forward),
            opts,
        );
        let mut out = Vec::new();
        for item in iter {
            let (k, v) = item.map_err(|e| db_err("rocksdb scan", e))?;
            if !k.starts_with(&base) {
                break;
            }
            out.push((k[collection.len() + 1..].to_vec(), v.to_vec()));
        }
        Ok(out)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
//  (DE)SERIALISATION HELPERS (bincode, matching route_transaction's config)
// ─────────────────────────────────────────────────────────────────────────────

pub fn encode_value<T: Serialize>(value: &T) -> BleepConnectResult<Vec<u8>> {
    bincode::serde::encode_to_vec(value, bincode::config::standard())
        .map_err(|e| BleepConnectError::SerializationError(e.to_string()))
}

pub fn decode_value<T: DeserializeOwned>(bytes: &[u8]) -> BleepConnectResult<T> {
    let (value, _) = bincode::serde::decode_from_slice::<T, _>(
        bytes,
        bincode::config::standard().with_limit::<{ 64 * 1024 * 1024 }>(),
    )
    .map_err(|e| BleepConnectError::SerializationError(e.to_string()))?;
    Ok(value)
}

/// Load every record of type `T` from a collection.
pub fn load_all<T: DeserializeOwned>(
    store: &dyn ConnectStore,
    collection: &str,
) -> BleepConnectResult<Vec<T>> {
    store
        .scan_prefix(collection, &[])?
        .iter()
        .map(|(_, v)| decode_value(v))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct Rec {
        n: u64,
        s: String,
    }

    #[test]
    fn in_memory_roundtrip_and_prefix_scan() {
        let store = InMemoryConnectStore::new();
        store
            .put(
                "c",
                b"a1",
                &encode_value(&Rec {
                    n: 1,
                    s: "x".into(),
                })
                .unwrap(),
            )
            .unwrap();
        store
            .put(
                "c",
                b"a2",
                &encode_value(&Rec {
                    n: 2,
                    s: "y".into(),
                })
                .unwrap(),
            )
            .unwrap();
        store
            .put(
                "c",
                b"b1",
                &encode_value(&Rec {
                    n: 3,
                    s: "z".into(),
                })
                .unwrap(),
            )
            .unwrap();
        store.put("other", b"a1", b"junk").unwrap();

        let got: Rec = decode_value(&store.get("c", b"a1").unwrap().unwrap()).unwrap();
        assert_eq!(got.n, 1);
        assert_eq!(store.scan_prefix("c", b"a").unwrap().len(), 2);
        assert_eq!(store.scan_prefix("c", &[]).unwrap().len(), 3);
        assert_eq!(load_all::<Rec>(&store, "c").unwrap().len(), 3);

        store.delete("c", b"a1").unwrap();
        assert!(store.get("c", b"a1").unwrap().is_none());
        // Other collections are isolated.
        assert_eq!(store.get("other", b"a1").unwrap().unwrap(), b"junk");
    }

    #[test]
    fn rocksdb_persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        {
            let store = RocksDbConnectStore::open(&path).unwrap();
            store
                .put(
                    "messages",
                    &[9u8; 32],
                    &encode_value(&Rec {
                        n: 42,
                        s: "persist".into(),
                    })
                    .unwrap(),
                )
                .unwrap();
            store.put("messages", &[8u8; 32], b"second").unwrap();
        }
        let reopened = RocksDbConnectStore::open(&path).unwrap();
        let got: Rec =
            decode_value(&reopened.get("messages", &[9u8; 32]).unwrap().unwrap()).unwrap();
        assert_eq!(got.n, 42);
        assert_eq!(reopened.scan_prefix("messages", &[]).unwrap().len(), 2);
        // Prefix scan in key order.
        let keys: Vec<Vec<u8>> = reopened
            .scan_prefix("messages", &[])
            .unwrap()
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        assert_eq!(keys[0], vec![8u8; 32]);
        assert_eq!(keys[1], vec![9u8; 32]);
    }

    #[test]
    fn corrupt_value_is_a_typed_error_not_a_panic() {
        let store = InMemoryConnectStore::new();
        store.put("c", b"bad", &[0xff, 0xfe, 0xfd]).unwrap();
        assert!(decode_value::<Rec>(&store.get("c", b"bad").unwrap().unwrap()).is_err());
    }
}
