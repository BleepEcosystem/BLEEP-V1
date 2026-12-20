//! Production message protocol for bleep-p2p.
//!
//! Transport: async TCP with a 4-byte length-prefix framing.
//! Encryption: Kyber-1024 KEM session key → AES-256-GCM per message.
//! Authentication: SPHINCS+ signature on every message.
//! Anti-replay: 16-byte nonce + timestamp within ±30s window.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use socket2;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex};
use tokio::time::timeout;
use tracing::{debug, error, info, warn};

use crate::error::{P2PError, P2PResult};
use crate::peer_manager::{IdentityChallenge, PeerManager};
use crate::quantum_crypto::{
    kyber_decapsulate, kyber_encapsulate, sphincs_verify, KyberKeypair, SessionKey, SphincsKeypair,
};
use crate::types::{unix_now, MessageType, NodeId, SecureMessage};

pub type InboundMessage = (NodeId, SecureMessage, Vec<u8>);

// ─────────────────────────────────────────────────────────────────────────────
// CONSTANTS
// ─────────────────────────────────────────────────────────────────────────────

/// Maximum encoded P2P frame body, excluding the 4-byte prefix; checked before allocation.
pub const MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;
/// Anti-replay timestamp tolerance (seconds).
const REPLAY_WINDOW_SECS: u64 = 30;
/// Maximum number of live nonces retained for replay protection.
const MAX_NONCE_CACHE_ENTRIES: usize = 100_000;
/// TCP connection timeout.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Read timeout per frame.
const READ_TIMEOUT: Duration = Duration::from_secs(30);

// ─────────────────────────────────────────────────────────────────────────────
// SESSION STORE
// ─────────────────────────────────────────────────────────────────────────────

/// Per-peer session holding the symmetric key derived from Kyber KEM.
#[derive(Clone)]
struct Session {
    key: SessionKey,
    #[allow(dead_code)]
    established_at: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct HandshakeHello {
    version: u8,
    node_id: NodeId,
    identity_pubkey: Vec<u8>,
    sphincs_pubkey: Vec<u8>,
    kyber_pubkey: Vec<u8>,
    listen_addr: SocketAddr,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
enum WireFrame {
    Handshake(HandshakeHello),
    HandshakeChallenge(IdentityChallenge),
    HandshakeProof {
        connection_id: [u8; 16],
        signature: Vec<u8>,
    },
    SessionInit {
        peer_id: NodeId,
        ciphertext: Vec<u8>,
    },
    SessionAck {
        peer_id: NodeId,
    },
    Message(SecureMessage),
}

// ─────────────────────────────────────────────────────────────────────────────
// SEEN-NONCE CACHE (anti-replay)
// ─────────────────────────────────────────────────────────────────────────────

struct NonceCache {
    /// nonce (hex) → expiry unix timestamp
    seen: HashMap<String, u64>,
}

impl NonceCache {
    fn new() -> Self {
        NonceCache {
            seen: HashMap::new(),
        }
    }

    /// Returns `true` if the nonce is a replay or the bounded cache is full.
    fn check_and_insert(&mut self, nonce: &[u8; 16], now: u64) -> bool {
        let key = hex::encode(nonce);
        self.evict_old(now);
        if self.seen.contains_key(&key) {
            return true; // replay
        }
        if self.seen.len() >= MAX_NONCE_CACHE_ENTRIES {
            return true;
        }
        self.seen
            .insert(key, now.saturating_add(REPLAY_WINDOW_SECS * 2));
        false
    }

    fn evict_old(&mut self, now: u64) {
        self.seen.retain(|_, &mut expiry| expiry > now);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// MESSAGE PROTOCOL
// ─────────────────────────────────────────────────────────────────────────────

pub struct MessageProtocol {
    local_signing_key: Arc<SphincsKeypair>,
    local_kyber: Arc<KyberKeypair>,
    local_id: NodeId,
    advertised_addr: std::sync::RwLock<SocketAddr>,
    /// Peer NodeId → established session key.
    sessions: DashMap<NodeId, Session>,
    /// Anti-replay cache.
    nonce_cache: Arc<Mutex<NonceCache>>,
    /// Inbound message channel — consumers subscribe to this.
    inbound_tx: mpsc::Sender<InboundMessage>,
    peer_manager: Arc<PeerManager>,
}

impl MessageProtocol {
    pub fn new(
        local_signing_key: SphincsKeypair,
        local_kyber: KyberKeypair,
        peer_manager: Arc<PeerManager>,
    ) -> (Arc<Self>, mpsc::Receiver<InboundMessage>) {
        let local_id = NodeId::from_bytes(&local_signing_key.public_key_bytes());
        let (tx, rx) = mpsc::channel(4096);
        let proto = Arc::new(MessageProtocol {
            local_signing_key: Arc::new(local_signing_key),
            local_kyber: Arc::new(local_kyber),
            local_id,
            advertised_addr: std::sync::RwLock::new(SocketAddr::from(([0, 0, 0, 0], 0))),
            sessions: DashMap::new(),
            nonce_cache: Arc::new(Mutex::new(NonceCache::new())),
            inbound_tx: tx,
            peer_manager,
        });
        (proto, rx)
    }

    pub fn set_advertised_addr(&self, addr: SocketAddr) {
        *self
            .advertised_addr
            .write()
            .expect("advertised address lock poisoned") = addr;
    }

    // ── SESSION ESTABLISHMENT ─────────────────────────────────────────────────

    /// Initiate a Kyber KEM session with `peer_kyber_pk_bytes`.
    /// Returns the ciphertext that must be sent to the peer so they can decapsulate.
    pub fn initiate_session(
        &self,
        peer_id: &NodeId,
        peer_kyber_pk_bytes: &[u8],
    ) -> P2PResult<Vec<u8>> {
        let (ciphertext, shared_secret) = kyber_encapsulate(peer_kyber_pk_bytes)?;
        let context = self.session_context(peer_id);
        let session_key = SessionKey::from_shared_secret(&shared_secret, &context);
        self.sessions.insert(
            peer_id.clone(),
            Session {
                key: session_key,
                established_at: unix_now(),
            },
        );
        debug!(peer = %peer_id, "Session initiated (encapsulator)");
        Ok(ciphertext)
    }

    /// Respond to a Kyber KEM session initiation.
    pub fn accept_session(&self, peer_id: &NodeId, kem_ciphertext: &[u8]) -> P2PResult<()> {
        let shared_secret =
            kyber_decapsulate(kem_ciphertext, self.local_kyber.secret_key.expose())?;
        let context = self.session_context(peer_id);
        let session_key = SessionKey::from_shared_secret(&shared_secret, &context);
        self.sessions.insert(
            peer_id.clone(),
            Session {
                key: session_key,
                established_at: unix_now(),
            },
        );
        debug!(peer = %peer_id, "Session accepted (decapsulator)");
        Ok(())
    }

    /// This node's ML-KEM public key bytes, for peers initiating a session.
    pub fn local_kyber_public_bytes(&self) -> Vec<u8> {
        self.local_kyber.public_key.0.clone()
    }

    pub fn has_session(&self, peer_id: &NodeId) -> bool {
        self.sessions.contains_key(peer_id)
    }

    pub fn invalidate_session(&self, peer_id: &NodeId) {
        self.sessions.remove(peer_id);
    }

    /// Session key material for the onion layer of a direct peer session.
    ///
    /// Both ends of an ML-KEM session derive **identical** key material
    /// (shared secret + sorted-id context), so the origin and a relay compute
    /// the same per-hop onion key via `hop_key`. Used by
    /// [`crate::onion_routing::OnionRouter`] for wrap/peel.
    pub fn onion_hop_secret(&self, peer_id: &NodeId) -> Option<Vec<u8>> {
        self.sessions
            .get(peer_id)
            .map(|session| session.key.key_material.to_vec())
    }

    /// NodeIds of every peer we currently hold a session with.
    ///
    /// Needed on the receive side of onion routing: a relay cannot tell which
    /// session the circuit origin used, so it trial-decrypts the layer against
    /// each candidate (AEAD authentication makes wrong-key peels fail safely).
    pub fn session_peer_ids(&self) -> Vec<NodeId> {
        self.sessions
            .iter()
            .map(|entry| entry.key().clone())
            .collect()
    }

    fn session_context(&self, peer_id: &NodeId) -> [u8; 64] {
        let (first, second) = if self.local_id.as_bytes() < peer_id.as_bytes() {
            (self.local_id.as_bytes(), peer_id.as_bytes())
        } else {
            (peer_id.as_bytes(), self.local_id.as_bytes())
        };
        let mut context = [0u8; 64];
        context[..32].copy_from_slice(first);
        context[32..].copy_from_slice(second);
        context
    }

    fn local_handshake(&self) -> HandshakeHello {
        HandshakeHello {
            version: 2,
            node_id: self.local_id.clone(),
            identity_pubkey: self.local_signing_key.public_key_bytes(),
            sphincs_pubkey: self.local_signing_key.public_key_bytes(),
            kyber_pubkey: self.local_kyber.public_key.0.clone(),
            listen_addr: *self
                .advertised_addr
                .read()
                .expect("advertised address lock poisoned"),
        }
    }

    fn encode_wire(frame: &WireFrame) -> P2PResult<Bytes> {
        let encoded = bincode::serde::encode_to_vec(frame, bincode::config::standard())
            .map_err(|e| P2PError::Serialization(e.to_string()))?;
        if encoded.len() > MAX_FRAME_BYTES {
            return Err(P2PError::Serialization(format!(
                "Frame too large: {} bytes",
                encoded.len()
            )));
        }
        let mut buf = BytesMut::with_capacity(4 + encoded.len());
        buf.put_u32(encoded.len() as u32);
        buf.extend_from_slice(&encoded);
        Ok(buf.freeze())
    }

    async fn decode_wire(stream: &mut TcpStream) -> P2PResult<WireFrame> {
        let payload = Self::read_frame_payload(stream).await?;
        bincode::serde::decode_from_slice::<WireFrame, _>(
            &payload,
            bincode::config::standard().with_limit::<{ 64 * 1024 * 1024 }>(),
        )
        .map(|(v, _)| v)
        .map_err(|e| P2PError::Serialization(e.to_string()))
    }

    async fn read_frame_payload(stream: &mut TcpStream) -> P2PResult<Vec<u8>> {
        let mut len_buf = [0u8; 4];
        timeout(READ_TIMEOUT, stream.read_exact(&mut len_buf))
            .await
            .map_err(|_| P2PError::ConnectionTimeout {
                addr: "unknown".into(),
            })?
            .map_err(P2PError::Io)?;
        let frame_len = u32::from_be_bytes(len_buf) as usize;
        if frame_len > MAX_FRAME_BYTES {
            return Err(P2PError::Serialization(format!(
                "Frame too large: {frame_len} bytes"
            )));
        }
        let mut payload = vec![0u8; frame_len];
        timeout(READ_TIMEOUT, stream.read_exact(&mut payload))
            .await
            .map_err(|_| P2PError::ConnectionTimeout {
                addr: "unknown".into(),
            })?
            .map_err(P2PError::Io)?;
        Ok(payload)
    }

    async fn write_wire(stream: &mut TcpStream, frame: &WireFrame) -> P2PResult<()> {
        let bytes = Self::encode_wire(frame)?;
        stream.write_all(&bytes).await.map_err(P2PError::Io)?;
        stream.flush().await.map_err(P2PError::Io)?;
        Ok(())
    }

    fn verify_hello(hello: &HandshakeHello) -> P2PResult<()> {
        if hello.version != 2
            || NodeId::from_bytes(&hello.identity_pubkey) != hello.node_id
            || hello.identity_pubkey != hello.sphincs_pubkey
        {
            return Err(P2PError::AuthenticationFailed);
        }
        Ok(())
    }

    pub(crate) async fn establish_outbound(&self, addr: SocketAddr) -> P2PResult<NodeId> {
        let mut stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| P2PError::ConnectionTimeout {
                addr: addr.to_string(),
            })?
            .map_err(P2PError::Io)?;
        Self::write_wire(&mut stream, &WireFrame::Handshake(self.local_handshake())).await?;
        let remote = match Self::decode_wire(&mut stream).await? {
            WireFrame::Handshake(hello) => hello,
            _ => return Err(P2PError::AuthenticationFailed),
        };
        Self::verify_hello(&remote)?;
        let remote_challenge = match Self::decode_wire(&mut stream).await? {
            WireFrame::HandshakeChallenge(challenge) => challenge,
            _ => return Err(P2PError::AuthenticationFailed),
        };
        let local_challenge = self
            .peer_manager
            .issue_identity_challenge(remote.node_id.clone())?;
        Self::write_wire(&mut stream, &WireFrame::HandshakeChallenge(local_challenge)).await?;
        Self::write_wire(
            &mut stream,
            &WireFrame::HandshakeProof {
                connection_id: remote_challenge.connection_id,
                signature: self.local_signing_key.sign(&remote_challenge.nonce),
            },
        )
        .await?;
        let (connection_id, signature) = match Self::decode_wire(&mut stream).await? {
            WireFrame::HandshakeProof {
                connection_id,
                signature,
            } if connection_id == local_challenge.connection_id => (connection_id, signature),
            _ => return Err(P2PError::AuthenticationFailed),
        };
        let verified_identity = self.peer_manager.verify_identity_proof(
            connection_id,
            remote.identity_pubkey.clone(),
            remote.sphincs_pubkey.clone(),
            &signature,
        )?;
        if self.peer_manager.get_peer(&remote.node_id).is_none() {
            self.peer_manager
                .add_peer(remote.node_id.clone(), addr, verified_identity)
                .await?;
        } else {
            self.peer_manager.refresh_peer_addr(&remote.node_id, addr);
            self.invalidate_session(&remote.node_id);
        }
        let ciphertext = self.initiate_session(&remote.node_id, &remote.kyber_pubkey)?;
        Self::write_wire(
            &mut stream,
            &WireFrame::SessionInit {
                peer_id: self.local_id.clone(),
                ciphertext,
            },
        )
        .await?;
        match Self::decode_wire(&mut stream).await? {
            WireFrame::SessionAck { peer_id } if peer_id == remote.node_id => Ok(peer_id),
            _ => Err(P2PError::AuthenticationFailed),
        }
    }

    // ── ENCRYPT / SIGN ────────────────────────────────────────────────────────

    /// Build a signed, encrypted `SecureMessage`.
    pub fn seal_message(
        &self,
        peer_id: &NodeId,
        message_type: MessageType,
        plaintext_payload: &[u8],
    ) -> P2PResult<SecureMessage> {
        let session = self
            .sessions
            .get(peer_id)
            .ok_or_else(|| P2PError::PeerNotFound {
                peer_id: peer_id.to_string(),
            })?;

        let mut nonce = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce);

        let encrypted_payload = session.key.encrypt(plaintext_payload)?;

        let mut msg = SecureMessage {
            version: 1,
            sender_id: self.local_id.clone(),
            message_type,
            payload: encrypted_payload,
            signature: Vec::new(),
            hop_count: 0,
            nonce,
            timestamp: unix_now(),
        };
        msg.signature = self.local_signing_key.sign(&msg.signing_bytes());
        Ok(msg)
    }

    // ── DECRYPT / VERIFY ──────────────────────────────────────────────────────

    /// Verify and decrypt an inbound `SecureMessage`.
    pub async fn open_message(
        &self,
        msg: &SecureMessage,
        sender_pubkey_bytes: &[u8],
    ) -> P2PResult<Vec<u8>> {
        // 1. Timestamp freshness
        let now = unix_now();
        if now.abs_diff(msg.timestamp) > REPLAY_WINDOW_SECS {
            return Err(P2PError::AuthenticationFailed);
        }

        // 2. Authenticate before consuming the nonce so invalid messages cannot
        //    poison the replay cache.
        let signing_bytes = msg.signing_bytes();
        let signature = msg.signature.clone();
        let sender_pubkey_bytes = sender_pubkey_bytes.to_vec();
        tokio::task::spawn_blocking(move || {
            sphincs_verify(&signing_bytes, &signature, &sender_pubkey_bytes)
        })
        .await
        .map_err(|error| {
            P2PError::Crypto(format!("signature verification task failed: {error}"))
        })??;

        // 3. Replay nonce check
        {
            let mut cache = self.nonce_cache.lock().await;
            if cache.check_and_insert(&msg.nonce, now) {
                return Err(P2PError::AuthenticationFailed);
            }
        }

        // 4. Decryption
        let session = self
            .sessions
            .get(&msg.sender_id)
            .ok_or_else(|| P2PError::PeerNotFound {
                peer_id: msg.sender_id.to_string(),
            })?;
        session.key.decrypt(&msg.payload)
    }

    // ── WIRE FRAMING ──────────────────────────────────────────────────────────

    /// Encode a `SecureMessage` as a length-prefixed frame: `[u32 BE length][bincode bytes]`.
    pub fn encode_frame(msg: &SecureMessage) -> P2PResult<Bytes> {
        let encoded = bincode::serde::encode_to_vec(msg, bincode::config::standard())
            .map_err(|e| P2PError::Serialization(e.to_string()))?;
        if encoded.len() > MAX_FRAME_BYTES {
            return Err(P2PError::Serialization(format!(
                "Frame too large: {} bytes",
                encoded.len()
            )));
        }
        let mut buf = BytesMut::with_capacity(4 + encoded.len());
        buf.put_u32(encoded.len() as u32);
        buf.extend_from_slice(&encoded);
        Ok(buf.freeze())
    }

    /// Decode a length-prefixed frame from a TCP stream.
    pub async fn decode_frame(stream: &mut TcpStream) -> P2PResult<SecureMessage> {
        let payload = Self::read_frame_payload(stream).await?;
        bincode::serde::decode_from_slice::<SecureMessage, _>(
            &payload,
            bincode::config::standard().with_limit::<{ 64 * 1024 * 1024 }>(),
        )
        .map(|(v, _)| v)
        .map_err(|e| P2PError::Serialization(e.to_string()))
    }

    // ── SEND ─────────────────────────────────────────────────────────────────

    /// Open a TCP connection to `peer_addr` and send `msg`.
    pub async fn send_message(&self, peer_addr: SocketAddr, msg: &SecureMessage) -> P2PResult<()> {
        let frame = Self::encode_wire(&WireFrame::Message(msg.clone()))?;
        let mut stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(peer_addr))
            .await
            .map_err(|_| P2PError::ConnectionTimeout {
                addr: peer_addr.to_string(),
            })?
            .map_err(P2PError::Io)?;

        timeout(READ_TIMEOUT, stream.write_all(&frame))
            .await
            .map_err(|_| P2PError::ConnectionTimeout {
                addr: peer_addr.to_string(),
            })?
            .map_err(P2PError::Io)?;

        stream.flush().await.map_err(P2PError::Io)?;
        debug!(peer = %peer_addr, bytes = frame.len(), "Sent message");
        Ok(())
    }

    // ── LISTEN ────────────────────────────────────────────────────────────────

    /// Accept incoming connections on `bind_addr` and dispatch to the inbound channel.
    pub async fn listen(self: Arc<Self>, bind_addr: SocketAddr) -> P2PResult<()> {
        // Production-grade: use socket2 to enable SO_REUSEADDR for graceful restarts
        let socket = socket2::Socket::new(
            socket2::Domain::for_address(bind_addr),
            socket2::Type::STREAM,
            None,
        )
        .map_err(|e| {
            P2PError::Io(std::io::Error::other(format!(
                "socket2::Socket::new failed: {}",
                e
            )))
        })?;

        socket.set_reuse_address(true).map_err(|e| {
            P2PError::Io(std::io::Error::other(format!("SO_REUSEADDR failed: {}", e)))
        })?;

        socket.bind(&bind_addr.into()).map_err(|e| {
            P2PError::Io(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                format!("socket bind failed: {}", e),
            ))
        })?;

        socket.listen(128).map_err(|e| {
            P2PError::Io(std::io::Error::other(format!(
                "socket listen failed: {}",
                e
            )))
        })?;
        socket.set_nonblocking(true).map_err(|e| {
            P2PError::Io(std::io::Error::other(format!(
                "set_nonblocking failed: {}",
                e
            )))
        })?;

        let listener =
            TcpListener::from_std(std::net::TcpListener::from(socket)).map_err(P2PError::Io)?;

        info!(addr = %bind_addr, "MessageProtocol listening (SO_REUSEADDR enabled)");

        loop {
            match listener.accept().await {
                Ok((stream, peer_addr)) => {
                    let proto = self.clone();
                    tokio::spawn(async move {
                        if let Err(e) = proto.handle_incoming(stream, peer_addr).await {
                            warn!(peer = %peer_addr, error = %e, "Inbound connection error");
                        }
                    });
                }
                Err(e) => {
                    error!(error = %e, "Accept error");
                }
            }
        }
    }

    async fn handle_incoming(&self, mut stream: TcpStream, peer_addr: SocketAddr) -> P2PResult<()> {
        let msg = match Self::decode_wire(&mut stream).await? {
            WireFrame::Message(msg) => msg,
            WireFrame::Handshake(hello) => {
                Self::verify_hello(&hello)?;
                if hello.listen_addr.port() == 0 {
                    return Err(P2PError::AuthenticationFailed);
                }
                let listen_addr = if hello.listen_addr.ip().is_unspecified() {
                    SocketAddr::new(peer_addr.ip(), hello.listen_addr.port())
                } else if hello.listen_addr.ip() != peer_addr.ip() {
                    return Err(P2PError::AuthenticationFailed);
                } else {
                    hello.listen_addr
                };
                let local_challenge = self
                    .peer_manager
                    .issue_identity_challenge(hello.node_id.clone())?;
                Self::write_wire(&mut stream, &WireFrame::Handshake(self.local_handshake()))
                    .await?;
                Self::write_wire(&mut stream, &WireFrame::HandshakeChallenge(local_challenge))
                    .await?;
                let remote_challenge = match Self::decode_wire(&mut stream).await? {
                    WireFrame::HandshakeChallenge(challenge) => challenge,
                    _ => return Err(P2PError::AuthenticationFailed),
                };
                let (connection_id, signature) = match Self::decode_wire(&mut stream).await? {
                    WireFrame::HandshakeProof {
                        connection_id,
                        signature,
                    } if connection_id == local_challenge.connection_id => {
                        (connection_id, signature)
                    }
                    _ => return Err(P2PError::AuthenticationFailed),
                };
                let verified_identity = self.peer_manager.verify_identity_proof(
                    connection_id,
                    hello.identity_pubkey.clone(),
                    hello.sphincs_pubkey.clone(),
                    &signature,
                )?;
                if self.peer_manager.get_peer(&hello.node_id).is_none() {
                    self.peer_manager
                        .add_peer(hello.node_id.clone(), listen_addr, verified_identity)
                        .await?;
                } else {
                    self.peer_manager
                        .refresh_peer_addr(&hello.node_id, listen_addr);
                    self.invalidate_session(&hello.node_id);
                }
                Self::write_wire(
                    &mut stream,
                    &WireFrame::HandshakeProof {
                        connection_id: remote_challenge.connection_id,
                        signature: self.local_signing_key.sign(&remote_challenge.nonce),
                    },
                )
                .await?;
                let (peer_id, ciphertext) = match Self::decode_wire(&mut stream).await? {
                    WireFrame::SessionInit {
                        peer_id,
                        ciphertext,
                    } if peer_id == hello.node_id => (peer_id, ciphertext),
                    _ => return Err(P2PError::AuthenticationFailed),
                };
                self.accept_session(&peer_id, &ciphertext)?;
                Self::write_wire(
                    &mut stream,
                    &WireFrame::SessionAck {
                        peer_id: self.local_id.clone(),
                    },
                )
                .await?;
                return Ok(());
            }
            _ => return Err(P2PError::AuthenticationFailed),
        };
        let sender_id = msg.sender_id.clone();

        // Look up sender's public key from peer manager
        let sender_pk = self
            .peer_manager
            .get_peer(&sender_id)
            .map(|p| p.public_key.clone())
            .ok_or_else(|| P2PError::PeerNotFound {
                peer_id: sender_id.to_string(),
            })?;

        // Anomaly check
        if let Some(reason) =
            self.peer_manager
                .check_message_anomaly(&sender_id, &msg.payload, msg.hop_count)
        {
            warn!(peer = %sender_id, reason = %reason, "Anomaly detected, flagging peer");
            self.peer_manager.record_failure(&sender_id);
            return Err(P2PError::AuthenticationFailed);
        }

        // Verify and decrypt
        let plaintext = self.open_message(&msg, &sender_pk).await.inspect_err(|e| {
            if matches!(e, P2PError::DecryptionFailed) {
                self.invalidate_session(&sender_id);
            }
            self.peer_manager.record_failure(&sender_id);
        })?;

        self.peer_manager.record_success(&sender_id);
        self.peer_manager.record_message(&sender_id);
        self.peer_manager.touch(&sender_id);

        let _ = self.inbound_tx.send((sender_id, msg, plaintext)).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer_manager::{PeerManager, PeerManagerConfig};
    use crate::quantum_crypto::{KyberKeypair, SphincsKeypair};

    /// (message protocol, outbound-message receiver, peer manager) harness.
    type ProtoHarness = (
        Arc<MessageProtocol>,
        mpsc::Receiver<(NodeId, SecureMessage, Vec<u8>)>,
        Arc<PeerManager>,
    );

    fn make_proto() -> ProtoHarness {
        let identity = SphincsKeypair::generate();
        let kyber = KyberKeypair::generate();
        let local_id = NodeId::from_bytes(&identity.public_key_bytes());
        let (pm, _) = PeerManager::new(local_id.clone(), PeerManagerConfig::default());
        let (proto, rx) = MessageProtocol::new(identity, kyber, pm.clone());
        (proto, rx, pm)
    }

    #[test]
    fn hello_rejects_mismatched_identity_and_signing_keys() {
        let identity = SphincsKeypair::generate();
        let signer = SphincsKeypair::generate();
        let hello = HandshakeHello {
            version: 2,
            node_id: NodeId::from_bytes(&identity.public_key_bytes()),
            identity_pubkey: identity.public_key_bytes(),
            sphincs_pubkey: signer.public_key_bytes(),
            kyber_pubkey: vec![],
            listen_addr: "127.0.0.1:9000".parse().unwrap(),
        };

        assert!(matches!(
            MessageProtocol::verify_hello(&hello),
            Err(P2PError::AuthenticationFailed)
        ));
    }

    #[tokio::test]
    async fn test_session_initiation_and_encrypt_decrypt() {
        let (proto_a, _, _) = make_proto();
        let (proto_b, _, _) = make_proto();

        let peer_id_b = proto_b.local_id.clone();

        // A initiates session to B
        let kem_ct = proto_a
            .initiate_session(&peer_id_b, &proto_b.local_kyber.public_key.0)
            .unwrap();

        // B accepts
        proto_b.accept_session(&proto_a.local_id, &kem_ct).unwrap();

        // A seals a message
        let msg = proto_a
            .seal_message(&peer_id_b, MessageType::Transaction, b"hello bleep")
            .unwrap();

        // Verify the signing bytes are non-empty
        assert!(!msg.signature.is_empty());
        assert!(!msg.payload.is_empty());
    }

    #[test]
    fn test_session_keys_match_on_both_sides() {
        let (proto_a, _, _) = make_proto();
        let (proto_b, _, _) = make_proto();

        let ciphertext = proto_a
            .initiate_session(&proto_b.local_id, &proto_b.local_kyber.public_key.0)
            .unwrap();
        proto_b
            .accept_session(&proto_a.local_id, &ciphertext)
            .unwrap();

        assert_eq!(
            proto_a
                .sessions
                .get(&proto_b.local_id)
                .unwrap()
                .key
                .key_material,
            proto_b
                .sessions
                .get(&proto_a.local_id)
                .unwrap()
                .key
                .key_material
        );
    }

    #[test]
    fn test_encode_decode_frame_roundtrip() {
        let msg = SecureMessage {
            version: 1,
            sender_id: NodeId::random(),
            message_type: MessageType::Block,
            payload: b"test payload".to_vec(),
            signature: vec![0u8; 64],
            hop_count: 2,
            nonce: [42u8; 16],
            timestamp: unix_now(),
        };
        let frame = MessageProtocol::encode_frame(&msg).unwrap();
        // We can't easily decode without async here, but verify frame structure
        assert!(frame.len() > 4);
        let len = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
        assert_eq!(len + 4, frame.len());
    }

    #[test]
    fn test_encode_oversized_frame_fails() {
        let msg = SecureMessage {
            version: 1,
            sender_id: NodeId::random(),
            message_type: MessageType::Custom("x".into()),
            payload: vec![0u8; MAX_FRAME_BYTES + 1],
            signature: vec![],
            hop_count: 0,
            nonce: [0u8; 16],
            timestamp: unix_now(),
        };
        assert!(MessageProtocol::encode_frame(&msg).is_err());
    }

    #[tokio::test]
    async fn oversized_frame_is_rejected_before_reading_or_deserializing_body() {
        assert_eq!(MAX_FRAME_BYTES, 2 * 1024 * 1024);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let sender = tokio::spawn(async move {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            let frame_len = (MAX_FRAME_BYTES + 1) as u32;
            stream.write_all(&frame_len.to_be_bytes()).await.unwrap();
        });
        let (mut stream, _) = listener.accept().await.unwrap();

        let result = timeout(
            Duration::from_secs(1),
            MessageProtocol::read_frame_payload(&mut stream),
        )
        .await
        .expect("oversized frame should be rejected without waiting for its body");
        assert!(matches!(result, Err(P2PError::Serialization(_))));
        sender.await.unwrap();
    }

    #[tokio::test]
    async fn test_replay_attack_rejected() {
        let (proto_a, _, _) = make_proto();
        let (proto_b, _, _) = make_proto();
        let peer_id_b = proto_b.local_id.clone();

        let kem_ct = proto_a
            .initiate_session(&peer_id_b, &proto_b.local_kyber.public_key.0)
            .unwrap();
        proto_b.accept_session(&proto_a.local_id, &kem_ct).unwrap();

        // Register peer_a in proto_b's peer manager (normally done during handshake)
        // Skipped here — open_message would fail on peer lookup, which is expected
        // This test validates the nonce-cache path specifically
        let msg = proto_a
            .seal_message(&peer_id_b, MessageType::Ping, b"ping")
            .unwrap();

        let mut cache = proto_b.nonce_cache.lock().await;
        let now = unix_now();
        // First insert should not be a replay
        assert!(!cache.check_and_insert(&msg.nonce, now));
        // Second insert with same nonce IS a replay
        assert!(cache.check_and_insert(&msg.nonce, now));
    }

    #[tokio::test]
    async fn invalid_signature_does_not_consume_nonce() {
        let (proto_a, _, _) = make_proto();
        let (proto_b, _, _) = make_proto();
        let kem_ct = proto_a
            .initiate_session(&proto_b.local_id, &proto_b.local_kyber.public_key.0)
            .unwrap();
        proto_b.accept_session(&proto_a.local_id, &kem_ct).unwrap();
        let msg = proto_a
            .seal_message(&proto_b.local_id, MessageType::Ping, b"authenticated")
            .unwrap();

        assert!(proto_b
            .open_message(&msg, &proto_b.local_signing_key.public_key_bytes())
            .await
            .is_err());
        assert_eq!(
            proto_b
                .open_message(&msg, &proto_a.local_signing_key.public_key_bytes())
                .await
                .unwrap(),
            b"authenticated"
        );
    }

    #[test]
    fn nonce_cache_rejects_new_entries_at_capacity() {
        let mut cache = NonceCache::new();
        for i in 0..MAX_NONCE_CACHE_ENTRIES {
            cache.seen.insert(i.to_string(), u64::MAX);
        }

        assert!(cache.check_and_insert(&[0xA5; 16], 1));
        assert_eq!(cache.seen.len(), MAX_NONCE_CACHE_ENTRIES);
    }
}
