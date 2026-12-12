use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Instant;

use dashmap::DashMap;
use x25519_dalek::PublicKey;

use crate::crypto::session::Session;
use crate::routing::allowed_ips::{IpNetwork, PeerId};
use crate::routing::endpoint::EndpointTracker;

/// Per-peer state stored in the peer table.
pub struct PeerEntry {
    pub static_public: PublicKey,
    pub fingerprint: String,
    pub peer_id: PeerId,
    pub session: parking_lot::RwLock<Option<Arc<Session>>>,
    pub endpoint: parking_lot::RwLock<Option<EndpointTracker>>,
    pub allowed_ips: Vec<IpNetwork>,
    pub persistent_keepalive: Option<u64>,
    pub alias: Option<String>,
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub last_handshake: parking_lot::RwLock<Option<Instant>>,
    pub pending_cookie: parking_lot::RwLock<Option<[u8; 16]>>,
}

/// Concurrent peer table indexed by PeerId and public key.
pub struct PeerTable {
    by_id: DashMap<PeerId, Arc<PeerEntry>>,
    by_public_key: DashMap<[u8; 32], PeerId>,
    next_id: std::sync::atomic::AtomicU32,
}

impl PeerTable {
    pub fn new() -> Self {
        Self {
            by_id: DashMap::new(),
            by_public_key: DashMap::new(),
            next_id: std::sync::atomic::AtomicU32::new(0),
        }
    }

    /// Allocate the next unused PeerId.
    pub fn next_peer_id(&self) -> PeerId {
        // Find the current max peer id, then go one higher.
        let max_existing = self
            .by_id
            .iter()
            .map(|e| e.key().0)
            .max()
            .map(|m| m + 1)
            .unwrap_or(0);
        let candidate = self
            .next_id
            .fetch_max(max_existing, std::sync::atomic::Ordering::Relaxed)
            .max(max_existing);
        PeerId(
            self.next_id
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                .max(candidate),
        )
    }

    /// Remove a peer by its public key bytes. Returns the removed entry if found.
    pub fn remove_by_public_key(&self, key: &[u8; 32]) -> Option<Arc<PeerEntry>> {
        if let Some((_, peer_id)) = self.by_public_key.remove(key) {
            self.by_id.remove(&peer_id).map(|(_, entry)| entry)
        } else {
            None
        }
    }

    /// Insert a new peer into the table.
    pub fn insert(&self, entry: PeerEntry) {
        let peer_id = entry.peer_id;
        let pub_key_bytes = *entry.static_public.as_bytes();
        let arc_entry = Arc::new(entry);
        self.by_id.insert(peer_id, arc_entry);
        self.by_public_key.insert(pub_key_bytes, peer_id);
    }

    /// Look up a peer by its PeerId.
    pub fn get_by_id(&self, id: PeerId) -> Option<Arc<PeerEntry>> {
        self.by_id.get(&id).map(|v| Arc::clone(v.value()))
    }

    /// Look up a peer by its static public key bytes.
    pub fn get_by_public_key(&self, key: &PublicKey) -> Option<Arc<PeerEntry>> {
        let key_bytes = *key.as_bytes();
        let peer_id = self.by_public_key.get(&key_bytes)?;
        self.get_by_id(*peer_id.value())
    }

    /// Iterate over all peers.
    pub fn iter(&self) -> impl Iterator<Item = Arc<PeerEntry>> + '_ {
        self.by_id.iter().map(|entry| Arc::clone(entry.value()))
    }
}

impl Default for PeerTable {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::fingerprint::Fingerprint;
    use x25519_dalek::StaticSecret;

    fn make_keypair(seed: u8) -> (StaticSecret, PublicKey) {
        let mut key_bytes = [0u8; 32];
        key_bytes[0] = seed;
        for (i, byte) in key_bytes.iter_mut().enumerate().skip(1) {
            *byte = seed.wrapping_mul(i as u8).wrapping_add(seed);
        }
        let secret = StaticSecret::from(key_bytes);
        let public = PublicKey::from(&secret);
        (secret, public)
    }

    fn make_peer_entry(seed: u8, peer_id: u32) -> PeerEntry {
        let (_secret, public) = make_keypair(seed);
        let fp = Fingerprint::from_public_key(&public);
        PeerEntry {
            static_public: public,
            fingerprint: fp.to_string(),
            peer_id: PeerId(peer_id),
            session: parking_lot::RwLock::new(None),
            endpoint: parking_lot::RwLock::new(None),
            allowed_ips: Vec::new(),
            persistent_keepalive: None,
            alias: None,
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            last_handshake: parking_lot::RwLock::new(None),
            pending_cookie: parking_lot::RwLock::new(None),
        }
    }

    #[test]
    fn insert_and_get_by_id_roundtrip() {
        let table = PeerTable::new();
        let entry = make_peer_entry(1, 100);
        let peer_id = entry.peer_id;

        table.insert(entry);

        let found = table.get_by_id(peer_id).expect("peer should be found");
        assert_eq!(found.peer_id, PeerId(100));
    }

    #[test]
    fn get_by_public_key_works() {
        let table = PeerTable::new();
        let (_secret, public) = make_keypair(2);
        let fp = Fingerprint::from_public_key(&public);
        let entry = PeerEntry {
            static_public: public,
            fingerprint: fp.to_string(),
            peer_id: PeerId(200),
            session: parking_lot::RwLock::new(None),
            endpoint: parking_lot::RwLock::new(None),
            allowed_ips: Vec::new(),
            persistent_keepalive: None,
            alias: None,
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            last_handshake: parking_lot::RwLock::new(None),
            pending_cookie: parking_lot::RwLock::new(None),
        };

        table.insert(entry);

        let found = table
            .get_by_public_key(&public)
            .expect("peer should be found by pubkey");
        assert_eq!(found.peer_id, PeerId(200));
    }

    #[test]
    fn get_by_id_missing_returns_none() {
        let table = PeerTable::new();
        assert!(table.get_by_id(PeerId(999)).is_none());
    }

    #[test]
    fn iter_returns_all_peers() {
        let table = PeerTable::new();
        table.insert(make_peer_entry(10, 1));
        table.insert(make_peer_entry(20, 2));
        table.insert(make_peer_entry(30, 3));

        let peers: Vec<_> = table.iter().collect();
        assert_eq!(peers.len(), 3);
    }
}
