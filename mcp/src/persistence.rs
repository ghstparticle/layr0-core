//! Peer list persistence for auto-recovery after restart.
//!
//! Saves the list of known peers (DIDs) to disk. On restart, the agent
//! auto-adds these peers and initiates session setup without requiring
//! manual `layr0_add_peer` calls.
//!
//! This does NOT persist crypto session keys — sessions are re-established
//! from scratch. The benefit is automatic peer recovery instead of silent
//! connectivity loss.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tracing::{info, warn};

#[derive(Serialize, Deserialize, Default)]
pub struct PersistedState {
    pub peers: Vec<PersistedPeer>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct PersistedPeer {
    pub did: String,
    pub name: Option<String>,
}

fn state_path() -> PathBuf {
    match crate::tools::config_dir() {
        Ok(dir) => dir.join("peers.json"),
        Err(_) => PathBuf::from("/tmp/.config/layr0/peers.json"),
    }
}

pub fn save_peers(peers: &[PersistedPeer]) {
    let path = state_path();
    save_peers_at(&path, peers);
}

pub fn save_peers_in(state_dir: &Path, peers: &[PersistedPeer]) {
    save_peers_at(&state_dir.join("peers.json"), peers);
}

fn save_peers_at(path: &Path, peers: &[PersistedPeer]) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    let state = PersistedState {
        peers: peers.to_vec(),
    };
    match serde_json::to_string_pretty(&state) {
        Ok(json) => match std::fs::write(path, json) {
            Ok(_) => info!(path = %path.display(), count = peers.len(), "saved peer list"),
            Err(e) => warn!(error = %e, "failed to save peer list"),
        },
        Err(e) => warn!(error = %e, "failed to serialize peer list"),
    }
}

pub fn load_peers() -> Vec<PersistedPeer> {
    let path = state_path();
    load_peers_at(&path)
}

pub fn load_peers_in(state_dir: &Path) -> Vec<PersistedPeer> {
    load_peers_at(&state_dir.join("peers.json"))
}

fn load_peers_at(path: &Path) -> Vec<PersistedPeer> {
    match std::fs::read_to_string(path) {
        Ok(json) => match serde_json::from_str::<PersistedState>(&json) {
            Ok(state) => {
                info!(path = %path.display(), count = state.peers.len(), "loaded peer list from disk");
                state.peers
            }
            Err(e) => {
                warn!(error = %e, "failed to parse peer list");
                Vec::new()
            }
        },
        Err(_) => Vec::new(), // File doesn't exist yet — normal on first run
    }
}
