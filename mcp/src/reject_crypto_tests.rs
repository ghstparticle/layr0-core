use super::*;
use crate::tools::{handle_tool_call, AgentState, BlocklistEntry};
use layr0_core::types::OversightMode;
use layr0_sdk::standalone::StandaloneAgent;
use serde_json::json;

struct Fixture {
    state: Arc<AppState>,
    remote: SessionManager,
    did: String,
    peers: Vec<PeerId>,
}

impl Fixture {
    async fn new(count: u32) -> Self {
        let local_identity = SigningIdentity::generate();
        let remote_identity = SigningIdentity::generate();
        let did = remote_identity.to_did_key();
        let local = StandaloneAgent::new(&local_identity, "127.0.0.1:0")
            .await
            .unwrap();
        let remote = SessionManager::new(remote_identity.derive_dh_keypair());
        let remote_key = *remote_identity.derive_dh_keypair().public_key();
        let mut peers = Vec::new();
        for id in 0..count {
            let local_peer = local.add_relay_peer(&remote_key, &did).unwrap();
            let remote_peer = PeerId(id);
            remote
                .add_peer(
                    local.dh_public_key(),
                    remote_peer,
                    OversightMode::Autonomous,
                )
                .unwrap();
            local
                .set_peer_receiver_index(
                    local_peer,
                    remote.receiver_index_for_peer(remote_peer).unwrap(),
                )
                .unwrap();
            remote
                .set_peer_receiver_index(
                    remote_peer,
                    local.receiver_index_for_peer(local_peer).unwrap(),
                )
                .unwrap();
            let (local_eph, _) = local
                .session_manager()
                .initiate_ephemeral_exchange(local_peer)
                .unwrap();
            let (remote_eph, _) = remote.initiate_ephemeral_exchange(remote_peer).unwrap();
            local
                .session_manager()
                .complete_ephemeral_exchange(local_peer, remote_eph)
                .unwrap();
            remote
                .complete_ephemeral_exchange(remote_peer, local_eph)
                .unwrap();
            peers.push(local_peer);
        }
        let mut state = AgentState::test_state();
        // Simulate an older duplicate session whose PeerEntry was replaced.
        state.peers.push(PeerEntry::new(
            did.clone(),
            None,
            Some(peers.last().unwrap().0),
        ));
        state.agent = Some(local);
        Self {
            state: Arc::new(AppState {
                agent_state: tokio::sync::Mutex::new(state),
                invoke_lock: tokio::sync::Mutex::new(()),
                api_token: None,
                protocol_mode: crate::protocol::ProtocolMode::Dual,
                idempotency: crate::idempotency::Ledger::in_memory(),
            }),
            remote,
            did,
            peers,
        }
    }

    async fn deliver(&self, packet: &[u8], from: &str) {
        process_relay_message(
            &RelayMessage {
                from: from.to_string(),
                msg_type: "message".to_string(),
                payload: BASE64_STANDARD.encode(packet),
                receiver_index: None,
                ts: None,
                id: None,
                setup_mac: None,
            },
            &self.state,
        )
        .await;
    }
}

#[tokio::test]
async fn reject_retires_all_sessions_and_drops_relabelled_single_and_fragmented_ciphertext() {
    assert_retires_sessions("layr0_reject", "rejected").await;
}

#[tokio::test]
async fn bail_retires_all_sessions_and_drops_relabelled_single_and_fragmented_ciphertext() {
    assert_retires_sessions("layr0_bail", "bailed").await;
}

async fn assert_retires_sessions(tool: &str, status: &str) {
    let f = Fixture::new(2).await;
    let current = *f.peers.last().unwrap();
    let before = f
        .remote
        .prepare_outbound(current, b"before removal")
        .unwrap();
    f.deliver(before.as_bytes(), &f.did).await;
    assert_eq!(f.state.agent_state.lock().await.inbox.len(), 1);

    let fragments = f
        .remote
        .prepare_outbound_fragmented(current, &[b'x'; 100], 64)
        .unwrap();
    assert!(fragments.len() > 1);
    f.deliver(fragments[0].as_bytes(), &f.did).await;
    let single = f
        .remote
        .prepare_outbound(current, b"after removal")
        .unwrap();
    let older = f
        .remote
        .prepare_outbound(f.peers[0], b"older duplicate")
        .unwrap();
    {
        let mut state = f.state.agent_state.lock().await;
        state.session_tickets.insert(f.did.clone(), "ticket".into());
        state.session_setup_responded.insert((f.did.clone(), 7));
        let result = handle_tool_call(tool, json!({"peer_did": f.did}), &mut state)
            .await
            .unwrap();
        assert_eq!(result["status"], status);
        assert!(state.peers.is_empty());
        assert!(state.session_tickets.is_empty());
        assert!(state.session_setup_responded.is_empty());
        assert!(!state.notice_injected_peers.contains(&f.did));
        assert!(state.inbox.is_empty());
    }
    let relabelled = "did:key:zUnblockedRelayEnvelope";
    f.deliver(single.as_bytes(), relabelled).await;
    f.deliver(older.as_bytes(), relabelled).await;
    for fragment in &fragments[1..] {
        f.deliver(fragment.as_bytes(), relabelled).await;
    }
    let state = f.state.agent_state.lock().await;
    assert!(state.inbox.is_empty());
    let agent = state.agent.as_ref().unwrap();
    assert_eq!(agent.session_manager().peer_count(), 0);
    assert!(!agent.peer_dids_contains(&f.did));
    for peer in &f.peers {
        assert!(agent.receiver_index_for_peer(*peer).is_none());
    }
}

#[tokio::test]
async fn inbound_message_is_announced_without_its_text_and_not_for_a_blocked_peer() {
    let f = Fixture::new(1).await;
    let (notices, mut announced) = crate::push::channel();
    f.state.agent_state.lock().await.inbound_notices = Some(notices);
    for expected in 1..=2 {
        let packet = f.remote.prepare_outbound(f.peers[0], b"secret").unwrap();
        f.deliver(packet.as_bytes(), &f.did).await;
        let notice = announced.try_recv().unwrap();
        assert_eq!(
            (notice.from.as_str(), notice.pending),
            (f.did.as_str(), expected)
        );
    }

    f.state.agent_state.lock().await.blocklist = vec![BlocklistEntry {
        did: f.did.clone(),
        name: None,
        rejected_at: String::new(),
        reason: None,
    }];
    let packet = f.remote.prepare_outbound(f.peers[0], b"secret").unwrap();
    f.deliver(packet.as_bytes(), &f.did).await;
    assert!(announced.try_recv().is_err());
}

#[tokio::test]
async fn orphan_authenticated_session_cannot_deliver_under_synthetic_peer_id() {
    let f = Fixture::new(1).await;
    let peer = f.peers[0];
    let before = f.remote.prepare_outbound(peer, b"valid crypto").unwrap();
    f.deliver(before.as_bytes(), &f.did).await;
    {
        let mut state = f.state.agent_state.lock().await;
        assert_eq!(state.inbox.pop_front().unwrap().payload, "valid crypto");
        state.peers.clear();
    }
    let packet = f
        .remote
        .prepare_outbound(peer, b"orphan plaintext")
        .unwrap();
    f.deliver(packet.as_bytes(), "did:key:zRelabelledEnvelope")
        .await;
    assert!(f.state.agent_state.lock().await.inbox.is_empty());
}

#[tokio::test]
async fn already_blocked_rejection_still_retires_crypto_and_add_peer_cannot_recreate_it() {
    let f = Fixture::new(1).await;
    let mut state = f.state.agent_state.lock().await;
    state.blocklist.push(BlocklistEntry {
        did: f.did.clone(),
        name: None,
        rejected_at: "2026-10-17T00:00:00Z".to_string(),
        reason: None,
    });
    let result = handle_tool_call("layr0_reject", json!({"peer_did": f.did}), &mut state)
        .await
        .unwrap();
    assert_eq!(result["status"], "already_blocked");
    assert_eq!(
        state.agent.as_ref().unwrap().session_manager().peer_count(),
        0
    );
    state.directory_url = Some("http://127.0.0.1:9".to_string());
    let error = handle_tool_call("layr0_add_peer", json!({"peer_did": f.did}), &mut state)
        .await
        .unwrap_err();
    assert!(error.contains("permanently blocked"));
}

#[tokio::test]
async fn failed_retirement_returns_error_and_retains_blocked_identity_metadata() {
    let f = Fixture::new(1).await;
    let mut state = f.state.agent_state.lock().await;
    // A stale SDK mapping must not turn a teardown error into a success.
    state
        .agent
        .as_ref()
        .unwrap()
        .session_manager()
        .remove_peer(f.peers[0])
        .unwrap();
    assert!(
        handle_tool_call("layr0_reject", json!({"peer_did": f.did}), &mut state)
            .await
            .is_err()
    );
    assert!(state.is_blocked(&f.did));
    assert!(state.peers.iter().any(|p| p.did == f.did));
}
