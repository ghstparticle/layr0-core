use super::*;
use std::sync::Mutex;

struct Fixture {
    client: SessionManager,
    server: SessionManager,
    client_peer: PeerId,
    server_peer: PeerId,
    caller_did: String,
    slots: ServerPeerSlots,
}

impl Fixture {
    fn new(mode: OversightMode) -> Self {
        let receiver = SigningIdentity::generate();
        let receiver_dh = receiver.derive_dh_keypair();
        let receiver_public = *receiver_dh.public_key();
        let server = SessionManager::new(receiver_dh);
        let caller = SigningIdentity::generate();
        let caller_did = caller.to_did_key();
        let client = SessionManager::new(caller.derive_dh_keypair());
        let client_peer = PeerId(1);
        client
            .add_peer(&receiver_public, client_peer, OversightMode::Autonomous)
            .unwrap();
        let client_recv = client.receiver_index_for_peer(client_peer).unwrap();
        let mac = client
            .session_setup_mac(client_peer, SetupRole::Initiator, client_recv.0)
            .unwrap();
        let mut slots = ServerPeerSlots::default();
        let admission = admit_session_setup(
            &server,
            &mut slots,
            &caller_did,
            client_recv.0,
            Some(&BASE64_STANDARD.encode(mac)),
            &client.session_setup_payload(client_peer).unwrap(),
            &OversightConfig {
                default_mode: mode,
                per_peer: HashMap::new(),
            },
        );
        let SetupAdmission::Admitted(server_peer) = admission else {
            panic!("synthetic setup must authenticate before testing sender attribution");
        };
        server
            .set_peer_receiver_index(server_peer, client_recv)
            .unwrap();
        let server_recv = server.receiver_index_for_peer(server_peer).unwrap();
        let server_payload = server.session_setup_payload(server_peer).unwrap();
        let server_mac = server
            .session_setup_mac(server_peer, SetupRole::Responder, server_recv.0)
            .unwrap();
        client
            .accept_peer_setup(
                client_peer,
                SetupRole::Responder,
                decode_setup_payload(&server_payload).unwrap(),
                server_recv,
                &server_mac,
            )
            .unwrap();
        slots.peer_activity.clear();
        Self {
            client,
            server,
            client_peer,
            server_peer,
            caller_did,
            slots,
        }
    }

    fn packet(&self) -> Vec<u8> {
        self.client
            .prepare_outbound(self.client_peer, b"synthetic echo request")
            .unwrap()
            .as_bytes()
            .to_vec()
    }
}

#[derive(Default)]
struct RecordingHandler {
    callers: Mutex<Vec<String>>,
}

impl OversightHandler for RecordingHandler {
    fn decide(&self, action: OversightAction, peer_did: &str) -> OversightDisposition {
        self.callers.lock().unwrap().push(peer_did.into());
        DefaultOversightHandler.decide(action, peer_did)
    }
}

#[test]
fn authenticated_message_routes_oversight_and_reply_to_admitted_did() {
    let mut fixture = Fixture::new(OversightMode::Monitored);
    let packet = fixture.packet();
    let relay_message = RelayMessage {
        from: SigningIdentity::generate().to_did_key(),
        payload: BASE64_STANDARD.encode(&packet),
        msg_type: "message".into(),
        receiver_index: None,
        ts: None,
        id: None,
        setup_mac: None,
    };
    let ciphertext = BASE64_STANDARD.decode(&relay_message.payload).unwrap();
    let handler = RecordingHandler::default();
    // This is the production serve-loop boundary. It accepts ciphertext and
    // authenticated admission state, never the untrusted relay sender label.
    let inbound =
        process_server_message(&fixture.server, &mut fixture.slots, &ciphertext, &handler)
            .unwrap()
            .unwrap();
    assert_eq!(inbound.sender_did, fixture.caller_did);
    assert_ne!(inbound.sender_did, relay_message.from);
    assert_eq!(inbound.peer_id, fixture.server_peer);
    assert_eq!(
        *handler.callers.lock().unwrap(),
        vec![fixture.caller_did.clone()]
    );
    assert!(fixture.slots.peer_activity.contains_key(&inbound.peer_id));
    let encrypted_reply =
        encrypt_fragmented(&fixture.server, inbound.peer_id, &inbound.plaintext).unwrap();
    let (reply_peer, reply, _) =
        process_inbound_message(&fixture.client, encrypted_reply[0].as_bytes())
            .unwrap()
            .unwrap();
    assert_eq!(reply_peer, fixture.client_peer);
    assert_eq!(reply, b"synthetic echo request");
    // Replaying the same ciphertext must still fail before invoking oversight.
    assert!(
        process_server_message(&fixture.server, &mut fixture.slots, &ciphertext, &handler).is_err()
    );
    assert_eq!(handler.callers.lock().unwrap().len(), 1);
}

#[test]
fn missing_or_ambiguous_sender_mapping_drops_before_callback_and_activity() {
    for ambiguous in [false, true] {
        let mut fixture = Fixture::new(OversightMode::Autonomous);
        let packet = fixture.packet();
        if ambiguous {
            fixture.slots.peers.insert(
                SigningIdentity::generate().to_did_key(),
                fixture.server_peer,
            );
        } else {
            fixture.slots.peers.clear();
        }
        let handler = RecordingHandler::default();
        assert!(
            process_server_message(&fixture.server, &mut fixture.slots, &packet, &handler)
                .unwrap()
                .is_none()
        );
        assert!(handler.callers.lock().unwrap().is_empty());
        assert!(fixture.slots.peer_activity.is_empty());
    }
}

#[test]
fn blocked_and_gated_messages_do_not_refresh_activity_or_reply() {
    for mode in [OversightMode::Blocked, OversightMode::Gated] {
        let mut fixture = Fixture::new(mode);
        let packet = fixture.packet();
        let handler = RecordingHandler::default();
        assert!(
            process_server_message(&fixture.server, &mut fixture.slots, &packet, &handler)
                .unwrap()
                .is_none()
        );
        assert_eq!(*handler.callers.lock().unwrap(), vec![fixture.caller_did]);
        assert!(fixture.slots.peer_activity.is_empty());
    }
}

#[test]
fn buffered_fragments_do_not_invoke_oversight_or_refresh_activity() {
    let mut fixture = Fixture::new(OversightMode::Autonomous);
    let payload = vec![0xA5; RELAY_FRAGMENT_BUDGET * 3];
    let packets = encrypt_fragmented(&fixture.client, fixture.client_peer, &payload).unwrap();
    assert!(packets.len() > 1);
    let handler = RecordingHandler::default();
    for packet in &packets[..packets.len() - 1] {
        assert!(process_server_message(
            &fixture.server,
            &mut fixture.slots,
            packet.as_bytes(),
            &handler,
        )
        .unwrap()
        .is_none());
        assert!(handler.callers.lock().unwrap().is_empty());
        assert!(fixture.slots.peer_activity.is_empty());
    }
    let inbound = process_server_message(
        &fixture.server,
        &mut fixture.slots,
        packets.last().unwrap().as_bytes(),
        &handler,
    )
    .unwrap()
    .unwrap();
    assert_eq!(inbound.sender_did, fixture.caller_did);
    assert_eq!(inbound.plaintext, payload);
    assert_eq!(handler.callers.lock().unwrap().len(), 1);
    assert!(fixture.slots.peer_activity.contains_key(&inbound.peer_id));
}
