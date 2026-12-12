use base64::prelude::*;
use layr0_core::routing::allowed_ips::PeerId;
use layr0_core::session_manager::{SessionManager, SetupRole};
use layr0_sdk::ws_relay::WsRelayClient;

async fn session_setup_api_guard(
    relay: &WsRelayClient,
    session_manager: &SessionManager,
    peer_id: PeerId,
    peer_did: &str,
    recv_idx: u32,
) {
    if let Some(setup_mac) =
        session_manager.session_setup_mac(peer_id, SetupRole::Initiator, recv_idx)
    {
        let setup_mac_b64 = BASE64_STANDARD.encode(&setup_mac);
        let _ = relay
            .send_session_setup(peer_did, recv_idx, &setup_mac_b64, &[], None)
            .await;
    }
}

#[test]
fn session_setup_api_drift_guard_compiles() {
    fn assert_compiles<F>(_f: F) {}
    assert_compiles(session_setup_api_guard);
}
