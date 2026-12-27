//! Public-API regression: legacy relay authentication must never reach a
//! relay-controlled challenge, even when a caller supplies a live endpoint.
#![allow(deprecated)]

use futures_util::FutureExt;
use layr0_core::identity::SigningIdentity;
use layr0_sdk::{AgentCard, RelayClient, SdkError};
use std::time::Duration;

fn card(identity: &SigningIdentity) -> AgentCard {
    AgentCard {
        version: "0.1.0".into(),
        identity: identity.to_did_key(),
        fingerprint: "pn:legacy-auth-test".into(),
        name: "legacy-auth-test".into(),
        description: "Legacy relay authentication regression".into(),
        capabilities: vec![],
        oversight_mode: "autonomous".into(),
        supported_message_types: vec!["task".into()],
        groups: vec![],
        wire_versions: vec![2, 1],
        wake_mode: None,
        signature: None,
        signatures: vec![],
    }
}

fn assert_disabled(result: layr0_sdk::error::Result<RelayClient>) {
    match result {
        Err(SdkError::NotImplemented(message)) => {
            assert!(message.contains("legacy RelayClient authentication is disabled"));
            assert!(message.contains("WsRelayClient::connect"));
            assert!(message.contains("service base URL"));
            assert!(message.contains("DirectoryClient"));
            assert!(message.contains("StandaloneAgent::set_relay"));
        }
        Err(other) => panic!("expected explicit legacy migration error, got {other}"),
        Ok(_) => panic!("legacy relay authentication must never succeed"),
    }
}

#[test]
fn legacy_connect_rejects_every_url_without_io_or_a_tokio_runtime() {
    let identity = SigningIdentity::generate();
    let agent_card = card(&identity);
    for url in [
        "wss://relay.example.invalid/ws",
        "wss://127.0.0.1:9/ws",
        "ws://127.0.0.1:9/ws",
        "https://relay.example.invalid",
        "not a URL",
    ] {
        // A synchronous result on the first poll needs neither DNS nor a
        // network runtime. This also covers the root-level public re-export.
        let result = RelayClient::connect(url, &identity, &agent_card)
            .now_or_never()
            .expect("disabled legacy authentication must not wait for I/O");
        assert_disabled(result);
    }
}

#[tokio::test]
async fn legacy_connect_never_contacts_a_listening_relay() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("wss://{}/ws", listener.local_addr().unwrap());
    let identity = SigningIdentity::generate();
    let agent_card = card(&identity);

    // Test the module-level public path too. A reachable relay must not get
    // even a connection, let alone a registration or a challenge signature.
    let result = layr0_sdk::relay::RelayClient::connect(&url, &identity, &agent_card)
        .now_or_never()
        .expect("disabled legacy authentication must complete immediately");
    assert_disabled(result);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err(),
        "legacy authentication contacted the relay"
    );
}
