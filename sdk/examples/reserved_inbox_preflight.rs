//! Manual release safeguard: inspect only the existing reserved E2E inboxes.
//! Does not acknowledge messages, send application data, or generate identities.
use base64::prelude::*;
use futures_util::StreamExt;
use layr0_core::identity::SigningIdentity;
use serde_json::Value;
use std::collections::BTreeSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Error, Message};
use zeroize::Zeroizing;

#[tokio::main]
async fn main() {
    assert_eq!(
        std::env::var("LAYR0_APPROVED_LIVE_VERIFY").as_deref(),
        Ok("existing-reserved-e2e-pair"),
        "explicit reserved-pair verification required"
    );
    let mut identities = Vec::new();
    for name in ["E2E_ALICE_SEED", "E2E_BOB_SEED"] {
        let seed =
            Zeroizing::new(std::env::var(name).expect("existing E2E seed must be configured"));
        std::env::remove_var(name);
        let identity = SigningIdentity::from_base64(&seed)
            .unwrap_or_else(|_| panic!("invalid configured E2E identity"));
        identities.push(identity);
    }
    let expected: BTreeSet<_> = [
        "did:key:z6MkmE8BnQT1FHGv6FyoRtLWNPTRZQp1V1HyyZ1QL3WbFRct".to_string(),
        "did:key:z6MkoHtQk7HaDRqbpfjVJthuBNoAssmniTAM1rfM8UPoFqpd".to_string(),
    ]
    .into_iter()
    .collect();
    let actual: BTreeSet<_> = identities.iter().map(|i| i.to_did_key()).collect();
    assert_eq!(
        actual, expected,
        "seeds do not identify the approved reserved pair"
    );
    for identity in identities {
        let did = identity.to_did_key();
        let target = format!("/v2/inbox?did={did}");
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis()
            .to_string();
        let nonce = uuid::Uuid::new_v4().to_string();
        // Published v1 HTTP authentication, empty body hash. This raw upgrade
        // intentionally avoids WsRelayClient's automatic message acknowledgments.
        let canonical = format!(
            "proofnet-http-request-v1\nservice=relay\nmethod=GET\ntarget={target}\ntimestamp={timestamp}\nnonce={nonce}\nbody-sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let signature = BASE64_STANDARD.encode(identity.sign(canonical.as_bytes()).to_bytes());
        let mut request = format!("wss://relay.layr0.dev{target}")
            .into_client_request()
            .unwrap();
        for (name, value) in [
            ("X-ProofNet-DID", did.as_str()),
            ("X-ProofNet-Timestamp", timestamp.as_str()),
            ("X-ProofNet-Nonce", nonce.as_str()),
            ("X-ProofNet-Signature", signature.as_str()),
            ("X-ProofNet-Signature-Version", "1"),
        ] {
            request.headers_mut().insert(name, value.parse().unwrap());
        }
        let connection = tokio::time::timeout(
            Duration::from_secs(10),
            tokio_tungstenite::connect_async(request),
        )
        .await
        .expect("reserved inbox upgrade timed out");
        let (mut ws, _) = match connection {
            Ok(pair) => pair,
            Err(Error::Http(response)) => {
                panic!("reserved inbox HTTP status {}", response.status())
            }
            Err(_) => panic!("reserved inbox WebSocket upgrade failed"),
        };
        let frame = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("reserved inbox connected frame timed out")
            .expect("reserved inbox closed before connected frame")
            .expect("reserved inbox frame failed");
        let Message::Text(text) = frame else {
            panic!("expected connected text frame; no acknowledgments sent")
        };
        let value: Value = serde_json::from_str(&text).expect("connected frame must be JSON");
        assert_eq!(
            value["type"], "connected",
            "unexpected frame; do not consume inbox"
        );
        assert_eq!(
            value["pending_count"].as_u64(),
            Some(0),
            "reserved inbox contains pending messages; stop before SDK auto-ack"
        );
        // Dropping the socket sends no message acknowledgments.
        drop(ws);
        println!(
            "{}",
            serde_json::json!({"reserved_inbox_preflight":"ok","did":did,"websocket":true,"pending":0,"acknowledgments":0})
        );
    }
}
