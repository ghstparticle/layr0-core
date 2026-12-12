use super::*;
use crate::transport::test_support::{encrypted_payload, RedirectPair};

#[tokio::test]
async fn active_signed_calls_never_follow_redirects() {
    let identity = SigningIdentity::generate();
    let to = SigningIdentity::generate().to_did_key();
    for status in [301, 302, 303, 307, 308] {
        for path in ["/v2/send", "/v2/webhooks"] {
            let mut pair = RedirectPair::new(path, status).await;
            let (client, _) =
                WsRelayClient::connect_mode_with_policy(&pair.url, &identity, false, true)
                    .await
                    .unwrap();
            if path == "/v2/send" {
                assert!(client
                    .send(&to, &encrypted_payload(), "message")
                    .await
                    .is_err());
                pair.signed_request(path).await;
                assert!(client
                    .send_session_setup(&to, 7, "mac", b"setup", Some("bearer-ticket"))
                    .await
                    .is_err());
                let request = pair.signed_request(path).await;
                assert!(request.body.contains("bearer-ticket"));
            } else {
                assert!(client
                    .register_webhook("https://hook.example", Some("bearer-secret"))
                    .await
                    .is_err());
                let request = pair.signed_request(path).await;
                assert!(request.body.contains("bearer-secret"));
            }
            pair.assert_destination_untouched();
        }
    }
}

#[tokio::test]
async fn websocket_upgrade_does_not_follow_redirects() {
    let identity = SigningIdentity::generate();
    for status in [301, 302, 303, 307, 308] {
        let mut pair = RedirectPair::new("/v2/inbox", status).await;
        let (tx, _rx) = mpsc::channel(1);
        let (_ack, mut ack_rx) = mpsc::channel(1);
        let result = ws_session(
            &pair.url,
            &identity.to_did_key(),
            &identity.signing_key_base64(),
            &Arc::new(Mutex::new(None)),
            &DeliverySink::Automatic(tx),
            &mut ack_rx,
        )
        .await;
        assert!(result.is_err());
        pair.signed_request("/v2/inbox").await;
        pair.assert_destination_untouched();
    }
}

#[tokio::test]
async fn active_policy_rejects_case_variants_before_io_and_opt_in_reaches_health() {
    let identity = SigningIdentity::generate();
    for manual in [false, true] {
        let mut pair = RedirectPair::new("/health", 307).await;
        let mixed_case = pair.url.replacen("http:", "HtTp:", 1);
        let err = WsRelayClient::connect_mode_with_policy(&mixed_case, &identity, manual, false)
            .await
            .err()
            .unwrap();
        assert!(err
            .to_string()
            .contains("refusing to connect over insecure HTTP"));
        pair.assert_origin_untouched();
        let err = WsRelayClient::connect_mode_with_policy(&mixed_case, &identity, manual, true)
            .await
            .err()
            .unwrap();
        assert!(matches!(err, SdkError::UpgradeRequired(ref u) if u.status == 307));
        pair.assert_destination_untouched();
    }
}
