use super::*;
use crate::transport::test_support::{encrypted_payload, RedirectPair};

#[tokio::test]
async fn legacy_signed_calls_never_follow_redirects() {
    let identity = SigningIdentity::generate();
    for status in [301, 302, 303, 307, 308] {
        for path in ["/send", "/webhooks", "/messages"] {
            let mut pair = RedirectPair::new(path, status).await;
            let mut client = HttpRelayClient::connect_with_policy(&pair.url, &identity, true)
                .await
                .unwrap();
            match path {
                "/send" => {
                    assert!(client
                        .send("test", &encrypted_payload(), "message")
                        .await
                        .is_err());
                    pair.signed_request(path).await;
                    assert!(client
                        .send_session_setup("test", 7, "mac", b"setup")
                        .await
                        .is_err());
                    let request = pair.signed_request(path).await;
                    assert!(request.body.contains("setup_mac"));
                }
                "/webhooks" => {
                    assert!(client
                        .register_webhook("https://hook.example", Some("bearer-secret"))
                        .await
                        .is_err());
                    let request = pair.signed_request(path).await;
                    assert!(request.body.contains("bearer-secret"));
                }
                _ => {
                    // The typed non-success result proves the background poll
                    // completed, making the destination assertion ordered.
                    let result = tokio::time::timeout(Duration::from_secs(3), client.recv())
                        .await
                        .unwrap();
                    assert!(matches!(result, Err(SdkError::UpgradeRequired(_))));
                    pair.signed_request(path).await;
                }
            }
            pair.assert_destination_untouched();
        }
    }
}

#[tokio::test]
async fn legacy_policy_rejects_case_variants_before_io_and_opt_in_reaches_health() {
    let identity = SigningIdentity::generate();
    let mut pair = RedirectPair::new("/health", 307).await;
    let mixed_case = pair.url.replacen("http:", "HtTp:", 1);
    let err = HttpRelayClient::connect_with_policy(&mixed_case, &identity, false)
        .await
        .err()
        .unwrap();
    assert!(err
        .to_string()
        .contains("refusing to connect over insecure HTTP"));
    pair.assert_origin_untouched();
    let err = HttpRelayClient::connect_with_policy(&mixed_case, &identity, true)
        .await
        .err()
        .unwrap();
    assert!(matches!(err, SdkError::UpgradeRequired(ref u) if u.status == 307));
    pair.assert_destination_untouched();
}
