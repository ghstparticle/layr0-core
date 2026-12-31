use super::*;
use crate::transport::test_support::RedirectPair;
use layr0_core::attestation::Attestation;

#[tokio::test]
async fn signed_directory_calls_never_follow_redirects() {
    let identity = SigningIdentity::generate();
    let did = identity.to_did_key();
    let attestation = SignedAttestation::sign(
        Attestation {
            version: 1,
            issuer: did.clone(),
            subject_hash: [0; 32],
            claim_type: "test".into(),
            issued_at: 1,
            parent: None,
            payload: None,
        },
        &identity,
    );
    for status in [301, 302, 303, 307, 308] {
        for path in ["/cards", "/cards/test", "/sandbox-result", "/attestations"] {
            let mut pair = RedirectPair::new(path, status).await;
            let client = DirectoryClient::new(&pair.url);
            let result = match path {
                "/cards" => {
                    client
                        .register_card(
                            &did,
                            &serde_json::json!({"name":"test"}),
                            None,
                            Some(&identity),
                        )
                        .await
                }
                "/cards/test" => client.deregister_card("test", &identity).await,
                "/sandbox-result" => {
                    client
                        .report_sandbox_result(&did, &did, true, &identity)
                        .await
                }
                _ => client
                    .publish_attestation(&attestation, &identity)
                    .await
                    .map(|_| ()),
            };
            assert!(
                result.is_err(),
                "redirect {status} for {path} must not succeed"
            );
            let request = pair.signed_request(path).await;
            if path != "/cards/test" {
                assert!(!request.body.is_empty());
            }
            pair.assert_destination_untouched();
        }
    }
}

#[tokio::test]
async fn client_build_failure_is_retained_without_default_client_fallback() {
    let client = DirectoryClient {
        base_url: "http://127.0.0.1:1".into(),
        http: Err("synthetic build failure".into()),
        mldsa65: None,
        signature_agent_url: None,
        allow_insecure_local_did: false,
        egress: Default::default(),
        search_verify_timeout: DEFAULT_SEARCH_VERIFY_TIMEOUT,
    };
    let err = client.get_card("test").await.unwrap_err();
    assert!(err.to_string().contains("synthetic build failure"));
    let identity = SigningIdentity::generate();
    let err = client.deregister_card("test", &identity).await.unwrap_err();
    assert!(err.to_string().contains("synthetic build failure"));
}

#[tokio::test]
async fn parsed_directory_policy_blocks_alternate_plaintext_and_invalid_urls() {
    let identity = SigningIdentity::generate();
    for raw in [
        " HTTP://remote.example ",
        "http:remote.example",
        "ftp://localhost",
        "invalid",
    ] {
        let client = DirectoryClient::new(raw);
        let err = client.deregister_card("test", &identity).await.unwrap_err();
        assert!(
            err.to_string().contains("refusing to send signed request"),
            "{raw}: {err}"
        );
    }
}
