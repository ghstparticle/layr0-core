use super::*;
use crate::transport::{
    bounded_body, MAX_ATTESTATION_BYTES, MAX_DIRECTORY_CARD_BYTES, MAX_DIRECTORY_COLLECTION_BYTES,
    MAX_DIRECTORY_ITEMS, MAX_ERROR_BODY_BYTES,
};
use layr0_core::attestation::Attestation;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct Server {
    url: String,
    task: tokio::task::JoinHandle<()>,
}

impl Server {
    async fn new(status: u16, body: Vec<u8>, chunked: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buf = [0; 2048];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut buf).await.unwrap();
                if n == 0 {
                    return;
                }
                request.extend_from_slice(&buf[..n]);
                assert!(request.len() < 65_536);
            }
            let framing = if chunked {
                "Transfer-Encoding: chunked".to_string()
            } else {
                format!("Content-Length: {}", body.len())
            };
            let head = format!("HTTP/1.1 {status} Test\r\n{framing}\r\nConnection: close\r\n\r\n");
            if stream.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            if chunked {
                for chunk in body.chunks(1024) {
                    if stream
                        .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                        .await
                        .is_err()
                        || stream.write_all(chunk).await.is_err()
                        || stream.write_all(b"\r\n").await.is_err()
                    {
                        return;
                    }
                }
                let _ = stream.write_all(b"0\r\n\r\n").await;
            } else {
                let _ = stream.write_all(&body).await;
            }
        });
        Self { url, task }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn signed(identity: &SigningIdentity) -> SignedAttestation {
    SignedAttestation::sign(
        Attestation {
            version: 1,
            issuer: identity.to_did_key(),
            subject_hash: [7; 32],
            claim_type: "test".into(),
            issued_at: 1,
            parent: None,
            payload: None,
        },
        identity,
    )
}

async fn call(client: &DirectoryClient, method: &str, identity: &SigningIdentity) -> Result<()> {
    let did = identity.to_did_key();
    match method {
        "register" => {
            client
                .register_card(&did, &serde_json::json!({}), None, Some(identity))
                .await
        }
        "deregister" => client.deregister_card(&did, identity).await,
        "card" => client.get_card(&did).await.map(|_| ()),
        "verify" => client.verify_agent(&did).await.map(|_| ()),
        "search" => client.search(None, None, None, None).await.map(|_| ()),
        "search_signed" => client
            .search_signed(&SearchQuery::default(), &[])
            .await
            .map(|_| ()),
        "browse" => client.browse(&SearchQuery::default()).await.map(|_| ()),
        "request" => client.request_sandbox(&did, &did).await.map(|_| ()),
        "publish" => client
            .publish_attestation(&signed(identity), identity)
            .await
            .map(|_| ()),
        "attestation" => client.get_attestation(&"00".repeat(32)).await.map(|_| ()),
        "pending" => client.get_sandbox_requests(&did).await.map(|_| ()),
        "report" => {
            client
                .report_sandbox_result(&did, &did, true, identity)
                .await
        }
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn every_directory_error_path_rejects_declared_and_chunked_overflow() {
    let identity = SigningIdentity::generate();
    for method in [
        "register",
        "deregister",
        "card",
        "verify",
        "search",
        "search_signed",
        "browse",
        "request",
        "publish",
        "attestation",
        "pending",
        "report",
    ] {
        for chunked in [false, true] {
            let server = Server::new(400, vec![b'x'; MAX_ERROR_BODY_BYTES + 1], chunked).await;
            let error = call(&DirectoryClient::new(&server.url), method, &identity)
                .await
                .unwrap_err();
            assert!(
                error.to_string().contains("exceeds"),
                "unbounded error path: {method}, chunked={chunked}"
            );
        }
    }
}

#[tokio::test]
async fn directory_success_readers_bound_actual_bytes_before_parsing() {
    let identity = SigningIdentity::generate();
    for (method, cap) in [
        ("card", MAX_DIRECTORY_CARD_BYTES),
        ("search", MAX_DIRECTORY_COLLECTION_BYTES),
        ("search_signed", MAX_DIRECTORY_COLLECTION_BYTES),
        ("browse", MAX_DIRECTORY_COLLECTION_BYTES),
        ("request", MAX_ERROR_BODY_BYTES),
        ("attestation", MAX_ATTESTATION_BYTES),
        ("pending", MAX_DIRECTORY_COLLECTION_BYTES),
    ] {
        for chunked in [false, true] {
            let server = Server::new(200, vec![b' '; cap + 1], chunked).await;
            let error = call(&DirectoryClient::new(&server.url), method, &identity)
                .await
                .unwrap_err();
            assert!(
                error.to_string().contains("exceeds"),
                "unbounded success path: {method}, chunked={chunked}"
            );
        }
    }
}

#[tokio::test]
async fn collection_item_limits_apply_before_card_verification_or_return() {
    let identity = SigningIdentity::generate();
    for method in ["search", "search_signed", "browse", "pending"] {
        let body = serde_json::to_vec(&vec![Value::Null; MAX_DIRECTORY_ITEMS + 1]).unwrap();
        let server = Server::new(200, body, true).await;
        let error = call(&DirectoryClient::new(&server.url), method, &identity)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("item limit"));
    }
}

#[tokio::test]
async fn bounded_reader_accepts_the_exact_byte_boundary_and_utf8() {
    let body = "€".repeat(32).into_bytes();
    for chunked in [false, true] {
        let server = Server::new(200, body.clone(), chunked).await;
        let response = crate::transport::http_client()
            .unwrap()
            .get(&server.url)
            .send()
            .await
            .unwrap();
        assert_eq!(
            bounded_body(response, body.len(), "boundary")
                .await
                .unwrap(),
            body
        );
    }
}

#[tokio::test]
async fn attestation_retrieval_authenticates_signature_and_requested_content() {
    let identity = SigningIdentity::generate();
    let valid = signed(&identity);
    let hash = hex::encode(valid.content_hash());
    let server = Server::new(200, valid.to_cbor(), true).await;
    let accepted = DirectoryClient::new(&server.url)
        .get_attestation(&hash)
        .await
        .unwrap();
    assert_eq!(accepted.content_hash(), valid.content_hash());

    let mut forged = valid.clone();
    forged.signature[0] ^= 1;
    let server = Server::new(200, forged.to_cbor(), false).await;
    assert!(DirectoryClient::new(&server.url)
        .get_attestation(&hash)
        .await
        .is_err());

    let server = Server::new(200, valid.to_cbor(), true).await;
    assert!(DirectoryClient::new(&server.url)
        .get_attestation(&"00".repeat(32))
        .await
        .is_err());
}

#[tokio::test]
async fn malformed_attestation_lookup_and_oversized_request_id_fail_closed() {
    let client = DirectoryClient::new("http://127.0.0.1:9");
    for hash in ["bad".to_string(), "g".repeat(64), "00".repeat(33)] {
        let error = client.get_attestation(&hash).await.unwrap_err();
        assert!(error.to_string().contains("invalid attestation hash"));
    }
    let server = Server::new(
        200,
        serde_json::to_vec(&serde_json::json!({"request_id": "x".repeat(1025)})).unwrap(),
        true,
    )
    .await;
    assert!(DirectoryClient::new(&server.url)
        .request_sandbox("a", "b")
        .await
        .is_err());
}
