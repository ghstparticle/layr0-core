//! Two real HTTP origins. The destination records *any* redirected request.

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

pub(crate) fn encrypted_payload() -> layr0_core::types::EncryptedPayload {
    use layr0_core::identity::IdentityKeypair;
    use layr0_core::routing::allowed_ips::PeerId;
    use layr0_core::session_manager::SessionManager;
    use layr0_core::types::OversightMode;

    let alice = IdentityKeypair::generate();
    let bob = IdentityKeypair::generate();
    let alice_public = *alice.public_key();
    let bob_public = *bob.public_key();
    let alice = SessionManager::new(alice);
    let bob = SessionManager::new(bob);
    alice
        .add_peer(&bob_public, PeerId(1), OversightMode::Autonomous)
        .unwrap();
    bob.add_peer(&alice_public, PeerId(0), OversightMode::Autonomous)
        .unwrap();
    let receiver = bob.receiver_index_for_peer(PeerId(0)).unwrap();
    alice.set_peer_receiver_index(PeerId(1), receiver).unwrap();
    let (alice_eph, _) = alice.initiate_ephemeral_exchange(PeerId(1)).unwrap();
    let (bob_eph, _) = bob.initiate_ephemeral_exchange(PeerId(0)).unwrap();
    alice
        .complete_ephemeral_exchange(PeerId(1), bob_eph)
        .unwrap();
    bob.complete_ephemeral_exchange(PeerId(0), alice_eph)
        .unwrap();
    alice
        .prepare_outbound(PeerId(1), b"encrypted test message")
        .unwrap()
}

pub(crate) struct CapturedRequest {
    pub head: String,
    pub body: String,
}

pub(crate) struct RedirectPair {
    pub url: String,
    requests: mpsc::UnboundedReceiver<CapturedRequest>,
    destination_requests: Arc<AtomicUsize>,
    tasks: Vec<JoinHandle<()>>,
}

async fn read_request(stream: &mut TcpStream) -> CapturedRequest {
    let mut bytes = Vec::new();
    let mut chunk = [0; 2048];
    let header_end = loop {
        let n = stream.read(&mut chunk).await.unwrap();
        assert_ne!(n, 0, "connection closed before request headers");
        bytes.extend_from_slice(&chunk[..n]);
        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            break end + 4;
        }
        assert!(bytes.len() < 65536);
    };
    let head = String::from_utf8(bytes[..header_end].to_vec()).unwrap();
    let length = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.eq_ignore_ascii_case("content-length"))
        .map(|(_, value)| value.trim().parse::<usize>().unwrap())
        .unwrap_or(0);
    while bytes.len() < header_end + length {
        let n = stream.read(&mut chunk).await.unwrap();
        assert_ne!(n, 0, "connection closed before request body");
        bytes.extend_from_slice(&chunk[..n]);
    }
    CapturedRequest {
        head,
        body: String::from_utf8(bytes[header_end..].to_vec()).unwrap(),
    }
}

async fn respond(stream: &mut TcpStream, status: u16, location: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {status} Test\r\nLocation: {location}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await.unwrap();
}

impl RedirectPair {
    pub async fn new(path: &'static str, status: u16) -> Self {
        let destination = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let location = format!("http://{}/stolen", destination.local_addr().unwrap());
        let destination_requests = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&destination_requests);
        let sink = tokio::spawn(async move {
            loop {
                let (mut stream, _) = destination.accept().await.unwrap();
                read_request(&mut stream).await;
                count.fetch_add(1, Ordering::SeqCst);
                respond(&mut stream, 200, "", "{}").await;
            }
        });
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", origin.local_addr().unwrap());
        let (tx, requests) = mpsc::unbounded_channel();
        let source = tokio::spawn(async move {
            loop {
                let (mut stream, _) = origin.accept().await.unwrap();
                let request = read_request(&mut stream).await;
                let target = request.head.split_whitespace().nth(1).unwrap();
                let (code, body) = if target.split('?').next() == Some(path) {
                    // The poll test can observe the completed non-success response
                    // via recv(), rather than racing the background task.
                    (status, r#"{"error":"upgrade_required"}"#)
                } else if target.starts_with("/v2/inbox") {
                    (426, r#"{"error":"upgrade_required"}"#)
                } else {
                    (200, r#"{"messages":[],"count":0,"poll_after_seconds":60}"#)
                };
                tx.send(request).unwrap();
                respond(&mut stream, code, &location, body).await;
            }
        });
        Self {
            url,
            requests,
            destination_requests,
            tasks: vec![source, sink],
        }
    }

    pub async fn signed_request(&mut self, path: &str) -> CapturedRequest {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let request = self.requests.recv().await.unwrap();
                if request
                    .head
                    .split_whitespace()
                    .nth(1)
                    .unwrap()
                    .split('?')
                    .next()
                    == Some(path)
                {
                    let lower = request.head.to_ascii_lowercase();
                    for header in [
                        "x-proofnet-did:",
                        "x-proofnet-timestamp:",
                        "x-proofnet-nonce:",
                        "x-proofnet-signature:",
                        "x-proofnet-signature-version: 1",
                    ] {
                        assert!(lower.contains(header), "missing {header}: {lower}");
                    }
                    return request;
                }
            }
        })
        .await
        .expect("signed request never reached configured origin")
    }

    pub fn assert_destination_untouched(&self) {
        assert_eq!(self.destination_requests.load(Ordering::SeqCst), 0);
    }

    pub fn assert_origin_untouched(&mut self) {
        assert!(matches!(
            self.requests.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }
}

impl Drop for RedirectPair {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

pub(crate) struct ResponseServer {
    pub url: String,
    task: tokio::task::JoinHandle<()>,
}

impl ResponseServer {
    pub async fn new(status: u16, body: Vec<u8>, chunked: bool) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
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

impl Drop for ResponseServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}
