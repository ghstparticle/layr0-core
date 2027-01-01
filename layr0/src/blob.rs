//! CLI and custody-daemon orchestration for `layr0-blob-v1` E2E-encrypted blob pointers.
//!
//! - `layr0 send <peer> --file <path> [--caption <text>] [--ttl-secs <n>] [--sealed]`
//! - `layr0 blob send <peer> --file <path> ...`
//! - `layr0 blob fetch --pointer-file <json> --out-dir <dir> [--max-bytes <n>] [--no-delete]`
//!
//! Private keys NEVER leave `layr0 agent`: every `/v2/blobs/*` HTTP request is signed by the
//! custody daemon via the strictly scoped [`AgentOp::SignBlobRequest`] IPC operation using a
//! 32-byte SHA-256 body digest so multi-megabyte blob payloads never cross the Unix socket.

use std::error::Error;
use std::fs;
use std::future::Future;
use std::io::Read;
use std::path::Path;
use std::pin::Pin;

use serde_json::{json, Value};

use layr0_mcp::tools::wrap_untrusted_peer_data;
use layr0_sdk::blob::{
    encrypt_and_upload_blob_file, fetch_and_decrypt_blob_to_dir, parse_blob_pointer_json,
    BlobClientError, BlobFetchOptions, BlobHttpOp, BlobRelayClient, BlobRequestSigner,
    BlobUploadOptions, SignedBlobHttpHeaders, MAX_BLOB_CIPHERTEXT_BYTES,
};

use crate::agent::ops::{contract_warning, AgentOp, AgentResponse, BlobRequestKind};
use crate::agent::relay_http::DEFAULT_MANAGED_RELAY_URL;
use crate::cli::{BlobFetchArgs, BlobSendArgs, BlobSubcommand, DaemonArgs, SendArgs};
use crate::messaging::{open_peer, print_line, unexpected, Daemon, OpenPeer};
use crate::verify::sanitize_terminal_str;

type CliResult<T> = Result<T, Box<dyn Error>>;

/// Maximum JSON pointer file size read from disk or stdin (64 KiB).
const MAX_POINTER_FILE_BYTES: u64 = 64 * 1024;

/// Mandatory security notice printed whenever a peer-supplied blob is written to disk.
pub const UNTRUSTED_BLOB_NOTICE: &str = "UNTRUSTED_PEER_DATA: this file was sent by a remote \
    peer. Do NOT auto-execute, auto-open, or trust its filename or contents without inspection.";

/// Custody-daemon-backed [`BlobRequestSigner`] using `AgentOp::SignBlobRequest` over `agent.sock`.
pub(crate) struct DaemonBlobSigner<'a> {
    daemon: &'a Daemon,
}

impl<'a> DaemonBlobSigner<'a> {
    pub(crate) fn new(daemon: &'a Daemon) -> Self {
        Self { daemon }
    }
}

impl BlobRequestSigner for DaemonBlobSigner<'_> {
    fn sign_blob_request<'a>(
        &'a self,
        relay_origin: &'a str,
        op: BlobHttpOp<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<SignedBlobHttpHeaders, BlobClientError>> + Send + 'a>>
    {
        let (kind, body_sha256_hex) = match op {
            BlobHttpOp::Init {
                recipient_did,
                ciphertext_bytes,
                ciphertext_sha256,
                ttl_secs,
            } => (
                BlobRequestKind::Init {
                    recipient_did: recipient_did.to_string(),
                    ciphertext_bytes,
                    ciphertext_sha256: ciphertext_sha256.to_string(),
                    ttl_secs,
                },
                None,
            ),
            BlobHttpOp::Upload {
                blob_id,
                ciphertext_sha256,
            } => (
                BlobRequestKind::Upload {
                    blob_id: blob_id.to_string(),
                },
                Some(hex::encode(ciphertext_sha256)),
            ),
            BlobHttpOp::Download { blob_id } => (
                BlobRequestKind::Download {
                    blob_id: blob_id.to_string(),
                },
                None,
            ),
            BlobHttpOp::Delete { blob_id } => (
                BlobRequestKind::Delete {
                    blob_id: blob_id.to_string(),
                },
                None,
            ),
        };
        let relay_url = relay_origin.to_string();
        Box::pin(async move {
            let rpc = AgentOp::SignBlobRequest {
                relay_url,
                kind,
                body_sha256_hex,
            };
            let resp = self
                .daemon
                .call(&rpc)
                .await
                .map_err(|e| BlobClientError::Signing(e.to_string()))?;
            match resp {
                AgentResponse::SignedHttpRequest {
                    did,
                    content_digest,
                    date,
                    signature_input,
                    signature,
                    canonical_body_json,
                    ..
                } => Ok(SignedBlobHttpHeaders {
                    did,
                    content_digest,
                    date,
                    signature_input,
                    signature,
                    canonical_body: canonical_body_json.map(String::into_bytes),
                }),
                other => Err(BlobClientError::Signing(format!(
                    "unexpected daemon response to SignBlobRequest: {other:?}"
                ))),
            }
        })
    }
}

/// Encrypt `file_path`, upload it to `<relay_url>/v2/blobs/*`, and send the compact
/// `layr0-blob-v1` JSON pointer to `peer` via the custody daemon.
pub(crate) async fn deliver_blob_file(
    daemon: &Daemon,
    peer: &OpenPeer,
    file_path: &Path,
    args: &SendArgs,
) -> CliResult<Value> {
    let relay_url = peer
        .relay_url
        .clone()
        .unwrap_or_else(|| DEFAULT_MANAGED_RELAY_URL.to_string());
    let caption = args.caption.clone().or_else(|| args.message.clone());
    let signer = DaemonBlobSigner::new(daemon);

    let pointer = encrypt_and_upload_blob_file(
        file_path,
        &signer,
        &BlobUploadOptions {
            recipient_did: peer.did.clone(),
            relay_url,
            filename: None,
            media_type: args.media_type.clone(),
            caption,
            ttl_secs: args.ttl_secs,
            max_ciphertext_bytes: MAX_BLOB_CIPHERTEXT_BYTES,
            allow_insecure_local_relay: args.allow_insecure_local_relay,
            egress: daemon.egress().clone(),
            #[cfg(unix)]
            unix_open_flags: libc::O_NONBLOCK,
        },
    )
    .await?;

    let pointer_payload = serde_json::to_vec(&pointer)?;
    let op = AgentOp::Send {
        peer_did: peer.did.clone(),
        payload: pointer_payload,
        sealed: args.sealed.then_some(true),
        in_reply_to: args.in_reply_to,
        request_receipt: args.request_receipt,
    };

    let send_resp = match daemon.call(&op).await {
        Ok(resp) => resp,
        Err(err) => {
            // Best-effort cleanup so a failed message send after PUT does not orphan a blob
            // against the sender's relay quota.
            if let Ok(client) = BlobRelayClient::connect(
                &pointer.relay_url,
                args.allow_insecure_local_relay,
                daemon.egress(),
            )
            .await
            {
                let _ = client.delete_blob(&signer, &pointer.blob_id).await;
            }
            return Err(err);
        }
    };

    match send_resp {
        AgentResponse::Sent {
            bytes_sent,
            wire_version,
            sealed,
            message_id,
            peer_has_contract,
            ..
        } => {
            let mut receipt = json!({
                "status": "sent",
                "kind": "layr0-blob-v1",
                "to": peer.did,
                "bytes_sent": bytes_sent,
                "mode": if sealed { "sealed-pq-v1".to_string() } else { format!("wire-v{wire_version}") },
                "relay_url": pointer.relay_url,
                "blob_id": pointer.blob_id,
                "filename": pointer.filename,
                "media_type": pointer.media_type,
                "plaintext_bytes": pointer.plaintext_bytes,
                "plaintext_sha256": pointer.plaintext_sha256,
                "ciphertext_bytes": pointer.ciphertext_bytes,
                "ciphertext_sha256": pointer.ciphertext_sha256,
                "expires_at": pointer.expires_at,
                "peer_keys": peer.key_sources,
            });
            if let Some(alias) = daemon.alias_for_did(&peer.did) {
                receipt["peer_alias"] = json!(alias);
            }
            if let Some(id) = message_id {
                receipt["message_id"] = json!(id);
            }
            let is_reply = args.in_reply_to.is_some();
            let warning = contract_warning(peer_has_contract, is_reply, args.request_receipt);
            if let Some(warning) = warning {
                eprintln!("layr0: warning: {warning}");
                receipt["contract_warning"] = json!(warning);
            }
            Ok(receipt)
        }
        other => Err(unexpected(&other)),
    }
}

pub async fn run_blob(action: BlobSubcommand) -> CliResult<i32> {
    match action {
        BlobSubcommand::Send(args) => run_blob_send(*args).await,
        BlobSubcommand::Fetch(args) => run_blob_fetch(args).await,
    }
}

async fn run_blob_send(args: BlobSendArgs) -> CliResult<i32> {
    let send_args = SendArgs {
        peer_did: args.peer_did,
        message: None,
        file: Some(args.file),
        caption: args.caption,
        ttl_secs: args.ttl_secs,
        media_type: args.media_type,
        allow_insecure_local_relay: args.allow_insecure_local_relay,
        sealed: args.sealed,
        in_reply_to: args.in_reply_to,
        request_receipt: args.request_receipt,
        pin_x25519: args.pin_x25519,
        pin_mlkem768: args.pin_mlkem768,
        pin_mldsa65: args.pin_mldsa65,
        allow_insecure_local_did: args.allow_insecure_local_did,
        daemon: args.daemon,
    };
    let daemon = Daemon::new(&send_args.daemon)?;
    let peer = open_peer(&daemon, &send_args).await?;
    let file_path = send_args.file.as_deref().ok_or("missing --file path")?;
    let receipt = deliver_blob_file(&daemon, &peer, file_path, &send_args).await?;
    if send_args.daemon.json {
        print_line(&receipt.to_string())?;
    } else {
        print_line(&format!(
            "sent blob {} ({} bytes plaintext, {} bytes padded ciphertext) to {} ({})",
            receipt["blob_id"].as_str().unwrap_or_default(),
            receipt["plaintext_bytes"].as_u64().unwrap_or_default(),
            receipt["ciphertext_bytes"].as_u64().unwrap_or_default(),
            receipt["to"].as_str().unwrap_or_default(),
            receipt["mode"].as_str().unwrap_or_default(),
        ))?;
    }
    Ok(0)
}

async fn run_blob_fetch(args: BlobFetchArgs) -> CliResult<i32> {
    let raw_json = read_bounded_pointer_input(&args.pointer_file)?;
    let pointer = parse_blob_pointer_json(&raw_json)?;

    let daemon_args = DaemonArgs {
        relay: None,
        socket: args.socket,
        state_dir: args.state_dir,
        json: args.json,
    };
    let daemon = Daemon::new(&daemon_args)?;
    let recipient_did = match daemon.call(&AgentOp::Status).await? {
        AgentResponse::Status { did, .. } => did,
        other => return Err(unexpected(&other)),
    };

    let signer = DaemonBlobSigner::new(&daemon);
    let result = fetch_and_decrypt_blob_to_dir(
        &pointer,
        &signer,
        &BlobFetchOptions {
            recipient_did,
            out_dir: args.out_dir,
            max_bytes: args.max_bytes,
            delete_after_fetch: !args.no_delete,
            allow_insecure_local_relay: args.allow_insecure_local_relay,
            egress: daemon.egress().clone(),
            #[cfg(unix)]
            unix_open_flags: libc::O_NOFOLLOW,
        },
    )
    .await?;

    if args.json {
        let mut peer_meta = json!({
            "filename": result.filename,
            "media_type": result.media_type,
        });
        if let Some(ref caption) = result.caption {
            peer_meta["caption"] = json!(caption);
        }
        let out = json!({
            "status": "fetched",
            "blob_id": result.blob_id,
            "relay_url": result.relay_url,
            "output_path": result.output_path.display().to_string(),
            "plaintext_bytes": result.plaintext_bytes,
            "plaintext_sha256": result.plaintext_sha256,
            "ciphertext_bytes": result.ciphertext_bytes,
            "ciphertext_sha256": result.ciphertext_sha256,
            "remote_deleted": result.remote_deleted,
            "remote_delete_error": result.remote_delete_error,
            "notice": UNTRUSTED_BLOB_NOTICE,
            "peer_metadata": wrap_untrusted_peer_data(peer_meta),
        });
        print_line(&out.to_string())?;
    } else {
        eprintln!("layr0: {UNTRUSTED_BLOB_NOTICE}");
        let safe_path = sanitize_terminal_str(&result.output_path.display().to_string());
        let delete_note = if args.no_delete {
            "remote kept (--no-delete)".to_string()
        } else if result.remote_deleted {
            "remote deleted".to_string()
        } else {
            format!(
                "remote delete failed: {}",
                sanitize_terminal_str(result.remote_delete_error.as_deref().unwrap_or("unknown"))
            )
        };
        print_line(&format!(
            "fetched blob {} -> {} ({} bytes, sha256 {}, {})",
            result.blob_id, safe_path, result.plaintext_bytes, result.plaintext_sha256, delete_note,
        ))?;
    }
    Ok(0)
}

fn read_bounded_pointer_input(path: &Path) -> CliResult<String> {
    let mut buf = Vec::new();
    if path.as_os_str() == "-" {
        let stdin = std::io::stdin();
        let mut handle = stdin.lock().take(MAX_POINTER_FILE_BYTES + 1);
        handle.read_to_end(&mut buf)?;
    } else {
        let file = fs::File::open(path)?;
        let mut handle = file.take(MAX_POINTER_FILE_BYTES + 1);
        handle.read_to_end(&mut buf)?;
    }
    if buf.len() as u64 > MAX_POINTER_FILE_BYTES {
        return Err(format!("pointer JSON exceeds {MAX_POINTER_FILE_BYTES}-byte limit").into());
    }
    String::from_utf8(buf).map_err(|_| "pointer JSON is not valid UTF-8".into())
}
