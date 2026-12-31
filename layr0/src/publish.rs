//! `layr0 publish` — verify and publish `<state_dir>/did.jsonl` to a Layr0 directory
//! (`POST https://<host>/dids/<scid>/did.jsonl` or `POST https://<host>/agents/<name>/did.jsonl`).

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use chrono::Utc;
use serde_json::json;

use layr0_sdk::webvh::{did_log_requires_witness, verify_did_log, ParsedWebvhDid};

use crate::custody::CustodyIdentity;

/// Maximum response body read from the directory publish endpoint (64 KiB).
const MAX_PUBLISH_RESPONSE_BYTES: usize = 64 * 1024;
/// Maximum `did.jsonl` size that a directory accepts (`1 MiB`).
const MAX_DID_LOG_BYTES: usize = layr0_sdk::webvh::MAX_DID_LOG_BYTES;
/// HTTP connect and request timeout for directory publishing.
const PUBLISH_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Debug)]
pub struct PublishArgs {
    pub state_dir: Option<PathBuf>,
    pub directory: Option<String>,
    pub allow_directory_mismatch: bool,
    pub json: bool,
}

#[derive(Clone, Debug)]
pub struct PublishResult {
    pub did: String,
    pub url: String,
    pub status: u16,
    pub latest_seq: Option<u64>,
    pub version_id: Option<String>,
}

/// Validate an agent slug against the Layr0 directory `/agents/:name/did.jsonl` contract.
pub fn is_valid_agent_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name != "."
        && name != ".."
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Resolve and validate the publish target URL from a verified `did:webvh` identifier
/// and an optional `--directory` base URL override.
pub fn resolve_publish_url(
    did: &str,
    directory_override: Option<&str>,
    allow_directory_mismatch: bool,
) -> Result<String, String> {
    let parsed = ParsedWebvhDid::parse(did).map_err(|e| format!("invalid did:webvh: {e}"))?;

    enum PublishPath<'a> {
        ContentAddressedDid(&'a str),
        NamedAgent(&'a str),
    }

    let target = if parsed.path_segments.first().map(String::as_str) == Some("dids") {
        if parsed.path_segments.len() != 2 {
            return Err(format!(
                "did:webvh path '/{}' must be exactly '/dids/<scid>' for content-addressed directory publishing",
                parsed.path_segments.join("/")
            ));
        }
        let path_scid = &parsed.path_segments[1];
        if path_scid != &parsed.scid {
            return Err(format!(
                "did:webvh '/dids/<scid>' path segment '{path_scid}' does not match DID SCID '{}'",
                parsed.scid
            ));
        }
        PublishPath::ContentAddressedDid(parsed.scid.as_str())
    } else if parsed.path_segments.len() >= 2
        && parsed.path_segments[parsed.path_segments.len() - 2] == "agents"
    {
        let agent_name = parsed
            .path_segments
            .last()
            .ok_or_else(|| "did:webvh missing agent name path segment".to_string())?;
        if !is_valid_agent_name(agent_name) {
            return Err(format!(
                "invalid agent name '{agent_name}' in did:webvh path"
            ));
        }
        PublishPath::NamedAgent(agent_name.as_str())
    } else {
        return Err(format!(
            "did:webvh path '/{}' does not match '/dids/<scid>' or '/agents/<name>' required by Layr0 directory publishing",
            parsed.path_segments.join("/")
        ));
    };

    let derived_str = parsed.to_https_log_url();
    let derived_url = reqwest::Url::parse(&derived_str)
        .map_err(|e| format!("invalid derived publish URL '{derived_str}': {e}"))?;
    if !derived_url.username().is_empty() || derived_url.password().is_some() {
        return Err(format!(
            "derived publish URL '{derived_str}' must not contain embedded credentials"
        ));
    }
    if derived_url.query().is_some() || derived_url.fragment().is_some() {
        return Err(format!(
            "derived publish URL '{derived_str}' must not contain query or fragment components"
        ));
    }
    let did_host = derived_url
        .host_str()
        .ok_or_else(|| format!("derived publish URL '{derived_str}' missing host"))?
        .to_ascii_lowercase();

    if let Some(dir_raw) = directory_override {
        let mut base = reqwest::Url::parse(dir_raw.trim())
            .map_err(|e| format!("invalid --directory URL '{dir_raw}': {e}"))?;
        if !base.username().is_empty() || base.password().is_some() {
            return Err("--directory URL must not contain embedded credentials".to_string());
        }
        if base.query().is_some() || base.fragment().is_some() {
            return Err(
                "--directory URL must not contain query or fragment components".to_string(),
            );
        }
        let host = base
            .host_str()
            .ok_or_else(|| format!("--directory URL '{dir_raw}' missing host"))?
            .to_ascii_lowercase();
        let is_loopback = matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1" | "[::1]");
        let allow_insecure =
            layr0_sdk::env_migration::resolve_allow_insecure().map_err(|e| e.to_string())?;
        match base.scheme() {
            "https" => {}
            "http" => {
                if !is_loopback && !allow_insecure {
                    return Err(format!(
                        "refusing plaintext http:// --directory URL '{dir_raw}' for non-loopback host '{host}' (use https:// or set LAYR0_ALLOW_INSECURE=1)"
                    ));
                }
            }
            other => {
                return Err(format!(
                    "unsupported --directory scheme '{other}' (expected https://)"
                ));
            }
        }
        let loopback_insecure_override = base.scheme() == "http" && is_loopback && allow_insecure;
        if host != did_host && !allow_directory_mismatch && !loopback_insecure_override {
            return Err(format!(
                "--directory host '{host}' does not match did:webvh host '{did_host}' \
                 (pass --allow-directory-mismatch or use loopback http:// with LAYR0_ALLOW_INSECURE=1 for local testing)"
            ));
        }
        {
            let mut segs = base.path_segments_mut().map_err(|()| {
                format!("--directory URL '{dir_raw}' cannot be used as a hierarchical base URL")
            })?;
            segs.pop_if_empty();
            match target {
                PublishPath::ContentAddressedDid(scid) => {
                    segs.push("dids");
                    segs.push(scid);
                }
                PublishPath::NamedAgent(agent_name) => {
                    segs.push("agents");
                    segs.push(agent_name);
                }
            }
            segs.push("did.jsonl");
        }
        Ok(base.into())
    } else {
        if derived_url.scheme() != "https" {
            return Err(format!(
                "derived publish URL '{derived_str}' must use https://"
            ));
        }
        Ok(derived_url.into())
    }
}

pub(crate) fn http_client() -> Result<reqwest::Client, String> {
    layr0_sdk::install_pq_tls_provider();
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(PUBLISH_TIMEOUT)
        .timeout(PUBLISH_TIMEOUT)
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))
}

/// The log that the directory serves now, not verified. `None` if it has none for this DID.
pub(crate) async fn get_log(client: &reqwest::Client, url: &str) -> Result<Option<String>, String> {
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("GET {url} failed: {e}"))?;
    match resp.status().as_u16() {
        200 => {}
        404 => return Ok(None),
        status => return Err(format!("GET {url} returned HTTP {status}")),
    }
    let (body, complete) = read_body(resp, MAX_DID_LOG_BYTES, url).await?;
    if !complete {
        return Err(format!("{url} serves more than {MAX_DID_LOG_BYTES} bytes"));
    }
    String::from_utf8(body)
        .map(Some)
        .map_err(|_| format!("{url} does not serve UTF-8"))
}

/// Post the full log. Returns the HTTP status and the start of the answer.
pub(crate) async fn post_log(
    client: &reqwest::Client,
    url: &str,
    did_jsonl: String,
) -> Result<(u16, String), String> {
    let resp = client
        .post(url)
        .header("Content-Type", "application/jsonl+json")
        .body(did_jsonl)
        .send()
        .await
        .map_err(|e| format!("POST {url} failed: {e}"))?;
    let status = resp.status().as_u16();
    let (body, _) = read_body(resp, MAX_PUBLISH_RESPONSE_BYTES, url).await?;
    Ok((status, String::from_utf8_lossy(&body).trim().to_string()))
}

/// Read at most `max` bytes. The flag says whether that was all.
async fn read_body(
    mut resp: reqwest::Response,
    max: usize,
    url: &str,
) -> Result<(Vec<u8>, bool), String> {
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("failed reading response from {url}: {e}"))?
    {
        let take = chunk.len().min(max - body.len());
        body.extend_from_slice(&chunk[..take]);
        if take < chunk.len() {
            return Ok((body, false));
        }
    }
    Ok((body, true))
}

pub async fn run_publish(args: PublishArgs) -> Result<PublishResult, String> {
    let state_dir = match args.state_dir {
        Some(dir) => dir,
        None => CustodyIdentity::default_state_dir().map_err(|e| e.to_string())?,
    };
    let did_jsonl_path = state_dir.join("did.jsonl");
    let did_jsonl = fs::read_to_string(&did_jsonl_path)
        .map_err(|e| format!("failed to read {}: {e}", did_jsonl_path.display()))?;

    let first_line = did_jsonl
        .lines()
        .find(|l| !l.trim().is_empty())
        .ok_or_else(|| format!("{} is empty", did_jsonl_path.display()))?;
    let first_val: serde_json::Value = serde_json::from_str(first_line)
        .map_err(|e| format!("invalid JSON in {}: {e}", did_jsonl_path.display()))?;
    let did = first_val
        .get("state")
        .and_then(|s| s.get("id"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("{} missing state.id", did_jsonl_path.display()))?;

    // Verify full did:webvh cryptographic chain locally before transmitting.
    let witness_json = if did_log_requires_witness(&did_jsonl) {
        let witness_path = state_dir.join("did-witness.json");
        let raw = fs::read_to_string(&witness_path).map_err(|e| {
            format!(
                "local did.jsonl activates witnesses but {} could not be read: {e}",
                witness_path.display()
            )
        })?;
        Some(raw)
    } else {
        None
    };
    let verified = verify_did_log(
        did,
        &did_jsonl,
        witness_json.as_deref(),
        Utc::now().timestamp(),
    )
    .map_err(|e| format!("local did.jsonl verification failed: {e}"))?;
    let url = resolve_publish_url(
        verified.did(),
        args.directory.as_deref(),
        args.allow_directory_mismatch,
    )?;

    let (status, body_text) = post_log(&http_client()?, &url, did_jsonl).await?;

    if status != 200 && status != 201 {
        return Err(format!(
            "directory publish to {url} returned HTTP {status}: {body_text}"
        ));
    }

    let parsed_body: Option<serde_json::Value> = serde_json::from_str(&body_text).ok();
    let latest_seq = parsed_body
        .as_ref()
        .and_then(|v| v.get("latest_seq"))
        .and_then(|v| v.as_u64());
    let version_id = parsed_body
        .as_ref()
        .and_then(|v| v.get("version_id"))
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let res = PublishResult {
        did: verified.did().to_string(),
        url,
        status,
        latest_seq,
        version_id,
    };

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "did": res.did,
                "url": res.url,
                "status": res.status,
                "latest_seq": res.latest_seq,
                "version_id": res.version_id,
            }))
            .map_err(|e| e.to_string())?
        );
    } else {
        println!("published=true");
        println!("did={}", res.did);
        println!("url={}", res.url);
        println!("status={}", res.status);
        if let Some(seq) = res.latest_seq {
            println!("latest_seq={seq}");
        }
        if let Some(ref vid) = res.version_id {
            println!("version_id={vid}");
        }
    }

    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;
    use layr0_sdk::webvh::sha256_multihash_b58;

    #[test]
    fn resolve_publish_url_accepts_content_addressed_dids_and_named_agents() {
        let scid1 = sha256_multihash_b58(b"scid-one");
        let scid2 = sha256_multihash_b58(b"scid-two");

        // 1. Valid /dids/<scid>
        let did_scid = format!("did:webvh:{scid1}:directory.layr0.dev:dids:{scid1}");
        assert_eq!(
            resolve_publish_url(&did_scid, None, false).unwrap(),
            format!("https://directory.layr0.dev/dids/{scid1}/did.jsonl")
        );
        assert_eq!(
            resolve_publish_url(&did_scid, Some("https://directory.layr0.dev/v1/"), false).unwrap(),
            format!("https://directory.layr0.dev/v1/dids/{scid1}/did.jsonl")
        );
        assert_eq!(
            resolve_publish_url(&did_scid, Some("http://127.0.0.1:8787"), true).unwrap(),
            format!("http://127.0.0.1:8787/dids/{scid1}/did.jsonl")
        );

        // 2. Reject /dids/<wrong-scid>, extra segments, host mismatch
        let wrong_scid_did = format!("did:webvh:{scid1}:directory.layr0.dev:dids:{scid2}");
        assert!(
            resolve_publish_url(&wrong_scid_did, None, false).is_err(),
            "/dids/<scid> must assert path segment 2 equals the DID's exact SCID"
        );
        let extra_seg_did = format!("did:webvh:{scid1}:directory.layr0.dev:dids:{scid1}:extra");
        assert!(
            resolve_publish_url(&extra_seg_did, None, false).is_err(),
            "/dids/<scid>/extra must be rejected"
        );
        assert!(
            resolve_publish_url(&did_scid, Some("https://evil.example"), false).is_err(),
            "directory host mismatch must be rejected"
        );

        // 3. Valid /agents/<name> (existing behavior preserved 100%)
        let did_agent = format!("did:webvh:{scid1}:directory.layr0.dev:agents:alice");
        assert_eq!(
            resolve_publish_url(&did_agent, None, false).unwrap(),
            "https://directory.layr0.dev/agents/alice/did.jsonl"
        );
        assert_eq!(
            resolve_publish_url(&did_agent, Some("https://directory.layr0.dev"), false).unwrap(),
            "https://directory.layr0.dev/agents/alice/did.jsonl"
        );
    }
}
