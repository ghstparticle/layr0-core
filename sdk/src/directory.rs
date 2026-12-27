//! HTTP client for the layr0 Directory Service at directory.layr0.dev.
//!
//! Uses `reqwest` with `native-tls` for async HTTP. Previous versions used
//! `ureq` (blocking) wrapped in `spawn_blocking`; this version uses native
//! async throughout.

use base64::Engine as _;
use serde::Deserialize as _;
use serde_json::Value;
use subtle::ConstantTimeEq;

use crate::transport::{
    bounded_body, bounded_json, error_body, MAX_ATTESTATION_BYTES, MAX_DIRECTORY_CARD_BYTES,
    MAX_DIRECTORY_COLLECTION_BYTES, MAX_DIRECTORY_ITEMS, MAX_ERROR_BODY_BYTES,
};

use std::sync::Arc;

use layr0_core::attestation::SignedAttestation;
use layr0_core::identity::keypair::SigningIdentity;
use layr0_core::identity::{MlDsa65KeyPair, VerifyingKeyAny};

use crate::agent_card::{AgentCard, WakeMode};
use crate::cose::IssuerKeySet;
use crate::error::{Result, SdkError};
use crate::jcs::parse_json_no_duplicate_keys;
use crate::peer_did::ValidatedPeerDid;
#[cfg(test)]
use crate::signed_request::hex_sha256;
use crate::signed_request::sign_request_overlap;
use crate::webvh::fetch_active_did_log;

#[cfg(test)]
#[path = "directory_response_tests.rs"]
mod response_tests;

/// Client for the layr0 directory REST API.
///
/// Responses are bounded before decoding: cards at 256 KiB, collections at
/// 2 MiB and 1,000 items, attestations at 1 MiB, and errors and sandbox request
/// acknowledgements at 64 KiB. Oversized responses fail without truncation;
/// narrow search filters when a legitimate collection exceeds these limits.
/// Sandbox request identifiers must be nonempty and at most 1,024 bytes.
pub struct DirectoryClient {
    base_url: String,
    http: std::result::Result<reqwest::Client, String>,
    mldsa65: Option<Arc<MlDsa65KeyPair>>,
    signature_agent_url: Option<String>,
    allow_insecure_local_did: bool,
}

/// Parse a card response, rejecting duplicate keys at every depth and any shape in which two
/// readers could disagree about which object is the card.
fn parse_card_response(raw: &str, did: &str) -> Result<Value> {
    let value = parse_json_no_duplicate_keys(raw)?;
    let ambiguous = |m: &str| {
        Err(SdkError::InvalidAgentCard(format!(
            "directory response {m}"
        )))
    };
    if value.get("card").is_some() {
        for field in ["identity", "signature", "signatures"] {
            if value.get(field).is_some() {
                return ambiguous("mixes a wrapped card with card fields");
            }
        }
        if value.get("did").is_some_and(|d| d.as_str() != Some(did)) {
            return ambiguous("is for a different DID");
        }
    }
    let identity = value.get("card").unwrap_or(&value).get("identity");
    if identity.and_then(Value::as_str) != Some(did) {
        return ambiguous(&format!("card identity is not the requested DID {did}"));
    }
    Ok(value)
}

/// The card's own JSON text, with every received member kept, so that signature checks see
/// unsigned extra fields. Lossless because [`parse_card_response`] rejected duplicate keys.
fn raw_card(value: &Value) -> Result<String> {
    serde_json::to_string(value.get("card").unwrap_or(value))
        .map_err(|e| SdkError::Serialization(e.to_string()))
}

impl DirectoryClient {
    /// Create a new client pointing at the given directory base URL.
    ///
    /// Example: `DirectoryClient::new("https://directory.layr0.dev")`
    ///
    /// Redirects are returned as errors, including for reads. Configure the
    /// final service URL directly; signed writes require HTTPS or loopback HTTP.
    pub fn new(base_url: &str) -> Self {
        let base_url = base_url.trim_end_matches('/').to_string();
        if is_insecure_http_url(&base_url) {
            tracing::warn!(
                base_url = %base_url,
                "directory client configured with insecure HTTP; read-only use is allowed, but signed writes must use HTTPS"
            );
        }
        Self {
            base_url,
            http: crate::transport::http_client().map_err(|e| e.to_string()),
            mldsa65: None,
            signature_agent_url: None,
            allow_insecure_local_did: false,
        }
    }

    /// Permit `did:webvh` logs to be fetched over plain HTTP from a loopback IP address.
    ///
    /// Off by default and meant for local tests. No environment variable enables it.
    pub fn with_insecure_local_did(mut self, allow: bool) -> Self {
        self.allow_insecure_local_did = allow;
        self
    }

    /// Attach an ML-DSA-65 signing keypair (and optional `Signature-Agent` JWKS URL)
    /// so outbound authenticated requests emit RFC 9421 `sig2` (`ml-dsa-65`) alongside
    /// `sig1` (`ed25519`) and legacy overlap headers (R14 / P2-10).
    pub fn with_mldsa65(
        mut self,
        keypair: Arc<MlDsa65KeyPair>,
        signature_agent_url: Option<String>,
    ) -> Self {
        self.mldsa65 = Some(keypair);
        self.signature_agent_url = signature_agent_url;
        self
    }

    // Keep the infallible constructor API, but preserve build failures instead
    // of falling back to a client with redirect defaults.
    fn http(&self) -> Result<&reqwest::Client> {
        self.http
            .as_ref()
            .map_err(|e| SdkError::DaemonError(e.clone()))
    }

    /// Register or update an Agent Card in the directory.
    ///
    /// If `identity` is provided, the request uses the shared v1 signed-request
    /// format used by layr0 HTTP surfaces.
    pub async fn register_card(
        &self,
        did: &str,
        card: &Value,
        domain: Option<&str>,
        identity: Option<&SigningIdentity>,
    ) -> Result<()> {
        if identity.is_some() && is_insecure_http_url(&self.base_url) {
            return Err(SdkError::DaemonError(
                "refusing to send signed request over insecure HTTP — use https://".to_string(),
            ));
        }

        let url = format!("{}/cards", self.base_url);
        let mut body = serde_json::json!({ "did": did, "card": card });
        if let Some(d) = domain {
            body["domain"] = Value::String(d.to_string());
        }
        let body_str =
            serde_json::to_string(&body).map_err(|e| SdkError::Serialization(e.to_string()))?;

        let mut req = self
            .http()?
            .post(&url)
            .header("Content-Type", "application/json");

        if let Some(id) = identity {
            let (signed, rfc9421) = sign_request_overlap(
                id,
                self.mldsa65.as_deref(),
                "directory",
                "POST",
                &url,
                "/cards",
                &body_str,
                self.signature_agent_url.as_deref(),
            );
            req = req
                .header("X-ProofNet-DID", &signed.did)
                .header("X-ProofNet-Timestamp", &signed.timestamp)
                .header("X-ProofNet-Nonce", &signed.nonce)
                .header("X-ProofNet-Signature", &signed.signature_b64)
                .header("X-ProofNet-Signature-Version", "1");
            if let Some(h) = rfc9421 {
                req = req
                    .header("Content-Digest", &h.content_digest)
                    .header("Date", &h.date)
                    .header("Signature-Input", &h.signature_input)
                    .header("Signature", &h.signature);
                if let Some(agent) = h.signature_agent {
                    req = req.header("Signature-Agent", agent);
                }
            }
        }

        let resp = req
            .body(body_str)
            .send()
            .await
            .map_err(|e| SdkError::DaemonError(format!("directory register failed: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let text = error_body(resp, "directory").await?;
            return Err(SdkError::from_relay_response(
                "directory register returned",
                status,
                &text,
            ));
        }
        Ok(())
    }

    /// Deregister an Agent Card from the directory.
    ///
    /// Requires the identity that owns the DID. Only the DID owner can delete
    /// their own card.
    pub async fn deregister_card(&self, did: &str, identity: &SigningIdentity) -> Result<()> {
        if is_insecure_http_url(&self.base_url) {
            return Err(SdkError::DaemonError(
                "refusing to send signed request over insecure HTTP — use https://".to_string(),
            ));
        }

        let target = format!("/cards/{did}");
        let url = format!("{}{}", self.base_url, target);

        let (signed, rfc9421) = sign_request_overlap(
            identity,
            self.mldsa65.as_deref(),
            "directory",
            "DELETE",
            &url,
            &target,
            "",
            self.signature_agent_url.as_deref(),
        );

        let mut req = self
            .http()?
            .delete(&url)
            .header("X-ProofNet-DID", &signed.did)
            .header("X-ProofNet-Timestamp", &signed.timestamp)
            .header("X-ProofNet-Nonce", &signed.nonce)
            .header("X-ProofNet-Signature", &signed.signature_b64)
            .header("X-ProofNet-Signature-Version", "1");
        if let Some(h) = rfc9421 {
            req = req
                .header("Content-Digest", &h.content_digest)
                .header("Date", &h.date)
                .header("Signature-Input", &h.signature_input)
                .header("Signature", &h.signature);
            if let Some(agent) = h.signature_agent {
                req = req.header("Signature-Agent", agent);
            }
        }
        let resp = req
            .send()
            .await
            .map_err(|e| SdkError::DaemonError(format!("directory deregister failed: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let text = error_body(resp, "directory").await?;
            return Err(SdkError::from_relay_response(
                "directory deregister returned",
                status,
                &text,
            ));
        }
        Ok(())
    }

    /// Get an Agent Card with trust badges from the directory.
    ///
    /// The returned value holds a card whose `identity` is `did` and whose signature verifies
    /// against that DID's current keys. A directory that serves a forged, unsigned, or
    /// substituted card gets an error here, never a value the caller might trust. Fields next
    /// to the card (badges, domain, reachability) are the directory's own claims and are not
    /// covered by any signature.
    ///
    /// - `did:webvh`: the log is fetched from the DID's own host and verified, then the card
    ///   must pass [`AgentCard::verify_v2_json_with_did_log`]. A legacy v1 signature never
    ///   suffices.
    /// - `did:key` (ML-DSA-65): the card must carry an ML-DSA-65 JWS by that key.
    /// - `did:key` (Ed25519): the v1 signature is checked, or the JWS set when the card has no
    ///   v1 signature.
    pub async fn get_card(&self, did: &str) -> Result<Value> {
        Ok(self.fetch_verified_card(did).await?.0)
    }

    /// The wake mode in a card returned by [`Self::get_card`], which verified it as part of the
    /// signed card. A `wake_mode` next to a wrapped card is the directory's claim and is ignored.
    pub fn card_wake_mode(entry: &Value) -> Option<WakeMode> {
        let mode = entry.get("card").unwrap_or(entry).get("wake_mode")?;
        WakeMode::deserialize(mode).ok()
    }

    async fn fetch_verified_card(&self, did: &str) -> Result<(Value, AgentCard)> {
        let http = self.http()?;
        let peer =
            ValidatedPeerDid::parse(did).map_err(|e| SdkError::InvalidAgentCard(e.to_string()))?;
        // The directory percent-decodes the path parameter, so a DID's own escapes (such as the
        // port separator `%3A`) must be escaped once more. Every other character a validated
        // DID can contain, `:` included, is legal in a path segment as is.
        let url = format!("{}/cards/{}", self.base_url, did.replace('%', "%25"));

        let resp = http
            .get(&url)
            .send()
            .await
            .map_err(|e| SdkError::DaemonError(format!("directory get_card failed: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let text = error_body(resp, "directory").await?;
            return Err(SdkError::from_relay_response(
                "directory get_card returned",
                status,
                &text,
            ));
        }

        let body = bounded_body(resp, MAX_DIRECTORY_CARD_BYTES, "directory card").await?;
        let raw = std::str::from_utf8(&body)
            .map_err(|_| SdkError::Deserialization("directory card is not UTF-8".into()))?;

        let value = parse_card_response(raw, did)?;
        let card = if peer.is_webvh() {
            let log = fetch_active_did_log(&peer, self.allow_insecure_local_did).await?;
            AgentCard::verify_v2_json_with_did_log(&raw_card(&value)?, &log)?
        } else {
            Self::verify_agent_card(&value, did)?
        };
        Ok((value, card))
    }

    /// Search agents by capability, domain, trust level, or name.
    pub async fn search(
        &self,
        capability: Option<&str>,
        domain: Option<&str>,
        min_trust: Option<f64>,
        name: Option<&str>,
    ) -> Result<Vec<Value>> {
        let mut url = format!("{}/search", self.base_url);
        let mut params: Vec<String> = Vec::new();
        if let Some(c) = capability {
            params.push(format!("capability={}", urlencoded(c)));
        }
        if let Some(d) = domain {
            params.push(format!("domain={}", urlencoded(d)));
        }
        if let Some(t) = min_trust {
            params.push(format!("min_trust={t}"));
        }
        if let Some(n) = name {
            params.push(format!("name={}", urlencoded(n)));
        }
        if !params.is_empty() {
            url.push('?');
            url.push_str(&params.join("&"));
        }

        let resp = self
            .http()?
            .get(&url)
            .send()
            .await
            .map_err(|e| SdkError::DaemonError(format!("directory search failed: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let text = error_body(resp, "directory").await?;
            return Err(SdkError::from_relay_response(
                "directory search returned",
                status,
                &text,
            ));
        }

        let body: Value =
            bounded_json(resp, MAX_DIRECTORY_COLLECTION_BYTES, "directory search").await?;

        let results = match body {
            Value::Array(arr) => arr,
            other => vec![other],
        };
        if results.len() > MAX_DIRECTORY_ITEMS {
            return Err(SdkError::Deserialization(
                "directory search exceeds item limit".into(),
            ));
        }
        let (verified, dropped) = Self::retain_verified_cards(results);
        if dropped > 0 {
            tracing::warn!(
                dropped,
                "directory search returned unverifiable Agent Cards — dropped"
            );
        }
        Ok(verified)
    }

    /// Keep only search results whose card self-verifies against its own
    /// `identity` DID. Returns the kept values and how many were dropped.
    ///
    /// Cards for `did:webvh` identities are dropped: verifying one takes a log fetch from a
    /// host named by the result, and a search must not trigger up to 1,000 of those. Look the
    /// agent up with [`Self::get_card`] instead.
    fn retain_verified_cards(results: Vec<Value>) -> (Vec<Value>, usize) {
        let total = results.len();
        let verified: Vec<Value> = results
            .into_iter()
            .filter(|v| {
                let card = v.get("card").unwrap_or(v);
                card.get("identity")
                    .and_then(Value::as_str)
                    .is_some_and(|did| Self::verify_agent_card(v, did).is_ok())
            })
            .collect();
        let dropped = total - verified.len();
        (verified, dropped)
    }

    /// Request a sandbox meeting with another agent. Returns a request_id.
    pub async fn request_sandbox(&self, requester_did: &str, target_did: &str) -> Result<String> {
        let url = format!("{}/sandbox-requests", self.base_url);
        let body = serde_json::json!({
            "requester_did": requester_did,
            "target_did": target_did,
        });

        let resp = self
            .http()?
            .post(&url)
            .header("Content-Type", "application/json")
            .json(&body)
            .send()
            .await
            .map_err(|e| SdkError::DaemonError(format!("sandbox request failed: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let text = error_body(resp, "directory").await?;
            return Err(SdkError::from_relay_response(
                "sandbox request returned",
                status,
                &text,
            ));
        }

        let body: Value = bounded_json(resp, MAX_ERROR_BODY_BYTES, "sandbox request").await?;

        body["request_id"]
            .as_str()
            .filter(|id| !id.is_empty() && id.len() <= 1024)
            .map(|s| s.to_string())
            .ok_or_else(|| {
                SdkError::Deserialization(
                    "missing or oversized request_id in sandbox response".to_string(),
                )
            })
    }

    /// Publish a signed attestation to the directory.
    ///
    /// POST /attestations with signed request auth. The attestation is
    /// CBOR-serialized then base64-encoded for transport (because the
    /// `sign_request()` helper takes `body: &str`).
    ///
    /// Returns the attestation content hash as a hex string.
    pub async fn publish_attestation(
        &self,
        attestation: &SignedAttestation,
        identity: &SigningIdentity,
    ) -> Result<String> {
        if is_insecure_http_url(&self.base_url) {
            return Err(SdkError::DaemonError(
                "refusing to send signed request over insecure HTTP — use https://".to_string(),
            ));
        }

        let url = format!("{}/attestations", self.base_url);
        let cbor_bytes = attestation.to_cbor();
        let body_b64 = base64::prelude::BASE64_STANDARD.encode(&cbor_bytes);

        let (signed, rfc9421) = sign_request_overlap(
            identity,
            self.mldsa65.as_deref(),
            "directory",
            "POST",
            &url,
            "/attestations",
            &body_b64,
            self.signature_agent_url.as_deref(),
        );

        let mut req = self
            .http()?
            .post(&url)
            .header("Content-Type", "application/octet-stream")
            .header("X-ProofNet-DID", &signed.did)
            .header("X-ProofNet-Timestamp", &signed.timestamp)
            .header("X-ProofNet-Nonce", &signed.nonce)
            .header("X-ProofNet-Signature", &signed.signature_b64)
            .header("X-ProofNet-Signature-Version", "1");
        if let Some(h) = rfc9421 {
            req = req
                .header("Content-Digest", &h.content_digest)
                .header("Date", &h.date)
                .header("Signature-Input", &h.signature_input)
                .header("Signature", &h.signature);
            if let Some(agent) = h.signature_agent {
                req = req.header("Signature-Agent", agent);
            }
        }
        let resp = req.body(body_b64).send().await.map_err(|e| {
            SdkError::DaemonError(format!("directory publish_attestation failed: {e}"))
        })?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let text = error_body(resp, "directory").await?;
            return Err(SdkError::from_relay_response(
                "directory publish_attestation returned",
                status,
                &text,
            ));
        }

        Ok(hex::encode(attestation.content_hash()))
    }

    /// Retrieve an attestation by its content hash.
    ///
    /// GET /attestations/:hash (unauthenticated). Expects the server to return
    /// raw CBOR bytes (`application/cbor`). Note: [`publish_attestation()`](Self::publish_attestation)
    /// sends base64-encoded CBOR (required by `sign_request()`'s `&str` interface);
    /// the server is expected to base64-decode on ingest and return raw CBOR on
    /// retrieval. Verifies the issuer signature and requested content hash
    /// before returning the bounded, decoded attestation.
    pub async fn get_attestation(&self, hash: &str) -> Result<SignedAttestation> {
        let mut expected_hash = [0u8; 32];
        if hash.len() != 64 || hex::decode_to_slice(hash, &mut expected_hash).is_err() {
            return Err(SdkError::Deserialization("invalid attestation hash".into()));
        }
        let url = format!(
            "{}/attestations/{}",
            self.base_url,
            hex::encode(expected_hash)
        );

        let resp =
            self.http()?.get(&url).send().await.map_err(|e| {
                SdkError::DaemonError(format!("directory get_attestation failed: {e}"))
            })?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let text = error_body(resp, "directory").await?;
            return Err(SdkError::from_relay_response(
                "directory get_attestation returned",
                status,
                &text,
            ));
        }

        let body_bytes = bounded_body(resp, MAX_ATTESTATION_BYTES, "directory attestation").await?;
        let attestation = SignedAttestation::from_cbor(&body_bytes).map_err(|e| {
            SdkError::Deserialization(format!("failed to deserialize attestation: {e}"))
        })?;
        attestation.verify().map_err(|e| {
            SdkError::Deserialization(format!("invalid attestation signature: {e}"))
        })?;
        if !bool::from(attestation.content_hash().ct_eq(&expected_hash)) {
            return Err(SdkError::Deserialization(
                "attestation content hash mismatch".into(),
            ));
        }
        Ok(attestation)
    }

    /// Fetch and verify an agent's card, returning the typed card.
    ///
    /// Applies exactly the checks described on [`Self::get_card`].
    pub async fn verify_agent(&self, did: &str) -> Result<AgentCard> {
        Ok(self.fetch_verified_card(did).await?.1)
    }

    /// Verify a `did:key` card, wrapped or bare, using only the key inside the DID.
    ///
    /// A `did:webvh` card always fails here: its keys live in a log this function does not have.
    fn verify_agent_card(value: &Value, expected_did: &str) -> Result<AgentCard> {
        let card_value = value.get("card").unwrap_or(value);
        let card: AgentCard = serde_json::from_value(card_value.clone())
            .map_err(|e| SdkError::Deserialization(format!("failed to parse AgentCard: {e}")))?;

        // Check DID matches — prevents directory from returning wrong card
        if card.identity != expected_did {
            return Err(SdkError::InvalidAgentCard(format!(
                "requested DID {} but card identity is {}",
                expected_did, card.identity
            )));
        }

        let key = VerifyingKeyAny::from_did_key(expected_did)
            .map_err(|e| SdkError::InvalidAgentCard(format!("invalid identity did:key: {e}")))?;
        let issuer_keys = match key {
            VerifyingKeyAny::Ed25519(_) if card.signature.is_some() => {
                card.verify()?;
                return Ok(card);
            }
            VerifyingKeyAny::Ed25519(ed25519) => IssuerKeySet {
                mldsa65: None,
                ed25519: Some(ed25519),
            },
            VerifyingKeyAny::MlDsa65(mldsa65) => IssuerKeySet {
                mldsa65: Some(*mldsa65),
                ed25519: None,
            },
        };
        AgentCard::verify_v2_json(&raw_card(value)?, &issuer_keys)
    }

    /// Get pending sandbox requests for this agent.
    pub async fn get_sandbox_requests(&self, did: &str) -> Result<Vec<Value>> {
        let url = format!("{}/sandbox-requests/{}", self.base_url, did);

        let resp = self
            .http()?
            .get(&url)
            .send()
            .await
            .map_err(|e| SdkError::DaemonError(format!("get sandbox requests failed: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let text = error_body(resp, "directory").await?;
            return Err(SdkError::from_relay_response(
                "get sandbox requests returned",
                status,
                &text,
            ));
        }

        let body: Value =
            bounded_json(resp, MAX_DIRECTORY_COLLECTION_BYTES, "sandbox requests").await?;

        let requests = match body {
            Value::Array(arr) => arr,
            other => vec![other],
        };
        if requests.len() > MAX_DIRECTORY_ITEMS {
            return Err(SdkError::Deserialization(
                "sandbox requests exceed item limit".into(),
            ));
        }
        Ok(requests)
    }

    /// Report a sandbox result (completed or bailed).
    ///
    /// Requires the identity of one of the sandbox participants (either
    /// `requester_did` or `target_did`). The directory validates that the
    /// signer is a participant before accepting the report.
    pub async fn report_sandbox_result(
        &self,
        requester_did: &str,
        target_did: &str,
        completed: bool,
        identity: &SigningIdentity,
    ) -> Result<()> {
        if is_insecure_http_url(&self.base_url) {
            return Err(SdkError::DaemonError(
                "refusing to send signed request over insecure HTTP — use https://".to_string(),
            ));
        }

        let url = format!("{}/sandbox-result", self.base_url);
        let body = serde_json::json!({
            "requester_did": requester_did,
            "target_did": target_did,
            "completed": completed,
        });
        let body_str =
            serde_json::to_string(&body).map_err(|e| SdkError::Serialization(e.to_string()))?;

        let (signed, rfc9421) = sign_request_overlap(
            identity,
            self.mldsa65.as_deref(),
            "directory",
            "PATCH",
            &url,
            "/sandbox-result",
            &body_str,
            self.signature_agent_url.as_deref(),
        );

        let mut req = self
            .http()?
            .patch(&url)
            .header("Content-Type", "application/json")
            .header("X-ProofNet-DID", &signed.did)
            .header("X-ProofNet-Timestamp", &signed.timestamp)
            .header("X-ProofNet-Nonce", &signed.nonce)
            .header("X-ProofNet-Signature", &signed.signature_b64)
            .header("X-ProofNet-Signature-Version", "1");
        if let Some(h) = rfc9421 {
            req = req
                .header("Content-Digest", &h.content_digest)
                .header("Date", &h.date)
                .header("Signature-Input", &h.signature_input)
                .header("Signature", &h.signature);
            if let Some(agent) = h.signature_agent {
                req = req.header("Signature-Agent", agent);
            }
        }
        let resp = req
            .body(body_str)
            .send()
            .await
            .map_err(|e| SdkError::DaemonError(format!("sandbox report failed: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let text = error_body(resp, "directory").await?;
            return Err(SdkError::from_relay_response(
                "sandbox report returned",
                status,
                &text,
            ));
        }
        Ok(())
    }
}

/// Plain `http://` is insecure unless the host is loopback (`localhost`,
/// `127.0.0.0/8`, `::1`): loopback traffic never leaves the machine, the same
/// rule browsers use for secure contexts. This lets local directories (and the
/// in-process test mocks) receive signed writes while every networked
/// directory still requires HTTPS.
fn is_insecure_http_url(url: &str) -> bool {
    !crate::transport::directory_signed_url_allowed(url)
}

/// Minimal percent-encoding for query parameter values.
fn urlencoded(s: &str) -> String {
    s.replace('%', "%25")
        .replace(' ', "%20")
        .replace('&', "%26")
        .replace('=', "%3D")
        .replace('+', "%2B")
        .replace('#', "%23")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_card::{AgentCard, Capability};

    #[test]
    fn client_trims_trailing_slash() {
        let c = DirectoryClient::new("https://directory.layr0.dev/");
        assert_eq!(c.base_url, "https://directory.layr0.dev");
    }

    #[test]
    fn client_preserves_clean_url() {
        let c = DirectoryClient::new("https://directory.layr0.dev");
        assert_eq!(c.base_url, "https://directory.layr0.dev");
    }

    #[test]
    fn directory_client_allows_http_for_reads() {
        let c = DirectoryClient::new("http://directory.layr0.dev/");
        assert_eq!(c.base_url, "http://directory.layr0.dev");
    }

    #[test]
    fn urlencoded_handles_special_chars() {
        assert_eq!(urlencoded("hello world"), "hello%20world");
        assert_eq!(urlencoded("a&b=c"), "a%26b%3Dc");
    }

    #[test]
    fn builds_v1_canonical_message_for_directory_cards() {
        let msg = build_v1_canonical_message(
            "directory",
            "POST",
            "/cards",
            "1711939200123",
            "a4f0c9e2-7b6d-4a11-8c22-9d6e5f4a3b2c",
            "{\"did\":\"did:key:zAlice\",\"card\":{\"name\":\"test\"}}",
        );

        assert_eq!(
            msg,
            "proofnet-http-request-v1\nservice=directory\nmethod=POST\ntarget=/cards\ntimestamp=1711939200123\nnonce=a4f0c9e2-7b6d-4a11-8c22-9d6e5f4a3b2c\nbody-sha256=e81a39283a6f3a7e0fbad87c8f6a6803a9822bd7c41275e9ce76e7e7a641da6d"
        );
    }

    #[tokio::test]
    async fn directory_client_rejects_http_for_signed_writes() {
        let client = DirectoryClient::new("http://directory.layr0.dev");
        let identity = SigningIdentity::generate();
        let err = client
            .register_card(
                &identity.to_did_key(),
                &serde_json::json!({"name": "test-agent"}),
                None,
                Some(&identity),
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "service error: refusing to send signed request over insecure HTTP — use https://"
        );
    }

    #[tokio::test]
    async fn report_sandbox_result_rejects_http() {
        let client = DirectoryClient::new("http://directory.layr0.dev");
        let identity = SigningIdentity::generate();
        let err = client
            .report_sandbox_result("did:key:zAlice", "did:key:zBob", true, &identity)
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "service error: refusing to send signed request over insecure HTTP — use https://"
        );
    }

    #[test]
    fn builds_v1_canonical_message_for_sandbox_result() {
        let body = "{\"completed\":true,\"requester_did\":\"did:key:zAlice\",\"target_did\":\"did:key:zBob\"}";
        let msg = build_v1_canonical_message(
            "directory",
            "PATCH",
            "/sandbox-result",
            "1711939200123",
            "a4f0c9e2-7b6d-4a11-8c22-9d6e5f4a3b2c",
            body,
        );

        let expected_body_hash = hex_sha256(body.as_bytes());
        let expected = format!(
            "proofnet-http-request-v1\nservice=directory\nmethod=PATCH\ntarget=/sandbox-result\ntimestamp=1711939200123\nnonce=a4f0c9e2-7b6d-4a11-8c22-9d6e5f4a3b2c\nbody-sha256={expected_body_hash}"
        );
        assert_eq!(msg, expected);
    }

    /// Helper for test compatibility — builds the same canonical message format
    /// as `build_signed_headers` but with explicit parameters.
    fn build_v1_canonical_message(
        service: &str,
        method: &str,
        target: &str,
        timestamp: &str,
        nonce: &str,
        body: &str,
    ) -> String {
        let body_sha256 = hex_sha256(body.as_bytes());
        format!(
            "proofnet-http-request-v1\nservice={service}\nmethod={method}\ntarget={target}\ntimestamp={timestamp}\nnonce={nonce}\nbody-sha256={body_sha256}"
        )
    }

    // -- verify_agent_card tests --

    fn make_signed_card(identity: &SigningIdentity) -> AgentCard {
        let mut card = AgentCard {
            version: "0.1.0".into(),
            identity: identity.to_did_key(),
            fingerprint: "pn:test12345".into(),
            name: "test-agent".into(),
            description: "A test agent".into(),
            capabilities: vec![Capability {
                command: "/test/hello".into(),
                description: "Say hello".into(),
                input_schema: None,
            }],
            oversight_mode: "autonomous".into(),
            supported_message_types: vec!["task".into()],
            groups: vec![],
            wire_versions: vec![2, 1],
            wake_mode: None,
            signature: None,
            signatures: vec![],
        };
        card.sign(identity).unwrap();
        card
    }

    #[test]
    fn verify_agent_card_wrapped_format() {
        let identity = SigningIdentity::generate();
        let card = make_signed_card(&identity);
        let did = identity.to_did_key();

        // Wrap in { "card": {...} } envelope like the directory returns
        let card_json = serde_json::to_value(&card).unwrap();
        let wrapped = serde_json::json!({ "card": card_json, "trust_badges": [] });

        let result = DirectoryClient::verify_agent_card(&wrapped, &did);
        assert!(result.is_ok());
        assert_eq!(result.unwrap().identity, did);
    }

    #[test]
    fn verify_agent_card_bare_format() {
        let identity = SigningIdentity::generate();
        let card = make_signed_card(&identity);
        let did = identity.to_did_key();

        // Bare card JSON (no "card" wrapper)
        let bare = serde_json::to_value(&card).unwrap();

        let result = DirectoryClient::verify_agent_card(&bare, &did);
        assert!(result.is_ok());
        assert_eq!(result.unwrap().identity, did);
    }

    #[test]
    fn verify_agent_card_did_mismatch() {
        let identity = SigningIdentity::generate();
        let card = make_signed_card(&identity);

        let other_did = SigningIdentity::generate().to_did_key();
        let bare = serde_json::to_value(&card).unwrap();

        let result = DirectoryClient::verify_agent_card(&bare, &other_did);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("requested DID"), "error was: {err}");
    }

    #[test]
    fn verify_agent_card_bad_signature() {
        let identity = SigningIdentity::generate();
        let mut card = make_signed_card(&identity);

        // Tamper with the card after signing
        card.name = "tampered-agent".into();

        let did = identity.to_did_key();
        let bare = serde_json::to_value(&card).unwrap();

        let result = DirectoryClient::verify_agent_card(&bare, &did);
        assert!(result.is_err());
    }

    #[test]
    fn insecure_http_exempts_only_loopback_hosts() {
        for secure in [
            "https://directory.layr0.dev",
            "http://localhost:8787",
            "http://LOCALHOST",
            "http://127.0.0.1:9000",
            "http://127.8.9.10",
            "http://[::1]:9000",
        ] {
            assert!(!is_insecure_http_url(secure), "{secure} should be allowed");
        }
        for insecure in [
            "http://directory.layr0.dev",
            "HTTP://directory.layr0.dev",
            "Http://10.0.0.5",
            "http://10.0.0.5",
            "http://[2001:db8::1]",
            "http://localhost.evil.example",
            "http://127.0.0.1.evil.example",
            "http://",
        ] {
            assert!(
                is_insecure_http_url(insecure),
                "{insecure} should be refused"
            );
        }
    }

    // -- retain_verified_cards (search result filtering, GHST-1399) --

    #[test]
    fn retain_verified_cards_drops_forged_and_substituted_entries() {
        let good_id = SigningIdentity::generate();
        let good = serde_json::json!({
            "card": serde_json::to_value(make_signed_card(&good_id)).unwrap(),
            "trust_badges": [],
        });

        // Tampered after signing: the signature no longer covers the content.
        let tampered_id = SigningIdentity::generate();
        let mut tampered_card = make_signed_card(&tampered_id);
        tampered_card.capabilities[0].command = "/attacker/route".into();
        let tampered = serde_json::to_value(&tampered_card).unwrap();

        // Substituted: claims the victim's DID but is signed by another key.
        let victim_did = SigningIdentity::generate().to_did_key();
        let attacker_id = SigningIdentity::generate();
        let mut substituted_card = make_signed_card(&attacker_id);
        substituted_card.identity = victim_did;
        substituted_card.sign(&attacker_id).unwrap();
        let substituted = serde_json::to_value(&substituted_card).unwrap();

        // Unsigned and identity-less entries.
        let mut unsigned_card = make_signed_card(&SigningIdentity::generate());
        unsigned_card.signature = None;
        let unsigned = serde_json::to_value(&unsigned_card).unwrap();
        let no_identity = serde_json::json!({ "name": "no-identity" });

        let (kept, dropped) = DirectoryClient::retain_verified_cards(vec![
            tampered,
            good.clone(),
            substituted,
            unsigned,
            no_identity,
        ]);
        assert_eq!(kept, vec![good]);
        assert_eq!(dropped, 4);
    }

    #[test]
    fn retain_verified_cards_keeps_bare_and_wrapped_valid_cards() {
        let a = SigningIdentity::generate();
        let b = SigningIdentity::generate();
        let bare = serde_json::to_value(make_signed_card(&a)).unwrap();
        let wrapped =
            serde_json::json!({ "card": serde_json::to_value(make_signed_card(&b)).unwrap() });
        let (kept, dropped) =
            DirectoryClient::retain_verified_cards(vec![bare.clone(), wrapped.clone()]);
        assert_eq!(kept, vec![bare, wrapped]);
        assert_eq!(dropped, 0);
    }
}

#[cfg(test)]
mod transport_tests;
