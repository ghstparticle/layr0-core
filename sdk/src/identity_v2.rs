//! Identity v2 record (R8, R12).
//!
//! Holds:
//! - `did`: `did:webvh:<SCID>:<host>[:path]`
//! - `mldsa65`: primary ML-DSA-65 signing keypair
//! - `x25519`: independent static X25519 `keyAgreement` keypair (NOT derived from Ed25519)
//! - `legacy_ed25519`: optional legacy Ed25519 key (overlap only, reciprocally linked in `alsoKnownAs`)
//! - `next_update_key`: single-use pre-rotated `did:webvh` update key (ML-DSA-65 by default, or legacy Ed25519)
//! - `verified_log`: current verified `did.jsonl` log
//!
//! - `mlkem768_pub`: optional static ML-KEM-768 encapsulation key, published as `#mlkem768`
//!   for `sealed-pq-v1` delivery. Only the public key is held; the caller keeps the
//!   decapsulation key. Wire v2 sessions use ephemeral ML-KEM-768 keys only.

use base64::prelude::*;
use serde_json::{json, Value};

use layr0_core::crypto::pq::{validate_encapsulation_key, ML_KEM_768_EK_LEN};
use layr0_core::identity::mldsa::{
    decode_uvarint, encode_uvarint, MULTICODEC_MLKEM768_PUB, MULTICODEC_X25519_PUB,
};
use layr0_core::identity::{
    IdentityKeypair, KeyIdMultihash, MlDsa65KeyPair, MlDsa65PublicKey, SigningIdentity,
};

use crate::agent_card::AgentCard;
use crate::error::{Result, SdkError};
use crate::webvh::{
    alias_proof_message, create_initial_entry, create_update_entry, parse_utc_iso8601,
    serialize_did_jsonl, verify_did_log, PreRotatedUpdateKey, VerifiedDidLog, WebvhLogEntry,
    DEFAULT_INIT_UPDATE_KEY_ALG, SCID_PLACEHOLDER,
};

/// Layr0 PQC v2 agent identity record (R8).
pub struct IdentityV2 {
    did: String,
    mldsa65: MlDsa65KeyPair,
    x25519: IdentityKeypair,
    mlkem768_pub: Option<[u8; ML_KEM_768_EK_LEN]>,
    legacy_ed25519: Option<SigningIdentity>,
    next_update_key: Option<PreRotatedUpdateKey>,
    entries: Vec<WebvhLogEntry>,
    verified_log: VerifiedDidLog,
}

impl std::fmt::Debug for IdentityV2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityV2")
            .field("did", &self.did)
            .field("kid", &self.key_id().to_base58())
            .field("has_legacy_ed25519", &self.legacy_ed25519.is_some())
            .field("log_versions", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl IdentityV2 {
    /// Create a fresh v2 identity with an initial `did:webvh:1.0` log entry (pre-rotation enabled).
    ///
    /// `host` is the domain (port encoded as `%3A`, e.g. `"directory.layr0.dev"`).
    /// `path_segments` are optional path segments (e.g. `&["agents", "alice"]`).
    pub fn create(
        host: &str,
        path_segments: &[&str],
        legacy_ed25519: Option<SigningIdentity>,
        version_time: &str,
    ) -> Result<Self> {
        let mldsa65 = MlDsa65KeyPair::generate()
            .map_err(|e| SdkError::Serialization(format!("ML-DSA-65 keygen failed: {e}")))?;
        let x25519 = IdentityKeypair::generate();
        let initial_update = PreRotatedUpdateKey::generate_for(DEFAULT_INIT_UPDATE_KEY_ALG)?;
        let next_update = PreRotatedUpdateKey::generate_for(DEFAULT_INIT_UPDATE_KEY_ALG)?;

        Self::create_with_keys(
            host,
            path_segments,
            mldsa65,
            x25519,
            legacy_ed25519,
            initial_update,
            next_update,
            version_time,
        )
    }

    /// Create a v2 identity from explicit keys (useful for deterministic vectors and key custody).
    #[allow(clippy::too_many_arguments)]
    pub fn create_with_keys(
        host: &str,
        path_segments: &[&str],
        mldsa65: MlDsa65KeyPair,
        x25519: IdentityKeypair,
        legacy_ed25519: Option<SigningIdentity>,
        initial_update_key: PreRotatedUpdateKey,
        next_update_key: PreRotatedUpdateKey,
        version_time: &str,
    ) -> Result<Self> {
        Self::create_with_keys_and_mlkem(
            host,
            path_segments,
            mldsa65,
            x25519,
            None,
            legacy_ed25519,
            initial_update_key,
            next_update_key,
            version_time,
        )
    }

    /// Like [`Self::create_with_keys`], and when `mlkem768_pub` is `Some` also publishes that
    /// ML-KEM-768 encapsulation key as `#mlkem768` in `keyAgreement`.
    ///
    /// Only the public key is taken, so the decapsulation key can stay in another runtime
    /// (e.g. a 64-byte FIPS 203 seed held by a Cloudflare Worker). The key is validated per
    /// FIPS 203 §7.2 and is kept in every later log entry this identity appends.
    #[allow(clippy::too_many_arguments)]
    pub fn create_with_keys_and_mlkem(
        host: &str,
        path_segments: &[&str],
        mldsa65: MlDsa65KeyPair,
        x25519: IdentityKeypair,
        mlkem768_pub: Option<&[u8; ML_KEM_768_EK_LEN]>,
        legacy_ed25519: Option<SigningIdentity>,
        initial_update_key: PreRotatedUpdateKey,
        next_update_key: PreRotatedUpdateKey,
        version_time: &str,
    ) -> Result<Self> {
        if let Some(ek) = mlkem768_pub {
            validate_encapsulation_key(ek).map_err(|e| {
                SdkError::Serialization(format!("invalid ML-KEM-768 public key: {e}"))
            })?;
        }
        let did_placeholder = if path_segments.is_empty() {
            format!("did:webvh:{SCID_PLACEHOLDER}:{host}")
        } else {
            format!(
                "did:webvh:{SCID_PLACEHOLDER}:{host}:{}",
                path_segments.join(":")
            )
        };

        let preliminary_state = build_v2_did_document(
            &did_placeholder,
            &mldsa65,
            &x25519,
            mlkem768_pub,
            legacy_ed25519.as_ref(),
            None, // alias proof added after SCID is known, or via update — wait: let's check!
            AgentCard::DEFAULT_WIRE_VERSIONS,
        );

        let (resolved_did, mut entry1, _scid) = create_initial_entry(
            &preliminary_state,
            initial_update_key,
            &next_update_key,
            version_time,
            true,
            None,
        )?;

        // If a legacy Ed25519 key is present, we want the reciprocal `layr0-alias-v1` proof
        // over the resolved `did:webvh` string! Since the signature depends on the SCID,
        // we publish entry 2 immediately (at t + 1s) OR attach the alias proof in entry 2
        // — wait: even cleaner, if `legacy_ed25519` is supplied, we can compute entry 1
        // cleanly and emit the reciprocal alias proof in entry 1's `alsoKnownAs`? No, the
        // signature needs the final `did_webvh` string (which contains the SCID!).
        // Publishing entry 1 with the keys and, if legacy_ed25519 is set, keeping `alsoKnownAs`
        // ready to bind via `attach_legacy_alias_proof` OR automatically appending entry 2?
        // Actually, let's keep `create_with_keys` creating 1 entry and expose `bind_legacy_alias`
        // (and if `legacy_ed25519` is passed to `create_with_keys`, let's NOT put an unverified
        // `alsoKnownAs` into entry 1 unless bound, OR wait — we CAN compute `did_jsonl` cleanly:
        // entry 1 creates the SCID without `alsoKnownAs`, and if `legacy_ed25519` is `Some`,
        // we immediately consume `next_update_key`? No, that would consume the caller's key!).
        // Better: expose `bind_legacy_alias(&mut self, version_time: &str)` which signs
        // `layr0-alias-v1\n<did>` with `legacy_ed25519` and appends entry 2 containing BOTH
        // `alsoKnownAs: [legacy_did]` AND `service[type=Layr0AliasProof]`!
        let _ = &mut entry1;

        let entries = vec![entry1];
        let jsonl = serialize_did_jsonl(&entries)?;
        let ts = parse_utc_iso8601(version_time)?;
        let verified_log = verify_did_log(&resolved_did, &jsonl, None, ts)?;

        Ok(Self {
            did: resolved_did,
            mldsa65,
            x25519,
            mlkem768_pub: mlkem768_pub.copied(),
            legacy_ed25519,
            next_update_key: Some(next_update_key),
            entries,
            verified_log,
        })
    }

    pub fn did(&self) -> &str {
        &self.did
    }

    pub fn mldsa65(&self) -> &MlDsa65KeyPair {
        &self.mldsa65
    }

    pub fn key_id(&self) -> KeyIdMultihash {
        self.mldsa65.key_id()
    }

    pub fn x25519(&self) -> &IdentityKeypair {
        &self.x25519
    }

    pub fn legacy_ed25519(&self) -> Option<&SigningIdentity> {
        self.legacy_ed25519.as_ref()
    }

    pub fn verified_log(&self) -> &VerifiedDidLog {
        &self.verified_log
    }

    /// Serialize the full `did.jsonl` log.
    pub fn did_jsonl(&self) -> Result<String> {
        serialize_did_jsonl(&self.entries)
    }

    /// Bind the optional legacy Ed25519 `did:key` into `alsoKnownAs` with a verified
    /// reciprocal `layr0-alias-v1` signature by appending a pre-rotated log update entry.
    pub fn bind_legacy_alias(&mut self, version_time: &str) -> Result<()> {
        let legacy = self.legacy_ed25519.as_ref().ok_or_else(|| {
            SdkError::Serialization("no legacy Ed25519 key configured on IdentityV2".into())
        })?;
        let sig = legacy.sign(&alias_proof_message(&self.did));
        let sig_b64 = BASE64_URL_SAFE_NO_PAD.encode(sig.to_bytes());
        let new_state = build_v2_did_document(
            &self.did,
            &self.mldsa65,
            &self.x25519,
            self.mlkem768_pub.as_ref(),
            Some(legacy),
            Some((&legacy.to_did_key(), &sig_b64)),
            AgentCard::DEFAULT_WIRE_VERSIONS,
        );
        self.append_state_update(new_state, version_time)
    }

    /// Rotate the primary ML-DSA-65 signing key to a fresh keypair by appending a
    /// pre-rotated `did:webvh` log entry (consuming the single-use update key).
    pub fn rotate_mldsa65_key(
        &mut self,
        new_mldsa65: MlDsa65KeyPair,
        version_time: &str,
    ) -> Result<()> {
        let alias_binding = self.legacy_ed25519.as_ref().map(|legacy| {
            let sig = legacy.sign(&alias_proof_message(&self.did));
            (
                legacy.to_did_key(),
                BASE64_URL_SAFE_NO_PAD.encode(sig.to_bytes()),
            )
        });
        let alias_ref = alias_binding
            .as_ref()
            .map(|(d, s)| (d.as_str(), s.as_str()));

        let new_state = build_v2_did_document(
            &self.did,
            &new_mldsa65,
            &self.x25519,
            self.mlkem768_pub.as_ref(),
            self.legacy_ed25519.as_ref(),
            alias_ref,
            AgentCard::DEFAULT_WIRE_VERSIONS,
        );
        self.append_state_update(new_state, version_time)?;
        self.mldsa65 = new_mldsa65;
        Ok(())
    }

    fn append_state_update(&mut self, new_state: Value, version_time: &str) -> Result<()> {
        let current_update = self
            .next_update_key
            .take()
            .ok_or_else(|| SdkError::Serialization("no pre-rotated update key available".into()))?;
        let fresh_next = PreRotatedUpdateKey::generate_for(current_update.algorithm())?;
        let prev_vid = self
            .entries
            .last()
            .ok_or_else(|| SdkError::Serialization("empty webvh log".into()))?
            .version_id
            .clone();

        let new_entry = create_update_entry(
            &prev_vid,
            &new_state,
            current_update,
            &fresh_next,
            version_time,
        )?;
        let mut candidate_entries = self.entries.clone();
        candidate_entries.push(new_entry);
        let jsonl = serialize_did_jsonl(&candidate_entries)?;
        let ts = parse_utc_iso8601(version_time)?;
        let verified = verify_did_log(&self.did, &jsonl, None, ts)?;

        self.entries = candidate_entries;
        self.verified_log = verified;
        self.next_update_key = Some(fresh_next);
        Ok(())
    }
}

/// Encode an X25519 public key (`32 B`) as a `z`-prefixed base58btc Multikey (`0xec01 || pk`).
pub fn encode_x25519_multibase(x25519_pub: &[u8; 32]) -> String {
    let mut buf = Vec::with_capacity(34);
    encode_uvarint(MULTICODEC_X25519_PUB, &mut buf);
    buf.extend_from_slice(x25519_pub);
    format!("z{}", bs58::encode(&buf).into_string())
}

/// Decode a `z`-prefixed base58btc X25519 Multikey (`0xec01 || pk`).
pub fn decode_x25519_multibase(mb: &str) -> Result<[u8; 32]> {
    if mb.len() > 128 {
        return Err(SdkError::Deserialization(
            "X25519 multibase exceeds maximum length".into(),
        ));
    }
    let b58 = mb
        .strip_prefix('z')
        .ok_or_else(|| SdkError::Deserialization("multibase key must start with 'z'".into()))?;
    let bytes = bs58::decode(b58)
        .into_vec()
        .map_err(|e| SdkError::Deserialization(format!("invalid base58 multikey: {e}")))?;
    let (code, consumed) = decode_uvarint(&bytes)
        .map_err(|e| SdkError::Deserialization(format!("invalid multicodec varint: {e}")))?;
    if code != MULTICODEC_X25519_PUB {
        return Err(SdkError::Deserialization(format!(
            "expected X25519 multicodec 0x{MULTICODEC_X25519_PUB:x}, got 0x{code:x}"
        )));
    }
    bytes[consumed..].try_into().map_err(|_| {
        SdkError::Deserialization("X25519 multikey payload must be exactly 32 bytes".into())
    })
}

/// Encode an ML-KEM-768 encapsulation key (`1,184 B`) as a `z`-prefixed base58btc Multikey
/// (`multicodec 0x120e || ek`).
pub fn encode_mlkem768_multibase(mlkem768_pub: &[u8; ML_KEM_768_EK_LEN]) -> String {
    let mut buf = Vec::with_capacity(2 + ML_KEM_768_EK_LEN);
    encode_uvarint(MULTICODEC_MLKEM768_PUB, &mut buf);
    buf.extend_from_slice(mlkem768_pub);
    format!("z{}", bs58::encode(&buf).into_string())
}

/// Decode and FIPS-203 validate a `z`-prefixed base58btc ML-KEM-768 Multikey (`0x120e || ek`).
pub fn decode_mlkem768_multibase(mb: &str) -> Result<[u8; ML_KEM_768_EK_LEN]> {
    if mb.len() > 2048 {
        return Err(SdkError::Deserialization(
            "ML-KEM-768 multibase exceeds maximum length".into(),
        ));
    }
    let b58 = mb
        .strip_prefix('z')
        .ok_or_else(|| SdkError::Deserialization("multibase key must start with 'z'".into()))?;
    let bytes = bs58::decode(b58)
        .into_vec()
        .map_err(|e| SdkError::Deserialization(format!("invalid base58 multikey: {e}")))?;
    let (code, consumed) = decode_uvarint(&bytes)
        .map_err(|e| SdkError::Deserialization(format!("invalid multicodec varint: {e}")))?;
    if code != MULTICODEC_MLKEM768_PUB {
        return Err(SdkError::Deserialization(format!(
            "expected ML-KEM-768 multicodec 0x{MULTICODEC_MLKEM768_PUB:x}, got 0x{code:x}"
        )));
    }
    validate_encapsulation_key(&bytes[consumed..])
        .map_err(|e| SdkError::Deserialization(format!("invalid ML-KEM-768 multikey: {e}")))
}

/// Build a v2 DID Document directly from public keys (supports hardware-backed custody
/// backends like macOS Secure Enclave where the ML-DSA-65 private key never leaves hardware).
pub fn build_v2_did_document_from_pubkeys(
    did_id: &str,
    mldsa65_pub: &MlDsa65PublicKey,
    x25519_pub: &[u8; 32],
    legacy_ed25519_did: Option<&str>,
    alias_proof: Option<(&str, &str)>,
    wire_versions: &[u16],
) -> Value {
    build_v2_did_document_from_pubkeys_with_mlkem(
        did_id,
        mldsa65_pub,
        x25519_pub,
        None,
        legacy_ed25519_did,
        alias_proof,
        wire_versions,
    )
}

/// Build a v2 DID Document directly from public keys, optionally publishing a persisted
/// ML-KEM-768 encapsulation key (`#mlkem768`) in `keyAgreement` for `sealed-pq-v1` offline delivery.
pub fn build_v2_did_document_from_pubkeys_with_mlkem(
    did_id: &str,
    mldsa65_pub: &MlDsa65PublicKey,
    x25519_pub: &[u8; 32],
    mlkem768_pub: Option<&[u8; ML_KEM_768_EK_LEN]>,
    legacy_ed25519_did: Option<&str>,
    alias_proof: Option<(&str, &str)>,
    wire_versions: &[u16],
) -> Value {
    let pq_mb = mldsa65_pub.to_multibase();
    let pq_kid = mldsa65_pub.key_id().to_base58();
    let pq_vm_id = format!("{did_id}#pq-{pq_kid}");

    let x25519_mb = encode_x25519_multibase(x25519_pub);
    let x25519_vm_id = format!("{did_id}#x25519");

    let mut vms = vec![
        json!({
            "id": pq_vm_id,
            "type": "Multikey",
            "controller": did_id,
            "publicKeyMultibase": pq_mb,
        }),
        json!({
            "id": x25519_vm_id,
            "type": "Multikey",
            "controller": did_id,
            "publicKeyMultibase": x25519_mb,
        }),
    ];
    let mut auth_refs = vec![Value::String(pq_vm_id.clone())];
    let mut assert_refs = vec![Value::String(pq_vm_id)];
    let mut key_agreement_refs = vec![Value::String(x25519_vm_id)];

    if let Some(ek) = mlkem768_pub {
        let mlkem_mb = encode_mlkem768_multibase(ek);
        let mlkem_vm_id = format!("{did_id}#mlkem768");
        vms.push(json!({
            "id": mlkem_vm_id,
            "type": "Multikey",
            "controller": did_id,
            "publicKeyMultibase": mlkem_mb,
        }));
        key_agreement_refs.push(Value::String(mlkem_vm_id));
    }

    if let Some(ed_did) = legacy_ed25519_did {
        let ed_mb = ed_did.strip_prefix("did:key:").unwrap_or(ed_did);
        let ed_vm_id = format!("{did_id}#ed25519-legacy");
        vms.push(json!({
            "id": ed_vm_id,
            "type": "Multikey",
            "controller": did_id,
            "publicKeyMultibase": ed_mb,
        }));
        auth_refs.push(Value::String(ed_vm_id.clone()));
        assert_refs.push(Value::String(ed_vm_id));
    }

    let mut services = vec![json!({
        "id": format!("{did_id}#layr0-transport"),
        "type": "Layr0AgentTransport",
        "wire_versions": wire_versions,
    })];

    let mut doc = json!({
        "@context": [
            "https://www.w3.org/ns/did/v1",
            "https://w3id.org/security/multikey/v1"
        ],
        "id": did_id,
        "verificationMethod": vms,
        "authentication": auth_refs,
        "assertionMethod": assert_refs,
        "keyAgreement": key_agreement_refs,
    });

    if let Some((legacy_did, sig_b64)) = alias_proof {
        doc["alsoKnownAs"] = json!([legacy_did]);
        services.push(json!({
            "id": format!("{did_id}#legacy-alias-proof"),
            "type": "Layr0AliasProof",
            "alias": legacy_did,
            "domain": "layr0-alias-v1",
            "signature": sig_b64,
        }));
    }

    doc["service"] = Value::Array(services);
    doc
}

fn build_v2_did_document(
    did_id: &str,
    mldsa65: &MlDsa65KeyPair,
    x25519: &IdentityKeypair,
    mlkem768_pub: Option<&[u8; ML_KEM_768_EK_LEN]>,
    legacy_ed25519: Option<&SigningIdentity>,
    alias_proof: Option<(&str, &str)>,
    wire_versions: &[u16],
) -> Value {
    let legacy_did = legacy_ed25519.map(SigningIdentity::to_did_key);
    build_v2_did_document_from_pubkeys_with_mlkem(
        did_id,
        mldsa65.public_key(),
        x25519.public_key().as_bytes(),
        mlkem768_pub,
        legacy_did.as_deref(),
        alias_proof,
        wire_versions,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webvh::compute_jcs_entry_hash;
    use layr0_core::crypto::pq::MlKem768DecapsulationKey;

    const T0: &str = "2026-01-01T00:00:00Z";
    const T1: &str = "2026-01-01T00:00:01Z";
    const T2: &str = "2026-01-01T00:00:02Z";

    struct Keys {
        mldsa65_seed: [u8; 32],
        x25519_b64: String,
        legacy_b64: String,
        initial_update_b64: String,
        next_update_b64: String,
    }

    impl Keys {
        fn new() -> Self {
            Self {
                mldsa65_seed: [0x21; 32],
                x25519_b64: BASE64_STANDARD.encode([0x22; 32]),
                legacy_b64: BASE64_STANDARD.encode([0x23; 32]),
                initial_update_b64: BASE64_STANDARD.encode([0x24; 32]),
                next_update_b64: BASE64_STANDARD.encode([0x25; 32]),
            }
        }

        fn mldsa65(&self) -> MlDsa65KeyPair {
            MlDsa65KeyPair::from_seed(&self.mldsa65_seed).unwrap()
        }

        fn x25519(&self) -> IdentityKeypair {
            IdentityKeypair::from_base64(&self.x25519_b64).unwrap()
        }

        fn legacy(&self) -> SigningIdentity {
            SigningIdentity::from_base64(&self.legacy_b64).unwrap()
        }

        fn update(b64: &str) -> PreRotatedUpdateKey {
            PreRotatedUpdateKey::from_signing_identity(SigningIdentity::from_base64(b64).unwrap())
        }

        fn create(
            &self,
            mlkem768_pub: Option<&[u8; ML_KEM_768_EK_LEN]>,
            legacy: Option<SigningIdentity>,
        ) -> Result<IdentityV2> {
            IdentityV2::create_with_keys_and_mlkem(
                "example.test",
                &["agents", "alice"],
                self.mldsa65(),
                self.x25519(),
                mlkem768_pub,
                legacy,
                Self::update(&self.initial_update_b64),
                Self::update(&self.next_update_b64),
                T0,
            )
        }
    }

    fn fresh_ek() -> [u8; ML_KEM_768_EK_LEN] {
        MlKem768DecapsulationKey::generate().unwrap().1
    }

    #[test]
    fn create_with_mlkem_publishes_verified_document_with_exact_scid() {
        let keys = Keys::new();
        let ek = fresh_ek();
        let id = keys.create(Some(&ek), Some(keys.legacy())).unwrap();
        let did = id.did().to_string();
        let jsonl = id.did_jsonl().unwrap();

        // Verify the serialized log from scratch, not the cached verified_log.
        let log = verify_did_log(&did, &jsonl, None, parse_utc_iso8601(T0).unwrap()).unwrap();
        assert_eq!(log.current_mlkem768_keys(), vec![ek]);
        assert_eq!(
            log.current_x25519_keys(),
            vec![*keys.x25519().public_key().as_bytes()]
        );

        // Same document as the builder the CLI uses.
        let legacy_did = keys.legacy().to_did_key();
        let mldsa65 = keys.mldsa65();
        let document = |did: &str| {
            build_v2_did_document_from_pubkeys_with_mlkem(
                did,
                mldsa65.public_key(),
                keys.x25519().public_key().as_bytes(),
                Some(&ek),
                Some(&legacy_did),
                None,
                AgentCard::DEFAULT_WIRE_VERSIONS,
            )
        };
        let doc = log.latest_document();
        assert_eq!(doc, &document(&did));

        let ids: Vec<&str> = doc["verificationMethod"]
            .as_array()
            .unwrap()
            .iter()
            .map(|vm| vm["id"].as_str().unwrap().strip_prefix(&did).unwrap())
            .collect();
        let pq = format!("#pq-{}", mldsa65.key_id().to_base58());
        assert_eq!(
            ids,
            [pq.as_str(), "#x25519", "#mlkem768", "#ed25519-legacy"]
        );
        assert_eq!(
            doc["keyAgreement"],
            json!([format!("{did}#x25519"), format!("{did}#mlkem768")])
        );
        assert_eq!(doc["service"][0]["type"], "Layr0AgentTransport");

        // Recompute the SCID from the placeholder form of the genesis entry.
        let scid = compute_jcs_entry_hash(&json!({
            "versionId": SCID_PLACEHOLDER,
            "versionTime": T0,
            "parameters": {
                "method": "did:webvh:1.0",
                "scid": SCID_PLACEHOLDER,
                "updateKeys": [Keys::update(&keys.initial_update_b64).multikey()],
                "nextKeyHashes": [Keys::update(&keys.next_update_b64).next_key_hash()],
                "portable": true,
            },
            "state": document(&format!("did:webvh:{SCID_PLACEHOLDER}:example.test:agents:alice")),
        }))
        .unwrap();
        assert_eq!(log.scid(), scid);
        assert_eq!(did, format!("did:webvh:{scid}:example.test:agents:alice"));
    }

    #[test]
    fn create_with_keys_is_unchanged_and_publishes_no_mlkem() {
        let keys = Keys::new();
        let old = IdentityV2::create_with_keys(
            "example.test",
            &["agents", "alice"],
            keys.mldsa65(),
            keys.x25519(),
            None,
            Keys::update(&keys.initial_update_b64),
            Keys::update(&keys.next_update_b64),
            T0,
        )
        .unwrap();
        let new = keys.create(None, None).unwrap();
        assert_eq!(old.did_jsonl().unwrap(), new.did_jsonl().unwrap());
        assert!(!old.did_jsonl().unwrap().contains("#mlkem768"));
    }

    #[test]
    fn later_log_entries_keep_the_mlkem_key() {
        let keys = Keys::new();
        let ek = fresh_ek();
        let mut id = keys.create(Some(&ek), Some(keys.legacy())).unwrap();
        id.bind_legacy_alias(T1).unwrap();
        assert_eq!(id.verified_log().current_mlkem768_keys(), vec![ek]);
        id.rotate_mldsa65_key(MlDsa65KeyPair::generate().unwrap(), T2)
            .unwrap();
        assert_eq!(id.verified_log().versions().len(), 3);
        assert_eq!(id.verified_log().current_mlkem768_keys(), vec![ek]);
    }

    #[test]
    fn create_with_mlkem_rejects_a_non_canonical_key() {
        // 0xfff is not a valid coefficient (q = 3329).
        let err = Keys::new()
            .create(Some(&[0xff; ML_KEM_768_EK_LEN]), None)
            .unwrap_err();
        assert!(err.to_string().contains("ML-KEM-768"), "{err}");
    }

    #[test]
    fn identity_v2_create_defaults_to_mldsa65_update_keys() {
        use crate::webvh::{UpdateKeyAlgorithm, DI_CRYPTOSUITE_MLDSA65_JCS_2026};

        let mut id = IdentityV2::create("example.test", &["agents", "pq-default"], None, T0)
            .expect("IdentityV2::create succeeds");
        assert!(
            id.verified_log().uses_pq_update_keys(),
            "IdentityV2::create must activate ML-DSA-65 update keys by default"
        );
        assert_eq!(
            id.verified_log().versions()[0].update_key_algorithm(),
            UpdateKeyAlgorithm::MlDsa65
        );

        let genesis_line = id.did_jsonl().unwrap();
        let genesis: Value = serde_json::from_str(genesis_line.trim()).unwrap();
        assert_eq!(
            genesis["proof"][0]["cryptosuite"],
            DI_CRYPTOSUITE_MLDSA65_JCS_2026
        );
        let next_key = id
            .next_update_key
            .as_ref()
            .expect("next_update_key present");
        assert_eq!(next_key.algorithm(), UpdateKeyAlgorithm::MlDsa65);
        assert_eq!(
            genesis["parameters"]["nextKeyHashes"],
            json!([next_key.next_key_hash()])
        );

        // Subsequent rotation stays on ML-DSA-65 automatically.
        id.rotate_mldsa65_key(MlDsa65KeyPair::generate().unwrap(), T1)
            .unwrap();
        assert!(id.verified_log().uses_pq_update_keys());
        assert_eq!(id.verified_log().versions().len(), 2);
        assert_eq!(
            id.verified_log().versions()[1].update_key_algorithm(),
            UpdateKeyAlgorithm::MlDsa65
        );
    }
}
