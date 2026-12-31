//! In-tree `did:webvh` v1.0 implementation (KTD6 / R12).
//!
//! Supports both post-quantum `mldsa65-jcs-2026` (FIPS 204 ML-DSA-65, empty context)
//! and legacy `eddsa-jcs-2022` (Ed25519) log/witness proofs with mandatory
//! single-use pre-rotated `nextKeyHashes` update keys and a strict no-downgrade
//! invariant once ML-DSA-65 update keys activate, while all agent signing
//! keys published in the DID Document are ML-DSA-65 (with independent X25519
//! `keyAgreement` and optional reciprocal legacy `did:key` alias).

pub mod eddsa_jcs;
pub mod fetch;
pub mod log;
pub mod resolve;
pub mod scid;

pub use eddsa_jcs::{
    data_integrity_jcs_hash_data, extract_ed25519_multikey, extract_mldsa65_multikey,
    sign_eddsa_jcs_2022, sign_mldsa65_jcs_2026, verify_data_integrity_proof,
    verify_eddsa_jcs_2022_proof, verify_mldsa65_jcs_2026_proof, DataIntegrityProof,
    PreRotatedUpdateKey, UpdateKeyAlgorithm, VerifiedProof, DEFAULT_INIT_UPDATE_KEY_ALG,
    DI_CRYPTOSUITE_EDDSA_JCS_2022, DI_CRYPTOSUITE_MLDSA65_JCS_2026, MAX_ED25519_PROOF_VALUE_LEN,
    MAX_MLDSA65_PROOF_VALUE_LEN,
};
pub use fetch::{
    derive_sibling_witness_url, fetch_active_did_log, fetch_active_did_log_with_egress,
    fetch_active_did_log_with_raw, fetch_verified_did_log, fetch_verified_did_log_with_egress,
    fetch_verified_did_log_with_raw, fetch_verified_did_log_with_timeout, DidLogFetchError,
    FetchedDidLog, DID_LOG_FETCH_TIMEOUT, MAX_DID_LOG_BYTES, MAX_DID_LOG_ENTRIES,
};
pub use log::{
    alias_proof_message, create_deactivation_entry, create_initial_entry,
    create_initial_entry_with_hashes, create_update_entry, create_update_entry_with_hashes,
    serialize_did_jsonl, WebvhLogEntry, WebvhParameters, WitnessDescriptor, WitnessFileEntry,
    WitnessParameter, ALIAS_PROOF_DOMAIN_LABEL,
};
pub use resolve::{
    did_log_requires_witness, parse_utc_iso8601, verify_did_log, AliasStatus, KeyResolutionStatus,
    KeyValidityWindow, VerifiedDidLog, VerifiedLogVersion,
};
pub use scid::{
    compute_jcs_entry_hash, compute_next_key_hash, sha256_multihash_b58, ParsedWebvhDid,
    SCID_PLACEHOLDER, WEBVH_METHOD_V1,
};
