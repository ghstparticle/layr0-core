//! In-tree `did:webvh` v1.0 implementation (KTD6 / R12).
//!
//! Enforces Q1=A: `eddsa-jcs-2022` ONLY for log/witness proofs with mandatory
//! single-use pre-rotated `nextKeyHashes` update keys, while all agent signing
//! keys published in the DID Document are ML-DSA-65 (with independent X25519
//! `keyAgreement` and optional reciprocal legacy `did:key` alias).

pub mod eddsa_jcs;
pub mod fetch;
pub mod log;
pub mod resolve;
pub mod scid;

pub use eddsa_jcs::{
    sign_eddsa_jcs_2022, verify_eddsa_jcs_2022_proof, DataIntegrityProof, PreRotatedUpdateKey,
    DI_CRYPTOSUITE_EDDSA_JCS_2022,
};
pub use fetch::{fetch_active_did_log, DidLogFetchError};
pub use log::{
    alias_proof_message, create_initial_entry, create_update_entry, serialize_did_jsonl,
    WebvhLogEntry, WebvhParameters, WitnessDescriptor, WitnessFileEntry, WitnessParameter,
    ALIAS_PROOF_DOMAIN_LABEL,
};
pub use resolve::{
    parse_utc_iso8601, verify_did_log, AliasStatus, KeyResolutionStatus, KeyValidityWindow,
    VerifiedDidLog, VerifiedLogVersion,
};
pub use scid::{
    compute_jcs_entry_hash, compute_next_key_hash, sha256_multihash_b58, ParsedWebvhDid,
    SCID_PLACEHOLDER, WEBVH_METHOD_V1,
};
