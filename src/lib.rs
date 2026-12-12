//! Cryptographic identity and messaging primitives for agent-to-agent communication.
//!
//! `layr0-core` provides Ed25519 identity (`did:key`), X25519 key exchange,
//! ChaCha20-Poly1305 AEAD, UCAN authorization, and replay protection — no daemon,
//! no TUN, no root. Used as the foundation for [`layr0-sdk`] and the Layr0 agent
//! network.
//!
//! # Modules
//!
//! - [`identity`] — Ed25519 signing identity and `did:key` encoding
//! - [`crypto`] — AEAD encryption, KDF, key exchange, and session management
//! - [`protocol`] — Wire protocol types and CBOR serialization
//! - [`auth`] — UCAN-based authorization tokens
//! - [`session_manager`] — Session lifecycle and replay-protected messaging
//! - [`attestation`] — Verifiable attestation receipts for provenance tracking
//! - [`routing`] — Peer routing and fragment assembly
//! - [`signal`] — Signaling and peer discovery
//! - [`message`] — High-level message types
//!
//! Group messaging is **not** in v0.1. The legacy shared-nonce prototype was
//! removed rather than shipped behind a cargo feature, because an enableable
//! feature would still expose a known (key, nonce) reuse defect.
//!
//! ```compile_fail
//! use layr0_core::group::GroupSession;
//! ```

pub mod attestation;
pub mod auth;
pub mod crypto;
pub mod error;
pub mod identity;
pub mod message;
pub mod protocol;
pub mod routing;
pub mod session_manager;
pub mod signal;
pub mod types;
