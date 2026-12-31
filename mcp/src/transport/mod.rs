//! Transport adapters (plan U11, GHST-1152).
//!
//! Each adapter owns exactly its transport's concerns — framing, security
//! gates, header/status mapping, and I/O — and hands every protocol decision
//! (era classification, shape validation, dispatch, response envelopes) to
//! the shared [`crate::protocol`] core. No adapter holds connection-scoped
//! protocol state: independent HTTP connections and interleaved stdio lines
//! are equivalent, so equivalent requests yield equivalent JSON-RPC bodies
//! on both bindings.
//!
//! `server.rs` was retired rather than kept as a re-export: `main.rs` is its
//! only consumer, so a forwarding shim would add a second name for the HTTP
//! adapter without a second caller to serve.

pub mod http;
pub mod oauth;
pub mod stdio;
