//! layr0 Agent SDK
//!
//! A lightweight Rust library for AI agents to communicate over layr0's
//! cryptographic identity and messaging primitives. The primary entry point
//! is [`StandaloneAgent`], which manages its own UDP socket, AEAD session
//! crypto, and optional WebSocket relay — no daemon, no TUN, no root.
//!
//! - **Transport**: Direct UDP and WebSocket relay (via [`WsRelayClient`])
//!   Legacy [`RelayClient::connect`] is disabled; callers must explicitly migrate.
//! - **Discovery**: Exchange Agent Cards to learn peer capabilities
//! - **Invocation**: Call commands on remote agents with UCAN authorization
//! - **Task management**: Create, monitor, and cancel long-running tasks
//! - **Peer management**: Add/remove peers at runtime
//! - **Directory**: Register/query agents via [`DirectoryClient`]
//!
//! # Example
//!
//! ```rust,no_run
//! use layr0_sdk::StandaloneAgent;
//! use layr0_core::identity::SigningIdentity;
//!
//! # async fn example() -> layr0_sdk::error::Result<()> {
//! let identity = SigningIdentity::generate();
//! let agent = StandaloneAgent::new(&identity, "127.0.0.1:0").await?;
//! println!("Listening on {}", agent.local_addr()?);
//! # Ok(())
//! # }
//! ```

pub mod agent_card;
pub mod blob;
pub mod cose;
pub mod delegation_v1;
pub mod delegation_v2;
pub mod directory;
pub mod egress;
pub mod env_migration;
pub mod envelope_ucan;
pub mod error;
pub mod handoff;
pub mod http_relay;
pub mod httpsig;
pub mod identity_v2;
pub mod jcs;
pub mod jws;
pub mod mm_proof;
pub mod peer_did;
pub mod receipt;
pub mod relay;
pub mod signed_request;
pub mod signer;
pub mod standalone;
pub mod task;
mod transport;
pub mod webvh;
pub mod ws_relay;

pub use agent_card::{AgentCard, Capability, WakeMode};
pub use directory::{DirectoryClient, SearchPage, SearchQuery};
pub use egress::EgressPolicy;
pub use env_migration::{
    resolve_allow_insecure, resolve_migrated_env, resolve_migrated_env_raw, EnvMigrationError,
    MigratedEnv,
};
pub use error::{SdkError, UpgradeRequired};
#[allow(deprecated)]
pub use http_relay::HttpRelayClient;
pub use peer_did::{InvalidPeerDid, ValidatedPeerDid};
pub use relay::RelayClient;
pub use signer::MlDsa65Signer;
pub use standalone::StandaloneAgent;
pub use task::{TaskHandle, TaskState};
pub use transport::{install_pq_tls_provider, pq_tls_client_config};
pub use ws_relay::{ManualWsRelayClient, RelayDelivery, SendResponse, WsRelayClient};

/// Explicit receiver-local permission gates for protected operations.
pub mod permissions;
