//! Explicit receiver policy for protected operations. Default: deny.
//!
//! Call `authorize` after authenticated decryption and before dispatch, using
//! the transport peer's DID and the resource/operation selected by your router.
//! Keep ONE policy instance across the receiver's operations and requests so
//! replay/revocation state is shared. Raw messaging and OIDC do not call this
//! gate implicitly. No policy can undo an operation already dispatched.

use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

use layr0_core::auth::{validate_chain, Capability, NonceTracker, SignedUcan, UcanToken};
use layr0_core::identity::SigningIdentity;
use layr0_core::message::envelope::{Envelope, MessageType};
use rand::{rngs::OsRng, RngCore};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::envelope_ucan::EnvelopeUcanError;

pub(crate) mod store;

#[derive(Debug, thiserror::Error)]
pub enum PermissionError {
    #[error("a protected operation requires a valid capability proof: {0}")]
    Proof(#[from] EnvelopeUcanError),
    #[error("invalid explicit grant: {0}")]
    Grant(&'static str),
    #[error("this envelope is not an invocation or task creation")]
    MessageType,
    #[error("unsupported envelope version for a protected operation")]
    Version,
    #[error("proof issuer does not match authenticated transport sender")]
    Sender,
    #[error("the grant does not cover the dispatched operation")]
    Operation,
    #[error("a grant in this chain expired")]
    Expired,
    #[error("receiver's delegation limit exceeded")]
    Delegation,
    #[error("a grant in this chain was revoked at this receiver")]
    Revoked,
    #[error("invocation already used or receiver replay capacity exhausted")]
    Replay,
    #[error("receiver's revocation store is full; no revocation was dropped")]
    Capacity,
    #[error("durable permission state unavailable: {0}")]
    Storage(String),
}

/// Explicit grant authoring. Resource is one exact DID namespace; the operation
/// covers itself and slash-separated descendants. No wildcard default, expiry
/// default, personal owner data, or implicit grant from login.
pub struct GrantSpec<'a> {
    pub recipient: &'a str,
    pub resource: &'a str,
    pub operation: &'a str,
    pub expires_at: u64,
}

impl GrantSpec<'_> {
    pub fn issue(&self, authority: &SigningIdentity) -> Result<SignedUcan, PermissionError> {
        valid_did(self.recipient)?;
        valid_did(self.resource)?;
        valid_operation(self.operation)?;
        if self.expires_at <= now() {
            return Err(PermissionError::Expired);
        }
        let mut nonce = [0; 32];
        OsRng.fill_bytes(&mut nonce);
        UcanToken {
            iss: authority.to_did_key(),
            aud: self.recipient.into(),
            sub: self.resource.into(),
            cmd: self.operation.into(),
            exp: self.expires_at,
            nonce: nonce.to_vec(),
            pol: vec![],
            prf: vec![],
        }
        .sign(authority)
        .map_err(|_| PermissionError::Grant("could not sign grant"))
    }
}

impl std::fmt::Display for GrantSpec<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Allow {} to use {} (and descendants) on {} until Unix {}; further delegation is controlled by each receiver's policy",
            self.recipient, self.operation, self.resource, self.expires_at)
    }
}

/// Reviewable receipt of the decision; contains DIDs, never OIDC owner data.
#[derive(Debug, Serialize)]
pub struct PermissionSummary {
    pub authority: String,
    pub initial_recipient: String,
    pub caller: String,
    pub receiver: String,
    pub resource: String,
    pub operation: String,
    pub granted_command: String,
    pub expires_at: u64,
    /// Intermediaries after the initial grantee, excluding the invocation leaf.
    pub delegations_used: usize,
    /// A receiver-local limit, NOT a portable restriction in the v1 token.
    pub receiver_delegation_limit: usize,
}

impl std::fmt::Display for PermissionSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} may perform {} on {} at {} until Unix {}; authority {}; further delegation {}/{} at this receiver",
            self.caller, self.operation, self.resource, self.receiver, self.expires_at,
            self.authority, self.delegations_used, self.receiver_delegation_limit)
    }
}

/// Receiver-local authority and revocation policy. Keep it alive across requests
/// and protect mutations with the host's admin boundary, never peer messages.
/// `new` keeps state in memory; explicit persistent constructors sync replay and
/// revocations to a private local store before success. No global revocation or
/// provider logout is implied.
pub struct PermissionPolicy {
    receiver: String,
    roots: HashSet<String>,
    max_delegations: usize,
    revoked: HashSet<[u8; 32]>,
    nonces: NonceTracker,
    store: Option<Box<store::Store>>,
}

impl PermissionPolicy {
    /// DID whose audience this policy validates. Host routers must bind their
    /// operation handlers to this same receiver; resource can be another DID.
    pub fn receiver(&self) -> &str {
        &self.receiver
    }

    /// No trusted roots; no further delegation; bounded invocation replay state.
    pub fn new(receiver: &str) -> Result<Self, PermissionError> {
        valid_did(receiver)?;
        Ok(Self {
            receiver: receiver.into(),
            roots: HashSet::new(),
            max_delegations: 0,
            revoked: HashSet::new(),
            nonces: NonceTracker::default(),
            store: None,
        })
    }

    /// Initialize a NEW private local directory for durable replay/revocation
    /// state. Existing paths fail; never use initialization as restart recovery.
    /// Requires Unix and a trusted local filesystem supporting sync and rename.
    /// Holds one writer lock until drop; no keys, tokens, roots or owner data are
    /// stored. Success from authorize/revoke means state was synced first.
    pub fn create_persistent(
        receiver: &str,
        directory: impl AsRef<std::path::Path>,
    ) -> Result<Self, PermissionError> {
        let mut policy = Self::new(receiver)?;
        policy.store = Some(Box::new(store::Store::create(
            receiver,
            directory.as_ref(),
        )?));
        Ok(policy)
    }

    /// Reopen existing receiver-bound state; missing/corrupt state or a held /
    /// stale writer.lock fails closed. Roots must be configured explicitly again.
    /// A crash can consume an invocation without executing it; no exactly-once
    /// side-effect or rollback-resistant storage guarantee is made.
    pub fn open_persistent(
        receiver: &str,
        directory: impl AsRef<std::path::Path>,
    ) -> Result<Self, PermissionError> {
        let mut policy = Self::new(receiver)?;
        let store = store::Store::open(receiver, directory.as_ref())?;
        policy.revoked.extend(store.revoked());
        policy.store = Some(Box::new(store));
        Ok(policy)
    }

    pub(crate) fn persistent_binding(&self) -> Result<[u64; 2], PermissionError> {
        self.store
            .as_ref()
            .ok_or_else(|| {
                PermissionError::Storage(
                    "durable handoff requires persistent permission policy".into(),
                )
            })?
            .binding()
    }

    /// Local configuration, not a network operation. Does not mint a grant.
    pub fn trust_root(&mut self, authority: &str) -> Result<(), PermissionError> {
        valid_did(authority)?;
        self.roots.insert(authority.into());
        Ok(())
    }

    /// Stops future authorizations rooted here, including already-minted leaves.
    pub fn remove_root(&mut self, authority: &str) -> bool {
        self.roots.remove(authority)
    }

    /// Explicitly allow N intermediary delegations beyond the first grantee.
    pub fn set_delegation_limit(&mut self, count: usize) -> Result<(), PermissionError> {
        if count > 14 {
            return Err(PermissionError::Grant(
                "delegation limit exceeds v1 chain bound",
            ));
        }
        self.max_delegations = count;
        Ok(())
    }

    /// Revokes these exact signed bytes and every presented chain containing
    /// them. Other grants with similar claims are separate grants. Keep the
    /// returned fingerprint when managing in-memory policy externally. Persistent
    /// policies commit it before returning success.
    pub fn revoke(&mut self, grant: &SignedUcan) -> Result<[u8; 32], PermissionError> {
        let id = Sha256::digest(grant.to_bytes()).into();
        self.restore_revocation(id)?;
        Ok(id)
    }

    pub fn restore_revocation(&mut self, fingerprint: [u8; 32]) -> Result<(), PermissionError> {
        if self.revoked.len() >= 10_000 && !self.revoked.contains(&fingerprint) {
            return Err(PermissionError::Capacity);
        }
        if let Some(store) = &mut self.store {
            store.revoke(fingerprint)?;
        }
        self.revoked.insert(fingerprint);
        Ok(())
    }

    /// Authorize one invocation, then record replay state. Failed checks do not
    /// consume a nonce. `sender` MUST be obtained from the authenticated session,
    /// not a field in the plaintext. `resource`/`operation` are router-selected.
    pub fn authorize(
        &mut self,
        envelope: &Envelope,
        sender: &str,
        resource: &str,
        operation: &str,
    ) -> Result<PermissionSummary, PermissionError> {
        let (summary, replay_key, expires) =
            self.check_scope(envelope, sender, resource, operation)?;
        if let Some(store) = &mut self.store {
            store.record(replay_key, expires)?;
        } else {
            self.nonces
                .check_and_record(&replay_key, expires)
                .map_err(|_| PermissionError::Replay)?;
        }
        Ok(summary)
    }

    // Scope validation does not authorize dispatch or consume an invocation.
    pub(crate) fn check_scope(
        &self,
        envelope: &Envelope,
        sender: &str,
        resource: &str,
        operation: &str,
    ) -> Result<(PermissionSummary, [u8; 32], u64), PermissionError> {
        if let Some(store) = &self.store {
            store.check()?;
        }
        if envelope.version != Envelope::CURRENT_VERSION {
            return Err(PermissionError::Version);
        }
        if !matches!(
            envelope.msg_type,
            MessageType::Invoke | MessageType::TaskCreate
        ) {
            return Err(PermissionError::MessageType);
        }
        valid_did(sender)?;
        valid_did(resource)?;
        let requested = valid_operation(operation)?;
        let chain = crate::envelope_ucan::decode_proof(envelope)?;
        let granted = validate_chain(
            &chain,
            &self.roots,
            Some(&self.receiver),
            Some(resource),
            None,
        )
        .map_err(|e| PermissionError::Proof(EnvelopeUcanError::ChainValidation(e)))?;
        // validate_chain guarantees a nonempty chain.
        let leaf = chain[chain.len() - 1].token();
        if leaf.iss != sender {
            return Err(PermissionError::Sender);
        }
        if !requested.is_subset_of(&granted) {
            return Err(PermissionError::Operation);
        }
        let delegations = chain.len().saturating_sub(2);
        if delegations > self.max_delegations {
            return Err(PermissionError::Delegation);
        }
        let now = now();
        for pair in chain.windows(2) {
            if pair[1].token().exp > pair[0].token().exp {
                return Err(PermissionError::Grant(
                    "a child must not outlive its parent",
                ));
            }
        }
        for signed in &chain {
            let token = signed.token();
            valid_operation(&token.cmd)?;
            if !token.pol.is_empty() || !token.prf.is_empty() {
                return Err(PermissionError::Grant(
                    "unsupported policy or embedded proof fields",
                ));
            }
            // Protected operations use exact expiry; the legacy validator's
            // five-minute tolerance never extends a protected permission.
            if now >= signed.token().exp {
                return Err(PermissionError::Expired);
            }
            if self
                .revoked
                .contains(&<[u8; 32]>::from(Sha256::digest(signed.to_bytes())))
            {
                return Err(PermissionError::Revoked);
            }
        }
        // A scoped invocation is single-use per leaf issuer across all operations.
        // Enforce a finite retention horizon matching NonceTracker's upper bound.
        if leaf.nonce.len() < 16
            || leaf.nonce.len() > 64
            || leaf.exp > now.saturating_add(365 * 24 * 3600)
        {
            return Err(PermissionError::Grant(
                "use a 16–64 byte nonce and an expiry within one year",
            ));
        }
        let replay_key = Sha256::digest([leaf.iss.as_bytes(), &[0], &leaf.nonce].concat());
        Ok((
            PermissionSummary {
                authority: chain[0].token().iss.clone(),
                initial_recipient: chain[0].token().aud.clone(),
                caller: sender.into(),
                receiver: self.receiver.clone(),
                resource: resource.into(),
                operation: operation.into(),
                granted_command: granted.command().into(),
                expires_at: leaf.exp,
                delegations_used: delegations,
                receiver_delegation_limit: self.max_delegations,
            },
            replay_key.into(),
            leaf.exp,
        ))
    }
}

fn valid_did(did: &str) -> Result<(), PermissionError> {
    if did.len() > 128 {
        return Err(PermissionError::Grant("DID is too long"));
    }
    SigningIdentity::verifying_key_from_did(did)
        .map(|_| ())
        .map_err(|_| PermissionError::Grant("expected an Ed25519 did:key"))
}
fn valid_operation(command: &str) -> Result<Capability, PermissionError> {
    if command.len() > 1024
        || !command.starts_with('/')
        || command == "/"
        || command[1..].split('/').any(|segment| {
            segment.is_empty()
                || segment == "."
                || segment == ".."
                || !segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        })
    {
        return Err(PermissionError::Grant(
            "use a narrow canonical operation path",
        ));
    }
    Capability::new(command)
        .map_err(|_| PermissionError::Grant("use a narrow canonical operation path"))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
