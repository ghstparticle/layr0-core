use crate::permissions::{GrantSpec, PermissionError, PermissionPolicy};
use layr0_core::{
    auth::{validate_chain, Capability, SignedUcan},
    identity::SigningIdentity,
    message::envelope::{Envelope, MessageType},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    io::Cursor,
    time::{SystemTime, UNIX_EPOCH},
};

pub const HANDOFF_OPERATION: &str = "/tasks/handoff";
const MAX_PAYLOAD: usize = 16_384;
const MAX_FIELD: usize = 2_048;
const MAX_ITEMS: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum HandoffError {
    #[error("invalid handoff: {0}")]
    Invalid(&'static str),
    #[error("handoff deadline passed; remote execution may already have occurred")]
    Expired,
    #[error("handoff is no longer awaiting a result")]
    Terminal,
    #[error("handoff permission denied: {0}")]
    Permission(#[from] PermissionError),
}
type Result<T> = std::result::Result<T, HandoffError>;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HandoffContext {
    pub objective: String,
    pub progress: Vec<String>,
    pub next_steps: Vec<String>,
}
impl HandoffContext {
    fn validate(&self) -> Result<()> {
        field(&self.objective)?;
        items(&self.progress)?;
        items(&self.next_steps)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HandoffOutcome {
    pub summary: String,
    pub next_steps: Vec<String>,
}
impl HandoffOutcome {
    fn validate(&self) -> Result<()> {
        field(&self.summary)?;
        items(&self.next_steps)?;
        if serde_json::to_vec(self)
            .map_err(|_| HandoffError::Invalid("output encoding"))?
            .len()
            > MAX_PAYLOAD - 1024
        {
            return Err(HandoffError::Invalid("output payload limit"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HandoffFailure {
    WorkerFailed,
    InvalidOutput,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum HandoffResult {
    Completed { outcome: HandoffOutcome },
    Failed { code: HandoffFailure },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandoffState {
    Pending,
    Completed,
    Failed,
    Abandoned,
    TimedOut,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    resource: String,
    operation: String,
    expires_at: u64,
    context: HandoffContext,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    receiver: String,
    resource: String,
    operation: String,
    result: HandoffResult,
}

pub struct PreparedHandoff {
    envelope: Envelope,
    receiver: String,
    expires_at: u64,
    state: HandoffState,
}
impl PreparedHandoff {
    pub fn new(
        caller: &SigningIdentity,
        receiver: &str,
        authority: &str,
        grant: &SignedUcan,
        context: HandoffContext,
        expires_at: u64,
    ) -> Result<Self> {
        let now = now()?;
        context.validate()?;
        if expires_at <= now || expires_at > now.saturating_add(300) {
            return Err(HandoffError::Invalid(
                "choose a future deadline within five minutes",
            ));
        }
        let capability = validate_chain(
            std::slice::from_ref(grant),
            &HashSet::from([authority.to_string()]),
            Some(&caller.to_did_key()),
            Some(receiver),
            None,
        )
        .map_err(|_| HandoffError::Invalid("authority grant does not bind this caller/resource"))?;
        if expires_at > grant.token().exp
            || !Capability::new(HANDOFF_OPERATION)
                .map_err(|_| HandoffError::Invalid("operation"))?
                .is_subset_of(&capability)
        {
            return Err(HandoffError::Invalid(
                "grant does not cover operation and deadline",
            ));
        }
        let leaf = GrantSpec {
            recipient: receiver,
            resource: receiver,
            operation: HANDOFF_OPERATION,
            expires_at,
        }
        .issue(caller)?;
        let mut proof = Vec::new();
        ciborium::into_writer(&vec![grant.to_bytes(), leaf.to_bytes()], &mut proof)
            .map_err(|_| HandoffError::Invalid("proof encoding"))?;
        let payload = encode_json(&Request {
            resource: receiver.into(),
            operation: HANDOFF_OPERATION.into(),
            expires_at,
            context,
        })?;
        Ok(Self {
            envelope: Envelope {
                version: Envelope::CURRENT_VERSION,
                msg_type: MessageType::TaskCreate,
                ucan_proof: Some(proof),
                correlation_id: uuid::Uuid::new_v4().into_bytes(),
                timestamp: now,
                payload,
            },
            receiver: receiver.into(),
            expires_at,
            state: HandoffState::Pending,
        })
    }
    pub fn envelope_bytes(&self) -> Result<Vec<u8>> {
        let bytes = self
            .envelope
            .to_cbor()
            .map_err(|_| HandoffError::Invalid("envelope encoding"))?;
        if bytes.len() > 65_536 {
            return Err(HandoffError::Invalid("outbound envelope limit"));
        }
        Ok(bytes)
    }
    pub fn correlation_id(&self) -> [u8; 16] {
        self.envelope.correlation_id
    }
    pub fn state(&self) -> HandoffState {
        self.state
    }
    pub fn abandon(&mut self) -> Result<()> {
        if self.state != HandoffState::Pending {
            return Err(HandoffError::Terminal);
        }
        self.state = HandoffState::Abandoned;
        Ok(())
    }
    pub fn check_deadline(&mut self) -> Result<()> {
        if self.state != HandoffState::Pending {
            return Err(HandoffError::Terminal);
        }
        if now()? >= self.expires_at {
            self.state = HandoffState::TimedOut;
            return Err(HandoffError::Expired);
        }
        Ok(())
    }
    pub fn accept_response(
        &mut self,
        authenticated_sender: &str,
        plaintext: &[u8],
    ) -> Result<HandoffResult> {
        self.check_deadline()?;
        if authenticated_sender != self.receiver {
            return Err(HandoffError::Invalid("unexpected authenticated receiver"));
        }
        let envelope = decode(plaintext, MessageType::TaskResult)?;
        if envelope.correlation_id != self.envelope.correlation_id || envelope.ucan_proof.is_some()
        {
            return Err(HandoffError::Invalid("unmatched result envelope"));
        }
        let response: Response = serde_json::from_slice(&envelope.payload)
            .map_err(|_| HandoffError::Invalid("result schema"))?;
        if response.receiver != self.receiver
            || response.resource != self.receiver
            || response.operation != HANDOFF_OPERATION
        {
            return Err(HandoffError::Invalid("unmatched result route"));
        }
        let state = match &response.result {
            HandoffResult::Completed { outcome } => {
                outcome.validate()?;
                HandoffState::Completed
            }
            HandoffResult::Failed { .. } => HandoffState::Failed,
        };
        self.check_deadline()?;
        self.state = state;
        Ok(response.result)
    }
}

pub struct HandoffReceiver {
    receiver: String,
}
impl HandoffReceiver {
    pub fn new(receiver: &str) -> Result<Self> {
        SigningIdentity::verifying_key_from_did(receiver)
            .map_err(|_| HandoffError::Invalid("receiver DID"))?;
        Ok(Self {
            receiver: receiver.into(),
        })
    }
    pub fn receive<F>(
        &self,
        policy: &mut PermissionPolicy,
        authenticated_sender: &str,
        plaintext: &[u8],
        work: F,
    ) -> Result<Vec<u8>>
    where
        F: FnOnce(HandoffContext) -> std::result::Result<HandoffOutcome, HandoffFailure>,
    {
        if policy.receiver() != self.receiver {
            return Err(HandoffError::Invalid("policy belongs to another receiver"));
        }
        let envelope = decode(plaintext, MessageType::TaskCreate)?;
        let request: Request = serde_json::from_slice(&envelope.payload)
            .map_err(|_| HandoffError::Invalid("request schema"))?;
        if request.resource != self.receiver || request.operation != HANDOFF_OPERATION {
            return Err(HandoffError::Invalid(
                "only this receiver's handoff route exists",
            ));
        }
        request.context.validate()?;
        let current = now()?;
        if request.expires_at <= current || request.expires_at > current.saturating_add(300) {
            return Err(HandoffError::Expired);
        }
        let chain = crate::envelope_ucan::decode_proof(&envelope).map_err(PermissionError::from)?;
        if chain
            .last()
            .is_none_or(|leaf| request.expires_at > leaf.token().exp)
        {
            return Err(HandoffError::Invalid("deadline exceeds signed permission"));
        }
        policy.authorize(
            &envelope,
            authenticated_sender,
            &self.receiver,
            HANDOFF_OPERATION,
        )?;
        if now()? >= request.expires_at {
            return Err(HandoffError::Expired);
        }
        let result = match work(request.context) {
            Ok(outcome) if outcome.validate().is_ok() => HandoffResult::Completed { outcome },
            Ok(_) => HandoffResult::Failed {
                code: HandoffFailure::InvalidOutput,
            },
            Err(code) => HandoffResult::Failed { code },
        };
        Envelope {
            version: Envelope::CURRENT_VERSION,
            msg_type: MessageType::TaskResult,
            ucan_proof: None,
            correlation_id: envelope.correlation_id,
            timestamp: now()?,
            payload: encode_json(&Response {
                receiver: self.receiver.clone(),
                resource: self.receiver.clone(),
                operation: HANDOFF_OPERATION.into(),
                result,
            })?,
        }
        .to_cbor()
        .map_err(|_| HandoffError::Invalid("response encoding"))
    }
}
fn decode(bytes: &[u8], kind: MessageType) -> Result<Envelope> {
    if bytes.len() > 65_536 {
        return Err(HandoffError::Invalid("envelope limit"));
    }
    let mut cursor = Cursor::new(bytes);
    let envelope: Envelope =
        ciborium::from_reader(&mut cursor).map_err(|_| HandoffError::Invalid("CBOR envelope"))?;
    if cursor.position() as usize != bytes.len()
        || envelope.version != Envelope::CURRENT_VERSION
        || envelope.msg_type != kind
        || envelope.payload.len() > MAX_PAYLOAD
    {
        return Err(HandoffError::Invalid(
            "envelope version, type, trailing data or payload limit",
        ));
    }
    Ok(envelope)
}
fn encode_json<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(|_| HandoffError::Invalid("JSON encoding"))?;
    if bytes.len() > MAX_PAYLOAD {
        return Err(HandoffError::Invalid("payload limit"));
    }
    Ok(bytes)
}
fn field(value: &str) -> Result<()> {
    if value.trim().is_empty() || value.len() > MAX_FIELD {
        return Err(HandoffError::Invalid("empty or oversized state field"));
    }
    Ok(())
}
fn items(values: &[String]) -> Result<()> {
    if values.len() > MAX_ITEMS {
        return Err(HandoffError::Invalid("too many state entries"));
    }
    for value in values {
        field(value)?;
    }
    Ok(())
}
fn now() -> Result<u64> {
    let wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|x| x.as_secs())
        .map_err(|_| HandoffError::Invalid("clock before epoch"))?;
    #[cfg(test)]
    let wall = wall + test_clock::offset();
    Ok(wall)
}

/// Moves `now()` forward for the calling test thread, so a test can pass a
/// deadline without sleeping or racing the scheduler.
#[cfg(test)]
mod test_clock {
    use std::cell::Cell;
    thread_local!(static OFFSET: Cell<u64> = const { Cell::new(0) });

    pub(super) fn offset() -> u64 {
        OFFSET.get()
    }

    /// Restores the real clock on drop: with one test thread, tests share it.
    #[must_use]
    pub(super) struct Advanced(());
    impl Drop for Advanced {
        fn drop(&mut self) {
            OFFSET.set(0);
        }
    }
    pub(super) fn advance(seconds: u64) -> Advanced {
        OFFSET.set(seconds);
        Advanced(())
    }
}

pub mod controller;
pub mod durable;
