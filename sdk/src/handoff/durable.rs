use super::*;
use sha2::{Digest, Sha256};
use std::path::Path;
#[cfg(test)]
mod observations;
mod store;
const RETENTION: u64 = 24 * 3600;
const CAPACITY: usize = 128;
const RECOVERY_OPERATION: &str = "/tasks/handoff/recovery";
pub type Result<T> = std::result::Result<T, DurableError>;
#[derive(Debug, thiserror::Error)]
pub enum DurableError {
    #[error(transparent)]
    Handoff(#[from] HandoffError),
    #[error(transparent)]
    Permission(#[from] PermissionError),
    #[error("durable handoff storage: {0}")]
    Storage(String),
    #[error("invalid or unavailable task identity/transition")]
    Invalid,
    #[error("journal task capacity exhausted; no tombstone was forgotten")]
    Capacity,
}
impl From<std::io::Error> for DurableError {
    fn from(error: std::io::Error) -> Self {
        Self::Storage(error.to_string())
    }
}
fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskIdentity {
    pub caller: String,
    pub receiver: String,
    pub correlation_id: [u8; 16],
    pub request_digest: [u8; 32],
}
impl TaskIdentity {
    fn validate(&self) -> Result<()> {
        for did in [&self.caller, &self.receiver] {
            if did.len() > 128 || SigningIdentity::verifying_key_from_did(did).is_err() {
                return Err(DurableError::Invalid);
            }
        }
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DurableState {
    Prepared,
    SendAttempted,
    Admitting,
    Accepted,
    Running,
    CompletedResultRetained,
    Delivered,
    Unknown,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Role {
    Caller,
    Receiver,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    task: TaskIdentity,
    request: Vec<u8>,
    state: DurableState,
    retain_until: u64,
    result: Option<Vec<u8>>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    version: u8,
    role: Role,
    owner: String,
    binding: Option<[u64; 2]>,
    time_floor: u64,
    tasks: Vec<Entry>,
}
impl State {
    fn new(role: Role, owner: &str, binding: Option<[u64; 2]>) -> Result<Self> {
        if owner.len() > 128 || SigningIdentity::verifying_key_from_did(owner).is_err() {
            return Err(DurableError::Invalid);
        }
        Ok(Self {
            version: 1,
            role,
            owner: owner.into(),
            binding,
            time_floor: now()?,
            tasks: vec![],
        })
    }
    fn validate(&self) -> Result<()> {
        if self.tasks.len() > CAPACITY {
            return Err(DurableError::Capacity);
        }
        let mut keys = HashSet::new();
        for entry in &self.tasks {
            entry.task.validate()?;
            if !keys.insert((
                entry.task.caller.clone(),
                entry.task.receiver.clone(),
                entry.task.correlation_id,
            )) || entry.task.request_digest != digest(&entry.request)
                || entry.retain_until > self.time_floor.saturating_add(RETENTION)
                || (self.role == Role::Caller && entry.task.caller != self.owner)
                || (self.role == Role::Receiver && entry.task.receiver != self.owner)
            {
                return Err(DurableError::Invalid);
            }
            let (envelope, _) = request(&entry.task.receiver, &entry.request)?;
            if envelope.correlation_id != entry.task.correlation_id {
                return Err(DurableError::Invalid);
            }
            let completed = matches!(
                entry.state,
                DurableState::CompletedResultRetained | DurableState::Delivered
            );
            if completed != entry.result.is_some() {
                return Err(DurableError::Invalid);
            }
            if let Some(bytes) = &entry.result {
                result(&entry.task, bytes)?;
            }
            let valid = match self.role {
                Role::Caller => matches!(
                    entry.state,
                    DurableState::Prepared
                        | DurableState::SendAttempted
                        | DurableState::Accepted
                        | DurableState::Running
                        | DurableState::Unknown
                        | DurableState::CompletedResultRetained
                        | DurableState::Delivered
                ),
                Role::Receiver => matches!(
                    entry.state,
                    DurableState::Admitting
                        | DurableState::Accepted
                        | DurableState::Running
                        | DurableState::CompletedResultRetained
                        | DurableState::Delivered
                ),
            };
            if !valid {
                return Err(DurableError::Invalid);
            }
        }
        Ok(())
    }
}
fn request(receiver: &str, bytes: &[u8]) -> Result<(Envelope, Request)> {
    let envelope = decode(bytes, MessageType::TaskCreate)?;
    let request: Request =
        serde_json::from_slice(&envelope.payload).map_err(|_| DurableError::Invalid)?;
    if request.resource != receiver || request.operation != HANDOFF_OPERATION {
        return Err(DurableError::Invalid);
    }
    request.context.validate()?;
    let chain = crate::envelope_ucan::decode_proof(&envelope).map_err(PermissionError::from)?;
    if chain
        .last()
        .is_none_or(|leaf| request.expires_at > leaf.token().exp)
    {
        return Err(DurableError::Invalid);
    }
    Ok((envelope, request))
}
fn result(task: &TaskIdentity, bytes: &[u8]) -> Result<HandoffResult> {
    let envelope = decode(bytes, MessageType::TaskResult)?;
    if envelope.correlation_id != task.correlation_id || envelope.ucan_proof.is_some() {
        return Err(DurableError::Invalid);
    }
    let response: Response =
        serde_json::from_slice(&envelope.payload).map_err(|_| DurableError::Invalid)?;
    if response.receiver != task.receiver
        || response.resource != task.receiver
        || response.operation != HANDOFF_OPERATION
    {
        return Err(DurableError::Invalid);
    }
    if let HandoffResult::Completed { outcome } = &response.result {
        outcome.validate()?;
    }
    Ok(response.result)
}
fn index(store: &store::Store, task: &TaskIdentity) -> Result<usize> {
    store.check()?;
    store
        .state
        .tasks
        .iter()
        .position(|e| &e.task == task)
        .ok_or(DurableError::Invalid)
}
fn active(entry: &Entry) -> Result<()> {
    if now()? >= entry.retain_until {
        return Err(HandoffError::Expired.into());
    }
    Ok(())
}
fn update(
    store: &mut store::Store,
    i: usize,
    state: DurableState,
    result: Option<Vec<u8>>,
) -> Result<()> {
    let mut next = store.state.clone();
    next.tasks[i].state = state;
    next.tasks[i].result = result;
    store.commit(next)
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Recovery {
    Query {
        operation: String,
        task: TaskIdentity,
    },
    Receipt {
        operation: String,
        task: TaskIdentity,
        result_digest: [u8; 32],
    },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Status {
    operation: String,
    task: TaskIdentity,
    state: DurableState,
}
pub(crate) fn check_control_task(task: &TaskIdentity, bytes: &[u8]) -> Result<()> {
    let envelope = decode(bytes, MessageType::TaskStatus)?;
    let value: Status =
        serde_json::from_slice(&envelope.payload).map_err(|_| DurableError::Invalid)?;
    if value.task != *task {
        return Err(DurableError::Invalid);
    }
    Ok(())
}
fn control(task: &TaskIdentity, body: &impl Serialize) -> Result<Vec<u8>> {
    Envelope {
        version: Envelope::CURRENT_VERSION,
        msg_type: MessageType::TaskStatus,
        ucan_proof: None,
        correlation_id: task.correlation_id,
        timestamp: now()?,
        payload: encode_json(body)?,
    }
    .to_cbor()
    .map_err(|_| DurableError::Invalid)
}
fn status(task: &TaskIdentity, state: DurableState) -> Result<Vec<u8>> {
    control(
        task,
        &Status {
            operation: RECOVERY_OPERATION.into(),
            task: task.clone(),
            state,
        },
    )
}
pub struct DurableCaller {
    store: store::Store,
}
impl DurableCaller {
    pub(crate) fn owner(&self) -> Result<&str> {
        self.store.check()?;
        Ok(&self.store.state.owner)
    }
    pub fn create(caller: &str, path: impl AsRef<Path>) -> Result<Self> {
        Ok(Self {
            store: store::Store::create(path.as_ref(), State::new(Role::Caller, caller, None)?)?,
        })
    }
    pub fn open(caller: &str, path: impl AsRef<Path>) -> Result<Self> {
        Ok(Self {
            store: store::Store::open(path.as_ref(), State::new(Role::Caller, caller, None)?)?,
        })
    }
    pub fn prepare(&mut self, prepared: &PreparedHandoff) -> Result<TaskIdentity> {
        self.store.check()?;
        if prepared.state != HandoffState::Pending {
            return Err(DurableError::Invalid);
        }
        let bytes = prepared.envelope_bytes()?;
        let (envelope, body) = request(&prepared.receiver, &bytes)?;
        if now()? >= body.expires_at {
            return Err(HandoffError::Expired.into());
        }
        let chain = crate::envelope_ucan::decode_proof(&envelope).map_err(PermissionError::from)?;
        if chain
            .last()
            .is_none_or(|leaf| leaf.token().iss != self.store.state.owner)
        {
            return Err(DurableError::Invalid);
        }
        let task = TaskIdentity {
            caller: self.store.state.owner.clone(),
            receiver: prepared.receiver.clone(),
            correlation_id: envelope.correlation_id,
            request_digest: digest(&bytes),
        };
        if self.store.state.tasks.len() >= CAPACITY {
            return Err(DurableError::Capacity);
        }
        if self.store.state.tasks.iter().any(|e| {
            e.task.correlation_id == task.correlation_id && e.task.receiver == task.receiver
        }) {
            return Err(DurableError::Invalid);
        }
        let mut next = self.store.state.clone();
        next.tasks.push(Entry {
            task: task.clone(),
            request: bytes,
            state: DurableState::Prepared,
            retain_until: now()?.saturating_add(RETENTION),
            result: None,
        });
        self.store.commit(next)?;
        Ok(task)
    }
    pub fn take_first_send(&mut self, task: &TaskIdentity) -> Result<Vec<u8>> {
        let i = index(&self.store, task)?;
        let entry = &self.store.state.tasks[i];
        active(entry)?;
        if entry.state != DurableState::Prepared {
            return Err(DurableError::Invalid);
        }
        let (_, body) = request(&task.receiver, &entry.request)?;
        if now()? >= body.expires_at {
            return Err(HandoffError::Expired.into());
        }
        let bytes = entry.request.clone();
        update(&mut self.store, i, DurableState::SendAttempted, None)?;
        if now()? >= body.expires_at {
            return Err(HandoffError::Expired.into());
        }
        Ok(bytes)
    }
    pub fn tasks(&self) -> Result<Vec<TaskIdentity>> {
        self.store.check()?;
        Ok(self
            .store
            .state
            .tasks
            .iter()
            .map(|e| e.task.clone())
            .collect())
    }
    pub fn state(&self, task: &TaskIdentity) -> Result<DurableState> {
        Ok(self.store.state.tasks[index(&self.store, task)?].state)
    }
    pub fn recovery_query(&self, task: &TaskIdentity) -> Result<Vec<u8>> {
        active(&self.store.state.tasks[index(&self.store, task)?])?;
        control(
            task,
            &Recovery::Query {
                operation: RECOVERY_OPERATION.into(),
                task: task.clone(),
            },
        )
    }
    pub fn accept_result(
        &mut self,
        sender: &str,
        task: &TaskIdentity,
        bytes: &[u8],
    ) -> Result<HandoffResult> {
        let i = index(&self.store, task)?;
        let entry = &self.store.state.tasks[i];
        active(entry)?;
        if sender != task.receiver || entry.state == DurableState::Prepared {
            return Err(DurableError::Invalid);
        }
        let value = result(task, bytes)?;
        if let Some(previous) = &entry.result {
            if previous != bytes {
                return Err(DurableError::Invalid);
            }
            return Ok(value);
        }
        update(
            &mut self.store,
            i,
            DurableState::CompletedResultRetained,
            Some(bytes.to_vec()),
        )?;
        Ok(value)
    }
    pub fn accept_status(&mut self, sender: &str, bytes: &[u8]) -> Result<DurableState> {
        let env = decode(bytes, MessageType::TaskStatus)?;
        let value: Status =
            serde_json::from_slice(&env.payload).map_err(|_| DurableError::Invalid)?;
        if value.operation != RECOVERY_OPERATION
            || env.ucan_proof.is_some()
            || env.correlation_id != value.task.correlation_id
            || sender != value.task.receiver
        {
            return Err(DurableError::Invalid);
        }
        let i = index(&self.store, &value.task)?;
        let entry = &self.store.state.tasks[i];
        active(entry)?;
        if entry.result.is_some()
            || entry.state == DurableState::Prepared
            || !matches!(
                value.state,
                DurableState::Accepted
                    | DurableState::Running
                    | DurableState::Unknown
                    | DurableState::Delivered
            )
        {
            return Err(DurableError::Invalid);
        }
        if value.state == DurableState::Delivered {
            return Err(DurableError::Invalid);
        }
        update(&mut self.store, i, value.state, None)?;
        Ok(value.state)
    }
    pub fn retained_result(&self, task: &TaskIdentity) -> Result<Option<HandoffResult>> {
        let entry = &self.store.state.tasks[index(&self.store, task)?];
        active(entry)?;
        entry
            .result
            .as_ref()
            .map(|bytes| result(task, bytes))
            .transpose()
    }
    pub fn delivery_receipt(&self, task: &TaskIdentity) -> Result<Vec<u8>> {
        let entry = &self.store.state.tasks[index(&self.store, task)?];
        active(entry)?;
        let bytes = entry.result.as_ref().ok_or(DurableError::Invalid)?;
        control(
            task,
            &Recovery::Receipt {
                operation: RECOVERY_OPERATION.into(),
                task: task.clone(),
                result_digest: digest(bytes),
            },
        )
    }
    pub fn accept_delivery(&mut self, sender: &str, bytes: &[u8]) -> Result<()> {
        let env = decode(bytes, MessageType::TaskStatus)?;
        let value: Status =
            serde_json::from_slice(&env.payload).map_err(|_| DurableError::Invalid)?;
        if value.operation != RECOVERY_OPERATION
            || value.state != DurableState::Delivered
            || sender != value.task.receiver
            || env.correlation_id != value.task.correlation_id
            || env.ucan_proof.is_some()
        {
            return Err(DurableError::Invalid);
        }
        let i = index(&self.store, &value.task)?;
        active(&self.store.state.tasks[i])?;
        let result = self.store.state.tasks[i]
            .result
            .clone()
            .ok_or(DurableError::Invalid)?;
        update(&mut self.store, i, DurableState::Delivered, Some(result))
    }
}
pub struct Admission {
    task: TaskIdentity,
    epoch: [u8; 16],
}
pub struct Execution {
    task: TaskIdentity,
    context: HandoffContext,
    epoch: [u8; 16],
}
impl Execution {
    pub fn task(&self) -> &TaskIdentity {
        &self.task
    }
    pub fn context(&self) -> &HandoffContext {
        &self.context
    }
}
pub struct DurableReceiver {
    store: store::Store,
    epoch: [u8; 16],
    admissions: HashSet<TaskIdentity>,
    executions: HashSet<TaskIdentity>,
}
impl DurableReceiver {
    pub fn create(policy: &PermissionPolicy, path: impl AsRef<Path>) -> Result<Self> {
        Self::construct(policy, path.as_ref(), true)
    }
    pub fn open(policy: &PermissionPolicy, path: impl AsRef<Path>) -> Result<Self> {
        Self::construct(policy, path.as_ref(), false)
    }
    fn construct(policy: &PermissionPolicy, path: &Path, create: bool) -> Result<Self> {
        let state = State::new(
            Role::Receiver,
            policy.receiver(),
            Some(policy.persistent_binding()?),
        )?;
        Ok(Self {
            store: if create {
                store::Store::create(path, state)?
            } else {
                store::Store::open(path, state)?
            },
            epoch: uuid::Uuid::new_v4().into_bytes(),
            admissions: HashSet::new(),
            executions: HashSet::new(),
        })
    }
    fn policy(&self, policy: &PermissionPolicy) -> Result<()> {
        self.store.check()?;
        if policy.receiver() != self.store.state.owner
            || Some(policy.persistent_binding()?) != self.store.state.binding
        {
            return Err(DurableError::Invalid);
        }
        Ok(())
    }
    pub fn reserve(
        &mut self,
        policy: &PermissionPolicy,
        sender: &str,
        bytes: &[u8],
    ) -> Result<Admission> {
        self.policy(policy)?;
        let (env, body) = request(&self.store.state.owner, bytes)?;
        let current = now()?;
        if body.expires_at <= current || body.expires_at > current.saturating_add(300) {
            return Err(HandoffError::Expired.into());
        }
        policy.check_scope(&env, sender, &self.store.state.owner, HANDOFF_OPERATION)?;
        let task = TaskIdentity {
            caller: sender.into(),
            receiver: self.store.state.owner.clone(),
            correlation_id: env.correlation_id,
            request_digest: digest(bytes),
        };
        if self
            .store
            .state
            .tasks
            .iter()
            .any(|e| e.task.caller == sender && e.task.correlation_id == env.correlation_id)
        {
            return Err(DurableError::Invalid);
        }
        if self.store.state.tasks.len() >= CAPACITY {
            return Err(DurableError::Capacity);
        }
        let mut next = self.store.state.clone();
        next.tasks.push(Entry {
            task: task.clone(),
            request: bytes.to_vec(),
            state: DurableState::Admitting,
            retain_until: current.saturating_add(RETENTION),
            result: None,
        });
        self.store.commit(next)?;
        self.admissions.insert(task.clone());
        Ok(Admission {
            task,
            epoch: self.epoch,
        })
    }
    pub fn admit(
        &mut self,
        policy: &mut PermissionPolicy,
        ticket: Admission,
    ) -> Result<TaskIdentity> {
        self.policy(policy)?;
        if ticket.epoch != self.epoch || !self.admissions.remove(&ticket.task) {
            return Err(DurableError::Invalid);
        }
        let i = index(&self.store, &ticket.task)?;
        if self.store.state.tasks[i].state != DurableState::Admitting {
            return Err(DurableError::Invalid);
        }
        let (env, body) = request(&ticket.task.receiver, &self.store.state.tasks[i].request)?;
        if now()? >= body.expires_at {
            return Err(HandoffError::Expired.into());
        }
        policy.authorize(
            &env,
            &ticket.task.caller,
            &ticket.task.receiver,
            HANDOFF_OPERATION,
        )?;
        update(&mut self.store, i, DurableState::Accepted, None)?;
        Ok(ticket.task)
    }
    pub fn start_execution(
        &mut self,
        policy: &PermissionPolicy,
        task: &TaskIdentity,
    ) -> Result<Execution> {
        self.policy(policy)?;
        let i = index(&self.store, task)?;
        let entry = &self.store.state.tasks[i];
        active(entry)?;
        if entry.state != DurableState::Accepted {
            return Err(DurableError::Invalid);
        }
        let (env, body) = request(&task.receiver, &entry.request)?;
        if now()? >= body.expires_at {
            return Err(HandoffError::Expired.into());
        }
        policy.check_scope(&env, &task.caller, &task.receiver, HANDOFF_OPERATION)?;
        update(&mut self.store, i, DurableState::Running, None)?;
        if now()? >= body.expires_at {
            return Err(HandoffError::Expired.into());
        }
        self.executions.insert(task.clone());
        Ok(Execution {
            task: task.clone(),
            context: body.context,
            epoch: self.epoch,
        })
    }
    pub fn complete(
        &mut self,
        execution: Execution,
        outcome: std::result::Result<HandoffOutcome, HandoffFailure>,
    ) -> Result<Vec<u8>> {
        if execution.epoch != self.epoch {
            return Err(DurableError::Invalid);
        }
        let i = index(&self.store, &execution.task)?;
        if self.store.state.tasks[i].state != DurableState::Running {
            return Err(DurableError::Invalid);
        }
        self.executions.remove(&execution.task);
        active(&self.store.state.tasks[i])?;
        let result = match outcome {
            Ok(outcome) if outcome.validate().is_ok() => HandoffResult::Completed { outcome },
            Ok(_) => HandoffResult::Failed {
                code: HandoffFailure::InvalidOutput,
            },
            Err(code) => HandoffResult::Failed { code },
        };
        let bytes = Envelope {
            version: Envelope::CURRENT_VERSION,
            msg_type: MessageType::TaskResult,
            ucan_proof: None,
            correlation_id: execution.task.correlation_id,
            timestamp: now()?,
            payload: encode_json(&Response {
                receiver: execution.task.receiver.clone(),
                resource: execution.task.receiver.clone(),
                operation: HANDOFF_OPERATION.into(),
                result,
            })?,
        }
        .to_cbor()
        .map_err(|_| DurableError::Invalid)?;
        update(
            &mut self.store,
            i,
            DurableState::CompletedResultRetained,
            Some(bytes.clone()),
        )?;
        Ok(bytes)
    }
    pub fn tasks(&self) -> Result<Vec<TaskIdentity>> {
        self.store.check()?;
        Ok(self
            .store
            .state
            .tasks
            .iter()
            .map(|e| e.task.clone())
            .collect())
    }
    pub fn state(&self, task: &TaskIdentity) -> Result<DurableState> {
        let entry = &self.store.state.tasks[index(&self.store, task)?];
        active(entry)?;
        Ok(match entry.state {
            DurableState::Admitting => DurableState::Unknown,
            DurableState::Running if !self.executions.contains(task) => DurableState::Unknown,
            state => state,
        })
    }
    pub fn recover(&mut self, sender: &str, bytes: &[u8]) -> Result<Vec<u8>> {
        self.store.check()?;
        let env = decode(bytes, MessageType::TaskStatus)?;
        if env.ucan_proof.is_some() {
            return Err(DurableError::Invalid);
        }
        let recovery: Recovery =
            serde_json::from_slice(&env.payload).map_err(|_| DurableError::Invalid)?;
        let (task, operation) = match &recovery {
            Recovery::Query { task, operation }
            | Recovery::Receipt {
                task, operation, ..
            } => (task, operation),
        };
        task.validate()?;
        if operation != RECOVERY_OPERATION
            || sender != task.caller
            || task.receiver != self.store.state.owner
            || env.correlation_id != task.correlation_id
        {
            return Err(DurableError::Invalid);
        }
        let Some(i) = self.store.state.tasks.iter().position(|e| e.task == *task) else {
            return status(task, DurableState::Unknown);
        };
        let entry = &self.store.state.tasks[i];
        if now()? >= entry.retain_until {
            return status(task, DurableState::Unknown);
        }
        match recovery {
            Recovery::Query { .. } => {
                if let Some(bytes) = &entry.result {
                    Ok(bytes.clone())
                } else {
                    status(task, self.state(task)?)
                }
            }
            Recovery::Receipt { result_digest, .. } => {
                let result = entry.result.clone().ok_or(DurableError::Invalid)?;
                if digest(&result) != result_digest {
                    return Err(DurableError::Invalid);
                }
                if entry.state != DurableState::Delivered {
                    update(&mut self.store, i, DurableState::Delivered, Some(result))?;
                }
                status(task, DurableState::Delivered)
            }
        }
    }
}
#[cfg(all(test, unix))]
mod tests;
