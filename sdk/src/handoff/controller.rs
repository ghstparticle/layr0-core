use super::{
    durable::{DurableCaller, DurableState, TaskIdentity},
    HandoffContext, HandoffResult, PreparedHandoff, HANDOFF_OPERATION,
};
use layr0_core::{
    auth::{validate_chain, Capability, SignedUcan},
    identity::SigningIdentity,
};
use std::collections::{HashMap, HashSet};

pub const NATIVE_API_VERSION: u32 = 1;
const LIMIT: usize = 128;

#[derive(Debug, thiserror::Error)]
pub enum ControllerError {
    #[error("controller request unavailable or denied")]
    Denied,
    #[error("controller capacity exhausted")]
    Capacity,
    #[error("durable controller operation failed")]
    Durable,
}

type Result<T> = std::result::Result<T, ControllerError>;

#[derive(Clone)]
pub struct OwnerSession([u8; 16]);
#[derive(Clone)]
pub struct RouteHandle([u8; 16]);
#[derive(Clone)]
pub struct ReviewHandle([u8; 16]);
#[derive(Clone)]
pub struct TaskHandle([u8; 16]);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteSummary {
    pub caller: String,
    pub receiver: String,
    pub resource: String,
    pub operation: String,
    pub expires_at: u64,
    pub consent_generation: u64,
    pub grant_fingerprint: String,
}

struct Route {
    session: [u8; 16],
    authority: String,
    grant: SignedUcan,
    summary: RouteSummary,
    enabled: bool,
}
struct Review {
    route: [u8; 16],
    session: [u8; 16],
    context: HandoffContext,
    deadline: u64,
    generation: u64,
}
struct Task {
    session: [u8; 16],
    identity: TaskIdentity,
    route: Option<[u8; 16]>,
}

pub struct HandoffController<'a> {
    signer: &'a SigningIdentity,
    caller: DurableCaller,
    sessions: HashSet<[u8; 16]>,
    routes: HashMap<[u8; 16], Route>,
    reviews: HashMap<[u8; 16], Review>,
    tasks: HashMap<[u8; 16], Task>,
}

impl<'a> HandoffController<'a> {
    pub fn new(signer: &'a SigningIdentity, caller: DurableCaller) -> Result<Self> {
        if caller.owner()? != signer.to_did_key() {
            return Err(ControllerError::Denied);
        }
        Ok(Self {
            signer,
            caller,
            sessions: HashSet::new(),
            routes: HashMap::new(),
            reviews: HashMap::new(),
            tasks: HashMap::new(),
        })
    }

    pub fn attach_authenticated_owner(&mut self) -> Result<OwnerSession> {
        if self.sessions.len() >= LIMIT {
            return Err(ControllerError::Capacity);
        }
        let id = uuid::Uuid::new_v4().into_bytes();
        self.sessions.insert(id);
        Ok(OwnerSession(id))
    }

    fn session(&self, session: &OwnerSession) -> Result<()> {
        if self.sessions.contains(&session.0) {
            Ok(())
        } else {
            Err(ControllerError::Denied)
        }
    }

    pub fn close_session(&mut self, session: &OwnerSession) -> Result<()> {
        self.session(session)?;
        self.sessions.remove(&session.0);
        self.routes.retain(|_, route| route.session != session.0);
        self.reviews.retain(|_, review| review.session != session.0);
        self.tasks.retain(|_, task| task.session != session.0);
        Ok(())
    }

    pub fn select_existing_grant(
        &mut self,
        session: &OwnerSession,
        authority: &str,
        receiver: &str,
        grant: SignedUcan,
        consent_generation: u64,
    ) -> Result<(RouteHandle, RouteSummary)> {
        self.session(session)?;
        if self.routes.len() >= LIMIT {
            return Err(ControllerError::Capacity);
        }
        let caller = self.signer.to_did_key();
        let token = grant.token();
        let capability = validate_chain(
            std::slice::from_ref(&grant),
            &HashSet::from([authority.to_string()]),
            Some(&caller),
            Some(receiver),
            None,
        )
        .map_err(|_| ControllerError::Denied)?;
        let operation = Capability::new(HANDOFF_OPERATION).map_err(|_| ControllerError::Denied)?;
        if !operation.is_subset_of(&capability)
            || token.exp <= super::now().map_err(|_| ControllerError::Denied)?
            || !token.pol.is_empty()
            || !token.prf.is_empty()
            || consent_generation == 0
        {
            return Err(ControllerError::Denied);
        }
        let summary = RouteSummary {
            caller,
            receiver: receiver.into(),
            resource: receiver.into(),
            operation: HANDOFF_OPERATION.into(),
            expires_at: token.exp,
            consent_generation,
            grant_fingerprint: {
                use sha2::Digest;
                hex::encode(sha2::Sha256::digest(grant.to_bytes()))
            },
        };
        let id = uuid::Uuid::new_v4().into_bytes();
        self.routes.insert(
            id,
            Route {
                session: session.0,
                authority: authority.into(),
                grant,
                summary: summary.clone(),
                enabled: true,
            },
        );
        Ok((RouteHandle(id), summary))
    }

    fn route(&self, session: &OwnerSession, handle: &RouteHandle) -> Result<&Route> {
        self.session(session)?;
        let route = self.routes.get(&handle.0).ok_or(ControllerError::Denied)?;
        if route.session != session.0
            || !route.enabled
            || route.summary.expires_at <= super::now().map_err(|_| ControllerError::Denied)?
        {
            return Err(ControllerError::Denied);
        }
        Ok(route)
    }

    pub fn review(
        &mut self,
        session: &OwnerSession,
        route: &RouteHandle,
        context: HandoffContext,
        deadline: u64,
    ) -> Result<(ReviewHandle, RouteSummary)> {
        let selected = self.route(session, route)?;
        context.validate().map_err(|_| ControllerError::Denied)?;
        let now = super::now().map_err(|_| ControllerError::Denied)?;
        if deadline <= now
            || deadline > now.saturating_add(300)
            || deadline > selected.summary.expires_at
        {
            return Err(ControllerError::Denied);
        }
        let summary = selected.summary.clone();
        if self.reviews.len() >= LIMIT {
            return Err(ControllerError::Capacity);
        }
        let id = uuid::Uuid::new_v4().into_bytes();
        self.reviews.insert(
            id,
            Review {
                route: route.0,
                session: session.0,
                context,
                deadline,
                generation: summary.consent_generation,
            },
        );
        Ok((ReviewHandle(id), summary))
    }

    pub fn approve(&mut self, session: &OwnerSession, review: &ReviewHandle) -> Result<TaskHandle> {
        self.session(session)?;
        if self
            .reviews
            .get(&review.0)
            .ok_or(ControllerError::Denied)?
            .session
            != session.0
        {
            return Err(ControllerError::Denied);
        }
        if self.tasks.len() >= LIMIT {
            return Err(ControllerError::Capacity);
        }
        let review = self
            .reviews
            .remove(&review.0)
            .ok_or(ControllerError::Denied)?;
        let route = self.route(session, &RouteHandle(review.route))?;
        if route.summary.consent_generation != review.generation {
            return Err(ControllerError::Denied);
        }
        let prepared = PreparedHandoff::new(
            self.signer,
            &route.summary.receiver,
            &route.authority,
            &route.grant,
            review.context,
            review.deadline,
        )
        .map_err(|_| ControllerError::Denied)?;
        let identity = self.caller.prepare(&prepared)?;
        let id = uuid::Uuid::new_v4().into_bytes();
        self.tasks.insert(
            id,
            Task {
                session: session.0,
                identity,
                route: Some(review.route),
            },
        );
        Ok(TaskHandle(id))
    }

    pub fn disable_route(&mut self, session: &OwnerSession, handle: &RouteHandle) -> Result<()> {
        self.route(session, handle)?;
        self.routes
            .get_mut(&handle.0)
            .ok_or(ControllerError::Denied)?
            .enabled = false;
        self.reviews.retain(|_, review| review.route != handle.0);
        Ok(())
    }

    fn task(&self, session: &OwnerSession, handle: &TaskHandle) -> Result<TaskIdentity> {
        self.session(session)?;
        let task = self.tasks.get(&handle.0).ok_or(ControllerError::Denied)?;
        if task.session != session.0 {
            return Err(ControllerError::Denied);
        }
        Ok(task.identity.clone())
    }

    pub fn recover_tasks(&mut self, session: &OwnerSession) -> Result<Vec<TaskHandle>> {
        self.session(session)?;
        let identities = self.caller.tasks()?;
        let missing = identities
            .iter()
            .filter(|identity| {
                !self
                    .tasks
                    .values()
                    .any(|task| task.session == session.0 && task.identity == **identity)
            })
            .count();
        if self.tasks.len() + missing > LIMIT {
            return Err(ControllerError::Capacity);
        }
        let mut handles = Vec::new();
        for identity in identities {
            let id = self
                .tasks
                .iter()
                .find(|(_, task)| task.session == session.0 && task.identity == identity)
                .map(|(id, _)| *id)
                .unwrap_or_else(|| uuid::Uuid::new_v4().into_bytes());
            self.tasks.entry(id).or_insert(Task {
                session: session.0,
                identity,
                route: None,
            });
            handles.push(TaskHandle(id));
        }
        Ok(handles)
    }

    pub fn take_first_send(
        &mut self,
        session: &OwnerSession,
        handle: &TaskHandle,
    ) -> Result<(TaskIdentity, Vec<u8>)> {
        let task = self.task(session, handle)?;
        let route = self
            .tasks
            .get(&handle.0)
            .and_then(|task| task.route)
            .ok_or(ControllerError::Denied)?;
        self.route(session, &RouteHandle(route))?;
        let bytes = self.caller.take_first_send(&task)?;
        Ok((task, bytes))
    }

    pub fn recovery_query(
        &self,
        session: &OwnerSession,
        handle: &TaskHandle,
    ) -> Result<(TaskIdentity, Vec<u8>)> {
        let task = self.task(session, handle)?;
        let bytes = self.caller.recovery_query(&task)?;
        Ok((task, bytes))
    }

    pub fn state(&self, session: &OwnerSession, handle: &TaskHandle) -> Result<DurableState> {
        Ok(self.caller.state(&self.task(session, handle)?)?)
    }

    pub fn accept_result(
        &mut self,
        session: &OwnerSession,
        handle: &TaskHandle,
        authenticated_sender: &str,
        bytes: &[u8],
    ) -> Result<HandoffResult> {
        let task = self.task(session, handle)?;
        Ok(self
            .caller
            .accept_result(authenticated_sender, &task, bytes)?)
    }

    pub fn accept_status(
        &mut self,
        session: &OwnerSession,
        handle: &TaskHandle,
        authenticated_sender: &str,
        bytes: &[u8],
    ) -> Result<DurableState> {
        let task = self.task(session, handle)?;
        super::durable::check_control_task(&task, bytes)?;
        Ok(self.caller.accept_status(authenticated_sender, bytes)?)
    }

    pub fn accept_delivery(
        &mut self,
        session: &OwnerSession,
        handle: &TaskHandle,
        authenticated_sender: &str,
        bytes: &[u8],
    ) -> Result<()> {
        let task = self.task(session, handle)?;
        super::durable::check_control_task(&task, bytes)?;
        Ok(self.caller.accept_delivery(authenticated_sender, bytes)?)
    }

    pub fn retained_result(
        &self,
        session: &OwnerSession,
        handle: &TaskHandle,
    ) -> Result<Option<HandoffResult>> {
        Ok(self.caller.retained_result(&self.task(session, handle)?)?)
    }

    pub fn delivery_receipt(
        &self,
        session: &OwnerSession,
        handle: &TaskHandle,
    ) -> Result<(TaskIdentity, Vec<u8>)> {
        let task = self.task(session, handle)?;
        let bytes = self.caller.delivery_receipt(&task)?;
        Ok((task, bytes))
    }
}

impl From<super::durable::DurableError> for ControllerError {
    fn from(_: super::durable::DurableError) -> Self {
        Self::Durable
    }
}
